use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::alternatives::lookup_alternative;
use crate::detect::{ProcessClassification, classify_process};
use crate::model::{
    AppGroup, Confidence, DiskBundle, EngineKind, EngineVersion, Evidence, ProcessNode, ScanReport,
    SelfMetrics, SystemInfo,
};
use crate::platform::RawProcess;
use crate::platform::macos::extract_macos_bundle_root;
use crate::platform::windows::{extract_webview2_parent_hint, extract_windows_app_root};

struct GroupAccumulator {
    id: String,
    display_name: String,
    install_root: Option<String>,
    engine: EngineKind,
    version: Option<EngineVersion>,
    confidence: Confidence,
    evidence: Vec<Evidence>,
    seen_evidence: HashSet<(String, String)>,
    processes: Vec<ProcessNode>,
}

/// Aggregate raw OS processes into a clean, deduplicated `ScanReport`.
pub fn build_report(
    system: SystemInfo,
    raw_procs: Vec<RawProcess>,
    disk_bundles: Vec<DiskBundle>,
    self_metrics: SelfMetrics,
) -> ScanReport {
    let by_pid: HashMap<u32, &RawProcess> = raw_procs.iter().map(|p| (p.pid, p)).collect();

    // Pre-classify every process independently
    let classifications: HashMap<u32, ProcessClassification> = raw_procs
        .iter()
        .map(|p| (p.pid, classify_process(p, &by_pid)))
        .collect();

    let mut groups: HashMap<String, GroupAccumulator> = HashMap::new();

    for proc_info in &raw_procs {
        let cls = &classifications[&proc_info.pid];
        let (group_id, display_name, install_root) =
            resolve_group_key(proc_info, cls, &by_pid, &classifications);

        let entry = groups
            .entry(group_id.clone())
            .or_insert_with(|| GroupAccumulator {
                id: group_id,
                display_name,
                install_root,
                engine: EngineKind::Native,
                version: None,
                confidence: Confidence::Medium,
                evidence: Vec::new(),
                seen_evidence: HashSet::new(),
                processes: Vec::new(),
            });

        // Upgrade group engine if this process carries stronger forensic evidence
        if cls.engine.priority() > entry.engine.priority() {
            entry.engine = cls.engine;
            entry.confidence = cls.confidence;
        } else if cls.engine == entry.engine && cls.confidence > entry.confidence {
            entry.confidence = cls.confidence;
        }

        if entry.version.is_none() && cls.version.is_some() {
            entry.version = cls.version.clone();
        }

        for ev in &cls.evidence {
            let k = (ev.signal.clone(), ev.detail.clone());
            if entry.seen_evidence.insert(k) && entry.evidence.len() < 8 {
                entry.evidence.push(ev.clone());
            }
        }

        entry.processes.push(ProcessNode {
            pid: proc_info.pid,
            ppid: proc_info.ppid,
            name: proc_info.name.clone(),
            exe_path: proc_info.exe_path.as_ref().map(|p| p.display().to_string()),
            role: cls.role,
            memory: proc_info.memory,
            cpu_percent: proc_info.cpu_percent,
        });
    }

    // Index disk bundle sizes by normalized name / path
    let mut disk_by_name: HashMap<String, u64> = HashMap::new();
    for b in &disk_bundles {
        disk_by_name
            .entry(b.display_name.to_ascii_lowercase())
            .or_insert(b.bundle_bytes);
    }

    let mut hidden_browsers = Vec::new();
    let mut system_webviews = Vec::new();
    let mut actual_browsers = Vec::new();

    for mut acc in groups.into_values() {
        if acc.engine == EngineKind::Native {
            continue;
        }

        // Order child processes deterministically: Main first, then descending physical RAM
        acc.processes.sort_by(|a, b| {
            let a_main = usize::from(a.role != crate::model::ProcessRole::Main);
            let b_main = usize::from(b.role != crate::model::ProcessRole::Main);
            a_main
                .cmp(&b_main)
                .then_with(|| b.memory.physical_bytes.cmp(&a.memory.physical_bytes))
        });

        let total_physical_bytes: u64 = acc.processes.iter().map(|p| p.memory.physical_bytes).sum();
        let total_unique_bytes: u64 = acc.processes.iter().map(|p| p.memory.unique_bytes).sum();
        let total_rss_bytes: u64 = acc.processes.iter().map(|p| p.memory.rss_bytes).sum();
        let total_swap_bytes: u64 = acc.processes.iter().map(|p| p.memory.swap_bytes).sum();
        let total_cpu_percent: f32 = acc.processes.iter().map(|p| p.cpu_percent).sum();

        let disk_bytes = disk_by_name
            .get(&acc.display_name.to_ascii_lowercase())
            .copied();
        let alternative = if acc.engine.is_hidden_browser() {
            lookup_alternative(&acc.display_name)
        } else {
            None
        };

        let group = AppGroup {
            id: acc.id,
            display_name: acc.display_name,
            engine: acc.engine,
            version: acc.version,
            confidence: acc.confidence,
            evidence: acc.evidence,
            processes: acc.processes,
            total_physical_bytes,
            total_unique_bytes,
            total_rss_bytes,
            total_swap_bytes,
            total_cpu_percent,
            alternative,
            install_root: acc.install_root,
            disk_bytes,
        };

        if group.engine.is_hidden_browser() {
            hidden_browsers.push(group);
        } else if group.engine == EngineKind::SystemWebView {
            system_webviews.push(group);
        } else if group.engine == EngineKind::ActualBrowser {
            actual_browsers.push(group);
        }
    }

    hidden_browsers.sort_by_key(|a| std::cmp::Reverse(a.total_physical_bytes));
    system_webviews.sort_by_key(|a| std::cmp::Reverse(a.total_physical_bytes));
    actual_browsers.sort_by_key(|a| std::cmp::Reverse(a.total_physical_bytes));

    let mut system = system;
    system.rss_fallback_pids = hidden_browsers
        .iter()
        .chain(system_webviews.iter())
        .chain(actual_browsers.iter())
        .flat_map(|g| g.processes.iter())
        .filter(|p| p.memory.metric == crate::model::MemoryMetricKind::RssFallback)
        .count();

    ScanReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        system,
        hidden_browsers,
        system_webviews,
        actual_browsers,
        disk_bundles,
        self_metrics,
        is_demo: false,
    }
}

fn resolve_group_key(
    proc_info: &RawProcess,
    cls: &ProcessClassification,
    by_pid: &HashMap<u32, &RawProcess>,
    classifications: &HashMap<u32, ProcessClassification>,
) -> (String, String, Option<String>) {
    // Tier 0: Collapse standalone browsers and their crashpad handlers by canonical label
    if cls.engine == EngineKind::ActualBrowser {
        let label = cls
            .evidence
            .first()
            .map(|e| e.detail.as_str())
            .unwrap_or(&proc_info.name);
        let install_root = proc_info
            .exe_path
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.display().to_string()));
        return (
            format!("browser:{}", label.to_ascii_lowercase()),
            label.to_string(),
            install_root,
        );
    }

    // Tier 1: WebView2 parent attribution (--webview-exe-name / --user-data-dir / ancestor walk)
    if cls.engine == EngineKind::WebView2 {
        if let Some(hint) = extract_webview2_parent_hint(&proc_info.cmd) {
            let pretty = prettify_app_name(&hint);
            return (format!("wv2:{}", pretty.to_ascii_lowercase()), pretty, None);
        }
        if let Some(parent) = walk_to_non_webview_ancestor(proc_info.pid, by_pid, classifications) {
            let pretty = prettify_app_name(&parent.name);
            return (
                format!("wv2:{}", pretty.to_ascii_lowercase()),
                pretty,
                parent
                    .exe_path
                    .as_ref()
                    .and_then(|p| p.parent().map(|d| d.display().to_string())),
            );
        }
    }

    // Tier 2: macOS outermost `.app` bundle root
    if let Some(exe) = &proc_info.exe_path
        && let Some((bundle_root, stem)) = extract_macos_bundle_root(exe)
    {
        let root_str = bundle_root.display().to_string();
        return (
            format!("app:{root_str}"),
            prettify_app_name(&stem),
            Some(root_str),
        );
    }

    // Tier 3: Windows install root or Linux cgroup app scope
    if let Some(cg) = &proc_info.cgroup_app {
        let pretty = prettify_app_name(cg);
        return (format!("cg:{cg}"), pretty, None);
    }
    if let Some(exe) = &proc_info.exe_path
        && let Some((root, name)) = extract_windows_app_root(exe)
    {
        let root_str = root.display().to_string();
        return (
            format!("win:{}", name.to_ascii_lowercase()),
            prettify_app_name(&name),
            Some(root_str),
        );
    }

    // Tier 4: Walk PPID chain to root non-helper ancestor sharing an executable or engine family
    let root_proc = walk_to_group_root(proc_info, by_pid);
    let root_name = root_proc
        .exe_path
        .as_deref()
        .and_then(file_stem_str)
        .filter(|s| !s.is_empty() && !is_generic_wrapper_name(s))
        .unwrap_or(&root_proc.name);

    let pretty = prettify_app_name(root_name);
    let id = if cls.engine == EngineKind::ActualBrowser {
        format!("browser:{}", pretty.to_ascii_lowercase())
    } else {
        format!("bin:{}", pretty.to_ascii_lowercase())
    };
    let install_root = root_proc
        .exe_path
        .as_ref()
        .and_then(|p| p.parent().map(|d| d.display().to_string()));
    (id, pretty, install_root)
}

fn walk_to_non_webview_ancestor<'a>(
    start_pid: u32,
    by_pid: &HashMap<u32, &'a RawProcess>,
    classifications: &HashMap<u32, ProcessClassification>,
) -> Option<&'a RawProcess> {
    let mut cur = by_pid.get(&start_pid).copied()?;
    for _ in 0..8 {
        let ppid = cur.ppid?;
        if ppid <= 1 {
            break;
        }
        let parent = by_pid.get(&ppid).copied()?;
        let parent_low = parent.name.to_ascii_lowercase();
        if matches!(
            parent_low.as_str(),
            "systemd" | "init" | "launchd" | "explorer.exe" | "explorer" | "svchost.exe"
        ) {
            break;
        }
        if classifications
            .get(&parent.pid)
            .is_some_and(|c| c.engine != EngineKind::WebView2)
        {
            return Some(parent);
        }
        cur = parent;
    }
    None
}

fn walk_to_group_root<'a>(
    start: &'a RawProcess,
    by_pid: &HashMap<u32, &'a RawProcess>,
) -> &'a RawProcess {
    let mut best = start;
    let mut cur = start;
    let start_low = normalize_base(&start.name);

    for _ in 0..8 {
        let Some(ppid) = cur.ppid else { break };
        if ppid <= 1 {
            break;
        }
        let Some(parent) = by_pid.get(&ppid).copied() else {
            break;
        };
        let parent_low = normalize_base(&parent.name);
        if matches!(
            parent_low.as_str(),
            "systemd"
                | "init"
                | "launchd"
                | "bash"
                | "zsh"
                | "fish"
                | "sh"
                | "gnome-shell"
                | "kwin_wayland"
                | "explorer"
                | "sihost"
                | "svchost"
                | "dbus-daemon"
                | "sudo"
        ) {
            break;
        }

        let same_family = parent_low == start_low
            || start_low.contains(&parent_low)
            || parent_low.contains(&start_low)
            || same_exe_dir(parent.exe_path.as_deref(), start.exe_path.as_deref());
        if same_family {
            best = parent;
            cur = parent;
        } else {
            break;
        }
    }
    best
}

fn same_exe_dir(a: Option<&Path>, b: Option<&Path>) -> bool {
    let (Some(pa), Some(pb)) = (a.and_then(|p| p.parent()), b.and_then(|p| p.parent())) else {
        return false;
    };
    if pa != pb {
        return false;
    }
    let s = pa.to_string_lossy();
    // Ignore shared system binary directories like /usr/bin where unrelated apps live together.
    !matches!(
        s.as_ref(),
        "/usr/bin" | "/bin" | "/usr/local/bin" | "/usr/lib" | "/sbin"
    )
}

fn file_stem_str(p: &Path) -> Option<&str> {
    p.file_stem()?.to_str()
}

fn is_generic_wrapper_name(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "electron" | "app" | "main" | "chrome" | "helper" | "runtime"
    )
}

fn normalize_base(s: &str) -> String {
    let low = s.to_ascii_lowercase();
    let stripped = low
        .strip_suffix(".exe")
        .or_else(|| low.strip_suffix("-bin"))
        .unwrap_or(&low);
    for tail in [
        " helper (renderer)",
        " helper (gpu)",
        " helper (plugin)",
        " helper",
    ] {
        if let Some(prefix) = stripped.strip_suffix(tail) {
            return prefix.trim().to_string();
        }
    }
    stripped.trim().to_string()
}

/// Produce a clean, human-readable display name without helper suffixes or reverse-DNS noise.
pub fn prettify_app_name(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .strip_suffix(".exe")
        .or_else(|| raw.trim().strip_suffix(".EXE"))
        .unwrap_or(raw.trim());

    let mut clean = trimmed;
    for suffix in [
        " Helper (Renderer)",
        " Helper (GPU)",
        " Helper (Plugin)",
        " Helper",
        "-bin",
    ] {
        if let Some(prefix) = clean.strip_suffix(suffix) {
            clean = prefix.trim();
        }
    }

    // Handle Flatpak reverse-DNS IDs like `com.discordapp.Discord`
    if clean.contains('.')
        && clean.split('.').count() >= 3
        && let Some(last) = clean.rsplit('.').next()
        && !last.is_empty()
    {
        clean = last;
    }

    let low = clean.to_ascii_lowercase();
    match low.as_str() {
        "discord" | "discordptb" | "discordcanary" => "Discord".to_string(),
        "code" | "vscode" | "code-oss" => "VS Code".to_string(),
        "msteams" | "teams" | "teams-for-linux" => "Microsoft Teams".to_string(),
        "olk" | "outlook" => "Microsoft Outlook".to_string(),
        "google-chrome" | "google chrome" | "chrome" => "Google Chrome".to_string(),
        "msedge" | "microsoft-edge" | "microsoft edge" => "Microsoft Edge".to_string(),
        "obsidian" => "Obsidian".to_string(),
        "spotify" => "Spotify".to_string(),
        "slack" => "Slack".to_string(),
        "steam" | "steamwebhelper" => "Steam".to_string(),
        "whatsapp" => "WhatsApp".to_string(),
        "cursor" => "Cursor".to_string(),
        "postman" => "Postman".to_string(),
        "notion" => "Notion".to_string(),
        "figma" | "figma-linux" => "Figma".to_string(),
        "firefox" => "Firefox".to_string(),
        "brave" | "brave-browser" => "Brave".to_string(),
        "vivaldi" | "vivaldi-bin" => "Vivaldi".to_string(),
        "signal-desktop" | "signal" => "Signal".to_string(),
        "element-desktop" | "element" => "Element".to_string(),
        _ => {
            // Title-case single lowercase identifiers gently
            if clean
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '-' || c == '_')
            {
                clean
                    .split(['-', '_'])
                    .filter(|p| !p.is_empty())
                    .map(|p| {
                        let mut chars = p.chars();
                        match chars.next() {
                            Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                            None => String::new(),
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                clean.to_string()
            }
        }
    }
}
