use std::collections::BTreeSet;
use std::fs;

use crate::model::{MemoryMetricKind, MemoryStats};

/// Parse Linux `/proc/<pid>/smaps_rollup` into exact physical RAM stats (PSS, USS, SwapPss, RSS).
/// Returns `None` if the content has no `Pss:` entry (e.g. empty or malformed).
pub fn parse_smaps_rollup(content: &str) -> Option<MemoryStats> {
    let mut rss_kb: Option<u64> = None;
    let mut pss_kb: Option<u64> = None;
    let mut private_clean_kb: u64 = 0;
    let mut private_dirty_kb: u64 = 0;
    let mut swap_pss_kb: u64 = 0;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let value_kb = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok());
        let Some(kb) = value_kb else {
            continue;
        };
        match key.trim() {
            "Rss" => rss_kb = Some(kb),
            "Pss" => pss_kb = Some(kb),
            "Private_Clean" => private_clean_kb = kb,
            "Private_Dirty" => private_dirty_kb = kb,
            "SwapPss" => swap_pss_kb = kb,
            _ => {}
        }
    }

    let pss = pss_kb?.saturating_mul(1024);
    let unique = private_clean_kb
        .saturating_add(private_dirty_kb)
        .saturating_mul(1024);
    let rss = rss_kb.map(|k| k.saturating_mul(1024)).unwrap_or(pss);
    let swap = swap_pss_kb.saturating_mul(1024);

    Some(MemoryStats {
        physical_bytes: pss,
        unique_bytes: unique,
        rss_bytes: rss,
        swap_bytes: swap,
        metric: MemoryMetricKind::Pss,
    })
}

/// Extract relevant embedded-browser library hints from `/proc/<pid>/maps`.
pub fn parse_proc_maps_hints(content: &str) -> Vec<String> {
    const NEEDLES: &[&str] = &[
        "libelectron",
        "electron framework",
        "libcef",
        "libnw",
        "qt5webenginecore",
        "qt6webenginecore",
        "libwebkit2gtk",
        "libwebkitgtk",
        "libffmpeg",
        "webview2",
        "app.asar",
    ];
    let mut found = BTreeSet::new();
    for line in content.lines() {
        let Some(path) = line.split_whitespace().nth(5) else {
            continue;
        };
        if !path.starts_with('/') {
            continue;
        }
        let lower = path.to_ascii_lowercase();
        if NEEDLES.iter().any(|n| lower.contains(n)) {
            found.insert(path.to_string());
        }
    }
    found.into_iter().collect()
}

/// Parse `/proc/<pid>/cgroup` to recover an app scope name for Flatpak, Snap, or systemd user apps.
pub fn parse_cgroup_app_name(content: &str) -> Option<String> {
    for line in content.lines() {
        let Some((_, path)) = line.split_once("::") else {
            continue;
        };
        for seg in path.rsplit('/') {
            if let Some(rest) = seg.strip_prefix("app-flatpak-") {
                let id = rest.strip_suffix(".scope").unwrap_or(rest);
                let clean = trim_instance_suffix(id);
                if !clean.is_empty() {
                    return Some(clean.to_string());
                }
            }
            if let Some(rest) = seg.strip_prefix("snap.") {
                let name = rest.split('.').next().unwrap_or(rest);
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
            if let Some(rest) = seg.strip_prefix("app-gnome-") {
                let id = rest.strip_suffix(".scope").unwrap_or(rest);
                let clean = trim_instance_suffix(id);
                if !clean.is_empty() {
                    return Some(clean.to_string());
                }
            }
            if let Some(rest) = seg.strip_prefix("app-")
                && let Some(id) = rest.strip_suffix(".scope")
            {
                // Skip generic shells/terminals unless clearly app-scoped
                let clean = trim_instance_suffix(id);
                if !clean.is_empty()
                    && !clean.contains("gnome-terminal")
                    && !clean.contains("kitty")
                {
                    return Some(clean.to_string());
                }
            }
        }
    }
    None
}

fn trim_instance_suffix(s: &str) -> &str {
    // Strip trailing `-12345` or `@uuid` instance tokens emitted by systemd/flatpak.
    let s = s.split('@').next().unwrap_or(s);
    if let Some((prefix, suffix)) = s.rsplit_once('-')
        && !prefix.is_empty()
        && suffix.chars().all(|c| c.is_ascii_digit())
    {
        return prefix;
    }
    s
}

#[cfg(target_os = "linux")]
pub fn enrich_linux_process(
    pid: u32,
    fallback_rss: u64,
    read_maps: bool,
) -> (MemoryStats, Vec<String>, Option<String>, bool) {
    let smaps_path = format!("/proc/{pid}/smaps_rollup");
    let (memory, used_fallback) = match fs::read_to_string(smaps_path)
        .ok()
        .and_then(|c| parse_smaps_rollup(&c))
    {
        Some(stats) => (stats, false),
        None => (
            MemoryStats {
                physical_bytes: fallback_rss,
                unique_bytes: fallback_rss,
                rss_bytes: fallback_rss,
                swap_bytes: 0,
                metric: MemoryMetricKind::RssFallback,
            },
            true,
        ),
    };

    let mapped_libs = if read_maps {
        fs::read_to_string(format!("/proc/{pid}/maps"))
            .map(|c| parse_proc_maps_hints(&c))
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let cgroup_app = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .ok()
        .and_then(|c| parse_cgroup_app_name(&c));

    (memory, mapped_libs, cgroup_app, used_fallback)
}

#[cfg(target_os = "linux")]
pub fn read_self_pss_bytes() -> Option<u64> {
    let content = fs::read_to_string("/proc/self/smaps_rollup").ok()?;
    parse_smaps_rollup(&content).map(|s| s.physical_bytes)
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub fn _linux_unused_fs() {
    let _ = fs::metadata("/");
}
