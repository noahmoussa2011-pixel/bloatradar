use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::detect::inspect_directory_markers;
use crate::group::prettify_app_name;
use crate::model::{Confidence, DiskBundle, EngineKind, EngineVersion, Evidence};
use crate::platform::macos::parse_plist_bundle_version;

/// Scan standard OS application directories for installed bundled Chromium/Electron/CEF/NW.js apps.
/// Bounded by depth and file count to remain fast on large disks.
pub fn scan_installed_bundles() -> Vec<DiskBundle> {
    let roots = candidate_install_roots();
    let mut seen = HashSet::new();
    let mut found = Vec::new();

    for root in roots {
        if !root.is_dir() {
            continue;
        }
        walk_dir(&root, 0, 3, &mut seen, &mut found);
    }

    found.sort_by_key(|a| std::cmp::Reverse(a.bundle_bytes));
    found
}

fn candidate_install_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();

    #[cfg(target_os = "macos")]
    {
        roots.push(PathBuf::from("/Applications"));
        if let Some(home) = std::env::var_os("HOME") {
            roots.push(PathBuf::from(home).join("Applications"));
        }
    }

    #[cfg(target_os = "linux")]
    {
        roots.push(PathBuf::from("/opt"));
        roots.push(PathBuf::from("/usr/lib"));
        roots.push(PathBuf::from("/usr/share"));
        if let Some(home) = std::env::var_os("HOME") {
            let h = PathBuf::from(home);
            roots.push(h.join(".local/share"));
            roots.push(h.join(".local/share/flatpak/app"));
        }
    }

    #[cfg(target_os = "windows")]
    {
        for key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Some(val) = std::env::var_os(key) {
                let p = PathBuf::from(val);
                roots.push(p.clone());
                if key == "LOCALAPPDATA" {
                    roots.push(p.join("Programs"));
                }
            }
        }
    }

    roots
}

fn walk_dir(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<DiskBundle>,
) {
    if depth > max_depth || out.len() >= 120 {
        return;
    }

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }

        if let Some(bundle) = probe_bundle_dir(&path) {
            let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen.insert(canon) {
                out.push(bundle);
            }
            continue;
        }

        if depth < max_depth {
            walk_dir(&path, depth + 1, max_depth, seen, out);
        }
    }
}

fn probe_bundle_dir(path: &Path) -> Option<DiskBundle> {
    let mut engine = EngineKind::Native;
    let mut confidence = Confidence::Medium;
    let mut version: Option<EngineVersion> = None;
    let mut evidence: Vec<Evidence> = Vec::new();

    // macOS .app bundle
    if path.extension().and_then(|s| s.to_str()) == Some("app") {
        let fw = path.join("Contents/Frameworks/Electron Framework.framework");
        if fw.exists() {
            engine = EngineKind::Electron;
            let plist = fw.join("Versions/A/Resources/Info.plist");
            if let Ok(c) = fs::read_to_string(plist)
                && let Some(raw) = parse_plist_bundle_version(&c)
            {
                version = Some(crate::detect::build_electron_version(&raw));
            }
        } else if path
            .join("Contents/Frameworks/Chromium Embedded Framework.framework")
            .exists()
        {
            engine = EngineKind::Cef;
        } else if path
            .join("Contents/Frameworks/nwjs Framework.framework")
            .exists()
        {
            engine = EngineKind::NwJs;
        }
    } else {
        inspect_directory_markers(
            path,
            &mut engine,
            &mut confidence,
            &mut version,
            &mut evidence,
        );
    }

    if !engine.is_heavy_bundled() {
        return None;
    }

    let raw_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Unknown");
    // Skip standalone browser bundles
    let low = raw_name.to_ascii_lowercase();
    let full_low = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "chrome"
            | "google chrome"
            | "google-chrome"
            | "google-chrome-beta"
            | "google-chrome-unstable"
            | "chromium"
            | "chromium-browser"
            | "chrome-headless-shell"
            | "brave"
            | "brave-browser"
            | "brave browser"
            | "microsoft edge"
            | "msedge"
            | "vivaldi"
            | "opera"
            | "arc"
            | "firefox"
    ) || low.starts_with("chrome-linux")
        || low.starts_with("chrome-mac")
        || low.starts_with("chrome-win")
        || full_low.contains("/google/chrome")
        || full_low.contains("/opt/brave.com/")
        || full_low.contains("/opt/microsoft/msedge")
    {
        return None;
    }

    let bundle_bytes = dir_size_bounded(path, 25_000);
    if bundle_bytes < 5 * 1024 * 1024 {
        return None;
    }

    Some(DiskBundle {
        display_name: prettify_app_name(raw_name),
        engine,
        version,
        path: path.display().to_string(),
        bundle_bytes,
    })
}

fn dir_size_bounded(root: &Path, max_entries: usize) -> u64 {
    let mut total: u64 = 0;
    let mut visited: usize = 0;
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > max_entries {
                return total;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file()
                && let Ok(meta) = entry.metadata()
            {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}
