use std::path::{Path, PathBuf};

/// Extract the owning desktop app name from a `msedgewebview2.exe` command line.
/// Checks `--webview-exe-name=` first, then `--user-data-dir=`.
pub fn extract_webview2_parent_hint(cmd: &[String]) -> Option<String> {
    for arg in cmd {
        if let Some(val) = arg.strip_prefix("--webview-exe-name=") {
            let clean = val
                .trim_matches('"')
                .strip_suffix(".exe")
                .or_else(|| val.trim_matches('"').strip_suffix(".EXE"))
                .unwrap_or(val.trim_matches('"'));
            if !clean.is_empty() && !clean.eq_ignore_ascii_case("msedgewebview2") {
                return Some(clean.to_string());
            }
        }
    }

    for arg in cmd {
        if let Some(val) = arg.strip_prefix("--user-data-dir=") {
            let cleaned = val.trim_matches('"').replace('\\', "/");
            let parts: Vec<&str> = cleaned.split('/').filter(|p| !p.is_empty()).collect();
            // Look for meaningful app directory name before EBWebView / WebView2 / Cache
            for (i, part) in parts.iter().enumerate() {
                let low = part.to_ascii_lowercase();
                if (low == "ebwebview" || low == "webview2" || low == "webview") && i > 0 {
                    let prev = parts[i - 1];
                    let prev_low = prev.to_ascii_lowercase();
                    if prev_low == "localstate" || prev_low == "localcache" || prev_low == "data" {
                        if i >= 2 {
                            return Some(normalize_uwp_package_name(parts[i - 2]));
                        }
                    } else if prev_low != "appdata" && prev_low != "local" && prev_low != "roaming"
                    {
                        return Some(normalize_uwp_package_name(prev));
                    }
                }
            }
            // Fallback: check Packages\<PackageFamilyName>
            for (i, part) in parts.iter().enumerate() {
                if part.eq_ignore_ascii_case("packages")
                    && let Some(pkg) = parts.get(i + 1)
                {
                    return Some(normalize_uwp_package_name(pkg));
                }
            }
        }
    }

    None
}

fn normalize_uwp_package_name(raw: &str) -> String {
    let base = raw.split('_').next().unwrap_or(raw);
    match base {
        s if s.eq_ignore_ascii_case("msteams") => "Microsoft Teams".to_string(),
        s if s.eq_ignore_ascii_case("microsoft.outlookforwindows")
            || s.eq_ignore_ascii_case("olk") =>
        {
            "Microsoft Outlook".to_string()
        }
        s if s.contains("WhatsApp") || s.contains("whatsapp") => "WhatsApp".to_string(),
        s if s.contains("Copilot") || s.contains("copilot") => "Microsoft Copilot".to_string(),
        s if s.starts_with("Microsoft.") => s.trim_start_matches("Microsoft.").replace('.', " "),
        other => other.to_string(),
    }
}

/// Extract a clean Windows app install root from an executable path
/// (e.g. `C:\Users\u\AppData\Local\Discord\app-1.0.9163\Discord.exe` -> `.../Discord`).
pub fn extract_windows_app_root(path: &Path) -> Option<(PathBuf, String)> {
    let raw = path.to_string_lossy().replace('\\', "/");
    let lower = raw.to_ascii_lowercase();
    let markers = [
        "/program files/",
        "/program files (x86)/",
        "/appdata/local/programs/",
        "/appdata/local/",
        "/appdata/roaming/",
    ];
    for marker in markers {
        if let Some(pos) = lower.find(marker) {
            let prefix = &raw[..pos + marker.len()];
            let rest = &raw[pos + marker.len()..];
            let mut segs = rest.split('/').filter(|s| !s.is_empty());
            let first = segs.next()?;
            let first_low = first.to_ascii_lowercase();
            // Skip Microsoft/WindowsApps wrapper containers
            if first_low == "programs" || first_low == "temp" || first_low == "microsoft" {
                if let Some(second) = segs.next() {
                    let root = format!("{prefix}{first}/{second}");
                    return Some((PathBuf::from(root), second.to_string()));
                }
                return None;
            }
            let root = format!("{prefix}{first}");
            return Some((PathBuf::from(root), first.to_string()));
        }
    }
    None
}

#[cfg(target_os = "windows")]
pub fn read_private_working_set(pid: u32) -> Option<crate::model::MemoryStats> {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX, PROCESS_MEMORY_COUNTERS_EX2,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }

        let mut ex2: PROCESS_MEMORY_COUNTERS_EX2 = zeroed();
        let ex2_size = size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;
        ex2.cb = ex2_size;
        let ok_ex2 = K32GetProcessMemoryInfo(handle, &mut ex2 as *mut _ as *mut _, ex2_size);
        if ok_ex2 != 0 {
            CloseHandle(handle);
            let pws = ex2.PrivateWorkingSetSize as u64;
            return Some(crate::model::MemoryStats {
                physical_bytes: pws,
                unique_bytes: pws,
                rss_bytes: ex2.WorkingSetSize as u64,
                swap_bytes: 0,
                metric: crate::model::MemoryMetricKind::PrivateWorkingSet,
            });
        }

        // Fallback for older Windows builds without PROCESS_MEMORY_COUNTERS_EX2 support.
        let mut ex: PROCESS_MEMORY_COUNTERS_EX = zeroed();
        let ex_size = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        ex.cb = ex_size;
        let ok_ex = K32GetProcessMemoryInfo(handle, &mut ex as *mut _ as *mut _, ex_size);
        CloseHandle(handle);
        if ok_ex == 0 {
            return None;
        }
        Some(crate::model::MemoryStats {
            physical_bytes: ex.WorkingSetSize as u64,
            unique_bytes: ex.PrivateUsage as u64,
            rss_bytes: ex.WorkingSetSize as u64,
            swap_bytes: 0,
            metric: crate::model::MemoryMetricKind::RssFallback,
        })
    }
}
