use std::path::{Component, Path, PathBuf};

/// Walk a macOS executable path to find the OUTERMOST `*.app` bundle root.
/// Example: `/Applications/Discord.app/Contents/Frameworks/Discord Helper (Renderer).app/Contents/MacOS/Discord Helper (Renderer)`
/// returns `("/Applications/Discord.app", "Discord")`.
pub fn extract_macos_bundle_root(path: &Path) -> Option<(PathBuf, String)> {
    let mut current = PathBuf::new();
    for comp in path.components() {
        current.push(comp);
        if let Component::Normal(os_name) = comp {
            let name = os_name.to_string_lossy();
            if let Some(stem) = name.strip_suffix(".app")
                && !stem.is_empty()
            {
                return Some((current, stem.to_string()));
            }
        }
    }
    None
}

/// Minimal dependency-free parser for `CFBundleShortVersionString` or `CFBundleVersion` in XML Info.plist.
pub fn parse_plist_bundle_version(content: &str) -> Option<String> {
    for key in ["CFBundleShortVersionString", "CFBundleVersion"] {
        let needle = format!("<key>{key}</key>");
        if let Some(idx) = content.find(&needle) {
            let tail = &content[idx + needle.len()..];
            if let Some(start_tag) = tail.find("<string>") {
                let after = &tail[start_tag + "<string>".len()..];
                if let Some(end_tag) = after.find("</string>") {
                    let val = after[..end_tag].trim();
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
pub fn read_phys_footprint(pid: u32) -> Option<u64> {
    use std::mem::MaybeUninit;
    unsafe {
        let mut info = MaybeUninit::<libc::rusage_info_v4>::zeroed();
        let rc = libc::proc_pid_rusage(
            pid as libc::c_int,
            libc::RUSAGE_INFO_V4,
            info.as_mut_ptr() as *mut libc::rusage_info_t,
        );
        if rc == 0 {
            let info = info.assume_init();
            Some(info.ri_phys_footprint)
        } else {
            None
        }
    }
}
