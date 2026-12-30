use std::collections::HashMap;
use std::path::{Path, PathBuf};

use bloatradar::detect::{build_electron_version, classify_process};
use bloatradar::group::build_report;
use bloatradar::model::{EngineKind, MemoryMetricKind, MemoryStats, SelfMetrics, SystemInfo};
use bloatradar::platform::RawProcess;
use bloatradar::platform::linux::parse_cgroup_app_name;
use bloatradar::platform::macos::extract_macos_bundle_root;
use bloatradar::platform::windows::extract_webview2_parent_hint;

fn make_proc(
    pid: u32,
    ppid: Option<u32>,
    name: &str,
    exe: Option<&str>,
    cmd: &[&str],
    mapped_libs: &[&str],
    pss_mb: u64,
) -> RawProcess {
    let bytes = pss_mb * 1024 * 1024;
    RawProcess {
        pid,
        ppid,
        name: name.to_string(),
        exe_path: exe.map(PathBuf::from),
        cmd: cmd.iter().map(|s| s.to_string()).collect(),
        cpu_percent: 0.1,
        fallback_rss_bytes: bytes,
        memory: MemoryStats {
            physical_bytes: bytes,
            unique_bytes: bytes,
            rss_bytes: bytes,
            swap_bytes: 0,
            metric: MemoryMetricKind::Pss,
        },
        mapped_libs: mapped_libs.iter().map(|s| s.to_string()).collect(),
        cgroup_app: None,
    }
}

fn dummy_system() -> SystemInfo {
    SystemInfo {
        os_label: "Linux".to_string(),
        arch: "x86_64".to_string(),
        total_ram_bytes: 16 * 1024 * 1024 * 1024,
        used_ram_bytes: 4 * 1024 * 1024 * 1024,
        metric_label: "PSS (Physical)".to_string(),
        rss_fallback_pids: 0,
    }
}

fn dummy_self() -> SelfMetrics {
    SelfMetrics {
        binary_bytes: 3_000_000,
        ram_bytes: 7_000_000,
        scan_duration_ms: 10,
    }
}

#[test]
fn electron_eol_version_thresholds() {
    let v32 = build_electron_version("32.2.8");
    assert_eq!(v32.major, Some(32));
    assert!(v32.is_eol);

    let v42 = build_electron_version("42.9.0");
    assert!(v42.is_eol);

    let v43 = build_electron_version("43.0.1");
    assert!(!v43.is_eol);

    let v44 = build_electron_version("44.1.0");
    assert!(!v44.is_eol);
}

#[test]
fn native_apps_with_famous_names_are_never_flagged() {
    for name in ["WhatsApp", "Discord", "Obsidian", "Zed"] {
        let p = make_proc(
            1000,
            Some(1),
            name,
            Some(&format!("/usr/bin/{}", name.to_ascii_lowercase())),
            &[name],
            &["/usr/lib/libgtk-4.so"],
            80,
        );
        let by_pid = HashMap::from([(1000, &p)]);
        let cls = classify_process(&p, &by_pid);
        assert_eq!(
            cls.engine,
            EngineKind::Native,
            "native binary named {name} must not be flagged"
        );
    }
}

#[test]
fn detects_cef_and_qtwebengine_and_system_webview_and_actual_browser() {
    let cef = make_proc(
        10,
        Some(1),
        "spotify",
        Some("/opt/spotify/spotify"),
        &["spotify"],
        &["/opt/spotify/libcef.so"],
        300,
    );
    let qt = make_proc(
        11,
        Some(1),
        "qbittorrent-web",
        Some("/usr/bin/qbittorrent-web"),
        &["qbittorrent-web"],
        &["/usr/lib/libQt6WebEngineCore.so.6"],
        200,
    );
    let tauri = make_proc(
        12,
        Some(1),
        "quickpad",
        Some("/usr/bin/quickpad"),
        &["quickpad"],
        &["/usr/lib/libwebkit2gtk-4.1.so"],
        40,
    );
    let chrome = make_proc(
        13,
        Some(1),
        "google-chrome",
        Some("/opt/google/chrome/chrome"),
        &["chrome"],
        &["/opt/google/chrome/libffmpeg.so"],
        900,
    );
    let report = build_report(
        dummy_system(),
        vec![cef, qt, tauri, chrome],
        vec![],
        dummy_self(),
    );

    assert_eq!(report.hidden_browsers.len(), 2);
    assert!(
        report
            .hidden_browsers
            .iter()
            .any(|g| g.engine == EngineKind::Cef)
    );
    assert!(
        report
            .hidden_browsers
            .iter()
            .any(|g| g.engine == EngineKind::QtWebEngine)
    );
    assert_eq!(report.system_webviews.len(), 1);
    assert_eq!(report.system_webviews[0].engine, EngineKind::SystemWebView);
    assert_eq!(report.actual_browsers.len(), 1);
    assert_eq!(report.actual_browsers[0].engine, EngineKind::ActualBrowser);
}

#[test]
fn detects_electron_via_temp_app_asar() {
    let tmp = std::env::temp_dir().join(format!("bloatradar_test_asar_{}", std::process::id()));
    let res = tmp.join("resources");
    std::fs::create_dir_all(&res).unwrap();
    std::fs::write(res.join("app.asar"), b"stub").unwrap();
    let exe = tmp.join("myapp");
    std::fs::write(&exe, b"bin").unwrap();

    let p = make_proc(
        50,
        Some(1),
        "myapp",
        Some(&exe.to_string_lossy()),
        &["myapp", "--type=renderer"],
        &[],
        120,
    );
    let by_pid = HashMap::from([(50, &p)]);
    let cls = classify_process(&p, &by_pid);
    let _ = std::fs::remove_dir_all(&tmp);

    assert_eq!(cls.engine, EngineKind::Electron);
}

#[test]
fn attributes_webview2_parent_via_flags() {
    let cmd_exe = vec![
        "msedgewebview2.exe".to_string(),
        "--embedded-browser-webview=1".to_string(),
        "--webview-exe-name=ms-teams.exe".to_string(),
    ];
    assert_eq!(
        extract_webview2_parent_hint(&cmd_exe).as_deref(),
        Some("ms-teams")
    );

    let cmd_dir = vec![
        "msedgewebview2.exe".to_string(),
        "--user-data-dir=C:\\Users\\alice\\AppData\\Local\\Packages\\MSTeams_8wekyb3d8bbwe\\LocalCache\\EBWebView".to_string(),
    ];
    assert_eq!(
        extract_webview2_parent_hint(&cmd_dir).as_deref(),
        Some("Microsoft Teams")
    );

    let wv2 = make_proc(
        70,
        Some(1),
        "msedgewebview2.exe",
        Some("C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\msedgewebview2.exe"),
        &[
            "msedgewebview2.exe",
            "--webview-exe-name=outlook.exe",
            "--type=renderer",
        ],
        &[],
        220,
    );
    let report = build_report(dummy_system(), vec![wv2], vec![], dummy_self());
    assert_eq!(report.hidden_browsers.len(), 1);
    assert_eq!(report.hidden_browsers[0].engine, EngineKind::WebView2);
    assert_eq!(report.hidden_browsers[0].display_name, "Microsoft Outlook");
}

#[test]
fn extracts_macos_outermost_app_bundle_and_linux_cgroups() {
    let p = Path::new(
        "/Applications/Discord.app/Contents/Frameworks/Discord Helper (Renderer).app/Contents/MacOS/Discord Helper (Renderer)",
    );
    let (root, stem) = extract_macos_bundle_root(p).expect("should find outermost bundle");
    assert_eq!(root, PathBuf::from("/Applications/Discord.app"));
    assert_eq!(stem, "Discord");

    let flatpak = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-com.discordapp.Discord-12345.scope\n";
    assert_eq!(
        parse_cgroup_app_name(flatpak).as_deref(),
        Some("com.discordapp.Discord")
    );

    let snap = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/snap.spotify.spotify-abc.scope\n";
    assert_eq!(parse_cgroup_app_name(snap).as_deref(), Some("spotify"));
}

#[test]
fn linux_chrome_and_crashpad_collapse_into_one_actual_browser() {
    let chrome = make_proc(
        7628,
        Some(485),
        "chrome",
        Some("/opt/google/chrome/chrome"),
        &["/opt/google/chrome/chrome"],
        &[],
        180,
    );
    let renderer = make_proc(
        7863,
        Some(7651),
        "chrome",
        Some("/opt/google/chrome/chrome"),
        &["/opt/google/chrome/chrome", "--type=renderer"],
        &[],
        167,
    );
    let crashpad = make_proc(
        7638,
        Some(485),
        "chrome_crashpad_handler",
        Some("/opt/google/chrome/chrome_crashpad_handler"),
        &["/opt/google/chrome/chrome_crashpad_handler"],
        &[],
        2,
    );
    let discord_crashpad = make_proc(
        9001,
        Some(9000),
        "chrome_crashpad_handler",
        Some("/opt/discord/chrome_crashpad_handler"),
        &["/opt/discord/chrome_crashpad_handler"],
        &[],
        1,
    );

    let report = build_report(
        dummy_system(),
        vec![chrome, renderer, crashpad, discord_crashpad],
        vec![],
        dummy_self(),
    );

    assert!(
        report.hidden_browsers.is_empty(),
        "Linux Chrome must not be flagged as hidden browser"
    );
    assert_eq!(report.actual_browsers.len(), 1);
    assert_eq!(report.actual_browsers[0].display_name, "Google Chrome");
    assert_eq!(report.actual_browsers[0].processes.len(), 3);
}

#[test]
fn rss_fallback_pids_counts_only_reported_groups() {
    let mut native_fallback = make_proc(
        200,
        Some(1),
        "systemd-journald",
        Some("/usr/lib/systemd/systemd-journald"),
        &["systemd-journald"],
        &[],
        20,
    );
    native_fallback.memory.metric = MemoryMetricKind::RssFallback;

    let mut cef_fallback = make_proc(
        201,
        Some(1),
        "spotify",
        Some("/opt/spotify/spotify"),
        &["spotify"],
        &["/opt/spotify/libcef.so"],
        150,
    );
    cef_fallback.memory.metric = MemoryMetricKind::RssFallback;

    let chrome_pss = make_proc(
        202,
        Some(1),
        "chrome",
        Some("/opt/google/chrome/chrome"),
        &["chrome"],
        &[],
        200,
    );

    let report = build_report(
        dummy_system(),
        vec![native_fallback, cef_fallback, chrome_pss],
        vec![],
        dummy_self(),
    );

    assert_eq!(report.system.rss_fallback_pids, 1);
}
