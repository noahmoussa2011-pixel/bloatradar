use crate::alternatives::lookup_alternative;
use crate::detect::build_electron_version;
use crate::model::{
    AppGroup, Confidence, DiskBundle, EngineKind, Evidence, MemoryMetricKind, MemoryStats,
    ProcessNode, ProcessRole, ScanReport, SelfMetrics, SystemInfo,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// Deterministic 16 GB workstation demo fixture used by `--demo` and visual QA.
pub fn demo_report(self_binary_bytes: u64, self_ram_bytes: u64) -> ScanReport {
    let hidden_browsers = vec![
        make_demo_group(
            "discord",
            "Discord",
            EngineKind::Electron,
            Some("32.2.8"),
            Confidence::Certain,
            vec![
                ("Electron ASAR archive", "/opt/discord/resources/app.asar"),
                ("Mapped Electron library", "/opt/discord/libffmpeg.so"),
            ],
            &[
                (14201, ProcessRole::Main, 260, 232, 340, 0.4),
                (14218, ProcessRole::Gpu, 290, 265, 385, 0.9),
                (14229, ProcessRole::Network, 68, 52, 128, 0.2),
                (14244, ProcessRole::Renderer, 642, 598, 792, 1.1),
                (14251, ProcessRole::Utility, 134, 118, 210, 0.1),
                (14260, ProcessRole::Renderer, 118, 102, 198, 0.0),
                (14272, ProcessRole::Utility, 82, 70, 155, 0.0),
                (14284, ProcessRole::Helper, 56, 44, 112, 0.0),
                (14291, ProcessRole::Crashpad, 28, 22, 64, 0.0),
            ],
            Some(362 * MIB),
        ),
        make_demo_group(
            "vscode",
            "VS Code",
            EngineKind::Electron,
            Some("44.1.0"),
            Confidence::Certain,
            vec![
                (
                    "Electron ASAR archive",
                    "/usr/share/code/resources/app.asar",
                ),
                (
                    "Electron license artifact",
                    "/usr/share/code/LICENSE.electron.txt",
                ),
            ],
            &[
                (8810, ProcessRole::Main, 210, 180, 295, 0.3),
                (8824, ProcessRole::Gpu, 145, 122, 228, 0.2),
                (8839, ProcessRole::Renderer, 520, 468, 665, 0.4),
                (8855, ProcessRole::Utility, 290, 250, 392, 0.2),
                (8871, ProcessRole::Utility, 112, 88, 174, 0.0),
                (8890, ProcessRole::Network, 62, 46, 112, 0.0),
            ],
            Some(418 * MIB),
        ),
        make_demo_group(
            "teams",
            "Microsoft Teams",
            EngineKind::WebView2,
            None,
            Confidence::Certain,
            vec![
                ("WebView2 runtime", "msedgewebview2 process"),
                ("WebView2 parent hint", "--webview-exe-name=ms-teams.exe"),
            ],
            &[
                (21011, ProcessRole::Main, 198, 182, 270, 0.2),
                (21024, ProcessRole::Renderer, 462, 434, 595, 0.4),
                (21038, ProcessRole::Gpu, 168, 148, 244, 0.2),
                (21049, ProcessRole::Utility, 102, 88, 168, 0.0),
                (21062, ProcessRole::Network, 74, 62, 130, 0.0),
            ],
            Some(295 * MIB),
        ),
        make_demo_group(
            "spotify",
            "Spotify",
            EngineKind::Cef,
            None,
            Confidence::Certain,
            vec![
                ("Mapped CEF library", "/opt/spotify/libcef.so"),
                ("CEF runtime artifact", "/opt/spotify/cef_100_percent.pak"),
            ],
            &[
                (9910, ProcessRole::Main, 162, 146, 232, 0.1),
                (9925, ProcessRole::Renderer, 238, 218, 326, 0.3),
                (9933, ProcessRole::Gpu, 102, 88, 176, 0.1),
                (9944, ProcessRole::Network, 52, 40, 104, 0.0),
            ],
            Some(324 * MIB),
        ),
        make_demo_group(
            "slack",
            "Slack",
            EngineKind::Electron,
            Some("43.4.1"),
            Confidence::Certain,
            vec![("Electron ASAR archive", "/opt/slack/resources/app.asar")],
            &[
                (17412, ProcessRole::Main, 134, 118, 204, 0.1),
                (17420, ProcessRole::Renderer, 268, 244, 362, 0.1),
                (17435, ProcessRole::Gpu, 78, 66, 138, 0.0),
                (17448, ProcessRole::Utility, 52, 42, 108, 0.0),
            ],
            Some(288 * MIB),
        ),
        make_demo_group(
            "steam",
            "Steam",
            EngineKind::Cef,
            None,
            Confidence::Certain,
            vec![("CEF runtime artifact", "/opt/steam/bin/libcef.so")],
            &[
                (5502, ProcessRole::Main, 118, 102, 188, 0.1),
                (5519, ProcessRole::Renderer, 146, 128, 224, 0.2),
                (5531, ProcessRole::Gpu, 58, 48, 116, 0.0),
            ],
            Some(240 * MIB),
        ),
        make_demo_group(
            "obsidian",
            "Obsidian",
            EngineKind::Electron,
            Some("44.0.2"),
            Confidence::Certain,
            vec![("Electron ASAR archive", "/opt/obsidian/resources/app.asar")],
            &[
                (30122, ProcessRole::Main, 54, 46, 110, 0.0),
                (30135, ProcessRole::Renderer, 88, 76, 152, 0.0),
            ],
            Some(248 * MIB),
        ),
    ];

    let system_webviews = vec![make_demo_group(
        "tauri-notes",
        "QuickPad (Tauri)",
        EngineKind::SystemWebView,
        None,
        Confidence::High,
        vec![("Mapped system WebKitGTK", "/usr/lib/libwebkit2gtk-4.1.so")],
        &[
            (31004, ProcessRole::Main, 22, 18, 42, 0.0),
            (31018, ProcessRole::Helper, 44, 38, 86, 0.0),
        ],
        Some(14 * MIB),
    )];

    let actual_browsers = vec![make_demo_group(
        "chrome",
        "Google Chrome",
        EngineKind::ActualBrowser,
        None,
        Confidence::Certain,
        vec![("Standalone browser", "Google Chrome")],
        &[
            (4100, ProcessRole::Main, 480, 412, 620, 0.8),
            (4118, ProcessRole::Gpu, 310, 268, 415, 0.5),
            (4129, ProcessRole::Network, 95, 78, 148, 0.1),
            (4140, ProcessRole::Renderer, 820, 745, 980, 1.4),
            (4155, ProcessRole::Renderer, 640, 588, 790, 0.9),
            (4172, ProcessRole::Renderer, 520, 468, 650, 0.4),
        ],
        None,
    )];

    let disk_bundles = vec![
        DiskBundle {
            display_name: "VS Code".to_string(),
            engine: EngineKind::Electron,
            version: Some(build_electron_version("44.1.0")),
            path: "/usr/share/code".to_string(),
            bundle_bytes: 418 * MIB,
        },
        DiskBundle {
            display_name: "Discord".to_string(),
            engine: EngineKind::Electron,
            version: Some(build_electron_version("32.2.8")),
            path: "/opt/discord".to_string(),
            bundle_bytes: 362 * MIB,
        },
        DiskBundle {
            display_name: "Spotify".to_string(),
            engine: EngineKind::Cef,
            version: None,
            path: "/opt/spotify".to_string(),
            bundle_bytes: 324 * MIB,
        },
        DiskBundle {
            display_name: "Slack".to_string(),
            engine: EngineKind::Electron,
            version: Some(build_electron_version("43.4.1")),
            path: "/opt/slack".to_string(),
            bundle_bytes: 288 * MIB,
        },
        DiskBundle {
            display_name: "Obsidian".to_string(),
            engine: EngineKind::Electron,
            version: Some(build_electron_version("44.0.2")),
            path: "/opt/obsidian".to_string(),
            bundle_bytes: 248 * MIB,
        },
    ];

    ScanReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        system: SystemInfo {
            os_label: "Linux (Demo Workstation)".to_string(),
            arch: "x86_64".to_string(),
            total_ram_bytes: 16 * GIB,
            used_ram_bytes: 11 * GIB + 420 * MIB,
            metric_label: "PSS (Physical)".to_string(),
            rss_fallback_pids: 0,
        },
        hidden_browsers,
        system_webviews,
        actual_browsers,
        disk_bundles,
        self_metrics: SelfMetrics {
            binary_bytes: if self_binary_bytes > 0 {
                self_binary_bytes
            } else {
                3_400_000
            },
            ram_bytes: if self_ram_bytes > 0 {
                self_ram_bytes
            } else {
                8 * MIB
            },
            scan_duration_ms: 28,
        },
        is_demo: true,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_demo_group(
    id: &str,
    display_name: &str,
    engine: EngineKind,
    electron_ver: Option<&str>,
    confidence: Confidence,
    evidence_pairs: Vec<(&str, &str)>,
    procs: &[(u32, ProcessRole, u64, u64, u64, f32)],
    disk_bytes: Option<u64>,
) -> AppGroup {
    let processes: Vec<ProcessNode> = procs
        .iter()
        .map(|&(pid, role, pss_mb, uss_mb, rss_mb, cpu)| ProcessNode {
            pid,
            ppid: Some(1),
            name: format!("{id}-{}", role.label().to_ascii_lowercase()),
            exe_path: Some(format!("/opt/{id}/bin")),
            role,
            memory: MemoryStats {
                physical_bytes: pss_mb * MIB,
                unique_bytes: uss_mb * MIB,
                rss_bytes: rss_mb * MIB,
                swap_bytes: 0,
                metric: MemoryMetricKind::Pss,
            },
            cpu_percent: cpu,
        })
        .collect();

    let total_physical_bytes = processes.iter().map(|p| p.memory.physical_bytes).sum();
    let total_unique_bytes = processes.iter().map(|p| p.memory.unique_bytes).sum();
    let total_rss_bytes = processes.iter().map(|p| p.memory.rss_bytes).sum();
    let total_cpu_percent = processes.iter().map(|p| p.cpu_percent).sum();

    AppGroup {
        id: id.to_string(),
        display_name: display_name.to_string(),
        engine,
        version: electron_ver.map(build_electron_version),
        confidence,
        evidence: evidence_pairs
            .into_iter()
            .map(|(s, d)| Evidence {
                signal: s.to_string(),
                detail: d.to_string(),
            })
            .collect(),
        processes,
        total_physical_bytes,
        total_unique_bytes,
        total_rss_bytes,
        total_swap_bytes: 0,
        total_cpu_percent,
        alternative: if engine.is_hidden_browser() {
            lookup_alternative(display_name)
        } else {
            None
        },
        install_root: Some(format!("/opt/{id}")),
        disk_bytes,
    }
}
