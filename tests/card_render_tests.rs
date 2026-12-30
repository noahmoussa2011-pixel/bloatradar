use std::io::Cursor;

use bloatradar::demo::demo_report;
use bloatradar::model::{ScanReport, SelfMetrics, SystemInfo};
use bloatradar::render::card::{CARD_HEIGHT, CARD_WIDTH, render_card_png, render_card_svg};

#[test]
fn renders_valid_1600x900_png_from_demo_report() {
    let report = demo_report(3_400_000, 8 * 1024 * 1024);
    let bytes = render_card_png(&report).expect("should encode PNG");
    assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let decoder = png::Decoder::new(Cursor::new(&bytes));
    let reader = decoder.read_info().expect("valid PNG header");
    let info = reader.info();
    assert_eq!(info.width, CARD_WIDTH);
    assert_eq!(info.height, CARD_HEIGHT);
}

#[test]
fn renders_empty_report_without_panicking() {
    let empty = ScanReport {
        version: "0.1.0".to_string(),
        system: SystemInfo {
            os_label: "Linux".to_string(),
            arch: "x86_64".to_string(),
            total_ram_bytes: 16 * 1024 * 1024 * 1024,
            used_ram_bytes: 2 * 1024 * 1024 * 1024,
            metric_label: "PSS (Physical)".to_string(),
            rss_fallback_pids: 0,
        },
        hidden_browsers: vec![],
        system_webviews: vec![],
        actual_browsers: vec![],
        disk_bundles: vec![],
        self_metrics: SelfMetrics {
            binary_bytes: 3_000_000,
            ram_bytes: 6_000_000,
            scan_duration_ms: 5,
        },
        is_demo: false,
    };
    let png_bytes = render_card_png(&empty).expect("empty report PNG should render");
    assert!(!png_bytes.is_empty());
    let svg = render_card_svg(&empty);
    assert!(svg.contains("<svg"));
    assert!(svg.contains("</svg>"));
}

#[test]
fn anonymous_mode_redacts_app_names_in_svg_and_json() {
    let mut report = demo_report(3_400_000, 8 * 1024 * 1024);
    report.anonymize();

    let svg = render_card_svg(&report);
    let json = serde_json::to_string(&report).expect("serialize JSON");

    for forbidden in ["Discord", "Slack", "VS Code", "Spotify", "/opt/"] {
        assert!(!svg.contains(forbidden), "SVG leaked {forbidden}");
        assert!(!json.contains(forbidden), "JSON leaked {forbidden}");
    }
    assert!(svg.contains("Hidden App #1"));
}
