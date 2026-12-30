use std::io::IsTerminal;

use crate::format_bytes;
use crate::model::{AppGroup, EngineKind, ScanReport};

/// Render a crisp terminal audit report, respecting `NO_COLOR` and non-TTY output.
pub fn render_cli_report(
    report: &ScanReport,
    show_rss: bool,
    explain: bool,
    show_disk: bool,
) -> String {
    let use_color = should_use_color();
    render_cli_report_with_color(report, show_rss, explain, show_disk, use_color)
}

pub fn render_cli_report_with_color(
    report: &ScanReport,
    show_rss: bool,
    explain: bool,
    show_disk: bool,
    color: bool,
) -> String {
    let p = Palette::new(color);
    let mut out = String::with_capacity(4096);

    let demo_tag = if report.is_demo {
        format!(" {}", p.amber("[DEMO DATA]"))
    } else {
        String::new()
    };

    out.push_str(&format!(
        "{} {}  {}  {}  {}{}\n",
        p.bold_accent("BLOATRADAR"),
        p.dim(&format!("v{}", report.version)),
        p.dim("·"),
        report.system.os_label,
        p.dim(&format!(
            "{} · {} RAM · {}",
            report.system.arch,
            format_bytes(report.system.total_ram_bytes),
            report.system.metric_label
        )),
        demo_tag
    ));

    if report.system.rss_fallback_pids > 0 {
        out.push_str(&format!(
            "{} {} process(es) fell back to RSS due to OS permissions; shared memory may be over-counted.\n",
            p.amber("Note:"),
            report.system.rss_fallback_pids
        ));
    }

    let width = if show_rss { 96 } else { 84 };
    out.push_str(&p.rule(width));
    out.push('\n');

    // Summary block
    let hidden_bytes = report.hidden_total_physical();
    let hidden_unique = report.hidden_total_unique();
    let actual_bytes = report.actual_browser_total_physical();
    let swv_bytes = report.system_webview_total_physical();

    out.push_str(&format!(
        "  {:<18} {} across {} process(es) ({:.1}% of RAM, {} unique on quit)\n",
        p.dim("HIDDEN BROWSERS"),
        p.bold_value(&format!(
            "{} apps · {}",
            report.hidden_browsers.len(),
            format_bytes(hidden_bytes)
        )),
        report.hidden_process_count(),
        report.hidden_ram_percent(),
        format_bytes(hidden_unique),
    ));

    if !report.actual_browsers.is_empty() {
        let names = report
            .actual_browsers
            .iter()
            .map(|b| b.display_name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "  {:<18} {} ({})\n",
            p.dim("ACTUAL BROWSERS"),
            format_bytes(actual_bytes),
            names
        ));
    } else {
        out.push_str(&format!(
            "  {:<18} {}\n",
            p.dim("ACTUAL BROWSERS"),
            p.dim("none running")
        ));
    }

    if !report.system_webviews.is_empty() {
        out.push_str(&format!(
            "  {:<18} {} apps · {} {}\n",
            p.dim("SYSTEM WEBVIEWS"),
            report.system_webviews.len(),
            format_bytes(swv_bytes),
            p.green("(excluded — shares OS WebView)")
        ));
    }

    let verdict_color = if report.hidden_browsers.is_empty() {
        p.green(&report.verdict_line())
    } else {
        p.bold_ivory(&report.verdict_line())
    };
    out.push_str(&format!("  {:<18} {}\n", p.dim("VERDICT"), verdict_color));

    out.push_str(&p.rule(width));
    out.push('\n');

    if report.hidden_browsers.is_empty() {
        out.push_str("  No hidden embedded Chromium or WebView2 apps detected.\n");
    } else {
        if show_rss {
            out.push_str(&format!(
                "  {:<22} {:<12} {:>5} {:>10} {:>10} {:>10} {:>6}  {}\n",
                p.dim("APP"),
                p.dim("ENGINE"),
                p.dim("PROCS"),
                p.dim("REAL RAM"),
                p.dim("IF QUIT"),
                p.dim("RSS"),
                p.dim("CPU"),
                p.dim("VERSION"),
            ));
        } else {
            out.push_str(&format!(
                "  {:<22} {:<12} {:>5} {:>10} {:>10} {:>6}  {}\n",
                p.dim("APP"),
                p.dim("ENGINE"),
                p.dim("PROCS"),
                p.dim("REAL RAM"),
                p.dim("IF QUIT"),
                p.dim("CPU"),
                p.dim("VERSION"),
            ));
        }

        for g in &report.hidden_browsers {
            let name = truncate_chars(&g.display_name, 22);
            let engine_raw = g.engine.short_label();
            let engine_padded = format!("{engine_raw:<12}");
            let engine_cell = p.engine(&engine_padded, g.engine);
            let ver = format_version_cell(g, &p);

            if show_rss {
                out.push_str(&format!(
                    "  {:<22} {} {:>5} {:>10} {:>10} {:>10} {:>5.1}%  {}\n",
                    name,
                    engine_cell,
                    g.processes.len(),
                    format_bytes(g.total_physical_bytes),
                    format_bytes(g.total_unique_bytes),
                    format_bytes(g.total_rss_bytes),
                    g.total_cpu_percent,
                    ver,
                ));
            } else {
                out.push_str(&format!(
                    "  {:<22} {} {:>5} {:>10} {:>10} {:>5.1}%  {}\n",
                    name,
                    engine_cell,
                    g.processes.len(),
                    format_bytes(g.total_physical_bytes),
                    format_bytes(g.total_unique_bytes),
                    g.total_cpu_percent,
                    ver,
                ));
            }

            if explain {
                append_explain_block(&mut out, g, &p);
            }
        }
    }

    if !report.system_webviews.is_empty() && explain {
        out.push('\n');
        out.push_str(&format!(
            "  {}\n",
            p.green("Lightweight System WebViews (not counted as hidden bloat):")
        ));
        for g in &report.system_webviews {
            out.push_str(&format!(
                "    - {} ({}, {} procs, {})\n",
                g.display_name,
                g.engine.short_label(),
                g.processes.len(),
                format_bytes(g.total_physical_bytes)
            ));
        }
    }

    if show_disk {
        out.push('\n');
        out.push_str(&p.rule(width));
        out.push('\n');
        out.push_str(&format!(
            "  {}  {}\n",
            p.bold_ivory("INSTALLED BUNDLED BROWSER COPIES"),
            p.dim(&format!(
                "({} apps · {} on disk)",
                report.disk_bundles.len(),
                format_bytes(report.total_disk_bundle_bytes())
            ))
        ));
        if report.disk_bundles.is_empty() {
            out.push_str("  No bundled Electron/CEF/NW.js/QtWebEngine directories found.\n");
        } else {
            out.push_str(&format!(
                "  {:<24} {:<12} {:>10}  {}\n",
                p.dim("APP"),
                p.dim("ENGINE"),
                p.dim("DISK"),
                p.dim("VERSION"),
            ));
            for b in &report.disk_bundles {
                let ver = match &b.version {
                    Some(v) if v.is_eol => p.accent(&format!("{} (EOL)", v.raw)),
                    Some(v) => v.raw.clone(),
                    None => p.dim("-"),
                };
                out.push_str(&format!(
                    "  {:<24} {} {:>10}  {}\n",
                    truncate_chars(&b.display_name, 24),
                    p.engine(&format!("{:<12}", b.engine.short_label()), b.engine),
                    format_bytes(b.bundle_bytes),
                    ver,
                ));
            }
        }
    }

    out.push_str(&p.rule(width));
    out.push('\n');
    out.push_str(&format!(
        "  {}  {}  {}  {}\n",
        p.dim(&format!(
            "Scanned in {}ms",
            report.self_metrics.scan_duration_ms
        )),
        p.dim("·"),
        p.dim(&format!(
            "BloatRadar binary: {} · Own RAM: {}",
            format_bytes(report.self_metrics.binary_bytes),
            format_bytes(report.self_metrics.ram_bytes)
        )),
        p.green("· 0 WebViews"),
    ));

    out
}

fn format_version_cell(g: &AppGroup, p: &Palette) -> String {
    match &g.version {
        Some(v) if v.is_eol => p.accent(&format!("{} (EOL)", v.raw)),
        Some(v) => v.raw.clone(),
        None => p.dim("-"),
    }
}

fn append_explain_block(out: &mut String, g: &AppGroup, p: &Palette) {
    out.push_str(&format!(
        "    {} Confidence: {}\n",
        p.dim("└"),
        g.confidence.label()
    ));
    for ev in &g.evidence {
        out.push_str(&format!(
            "      {} {}: {}\n",
            p.dim("•"),
            ev.signal,
            p.dim(&ev.detail)
        ));
    }
    if let Some(alt) = &g.alternative {
        out.push_str(&format!(
            "      {} Alternative: {} ({})\n",
            p.green("→"),
            alt.suggestion,
            alt.note
        ));
    }
    let preview = g.processes.iter().take(6);
    for proc_node in preview {
        out.push_str(&format!(
            "      {} {:<9} {:<24} {:>9} real  {:>9} unique\n",
            p.dim("proc"),
            proc_node.role.label(),
            truncate_chars(&proc_node.name, 24),
            format_bytes(proc_node.memory.physical_bytes),
            format_bytes(proc_node.memory.unique_bytes),
        ));
    }
    if g.processes.len() > 6 {
        out.push_str(&format!(
            "      {} ... and {} more process(es)\n",
            p.dim("proc"),
            g.processes.len() - 6
        ));
    }
}

fn should_use_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stdout().is_terminal()
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 1 {
        return "…".to_string();
    }
    let mut out = s.chars().take(max_chars - 1).collect::<String>();
    out.push('…');
    out
}

struct Palette {
    enabled: bool,
}

impl Palette {
    fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    fn wrap(&self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn bold_accent(&self, text: &str) -> String {
        self.wrap("1;38;2;224;90;63", text)
    }

    fn accent(&self, text: &str) -> String {
        self.wrap("38;2;224;90;63", text)
    }

    fn bold_ivory(&self, text: &str) -> String {
        self.wrap("1;38;2;244;240;232", text)
    }

    fn bold_value(&self, text: &str) -> String {
        self.wrap("1;38;2;240;120;97", text)
    }

    fn amber(&self, text: &str) -> String {
        self.wrap("38;2;224;159;62", text)
    }

    fn green(&self, text: &str) -> String {
        self.wrap("38;2;79;157;105", text)
    }

    fn dim(&self, text: &str) -> String {
        self.wrap("38;2;156;148;136", text)
    }

    fn rule(&self, width: usize) -> String {
        let line = "─".repeat(width);
        self.wrap("38;2;60;56;50", &line)
    }

    fn engine(&self, text: &str, kind: EngineKind) -> String {
        let code = match kind {
            EngineKind::Electron => "38;2;224;90;63",
            EngineKind::Cef => "38;2;224;159;62",
            EngineKind::WebView2 => "38;2;74;143;231",
            EngineKind::NwJs => "38;2;201;123;59",
            EngineKind::QtWebEngine => "38;2;212;130;90",
            EngineKind::SystemWebView => "38;2;79;157;105",
            EngineKind::ActualBrowser => "38;2;140;133;123",
            EngineKind::Native => "38;2;107;101;93",
        };
        self.wrap(code, text)
    }
}
