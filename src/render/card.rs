use std::f32::consts::PI;
use std::io::{self, BufWriter};
use std::path::Path;

use ab_glyph::{Font, FontRef, PxScale, ScaleFont};
use tiny_skia::{
    FillRule, LineCap, Paint, PathBuilder, Pixmap, PremultipliedColorU8, Stroke, Transform,
};

use crate::format_gb_compact;
use crate::model::ScanReport;

pub const CARD_WIDTH: u32 = 1600;
pub const CARD_HEIGHT: u32 = 900;

const FONT_REGULAR: &[u8] = include_bytes!("../../assets/fonts/LiberationSans-Regular.ttf");
const FONT_BOLD: &[u8] = include_bytes!("../../assets/fonts/LiberationSans-Bold.ttf");
const FONT_MONO: &[u8] = include_bytes!("../../assets/fonts/LiberationMono-Bold.ttf");

// Warm charcoal hardware-telemetry palette
const BG_HEX: &str = "#121110";
const SURFACE_HEX: &str = "#1B1917";
const SURFACE_ALT_HEX: &str = "#171513";
const TRACK_HEX: &str = "#25221E";
const BORDER_HEX: &str = "#2F2C28";
const HAIRLINE_HEX: &str = "#262320";
const IVORY_HEX: &str = "#F4F0E8";
const STONE_HEX: &str = "#9C9488";
const MUTED_HEX: &str = "#756E64";
const ACCENT_HEX: &str = "#E05A3F";
const AMBER_HEX: &str = "#E09F3E";
const SAGE_HEX: &str = "#4F9D69";

/// Write a 1600x900 PNG Shame Card, or a vector SVG if `output_path` ends with `.svg`.
pub fn write_card(report: &ScanReport, output_path: &Path) -> io::Result<()> {
    let is_svg = output_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("svg"));

    if is_svg {
        let svg = render_card_svg(report);
        std::fs::write(output_path, svg)
    } else {
        let png_bytes = render_card_png(report)?;
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(output_path, png_bytes)
    }
}

/// Render a 1600x900 RGBA PNG Shame Card in pure Rust (`tiny-skia` + `ab_glyph` + `png`).
pub fn render_card_png(report: &ScanReport) -> io::Result<Vec<u8>> {
    let font_reg = FontRef::try_from_slice(FONT_REGULAR)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let font_bold = FontRef::try_from_slice(FONT_BOLD)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let font_mono = FontRef::try_from_slice(FONT_MONO)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let mut pixmap = Pixmap::new(CARD_WIDTH, CARD_HEIGHT)
        .ok_or_else(|| io::Error::other("failed to allocate 1600x900 pixmap"))?;

    // Base fill
    pixmap.fill(rgba(BG_HEX, 1.0));

    // Subtle dot-matrix telemetry background texture
    draw_bg_dots(&mut pixmap);

    // Outer recessed chassis hairline frame
    stroke_rounded_rect(
        &mut pixmap,
        22.0,
        22.0,
        1556.0,
        856.0,
        18.0,
        BORDER_HEX,
        1.5,
        0.9,
    );

    // Header: Radar emblem + wordmark + OS pill
    draw_radar_emblem(&mut pixmap, 78.0, 80.0, 24.0);
    draw_text(
        &mut pixmap,
        &font_mono,
        118.0,
        78.0,
        29.0,
        "BLOATRADAR",
        IVORY_HEX,
        1.0,
        1.2,
    );
    draw_text(
        &mut pixmap,
        &font_bold,
        119.0,
        98.0,
        11.5,
        "HIDDEN EMBEDDED BROWSER AUDIT",
        MUTED_HEX,
        1.0,
        1.6,
    );

    // Right header metadata pill
    let sys_pill = format!(
        "{}  ·  {} RAM  ·  {}",
        clean_os_label(&report.system.os_label),
        format_gb_compact(report.system.total_ram_bytes),
        short_metric_label(&report.system.metric_label)
    );
    let sys_pill_w = measure_text(&font_reg, 13.5, &sys_pill, 0.2) + 32.0;
    let sys_pill_x = 1546.0 - sys_pill_w;
    fill_rounded_rect(
        &mut pixmap,
        sys_pill_x,
        62.0,
        sys_pill_w,
        34.0,
        17.0,
        SURFACE_HEX,
        1.0,
    );
    stroke_rounded_rect(
        &mut pixmap,
        sys_pill_x,
        62.0,
        sys_pill_w,
        34.0,
        17.0,
        BORDER_HEX,
        1.0,
        1.0,
    );
    draw_text(
        &mut pixmap,
        &font_reg,
        sys_pill_x + 16.0,
        83.5,
        13.5,
        &sys_pill,
        "#CFC7BC",
        1.0,
        0.2,
    );

    if report.is_demo {
        let tag = "DEMO DATA";
        let tw = measure_text(&font_mono, 11.5, tag, 0.8) + 24.0;
        let tx = sys_pill_x - tw - 12.0;
        fill_rounded_rect(&mut pixmap, tx, 64.0, tw, 30.0, 15.0, "#2E2214", 1.0);
        stroke_rounded_rect(&mut pixmap, tx, 64.0, tw, 30.0, 15.0, "#7C5620", 1.0, 1.0);
        draw_text(
            &mut pixmap,
            &font_mono,
            tx + 12.0,
            83.0,
            11.5,
            tag,
            AMBER_HEX,
            1.0,
            0.8,
        );
    }

    // Top divider
    fill_rect(&mut pixmap, 52.0, 126.0, 1496.0, 1.0, HAIRLINE_HEX, 1.0);

    // Hero KPI Strip (3 cards)
    let hidden_count = report.hidden_browsers.len();
    let hidden_bytes = report.hidden_total_physical();
    let hidden_unique = report.hidden_total_unique();
    let hidden_procs = report.hidden_process_count();
    let hidden_pct = report.hidden_ram_percent();
    let actual_bytes = report.actual_browser_total_physical();

    let (kpi3_val, kpi3_unit, kpi3_sub) = if actual_bytes > 0 {
        let ratio = hidden_bytes as f64 / actual_bytes as f64;
        let browser_name = report
            .top_actual_browser_name()
            .unwrap_or("standalone browser");
        if ratio >= 1.0 {
            (
                format!("{ratio:.1}x"),
                "MORE RAM",
                format!("vs. {browser_name} ({})", format_gb_compact(actual_bytes)),
            )
        } else {
            (
                format!("{:.0}%", ratio * 100.0),
                "OF BROWSER",
                format!("vs. {browser_name} ({})", format_gb_compact(actual_bytes)),
            )
        }
    } else {
        (
            format!("{hidden_pct:.1}%"),
            "OF RAM",
            "No standalone browser open".to_string(),
        )
    };

    let kpi_defs = [
        (
            52.0,
            486.0,
            ACCENT_HEX,
            "HIDDEN BROWSERS",
            hidden_count.to_string(),
            if hidden_count == 1 { "APP" } else { "APPS" },
            format!("{hidden_procs} processes  ·  {hidden_pct:.1}% of system RAM"),
            IVORY_HEX,
        ),
        (
            558.0,
            485.0,
            ACCENT_HEX,
            "RAM STOLEN",
            format_gb_compact(hidden_bytes),
            "",
            format!(
                "{} unique freed if all quit",
                format_gb_compact(hidden_unique)
            ),
            "#EE6D52",
        ),
        (
            1063.0,
            485.0,
            AMBER_HEX,
            "VS. YOUR BROWSER",
            kpi3_val,
            kpi3_unit,
            kpi3_sub,
            IVORY_HEX,
        ),
    ];

    for (x, w, accent, label, value, unit, sub, val_color) in kpi_defs {
        fill_rounded_rect(&mut pixmap, x, 148.0, w, 144.0, 14.0, SURFACE_HEX, 1.0);
        stroke_rounded_rect(&mut pixmap, x, 148.0, w, 144.0, 14.0, BORDER_HEX, 1.0, 1.0);
        // Short top accent bar inside card
        fill_rounded_rect(&mut pixmap, x + 28.0, 148.0, 44.0, 3.5, 1.75, accent, 1.0);
        draw_text(
            &mut pixmap,
            &font_bold,
            x + 28.0,
            179.0,
            12.5,
            label,
            STONE_HEX,
            1.0,
            1.4,
        );
        draw_text(
            &mut pixmap,
            &font_mono,
            x + 28.0,
            239.0,
            56.0,
            &value,
            val_color,
            1.0,
            -1.0,
        );
        if !unit.is_empty() {
            let vw = measure_text(&font_mono, 56.0, &value, -1.0);
            draw_text(
                &mut pixmap,
                &font_bold,
                x + 28.0 + vw + 14.0,
                235.0,
                14.0,
                unit,
                accent,
                1.0,
                1.2,
            );
        }
        draw_text(
            &mut pixmap,
            &font_reg,
            x + 28.0,
            271.0,
            14.5,
            &sub,
            STONE_HEX,
            1.0,
            0.1,
        );
    }

    // Verdict strip
    let verdict_color = if hidden_count == 0 {
        SAGE_HEX
    } else {
        ACCENT_HEX
    };
    fill_rounded_rect(
        &mut pixmap,
        52.0,
        310.0,
        1496.0,
        46.0,
        10.0,
        SURFACE_ALT_HEX,
        1.0,
    );
    stroke_rounded_rect(
        &mut pixmap,
        52.0,
        310.0,
        1496.0,
        46.0,
        10.0,
        HAIRLINE_HEX,
        1.0,
        1.0,
    );
    fill_rounded_rect(&mut pixmap, 52.0, 319.0, 4.0, 28.0, 2.0, verdict_color, 1.0);
    let verdict = truncate_to_width(&font_bold, 17.0, &report.verdict_line(), 1430.0);
    draw_text(
        &mut pixmap,
        &font_bold,
        74.0,
        339.0,
        17.0,
        &verdict,
        "#ECE7DE",
        1.0,
        0.1,
    );

    // Ranked offenders panel
    fill_rounded_rect(
        &mut pixmap,
        52.0,
        374.0,
        1496.0,
        434.0,
        14.0,
        SURFACE_HEX,
        1.0,
    );
    stroke_rounded_rect(
        &mut pixmap,
        52.0,
        374.0,
        1496.0,
        434.0,
        14.0,
        BORDER_HEX,
        1.0,
        1.0,
    );

    draw_text(
        &mut pixmap,
        &font_bold,
        78.0,
        405.0,
        12.5,
        "TOP HIDDEN BROWSERS",
        STONE_HEX,
        1.0,
        1.5,
    );

    // Legend on right side of panel header
    fill_rounded_rect(&mut pixmap, 1152.0, 394.0, 12.0, 12.0, 3.0, ACCENT_HEX, 1.0);
    draw_text(
        &mut pixmap,
        &font_reg,
        1171.0,
        405.0,
        12.5,
        "Unique (freed on quit)",
        STONE_HEX,
        1.0,
        0.1,
    );
    fill_rounded_rect(
        &mut pixmap,
        1344.0,
        394.0,
        12.0,
        12.0,
        3.0,
        ACCENT_HEX,
        0.42,
    );
    let second_legend = if report.system.metric_label.contains("PSS") {
        "Shared PSS share"
    } else {
        "Physical footprint"
    };
    draw_text(
        &mut pixmap,
        &font_reg,
        1363.0,
        405.0,
        12.5,
        second_legend,
        STONE_HEX,
        1.0,
        0.1,
    );

    fill_rect(&mut pixmap, 78.0, 421.0, 1444.0, 1.0, HAIRLINE_HEX, 1.0);

    if report.hidden_browsers.is_empty() {
        let msg = "No hidden embedded Chromium or WebView2 apps detected on this machine.";
        let mw = measure_text(&font_reg, 20.0, msg, 0.1);
        draw_text(
            &mut pixmap,
            &font_reg,
            800.0 - mw / 2.0,
            596.0,
            20.0,
            msg,
            SAGE_HEX,
            1.0,
            0.1,
        );
    } else {
        let max_bytes = report
            .hidden_browsers
            .first()
            .map(|g| g.total_physical_bytes.max(1))
            .unwrap_or(1);

        let bar_x = 586.0;
        let bar_w_max = 678.0;
        let bar_h = 26.0;

        for (i, g) in report.hidden_browsers.iter().take(6).enumerate() {
            let row_y = 439.0 + (i as f32) * 53.0;
            let text_y = row_y + 19.0;
            let badge_hex = g.engine.badge_hex();

            // Rank number
            let rank = format!("{:02}", i + 1);
            draw_text(
                &mut pixmap,
                &font_mono,
                78.0,
                text_y - 1.0,
                13.0,
                &rank,
                MUTED_HEX,
                1.0,
                0.4,
            );

            // App name
            let name = truncate_to_width(&font_bold, 18.0, &g.display_name, 224.0);
            draw_text(
                &mut pixmap,
                &font_bold,
                112.0,
                text_y,
                18.0,
                &name,
                IVORY_HEX,
                1.0,
                0.1,
            );

            // Engine badge pill
            let elabel = g.engine.short_label();
            let ew = measure_text(&font_bold, 11.5, elabel, 0.4) + 20.0;
            let ex = 352.0;
            fill_rounded_rect(
                &mut pixmap,
                ex,
                row_y + 2.0,
                ew,
                22.0,
                11.0,
                badge_hex,
                0.16,
            );
            stroke_rounded_rect(
                &mut pixmap,
                ex,
                row_y + 2.0,
                ew,
                22.0,
                11.0,
                badge_hex,
                1.0,
                0.50,
            );
            draw_text(
                &mut pixmap,
                &font_bold,
                ex + 10.0,
                row_y + 17.0,
                11.5,
                elabel,
                badge_hex,
                1.0,
                0.4,
            );

            // EOL pill
            if let Some(v) = &g.version
                && v.is_eol
            {
                let eol_label = match v.major {
                    Some(m) => format!("EOL v{m}"),
                    None => "EOL".to_string(),
                };
                let pw = measure_text(&font_mono, 10.5, &eol_label, 0.3) + 16.0;
                let px = ex + ew + 8.0;
                if px + pw < bar_x - 12.0 {
                    fill_rounded_rect(&mut pixmap, px, row_y + 2.0, pw, 22.0, 11.0, "#381B17", 1.0);
                    stroke_rounded_rect(
                        &mut pixmap,
                        px,
                        row_y + 2.0,
                        pw,
                        22.0,
                        11.0,
                        "#8F3A2C",
                        1.0,
                        1.0,
                    );
                    draw_text(
                        &mut pixmap,
                        &font_mono,
                        px + 8.0,
                        row_y + 16.5,
                        10.5,
                        &eol_label,
                        "#F37E67",
                        1.0,
                        0.3,
                    );
                }
            }

            // Background bar track
            fill_rounded_rect(
                &mut pixmap,
                bar_x,
                row_y,
                bar_w_max,
                bar_h,
                6.0,
                TRACK_HEX,
                1.0,
            );

            // Physical RAM bar (translucent full length) + Unique RAM overlay (solid)
            let pss_ratio = (g.total_physical_bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
            let pss_w = (bar_w_max * pss_ratio).max(6.0);
            fill_rounded_rect(
                &mut pixmap,
                bar_x,
                row_y,
                pss_w,
                bar_h,
                6.0,
                badge_hex,
                0.42,
            );

            let uss_bytes = g.total_unique_bytes.min(g.total_physical_bytes);
            if uss_bytes > 0 {
                let uss_ratio = (uss_bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
                let uss_w = (bar_w_max * uss_ratio).max(6.0).min(pss_w);
                fill_rounded_rect(&mut pixmap, bar_x, row_y, uss_w, bar_h, 6.0, badge_hex, 1.0);
                if uss_w + 4.0 < pss_w {
                    fill_rect(
                        &mut pixmap,
                        bar_x + uss_w - 1.0,
                        row_y + 3.0,
                        2.0,
                        bar_h - 6.0,
                        IVORY_HEX,
                        0.8,
                    );
                }
            }

            // Numeric RAM (right-aligned)
            let ram_str = format_gb_compact(g.total_physical_bytes);
            let rw = measure_text(&font_mono, 17.5, &ram_str, 0.0);
            draw_text(
                &mut pixmap,
                &font_mono,
                1404.0 - rw,
                text_y,
                17.5,
                &ram_str,
                IVORY_HEX,
                1.0,
                0.0,
            );

            // Process count (right-aligned)
            let proc_str = if g.processes.len() == 1 {
                "1 proc".to_string()
            } else {
                format!("{} procs", g.processes.len())
            };
            let pw = measure_text(&font_reg, 13.5, &proc_str, 0.0);
            draw_text(
                &mut pixmap,
                &font_reg,
                1522.0 - pw,
                text_y - 1.0,
                13.5,
                &proc_str,
                STONE_HEX,
                1.0,
                0.0,
            );
        }
    }

    // Bottom overflow / baseline bar inside offenders panel
    fill_rect(&mut pixmap, 78.0, 761.0, 1444.0, 1.0, HAIRLINE_HEX, 1.0);
    let left_note = build_overflow_note(report);
    let left_note_trunc = truncate_to_width(&font_reg, 13.0, &left_note, 960.0);
    draw_text(
        &mut pixmap,
        &font_reg,
        78.0,
        788.0,
        13.0,
        &left_note_trunc,
        STONE_HEX,
        1.0,
        0.1,
    );

    if let Some(browser) = report.actual_browsers.first() {
        let base_str = format!(
            "Baseline browser: {}  ·  {}",
            browser.display_name,
            format_gb_compact(report.actual_browser_total_physical())
        );
        let bw = measure_text(&font_reg, 13.0, &base_str, 0.1);
        draw_text(
            &mut pixmap,
            &font_reg,
            1522.0 - bw,
            788.0,
            13.0,
            &base_str,
            STONE_HEX,
            1.0,
            0.1,
        );
    }

    // Footer bar (no username, hostname, PIDs, or paths ever)
    draw_text(
        &mut pixmap,
        &font_mono,
        54.0,
        844.0,
        13.0,
        "github.com/noahmoussa2011-pixel/bloatradar",
        MUTED_HEX,
        1.0,
        0.2,
    );

    let self_left = format!(
        "Scanned in {}ms  ·  Binary {}  ·  Own RAM {}  ·  ",
        report.self_metrics.scan_duration_ms,
        format_gb_compact_precise(report.self_metrics.binary_bytes),
        format_gb_compact_precise(report.self_metrics.ram_bytes),
    );
    let self_right = "Pure Rust, 0 WebViews";
    let lw = measure_text(&font_reg, 13.0, &self_left, 0.1);
    let rw = measure_text(&font_bold, 13.0, self_right, 0.2);
    let rx = 1546.0 - rw;
    draw_text(
        &mut pixmap,
        &font_reg,
        rx - lw,
        844.0,
        13.0,
        &self_left,
        STONE_HEX,
        1.0,
        0.1,
    );
    draw_text(
        &mut pixmap,
        &font_bold,
        rx,
        844.0,
        13.0,
        self_right,
        SAGE_HEX,
        1.0,
        0.2,
    );

    encode_png(&pixmap)
}

fn format_gb_compact_precise(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= 100.0 * MIB {
        format!("{:.0} MB", b / MIB)
    } else if b >= MIB {
        format!("{:.1} MB", b / MIB)
    } else {
        format!("{:.0} KB", b / KIB)
    }
}

fn build_overflow_note(report: &ScanReport) -> String {
    let mut parts = Vec::new();
    if report.hidden_browsers.len() > 6 {
        let rest = &report.hidden_browsers[6..];
        let rest_bytes: u64 = rest.iter().map(|g| g.total_physical_bytes).sum();
        let noun = if rest.len() == 1 { "app" } else { "apps" };
        parts.push(format!(
            "+ {} more hidden {noun} ({})",
            rest.len(),
            format_gb_compact(rest_bytes)
        ));
    }
    if !report.system_webviews.is_empty() {
        let swv_bytes = report.system_webview_total_physical();
        let first_name = &report.system_webviews[0].display_name;
        if report.system_webviews.len() == 1 {
            parts.push(format!(
                "Excluded OS WebView: {} ({})",
                first_name,
                format_gb_compact(swv_bytes)
            ));
        } else {
            parts.push(format!(
                "Excluded {} OS WebViews ({})",
                report.system_webviews.len(),
                format_gb_compact(swv_bytes)
            ));
        }
    }
    if parts.is_empty() {
        "Only verified embedded Chromium/WebView2 processes counted — no app flagged by name alone."
            .to_string()
    } else {
        parts.join("  ·  ")
    }
}

fn clean_os_label(raw: &str) -> String {
    raw.replace(" (Demo Workstation)", "")
}

fn short_metric_label(raw: &str) -> &str {
    if raw.contains("PSS") {
        "PSS"
    } else if raw.contains("phys") {
        "phys_footprint"
    } else if raw.contains("Private") {
        "Working Set"
    } else {
        raw
    }
}

fn encode_png(pixmap: &Pixmap) -> io::Result<Vec<u8>> {
    // Un-premultiply RGBA pixels for standard PNG output
    let src = pixmap.data();
    let mut out_rgba = vec![0u8; src.len()];
    for (dst, px) in out_rgba
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(src.as_chunks::<4>().0)
    {
        let a = px[3];
        if a == 0 {
            dst.copy_from_slice(&[0, 0, 0, 0]);
        } else if a == 255 {
            dst.copy_from_slice(px);
        } else {
            let af = a as f32 / 255.0;
            dst[0] = (px[0] as f32 / af).round().clamp(0.0, 255.0) as u8;
            dst[1] = (px[1] as f32 / af).round().clamp(0.0, 255.0) as u8;
            dst[2] = (px[2] as f32 / af).round().clamp(0.0, 255.0) as u8;
            dst[3] = a;
        }
    }

    let mut buf = Vec::new();
    {
        let writer = BufWriter::new(&mut buf);
        let mut encoder = png::Encoder::new(writer, CARD_WIDTH, CARD_HEIGHT);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut png_writer = encoder
            .write_header()
            .map_err(|e| io::Error::other(e.to_string()))?;
        png_writer
            .write_image_data(&out_rgba)
            .map_err(|e| io::Error::other(e.to_string()))?;
    }
    Ok(buf)
}

/// Render a clean vector SVG matching the 1600x900 Shame Card layout.
pub fn render_card_svg(report: &ScanReport) -> String {
    let mut s = String::with_capacity(8192);
    let hidden_count = report.hidden_browsers.len();
    let hidden_bytes = report.hidden_total_physical();
    let hidden_unique = report.hidden_total_unique();
    let actual_bytes = report.actual_browser_total_physical();

    s.push_str(&format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{CARD_WIDTH}" height="{CARD_HEIGHT}" viewBox="0 0 {CARD_WIDTH} {CARD_HEIGHT}">"##
    ));
    s.push_str(&format!(
        r##"<rect width="{CARD_WIDTH}" height="{CARD_HEIGHT}" fill="{BG_HEX}"/>"##
    ));
    s.push_str(&format!(
        r##"<rect x="22" y="22" width="1556" height="856" rx="18" fill="none" stroke="{BORDER_HEX}" stroke-width="1.5"/>"##
    ));

    // Emblem + Wordmark
    s.push_str(&format!(
        r##"<circle cx="78" cy="80" r="24" fill="{SURFACE_HEX}" stroke="#3C3630" stroke-width="1.5"/><circle cx="78" cy="80" r="14" fill="none" stroke="#2D2925" stroke-width="1"/><line x1="78" y1="80" x2="96" y2="66" stroke="{ACCENT_HEX}" stroke-width="2" stroke-linecap="round"/><circle cx="88" cy="72" r="3" fill="{ACCENT_HEX}"/><circle cx="69" cy="88" r="2.2" fill="{AMBER_HEX}"/>"##
    ));
    s.push_str(&format!(
        r##"<text x="118" y="78" fill="{IVORY_HEX}" font-family="ui-monospace,monospace" font-size="29" font-weight="700" letter-spacing="1.2">BLOATRADAR</text>"##
    ));
    s.push_str(&format!(
        r##"<text x="119" y="98" fill="{MUTED_HEX}" font-family="system-ui,sans-serif" font-size="11.5" font-weight="700" letter-spacing="1.6">HIDDEN EMBEDDED BROWSER AUDIT</text>"##
    ));

    let sys_pill = format!(
        "{} · {} RAM · {}",
        clean_os_label(&report.system.os_label),
        format_gb_compact(report.system.total_ram_bytes),
        short_metric_label(&report.system.metric_label)
    );
    s.push_str(&format!(
        r##"<text x="1532" y="84" text-anchor="end" fill="#CFC7BC" font-family="system-ui,sans-serif" font-size="13.5">{}</text>"##,
        escape_xml(&sys_pill)
    ));
    s.push_str(&format!(
        r##"<line x1="52" y1="126" x2="1548" y2="126" stroke="{HAIRLINE_HEX}" stroke-width="1"/>"##
    ));

    // KPIs
    let kpi3 = if actual_bytes > 0 {
        format!("{:.1}x", hidden_bytes as f64 / actual_bytes as f64)
    } else {
        format!("{:.1}%", report.hidden_ram_percent())
    };
    let kpis = [
        (
            52.0,
            486.0,
            ACCENT_HEX,
            "HIDDEN BROWSERS",
            hidden_count.to_string(),
            format!(
                "{} processes · {:.1}% of RAM",
                report.hidden_process_count(),
                report.hidden_ram_percent()
            ),
        ),
        (
            558.0,
            485.0,
            ACCENT_HEX,
            "RAM STOLEN",
            format_gb_compact(hidden_bytes),
            format!("{} unique freed if quit", format_gb_compact(hidden_unique)),
        ),
        (
            1063.0,
            485.0,
            AMBER_HEX,
            "VS. YOUR BROWSER",
            kpi3,
            format!(
                "vs. {} ({})",
                report.top_actual_browser_name().unwrap_or("none"),
                format_gb_compact(actual_bytes)
            ),
        ),
    ];
    for (x, w, accent, label, val, sub) in kpis {
        s.push_str(&format!(
            r##"<rect x="{x}" y="148" width="{w}" height="144" rx="14" fill="{SURFACE_HEX}" stroke="{BORDER_HEX}"/>"##
        ));
        s.push_str(&format!(
            r##"<rect x="{}" y="148" width="44" height="3.5" rx="1.75" fill="{accent}"/>"##,
            x + 28.0
        ));
        s.push_str(&format!(
            r##"<text x="{}" y="179" fill="{STONE_HEX}" font-family="system-ui,sans-serif" font-size="12.5" font-weight="700">{}</text>"##,
            x + 28.0,
            escape_xml(label)
        ));
        s.push_str(&format!(
            r##"<text x="{}" y="239" fill="{IVORY_HEX}" font-family="ui-monospace,monospace" font-size="54" font-weight="700">{}</text>"##,
            x + 28.0,
            escape_xml(&val)
        ));
        s.push_str(&format!(
            r##"<text x="{}" y="271" fill="{STONE_HEX}" font-family="system-ui,sans-serif" font-size="14.5">{}</text>"##,
            x + 28.0,
            escape_xml(&sub)
        ));
    }

    // Verdict
    s.push_str(&format!(
        r##"<rect x="52" y="310" width="1496" height="46" rx="10" fill="{SURFACE_ALT_HEX}" stroke="{HAIRLINE_HEX}"/><rect x="52" y="319" width="4" height="28" rx="2" fill="{ACCENT_HEX}"/><text x="74" y="339" fill="#ECE7DE" font-family="system-ui,sans-serif" font-size="17" font-weight="700">{}</text>"##,
        escape_xml(&report.verdict_line())
    ));

    // Offenders panel
    s.push_str(&format!(
        r##"<rect x="52" y="374" width="1496" height="434" rx="14" fill="{SURFACE_HEX}" stroke="{BORDER_HEX}"/><text x="78" y="405" fill="{STONE_HEX}" font-family="system-ui,sans-serif" font-size="12.5" font-weight="700">TOP HIDDEN BROWSERS</text><line x1="78" y1="421" x2="1522" y2="421" stroke="{HAIRLINE_HEX}"/>"##
    ));

    let max_bytes = report
        .hidden_browsers
        .first()
        .map(|g| g.total_physical_bytes.max(1))
        .unwrap_or(1);

    for (i, g) in report.hidden_browsers.iter().take(6).enumerate() {
        let row_y = 439.0 + (i as f32) * 53.0;
        let text_y = row_y + 19.0;
        let pss_w = (678.0 * (g.total_physical_bytes as f32 / max_bytes as f32)).clamp(6.0, 678.0);
        let uss_w = (678.0
            * (g.total_unique_bytes.min(g.total_physical_bytes) as f32 / max_bytes as f32))
            .clamp(6.0, pss_w);
        let badge = g.engine.badge_hex();
        s.push_str(&format!(
            r##"<text x="78" y="{text_y}" fill="{MUTED_HEX}" font-family="ui-monospace,monospace" font-size="13">{:02}</text>"##,
            i + 1
        ));
        s.push_str(&format!(
            r##"<text x="112" y="{text_y}" fill="{IVORY_HEX}" font-family="system-ui,sans-serif" font-size="18" font-weight="700">{}</text>"##,
            escape_xml(&g.display_name)
        ));
        s.push_str(&format!(
            r##"<text x="356" y="{text_y}" fill="{badge}" font-family="system-ui,sans-serif" font-size="12" font-weight="700">{}</text>"##,
            escape_xml(g.engine.short_label())
        ));
        s.push_str(&format!(
            r##"<rect x="586" y="{row_y}" width="678" height="26" rx="6" fill="{TRACK_HEX}"/><rect x="586" y="{row_y}" width="{pss_w:.1}" height="26" rx="6" fill="{badge}" fill-opacity="0.42"/><rect x="586" y="{row_y}" width="{uss_w:.1}" height="26" rx="6" fill="{badge}"/>"##
        ));
        s.push_str(&format!(
            r##"<text x="1404" y="{text_y}" text-anchor="end" fill="{IVORY_HEX}" font-family="ui-monospace,monospace" font-size="17.5" font-weight="700">{}</text>"##,
            escape_xml(&format_gb_compact(g.total_physical_bytes))
        ));
        s.push_str(&format!(
            r##"<text x="1522" y="{text_y}" text-anchor="end" fill="{STONE_HEX}" font-family="system-ui,sans-serif" font-size="13.5">{} procs</text>"##,
            g.processes.len()
        ));
    }

    let overflow = build_overflow_note(report);
    s.push_str(&format!(
        r##"<line x1="78" y1="761" x2="1522" y2="761" stroke="{HAIRLINE_HEX}"/><text x="78" y="788" fill="{STONE_HEX}" font-family="system-ui,sans-serif" font-size="13">{}</text>"##,
        escape_xml(&overflow)
    ));

    // Footer
    let foot_right = format!(
        "Scanned in {}ms · Binary {} · Own RAM {} · Pure Rust, 0 WebViews",
        report.self_metrics.scan_duration_ms,
        format_gb_compact_precise(report.self_metrics.binary_bytes),
        format_gb_compact_precise(report.self_metrics.ram_bytes),
    );
    s.push_str(&format!(
        r##"<text x="54" y="844" fill="{MUTED_HEX}" font-family="ui-monospace,monospace" font-size="13">github.com/noahmoussa2011-pixel/bloatradar</text><text x="1546" y="844" text-anchor="end" fill="{STONE_HEX}" font-family="system-ui,sans-serif" font-size="13">{}</text></svg>"##,
        escape_xml(&foot_right)
    ));

    s
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn draw_bg_dots(pixmap: &mut Pixmap) {
    let mut paint = Paint::default();
    paint.set_color(rgba("#24201C", 0.72));
    paint.anti_alias = true;
    let mut y = 36.0;
    while y < CARD_HEIGHT as f32 - 30.0 {
        let mut x = 36.0;
        while x < CARD_WIDTH as f32 - 30.0 {
            if let Some(path) = circle_path(x, y, 1.0) {
                pixmap.fill_path(
                    &path,
                    &paint,
                    FillRule::Winding,
                    Transform::identity(),
                    None,
                );
            }
            x += 36.0;
        }
        y += 36.0;
    }
}

fn draw_radar_emblem(pixmap: &mut Pixmap, cx: f32, cy: f32, r: f32) {
    // Background disc
    if let Some(path) = circle_path(cx, cy, r) {
        let mut p = Paint::default();
        p.set_color(rgba(SURFACE_HEX, 1.0));
        p.anti_alias = true;
        pixmap.fill_path(&path, &p, FillRule::Winding, Transform::identity(), None);

        let mut sp = Paint::default();
        sp.set_color(rgba("#3E3832", 1.0));
        sp.anti_alias = true;
        let stroke = Stroke {
            width: 1.6,
            ..Default::default()
        };
        pixmap.stroke_path(&path, &sp, &stroke, Transform::identity(), None);
    }

    // Inner rings
    for factor in [0.64_f32, 0.34] {
        if let Some(path) = circle_path(cx, cy, r * factor) {
            let mut sp = Paint::default();
            sp.set_color(rgba("#2D2924", 1.0));
            sp.anti_alias = true;
            let stroke = Stroke {
                width: 1.0,
                ..Default::default()
            };
            pixmap.stroke_path(&path, &sp, &stroke, Transform::identity(), None);
        }
    }

    // Subtle sweep wedge
    let mut pb = PathBuilder::new();
    pb.move_to(cx, cy);
    for step in 0..=16 {
        let angle = -0.95 + (step as f32 / 16.0) * 0.65;
        pb.line_to(cx + angle.cos() * (r - 1.5), cy + angle.sin() * (r - 1.5));
    }
    pb.close();
    if let Some(wedge) = pb.finish() {
        let mut wp = Paint::default();
        wp.set_color(rgba(ACCENT_HEX, 0.24));
        wp.anti_alias = true;
        pixmap.fill_path(&wedge, &wp, FillRule::Winding, Transform::identity(), None);
    }

    // Crosshairs
    draw_line(pixmap, cx - r + 3.0, cy, cx + r - 3.0, cy, "#2B2723", 1.0);
    draw_line(pixmap, cx, cy - r + 3.0, cx, cy + r - 3.0, "#2B2723", 1.0);

    // Sweep hand
    let ang = -0.35_f32;
    draw_line(
        pixmap,
        cx,
        cy,
        cx + ang.cos() * (r - 2.0),
        cy + ang.sin() * (r - 2.0),
        ACCENT_HEX,
        2.0,
    );

    // Blip dots
    fill_circle(pixmap, cx + 10.5, cy - 7.5, 3.0, ACCENT_HEX, 1.0);
    fill_circle(pixmap, cx - 8.5, cy + 7.5, 2.2, AMBER_HEX, 0.95);
    fill_circle(pixmap, cx, cy, 2.0, IVORY_HEX, 1.0);
}

fn fill_circle(pixmap: &mut Pixmap, cx: f32, cy: f32, r: f32, hex: &str, alpha: f32) {
    if let Some(path) = circle_path(cx, cy, r) {
        let mut p = Paint::default();
        p.set_color(rgba(hex, alpha));
        p.anti_alias = true;
        pixmap.fill_path(&path, &p, FillRule::Winding, Transform::identity(), None);
    }
}

fn circle_path(cx: f32, cy: f32, r: f32) -> Option<tiny_skia::Path> {
    let mut pb = PathBuilder::new();
    let segs = 32;
    for i in 0..segs {
        let theta = (i as f32 / segs as f32) * 2.0 * PI;
        let x = cx + r * theta.cos();
        let y = cy + r * theta.sin();
        if i == 0 {
            pb.move_to(x, y);
        } else {
            pb.line_to(x, y);
        }
    }
    pb.close();
    pb.finish()
}

fn draw_line(pixmap: &mut Pixmap, x1: f32, y1: f32, x2: f32, y2: f32, hex: &str, width: f32) {
    let mut pb = PathBuilder::new();
    pb.move_to(x1, y1);
    pb.line_to(x2, y2);
    if let Some(path) = pb.finish() {
        let mut p = Paint::default();
        p.set_color(rgba(hex, 1.0));
        p.anti_alias = true;
        let stroke = Stroke {
            width,
            line_cap: LineCap::Round,
            ..Default::default()
        };
        pixmap.stroke_path(&path, &p, &stroke, Transform::identity(), None);
    }
}

fn fill_rect(pixmap: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, hex: &str, alpha: f32) {
    if let Some(rect) = tiny_skia::Rect::from_xywh(x, y, w, h) {
        let mut p = Paint::default();
        p.set_color(rgba(hex, alpha));
        pixmap.fill_rect(rect, &p, Transform::identity(), None);
    }
}

fn rounded_rect_path(x: f32, y: f32, w: f32, h: f32, r: f32) -> Option<tiny_skia::Path> {
    let rad = r.min(w / 2.0).min(h / 2.0).max(0.0);
    let k = 0.552_284_8 * rad;
    let mut pb = PathBuilder::new();
    pb.move_to(x + rad, y);
    pb.line_to(x + w - rad, y);
    pb.cubic_to(x + w - rad + k, y, x + w, y + rad - k, x + w, y + rad);
    pb.line_to(x + w, y + h - rad);
    pb.cubic_to(
        x + w,
        y + h - rad + k,
        x + w - rad + k,
        y + h,
        x + w - rad,
        y + h,
    );
    pb.line_to(x + rad, y + h);
    pb.cubic_to(x + rad - k, y + h, x, y + h - rad + k, x, y + h - rad);
    pb.line_to(x, y + rad);
    pb.cubic_to(x, y + rad - k, x + rad - k, y, x + rad, y);
    pb.close();
    pb.finish()
}

#[allow(clippy::too_many_arguments)]
fn fill_rounded_rect(
    pixmap: &mut Pixmap,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    r: f32,
    hex: &str,
    alpha: f32,
) {
    if let Some(path) = rounded_rect_path(x, y, w, h, r) {
        let mut p = Paint::default();
        p.set_color(rgba(hex, alpha));
        p.anti_alias = true;
        pixmap.fill_path(&path, &p, FillRule::Winding, Transform::identity(), None);
    }
}

#[allow(clippy::too_many_arguments)]
fn stroke_rounded_rect(
    pixmap: &mut Pixmap,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    r: f32,
    hex: &str,
    width: f32,
    alpha: f32,
) {
    if let Some(path) = rounded_rect_path(x, y, w, h, r) {
        let mut p = Paint::default();
        p.set_color(rgba(hex, alpha));
        p.anti_alias = true;
        let stroke = Stroke {
            width,
            ..Default::default()
        };
        pixmap.stroke_path(&path, &p, &stroke, Transform::identity(), None);
    }
}

fn measure_text(font: &FontRef<'_>, size_px: f32, text: &str, tracking: f32) -> f32 {
    let scaled = font.as_scaled(PxScale::from(size_px));
    let mut x = 0.0_f32;
    let mut prev = None;
    for ch in text.chars() {
        let gid = scaled.glyph_id(ch);
        if let Some(p) = prev {
            x += scaled.kern(p, gid);
        }
        x += scaled.h_advance(gid) + tracking;
        prev = Some(gid);
    }
    if prev.is_some() {
        x -= tracking;
    }
    x.max(0.0)
}

fn truncate_to_width(font: &FontRef<'_>, size_px: f32, text: &str, max_width: f32) -> String {
    if measure_text(font, size_px, text, 0.1) <= max_width {
        return text.to_string();
    }
    let mut out = String::new();
    for ch in text.chars() {
        let mut candidate = out.clone();
        candidate.push(ch);
        candidate.push('…');
        if measure_text(font, size_px, &candidate, 0.1) > max_width {
            break;
        }
        out.push(ch);
    }
    out.push('…');
    out
}

#[allow(clippy::too_many_arguments)]
fn draw_text(
    pixmap: &mut Pixmap,
    font: &FontRef<'_>,
    start_x: f32,
    baseline_y: f32,
    size_px: f32,
    text: &str,
    hex: &str,
    alpha: f32,
    tracking: f32,
) {
    let (sr, sg, sb) = parse_hex(hex);
    let scaled = font.as_scaled(PxScale::from(size_px));
    let width = pixmap.width() as i32;
    let height = pixmap.height() as i32;
    let pixels = pixmap.pixels_mut();

    let mut caret_x = start_x;
    let mut prev = None;

    for ch in text.chars() {
        let gid = scaled.glyph_id(ch);
        if let Some(p) = prev {
            caret_x += scaled.kern(p, gid);
        }
        let glyph = gid
            .with_scale_and_position(PxScale::from(size_px), ab_glyph::point(caret_x, baseline_y));
        if let Some(outlined) = font.outline_glyph(glyph) {
            let bounds = outlined.px_bounds();
            outlined.draw(|gx, gy, cov| {
                let px = bounds.min.x as i32 + gx as i32;
                let py = bounds.min.y as i32 + gy as i32;
                if px < 0 || py < 0 || px >= width || py >= height {
                    return;
                }
                let src_a = (alpha * cov).clamp(0.0, 1.0);
                if src_a <= 0.001 {
                    return;
                }
                let inv_a = 1.0 - src_a;
                let idx = (py as usize) * (width as usize) + (px as usize);
                let dst = pixels[idx];
                let out_a = (src_a * 255.0 + dst.alpha() as f32 * inv_a)
                    .round()
                    .clamp(0.0, 255.0) as u8;
                let out_r = (sr as f32 * src_a + dst.red() as f32 * inv_a)
                    .round()
                    .clamp(0.0, out_a as f32) as u8;
                let out_g = (sg as f32 * src_a + dst.green() as f32 * inv_a)
                    .round()
                    .clamp(0.0, out_a as f32) as u8;
                let out_b = (sb as f32 * src_a + dst.blue() as f32 * inv_a)
                    .round()
                    .clamp(0.0, out_a as f32) as u8;
                if let Some(c) = PremultipliedColorU8::from_rgba(out_r, out_g, out_b, out_a) {
                    pixels[idx] = c;
                }
            });
        }
        caret_x += scaled.h_advance(gid) + tracking;
        prev = Some(gid);
    }
}

fn parse_hex(hex: &str) -> (u8, u8, u8) {
    let h = hex.trim_start_matches('#');
    if h.len() != 6 {
        return (244, 240, 232);
    }
    let r = u8::from_str_radix(&h[0..2], 16).unwrap_or(244);
    let g = u8::from_str_radix(&h[2..4], 16).unwrap_or(240);
    let b = u8::from_str_radix(&h[4..6], 16).unwrap_or(232);
    (r, g, b)
}

fn rgba(hex: &str, alpha: f32) -> tiny_skia::Color {
    let (r, g, b) = parse_hex(hex);
    let a = (alpha.clamp(0.0, 1.0) * 255.0).round() as u8;
    tiny_skia::Color::from_rgba8(r, g, b, a)
}
