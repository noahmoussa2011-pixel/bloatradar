use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Wrap};

use crate::format_bytes;
use crate::model::{AppGroup, EngineKind, ScanReport};
use crate::platform::terminate_group;
use crate::render::card::write_card;

// Warm charcoal hardware-telemetry palette
const BG: Color = Color::Rgb(18, 17, 16);
const SURFACE: Color = Color::Rgb(27, 25, 23);
const BORDER: Color = Color::Rgb(58, 53, 47);
const IVORY: Color = Color::Rgb(244, 240, 232);
const STONE: Color = Color::Rgb(156, 148, 136);
const ACCENT: Color = Color::Rgb(224, 90, 63);
const AMBER: Color = Color::Rgb(224, 159, 62);
const SAGE: Color = Color::Rgb(79, 157, 105);
const ROW_SEL: Color = Color::Rgb(42, 37, 33);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Memory,
    Unique,
    Cpu,
    Processes,
    Name,
}

impl SortColumn {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Memory => "RAM",
            Self::Unique => "Unique",
            Self::Cpu => "CPU",
            Self::Processes => "Procs",
            Self::Name => "Name",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Running,
    Disk,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveModal {
    None,
    Help,
    ConfirmKill {
        group_id: String,
        display_name: String,
        pids: Vec<u32>,
        reclaim_bytes: u64,
    },
}

pub struct TuiState {
    pub report: ScanReport,
    pub selected: usize,
    pub disk_selected: usize,
    pub sort_by: SortColumn,
    pub sort_desc: bool,
    pub inspector_open: bool,
    pub tab: ActiveTab,
    pub modal: ActiveModal,
    pub anonymous: bool,
    pub status_toast: Option<(String, Instant)>,
    pub should_quit: bool,
}

impl TuiState {
    pub fn new(report: ScanReport, anonymous: bool) -> Self {
        Self {
            report,
            selected: 0,
            disk_selected: 0,
            sort_by: SortColumn::Memory,
            sort_desc: true,
            inspector_open: false,
            tab: ActiveTab::Running,
            modal: ActiveModal::None,
            anonymous,
            status_toast: None,
            should_quit: false,
        }
    }

    pub fn display_report(&self) -> ScanReport {
        let mut r = self.report.clone();
        if self.anonymous {
            r.anonymize();
        }
        sort_hidden(&mut r.hidden_browsers, self.sort_by, self.sort_desc);
        r
    }

    pub fn set_report(&mut self, report: ScanReport) {
        self.report = report;
        let len = self.report.hidden_browsers.len();
        if len == 0 {
            self.selected = 0;
        } else if self.selected >= len {
            self.selected = len - 1;
        }
        let dlen = self.report.disk_bundles.len();
        if dlen == 0 {
            self.disk_selected = 0;
        } else if self.disk_selected >= dlen {
            self.disk_selected = dlen - 1;
        }
    }

    pub fn set_toast(&mut self, msg: impl Into<String>) {
        self.status_toast = Some((msg.into(), Instant::now()));
    }

    pub fn toggle_sort(&mut self, col: SortColumn) {
        if self.sort_by == col {
            self.sort_desc = !self.sort_desc;
        } else {
            self.sort_by = col;
            self.sort_desc = col != SortColumn::Name;
        }
    }

    pub fn move_selection(&mut self, delta: isize) {
        match self.tab {
            ActiveTab::Running => {
                let len = self.report.hidden_browsers.len();
                if len == 0 {
                    self.selected = 0;
                    return;
                }
                let next = (self.selected as isize + delta).clamp(0, len as isize - 1);
                self.selected = next as usize;
            }
            ActiveTab::Disk => {
                let len = self.report.disk_bundles.len();
                if len == 0 {
                    self.disk_selected = 0;
                    return;
                }
                let next = (self.disk_selected as isize + delta).clamp(0, len as isize - 1);
                self.disk_selected = next as usize;
            }
        }
    }

    pub fn selected_group_sorted(&self) -> Option<AppGroup> {
        let r = self.display_report();
        r.hidden_browsers.get(self.selected).cloned()
    }
}

fn sort_hidden(groups: &mut [AppGroup], col: SortColumn, desc: bool) {
    groups.sort_by(|a, b| {
        let ord = match col {
            SortColumn::Memory => a.total_physical_bytes.cmp(&b.total_physical_bytes),
            SortColumn::Unique => a.total_unique_bytes.cmp(&b.total_unique_bytes),
            SortColumn::Cpu => a
                .total_cpu_percent
                .partial_cmp(&b.total_cpu_percent)
                .unwrap_or(std::cmp::Ordering::Equal),
            SortColumn::Processes => a.processes.len().cmp(&b.processes.len()),
            SortColumn::Name => a
                .display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase()),
        };
        if desc { ord.reverse() } else { ord }
    });
}

/// Pure render function decoupled from crossterm for deterministic `TestBackend` verification.
pub fn render_tui(frame: &mut Frame, state: &TuiState) {
    let area = frame.area();
    frame.render_widget(
        Block::default().style(Style::default().bg(BG).fg(IVORY)),
        area,
    );

    let report = state.display_report();

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header
            Constraint::Length(4), // KPI Strip
            Constraint::Min(8),    // Main content (+ optional inspector)
            Constraint::Length(2), // Footer hints / toast
        ])
        .split(area);

    render_header(frame, chunks[0], &report, state);
    render_kpis(frame, chunks[1], &report);

    match state.tab {
        ActiveTab::Running => {
            if state.inspector_open && area.width >= 96 {
                let split = Layout::default()
                    .direction(Direction::Horizontal)
                    .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
                    .split(chunks[2]);
                render_running_table(frame, split[0], &report, state);
                render_inspector(frame, split[1], &report, state);
            } else if state.inspector_open {
                let split = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
                    .split(chunks[2]);
                render_running_table(frame, split[0], &report, state);
                render_inspector(frame, split[1], &report, state);
            } else {
                render_running_table(frame, chunks[2], &report, state);
            }
        }
        ActiveTab::Disk => {
            render_disk_table(frame, chunks[2], &report, state);
        }
    }

    render_footer(frame, chunks[3], &report, state);

    match &state.modal {
        ActiveModal::None => {}
        ActiveModal::Help => render_help_modal(frame, area),
        ActiveModal::ConfirmKill {
            display_name,
            pids,
            reclaim_bytes,
            ..
        } => render_kill_modal(frame, area, display_name, pids.len(), *reclaim_bytes),
    }
}

fn render_header(frame: &mut Frame, area: Rect, report: &ScanReport, state: &TuiState) {
    let mut spans = vec![
        Span::styled(
            " BLOATRADAR ",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("v{}  ", report.version), Style::default().fg(STONE)),
        Span::styled(
            format!(
                "{} · {} · {} RAM · {}",
                report.system.os_label,
                report.system.arch,
                format_bytes(report.system.total_ram_bytes),
                report.system.metric_label
            ),
            Style::default().fg(STONE),
        ),
    ];

    if state.anonymous {
        spans.push(Span::styled(
            "  [ANON]",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ));
    }
    if report.is_demo {
        spans.push(Span::styled(
            "  [DEMO]",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ));
    }

    let tab_label = match state.tab {
        ActiveTab::Running => " [Running]  Disk ",
        ActiveTab::Disk => "  Running  [Disk] ",
    };

    let header = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(BORDER))
        .style(Style::default().bg(SURFACE))
        .title_top(Line::from(tab_label).alignment(Alignment::Right));

    let para = Paragraph::new(Line::from(spans)).block(header);
    frame.render_widget(para, area);
}

fn render_kpis(frame: &mut Frame, area: Rect, report: &ScanReport) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
        ])
        .split(area);

    let hidden_count = report.hidden_browsers.len();
    let hidden_bytes = report.hidden_total_physical();
    let hidden_unique = report.hidden_total_unique();
    let ratio_text = match report.ratio_vs_actual_browser() {
        Some(r) => format!("{r:.1}x vs browser"),
        None => "no browser open".to_string(),
    };
    let browser_sub = match report.actual_browsers.first() {
        Some(b) => format!(
            "{} ({})",
            b.display_name,
            format_bytes(report.actual_browser_total_physical())
        ),
        None => format!("{} disk bundles", report.disk_bundles.len()),
    };

    draw_kpi(
        frame,
        cols[0],
        "HIDDEN BROWSERS",
        &hidden_count.to_string(),
        &format!(
            "{} procs · {:.1}% RAM",
            report.hidden_process_count(),
            report.hidden_ram_percent()
        ),
        ACCENT,
    );
    draw_kpi(
        frame,
        cols[1],
        "RAM STOLEN",
        &format_bytes(hidden_bytes),
        &format!("{} freed if quit", format_bytes(hidden_unique)),
        ACCENT,
    );
    draw_kpi(
        frame,
        cols[2],
        "VS. YOUR BROWSER",
        &ratio_text,
        &browser_sub,
        AMBER,
    );
}

fn draw_kpi(frame: &mut Frame, area: Rect, title: &str, value: &str, sub: &str, accent: Color) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(BORDER))
        .style(Style::default().bg(SURFACE));
    let text = vec![
        Line::from(Span::styled(title, Style::default().fg(STONE))),
        Line::from(vec![
            Span::styled(
                value,
                Style::default().fg(accent).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("  {sub}"), Style::default().fg(STONE)),
        ]),
    ];
    frame.render_widget(Paragraph::new(text).block(block), area);
}

fn render_running_table(frame: &mut Frame, area: Rect, report: &ScanReport, state: &TuiState) {
    let title = format!(
        " Running Hidden Browsers  (sort: {} {}) ",
        state.sort_by.label(),
        if state.sort_desc { "↓" } else { "↑" }
    );

    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(BORDER))
        .style(Style::default().bg(SURFACE));

    if report.hidden_browsers.is_empty() {
        let empty = Paragraph::new("No hidden embedded Chromium or WebView2 apps detected.")
            .style(Style::default().fg(SAGE))
            .alignment(Alignment::Center)
            .block(block);
        frame.render_widget(empty, area);
        return;
    }

    let header = Row::new(vec![
        Cell::from("APP"),
        Cell::from("ENGINE"),
        Cell::from("PROCS"),
        Cell::from("REAL RAM"),
        Cell::from("IF QUIT"),
        Cell::from("CPU"),
        Cell::from("VERSION"),
    ])
    .style(Style::default().fg(STONE).add_modifier(Modifier::BOLD));

    let rows = report.hidden_browsers.iter().map(|g| {
        let ver_text = match &g.version {
            Some(v) if v.is_eol => {
                Span::styled(format!("{} EOL", v.raw), Style::default().fg(ACCENT))
            }
            Some(v) => Span::styled(v.raw.clone(), Style::default().fg(IVORY)),
            None => Span::styled("-", Style::default().fg(STONE)),
        };

        Row::new(vec![
            Cell::from(Span::styled(
                g.display_name.clone(),
                Style::default().fg(IVORY).add_modifier(Modifier::BOLD),
            )),
            Cell::from(Span::styled(
                g.engine.short_label(),
                Style::default().fg(engine_color(g.engine)),
            )),
            Cell::from(format!("{:>5}", g.processes.len())),
            Cell::from(format_bytes(g.total_physical_bytes)),
            Cell::from(format_bytes(g.total_unique_bytes)),
            Cell::from(format!("{:.1}%", g.total_cpu_percent)),
            Cell::from(ver_text),
        ])
    });

    let widths = [
        Constraint::Min(18),
        Constraint::Length(12),
        Constraint::Length(6),
        Constraint::Length(11),
        Constraint::Length(11),
        Constraint::Length(7),
        Constraint::Length(13),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(Style::default().bg(ROW_SEL).add_modifier(Modifier::BOLD))
        .highlight_symbol("▸ ");

    let mut tstate = TableState::default();
    tstate.select(Some(state.selected.min(report.hidden_browsers.len() - 1)));
    frame.render_stateful_widget(table, area, &mut tstate);
}

fn render_disk_table(frame: &mut Frame, area: Rect, report: &ScanReport, state: &TuiState) {
    let block = Block::default()
        .title(format!(
            " Disk Bloat: {} bundled copies ({}) ",
            report.disk_bundles.len(),
            format_bytes(report.total_disk_bundle_bytes())
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(BORDER))
        .style(Style::default().bg(SURFACE));

    if report.disk_bundles.is_empty() {
        let empty = Paragraph::new("No bundled Electron/CEF/NW.js/QtWebEngine directories found.")
            .style(Style::default().fg(STONE))
            .alignment(Alignment::Center)
            .block(block);
        frame.render_widget(empty, area);
        return;
    }

    let header = Row::new(vec![
        Cell::from("APP"),
        Cell::from("ENGINE"),
        Cell::from("DISK SIZE"),
        Cell::from("VERSION"),
        Cell::from("PATH"),
    ])
    .style(Style::default().fg(STONE).add_modifier(Modifier::BOLD));

    let rows = report.disk_bundles.iter().map(|b| {
        let ver = match &b.version {
            Some(v) if v.is_eol => {
                Span::styled(format!("{} EOL", v.raw), Style::default().fg(ACCENT))
            }
            Some(v) => Span::styled(v.raw.clone(), Style::default().fg(IVORY)),
            None => Span::styled("-", Style::default().fg(STONE)),
        };
        Row::new(vec![
            Cell::from(Span::styled(
                b.display_name.clone(),
                Style::default().fg(IVORY),
            )),
            Cell::from(Span::styled(
                b.engine.short_label(),
                Style::default().fg(engine_color(b.engine)),
            )),
            Cell::from(format_bytes(b.bundle_bytes)),
            Cell::from(ver),
            Cell::from(Span::styled(b.path.clone(), Style::default().fg(STONE))),
        ])
    });

    let widths = [
        Constraint::Length(22),
        Constraint::Length(12),
        Constraint::Length(11),
        Constraint::Length(12),
        Constraint::Min(20),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(Style::default().bg(ROW_SEL).add_modifier(Modifier::BOLD))
        .highlight_symbol("▸ ");

    let mut tstate = TableState::default();
    tstate.select(Some(state.disk_selected.min(report.disk_bundles.len() - 1)));
    frame.render_stateful_widget(table, area, &mut tstate);
}

fn render_inspector(frame: &mut Frame, area: Rect, report: &ScanReport, state: &TuiState) {
    let block = Block::default()
        .title(" Forensic Inspector ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(BORDER))
        .style(Style::default().bg(SURFACE));

    let Some(g) = report.hidden_browsers.get(state.selected) else {
        frame.render_widget(
            Paragraph::new("Select an app to inspect.")
                .style(Style::default().fg(STONE))
                .block(block),
            area,
        );
        return;
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                g.display_name.clone(),
                Style::default().fg(IVORY).add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::styled(
                g.engine.short_label(),
                Style::default().fg(engine_color(g.engine)),
            ),
        ]),
        Line::from(Span::styled(
            format!(
                "Confidence: {} · {} · {} procs",
                g.confidence.label(),
                g.version_display(),
                g.processes.len()
            ),
            Style::default().fg(STONE),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "EVIDENCE",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )),
    ];

    for ev in &g.evidence {
        lines.push(Line::from(vec![
            Span::styled("• ", Style::default().fg(STONE)),
            Span::styled(format!("{}: ", ev.signal), Style::default().fg(IVORY)),
            Span::styled(ev.detail.clone(), Style::default().fg(STONE)),
        ]));
    }

    if let Some(alt) = &g.alternative {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "ALTERNATIVE",
            Style::default().fg(SAGE).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            format!("{} — {}", alt.suggestion, alt.note),
            Style::default().fg(IVORY),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "PROCESSES",
        Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
    )));
    for p in g.processes.iter().take(10) {
        lines.push(Line::from(format!(
            "  {:<8} {:>9}  {}",
            p.role.label(),
            format_bytes(p.memory.physical_bytes),
            p.name
        )));
    }
    if g.processes.len() > 10 {
        lines.push(Line::from(Span::styled(
            format!("  … +{} more", g.processes.len() - 10),
            Style::default().fg(STONE),
        )));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(block),
        area,
    );
}

fn render_footer(frame: &mut Frame, area: Rect, report: &ScanReport, state: &TuiState) {
    let top_line = if let Some((msg, at)) = &state.status_toast
        && at.elapsed() < Duration::from_secs(5)
    {
        Line::from(Span::styled(
            format!(" {msg}"),
            Style::default().fg(SAGE).add_modifier(Modifier::BOLD),
        ))
    } else {
        Line::from(vec![
            Span::styled(
                " j/k",
                Style::default().fg(IVORY).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" move  ", Style::default().fg(STONE)),
            Span::styled(
                "Enter",
                Style::default().fg(IVORY).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" inspect  ", Style::default().fg(STONE)),
            Span::styled(
                "m/u/c/p/n",
                Style::default().fg(IVORY).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" sort  ", Style::default().fg(STONE)),
            Span::styled("d", Style::default().fg(IVORY).add_modifier(Modifier::BOLD)),
            Span::styled(" disk  ", Style::default().fg(STONE)),
            Span::styled("a", Style::default().fg(IVORY).add_modifier(Modifier::BOLD)),
            Span::styled(" anon  ", Style::default().fg(STONE)),
            Span::styled("x", Style::default().fg(IVORY).add_modifier(Modifier::BOLD)),
            Span::styled(" export card  ", Style::default().fg(STONE)),
            Span::styled(
                "K/Del",
                Style::default().fg(IVORY).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" quit app  ", Style::default().fg(STONE)),
            Span::styled("r", Style::default().fg(IVORY).add_modifier(Modifier::BOLD)),
            Span::styled(" rescan  ", Style::default().fg(STONE)),
            Span::styled("?", Style::default().fg(IVORY).add_modifier(Modifier::BOLD)),
            Span::styled(" help  ", Style::default().fg(STONE)),
            Span::styled("q", Style::default().fg(IVORY).add_modifier(Modifier::BOLD)),
            Span::styled(" exit", Style::default().fg(STONE)),
        ])
    };

    let bottom_line = Line::from(vec![
        Span::styled(
            format!(
                " Scanned in {}ms · BloatRadar binary: {} · Own RAM: {} · ",
                report.self_metrics.scan_duration_ms,
                format_bytes(report.self_metrics.binary_bytes),
                format_bytes(report.self_metrics.ram_bytes),
            ),
            Style::default().fg(STONE),
        ),
        Span::styled("0 WebViews", Style::default().fg(SAGE)),
    ]);

    frame.render_widget(Paragraph::new(vec![top_line, bottom_line]), area);
}

fn render_help_modal(frame: &mut Frame, area: Rect) {
    let rect = centered_rect(68, 60, area);
    frame.render_widget(Clear, rect);
    let text = vec![
        Line::from(Span::styled(
            "METHODOLOGY & HONESTY",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from("• Linux: PSS (Proportional Set Size) + USS (unique on quit)."),
        Line::from("• macOS: ri_phys_footprint (matches Activity Monitor)."),
        Line::from("• Windows: Working Set / Private commit bytes."),
        Line::from("• Standalone browsers (Chrome, Firefox, Edge...) are baseline."),
        Line::from("• System WebViews (Tauri, WebKitGTK) are excluded from bloat."),
        Line::from("• No app is ever flagged by brand name alone."),
        Line::from(""),
        Line::from(Span::styled(
            "Press ? or Esc to close.",
            Style::default().fg(STONE),
        )),
    ];
    let block = Block::default()
        .title(" Help ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(AMBER))
        .style(Style::default().bg(SURFACE).fg(IVORY));
    frame.render_widget(
        Paragraph::new(text).wrap(Wrap { trim: false }).block(block),
        rect,
    );
}

fn render_kill_modal(
    frame: &mut Frame,
    area: Rect,
    display_name: &str,
    proc_count: usize,
    reclaim_bytes: u64,
) {
    let rect = centered_rect(56, 32, area);
    frame.render_widget(Clear, rect);
    let text = vec![
        Line::from(""),
        Line::from(Span::styled(
            format!("Quit {display_name}?"),
            Style::default().fg(IVORY).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!(
                "Sends graceful termination to {proc_count} process(es) (~{} unique RAM).",
                format_bytes(reclaim_bytes)
            ),
            Style::default().fg(STONE),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "  [y]",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Terminate    ", Style::default().fg(IVORY)),
            Span::styled(
                "[n / Esc]",
                Style::default().fg(SAGE).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Cancel", Style::default().fg(IVORY)),
        ]),
    ];
    let block = Block::default()
        .title(" Confirm Terminate ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(ACCENT))
        .style(Style::default().bg(SURFACE).fg(IVORY));
    frame.render_widget(
        Paragraph::new(text)
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: false })
            .block(block),
        rect,
    );
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}

fn engine_color(engine: EngineKind) -> Color {
    match engine {
        EngineKind::Electron => Color::Rgb(224, 90, 63),
        EngineKind::Cef => Color::Rgb(224, 159, 62),
        EngineKind::WebView2 => Color::Rgb(74, 143, 231),
        EngineKind::NwJs => Color::Rgb(201, 123, 59),
        EngineKind::QtWebEngine => Color::Rgb(212, 130, 90),
        EngineKind::SystemWebView => Color::Rgb(79, 157, 105),
        EngineKind::ActualBrowser => Color::Rgb(140, 133, 123),
        EngineKind::Native => Color::Rgb(107, 101, 93),
    }
}

/// Run the interactive live `ratatui` TUI until the user exits.
pub fn run_tui<F>(initial: ScanReport, anonymous: bool, mut rescan: F) -> io::Result<()>
where
    F: FnMut() -> ScanReport,
{
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut state = TuiState::new(initial, anonymous);
    let mut last_refresh = Instant::now();
    let refresh_interval = Duration::from_secs(2);

    let loop_res = (|| -> io::Result<()> {
        while !state.should_quit {
            terminal.draw(|f| render_tui(f, &state))?;

            let timeout = refresh_interval.saturating_sub(last_refresh.elapsed());
            if event::poll(timeout.min(Duration::from_millis(200)))?
                && let Event::Key(key) = event::read()?
                && key.kind == KeyEventKind::Press
            {
                handle_key(&mut state, key.code, key.modifiers, &mut rescan);
                if matches!(key.code, KeyCode::Char('r')) {
                    last_refresh = Instant::now();
                }
            }

            if last_refresh.elapsed() >= refresh_interval && !state.report.is_demo {
                state.set_report(rescan());
                last_refresh = Instant::now();
            }
        }
        Ok(())
    })();

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    loop_res
}

fn handle_key<F>(state: &mut TuiState, code: KeyCode, mods: KeyModifiers, rescan: &mut F)
where
    F: FnMut() -> ScanReport,
{
    if mods.contains(KeyModifiers::CONTROL) && matches!(code, KeyCode::Char('c')) {
        state.should_quit = true;
        return;
    }

    match state.modal.clone() {
        ActiveModal::Help => {
            if matches!(code, KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')) {
                state.modal = ActiveModal::None;
            }
            return;
        }
        ActiveModal::ConfirmKill {
            display_name,
            pids,
            reclaim_bytes,
            ..
        } => {
            match code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    state.modal = ActiveModal::None;
                    if state.report.is_demo {
                        state.set_toast(format!(
                            "Demo mode: would terminate {display_name} (~{}).",
                            format_bytes(reclaim_bytes)
                        ));
                    } else {
                        match terminate_group(&pids) {
                            Ok(n) => {
                                state.set_report(rescan());
                                state.set_toast(format!(
                                    "Sent terminate to {n} proc(s) of {display_name} (~{}).",
                                    format_bytes(reclaim_bytes)
                                ));
                            }
                            Err(e) => state.set_toast(format!("Terminate failed: {e}")),
                        }
                    }
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    state.modal = ActiveModal::None;
                }
                _ => {}
            }
            return;
        }
        ActiveModal::None => {}
    }

    match code {
        KeyCode::Char('q') | KeyCode::Esc => state.should_quit = true,
        KeyCode::Down | KeyCode::Char('j') => state.move_selection(1),
        KeyCode::Up | KeyCode::Char('k') => state.move_selection(-1),
        KeyCode::Char('K') | KeyCode::Delete => {
            if state.tab == ActiveTab::Running
                && let Some(g) = state.selected_group_sorted()
            {
                let pids = g.processes.iter().map(|p| p.pid).collect::<Vec<_>>();
                state.modal = ActiveModal::ConfirmKill {
                    group_id: g.id,
                    display_name: g.display_name,
                    pids,
                    reclaim_bytes: g.total_unique_bytes,
                };
            }
        }
        KeyCode::Enter | KeyCode::Char('i') => {
            state.inspector_open = !state.inspector_open;
        }
        KeyCode::Char('m') => state.toggle_sort(SortColumn::Memory),
        KeyCode::Char('u') => state.toggle_sort(SortColumn::Unique),
        KeyCode::Char('c') => state.toggle_sort(SortColumn::Cpu),
        KeyCode::Char('p') => state.toggle_sort(SortColumn::Processes),
        KeyCode::Char('n') => state.toggle_sort(SortColumn::Name),
        KeyCode::Char('d') => {
            state.tab = match state.tab {
                ActiveTab::Running => ActiveTab::Disk,
                ActiveTab::Disk => ActiveTab::Running,
            };
        }
        KeyCode::Char('a') => {
            state.anonymous = !state.anonymous;
            let label = if state.anonymous { "on" } else { "off" };
            state.set_toast(format!("Anonymous mode {label}."));
        }
        KeyCode::Char('r') => {
            state.set_report(rescan());
            state.set_toast("Rescanned.");
        }
        KeyCode::Char('x') => {
            let path = Path::new("bloatradar-card.png");
            let r = state.display_report();
            match write_card(&r, path) {
                Ok(()) => state.set_toast("Saved bloatradar-card.png"),
                Err(e) => state.set_toast(format!("Card export failed: {e}")),
            }
        }
        KeyCode::Char('?') => state.modal = ActiveModal::Help,
        _ => {}
    }
}
