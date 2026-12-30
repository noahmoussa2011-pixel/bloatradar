use ratatui::Terminal;
use ratatui::backend::TestBackend;

use bloatradar::demo::demo_report;
use bloatradar::render::tui::{ActiveModal, ActiveTab, TuiState, render_tui};

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn tui_renders_all_views_at_120x36_and_80x24() {
    for (w, h) in [(120u16, 36u16), (80u16, 24u16)] {
        let report = demo_report(3_400_000, 8 * 1024 * 1024);
        let mut state = TuiState::new(report, false);
        let backend = TestBackend::new(w, h);
        let mut terminal = Terminal::new(backend).unwrap();

        // Main table
        terminal.draw(|f| render_tui(f, &state)).unwrap();
        let main_txt = buffer_text(&terminal);
        assert!(main_txt.contains("BLOATRADAR"));
        assert!(main_txt.contains("Discord"));

        // Inspector open
        state.inspector_open = true;
        terminal.draw(|f| render_tui(f, &state)).unwrap();
        let insp_txt = buffer_text(&terminal);
        assert!(insp_txt.contains("Forensic Inspector"));
        assert!(insp_txt.contains("EVIDENCE"));

        // Disk tab
        state.inspector_open = false;
        state.tab = ActiveTab::Disk;
        terminal.draw(|f| render_tui(f, &state)).unwrap();
        let disk_txt = buffer_text(&terminal);
        assert!(disk_txt.contains("Disk Bloat"));

        // Help modal
        state.tab = ActiveTab::Running;
        state.modal = ActiveModal::Help;
        terminal.draw(|f| render_tui(f, &state)).unwrap();
        let help_txt = buffer_text(&terminal);
        assert!(help_txt.contains("METHODOLOGY"));

        // Kill confirmation modal
        state.modal = ActiveModal::ConfirmKill {
            group_id: "discord".to_string(),
            display_name: "Discord".to_string(),
            pids: vec![14201, 14218],
            reclaim_bytes: 1_500_000_000,
        };
        terminal.draw(|f| render_tui(f, &state)).unwrap();
        let kill_txt = buffer_text(&terminal);
        assert!(kill_txt.contains("Quit Discord?"));
    }
}
