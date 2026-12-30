use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use clap::Parser;

use bloatradar::demo::demo_report;
use bloatradar::disk::scan_installed_bundles;
use bloatradar::group::build_report;
use bloatradar::model::{ScanReport, SelfMetrics};
use bloatradar::platform::{
    collect_system_and_processes, launched_by_double_click, measure_self_binary_bytes,
    measure_self_ram_bytes,
};
use bloatradar::render::card::write_card;
use bloatradar::render::cli::render_cli_report;
use bloatradar::render::tui::run_tui;

#[derive(Debug, Parser)]
#[command(
    name = "bloatradar",
    version,
    about = "Expose desktop apps secretly running embedded browsers (Electron, CEF, WebView2, QtWebEngine, NW.js)."
)]
struct Args {
    /// Open the live interactive TUI dashboard (auto-refresh every 2s)
    #[arg(short, long)]
    watch: bool,

    /// Force single-shot CLI output even when launched by double-click on Windows
    #[arg(long)]
    once: bool,

    /// Render a 1600x900 PNG (or vector .svg) Shame Card to the given path
    #[arg(long, value_name = "PATH")]
    card: Option<PathBuf>,

    /// Show forensic evidence, alternatives, and child-process breakdowns
    #[arg(long)]
    explain: bool,

    /// Show raw RSS alongside physical RAM to illustrate double-counting
    #[arg(long)]
    show_rss: bool,

    /// Scan standard OS application directories for bundled browser copies on disk
    #[arg(long)]
    disk: bool,

    /// Emit machine-readable JSON report to stdout
    #[arg(long)]
    json: bool,

    /// Redact app names, file paths, and process names for public sharing
    #[arg(long)]
    anonymous: bool,

    /// Use a deterministic 16 GB workstation demo fixture instead of live processes
    #[arg(long)]
    demo: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();

    let run_scan = |include_disk: bool| -> ScanReport {
        if args.demo {
            return demo_report(measure_self_binary_bytes(), measure_self_ram_bytes());
        }
        let start = Instant::now();
        let include_maps = cfg!(target_os = "linux");
        let (system, raw_procs) = collect_system_and_processes(include_maps);
        let disk_bundles = if include_disk {
            scan_installed_bundles()
        } else {
            Vec::new()
        };
        let elapsed_ms = start.elapsed().as_millis() as u64;
        let self_metrics = SelfMetrics {
            binary_bytes: measure_self_binary_bytes(),
            ram_bytes: measure_self_ram_bytes(),
            scan_duration_ms: elapsed_ms,
        };
        build_report(system, raw_procs, disk_bundles, self_metrics)
    };

    let auto_tui = launched_by_double_click() && !args.once && args.card.is_none() && !args.json;

    if args.watch || auto_tui {
        let mut initial = run_scan(true);
        if args.anonymous && args.card.is_none() && !args.json {
            // Keep anonymous mode inside TuiState so user can toggle live with `a`
            let _ = &mut initial;
        }
        if let Err(e) = run_tui(initial, args.anonymous, || {
            run_scan(args.disk || !args.demo)
        }) {
            eprintln!("bloatradar: TUI error: {e}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    let mut report = run_scan(args.disk);
    if args.anonymous {
        report.anonymize();
    }

    if let Some(card_path) = &args.card {
        if let Err(e) = write_card(&report, card_path) {
            eprintln!(
                "bloatradar: failed to write card to {}: {e}",
                card_path.display()
            );
            return ExitCode::FAILURE;
        }
        if !args.json {
            println!("Saved Shame Card to {}", card_path.display());
        }
    }

    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("bloatradar: JSON serialization failed: {e}");
                return ExitCode::FAILURE;
            }
        }
        return ExitCode::SUCCESS;
    }

    if args.card.is_none() {
        print!(
            "{}",
            render_cli_report(&report, args.show_rss, args.explain, args.disk)
        );
    }

    ExitCode::SUCCESS
}
