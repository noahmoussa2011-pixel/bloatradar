# BloatRadar

Tiny pure-Rust CLI, live interactive TUI, and shareable PNG/SVG Shame Card generator that exposes desktop apps secretly running embedded browsers (**Electron, CEF, WebView2, QtWebEngine, NW.js**) — while excluding standalone browsers as baseline and treating lightweight OS WebViews (e.g., Tauri / WebKitGTK) fairly.

No WebView. No Node. No headless browser. Zero telemetry.

![BloatRadar Demo Shame Card](docs/demo-card.png)

> Note: Replace or generate your own card locally with `bloatradar --card bloatradar-card.png` (or `--demo --card ...` to preview with sample data).

## Measured Footprint (Linux `x86_64`, Release Build)

Measured directly on Ubuntu 24.04 (`rustc 1.100.0`, `opt-level = "z"`, `lto = "fat"`, `strip = true`, `panic = "abort"`):

- **Binary size:** `2,649,064 bytes` (`2.53 MiB` / `2.6 MB` via `ls -lh`), including three embedded Liberation TTF fonts (`~1.1 MB`), `ratatui` TUI, and pure-Rust `tiny-skia` + `ab_glyph` + `png` card rendering.
- **Own RAM (Linux PSS):** `1.92 MB` during a live scan (self-measured via `/proc/self/smaps_rollup`).
- **Live scan speed:** `44 ms` (process scan) / `239 ms` (with `--disk` directory audit).

*macOS and Windows release builds are configured in `.github/workflows/release.yml` and CI-tested on push, though live footprint measurements above are specifically from Linux `x86_64`.*

## What It Detects — And What It Doesn't

- **Hidden embedded browsers (counted):**
  - **Electron** (`app.asar`, `LICENSE.electron.txt`, Electron Framework bundle, mapped `libelectron`) — also extracts Electron versions and flags EOL releases (`< v43`, based on the latest 3 supported majors: 43, 44, 45).
  - **CEF** (`libcef.so` / `libcef.dll`, `cef_100_percent.pak`, CEF Framework bundle).
  - **WebView2** (`msedgewebview2`, attributed back to the parent desktop app via `--webview-exe-name`, `--user-data-dir`, or ancestor walk).
  - **QtWebEngine** (`libQt5WebEngineCore` / `libQt6WebEngineCore`, `QtWebEngineProcess`).
  - **NW.js** (`libnw.so`, `nw.dll`, `nwjs Framework.framework`).
- **System WebViews (reported separately, excluded from bloat totals):**
  - `WebKitGTK` / `WKWebView` / Tauri-style apps that reuse the OS browser engine instead of shipping a bundled Chromium runtime.
- **Standalone browsers (baseline only):**
  - Google Chrome, Chromium, Firefox, Microsoft Edge, Brave, Vivaldi, Opera, Arc, Safari, Zen Browser, Waterfox, and LibreWolf are grouped cleanly (including crashpad helpers) as your baseline comparison.
- **Strict false-positive guardrail:**
  - BloatRadar **never** classifies an app by brand name alone. A native binary named `Discord`, `WhatsApp`, `Obsidian`, or `Zed` with zero embedded-browser evidence stays `Native` and is ignored.

## Honest Memory Methodology

Naive RAM tools sum **RSS**, which double-counts shared Chromium pages across every renderer, GPU, and utility subprocess. BloatRadar avoids that inflation:

- **Linux:** Reads `/proc/<pid>/smaps_rollup` for **PSS** (Proportional Set Size — shared pages divided fairly across processes), **USS** (`Private_Clean + Private_Dirty` — RAM actually freed if you quit the app), and **SwapPss**. OS threads and kernel tasks are excluded via `ProcessRefreshKind::without_tasks()` and `thread_kind()` filtering so thread entries never duplicate their parent process's `smaps_rollup`.
- **macOS:** Uses `proc_pid_rusage(RUSAGE_INFO_V4)` -> `ri_phys_footprint` (matching Activity Monitor).
- **Windows:** Uses `K32GetProcessMemoryInfo` with `PROCESS_MEMORY_COUNTERS_EX2.PrivateWorkingSetSize` (matching Task Manager's Memory column on Windows 10/11). On older Windows builds without `EX2`, it falls back to `PROCESS_MEMORY_COUNTERS_EX` (`WorkingSetSize` / `PrivateUsage`) and marks those processes as `RSS (fallback)`.
- If an OS permission blocks the honest metric for a reported browser/webview process, BloatRadar labels it `RSS (fallback)` and displays a warning note.

## Usage

```bash
# Single-shot audit table in your terminal
bloatradar

# Include forensic evidence, alternatives, child processes, raw RSS comparison, and disk bloat
bloatradar --explain --show-rss --disk

# Live interactive TUI dashboard (auto-refreshes every 2s)
bloatradar --watch

# Generate a 1600x900 PNG Shame Card (or pass .svg for vector output)
bloatradar --card bloatradar-card.png
bloatradar --card bloatradar-card.svg

# Privacy-redacted JSON or card for public sharing
bloatradar --anonymous --card bloatradar-card.png
bloatradar --anonymous --json

# Preview with deterministic 16 GB workstation sample data
bloatradar --demo --card demo.png
```

On Windows, double-clicking `bloatradar.exe` opens the live TUI automatically unless `--once`, `--card`, or `--json` is passed.

### TUI Keybindings

| Key | Action |
| --- | --- |
| `j` / `k` or `↓` / `↑` | Move selection |
| `Enter` / `i` | Toggle Forensic Inspector drawer |
| `m` / `u` / `c` / `p` / `n` | Sort by RAM / Unique / CPU / Procs / Name |
| `d` | Toggle Running vs. Disk Bloat tab |
| `a` | Toggle Anonymous mode |
| `x` | Export `bloatradar-card.png` |
| `K` (`Shift+K`) / `Delete` | Prompt `y/N` to gracefully terminate selected app |
| `r` | Manual rescan |
| `?` | Methodology & help modal |
| `q` / `Esc` / `Ctrl+C` | Exit |

## Privacy Guarantees

- 100% offline — zero network requests, zero analytics, zero telemetry.
- Generated PNG and SVG cards **never** contain usernames, hostnames, PIDs, window titles, or local file paths.
- `--anonymous` additionally redacts app names, process names, install roots, and evidence paths across CLI, TUI, JSON, and card exports.

## Build From Source

Requires Rust (edition `2024`, tested with `rustc 1.100.0`).

```bash
git clone https://github.com/noahmoussa2011-pixel/bloatradar.git
cd bloatradar
cargo build --release
./target/release/bloatradar
```

Run checks and tests:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT — see [LICENSE](LICENSE). Bundled Liberation fonts are licensed under [assets/fonts/LICENSE-LIBERATION.txt](assets/fonts/LICENSE-LIBERATION.txt).
