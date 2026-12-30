use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::MIN_SUPPORTED_ELECTRON_MAJOR;
use crate::model::{Confidence, EngineKind, EngineVersion, Evidence, ProcessRole};
use crate::platform::RawProcess;
use crate::platform::macos::{extract_macos_bundle_root, parse_plist_bundle_version};

#[derive(Debug, Clone)]
pub struct ProcessClassification {
    pub engine: EngineKind,
    pub version: Option<EngineVersion>,
    pub confidence: Confidence,
    pub evidence: Vec<Evidence>,
    pub role: ProcessRole,
}

/// Infer the Chromium/helper role of a process from its command line and name.
pub fn infer_role(proc_info: &RawProcess) -> ProcessRole {
    let name_low = proc_info.name.to_ascii_lowercase();
    if name_low.contains("crashpad") || name_low.contains("breakpad") {
        return ProcessRole::Crashpad;
    }
    for arg in &proc_info.cmd {
        if let Some(ty) = arg.strip_prefix("--type=") {
            return match ty {
                "renderer" => ProcessRole::Renderer,
                "gpu-process" => ProcessRole::Gpu,
                "utility" => {
                    if proc_info
                        .cmd
                        .iter()
                        .any(|a| a.contains("NetworkService") || a.contains("network.mojom"))
                    {
                        ProcessRole::Network
                    } else {
                        ProcessRole::Utility
                    }
                }
                "crashpad-handler" => ProcessRole::Crashpad,
                "zygote" | "broker" | "ppapi" => ProcessRole::Helper,
                _ => ProcessRole::Helper,
            };
        }
    }
    if name_low.contains("renderer") {
        ProcessRole::Renderer
    } else if name_low.contains("gpu") {
        ProcessRole::Gpu
    } else if name_low.contains("network") {
        ProcessRole::Network
    } else if name_low.contains("helper") || name_low.contains("webprocess") {
        ProcessRole::Helper
    } else {
        ProcessRole::Main
    }
}

/// Classify a single process strictly from forensic signals — never from app brand names alone.
pub fn classify_process(
    proc_info: &RawProcess,
    _all_by_pid: &HashMap<u32, &RawProcess>,
) -> ProcessClassification {
    let role = infer_role(proc_info);
    let name_low = proc_info.name.to_ascii_lowercase();
    let exe_low = proc_info
        .exe_path
        .as_ref()
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    // 1. Standalone actual browsers (excluded from "hidden browser" count and used as baseline).
    // IMPORTANT: Never match `msedgewebview2` here!
    if !name_low.contains("webview")
        && !exe_low.contains("webview2")
        && let Some(browser_sig) = detect_actual_browser(&name_low, &exe_low)
    {
        return ProcessClassification {
            engine: EngineKind::ActualBrowser,
            version: None,
            confidence: Confidence::Certain,
            evidence: vec![Evidence {
                signal: "Standalone browser".to_string(),
                detail: browser_sig,
            }],
            role,
        };
    }

    // 2. Microsoft Edge WebView2
    if name_low.contains("msedgewebview2") || exe_low.contains("msedgewebview2") {
        return ProcessClassification {
            engine: EngineKind::WebView2,
            version: None,
            confidence: Confidence::Certain,
            evidence: vec![Evidence {
                signal: "WebView2 runtime".to_string(),
                detail: "msedgewebview2 process".to_string(),
            }],
            role,
        };
    }

    let mut evidence = Vec::new();
    let mut engine = EngineKind::Native;
    let mut confidence = Confidence::Medium;
    let mut version: Option<EngineVersion> = None;

    // 3. Check mapped shared libraries (Linux /proc/<pid>/maps)
    for lib in &proc_info.mapped_libs {
        let low = lib.to_ascii_lowercase();
        if low.contains("libelectron") || low.contains("electron framework") {
            engine = upgrade_engine(engine, EngineKind::Electron);
            confidence = Confidence::Certain;
            evidence.push(Evidence {
                signal: "Mapped Electron library".to_string(),
                detail: lib.clone(),
            });
        } else if low.contains("libcef") {
            engine = upgrade_engine(engine, EngineKind::Cef);
            confidence = Confidence::Certain;
            evidence.push(Evidence {
                signal: "Mapped CEF library".to_string(),
                detail: lib.clone(),
            });
        } else if low.contains("libnw") {
            engine = upgrade_engine(engine, EngineKind::NwJs);
            confidence = Confidence::Certain;
            evidence.push(Evidence {
                signal: "Mapped NW.js library".to_string(),
                detail: lib.clone(),
            });
        } else if low.contains("qt5webenginecore") || low.contains("qt6webenginecore") {
            engine = upgrade_engine(engine, EngineKind::QtWebEngine);
            confidence = Confidence::Certain;
            evidence.push(Evidence {
                signal: "Mapped QtWebEngine library".to_string(),
                detail: lib.clone(),
            });
        } else if low.contains("webview2") {
            engine = upgrade_engine(engine, EngineKind::WebView2);
            confidence = Confidence::High;
            evidence.push(Evidence {
                signal: "Mapped WebView2 library".to_string(),
                detail: lib.clone(),
            });
        } else if low.contains("libwebkit2gtk") || low.contains("libwebkitgtk") {
            engine = upgrade_engine(engine, EngineKind::SystemWebView);
            confidence = Confidence::High;
            evidence.push(Evidence {
                signal: "Mapped system WebKitGTK".to_string(),
                detail: lib.clone(),
            });
        } else if low.contains("app.asar") {
            engine = upgrade_engine(engine, EngineKind::Electron);
            confidence = Confidence::Certain;
            evidence.push(Evidence {
                signal: "Mapped Electron archive".to_string(),
                detail: lib.clone(),
            });
        }
    }

    // 4. Process-name markers for embedded engines (NOT brand names!)
    if name_low == "qtwebengineprocess" || name_low == "qtwebengineprocess.exe" {
        engine = upgrade_engine(engine, EngineKind::QtWebEngine);
        confidence = Confidence::Certain;
        evidence.push(Evidence {
            signal: "QtWebEngine helper binary".to_string(),
            detail: proc_info.name.clone(),
        });
    } else if (name_low.starts_with("webkitwebprocess")
        || name_low.starts_with("webkitnetworkprocess")
        || name_low.starts_with("com.apple.webkit.webcontent"))
        && engine == EngineKind::Native
    {
        engine = EngineKind::SystemWebView;
        confidence = Confidence::High;
        evidence.push(Evidence {
            signal: "OS WebKit helper".to_string(),
            detail: proc_info.name.clone(),
        });
    }

    // 5. Executable-directory / macOS bundle artifact inspection on disk
    if let Some(exe_path) = &proc_info.exe_path {
        inspect_exe_neighborhood(
            exe_path,
            &mut engine,
            &mut confidence,
            &mut version,
            &mut evidence,
        );
    }

    // 6. Command-line flags indicating Electron/Chromium runtime markers
    if let Some(arg) = proc_info
        .cmd
        .iter()
        .find(|a| a.contains("app.asar") || a.contains("electron-api"))
    {
        engine = upgrade_engine(engine, EngineKind::Electron);
        confidence = Confidence::Certain;
        evidence.push(Evidence {
            signal: "Electron command-line marker".to_string(),
            detail: arg.chars().take(96).collect(),
        });
    }

    ProcessClassification {
        engine,
        version,
        confidence,
        evidence,
        role,
    }
}

fn detect_actual_browser(name_low: &str, exe_low: &str) -> Option<String> {
    let exe_norm = exe_low.replace('\\', "/");

    // Path-based standalone browser matching (covers /opt/google/chrome/chrome,
    // /opt/google/chrome/chrome_crashpad_handler, Playwright chrome-linux64, etc.)
    const PATH_BROWSERS: &[(&str, &str)] = &[
        ("/google/chrome", "Google Chrome"),
        ("/chrome-linux", "Google Chrome"),
        ("/chrome-mac", "Google Chrome"),
        ("/chrome-win", "Google Chrome"),
        ("chrome-headless-shell", "Google Chrome"),
        ("/microsoft/msedge", "Microsoft Edge"),
        ("/microsoft/edge", "Microsoft Edge"),
        ("/brave.com/", "Brave"),
        ("/bravesoftware/", "Brave"),
        ("/opt/vivaldi", "Vivaldi"),
        ("/opt/opera", "Opera"),
    ];
    for (needle, label) in PATH_BROWSERS {
        if exe_norm.contains(needle) {
            return Some((*label).to_string());
        }
    }

    const BROWSERS: &[(&str, &str)] = &[
        ("google chrome", "Google Chrome"),
        ("google-chrome", "Google Chrome"),
        ("chrome.exe", "Google Chrome"),
        ("chromium", "Chromium"),
        ("msedge.exe", "Microsoft Edge"),
        ("microsoft edge", "Microsoft Edge"),
        ("microsoft-edge", "Microsoft Edge"),
        ("firefox", "Firefox"),
        ("brave", "Brave"),
        ("arc.app", "Arc"),
        ("safari.app", "Safari"),
        ("vivaldi", "Vivaldi"),
        ("opera", "Opera"),
        ("zen-browser", "Zen Browser"),
        ("zen.app", "Zen Browser"),
        ("waterfox", "Waterfox"),
        ("librewolf", "LibreWolf"),
    ];

    for (needle, label) in BROWSERS {
        // Avoid matching `electron` or `cef` directories that happen to contain "chromium"
        if *needle == "chromium"
            && (exe_norm.contains("chromium embedded") || exe_norm.contains("electron"))
        {
            continue;
        }
        if name_low == *needle
            || (name_low.starts_with(needle) && !name_low.contains("helper-cef"))
            || exe_norm.contains(&format!("/{needle}"))
        {
            return Some((*label).to_string());
        }
    }
    None
}

fn upgrade_engine(current: EngineKind, candidate: EngineKind) -> EngineKind {
    if candidate.priority() > current.priority() {
        candidate
    } else {
        current
    }
}

fn inspect_exe_neighborhood(
    exe_path: &Path,
    engine: &mut EngineKind,
    confidence: &mut Confidence,
    version: &mut Option<EngineVersion>,
    evidence: &mut Vec<Evidence>,
) {
    // macOS bundle check
    if let Some((bundle_root, _)) = extract_macos_bundle_root(exe_path) {
        let electron_fw = bundle_root.join("Contents/Frameworks/Electron Framework.framework");
        if electron_fw.exists() {
            *engine = upgrade_engine(*engine, EngineKind::Electron);
            *confidence = Confidence::Certain;
            evidence.push(Evidence {
                signal: "Electron Framework bundle".to_string(),
                detail: electron_fw.display().to_string(),
            });
            if version.is_none() {
                let plist = electron_fw.join("Versions/A/Resources/Info.plist");
                if let Ok(content) = fs::read_to_string(plist)
                    && let Some(raw) = parse_plist_bundle_version(&content)
                {
                    *version = Some(build_electron_version(&raw));
                }
            }
        }
        let cef_fw = bundle_root.join("Contents/Frameworks/Chromium Embedded Framework.framework");
        if cef_fw.exists() {
            *engine = upgrade_engine(*engine, EngineKind::Cef);
            *confidence = Confidence::Certain;
            evidence.push(Evidence {
                signal: "CEF Framework bundle".to_string(),
                detail: cef_fw.display().to_string(),
            });
        }
        let nw_fw = bundle_root.join("Contents/Frameworks/nwjs Framework.framework");
        if nw_fw.exists() {
            *engine = upgrade_engine(*engine, EngineKind::NwJs);
            *confidence = Confidence::Certain;
            evidence.push(Evidence {
                signal: "NW.js Framework bundle".to_string(),
                detail: nw_fw.display().to_string(),
            });
        }
        for asar in ["app.asar", "default_app.asar", "electron.asar"] {
            let p = bundle_root.join("Contents/Resources").join(asar);
            if p.exists() {
                *engine = upgrade_engine(*engine, EngineKind::Electron);
                *confidence = Confidence::Certain;
                evidence.push(Evidence {
                    signal: "Electron ASAR archive".to_string(),
                    detail: p.display().to_string(),
                });
                break;
            }
        }
    }

    // Sibling filesystem inspection (Linux & Windows)
    let Some(dir) = exe_path.parent() else {
        return;
    };
    inspect_directory_markers(dir, engine, confidence, version, evidence);
}

/// Inspect an application install directory for Electron, CEF, NW.js, or WebView2 artifacts.
pub fn inspect_directory_markers(
    dir: &Path,
    engine: &mut EngineKind,
    confidence: &mut Confidence,
    version: &mut Option<EngineVersion>,
    evidence: &mut Vec<Evidence>,
) {
    // Electron markers
    let asar_candidates = [
        dir.join("resources/app.asar"),
        dir.join("resources/default_app.asar"),
        dir.join("resources/electron.asar"),
        dir.join("app.asar"),
    ];
    for asar in &asar_candidates {
        if asar.exists() {
            *engine = upgrade_engine(*engine, EngineKind::Electron);
            *confidence = Confidence::Certain;
            evidence.push(Evidence {
                signal: "Electron ASAR archive".to_string(),
                detail: asar.display().to_string(),
            });
            break;
        }
    }

    let electron_license = dir.join("LICENSE.electron.txt");
    if electron_license.exists() {
        *engine = upgrade_engine(*engine, EngineKind::Electron);
        *confidence = Confidence::Certain;
        evidence.push(Evidence {
            signal: "Electron license artifact".to_string(),
            detail: electron_license.display().to_string(),
        });
    }

    // Composite Chromium snapshot check (for Electron binaries that rename ASARs)
    if dir.join("chrome_100_percent.pak").exists()
        && (dir.join("v8_context_snapshot.bin").exists() || dir.join("snapshot_blob.bin").exists())
        && *engine == EngineKind::Native
    {
        if dir.join("resources").is_dir() && dir.join("version").exists() {
            *engine = EngineKind::Electron;
            *confidence = Confidence::High;
            evidence.push(Evidence {
                signal: "Chromium snapshot + resources".to_string(),
                detail: dir.display().to_string(),
            });
        } else {
            *engine = EngineKind::Cef;
            *confidence = Confidence::Medium;
            evidence.push(Evidence {
                signal: "Bundled Chromium pak/snapshot".to_string(),
                detail: dir.display().to_string(),
            });
        }
    }

    // Extract Electron version from `version` sibling file when Electron is detected
    if *engine == EngineKind::Electron && version.is_none() {
        let ver_path = dir.join("version");
        if ver_path.is_file()
            && let Ok(raw) = fs::read_to_string(&ver_path)
        {
            let trimmed = raw.trim().trim_start_matches('v');
            if !trimmed.is_empty() && trimmed.len() <= 24 {
                *version = Some(build_electron_version(trimmed));
            }
        }
    }

    // CEF markers
    for cef_file in [
        "libcef.so",
        "libcef.dll",
        "cef.pak",
        "cef_100_percent.pak",
        "cef_sandbox.lib",
    ] {
        let p = dir.join(cef_file);
        if p.exists() {
            *engine = upgrade_engine(*engine, EngineKind::Cef);
            *confidence = Confidence::Certain;
            evidence.push(Evidence {
                signal: "CEF runtime artifact".to_string(),
                detail: p.display().to_string(),
            });
            break;
        }
    }

    // NW.js markers
    for nw_file in ["libnw.so", "nw.dll", "nw_100_percent.pak"] {
        let p = dir.join(nw_file);
        if p.exists() {
            *engine = upgrade_engine(*engine, EngineKind::NwJs);
            *confidence = Confidence::Certain;
            evidence.push(Evidence {
                signal: "NW.js runtime artifact".to_string(),
                detail: p.display().to_string(),
            });
            break;
        }
    }

    // WebView2 loader DLL
    for wv2_file in ["WebView2Loader.dll", "EmbeddedBrowserWebView.dll"] {
        let p = dir.join(wv2_file);
        if p.exists() && *engine == EngineKind::Native {
            *engine = EngineKind::WebView2;
            *confidence = Confidence::High;
            evidence.push(Evidence {
                signal: "WebView2 loader DLL".to_string(),
                detail: p.display().to_string(),
            });
            break;
        }
    }
}

/// Build an `EngineVersion` for Electron and evaluate EOL status against current supported major.
pub fn build_electron_version(raw: &str) -> EngineVersion {
    let clean = raw.trim().trim_start_matches('v').to_string();
    let major = clean.split('.').next().and_then(|s| s.parse::<u32>().ok());
    let is_eol = major.is_some_and(|m| m > 0 && m < MIN_SUPPORTED_ELECTRON_MAJOR);
    EngineVersion {
        raw: clean,
        major,
        is_eol,
    }
}
