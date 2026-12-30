use serde::{Deserialize, Serialize};

use crate::format_gb_compact;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EngineKind {
    Electron,
    Cef,
    WebView2,
    NwJs,
    QtWebEngine,
    SystemWebView,
    ActualBrowser,
    Native,
}

impl EngineKind {
    /// Returns true for embedded browser engines bundled or injected into desktop apps
    /// (excludes standalone browsers and lightweight system webviews like Tauri).
    pub fn is_hidden_browser(&self) -> bool {
        matches!(
            self,
            Self::Electron | Self::Cef | Self::WebView2 | Self::NwJs | Self::QtWebEngine
        )
    }

    pub fn is_heavy_bundled(&self) -> bool {
        matches!(
            self,
            Self::Electron | Self::Cef | Self::NwJs | Self::QtWebEngine
        )
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Electron => "Electron",
            Self::Cef => "CEF",
            Self::WebView2 => "WebView2",
            Self::NwJs => "NW.js",
            Self::QtWebEngine => "QtWebEngine",
            Self::SystemWebView => "System WebView",
            Self::ActualBrowser => "Browser",
            Self::Native => "Native",
        }
    }

    pub fn badge_hex(&self) -> &'static str {
        match self {
            Self::Electron => "#E05A3F",
            Self::Cef => "#E09F3E",
            Self::WebView2 => "#4A8FE7",
            Self::NwJs => "#C97B3B",
            Self::QtWebEngine => "#D4825A",
            Self::SystemWebView => "#4F9D69",
            Self::ActualBrowser => "#8C857B",
            Self::Native => "#6B655D",
        }
    }

    pub fn priority(&self) -> u8 {
        match self {
            Self::ActualBrowser => 7,
            Self::Electron => 6,
            Self::Cef => 5,
            Self::NwJs => 4,
            Self::QtWebEngine => 3,
            Self::WebView2 => 2,
            Self::SystemWebView => 1,
            Self::Native => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Confidence {
    Medium,
    High,
    Certain,
}

impl Confidence {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Certain => "Certain",
            Self::High => "High",
            Self::Medium => "Medium",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub signal: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryMetricKind {
    Pss,
    PhysFootprint,
    PrivateWorkingSet,
    RssFallback,
}

impl MemoryMetricKind {
    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Pss => "PSS",
            Self::PhysFootprint => "phys_footprint",
            Self::PrivateWorkingSet => "Private WS",
            Self::RssFallback => "RSS (fallback)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryStats {
    pub physical_bytes: u64,
    pub unique_bytes: u64,
    pub rss_bytes: u64,
    pub swap_bytes: u64,
    pub metric: MemoryMetricKind,
}

impl Default for MemoryStats {
    fn default() -> Self {
        Self {
            physical_bytes: 0,
            unique_bytes: 0,
            rss_bytes: 0,
            swap_bytes: 0,
            metric: MemoryMetricKind::RssFallback,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessRole {
    Main,
    Renderer,
    Gpu,
    Utility,
    Network,
    Crashpad,
    Helper,
}

impl ProcessRole {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Main => "Main",
            Self::Renderer => "Renderer",
            Self::Gpu => "GPU",
            Self::Utility => "Utility",
            Self::Network => "Network",
            Self::Crashpad => "Crashpad",
            Self::Helper => "Helper",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessNode {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub exe_path: Option<String>,
    pub role: ProcessRole,
    pub memory: MemoryStats,
    pub cpu_percent: f32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineVersion {
    pub raw: String,
    pub major: Option<u32>,
    pub is_eol: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlternativeHint {
    pub suggestion: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppGroup {
    pub id: String,
    pub display_name: String,
    pub engine: EngineKind,
    pub version: Option<EngineVersion>,
    pub confidence: Confidence,
    pub evidence: Vec<Evidence>,
    pub processes: Vec<ProcessNode>,
    pub total_physical_bytes: u64,
    pub total_unique_bytes: u64,
    pub total_rss_bytes: u64,
    pub total_swap_bytes: u64,
    pub total_cpu_percent: f32,
    pub alternative: Option<AlternativeHint>,
    pub install_root: Option<String>,
    pub disk_bytes: Option<u64>,
}

impl AppGroup {
    pub fn version_display(&self) -> String {
        match &self.version {
            Some(v) => {
                if v.is_eol {
                    format!("{} {} (EOL)", self.engine.short_label(), v.raw)
                } else {
                    format!("{} {}", self.engine.short_label(), v.raw)
                }
            }
            None => match self.engine {
                EngineKind::WebView2 => "Edge WebView2".to_string(),
                EngineKind::SystemWebView => "OS WebView".to_string(),
                other => other.short_label().to_string(),
            },
        }
    }

    pub fn is_eol(&self) -> bool {
        self.version.as_ref().is_some_and(|v| v.is_eol)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskBundle {
    pub display_name: String,
    pub engine: EngineKind,
    pub version: Option<EngineVersion>,
    pub path: String,
    pub bundle_bytes: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SelfMetrics {
    pub binary_bytes: u64,
    pub ram_bytes: u64,
    pub scan_duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub os_label: String,
    pub arch: String,
    pub total_ram_bytes: u64,
    pub used_ram_bytes: u64,
    pub metric_label: String,
    pub rss_fallback_pids: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub version: String,
    pub system: SystemInfo,
    pub hidden_browsers: Vec<AppGroup>,
    pub system_webviews: Vec<AppGroup>,
    pub actual_browsers: Vec<AppGroup>,
    pub disk_bundles: Vec<DiskBundle>,
    pub self_metrics: SelfMetrics,
    pub is_demo: bool,
}

impl ScanReport {
    pub fn hidden_total_physical(&self) -> u64 {
        self.hidden_browsers
            .iter()
            .map(|g| g.total_physical_bytes)
            .sum()
    }

    pub fn hidden_total_unique(&self) -> u64 {
        self.hidden_browsers
            .iter()
            .map(|g| g.total_unique_bytes)
            .sum()
    }

    pub fn hidden_total_rss(&self) -> u64 {
        self.hidden_browsers.iter().map(|g| g.total_rss_bytes).sum()
    }

    pub fn hidden_process_count(&self) -> usize {
        self.hidden_browsers.iter().map(|g| g.processes.len()).sum()
    }

    pub fn actual_browser_total_physical(&self) -> u64 {
        self.actual_browsers
            .iter()
            .map(|g| g.total_physical_bytes)
            .sum()
    }

    pub fn system_webview_total_physical(&self) -> u64 {
        self.system_webviews
            .iter()
            .map(|g| g.total_physical_bytes)
            .sum()
    }

    pub fn hidden_ram_percent(&self) -> f64 {
        if self.system.total_ram_bytes == 0 {
            return 0.0;
        }
        (self.hidden_total_physical() as f64 / self.system.total_ram_bytes as f64) * 100.0
    }

    pub fn ratio_vs_actual_browser(&self) -> Option<f64> {
        let actual = self.actual_browser_total_physical();
        if actual == 0 {
            None
        } else {
            Some(self.hidden_total_physical() as f64 / actual as f64)
        }
    }

    pub fn top_actual_browser_name(&self) -> Option<&str> {
        self.actual_browsers
            .first()
            .map(|g| g.display_name.as_str())
    }

    pub fn total_disk_bundle_bytes(&self) -> u64 {
        self.disk_bundles.iter().map(|b| b.bundle_bytes).sum()
    }

    pub fn verdict_line(&self) -> String {
        let hidden = self.hidden_total_physical();
        if self.hidden_browsers.is_empty() {
            return "No hidden embedded Chromium/WebView2 apps detected right now.".to_string();
        }
        let actual = self.actual_browser_total_physical();
        if actual > 0 {
            let ratio = hidden as f64 / actual as f64;
            let browser_label = if self.actual_browsers.len() == 1 {
                self.actual_browsers[0].display_name.clone()
            } else {
                format!("{} standalone browsers", self.actual_browsers.len())
            };
            if ratio >= 1.05 {
                format!(
                    "Hidden web wrappers use {ratio:.1}x MORE RAM than {browser_label} ({}).",
                    format_gb_compact(actual)
                )
            } else {
                format!(
                    "Hidden web wrappers use {:.0}% as much RAM as {browser_label} ({}).",
                    ratio * 100.0,
                    format_gb_compact(actual)
                )
            }
        } else {
            format!(
                "Hidden web wrappers hold {} across {} apps ({:.1}% of RAM), with no standalone browser open.",
                format_gb_compact(hidden),
                self.hidden_browsers.len(),
                self.hidden_ram_percent()
            )
        }
    }

    /// Redact app names, file paths, and command/evidence path details for safe public sharing.
    pub fn anonymize(&mut self) {
        for (idx, g) in self.hidden_browsers.iter_mut().enumerate() {
            g.id = format!("hidden-{}", idx + 1);
            g.display_name = format!("Hidden App #{}", idx + 1);
            g.install_root = None;
            g.alternative = None;
            for ev in &mut g.evidence {
                ev.detail = redact_detail(&ev.signal);
            }
            for p in &mut g.processes {
                p.name = format!("{}-proc", p.role.label().to_lowercase());
                p.exe_path = None;
            }
        }
        for (idx, g) in self.system_webviews.iter_mut().enumerate() {
            g.id = format!("webview-{}", idx + 1);
            g.display_name = format!("WebView App #{}", idx + 1);
            g.install_root = None;
            g.alternative = None;
            for ev in &mut g.evidence {
                ev.detail = redact_detail(&ev.signal);
            }
            for p in &mut g.processes {
                p.name = format!("{}-proc", p.role.label().to_lowercase());
                p.exe_path = None;
            }
        }
        for (idx, g) in self.actual_browsers.iter_mut().enumerate() {
            g.id = format!("browser-{}", idx + 1);
            g.display_name = format!("Browser #{}", idx + 1);
            g.install_root = None;
            for ev in &mut g.evidence {
                ev.detail = redact_detail(&ev.signal);
            }
            for p in &mut g.processes {
                p.name = format!("{}-proc", p.role.label().to_lowercase());
                p.exe_path = None;
            }
        }
        for (idx, b) in self.disk_bundles.iter_mut().enumerate() {
            b.display_name = format!("Installed App #{}", idx + 1);
            b.path = "[redacted]".to_string();
        }
    }
}

fn redact_detail(signal: &str) -> String {
    format!("{signal} [path redacted]")
}
