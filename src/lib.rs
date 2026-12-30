pub mod alternatives;
pub mod demo;
pub mod detect;
pub mod disk;
pub mod group;
pub mod model;
pub mod platform;
pub mod render;

/// Current stable Electron major version used for EOL checks (as of Dec 2026).
pub const CURRENT_ELECTRON_MAJOR: u32 = 45;

/// Electron supports the latest 3 major releases; anything strictly older is EOL.
pub const MIN_SUPPORTED_ELECTRON_MAJOR: u32 = 43;

/// Format byte counts consistently using binary-scaled GB/MB/KB labels (matching OS tools).
pub fn format_bytes(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GB", b / GIB)
    } else if b >= 100.0 * MIB {
        format!("{:.0} MB", b / MIB)
    } else if b >= MIB {
        format!("{:.1} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Format byte counts compactly for cards and tight table columns.
pub fn format_gb_compact(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.0} MB", b / MIB)
    } else {
        format!("{:.0} KB", b / 1024.0)
    }
}
