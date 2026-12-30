use crate::model::AlternativeHint;

/// Honest, conservative lighter-weight alternatives for commonly bundled apps.
/// Returns `None` rather than guessing or promoting unverified apps.
pub fn lookup_alternative(display_name: &str) -> Option<AlternativeHint> {
    let key = display_name.to_ascii_lowercase();
    let (suggestion, note) = if key.contains("discord") {
        (
            "Web PWA in your browser (or Vesktop/Equibop)",
            "Avoids a dedicated Chromium instance when a browser is already open.",
        )
    } else if key.contains("slack") {
        (
            "Slack Web PWA in your existing browser",
            "Shares your browser process instead of running a separate Electron stack.",
        )
    } else if key.contains("teams") {
        (
            "Teams in your browser tab / PWA",
            "Drops the separate Edge WebView2 process tree.",
        )
    } else if key.contains("whatsapp") {
        (
            "WhatsApp Web PWA",
            "Official web client without separate WebView2/Electron overhead.",
        )
    } else if key.contains("spotify") {
        (
            "Web Player, spotatui, or psst",
            "Replaces bundled CEF runtime (~400-600 MB) with browser tab or native client.",
        )
    } else if key.contains("visual studio code") || key == "vscode" || key == "code" {
        (
            "Zed, Helix, Neovim, or Sublime Text",
            "Native editors start instantly and avoid Electron extension-host overhead.",
        )
    } else if key.contains("cursor") {
        (
            "Zed, Helix, or CLI coding agents",
            "Editor runs a VS Code Electron fork plus extra extension workers.",
        )
    } else if key.contains("obsidian") {
        (
            "Plain Markdown + native editor (Zed / Neovim / iA Writer)",
            "Vaults are ordinary .md files on disk with zero lock-in.",
        )
    } else if key.contains("notion") {
        (
            "Notion in browser tab / PWA",
            "Electron wrapper adds minimal capability over the web app.",
        )
    } else if key.contains("figma") {
        (
            "Figma Web (WASM)",
            "Runs the exact same Rust/WASM canvas inside your existing browser.",
        )
    } else if key.contains("postman") {
        (
            "Bruno, curl/httpie, or Yaak",
            "Local-first API clients avoid Electron bloat and mandatory cloud login.",
        )
    } else if key.contains("steam") {
        (
            "steam -silent / Small Mode / CLI launcher",
            "Disables idle Chromium store/library web helper tabs.",
        )
    } else if key.contains("outlook") {
        (
            "Outlook Web PWA or Thunderbird / Apple Mail",
            "New Outlook wraps the web app in Edge WebView2.",
        )
    } else if key.contains("element") {
        (
            "Element Web PWA or Cinny / Gomuks",
            "Lighter Matrix clients without bundled Electron.",
        )
    } else if key.contains("signal") {
        (
            "Signal Desktop (required for E2EE history)",
            "Close to tray when idle; no official lightweight web client exists.",
        )
    } else if key.contains("tidal") {
        (
            "TIDAL Web Player",
            "Replaces bundled Electron runtime with an existing browser tab.",
        )
    } else {
        return None;
    };

    Some(AlternativeHint {
        suggestion: suggestion.to_string(),
        note: note.to_string(),
    })
}
