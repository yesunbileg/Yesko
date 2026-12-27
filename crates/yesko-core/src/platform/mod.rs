#![cfg(target_os = "linux")]
pub mod accessibility;
pub mod app_control;
pub mod background;
#[cfg(feature = "native-clipboard")]
pub mod clipboard;
pub mod dbus;
pub mod desktop_input;
pub mod file_identity;
pub mod file_ops;
pub mod hyprland;
pub mod image_preview;
pub mod screenshot;

/// WAYLAND_DISPLAY, or else the only wayland-N socket in the runtime directory.
/// Services started before the compositor do not inherit the variable.
pub(crate) fn wayland_display() -> Option<std::ffi::OsString> {
    use std::os::unix::fs::FileTypeExt;
    if let Some(value) = std::env::var_os("WAYLAND_DISPLAY").filter(|v| !v.is_empty()) {
        return Some(value);
    }
    let runtime = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
    if !runtime.is_absolute() {
        return None;
    }
    let mut found = std::fs::read_dir(runtime).ok()?.flatten().filter(|entry| {
        let name = entry.file_name();
        name.to_str()
            .and_then(|n| n.strip_prefix("wayland-"))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            && entry.file_type().is_ok_and(|t| t.is_socket())
    });
    let first = found.next()?.file_name();
    // Two compositors: refuse to guess.
    found.next().is_none().then_some(first)
}
