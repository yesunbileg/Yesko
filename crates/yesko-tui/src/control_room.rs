//! Application adapter for the native owner terminal.
//! The local dashboard can request a verified owner-managed engine restart.
//! It never starts an arbitrary service or runs a shell; approval state changes only by explicit local owner selection.
use std::path::Path;

#[cfg(target_os = "linux")]
mod connection;
#[cfg(target_os = "linux")]
mod lifecycle;
#[cfg(target_os = "linux")]
mod status;
#[cfg(target_os = "linux")]
mod tty;
#[cfg(target_os = "linux")]
mod tunnel;

#[cfg(target_os = "linux")]
pub fn run(
    root: &Path,
    web_state: Option<&Path>,
    secure_state: Option<&Path>,
) -> std::io::Result<()> {
    tty::run(root, web_state, secure_state)
}

/// `Yesko ctl`: the control room's actions without the terminal view.
#[cfg(target_os = "linux")]
pub fn cli(args: &[String]) -> Result<(), String> {
    tty::cli::run(args)
}

#[cfg(not(target_os = "linux"))]
pub fn cli(_args: &[String]) -> Result<(), String> {
    Err("the control room requires Linux".into())
}

#[cfg(not(target_os = "linux"))]
pub fn run(
    _root: &Path,
    _web_state: Option<&Path>,
    _secure_state: Option<&Path>,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the control room requires a Linux interactive terminal",
    ))
}
