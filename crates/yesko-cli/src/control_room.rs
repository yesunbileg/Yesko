//! Application adapter for the native owner terminal.
//! It does not start a server, run shell commands or write approval state.
use std::path::Path;

#[cfg(target_os = "linux")]
mod tty;

#[cfg(target_os = "linux")]
pub fn run(root: &Path, web_state: Option<&Path>) -> std::io::Result<()> {
    tty::run(root, web_state)
}

#[cfg(not(target_os = "linux"))]
pub fn run(_root: &Path, _web_state: Option<&Path>) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the control room requires a Linux interactive terminal",
    ))
}
