//! Linux worker-owned PTY runtime candidate and terminal input decoder.

#[path = "terminal_input.rs"]
mod terminal_input;
pub use terminal_input::{TerminalEvent, TerminalInput};

#[cfg(target_os = "linux")]
#[path = "pty.rs"]
mod pty;
#[cfg(target_os = "linux")]
pub use pty::{Error, PtyManager, PtyStart, PtyState, PtyStatus};
