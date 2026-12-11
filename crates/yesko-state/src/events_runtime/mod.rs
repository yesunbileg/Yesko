pub mod events;
pub mod output;
pub mod retention;
mod state;
pub use state::State;

use std::{
    fmt, io,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug)]
pub struct Fault {
    pub code: &'static str,
    pub message: String,
    pub details: serde_json::Map<String, serde_json::Value>,
}
impl Fault {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: serde_json::Map::new(),
        }
    }
}
impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for Fault {}
impl From<rusqlite::Error> for Fault {
    fn from(_: rusqlite::Error) -> Self {
        Self::new("backend_error", "State database operation failed")
    }
}
impl From<io::Error> for Fault {
    fn from(_: io::Error) -> Self {
        Self::new("backend_error", "State filesystem operation failed")
    }
}
impl From<serde_json::Error> for Fault {
    fn from(_: serde_json::Error) -> Self {
        Self::new("backend_error", "Invalid state JSON")
    }
}
pub type Result<T> = std::result::Result<T, Fault>;
pub(crate) fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
pub(crate) fn artifact_id(s: &str) -> bool {
    s.len() == 17
        && s.starts_with('a')
        && s.as_bytes()[1..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}
