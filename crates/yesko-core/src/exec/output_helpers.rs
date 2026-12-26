//! Typed equivalents of the Omni output and execution helpers. Wire fault
//! serialization and artifact reference lookup remain caller responsibilities.

use crate::exec::{Capture, CommandResult, Outcome, OMNI_MAX_BYTES, OMNI_MAX_LINES};
use std::{error::Error, fmt};

/// A complete capture is required before attempting JSON decoding.
#[derive(Debug)]
pub enum CompleteJsonError {
    OutputLimit {
        limit_bytes: usize,
        limit_lines: usize,
    },
    IncompleteCapture,
    UnsupportedCapture,
    InvalidJson(serde_json::Error),
}

impl CompleteJsonError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::OutputLimit { .. } => "output_limit",
            Self::IncompleteCapture => "incomplete_capture",
            Self::UnsupportedCapture => "unsupported_capture",
            Self::InvalidJson(_) => "invalid_json",
        }
    }
}

impl fmt::Display for CompleteJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputLimit {
                limit_bytes,
                limit_lines,
            } => write!(
                f,
                "Command output exceeded the capture limit ({limit_bytes} bytes or {limit_lines} lines); narrow the request."
            ),
            Self::IncompleteCapture => f.write_str("Command output is not complete."),
            Self::UnsupportedCapture => f.write_str("JSON decoding requires a merged capture."),
            // Do not embed potentially sensitive output in a diagnostic.
            Self::InvalidJson(_) => f.write_str("Command output is not valid JSON."),
        }
    }
}

impl Error for CompleteJsonError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidJson(error) => Some(error),
            _ => None,
        }
    }
}

/// Parse the retained merged bytes, independently of exit status. Call
/// `require_ok` separately when a successful command is required.
/// Strict UTF-8 JSON is supported; an optional UTF-8 BOM is accepted.
/// The caller supplies artifact-backed bytes through the result adapter.
pub fn complete_json(result: &CommandResult) -> Result<serde_json::Value, CompleteJsonError> {
    if result.capture != Capture::Merged {
        return Err(CompleteJsonError::UnsupportedCapture);
    }
    if result.truncated {
        return Err(CompleteJsonError::OutputLimit {
            limit_bytes: OMNI_MAX_BYTES,
            limit_lines: OMNI_MAX_LINES,
        });
    }
    let bytes = result
        .complete_output()
        .map_err(|_| CompleteJsonError::IncompleteCapture)?;
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    serde_json::from_slice(bytes).map_err(CompleteJsonError::InvalidJson)
}

/// Borrow the original result rather than copying retained command output.
/// Consumers can map `code` and `result` to their registry fault envelope.
#[derive(Debug)]
pub struct CommandFault<'a> {
    pub code: &'static str,
    pub result: &'a CommandResult,
}

impl fmt::Display for CommandFault<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Backend command did not succeed. ({})", self.code)
    }
}

impl Error for CommandFault<'_> {}

/// Source-compatible status names for the non-elevated runner outcomes.
pub fn require_ok(result: &CommandResult) -> Result<&CommandResult, CommandFault<'_>> {
    let code = match result.outcome {
        Outcome::Ok => return Ok(result),
        Outcome::Failed => "failed",
        Outcome::Timeout => "timeout",
        Outcome::Cancelled => "cancelled",
        Outcome::TimeoutPending => "timeout_pending",
        Outcome::CancellationPending => "cancellation_pending",
        Outcome::BackendError => "backend_error",
    };
    Err(CommandFault { code, result })
}
