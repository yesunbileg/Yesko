use crate::events_runtime::{Fault, Result, State};
use serde_json::Value;
use std::sync::Mutex;

pub const MAX_BYTES: usize = 100_000;
pub const MAX_LINES: usize = 1_000;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OutputStats {
    pub truncated: bool,
    pub captured_bytes: usize,
    pub captured_lines: usize,
    pub dropped_bytes: usize,
    pub total_bytes: usize,
}
pub struct OutputBudget {
    max_bytes: usize,
    max_lines: usize,
    stats: Mutex<OutputStats>,
}
impl Default for OutputBudget {
    fn default() -> Self {
        Self::new(MAX_BYTES, MAX_LINES)
    }
}
impl OutputBudget {
    pub fn new(max_bytes: usize, max_lines: usize) -> Self {
        Self {
            max_bytes,
            max_lines,
            stats: Mutex::new(OutputStats::default()),
        }
    }
    pub fn stats(&self) -> OutputStats {
        *self.stats.lock().expect("output budget poisoned")
    }
    /// Caller must continue draining after truncation.
    pub fn take<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        let mut s = self.stats.lock().expect("output budget poisoned");
        s.total_bytes = s.total_bytes.saturating_add(data.len());
        if data.is_empty() {
            return data;
        }
        let room = self.max_bytes - s.captured_bytes;
        let mut lines = self.max_lines - s.captured_lines;
        let mut end = if s.truncated || lines == 0 {
            0
        } else {
            data.len().min(room)
        };
        for (i, b) in data[..end].iter().enumerate() {
            if *b == b'\n' {
                lines -= 1;
                if lines == 0 {
                    end = i + 1;
                    break;
                }
            }
        }
        s.captured_bytes += end;
        s.captured_lines = self.max_lines - lines;
        s.dropped_bytes = s.dropped_bytes.saturating_add(data.len() - end);
        s.truncated |= end < data.len();
        &data[..end]
    }
}
pub fn complete_output(state: &State, result: &Value, what: &str) -> Result<Vec<u8>> {
    if result.get("truncated").and_then(Value::as_bool) == Some(true) {
        let mut fault = Fault::new("output_limit", format!("{what} exceeded the capture limit ({MAX_BYTES} bytes or {MAX_LINES} lines); narrow the request."));
        fault
            .details
            .insert("limit_bytes".into(), serde_json::json!(MAX_BYTES));
        fault
            .details
            .insert("limit_lines".into(), serde_json::json!(MAX_LINES));
        fault
            .details
            .insert("truncated".into(), serde_json::json!(true));
        if let Some(id) = result
            .get("output")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            fault.details.insert("output".into(), serde_json::json!(id));
        }
        return Err(fault);
    }
    if let Some(id) = result
        .get("output")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return state.read_complete(id);
    }
    Ok(result
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .as_bytes()
        .to_vec())
}
pub fn complete_json(state: &State, result: &Value, what: &str) -> Result<Value> {
    Ok(serde_json::from_slice(&complete_output(
        state, result, what,
    )?)?)
}
