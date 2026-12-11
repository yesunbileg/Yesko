//! OmniMCP journal lifecycle. No effect dispatch or authorization occurs here.
use crate::audit::{
    environment_secrets, journal_redact_mode, journal_row, redact, replayable, AuditWriter,
    OMNI_MAX_BYTES, REPLAYABLE,
};
use serde_json::{json, Value};
use std::{
    fmt, io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

fn affirmative(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}
fn negative(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "" | "0" | "false" | "no" | "off"
    )
}

#[derive(Clone, Debug)]
pub struct JournalConfig {
    target: Option<PathBuf>,
    max_bytes: u64,
    mode: Value,
}
impl JournalConfig {
    pub fn from_lookup(
        mut lookup: impl FnMut(&str) -> Option<String>,
        home: Option<&Path>,
    ) -> io::Result<Self> {
        let raw = lookup("OMNIMCP_JOURNAL").unwrap_or_default();
        let raw = raw.trim();
        let missing_home = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal path requires home or XDG_STATE_HOME",
            )
        };
        let target = if negative(raw) {
            None
        } else if affirmative(raw) {
            let base = match lookup("XDG_STATE_HOME").filter(|s| !s.is_empty()) {
                Some(s) => PathBuf::from(s),
                None => home.ok_or_else(missing_home)?.join(".local/state"),
            };
            Some(base.join("omnimcp/journal.ndjson"))
        } else if raw == "~" || raw.starts_with("~/") {
            Some(
                home.ok_or_else(missing_home)?
                    .join(raw.strip_prefix("~/").unwrap_or("")),
            )
        } else if raw.starts_with('~') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "named-user home expansion unsupported",
            ));
        } else {
            let path = PathBuf::from(raw);
            Some(if path.is_absolute() {
                path
            } else {
                std::env::current_dir()?.join(path)
            })
        };
        let max_bytes = lookup("OMNIMCP_JOURNAL_MAX_BYTES")
            .and_then(|s| s.trim().parse::<i64>().ok())
            .map(|v| v.max(0) as u64)
            .unwrap_or(OMNI_MAX_BYTES);
        let mode = json!({
            "readonly":affirmative(&lookup("OMNIMCP_READONLY").unwrap_or_default()),
            "confine":lookup("OMNIMCP_CONFINE").filter(|s| !s.is_empty()),
            "auth_guard":lookup("OMNIMCP_AUTH_GUARD").unwrap_or_else(|| "1".into()),
            "strict":affirmative(&lookup("OMNIMCP_STRICT").unwrap_or_default()),
            "mark":affirmative(&lookup("OMNIMCP_MARK").unwrap_or_default()),
            "clipboard":affirmative(&lookup("OMNIMCP_CLIPBOARD").unwrap_or_default()),
            "dry_run":affirmative(&lookup("OMNIMCP_DRYRUN").unwrap_or_default()),
            "text_recorded":affirmative(&lookup("OMNIMCP_JOURNAL_TEXT").unwrap_or_default())
        });
        Ok(Self {
            target,
            max_bytes,
            mode,
        })
    }
    pub fn from_env() -> io::Result<Self> {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        Self::from_lookup(|k| std::env::var(k).ok(), home.as_deref())
    }
    pub fn path(&self) -> Option<&Path> {
        self.target.as_deref()
    }
    pub fn enabled(&self) -> bool {
        self.target.is_some()
    }
    pub fn dry_run(&self) -> bool {
        self.mode["dry_run"] == true
    }
    pub fn text_recorded(&self) -> bool {
        self.mode["text_recorded"] == true
    }
    pub fn refuse_if_dry(&self, what: &str) -> Result<(), DryRunError> {
        if self.dry_run() {
            Err(DryRunError(what.to_owned()))
        } else {
            Ok(())
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct DryRunError(String);
impl fmt::Display for DryRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "dry-run barrier: {} reached the real effect path; nothing delivered",
            self.0
        )
    }
}
impl std::error::Error for DryRunError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Refused,
    Error,
}
impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Refused => "refused",
            Self::Error => "error",
        }
    }
}

/// Explicit issue token. Pass its sequence to children instead of using a
/// thread-local parent that would misattribute concurrent async calls.
pub struct Issued {
    seq: Option<u64>,
    parent: Option<u64>,
    tool: String,
    kind: String,
    args: Value,
    started: Instant,
}
impl Issued {
    pub fn sequence(&self) -> Option<u64> {
        self.seq
    }
}

pub struct Journal {
    config: JournalConfig,
    origin: String,
    source: String,
    warned: AtomicBool,
}
impl Journal {
    pub fn new(config: JournalConfig, origin: &str, source: &str) -> Self {
        Self {
            config,
            origin: origin.into(),
            source: source.into(),
            warned: AtomicBool::new(false),
        }
    }
    pub fn config(&self) -> &JournalConfig {
        &self.config
    }
    pub fn had_write_failure(&self) -> bool {
        self.warned.load(Ordering::Relaxed)
    }
    fn warn_once(&self) {
        if !self.warned.swap(true, Ordering::Relaxed) {
            // Do not include the potentially sensitive path or raw error.
            eprintln!("OmniMCP: cannot write journal; recording unavailable");
        }
    }
    fn writer(&self) -> io::Result<Option<AuditWriter>> {
        self.config
            .path()
            .map(|p| AuditWriter::new(p, self.config.max_bytes))
            .transpose()
    }
    fn best_effort<T>(&self, result: io::Result<T>) -> Option<T> {
        match result {
            Ok(v) => Some(v),
            Err(_) => {
                self.warn_once();
                None
            }
        }
    }
    pub fn begin(&self, tool: &str, kind: &str, args: &Value, parent: Option<u64>) -> Issued {
        let seq = self
            .best_effort(
                self.writer()
                    .and_then(|w| w.map(|w| w.reserve_seq()).transpose()),
            )
            .flatten();
        let args = if seq.is_some() {
            journal_redact_mode(args, &environment_secrets(), self.config.text_recorded())
        } else {
            Value::Null
        };
        Issued {
            seq,
            parent,
            tool: tool.into(),
            kind: kind.into(),
            args,
            started: Instant::now(),
        }
    }
    pub fn complete(
        &self,
        issued: Issued,
        ts: &str,
        outcome: Outcome,
        result: Option<&str>,
        error: Option<&str>,
    ) {
        let Some(seq) = issued.seq else {
            return;
        };
        // The args have already been sanitized at issue time. Do not hash digests twice.
        let mut row = journal_row(
            seq,
            ts,
            &issued.kind,
            &issued.tool,
            &Value::Null,
            outcome.as_str(),
            issued.started.elapsed().as_secs_f64() * 1000.0,
            result,
            error,
            issued.parent,
            self.config.dry_run(),
            Some(&self.origin),
            Some(&self.source),
            &[],
        );
        row["args"] = issued.args;
        let _ = self.best_effort(self.writer().and_then(|w| match w {
            Some(w) => w.append(&row),
            None => Ok(()),
        }));
    }
    /// Preserve the caller's exact Result; journal I/O must never change it.
    /// The caller must perform authorization and call the dry-run barrier at its effect boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn record_call<T, E: fmt::Display>(
        &self,
        tool: &str,
        kind: &str,
        args: &Value,
        parent: Option<u64>,
        action: impl FnOnce() -> Result<T, E>,
        summarize: impl FnOnce(&T) -> Option<String>,
        is_refusal: impl FnOnce(&E) -> bool,
    ) -> Result<T, E> {
        let issued = self.begin(tool, kind, args, parent);
        let result = action();
        if issued.sequence().is_some() {
            let ts = utc_timestamp(SystemTime::now());
            match &result {
                Ok(value) => {
                    let summary = if kind == "act" {
                        summarize(value)
                    } else {
                        None
                    };
                    self.complete(issued, &ts, Outcome::Ok, summary.as_deref(), None);
                }
                Err(error) => {
                    let outcome = if is_refusal(error) {
                        Outcome::Refused
                    } else {
                        Outcome::Error
                    };
                    self.complete(issued, &ts, outcome, None, Some(&error.to_string()));
                }
            }
        }
        result
    }
    pub fn start(&self, ts: &str, version: &str, pid: u32) {
        let secrets = environment_secrets();
        let mut row = json!({"v":1,"ts":redact(ts,&secrets),"kind":"session","event":"start","pid":pid,"version":redact(version,&secrets),"mode":journal_redact_mode(&self.config.mode,&secrets,false)});
        if !self.source.is_empty() {
            row["source"] = json!(redact(&self.source, &secrets));
        }
        let _ = self.best_effort(self.writer().and_then(|w| match w {
            Some(w) => w.append_session(row, !self.source.is_empty()),
            None => Ok(()),
        }));
    }
    pub fn stop(&self, ts: &str, pid: u32) {
        let row = json!({"v":1,"ts":redact(ts,&environment_secrets()),"kind":"session","event":"stop","pid":pid});
        let _ = self.best_effort(self.writer().and_then(|w| match w {
            Some(w) => w.append_session(row, false),
            None => Ok(()),
        }));
    }
    pub fn history(&self) -> io::Result<Vec<Value>> {
        self.writer()?
            .map(|w| w.history())
            .transpose()
            .map(|v| v.unwrap_or_default())
    }
}

// UTC civil date conversion, integer arithmetic; no additional dependency.
fn utc_timestamp(now: SystemTime) -> String {
    let elapsed = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = elapsed.as_secs();
    let z = (seconds / 86400) as i64 + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60,
        elapsed.subsec_millis()
    )
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReplayPlanError {
    UnknownTool,
    MissingSequence,
    DuplicateSequence,
    InvalidArgs,
    RedactedText,
}
impl fmt::Display for ReplayPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid replay plan: {self:?}")
    }
}
impl std::error::Error for ReplayPlanError {}
fn contains_redacted_text(value: &Value) -> bool {
    match value {
        Value::Object(m) => m.iter().any(|(k, v)| {
            (k == "text" && crate::audit::redacted_text(v)) || contains_redacted_text(v)
        }),
        Value::Array(a) => a.iter().any(contains_redacted_text),
        _ => false,
    }
}
/// Validate the entire plan before returning any entries. Never dispatch effects.
/// A separate runtime must authorize every replayed call.
pub fn replay_plan(rows: &[Value]) -> Result<Vec<Value>, ReplayPlanError> {
    let mut planned = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for row in rows.iter().filter(|r| replayable(r)) {
        let tool = row["tool"].as_str().ok_or(ReplayPlanError::UnknownTool)?;
        if !REPLAYABLE.contains(&tool) {
            return Err(ReplayPlanError::UnknownTool);
        }
        let seq = row["seq"]
            .as_u64()
            .filter(|n| *n != 0)
            .ok_or(ReplayPlanError::MissingSequence)?;
        if !seen.insert(seq) {
            return Err(ReplayPlanError::DuplicateSequence);
        }
        if !row["args"].is_object() {
            return Err(ReplayPlanError::InvalidArgs);
        }
        if contains_redacted_text(&row["args"]) {
            return Err(ReplayPlanError::RedactedText);
        }
        planned.push((seq, row.clone()));
    }
    planned.sort_by_key(|(seq, _)| *seq);
    Ok(planned.into_iter().map(|(_, row)| row).collect())
}
