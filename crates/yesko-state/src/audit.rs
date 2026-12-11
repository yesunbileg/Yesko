//! Linux/Unix audit storage and row construction. Callers own authorization,
//! effect boundaries and dispatch; a journal is not a security guard.
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    sync::OnceLock,
};

pub const UD_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const OMNI_MAX_BYTES: u64 = 8 * 1024 * 1024;
const MASK: &str = "[REDACTED]";

fn secret_name(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)api[_-]?key|private[_-]?key|client[_-]?key|token|password|passwd|secret|credential|authorization|cookie").unwrap()).is_match(s)
}

/// Redact before applying any size limit. Known secrets are caller-supplied;
/// `environment_secrets` provides the legacy environment-name filter.
pub fn redact(text: &str, secrets: &[String]) -> String {
    static RULES: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let rules = RULES.get_or_init(|| [
        (r"(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)", "[REDACTED PRIVATE KEY]"),
        (r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|AKIA[A-Z0-9]{16})\b", MASK),
        (r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", MASK),
        (r"(?i)(https?://)[^\s/@:]+:[^\s/@]+@", "${1}[REDACTED]@"),
        (r"(?i)(\b(?:Authorization|Proxy-Authorization)\s*[:=]\s*)(?:Bearer|Basic)\s+[A-Za-z0-9+/_=.-]+", "${1}[REDACTED]"),
        (r"(?i)(\b(?:Cookie|Set-Cookie)\s*:\s*)[^\r\n]+", "${1}[REDACTED]"),
        (r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9+/_=.-]+", "${1} [REDACTED]"),
        (r#"(?i)([A-Za-z0-9_-]*(?:api[_-]?key|private[_-]?key|client[_-]?key|token|password|passwd|secret|credential|authorization|cookie)[A-Za-z0-9_-]*["']?\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s&,;]+)"#, "${1}[REDACTED]"),
        (r#"(?i)(--?[\w-]*(?:api[_-]?key|private[_-]?key|client[_-]?key|token|password|passwd|secret|credential)[\w-]*\s+)(?:"[^"\n]*"|'[^'\n]*'|[^\s;]+)"#, "${1}[REDACTED]"),
    ].into_iter().map(|(p,r)| (Regex::new(p).unwrap(),r)).collect());
    let mut known: Vec<_> = secrets.iter().filter(|s| s.chars().count() >= 8).collect();
    known.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut result = text.to_owned();
    for secret in known {
        result = result.replace(secret.as_str(), MASK);
    }
    for (regex, replacement) in rules {
        result = regex.replace_all(&result, *replacement).into_owned();
    }
    result
}

pub fn environment_secrets() -> Vec<String> {
    std::env::vars_os()
        .filter_map(|(k, v)| {
            if secret_name(&k.to_string_lossy()) {
                v.into_string().ok()
            } else {
                None
            }
        })
        .collect()
}
fn as_text(v: &Value) -> String {
    v.as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| v.to_string())
}
fn clean(s: &str, limit: usize, secrets: &[String], truncated: &mut bool) -> String {
    let s = redact(s, secrets);
    let mut chars = s.chars();
    let out: String = chars.by_ref().take(limit).collect();
    *truncated |= chars.next().is_some();
    out
}
fn flag(v: &Value) -> bool {
    v.as_bool().unwrap_or(false)
}
fn string(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

/// Construct UD schemaVersion 2 from an event, tool args and already-decoded
/// command response. Non-command payloads and successful output are omitted.
/// An MCP adapter must decode the text response and pass returned errors here.
pub fn audit_row(
    event: &Value,
    args: &Value,
    response: Option<&Value>,
    error: Option<&Value>,
    secrets: &[String],
) -> Value {
    let mut known = environment_secrets();
    known.extend_from_slice(secrets);
    let mut truncated = false;
    let tool = string(&event["tool"]);
    let status = string(&event["status"]);
    let mut row = json!({"schemaVersion":2,"id":event["id"].as_str(),"tool":tool,"status":status,
        "reason":event["reason"].as_str().filter(|s| !s.is_empty()),"at":event["startedAt"].as_str(),"durationMs":event["durationMs"].as_f64(),
        "mayHavePartiallyCompleted":flag(&event["mayHavePartiallyCompleted"])});
    for key in ["id", "tool", "status", "reason", "at"] {
        if let Some(s) = row[key].as_str() {
            let c = clean(s, 2048, &known, &mut truncated);
            row[key] = json!(c);
        }
    }
    let mut details = Map::new();
    if matches!(tool, "run_command" | "run_long_command" | "process_start") {
        details.insert(
            "command".into(),
            json!(clean(string(&args["command"]), 256, &known, &mut truncated)),
        );
        let mut values = Vec::new();
        let mut budget = 4096usize;
        let mut hide_next = false;
        if let Some(items) = args["args"].as_array() {
            truncated |= items.len() > 64;
            for item in items.iter().take(64) {
                if budget == 0 {
                    truncated = true;
                    break;
                }
                let raw = as_text(item);
                let out = if hide_next {
                    MASK.chars().take(budget).collect::<String>()
                } else {
                    clean(&raw, budget.min(1024), &known, &mut truncated)
                };
                if hide_next && budget < MASK.len() {
                    truncated = true;
                }
                budget -= out.chars().count();
                values.push(json!(out));
                hide_next = raw.starts_with('-')
                    && raw
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    && secret_name(&raw);
            }
        }
        details.insert("args".into(), json!(values));
        details.insert(
            "cwd".into(),
            json!(clean(
                args["cwd"].as_str().unwrap_or("."),
                1024,
                &known,
                &mut truncated
            )),
        );
        if args["timeoutMs"].is_number() {
            details.insert("timeoutMs".into(), args["timeoutMs"].clone());
        }
    }
    if tool == "run_command" {
        if let Some(r) = response.filter(|v| v.is_object()) {
            details.insert(
                "exitCode".into(),
                if r["code"].is_number() {
                    r["code"].clone()
                } else {
                    Value::Null
                },
            );
            details.insert(
                "signal".into(),
                if let Some(s) = r["signal"].as_str() {
                    json!(clean(s, 80, &known, &mut truncated))
                } else {
                    Value::Null
                },
            );
            for key in ["timedOut", "requestInterrupted"] {
                details.insert(key.into(), json!(flag(&r[key])));
            }
            if status != "succeeded" {
                for key in ["stdout", "stderr"] {
                    details.insert(
                        key.into(),
                        json!(clean(string(&r[key]), 4096, &known, &mut truncated)),
                    );
                }
                details.insert("outputTruncated".into(), json!(flag(&r["truncated"])));
            } else if flag(&r["truncated"]) {
                details.insert("outputTruncated".into(), json!(true));
            }
        }
    }
    if let Some(e) = error {
        let msg = e.get("message").map(as_text).unwrap_or_else(|| as_text(e));
        let mut err = json!({"message":clean(&msg,2048,&known,&mut truncated)});
        if let Some(name) = e.get("name").and_then(Value::as_str) {
            err["name"] = json!(clean(name, 80, &known, &mut truncated));
        }
        details.insert("error".into(), err);
    }
    if !details.is_empty() {
        row["diagnostics"] = Value::Object(details);
    }
    if truncated {
        row["diagnosticsTruncated"] = json!(true);
    }
    row
}

/// Fail closed: nested text is digested regardless of type by default.
pub fn journal_redact(v: &Value, secrets: &[String]) -> Value {
    journal_redact_mode(v, secrets, false)
}

pub fn journal_redact_mode(v: &Value, secrets: &[String], text_recorded: bool) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| {
                    let value = if k == "text" && !text_recorded {
                        let s = as_text(v);
                        let digest = format!("{:x}", Sha256::digest(s.as_bytes()));
                        json!({"redacted":true,"chars":s.chars().count(),"sha256":&digest[..12]})
                    } else if secret_name(k) {
                        json!(MASK)
                    } else {
                        journal_redact_mode(v, secrets, text_recorded)
                    };
                    (redact(k, secrets), value)
                })
                .collect(),
        ),
        Value::Array(items) => {
            let mut hide_next = false;
            Value::Array(
                items
                    .iter()
                    .map(|v| {
                        if hide_next {
                            hide_next = false;
                            return json!(MASK);
                        }
                        // Match the separate-argument credential flags handled by audit_row.
                        hide_next = v.as_str().is_some_and(|s| {
                            s.starts_with('-')
                                && s.chars()
                                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                                && secret_name(s)
                        });
                        journal_redact_mode(v, secrets, text_recorded)
                    })
                    .collect(),
            )
        }
        Value::String(s) => json!(redact(s, secrets)),
        _ => v.clone(),
    }
}

/// Omni v1 tool record; reserve sequence at issue time and append at completion.
/// Timestamp, dry-run state, outcome, origin and parent are supplied by runtime.
#[allow(clippy::too_many_arguments)]
pub fn journal_row(
    seq: u64,
    ts: &str,
    kind: &str,
    tool: &str,
    args: &Value,
    outcome: &str,
    ms: f64,
    result: Option<&str>,
    error: Option<&str>,
    parent: Option<u64>,
    dry: bool,
    origin: Option<&str>,
    source: Option<&str>,
    secrets: &[String],
) -> Value {
    let mut known = environment_secrets();
    known.extend_from_slice(secrets);
    let mut cut = false;
    let mut row = json!({"v":1,"seq":seq,"ts":clean(ts,80,&known,&mut cut),"kind":clean(kind,80,&known,&mut cut),"tool":clean(tool,256,&known,&mut cut),"args":journal_redact(args,&known),"outcome":clean(outcome,80,&known,&mut cut),"ms":(ms*10.0).round()/10.0});
    if let Some(p) = parent {
        row["parent"] = json!(p);
    }
    if dry {
        row["dry"] = json!(true);
    }
    if let Some(s) = origin.filter(|s| !s.is_empty()) {
        row["by"] = json!(clean(s, 80, &known, &mut cut));
    }
    if let Some(s) = source.filter(|s| !s.is_empty()) {
        row["source"] = json!(clean(s, 80, &known, &mut cut));
    }
    if let Some(e) = error.filter(|s| !s.is_empty()) {
        row["error"] = json!(clean(e, 240, &known, &mut cut));
    } else if kind == "act" {
        let s = result
            .unwrap_or("")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let mut shortened = false;
        let mut s = clean(&s, 240, &known, &mut shortened);
        if shortened {
            s.push_str("...");
        }
        row["result"] = json!(s);
    }
    row
}
pub fn redacted_text(v: &Value) -> bool {
    flag(&v["redacted"])
}
pub const REPLAYABLE: &[&str] = &[
    "pointer",
    "keyboard",
    "click_ui",
    "hypr",
    "launch",
    "clipboard",
];
pub fn replayable(v: &Value) -> bool {
    v["kind"] == "act"
        && v["outcome"] == "ok"
        && v["tool"] != "sequence"
        && v["by"].as_str().unwrap_or("").is_empty()
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn sibling(p: &Path, suffix: &str) -> PathBuf {
    let mut name = p.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}
fn checked_file(path: &Path, create: bool, write: bool, append: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(write)
        .append(append)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(invalid("audit target must be a singly linked regular file"));
    }
    if write {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}
fn lock(file: &File) -> io::Result<()> {
    loop {
        // SAFETY: file owns a valid descriptor throughout this call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}
fn read_rows(path: &Path) -> io::Result<Vec<Value>> {
    let file = match checked_file(path, false, false, false) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut rows = Vec::new();
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if let Ok(v) = serde_json::from_slice::<Value>(&line) {
            if v.is_object() {
                rows.push(v);
            }
        }
    }
    Ok(rows)
}

/// Two-generation JSONL writer. All cooperating instances use a stable lock
/// file for serialization (including rotation and persistent sequence issue).
/// Use only a dedicated, trusted audit directory; hostile ancestor replacement
/// and non-cooperating writers are outside this path-based implementation.
pub struct AuditWriter {
    target: PathBuf,
    max_bytes: u64,
}
impl AuditWriter {
    pub fn new(target: impl AsRef<Path>, max_bytes: u64) -> io::Result<Self> {
        let target = target.as_ref().to_path_buf();
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| invalid("audit requires dedicated directory"))?;
        if !parent.exists() {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        let meta = fs::symlink_metadata(parent)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(invalid("invalid audit directory"));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(invalid("audit directory must already be private (0700)"));
        }
        Ok(Self { target, max_bytes })
    }
    fn acquire(&self) -> io::Result<File> {
        let f = checked_file(&sibling(&self.target, ".lock"), true, true, false)?;
        lock(&f)?;
        Ok(f)
    }
    pub fn append(&self, row: &Value) -> io::Result<()> {
        if !row.is_object() {
            return Err(invalid("audit row must be object"));
        }
        let mut line = serde_json::to_vec(row).map_err(io::Error::other)?;
        line.push(b'\n');
        let len = line.len() as u64;
        if self.max_bytes != 0 && len > self.max_bytes {
            return Err(invalid("audit row exceeds file limit"));
        }
        let _lock = self.acquire()?;
        self.append_locked(&line)
    }
    fn append_locked(&self, line: &[u8]) -> io::Result<()> {
        let len = line.len() as u64;
        if self.max_bytes != 0 && len > self.max_bytes {
            return Err(invalid("audit row exceeds file limit"));
        }
        let mut file = checked_file(&self.target, true, true, true)?;
        let size = file.metadata()?.len();
        // Separate a crash-torn last line from the new record.
        let mut separator = false;
        if size > 0 {
            file.seek(SeekFrom::End(-1))?;
            let mut last = [0];
            file.read_exact(&mut last)?;
            separator = last[0] != b'\n';
        }
        if self.max_bytes != 0
            && size
                .saturating_add(len)
                .saturating_add(if separator { 1 } else { 0 })
                > self.max_bytes
        {
            drop(file);
            let previous = sibling(&self.target, ".1");
            if let Ok(m) = fs::symlink_metadata(&previous) {
                if !m.is_file() || m.file_type().is_symlink() || m.nlink() != 1 {
                    return Err(invalid("invalid rotated audit file"));
                }
            }
            fs::rename(&self.target, previous)?;
            file = checked_file(&self.target, true, true, true)?;
            separator = false;
        }
        if separator {
            file.write_all(b"\n")?;
        }
        file.write_all(line)?;
        file.sync_all()?;
        Ok(())
    }
    pub fn history(&self) -> io::Result<Vec<Value>> {
        let _lock = self.acquire()?;
        self.history_locked()
    }
    fn history_locked(&self) -> io::Result<Vec<Value>> {
        let mut rows = read_rows(&sibling(&self.target, ".1"))?;
        rows.extend(read_rows(&self.target)?);
        Ok(rows)
    }
    pub fn reserve_seq(&self) -> io::Result<u64> {
        let _lock = self.acquire()?;
        self.reserve_seq_locked()
    }
    fn reserve_seq_locked(&self) -> io::Result<u64> {
        let mut f = checked_file(&sibling(&self.target, ".seq"), true, true, false)?;
        let mut raw = String::new();
        f.read_to_string(&mut raw)?;
        let counter = if raw.trim().is_empty() {
            0
        } else {
            raw.trim()
                .parse::<u64>()
                .map_err(|_| invalid("invalid journal sequence counter"))?
        };
        let mut highest = counter;
        // Recover from legacy logs even if no counter was created yet.
        if counter == 0 {
            for row in read_rows(&sibling(&self.target, ".1"))?
                .into_iter()
                .chain(read_rows(&self.target)?)
            {
                highest = highest.max(row["seq"].as_u64().unwrap_or(0));
            }
        }
        let next = highest
            .checked_add(1)
            .ok_or_else(|| invalid("journal sequence overflow"))?;
        f.seek(SeekFrom::Start(0))?;
        f.write_all(next.to_string().as_bytes())?;
        f.set_len(next.to_string().len() as u64)?;
        f.sync_all()?;
        Ok(next)
    }
}

/// Decode the legacy MCP envelope without recording arbitrary response bodies.
pub fn audit_mcp_row(
    event: &Value,
    args: &Value,
    response: Option<&Value>,
    error: Option<&Value>,
    secrets: &[String],
) -> Value {
    let text = response
        .and_then(|r| r["content"].as_array())
        .and_then(|items| items.iter().find(|item| item["type"] == "text"))
        .and_then(|item| item["text"].as_str());
    let decoded = if event["tool"] == "run_command" {
        text.and_then(|s| serde_json::from_str::<Value>(s).ok())
    } else {
        None
    };
    let returned_error = if response.is_some_and(|r| flag(&r["isError"])) {
        text.filter(|s| !s.is_empty()).map(|s| json!({"message":s}))
    } else {
        None
    };
    audit_row(
        event,
        args,
        decoded.as_ref(),
        error.or(returned_error.as_ref()),
        secrets,
    )
}

impl AuditWriter {
    pub fn ud(directory: impl AsRef<Path>) -> io::Result<Self> {
        Self::new(directory.as_ref().join("tool-history.jsonl"), UD_MAX_BYTES)
    }

    /// Bounded serialized page, oldest-to-newest among retained events. No partial row.
    pub fn history_page(&self, limit: usize, max_bytes: usize) -> io::Result<Value> {
        let _lock = self.acquire()?;
        let mut rows = std::collections::VecDeque::new();
        let mut used = serde_json::to_vec(&json!({"events":[],"truncated":false}))
            .map_err(io::Error::other)?
            .len();
        if used > max_bytes {
            return Err(invalid("history response budget too small"));
        }
        let mut truncated = false;
        for path in [sibling(&self.target, ".1"), self.target.clone()] {
            let file = match checked_file(&path, false, false, false) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let mut reader = BufReader::new(file);
            loop {
                // Bound each line before parsing. Drain any excess without allocating it.
                let mut line = Vec::new();
                let n = reader
                    .by_ref()
                    .take(max_bytes.saturating_add(1) as u64)
                    .read_until(b'\n', &mut line)?;
                if n == 0 {
                    break;
                }
                if n > max_bytes {
                    if !line.ends_with(b"\n") {
                        reader.skip_until(b'\n')?;
                    }
                    rows.clear();
                    used = serde_json::to_vec(&json!({"events":[],"truncated":false}))
                        .map_err(io::Error::other)?
                        .len();
                    truncated = true;
                    continue;
                }
                let Ok(row) = serde_json::from_slice::<Value>(&line) else {
                    continue;
                };
                if !row.is_object() {
                    continue;
                }
                let cost = serde_json::to_vec(&row).map_err(io::Error::other)?.len() + 1;
                while !rows.is_empty()
                    && (rows.len() >= limit || used.saturating_add(cost) > max_bytes)
                {
                    if let Some((_, size)) = rows.pop_front() {
                        used -= size;
                        truncated = true;
                    }
                }
                if limit == 0 || used.saturating_add(cost) > max_bytes {
                    truncated = true;
                    continue;
                }
                used += cost;
                rows.push_back((row, cost));
            }
        }
        Ok(
            json!({"events":rows.into_iter().map(|(row,_)| row).collect::<Vec<_>>(),"truncated":truncated}),
        )
    }

    /// Check CLI session deduplication, reserve sequence and append under one lock.
    pub(crate) fn append_session(&self, mut row: Value, dedup: bool) -> io::Result<()> {
        let _lock = self.acquire()?;
        if dedup {
            let rows = self.history_locked()?;
            if let Some(last) = rows
                .iter()
                .rev()
                .find(|r| r["kind"] == "session" && r["event"] == "start")
            {
                let mut a = last["mode"].clone();
                let mut b = row["mode"].clone();
                if let Some(m) = a.as_object_mut() {
                    m.remove("dry_run");
                }
                if let Some(m) = b.as_object_mut() {
                    m.remove("dry_run");
                }
                if last["source"] == row["source"] && last["version"] == row["version"] && a == b {
                    return Ok(());
                }
            }
        }
        row["seq"] = json!(self.reserve_seq_locked()?);
        let mut line = serde_json::to_vec(&row).map_err(io::Error::other)?;
        line.push(b'\n');
        self.append_locked(&line)
    }
}
