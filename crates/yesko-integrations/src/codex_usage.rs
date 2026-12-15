//! Read-only Codex account usage via an independently spawned app-server.
use chrono::{DateTime, Local, Offset, Utc};
use chrono_tz::Tz;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CAPABILITY_ID: &str = "codex.usage";
pub const LEGACY_TOOL: &str = "codex_usage";
pub const READONLY: bool = true;
pub const IDEMPOTENT: bool = true;
pub const DEFAULT_TIMEOUT_S: f64 = 25.0;
pub const VERIFICATION: &str =
    "Native account/rateLimits/read; unavailable windows are not inferred.";
pub mod adapter;
const MAX_OUTPUT: usize = 1024 * 1024;

#[derive(Debug)]
struct UsageError {
    status: &'static str,
    message: &'static str,
}
impl UsageError {
    const fn new(status: &'static str, message: &'static str) -> Self {
        Self { status, message }
    }
}
type Result<T> = std::result::Result<T, UsageError>;
fn invalid() -> UsageError {
    UsageError::new("invalid_response", "Invalid Codex rate-limit fields.")
}
fn backend() -> UsageError {
    UsageError::new("backend_error", "Could not run the installed Codex CLI.")
}

#[derive(Debug)]
enum Zone {
    System,
    Named(Tz),
}
impl Zone {
    fn parse(name: &str) -> Result<Self> {
        if name.chars().count() > 100 {
            return Err(UsageError::new(
                "invalid_params",
                "timezone must be an IANA timezone or empty.",
            ));
        }
        if name.is_empty() {
            Ok(Self::System)
        } else {
            name.parse::<Tz>()
                .map(Self::Named)
                .map_err(|_| UsageError::new("invalid_params", "Unknown IANA timezone."))
        }
    }
    fn local_iso(&self, utc: DateTime<Utc>) -> Result<String> {
        match self {
            Self::System => iso(utc.with_timezone(&Local)),
            Self::Named(zone) => iso(utc.with_timezone(zone)),
        }
    }
}
fn iso<T: chrono::TimeZone>(dt: DateTime<T>) -> Result<String> {
    use chrono::{Datelike, Timelike};
    if !(1..=9999).contains(&dt.year()) {
        return Err(invalid());
    }
    let mut out = dt.naive_local().format("%Y-%m-%dT%H:%M:%S").to_string();
    let micros = dt.nanosecond() / 1_000;
    if micros != 0 {
        out.push_str(&format!(".{micros:06}"));
    }
    let offset = dt.offset().fix().local_minus_utc();
    let sign = if offset < 0 { '-' } else { '+' };
    let magnitude = offset.abs();
    out.push_str(&format!(
        "{sign}{:02}:{:02}",
        magnitude / 3600,
        magnitude / 60 % 60
    ));
    if magnitude % 60 != 0 {
        out.push_str(&format!(":{:02}", magnitude % 60));
    }
    Ok(out)
}
fn timestamp(seconds: f64) -> Result<DateTime<Utc>> {
    // Python datetime supports years 1..9999 and microseconds. Split before
    // rounding to avoid losing precision by multiplying large epoch seconds.
    if !(-62_135_596_800.0..253_402_300_800.0).contains(&seconds) {
        return Err(invalid());
    }
    let whole = seconds.floor();
    let micros = ((seconds - whole) * 1_000_000.0).round_ties_even() as u32;
    let carry = if micros == 1_000_000 { 1 } else { 0 };
    DateTime::from_timestamp(whole as i64 + carry, (micros % 1_000_000) * 1000).ok_or_else(invalid)
}
fn number(value: &Value) -> Result<f64> {
    value.as_f64().filter(|v| v.is_finite()).ok_or_else(invalid)
}
fn normalize(raw: &Value, zone: &Zone) -> Result<Value> {
    let obj = raw.as_object().ok_or_else(invalid)?;
    let mut buckets = match obj.get("rateLimitsByLimitId") {
        None | Some(Value::Null) => serde_json::Map::new(),
        Some(v) => {
            let map = v.as_object().ok_or_else(invalid)?;
            if map.len() > 100 {
                return Err(invalid());
            }
            map.clone()
        }
    };
    if let Some(fallback) = obj.get("rateLimits").filter(|v| !v.is_null()) {
        let map = fallback.as_object().ok_or_else(invalid)?;
        let key = match map.get("limitId") {
            None | Some(Value::Null) | Some(Value::Bool(false)) => "codex",
            Some(Value::String(s)) if s.is_empty() => "codex",
            Some(Value::Number(n)) if n.as_f64() == Some(0.0) => "codex",
            Some(Value::Array(a)) if a.is_empty() => "codex",
            Some(Value::Object(o)) if o.is_empty() => "codex",
            Some(v) => v.as_str().ok_or_else(invalid)?,
        };
        buckets
            .entry(key.to_owned())
            .or_insert_with(|| fallback.clone());
    }
    if buckets.is_empty() {
        return Err(UsageError::new(
            "unavailable",
            "Native account quota windows are unavailable.",
        ));
    }
    let mut limits = Vec::new();
    for (key, bucket) in buckets {
        if key.chars().count() > 200 {
            return Err(invalid());
        }
        let bucket = bucket.as_object().ok_or_else(invalid)?;
        let plan = bucket.get("planType").unwrap_or(&Value::Null);
        if !plan.is_null() && !plan.as_str().is_some_and(|s| s.chars().count() <= 100) {
            return Err(invalid());
        }
        let mut windows = Vec::new();
        for slot in ["primary", "secondary"] {
            let Some(window) = bucket.get(slot).filter(|v| !v.is_null()) else {
                continue;
            };
            let window = window.as_object().ok_or_else(invalid)?;
            let used = window.get("usedPercent").unwrap_or(&Value::Null);
            let used_number = number(used)?;
            if !(0.0..=100.0).contains(&used_number) {
                return Err(invalid());
            }
            let minutes = window.get("windowDurationMins").unwrap_or(&Value::Null);
            let kind = if minutes.is_null() {
                "other"
            } else {
                let n = number(minutes)?;
                if n <= 0.0 {
                    return Err(invalid());
                }
                if n == 300.0 {
                    "five_hour"
                } else if n == 10080.0 {
                    "weekly"
                } else {
                    "other"
                }
            };
            let reset = window.get("resetsAt").unwrap_or(&Value::Null);
            let (utc, local) = if reset.is_null() {
                (Value::Null, Value::Null)
            } else {
                let dt = timestamp(number(reset)?)?;
                (json!(iso(dt)?), json!(zone.local_iso(dt)?))
            };
            let remaining = if let Some(n) = used.as_i64() {
                json!(100 - n)
            } else {
                json!(100.0 - used_number)
            };
            windows.push(json!({"kind":kind,"window_minutes":minutes,"used_percent":used,
                "remaining_percent":remaining,"resets_at":reset,"reset_utc":utc,"reset_local":local}));
        }
        limits.push(json!({"limit_id":key,"plan_type":plan,"windows":windows}));
    }
    Ok(Value::Array(limits))
}

#[cfg(unix)]
fn usable_executable(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    p.is_absolute()
        && p.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        && std::ffi::CString::new(p.as_os_str().as_bytes()).is_ok_and(|name| {
            // SAFETY: name is a live, NUL-terminated pathname.
            unsafe { libc::access(name.as_ptr(), libc::X_OK) == 0 }
        })
}

#[cfg(unix)]
fn find_in_path(path: &std::ffi::OsStr) -> Option<PathBuf> {
    std::env::split_paths(path)
        .filter(|directory| directory.is_absolute())
        .map(|directory| directory.join("codex"))
        .find(|candidate| usable_executable(candidate))
}

#[cfg(unix)]
fn find_executable() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("PATH") {
        if let Some(executable) = find_in_path(&path) {
            return Some(executable);
        }
    }
    let p = PathBuf::from(std::env::var_os("HOME")?).join(".local/bin/codex");
    usable_executable(&p).then_some(p)
}
#[cfg(not(unix))]
fn find_executable() -> Option<PathBuf> {
    None
}

#[cfg(unix)]
fn query(executable: &Path, timeout: Duration) -> Result<Value> {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;
    struct OwnedChild(Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            // Only signal our own unreaped child. Match the reference's one-second
            // TERM grace period, then escalate to KILL and reap if necessary.
            match self.0.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {
                    // SAFETY: try_wait confirmed the spawned child is unreaped;
                    // no other code owns its Child handle. Never signal a group.
                    let _ = unsafe { libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM) };
                    let grace = Instant::now() + Duration::from_secs(1);
                    loop {
                        match self.0.try_wait() {
                            Ok(Some(_)) => return,
                            Ok(None) if Instant::now() < grace => {
                                std::thread::sleep(Duration::from_millis(10));
                            }
                            _ => break,
                        }
                    }
                }
                Err(_) => {}
            }
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let deadline = Instant::now() + timeout;
    let spawned = loop {
        match Command::new(executable)
            .args(["app-server", "--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => break c,
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(UsageError::new(
                        "timeout",
                        "Codex account usage request timed out.",
                    ));
                }
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            Err(_) => return Err(backend()),
        }
    };
    let mut child = OwnedChild(spawned);
    let mut input = child.0.stdin.take().ok_or_else(backend)?;
    let mut output = child.0.stdout.take().ok_or_else(backend)?;
    let mut send = |msg: Value| -> Result<()> {
        serde_json::to_writer(&mut input, &msg).map_err(|_| backend())?;
        input
            .write_all(b"\n")
            .and_then(|_| input.flush())
            .map_err(|_| backend())
    };
    send(
        json!({"id":1,"method":"initialize","params":{"clientInfo":{"name":"omnimcp_usage","version":"1.0.0"},"capabilities":{"experimentalApi":true}}}),
    )?;
    let mut buffer = Vec::new();
    let mut total = 0;
    let mut initialized = false;
    let mut chunk = [0u8; 65536];
    let timeout_error = || UsageError::new("timeout", "Codex account usage request timed out.");
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|r| !r.is_zero())
            .ok_or_else(timeout_error)?;
        let mut fd = libc::pollfd {
            fd: output.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = remaining.as_millis().max(1) as libc::c_int;
        // SAFETY: fd points to one initialized pollfd, valid for the call.
        let ready = unsafe { libc::poll(&mut fd, 1, millis) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(backend());
        }
        if ready == 0 {
            continue;
        }
        let n = match output.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(backend()),
        };
        if n == 0 {
            return Err(UsageError::new(
                "backend_error",
                "Codex exited before returning usage.",
            ));
        }
        total += n;
        if total > MAX_OUTPUT {
            return Err(UsageError::new(
                "invalid_response",
                "Codex account response exceeded limit.",
            ));
        }
        buffer.extend_from_slice(&chunk[..n]);
        let mut consumed = 0;
        while let Some(offset) = buffer[consumed..].iter().position(|b| *b == b'\n') {
            if Instant::now() >= deadline {
                return Err(timeout_error());
            }
            let end = consumed + offset;
            let line = &buffer[consumed..end];
            consumed = end + 1;
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let bad = || UsageError::new("invalid_response", "Invalid Codex account response.");
            let msg: Value = serde_json::from_slice(line).map_err(|_| bad())?;
            let obj = msg.as_object().ok_or_else(bad)?;
            let wanted = if initialized { 2.0 } else { 1.0 };
            if obj.get("id").and_then(Value::as_f64) != Some(wanted) {
                continue;
            }
            if let Some(error) = obj.get("error") {
                let code = error.get("code").and_then(Value::as_f64);
                let status = if [Some(401.0), Some(403.0), Some(-32001.0)].contains(&code) {
                    "auth_required"
                } else {
                    "backend_error"
                };
                return Err(UsageError::new(
                    status,
                    "Codex could not read native account limits.",
                ));
            }
            let result = obj.get("result").ok_or_else(|| {
                UsageError::new("invalid_response", "Missing Codex account result.")
            })?;
            if initialized {
                return Ok(result.clone());
            }
            if !result.is_object() {
                return Err(UsageError::new(
                    "invalid_response",
                    "Invalid initialization result.",
                ));
            }
            send(json!({"method":"initialized"}))?;
            send(json!({"id":2,"method":"account/rateLimits/read"}))?;
            initialized = true;
        }
        buffer.drain(..consumed);
    }
}
#[cfg(not(unix))]
fn query(_executable: &Path, _timeout: Duration) -> Result<Value> {
    Err(UsageError::new(
        "missing_dependency",
        "Native Codex usage transport is not implemented on this platform.",
    ))
}

/// Same JSON success/error contract as the legacy Python read_usage function.
pub fn read_usage(timeout_s: f64, timezone: &str) -> Value {
    let run = || -> Result<Value> {
        if !timeout_s.is_finite() || timeout_s <= 0.0 || timeout_s > 60.0 {
            return Err(UsageError::new(
                "invalid_params",
                "timeout_s must be within (0,60].",
            ));
        }
        let zone = Zone::parse(timezone)?;
        let executable = find_executable().ok_or_else(|| {
            UsageError::new(
                "missing_dependency",
                "Install and sign in to the Codex CLI first.",
            )
        })?;
        let raw = query(&executable, Duration::from_secs_f64(timeout_s))?;
        let limits = normalize(&raw, &zone)?;
        Ok(
            json!({"status":"ok","checked_at":iso(Utc::now())?,"timezone":if timezone.is_empty() {"system"} else {timezone},"limits":limits}),
        )
    };
    run().unwrap_or_else(|e| json!({"status":e.status,"message":e.message}))
}
/// Legacy MCP tool JSON string. Registration belongs to the integrating crate.
pub fn codex_usage(timeout_s: f64, timezone: &str) -> String {
    read_usage(timeout_s, timezone).to_string()
}

#[cfg(test)]
mod tests;
