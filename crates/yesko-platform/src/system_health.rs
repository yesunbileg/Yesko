//! Read-only health checks and private, atomic cache. Runtime-specific probes are injected.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
    time::{Duration, Instant, SystemTime},
};

pub const CACHE_TTL: Duration = Duration::from_secs(30);
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(350);
pub const CHECKS: [&str; 5] = ["Hyprland", "Hypr events", "worker", "SQLite", "browser"];
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check(pub String, pub bool, pub String);

/// Callbacks must apply the passed timeout to their actual IO and redact sensitive details.
/// Missing integrations must return Err, not a successful synthetic probe.
pub fn collect(mut probe: impl FnMut(&str, Duration) -> Result<(bool, String), ()>) -> Vec<Check> {
    CHECKS
        .into_iter()
        .map(|name| {
            let (ok, detail) =
                probe(name, PROBE_TIMEOUT).unwrap_or((false, "probe failed or unavailable".into()));
            Check(name.into(), ok, detail)
        })
        .collect()
}
pub fn worker_result(status: &str, message: Option<&str>) -> Check {
    let (ok, detail) = if matches!(status, "ok" | "unsupported") {
        (true, "worker replied")
    } else if status == "client_timeout" || message == Some("Worker socket did not respond.") {
        (
            false,
            "worker socket is unresponsive; inspect the service before interrupting jobs",
        )
    } else {
        (false, "worker socket probe failed")
    };
    Check("worker".into(), ok, detail.into())
}
pub fn sqlite_check(database: &Path) -> Check {
    let result = (|| -> rusqlite::Result<bool> {
        let mut db = rusqlite::Connection::open_with_flags(
            database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let deadline = Instant::now() + PROBE_TIMEOUT;
        db.busy_timeout(PROBE_TIMEOUT)?;
        db.progress_handler(1000, Some(move || Instant::now() >= deadline))?;
        let mut stmt = db.prepare("SELECT id FROM jobs LIMIT 1")?;
        let mut rows = stmt.query([])?;
        rows.next()?;
        let value: String = db.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        Ok(value == "ok" && Instant::now() < deadline)
    })();
    let (ok, message) = match result {
        Ok(true) => (true, "state.sqlite3 quick_check passed"),
        _ if !database.is_file() => (false, "state.sqlite3 is absent"),
        _ => (false, "state.sqlite3 read-only check failed or timed out"),
    };
    Check("SQLite".into(), ok, message.into())
}
fn complete_checks(rows: &[Check]) -> bool {
    rows.len() == CHECKS.len()
        && CHECKS
            .iter()
            .all(|name| rows.iter().filter(|row| row.0.as_str() == *name).count() == 1)
}
pub fn report(rows: &[Check]) -> (i32, String) {
    let mut out = String::new();
    let mut failures = 0;
    for Check(name, ok, detail) in rows {
        out.push_str(&format!(
            "{} {name:12} {detail}\n",
            if *ok { "[ok]  " } else { "[FAIL]" }
        ));
        if !*ok {
            failures += 1;
        }
    }
    if rows.is_empty() {
        return (1, "No checks collected.\n".into());
    }
    if !complete_checks(rows) {
        out.push_str("\nIncomplete or duplicate health checks; readiness is unverified.\n");
        return (1, out);
    }
    if failures > 0 {
        out.push_str(&format!(
            "\n{failures} check(s) failed. See docs/help.md and README troubleshooting.\n"
        ));
        (1, out)
    } else {
        out.push_str("\nAll checks passed. OmniMCP is ready.\n");
        (0, out)
    }
}
/// Caller supplies config directory, file metadata and the eight source identity env values.
/// Length framing prevents concatenation collisions. Only the digest is persisted as the key.
pub fn cache_key(parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    format!("{:x}", hash.finalize())[..20].to_owned()
}
pub fn fresh(now: SystemTime, modified: SystemTime) -> bool {
    now.duration_since(modified)
        .is_ok_and(|age| age < CACHE_TTL)
}
pub fn decode_cache(bytes: &[u8]) -> Option<Vec<Check>> {
    let rows: Vec<Check> = serde_json::from_slice(bytes).ok()?;
    complete_checks(&rows).then_some(rows)
}
fn private(meta: &fs::Metadata) -> bool {
    // SAFETY: geteuid has no arguments and no memory effects.
    meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0
}
fn open_private(path: &Path, write: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .create(write)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || !private(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "health cache file is not private",
        ));
    }
    Ok(file)
}
fn cached(path: &Path) -> Option<Vec<Check>> {
    let file = open_private(path, false).ok()?;
    if !fresh(SystemTime::now(), file.metadata().ok()?.modified().ok()?) {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes).ok()?;
    if bytes.len() > 65536 {
        return None;
    }
    decode_cache(&bytes)
}
fn ensure_dir(dir: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || !private(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "health cache directory is not private",
        ));
    }
    Ok(())
}
fn refresh(
    dir: &Path,
    key: &str,
    probe: &mut impl FnMut() -> Vec<Check>,
) -> io::Result<Vec<Check>> {
    if key.len() != 20 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid cache key",
        ));
    }
    ensure_dir(dir)?;
    let path = dir.join(format!("{key}.json"));
    if let Some(rows) = cached(&path) {
        return Ok(rows);
    }
    let lock = open_private(&dir.join(format!("{key}.lock")), true)?;
    // SAFETY: valid live descriptor; lock is released when File drops. Nonblocking avoids gateway stalls.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if let Some(rows) = cached(&path) {
        return Ok(rows);
    }
    let rows = probe();
    // Cache failures must not discard the actual probe results or repeat probes.
    if let Ok(bytes) = serde_json::to_vec(&rows) {
        if bytes.len() <= 65536 && decode_cache(&bytes).is_some() {
            let nonce = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let temp = dir.join(format!(".{key}.{}.{nonce}.tmp", std::process::id()));
            if let Ok(mut file) = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)
            {
                let result = file
                    .write_all(&bytes)
                    .and_then(|_| file.sync_all())
                    .and_then(|_| fs::rename(&temp, &path));
                if result.is_err() {
                    let _ = fs::remove_file(&temp);
                }
            }
        }
    }
    Ok(rows)
}
/// Cache directory must be under a caller-validated private runtime parent.
/// On IO/lock failures return fresh checks; no success is invented.
pub fn quick_checks(dir: &Path, key: &str, mut probe: impl FnMut() -> Vec<Check>) -> Vec<Check> {
    refresh(dir, key, &mut probe).unwrap_or_else(|_| probe())
}
