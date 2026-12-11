//! Linux search worker and retained wire-compatible pages. No shell execution.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const LOG_CAP: usize = 4 * 1024 * 1024;
const META_CAP: usize = 16 * 1024;
const PAGE_CAP: usize = 2 * LOG_CAP;
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn other(message: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::Other, message.to_string())
}
fn hex_id() -> io::Result<String> {
    let mut b = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(""))
}
fn valid_id(id: &str) -> bool {
    id.len() == 21
        && id.starts_with("ud-s-")
        && id.as_bytes()[5..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}
fn valid_string(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && !s.contains('\0')
}
fn path_str(p: &Path) -> io::Result<&str> {
    p.to_str()
        .filter(|s| valid_string(s, 2048))
        .ok_or_else(|| invalid("Invalid path"))
}
fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
fn read_regular(path: &Path, cap: usize, strict: bool) -> io::Result<(Vec<u8>, bool)> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(invalid("Invalid state record"));
    }
    if strict && m.len() > cap as u64 {
        return Err(invalid("State record too large"));
    }
    let mut data = Vec::new();
    f.take(cap as u64 + if strict { 1 } else { 0 })
        .read_to_end(&mut data)?;
    if strict && data.len() > cap {
        return Err(invalid("State record too large"));
    }
    let capped = m.len() >= cap as u64 || data.len() >= cap;
    Ok((data, capped))
}
fn create_private(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}
fn atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| invalid("Missing parent"))?;
    let temp = parent.join(format!(".ud-{}", hex_id()?));
    let mut f = create_private(&temp)?;
    let result = (|| {
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
fn load_json<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    serde_json::from_slice(&read_regular(path, META_CAP, true)?.0).map_err(other)
}
fn save_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    atomic(path, &serde_json::to_vec(value).map_err(other)?)
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SearchKind {
    Files,
    Content,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchRequest {
    pub directory: PathBuf,
    #[serde(default)]
    pub pattern: String,
    pub search_type: SearchKind,
    #[serde(default)]
    pub literal: bool,
    #[serde(default)]
    pub ignore_case: bool,
    pub file_glob: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Identity {
    pid: u32,
    start_ticks: u64,
    boot_id: String,
}
fn identity(pid: u32) -> Option<Identity> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields: Vec<_> = stat.rsplit_once(") ")?.1.split_whitespace().collect();
    if matches!(*fields.first()?, "Z" | "X") {
        return None;
    }
    Some(Identity {
        pid,
        start_ticks: fields.get(19)?.parse().ok()?,
        boot_id: fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()?
            .trim()
            .into(),
    })
}
#[derive(Clone, Debug, Deserialize, Serialize)]
struct Meta {
    id: String,
    kind: String,
    directory: PathBuf,
    #[serde(rename = "searchType")]
    search_type: SearchKind,
    created_at: f64,
    #[serde(rename = "processIdentity", default)]
    process_identity: Option<Identity>,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Running,
    Succeeded,
    Truncated,
    Failed,
    Cancelled,
    Unknown,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Started {
    pub id: String,
    pub running: bool,
    pub offset: usize,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Results {
    pub id: String,
    pub running: bool,
    pub offset: usize,
    pub total_so_far: usize,
    pub next_offset: Option<usize>,
    pub has_more: bool,
    pub output_truncated: bool,
    pub results: Vec<Value>,
    pub exit_code: Option<String>,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InventoryItem {
    pub id: String,
    pub state: State,
    pub result_count: Option<usize>,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Inventory {
    pub searches: Vec<InventoryItem>,
    pub offset: usize,
    pub next_offset: Option<usize>,
}
#[derive(Debug, Serialize)]
pub struct Stopped {
    pub id: String,
    pub stopped: bool,
}

fn short(s: &str, count: usize) -> String {
    s.chars().take(count).collect()
}
fn iter_matches(kind: SearchKind, data: &[u8]) -> impl Iterator<Item = Value> + '_ {
    data.split_inclusive(|b| *b == b'\n').filter_map(move |line| {
        if !line.ends_with(b"\n") { return None; }
        let line = &line[..line.len()-1];
        if kind == SearchKind::Files {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            return (!line.is_empty()).then(|| json!({"path": short(&String::from_utf8_lossy(line), 1200)}));
        }
        let item: Value = serde_json::from_slice(line).ok()?;
        if item.get("type")?.as_str()? != "match" { return None; }
        let d = item.get("data")?;
        let path = d.get("path")?.as_object()?.get("text").and_then(Value::as_str);
        let text = d.get("lines")?.as_object()?.get("text").and_then(Value::as_str).unwrap_or("");
        Some(json!({"path": path, "line": d.get("line_number")?.as_u64()?, "text": short(text, 450)}))
    })
}
pub fn parse_matches(kind: SearchKind, data: &[u8]) -> Vec<Value> {
    iter_matches(kind, data).collect()
}

// Count complete records without retaining records outside the requested page.
fn match_page(kind: SearchKind, data: &[u8], offset: usize, limit: usize) -> (usize, Vec<Value>) {
    let mut total = 0;
    let mut page = Vec::new();
    for record in iter_matches(kind, data) {
        if total >= offset && page.len() < limit {
            page.push(record);
        }
        total += 1;
    }
    (total, page)
}
fn args(q: &SearchRequest) -> io::Result<Vec<String>> {
    if !valid_string(&q.pattern, 300) || q.file_glob.as_ref().is_some_and(|g| !valid_string(g, 128))
    {
        return Err(invalid("Invalid search"));
    }
    let mut a: Vec<String> = [
        "--no-config",
        "--hidden",
        "--no-messages",
        "--max-filesize",
        "2M",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    if q.ignore_case {
        a.push("-i".into());
    }
    if q.literal {
        a.push("-F".into());
    }
    match q.search_type {
        SearchKind::Files => {
            a.push("--files".into());
            if !q.pattern.is_empty() {
                a.extend(["--glob".into(), format!("*{}*", q.pattern)]);
            } else if let Some(g) = &q.file_glob {
                a.extend(["--glob".into(), g.clone()]);
            }
        }
        SearchKind::Content => {
            if let Some(g) = &q.file_glob {
                a.extend(["--glob".into(), g.clone()]);
            }
            a.extend([
                "--json".into(),
                "--max-count".into(),
                "1000".into(),
                "--".into(),
                q.pattern.clone(),
            ]);
        }
    }
    a.push(path_str(&q.directory)?.into());
    Ok(a)
}
/// Omni adapter argv only. Caller's command/artifact adapter must accept rg 0 and 1.
pub fn omni_search_args(
    root: &Path,
    pattern: &str,
    glob: &str,
    fixed: bool,
) -> io::Result<Vec<String>> {
    if pattern.contains('\0') || glob.contains('\0') {
        return Err(invalid("Invalid search"));
    }
    let mut a: Vec<String> = [
        "rg",
        "--no-config",
        "--line-number",
        "--no-heading",
        "--color=never",
        "--max-columns=1000",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    if fixed {
        a.push("--fixed-strings".into());
    }
    if !glob.is_empty() {
        a.extend(["--glob".into(), glob.into()]);
    }
    a.extend(["--".into(), pattern.into(), path_str(root)?.into()]);
    Ok(a)
}

pub struct SearchStore {
    root: PathBuf,
    allowed: Vec<PathBuf>,
    state: PathBuf,
    worker: PathBuf,
    rg: PathBuf,
}
impl SearchStore {
    pub fn new(
        root: &Path,
        allowed: Vec<PathBuf>,
        state: &Path,
        worker: PathBuf,
        rg: PathBuf,
    ) -> io::Result<Self> {
        let root = root.canonicalize()?;
        if allowed.is_empty() || allowed.len() > 8 || !worker.is_absolute() || !rg.is_absolute() {
            return Err(invalid("Invalid configuration"));
        }
        let allowed = allowed
            .into_iter()
            .map(|p| {
                if !p.is_absolute() {
                    return Err(invalid("Invalid allowlist"));
                }
                p.canonicalize()
            })
            .collect::<io::Result<Vec<_>>>()?;
        if !state.exists() {
            fs::DirBuilder::new().mode(0o700).create(state)?;
        }
        let m = fs::symlink_metadata(state)?;
        if !m.is_dir() || m.mode() & 0o077 != 0 || m.uid() != unsafe { libc::geteuid() } {
            return Err(invalid("State must be a private owned directory"));
        }
        Ok(Self {
            root,
            allowed,
            state: state.canonicalize()?,
            worker,
            rg,
        })
    }
    fn start_lock(&self) -> io::Result<File> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.state.join(".search-lock"))?;
        let info = lock.metadata()?;
        if !info.is_file() || info.nlink() != 1 {
            return Err(invalid("Invalid search lock"));
        }
        // Kernel releases the advisory lock when this descriptor closes.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(lock)
    }
    fn file(&self, id: &str, suffix: &str) -> PathBuf {
        self.state.join(format!("{id}.{suffix}"))
    }
    fn scoped(&self, p: &Path) -> bool {
        p.starts_with(&self.root)
            && self.allowed.iter().any(|a| p.starts_with(a))
            && p.canonicalize().ok().as_deref() == Some(p)
    }
    fn meta(&self, id: &str) -> io::Result<Meta> {
        if !valid_id(id) {
            return Err(invalid("Invalid search ID"));
        }
        let m: Meta = load_json(&self.file(id, "json"))?;
        if m.id != id
            || m.kind != "search"
            || !m.created_at.is_finite()
            || !self.scoped(&m.directory)
        {
            return Err(invalid("Invalid or out-of-scope search"));
        }
        Ok(m)
    }
    fn all_metadata(&self) -> io::Result<Vec<Meta>> {
        let mut rows = Vec::new();
        let mut count = 0;
        for (index, entry) in fs::read_dir(&self.state)?.enumerate() {
            if index >= 4096 {
                return Err(invalid("Inventory scan limit reached"));
            }
            let name = entry?.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            if !valid_id(id) {
                continue;
            }
            count += 1;
            if count > 1024 {
                return Err(invalid("Inventory metadata limit reached"));
            }
            if let Ok(m) = load_json::<Meta>(&self.file(id, "json")) {
                if m.id == id && m.kind == "search" && m.created_at.is_finite() {
                    rows.push(m);
                }
            }
        }
        rows.sort_by(|a, b| {
            b.created_at
                .total_cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(rows)
    }
    fn inventory(&self) -> io::Result<Vec<Meta>> {
        Ok(self
            .all_metadata()?
            .into_iter()
            .filter(|m| self.scoped(&m.directory))
            .collect())
    }
    fn exit(&self, id: &str) -> Option<String> {
        let bytes = read_regular(&self.file(id, "exit"), 8, true).ok()?.0;
        let code = std::str::from_utf8(&bytes).ok()?.trim();
        (code.len() <= 3 && !code.is_empty() && code.bytes().all(|b| b.is_ascii_digit()))
            .then(|| code.into())
    }
    fn state_of(&self, m: &Meta, capped: bool) -> State {
        if let Some(code) = self.exit(&m.id) {
            return match code.as_str() {
                "0" | "1" => State::Succeeded,
                "141" if capped => State::Truncated,
                _ => State::Failed,
            };
        }
        if read_regular(&self.file(&m.id, "cancelled"), 4, true)
            .ok()
            .is_some_and(|x| x.0 == b"1")
        {
            return State::Cancelled;
        }
        if m.process_identity
            .as_ref()
            .is_some_and(|i| identity(i.pid).as_ref() == Some(i))
        {
            return State::Running;
        }
        State::Unknown
    }
    pub fn search_start(&self, mut q: SearchRequest) -> io::Result<Started> {
        let _lock = self.start_lock()?;
        if !q.directory.is_absolute() {
            if q.directory
                .components()
                .any(|c| c == std::path::Component::ParentDir)
            {
                return Err(invalid("Parent traversal prohibited"));
            }
            q.directory = self.root.join(q.directory);
        }
        q.directory = q.directory.canonicalize()?;
        if !q.directory.is_dir() || !self.scoped(&q.directory) {
            return Err(invalid("Search path outside allowed directories"));
        }
        args(&q)?;
        let rows = self.all_metadata()?;
        if rows
            .iter()
            .filter(|m| self.state_of(m, false) == State::Running)
            .count()
            >= 8
        {
            return Err(invalid("Search limit reached"));
        }
        for old in rows {
            if now() - old.created_at > 86400.0 && self.state_of(&old, false) != State::Running {
                // Remove metadata first so a concurrently reading client cannot discover a pruned record.
                if fs::remove_file(self.file(&old.id, "json")).is_ok() {
                    for suffix in ["log", "exit", "cancelled", "stop"] {
                        let _ = fs::remove_file(self.file(&old.id, suffix));
                    }
                }
            }
        }
        let id = format!("ud-s-{}", hex_id()?);
        let payload = serde_json::to_vec(&q).map_err(other)?;
        if payload.len() > META_CAP {
            return Err(invalid("Search request too large"));
        }
        let mut m = Meta {
            id: id.clone(),
            kind: "search".into(),
            directory: q.directory,
            search_type: q.search_type,
            created_at: now(),
            process_identity: None,
        };
        create_private(&self.file(&id, "log"))?;
        save_json(&self.file(&id, "json"), &m)?;
        let launched = Command::new(&self.worker)
            .arg(&self.state)
            .arg(&id)
            .arg(&self.rg)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let mut child = match launched {
            Ok(c) => c,
            Err(e) => {
                atomic(&self.file(&id, "exit"), b"2")?;
                return Err(e);
            }
        };
        m.process_identity = identity(child.id());
        // Query is transferred over a private pipe, not persisted in metadata.
        if let Some(mut input) = child.stdin.take() {
            let _ = input.write_all(&payload);
        }
        // Reap the worker even if saving metadata fails; terminal receipt is independent.
        let saved = save_json(&self.file(&id, "json"), &m);
        thread::spawn(move || {
            let _ = child.wait();
        });
        // Do not lose an already launched search ID if metadata update fails.
        if saved.is_err() {
            return Ok(Started {
                running: self.state_of(&m, false) == State::Running,
                id,
                offset: 0,
            });
        }
        Ok(Started {
            running: self.state_of(&m, false) == State::Running,
            id,
            offset: 0,
        })
    }
    pub fn search_results(&self, id: &str, offset: usize, limit: usize) -> io::Result<Results> {
        pagination(offset, limit)?;
        let m = self.meta(id)?;
        let running = self.state_of(&m, false) == State::Running;
        let (data, capped) = read_regular(&self.file(id, "log"), LOG_CAP, false)?;
        let (total, records) = match_page(m.search_type, &data, offset, limit);
        let next = (offset + limit < total).then_some(offset + limit);
        Ok(Results {
            id: id.into(),
            running,
            offset,
            total_so_far: total,
            next_offset: next,
            has_more: next.is_some() || running,
            output_truncated: capped,
            results: records,
            exit_code: self.exit(id),
        })
    }
    pub fn search_stop(&self, id: &str) -> io::Result<Stopped> {
        let m = self.meta(id)?;
        if self.state_of(&m, false) == State::Running {
            atomic(&self.file(id, "stop"), b"1")?;
            let start = std::time::Instant::now();
            while self.state_of(&m, false) == State::Running {
                if start.elapsed() > Duration::from_secs(5) {
                    return Err(other("Stop requested; terminal outcome not yet observed"));
                }
                thread::sleep(Duration::from_millis(15));
            }
        }
        Ok(Stopped {
            id: id.into(),
            stopped: true,
        })
    }
    pub fn list_searches(&self, limit: usize, offset: usize) -> io::Result<Inventory> {
        pagination(offset, limit)?;
        let rows = self.inventory()?;
        let mut searches = Vec::new();
        let mut remaining = PAGE_CAP;
        for m in rows.iter().skip(offset).take(limit) {
            let size = fs::symlink_metadata(self.file(&m.id, "log"))
                .ok()
                .map(|m| m.len().min(LOG_CAP as u64) as usize)
                .unwrap_or(0);
            if size > remaining && !searches.is_empty() {
                break;
            }
            let (count, capped) =
                match read_regular(&self.file(&m.id, "log"), remaining.min(LOG_CAP), false) {
                    Ok((data, capped)) => {
                        if capped && remaining < LOG_CAP && !searches.is_empty() {
                            break;
                        }
                        remaining -= data.len();
                        (Some(iter_matches(m.search_type, &data).count()), capped)
                    }
                    Err(_) => (None, false),
                };
            searches.push(InventoryItem {
                id: m.id.clone(),
                state: self.state_of(m, capped),
                result_count: count,
            });
        }
        let end = offset + searches.len();
        Ok(Inventory {
            searches,
            offset,
            next_offset: (end < rows.len()).then_some(end),
        })
    }
}
fn pagination(offset: usize, limit: usize) -> io::Result<()> {
    if offset > 100000 || !(1..=100).contains(&limit) {
        Err(invalid("Invalid pagination"))
    } else {
        Ok(())
    }
}

/// Standalone worker; survives dropping the API process on ordinary Linux process exit.
/// No claim is made about survival of container/cgroup termination.
pub fn run_worker(state: &Path, id: &str, rg: &Path) -> io::Result<()> {
    if !valid_id(id) || !rg.is_absolute() {
        return Err(invalid("Invalid worker invocation"));
    }
    let file = |suffix: &str| state.join(format!("{id}.{suffix}"));
    let result = (|| {
        let m: Meta = load_json(&file("json"))?;
        if m.id != id || m.kind != "search" {
            return Err(invalid("Invalid worker metadata"));
        }
        let mut payload = Vec::new();
        io::stdin()
            .take(META_CAP as u64 + 1)
            .read_to_end(&mut payload)?;
        if payload.len() > META_CAP {
            return Err(invalid("Search request too large"));
        }
        let q: SearchRequest = serde_json::from_slice(&payload).map_err(other)?;
        if q.directory != m.directory
            || q.search_type != m.search_type
            || q.directory.canonicalize()? != q.directory
        {
            return Err(invalid("Worker request differs from metadata"));
        }
        let mut log = OpenOptions::new()
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(file("log"))?;
        let info = log.metadata()?;
        if !info.is_file() || info.nlink() != 1 || info.len() != 0 {
            return Err(invalid("Invalid worker log"));
        }
        let mut child = Command::new(rg)
            .args(args(&q)?)
            .current_dir(&m.directory)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut stdout = child.stdout.take().ok_or_else(|| other("Missing stdout"))?;
        let done = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&done);
        let reader = thread::spawn(move || -> io::Result<usize> {
            let result = (|| {
                let mut total = 0;
                let mut buf = [0u8; 8192];
                while total < LOG_CAP {
                    let n = stdout.read(&mut buf[..(LOG_CAP - total).min(8192)])?;
                    if n == 0 {
                        break;
                    }
                    log.write_all(&buf[..n])?;
                    total += n;
                }
                log.sync_all()?;
                Ok(total)
            })();
            if !matches!(&result, Ok(n) if *n < LOG_CAP) {
                signal.store(true, Ordering::Release);
            }
            result
        });
        let mut cancelled = false;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if read_regular(&file("stop"), 4, true)
                .ok()
                .is_some_and(|x| x.0 == b"1")
            {
                cancelled = true;
                let _ = child.kill();
                break child.wait()?;
            }
            if done.load(Ordering::Acquire) {
                // Cap or write failure, not ordinary EOF.
                // Allow rg to exit on the closed pipe before killing it.
                thread::sleep(Duration::from_millis(20));
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                let _ = child.kill();
                break child.wait()?;
            }
            thread::sleep(Duration::from_millis(15));
        };
        let total = reader
            .join()
            .map_err(|_| other("Search reader panicked"))??;
        if cancelled {
            atomic(&file("cancelled"), b"1")
        } else {
            let code = if total >= LOG_CAP {
                141
            } else {
                status.code().unwrap_or(2)
            };
            atomic(&file("exit"), code.to_string().as_bytes())
        }
    })();
    if result.is_err() {
        let _ = atomic(&file("exit"), b"2");
    }
    result
}

#[cfg(test)]
mod bounded_page_tests {
    use super::*;

    #[test]
    fn page_keeps_only_requested_complete_records() {
        let mut data = b"x\n".repeat(100_000);
        data.extend_from_slice(b"last\npartial");
        let (total, page) = match_page(SearchKind::Files, &data, 99_999, 2);
        assert_eq!(total, 100_001);
        assert_eq!(page, vec![json!({"path":"x"}), json!({"path":"last"})]);
        let (total, empty) = match_page(SearchKind::Files, &data, 100_001, 1);
        assert_eq!(total, 100_001);
        assert!(empty.is_empty());
    }

    #[test]
    fn content_page_matches_full_parser() {
        let data = concat!(
            "{\"type\":\"begin\"}\n",
            "invalid\n",
            "{\"type\":\"match\",\"data\":{\"path\":{\"text\":\"a\"},\"lines\":{\"text\":\"one\"},\"line_number\":1}}\n",
            "{\"type\":\"match\",\"data\":{\"path\":{\"text\":\"b\"},\"lines\":{\"text\":\"two\"},\"line_number\":2}}\n",
            "partial"
        ).as_bytes();
        let full = parse_matches(SearchKind::Content, data);
        let (total, page) = match_page(SearchKind::Content, data, 1, 1);
        assert_eq!(total, 2);
        assert_eq!(page.as_slice(), &full[1..2]);
    }
}
