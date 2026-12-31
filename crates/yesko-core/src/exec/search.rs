//! Linux search worker and retained wire-compatible pages. No shell execution.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    os::unix::process::{CommandExt, ExitStatusExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

mod confined;

/// Shared protected-path classification for typed and confined search tools.
/// Use it before opening anything, independently of user-supplied patterns.
pub fn is_sensitive_workspace_path(path: &Path) -> bool {
    // Sensitive names are denied in workspace tools, including listings.
    if crate::exec::workspace_policy::is_private_web_state(path) {
        return true;
    }
    let mut previous = String::new();
    let mut previous2 = String::new();
    for component in path.components() {
        let Some(name) = component.as_os_str().to_str() else {
            return true;
        };
        let name = name.to_ascii_lowercase();
        let denied = matches!(
            name.as_str(),
            ".ssh"
                | ".aws"
                | ".gnupg"
                | ".kube"
                | ".docker"
                | ".git"
                | ".password-store"
                | ".netrc"
                | ".pgpass"
                | ".npmrc"
                | ".pypirc"
                | ".env"
                | ".envrc"
                | "auth.json"
                | "oauth-state.json"
                | "token.txt"
                | "id_rsa"
                | "id_ecdsa"
                | "id_ed25519"
                | ".bash_history"
                | ".zsh_history"
                | ".python_history"
                | ".azure"
                | ".claude.json"
                | ".vault-token"
                | "cookies.json"
                | "cookies.sqlite"
                | "login data"
                | "logins.json"
                | "key4.db"
                | "msal_token_cache.json"
                | "tokens.json"
        ) || name.starts_with(".env.")
            || (name.starts_with("id_") && !name.ends_with(".pub"))
            || name.ends_with("_history")
            || name.ends_with(".pem")
            || name.ends_with(".key")
            || name.ends_with(".p12")
            || name.ends_with(".pfx")
            || name.ends_with(".kdbx")
            || ((name.contains("secret") || name.contains("credentials"))
                && !is_source_file(&name))
            || (previous == ".config" && (name == "rclone" || name == "hub"))
            || (previous == ".m2" && name == "settings.xml")
            || (previous == ".config" && name == "gh")
            || (previous2 == ".local" && previous == "share" && name == "keyrings");
        if denied {
            return true;
        }
        previous2 = std::mem::replace(&mut previous, name);
    }
    false
}

/// Code that merely handles secrets, such as `secret_manager.rs`, stays
/// readable. A bare `secrets.py` usually holds the values, so it does not.
fn is_source_file(name: &str) -> bool {
    const EXTENSIONS: [&str; 13] = [
        "c", "cpp", "go", "h", "java", "js", "jsx", "kt", "py", "rs", "swift", "ts", "tsx",
    ];
    name.rsplit_once('.').is_some_and(|(stem, extension)| {
        EXTENSIONS.contains(&extension) && !matches!(stem, "secret" | "secrets" | "credentials")
    })
}

#[cfg(test)]
mod sensitive_path_tests {
    use super::*;

    #[test]
    fn credential_stores_are_denied_and_source_files_are_not() {
        for path in [
            "cookies.json",
            "a/tokens.json",
            ".vault-token",
            ".claude.json",
            ".config/rclone/rclone.conf",
            ".config/hub",
            ".m2/settings.xml",
            ".azure/msal_token_cache.json",
            "profile/Login Data",
            "profile/cookies.sqlite",
            "client_secret.json",
            "secrets.py",
            "secrets/api.rs",
            "docs/credentials-guide.md",
        ] {
            assert!(is_sensitive_workspace_path(Path::new(path)), "{path}");
        }
        for path in [
            "src/secret_manager.rs",
            "web/credentials_form.tsx",
            "src/cookies.rs",
            "settings.xml",
        ] {
            assert!(!is_sensitive_workspace_path(Path::new(path)), "{path}");
        }
    }
}

pub const LOG_CAP: usize = 4 * 1024 * 1024;
const META_CAP: usize = 16 * 1024;
const PAGE_CAP: usize = 2 * LOG_CAP;
// Each complete match consumes at least one nonempty byte and one separator.
// Keep the Web search_results schema in sync with this bound.
const MAX_RESULT_OFFSET: usize = LOG_CAP / 2;
const MAX_INVENTORY_OFFSET: usize = 100_000;
const CANCEL_POLL: Duration = Duration::from_millis(15);
const STOP_CONFIRM_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug)]
pub struct SearchError(pub &'static str);
impl std::fmt::Display for SearchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for SearchError {}

fn rejected(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, SearchError(message))
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn other(message: impl ToString) -> io::Error {
    io::Error::other(message.to_string())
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
    id.strip_prefix("yesko-s-")
        .or_else(|| id.strip_prefix("ud-s-"))
        .is_some_and(|hex| {
            hex.len() == 16
                && hex
                    .as_bytes()
                    .iter()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        })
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
fn open_regular(path: &Path) -> io::Result<(File, u64)> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(invalid("Invalid state record"));
    }
    Ok((f, m.len()))
}
fn read_regular(path: &Path, cap: usize) -> io::Result<Vec<u8>> {
    let (file, size) = open_regular(path)?;
    if size > cap as u64 {
        return Err(invalid("Invalid search record"));
    }
    let mut data = Vec::new();
    file.take(cap as u64 + 1).read_to_end(&mut data)?;
    if data.len() > cap {
        return Err(invalid("Invalid search record"));
    }
    Ok(data)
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
    let temp = parent.join(format!(".yesko-{}", hex_id()?));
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
    serde_json::from_slice(&read_regular(path, META_CAP)?).map_err(other)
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
    #[serde(
        rename = "processIdentity",
        default,
        skip_serializing_if = "Value::is_null"
    )]
    process_identity: Value,
}
impl Meta {
    fn worker_running(&self) -> bool {
        let actual = self.process_identity["pid"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .and_then(identity);
        actual.is_some_and(|id| json!(id) == self.process_identity)
    }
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
    /// False means the worker was still active when the stop request returned.
    pub stopped: bool,
}

fn short(s: &str, count: usize) -> String {
    s.chars().take(count).collect()
}
fn split_lines(text: &str) -> impl Iterator<Item = &str> {
    // Python str.splitlines treats CRLF as one separator and recognizes these
    // additional line boundaries, including inside filenames.
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let Some((index, separator)) = rest.char_indices().find(|(_, ch)| {
            matches!(
                ch,
                '\n' | '\r' | '\x0b' | '\x0c' | '\x1c'
                    ..='\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}'
            )
        }) else {
            return Some(std::mem::take(&mut rest));
        };
        let (line, tail) = rest.split_at(index);
        rest = &tail[separator.len_utf8()..];
        if separator == '\r' {
            rest = rest.strip_prefix('\n').unwrap_or(rest);
        }
        Some(line)
    })
}
fn records(kind: SearchKind, text: &str) -> impl Iterator<Item = Value> + '_ {
    let mut lines = split_lines(text).peekable();
    std::iter::from_fn(move || loop {
        let line = lines.next()?;
        if !text.ends_with('\n') && lines.peek().is_none() {
            return None;
        }
        if kind == SearchKind::Files {
            if !line.is_empty() {
                return Some(json!({"path": short(line, 1200)}));
            }
        } else if let Some(record) = content_record(line) {
            return Some(record);
        }
    })
}
fn content_match(event: &Value) -> Option<(&Value, &Value, &Value)> {
    if event["type"] != "match" {
        return None;
    }
    let data = &event["data"];
    let path = data.get("path").filter(|path| path.is_object())?;
    let lines = data.get("lines").filter(|lines| lines.is_object())?;
    Some((path, lines, data.get("line_number")?))
}
fn content_record(line: &str) -> Option<Value> {
    let event = serde_json::from_str(line).ok()?;
    let (path, lines, number) = content_match(&event)?;
    let text = match lines.get("text") {
        Some(text) => text.as_str()?,
        None => "",
    };
    Some(json!({
        "path": path["text"],
        "line": number,
        "text": short(text, 450)
    }))
}
fn captured_matches(kind: SearchKind, data: &[u8]) -> usize {
    data.split_inclusive(|b| *b == b'\n')
        .filter(|line| {
            let Some(line) = line.strip_suffix(b"\n") else {
                return false;
            };
            if kind == SearchKind::Files {
                return line.iter().any(|byte| *byte != b'\r');
            }
            line.windows(7).any(|word| word == b"\"match\"")
                && serde_json::from_slice::<Value>(line)
                    .is_ok_and(|event| content_match(&event).is_some())
        })
        .count()
}
pub fn parse_matches(kind: SearchKind, data: &[u8]) -> Vec<Value> {
    records(kind, &String::from_utf8_lossy(data)).collect()
}

// Count complete records without retaining records outside the requested page.
fn match_page(kind: SearchKind, data: &[u8], offset: usize, limit: usize) -> (usize, Vec<Value>) {
    let mut total = 0;
    let mut page = Vec::new();
    for record in records(kind, &String::from_utf8_lossy(data)) {
        if total >= offset && page.len() < limit {
            page.push(record);
        }
        total += 1;
    }
    (total, page)
}
fn args(q: &SearchRequest) -> Vec<std::ffi::OsString> {
    use crate::exec::workspace_policy::PRIVATE_WEB_STATE;
    let mut a: Vec<_> = [
        "--no-config",
        "--hidden",
        "--no-messages",
        "--max-filesize",
        "2M",
    ]
    .into_iter()
    .map(std::ffi::OsString::from)
    .collect();
    if q.ignore_case {
        a.push("-i".into());
    }
    if q.literal {
        a.push("-F".into());
    }
    if let Some(glob) = &q.file_glob {
        a.extend(["--glob".into(), glob.into()]);
    }
    if q.search_type == SearchKind::Files {
        a.extend([
            "--files".into(),
            "--glob".into(),
            format!("*{}*", q.pattern).into(),
        ]);
    } else {
        a.extend(["--json".into(), "--max-count".into(), "1000".into()]);
    }
    // Keep exclusions after caller-supplied globs so a broad include cannot
    // reintroduce the issuer's files.
    a.extend([
        "--glob".into(),
        format!("!{PRIVATE_WEB_STATE}").into(),
        "--glob".into(),
        format!("!**/{PRIVATE_WEB_STATE}/**").into(),
        "--glob".into(),
        "!oauth-state.json".into(),
        "--".into(),
    ]);
    if q.search_type == SearchKind::Content {
        a.push(q.pattern.as_str().into());
    }
    a.push(q.directory.as_os_str().into());
    a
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

fn is_executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|metadata| metadata.is_file() && metadata.mode() & 0o111 != 0)
}

/// Prefer the system package, then a local installation. Never search PATH
/// or the caller's workspace for a program to run on behalf of Web clients.
/// A missing binary is reported only when starting an unconfined search.
pub fn system_ripgrep() -> PathBuf {
    choose_ripgrep(Path::new("/usr/bin/rg"), Path::new("/usr/local/bin/rg"))
}

fn choose_ripgrep(default: &Path, local: &Path) -> PathBuf {
    if !is_executable(default) && is_executable(local) {
        local.into()
    } else {
        default.into()
    }
}

pub struct SearchStore {
    root: PathBuf,
    allowed: Vec<PathBuf>,
    state: PathBuf,
    worker: PathBuf,
    rg: PathBuf,
    policy_file: Option<PathBuf>,
    confined: bool,
}

fn ensure_state(state: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(state) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let metadata = fs::symlink_metadata(state)?;
    if !metadata.is_dir()
        || metadata.mode() & 0o777 != 0o700
        || metadata.uid() != unsafe { libc::geteuid() }
        || state.canonicalize()? != state
    {
        return Err(invalid("State must be a private owned directory"));
    }
    Ok(())
}

fn state_lock(state: &Path) -> io::Result<File> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(state.join(".search-lock"))?;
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

fn cancelled(path: &Path) -> bool {
    read_regular(path, 4).is_ok_and(|marker| marker == b"1")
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
        if !state.is_absolute() || !worker.is_absolute() || !rg.is_absolute() {
            return Err(invalid("Invalid configuration"));
        }
        if allowed.is_empty() || allowed.len() > 8 || allowed.iter().any(|p| !p.is_absolute()) {
            return Err(rejected("Invalid remote policy"));
        }
        Ok(Self {
            root,
            allowed,
            state: state.to_path_buf(),
            worker,
            rg,
            policy_file: None,
            confined: false,
        })
    }

    pub fn with_policy_file(mut self, path: Option<PathBuf>) -> Self {
        self.policy_file = path;
        self
    }

    /// Opt in to the built-in search worker with this store's immutable scope
    /// and allowed directories. Does not use rg or read mutable policy state.
    pub fn with_confined_workspace(mut self) -> io::Result<Self> {
        use crate::exec::workspace_policy::{
            is_isolated_owner_private_path, state_can_be_inside_root,
        };
        let owner_filesystem = self.root == Path::new("/");
        if (self.state.starts_with(&self.root)
            && !state_can_be_inside_root(&self.root, &self.state))
            || self.root.starts_with(&self.state)
            || self
                .state
                .components()
                .any(|part| part == std::path::Component::ParentDir)
            || self.allowed.iter().any(|path| {
                !path.starts_with(&self.root)
                    || path.canonicalize().ok().as_deref() != Some(path)
                    || !path.is_dir()
                    || is_sensitive_workspace_path(path)
                    || (owner_filesystem && is_isolated_owner_private_path(path))
            })
        {
            return Err(rejected(
                "Invalid or overlapping private search workspace policy",
            ));
        }
        self.confined_scope(&self.root)?.admit(&self.root)?;
        self.confined = true;
        Ok(self)
    }

    fn confined_scope(&self, directory: &Path) -> io::Result<confined::Scope> {
        if self.root == Path::new("/") {
            // Whole-filesystem access is explicit at the ingress. An explicit
            // approved search directory may itself be a mount point such as
            // /mnt/work; keep NO_XDEV for all paths below that scan anchor.
            confined::Scope::pin_for_owner_filesystem(directory)
        } else {
            confined::Scope::pin(&self.root)
        }
    }

    fn confined_path_denied(&self, p: &Path) -> bool {
        self.confined
            && (is_sensitive_workspace_path(p)
                || (self.root == Path::new("/")
                    && crate::exec::workspace_policy::is_isolated_owner_private_path(p)))
    }

    fn record_kind(&self) -> &'static str {
        if self.confined {
            confined::KIND
        } else {
            "search"
        }
    }

    fn allowed_directories(&self) -> io::Result<Cow<'_, [PathBuf]>> {
        if self.confined {
            return Ok(Cow::Borrowed(&self.allowed));
        }
        let default = self.state.join("security-policy.json");
        let path = self.policy_file.as_deref().unwrap_or(&default);
        match crate::exec::workspace_policy::WorkspacePolicy::read(path) {
            Ok(Some(policy)) => Ok(Cow::Owned(policy.allowed_directories)),
            Ok(None) if self.policy_file.is_some() => Err(rejected("Shared policy unavailable")),
            Ok(None) => Ok(Cow::Borrowed(&self.allowed)),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                Err(rejected("Invalid remote policy"))
            }
            Err(error) => Err(error),
        }
    }

    fn file(&self, id: &str, suffix: &str) -> PathBuf {
        self.state.join(format!("{id}.{suffix}"))
    }
    fn scoped(&self, p: &Path, allowed: &[PathBuf]) -> bool {
        if !p.starts_with(&self.root)
            || crate::exec::workspace_policy::is_private_web_state(p)
            || self.confined_path_denied(p)
            || !allowed.iter().any(|a| p.starts_with(a))
            || p.components().any(|c| c == std::path::Component::ParentDir)
        {
            return false;
        }
        // Like Path.resolve(strict=False), a missing directory remains in
        // scope if its closest existing ancestor is canonical.
        for ancestor in p.ancestors() {
            match ancestor.canonicalize() {
                Ok(canonical) => return canonical == ancestor,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    if !fs::symlink_metadata(ancestor)
                        .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
                    {
                        return false;
                    }
                }
                Err(_) => return false,
            }
        }
        false
    }
    fn meta(&self, id: &str) -> io::Result<Meta> {
        if !valid_id(id) {
            return Err(rejected("Invalid session ID"));
        }
        ensure_state(&self.state)?;
        let m: Meta = load_json(&self.file(id, "json")).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                rejected("Unknown session ID")
            } else {
                e
            }
        })?;
        if m.id != id
            || m.kind != self.record_kind()
            || !m.created_at.is_finite()
            || !self.scoped(&m.directory, &self.allowed_directories()?)
        {
            return Err(rejected("Unknown session ID"));
        }
        Ok(m)
    }
    fn metadata(&self, inventory: Option<&[PathBuf]>) -> io::Result<Vec<Meta>> {
        let mut rows = Vec::new();
        let mut count = 0;
        for (index, entry) in fs::read_dir(&self.state)?.enumerate() {
            if inventory.is_some() && index >= 4096 {
                return Err(rejected("Search inventory scan limit reached"));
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
            if inventory.is_some() && count > 1024 {
                return Err(rejected("Search inventory metadata limit reached"));
            }
            if let Ok(m) = load_json::<Meta>(&self.file(id, "json")) {
                if m.id == id
                    && m.kind == self.record_kind()
                    && m.created_at.is_finite()
                    && inventory.is_none_or(|allowed| self.scoped(&m.directory, allowed))
                {
                    rows.push(m);
                }
            }
        }
        Ok(rows)
    }
    fn exit(&self, id: &str) -> Option<String> {
        String::from_utf8(read_regular(&self.file(id, "exit"), META_CAP).ok()?).ok()
    }
    fn state_of(&self, m: &Meta, capped: bool) -> State {
        if let Ok(raw) = read_regular(&self.file(&m.id, "exit"), 8) {
            let code = raw.trim_ascii();
            if (1..=3).contains(&code.len()) && code.iter().all(u8::is_ascii_digit) {
                return match code {
                    b"0" | b"1" => State::Succeeded,
                    b"141" if capped || self.confined => State::Truncated,
                    _ => State::Failed,
                };
            }
        }
        // A cancellation request is not proof that the worker has exited.
        // Keep the result page live until the worker is no longer writing.
        if m.worker_running() {
            return State::Running;
        }
        if cancelled(&self.file(&m.id, "cancelled")) {
            return State::Cancelled;
        }
        State::Unknown
    }
    pub fn search_start(&self, mut q: SearchRequest) -> io::Result<Started> {
        if !valid_string(&q.pattern, 300) {
            return Err(rejected("Invalid search"));
        }
        path_str(&q.directory).map_err(|_| rejected("Invalid path"))?;
        if !q.directory.is_absolute() {
            if q.directory
                .components()
                .any(|c| c == std::path::Component::ParentDir)
            {
                return Err(rejected("Parent traversal prohibited"));
            }
            q.directory = self.root.join(q.directory);
        }
        if self.confined {
            // Disallow lexical traversal and path aliases before canonicalizing.
            // Normalize only harmless dot components (e.g. workspace/.).
            if q.directory
                .components()
                .any(|p| p == std::path::Component::ParentDir)
            {
                return Err(rejected("Parent traversal prohibited"));
            }
            q.directory = q.directory.components().collect();
        } else {
            q.directory = q.directory.canonicalize()?;
        }
        if !q.directory.starts_with(&self.root)
            || crate::exec::workspace_policy::is_private_web_state(&q.directory)
            || self.confined_path_denied(&q.directory)
        {
            return Err(rejected("Outside desktop root"));
        }
        if !self
            .allowed_directories()?
            .iter()
            .any(|a| q.directory.starts_with(a))
        {
            return Err(rejected("Path outside configured allowedDirectories"));
        }
        let private_scope = if self.confined {
            let scope = self.confined_scope(&q.directory)?;
            scope.admit(&q.directory)?;
            Some(scope)
        } else {
            None
        };
        if !q.directory.is_dir() {
            return Err(rejected("Search path must be a directory"));
        }
        if q.file_glob
            .as_ref()
            .is_some_and(|g| !(1..=128).contains(&g.chars().count()))
        {
            return Err(rejected("Invalid file glob"));
        }
        if self.confined {
            confined::validate_matcher(&q)?;
        } else if !is_executable(&self.rg) {
            return Err(rejected(
                "Search requires an executable ripgrep at the configured path",
            ));
        }
        ensure_state(&self.state)?;
        let _lock = state_lock(&self.state)?;
        let mut running = 0;
        for old in self.metadata(None)? {
            if old.worker_running() {
                running += 1;
            } else if now() - old.created_at > 86400.0 {
                // Remove metadata first so a concurrently reading client cannot discover a pruned record.
                if fs::remove_file(self.file(&old.id, "json")).is_ok() {
                    for suffix in ["log", "exit", "activity", "cancelled"] {
                        let _ = fs::remove_file(self.file(&old.id, suffix));
                    }
                }
            }
        }
        if running >= 8 {
            return Err(rejected("Search limit reached"));
        }
        let id = format!("yesko-s-{}", hex_id()?);
        let directory = q.directory.clone();
        let search_type = q.search_type;
        let payload = match private_scope {
            Some(scope) => serde_json::to_vec(&confined::Request { scope, query: q }),
            None => serde_json::to_vec(&q),
        }
        .map_err(other)?;
        if payload.len() > META_CAP {
            return Err(invalid("Search request too large"));
        }
        let mut m = Meta {
            id: id.clone(),
            kind: self.record_kind().into(),
            directory,
            search_type,
            created_at: now(),
            process_identity: Value::Null,
        };
        create_private(&self.file(&id, "log"))?;
        save_json(&self.file(&id, "json"), &m)?;
        let mut launcher = crate::worker_command(&self.worker, "search");
        if self.confined {
            launcher.env_clear();
        }
        let mut child = launcher
            .arg(&self.state)
            .arg(&id)
            .arg(&self.rg)
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        m.process_identity = json!(identity(child.id()));
        // Publish identity before giving the worker its query. A fast search
        // cannot exit before its identity has been recorded.
        let _ = save_json(&self.file(&id, "json"), &m);
        // Query is transferred over a private pipe, not persisted in metadata.
        if let Some(mut input) = child.stdin.take() {
            let _ = input.write_all(&payload);
        }
        thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(Started {
            running: self.state_of(&m, false) == State::Running,
            id,
            offset: 0,
        })
    }
    pub fn search_results(&self, id: &str, offset: usize, limit: usize) -> io::Result<Results> {
        let m = self.meta(id)?;
        pagination(offset, limit, MAX_RESULT_OFFSET, "Invalid pagination")?;
        let running = self.state_of(&m, false) == State::Running;
        let exit_code = self.exit(id);
        let (log, size) = open_regular(&self.file(id, "log"))?;
        let mut data = Vec::new();
        log.take(LOG_CAP as u64).read_to_end(&mut data)?;
        let (total, records) = if self.confined {
            confined::page(
                m.search_type,
                &m.directory,
                &data,
                offset,
                limit,
                self.root == Path::new("/"),
            )
        } else {
            match_page(m.search_type, &data, offset, limit)
        };
        let next = (offset + limit < total).then_some(offset + limit);
        let output_truncated = size >= LOG_CAP as u64
            || data.len() == LOG_CAP
            || (self.confined && exit_code.as_deref() == Some("141"));
        Ok(Results {
            id: id.into(),
            running,
            offset,
            total_so_far: total,
            next_offset: next,
            has_more: next.is_some() || running,
            output_truncated,
            results: records,
            exit_code,
        })
    }
    pub fn search_stop(&self, id: &str) -> io::Result<Stopped> {
        if !valid_id(id) {
            return Err(rejected("Invalid session ID"));
        }
        ensure_state(&self.state)?;
        let lock = state_lock(&self.state)?;
        // The start path publishes the worker identity under the same lock.
        let m = self.meta(id)?;
        let mut stopped = self.state_of(&m, false) != State::Running;
        // Imported UD records are readable, but their tmux workers do not
        // observe the native cancellation marker. Do not claim to stop them.
        if !stopped && id.starts_with("yesko-s-") {
            let marker = self.file(id, "cancelled");
            if !cancelled(&marker) {
                atomic(&marker, b"1")?;
            }
            // The worker also takes this lock on completion. Release it
            // before waiting so that the worker can actually exit.
            drop(lock);
            let deadline = Instant::now() + STOP_CONFIRM_TIMEOUT;
            loop {
                stopped = !m.worker_running();
                let remaining = deadline.saturating_duration_since(Instant::now());
                if stopped || remaining.is_zero() {
                    break;
                }
                thread::sleep(CANCEL_POLL.min(remaining));
            }
        }
        Ok(Stopped {
            id: id.into(),
            stopped,
        })
    }
    pub fn list_searches(&self, limit: usize, offset: usize) -> io::Result<Inventory> {
        pagination(
            offset,
            limit,
            MAX_INVENTORY_OFFSET,
            "Invalid search inventory pagination",
        )?;
        ensure_state(&self.state)?;
        let allowed = self.allowed_directories()?;
        let mut rows = self.metadata(Some(&allowed))?;
        rows.sort_by(|a, b| {
            b.created_at
                .partial_cmp(&a.created_at)
                .expect("finite creation times")
                .then_with(|| a.id.cmp(&b.id))
        });
        let mut searches = Vec::new();
        let mut remaining = PAGE_CAP;
        for m in rows.iter().skip(offset).take(limit) {
            let (mut count, mut capped) = (None, false);
            if let Ok((log, size)) = open_regular(&self.file(&m.id, "log")) {
                let to_read = size.min(LOG_CAP as u64) as usize;
                if to_read > remaining && !searches.is_empty() {
                    break;
                }
                let mut data = Vec::new();
                if log.take(to_read as u64).read_to_end(&mut data).is_ok() {
                    remaining -= data.len();
                    capped = size >= LOG_CAP as u64;
                    count = Some(if self.confined {
                        confined::page(
                            m.search_type,
                            &m.directory,
                            &data,
                            0,
                            0,
                            self.root == Path::new("/"),
                        )
                        .0
                    } else {
                        captured_matches(m.search_type, &data)
                    });
                }
            }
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
fn pagination(
    offset: usize,
    limit: usize,
    max_offset: usize,
    message: &'static str,
) -> io::Result<()> {
    if offset > max_offset || !(1..=100).contains(&limit) {
        Err(rejected(message))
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
    ensure_state(state)?;
    let file = |suffix: &str| state.join(format!("{id}.{suffix}"));
    let result = (|| -> io::Result<i32> {
        let mut payload = Vec::new();
        io::stdin()
            .take(META_CAP as u64 + 1)
            .read_to_end(&mut payload)?;
        if payload.len() > META_CAP {
            return Err(invalid("Search request too large"));
        }
        // Sending the query follows the launcher's atomic metadata replacement.
        // Opening the old inode earlier can race unlink and fail the link check.
        let m: Meta = load_json(&file("json"))?;
        if m.id != id || !matches!(m.kind.as_str(), "search" | confined::KIND) {
            return Err(invalid("Invalid worker metadata"));
        }
        let (q, private_scope) = if m.kind == confined::KIND {
            let request: confined::Request = serde_json::from_slice(&payload).map_err(other)?;
            (request.query, Some(request.scope))
        } else {
            (
                serde_json::from_slice::<SearchRequest>(&payload).map_err(other)?,
                None,
            )
        };
        if q.directory != m.directory
            || q.search_type != m.search_type
            || q.directory.canonicalize()? != q.directory
            || crate::exec::workspace_policy::is_private_web_state(&q.directory)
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
        if cancelled(&file("cancelled")) {
            return Ok(0);
        }
        if let Some(scope) = private_scope {
            let code = confined::run(&scope, &q, &mut log, || cancelled(&file("cancelled")))?;
            log.sync_all()?;
            return Ok(code);
        }
        let mut child = match Command::new(rg)
            .args(args(&q))
            .current_dir(&m.directory)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(127),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Ok(126),
            Err(error) => return Err(error),
        };
        let mut stdout = child.stdout.take().ok_or_else(|| other("Missing stdout"))?;
        let read_failed = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&read_failed);
        let reader = thread::spawn(move || -> io::Result<()> {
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
                drop(stdout);
                log.sync_all()
            })();
            if result.is_err() {
                signal.store(true, Ordering::Release);
            }
            result
        });
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if cancelled(&file("cancelled")) || read_failed.load(Ordering::Acquire) {
                // The direct child is unreaped, so its process group ID cannot
                // be reused while we signal it.
                unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                break child.wait()?;
            }
            thread::sleep(CANCEL_POLL);
        };
        reader
            .join()
            .map_err(|_| other("Search reader panicked"))??;
        Ok(status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
    })();
    // Serialize completion with stop. Whichever publishes first determines
    // the terminal state, including when rg exits as stop is requested.
    let _lock = state_lock(state)?;
    if !cancelled(&file("cancelled")) {
        let code = result.as_ref().copied().unwrap_or(2);
        atomic(&file("exit"), code.to_string().as_bytes())?;
    }
    result.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ripgrep_resolution_prefers_the_system_executable_and_skips_directories() {
        let executable = std::env::current_exe().unwrap();
        let directory = executable.parent().unwrap();
        let missing = executable.join("rg");
        assert_eq!(
            choose_ripgrep(&executable, Path::new("/bin/sh")),
            executable
        );
        assert_eq!(choose_ripgrep(directory, &executable), executable);
        assert_eq!(choose_ripgrep(&missing, &executable), executable);
        assert_eq!(choose_ripgrep(&missing, directory), missing);
    }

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
