//! Secure Tunnel search. Uses a pinned Linux workspace and typed results,
//! never passes any workspace file paths to an external executable.
use super::{is_sensitive_workspace_path, rejected, short, SearchKind, SearchRequest, LOG_CAP};
use crate::exec::workspace_policy::is_isolated_owner_private_path;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    ffi::{CString, OsStr},
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

pub(super) const KIND: &str = "search-confined-v1";
pub(super) const TRUNCATED: i32 = 141;
const MAX_DIRS: usize = 2048;
const MAX_DEPTH: usize = 32;
const MAX_ENTRIES: usize = 16384;
const MAX_FILE: u64 = 2 * 1024 * 1024;
const MAX_SCAN: u64 = 128 * 1024 * 1024;
const MAX_PATH: usize = 4096;
const MAX_RECORD: usize = 32 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scope {
    root: PathBuf,
    device: u64,
    inode: u64,
    #[serde(default)]
    owner_filesystem: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub(super) scope: Scope,
    pub(super) query: SearchRequest,
}

fn denied() -> io::Error {
    rejected("Private search path unavailable or outside workspace policy")
}

fn fd_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn named(file: &File, path: &Path) -> bool {
    fs::read_link(fd_path(file)).is_ok_and(|actual| actual == path)
        && file
            .metadata()
            .ok()
            .zip(fs::symlink_metadata(path).ok())
            .is_some_and(|(a, b)| {
                !b.file_type().is_symlink() && a.dev() == b.dev() && a.ino() == b.ino()
            })
}

fn normalized_visible(path: &Path) -> bool {
    path.is_absolute()
        && path
            .to_str()
            .is_some_and(|p| p.len() <= MAX_PATH && !p.chars().any(char::is_control))
        && path.components().collect::<PathBuf>().as_os_str() == path.as_os_str()
        && !path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
        && !is_sensitive_workspace_path(path)
}

fn visible(path: &Path, owner_filesystem: bool) -> bool {
    normalized_visible(path) && (!owner_filesystem || !is_isolated_owner_private_path(path))
}

fn root_handle(path: &Path, owner_filesystem: bool) -> io::Result<File> {
    if !visible(path, owner_filesystem)
        || (path == Path::new("/") && !owner_filesystem)
        || (!owner_filesystem
            && ["/proc", "/sys", "/dev", "/run"]
                .iter()
                .any(|p| path.starts_with(p)))
        || path.canonicalize().ok().as_deref() != Some(path)
    {
        return Err(denied());
    }
    let anchor = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| denied())?;
    if !named(&anchor, path) {
        return Err(denied());
    }
    Ok(anchor)
}

impl Scope {
    pub(super) fn pin(root: &Path) -> io::Result<Self> {
        Self::pin_for(root, false)
    }

    pub(super) fn pin_for_owner_filesystem(directory: &Path) -> io::Result<Self> {
        Self::pin_for(directory, true)
    }

    fn pin_for(root: &Path, owner_filesystem: bool) -> io::Result<Self> {
        let metadata = root_handle(root, owner_filesystem)?.metadata()?;
        Ok(Self {
            root: root.into(),
            device: metadata.dev(),
            inode: metadata.ino(),
            owner_filesystem,
        })
    }

    fn anchor(&self) -> io::Result<File> {
        let anchor = root_handle(&self.root, self.owner_filesystem)?;
        let metadata = anchor.metadata()?;
        if metadata.dev() != self.device || metadata.ino() != self.inode {
            return Err(denied());
        }
        Ok(anchor)
    }

    pub(super) fn admit(&self, directory: &Path) -> io::Result<()> {
        let anchor = self.anchor()?;
        let dir = self.open_beneath(&anchor, directory, true)?;
        if !dir.metadata()?.is_dir() {
            return Err(denied());
        }
        Ok(())
    }

    fn open_beneath(&self, anchor: &File, path: &Path, directory: bool) -> io::Result<File> {
        if !visible(path, self.owner_filesystem) || !named(anchor, &self.root) {
            return Err(denied());
        }
        let relative = path.strip_prefix(&self.root).map_err(|_| denied())?;
        let relative = if relative.as_os_str().is_empty() {
            OsStr::new(".")
        } else {
            relative.as_os_str()
        };
        let relative = CString::new(relative.as_bytes()).map_err(|_| denied())?;
        // openat2(2) Linux ABI. Resolve cannot cross symlinks, mount points
        // (including bind mounts), or the pinned directory. No weaker
        // fallback when the kernel or sandbox cannot enforce this.
        #[repr(C)]
        struct OpenHow {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        let flags = libc::O_PATH
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | if directory { libc::O_DIRECTORY } else { 0 };
        let how = OpenHow {
            flags: flags as u64,
            mode: 0,
            resolve: 0x01 | 0x02 | 0x04 | 0x08,
        };
        // SAFETY: The anchor and both pointers live until the syscall returns.
        let opened = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                anchor.as_raw_fd(),
                relative.as_ptr(),
                &how,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if opened < 0 {
            let error = io::Error::last_os_error();
            return Err(
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ENOSYS | libc::EINVAL | libc::EPERM)
                ) {
                    rejected("Private search requires support for confined openat2 path resolution")
                } else {
                    denied()
                },
            );
        }
        // SAFETY: Successful openat2 produced a fresh, owned descriptor.
        let file = unsafe { File::from_raw_fd(opened as libc::c_int) };
        if !named(&file, path) || !named(anchor, &self.root) {
            return Err(denied());
        }
        Ok(file)
    }
}

fn glob_text(glob: &str) -> io::Result<String> {
    // A deliberately small include-only grammar. Unsupported exclusion,
    // alternation, classes and escape syntax fail instead of changing policy.
    if glob.starts_with('!') || glob.chars().any(|c| c.is_control() || "[]{}\\".contains(c)) {
        return Err(rejected(
            "Private search supports include globs with *, ** and ?",
        ));
    }
    let mut out = String::new();
    let mut chars = glob.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '*' if chars.next_if_eq(&'*').is_some() => {
                if chars.next_if_eq(&'/').is_some() {
                    out.push_str("(?:.*/)?");
                } else {
                    out.push_str(".*");
                }
            }
            '*' => out.push_str("[^/]*"),
            '?' => out.push_str("[^/]"),
            ch => out.push_str(&regex::escape(&ch.to_string())),
        }
    }
    Ok(out)
}

struct Matcher {
    pattern: Regex,
    pattern_uses_relative_path: bool,
    glob: Option<(Regex, bool)>,
}

impl Matcher {
    fn new(q: &SearchRequest) -> io::Result<Self> {
        let compile = |source: &str| {
            RegexBuilder::new(source)
                .case_insensitive(q.ignore_case)
                .size_limit(512 * 1024)
                .dfa_size_limit(1024 * 1024)
                .build()
                .map_err(|_| rejected("Invalid or too complex private search expression"))
        };
        let source = if q.literal {
            regex::escape(&q.pattern)
        } else if q.search_type == SearchKind::Files {
            glob_text(&q.pattern)?
        } else {
            q.pattern.clone()
        };
        let glob = q
            .file_glob
            .as_ref()
            .map(|glob| {
                let source = glob_text(glob)?;
                Ok::<_, io::Error>((compile(&format!("\\A(?:{source})\\z"))?, glob.contains('/')))
            })
            .transpose()?;
        Ok(Self {
            pattern: compile(&source)?,
            pattern_uses_relative_path: q.pattern.contains('/'),
            glob,
        })
    }
    fn eligible(&self, kind: SearchKind, name: &str, relative: &str) -> bool {
        self.glob.as_ref().is_none_or(|(regex, with_path)| {
            regex.is_match(if *with_path { relative } else { name })
        }) && (kind != SearchKind::Files
            || self.pattern.is_match(if self.pattern_uses_relative_path {
                relative
            } else {
                name
            }))
    }
}

pub(super) fn validate_matcher(q: &SearchRequest) -> io::Result<()> {
    Matcher::new(q).map(|_| ())
}

fn same_file_version(a: &Metadata, b: &Metadata) -> bool {
    a.is_file()
        && b.is_file()
        && a.nlink() == 1
        && b.nlink() == 1
        && (
            a.dev(),
            a.ino(),
            a.len(),
            a.mtime(),
            a.mtime_nsec(),
            a.ctime(),
            a.ctime_nsec(),
        ) == (
            b.dev(),
            b.ino(),
            b.len(),
            b.mtime(),
            b.mtime_nsec(),
            b.ctime(),
            b.ctime_nsec(),
        )
}

fn file_text(pin: &File, path: &Path, expected: &Metadata) -> io::Result<Option<String>> {
    if !expected.is_file()
        || expected.nlink() != 1
        || expected.len() > MAX_FILE
        || !named(pin, path)
    {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    let mut inp = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(fd_path(pin))?;
    if !same_file_version(expected, &inp.metadata()?) {
        return Ok(None);
    }
    Read::by_ref(&mut inp)
        .take(expected.len() + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != expected.len()
        || bytes.contains(&0)
        || !same_file_version(expected, &inp.metadata()?)
        || !named(pin, path)
    {
        return Ok(None);
    }
    Ok(String::from_utf8(bytes).ok())
}

fn append(row: &Value, used: &mut usize, out: &mut impl Write) -> io::Result<bool> {
    let bytes = serde_json::to_vec(row)?;
    if bytes.len() > MAX_RECORD || bytes.len() + 1 > LOG_CAP - *used {
        return Ok(false);
    }
    out.write_all(&bytes)?;
    out.write_all(b"\n")?;
    *used += bytes.len() + 1;
    Ok(true)
}

pub(super) fn run(
    scope: &Scope,
    q: &SearchRequest,
    out: &mut impl Write,
    cancelled: impl Fn() -> bool,
) -> io::Result<i32> {
    let matcher = Matcher::new(q)?;
    let anchor = scope.anchor()?;
    scope.open_beneath(&anchor, &q.directory, true)?;
    let mut queue = VecDeque::from([(q.directory.clone(), 0)]);
    let mut dirs = 0;
    let mut entries = 0;
    let mut scanned = 0;
    let mut used = 0;
    let mut matched = false;
    let mut incomplete = false;
    let deadline = Instant::now() + Duration::from_secs(45);
    // Avoid opening the cancellation sidecar for every line on large files.
    let mut next_cancel_check = Instant::now();
    let mut stop = || {
        let now = Instant::now();
        if now >= next_cancel_check {
            next_cancel_check = now + Duration::from_millis(12);
            if cancelled() {
                return Some(0);
            }
        }
        (now >= deadline).then_some(TRUNCATED)
    };
    while let Some((path, depth)) = queue.pop_front() {
        if let Some(code) = stop() {
            return Ok(code);
        }
        if dirs == MAX_DIRS {
            return Ok(TRUNCATED);
        }
        dirs += 1;
        let dir = match scope.open_beneath(&anchor, &path, true) {
            Ok(dir) => dir,
            Err(_) if path != q.directory => continue,
            Err(error) => return Err(error),
        };
        let children = match fs::read_dir(fd_path(&dir)) {
            Ok(children) => children,
            Err(_) => continue,
        };
        for child in children {
            if let Some(code) = stop() {
                return Ok(code);
            }
            if entries == MAX_ENTRIES {
                return Ok(TRUNCATED);
            }
            entries += 1;
            let Ok(child) = child else {
                continue;
            };
            let candidate = path.join(child.file_name());
            if !visible(&candidate, scope.owner_filesystem) {
                continue;
            }
            let Ok(kind) = child.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if depth < MAX_DEPTH {
                    queue.push_back((candidate, depth + 1));
                } else {
                    incomplete = true;
                }
                continue;
            }
            if !kind.is_file() {
                continue;
            }
            let relative = candidate
                .strip_prefix(&q.directory)
                .ok()
                .and_then(Path::to_str);
            let name = candidate.file_name().and_then(OsStr::to_str);
            let (Some(relative), Some(name)) = (relative, name) else {
                continue;
            };
            if !matcher.eligible(q.search_type, name, relative) {
                continue;
            }
            let Ok(pin) = scope.open_beneath(&anchor, &candidate, false) else {
                continue;
            };
            let Ok(info) = pin.metadata() else {
                continue;
            };
            if !info.is_file() || info.nlink() != 1 {
                continue;
            }
            if q.search_type == SearchKind::Files {
                if !append(&json!({"path": candidate}), &mut used, out)? {
                    return Ok(TRUNCATED);
                }
                matched = true;
                continue;
            }
            if info.len() > MAX_FILE {
                incomplete = true;
                continue;
            }
            // Bound total I/O even for files concurrently modified or skipped.
            scanned += info.len() + 1;
            if scanned > MAX_SCAN {
                return Ok(TRUNCATED);
            }
            let Ok(Some(content)) = file_text(&pin, &candidate, &info) else {
                continue;
            };
            let mut file_matches = 0;
            for (line, text) in content.lines().enumerate() {
                if let Some(code) = stop() {
                    return Ok(code);
                }
                if !matcher.pattern.is_match(text) {
                    continue;
                }
                if file_matches == 1000 {
                    incomplete = true;
                    break;
                }
                if !named(&pin, &candidate) || !named(&anchor, &scope.root) {
                    break;
                }
                file_matches += 1;
                if !append(
                    &json!({"path": candidate, "line": line + 1, "text": short(text, 450)}),
                    &mut used,
                    out,
                )? {
                    return Ok(TRUNCATED);
                }
                matched = true;
            }
        }
    }
    Ok(if incomplete {
        TRUNCATED
    } else {
        i32::from(!matched)
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    path: PathBuf,
    line: Option<usize>,
    text: Option<String>,
}

pub(super) fn page(
    kind: SearchKind,
    directory: &Path,
    log: &[u8],
    offset: usize,
    limit: usize,
    owner_filesystem: bool,
) -> (usize, Vec<Value>) {
    let mut total = 0;
    let mut page = Vec::new();
    for line in log.split_inclusive(|b| *b == b'\n') {
        if !line.ends_with(b"\n") || line.len() > MAX_RECORD + 1 {
            continue;
        }
        let Ok(row) = serde_json::from_slice::<Record>(line) else {
            continue;
        };
        if !visible(&row.path, owner_filesystem)
            || !row.path.starts_with(directory)
            || row.path == directory
        {
            continue;
        }
        let valid = match (&row.line, &row.text, kind) {
            (None, None, SearchKind::Files) => true,
            (Some(line), Some(text), SearchKind::Content) => {
                *line > 0 && text.chars().count() <= 450
            }
            _ => false,
        };
        if !valid {
            continue;
        }
        if total >= offset && page.len() < limit {
            let value = match (row.line, row.text) {
                (Some(line), Some(text)) => json!({"path": row.path, "line": line, "text": text}),
                _ => json!({"path": row.path}),
            };
            page.push(value);
        }
        total += 1;
    }
    (total, page)
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn confined_worker_only_retains_ordinary_one_link_workspace_files() {
        let base =
            std::env::temp_dir().join(format!("yesko-confined-search-{}", hex_id().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(base.clone());
        let root = base.join("workspace");
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("nested")).unwrap();
        fs::create_dir(root.join("nested/.yesko-web-private")).unwrap();
        fs::create_dir(root.join("config-credentials")).unwrap();
        fs::write(root.join("nested/document.txt"), "allowed marker\n").unwrap();
        fs::write(root.join("nested/.env"), "hidden marker\n").unwrap();
        fs::write(
            root.join("nested/.yesko-web-private/item.txt"),
            "private marker\n",
        )
        .unwrap();
        fs::write(
            root.join("config-credentials/record.txt"),
            "private marker\n",
        )
        .unwrap();
        fs::write(base.join("outside.txt"), "outside marker\n").unwrap();
        symlink(&base, root.join("alias")).unwrap();
        symlink(base.join("outside.txt"), root.join("alias.txt")).unwrap();
        fs::hard_link(base.join("outside.txt"), root.join("shared-inode.txt")).unwrap();

        for search_type in [SearchKind::Files, SearchKind::Content] {
            let query = SearchRequest {
                directory: root.clone(),
                pattern: if search_type == SearchKind::Files {
                    "txt"
                } else {
                    "marker"
                }
                .into(),
                search_type,
                literal: true,
                ignore_case: false,
                file_glob: Some("**/*".into()),
            };
            let scope = super::Scope::pin(&root).unwrap();
            let mut log = Vec::new();
            super::run(&scope, &query, &mut log, || false).unwrap();
            let logged = String::from_utf8(log).unwrap();
            let records: Vec<Value> = logged
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(records.len(), 1, "only the ordinary file is admitted");
            assert_eq!(
                records[0]["path"],
                root.join("nested/document.txt").to_str().unwrap()
            );
            if search_type == SearchKind::Content {
                assert_eq!(records[0]["text"], "allowed marker");
                assert_eq!(records[0]["line"], 1);
            }
        }
    }
}
