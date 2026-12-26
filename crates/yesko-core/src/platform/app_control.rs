//! Bounded owner XDG desktop catalog and typed launch by installed ID.
//! Callers must enforce existing desktop seat authorization before launch.
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, Metadata, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const MAX_SCAN_READ_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ROOTS: usize = 16;
const MAX_SCANNED: usize = 8192;
const MAX_APPS: usize = 1024;
const MAX_DEPTH: usize = 8;
const MAX_ENTRY: u64 = 256 * 1024;
const MAX_ID: usize = 240;
const MAX_NAME: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppInfo {
    pub id: String,
    pub name: String,
}
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct LaunchReceipt {
    pub id: String,
    pub accepted: bool,
}
#[derive(Debug, PartialEq, Eq)]
struct EntryStamp {
    metadata: (u64, u64, u64, i64, i64, i64, i64, u32, u32),
    digest: [u8; 32],
}
#[derive(Debug)]
struct AppRecord {
    info: AppInfo,
    path: PathBuf,
    stamp: EntryStamp,
}
fn metadata_stamp(m: &Metadata) -> (u64, u64, u64, i64, i64, i64, i64, u32, u32) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
        m.uid(),
        m.mode(),
    )
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn invalid_catalog(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn valid_id(id: &str) -> bool {
    id.len() <= MAX_ID
        && id.strip_suffix(".desktop").is_some_and(|base| {
            !base.is_empty()
                && base.as_bytes()[0].is_ascii_alphanumeric()
                && base
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}
fn trusted(meta: &Metadata) -> bool {
    // This trusts local installed metadata owned by root or this account,
    // not group/world writable desktop launch files.
    (meta.uid() == 0 || meta.uid() == unsafe { libc::geteuid() }) && meta.mode() & 0o022 == 0
}
fn application_roots() -> io::Result<Vec<PathBuf>> {
    let absolute = |p: &std::ffi::OsStr| Path::new(p).is_absolute();
    let home = env::var_os("XDG_DATA_HOME")
        .filter(|p| absolute(p))
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME")
                .filter(|p| absolute(p))
                .map(|p| PathBuf::from(p).join(".local/share"))
        });
    let mut roots = Vec::new();
    if let Some(home) = home {
        roots.push(home.join("applications"));
    }
    let raw = env::var_os("XDG_DATA_DIRS")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    for dir in env::split_paths(&raw).filter(|p| p.is_absolute()) {
        let dir = dir.join("applications");
        if !roots.contains(&dir) {
            roots.push(dir);
        }
        if roots.len() > MAX_ROOTS {
            return Err(invalid_catalog("too many XDG application roots"));
        }
    }
    Ok(roots)
}
fn entry_string(raw: &str) -> Option<String> {
    let mut s = String::new();
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        let ch = if ch == '\\' {
            match chars.next()? {
                's' => ' ',
                '\\' => '\\',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                _ => return None,
            }
        } else {
            ch
        };
        if ch.is_control() {
            return None;
        }
        s.push(ch);
        if s.len() > MAX_NAME {
            return None;
        }
    }
    if s.trim().is_empty() {
        None
    } else {
        Some(s)
    }
}
fn executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
}
fn try_exec(value: &str) -> bool {
    if value.is_empty() || value.chars().any(char::is_control) {
        return false;
    }
    let path = Path::new(value);
    if path.is_absolute() {
        return executable(path);
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    {
        return false;
    }
    ["/usr/bin", "/bin", "/usr/local/bin"]
        .iter()
        .any(|dir| executable(&Path::new(dir).join(path)))
}
fn parse_entry(raw: &str, desktop: &str) -> Option<(String, bool)> {
    let mut relevant = BTreeMap::new();
    let mut active = false;
    let mut seen = false;
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            active = line == "[Desktop Entry]";
            if active {
                if seen {
                    return None;
                }
                seen = true;
            }
            continue;
        }
        if !active {
            continue;
        }
        let (key, value) = line.split_once('=')?;
        let key = key.trim();
        let value = value.trim();
        if matches!(
            key,
            "Type"
                | "Name"
                | "Exec"
                | "TryExec"
                | "Hidden"
                | "NoDisplay"
                | "OnlyShowIn"
                | "NotShowIn"
                | "DBusActivatable"
        ) && relevant.insert(key, value).is_some()
        {
            return None;
        }
    }
    let flag = |k| match relevant.get(k).copied() {
        None | Some("false") => Some(false),
        Some("true") => Some(true),
        _ => None,
    };
    if relevant.get("Type").copied() != Some("Application") || flag("Hidden")? || flag("NoDisplay")?
    {
        return None;
    }
    let in_desktop = |value: &str| {
        value
            .split(';')
            .filter(|v| !v.is_empty())
            .any(|v| desktop.split(':').any(|d| d == v))
    };
    if relevant.get("OnlyShowIn").is_some_and(|v| !in_desktop(v))
        || relevant.get("NotShowIn").is_some_and(|v| in_desktop(v))
    {
        return None;
    }
    if relevant.get("TryExec").is_some_and(|v| !try_exec(v)) {
        return None;
    }
    let dbus = flag("DBusActivatable")?;
    if !dbus
        && !relevant
            .get("Exec")
            .is_some_and(|v| !v.is_empty() && !v.chars().any(char::is_control))
    {
        return None;
    }
    entry_string(relevant.get("Name")?).map(|name| (name, dbus))
}
fn scan_directory(
    root: &Path,
    dir: &Path,
    depth: usize,
    scanned: &mut usize,
    candidates: &mut BTreeMap<String, Option<PathBuf>>,
) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(invalid_catalog("application directory nesting limit"));
    }
    for entry in fs::read_dir(dir)? {
        *scanned += 1;
        if *scanned > MAX_SCANNED {
            return Err(invalid_catalog("application scan limit"));
        }
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() && !meta.file_type().is_symlink() {
            if trusted(&meta) && path.canonicalize()? == path {
                scan_directory(root, &path, depth + 1, scanned, candidates)?;
            }
            continue;
        }
        let Some(rel) = path.strip_prefix(root).ok().and_then(Path::to_str) else {
            continue;
        };
        let id = rel.replace('/', "-");
        if !valid_id(&id) {
            continue;
        }
        let admitted = meta.is_file()
            && !meta.file_type().is_symlink()
            && trusted(&meta)
            && meta.len() <= MAX_ENTRY
            && path
                .canonicalize()
                .is_ok_and(|p| p == path && p.starts_with(root));
        // Duplicate desktop IDs in one XDG directory are ambiguous.
        candidates
            .entry(id)
            .and_modify(|p| *p = None)
            .or_insert_with(|| admitted.then_some(path));
    }
    Ok(())
}
fn read_entry(path: &Path, remaining: &mut u64) -> io::Result<Option<(String, EntryStamp)>> {
    if path.canonicalize().ok().as_deref() != Some(path) {
        return Ok(None);
    }
    let Ok(mut file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
    else {
        return Ok(None);
    };
    let Ok(before) = file.metadata() else {
        return Ok(None);
    };
    if !before.is_file() || !trusted(&before) || before.len() > MAX_ENTRY {
        return Ok(None);
    }
    if before.len() > *remaining {
        return Err(invalid_catalog("application catalog read budget"));
    }
    let mut bytes = Vec::new();
    let read = file.by_ref().take(before.len()).read_to_end(&mut bytes);
    *remaining = remaining.saturating_sub(bytes.len() as u64);
    let (Ok(after), Ok(current)) = (file.metadata(), fs::symlink_metadata(path)) else {
        return Ok(None);
    };
    let metadata = metadata_stamp(&before);
    if read.is_err()
        || bytes.len() as u64 != before.len()
        || metadata_stamp(&after) != metadata
        || metadata_stamp(&current) != metadata
        || !current.is_file()
        || path.canonicalize().ok().as_deref() != Some(path)
    {
        return Ok(None);
    }
    let digest = Sha256::digest(&bytes).into();
    Ok(String::from_utf8(bytes)
        .ok()
        .filter(|s| !s.contains('\0'))
        .map(|s| (s, EntryStamp { metadata, digest })))
}
fn verify_entry(record: &AppRecord) -> io::Result<()> {
    let mut remaining = MAX_ENTRY;
    if !read_entry(&record.path, &mut remaining)?.is_some_and(|(_, stamp)| stamp == record.stamp) {
        return Err(invalid_catalog(
            "installed application changed; list again before launch",
        ));
    }
    Ok(())
}
fn discover(roots: &[PathBuf], desktop: &str) -> io::Result<BTreeMap<String, AppRecord>> {
    discover_with_budget(roots, desktop, MAX_SCAN_READ_BYTES)
}
fn discover_with_budget(
    roots: &[PathBuf],
    desktop: &str,
    mut remaining: u64,
) -> io::Result<BTreeMap<String, AppRecord>> {
    let mut scanned = 0;
    let mut selected = BTreeMap::new();
    for root in roots {
        match fs::symlink_metadata(root) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() && trusted(&m) => {}
            Ok(_) => return Err(invalid_catalog("untrusted XDG application directory")),
            Err(e) => return Err(e),
        }
        let actual = root.canonicalize()?;
        if &actual != root {
            return Err(invalid_catalog("noncanonical XDG application directory"));
        }
        let mut candidates = BTreeMap::new();
        scan_directory(root, root, 0, &mut scanned, &mut candidates)?;
        for (id, path) in candidates {
            selected.entry(id).or_insert(path);
        }
    }
    let mut out = BTreeMap::new();
    // Hidden/invalid high-priority files mask lower-priority IDs.
    for (id, path) in selected {
        let Some(path) = path else {
            continue;
        };
        let Some((raw, stamp)) = read_entry(&path, &mut remaining)? else {
            continue;
        };
        let Some((name, dbus)) = parse_entry(&raw, desktop) else {
            continue;
        };
        if dbus && path.file_name().and_then(std::ffi::OsStr::to_str) != Some(id.as_str()) {
            continue;
        }
        out.insert(
            id.clone(),
            AppRecord {
                info: AppInfo { id, name },
                path,
                stamp,
            },
        );
        if out.len() > MAX_APPS {
            return Err(invalid_catalog("application catalog size limit"));
        }
    }
    Ok(out)
}
fn catalog() -> io::Result<BTreeMap<String, AppRecord>> {
    discover(
        &application_roots()?,
        &env::var("XDG_CURRENT_DESKTOP").unwrap_or_default(),
    )
}
pub fn list_apps() -> io::Result<Vec<AppInfo>> {
    Ok(catalog()?.into_values().map(|r| r.info).collect())
}
fn launcher_command(path: &Path) -> Command {
    let mut cmd = Command::new("/usr/bin/gio");
    cmd.arg("launch")
        .arg(path)
        .current_dir("/")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for key in [
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "XDG_SESSION_TYPE",
        "XDG_CURRENT_DESKTOP",
        "XDG_DATA_HOME",
        "XDG_DATA_DIRS",
        "DBUS_SESSION_BUS_ADDRESS",
        "XAUTHORITY",
    ] {
        if let Some(value) = env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}
fn check_cancel(cancel: &AtomicBool) -> io::Result<()> {
    if cancel.load(Ordering::Relaxed) {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "application launch cancelled before execution",
        ))
    } else {
        Ok(())
    }
}
/// Success is launcher acceptance, not visible window or focus proof.
pub fn launch_app(id: &str, cancel: &AtomicBool) -> io::Result<LaunchReceipt> {
    launch_app_checked(id, cancel, || Ok(()))
}
pub fn launch_app_checked(
    id: &str,
    cancel: &AtomicBool,
    before_launch: impl FnOnce() -> io::Result<()>,
) -> io::Result<LaunchReceipt> {
    check_cancel(cancel)?;
    if !valid_id(id) {
        return Err(invalid("invalid installed application ID"));
    }
    let selected = catalog()?.remove(id).ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "application ID is not available")
    })?;
    check_cancel(cancel)?;
    // Owner/system installed metadata may be changed by the same account;
    // this does not sandbox what a trusted desktop entry executes.
    verify_entry(&selected)?;
    check_cancel(cancel)?;
    before_launch()?;
    check_cancel(cancel)?;
    let mut child = launcher_command(&selected.path).spawn()?;
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                return Ok(LaunchReceipt {
                    id: id.into(),
                    accepted: true,
                });
            }
            Ok(Some(_)) => {
                return Err(io::Error::other(
                    "application launcher reported failure; launch outcome unconfirmed",
                ));
            }
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::other(
                    "application launcher observation failed; launch outcome unknown",
                ));
            }
        }
        let cancelled = cancel.load(Ordering::Relaxed);
        if cancelled || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                if cancelled {
                    io::ErrorKind::Interrupted
                } else {
                    io::ErrorKind::TimedOut
                },
                "application request may already have been delivered; launch outcome unknown",
            ));
        }
        thread::sleep(Duration::from_millis(20));
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn item(dir: &Path, rel: &str, content: &str) {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    const APP: &str = "[Desktop Entry]\nType=Application\nName=Example App\nExec=private-command --private-argument\n";
    #[test]
    fn xdg_precedence_masks_hidden_and_deduplicates() {
        let tmp = tempfile::tempdir().unwrap();
        let user = tmp.path().join("user");
        let system = tmp.path().join("system");
        item(&user, "a.desktop", &format!("{APP}Hidden=true\n"));
        item(&system, "a.desktop", APP);
        item(&user, "nested/b.desktop", APP);
        item(
            &system,
            "nested-b.desktop",
            "[Desktop Entry]\nType=Application\nName=Wrong\nExec=ignored\n",
        );
        item(&system, "c.desktop", &format!("{APP}NoDisplay=true\n"));
        let map = discover(&[user, system], "Hyprland").unwrap();
        assert_eq!(
            map.keys().cloned().collect::<Vec<_>>(),
            ["nested-b.desktop"]
        );
        assert_eq!(map["nested-b.desktop"].info.name, "Example App");
        let serialized = serde_json::to_string(&map["nested-b.desktop"].info).unwrap();
        assert!(!serialized.contains("private-command"));
        assert!(!serialized.contains("private-argument"));
        assert!(!serialized.contains(tmp.path().to_str().unwrap()));
    }
    #[test]
    fn invalid_ambiguous_and_unsafe_entries_are_not_launchable() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("apps");
        item(&root, "foo-bar.desktop", APP);
        item(&root, "foo/bar.desktop", APP);
        item(
            &root,
            "is-invalid.desktop",
            "[Desktop Entry]\nType=Link\nName=Link\nURL=https://example.org/\n",
        );
        item(&root, "dup.desktop", &format!("{APP}Name=Other\n"));
        item(&root, "other.desktop", &format!("{APP}OnlyShowIn=GNOME;\n"));
        item(&root, "not.desktop", &format!("{APP}NotShowIn=Hyprland;\n"));
        item(
            &root,
            "try.desktop",
            &format!("{APP}TryExec=/nonexistent-yesko-app-123\n"),
        );
        item(tmp.path(), "outside.desktop", APP);
        symlink(
            tmp.path().join("outside.desktop"),
            root.join("link.desktop"),
        )
        .unwrap();
        assert!(discover(&[root], "Hyprland").unwrap().is_empty());
        for id in [
            "../evil.desktop",
            "https://bad.desktop",
            "-option.desktop",
            "a.desktop\n",
            "a.desktop; true",
            ".hidden.desktop",
            "a.desktop/b",
        ] {
            assert!(!valid_id(id), "{id}");
        }
        assert!(valid_id("org.example-Foo.desktop"));
    }
    #[test]
    fn exact_launcher_argv_and_no_secret_environment() {
        use std::ffi::OsStr;
        let path = Path::new("/home/test/.local/share/applications/a b.desktop");
        let cmd = launcher_command(path);
        assert_eq!(cmd.get_program(), OsStr::new("/usr/bin/gio"));
        assert_eq!(
            cmd.get_args().collect::<Vec<_>>(),
            [OsStr::new("launch"), path.as_os_str()]
        );
        assert!(cmd
            .get_envs()
            .all(|(key, _)| !key.to_string_lossy().contains("TOKEN")
                && !key.to_string_lossy().contains("KEY")));
    }
    #[test]
    fn precancel_does_not_resolve_or_launch() {
        let cancel = AtomicBool::new(true);
        assert_eq!(
            launch_app("invalid", &cancel).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }
    #[test]
    fn global_read_budget_and_nested_dbus_admission() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("apps");
        item(&root, "one.desktop", APP);
        item(&root, "two.desktop", APP);
        assert_eq!(
            discover_with_budget(
                std::slice::from_ref(&root),
                "Hyprland",
                APP.len() as u64 + 1
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
        let dbus = "[Desktop Entry]\nType=Application\nName=DBus app\nDBusActivatable=true\n";
        item(&root, "nest/org.example.App.desktop", dbus);
        item(&root, "org.example.Top.desktop", dbus);
        let entries = discover(&[root], "Hyprland").unwrap();
        assert!(!entries.contains_key("nest-org.example.App.desktop"));
        assert!(entries.contains_key("org.example.Top.desktop"));
    }
    #[test]
    fn changed_installed_entry_refuses_launch_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("apps");
        item(&root, "one.desktop", APP);
        let mut entries = discover(std::slice::from_ref(&root), "Hyprland").unwrap();
        let entry = entries.remove("one.desktop").unwrap();
        verify_entry(&entry).unwrap();
        item(
            &root,
            "one.desktop",
            &APP.replace("Example App", "Altered App"),
        );
        assert_eq!(
            verify_entry(&entry).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
