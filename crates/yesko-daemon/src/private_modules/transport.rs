//! Explicitly owner-configured subprocess MCP for the private Local worker.
//!
//! The Local opt-in file is $HOME/.config/yesko/modules.json, or the exact
//! YESKO_PRIVATE_MODULES_CONFIG override. It must be absolute, canonical, and
//! owner-owned 0600; no fallback if an explicit override is unavailable.
//! A module selects only an approved executable and exact upstream tool names;
//! MCP arguments never affect executable, cwd, environment, or argv selection.
//! Blender additionally pins PID and Linux start ticks and forces --exec off.
//! Never register this transport in public OAuth or legacy unisolated Web.
//! The privileged private Secure worker has a separate, nonsecret, root-owned
//! policy at /etc/yesko-secure-worker/modules.json and requires a dedicated
//! immutable root-provisioned donor bundle. No process environment can
//! redirect the Secure policy or make it consult the Local owner's policy.
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    env,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use yesko_core::contract::mcp::{decode_line, encode_line};

const CONFIG_ENV: &str = "YESKO_PRIVATE_MODULES_CONFIG";
const SECURE_CONFIG_PATH: &str = "/etc/yesko-secure-worker/modules.json";
const SECURE_NOT_PROVISIONED: &str =
    "Secure module requires a root-provisioned immutable donor bundle";
const BLENDER_WRITE_NOT_BOUND: &str =
    "Blender writes require an approved, pinned dedicated headless session";
const SAFE_BACKEND_ERROR: &str =
    "private backend reported an error; inspect local state and do not automatically retry";
const BAD_CONFIG: &str = "invalid private backend configuration";
const NOT_ALLOWED: &str = "private backend action is not enabled";
const UNAVAILABLE: &str = "private backend is unavailable";
const BUSY: &str = "private backend concurrency limit reached";
const PROTOCOL: &str = "private backend protocol error";
const DEADLINE: &str = "private backend deadline exceeded";
const CANCELLED: &str = "private backend call cancelled before dispatch";
const OUTCOME_UNKNOWN: &str = "private backend call may have completed; do not automatically retry";
const MAX_CONFIG: usize = 16 * 1024;
const MAX_INPUT: usize = 512 * 1024;
const MAX_FRAME: usize = 1024 * 1024 - 4096;
const ABSOLUTE_DEADLINE: Duration = Duration::from_secs(60);
const MAX_WAIT_SLICE: Duration = Duration::from_millis(40);
const MAX_CHILDREN: usize = 4;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    modules: Modules,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Modules {
    blender: Option<Blender>,
    messenger: Option<Messenger>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Blender {
    program: PathBuf,
    cwd: PathBuf,
    pid: u32,
    pid_start_ticks: u64,
    #[serde(default)]
    allow_dedicated_writes: bool,
    dedicated_bootstrap: Option<PathBuf>,
    actions: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Messenger {
    program: PathBuf,
    script: PathBuf,
    cwd: PathBuf,
    actions: Vec<String>,
}

enum Backend<'a> {
    Blender(&'a Blender),
    Messenger(&'a Messenger),
}

impl Policy {
    fn backend(&self, module: &str) -> Option<Backend<'_>> {
        match module {
            "blender" => self.modules.blender.as_ref().map(Backend::Blender),
            "messenger" => self.modules.messenger.as_ref().map(Backend::Messenger),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum PathKind {
    Directory,
    File,
    Executable,
}

fn owner() -> u32 {
    // SAFETY: geteuid has no pointer arguments or memory side effects.
    unsafe { libc::geteuid() }
}

fn trusted(path: &Path, kind: PathKind) -> Result<Metadata, &'static str> {
    let uid = owner();
    if !path.is_absolute() || path == Path::new("/") {
        return Err(BAD_CONFIG);
    }
    let canonical = path.canonicalize().map_err(|_| BAD_CONFIG)?;
    if canonical.as_os_str() != path.as_os_str() {
        return Err(BAD_CONFIG);
    }
    let parts: Vec<_> = path.ancestors().collect();
    let mut result = None;
    for (i, part) in parts.iter().enumerate().rev() {
        let info = fs::symlink_metadata(part).map_err(|_| BAD_CONFIG)?;
        if (info.uid() != 0 && info.uid() != uid) || info.file_type().is_symlink() {
            return Err(BAD_CONFIG);
        }
        if info.mode() & 0o022 != 0 {
            // Allow /tmp only as a parent of an existing private owner directory.
            // No process executable/config file may be directly in sticky /tmp.
            if *part != Path::new("/tmp")
                || info.uid() != 0
                || info.mode() & 0o7777 != 0o1777
                || i == 0
            {
                return Err(BAD_CONFIG);
            }
            let protected = fs::symlink_metadata(parts[i - 1]).map_err(|_| BAD_CONFIG)?;
            if !protected.is_dir() || protected.uid() != uid || protected.mode() & 0o7777 != 0o700 {
                return Err(BAD_CONFIG);
            }
        }
        if i == 0 {
            let valid = match kind {
                PathKind::Directory => info.is_dir(),
                PathKind::File => info.is_file(),
                PathKind::Executable => {
                    info.is_file() && info.mode() & 0o6000 == 0 && info.mode() & 0o111 != 0
                }
            };
            if !valid {
                return Err(BAD_CONFIG);
            }
            result = Some(info);
        } else if !info.is_dir() {
            return Err(BAD_CONFIG);
        }
    }
    result.ok_or(BAD_CONFIG)
}

fn same_metadata(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.uid() == right.uid()
        && left.mode() == right.mode()
        && left.nlink() == right.nlink()
        && left.len() == right.len()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
}

fn trusted_root(path: &Path, kind: PathKind) -> Result<Metadata, &'static str> {
    let meta = trusted(path, kind).map_err(|_| SECURE_NOT_PROVISIONED)?;
    // Secure trust may never take the owner's local sticky-temp exception.
    for element in path.ancestors() {
        let info = fs::symlink_metadata(element).map_err(|_| SECURE_NOT_PROVISIONED)?;
        if info.uid() != 0 || info.mode() & 0o022 != 0 || info.file_type().is_symlink() {
            return Err(SECURE_NOT_PROVISIONED);
        }
    }
    Ok(meta)
}

fn trusted_root_elf(path: &Path, kind: PathKind) -> Result<Metadata, &'static str> {
    let info = trusted_root(path, kind)?;
    if info.mode() & 0o6000 != 0 {
        return Err(SECURE_NOT_PROVISIONED);
    }
    let mut magic = [0; 4];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .map_err(|_| SECURE_NOT_PROVISIONED)?;
    if magic != *b"\x7fELF" {
        return Err(SECURE_NOT_PROVISIONED);
    }
    Ok(info)
}

fn blender_bundle_files(
    program: &Path,
    bootstrap: Option<&Path>,
) -> std::collections::BTreeSet<PathBuf> {
    let mut allowed = std::collections::BTreeSet::from([
        program.to_owned(),
        program.with_file_name("libbmcp_bridge.so"),
    ]);
    if let Some(script) = bootstrap {
        allowed.insert(script.to_owned());
    }
    allowed
}

fn permitted_config_identity(uid: u32, mode: u32, secure: bool, effective_uid: u32) -> bool {
    let mode = mode & 0o7777;
    if secure {
        uid == 0 && matches!(mode, 0o644 | 0o444 | 0o440)
    } else {
        uid == effective_uid && mode == 0o600
    }
}

fn read_policy(path: Option<&Path>, secure: bool) -> Result<Option<Policy>, &'static str> {
    let Some(path) = path else { return Ok(None) };
    if !path.is_absolute() {
        return Err(BAD_CONFIG);
    }
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(BAD_CONFIG),
        Ok(_) => {}
    }
    let expected = if secure {
        trusted_root(path, PathKind::File).map_err(|_| BAD_CONFIG)?
    } else {
        trusted(path, PathKind::File)?
    };
    if !permitted_config_identity(expected.uid(), expected.mode(), secure, owner())
        || expected.nlink() != 1
        || expected.len() > MAX_CONFIG as u64
    {
        return Err(BAD_CONFIG);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| BAD_CONFIG)?;
    if !same_metadata(&expected, &file.metadata().map_err(|_| BAD_CONFIG)?) {
        return Err(BAD_CONFIG);
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take((MAX_CONFIG + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| BAD_CONFIG)?;
    if bytes.len() > MAX_CONFIG
        || !same_metadata(&expected, &file.metadata().map_err(|_| BAD_CONFIG)?)
    {
        return Err(BAD_CONFIG);
    }
    let policy: Policy = serde_json::from_slice(&bytes).map_err(|_| BAD_CONFIG)?;
    Ok(Some(policy))
}

fn valid_action(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

impl Backend<'_> {
    fn actions(&self) -> &[String] {
        match self {
            Self::Blender(b) => &b.actions,
            Self::Messenger(m) => &m.actions,
        }
    }

    fn validate_actions(&self) -> Result<(), &'static str> {
        let names = self.actions();
        let unique: std::collections::BTreeSet<_> = names.iter().collect();
        if names.is_empty()
            || names.len() > 64
            || names.len() != unique.len()
            || names.iter().any(|s| !valid_action(s))
        {
            return Err(BAD_CONFIG);
        }
        Ok(())
    }

    fn validate_runtime(&self, secure: bool) -> Result<(), &'static str> {
        if secure {
            self.verify_secure_bundle()?;
        }
        match self {
            Self::Blender(b) => {
                trusted(&b.program, PathKind::Executable)?;
                trusted(&b.cwd, PathKind::Directory)?;
                if b.pid < 2 || b.pid_start_ticks == 0 {
                    return Err(BAD_CONFIG);
                }
            }
            Self::Messenger(m) => {
                trusted(&m.program, PathKind::Executable)?;
                trusted(&m.cwd, PathKind::Directory)?;
                trusted(&m.script, PathKind::File)?;
                if !m
                    .program
                    .file_name()
                    .is_some_and(|s| s.to_str().is_some_and(|s| s.starts_with("python3")))
                    || m.script.file_name().is_none_or(|s| s != "main.py")
                    || m.script.parent() != Some(m.cwd.as_path())
                {
                    return Err(BAD_CONFIG);
                }
            }
        }
        Ok(())
    }

    fn verify_secure_bundle(&self) -> Result<(), &'static str> {
        let (name, directory) = match self {
            Self::Blender(b) => ("blender", &b.cwd),
            Self::Messenger(m) => ("messenger", &m.cwd),
        };
        let base = Path::new("/usr/local/lib/yesko-modules").join(name);
        if directory.as_os_str() != base.as_os_str() {
            return Err(SECURE_NOT_PROVISIONED);
        }
        let root = trusted_root(directory, PathKind::Directory)?;
        let mut allowed = std::collections::BTreeSet::new();
        match self {
            Self::Blender(b) => {
                let program = trusted_root_elf(&b.program, PathKind::Executable)?;
                if program.dev() != root.dev()
                    || b.program
                        .file_name()
                        .is_none_or(|n| n != "rust-blender-mcp")
                    || !b.program.starts_with(directory)
                {
                    return Err(SECURE_NOT_PROVISIONED);
                }
                trusted_root_elf(
                    &b.program.with_file_name("libbmcp_bridge.so"),
                    PathKind::File,
                )?;
                if let Some(script) = &b.dedicated_bootstrap {
                    trusted_root(script, PathKind::File)?;
                    if !script.starts_with(directory)
                        || script.extension().is_none_or(|x| x != "py")
                    {
                        return Err(SECURE_NOT_PROVISIONED);
                    }
                }
                allowed = blender_bundle_files(&b.program, b.dedicated_bootstrap.as_deref());
            }
            Self::Messenger(m) => {
                trusted_root_elf(&m.program, PathKind::Executable)?;
                if m.program.parent() != Some(Path::new("/usr/bin"))
                    || m.script != directory.join("main.py")
                {
                    return Err(SECURE_NOT_PROVISIONED);
                }
                for entry in [
                    "main.py",
                    "event_support.py",
                    "media_support.py",
                    "recovery_support.py",
                    "archive_support.py",
                    "ai_inbox.py",
                    "persistent_sender.py",
                    "bin/meta",
                ] {
                    allowed.insert(directory.join(entry));
                }
                trusted_root_elf(&directory.join("bin/meta"), PathKind::Executable)?;
            }
        }
        // Dedicated bundles contain just approved code/artifacts, never an
        // account config, .git directory, import cache, or session state. Pin
        // the whole directory's file membership and trust, not just main.py.
        let mut stack = vec![(directory.clone(), 0)];
        let mut entries = 0;
        while let Some((current, depth)) = stack.pop() {
            if depth > 8 {
                return Err(SECURE_NOT_PROVISIONED);
            }
            for entry in fs::read_dir(&current).map_err(|_| SECURE_NOT_PROVISIONED)? {
                entries += 1;
                if entries > 128 {
                    return Err(SECURE_NOT_PROVISIONED);
                }
                let path = entry.map_err(|_| SECURE_NOT_PROVISIONED)?.path();
                let info = fs::symlink_metadata(&path).map_err(|_| SECURE_NOT_PROVISIONED)?;
                if info.uid() != 0
                    || info.dev() != root.dev()
                    || info.mode() & 0o6022 != 0
                    || info.file_type().is_symlink()
                {
                    return Err(SECURE_NOT_PROVISIONED);
                }
                if info.is_dir() && allowed.iter().any(|file| file.starts_with(&path)) {
                    stack.push((path, depth + 1));
                } else if !(info.is_file() && info.nlink() == 1 && allowed.remove(&path)) {
                    return Err(SECURE_NOT_PROVISIONED);
                }
            }
        }
        if !allowed.is_empty() {
            return Err(SECURE_NOT_PROVISIONED);
        }
        Ok(())
    }

    fn check_session(&self, is_write: bool, secure: bool) -> Result<(), &'static str> {
        if let Self::Blender(b) = self {
            if is_write {
                if !b.allow_dedicated_writes {
                    return Err(BLENDER_WRITE_NOT_BOUND);
                }
                let script = b
                    .dedicated_bootstrap
                    .as_deref()
                    .ok_or(BLENDER_WRITE_NOT_BOUND)?;
                if secure {
                    trusted_root(script, PathKind::File)?;
                } else {
                    trusted(script, PathKind::File).map_err(|_| BLENDER_WRITE_NOT_BOUND)?;
                }
                let mut bytes = Vec::new();
                File::open(format!("/proc/{}/cmdline", b.pid))
                    .map_err(|_| BLENDER_WRITE_NOT_BOUND)?
                    .take(32 * 1024 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|_| BLENDER_WRITE_NOT_BOUND)?;
                if bytes.len() > 32 * 1024 || !dedicated_argv(&bytes, script) {
                    return Err(BLENDER_WRITE_NOT_BOUND);
                }
            }
            check_blender(b)?;
        }
        Ok(())
    }

    fn command(&self, is_write: bool, secure: bool) -> Result<Command, &'static str> {
        // No shell, PATH lookup for the program, caller-selected flags, or
        // inheritance of credentials/tunnel variables.
        self.validate_runtime(secure)?;
        self.check_session(is_write, secure)?;
        if owner() == 0 {
            return Err(UNAVAILABLE);
        }
        let mut cmd = match self {
            Self::Blender(b) => {
                let mut c = Command::new(&b.program);
                c.current_dir(&b.cwd)
                    .args(["serve", "--pid"])
                    .arg(b.pid.to_string())
                    .args(["--exec", "off"]);
                if !is_write {
                    c.arg("--read-only");
                }
                c
            }
            Self::Messenger(m) => {
                let mut c = Command::new(&m.program);
                c.current_dir(&m.cwd).arg("-B");
                if secure {
                    // Keep trusted sibling imports, but never apply user site
                    // directories, sitecustomize, or inherited PYTHON* paths.
                    c.args(["-s", "-S", "-E"]);
                }
                c.arg(&m.script);
                c
            }
        };
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C.UTF-8");
        let home = env::var_os("HOME").map(PathBuf::from).ok_or(UNAVAILABLE)?;
        let info = trusted(&home, PathKind::Directory).map_err(|_| UNAVAILABLE)?;
        if info.uid() != owner() {
            return Err(UNAVAILABLE);
        }
        cmd.env("HOME", home);
        if matches!(self, Self::Blender(_)) {
            let runtime = env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .ok_or(UNAVAILABLE)?;
            let info = trusted(&runtime, PathKind::Directory).map_err(|_| UNAVAILABLE)?;
            if info.uid() != owner() || info.mode() & 0o7777 != 0o700 {
                return Err(UNAVAILABLE);
            }
            cmd.env("XDG_RUNTIME_DIR", runtime);
        }
        Ok(cmd)
    }
}

fn dedicated_argv(bytes: &[u8], script: &Path) -> bool {
    let Some(body) = bytes.strip_suffix(b"\0") else {
        return false;
    };
    let mut argv = body.split(|b| *b == 0);
    if !argv.next().is_some_and(|arg| !arg.is_empty()) {
        return false;
    }
    let (mut headless, mut factory, mut disabled, mut bootstrap, mut exit_code) =
        (false, false, false, false, false);
    while let Some(arg) = argv.next() {
        match arg {
            b"--background" | b"-b" if !headless => headless = true,
            b"--factory-startup" if !factory => factory = true,
            b"--disable-autoexec" if !disabled => disabled = true,
            b"--python"
                if !bootstrap
                    && headless
                    && factory
                    && disabled
                    && argv.next() == Some(script.as_os_str().as_bytes())
                    && argv.next().is_none() =>
            {
                bootstrap = true;
            }
            b"--python-exit-code" if !exit_code && argv.next() == Some(&b"1"[..]) => {
                exit_code = true
            }
            // Including .blend paths, Python expressions, or arbitrary options.
            _ => return false,
        }
    }
    headless && factory && disabled && bootstrap
}

fn check_blender(b: &Blender) -> Result<(), &'static str> {
    let proc = PathBuf::from(format!("/proc/{}", b.pid));
    let info = fs::metadata(&proc).map_err(|_| UNAVAILABLE)?;
    if info.uid() != owner()
        || fs::read_link(proc.join("exe"))
            .map_err(|_| UNAVAILABLE)?
            .file_name()
            .is_none_or(|n| n != "blender")
    {
        return Err(UNAVAILABLE);
    }
    let mut entry = String::new();
    File::open(proc.join("stat"))
        .map_err(|_| UNAVAILABLE)?
        .take(4096)
        .read_to_string(&mut entry)
        .map_err(|_| UNAVAILABLE)?;
    let ticks = entry
        .rsplit_once(") ")
        .and_then(|(_, tail)| tail.split_whitespace().nth(19))
        .and_then(|s| s.parse::<u64>().ok());
    if ticks != Some(b.pid_start_ticks) {
        return Err(UNAVAILABLE);
    }
    Ok(())
}

fn actions_at(
    path: Option<&Path>,
    module: &str,
    secure: bool,
) -> Result<Vec<String>, &'static str> {
    if !matches!(module, "blender" | "messenger") {
        return Err(NOT_ALLOWED);
    }
    let Some(policy) = read_policy(path, secure)? else {
        return Ok(Vec::new());
    };
    let Some(backend) = policy.backend(module) else {
        return Ok(Vec::new());
    };
    // No filesystem probes of either donor runtime during discovery.
    backend.validate_actions()?;
    Ok(backend.actions().to_vec())
}

fn local_config_path(explicit: Option<PathBuf>, home: Option<PathBuf>) -> Option<PathBuf> {
    explicit.or_else(|| home.map(|path| path.join(".config/yesko/modules.json")))
}

fn config_path(secure: bool) -> Option<PathBuf> {
    if secure {
        Some(PathBuf::from(SECURE_CONFIG_PATH))
    } else {
        local_config_path(
            env::var_os(CONFIG_ENV).map(PathBuf::from),
            env::var_os("HOME").map(PathBuf::from),
        )
    }
}

pub(super) fn allowed_actions(module: &str, secure: bool) -> Result<Vec<String>, &'static str> {
    actions_at(config_path(secure).as_deref(), module, secure)
}

struct ChildSlot;

impl ChildSlot {
    fn acquire() -> Result<Self, &'static str> {
        let mut n = ACTIVE.load(Ordering::Acquire);
        loop {
            if n >= MAX_CHILDREN {
                return Err(BUSY);
            }
            match ACTIVE.compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(Self),
                Err(current) => n = current,
            }
        }
    }
}

impl Drop for ChildSlot {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

struct OwnedChild(Child);

impl Drop for OwnedChild {
    fn drop(&mut self) {
        // SAFETY: process_group(0) gives this fresh child its own PGID. The
        // leader has not been reaped, so its PID is not reused before kill.
        unsafe { libc::kill(-(self.0.id() as libc::pid_t), libc::SIGKILL) };
        let _ = self.0.wait();
    }
}

fn nonblocking(fd: RawFd) -> Result<(), &'static str> {
    // SAFETY: fd is a live parent-owned pipe. fcntl changes only its flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(UNAVAILABLE);
    }
    Ok(())
}

struct Budget<'a> {
    ends: Instant,
    cancelled: &'a dyn Fn() -> bool,
}

impl Budget<'_> {
    fn remaining(&self) -> Result<Duration, &'static str> {
        if (self.cancelled)() {
            return Err(CANCELLED);
        }
        self.ends
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(DEADLINE)
    }

    fn ready(&self, fd: RawFd, event: libc::c_short) -> Result<(), &'static str> {
        loop {
            let duration = self.remaining()?.min(MAX_WAIT_SLICE);
            let millis = duration.as_millis().max(1) as libc::c_int;
            let mut p = libc::pollfd {
                fd,
                events: event,
                revents: 0,
            };
            // SAFETY: p is one initialized pollfd valid until the call returns.
            let n = unsafe { libc::poll(&mut p, 1, millis) };
            if n > 0 {
                self.remaining()?;
                if p.revents & libc::POLLNVAL != 0 {
                    return Err(PROTOCOL);
                }
                return Ok(());
            }
            if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return Err(PROTOCOL);
            }
        }
    }
}

struct Wire {
    input: ChildStdin,
    output: ChildStdout,
    pending: Vec<u8>,
    _child: OwnedChild,
}

impl Wire {
    fn open(mut cmd: Command, budget: &Budget<'_>) -> Result<Self, &'static str> {
        budget.remaining()?;
        let child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|_| UNAVAILABLE)?;
        let mut child = OwnedChild(child);
        let input = child.0.stdin.take().ok_or(UNAVAILABLE)?;
        let output = child.0.stdout.take().ok_or(UNAVAILABLE)?;
        nonblocking(input.as_raw_fd())?;
        nonblocking(output.as_raw_fd())?;
        Ok(Self {
            input,
            output,
            pending: Vec::new(),
            _child: child,
        })
    }

    fn send(&mut self, frame: &Value, budget: &Budget<'_>) -> Result<(), &'static str> {
        let bytes = encode_line(frame, MAX_INPUT).map_err(|_| PROTOCOL)?;
        let mut pending = bytes.as_slice();
        while !pending.is_empty() {
            budget.remaining()?;
            match self.input.write(pending) {
                Ok(0) => return Err(PROTOCOL),
                Ok(n) => pending = &pending[n..],
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    budget.ready(self.input.as_raw_fd(), libc::POLLOUT)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(PROTOCOL),
            }
        }
        Ok(())
    }

    fn receive(&mut self, budget: &Budget<'_>) -> Result<Value, &'static str> {
        loop {
            budget.remaining()?;
            if let Some(n) = self.pending.iter().position(|b| *b == b'\n') {
                let line = self.pending.drain(..=n).collect::<Vec<_>>();
                return decode_line(&line, MAX_FRAME).map_err(|_| PROTOCOL);
            }
            if self.pending.len() >= MAX_FRAME {
                return Err(PROTOCOL);
            }
            let mut data = [0; 8192];
            let size = data.len().min(MAX_FRAME - self.pending.len());
            match self.output.read(&mut data[..size]) {
                Ok(0) => return Err(PROTOCOL),
                Ok(n) => self.pending.extend_from_slice(&data[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    budget.ready(self.output.as_raw_fd(), libc::POLLIN)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(PROTOCOL),
            }
        }
    }

    fn rpc(
        &mut self,
        id: u64,
        method: &str,
        params: Value,
        budget: &Budget<'_>,
    ) -> Result<Value, &'static str> {
        self.send(
            &json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
            budget,
        )?;
        for _ in 0..32 {
            let reply = self.receive(budget)?;
            if reply.get("id").is_none()
                && reply["method"]
                    .as_str()
                    .is_some_and(|m| m.starts_with("notifications/"))
            {
                continue;
            }
            if reply["id"].as_u64() != Some(id)
                || reply.get("method").is_some()
                || reply.get("error").is_some()
            {
                return Err(PROTOCOL);
            }
            return reply
                .get("result")
                .filter(|r| r.is_object())
                .cloned()
                .ok_or(PROTOCOL);
        }
        Err(PROTOCOL)
    }
}

fn sanitize_result(r: Value) -> Result<Value, &'static str> {
    let error = r
        .get("isError")
        .map(|flag| flag.as_bool().ok_or(PROTOCOL))
        .transpose()?;
    if error == Some(true) {
        // Preserve MCP error classification without exposing donor error text.
        return Ok(json!({"content":[{"type":"text","text":SAFE_BACKEND_ERROR}],"isError":true}));
    }
    let content = r["content"].as_array().ok_or(PROTOCOL)?;
    if content.len() > 128 {
        return Err(PROTOCOL);
    }
    let mut safe = Vec::with_capacity(content.len());
    for item in content {
        match item["type"].as_str() {
            Some("text") => {
                safe.push(json!({"type":"text","text":item["text"].as_str().ok_or(PROTOCOL)?}))
            }
            Some("image") => {
                let mime = item["mimeType"].as_str().ok_or(PROTOCOL)?;
                let data = item["data"].as_str().ok_or(PROTOCOL)?;
                if !matches!(mime, "image/png" | "image/jpeg" | "image/webp")
                    || data.is_empty()
                    || !data
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                {
                    return Err(PROTOCOL);
                }
                safe.push(json!({"type":"image","mimeType":mime,"data":data}));
            }
            _ => return Err(PROTOCOL),
        }
    }
    let mut result = json!({"content":safe});
    if let Some(flag) = error {
        result["isError"] = json!(flag);
    }
    if let Some(structured) = r.get("structuredContent") {
        result["structuredContent"] = structured.clone();
    }
    Ok(result)
}

struct Invocation<'a> {
    is_write: bool,
    secure: bool,
    cancelled: &'a dyn Fn() -> bool,
    timeout: Duration,
}

fn invoke_at(
    path: Option<&Path>,
    module: &str,
    action: &str,
    arguments: &Value,
    invocation: Invocation<'_>,
) -> Result<Value, &'static str> {
    let budget = Budget {
        ends: Instant::now() + invocation.timeout,
        cancelled: invocation.cancelled,
    };
    budget.remaining()?;
    if !arguments.is_object() || !valid_action(action) {
        return Err(NOT_ALLOWED);
    }
    let policy = read_policy(path, invocation.secure)?.ok_or(NOT_ALLOWED)?;
    let backend = policy.backend(module).ok_or(NOT_ALLOWED)?;
    backend.validate_actions()?;
    if !backend.actions().iter().any(|name| name == action) {
        return Err(NOT_ALLOWED);
    }
    // Check an opted-in dedicated resource before any Blender write worker.
    backend.check_session(invocation.is_write, invocation.secure)?;
    let call = json!({"name":action,"arguments":arguments});
    if encode_line(
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":call}),
        MAX_INPUT,
    )
    .is_err()
    {
        return Err(NOT_ALLOWED);
    }
    let _slot = ChildSlot::acquire()?;
    budget.remaining()?;
    let mut wire = Wire::open(
        backend.command(invocation.is_write, invocation.secure)?,
        &budget,
    )?;
    let init = wire.rpc(1,"initialize",json!({
        "protocolVersion":"2025-06-18","clientInfo":{"name":"Yesko Local modules","version":"1"},"capabilities":{}
    }), &budget)?;
    if !matches!(
        init["protocolVersion"].as_str(),
        Some("2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25")
    ) || !init["capabilities"]["tools"].is_object()
    {
        return Err(PROTOCOL);
    }
    wire.send(
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        &budget,
    )?;
    backend.check_session(invocation.is_write, invocation.secure)?;
    budget.remaining()?;
    // From this point, unless the backend returns a valid result, treat the
    // operation as potentially applied. Do not replay, reconnect, or retry.
    let result = wire
        .rpc(2, "tools/call", call, &budget)
        .map_err(|_| OUTCOME_UNKNOWN)?;
    sanitize_result(result).map_err(|_| OUTCOME_UNKNOWN)
}

pub(super) fn invoke(
    module: &str,
    action: &str,
    arguments: &Value,
    is_write: bool,
    secure: bool,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<Value, &'static str> {
    let path = config_path(secure);
    invoke_at(
        path.as_deref(),
        module,
        action,
        arguments,
        Invocation {
            is_write,
            secure,
            cancelled: is_cancelled,
            timeout: ABSOLUTE_DEADLINE,
        },
    )
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
