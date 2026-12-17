//! Linux noninteractive command execution. Authorization and durable jobs belong
//! to the caller. No implicit shell, PTY, elevation, or provider integration.
#![cfg(target_os = "linux")]

#[path = "output_helpers.rs"]
mod output_helpers;
pub use output_helpers::{complete_json, require_ok, CommandFault, CompleteJsonError};

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub const WORKSPACE_MAX_BYTES: usize = 32 * 1024;
pub const OMNI_MAX_BYTES: usize = 100_000;
pub const OMNI_MAX_LINES: usize = 1_000;
const GRACE: Duration = Duration::from_millis(1500);
const VERIFY: Duration = Duration::from_secs(2);

// Linux UAPI constants; no external crate or shell helper required.
const O_CLOEXEC: i32 = 0o2000000;
const O_NONBLOCK: i32 = 0o4000;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const SIGTERM: i32 = 15;
const SIGKILL: i32 = 9;
extern "C" {
    fn pipe2(fds: *mut i32, flags: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
}

#[derive(Debug)]
pub struct OutputBudget {
    max_bytes: usize,
    max_lines: Option<usize>,
    captured: usize,
    lines: usize,
    total: usize,
    truncated: bool,
}

impl OutputBudget {
    pub fn new(max_bytes: usize, max_lines: Option<usize>) -> Self {
        Self {
            max_bytes,
            max_lines,
            captured: 0,
            lines: 0,
            total: 0,
            truncated: false,
        }
    }
    pub fn take<'a>(&mut self, data: &'a [u8]) -> &'a [u8] {
        self.total = self.total.saturating_add(data.len());
        if data.is_empty() || self.truncated {
            return &data[..0];
        }
        let mut end = data.len().min(self.max_bytes - self.captured);
        if let Some(max) = self.max_lines {
            let room = max - self.lines;
            if room == 0 {
                end = 0;
            } else if let Some((i, _)) = data[..end]
                .iter()
                .enumerate()
                .filter(|(_, b)| **b == b'\n')
                .nth(room - 1)
            {
                end = i + 1;
            }
        }
        let kept = &data[..end];
        self.captured += end;
        self.lines += kept.iter().filter(|&&b| b == b'\n').count();
        self.truncated = end < data.len();
        kept
    }
    pub fn truncated(&self) -> bool {
        self.truncated
    }
    pub fn total_bytes(&self) -> usize {
        self.total
    }
    pub fn dropped_bytes(&self) -> usize {
        self.total - self.captured
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capture {
    Separate,
    Merged,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Workspace,
    Omni,
}
impl Profile {
    pub fn capture(self) -> Capture {
        match self {
            Self::Workspace => Capture::Separate,
            Self::Omni => Capture::Merged,
        }
    }
    fn budget(self) -> OutputBudget {
        match self {
            Self::Workspace => OutputBudget::new(WORKSPACE_MAX_BYTES, None),
            Self::Omni => OutputBudget::new(OMNI_MAX_BYTES, Some(OMNI_MAX_LINES)),
        }
    }
}

#[derive(Debug)]
pub struct CommandSpec {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub cwd: Option<PathBuf>,
    pub root: Option<PathBuf>,
    pub timeout: Duration,
    pub deadline: Option<Instant>,
    pub profile: Profile,
    pub accepted: Vec<i32>,
}
impl CommandSpec {
    pub fn new(program: impl Into<OsString>, profile: Profile) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            cwd: None,
            root: None,
            timeout: Duration::from_secs(if profile == Profile::Workspace {
                20
            } else {
                60
            }),
            deadline: None,
            profile,
            accepted: vec![0],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Failed,
    Timeout,
    Cancelled,
    TimeoutPending,
    CancellationPending,
    BackendError,
}
#[derive(Debug)]
pub struct CommandResult {
    pub outcome: Outcome,
    pub pid: Option<u32>,
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub total_bytes: usize,
    pub dropped_bytes: usize,
    pub truncated: bool,
    pub still_running: bool,
    pub may_have_partially_completed: bool,
    pub capture: Capture,
}
impl CommandResult {
    fn empty(capture: Capture, outcome: Outcome) -> Self {
        Self {
            outcome,
            pid: None,
            code: None,
            signal: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            total_bytes: 0,
            dropped_bytes: 0,
            truncated: false,
            still_running: false,
            may_have_partially_completed: false,
            capture,
        }
    }
    /// Omni complete-output consumer. Never parse a truncated capture as JSON.
    pub fn complete_output(&self) -> io::Result<&[u8]> {
        if self.truncated || self.still_running || self.capture != Capture::Merged {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "output_limit or incomplete/unsupported capture",
            ));
        }
        Ok(&self.stdout)
    }
    /// Parse a complete Omni capture; never parse a truncated prefix.
    pub fn complete_json(&self) -> Result<serde_json::Value, CompleteJsonError> {
        complete_json(self)
    }
    /// Preserve the original result when reporting a non-success status.
    pub fn require_ok(&self) -> Result<&Self, CommandFault<'_>> {
        require_ok(self)
    }
    pub fn timed_out(&self) -> bool {
        matches!(self.outcome, Outcome::Timeout | Outcome::TimeoutPending)
    }
    pub fn request_interrupted(&self) -> bool {
        matches!(
            self.outcome,
            Outcome::Cancelled | Outcome::CancellationPending
        )
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}
fn cwd(spec: &CommandSpec) -> io::Result<PathBuf> {
    let base = match &spec.root {
        Some(p) => p.canonicalize()?,
        None => std::env::current_dir()?,
    };
    let input = spec
        .cwd
        .as_deref()
        .unwrap_or_else(|| std::path::Path::new("."));
    if spec.root.is_some()
        && !input.is_absolute()
        && input.components().any(|p| p == Component::ParentDir)
    {
        return Err(invalid("relative parent-directory paths are not allowed"));
    }
    let resolved = base.join(input).canonicalize()?;
    if !resolved.is_dir() || (spec.root.is_some() && !resolved.starts_with(&base)) {
        return Err(invalid("working directory outside root or not a directory"));
    }
    Ok(resolved)
}
pub(crate) fn allowed_env(key: &OsStr) -> bool {
    let Some(key) = key.to_str() else {
        return false;
    };
    matches!(
        key,
        "PATH"
            | "HOME"
            | "USER"
            | "LOGNAME"
            | "SHELL"
            | "LANG"
            | "TERM"
            | "TMPDIR"
            | "DISPLAY"
            | "WAYLAND_DISPLAY"
            | "XDG_RUNTIME_DIR"
            | "XDG_SESSION_TYPE"
            | "DBUS_SESSION_BUS_ADDRESS"
            | "XAUTHORITY"
    ) || key
        .strip_prefix("LC_")
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'))
}
fn pipe() -> io::Result<(File, OwnedFd)> {
    let mut fds = [-1; 2];
    // SAFETY: valid two-element output array; successful descriptors are owned once.
    if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let read = unsafe { File::from_raw_fd(fds[0]) };
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    // Only the reader is nonblocking; child writes retain ordinary pipe behavior.
    let flags = unsafe { fcntl(read.as_raw_fd(), F_GETFL) };
    if flags < 0 || unsafe { fcntl(read.as_raw_fd(), F_SETFL, flags | O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((read, write))
}
fn drain(stream: &mut Option<File>, budget: &mut OutputBudget, dest: &mut Vec<u8>) -> bool {
    let mut buf = [0; 8192];
    // Bound work per iteration so a flood cannot starve timeout or cancellation.
    for _ in 0..8 {
        let Some(file) = stream.as_mut() else {
            return true;
        };
        match file.read(&mut buf) {
            Ok(0) => {
                *stream = None;
                return true;
            }
            Ok(n) => dest.extend_from_slice(budget.take(&buf[..n])),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                *stream = None;
                return false;
            }
        }
    }
    true
}
// Keep the leader unreaped until signalling is finished: its PID cannot be
// recycled while the group is addressed. /proc is required in this Linux lane.
fn proc_state(path: PathBuf) -> io::Result<Option<(u8, i32)>> {
    let stat = match fs::read(path) {
        Ok(stat) => stat,
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(3) => {
            return Ok(None)
        }
        Err(e) => return Err(e),
    };
    let end = stat
        .iter()
        .rposition(|&b| b == b')')
        .ok_or_else(|| invalid("bad proc stat"))?;
    let tail = std::str::from_utf8(&stat[end + 1..]).map_err(|_| invalid("bad proc stat"))?;
    let mut fields = tail.split_whitespace();
    let state = fields
        .next()
        .and_then(|s| s.bytes().next())
        .ok_or_else(|| invalid("missing proc state"))?;
    let group = fields
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| invalid("missing proc group"))?;
    Ok(Some((state, group)))
}
fn dead(state: u8) -> bool {
    matches!(state, b'Z' | b'X' | b'x')
}
fn group_quiet(pid: i32) -> io::Result<bool> {
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
            .is_none()
        {
            continue;
        }
        if let Some((state, group)) = proc_state(entry.path().join("stat"))? {
            if group == pid && !dead(state) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}
fn signal_group(pid: i32, sig: i32) -> io::Result<()> {
    // SAFETY: positive PID from our unreaped child, negative addresses its group.
    if unsafe { kill(-pid, sig) } == 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(3) {
        Ok(())
    } else {
        Err(e)
    }
}

pub fn run(spec: &CommandSpec, cancel: &AtomicBool) -> io::Result<CommandResult> {
    let capture = spec.profile.capture();
    if cancel.load(Ordering::Acquire) {
        return Ok(CommandResult::empty(capture, Outcome::Cancelled));
    }
    if spec.deadline.is_some_and(|d| Instant::now() >= d) || spec.timeout.is_zero() {
        return Ok(CommandResult::empty(capture, Outcome::Timeout));
    }
    if spec.program.is_empty() {
        return Err(invalid("empty executable"));
    }
    let working_dir = cwd(spec)?;
    // Fail before spawning when procfs is unavailable.
    proc_state(PathBuf::from("/proc/self/stat"))?.ok_or_else(|| invalid("procfs unavailable"))?;
    let (out, out_write) = pipe()?;
    let (err, err_write) = if capture == Capture::Merged {
        (None, out_write.try_clone()?)
    } else {
        let (r, w) = pipe()?;
        (Some(r), w)
    };
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .current_dir(working_dir)
        .env_clear()
        .envs(std::env::vars_os().filter(|(k, _)| allowed_env(k)))
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_write))
        .stderr(Stdio::from(err_write))
        .process_group(0);
    if spec.profile == Profile::Omni {
        cmd.env("PAGER", "cat").env("SYSTEMD_PAGER", "cat");
    }
    if cancel.load(Ordering::Acquire) {
        return Ok(CommandResult::empty(capture, Outcome::Cancelled));
    }
    if spec.deadline.is_some_and(|d| Instant::now() >= d) {
        return Ok(CommandResult::empty(capture, Outcome::Timeout));
    }
    let mut child = cmd.spawn()?;
    drop(cmd); // close the parent's copies of the write ends
    let pid = child.id() as i32;
    let started = Instant::now();
    let mut r = CommandResult::empty(capture, Outcome::Failed);
    r.pid = Some(child.id());
    let mut budget = spec.profile.budget();
    let mut out = Some(out);
    let mut err = err;
    let mut capture_ok = true;
    let mut stopped: Option<(Outcome, Instant)> = None;
    let mut forced = false;
    loop {
        capture_ok &= drain(&mut out, &mut budget, &mut r.stdout);
        capture_ok &= drain(&mut err, &mut budget, &mut r.stderr);
        let now = Instant::now();
        let leader_dead = matches!(proc_state(PathBuf::from(format!("/proc/{pid}/stat"))), Ok(Some((s, _))) if dead(s));
        let quiet = leader_dead && matches!(group_quiet(pid), Ok(true));
        if quiet && out.is_none() && err.is_none() {
            break;
        }
        if stopped.is_none() {
            let reason = if cancel.load(Ordering::Acquire) {
                Some(Outcome::Cancelled)
            } else if started.elapsed() >= spec.timeout || spec.deadline.is_some_and(|d| now >= d) {
                Some(Outcome::Timeout)
            } else {
                None
            };
            if let Some(reason) = reason {
                stopped = Some((reason, now));
                let _ = signal_group(pid, SIGTERM);
            }
        }
        if let Some((reason, at)) = stopped {
            if !forced && now.duration_since(at) >= GRACE {
                let _ = signal_group(pid, SIGKILL);
                forced = true;
            }
            if now.duration_since(at) >= GRACE + VERIFY {
                // An escaped descendant may keep a pipe open. Never claim complete output.
                if quiet {
                    break;
                }
                r.outcome = if reason == Outcome::Cancelled {
                    Outcome::CancellationPending
                } else {
                    Outcome::TimeoutPending
                };
                r.still_running = true;
                r.may_have_partially_completed = true;
                r.truncated = true;
                r.total_bytes = budget.total_bytes();
                r.dropped_bytes = budget.dropped_bytes();
                // Reap the leader if it eventually exits; no automatic retry or further signal.
                let _ = thread::Builder::new().spawn(move || {
                    let _ = child.wait();
                });
                return Ok(r);
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    let status = child.wait()?;
    r.code = status.code();
    r.signal = status.signal();
    r.total_bytes = budget.total_bytes();
    r.dropped_bytes = budget.dropped_bytes();
    r.truncated = budget.truncated() || !capture_ok || out.is_some() || err.is_some();
    r.outcome = if let Some((reason, _)) = stopped {
        reason
    } else if !capture_ok {
        Outcome::BackendError
    } else if r.code.is_some_and(|code| spec.accepted.contains(&code)) {
        Outcome::Ok
    } else {
        Outcome::Failed
    };
    r.may_have_partially_completed = stopped.is_some() || r.signal.is_some() || !capture_ok;
    Ok(r)
}
