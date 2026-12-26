//! Native noninteractive worker. Linux only; direct argv, no implicit shell.
use super::{Identity, Recovery, Reservation, Status, Supervisor};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::OpenOptionsExt,
            net::UnixDatagram,
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub const LOG_CAP: usize = 4 * 1024 * 1024;
const PAGE_CAP: usize = 16384;

extern "C" {
    fn setsid() -> i32;
    fn syscall(number: std::ffi::c_long, ...) -> std::ffi::c_long;
}
// Linux x86_64/aarch64 syscall numbers. No numeric PID signalling fallback.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("native worker requires Linux x86_64 or aarch64");
const PIDFD_OPEN: std::ffi::c_long = 434;
const PIDFD_SEND_SIGNAL: std::ffi::c_long = 424;
pub(super) fn bad(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn boot() -> io::Result<[u8; 16]> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .replace('-', "");
    if raw.len() != 32 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad("invalid boot id"));
    }
    let mut b = [0; 16];
    for (i, v) in b.iter_mut().enumerate() {
        *v = u8::from_str_radix(&raw[2 * i..2 * i + 2], 16).map_err(|_| bad("invalid boot id"))?;
    }
    Ok(b)
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Proc {
    group: u32,
    session: u32,
    ticks: u64,
    zombie: bool,
}
fn proc_stat(pid: u32) -> io::Result<Proc> {
    let bytes = fs::read(format!("/proc/{pid}/stat"))?;
    let s = String::from_utf8_lossy(&bytes);
    let (_, tail) = s
        .rsplit_once(") ")
        .ok_or_else(|| bad("invalid proc stat"))?;
    let f: Vec<_> = tail.split_whitespace().collect();
    if f.len() < 20 {
        return Err(bad("short proc stat"));
    }
    Ok(Proc {
        group: f[2].parse().map_err(|_| bad("group"))?,
        session: f[3].parse().map_err(|_| bad("session"))?,
        ticks: f[19].parse().map_err(|_| bad("ticks"))?,
        zombie: matches!(f[0], "Z" | "X"),
    })
}
pub fn capture_identity(pid: u32) -> io::Result<Identity> {
    capture_session_identity(pid, true)
}

/// The caller owns an unreaped Child; an exited child still has an identity.
/// Do not use this for recovery of a detached job.
pub(crate) fn capture_spawned_session_identity(pid: u32) -> io::Result<Identity> {
    capture_session_identity(pid, false)
}

fn capture_session_identity(pid: u32, require_live: bool) -> io::Result<Identity> {
    let p = proc_stat(pid)?;
    if pid <= 1 || p.group != pid || p.session != pid || (require_live && p.zombie) {
        return Err(bad("not an owned session leader"));
    }
    Ok(Identity {
        pid,
        pgid: p.group,
        start_ticks: p.ticks,
        boot_id: boot()?,
    })
}
fn pidfd(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: kernel syscall takes a PID and flags; returned fd is owned.
    let n = unsafe { syscall(PIDFD_OPEN, pid as i32, 0u32) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(n as i32) })
    }
}
fn signal_fd(fd: &OwnedFd, sig: i32) -> io::Result<()> {
    // SAFETY: valid fd, null siginfo and zero flags.
    let n = unsafe {
        syscall(
            PIDFD_SEND_SIGNAL,
            fd.as_raw_fd(),
            sig,
            std::ptr::null::<std::ffi::c_void>(),
            0u32,
        )
    };
    if n < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(3) {
            return Err(e);
        }
    }
    Ok(())
}
fn members(i: Identity) -> io::Result<Vec<(u32, Proc)>> {
    let mut v = Vec::new();
    for e in fs::read_dir("/proc")? {
        let e = e?;
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        match proc_stat(pid) {
            Ok(p) if p.session == i.pid && !p.zombie => v.push((pid, p)),
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    Ok(v)
}
/// Identity-safe recovery. Never signals a recycled PID, and refuses ambiguous
/// orphan sessions if their original leader is already absent. Descendants that
/// deliberately escape the session are outside this contract.
pub fn stop_identity(i: Identity) -> Recovery {
    if !i.valid() {
        return Recovery::Retry;
    }
    match boot() {
        Ok(b) if b != i.boot_id => return Recovery::Missing,
        Ok(_) => (),
        Err(_) => return Recovery::Retry,
    }
    let leader = match proc_stat(i.pid) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return match members(i) {
                Ok(v) if v.is_empty() => Recovery::Missing,
                _ => Recovery::Retry,
            }
        }
        Err(_) => return Recovery::Retry,
    };
    if leader.ticks != i.start_ticks || leader.group != i.pgid || leader.session != i.pid {
        return Recovery::PidReused;
    }
    // Freeze the verified leader before enumerating descendants. Keep it as
    // the session anchor until descendants have terminated, then kill it last.
    let Ok(leader_fd) = pidfd(i.pid) else {
        return Recovery::Retry;
    };
    if !matches!(proc_stat(i.pid),Ok(p) if p.ticks==i.start_ticks && p.session==i.pid) {
        return Recovery::Retry;
    }
    if !leader.zombie && signal_fd(&leader_fd, 19).is_err() {
        return Recovery::Retry;
    }
    let until = Instant::now() + Duration::from_secs(1);
    if !leader.zombie {
        loop {
            let state = match fs::read(format!("/proc/{}/stat", i.pid)) {
                Ok(v) => v,
                Err(_) => return Recovery::Retry,
            };
            let text = String::from_utf8_lossy(&state);
            if matches!(
                text.rsplit_once(") ")
                    .and_then(|(_, t)| t.split_whitespace().next()),
                Some("T" | "t" | "Z" | "X")
            ) {
                break;
            }
            if Instant::now() >= until {
                return Recovery::Retry;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
    for (sig, wait) in [(15, Duration::from_secs(2)), (9, Duration::from_secs(2))] {
        let until = Instant::now() + wait;
        loop {
            let Ok(v) = members(i) else {
                return Recovery::Retry;
            };
            if !matches!(proc_stat(i.pid),Ok(p) if p.ticks==i.start_ticks && p.session==i.pid) {
                return Recovery::Retry;
            }
            let descendants: Vec<_> = v.into_iter().filter(|(pid, _)| *pid != i.pid).collect();
            if descendants.is_empty() {
                if signal_fd(&leader_fd, 9).is_err() {
                    return Recovery::Retry;
                }
                let until = Instant::now() + Duration::from_secs(2);
                while Instant::now() < until {
                    match members(i) {
                        Ok(v) if v.is_empty() => return Recovery::Stopped,
                        Ok(_) => thread::sleep(Duration::from_millis(20)),
                        Err(_) => return Recovery::Retry,
                    }
                }
                return Recovery::Retry;
            }
            for (pid, p) in descendants {
                let fd = match pidfd(pid) {
                    Ok(f) => f,
                    Err(e) if e.raw_os_error() == Some(3) => continue,
                    Err(_) => return Recovery::Retry,
                };
                match proc_stat(pid) {
                    Ok(now) if now.ticks == p.ticks && now.session == i.pid => {
                        if signal_fd(&fd, sig).is_err() {
                            return Recovery::Retry;
                        }
                    }
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(_) => return Recovery::Retry,
                }
            }
            if Instant::now() >= until {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
    Recovery::Retry
}
/// Finish the job-owned session while the helper itself is still a live
/// identity anchor. Never signal the helper or any process outside its session.
/// Only the dedicated worker calls this, after its foreground command exits.
pub(super) fn cleanup_own_session() -> io::Result<()> {
    let identity = capture_identity(std::process::id())?;
    for (sig, grace) in [(15, Duration::from_secs(2)), (9, Duration::from_secs(2))] {
        let deadline = Instant::now() + grace;
        loop {
            let descendants: Vec<_> = members(identity)?
                .into_iter()
                .filter(|(pid, _)| *pid != identity.pid)
                .collect();
            if descendants.is_empty() {
                return Ok(());
            }
            for (pid, previous) in descendants {
                let fd = match pidfd(pid) {
                    Ok(fd) => fd,
                    Err(e) if e.raw_os_error() == Some(3) => continue,
                    Err(e) => return Err(e),
                };
                // The current process is the session leader, so the session ID
                // cannot be recycled between these checks. The pidfd prevents
                // signalling a recycled PID after the final identity check.
                match proc_stat(pid) {
                    Ok(now) if now.ticks == previous.ticks && now.session == identity.pid => {
                        signal_fd(&fd, sig)?;
                    }
                    Ok(_) => (),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e),
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
    if members(identity)?
        .iter()
        .all(|(pid, _)| *pid == identity.pid)
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "session cleanup incomplete",
        ))
    }
}

pub(super) fn file_new(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}
pub(super) fn side(root: &Path, id: &str, ext: &str) -> PathBuf {
    root.join(format!("{id}.{ext}"))
}
pub(super) fn receipt(root: &Path, id: &str, status: &str, code: Option<i32>) -> io::Result<()> {
    let path = side(root, id, "exit");
    let tmp = side(root, id, "exit.tmp");
    let mut f = file_new(&tmp)?;
    writeln!(
        f,
        "{status}\n{}",
        code.map(|c| c.to_string()).unwrap_or_default()
    )?;
    f.sync_all()?;
    fs::rename(tmp, path)?;
    File::open(root)?.sync_all()
}
/// Worker entry point. A one-byte gate is released only after parent commits
/// process identity. EOF before release exits without launching the command.
pub fn worker_main(root: &Path, id: &str, command: &str, args: &[String]) -> io::Result<()> {
    if !super::valid_id(id) {
        return Err(bad("invalid job id"));
    }
    super::validate_private(&fs::symlink_metadata(root)?, true)?;
    let mut gate = [0];
    io::stdin().read_exact(&mut gate)?;
    if gate != [1] {
        return Err(bad("invalid gate"));
    }
    // A helper invoked outside a private new session may not launch or clean up.
    capture_identity(std::process::id())?;
    match execute_long(root, id, command, args) {
        Ok(status) => receipt(
            root,
            id,
            if status.success() {
                "completed"
            } else {
                "failed"
            },
            status
                .code()
                .or_else(|| status.signal().map(|signal| -signal)),
        ),
        Err(e) => {
            // The reference worker records a bounded launch/I/O diagnostic.
            // Do not let a second log error prevent the durable failure receipt.
            let _ = append_worker_error(root, id, &e);
            receipt(root, id, "failed", None)?;
            Err(e)
        }
    }
}

// Reject non-private/non-regular sidecars before opening, then validate the
// actual opened descriptor. O_NOFOLLOW and O_NONBLOCK prevent a final-component
// symlink swap or FIFO from redirecting/blocking the daemon's job service.
// The containing directory must still be trusted by the caller.
fn open_private_sidecar(path: &Path, append: bool) -> io::Result<File> {
    super::validate_private(&fs::symlink_metadata(path)?, false)?;
    let file = OpenOptions::new()
        .read(!append)
        .append(append)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    super::validate_private(&file.metadata()?, false)?;
    Ok(file)
}

fn append_worker_error(root: &Path, id: &str, error: &io::Error) -> io::Result<()> {
    let path = side(root, id, "log");
    let mut file = open_private_sidecar(&path, true)?;
    let remaining = LOG_CAP.saturating_sub(file.metadata()?.len().min(LOG_CAP as u64) as usize);
    let text = format!(
        "Launch or I/O error: {}\n",
        error.to_string().chars().take(500).collect::<String>()
    );
    file.write_all(&text.as_bytes()[..text.len().min(remaining)])?;
    file.sync_all()
}

fn execute_long(
    root: &Path,
    id: &str,
    command: &str,
    args: &[String],
) -> io::Result<std::process::ExitStatus> {
    let mut log = file_new(&side(root, id, "log"))?;
    let activity = side(root, id, "activity");
    file_new(&activity)?;
    // The legacy worker uses stderr=STDOUT. A single kernel pipe preserves the
    // observed byte order; two independently drained pipes cannot do so.
    let (mut reader, writer) = io::pipe()?;
    let mut cmd = Command::new(command);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(writer.try_clone()?))
        .stderr(Stdio::from(writer));
    let mut child = cmd.spawn()?;
    drop(cmd); // close the parent's pipe writer copies before reading EOF.
    let mut written = 0usize;
    let mut last = None::<Instant>;
    let drain_result = (|| -> io::Result<()> {
        let mut buffer = [0; 65536];
        loop {
            let n = match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            let count = n.min(LOG_CAP - written);
            log.write_all(&buffer[..count])?;
            written += count;
            if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)) {
                OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&activity)?
                    .write_all(b"active")?;
                last = Some(Instant::now());
            }
        }
        Ok(())
    })();
    // Preserve the legacy EOF-before-wait behavior for long commands. On I/O
    // failure close the read end, stop the command, then clean its session.
    drop(reader);
    if drain_result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    let cleanup = cleanup_own_session();
    let synced = log.sync_all();
    drain_result?;
    cleanup?;
    synced?;
    status
}

/// Launch trusted native helper in a new session. The caller must validate
/// command/argv/cwd against policy and supply their exact canonical fingerprint.
pub fn launch(
    supervisor: &mut Supervisor,
    helper: &Path,
    cwd: &Path,
    command: &str,
    args: &[String],
    fingerprint: &str,
    request: Option<&str>,
) -> io::Result<(Reservation, Option<Child>)> {
    let (reservation, child, _) = launch_job(
        supervisor,
        helper,
        cwd,
        command,
        args,
        LaunchMode::Long {
            fingerprint,
            request,
        },
    )?;
    Ok((reservation, child))
}

/// Native interactive launch. The datagram endpoint is kept by the daemon,
/// not by bridge clients; each packet is one accepted input request.
pub fn launch_interactive(
    supervisor: &mut Supervisor,
    helper: &Path,
    cwd: &Path,
    command: &str,
    args: &[String],
) -> io::Result<(Reservation, Child, UnixDatagram)> {
    let (reservation, child, input) = launch_job(
        supervisor,
        helper,
        cwd,
        command,
        args,
        LaunchMode::Interactive,
    )?;
    Ok((
        reservation,
        child.ok_or_else(|| bad("missing interactive worker"))?,
        input.ok_or_else(|| bad("missing interactive endpoint"))?,
    ))
}

enum LaunchMode<'a> {
    Long {
        fingerprint: &'a str,
        request: Option<&'a str>,
    },
    Interactive,
}
fn launch_job(
    supervisor: &mut Supervisor,
    helper: &Path,
    cwd: &Path,
    command: &str,
    args: &[String],
    mode: LaunchMode<'_>,
) -> io::Result<(Reservation, Option<Child>, Option<UnixDatagram>)> {
    if !helper.is_absolute() || !cwd.is_absolute() {
        return Err(bad("absolute helper and cwd required"));
    }
    // Match the Web command argument limits; authorization remains with the caller.
    if command.is_empty()
        || command.chars().count() > 256
        || command.contains('\0')
        || args.len() > 64
        || args
            .iter()
            .any(|a| a.chars().count() > 4096 || a.contains('\0'))
        || !cwd.is_dir()
    {
        return Err(bad("invalid command, argv or directory"));
    }
    let root = fs::canonicalize(&supervisor.root)?;
    // Allocate the control channel before reserving a durable job, so a socket
    // setup error does not leave an unused record. Datagrams are atomic/bounded.
    let (reservation, controls) = match mode {
        LaunchMode::Long {
            fingerprint,
            request,
        } => (supervisor.reserve(fingerprint, request)?, None),
        LaunchMode::Interactive => {
            let (parent, worker) = UnixDatagram::pair()?;
            parent.set_nonblocking(true)?;
            (supervisor.reserve_interactive()?, Some((parent, worker)))
        }
    };
    if reservation.reused {
        return Ok((reservation, None, None));
    }
    let id = &reservation.job.id;
    let mut cmd = crate::worker_command(helper, "native");
    let input = if let Some((parent, worker)) = controls {
        cmd.arg("--interactive-worker");
        let fd: OwnedFd = worker.into();
        cmd.stdin(Stdio::from(fd));
        Some(parent)
    } else {
        cmd.stdin(Stdio::piped());
        None
    };
    cmd.arg(&root)
        .arg(id)
        .arg(command)
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .envs(std::env::vars_os().filter(|(key, _)| crate::exec::command::allowed_env(key)))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe; no locks or allocation before exec.
    unsafe {
        cmd.pre_exec(|| {
            if setsid() < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            supervisor.finish(id, Status::Failed, None)?;
            return Err(e);
        }
    };
    let result = (|| {
        let identity = capture_identity(child.id())?;
        supervisor.mark_running(id, identity)?;
        if let Some(channel) = &input {
            if channel.send(&[1])? != 1 {
                return Err(bad("short interactive gate"));
            }
            Ok(())
        } else {
            child
                .stdin
                .take()
                .ok_or_else(|| bad("missing worker gate"))?
                .write_all(&[1])
        }
    })();
    if let Err(e) = result {
        drop(child.stdin.take());
        // The launch gate never intentionally releases an untracked child.
        // If release failed after committing identity, retain it on uncertainty.
        let identity = supervisor.job(id).and_then(|j| j.identity);
        let cleanup = identity.map(stop_identity);
        let _ = child.kill();
        let _ = child.wait();
        if supervisor.job(id).is_some_and(|j| j.status.active()) {
            supervisor.finish(id, Status::Failed, None)?;
        }
        if let (Some(i), Some(outcome)) = (identity, cleanup) {
            if outcome != Recovery::Retry {
                supervisor.confirm_cleanup(id, i)?;
            }
        }
        return Err(e);
    }
    Ok((
        Reservation {
            job: supervisor
                .job(id)
                .cloned()
                .ok_or_else(|| bad("unknown job"))?,
            reused: false,
        },
        Some(child),
        input,
    ))
}
fn read_receipt(root: &Path, id: &str) -> Option<(Status, Option<i32>)> {
    let path = side(root, id, "exit");
    let file = open_private_sidecar(&path, false).ok()?;
    if file.metadata().ok()?.len() > 128 {
        return None;
    }
    let mut raw = String::new();
    file.take(129).read_to_string(&mut raw).ok()?;
    if raw.len() > 128 || !raw.ends_with('\n') {
        return None;
    }
    let mut fields = raw.split_terminator('\n');
    let state = fields.next()?;
    let value = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    let code = if value.is_empty() {
        None
    } else {
        Some(value.parse::<i32>().ok()?)
    };
    match (state, code) {
        ("completed", Some(0)) => Some((Status::Succeeded, code)),
        ("failed", None) => Some((Status::Failed, None)),
        ("failed", Some(c)) if c != 0 => Some((Status::Failed, code)),
        _ => None,
    }
}
/// Inspect an owned, not-yet-reaped worker. A retained zombie is a cleanup
/// identity anchor, not a running command. The service owns all Child handles.
pub(super) fn child_running(child: &Child) -> io::Result<bool> {
    match proc_stat(child.id()) {
        Ok(p) => Ok(!p.zombie),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Observe exit without reaping the session leader before identity cleanup.
/// The receipt is authoritative only after the helper has exited. Return true
/// only when the child was reaped and may be dropped. A terminal retained
/// identity is retried by the service's periodic retry_terminal_cleanup (or
/// explicitly by a standalone caller), not on every poll.
pub fn poll(supervisor: &mut Supervisor, id: &str, child: &mut Child) -> io::Result<bool> {
    let job = supervisor
        .job(id)
        .cloned()
        .ok_or_else(|| bad("unknown job"))?;
    let Some(identity) = job.identity else {
        if job.status.active() {
            return Err(bad("active worker has no identity"));
        }
        return Ok(child.try_wait()?.is_some());
    };
    if identity.pid != child.id() {
        return Err(bad("child mismatch"));
    }
    match proc_stat(child.id()) {
        Ok(p)
            if p.ticks != identity.start_ticks
                || p.session != identity.pid
                || p.group != identity.pgid =>
        {
            return Err(bad("owned worker identity changed"));
        }
        Ok(p) if !p.zombie => return Ok(false),
        Ok(_) => (), // Preserve the zombie as the session anchor during cleanup.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // A caller may already have reaped the child. Never infer exit from
            // a missing proc entry alone, and never signal a recycled PID.
            if child.try_wait()?.is_none() {
                return Ok(false);
            }
        }
        Err(e) => return Err(e),
    }
    if !job.status.active() {
        // An earlier cancellation or exit retained identity on uncertainty.
        // Let the periodic cleanup retry preserve the anchor until confirmed.
        return Ok(false);
    }
    let (status, code) = read_receipt(&supervisor.root, id).unwrap_or((Status::Interrupted, None));
    supervisor.finish(id, status, code)?;
    if stop_identity(identity) == Recovery::Retry {
        return Ok(false);
    }
    supervisor.confirm_cleanup(id, identity)?;
    Ok(child.try_wait()?.is_some())
}
/// Stop a tracked job; ambiguous cleanup retains the identity for retry.
pub fn cancel(supervisor: &mut Supervisor, id: &str) -> io::Result<Recovery> {
    let j = supervisor
        .job(id)
        .cloned()
        .ok_or_else(|| bad("unknown job"))?;
    if j.status.active() {
        supervisor.finish(id, Status::Cancelled, None)?;
    }
    let Some(i) = j.identity else {
        return Ok(Recovery::Missing);
    };
    let result = stop_identity(i);
    if result != Recovery::Retry {
        supervisor.confirm_cleanup(id, i)?;
    }
    Ok(result)
}
#[derive(Debug, PartialEq, Eq)]
pub struct OutputPage {
    pub data: Vec<u8>,
    pub next_offset: usize,
    pub total: usize,
}
pub fn output(
    supervisor: &Supervisor,
    id: &str,
    offset: usize,
    limit: usize,
) -> io::Result<OutputPage> {
    if supervisor.job(id).is_none() || offset > LOG_CAP || !(1..=PAGE_CAP).contains(&limit) {
        return Err(bad("invalid output request"));
    }
    let mut f = match open_private_sidecar(&side(&supervisor.root, id, "log"), false) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(OutputPage {
                data: vec![],
                next_offset: offset,
                total: 0,
            })
        }
        Err(e) => return Err(e),
    };
    let total = f.metadata()?.len().min(LOG_CAP as u64) as usize;
    f.seek(SeekFrom::Start(offset as u64))?;
    let mut data = Vec::new();
    f.take(limit.min(total.saturating_sub(offset)) as u64)
        .read_to_end(&mut data)?;
    Ok(OutputPage {
        next_offset: offset + data.len(),
        data,
        total,
    })
}

#[cfg(test)]
mod sidecar_tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn private_sidecar_reads_and_appends_reject_symlink_and_public_mode() {
        let root = std::env::temp_dir().join(format!(
            "yesko-sidecar-{}",
            super::super::random_hex().unwrap()
        ));
        let _ledger = Supervisor::open(&root).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let regular = root.join("regular");
        file_new(&regular).unwrap().write_all(b"safe").unwrap();
        let link = root.join("link");
        symlink(&regular, &link).unwrap();
        assert!(open_private_sidecar(&regular, false).is_ok());
        assert!(open_private_sidecar(&regular, true).is_ok());
        assert!(open_private_sidecar(&link, false).is_err());
        assert!(open_private_sidecar(&link, true).is_err());
        fs::set_permissions(&regular, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open_private_sidecar(&regular, false).is_err());
        assert!(open_private_sidecar(&regular, true).is_err());
        assert_eq!(fs::read(&regular).unwrap(), b"safe");
    }
}
