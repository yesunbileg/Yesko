//! Linux interactive PTY worker. The helper remains the durable session leader;
//! the command runs in its own foreground process group in that same session.
//! The daemon owns an anonymous bounded datagram channel, not a filesystem socket.
use super::native_worker::{
    bad, capture_identity, cleanup_own_session, file_new, receipt, side, LOG_CAP,
};
use std::{
    ffi::{c_char, c_int, c_ulong, CStr, OsStr},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::OpenOptionsExt,
            net::UnixDatagram,
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::Path,
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

// Linux generic ioctl and open flag values (x86_64/aarch64, as native_worker).
const O_RDWR: c_int = 2;
const O_NOCTTY: c_int = 0x100;
const O_CLOEXEC: c_int = 0x80000;
const TIOCSCTTY: c_ulong = 0x540e;
const TIOCSWINSZ: c_ulong = 0x5414;
const SIGTTOU: c_int = 22;
// Restore ordinary terminal signal dispositions in the command. The helper
// may have inherited an ignored signal from the daemon's launch context.
const TERMINAL_SIGNALS: [c_int; 6] = [1, 2, 3, 20, 21, SIGTTOU];
const MAX_INPUT: usize = 4096 * 4 + 1;
const GATE_TIMEOUT: Duration = Duration::from_secs(10);
const POLLIN: i16 = 1;
const POLLNVAL: i16 = 32;
// Once the foreground process is gone, do not wait indefinitely for a slave
// descriptor inherited by a descendant (or escaped from the owned session).
const FINAL_DRAIN: Duration = Duration::from_millis(250);
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}
#[repr(C)]
struct WindowSize {
    rows: u16,
    columns: u16,
    xpixel: u16,
    ypixel: u16,
}
extern "C" {
    fn posix_openpt(flags: c_int) -> c_int;
    fn grantpt(fd: c_int) -> c_int;
    fn unlockpt(fd: c_int) -> c_int;
    fn ptsname_r(fd: c_int, buf: *mut c_char, len: usize) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn setpgid(pid: c_int, pgid: c_int) -> c_int;
    fn getpid() -> c_int;
    fn tcsetpgrp(fd: c_int, pgid: c_int) -> c_int;
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    // Linux sighandler_t is pointer-sized; SIG_IGN=1, SIG_DFL=0, SIG_ERR=-1.
    fn signal(sig: c_int, handler: usize) -> usize;
}

fn open_pty() -> io::Result<(File, File)> {
    // SAFETY: acquire a fresh owned master fd. CLOEXEC prevents fd leakage.
    let fd = unsafe { posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let master = unsafe { File::from_raw_fd(fd) };
    // SAFETY: fd is valid and the path buffer is writable for its full length.
    if unsafe { grantpt(fd) } != 0 || unsafe { unlockpt(fd) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut name = [0u8; 256];
    let result = unsafe { ptsname_r(fd, name.as_mut_ptr().cast(), name.len()) };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result));
    }
    let name = CStr::from_bytes_until_nul(&name).map_err(|_| bad("invalid PTY path"))?;
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(O_NOCTTY | O_CLOEXEC)
        .open(Path::new(OsStr::from_bytes(name.to_bytes())))?;
    // The helper was setsid()'d before exec. Never steal an existing terminal.
    if unsafe { ioctl(slave.as_raw_fd(), TIOCSCTTY, 0 as c_int) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let size = WindowSize {
        rows: 50,
        columns: 160,
        xpixel: 0,
        ypixel: 0,
    };
    if unsafe { ioctl(slave.as_raw_fd(), TIOCSWINSZ, &size as *const WindowSize) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((master, slave))
}

/// Called by the trusted daemon after validating the interactive job and input.
/// Success acknowledges one complete packet queued, not command consumption.
/// A saturated channel returns WouldBlock without sending a partial request.
pub fn send_input(channel: &UnixDatagram, input: &str, press_enter: bool) -> io::Result<()> {
    if input.chars().count() > 4096 || input.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid process input",
        ));
    }
    let mut bytes = input.as_bytes().to_vec();
    if press_enter {
        bytes.push(b'\r');
    }
    if bytes.is_empty() {
        return Ok(());
    }
    if channel.send(&bytes)? != bytes.len() {
        return Err(bad("short input datagram"));
    }
    Ok(())
}

fn receive_input(channel: UnixDatagram, mut master: File) {
    // A blocking PTY write can stall this dedicated thread only. A closed peer
    // or worker exit does not hold the daemon's job service thread.
    let mut bytes = [0; MAX_INPUT + 1];
    loop {
        match channel.recv(&mut bytes) {
            Ok(n) if n > 0 && n <= MAX_INPUT => {
                if master.write_all(&bytes[..n]).is_err() {
                    return;
                }
            }
            Ok(_) => return,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        }
    }
}

// The PTY has exactly one reader. poll also wakes on hangup or error, so
// read can observe the kernel's EIO/EOF instead of waiting for data forever.
fn readable(master: &File, timeout_ms: c_int) -> io::Result<bool> {
    let mut p = PollFd {
        fd: master.as_raw_fd(),
        events: POLLIN,
        revents: 0,
    };
    // SAFETY: the descriptor is owned by master and the poll array has one element.
    let rc = unsafe { poll(&mut p, 1, timeout_ms) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted {
            Ok(false)
        } else {
            Err(e)
        };
    }
    if p.revents & POLLNVAL != 0 {
        return Err(bad("invalid PTY master"));
    }
    Ok(rc > 0)
}

fn execute(
    root: &Path,
    id: &str,
    command: &str,
    args: &[String],
    channel: UnixDatagram,
) -> io::Result<ExitStatus> {
    let mut log = file_new(&side(root, id, "log"))?;
    let activity = side(root, id, "activity");
    file_new(&activity)?;
    let (mut master, slave) = open_pty()?;
    let input_master = master.try_clone()?;
    let mut cmd = Command::new(command);
    cmd.args(args)
        .stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave));
    // SAFETY: only async-signal-safe syscalls; fd 0 is the slave after stdio
    // setup. Separate foreground group prevents Ctrl-C signalling the anchor.
    unsafe {
        cmd.pre_exec(|| {
            if setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if signal(SIGTTOU, 1) == usize::MAX {
                return Err(io::Error::last_os_error());
            }
            let rc = tcsetpgrp(0, getpid());
            let err = (rc != 0).then(io::Error::last_os_error);
            if let Some(err) = err {
                return Err(err);
            }
            for sig in TERMINAL_SIGNALS {
                if signal(sig, 0) == usize::MAX {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    // Start input pump before spawning: if the child cannot be created, helper
    // exits and the detached input thread terminates with the helper process.
    let _input = thread::Builder::new()
        .name("yesko-pty-input".into())
        .spawn(move || receive_input(channel, input_master))?;
    let mut child = cmd.spawn()?;
    drop(cmd); // parent must close all slave copies to observe terminal EOF.
    let mut written = 0usize;
    let mut last = None::<Instant>;
    let mut failure = None;
    let mut log_failed = false;
    let mut foreground_status = None;
    let mut drain_until = None;
    let mut buffer = [0u8; 8192];
    loop {
        if foreground_status.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    foreground_status = Some(status);
                    // Keep the helper as a live session anchor until its other
                    // members are stopped. A descendant keeping the slave open
                    // must not turn a finished pane into a perpetual live job.
                    if let Err(e) = cleanup_own_session() {
                        failure.get_or_insert(e);
                    }
                    drain_until = Some(Instant::now() + FINAL_DRAIN);
                }
                Ok(None) => (),
                Err(e) => {
                    failure.get_or_insert(e);
                    break;
                }
            }
        }
        if drain_until.is_some_and(|deadline| Instant::now() >= deadline) {
            break;
        }
        match readable(&master, 25) {
            Ok(false) => continue,
            Ok(true) => (),
            Err(e) => {
                failure.get_or_insert(e);
                break;
            }
        }
        match master.read(&mut buffer) {
            Ok(0) => break,
            Err(e) if e.raw_os_error() == Some(5) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                failure.get_or_insert(e);
                break;
            }
            Ok(n) => {
                // Drain even after cap or a log error; preserve recorded bytes.
                let count = n.min(LOG_CAP - written);
                if !log_failed {
                    match log.write_all(&buffer[..count]) {
                        Ok(()) => written += count,
                        Err(e) => {
                            log_failed = true;
                            failure.get_or_insert(e);
                        }
                    }
                }
                if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)) {
                    if let Err(e) = OpenOptions::new()
                        .write(true)
                        .truncate(true)
                        .open(&activity)
                        .and_then(|mut f| f.write_all(b"active"))
                    {
                        failure.get_or_insert(e);
                    }
                    last = Some(Instant::now());
                }
            }
        }
    }
    let status = if let Some(status) = foreground_status {
        Ok(status)
    } else {
        if failure.is_some() {
            let _ = child.kill();
        }
        let result = child.wait();
        if let Err(e) = cleanup_own_session() {
            failure.get_or_insert(e);
        }
        result
    };
    log.sync_all()?;
    if let Some(e) = failure {
        return Err(e);
    }
    status
}

/// Trusted helper dispatch for `--interactive-worker ROOT ID COMMAND ARGS...`.
/// The gate is a dedicated datagram; no input/command may execute before it.
/// A gate whose daemon disappeared times out without launching anything.
pub fn interactive_worker_main(
    root: &Path,
    id: &str,
    command: &str,
    args: &[String],
) -> io::Result<()> {
    if !super::valid_id(id) {
        return Err(bad("invalid job id"));
    }
    super::validate_private(&fs::symlink_metadata(root)?, true)?;
    let channel = UnixDatagram::from(io::stdin().as_fd().try_clone_to_owned()?);
    channel.set_read_timeout(Some(GATE_TIMEOUT))?;
    let mut gate = [0; 2];
    if channel.recv(&mut gate)? != 1 || gate[0] != 1 {
        return Err(bad("invalid interactive gate"));
    }
    channel.set_read_timeout(None)?;
    capture_identity(std::process::id())?;
    match execute(root, id, command, args, channel) {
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
            receipt(root, id, "failed", None)?;
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn input_packet_preserves_literal_utf8_and_enter() {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        sender.set_nonblocking(true).unwrap();
        receiver.set_nonblocking(true).unwrap();
        send_input(&sender, "ä; literal", true).unwrap();
        let mut buffer = [0u8; 64];
        let n = receiver.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..n], "ä; literal\r".as_bytes());
        assert!(send_input(&sender, "\0", false).is_err());
        assert!(send_input(&sender, &"ä".repeat(4097), false).is_err());
        send_input(&sender, "", false).unwrap();
        assert_eq!(
            receiver.recv(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}
