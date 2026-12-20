use regex::Regex;
use std::collections::HashMap;
use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub enum Error {
    InvalidParams(&'static str),
    PermissionRequired(&'static str),
    StaleReference,
    Io(io::Error),
    Timeout,
    Poisoned,
}

impl From<io::Error> for Error {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams(message) | Self::PermissionRequired(message) => {
                f.write_str(message)
            }
            Self::StaleReference => f.write_str("PTY reference expired or exited"),
            Self::Io(error) => write!(f, "{error}"),
            Self::Timeout => f.write_str("PTY did not exit within the stop deadline"),
            Self::Poisoned => f.write_str("PTY state lock poisoned"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyStart {
    pub reference: String,
    pub pid: u32,
    pub output: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyState {
    Running,
    Exited,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyStatus {
    pub state: PtyState,
    pub exit_code: Option<i32>,
    pub output: String,
    pub bytes: usize,
    pub truncated: bool,
    pub output_complete: bool,
    pub output_error: Option<String>,
}

struct Session {
    child: Child,
    master: Option<File>,
    output: Vec<u8>,
    tail: Vec<u8>,
    limit: usize,
    truncated: bool,
    exit_code: Option<i32>,
    output_error: Option<String>,
}

impl Session {
    fn refresh(&mut self) -> io::Result<()> {
        if self.exit_code.is_none() {
            if let Some(status) = self.child.try_wait()? {
                self.exit_code = status.code().or_else(|| status.signal().map(|s| -s));
            }
        }
        Ok(())
    }

    fn retain(&mut self, data: &[u8]) {
        self.tail.extend_from_slice(data);
        let excess = self.tail.len().saturating_sub(512);
        self.tail.drain(..excess);
        let count = data.len().min(self.limit.saturating_sub(self.output.len()));
        self.output.extend_from_slice(&data[..count]);
        self.truncated |= count < data.len();
    }

    fn signal_group(&mut self, signal: libc::c_int) -> io::Result<()> {
        // Keep the leader unreaped during signal dispatch, avoiding recycled PIDs.
        self.refresh()?;
        if self.exit_code.is_some() {
            return Ok(());
        }
        let pid = self.child.id() as libc::pid_t;
        // SAFETY: pid belongs to the unreaped child; setsid created its own group.
        let result = unsafe { libc::kill(-pid, signal) };
        if result == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        Ok(())
    }
}

type Shared = Arc<Mutex<Session>>;

/// A worker-scoped registry. References survive client disconnects while this
/// object remains alive, not process restart. Output is bounded per session.
pub struct PtyManager {
    sessions: Mutex<HashMap<String, Shared>>,
    output_limit: usize,
}

impl PtyManager {
    pub fn new(output_limit: usize) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            output_limit,
        }
    }

    fn session(&self, reference: &str) -> Result<Shared, Error> {
        self.sessions
            .lock()
            .map_err(|_| Error::Poisoned)?
            .get(reference)
            .cloned()
            .ok_or(Error::StaleReference)
    }

    pub fn start(&self, argv: &[String], cwd: Option<&Path>) -> Result<PtyStart, Error> {
        let executable = argv
            .first()
            .filter(|s| !s.is_empty())
            .ok_or(Error::InvalidParams("argv must specify a user command"))?;
        if matches!(
            Path::new(executable).file_name().and_then(|s| s.to_str()),
            Some("sudo" | "su" | "pkexec" | "doas")
        ) {
            return Err(Error::PermissionRequired(
                "use graphical administrator authentication",
            ));
        }
        let mut registry = self.sessions.lock().map_err(|_| Error::Poisoned)?;
        let reference = loop {
            let mut bytes = [0_u8; 16];
            File::open("/dev/urandom")?.read_exact(&mut bytes)?;
            let id = format!(
                "t{}",
                bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join("")
            );
            if !registry.contains_key(&id) {
                break id;
            }
        };
        let (master, slave) = open_pty()?;
        let mut command = Command::new(executable);
        command
            .args(&argv[1..])
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        if let Some(path) = cwd {
            command.current_dir(path);
        }
        // SAFETY: only async-signal-safe libc operations and errno conversion
        // are used in the post-fork callback; fd 0 is the slave by this point.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1
                    || libc::ioctl(0, libc::TIOCSCTTY, 0) == -1
                    || libc::tcsetpgrp(0, libc::getpgrp()) == -1
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        drop(command);
        let pid = child.id();
        let session = Arc::new(Mutex::new(Session {
            child,
            master: Some(master),
            output: Vec::new(),
            tail: Vec::new(),
            limit: self.output_limit,
            truncated: false,
            exit_code: None,
            output_error: None,
        }));
        let drain_session = Arc::clone(&session);
        if let Err(error) = thread::Builder::new()
            .name("yesko-pty-drain".into())
            .spawn(move || drain(&drain_session))
        {
            let mut state = session.lock().map_err(|_| Error::Poisoned)?;
            let _ = state.signal_group(libc::SIGKILL);
            let _ = state.child.wait();
            return Err(error.into());
        }
        registry.insert(reference.clone(), session);
        Ok(PtyStart {
            output: reference.clone(),
            reference,
            pid,
        })
    }

    pub fn status(&self, reference: &str) -> Result<PtyStatus, Error> {
        let shared = self.session(reference)?;
        let mut state = shared.lock().map_err(|_| Error::Poisoned)?;
        state.refresh()?;
        Ok(PtyStatus {
            state: if state.exit_code.is_some() {
                PtyState::Exited
            } else {
                PtyState::Running
            },
            exit_code: state.exit_code,
            output: reference.to_owned(),
            bytes: state.output.len(),
            truncated: state.truncated,
            output_complete: state.master.is_none() && state.exit_code.is_some(),
            output_error: state.output_error.clone(),
        })
    }

    pub fn read(&self, reference: &str, offset: usize, max_bytes: usize) -> Result<Vec<u8>, Error> {
        let shared = self.session(reference)?;
        let state = shared.lock().map_err(|_| Error::Poisoned)?;
        if offset > state.output.len() {
            return Err(Error::InvalidParams("output offset exceeds retained bytes"));
        }
        let end = offset.saturating_add(max_bytes).min(state.output.len());
        Ok(state.output[offset..end].to_vec())
    }

    /// Reports actual accepted bytes; callers must handle short writes.
    pub fn write(&self, reference: &str, text: &str) -> Result<usize, Error> {
        if text.len() > 8192 {
            return Err(Error::InvalidParams("PTY input limited to 8192 bytes"));
        }
        let shared = self.session(reference)?;
        let mut state = shared.lock().map_err(|_| Error::Poisoned)?;
        state.refresh()?;
        if state.exit_code.is_some() || state.master.is_none() {
            return Err(Error::StaleReference);
        }
        static SECRET: OnceLock<Regex> = OnceLock::new();
        let pattern = SECRET.get_or_init(|| {
            Regex::new(r"(?i)(password|passphrase|pin)\s*[^\n]*[:?]\s*$").expect("constant regex")
        });
        if pattern.is_match(&String::from_utf8_lossy(&state.tail)) {
            return Err(Error::PermissionRequired(
                "secret prompt detected; use graphical authentication",
            ));
        }
        // Drain and write share the same lock, preventing descriptor reuse races.
        Ok(state
            .master
            .as_mut()
            .ok_or(Error::StaleReference)?
            .write(text.as_bytes())?)
    }

    pub fn stop(&self, reference: &str) -> Result<PtyStatus, Error> {
        let shared = self.session(reference)?;
        for signal in [libc::SIGTERM, libc::SIGKILL] {
            shared
                .lock()
                .map_err(|_| Error::Poisoned)?
                .signal_group(signal)?;
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let status = self.status(reference)?;
                if status.state == PtyState::Exited {
                    return Ok(status);
                }
                if Instant::now() >= deadline {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        Err(Error::Timeout)
    }
}

impl Drop for PtyManager {
    fn drop(&mut self) {
        let sessions = self.sessions.get_mut().unwrap_or_else(|e| e.into_inner());
        for session in sessions.values() {
            if let Ok(mut state) = session.lock() {
                let _ = state.signal_group(libc::SIGKILL);
            }
        }
    }
}

fn drain(shared: &Shared) {
    let mut buffer = [0_u8; 65536];
    loop {
        let Ok(mut state) = shared.lock() else { return };
        if let Err(error) = state.refresh() {
            state.output_error = Some(error.to_string());
            state.master.take();
            return;
        }
        let exited = state.exit_code.is_some();
        if let Some(master) = state.master.as_mut() {
            match master.read(&mut buffer) {
                Ok(0) => {
                    state.master.take();
                }
                Ok(count) => state.retain(&buffer[..count]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if exited {
                        state.master.take();
                    }
                }
                Err(error) if error.raw_os_error() == Some(libc::EIO) => {
                    state.master.take();
                }
                Err(error) => {
                    state.output_error = Some(error.to_string());
                    state.master.take();
                }
            }
        }
        if exited && state.master.is_none() {
            return;
        }
        drop(state);
        thread::sleep(Duration::from_millis(5));
    }
}

fn open_pty() -> io::Result<(File, File)> {
    // SAFETY: successful descriptors are immediately wrapped in RAII Files;
    // O_CLOEXEC is atomic at creation and both paths are terminal devices.
    unsafe {
        let fd =
            libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NONBLOCK);
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        let master = File::from_raw_fd(fd);
        if libc::grantpt(master.as_raw_fd()) == -1 || libc::unlockpt(master.as_raw_fd()) == -1 {
            return Err(io::Error::last_os_error());
        }
        let mut name = [0 as libc::c_char; 256];
        let result = libc::ptsname_r(master.as_raw_fd(), name.as_mut_ptr(), name.len());
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result));
        }
        let path = CStr::from_ptr(name.as_ptr());
        let fd = libc::open(
            path.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        );
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        let slave = File::from_raw_fd(fd);
        Ok((master, slave))
    }
}
