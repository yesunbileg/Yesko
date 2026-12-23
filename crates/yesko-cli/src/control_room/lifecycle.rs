//! Explicit local-owner lifecycle for a single installed user unit.
//! Read-only observation also recognizes the independently managed Secure Tunnel.
//! No generic command, unit selector, Web route, install, or fallback.
use std::{
    collections::BTreeMap,
    fmt, fs,
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use yesko_mcp::daemon::{default_socket, probe_local};

const UNIT: &str = "yesko-native.service";
const SECURE_TUNNEL_UNIT: &str = "yesko-secure-tunnel.service";
const SECURE_SOCKET_UNIT: &str = "yesko-secure-tunnel.socket";
const SECURE_WORKER_UNIT: &str = "yesko-secure-worker.service";
const SECURE_SUPERVISOR_USER: &str = "yesko-tunnel";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const COMMON: &[&str] = &["--no-pager", "--no-ask-password"];
const SHOW: &[&str] = &[
    "show",
    "--all",
    "--property=Id",
    "--property=LoadState",
    "--property=ActiveState",
    "--property=SubState",
    "--property=MainPID",
    "--property=InvocationID",
    UNIT,
];
const SHOW_SECURE_TUNNEL: &[&str] = &[
    "show",
    "--all",
    "--property=Id",
    "--property=LoadState",
    "--property=ActiveState",
    "--property=SubState",
    "--property=MainPID",
    "--property=InvocationID",
    SECURE_TUNNEL_UNIT,
];
const SHOW_ISOLATED_SECURE_TUNNEL: &[&str] = &[
    "show",
    "--all",
    "--property=Id",
    "--property=LoadState",
    "--property=ActiveState",
    "--property=SubState",
    "--property=MainPID",
    "--property=InvocationID",
    "--property=User",
    SECURE_TUNNEL_UNIT,
    SECURE_SOCKET_UNIT,
    SECURE_WORKER_UNIT,
];
const TRY_RESTART: &[&str] = &["--job-mode=fail", "try-restart", UNIT];
const PROBE_BUDGET: Duration = Duration::from_secs(3);
const SECURE_TUNNEL_PROBE_BUDGET: Duration = Duration::from_millis(750);
const RESTART_BUDGET: Duration = Duration::from_secs(20);
const READINESS_BUDGET: Duration = Duration::from_secs(6);
const MAX_STDOUT: usize = 8 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const MAX_READINESS_PROBES: usize = 60;

/// A successful probe binds this active service receipt to its owner socket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ManagedDaemon {
    pub(super) pid: u32,
    pub(super) invocation_id: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RestartError {
    Unavailable,
    Inactive,
    IdentityMismatch,
    NotReady,
    Changed,
    RestartUnconfirmed,
}

impl fmt::Display for RestartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "The local Yesko service manager is unavailable.",
            Self::Inactive => "The managed Yesko daemon is not active. Nothing was started.",
            Self::IdentityMismatch => "The active service does not match this Yesko installation.",
            Self::NotReady => "The managed Yesko socket did not confirm readiness.",
            Self::Changed => "The managed Yesko daemon changed before restart. No new restart was requested.",
            Self::RestartUnconfirmed => "Yesko restart could not be confirmed. Do not retry until its current state is checked.",
        })
    }
}

impl std::error::Error for RestartError {}

fn parse_receipt(text: &str) -> Result<ManagedDaemon, RestartError> {
    parse_receipt_for(text, UNIT)
}

fn parse_receipt_for(text: &str, expected_unit: &str) -> Result<ManagedDaemon, RestartError> {
    let bad = RestartError::IdentityMismatch;
    let mut fields = BTreeMap::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once('=').ok_or(bad)?;
        if !matches!(
            name,
            "Id" | "LoadState" | "ActiveState" | "SubState" | "MainPID" | "InvocationID"
        ) || fields.insert(name, value).is_some()
        {
            return Err(bad);
        }
    }
    let field = |key| fields.get(key).copied().ok_or(bad);
    if field("Id")? != expected_unit {
        return Err(bad);
    }
    if field("LoadState")? != "loaded"
        || field("ActiveState")? != "active"
        || field("SubState")? != "running"
    {
        return Err(RestartError::Inactive);
    }
    let pid = field("MainPID")?
        .parse::<u32>()
        .ok()
        .filter(|&pid| (2..=i32::MAX as u32).contains(&pid))
        .ok_or(bad)?;
    let id = field("InvocationID")?;
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) || id.bytes().all(|b| b == b'0')
    {
        return Err(bad);
    }
    Ok(ManagedDaemon {
        pid,
        invocation_id: id.to_ascii_lowercase(),
    })
}

trait ManagedHost {
    fn inspect(&mut self, deadline: Instant) -> Result<ManagedDaemon, RestartError>;
    fn verify(&mut self, managed: &ManagedDaemon, deadline: Instant) -> Result<(), RestartError>;
    fn try_restart(&mut self, deadline: Instant) -> Result<(), RestartError>;
    fn pause(&mut self, duration: Duration);
}

fn probe_with(
    host: &mut impl ManagedHost,
    deadline: Instant,
) -> Result<ManagedDaemon, RestartError> {
    let receipt = host.inspect(deadline)?;
    host.verify(&receipt, deadline)?;
    if receipt != host.inspect(deadline)? {
        return Err(RestartError::Changed);
    }
    Ok(receipt)
}

fn restart_with(
    host: &mut impl ManagedHost,
    probes: usize,
    selected: Option<&ManagedDaemon>,
) -> Result<(), RestartError> {
    let before = probe_with(host, Instant::now() + PROBE_BUDGET)?;
    if selected.is_some_and(|expected| expected != &before) {
        return Err(RestartError::Changed);
    }
    // Exactly one manager request. If communication becomes uncertain,
    // systemd may nevertheless have accepted the job. Never replay it.
    host.try_restart(Instant::now() + RESTART_BUDGET)
        .map_err(|_| RestartError::RestartUnconfirmed)?;

    let deadline = Instant::now() + READINESS_BUDGET;
    for _ in 0..probes {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match probe_with(host, deadline.min(now + PROBE_BUDGET)) {
            Ok(after) if after.pid != before.pid && after.invocation_id != before.invocation_id => {
                return Ok(())
            }
            Err(RestartError::IdentityMismatch) => break,
            _ => {}
        }
        host.pause(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
    Err(RestartError::RestartUnconfirmed)
}

pub(super) fn probe_managed() -> Result<ManagedDaemon, RestartError> {
    probe_with(&mut Systemd::new()?, Instant::now() + PROBE_BUDGET)
}

/// Only local systemd observations, never evidence of remote connectivity.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum SecureServices {
    #[default]
    Unverified,
    Canary,
    Isolated {
        worker_pid: Option<u32>,
    },
}

#[derive(Debug, Eq, PartialEq)]
struct IsolatedSecureReceipt {
    supervisor: ManagedDaemon,
    socket_invocation: String,
    worker: Option<ManagedDaemon>,
}

fn parse_isolated_secure_receipt(text: &str, owner: u32) -> Option<IsolatedSecureReceipt> {
    let fields: Vec<BTreeMap<&str, &str>> = text
        .trim()
        .split("\n\n")
        .take(4)
        .map(|part| {
            let mut entries = BTreeMap::new();
            for line in part.lines() {
                let (name, value) = line.split_once('=')?;
                if !matches!(
                    name,
                    "Id" | "LoadState"
                        | "ActiveState"
                        | "SubState"
                        | "MainPID"
                        | "InvocationID"
                        | "User"
                ) || entries.insert(name, value).is_some()
                {
                    return None;
                }
            }
            Some(entries)
        })
        .collect::<Option<_>>()?;
    if fields.len() != 3 || owner == 0 {
        return None;
    }
    let unit = |id: &str| {
        fields.iter().find(|fields| {
            fields.get("Id") == Some(&id) && fields.get("LoadState") == Some(&"loaded")
        })
    };
    let supervisor = unit(SECURE_TUNNEL_UNIT)?;
    let socket = unit(SECURE_SOCKET_UNIT)?;
    let worker = unit(SECURE_WORKER_UNIT)?;
    if supervisor.get("User") != Some(&SECURE_SUPERVISOR_USER)
        || worker.get("User")?.parse::<u32>().ok() != Some(owner)
        || socket.get("ActiveState") != Some(&"active")
        || !matches!(
            socket.get("SubState").copied(),
            Some("listening" | "running")
        )
    {
        return None;
    }
    let invocation = |fields: &BTreeMap<&str, &str>| {
        let id = fields.get("InvocationID")?;
        (id.len() == 32
            && id.bytes().all(|b| b.is_ascii_hexdigit())
            && !id.bytes().all(|b| b == b'0'))
        .then(|| id.to_ascii_lowercase())
    };
    let running = |fields: &BTreeMap<&str, &str>| {
        if fields.get("ActiveState") != Some(&"active")
            || fields.get("SubState") != Some(&"running")
        {
            return None;
        }
        let pid = fields.get("MainPID")?.parse::<u32>().ok()?;
        (2..=i32::MAX as u32)
            .contains(&pid)
            .then_some(ManagedDaemon {
                pid,
                invocation_id: invocation(fields)?,
            })
    };
    let worker = match (
        worker.get("ActiveState").copied(),
        worker.get("SubState").copied(),
    ) {
        (Some("active"), Some("running")) => Some(running(worker)?),
        (Some("inactive"), Some("dead")) if worker.get("MainPID") == Some(&"0") => None,
        _ => return None,
    };
    Some(IsolatedSecureReceipt {
        supervisor: running(supervisor)?,
        socket_invocation: invocation(socket)?,
        worker,
    })
}

fn proc_owner(pid: u32) -> Option<u32> {
    let meta = fs::metadata(format!("/proc/{pid}")).ok()?;
    meta.is_dir().then(|| meta.uid())
}

fn isolated_secure_services(owner: u32) -> Option<SecureServices> {
    let deadline = Instant::now() + SECURE_TUNNEL_PROBE_BUDGET;
    let inspect = || {
        let output = systemctl_call(None, SHOW_ISOLATED_SECURE_TUNNEL, deadline).ok()?;
        parse_isolated_secure_receipt(&output, owner)
    };
    let before = inspect()?;
    if !proc_owner(before.supervisor.pid).is_some_and(|uid| uid != 0 && uid != owner)
        || before
            .worker
            .as_ref()
            .is_some_and(|worker| proc_owner(worker.pid) != Some(owner))
        || !inspect().is_some_and(|after| after == before)
    {
        return None;
    }
    // Reuse the now-confirmed worker receipt instead of assuming this
    // socket-activated worker runs while waiting for its first request.
    Some(SecureServices::Isolated {
        worker_pid: before.worker.map(|worker| worker.pid),
    })
}

/// Probe the fixed-name isolated system services and the legacy owner user
/// canary independently from the Local engine. No config, logs or key data.
pub(super) fn observe_secure_services() -> SecureServices {
    // SAFETY: reading the effective uid has no memory effects.
    let owner = unsafe { libc::geteuid() };
    isolated_secure_services(owner).unwrap_or_else(|| {
        if secure_canary_running(owner) {
            SecureServices::Canary
        } else {
            SecureServices::Unverified
        }
    })
}

fn secure_canary_running(owner: u32) -> bool {
    let Ok(runtime) = private_runtime(owner) else {
        return false;
    };
    let deadline = Instant::now() + SECURE_TUNNEL_PROBE_BUDGET;
    let inspect = || {
        let output = systemctl(&runtime, SHOW_SECURE_TUNNEL, deadline)
            .map_err(|_| RestartError::Unavailable)?;
        parse_receipt_for(&output, SECURE_TUNNEL_UNIT)
    };
    let Ok(before) = inspect() else {
        return false;
    };
    proc_owner(before.pid) == Some(owner) && inspect().is_ok_and(|after| before == after)
}

/// Call only after the local terminal owner confirms this specific action.
pub(super) fn restart_managed(selected: &ManagedDaemon) -> Result<(), RestartError> {
    restart_with(&mut Systemd::new()?, MAX_READINESS_PROBES, Some(selected))
}

fn private_runtime(owner: u32) -> Result<PathBuf, RestartError> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or(RestartError::Unavailable)?;
    let meta = fs::symlink_metadata(&runtime).map_err(|_| RestartError::Unavailable)?;
    let canonical = runtime
        .canonicalize()
        .map_err(|_| RestartError::Unavailable)?;
    if !meta.is_dir()
        || meta.uid() != owner
        || meta.permissions().mode() & 0o077 != 0
        || canonical.as_os_str() != runtime.as_os_str()
    {
        return Err(RestartError::Unavailable);
    }
    Ok(runtime)
}

struct Systemd {
    owner: u32,
    runtime: PathBuf,
    socket: PathBuf,
    expected_binary: PathBuf,
    executable_identity: (u64, u64),
}

impl Systemd {
    fn new() -> Result<Self, RestartError> {
        // SAFETY: reading the effective uid has no memory effects.
        let owner = unsafe { libc::geteuid() };
        let socket = default_socket().map_err(|_| RestartError::Unavailable)?;
        let runtime = private_runtime(owner)?;
        if !socket.starts_with(&runtime) || socket == runtime {
            return Err(RestartError::Unavailable);
        }

        let current = std::env::current_exe()
            .and_then(|p| p.canonicalize())
            .map_err(|_| RestartError::Unavailable)?;
        let expected_binary = current.with_file_name("yeskod");
        let exec = fs::symlink_metadata(&expected_binary).map_err(|_| RestartError::Unavailable)?;
        let mode = exec.permissions().mode();
        if !exec.is_file()
            || ![0, owner].contains(&exec.uid())
            || mode & 0o022 != 0
            || mode & 0o111 == 0
        {
            return Err(RestartError::IdentityMismatch);
        }

        Ok(Self {
            owner,
            runtime,
            socket,
            expected_binary,
            executable_identity: (exec.dev(), exec.ino()),
        })
    }

    fn verify_pid(&self, pid: u32) -> Result<(), RestartError> {
        let bad = RestartError::IdentityMismatch;
        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        let dir = fs::metadata(&proc_dir).map_err(|_| RestartError::NotReady)?;
        if !dir.is_dir() || dir.uid() != self.owner {
            return Err(bad);
        }
        let proc_exe = proc_dir.join("exe");
        if fs::read_link(&proc_exe).map_err(|_| RestartError::NotReady)? != self.expected_binary {
            return Err(bad);
        }
        let image = fs::metadata(&proc_exe).map_err(|_| RestartError::NotReady)?;
        if (image.dev(), image.ino()) != self.executable_identity {
            return Err(bad);
        }
        Ok(())
    }
}

impl ManagedHost for Systemd {
    fn inspect(&mut self, deadline: Instant) -> Result<ManagedDaemon, RestartError> {
        parse_receipt(
            &systemctl(&self.runtime, SHOW, deadline).map_err(|_| RestartError::Unavailable)?,
        )
    }

    fn verify(&mut self, managed: &ManagedDaemon, deadline: Instant) -> Result<(), RestartError> {
        self.verify_pid(managed.pid)?;
        probe_local(&self.socket, managed.pid, deadline).map_err(|error| {
            if error.kind() == io::ErrorKind::PermissionDenied {
                RestartError::IdentityMismatch
            } else {
                RestartError::NotReady
            }
        })?;
        self.verify_pid(managed.pid)
    }

    fn try_restart(&mut self, deadline: Instant) -> Result<(), RestartError> {
        systemctl(&self.runtime, TRY_RESTART, deadline)
            .map(|_| ())
            .map_err(|_| RestartError::RestartUnconfirmed)
    }

    fn pause(&mut self, duration: Duration) {
        thread::sleep(duration);
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        if matches!(child.try_wait(), Ok(None)) {
            let _ = child.kill();
            if matches!(child.try_wait(), Ok(None)) {
                // A wedged helper must not make the caller's deadline unbounded.
                let _ = thread::Builder::new()
                    .name("yesko-systemctl-reap".into())
                    .spawn(move || {
                        let _ = child.wait();
                    });
            }
        }
    }
}

fn systemctl(runtime: &Path, args: &[&str], deadline: Instant) -> io::Result<String> {
    systemctl_call(Some(runtime), args, deadline)
}

fn systemctl_call(runtime: Option<&Path>, args: &[&str], deadline: Instant) -> io::Result<String> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut command = Command::new(SYSTEMCTL);
    command
        .arg(if runtime.is_some() {
            "--user"
        } else {
            "--system"
        })
        .args(COMMON)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped());
    if let Some(runtime) = runtime {
        command.env("XDG_RUNTIME_DIR", runtime);
    }
    let mut guard = ChildGuard(Some(command.spawn()?));
    let child = guard.0.as_mut().expect("newly spawned child");
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("No systemctl output pipe"))?;
    let fd = stdout.as_raw_fd();
    // SAFETY: the fd is owned by stdout in this scope; only status flags change.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut output = Vec::new();
    let mut chunk = [0; 1024];
    let mut closed = false;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
        if !closed {
            match stdout.read(&mut chunk) {
                Ok(0) => closed = true,
                Ok(len) => {
                    if len > MAX_STDOUT - output.len() {
                        return Err(io::Error::other("Too much systemctl output"));
                    }
                    output.extend_from_slice(&chunk[..len]);
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        if let (true, Some(status)) = (closed, child.try_wait()?) {
            if !status.success() {
                return Err(io::Error::other("systemctl did not confirm the request"));
            }
            return String::from_utf8(output)
                .map_err(|_| io::Error::other("Invalid systemctl output"));
        }
        thread::sleep(Duration::from_millis(10).min(remaining));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const OLD: &str = "01010101010101010101010101010101";
    const NEW: &str = "02020202020202020202020202020202";

    fn receipt(pid: u32, invocation_id: &str) -> ManagedDaemon {
        ManagedDaemon {
            pid,
            invocation_id: invocation_id.into(),
        }
    }

    fn show_output(pid: u32, id: &str) -> String {
        format!(
            "MainPID={pid}\nSubState=running\nId=yesko-native.service\nLoadState=loaded\nActiveState=active\nInvocationID={id}\n"
        )
    }

    #[test]
    fn only_exact_loaded_running_unit_and_strict_identity_are_accepted() {
        let good = show_output(101, OLD);
        assert_eq!(parse_receipt(&good), Ok(receipt(101, OLD)));
        assert_eq!(
            parse_receipt(&good.replace("ActiveState=active", "ActiveState=inactive")),
            Err(RestartError::Inactive)
        );
        for invalid in [
            good.replace("yesko-native.service", "yesko-web.service"),
            good.replace("yesko-native.service", "ud.service"),
            good.replace("yesko-native.service", "ycc.service"),
            good.replace(OLD, "00000000000000000000000000000000"),
            good.replace(OLD, "not-an-invocation"),
            good.replace("MainPID=101", "MainPID=0"),
            good.clone() + "MainPID=102\n",
        ] {
            assert_eq!(parse_receipt(&invalid), Err(RestartError::IdentityMismatch));
        }
    }

    #[test]
    fn only_the_named_secure_tunnel_unit_counts_as_local_service_evidence() {
        let valid = show_output(101, OLD).replace(UNIT, SECURE_TUNNEL_UNIT);
        assert_eq!(
            parse_receipt_for(&valid, SECURE_TUNNEL_UNIT),
            Ok(receipt(101, OLD))
        );
        for invalid in [
            valid.replace(SECURE_TUNNEL_UNIT, UNIT),
            valid.replace(SECURE_TUNNEL_UNIT, "yesko-tunnel-test.service"),
            valid.replace(
                SECURE_TUNNEL_UNIT,
                "universal-developer-personal-tunnel.service",
            ),
            valid.replace("SubState=running", "SubState=exited"),
            valid.replace("LoadState=loaded", "LoadState=not-found"),
            valid.replace("MainPID=101", "MainPID=0"),
        ] {
            assert!(parse_receipt_for(&invalid, SECURE_TUNNEL_UNIT).is_err());
        }
    }

    #[test]
    fn isolated_secure_tunnel_accepts_socket_idle_and_owner_worker_only() {
        let supervisor = format!(
            "{}User=yesko-tunnel\n",
            show_output(101, OLD).replace(UNIT, SECURE_TUNNEL_UNIT)
        );
        let socket = format!(
            "Id={SECURE_SOCKET_UNIT}\nLoadState=loaded\nActiveState=active\nSubState=listening\nInvocationID={NEW}\n"
        );
        let idle = format!(
            "Id={SECURE_WORKER_UNIT}\nLoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nUser=1000\n"
        );
        let active = format!(
            "{}User=1000\n",
            show_output(102, NEW).replace(UNIT, SECURE_WORKER_UNIT)
        );
        let capture = |worker: &str| format!("{supervisor}\n{socket}\n{worker}");
        assert_eq!(
            parse_isolated_secure_receipt(&capture(&idle), 1000)
                .unwrap()
                .worker,
            None
        );
        assert_eq!(
            parse_isolated_secure_receipt(&capture(&active), 1000)
                .unwrap()
                .worker,
            Some(receipt(102, NEW))
        );
        let system = capture(&active);
        for invalid in [
            system.replace("User=yesko-tunnel", "User=1000"),
            system.replace("User=1000", "User=1001"),
            system.replace("SubState=listening", "SubState=dead"),
            system.replace(SECURE_SOCKET_UNIT, "unrelated.socket"),
            system.replace(SECURE_WORKER_UNIT, SECURE_TUNNEL_UNIT),
            system.replace("MainPID=102", "MainPID=0"),
            system.clone() + "\nId=other.service\n",
        ] {
            assert!(parse_isolated_secure_receipt(&invalid, 1000).is_none());
        }
        assert!(parse_isolated_secure_receipt(&system, 0).is_none());
    }

    #[derive(Default)]
    struct Fixture {
        receipts: VecDeque<Result<ManagedDaemon, RestartError>>,
        sockets: VecDeque<Result<(), RestartError>>,
        restart_calls: usize,
        socket_pids: Vec<u32>,
        request: Option<RestartError>,
    }

    impl ManagedHost for Fixture {
        fn inspect(&mut self, _: Instant) -> Result<ManagedDaemon, RestartError> {
            self.receipts
                .pop_front()
                .unwrap_or(Err(RestartError::NotReady))
        }
        fn verify(&mut self, managed: &ManagedDaemon, _: Instant) -> Result<(), RestartError> {
            self.socket_pids.push(managed.pid);
            self.sockets.pop_front().unwrap_or(Ok(()))
        }
        fn try_restart(&mut self, _: Instant) -> Result<(), RestartError> {
            self.restart_calls += 1;
            self.request.map_or(Ok(()), Err)
        }
        fn pause(&mut self, _: Duration) {}
    }

    #[test]
    fn untrusted_unready_or_changed_before_request_never_restarts_anything() {
        let old = receipt(101, OLD);
        let new = receipt(102, NEW);
        for (initial, socket, last, expected) in [
            (
                Err(RestartError::Inactive),
                Ok(()),
                Ok(old.clone()),
                RestartError::Inactive,
            ),
            (
                Ok(old.clone()),
                Err(RestartError::IdentityMismatch),
                Ok(old.clone()),
                RestartError::IdentityMismatch,
            ),
            (
                Ok(old.clone()),
                Err(RestartError::NotReady),
                Ok(old.clone()),
                RestartError::NotReady,
            ),
            (Ok(old), Ok(()), Ok(new), RestartError::Changed),
        ] {
            let mut host = Fixture {
                receipts: [initial, last].into(),
                sockets: [socket].into(),
                ..Fixture::default()
            };
            assert_eq!(restart_with(&mut host, 2, None), Err(expected));
            assert_eq!(host.restart_calls, 0);
        }
    }

    #[test]
    fn r_does_not_restart_a_replacement_engine_after_the_selected_generation_changes() {
        let selected = receipt(101, OLD);
        let replacement = receipt(102, NEW);
        let mut host = Fixture {
            receipts: [Ok(replacement.clone()), Ok(replacement)].into(),
            ..Fixture::default()
        };
        assert_eq!(
            restart_with(&mut host, 2, Some(&selected)),
            Err(RestartError::Changed)
        );
        assert_eq!(host.restart_calls, 0);
    }

    #[test]
    fn restart_requires_new_pid_and_invocation_and_a_ready_matching_socket() {
        let old = receipt(101, OLD);
        let same_pid = receipt(101, NEW);
        let same_invocation = receipt(102, OLD);
        let new = receipt(102, NEW);
        let mut host = Fixture {
            receipts: [
                Ok(old.clone()),
                Ok(old),
                Ok(same_pid.clone()),
                Ok(same_pid),
                Ok(same_invocation.clone()),
                Ok(same_invocation),
                Ok(new.clone()),
                Ok(new.clone()),
                Ok(new),
            ]
            .into(),
            sockets: [Ok(()), Ok(()), Ok(()), Err(RestartError::NotReady), Ok(())].into(),
            ..Fixture::default()
        };
        assert_eq!(restart_with(&mut host, 4, None), Ok(()));
        assert_eq!(host.restart_calls, 1);
        assert_eq!(host.socket_pids, [101, 101, 102, 102, 102]);
    }

    #[test]
    fn ambiguous_job_or_unmodified_identity_is_not_reissued_or_reported_as_ready() {
        let old = receipt(101, OLD);
        for request in [None, Some(RestartError::Unavailable)] {
            let mut host = Fixture {
                receipts: [
                    Ok(old.clone()),
                    Ok(old.clone()),
                    Ok(old.clone()),
                    Ok(old.clone()),
                ]
                .into(),
                request,
                ..Fixture::default()
            };
            assert_eq!(
                restart_with(&mut host, 1, None),
                Err(RestartError::RestartUnconfirmed)
            );
            assert_eq!(host.restart_calls, 1);
        }
    }
}
