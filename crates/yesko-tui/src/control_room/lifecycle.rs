//! Explicit local-owner lifecycle for a single installed user unit.
//! Read-only observation also recognizes the independently managed Secure Tunnel.
//! No generic command, unit selector, Web route, install, or fallback.
use std::{
    collections::BTreeMap,
    fmt, fs,
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use yesko_daemon::daemon::{default_socket, probe_local};

const UNIT: &str = "yesko-native.service";
const SECURE_TUNNEL_UNIT: &str = "yesko-secure-tunnel.service";
const SECURE_SOCKET_UNIT: &str = "yesko-secure-tunnel.socket";
const SECURE_WORKER_UNIT: &str = "yesko-secure-worker.service";
const SECURE_SUPERVISOR_USER: &str = "yesko-tunnel";
const SYSTEM_SUPERVISOR_FRAGMENT: &str = "/etc/systemd/system/yesko-secure-tunnel.service";
const USER_SOCKET_FRAGMENT: &str = "/etc/systemd/user/yesko-secure-tunnel.socket";
const USER_WORKER_FRAGMENT: &str = "/etc/systemd/user/yesko-secure-worker.service";
const OWNER_SOCKET_PATH: &str = "/run/yesko-secure-tunnel/owner/mcp.sock";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const JOURNALCTL: &str = "/usr/bin/journalctl";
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
const SHOW_ISOLATED_SECURE_FIELDS: &[&str] = &[
    "show",
    "--all",
    "--property=Id",
    "--property=LoadState",
    "--property=ActiveState",
    "--property=SubState",
    "--property=MainPID",
    "--property=InvocationID",
    "--property=User",
    "--property=Group",
    "--property=FragmentPath",
    "--property=DropInPaths",
    "--property=NeedDaemonReload",
    "--property=ControlGroup",
];
const TRY_RESTART: &[&str] = &["--job-mode=fail", "try-restart", UNIT];
const PROBE_BUDGET: Duration = Duration::from_secs(3);
const SECURE_TUNNEL_PROBE_BUDGET: Duration = Duration::from_secs(2);
const SECURE_TIMEOUT_PROBE_BUDGET: Duration = Duration::from_millis(700);
const SECURE_TIMEOUT_WINDOW_MICROS: u64 = 300_000_000;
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
                return Ok(());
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
struct SecureProcessReceipt {
    daemon: ManagedDaemon,
    cgroup: String,
}

#[derive(Debug, Eq, PartialEq)]
struct IsolatedSecureReceipt {
    supervisor: SecureProcessReceipt,
    socket_invocation: String,
    worker: Option<SecureProcessReceipt>,
}

type SecureUnitFields<'a> = BTreeMap<&'a str, &'a str>;

fn parse_secure_units(text: &str, count: usize) -> Option<Vec<SecureUnitFields<'_>>> {
    let units = text
        .trim()
        .split("\n\n")
        .take(count + 1)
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
                        | "Group"
                        | "FragmentPath"
                        | "DropInPaths"
                        | "NeedDaemonReload"
                        | "ControlGroup"
                ) || entries.insert(name, value).is_some()
                {
                    return None;
                }
            }
            Some(entries)
        })
        .collect::<Option<Vec<_>>>()?;
    (units.len() == count).then_some(units)
}

fn secure_invocation(fields: &SecureUnitFields<'_>) -> Option<String> {
    let id = fields.get("InvocationID")?;
    (id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) && !id.bytes().all(|b| b == b'0'))
        .then(|| id.to_ascii_lowercase())
}

fn verified_unit(fields: &SecureUnitFields<'_>, unit: &str, fragment: &str) -> bool {
    fields.get("Id").copied() == Some(unit)
        && fields.get("LoadState") == Some(&"loaded")
        && fields.get("FragmentPath").copied() == Some(fragment)
        && fields.get("DropInPaths") == Some(&"")
        && fields.get("NeedDaemonReload") == Some(&"no")
}

fn running_secure_process(fields: &SecureUnitFields<'_>) -> Option<SecureProcessReceipt> {
    if fields.get("ActiveState") != Some(&"active") || fields.get("SubState") != Some(&"running") {
        return None;
    }
    let pid = fields.get("MainPID")?.parse::<u32>().ok()?;
    (2..=i32::MAX as u32)
        .contains(&pid)
        .then_some(SecureProcessReceipt {
            daemon: ManagedDaemon {
                pid,
                invocation_id: secure_invocation(fields)?,
            },
            cgroup: fields.get("ControlGroup")?.to_string(),
        })
}

fn owner_worker_cgroup(cgroup: &str, owner: u32) -> bool {
    let prefix = format!("/user.slice/user-{owner}.slice/user@{owner}.service/");
    let Some(relative) = cgroup.strip_prefix(&prefix) else {
        return false;
    };
    let mut parts = relative.rsplit('/');
    if parts.next() != Some(SECURE_WORKER_UNIT) {
        return false;
    }
    // Systemd normally uses app.slice; also allow its genuine direct
    // child service or a nested user slice, rather than a system service.
    parts.all(|part| {
        part.len() > ".slice".len()
            && part.ends_with(".slice")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    })
}

fn parse_isolated_secure_receipt(
    system: &str,
    user: &str,
    owner: u32,
) -> Option<IsolatedSecureReceipt> {
    if owner == 0 {
        return None;
    }
    let system = parse_secure_units(system, 1)?;
    let user = parse_secure_units(user, 2)?;
    let supervisor = &system[0];
    let socket = user
        .iter()
        .find(|u| u.get("Id") == Some(&SECURE_SOCKET_UNIT))?;
    let worker = user
        .iter()
        .find(|u| u.get("Id") == Some(&SECURE_WORKER_UNIT))?;
    if !verified_unit(supervisor, SECURE_TUNNEL_UNIT, SYSTEM_SUPERVISOR_FRAGMENT)
        || !verified_unit(socket, SECURE_SOCKET_UNIT, USER_SOCKET_FRAGMENT)
        || !verified_unit(worker, SECURE_WORKER_UNIT, USER_WORKER_FRAGMENT)
        || supervisor.get("User") != Some(&SECURE_SUPERVISOR_USER)
        || supervisor.get("Group") != Some(&SECURE_SUPERVISOR_USER)
        || worker.get("User") != Some(&"")
        || worker.get("Group") != Some(&"")
        || socket.get("ActiveState") != Some(&"active")
        || !matches!(
            socket.get("SubState").copied(),
            Some("listening" | "running")
        )
    {
        return None;
    }
    let supervisor = running_secure_process(supervisor)?;
    if supervisor.cgroup != format!("/system.slice/{SECURE_TUNNEL_UNIT}") {
        return None;
    }
    let worker = match (
        worker.get("ActiveState").copied(),
        worker.get("SubState").copied(),
    ) {
        (Some("active"), Some("running")) => {
            let worker = running_secure_process(worker)?;
            if !owner_worker_cgroup(&worker.cgroup, owner) {
                return None;
            }
            Some(worker)
        }
        (Some("inactive"), Some("dead")) if worker.get("MainPID") == Some(&"0") => None,
        _ => return None,
    };
    Some(IsolatedSecureReceipt {
        supervisor,
        socket_invocation: secure_invocation(socket)?,
        worker,
    })
}

fn proc_owner(pid: u32) -> Option<u32> {
    let meta = fs::metadata(format!("/proc/{pid}")).ok()?;
    meta.is_dir().then(|| meta.uid())
}

fn root_ancestors(path: &Path) -> bool {
    path.ancestors().skip(1).all(|ancestor| {
        fs::symlink_metadata(ancestor).is_ok_and(|meta| {
            meta.is_dir() && meta.uid() == 0 && meta.permissions().mode() & 0o022 == 0
        })
    })
}

fn reviewed_root_file(path: &Path, mode: u32) -> Option<(u64, u64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    (root_ancestors(path)
        && meta.is_file()
        && meta.uid() == 0
        && meta.gid() == 0
        && meta.nlink() == 1
        && meta.permissions().mode() & 0o7777 == mode)
        .then_some((meta.dev(), meta.ino()))
}

fn owner_socket_stamp(owner: u32, supervisor_gid: u32) -> Option<(u64, u64)> {
    let path = Path::new(OWNER_SOCKET_PATH);
    let owner_dir = path.parent()?;
    let root_dir = owner_dir.parent()?;
    let outer = fs::symlink_metadata(root_dir).ok()?;
    let inner = fs::symlink_metadata(owner_dir).ok()?;
    let socket = fs::symlink_metadata(path).ok()?;
    (root_ancestors(root_dir)
        && outer.is_dir()
        && outer.uid() == 0
        && outer.gid() == 0
        && outer.permissions().mode() & 0o7777 == 0o755
        && inner.is_dir()
        && inner.uid() == owner
        && inner.gid() == supervisor_gid
        && inner.permissions().mode() & 0o7777 == 0o2710
        && socket.file_type().is_socket()
        && socket.uid() == owner
        && socket.gid() == supervisor_gid
        && socket.permissions().mode() & 0o7777 == 0o660)
        .then_some((socket.dev(), socket.ino()))
}

fn read_proc_metadata(path: &Path) -> Option<String> {
    const MAX: usize = 32768;
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take((MAX + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn kernel_ids_match(status: &str, uid: u32, gid: u32) -> bool {
    let check = |prefix: &str, expected: u32| {
        let mut fields = status.lines().filter_map(|line| line.strip_prefix(prefix));
        let Some(ids) = fields.next() else {
            return false;
        };
        let ids = ids
            .split_ascii_whitespace()
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>();
        ids.is_ok_and(|ids| ids == [expected; 4]) && fields.next().is_none()
    };
    check("Uid:", uid) && check("Gid:", gid)
}

fn kernel_cgroup_matches(cgroups: &str, expected: &str) -> bool {
    let mut unified = cgroups.lines().filter_map(|line| line.strip_prefix("0::"));
    unified.next() == Some(expected) && unified.next().is_none()
}

fn verify_secure_pid(process: &SecureProcessReceipt, uid: u32, gid: u32) -> bool {
    let pid = process.daemon.pid;
    if proc_owner(pid) != Some(uid) {
        return false;
    }
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    read_proc_metadata(&proc_dir.join("status"))
        .is_some_and(|status| kernel_ids_match(&status, uid, gid))
        && read_proc_metadata(&proc_dir.join("cgroup"))
            .is_some_and(|cgroups| kernel_cgroup_matches(&cgroups, &process.cgroup))
}

fn verify_owner_worker_image(pid: u32) -> bool {
    let expected = Path::new("/usr/local/libexec/yesko-secure-tunnel/Yesko");
    let proc_exe = PathBuf::from(format!("/proc/{pid}/exe"));
    reviewed_root_file(expected, 0o755).is_some_and(|stamp| {
        fs::read_link(&proc_exe).is_ok_and(|image| image == expected)
            && fs::metadata(proc_exe).is_ok_and(|meta| (meta.dev(), meta.ino()) == stamp)
    })
}

fn absent_path(path: &str) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

fn show_scoped_units(
    runtime: Option<&Path>,
    units: &[&str],
    deadline: Instant,
) -> io::Result<String> {
    let mut args = SHOW_ISOLATED_SECURE_FIELDS.to_vec();
    args.extend_from_slice(units);
    systemctl_call(runtime, &args, deadline)
}

fn no_loaded_system_units(units: &[&str], deadline: Instant) -> bool {
    let mut args = vec!["list-units", "--all", "--plain", "--no-legend", "--full"];
    args.extend_from_slice(units);
    systemctl_call(None, &args, deadline).is_ok_and(|out| out.trim().is_empty())
}

fn supervisor_timeout_command(invocation_id: &str) -> Command {
    let mut command = Command::new(JOURNALCTL);
    command
        .args([
            "--system",
            "-q",
            "-b",
            "--no-pager",
            "--since=-5min",
            "--grep=poll timed out",
            "-n",
            "1",
            "--output=json",
            "--output-fields=__REALTIME_TIMESTAMP,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID",
        ])
        .arg(format!("_SYSTEMD_UNIT={SECURE_TUNNEL_UNIT}"))
        .arg(format!("_SYSTEMD_INVOCATION_ID={invocation_id}"))
        .env_clear()
        .env("LC_ALL", "C");
    command
}

fn single_json_object_field_count(line: &str) -> usize {
    let mut quoted = false;
    let mut escaped = false;
    let mut fields = 0;
    for byte in line.bytes() {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else if byte == b'"' {
            quoted = true;
        } else if byte == b':' {
            fields += 1;
        }
    }
    fields
}

fn timeout_journal_timestamp(output: &str, invocation_id: &str) -> Option<u64> {
    if output.len() > MAX_STDOUT {
        return None;
    }
    let line = output.strip_suffix('\n').unwrap_or(output);
    if line.contains('\n') {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let fields = value.as_object()?;
    // JSON mode adds the cursor, monotonic time and boot ID, plus optional
    // sequence metadata on newer systemd versions. No text fields (including
    // MESSAGE) are allowed through the observation. All permitted fields are
    // scalar strings, so the structural colon count detects duplicate keys that
    // serde_json would otherwise overwrite.
    if !fields.iter().all(|(key, value)| {
        let Some(value) = value.as_str() else {
            return false;
        };
        match key.as_str() {
            "__SEQNUM" => {
                !value.is_empty()
                    && value.bytes().all(|byte| byte.is_ascii_digit())
                    && value.parse::<u64>().is_ok()
            }
            "__SEQNUM_ID" => {
                value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
            }
            "__REALTIME_TIMESTAMP"
            | "_SYSTEMD_UNIT"
            | "_SYSTEMD_INVOCATION_ID"
            | "__CURSOR"
            | "__MONOTONIC_TIMESTAMP"
            | "_BOOT_ID" => true,
            _ => false,
        }
    }) || single_json_object_field_count(line) != fields.len()
        || fields.get("_SYSTEMD_UNIT")?.as_str()? != SECURE_TUNNEL_UNIT
        || fields.get("_SYSTEMD_INVOCATION_ID")?.as_str()? != invocation_id
    {
        return None;
    }
    let timestamp = fields.get("__REALTIME_TIMESTAMP")?.as_str()?;
    if timestamp.is_empty() || !timestamp.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    timestamp.parse().ok()
}

fn secure_timeout_evidence(
    invocation_id: &str,
    deadline: Instant,
    read: impl FnOnce(Instant) -> io::Result<String>,
    still_current: impl FnOnce(Instant) -> bool,
    now_micros: impl FnOnce() -> Option<u64>,
) -> Option<u64> {
    if invocation_id.len() != 32
        || !invocation_id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        || invocation_id.bytes().all(|byte| byte == b'0')
        || Instant::now() >= deadline
    {
        return None;
    }
    let output = read(deadline).ok()?;
    let timestamp = timeout_journal_timestamp(&output, invocation_id)?;
    if Instant::now() >= deadline || !still_current(deadline) || Instant::now() >= deadline {
        return None;
    }
    let age = now_micros()?.checked_sub(timestamp)?;
    (age <= SECURE_TIMEOUT_WINDOW_MICROS).then_some(age / 1_000_000)
}

fn same_supervisor_generation(
    expected: &SecureProcessReceipt,
    uid: u32,
    gid: u32,
    deadline: Instant,
) -> bool {
    let Ok(output) = show_scoped_units(None, &[SECURE_TUNNEL_UNIT], deadline) else {
        return false;
    };
    let Some(units) = parse_secure_units(&output, 1) else {
        return false;
    };
    let fields = &units[0];
    if !verified_unit(fields, SECURE_TUNNEL_UNIT, SYSTEM_SUPERVISOR_FRAGMENT)
        || fields.get("User") != Some(&SECURE_SUPERVISOR_USER)
        || fields.get("Group") != Some(&SECURE_SUPERVISOR_USER)
    {
        return false;
    }
    running_secure_process(fields)
        .is_some_and(|current| &current == expected && verify_secure_pid(&current, uid, gid))
}

fn recent_supervisor_timeout(
    receipt: &SecureProcessReceipt,
    supervisor_uid: u32,
    supervisor_gid: u32,
) -> Option<u64> {
    let invocation = &receipt.daemon.invocation_id;
    secure_timeout_evidence(
        invocation,
        Instant::now() + SECURE_TIMEOUT_PROBE_BUDGET,
        |deadline| {
            bounded_probe_output(
                &mut supervisor_timeout_command(invocation),
                deadline,
                "journalctl",
            )
        },
        |deadline| same_supervisor_generation(receipt, supervisor_uid, supervisor_gid, deadline),
        || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()?
                .as_micros()
                .try_into()
                .ok()
        },
    )
}

fn isolated_secure_services(
    owner: u32,
    owner_gid: u32,
    supervisor_uid: u32,
    supervisor_gid: u32,
) -> Option<(SecureServices, Option<u64>)> {
    let runtime = private_runtime(owner).ok()?;
    if runtime != Path::new(&format!("/run/user/{owner}")) {
        return None;
    }
    for fragment in [
        SYSTEM_SUPERVISOR_FRAGMENT,
        USER_SOCKET_FRAGMENT,
        USER_WORKER_FRAGMENT,
    ] {
        reviewed_root_file(Path::new(fragment), 0o644)?;
    }
    let retired = || {
        absent_path("/etc/systemd/system/yesko-secure-tunnel.socket")
            && absent_path("/etc/systemd/system/yesko-secure-worker.service")
            && absent_path("/run/yesko-secure-tunnel/mcp.sock")
    };
    if !retired() {
        return None;
    }
    let deadline = Instant::now() + SECURE_TUNNEL_PROBE_BUDGET;
    let inspect = || {
        // A system unit and a user unit with the same name are not equivalent;
        // the desktop worker must be observed from the real owner manager.
        if !no_loaded_system_units(&[SECURE_SOCKET_UNIT, SECURE_WORKER_UNIT], deadline) {
            return None;
        }
        let system = show_scoped_units(None, &[SECURE_TUNNEL_UNIT], deadline).ok()?;
        let user = show_scoped_units(
            Some(&runtime),
            &[SECURE_SOCKET_UNIT, SECURE_WORKER_UNIT],
            deadline,
        )
        .ok()?;
        parse_isolated_secure_receipt(&system, &user, owner)
    };
    let verify = |receipt: &IsolatedSecureReceipt| {
        verify_secure_pid(&receipt.supervisor, supervisor_uid, supervisor_gid)
            && receipt.worker.as_ref().is_none_or(|worker| {
                verify_secure_pid(worker, owner, owner_gid)
                    && verify_owner_worker_image(worker.daemon.pid)
            })
    };
    let socket = owner_socket_stamp(owner, supervisor_gid)?;
    let before = inspect()?;
    if !verify(&before)
        || !inspect().is_some_and(|after| after == before && verify(&after))
        || owner_socket_stamp(owner, supervisor_gid) != Some(socket)
        || !retired()
        || !yesko_daemon::secure_tunnel_socket::load_transport_identity().is_ok_and(|identity| {
            identity.owner_uid() == owner
                && identity.owner_gid() == owner_gid
                && identity.supervisor_uid() == supervisor_uid
                && identity.supervisor_gid() == supervisor_gid
        })
    {
        return None;
    }
    let timeout = recent_supervisor_timeout(&before.supervisor, supervisor_uid, supervisor_gid);
    Some((
        SecureServices::Isolated {
            worker_pid: before.worker.map(|worker| worker.daemon.pid),
        },
        timeout,
    ))
}

/// Local observation only: never infer a live ChatGPT connection or an OS
/// authorization decision. A malformed full-route pin is not a canary.
pub(super) fn observe_secure_diagnostic() -> (SecureServices, Option<u64>) {
    // SAFETY: reading effective process identities has no memory effects.
    let owner = unsafe { libc::geteuid() };
    if owner == 0 {
        return (SecureServices::Unverified, None);
    }
    match yesko_daemon::secure_tunnel_socket::load_transport_identity() {
        Ok(identity) => isolated_secure_services(
            identity.owner_uid(),
            identity.owner_gid(),
            identity.supervisor_uid(),
            identity.supervisor_gid(),
        )
        .unwrap_or_default(),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && no_loaded_system_units(
                    &[SECURE_TUNNEL_UNIT, SECURE_SOCKET_UNIT, SECURE_WORKER_UNIT],
                    Instant::now() + SECURE_TUNNEL_PROBE_BUDGET,
                )
                && secure_canary_running(owner) =>
        {
            (SecureServices::Canary, None)
        }
        _ => (SecureServices::Unverified, None),
    }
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Part {
    #[default]
    Skipped,
    Restarted,
    Failed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Companions {
    pub(super) worker: Part,
    pub(super) tunnel: Part,
}

fn run_ok(program: &str, args: &[&str], budget: Duration) -> bool {
    use std::process::{Command, Stdio};
    let Ok(mut child) = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + budget;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL_INTERVAL),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// Restart the secure worker and tunnel, only where already active.
/// The tunnel is a system unit, so pkexec asks the owner on screen.
fn companions_with(run: &mut impl FnMut(&str, &[&str], Duration) -> bool) -> Companions {
    let quick = RESTART_BUDGET;
    let mut out = Companions::default();
    let worker = SECURE_WORKER_UNIT;
    if run(
        SYSTEMCTL,
        &["--user", "is-active", "--quiet", worker],
        quick,
    ) {
        let ok = run(SYSTEMCTL, &["--user", "try-restart", worker], quick)
            && run(
                SYSTEMCTL,
                &["--user", "is-active", "--quiet", worker],
                quick,
            );
        out.worker = if ok { Part::Restarted } else { Part::Failed };
    }
    let tunnel = SECURE_TUNNEL_UNIT;
    if run(SYSTEMCTL, &["is-active", "--quiet", tunnel], quick) {
        // No terminal password fallback: it would draw over the TUI.
        let args = ["--disable-internal-agent", SYSTEMCTL, "try-restart", tunnel];
        let ok = run("/usr/bin/pkexec", &args, Duration::from_secs(120))
            && run(SYSTEMCTL, &["is-active", "--quiet", tunnel], quick);
        out.tunnel = if ok { Part::Restarted } else { Part::Failed };
    }
    out
}

pub(super) fn restart_companions() -> Companions {
    companions_with(&mut run_ok)
}

#[cfg(test)]
mod companion_tests {
    use super::*;

    #[test]
    fn inactive_units_are_left_alone() {
        let mut calls = 0;
        let got = companions_with(&mut |_, args, _| {
            calls += 1;
            assert!(args.contains(&"is-active"));
            false
        });
        assert_eq!((got, calls), (Companions::default(), 2));
    }

    #[test]
    fn refused_password_reports_tunnel_failure() {
        let got = companions_with(&mut |program, _, _| !program.ends_with("pkexec"));
        assert_eq!((got.worker, got.tunnel), (Part::Restarted, Part::Failed));
    }
}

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

        // Yesko daemon and the yeskod symlink both execute this exact image.
        let expected_binary = std::env::current_exe()
            .and_then(|p| p.canonicalize())
            .map_err(|_| RestartError::Unavailable)?;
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
                    .name("yesko-local-probe-reap".into())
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
        .env("LC_ALL", "C");
    if let Some(runtime) = runtime {
        command.env("XDG_RUNTIME_DIR", runtime);
    }
    bounded_probe_output(&mut command, deadline, "systemctl")
}

fn bounded_probe_output(
    command: &mut Command,
    deadline: Instant,
    label: &'static str,
) -> io::Result<String> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped());
    let mut guard = ChildGuard(Some(command.spawn()?));
    let child = guard.0.as_mut().expect("newly spawned child");
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other(format!("No {label} output pipe")))?;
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
                        return Err(io::Error::other(format!("Too much {label} output")));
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
                return Err(io::Error::other(format!(
                    "{label} did not confirm the request"
                )));
            }
            return String::from_utf8(output)
                .map_err(|_| io::Error::other(format!("Invalid {label} output")));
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

    const JOURNAL_NOW: u64 = 1_800_000_000_123_456;

    fn timeout_journal_entry(stamp: u64, unit: &str, invocation: &str) -> String {
        format!(
            r#"{{"__CURSOR":"fixture","__MONOTONIC_TIMESTAMP":"42","_BOOT_ID":"fixture","__REALTIME_TIMESTAMP":"{stamp}","_SYSTEMD_UNIT":"{unit}","_SYSTEMD_INVOCATION_ID":"{invocation}"}}"#
        )
    }

    fn timeout_from_fixture(journal: &str, same_supervisor: bool) -> Option<u64> {
        secure_timeout_evidence(
            OLD,
            Instant::now() + Duration::from_secs(2),
            |_| Ok(journal.to_owned()),
            |_| same_supervisor,
            || Some(JOURNAL_NOW),
        )
    }

    #[test]
    fn timed_out_notice_requires_a_recent_event_for_the_current_supervisor() {
        let current =
            timeout_journal_entry(JOURNAL_NOW - 12_800_000, "yesko-secure-tunnel.service", OLD);
        assert_eq!(
            timeout_from_fixture(&format!("{current}\n"), true),
            Some(12)
        );
        assert_eq!(timeout_from_fixture(&current, false), None);

        for (timestamp, unit, invocation) in [
            (
                JOURNAL_NOW - 300_000_001,
                "yesko-secure-tunnel.service",
                OLD,
            ),
            (JOURNAL_NOW + 1, "yesko-secure-tunnel.service", OLD),
            (JOURNAL_NOW - 1, "yesko-secure-tunnel.service", NEW),
            (JOURNAL_NOW - 1, "yesko-secure-worker.service", OLD),
        ] {
            let unrelated = timeout_journal_entry(timestamp, unit, invocation);
            assert_eq!(timeout_from_fixture(&unrelated, true), None);
        }
    }

    #[test]
    fn systemd_auto_sequence_fields_preserve_timeout_evidence() {
        let old_shape =
            timeout_journal_entry(JOURNAL_NOW - 7_000_000, "yesko-secure-tunnel.service", OLD);
        let actual_shape = old_shape.replacen(
            '{',
            r#"{"__SEQNUM":"18446744073709551615","__SEQNUM_ID":"0123456789abcdef0123456789abcdef","#,
            1,
        );
        assert_eq!(timeout_from_fixture(&actual_shape, true), Some(7));
        assert_eq!(timeout_from_fixture(&old_shape, true), Some(7));
    }

    #[test]
    fn invalid_or_duplicate_systemd_sequence_metadata_is_unknown() {
        let current = timeout_journal_entry(JOURNAL_NOW - 1, "yesko-secure-tunnel.service", OLD);
        for invalid in [
            r#"{"__SEQNUM":"18446744073709551616","#,
            r#"{"__SEQNUM":"-1","#,
            r#"{"__SEQNUM":"","#,
            r#"{"__SEQNUM":17,"#,
            r#"{"__SEQNUM_ID":"0123456789abcdef0123456789abcdeg","#,
            r#"{"__SEQNUM_ID":"0123456789abcdef","#,
            r#"{"__SEQNUM":"1","__SEQNUM":"2","#,
            r#"{"__SEQNUM_ID":"0123456789abcdef0123456789abcdef","__SEQNUM_ID":"0123456789abcdef0123456789abcdef","#,
        ] {
            assert_eq!(
                timeout_from_fixture(&current.replacen('{', invalid, 1), true),
                None
            );
        }
    }

    #[test]
    fn empty_malformed_and_unrequested_journal_fields_are_unknown() {
        let current = timeout_journal_entry(JOURNAL_NOW - 1, "yesko-secure-tunnel.service", OLD);
        let unrequested_field = current.replacen('{', r#"{"MESSAGE":"fixture excluded","#, 1);
        let duplicated_stamp = current.replacen('{', r#"{"__REALTIME_TIMESTAMP":"0","#, 1);
        for bad in [
            String::new(),
            "{}".to_owned(),
            "not-json".to_owned(),
            "x".repeat(8 * 1024 + 1),
            format!("{current}\n{current}"),
            unrequested_field,
            duplicated_stamp,
        ] {
            assert_eq!(timeout_from_fixture(&bad, true), None);
        }
    }

    #[test]
    fn unavailable_journal_or_exhausted_budget_cannot_set_a_notice() {
        for error in [io::ErrorKind::PermissionDenied, io::ErrorKind::TimedOut] {
            assert_eq!(
                secure_timeout_evidence(
                    OLD,
                    Instant::now() + Duration::from_secs(2),
                    |_| Err(error.into()),
                    |_| panic!("no generation check after a failed read"),
                    || Some(JOURNAL_NOW),
                ),
                None,
            );
        }
        assert_eq!(
            secure_timeout_evidence(
                OLD,
                Instant::now(),
                |_| panic!("an overdue request must not start a child"),
                |_| panic!("an overdue request must not check the generation"),
                || Some(JOURNAL_NOW),
            ),
            None,
        );
    }

    #[test]
    fn timeout_query_requests_only_bounded_current_system_unit_metadata() {
        let command = supervisor_timeout_command(OLD);
        assert_eq!(command.get_program(), "/usr/bin/journalctl");
        let args: Vec<_> = command
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect();
        for expected in [
            "--system",
            "-q",
            "-b",
            "--no-pager",
            "--since=-5min",
            "--grep=poll timed out",
            "-n",
            "1",
            "--output=json",
            "--output-fields=__REALTIME_TIMESTAMP,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID",
            "_SYSTEMD_UNIT=yesko-secure-tunnel.service",
            "_SYSTEMD_INVOCATION_ID=01010101010101010101010101010101",
        ] {
            assert!(
                args.contains(&expected),
                "missing fixed query filter: {expected}"
            );
        }
        assert!(!args.iter().any(|arg| arg.contains("MESSAGE")));
    }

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

    fn mixed_owner_receipt_fixture() -> (String, String) {
        let supervisor = format!(
            "Id={SECURE_TUNNEL_UNIT}\nLoadState=loaded\nActiveState=active\nSubState=running\nMainPID=101\nInvocationID={OLD}\nUser=yesko-tunnel\nGroup=yesko-tunnel\nFragmentPath=/etc/systemd/system/{SECURE_TUNNEL_UNIT}\nDropInPaths=\nNeedDaemonReload=no\nControlGroup=/system.slice/{SECURE_TUNNEL_UNIT}\n"
        );
        let socket = format!(
            "Id={SECURE_SOCKET_UNIT}\nLoadState=loaded\nActiveState=active\nSubState=listening\nInvocationID={NEW}\nFragmentPath=/etc/systemd/user/{SECURE_SOCKET_UNIT}\nDropInPaths=\nNeedDaemonReload=no\n",
        );
        let worker = format!(
            "Id={SECURE_WORKER_UNIT}\nLoadState=loaded\nActiveState=active\nSubState=running\nMainPID=102\nInvocationID={NEW}\nUser=\nGroup=\nFragmentPath=/etc/systemd/user/{SECURE_WORKER_UNIT}\nDropInPaths=\nNeedDaemonReload=no\nControlGroup=/user.slice/user-1000.slice/user@1000.service/app.slice/{SECURE_WORKER_UNIT}\n"
        );
        (supervisor, format!("{socket}\n{worker}"))
    }

    #[test]
    fn owner_manager_receipts_must_be_accepted() {
        let (system, user) = mixed_owner_receipt_fixture();
        let parsed = parse_isolated_secure_receipt(&system, &user, 1000).unwrap();
        assert_eq!(parsed.supervisor.daemon, receipt(101, OLD));
        assert_eq!(parsed.worker.unwrap().daemon, receipt(102, NEW));
        let idle = user.replace(
            "ActiveState=active\nSubState=running\nMainPID=102",
            "ActiveState=inactive\nSubState=dead\nMainPID=0",
        );
        assert!(parse_isolated_secure_receipt(&system, &idle, 1000)
            .unwrap()
            .worker
            .is_none());

        // A mixed topology uses one system unit and exactly the two user units;
        // old system units or unexpected user units do not count as this route.
        for invalid in [
            system.replace("User=yesko-tunnel", "User="),
            system.replace("Group=yesko-tunnel", "Group=1000"),
            system.replace("/etc/systemd/system/", "/etc/systemd/user/"),
            system.replace(
                "DropInPaths=",
                "DropInPaths=/etc/systemd/system/override.conf",
            ),
            system.replace("ControlGroup=/system.slice/", "ControlGroup=/user.slice/"),
            format!("{system}\n{user}"),
        ] {
            assert!(parse_isolated_secure_receipt(&invalid, &user, 1000).is_none());
        }
        for invalid in [
            user.replace("User=\n", "User=1000\n"),
            user.replace("Group=\n", "Group=1000\n"),
            user.replace("/etc/systemd/user/", "/etc/systemd/system/"),
            user.replace("NeedDaemonReload=no", "NeedDaemonReload=yes"),
            user.replace("DropInPaths=", "DropInPaths=/tmp/override.conf"),
            user.replace("user@1000.service", "user@1001.service"),
            user.replace(
                "ControlGroup=/user.slice/user-1000.slice/user@1000.service/app.slice/",
                "ControlGroup=/system.slice/",
            ),
            user.replace("SubState=listening", "SubState=dead"),
            user.replace("MainPID=102", "MainPID=0"),
            format!("{user}\nId=unrelated.service\n"),
        ] {
            assert!(parse_isolated_secure_receipt(&system, &invalid, 1000).is_none());
        }
        assert!(parse_isolated_secure_receipt(&system, &user, 0).is_none());
        assert!(parse_isolated_secure_receipt(&system, &user, 1001).is_none());
    }

    #[test]
    fn actual_uid_gid_and_manager_cgroup_are_required() {
        let status = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        assert!(kernel_ids_match(status, 1000, 1000));
        assert!(!kernel_ids_match(status, 1001, 1000));
        assert!(!kernel_ids_match(status, 1000, 1001));
        assert!(!kernel_ids_match(
            &format!("{status}Uid:\t1000\n"),
            1000,
            1000
        ));
        assert!(!kernel_ids_match(
            "Uid:\t1000\t0\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
            1000,
            1000
        ));

        let actual =
            format!("/user.slice/user-1000.slice/user@1000.service/app.slice/{SECURE_WORKER_UNIT}");
        assert!(owner_worker_cgroup(&actual, 1000));
        assert!(!owner_worker_cgroup(&actual, 1001));
        assert!(!owner_worker_cgroup(
            &format!("/system.slice/{SECURE_WORKER_UNIT}"),
            1000
        ));
        assert!(kernel_cgroup_matches(&format!("0::{actual}\n"), &actual));
        assert!(!kernel_cgroup_matches(
            &format!("0::/system.slice/{SECURE_WORKER_UNIT}\n"),
            &actual
        ));
        assert!(!kernel_cgroup_matches(
            &format!("0::{actual}\n0::{actual}\n"),
            &actual
        ));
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
