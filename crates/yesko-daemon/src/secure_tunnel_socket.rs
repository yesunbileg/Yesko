//! A root-pinned, owner-managed Unix socket splits the credential-holding tunnel
//! supervisor from the desktop owner's Web tools. The supervisor shim relays
//! bytes only. The owner worker accepts only the dedicated supervisor UID/GID
//! and never opens a TCP listener or consumes tunnel credentials.
use crate::compact::connect;
use serde::Deserialize;
use std::{
    env,
    fs::{self, Metadata, OpenOptions},
    io::{self, Read, Write},
    mem::size_of,
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Component, Path, PathBuf},
    sync::{mpsc, Arc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub const SOCKET_PATH: &str = "/run/yesko-secure-tunnel/owner/mcp.sock";
const TRANSPORT_PATH: &str = "/etc/yesko-secure-worker/transport.json";
const TRANSPORT_MAX_BYTES: u64 = 4096;
const ACTIVATION_FD: RawFd = 3;
const ACTIVATION_NAME: &str = "yesko-secure-mcp";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "untrusted Secure Tunnel socket or peer",
    )
}

fn activation_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Secure Tunnel worker requires one systemd socket activation descriptor",
    )
}

fn valid_service_id(id: u32) -> bool {
    id != 0 && id != u32::MAX
}

fn exact_absolute(path: &Path) -> bool {
    path.is_absolute()
        && !path.components().any(|part| part == Component::ParentDir)
        && path.components().collect::<PathBuf>().as_os_str() == path.as_os_str()
}

fn root_directory(path: &Path) -> io::Result<Metadata> {
    if !exact_absolute(path) {
        return Err(denied());
    }
    let ancestors: Vec<_> = path.ancestors().collect();
    for parent in ancestors.into_iter().rev() {
        let info = fs::symlink_metadata(parent)?;
        if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
            return Err(denied());
        }
    }
    // Only root can replace these verified directory components.
    fs::symlink_metadata(path)
}

fn exact_owner_mode(actual: (u32, u32, u32), expected: (u32, u32, u32)) -> bool {
    (actual.0, actual.1, actual.2 & 0o7777) == expected
}

fn owner_mode(info: &Metadata, expected: (u32, u32, u32)) -> bool {
    exact_owner_mode((info.uid(), info.gid(), info.mode()), expected)
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportIdentity {
    version: u32,
    owner_uid: u32,
    pub(crate) owner_gid: u32,
    supervisor_uid: u32,
    supervisor_gid: u32,
}

impl TransportIdentity {
    pub fn owner_uid(&self) -> u32 {
        self.owner_uid
    }
    pub fn owner_gid(&self) -> u32 {
        self.owner_gid
    }
    pub fn supervisor_uid(&self) -> u32 {
        self.supervisor_uid
    }
    pub fn supervisor_gid(&self) -> u32 {
        self.supervisor_gid
    }

    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Secure Tunnel transport identity",
            )
        };
        if bytes.len() as u64 > TRANSPORT_MAX_BYTES {
            return Err(invalid());
        }
        let identity: Self = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        if identity.version != 1
            || ![
                identity.owner_uid,
                identity.owner_gid,
                identity.supervisor_uid,
                identity.supervisor_gid,
            ]
            .into_iter()
            .all(valid_service_id)
            || identity.owner_uid == identity.supervisor_uid
            || identity.owner_gid == identity.supervisor_gid
        {
            return Err(invalid());
        }
        Ok(identity)
    }

    fn read_from(path: &Path) -> io::Result<Self> {
        if !exact_absolute(path) || path.file_name().is_none() {
            return Err(denied());
        }
        root_directory(path.parent().ok_or_else(denied)?)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        let info = file.metadata()?;
        if !info.is_file()
            || !owner_mode(&info, (0, 0, 0o644))
            || info.nlink() != 1
            || info.len() > TRANSPORT_MAX_BYTES
        {
            return Err(denied());
        }
        let mut bytes = Vec::new();
        file.take(TRANSPORT_MAX_BYTES + 1).read_to_end(&mut bytes)?;
        Self::parse(&bytes)
    }

    pub(crate) fn read() -> io::Result<Self> {
        Self::read_from(Path::new(TRANSPORT_PATH))
    }

    pub(crate) fn verify_owner(self) -> io::Result<()> {
        admit_identity(
            EndpointRole::OwnerWorker,
            self,
            ProcessIdentity::current(),
            inherited_no_new_privileges,
        )
    }
}

/// Root-pinned, identity-only configuration for the verified desktop owner.
/// The path is fixed; this never opens a key, profile, or workspace.
pub fn load_transport_identity() -> io::Result<TransportIdentity> {
    let identity = TransportIdentity::read()?;
    identity.verify_owner()?;
    Ok(identity)
}

fn inherited_no_new_privileges() -> libc::c_int {
    // SAFETY: this prctl only queries the calling thread's inherited NNP bit.
    // Pass zero unsigned long values for all unused varargs.
    unsafe {
        libc::prctl(
            libc::PR_GET_NO_NEW_PRIVS,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    }
}

fn require_no_new_privileges(value: libc::c_int) -> io::Result<()> {
    if value != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Secure Tunnel supervisor shim requires NoNewPrivileges=yes",
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum EndpointRole {
    OwnerWorker,
    SupervisorShim,
}

#[derive(Clone, Copy)]
struct ProcessIdentity {
    uid: u32,
    euid: u32,
    gid: u32,
    egid: u32,
}

impl ProcessIdentity {
    fn current() -> Self {
        // SAFETY: these identity queries have no memory effects.
        unsafe {
            Self {
                uid: libc::getuid(),
                euid: libc::geteuid(),
                gid: libc::getgid(),
                egid: libc::getegid(),
            }
        }
    }

    fn matches(self, uid: u32, gid: u32) -> bool {
        self.uid == uid && self.euid == uid && self.gid == gid && self.egid == gid
    }
}

fn admit_identity(
    role: EndpointRole,
    transport: TransportIdentity,
    process: ProcessIdentity,
    probe: impl FnOnce() -> libc::c_int,
) -> io::Result<()> {
    let valid = match role {
        EndpointRole::OwnerWorker => {
            // The verified desktop-account worker inherits ordinary OS
            // command authority. Never inspect, set or clear its NNP bit.
            // Privilege transitions remain governed by the OS; this
            // worker neither authorizes them nor guarantees a prompt.
            process.matches(transport.owner_uid, transport.owner_gid)
        }
        EndpointRole::SupervisorShim => {
            require_no_new_privileges(probe())?;
            process.matches(transport.supervisor_uid, transport.supervisor_gid)
        }
    };
    valid.then_some(()).ok_or_else(denied)
}

/// Neither native endpoint needs the OpenAI control-plane credentials or
/// their file references. Probe presence only; do not copy any secret value.
/// The systemd launchers are responsible for starting both under clean envs.
pub fn check_scrubbed_environment() -> io::Result<()> {
    for key in [
        c"CONTROL_PLANE_API_KEY",
        c"OPENAI_API_KEY",
        c"CONTROL_PLANE_CLIENT_KEY",
        c"CONTROL_PLANE_EXTRA_HEADERS",
        c"CREDENTIALS_DIRECTORY",
        c"TUNNEL_CLIENT_CONFIG",
        c"TUNNEL_CLIENT_PROFILE",
        c"TUNNEL_CLIENT_PROFILE_FILE",
    ] {
        // SAFETY: the C string is static. This never dereferences the returned
        // pointer or modifies the environment.
        if !unsafe { libc::getenv(key.as_ptr()) }.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Secure Tunnel endpoint requires a sanitized environment",
            ));
        }
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
struct SocketIdentity {
    parent: (u64, u64),
    directory: (u64, u64),
    node: (u64, u64),
}

fn inode(info: &Metadata) -> (u64, u64) {
    (info.dev(), info.ino())
}

fn socket_metadata(path: &Path, transport: TransportIdentity) -> io::Result<SocketIdentity> {
    if path != Path::new(SOCKET_PATH) || !exact_absolute(path) {
        return Err(denied());
    }
    let directory = path.parent().ok_or_else(denied)?;
    let parent = root_directory(directory.parent().ok_or_else(denied)?)?;
    let dir = fs::symlink_metadata(directory)?;
    // Only this exact root-provisioned directory is delegated to the owner.
    // The dedicated group can traverse it, but cannot list/replace entries.
    if !owner_mode(&parent, (0, 0, 0o755))
        || !dir.is_dir()
        || !owner_mode(
            &dir,
            (transport.owner_uid, transport.supervisor_gid, 0o2710),
        )
    {
        return Err(denied());
    }
    let info = fs::symlink_metadata(path)?;
    if !info.file_type().is_socket()
        || !owner_mode(
            &info,
            (transport.owner_uid, transport.supervisor_gid, 0o660),
        )
    {
        return Err(denied());
    }
    Ok(SocketIdentity {
        parent: inode(&parent),
        directory: inode(&dir),
        node: inode(&info),
    })
}

fn systemd_activation(pid: u32, listen_pid: &str, fds: &str, name: &str) -> bool {
    listen_pid == pid.to_string() && fds == "1" && name == ACTIVATION_NAME
}

fn listening_stream(fd: RawFd) -> io::Result<bool> {
    fn option(fd: RawFd, name: libc::c_int) -> io::Result<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: getsockopt writes only into the initialized option buffer
        // with a corresponding socklen_t.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                name,
                (&mut value as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if len as usize != size_of::<libc::c_int>() {
            return Err(activation_error());
        }
        Ok(value)
    }

    Ok(option(fd, libc::SO_DOMAIN)? == libc::AF_UNIX
        && option(fd, libc::SO_TYPE)? == libc::SOCK_STREAM
        && option(fd, libc::SO_ACCEPTCONN)? == 1)
}

fn activation_listener(path: &Path, owner_uid: u32) -> io::Result<UnixListener> {
    if !systemd_activation(
        std::process::id(),
        &env::var("LISTEN_PID").unwrap_or_default(),
        &env::var("LISTEN_FDS").unwrap_or_default(),
        &env::var("LISTEN_FDNAMES").unwrap_or_default(),
    ) || !listening_stream(ACTIVATION_FD).map_err(|_| activation_error())?
    {
        return Err(activation_error());
    }

    let mut info = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat initializes info on success. The user manager owns
    // this listening descriptor; its sockfs GID is not the socket node GID.
    if unsafe { libc::fstat(ACTIVATION_FD, info.as_mut_ptr()) } != 0
        || unsafe { info.assume_init() }.st_uid != owner_uid
    {
        return Err(activation_error());
    }
    // Set close-on-exec before any jobs/helpers start. The activation
    // contract transfers sole ownership of this valid descriptor to us.
    // SAFETY: the fd was verified above and fcntl takes integer arguments.
    if unsafe { libc::fcntl(ACTIVATION_FD, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the startup entry point is called once in a fresh process with
    // one systemd-owned activation fd. We own it from this point onward.
    let listener = unsafe { UnixListener::from_raw_fd(ACTIVATION_FD) };
    if listener.local_addr()?.as_pathname() != Some(path) {
        return Err(activation_error());
    }
    listener.set_nonblocking(false)?;
    Ok(listener)
}

struct Peer {
    uid: u32,
    gid: u32,
}

fn peer_credentials(stream: &UnixStream) -> io::Result<Peer> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the verified Unix stream remains open for getsockopt and
    // cred/len point to writable initialized storage.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::ucred>() || cred.pid <= 0 {
        return Err(denied());
    }
    Ok(Peer {
        uid: cred.uid,
        gid: cred.gid,
    })
}

fn supervisor_peer(stream: &UnixStream, expected_uid: u32, expected_gid: u32) -> io::Result<()> {
    let peer = peer_credentials(stream)?;
    if peer.uid != expected_uid || peer.gid != expected_gid {
        return Err(denied());
    }
    Ok(())
}

/// Serve authenticated supervisor connections without binding a new socket.
/// Dispatch receives only admitted streams, so it cannot construct a grant or
/// read a client byte before the kernel peer check. One live session max.
pub(crate) fn serve_owner_socket(
    transport: TransportIdentity,
    dispatch: impl Fn(UnixStream) -> io::Result<()> + Send + Sync + 'static,
) -> io::Result<()> {
    check_scrubbed_environment()?;
    transport.verify_owner()?;
    let path = Path::new(SOCKET_PATH);
    let metadata = socket_metadata(path, transport)?;
    let listener = activation_listener(path, transport.owner_uid)?;
    if metadata != socket_metadata(path, transport)? {
        return Err(denied());
    }

    let dispatch = Arc::new(dispatch);
    let mut active: Option<JoinHandle<()>> = None;
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if active.as_ref().is_some_and(JoinHandle::is_finished) {
            let _ = active.take().expect("finished session").join();
        }
        if active.is_some()
            || supervisor_peer(&stream, transport.supervisor_uid, transport.supervisor_gid).is_err()
        {
            // Drop refused streams without sending a byte or building tools.
            continue;
        }
        let dispatch = Arc::clone(&dispatch);
        active = Some(
            thread::Builder::new()
                .name("yesko-secure-tunnel-session".into())
                .spawn(move || {
                    // Never log tool inputs or untrusted protocol errors.
                    let _ = dispatch(stream);
                })?,
        );
    }
}

fn pump(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut buf = [0; 8192];
    loop {
        match input.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                output.write_all(&buf[..n])?;
                output.flush()?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

fn relay_stdio(socket: UnixStream) -> io::Result<()> {
    let send = socket.try_clone()?;
    let (tx, rx) = mpsc::sync_channel(1);
    // The calling CLI exits once the worker disconnects; do not join a
    // thread indefinitely blocked reading tunnel-client's stdin. A normal
    // EOF only half-closes so final outstanding MCP replies still arrive.
    thread::Builder::new()
        .name("yesko-secure-shim-stdin".into())
        .spawn(move || {
            let sent = pump(io::stdin().lock(), &send);
            let how = if sent.is_ok() {
                Shutdown::Write
            } else {
                Shutdown::Both
            };
            let _ = tx.send(sent);
            let _ = send.shutdown(how);
        })?;
    let received = pump(&socket, io::stdout().lock());
    let _ = socket.shutdown(Shutdown::Both);
    received?;
    rx.try_recv().map_err(|_| {
        io::Error::new(
            io::ErrorKind::BrokenPipe,
            "Secure Tunnel worker disconnected",
        )
    })?
}

/// Supervisor-side stdio relay only. No workspace, registry or
/// caller-selectable peer. Verify the approved owner identity via the
/// kernel before processing stdin or writing anything to stdout.
pub fn shim_stdio() -> io::Result<()> {
    check_scrubbed_environment()?;
    let transport = TransportIdentity::read()?;
    admit_identity(
        EndpointRole::SupervisorShim,
        transport,
        ProcessIdentity::current(),
        inherited_no_new_privileges,
    )?;
    let path = Path::new(SOCKET_PATH);
    let metadata = socket_metadata(path, transport)?;
    let stream = connect(path, Instant::now() + CONNECT_TIMEOUT)?;
    if supervisor_peer(&stream, transport.owner_uid, transport.owner_gid).is_err()
        || metadata != socket_metadata(path, transport)?
    {
        return Err(denied());
    }
    relay_stdio(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REVIEWED: &[u8] = br#"{"version":1,"owner_uid":1000,"owner_gid":1000,"supervisor_uid":623,"supervisor_gid":623}"#;

    fn pin() -> TransportIdentity {
        TransportIdentity::parse(REVIEWED).unwrap()
    }

    fn process(uid: u32, gid: u32) -> ProcessIdentity {
        ProcessIdentity {
            uid,
            euid: uid,
            gid,
            egid: gid,
        }
    }

    #[test]
    fn owner_session_contract_has_only_the_fixed_delegated_socket() {
        assert_eq!(SOCKET_PATH, "/run/yesko-secure-tunnel/owner/mcp.sock");
        assert_eq!(TRANSPORT_PATH, "/etc/yesko-secure-worker/transport.json");
        assert!(socket_metadata(Path::new("/run/yesko-secure-tunnel/mcp.sock"), pin()).is_err());
        assert!(socket_metadata(
            Path::new("/run/yesko-secure-tunnel/owner/./mcp.sock"),
            pin()
        )
        .is_err());
    }

    #[test]
    fn only_supervisor_shim_depends_on_inherited_no_new_privileges() {
        let worker = EndpointRole::OwnerWorker;
        let shim = EndpointRole::SupervisorShim;
        // Pure synthetic identities: no privilege bit, process, or service
        // is changed. Normal owner execution must not depend on this bit.
        assert!(admit_identity(worker, pin(), process(1000, 1000), || 0).is_ok());
        assert!(admit_identity(worker, pin(), process(1000, 1000), || 1).is_ok());
        assert!(
            admit_identity(worker, pin(), process(1000, 1000), || panic!(
                "owner admission does not inspect this bit"
            ))
            .is_ok()
        );
        assert!(admit_identity(shim, pin(), process(623, 623), || 1).is_ok());
        assert!(admit_identity(shim, pin(), process(623, 623), || 0).is_err());
        assert!(admit_identity(shim, pin(), process(623, 623), || -1).is_err());
    }

    #[test]
    fn endpoint_roles_reject_invalid_or_conflicting_os_identities() {
        for (role, uid, gid, opposite) in [
            (EndpointRole::OwnerWorker, 1000, 1000, 623),
            (EndpointRole::SupervisorShim, 623, 623, 1000),
        ] {
            let exact = process(uid, gid);
            assert!(admit_identity(role, pin(), exact, || 1).is_ok());
            for mismatch in [
                process(0, gid),
                process(uid, 0),
                process(u32::MAX, gid),
                process(opposite, opposite),
                ProcessIdentity {
                    euid: opposite,
                    ..exact
                },
                ProcessIdentity {
                    uid: opposite,
                    ..exact
                },
                ProcessIdentity {
                    egid: opposite,
                    ..exact
                },
                ProcessIdentity {
                    gid: opposite,
                    ..exact
                },
            ] {
                assert!(admit_identity(role, pin(), mismatch, || 1).is_err());
            }
        }
    }

    #[test]
    fn root_pin_requires_bounded_exact_distinct_role_identities() {
        use serde_json::{json, Value};
        let good: Value = serde_json::from_slice(REVIEWED).unwrap();
        for (field, value) in [
            ("version", json!(2)),
            ("owner_uid", json!(0)),
            ("owner_gid", json!(u32::MAX)),
            ("supervisor_uid", json!(1000)),
            ("supervisor_gid", json!(1000)),
            ("supervisor_uid", json!(0)),
            ("supervisor_gid", json!(-1)),
            ("owner_uid", json!("1000")),
            ("key", json!("never-authorized")),
            ("socket_path", json!("/tmp/untrusted")),
        ] {
            let mut candidate = good.clone();
            candidate[field] = value;
            assert!(
                TransportIdentity::parse(&serde_json::to_vec(&candidate).unwrap()).is_err(),
                "{field}"
            );
        }
        let mut omitted = good.clone();
        omitted.as_object_mut().unwrap().remove("owner_gid");
        assert!(TransportIdentity::parse(&serde_json::to_vec(&omitted).unwrap()).is_err());
        let mut duplicate = REVIEWED.to_vec();
        duplicate.pop();
        duplicate.extend_from_slice(br#", "owner_uid":1000}"#);
        assert!(TransportIdentity::parse(&duplicate).is_err());
        let mut oversized = REVIEWED.to_vec();
        oversized.resize(TRANSPORT_MAX_BYTES as usize + 1, b' ');
        assert!(TransportIdentity::parse(&oversized).is_err());
    }

    #[test]
    fn transport_metadata_matches_only_the_reviewed_owner_and_modes() {
        for expected in [
            (0, 0, 0o644),
            (0, 0, 0o755),
            (1000, 623, 0o2710),
            (1000, 623, 0o660),
        ] {
            assert!(exact_owner_mode(expected, expected));
            assert!(!exact_owner_mode(
                (expected.0 ^ 1, expected.1, expected.2),
                expected
            ));
            assert!(!exact_owner_mode(
                (expected.0, expected.1 ^ 1, expected.2),
                expected
            ));
            assert!(!exact_owner_mode(
                (expected.0, expected.1, expected.2 ^ 0o010),
                expected
            ));
            assert!(!exact_owner_mode(
                (expected.0, expected.1, expected.2 ^ 0o2000),
                expected
            ));
        }
    }

    #[test]
    fn activation_requires_exact_process_count_and_endpoint_name() {
        assert!(systemd_activation(123, "123", "1", "yesko-secure-mcp"));
        for (pid, count, name) in [
            ("124", "1", "yesko-secure-mcp"),
            ("123", "2", "yesko-secure-mcp"),
            ("123", "1", ""),
            ("123", "1", "other"),
            ("123", "01", "yesko-secure-mcp"),
            ("123", "1", "yesko-secure-mcp:other"),
        ] {
            assert!(!systemd_activation(123, pid, count, name));
        }
        assert!(!valid_service_id(0));
        assert!(!valid_service_id(u32::MAX));
        assert!(valid_service_id(123));
    }

    #[test]
    fn kernel_peer_verifies_uid_and_primary_group_without_reading() {
        let (left, mut right) = UnixStream::pair().unwrap();
        right
            .write_all(b"not consumed by peer verification")
            .unwrap();
        let peer = peer_credentials(&left).unwrap();
        assert_eq!(peer.uid, ProcessIdentity::current().euid);
        assert_eq!(peer.gid, ProcessIdentity::current().egid);
        assert!(supervisor_peer(&left, peer.uid, peer.gid + 1).is_err());
        assert!(supervisor_peer(&left, peer.uid + 1, peer.gid).is_err());
        assert!(supervisor_peer(&left, peer.uid, peer.gid).is_ok());
        let mut bytes = [0u8; b"not consumed by peer verification".len()];
        (&left).read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"not consumed by peer verification");
        assert!(!listening_stream(left.as_raw_fd()).unwrap());
    }

    #[test]
    fn untrusted_nodes_and_aliases_are_never_socket_targets() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().canonicalize().unwrap();
        let leaf = parent.join("regular");
        fs::write(&leaf, b"not a socket").unwrap();
        let alias = parent.join("alias");
        symlink(&leaf, &alias).unwrap();
        assert!(socket_metadata(&leaf, pin()).is_err());
        assert!(socket_metadata(&alias, pin()).is_err());
        assert!(socket_metadata(&parent.join("../elsewhere"), pin()).is_err());
        assert!(TransportIdentity::read_from(&alias).is_err());
        assert!(root_directory(&alias).is_err());
    }
}
