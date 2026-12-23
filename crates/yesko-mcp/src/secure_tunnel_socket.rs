//! A root-provisioned Unix socket splits the credential-holding tunnel
//! supervisor from the desktop owner's Web tools. The supervisor shim relays
//! bytes only. The owner worker accepts only the dedicated supervisor UID/GID
//! and never opens a TCP listener or consumes tunnel credentials.
use crate::compact::connect;
use std::{
    env,
    fs::{self, Metadata},
    io::{self, Read, Write},
    mem::size_of,
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Component, Path},
    sync::{mpsc, Arc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub const SOCKET_PATH: &str = "/run/yesko-secure-tunnel/mcp.sock";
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

fn uid() -> u32 {
    // SAFETY: no pointers or side effects.
    unsafe { libc::geteuid() }
}

fn gid() -> u32 {
    // SAFETY: no pointers or side effects.
    unsafe { libc::getegid() }
}

fn valid_service_id(id: u32) -> bool {
    id != 0 && id != u32::MAX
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
enum EndpointIdentity {
    OwnerWorker { supervisor_uid: u32 },
    SupervisorShim { supervisor_gid: u32 },
}

fn admit_identity(
    role: EndpointIdentity,
    owner_uid: u32,
    owner_gid: u32,
    probe: impl FnOnce() -> libc::c_int,
) -> io::Result<()> {
    let valid = match role {
        EndpointIdentity::OwnerWorker { supervisor_uid } => {
            // The verified desktop-account worker inherits ordinary OS
            // command authority. Never inspect, set or clear its NNP bit.
            // Privilege transitions remain governed by the OS; this
            // worker neither authorizes them nor guarantees a prompt.
            valid_service_id(owner_uid)
                && valid_service_id(supervisor_uid)
                && owner_uid != supervisor_uid
        }
        EndpointIdentity::SupervisorShim { supervisor_gid } => {
            require_no_new_privileges(probe())?;
            valid_service_id(owner_uid)
                && valid_service_id(supervisor_gid)
                && owner_gid == supervisor_gid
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

fn socket_metadata(path: &Path) -> io::Result<Metadata> {
    if !path.is_absolute()
        || path.file_name().is_none()
        || path.components().any(|c| c == Component::ParentDir)
        || path
            .components()
            .collect::<std::path::PathBuf>()
            .as_os_str()
            != path.as_os_str()
    {
        return Err(denied());
    }
    // Walk top-down; the only entity able to replace a checked component is
    // root, which provisions and owns this trust boundary. Never follow
    // symbolic links, even if they are themselves root-owned.
    let parents: Vec<_> = path.ancestors().skip(1).collect();
    for parent in parents.into_iter().rev() {
        let info = fs::symlink_metadata(parent)?;
        if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
            return Err(denied());
        }
    }
    let info = fs::symlink_metadata(path)?;
    if !info.file_type().is_socket()
        || info.uid() != 0
        || info.mode() & 0o7777 != 0o660
        || !valid_service_id(info.gid())
    {
        return Err(denied());
    }
    Ok(info)
}

fn same_socket(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev() && before.ino() == after.ino() && before.gid() == after.gid()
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

fn activation_listener(path: &Path) -> io::Result<UnixListener> {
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
    // SAFETY: fstat initializes info on success. The systemd manager, not the
    // owner worker, must have created this listening socket descriptor.
    if unsafe { libc::fstat(ACTIVATION_FD, info.as_mut_ptr()) } != 0
        || unsafe { info.assume_init() }.st_uid != 0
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
pub fn serve_owner_socket(
    expected_supervisor_uid: u32,
    dispatch: impl Fn(UnixStream) -> io::Result<()> + Send + Sync + 'static,
) -> io::Result<()> {
    check_scrubbed_environment()?;
    admit_identity(
        EndpointIdentity::OwnerWorker {
            supervisor_uid: expected_supervisor_uid,
        },
        uid(),
        gid(),
        inherited_no_new_privileges,
    )?;
    let path = Path::new(SOCKET_PATH);
    let metadata = socket_metadata(path)?;
    let listener = activation_listener(path)?;
    if !same_socket(&metadata, &socket_metadata(path)?) {
        return Err(denied());
    }

    let supervisor_gid = metadata.gid();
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
            || supervisor_peer(&stream, expected_supervisor_uid, supervisor_gid).is_err()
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

/// Supervisor-side stdio relay only. No config, workspace, registry or
/// caller-selectable peer. Verify the root creator of the socket via the
/// kernel before processing stdin or writing anything to stdout.
pub fn shim_stdio(expected_supervisor_gid: u32) -> io::Result<()> {
    check_scrubbed_environment()?;
    admit_identity(
        EndpointIdentity::SupervisorShim {
            supervisor_gid: expected_supervisor_gid,
        },
        uid(),
        gid(),
        inherited_no_new_privileges,
    )?;
    let path = Path::new(SOCKET_PATH);
    let metadata = socket_metadata(path)?;
    if metadata.gid() != expected_supervisor_gid {
        return Err(denied());
    }
    let stream = connect(path, Instant::now() + CONNECT_TIMEOUT)?;
    if peer_credentials(&stream)?.uid != 0 || !same_socket(&metadata, &socket_metadata(path)?) {
        return Err(denied());
    }
    relay_stdio(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_supervisor_shim_depends_on_inherited_no_new_privileges() {
        let worker = EndpointIdentity::OwnerWorker {
            supervisor_uid: 623,
        };
        let shim = EndpointIdentity::SupervisorShim {
            supervisor_gid: 623,
        };
        // Pure synthetic identities: no privilege bit, process, or service
        // is changed. Normal owner execution must not depend on this bit.
        assert!(admit_identity(worker, 1000, 1000, || 0).is_ok());
        assert!(admit_identity(worker, 1000, 1000, || 1).is_ok());
        assert!(admit_identity(worker, 1000, 1000, || panic!(
            "owner admission does not inspect this bit"
        ))
        .is_ok());
        assert!(admit_identity(shim, 623, 623, || 1).is_ok());
        assert!(admit_identity(shim, 623, 623, || 0).is_err());
        assert!(admit_identity(shim, 623, 623, || -1).is_err());
    }

    #[test]
    fn endpoint_roles_reject_invalid_or_conflicting_os_identities() {
        let worker = EndpointIdentity::OwnerWorker {
            supervisor_uid: 623,
        };
        for (user, group) in [(0, 1000), (u32::MAX, 1000), (623, 623)] {
            assert!(
                admit_identity(worker, user, group, || panic!("owner must not inspect NNP"))
                    .is_err()
            );
        }
        for supervisor in [0, u32::MAX, 1000] {
            assert!(admit_identity(
                EndpointIdentity::OwnerWorker {
                    supervisor_uid: supervisor
                },
                1000,
                1000,
                || panic!("owner must not inspect NNP"),
            )
            .is_err());
        }
        let shim = EndpointIdentity::SupervisorShim {
            supervisor_gid: 623,
        };
        assert!(admit_identity(shim, 0, 623, || 1).is_err());
        assert!(admit_identity(shim, 623, 1000, || 1).is_err());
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
        assert_eq!(peer.uid, uid());
        assert_eq!(peer.gid, gid());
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
        assert!(socket_metadata(&leaf).is_err());
        assert!(socket_metadata(&alias).is_err());
        assert!(socket_metadata(&parent.join("../elsewhere")).is_err());
    }
}
