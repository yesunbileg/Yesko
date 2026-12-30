//! The owner-local Unix ingress and optional authenticated Web listener.
//! Both ingress points execute inside one process. The stdio shim does not
//! load a registry, start a backend, or interpret the MCP request stream.
mod local_call;
mod local_context;
pub use crate::private_web_stdio::{
    discover_secure_activity_state, serve_isolated_web_socket, serve_private_web_stdio,
};
pub use crate::secure_activity::secure_activity_snapshot;
pub use local_call::{call_local, probe_local};

use crate::{
    compact::{connect, peer_uid},
    remote_http::{self, Gateway, WebConfig},
    server::{admit_mcp_root, serve_socket, web_capability, ServerConfig},
    session_core::RootIdentity,
};
use serde::Deserialize;
use std::{
    env, fs,
    io::{self, BufReader, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use yesko_core::auth::private_paths::{open_private_file, verify_private_parent};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CLIENTS: usize = 8;
const MAX_WEB_CONFIG: u64 = 64 * 1024;

fn owner() -> libc::uid_t {
    // SAFETY: geteuid has no memory safety requirements.
    unsafe { libc::geteuid() }
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "untrusted Yesko socket")
}

fn invalid(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, detail)
}

pub fn default_socket() -> io::Result<PathBuf> {
    let runtime = env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| invalid("set XDG_RUNTIME_DIR or pass an absolute --socket path"))?;
    Ok(runtime
        .join(yesko_core::exec::workspace_policy::PRIVATE_WEB_STATE)
        .join("yesko.sock"))
}

/// Prepare only the default owner runtime directory; clients use the
/// read-only default_socket() and cannot implicitly create anything.
pub fn prepare_default_socket() -> io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let socket = default_socket()?;
    let parent = socket.parent().ok_or_else(denied)?;
    verify_private_parent(parent)?;
    match fs::DirBuilder::new().mode(0o700).create(parent) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    verify_private_parent(&socket)?;
    Ok(socket)
}

fn socket_file(path: &Path) -> io::Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() || meta.uid() != owner() {
        return Err(denied());
    }
    Ok(meta)
}

fn verify_peer(stream: &UnixStream) -> io::Result<()> {
    if peer_uid(stream)? != owner() {
        return Err(denied());
    }
    Ok(())
}

fn connect_local(path: &Path) -> io::Result<UnixStream> {
    connect_local_before(path, Instant::now() + CONNECT_TIMEOUT)
}

fn connect_local_before(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
    verify_private_parent(path)?;
    if socket_file(path)?.mode() & 0o777 != 0o600 {
        return Err(denied());
    }
    let stream = connect(path, deadline)?;
    verify_peer(&stream)?;
    Ok(stream)
}

/// Verify this exact owner socket connection belongs to the managed daemon's
/// OS process. Do not trust a PID claimed in a request or protocol response.
pub(super) fn connect_local_peer(
    path: &Path,
    expected_pid: u32,
    deadline: Instant,
) -> io::Result<UnixStream> {
    use std::{mem::size_of, os::fd::AsRawFd};
    let stream = connect_local_before(path, deadline)?;
    let mut peer = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let expected_size = size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = expected_size;
    // SAFETY: peer and len are writable initialized storage for SO_PEERCRED,
    // and the stream owns an already connected Unix socket.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut peer as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if result != 0
        || len != expected_size
        || peer.uid != owner()
        || peer.pid <= 0
        || u32::try_from(peer.pid).ok() != Some(expected_pid)
    {
        return Err(denied());
    }
    Ok(stream)
}

fn pump(mut reader: impl Read, mut writer: impl Write) -> io::Result<()> {
    let mut buf = [0; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                writer.write_all(&buf[..n])?;
                writer.flush()?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Owner-dashboard metadata only. This preface never enters MCP dispatch
/// and cannot be called through Web. Verify the PID on this exact stream.
pub fn activity_snapshot(path: &Path, expected_pid: u32) -> io::Result<serde_json::Value> {
    let stream = connect_local_peer(path, expected_pid, Instant::now() + CONNECT_TIMEOUT)?;
    local_context::read_activity(stream)
}

/// Relay a whole independent MCP session. EOF from the calling client's
/// stdin half-closes the connection, preserving outstanding replies.
pub fn shim_stdio(socket: &Path) -> io::Result<()> {
    shim_stdio_with_context(socket, None)
}

/// Request a daemon-scoped Local workspace before relaying any MCP frames.
pub fn shim_stdio_at_root(socket: &Path, root: &Path) -> io::Result<()> {
    shim_stdio_with_context(socket, Some(root))
}

fn shim_stdio_with_context(socket: &Path, root: Option<&Path>) -> io::Result<()> {
    let socket = connect_local(socket)?;
    if let Some(root) = root {
        local_context::request(&socket, root)?;
    }
    let send = socket.try_clone()?;
    let (tx, rx) = mpsc::sync_channel(1);
    // Do not join a thread blocked on the client's stdin after the server
    // disconnects. The CLI exits on return, also ending that reader.
    thread::Builder::new()
        .name("yesko-shim-stdin".into())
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
    rx.try_recv()
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Yesko daemon disconnected"))?
}

struct SocketPath {
    path: PathBuf,
    identity: (u64, u64),
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        // Never unlink anything except the owned socket inode we created.
        if socket_file(&self.path).is_ok_and(|meta| (meta.dev(), meta.ino()) == self.identity) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct LocalListener {
    listener: UnixListener,
    _path: SocketPath,
}

// Stop flags do not have a pollable descriptor. Bound their idle observation
// delay while letting a queued connection wake the listener immediately.
const IDLE_STOP_CHECK_MS: libc::c_int = 200;

fn wait_for_local_activity(listener: &UnixListener, timeout_ms: libc::c_int) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let mut event = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: event is writable and listener owns its fd for the whole call.
    let n = unsafe { libc::poll(&mut event, 1, timeout_ms) };
    if n < 0 {
        let err = io::Error::last_os_error();
        return if err.kind() == io::ErrorKind::Interrupted {
            Ok(())
        } else {
            Err(err)
        };
    }
    if n > 0 && event.revents & libc::POLLIN == 0 {
        return Err(io::Error::other("Local listener unavailable"));
    }
    Ok(())
}

impl LocalListener {
    fn bind(path: &Path) -> io::Result<Self> {
        verify_private_parent(path)?;
        // bind will not replace an existing inode. A socket left after a
        // crash requires an explicit owner cleanup, not blind removal.
        let listener = UnixListener::bind(path)?;
        let info = socket_file(path)?;
        let guard = SocketPath {
            path: path.to_owned(),
            identity: (info.dev(), info.ino()),
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            _path: guard,
        })
    }

    fn serve(
        self,
        cfg: ServerConfig,
        stopped: impl Fn() -> bool,
        on_stop: impl FnOnce(),
    ) -> io::Result<()> {
        struct Client {
            shutdown: UnixStream,
            join: JoinHandle<io::Result<()>>,
        }
        let mut clients = Vec::<Client>::new();
        let shutdown_requested = Arc::new(AtomicBool::new(false));
        let result = loop {
            let mut i = 0;
            while i < clients.len() {
                if clients[i].join.is_finished() {
                    let _ = clients.swap_remove(i).join.join();
                } else {
                    i += 1;
                }
            }
            if stopped() {
                break Ok(());
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if clients.len() >= MAX_CLIENTS || verify_peer(&stream).is_err() {
                        continue;
                    }
                    let client = (|| {
                        stream.set_nonblocking(false)?;
                        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                        let shutdown = stream.try_clone()?;
                        let mut writer = stream.try_clone()?;
                        let cfg = cfg.clone();
                        let shutdown_requested = Arc::clone(&shutdown_requested);
                        let join = thread::Builder::new()
                            .name("yesko-local-mcp".into())
                            .spawn(move || {
                                let mut reader = BufReader::new(stream);
                                let Some(cfg) =
                                    local_context::accept(&mut reader, &mut writer, cfg)?
                                else {
                                    return Ok(());
                                };
                                if shutdown_requested.load(Ordering::Acquire) {
                                    return Ok(());
                                }
                                serve_socket(reader, &mut writer, cfg, &shutdown_requested)
                            })?;
                        Ok::<_, io::Error>(Client { shutdown, join })
                    })();
                    match client {
                        Ok(client) => clients.push(client),
                        Err(e) => break Err(e),
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Err(error) = wait_for_local_activity(&self.listener, IDLE_STOP_CHECK_MS)
                    {
                        break Err(error);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => break Err(e),
            }
        };
        // Release idle readers and cooperatively cancel pending work.
        // A tool already in its backend may have partly completed.
        shutdown_requested.store(true, Ordering::Release);
        on_stop();
        for client in &clients {
            let _ = client.shutdown.shutdown(Shutdown::Both);
        }
        for client in clients {
            let _ = client.join.join();
        }
        result
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebFile {
    listen: String,
    resource: String,
    scope: String,
    root: PathBuf,
    state_dir: PathBuf,
    clients: Vec<(String, String)>,
    capabilities: Vec<String>,
}

impl WebFile {
    fn read(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(invalid("Web config path must be absolute"));
        }
        let f = open_private_file(path, libc::O_RDONLY, 0o600)?;
        if f.metadata()?.nlink() != 1 {
            return Err(invalid("Web config must not be hard-linked"));
        }
        let mut data = Vec::new();
        f.take(MAX_WEB_CONFIG + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_WEB_CONFIG {
            return Err(invalid("Web config is too large"));
        }
        let config: Self =
            serde_json::from_slice(&data).map_err(|_| invalid("invalid Web config"))?;
        if config.root == Path::new("/")
            && !yesko_core::exec::workspace_policy::is_private_web_state(path)
        {
            return Err(invalid(
                "Full-root Web config must be in the reserved private directory",
            ));
        }
        Ok(config)
    }

    fn loopback_address(&self) -> io::Result<SocketAddr> {
        let addr = self
            .listen
            .parse::<SocketAddr>()
            .map_err(|_| invalid("invalid Web listen address"))?;
        if !addr.ip().is_loopback() {
            return Err(invalid("Web requires a loopback listen address"));
        }
        Ok(addr)
    }

    fn resource_origin(&self) -> io::Result<String> {
        crate::http_policy::HttpPolicy::new(&self.resource, &self.scope, true)
            .map_err(invalid)?
            .canonical_resource_origin(&self.resource)
            .ok_or_else(|| invalid("invalid exact HTTPS resource"))
    }

    fn validate_network(&self, socket: &Path) -> io::Result<SocketAddr> {
        let addr = self.loopback_address()?;
        // Full-filesystem Web is the existing owner-shell profile. Its typed
        // file and search tools exclude the reserved private component.
        // This is not OS isolation from owner-authorized arbitrary commands.
        if !yesko_core::exec::workspace_policy::web_allows_local_socket(&self.root, socket) {
            return Err(invalid(
                "Web workspace must not contain an exposed Local socket",
            ));
        }
        if socket.starts_with(&self.root) {
            verify_private_parent(socket)?;
        }
        Ok(addr)
    }

    fn into_gateway(self) -> io::Result<Gateway> {
        let capabilities = self
            .capabilities
            .iter()
            .map(|id| web_capability(id).ok_or_else(|| invalid("invalid Web capability ID")))
            .collect::<io::Result<_>>()?;
        Gateway::new_web(WebConfig {
            resource: self.resource,
            scope: self.scope,
            root: self.root,
            state_dir: self.state_dir,
            clients: self.clients,
            capabilities,
        })
        .map_err(invalid)
    }
}

/// Read an owner-only Yesko daemon Web config without binding sockets, opening its
/// OAuth state, or starting any service. Port zero is intentionally rejected:
/// a dry run cannot know an OS-assigned listener port from a config file.
pub fn web_tunnel_route(path: &Path) -> io::Result<(SocketAddr, String)> {
    let file = WebFile::read(path)?;
    let address = file.loopback_address()?;
    if address.port() == 0 {
        return Err(invalid(
            "tunnel config requires a fixed nonzero Web listen port",
        ));
    }
    Ok((address, file.resource_origin()?))
}

/// Configuration and issuer binding seen by the native owner console.
#[derive(Clone, Eq, PartialEq)]
pub struct OwnerWebConfig {
    pub listen: SocketAddr,
    pub resource: String,
    pub state_dir: PathBuf,
    root: PathBuf,
    scope: String,
    clients: Vec<(String, String)>,
    capabilities: Vec<String>,
    state_identity: (u64, u64),
}

impl OwnerWebConfig {
    /// Do not offer an approval for even one field outside the configured
    /// resource, exact callback, canonical workspace and enabled tool set.
    pub fn matches_request(&self, request: &remote_http::OwnerRequest) -> bool {
        remote_http::valid_owner_request_id(&request.id)
            && request.resource == self.resource
            && request.scope == self.scope
            && request.workspace == self.root
            && request.capabilities == self.capabilities
            && self.clients.iter().any(|(client, redirect)| {
                request.client_id == *client && request.redirect_uri == *redirect
            })
    }
}

/// Read only validated native Web configuration and its nonsecret binding.
/// Does not open credentials, take a consent lock, bind a socket, or contact a URL.
pub fn owner_web_config(path: &Path) -> io::Result<OwnerWebConfig> {
    verify_private_parent(path)?;
    let mut file = WebFile::read(path)?;
    let listen = file.loopback_address()?;
    if listen.port() == 0 {
        return Err(invalid(
            "Owner Web connection requires a fixed nonzero listen port",
        ));
    }
    file.resource_origin()?;
    file.clients.sort();
    file.capabilities.sort();
    let state_identity = remote_http::verify_owner_issuer_binding(
        &file.state_dir,
        &file.root,
        &file.resource,
        &file.scope,
        &file.clients,
        &file.capabilities,
    )?;
    Ok(OwnerWebConfig {
        listen,
        resource: file.resource,
        state_dir: file.state_dir,
        root: file.root,
        scope: file.scope,
        clients: file.clients,
        capabilities: file.capabilities,
        state_identity,
    })
}

pub struct Daemon {
    local: LocalListener,
    config: ServerConfig,
    web: Option<(TcpListener, Arc<Gateway>)>,
}

impl Daemon {
    /// The optional Web config is a private owner file using the existing
    /// canonical workspace, static client, capability, and OAuth policies.
    pub fn bind(
        mut config: ServerConfig,
        socket: &Path,
        web_file: Option<&Path>,
    ) -> io::Result<Self> {
        if admit_mcp_root(&config.root).map_err(invalid)? != config.root {
            return Err(invalid("Local workspace must be canonical"));
        }
        config.local_root = Some(Arc::new(RootIdentity::pin(&config.root).map_err(invalid)?));
        let gate = Arc::new(crate::dispatch::Gate::new(()));
        let activity = Arc::new(crate::activity::Ledger::default());
        config.activity = Some(Arc::clone(&activity));
        config.shared_gate = Some(Arc::clone(&gate));
        let local = LocalListener::bind(socket)?;
        let web = if let Some(path) = web_file {
            let file = WebFile::read(path)?;
            let listen = file.validate_network(socket)?;
            let listener = TcpListener::bind(listen)?;
            listener.set_nonblocking(true)?;
            let gateway = file
                .into_gateway()?
                .with_daemon_gate(gate, Arc::clone(&activity))
                .map_err(invalid)?;
            activity.set_web_listening();
            Some((listener, Arc::new(gateway)))
        } else {
            None
        };
        Ok(Self { local, config, web })
    }

    /// An owner must supply this private Local-only configuration explicitly.
    /// No configuration is read, and no listener is bound, without the feature.
    pub fn bind_with_local_clipboard(
        config: ServerConfig,
        socket: &Path,
        web_file: Option<&Path>,
        clipboard_file: &Path,
    ) -> io::Result<Self> {
        #[cfg(feature = "native-clipboard")]
        {
            let mut config = config;
            config.local_clipboard = Some(Arc::new(
                crate::desktop_clipboard::LocalClipboard::from_file(clipboard_file)?,
            ));
            Self::bind(config, socket, web_file)
        }
        #[cfg(not(feature = "native-clipboard"))]
        {
            let _ = (config, socket, web_file, clipboard_file);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Local clipboard requires a build with the native-clipboard feature",
            ))
        }
    }

    pub fn web_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.web
            .as_ref()
            .map(|(listener, _)| listener.local_addr())
            .transpose()
    }

    pub fn run(self, stop: &AtomicBool) -> io::Result<()> {
        let stop_web = Arc::new(AtomicBool::new(false));
        thread::scope(|threads| {
            let web = self.web.map(|(listener, gateway)| {
                let stop = Arc::clone(&stop_web);
                threads.spawn(move || {
                    let result = tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .max_blocking_threads(8)
                        .enable_all()
                        .build()
                        .and_then(|rt| {
                            rt.block_on(async {
                                let listener = tokio::net::TcpListener::from_std(listener)?;
                                remote_http::serve(listener, gateway, Arc::clone(&stop)).await
                            })
                        });
                    stop.store(true, Ordering::Release);
                    result
                })
            });
            let local = self.local.serve(
                self.config,
                || {
                    stop.load(Ordering::Acquire)
                        || stop_web.load(Ordering::Acquire)
                        || web
                            .as_ref()
                            .is_some_and(thread::ScopedJoinHandle::is_finished)
                },
                || stop_web.store(true, Ordering::Release),
            );
            let web = web.map_or(Ok(()), |join| {
                join.join()
                    .map_err(|_| io::Error::other("Web ingress panicked"))?
            });
            local.and(web)
        })
    }
}

#[cfg(test)]
fn private_socket_fixture() -> tempfile::TempDir {
    // tempdir otherwise requests 0777, making the owner-socket tests depend on umask.
    tempfile::Builder::new()
        .prefix("yk-sock-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::DirBuilder, os::unix::fs::DirBuilderExt};

    #[test]
    fn socket_is_private_peer_checked_and_cleaned_on_drop() {
        let dir = private_socket_fixture();
        let socket = dir.path().canonicalize().unwrap().join("yesko.sock");
        let listener = LocalListener::bind(&socket).unwrap();
        assert_eq!(fs::symlink_metadata(&socket).unwrap().mode() & 0o777, 0o600);
        let mut stream = connect_local(&socket).unwrap();
        let (mut peer, _) = listener.listener.accept().unwrap();
        assert_eq!(peer_uid(&peer).unwrap(), owner());
        stream.write_all(b"canary").unwrap();
        let mut bytes = [0; 6];
        peer.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"canary");
        drop(listener);
        assert!(!socket.exists());
    }

    #[test]
    fn idle_listener_checks_shutdown_without_waking_every_ten_milliseconds() {
        use std::cell::Cell;
        let dir = private_socket_fixture();
        let listener = LocalListener::bind(&dir.path().join("idle.sock")).unwrap();
        let config = ServerConfig::new(dir.path(), dir.path());
        let start = Instant::now();
        let checks = Cell::new(0);
        listener
            .serve(
                config,
                || {
                    checks.set(checks.get() + 1);
                    start.elapsed() >= Duration::from_millis(350)
                },
                || {},
            )
            .unwrap();
        assert!(checks.get() <= 6, "idle shutdown checks: {}", checks.get());
    }

    #[test]
    fn pending_connection_wakes_listener_before_stop_check_timeout() {
        let dir = private_socket_fixture();
        let path = dir.path().join("wake.sock");
        let listener = LocalListener::bind(&path).unwrap();
        let stream = UnixStream::connect(path).unwrap();
        let (sent, received) = mpsc::channel();
        let poller = thread::spawn(move || {
            wait_for_local_activity(&listener.listener, 10_000).unwrap();
            let _accepted = listener.listener.accept().unwrap();
            sent.send(()).unwrap();
        });
        received
            .recv_timeout(Duration::from_secs(2))
            .expect("ready connection must wake poll");
        poller.join().unwrap();
        drop(stream);
    }

    #[test]
    fn bind_never_replaces_a_file_or_running_listener() {
        let dir = private_socket_fixture();
        let socket = dir.path().canonicalize().unwrap().join("yesko.sock");
        fs::write(&socket, b"preserve").unwrap();
        assert!(LocalListener::bind(&socket).is_err());
        assert_eq!(fs::read(&socket).unwrap(), b"preserve");
        fs::remove_file(&socket).unwrap();
        let first = LocalListener::bind(&socket).unwrap();
        assert!(LocalListener::bind(&socket).is_err());
        assert!(connect_local(&socket).is_ok());
        drop(first);
    }

    #[test]
    fn unsafe_socket_locations_are_rejected_before_a_connection() {
        let dir = private_socket_fixture();
        let base = dir.path().canonicalize().unwrap();
        let unsafe_dir = base.join("visible");
        DirBuilder::new().mode(0o755).create(&unsafe_dir).unwrap();
        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(LocalListener::bind(&unsafe_dir.join("yesko.sock")).is_err());

        let socket = base.join("yesko.sock");
        let _listener = LocalListener::bind(&socket).unwrap();
        let link = base.join("alias");
        std::os::unix::fs::symlink(&socket, &link).unwrap();
        assert!(connect_local(&link).is_err());
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(connect_local(&socket).is_err());
    }

    #[test]
    fn web_config_is_explicit_and_cannot_include_the_local_socket() {
        let dir = private_socket_fixture();
        let base = dir.path().canonicalize().unwrap();
        let socket = base.join("yesko.sock");
        let mut config = WebFile {
            listen: "127.0.0.1:0".into(),
            root: base.clone(),
            state_dir: base.join("private"),
            resource: "https://example.com/mcp".into(),
            scope: "yesko:tools".into(),
            clients: Vec::new(),
            capabilities: Vec::new(),
        };
        assert!(config.validate_network(&socket).is_err());
        config.root = PathBuf::from("/");
        assert!(config.validate_network(&socket).is_err());
        let private = base.join(yesko_core::exec::workspace_policy::PRIVATE_WEB_STATE);
        fs::create_dir(&private).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        let reserved = private.join("yesko.sock");
        assert!(config.validate_network(&reserved).is_ok());
        config.root = base.clone();
        assert!(config.validate_network(&reserved).is_err());
        config.root = PathBuf::from("/");
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(config.validate_network(&reserved).is_err());
        config.root = PathBuf::from("/some-other-workspace");
        config.listen = "0.0.0.0:18790".into();
        assert!(config.validate_network(&socket).is_err());
        config.listen = "127.0.0.1:18790".into();
        assert!(config.validate_network(&socket).is_ok());
    }
}
