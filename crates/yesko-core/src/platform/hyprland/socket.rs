//! Direct Hyprland socket1 client. Only typed window actions and the small
//! set of desktop inventory requests used by this adapter can reach the socket.
use super::{
    Error, Provider, Runner, WindowAction, EFFECT_GUARD_BATCH, FOREGROUND_BATCH, INPUT_BATCH,
    SNAPSHOT_BATCH, ZOOM_LAYOUT_BATCH,
};
use std::{
    fs,
    io::{self, Read, Write},
    mem::{offset_of, size_of},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

const IPC_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REPLY: usize = 16 * 1024 * 1024;

/// Explicit instance selection, retaining the caller-facing runner name.
/// Uses the compositor's Unix socket; never invokes hyprctl or a shell.
pub struct CommandRunner {
    session: String,
    runtime_dir: PathBuf,
}

impl CommandRunner {
    pub fn new(session: &str) -> Result<Self, Error> {
        if session.is_empty()
            || !session
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(Error::Invalid("session"));
        }
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", uid())));
        if !runtime_dir.is_absolute() || runtime_dir.components().any(|c| c == Component::ParentDir)
        {
            return Err(Error::Invalid("runtime directory"));
        }
        Ok(Self {
            session: session.to_owned(),
            runtime_dir,
        })
    }

    /// Explicit configured session or exactly one verified owner IPC endpoint.
    pub fn for_owner_session() -> Result<(Self, String), Error> {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", uid())));
        if !runtime.is_absolute() || runtime.components().any(|c| c == Component::ParentDir) {
            return Err(Error::Invalid("runtime directory"));
        }
        verify_private_runtime_dir(&runtime)?;
        let signature = match std::env::var("HYPRLAND_INSTANCE_SIGNATURE") {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => unique_instance(&runtime)?,
            Err(std::env::VarError::NotUnicode(_)) => return Err(Error::Invalid("session")),
        };
        if signature.len() > 128 {
            return Err(Error::Invalid("session"));
        }
        let runner = Self::new(&signature)?;
        if runner.runtime_dir != runtime {
            return Err(Error::Invalid("runtime directory"));
        }
        let raw = runner.request_until("j/version", Instant::now() + Duration::from_secs(1))?;
        let v: serde_json::Value = serde_json::from_str(&raw).map_err(|_| Error::Json)?;
        if !v["commit"].as_str().is_some_and(|s| {
            (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
        }) {
            return Err(Error::Unsupported);
        }
        Ok((runner, signature))
    }
    pub(super) fn wayland_endpoint(
        &self,
        deadline: Instant,
    ) -> Result<(PathBuf, String, u32), Error> {
        let runtime = &self.runtime_dir;
        verify_private_runtime_dir(runtime)?;
        let display = crate::platform::wayland_display()
            .and_then(|v| v.into_string().ok())
            .ok_or(Error::Unsupported)?;
        if !display.starts_with("wayland-")
            || display.len() > 32
            || !display
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::Invalid("Wayland display"));
        }
        let hypr = runtime.join("hypr");
        let instance = hypr.join(&self.session);
        verify_directory(&hypr, uid(), 0o022)?;
        verify_directory(&instance, uid(), 0o022)?;
        let mut ipc = connect_same_user(&instance.join(".socket.sock"), deadline)?;
        let pid = peer_pid(&ipc)?;
        ipc.set_write_timeout(Some(remaining(deadline)?))
            .map_err(ipc_error)?;
        ipc.write_all(b"j/version").map_err(ipc_error)?;
        let version = read_reply(&mut ipc, deadline, 64 * 1024)?;
        if !serde_json::from_str::<serde_json::Value>(&version).map_err(|_| Error::Json)?["commit"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
        {
            return Err(Error::Unsupported);
        }
        let wl = connect_same_user(&runtime.join(&display), deadline)?;
        if peer_pid(&wl)? != pid {
            return Err(Error::StaleReference);
        }
        Ok((runtime.clone(), display, pid))
    }
    fn request(&self, request: &str) -> Result<String, Error> {
        self.request_until(request, Instant::now() + IPC_TIMEOUT)
    }
    fn request_until(&self, request: &str, deadline: Instant) -> Result<String, Error> {
        let deadline = deadline.min(Instant::now() + IPC_TIMEOUT);
        remaining(deadline)?;
        let runtime = &self.runtime_dir;
        let hypr = runtime.join("hypr");
        let instance = hypr.join(&self.session);
        let path = instance.join(".socket.sock");
        let owner = uid();
        verify_private_runtime_dir(runtime)?;
        verify_directory(&hypr, owner, 0o022)?;
        verify_directory(&instance, owner, 0o022)?;

        // Prepare the whole request before connecting. The compositor handles
        // one request per connection, and may dispatch as soon as bytes arrive.
        let mut stream = connect_same_user(&path, deadline)?;
        let mut bytes = request.as_bytes();
        while !bytes.is_empty() {
            stream
                .set_write_timeout(Some(remaining(deadline)?))
                .map_err(ipc_error)?;
            match stream.write(bytes) {
                Ok(0) => return Err(Error::Ipc),
                Ok(written) => bytes = &bytes[written..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(ipc_error(e)),
            }
        }
        read_reply(&mut stream, deadline, MAX_REPLY)
    }
}

impl Runner for CommandRunner {
    fn session(&self) -> Option<&str> {
        Some(&self.session)
    }
    fn run(&mut self, argv: &[String]) -> Result<String, Error> {
        match argv {
            [flag, query]
                if flag == "-j"
                    && matches!(query.as_str(), "status" | "clients" | "activewindow") =>
            {
                self.request(&format!("j/{query}"))
            }
            [flag, batch]
                if flag == "--batch" && (batch == SNAPSHOT_BATCH || batch == ZOOM_LAYOUT_BATCH) =>
            {
                self.request(&format!("[[BATCH]]{batch}"))
            }
            _ => Err(Error::Unsupported),
        }
    }

    fn run_until(&mut self, argv: &[String], deadline: Instant) -> Result<String, Error> {
        if let [flag, batch] = argv {
            if flag == "--batch"
                && (batch == FOREGROUND_BATCH
                    || batch == EFFECT_GUARD_BATCH
                    || batch == INPUT_BATCH)
            {
                return self.request_until(&format!("[[BATCH]]{batch}"), deadline);
            }
        }
        Err(Error::Unsupported)
    }
    fn dispatch_window(
        &mut self,
        action: WindowAction,
        provider: Provider,
        address: &str,
    ) -> Result<String, Error> {
        let argv = action.argv(provider, address)?;
        // No raw dispatcher strings from the tool API. argv is generated
        // solely from a verified address and the typed window operation.
        self.request(&format!("/{}", argv.join(" ")))
    }
}

fn unique_instance(runtime: &Path) -> Result<String, Error> {
    let owner = uid();
    let hypr = runtime.join("hypr");
    verify_directory(&hypr, owner, 0o022)?;
    let mut selected = None;
    for (index, entry) in fs::read_dir(&hypr).map_err(ipc_error)?.enumerate() {
        if index >= 64 {
            return Err(Error::Unsupported);
        }
        let entry = entry.map_err(ipc_error)?;
        let file_type = entry.file_type().map_err(ipc_error)?;
        if file_type.is_symlink() {
            return Err(Error::Unsupported);
        }
        if !file_type.is_dir() {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Error::Invalid("session"))?;
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(Error::Invalid("session"));
        }
        verify_directory(&entry.path(), owner, 0o022)?;
        match fs::symlink_metadata(entry.path().join(".socket.sock")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Ok(m) if m.file_type().is_socket() && m.uid() == owner => {}
            _ => return Err(Error::Ipc),
        }
        if selected.replace(name).is_some() {
            return Err(Error::Unsupported);
        }
    }
    selected.ok_or(Error::Unsupported)
}
fn uid() -> libc::uid_t {
    // SAFETY: geteuid has no memory arguments.
    unsafe { libc::geteuid() }
}

fn verify_directory(path: &Path, owner: libc::uid_t, forbidden_mode: u32) -> Result<(), Error> {
    let meta = fs::symlink_metadata(path).map_err(ipc_error)?;
    if !meta.is_dir() || meta.uid() != owner || meta.mode() & forbidden_mode != 0 {
        return Err(Error::Ipc);
    }
    Ok(())
}

pub(crate) fn verify_private_runtime_dir(path: &Path) -> Result<(), Error> {
    verify_directory(path, uid(), 0o077)
}

/// The caller validates the private parent directory. Neither a symlink nor a
/// socket owned by another user may supply the returned verified connection.
pub(crate) fn connect_same_user(path: &Path, deadline: Instant) -> Result<UnixStream, Error> {
    let owner = uid();
    let metadata = fs::symlink_metadata(path).map_err(ipc_error)?;
    if !metadata.file_type().is_socket() || metadata.uid() != owner {
        return Err(Error::Ipc);
    }
    let stream = connect(path, deadline)?;
    verify_peer(&stream, owner)?;
    Ok(stream)
}

fn remaining(deadline: Instant) -> Result<Duration, Error> {
    let duration = deadline.saturating_duration_since(Instant::now());
    if duration.is_zero() {
        Err(Error::Timeout)
    } else {
        Ok(duration)
    }
}

fn ipc_error(e: io::Error) -> Error {
    if matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) || e.raw_os_error() == Some(libc::EINPROGRESS)
    {
        Error::Timeout
    } else {
        Error::Ipc
    }
}

fn connect(path: &Path, deadline: Instant) -> Result<UnixStream, Error> {
    // SAFETY: sockaddr_un is a Linux C struct containing only integer fields.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(Error::Invalid("socket path"));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &byte) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = byte as libc::c_char;
    }
    let length = (offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    // SAFETY: socket has no memory arguments. The new descriptor is owned here.
    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(ipc_error(io::Error::last_os_error()));
    }
    // SAFETY: raw_fd is the newly created valid descriptor and has no other owner.
    let stream = unsafe { UnixStream::from_raw_fd(raw_fd) };
    // Linux SO_SNDTIMEO bounds connect as well as write when the listen
    // backlog is full. Unlike a plain UnixStream::connect, this cannot hang.
    stream
        .set_write_timeout(Some(remaining(deadline)?))
        .map_err(ipc_error)?;
    // SAFETY: addr is fully initialized and length covers its populated path
    // and terminating NUL. stream owns a live AF_UNIX descriptor.
    let result = unsafe {
        libc::connect(
            stream.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast(),
            length,
        )
    };
    if result != 0 {
        return Err(ipc_error(io::Error::last_os_error()));
    }
    Ok(stream)
}

fn verify_peer(stream: &UnixStream, owner: libc::uid_t) -> Result<(), Error> {
    peer_credentials(stream, owner).map(|_| ())
}
fn peer_pid(stream: &UnixStream) -> Result<u32, Error> {
    u32::try_from(peer_credentials(stream, uid())?.pid).map_err(|_| Error::Ipc)
}
fn peer_credentials(stream: &UnixStream, owner: libc::uid_t) -> Result<libc::ucred, Error> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let expected = size_of::<libc::ucred>() as libc::socklen_t;
    let mut length = expected;
    // SAFETY: credentials provides expected writable bytes and length is a
    // writable socklen_t. The socket is already connected.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 || length != expected || credentials.uid != owner || credentials.pid <= 0 {
        return Err(Error::Ipc);
    }
    Ok(credentials)
}

fn read_reply(stream: &mut UnixStream, deadline: Instant, limit: usize) -> Result<String, Error> {
    let mut data = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(ipc_error)?;
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) if n <= limit - data.len() => data.extend_from_slice(&buffer[..n]),
            Ok(_) => return Err(Error::Ipc),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ipc_error(e)),
        }
    }
    let reply = std::str::from_utf8(&data).map_err(|_| Error::Json)?.trim();
    if reply.is_empty() || reply.starts_with("error:") {
        Err(Error::Ipc)
    } else {
        Ok(reply.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_client_requests_are_refused_by_native_socket_allowlist() {
        let mut runner = CommandRunner {
            session: "not-a-real-desktop".into(),
            runtime_dir: PathBuf::from("/nonexistent-yesko-fixture-runtime"),
        };
        let unsafe_batch = ["j/locked ; ja/clients ; j/activewindow ; j/layers ; j/locked"];
        for batch in unsafe_batch {
            assert_eq!(
                runner.run_until(
                    &["--batch".into(), batch.into()],
                    Instant::now() + Duration::from_millis(100)
                ),
                Err(Error::Unsupported)
            );
        }
        assert_eq!(
            runner.run(&["-j".into(), "a/clients".into()]),
            Err(Error::Unsupported)
        );
    }

    #[test]
    fn uniquely_owned_instance_or_refuse_multiple() {
        let runtime = tempfile::tempdir().unwrap();
        let hypr = runtime.path().join("hypr");
        fs::create_dir_all(hypr.join("first")).unwrap();
        fs::create_dir_all(hypr.join("stale")).unwrap();
        assert!(unique_instance(runtime.path()).is_err());
        let _one = std::os::unix::net::UnixListener::bind(hypr.join("first/.socket.sock")).unwrap();
        assert_eq!(unique_instance(runtime.path()).unwrap(), "first");
        let _two = std::os::unix::net::UnixListener::bind(hypr.join("stale/.socket.sock")).unwrap();
        assert!(unique_instance(runtime.path()).is_err());
    }
    #[test]
    fn socket_reply_fails_closed_when_over_budget() {
        let (mut client, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(b"too big").unwrap();
        drop(peer);
        assert_eq!(
            read_reply(&mut client, Instant::now() + Duration::from_secs(1), 4),
            Err(Error::Ipc)
        );
    }

    #[test]
    fn socket_reply_is_bounded_when_peer_never_closes() {
        let (mut client, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(b"[]").unwrap();
        assert_eq!(
            read_reply(&mut client, Instant::now() + Duration::from_millis(30), 16),
            Err(Error::Timeout)
        );
    }
}
