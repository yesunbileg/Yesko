//! One-time workspace selection on the verified owner socket, not MCP.
//! Unmarked byte streams (including legacy shims) are passed through exactly.
use crate::{server::ServerConfig, session_core::RootIdentity};
use std::{
    ffi::OsString,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const MAGIC: &[u8] = b"\0YESKO-LOCAL\x01";
const ACTIVITY_MAGIC: &[u8] = b"\0YESKO-LOCAL\x02";
const MAX_ACTIVITY_BYTES: usize = 16 * 1024;
const MAX_PATH_BYTES: usize = 4096;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const ACCEPTED: u8 = 1;
const REFUSED: u8 = 2;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Invalid Yesko Local workspace preface",
    )
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Yesko daemon refused the requested Local workspace",
    )
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
}

pub(super) fn request(mut socket: &UnixStream, root: &Path) -> io::Result<()> {
    let root_bytes = root.as_os_str().as_bytes();
    if !root.is_absolute() || root_bytes.len() > MAX_PATH_BYTES || root_bytes.contains(&0) {
        return Err(invalid());
    }
    let length = u16::try_from(root_bytes.len()).map_err(|_| invalid())?;
    let mut message = Vec::with_capacity(MAGIC.len() + 2 + root_bytes.len());
    message.extend_from_slice(MAGIC);
    message.extend_from_slice(&length.to_be_bytes());
    message.extend_from_slice(root_bytes);

    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    socket.set_write_timeout(Some(remaining(deadline)?))?;
    socket.write_all(&message)?;
    socket.set_read_timeout(Some(remaining(deadline)?))?;
    let mut status = [0];
    socket.read_exact(&mut status)?;
    match status {
        [ACCEPTED] => {
            socket.set_read_timeout(None)?;
            socket.set_write_timeout(None)
        }
        [REFUSED] => Err(refused()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid Yesko Local workspace response",
        )),
    }
}

fn read_before(
    reader: &mut BufReader<UnixStream>,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        reader
            .get_ref()
            .set_read_timeout(Some(remaining(deadline)?))?;
        match reader.read(bytes) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(n) => bytes = &mut bytes[n..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_root(reader: &mut BufReader<UnixStream>, deadline: Instant) -> io::Result<PathBuf> {
    let mut length = [0; 2];
    read_before(reader, &mut length, deadline)?;
    let length = usize::from(u16::from_be_bytes(length));
    if !(1..=MAX_PATH_BYTES).contains(&length) {
        return Err(invalid());
    }
    let mut bytes = vec![0; length];
    read_before(reader, &mut bytes, deadline)?;
    if bytes.contains(&0) {
        return Err(invalid());
    }
    Ok(PathBuf::from(OsString::from_vec(bytes)))
}

/// Called once after peer verification, before creating the MCP registry.
/// NUL cannot begin a JSON-RPC frame. A raw client's first byte is not
/// consumed, nor does an unmarked connection acquire a first-request timeout.
/// EOF without a first byte is a clean close, not a new workspace session.
pub(super) fn accept(
    reader: &mut BufReader<UnixStream>,
    writer: &mut UnixStream,
    mut cfg: ServerConfig,
) -> io::Result<Option<ServerConfig>> {
    let first = loop {
        match reader.fill_buf() {
            Ok(buf) => break buf.first().copied(),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    };
    match first {
        None => return Ok(None),
        Some(first) if first != MAGIC[0] => return Ok(Some(cfg)),
        Some(_) => {}
    }
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut header = [0; MAGIC.len()];
    let header_result = read_before(reader, &mut header, deadline);
    if header_result.is_ok() && header.as_slice() == ACTIVITY_MAGIC {
        let activity = cfg.activity.as_ref().and_then(|ledger| ledger.snapshot());
        if let Some(activity) = activity {
            // No request arguments, results, paths, credentials or history on disk.
            let data = serde_json::to_vec(&activity).map_err(io::Error::other)?;
            if data.len() <= MAX_ACTIVITY_BYTES {
                writer.set_write_timeout(Some(remaining(deadline)?))?;
                writer.write_all(&[ACCEPTED])?;
                writer.write_all(&(data.len() as u32).to_be_bytes())?;
                writer.write_all(&data)?;
                return Ok(None);
            }
        }
    }
    let admitted = (|| {
        header_result?;
        if header.as_slice() != MAGIC {
            return Err(invalid());
        }
        let root = read_root(reader, deadline)?;
        let anchor = cfg.local_root.as_ref().ok_or_else(refused)?;
        let pin = RootIdentity::pin_beneath(&root, &cfg.root, anchor).map_err(|_| refused())?;
        reader.get_ref().set_read_timeout(None)?;
        cfg.root = root;
        cfg.local_root = Some(pin);
        Ok(cfg)
    })();
    writer.write_all(&[if admitted.is_ok() { ACCEPTED } else { REFUSED }])?;
    admitted.map(Some)
}

/// Read a bounded one-shot owner-local activity snapshot from a verified peer.
/// This is a private preface, not part of the exposed MCP tool catalog.
pub(super) fn read_activity(mut socket: UnixStream) -> io::Result<serde_json::Value> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    socket.set_write_timeout(Some(remaining(deadline)?))?;
    socket.write_all(ACTIVITY_MAGIC)?;
    let mut reader = BufReader::new(socket);
    let mut status = [0];
    read_before(&mut reader, &mut status, deadline)?;
    if status != [ACCEPTED] {
        return Err(refused());
    }
    let mut size = [0; 4];
    read_before(&mut reader, &mut size, deadline)?;
    let size = u32::from_be_bytes(size) as usize;
    if !(1..=MAX_ACTIVITY_BYTES).contains(&size) {
        return Err(invalid());
    }
    let mut bytes = vec![0; size];
    read_before(&mut reader, &mut bytes, deadline)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if !value.is_object() {
        return Err(invalid());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Arc;

    fn fixture() -> (tempfile::TempDir, ServerConfig) {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap().join("daemon-root");
        fs::create_dir(&base).unwrap();
        let mut cfg = ServerConfig::new(&base, &base);
        cfg.local_root = Some(Arc::new(RootIdentity::pin(&cfg.root).unwrap()));
        (dir, cfg)
    }

    fn pair() -> (UnixStream, BufReader<UnixStream>, UnixStream) {
        let (client, server) = UnixStream::pair().unwrap();
        let timeout = Some(Duration::from_secs(2));
        client.set_read_timeout(timeout).unwrap();
        client.set_write_timeout(timeout).unwrap();
        server.set_read_timeout(timeout).unwrap();
        server.set_write_timeout(timeout).unwrap();
        let writer = server.try_clone().unwrap();
        (client, BufReader::new(server), writer)
    }

    fn frame(root: &Path) -> Vec<u8> {
        // Hand-built fixture: private versioned magic, length, raw path.
        let bytes = root.as_os_str().as_bytes();
        let mut frame = b"\0YESKO-LOCAL\x01".to_vec();
        frame.extend_from_slice(&u16::try_from(bytes.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(bytes);
        frame
    }

    #[test]
    fn raw_eof_does_not_start_a_workspace_session_or_emit_a_reply() {
        let (_dir, cfg) = fixture();
        let (mut client, mut reader, mut writer) = pair();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(accept(&mut reader, &mut writer, cfg).unwrap().is_none());
        drop(reader);
        drop(writer);
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert!(reply.is_empty());
    }

    #[test]
    fn scoped_handshake_does_not_consume_the_following_mcp_frame() {
        let (_dir, cfg) = fixture();
        let child = cfg.root.join("a nested project");
        fs::create_dir(&child).unwrap();
        let (mut client, mut reader, mut writer) = pair();
        let mcp = b" {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";
        let mut wire = frame(&child);
        wire.extend_from_slice(mcp);
        client.write_all(&wire).unwrap();
        let selected = accept(&mut reader, &mut writer, cfg).unwrap().unwrap();
        assert_eq!(selected.root, child);
        let mut status = [0];
        client.read_exact(&mut status).unwrap();
        assert_eq!(status, [1]);
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line).unwrap();
        assert_eq!(line, mcp);
    }

    #[test]
    fn scope_is_classified_once_without_consuming_raw_mcp() {
        let (_dir, cfg) = fixture();
        let child = cfg.root.join("not-selected");
        fs::create_dir(&child).unwrap();
        let (mut client, mut reader, mut writer) = pair();
        let mcp = b"\t{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";
        let mut wire = mcp.to_vec();
        wire.extend_from_slice(&frame(&child));
        client.write_all(&wire).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let original = cfg.root.clone();
        let selected = accept(&mut reader, &mut writer, cfg).unwrap().unwrap();
        assert_eq!(selected.root, original);
        let mut remaining = Vec::new();
        reader.read_to_end(&mut remaining).unwrap();
        assert_eq!(remaining, wire);
    }

    #[test]
    fn activity_preface_returns_bounded_aggregate_without_mcp_session() {
        let (_dir, mut cfg) = fixture();
        cfg.activity = Some(Arc::new(crate::activity::Ledger::default()));
        let (client, mut reader, mut writer) = pair();
        let server = std::thread::spawn(move || {
            assert!(accept(&mut reader, &mut writer, cfg).unwrap().is_none());
        });
        let value = read_activity(client).unwrap();
        assert_eq!(value["requests"], 0);
        assert_eq!(value["active"], 0);
        assert_eq!(value["events"], serde_json::json!([]));
        server.join().unwrap();
    }

    #[test]
    fn invalid_context_frame_header_is_refused_before_reading_the_payload() {
        let (_dir, cfg) = fixture();
        for frame in [
            b"\0YESKO-LOCAL\x02".to_vec(),
            b"\0YESKO-LOCAL\x01\x10\x01".to_vec(),
        ] {
            let (mut client, mut reader, mut writer) = pair();
            client.write_all(&frame).unwrap();
            // No body and no EOF: treating this as a valid header would wait.
            let error = accept(&mut reader, &mut writer, cfg.clone()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            let mut status = [0];
            client.read_exact(&mut status).unwrap();
            assert_eq!(status, [2]);
        }
    }

    #[test]
    fn moving_the_same_child_into_a_replacement_daemon_root_invalidates_it() {
        let (dir, cfg) = fixture();
        let original = cfg.root.clone();
        let child = original.join("project");
        fs::create_dir(&child).unwrap();
        let (mut client, mut reader, mut writer) = pair();
        client.write_all(&frame(&child)).unwrap();
        let selected = accept(&mut reader, &mut writer, cfg).unwrap().unwrap();
        let registry = crate::server::build_local_registry(selected).unwrap();
        assert_eq!(registry.descriptors().len(), 12);

        let moved = dir.path().join("moved");
        fs::rename(&original, &moved).unwrap();
        fs::create_dir(&original).unwrap();
        fs::rename(moved.join("project"), child).unwrap();

        // The selected directory still has the same name and inode, but its
        // authority came from the original daemon boundary, not its new parent.
        assert!(registry.descriptors().is_empty());
    }
}
