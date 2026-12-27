//! One-shot Local MCP client. Use the daemon's owner-checked socket and
//! advertised profile, not an in-process executor or the Web registry.
use super::{connect_local, connect_local_peer};
use crate::{dispatch::MAX_FRAME_BYTES, server::local_tool_ids};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    io::{self, BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::{Duration, Instant},
};
use yesko_core::contract::mcp::{decode_line, encode_line};

const PROTOCOL: &str = "2025-06-18";
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
// A packed screenshot can be larger than the 1 MiB request budget.
const MAX_REPLY_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROBE_REPLY: usize = 64 * 1024;

struct Client {
    stream: BufReader<UnixStream>,
    deadline: Instant,
    reply_limit: usize,
}

impl Client {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|time| !time.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    }

    fn send(&self, mut bytes: &[u8]) -> io::Result<()> {
        let mut stream = self.stream.get_ref();
        while !bytes.is_empty() {
            stream.set_write_timeout(Some(self.remaining()?))?;
            match stream.write(bytes) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(n) => bytes = &bytes[n..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn result(&mut self, id: u64) -> io::Result<Value> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid Local MCP reply");
        let mut line = Vec::new();
        loop {
            self.stream
                .get_ref()
                .set_read_timeout(Some(self.remaining()?))?;
            let bytes = match self.stream.fill_buf() {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if bytes.is_empty() {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let newline = bytes.iter().position(|&byte| byte == b'\n');
            let length = newline.map_or(bytes.len(), |i| i + 1);
            if length > self.reply_limit - line.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Local MCP reply exceeds its byte budget",
                ));
            }
            line.extend_from_slice(&bytes[..length]);
            self.stream.consume(length);
            if newline.is_some() {
                break;
            }
        }
        let mut envelope = decode_line(&line, self.reply_limit).map_err(|_| invalid())?;
        if envelope.get("method").is_some() || envelope["id"] != id {
            return Err(invalid());
        }
        if let Some(code) = envelope.pointer("/error/code").and_then(Value::as_i64) {
            return Err(io::Error::other(format!("Local MCP error {code}")));
        }
        envelope
            .get_mut("result")
            .filter(|value| value.is_object())
            .map(Value::take)
            .ok_or_else(invalid)
    }
}

fn frame(message: &Value) -> io::Result<Vec<u8>> {
    encode_line(message, MAX_FRAME_BYTES).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid or oversized Local MCP request",
        )
    })
}

/// Call one read-only tool in a fresh owner-local session. A socket is
/// required and no executable is started. Stateful tools use the MCP shim
/// instead, so a window reference cannot leak between sessions.
pub fn call_local(socket: &Path, name: &str, arguments: Value) -> io::Result<Value> {
    if name.is_empty() || !arguments.is_object() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a tool and JSON argument object",
        ));
    }
    let call = frame(&json!({"jsonrpc":"2.0", "id":3, "method":"tools/call",
                             "params":{"name":name, "arguments":arguments}}))?;
    let stream = connect_local(socket)?;
    let mut client = Client {
        stream: BufReader::new(stream),
        deadline: Instant::now() + CALL_TIMEOUT,
        reply_limit: MAX_REPLY_BYTES,
    };
    client.send(&frame(&json!({
        "jsonrpc":"2.0", "id":1, "method":"initialize",
        "params":{"protocolVersion":PROTOCOL, "capabilities":{},
                  "clientInfo":{"name":"Yesko call","version":env!("CARGO_PKG_VERSION")}}
    }))?)?;
    let init = client.result(1)?;
    if init["protocolVersion"] != PROTOCOL || !init["capabilities"]["tools"].is_object() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incompatible Local MCP protocol",
        ));
    }
    client.send(&frame(
        &json!({"jsonrpc":"2.0", "method":"notifications/initialized"}),
    )?)?;
    client.send(&frame(
        &json!({"jsonrpc":"2.0", "id":2, "method":"tools/list", "params":{"_meta":{"yesko/nativeTools":true}}}),
    )?)?;
    let catalog = client.result(2)?;
    let tools = catalog["tools"].as_array().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "Invalid Local MCP tool catalog")
    })?;
    let tool = tools
        .iter()
        .find(|tool| tool["name"] == name)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Tool is not available on this Local session",
            )
        })?;
    if tool["annotations"]["readOnlyHint"] != true {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "One-shot calls are read-only; use a persistent Local MCP client for actions",
        ));
    }
    client.send(&call)?;
    let result = client.result(3)?;
    if !result["content"].is_array()
        || result
            .get("isError")
            .is_some_and(|value| !value.is_boolean())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid Local MCP tool result",
        ));
    }
    Ok(result)
}

/// Readiness receipt for an already authenticated owner daemon PID. This
/// checks MCP metadata only and never executes a desktop or file tool.
pub fn probe_local(socket: &Path, expected_pid: u32, deadline: Instant) -> io::Result<()> {
    let stream = connect_local_peer(socket, expected_pid, deadline)?;
    let mut client = Client {
        stream: BufReader::new(stream),
        deadline,
        reply_limit: MAX_PROBE_REPLY,
    };
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid Yesko Local readiness receipt",
        )
    };
    client.send(&frame(&json!({
        "jsonrpc":"2.0", "id":1, "method":"initialize",
        "params":{"protocolVersion":PROTOCOL, "capabilities":{},
                  "clientInfo":{"name":"Yesko readiness","version":env!("CARGO_PKG_VERSION")}}
    }))?)?;
    let initialized = client.result(1)?;
    if initialized["protocolVersion"] != PROTOCOL
        || initialized["serverInfo"]["name"] != "Yesko"
        || !initialized["capabilities"]["tools"].is_object()
    {
        return Err(invalid());
    }
    client.send(&frame(
        &json!({"jsonrpc":"2.0", "method":"notifications/initialized"}),
    )?)?;
    client.send(&frame(
        &json!({"jsonrpc":"2.0", "id":2, "method":"tools/list", "params":{"_meta":{"yesko/nativeTools":true}}}),
    )?)?;
    let catalog = client.result(2)?;
    let tools = catalog["tools"].as_array().ok_or_else(invalid)?;
    let expected = local_tool_ids();
    let mut seen = BTreeSet::new();
    for tool in tools {
        let name = tool["name"].as_str().ok_or_else(invalid)?;
        if (!expected.contains(&name) && name != "clipboard_write") || !seen.insert(name) {
            return Err(invalid());
        }
    }
    if !expected.iter().all(|name| seen.contains(name)) {
        return Err(invalid());
    }
    client.send(&frame(&json!({"jsonrpc":"2.0", "id":3, "method":"ping"}))?)?;
    if client.result(3)? != json!({}) {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod readiness_tests {
    use super::*;
    use std::{
        fs,
        os::unix::{fs::PermissionsExt, net::UnixListener},
        thread,
    };

    fn fixture() -> (tempfile::TempDir, std::path::PathBuf, UnixListener) {
        let dir = crate::daemon::private_socket_fixture();
        let path = dir.path().canonicalize().unwrap().join("native.sock");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        (dir, path, listener)
    }

    #[test]
    fn grouped_server_preserves_daemon_probe_and_one_shot_permissions() {
        let (dir, socket, listener) = fixture();
        let mut config = crate::server::ServerConfig::new(dir.path(), dir.path());
        config.grouped_tools = true;
        let registry = crate::server::build_local_registry(config).unwrap();
        let worker = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let source = BufReader::new(stream.try_clone().unwrap());
                crate::dispatch::serve(source, &mut stream, &registry).unwrap();
            }
        });
        probe_local(
            &socket,
            std::process::id(),
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();
        let denied = call_local(&socket, "desktop_click", json!({})).unwrap_err();
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        worker.join().unwrap();
    }

    #[test]
    fn valid_expected_peer_probes_constrained_metadata_without_calling_tools() {
        let (_dir, socket, listener) = fixture();
        let worker = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut source = BufReader::new(stream.try_clone().unwrap());
            let mut write = stream;
            let allowed = [
                (
                    "initialize",
                    Some(json!({
                        "protocolVersion":PROTOCOL,"serverInfo":{"name":"Yesko"},
                        "capabilities":{"tools":{}}
                    })),
                ),
                ("notifications/initialized", None),
                (
                    "tools/list",
                    Some(json!({"tools":[
                        {"name":"Blender"},{"name":"Messenger"},
                        {"name":"app_launch"},{"name":"app_list"},{"name":"capture_screenshot"},{"name":"desktop_click"},{"name":"desktop_drag"},{"name":"desktop_keyboard"},{"name":"desktop_snapshot"},
                        {"name":"desktop_ui"},{"name":"desktop_ui_action"},{"name":"desktop_wait"},{"name":"desktop_zoom"},{"name":"window_action"}
                    ]})),
                ),
                ("ping", Some(json!({}))),
            ];
            for (name, result) in allowed {
                let mut line = String::new();
                source.read_line(&mut line).unwrap();
                let req: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(req["method"], name);
                if let Some(result) = result {
                    writeln!(
                        &mut write,
                        "{}",
                        json!({"jsonrpc":"2.0","id":req["id"],"result":result})
                    )
                    .unwrap();
                }
            }
            let mut line = String::new();
            assert_eq!(source.read_line(&mut line).unwrap(), 0);
        });
        probe_local(
            &socket,
            std::process::id(),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn wrong_peer_identity_is_rejected_before_sending_any_mcp_bytes() {
        let (_dir, socket, listener) = fixture();
        let deadline = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            probe_local(&socket, i32::MAX as u32, deadline)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        // A completed connect is already in the accept queue. An earlier
        // path-validation failure must fail this test, not hang in accept().
        listener.set_nonblocking(true).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        use std::io::Read;
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
}
