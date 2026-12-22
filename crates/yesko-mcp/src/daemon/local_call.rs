//! One-shot Local MCP client. Use the daemon's owner-checked socket and
//! advertised profile, not an in-process executor or the Web registry.
use super::connect_local;
use crate::dispatch::MAX_FRAME_BYTES;
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::{Duration, Instant},
};
use yesko_contract::mcp::{decode_line, encode_line};

const PROTOCOL: &str = "2025-06-18";
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
// A packed screenshot can be larger than the 1 MiB request budget.
const MAX_REPLY_BYTES: usize = 4 * 1024 * 1024;

struct Client {
    stream: BufReader<UnixStream>,
    deadline: Instant,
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
            if length > MAX_REPLY_BYTES - line.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Local MCP reply exceeds 4 MiB",
                ));
            }
            line.extend_from_slice(&bytes[..length]);
            self.stream.consume(length);
            if newline.is_some() {
                break;
            }
        }
        let mut envelope = decode_line(&line, MAX_REPLY_BYTES).map_err(|_| invalid())?;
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
        &json!({"jsonrpc":"2.0", "id":2, "method":"tools/list"}),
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
