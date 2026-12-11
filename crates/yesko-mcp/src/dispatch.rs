//! MCP JSON-RPC stdio transport; backend tools and authorization are injected.
//! This module does not grant access to desktop operations.
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
const MAX_PENDING: usize = 16;
const PROTOCOLS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const INSTRUCTIONS: &str = "Controls one user-owned computer through a private OpenAI Secure MCP Tunnel. File tools use the configured desktop root (the system drive root by default) and the current user's filesystem permissions. Terminal commands run as the signed-in user and can access the wider system. ChatGPT's app Permission setting controls when it asks the user to approve tools; do not add a terminal-side approval flow. Tool annotations distinguish read-only actions from changes and destructive actions. Never request or store passwords or API keys in tool arguments. Default Direct mode: do not use workspace unless the user explicitly requests resumable work. For sudo/admin actions, use a graphical password popup; never retry a dismissed prompt.";

/// Deliberately contains no raw input or backend exception text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolFailure {
    InvalidArguments,
    Backend,
    PermissionRequired,
    PossiblyCompleted,
}

impl ToolFailure {
    fn result(self) -> Value {
        let message = match self {
            Self::InvalidArguments => "Invalid tool arguments.",
            Self::Backend => "Tool operation failed.",
            Self::PermissionRequired => "Permission required.",
            Self::PossiblyCompleted => {
                "The operation may have partially completed; inspect the state before retrying."
            }
        };
        json!({"content":[{"type":"text","text":message}],"isError":true})
    }
}

/// The handler must poll cancellation and propagate it to its backend.
#[derive(Clone)]
pub struct CallContext {
    cancelled: Arc<AtomicBool>,
}
impl CallContext {
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

type Validator = dyn Fn(&Value) -> Result<(), ToolFailure> + Send + Sync;
type Handler = dyn Fn(Value, &CallContext) -> Result<Value, ToolFailure> + Send + Sync;

pub struct Tool {
    descriptor: Value,
    validate: Box<Validator>,
    handler: Box<Handler>,
}

impl Tool {
    /// Descriptor is the MCP Tool object, including inputSchema and annotations.
    /// Validator must enforce the actual backend argument schema and policy.
    pub fn new(
        descriptor: Value,
        validate: impl Fn(&Value) -> Result<(), ToolFailure> + Send + Sync + 'static,
        handler: impl Fn(Value, &CallContext) -> Result<Value, ToolFailure> + Send + Sync + 'static,
    ) -> Result<Self, &'static str> {
        if descriptor
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
            .is_none()
            || descriptor
                .get("inputSchema")
                .and_then(|s| s.get("type"))
                .and_then(Value::as_str)
                != Some("object")
        {
            return Err("Invalid tool descriptor");
        }
        Ok(Self {
            descriptor,
            validate: Box::new(validate),
            handler: Box::new(handler),
        })
    }
}

#[derive(Default)]
pub struct Registry {
    tools: BTreeMap<String, Tool>,
}
impl Registry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register(&mut self, tool: Tool) -> Result<(), &'static str> {
        let name = tool.descriptor["name"]
            .as_str()
            .ok_or("Invalid tool name")?
            .to_owned();
        if self.tools.contains_key(&name) {
            return Err("Duplicate tool name");
        }
        self.tools.insert(name, tool);
        Ok(())
    }
    fn list(&self) -> Value {
        json!({"tools":self.tools.values().map(|t| &t.descriptor).collect::<Vec<_>>()})
    }
}

fn error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}
fn result(id: Value, value: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":value})
}
fn id_key(id: &Value) -> Option<String> {
    if id.is_string() || id.as_i64().is_some() || id.as_u64().is_some() {
        Some(id.to_string())
    } else {
        None
    }
}

// Drain an oversized line without accumulating it or parsing any fragment as a request.
enum Frame {
    Complete(Vec<u8>),
    Invalid,
    Eof,
}
fn read_frame(reader: &mut impl BufRead) -> io::Result<Frame> {
    let mut bytes = Vec::new();
    let mut oversized = false;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(if bytes.is_empty() && !oversized {
                Frame::Eof
            } else {
                Frame::Invalid
            });
        }
        let newline = buf.iter().position(|b| *b == b'\n');
        let count = newline.unwrap_or(buf.len());
        if !oversized {
            if count > MAX_FRAME_BYTES - bytes.len() {
                oversized = true;
                bytes.clear();
            } else {
                bytes.extend_from_slice(&buf[..count]);
            }
        }
        reader.consume(count + if newline.is_some() { 1 } else { 0 });
        if newline.is_some() {
            return Ok(if oversized {
                Frame::Invalid
            } else {
                Frame::Complete(bytes)
            });
        }
    }
}

fn poisoned() -> io::Error {
    io::Error::other("MCP dispatcher lock poisoned")
}
fn send<W: Write>(writer: &Mutex<&mut W>, message: &Value) -> io::Result<()> {
    let mut out = writer.lock().map_err(|_| poisoned())?;
    serde_json::to_writer(&mut **out, message).map_err(io::Error::other)?;
    out.write_all(b"\n")?;
    out.flush()
}

#[derive(PartialEq, Eq)]
enum Phase {
    New,
    Initializing,
    Ready,
}
struct Work {
    id: Value,
    key: String,
    name: String,
    args: Value,
    context: CallContext,
}
type Pending = Mutex<HashMap<String, Arc<AtomicBool>>>;

fn worker<W: Write>(
    queue: mpsc::Receiver<Work>,
    registry: &Registry,
    pending: &Pending,
    writer: &Mutex<&mut W>,
) -> io::Result<()> {
    for work in queue {
        let mut response = error(work.id.clone(), -32800, "Request cancelled");
        if !work.context.is_cancelled() {
            if let Some(tool) = registry.tools.get(&work.name) {
                let outcome = (tool.validate)(&work.args).and_then(|()| {
                    if work.context.is_cancelled() {
                        return Err(ToolFailure::PossiblyCompleted);
                    }
                    (tool.handler)(work.args, &work.context)
                });
                let value = match outcome {
                    Ok(value) if value.get("content").is_some_and(Value::is_array) => value,
                    Ok(_) => ToolFailure::Backend.result(),
                    Err(failure) => failure.result(),
                };
                response = result(work.id.clone(), value);
            }
        }
        // Linearize completion against cancellation. No automatic replay.
        let mut active = pending.lock().map_err(|_| poisoned())?;
        if work.context.is_cancelled() {
            response = error(
                work.id,
                -32800,
                "Request cancelled; inspect state before retrying a change",
            );
        }
        active.remove(&work.key);
        send(writer, &response)?;
    }
    Ok(())
}

fn dispatch<W: Write>(
    msg: Value,
    phase: &mut Phase,
    registry: &Registry,
    pending: &Pending,
    tx: &mpsc::SyncSender<Work>,
    writer: &Mutex<&mut W>,
) -> io::Result<()> {
    let invalid = || error(Value::Null, -32600, "Invalid Request");
    // Requests and notifications cannot also be response envelopes.
    // Match the sibling yesko-contract envelope check before any dispatch.
    if !msg.is_object()
        || msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || msg.get("result").is_some()
        || msg.get("error").is_some()
    {
        return send(writer, &invalid());
    }
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return send(writer, &invalid());
    };
    let params = msg.get("params");
    let id = match msg.get("id") {
        None => {
            match method {
                "notifications/initialized" if *phase == Phase::Initializing => {
                    if params.is_none() || params.is_some_and(Value::is_object) {
                        *phase = Phase::Ready;
                    }
                }
                "notifications/cancelled" => {
                    if let Some(key) = params.and_then(|p| p.get("requestId")).and_then(id_key) {
                        if let Some(flag) = pending.lock().map_err(|_| poisoned())?.get(&key) {
                            flag.store(true, Ordering::Release);
                        }
                    }
                }
                _ => {} // Notifications never invoke tools or receive replies.
            }
            return Ok(());
        }
        Some(id) if id_key(id).is_some() => id.clone(),
        Some(_) => return send(writer, &invalid()),
    };
    let key = id_key(&id).expect("validated id");
    if pending.lock().map_err(|_| poisoned())?.contains_key(&key) {
        return send(writer, &error(id, -32600, "Duplicate active request id"));
    }
    if params.is_some_and(|p| !p.is_object()) {
        return send(writer, &error(id, -32602, "Invalid params"));
    }
    let bad_params = || error(id.clone(), -32602, "Invalid params");
    let reply = match method {
        "ping" => result(id.clone(), json!({})),
        "initialize" if *phase == Phase::New => {
            let Some(p) = params else {
                return send(writer, &bad_params());
            };
            let Some(requested) = p.get("protocolVersion").and_then(Value::as_str) else {
                return send(writer, &bad_params());
            };
            let valid_info = p.get("clientInfo").is_some_and(|info| {
                info.get("name").and_then(Value::as_str).is_some()
                    && info.get("version").and_then(Value::as_str).is_some()
            });
            if !valid_info || !p.get("capabilities").is_some_and(Value::is_object) {
                return send(writer, &bad_params());
            }
            let protocol = if PROTOCOLS.contains(&requested) {
                requested
            } else {
                PROTOCOLS[0]
            };
            *phase = Phase::Initializing;
            result(
                id.clone(),
                json!({"protocolVersion":protocol,"capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"Universal Developer","version":"0.3.0"},"instructions":INSTRUCTIONS}),
            )
        }
        "initialize" => error(id.clone(), -32600, "Already initialized"),
        _ if *phase != Phase::Ready => error(id.clone(), -32002, "Server not initialized"),
        "tools/list" => {
            if params.and_then(|p| p.get("cursor")).is_some() {
                bad_params()
            } else {
                result(id.clone(), registry.list())
            }
        }
        "tools/call" => {
            let Some(p) = params else {
                return send(writer, &bad_params());
            };
            let Some(name) = p.get("name").and_then(Value::as_str) else {
                return send(writer, &bad_params());
            };
            if !registry.tools.contains_key(name) {
                return send(writer, &error(id, -32602, "Unknown tool"));
            }
            let args = p.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if !args.is_object() {
                return send(writer, &bad_params());
            }
            let flag = Arc::new(AtomicBool::new(false));
            let mut active = pending.lock().map_err(|_| poisoned())?;
            if active.len() >= MAX_PENDING {
                return send(writer, &error(id, -32000, "Server busy"));
            }
            active.insert(key.clone(), flag.clone());
            let work = Work {
                id: id.clone(),
                key: key.clone(),
                name: name.to_owned(),
                args,
                context: CallContext { cancelled: flag },
            };
            if tx.try_send(work).is_err() {
                active.remove(&key);
                return send(writer, &error(id, -32000, "Server unavailable"));
            }
            return Ok(());
        }
        _ => error(id.clone(), -32601, "Method not found"),
    };
    send(writer, &reply)
}

/// Run a session until EOF. Input is newline-delimited UTF-8 JSON (not LSP framing).
/// One worker runs tools serially; the reader remains available for cancellation.
/// Use stdout exclusively for protocol frames; handlers must not print to stdout.
pub fn serve<R: BufRead, W: Write + Send>(
    mut reader: R,
    writer: &mut W,
    registry: &Registry,
) -> io::Result<()> {
    let writer = Mutex::new(writer);
    let pending = Pending::default();
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::sync_channel(MAX_PENDING);
        let handle = scope.spawn(|| worker(rx, registry, &pending, &writer));
        let mut phase = Phase::New;
        let read_result = (|| -> io::Result<()> {
            loop {
                match read_frame(&mut reader)? {
                    Frame::Eof => return Ok(()),
                    Frame::Invalid => send(
                        &writer,
                        &error(Value::Null, -32700, "Invalid or oversized frame"),
                    )?,
                    Frame::Complete(bytes) => match serde_json::from_slice(&bytes) {
                        Ok(message) => {
                            dispatch(message, &mut phase, registry, &pending, &tx, &writer)?
                        }
                        Err(_) => send(&writer, &error(Value::Null, -32700, "Parse error"))?,
                    },
                }
            }
        })();
        if read_result.is_err() {
            if let Ok(active) = pending.lock() {
                for flag in active.values() {
                    flag.store(true, Ordering::Release);
                }
            }
        }
        drop(tx);
        let worker_result = handle
            .join()
            .map_err(|_| io::Error::other("MCP worker panicked"))?;
        read_result.and(worker_result)
    })
}
