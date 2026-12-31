//! MCP JSON-RPC stdio transport; backend tools and authorization are injected.
//! This module does not grant access to desktop operations.
use crate::{
    activity::{Ledger, Outcome, Route},
    modern_mcp::{self, reply as result},
    session_core::SessionBinding,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError};
use std::time::{Duration, Instant};

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
const MAX_PENDING: usize = 16;
const WORKERS: usize = 4;
// A short admission wait only: the arbitrary command still runs exclusively.
const REMOTE_COMMAND_WAIT: Duration = Duration::from_secs(2);
const PROTOCOLS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
pub(crate) const WEB_INSTRUCTIONS: &str = "Yesko Web. Use revision_cursor for stable directory pages, search_results for background matches, and process_output for background job output.";
const LOCAL_INSTRUCTIONS: &str = "Yesko Local. Use your client's built-in file, search and shell tools. Use desktop_snapshot for Hyprland window references.";

/// External workflow messages come from static backend errors, never raw input or exceptions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolFailure {
    InvalidArguments,
    InvalidParams(&'static str),
    NotFound,
    FileTooLarge { limit: usize },
    NonUtf8,
    Backend,
    PermissionRequired,
    PossiblyCompleted,
    DirectoriesPartiallyCreated,
    External(&'static str),
}

impl ToolFailure {
    pub fn result(self) -> Value {
        let message: String = match self {
            Self::InvalidArguments => "Invalid tool arguments.".into(),
            Self::InvalidParams(detail) => {
                format!("[invalid_params] {detail} Check parameter format and retry.")
            }
            Self::NotFound => {
                "[not_found] File or directory not found. Next: check the path with list_files."
                    .into()
            }
            Self::FileTooLarge { limit } => format!(
                "[file_too_large] File exceeds {limit} bytes. Next: read in parts using start_line and line_count."
            ),
            Self::NonUtf8 => {
                "[non_utf8] File is not valid UTF-8 text (binary or unsupported encoding).".into()
            }
            Self::Backend => "Tool operation failed.".into(),
            Self::PermissionRequired => "Permission required.".into(),
            Self::PossiblyCompleted => {
                "The operation may have partially completed; inspect the state before retrying."
                    .into()
            }
            Self::DirectoriesPartiallyCreated => {
                return json!({
                    "content": [{"type": "text", "text": "Directory creation was interrupted. Some directories were already created."}],
                    "isError": true,
                    "mayHavePartiallyCompleted": true,
                });
            }
            Self::External(message) => message.chars().take(240).collect(),
        };
        json!({"content":[{"type":"text","text":message}],"isError":true})
    }
}

/// The handler must poll cancellation and propagate it to its backend.
#[derive(Clone)]
pub struct CallContext {
    cancelled: Arc<AtomicBool>,
    shutdown: Option<Arc<AtomicBool>>,
    remote_identity: Option<yesko_core::auth::session::SessionIdentity>,
}
impl CallContext {
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
            || self
                .shutdown
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
    }
    pub(crate) fn remote_identity(&self) -> Option<&yesko_core::auth::session::SessionIdentity> {
        self.remote_identity.as_ref()
    }
    pub(crate) fn cancel_flag(&self) -> &AtomicBool {
        &self.cancelled
    }
    pub(crate) fn shared_cancellation(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }
}

type Validator = dyn Fn(&Value) -> Result<(), ToolFailure> + Send + Sync;
type Handler = dyn Fn(Value, &CallContext) -> Result<Value, ToolFailure> + Send + Sync;

pub struct Tool {
    descriptor: Value,
    validate: Box<Validator>,
    handler: Box<Handler>,
    job_observation: bool,
    command_access: bool,
}

impl Tool {
    /// Only an explicit `readOnlyHint: true` allows concurrent execution; anything else is a change.
    fn is_read_only(&self) -> bool {
        self.descriptor
            .get("annotations")
            .and_then(|a| a.get("readOnlyHint"))
            .and_then(Value::as_bool)
            == Some(true)
    }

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
            job_observation: false,
            command_access: false,
        })
    }

    /// Commands run one at a time and exclude file edits, but readers from
    /// other sessions run beside them. Within one session the call keeps its
    /// place as an effect.
    pub(crate) fn with_command_access(mut self) -> Self {
        self.command_access = true;
        self
    }

    // Only command_tools' retained-job readers may use this trusted lane.
    // They use an independently serialized, bounded native worker queue and
    // do not mutate the live workspace. Never derive this from client input.
    pub(crate) fn with_job_observation(mut self) -> Result<Self, &'static str> {
        if !self.is_read_only() {
            return Err("job observation must be read-only");
        }
        self.job_observation = true;
        Ok(self)
    }
}

#[derive(Clone, Copy)]
struct InvocationPolicy<'a> {
    wait: bool,
    deadline: Option<Instant>,
    authorize: Option<&'a dyn Fn() -> bool>,
    command: bool,
}

impl InvocationPolicy<'_> {
    fn immediate_or_local(wait: bool) -> Self {
        Self {
            wait,
            deadline: None,
            authorize: None,
            command: false,
        }
    }

    fn check_authorization(
        authorize: Option<&dyn Fn() -> bool>,
        context: &CallContext,
    ) -> Result<(), ToolFailure> {
        if authorize.is_some_and(|check| !check()) {
            // The live grant check can itself observe cancellation.
            return Err(if context.is_cancelled() {
                ToolFailure::External("Request cancelled before dispatch.")
            } else {
                ToolFailure::PermissionRequired
            });
        }
        Ok(())
    }

    fn check_deadline(self) -> Result<(), ToolFailure> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(ToolFailure::External(
                "Yesko execution is busy. Command was not started before the admission deadline. Another command or edit is still running; run long commands as background jobs.",
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Registry {
    tools: BTreeMap<String, Tool>,
    session: Option<SessionBinding>,
    shared_gate: Option<Arc<Gate>>,
    activity: Option<(Arc<Ledger>, Route)>,
    instructions: Option<&'static str>,
    pub(crate) grouped_tools: bool,
}
impl Registry {
    pub fn new() -> Self {
        Self::default()
    }
    pub(crate) fn with_shared_gate(gate: Option<Arc<Gate>>) -> Self {
        Self {
            shared_gate: gate,
            ..Self::default()
        }
    }
    pub(crate) fn with_activity(mut self, activity: Option<Arc<Ledger>>, route: Route) -> Self {
        self.activity = activity.map(|ledger| (ledger, route));
        self
    }
    pub(crate) fn with_instructions(mut self, instructions: &'static str) -> Self {
        self.instructions = Some(instructions);
        self
    }
    pub(crate) fn retain_tools(&mut self, allowed: &[&str]) {
        self.tools
            .retain(|name, _| allowed.contains(&name.as_str()));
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
    pub(crate) fn bind_session(&mut self, session: SessionBinding) -> Result<(), &'static str> {
        if self.session.is_some() {
            return Err("session already bound");
        }
        self.session = Some(session);
        Ok(())
    }
    fn visible(&self) -> impl Iterator<Item = (&String, &Tool)> {
        self.tools.iter().filter(|(name, _)| {
            self.session
                .as_ref()
                .is_none_or(|session| session.permits(name))
        })
    }
    pub(crate) fn descriptors(&self) -> Vec<Value> {
        self.visible()
            .map(|(_, tool)| tool.descriptor.clone())
            .collect()
    }
    /// Trusted ingress only; remote must separately authorize its own grant.
    #[cfg(test)]
    pub(crate) fn invoke_tool(
        &self,
        name: &str,
        args: Value,
        cancelled: Arc<AtomicBool>,
    ) -> Result<Value, ToolFailure> {
        self.invoke_tool_for_identity(name, args, cancelled, None, None, Duration::ZERO)
    }
    pub(crate) fn invoke_tool_for_identity(
        &self,
        name: &str,
        args: Value,
        cancelled: Arc<AtomicBool>,
        remote_identity: Option<yesko_core::auth::session::SessionIdentity>,
        authorize: Option<&dyn Fn() -> bool>,
        timeout: Duration,
    ) -> Result<Value, ToolFailure> {
        // Never wait after a remote grant check unless the trusted caller
        // supplies a live reauthorization callback. Only synchronous command
        // admission gets a short, bounded wait; no effect is retried.
        let deadline = (name == "run_command" && authorize.is_some())
            .then(|| Instant::now() + REMOTE_COMMAND_WAIT.min(timeout));
        self.invoke_with_policy(
            name,
            args,
            &CallContext {
                cancelled,
                shutdown: None,
                remote_identity,
            },
            InvocationPolicy {
                wait: deadline.is_some(),
                deadline,
                authorize,
                command: false,
            },
        )
    }
    #[cfg(test)]
    fn acquire(
        &self,
        read_only: bool,
        context: &CallContext,
        wait: bool,
    ) -> Result<Option<Held<'_>>, ToolFailure> {
        self.acquire_with_policy(
            read_only,
            context,
            InvocationPolicy::immediate_or_local(wait),
        )
    }
    fn acquire_with_policy(
        &self,
        read_only: bool,
        context: &CallContext,
        policy: InvocationPolicy<'_>,
    ) -> Result<Option<Held<'_>>, ToolFailure> {
        let Some(gate) = &self.shared_gate else {
            return Ok(None);
        };
        // On first contention, deny expired/revoked grants promptly rather
        // than spending their entire admission budget. Check again under the
        // acquired gate immediately before dispatch.
        let mut waiting_authorize = policy.authorize;
        loop {
            if context.is_cancelled() {
                return Err(ToolFailure::PossiblyCompleted);
            }
            policy.check_deadline()?;
            let acquired = if policy.command {
                let turn = match gate.commands.try_lock() {
                    Ok(turn) => Some(turn),
                    // The lock guards no data, so a poisoned one is usable.
                    Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
                    Err(TryLockError::WouldBlock) => None,
                };
                match turn {
                    Some(turn) => gate
                        .try_read()
                        .map(|read| Held::Command(turn, read))
                        .map_err(map_try_lock),
                    None => Err(LockFailure::Busy),
                }
            } else if read_only {
                gate.try_read().map(Held::Read).map_err(map_try_lock)
            } else {
                gate.try_write().map(Held::Write).map_err(map_try_lock)
            };
            match acquired {
                Ok(held) => return Ok(Some(held)),
                Err(LockFailure::Poisoned) => return Err(ToolFailure::Backend),
                Err(LockFailure::Busy) if !policy.wait => {
                    return Err(ToolFailure::External("Yesko execution is busy."));
                }
                Err(LockFailure::Busy) => {
                    InvocationPolicy::check_authorization(waiting_authorize.take(), context)?;
                    let poll = Duration::from_millis(5);
                    std::thread::sleep(policy.deadline.map_or(poll, |deadline| {
                        poll.min(deadline.saturating_duration_since(Instant::now()))
                    }));
                }
            }
        }
    }
    fn invoke(
        &self,
        name: &str,
        args: Value,
        context: &CallContext,
        wait: bool,
    ) -> Result<Value, ToolFailure> {
        self.invoke_with_policy(
            name,
            args,
            context,
            InvocationPolicy::immediate_or_local(wait),
        )
    }
    fn invoke_with_policy(
        &self,
        name: &str,
        args: Value,
        context: &CallContext,
        policy: InvocationPolicy<'_>,
    ) -> Result<Value, ToolFailure> {
        let tool = self.tools.get(name).ok_or(ToolFailure::InvalidArguments)?;
        let measurement = self
            .activity
            .as_ref()
            .and_then(|(activity, route)| activity.begin(name, *route));
        let result = self.invoke_registered(tool, name, args, context, policy);
        if let Some(measurement) = measurement {
            let outcome = match &result {
                Ok(value) if value.get("isError").and_then(Value::as_bool) == Some(true) => {
                    Outcome::Failed
                }
                Ok(_) => Outcome::Succeeded,
                Err(ToolFailure::PermissionRequired) => Outcome::Blocked,
                Err(ToolFailure::PossiblyCompleted | ToolFailure::DirectoriesPartiallyCreated) => {
                    Outcome::Interrupted
                }
                Err(_) => Outcome::Failed,
            };
            measurement.finish(outcome);
        }
        result
    }
    fn invoke_registered(
        &self,
        tool: &Tool,
        name: &str,
        args: Value,
        context: &CallContext,
        policy: InvocationPolicy<'_>,
    ) -> Result<Value, ToolFailure> {
        if context.is_cancelled() {
            return Err(ToolFailure::PossiblyCompleted);
        }
        (tool.validate)(&args)?;
        let _guard = if tool.job_observation {
            None
        } else {
            self.acquire_with_policy(
                tool.is_read_only(),
                context,
                InvocationPolicy {
                    command: tool.command_access,
                    ..policy
                },
            )?
        };
        // Authorization is repeated after acquisition (including on the
        // independently bounded observation lane), never only before waiting.
        InvocationPolicy::check_authorization(policy.authorize, context)?;
        // The pinned workspace identity is checked after the live OAuth
        // callback, which can itself wait on issuer synchronization.
        if let Some(session) = &self.session {
            session.authorize(name, &args)?;
        }
        if context.is_cancelled() {
            return Err(ToolFailure::PossiblyCompleted);
        }
        policy.check_deadline()?;
        let value = (tool.handler)(args, context)?;
        if self
            .session
            .as_ref()
            .is_some_and(|session| !session.permits(name))
        {
            return Err(ToolFailure::PermissionRequired);
        }
        if context.is_cancelled() {
            return Err(ToolFailure::PossiblyCompleted);
        }
        if !value.get("content").is_some_and(Value::is_array) {
            return Err(ToolFailure::Backend);
        }
        Ok(value)
    }
}

// One immutable registry per connection. Revalidate the exact visible set on
// every request, including expiration, revocation and workspace replacement.
// Reuse only the encoded result, never a request ID or authorization decision.
struct Connection<'a> {
    phase: Phase,
    registry: &'a Registry,
    catalog: Option<EncodedCatalog<'a>>,
}

struct EncodedCatalog<'a> {
    names: Vec<&'a str>,
    grouped: bool,
    modern: bool,
    bytes: Vec<u8>,
}

impl Connection<'_> {
    fn list<W: Write>(
        &mut self,
        writer: &Mutex<&mut W>,
        id: &Value,
        modern: bool,
        native: bool,
    ) -> io::Result<()> {
        let grouped = self.registry.grouped_tools && !native;
        let names: Vec<_> = self
            .registry
            .visible()
            .map(|(name, _)| name.as_str())
            .collect();
        if self.catalog.as_ref().is_none_or(|cached| {
            cached.modern != modern || cached.grouped != grouped || cached.names != names
        }) {
            let descriptors = names
                .iter()
                .map(|name| self.registry.tools[*name].descriptor.clone())
                .collect();
            let tools = crate::grouped::catalog(grouped, descriptors);
            let body = if modern {
                modern_mcp::list_result(tools)
            } else {
                modern_mcp::tool_list(tools)
            };
            self.catalog = Some(EncodedCatalog {
                names,
                grouped,
                modern,
                bytes: serde_json::to_vec(&body).map_err(io::Error::other)?,
            });
        }
        let cached = self.catalog.as_ref().expect("catalog built above");
        let mut out = writer.lock().map_err(|_| poisoned())?;
        out.write_all(br#"{"jsonrpc":"2.0","id":"#)?;
        serde_json::to_writer(&mut **out, id).map_err(io::Error::other)?;
        out.write_all(br#","result":"#)?;
        out.write_all(&cached.bytes)?;
        out.write_all(b"}\n")?;
        out.flush()
    }
}

fn error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}
pub(crate) fn initialize_result(params: &Value, instructions: &str) -> Option<Value> {
    let requested = params.get("protocolVersion")?.as_str()?;
    let info = params.get("clientInfo")?;
    info.get("name")?.as_str()?;
    info.get("version")?.as_str()?;
    if !params.get("capabilities").is_some_and(Value::is_object) {
        return None;
    }
    let protocol = if PROTOCOLS.contains(&requested) {
        requested
    } else {
        PROTOCOLS[0]
    };
    Some(json!({
        "protocolVersion": protocol,
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {"name": "Yesko", "version": env!("CARGO_PKG_VERSION")},
        "instructions": instructions
    }))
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
    read_only: bool,
    modern: bool,
    context: CallContext,
}
type Pending = Mutex<HashMap<String, Arc<AtomicBool>>>;

fn execute_work<W: Write>(
    work: Work,
    registry: &Registry,
    pending: &Pending,
    writer: &Mutex<&mut W>,
) -> io::Result<()> {
    let value = (!work.context.is_cancelled()).then(|| {
        let outcome = registry.invoke(&work.name, work.args, &work.context, true);
        let value = outcome.unwrap_or_else(ToolFailure::result);
        if work.modern {
            modern_mcp::complete(value)
        } else {
            value
        }
    });
    // Linearize completion against cancellation. No automatic replay.
    let mut active = pending.lock().map_err(|_| poisoned())?;
    active.remove(&work.key);
    let response = if let Some(value) = value.filter(|_| !work.context.is_cancelled()) {
        result(work.id, value)
    } else {
        // A request the client cancelled gets no reply. One stopped by a
        // daemon shutdown still does on the legacy protocol.
        if work.modern || work.context.cancelled.load(Ordering::Acquire) {
            return Ok(());
        }
        error(
            work.id,
            -32800,
            "Request cancelled; inspect state before retrying a change",
        )
    };
    send(writer, &response)
}

/// `commands` serialises foreground commands, which hold only the read side
/// so that they do not lock other sessions out of reading.
#[derive(Debug, Default)]
pub(crate) struct Gate {
    access: RwLock<()>,
    commands: Mutex<()>,
}
impl Gate {
    pub(crate) fn new(_: ()) -> Self {
        Self {
            access: RwLock::new(()),
            commands: Mutex::new(()),
        }
    }
}
impl std::ops::Deref for Gate {
    type Target = RwLock<()>;
    fn deref(&self) -> &Self::Target {
        &self.access
    }
}
enum LockFailure {
    Busy,
    Poisoned,
}
fn map_try_lock<T>(error: TryLockError<T>) -> LockFailure {
    match error {
        TryLockError::Poisoned(_) => LockFailure::Poisoned,
        TryLockError::WouldBlock => LockFailure::Busy,
    }
}
#[allow(dead_code)]
enum Held<'a> {
    Read(RwLockReadGuard<'a, ()>),
    Write(RwLockWriteGuard<'a, ()>),
    Command(std::sync::MutexGuard<'a, ()>, RwLockReadGuard<'a, ()>),
}

/// Fixed pool: reads run concurrently, any other tool runs exclusively. The gate is taken
/// under the queue lock, so tools start in arrival order and a change waits for earlier work.
fn worker<W: Write + Send>(
    queue: &Mutex<mpsc::Receiver<Work>>,
    gate: &Gate,
    registry: &Registry,
    pending: &Pending,
    writer: &Mutex<&mut W>,
) -> io::Result<()> {
    loop {
        let (work, _held) = {
            let rx = queue.lock().map_err(|_| poisoned())?;
            let Ok(work) = rx.recv() else {
                return Ok(());
            };
            let held = if work.read_only {
                Held::Read(gate.read().map_err(|_| poisoned())?)
            } else {
                Held::Write(gate.write().map_err(|_| poisoned())?)
            };
            (work, held)
        };
        execute_work(work, registry, pending, writer)?;
    }
}

fn worker_pool<W: Write + Send>(
    queue: mpsc::Receiver<Work>,
    registry: &Registry,
    pending: &Pending,
    writer: &Mutex<&mut W>,
) -> io::Result<()> {
    let queue = Mutex::new(queue);
    let gate = Gate::new(());
    std::thread::scope(|pool| {
        let handles: Vec<_> = (0..WORKERS)
            .map(|_| pool.spawn(|| worker(&queue, &gate, registry, pending, writer)))
            .collect();
        let mut first = Ok(());
        for handle in handles {
            let r = handle
                .join()
                .map_err(|_| io::Error::other("MCP tool worker panicked"))
                .and_then(|r| r);
            if first.is_ok() {
                first = r;
            }
        }
        first
    })
}

fn dispatch<W: Write>(
    msg: Value,
    connection: &mut Connection<'_>,
    pending: &Pending,
    tx: &mpsc::SyncSender<Work>,
    writer: &Mutex<&mut W>,
    shutdown: Option<&Arc<AtomicBool>>,
) -> io::Result<()> {
    let registry = connection.registry;
    let phase = &mut connection.phase;
    let invalid = || error(Value::Null, -32600, "Invalid Request");
    // Requests and notifications cannot also be response envelopes.
    // Match the core contract envelope check before any dispatch.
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
    let instructions = if registry.grouped_tools {
        crate::grouped::INSTRUCTIONS
    } else {
        registry.instructions.unwrap_or(LOCAL_INSTRUCTIONS)
    };
    let modern_call = if modern_mcp::is_candidate(method, params) {
        match modern_mcp::parse(method, params) {
            Ok(modern_mcp::Request::Discover) => {
                let found = modern_mcp::discover_result(instructions);
                return send(writer, &modern_mcp::reply(id, found));
            }
            Ok(modern_mcp::Request::List) => {
                return connection.list(writer, &id, true, false);
            }
            Ok(modern_mcp::Request::Call { name, args }) => Some((name, args)),
            Err(fault) => return send(writer, &fault.reply(id)),
        }
    } else {
        None
    };
    let modern = modern_call.is_some();
    let bad_params = || error(id.clone(), -32602, "Invalid params");
    let reply = match method {
        "ping" => result(id.clone(), json!({})),
        "initialize" if *phase == Phase::New => {
            let Some(p) = params else {
                return send(writer, &bad_params());
            };
            let Some(reply) = initialize_result(p, instructions) else {
                return send(writer, &bad_params());
            };
            *phase = Phase::Initializing;
            result(id.clone(), reply)
        }
        "initialize" => error(id.clone(), -32600, "Already initialized"),
        _ if !modern && *phase != Phase::Ready => {
            error(id.clone(), -32002, "Server not initialized")
        }
        "tools/list" => {
            if params.and_then(|p| p.get("cursor")).is_some() {
                bad_params()
            } else {
                // Local daemon probes and one-shot clients inspect native IDs.
                let native = params.is_some_and(|p| p["_meta"]["yesko/nativeTools"] == true);
                return connection.list(writer, &id, false, native);
            }
        }
        "tools/call" => {
            let (name, mut args) = if let Some(call) = modern_call {
                call
            } else {
                let Some(p) = params else {
                    return send(writer, &bad_params());
                };
                let Some(name) = p.get("name").and_then(Value::as_str) else {
                    return send(writer, &bad_params());
                };
                let args = p.get("arguments").cloned().unwrap_or_else(|| json!({}));
                if !args.is_object() {
                    return send(writer, &bad_params());
                }
                (name.to_owned(), args)
            };
            let Some(target) = crate::grouped::resolve(registry.grouped_tools, &name, &mut args)
            else {
                return send(writer, &bad_params());
            };
            let Some(tool) = registry.tools.get(target) else {
                return send(writer, &error(id, -32602, "Unknown tool"));
            };
            let read_only = tool.is_read_only();
            let name = if target == name {
                name
            } else {
                target.to_owned()
            };
            let busy_code = if modern { -32603 } else { -32000 };
            let flag = Arc::new(AtomicBool::new(false));
            let mut active = pending.lock().map_err(|_| poisoned())?;
            if active.len() >= MAX_PENDING {
                return send(writer, &error(id, busy_code, "Server busy"));
            }
            active.insert(key.clone(), flag.clone());
            let work = Work {
                id: id.clone(),
                key: key.clone(),
                name,
                args,
                read_only,
                modern,
                context: CallContext {
                    cancelled: flag,
                    shutdown: shutdown.cloned(),
                    remote_identity: None,
                },
            };
            if tx.try_send(work).is_err() {
                active.remove(&key);
                return send(writer, &error(id, busy_code, "Server unavailable"));
            }
            return Ok(());
        }
        _ => error(id.clone(), -32601, "Method not found"),
    };
    send(writer, &reply)
}

/// Run a session until EOF. Input is newline-delimited UTF-8 JSON (not LSP framing).
/// A fixed worker pool runs read-only tools concurrently and every other tool exclusively and in
/// arrival order; the reader remains available for cancellation.
/// Use stdout exclusively for protocol frames; handlers must not print to stdout.
pub fn serve<R: BufRead, W: Write + Send>(
    reader: R,
    writer: &mut W,
    registry: &Registry,
) -> io::Result<()> {
    serve_until_shutdown(reader, writer, registry, None)
}

pub(crate) fn serve_until_shutdown<R: BufRead, W: Write + Send>(
    mut reader: R,
    writer: &mut W,
    registry: &Registry,
    shutdown: Option<&Arc<AtomicBool>>,
) -> io::Result<()> {
    let writer = Mutex::new(writer);
    let pending = Pending::default();
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::sync_channel(MAX_PENDING);
        let handle = scope.spawn(|| worker_pool(rx, registry, &pending, &writer));
        let mut connection = Connection {
            phase: Phase::New,
            registry,
            catalog: None,
        };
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
                            dispatch(message, &mut connection, &pending, &tx, &writer, shutdown)?
                        }
                        Err(_) => send(&writer, &error(Value::Null, -32700, "Parse error"))?,
                    },
                }
            }
        })();
        if read_result.is_err() || shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            if let Ok(active) = pending.lock() {
                for flag in active.values() {
                    flag.store(true, Ordering::Release);
                }
            }
        }
        drop(tx);
        // A daemon shim can half-close stdin while keeping its reply socket
        // open. Release the reader normally; queued calls keep observing the
        // daemon stop flag while the dispatcher waits for them to drain.
        drop(reader);
        let worker_result = handle
            .join()
            .map_err(|_| io::Error::other("MCP worker panicked"))?;
        read_result.and(worker_result)
    })
}

#[cfg(test)]
#[path = "dispatch_parallel_tests.rs"]
mod parallel_dispatch_tests;

#[cfg(test)]
mod session_core_tests {
    use super::*;
    use crate::read_capabilities::capability;
    use std::{io::Cursor, sync::atomic::AtomicUsize};
    use yesko_core::auth::session::{Principal, Scope, SessionGrant, SessionIdentity};

    #[test]
    fn bound_grant_filters_discovery_and_invokes_exactly_once() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let scope = Scope::new(root, "yesko.local.stdio").unwrap();
        let identity =
            SessionIdentity::new(Principal::local("fixture").unwrap(), "fixture-session").unwrap();
        let grant = SessionGrant::new(
            identity.clone(),
            scope.clone(),
            [
                capability("read_file").unwrap(),
                capability("search_stop").unwrap(),
            ],
            f64::MAX,
        )
        .unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let validations = Arc::new(AtomicUsize::new(0));
        let mut registry = Registry::new();
        for (name, readonly) in [
            ("read_file", true),
            ("list_files", true),
            ("search_stop", false),
        ] {
            let hits = hits.clone();
            let validations = validations.clone();
            registry.register(Tool::new(
                json!({"name":name,"inputSchema":{"type":"object"},"annotations":{"readOnlyHint":readonly}}),
                move |args| { validations.fetch_add(1,Ordering::SeqCst); if args == &json!({}) {Ok(())} else {Err(ToolFailure::InvalidArguments)} },
                move |_,_| {hits.fetch_add(1,Ordering::SeqCst);Ok(json!({"content":[{"type":"text","text":"fixture"}]}))}
            ).unwrap()).unwrap();
        }
        registry
            .bind_session(SessionBinding::new(identity, scope, grant))
            .unwrap();
        let names: Vec<_> = registry
            .descriptors()
            .into_iter()
            .map(|d| d["name"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(names, ["read_file", "search_stop"]);
        let flag = || Arc::new(AtomicBool::new(false));
        assert!(registry
            .invoke_tool("list_files", json!({}), flag())
            .is_err());
        assert!(registry
            .invoke_tool("read_file", json!({"unexpected":1}), flag())
            .is_err());
        assert!(registry
            .invoke_tool("read_file", json!({}), Arc::new(AtomicBool::new(true)))
            .is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        let expected = registry
            .invoke_tool("read_file", json!({}), flag())
            .unwrap();
        let mut output = Vec::new();
        let requests = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"fixture","version":"1"},"capabilities":{}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_files","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"search_stop","arguments":{}}}),
        ].map(|v|format!("{v}\n")).concat();
        serve(Cursor::new(requests), &mut output, &registry).unwrap();
        let rows: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        let reply = |id| rows.iter().find(|v| v["id"] == id).unwrap();
        assert_eq!(reply(1)["result"]["instructions"], LOCAL_INSTRUCTIONS);
        assert_eq!(reply(2)["result"]["tools"], json!(registry.descriptors()));
        assert_eq!(reply(3)["result"], expected);
        assert_eq!(reply(4)["result"]["isError"], true);
        assert_eq!(reply(5)["result"], expected);
        assert_eq!(hits.load(Ordering::SeqCst), 3);
        assert_eq!(validations.load(Ordering::SeqCst), 6);
    }

    #[test]
    fn cached_list_tracks_scope_protocol_and_request_id() {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let registry = crate::server::build_local_registry(crate::server::ServerConfig::local(
            workspace.clone(),
        ))
        .unwrap();
        let mut connection = Connection {
            registry: &registry,
            phase: Phase::Ready,
            catalog: None,
        };
        let mut output = Vec::new();
        let writer = Mutex::new(&mut output);
        for id in [json!(1), json!("escaped\"\n")] {
            connection.list(&writer, &id, false, false).unwrap();
        }
        connection.list(&writer, &json!(3), true, false).unwrap();
        std::fs::rename(&workspace, root.path().join("moved")).unwrap();
        std::fs::create_dir(&workspace).unwrap();
        connection.list(&writer, &json!(4), true, false).unwrap();
        let rows: Vec<Value> = serde_json::Deserializer::from_slice(&output)
            .into_iter()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[1]["id"], "escaped\"\n");
        assert_eq!(rows[0]["result"], rows[1]["result"]);
        assert!(rows[0]["result"]["ttlMs"].is_null());
        assert_eq!(rows[2]["result"]["ttlMs"], 0);
        assert!(!rows[2]["result"]["tools"].as_array().unwrap().is_empty());
        assert_eq!(rows[3]["result"]["tools"], json!([]));
    }

    #[test]
    fn expired_revoked_and_mismatched_grants_deny_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let scope = Scope::new(root.clone(), "yesko.local.stdio").unwrap();
        let identity =
            SessionIdentity::new(Principal::local("fixture").unwrap(), "session").unwrap();
        for variant in 0..4 {
            let grant = SessionGrant::new(
                identity.clone(),
                scope.clone(),
                [capability("read_file").unwrap()],
                if variant == 0 { 1.0 } else { f64::MAX },
            )
            .unwrap();
            if variant == 1 {
                grant.revoke();
            }
            let subject = if variant == 2 {
                SessionIdentity::new(Principal::local("other").unwrap(), "session").unwrap()
            } else {
                identity.clone()
            };
            let bound_scope = if variant == 3 {
                Scope::new(root.clone(), "other-resource").unwrap()
            } else {
                scope.clone()
            };
            let mut registry = Registry::new();
            registry.register(Tool::new(json!({"name":"read_file","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}), |_|Ok(()), |_,_|panic!("denied grant executed handler")).unwrap()).unwrap();
            registry
                .bind_session(SessionBinding::new(subject, bound_scope, grant))
                .unwrap();
            assert!(registry.descriptors().is_empty());
            assert_eq!(
                registry.invoke_tool("read_file", json!({}), Arc::new(AtomicBool::new(false))),
                Err(ToolFailure::PermissionRequired)
            );
        }
    }
}

#[cfg(test)]
mod daemon_gate_tests {
    use super::*;

    #[test]
    fn half_closed_session_drains_normally_but_cancels_queued_effect_on_daemon_stop() {
        use std::{
            io::{BufReader, Cursor, Read},
            sync::atomic::AtomicUsize,
        };
        const REQUESTS: &str = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"fixture","version":"1"},"capabilities":{}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"probe","arguments":{}}}"#,
            "\n",
        );

        struct DrainReader {
            input: Cursor<&'static [u8]>,
            drained: mpsc::SyncSender<()>,
        }

        impl Read for DrainReader {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                self.input.read(bytes)
            }
        }

        impl Drop for DrainReader {
            fn drop(&mut self) {
                let _ = self.drained.send(());
            }
        }

        for stopping in [false, true] {
            let gate = Arc::new(Gate::new(()));
            let stop = Arc::new(AtomicBool::new(false));
            let calls = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&calls);
            let mut registry = Registry::with_shared_gate(Some(Arc::clone(&gate)));
            registry
                .register(
                    Tool::new(
                        json!({"name": "probe", "inputSchema": {"type": "object"}}),
                        |_| Ok(()),
                        move |_, _| {
                            count.fetch_add(1, Ordering::Relaxed);
                            Ok(json!({"content": []}))
                        },
                    )
                    .unwrap(),
                )
                .unwrap();
            let blocker = gate.write().unwrap();
            let (drained, ready) = mpsc::sync_channel(1);
            let input = BufReader::new(DrainReader {
                input: Cursor::new(REQUESTS.as_bytes()),
                drained,
            });
            let bytes = std::thread::scope(|scope| {
                let session = scope.spawn(|| {
                    let mut output = Vec::new();
                    serve_until_shutdown(input, &mut output, &registry, Some(&stop)).unwrap();
                    output
                });
                // The reader drops after EOF was processed, but the effect
                // remains queued behind another daemon session's gate.
                let finished_reading = ready.recv_timeout(Duration::from_secs(5));
                stop.store(stopping, Ordering::Release);
                drop(blocker);
                finished_reading.expect("EOF processed before the queued effect drains");
                session.join().unwrap()
            });

            let frames: Vec<Value> = std::str::from_utf8(&bytes)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(frames.len(), 2);
            assert_eq!(frames[1]["id"], 2);
            if stopping {
                assert_eq!(calls.load(Ordering::Relaxed), 0);
                assert_eq!(frames[1]["error"]["code"], -32800);
            } else {
                assert_eq!(calls.load(Ordering::Relaxed), 1);
                assert_eq!(frames[1]["result"]["content"], json!([]));
            }
        }
    }

    #[test]
    fn a_running_command_blocks_commands_and_edits_but_not_readers() {
        let registry = Registry::with_shared_gate(Some(Arc::new(Gate::new(()))));
        let context = CallContext {
            cancelled: Arc::new(AtomicBool::new(false)),
            shutdown: None,
            remote_identity: None,
        };
        let command = || InvocationPolicy {
            command: true,
            ..InvocationPolicy::immediate_or_local(false)
        };
        let running = registry
            .acquire_with_policy(false, &context, command())
            .unwrap();
        assert!(registry.acquire(true, &context, false).is_ok());
        assert!(registry.acquire(false, &context, false).is_err());
        assert!(registry
            .acquire_with_policy(false, &context, command())
            .is_err());
        drop(running);
        assert!(registry
            .acquire_with_policy(false, &context, command())
            .is_ok());
    }

    #[test]
    fn registries_share_readers_and_serialise_effects_without_web_waiting() {
        let gate = Arc::new(Gate::new(()));
        let local = Registry::with_shared_gate(Some(Arc::clone(&gate)));
        let web = Registry::with_shared_gate(Some(gate));
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = CallContext {
            cancelled: Arc::clone(&cancel),
            shutdown: None,
            remote_identity: None,
        };

        let read_a = local.acquire(true, &ctx, false).unwrap().unwrap();
        let read_b = web.acquire(true, &ctx, false).unwrap().unwrap();
        assert!(matches!(
            web.acquire(false, &ctx, false),
            Err(ToolFailure::External("Yesko execution is busy."))
        ));
        drop(read_a);
        drop(read_b);
        let change = local.acquire(false, &ctx, false).unwrap().unwrap();
        assert!(matches!(
            web.acquire(true, &ctx, false),
            Err(ToolFailure::External("Yesko execution is busy."))
        ));
        cancel.store(true, Ordering::Release);
        assert!(matches!(
            web.acquire(true, &ctx, true),
            Err(ToolFailure::PossiblyCompleted)
        ));
        drop(change);
    }
}

#[cfg(test)]
mod modern_stdio_tests {
    use super::*;
    use std::{
        io::{BufReader, Cursor, Read},
        sync::atomic::AtomicUsize,
    };

    struct DrainReader(Cursor<Vec<u8>>, mpsc::SyncSender<()>);

    impl Read for DrainReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Drop for DrainReader {
        fn drop(&mut self) {
            let _ = self.1.send(());
        }
    }

    fn modern_call(id: u64) -> Value {
        json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {
                "_meta": {
                    (modern_mcp::VERSION_KEY): modern_mcp::VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
                "name": "probe",
            },
        })
    }

    fn cancel(id: u64) -> Value {
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id}})
    }

    #[test]
    fn modern_stdio_calls_are_stateless_and_cancel_without_reply() {
        let gate = Arc::new(Gate::new(()));
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let mut registry = Registry::with_shared_gate(Some(Arc::clone(&gate)));
        registry
            .register(
                Tool::new(
                    json!({"name": "probe", "inputSchema": {"type": "object"}}),
                    |_| Ok(()),
                    move |_, _| {
                        count.fetch_add(1, Ordering::Relaxed);
                        Ok(json!({"content": [{"type": "text", "text": "called"}]}))
                    },
                )
                .unwrap(),
            )
            .unwrap();

        let mut malformed = modern_call(2);
        malformed["params"]["_meta"]
            .as_object_mut()
            .unwrap()
            .remove("io.modelcontextprotocol/clientCapabilities");
        let messages = [
            modern_call(1), // no discover or legacy initialize
            malformed,
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18",
                "clientInfo": {"name": "fixture", "version": "1"},
                "capabilities": {},
            }}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "probe"}}),
            cancel(5),
            modern_call(6),
            cancel(6),
        ];
        let mut data = Vec::new();
        for message in messages {
            serde_json::to_writer(&mut data, &message).unwrap();
            data.push(b'\n');
        }
        let (send, ready) = mpsc::sync_channel(1);
        let reader = BufReader::new(DrainReader(Cursor::new(data), send));
        let blocker = gate.write().unwrap();
        let bytes = std::thread::scope(|scope| {
            let session = scope.spawn(|| {
                let mut out = Vec::new();
                serve(reader, &mut out, &registry).unwrap();
                out
            });
            let received = ready.recv_timeout(Duration::from_secs(5));
            drop(blocker);
            received.expect("requests and cancellation read before effects drain");
            session.join().unwrap()
        });
        let replies: BTreeMap<u64, Value> = std::str::from_utf8(&bytes)
            .unwrap()
            .lines()
            .map(|line| {
                let frame: Value = serde_json::from_str(line).unwrap();
                (frame["id"].as_u64().unwrap(), frame)
            })
            .collect();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(replies.len(), 4);
        assert_eq!(replies[&1]["result"]["resultType"], "complete");
        assert_eq!(replies[&1]["result"]["content"][0]["text"], "called");
        assert_eq!(replies[&2]["error"]["code"], -32602);
        assert_eq!(replies[&3]["error"]["code"], -32002);
        assert_eq!(replies[&4]["result"]["protocolVersion"], "2025-06-18");
        assert!(replies[&4]["result"].get("resultType").is_none());
        assert!(!replies.contains_key(&5));
        assert!(!replies.contains_key(&6));
    }
}
