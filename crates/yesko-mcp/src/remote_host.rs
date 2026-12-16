//! In-process authenticated read-only MCP request handler.
//! The outer HTTP adapter owns bounded parsing, session routing, headers,
//! real OAuth verification, clocks and transport cancellation. No listener.
use super::*;
use std::sync::{Arc, Mutex};

const PROTOCOLS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_REQUEST_IDS: usize = 4096;

#[derive(Debug)]
pub enum Reply {
    Json(Value),
    NoContent,
}

/// Implement using the trusted shared read registry and its argument validator.
/// Never derive capability effects from caller-controlled tool annotations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendFailure;

pub trait ReadBackend {
    fn validate(&self, name: &str, action: &Action) -> bool;
    fn invoke(
        &self,
        name: &str,
        action: &Action,
        timeout: Duration,
        cancelled: &Arc<AtomicBool>,
    ) -> Result<Value, BackendFailure>;
}

#[derive(PartialEq, Eq)]
enum Phase {
    New,
    Initializing,
    Ready,
}
struct State {
    phase: Phase,
    ids: HashSet<String>,
}

/// One instance per host-owned session-table entry. Never route a session
/// using an identity or workspace supplied inside a tool request.
pub struct RemoteHost {
    policy: HttpPolicy,
    session_id: String,
    scope: Scope,
    grant: SessionGrant,
    registry: ToolRegistry,
    state: Mutex<State>,
}
impl Drop for RemoteHost {
    fn drop(&mut self) {
        self.grant.revoke();
    }
}

fn error(id: Value, code: i32, text: &str) -> Reply {
    Reply::Json(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":text}}))
}
fn result(id: Value, value: Value) -> Reply {
    Reply::Json(json!({"jsonrpc":"2.0","id":id,"result":value}))
}

impl RemoteHost {
    /// Host creates the grant from verified admission and owner-approved scope.
    /// Non-read capabilities are never registered, even if the grant allows them.
    pub fn new(
        policy: HttpPolicy,
        session_id: &str,
        scope: Scope,
        grant: SessionGrant,
        descriptors: Vec<(Value, Capability)>,
    ) -> Result<Self, &'static str> {
        if session_id.is_empty()
            || session_id.len() > 4096
            || session_id.chars().any(char::is_control)
            || scope.resource() != policy.resource.as_str()
        {
            return Err("invalid host session binding");
        }
        let read_only = descriptors
            .into_iter()
            .filter(|(_, cap)| cap.effect() == Effect::Read)
            .collect::<Vec<_>>();
        if read_only.iter().any(|(d, _)| {
            d.get("inputSchema")
                .and_then(|s| s.get("type"))
                .and_then(Value::as_str)
                != Some("object")
        }) {
            return Err("invalid read tool schema");
        }
        let registry = ToolRegistry::new_scoped(read_only)?;
        Ok(Self {
            policy,
            session_id: session_id.into(),
            scope,
            grant,
            registry,
            state: Mutex::new(State {
                phase: Phase::New,
                ids: HashSet::new(),
            }),
        })
    }
    pub fn revoke(&self) {
        self.grant.revoke();
    }

    /// Authentication and grant binding precede protocol dispatch on EVERY request.
    /// Duplicate request IDs are refused for this bounded session, including after
    /// completion. The trusted clock is sampled again at backend dispatch.
    /// No retry or fallback. Create a fresh authenticated session
    /// when the request-ID budget is exhausted.
    pub fn handle(
        &self,
        request: &Request<'_>,
        clock: impl Fn() -> f64,
        verify: impl Fn(&str) -> Option<Claims>,
        allowed: impl Fn(&str) -> bool,
        cancelled: &Arc<AtomicBool>,
        backend: &impl ReadBackend,
    ) -> Result<Reply, Rejection> {
        let now = clock();
        let Admission::Mcp(session) = self.policy.admit(request, now, &verify, &allowed)? else {
            return Err(Rejection::new(404, "not_mcp"));
        };
        let identity = session
            .identity(&self.session_id)
            .map_err(|_| Rejection::new(403, "permission_required"))?;
        self.grant
            .check_session(&identity, &self.scope, now)
            .map_err(|_| Rejection::new(403, "permission_required"))?;
        if cancelled.load(Ordering::Acquire) {
            return Err(Rejection::new(409, "cancelled"));
        }
        // One request at a time per session, no unbounded lock wait.
        let mut state = self
            .state
            .try_lock()
            .map_err(|_| Rejection::new(429, "session_busy"))?;
        let body = &session.body;
        if !body.is_object()
            || body.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || body.get("result").is_some()
            || body.get("error").is_some()
        {
            return Ok(error(Value::Null, -32600, "Invalid Request"));
        }
        let Some(method) = body.get("method").and_then(Value::as_str) else {
            return Ok(error(Value::Null, -32600, "Invalid Request"));
        };
        let params = body.get("params");
        if let Some(id) = body.get("id") {
            if !id.is_string() && id.as_i64().is_none() && id.as_u64().is_none() {
                return Ok(error(Value::Null, -32600, "Invalid Request"));
            }
            let key = id.to_string();
            if key.len() > 512 {
                return Ok(error(Value::Null, -32600, "Invalid Request"));
            }
            if params.is_some_and(|p| !p.is_object()) {
                return Ok(error(id.clone(), -32602, "Invalid params"));
            }
            if state.ids.contains(&key) {
                return Ok(error(id.clone(), -32600, "Duplicate request ID"));
            }
            if state.ids.len() >= MAX_REQUEST_IDS {
                return Err(Rejection::new(429, "session_id_budget_exhausted"));
            }
            state.ids.insert(key);
            let id = id.clone();
            let p = params.cloned().unwrap_or_else(|| json!({}));
            match method {
                "ping" => Ok(result(id, json!({}))),
                "initialize" if state.phase == Phase::New => {
                    let Some(requested) = p.get("protocolVersion").and_then(Value::as_str) else {
                        return Ok(error(id, -32602, "Invalid params"));
                    };
                    let valid_info = p.get("clientInfo").is_some_and(|v| {
                        v.get("name").and_then(Value::as_str).is_some()
                            && v.get("version").and_then(Value::as_str).is_some()
                    });
                    if !valid_info || !p.get("capabilities").is_some_and(Value::is_object) {
                        return Ok(error(id, -32602, "Invalid params"));
                    }
                    let protocol = if PROTOCOLS.contains(&requested) {
                        requested
                    } else {
                        PROTOCOLS[0]
                    };
                    state.phase = Phase::Initializing;
                    Ok(result(
                        id,
                        json!({"protocolVersion":protocol,"capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"Yesko remote read-only","version":"0.3.0"}}),
                    ))
                }
                "initialize" => Ok(error(id, -32600, "Already initialized")),
                _ if state.phase != Phase::Ready => Ok(error(id, -32002, "Server not initialized")),
                "tools/list" => {
                    if p.get("cursor").is_some() {
                        return Ok(error(id, -32602, "Invalid params"));
                    }
                    let tools = self.registry.tools_scoped(
                        &session,
                        &self.session_id,
                        &self.grant,
                        &self.scope,
                        now,
                        &verify,
                        &allowed,
                    );
                    Ok(result(id, json!({"tools":tools})))
                }
                "tools/call" => {
                    let Some(name) = p.get("name").and_then(Value::as_str) else {
                        return Ok(error(id, -32602, "Invalid params"));
                    };
                    let args = p.get("arguments").cloned();
                    if args.as_ref().is_some_and(|v| !v.is_object()) {
                        return Ok(error(id, -32602, "Invalid params"));
                    }
                    let outcome = self.registry.call_scoped(
                        &session,
                        &self.session_id,
                        &self.grant,
                        &self.scope,
                        now,
                        name,
                        args,
                        None,
                        cancelled,
                        &verify,
                        &allowed,
                        |name, action, timeout, cancel| {
                            if action.capability().effect() != Effect::Read
                                || !backend.validate(name, action)
                                || cancel.load(Ordering::Acquire)
                            {
                                return Ok(denied("Invalid arguments or permission required."));
                            }
                            // Revalidate grant and live bearer after backend validation.
                            if !session.reauthorize(clock(), &verify, &allowed)
                                || self
                                    .grant
                                    .authorize(&identity, action, clock(), None)
                                    .is_err()
                                || cancel.load(Ordering::Acquire)
                            {
                                return Ok(denied("Request cancelled or permission required."));
                            }
                            backend.invoke(name, action, timeout, cancelled)
                        },
                    );
                    let value = match outcome {
                        Ok(v) if v.get("content").is_some_and(Value::is_array) => v,
                        _ => denied("Backend operation failed."),
                    };
                    Ok(result(id, value))
                }
                _ => Ok(error(id, -32601, "Method not found")),
            }
        } else {
            // Notifications never invoke tools and never get a JSON-RPC reply.
            if method == "notifications/initialized"
                && state.phase == Phase::Initializing
                && (params.is_none() || params.is_some_and(Value::is_object))
            {
                state.phase = Phase::Ready;
            }
            Ok(Reply::NoContent)
        }
    }
}

/// Concrete backend for the same native read handlers used by stdio.
struct SharedReadBackend {
    scope: Scope,
    registry: crate::dispatch::Registry,
}
impl SharedReadBackend {
    fn new(scope: Scope, image_worker: Option<std::path::PathBuf>) -> Result<Self, &'static str> {
        let root = scope.workspace();
        if root.canonicalize().ok().as_deref() != Some(root) || !root.is_dir() {
            return Err("remote workspace must be a canonical existing directory");
        }
        let mut config = crate::server::ServerConfig::new(root, root);
        if image_worker.is_some() {
            config.image_worker = image_worker;
        }
        let registry = crate::server::build_registry(config)?;
        Ok(Self { scope, registry })
    }
    fn descriptors(&self) -> Result<Vec<(Value, Capability)>, &'static str> {
        self.registry
            .descriptors()
            .into_iter()
            .map(|descriptor| {
                let name = descriptor["name"]
                    .as_str()
                    .ok_or("invalid shared descriptor")?;
                let capability = crate::read_capabilities::read_capability(name)
                    .ok_or("missing shared read capability")?;
                Ok((descriptor, capability))
            })
            .collect()
    }
}
impl ReadBackend for SharedReadBackend {
    fn validate(&self, name: &str, action: &Action) -> bool {
        action.scope() == &self.scope
            && crate::read_capabilities::read_capability(name).as_ref() == Some(action.capability())
            && self.scope.workspace().canonicalize().ok().as_deref() == Some(self.scope.workspace())
    }
    fn invoke(
        &self,
        name: &str,
        action: &Action,
        timeout: Duration,
        cancelled: &Arc<AtomicBool>,
    ) -> Result<Value, BackendFailure> {
        if !self.validate(name, action) {
            return Ok(denied("Permission required."));
        }
        // Cooperative deadline with the same live cancellation flag.
        // Socket bounds and isolation of blocking I/O remain host duties.
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let value = std::thread::scope(|threads| {
            let cancel = Arc::clone(cancelled);
            threads.spawn(move || {
                if matches!(
                    wait.recv_timeout(timeout),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) {
                    cancel.store(true, Ordering::Release);
                }
            });
            let result =
                self.registry
                    .invoke_read_only(name, action.args().clone(), Arc::clone(cancelled));
            drop(done);
            result
        });
        Ok(value.unwrap_or_else(crate::dispatch::ToolFailure::result))
    }
}
/// Authenticated remote request boundary backed by the actual local read core.
/// The trusted transport host still owns authentication, grant issuance and
/// session routing. This type does not start a listener.
pub struct SharedRemoteHost {
    host: RemoteHost,
    backend: SharedReadBackend,
}
impl SharedRemoteHost {
    pub fn new(
        policy: HttpPolicy,
        session_id: &str,
        scope: Scope,
        grant: SessionGrant,
    ) -> Result<Self, &'static str> {
        Self::with_image_worker(policy, session_id, scope, grant, None)
    }
    pub(crate) fn with_image_worker(
        policy: HttpPolicy,
        session_id: &str,
        scope: Scope,
        grant: SessionGrant,
        image_worker: Option<std::path::PathBuf>,
    ) -> Result<Self, &'static str> {
        let backend = SharedReadBackend::new(scope.clone(), image_worker)?;
        let host = RemoteHost::new(policy, session_id, scope, grant, backend.descriptors()?)?;
        Ok(Self { host, backend })
    }
    pub fn revoke(&self) {
        self.host.revoke();
    }
    pub fn handle(
        &self,
        request: &Request<'_>,
        clock: impl Fn() -> f64,
        verify: impl Fn(&str) -> Option<Claims>,
        allowed: impl Fn(&str) -> bool,
        cancelled: &Arc<AtomicBool>,
    ) -> Result<Reply, Rejection> {
        self.host
            .handle(request, clock, verify, allowed, cancelled, &self.backend)
    }
}
