//! In-process authenticated MCP request handler.
//! The outer HTTP adapter owns bounded parsing, session routing, headers,
//! real OAuth verification, clocks and transport cancellation. No listener.
use super::*;
use crate::modern_mcp::{self, Request as ModernRequest};
use crate::server::{web_capability, ServerConfig};
use std::sync::{Arc, Mutex};

const MAX_REQUEST_IDS: usize = 4096;

#[derive(Debug)]
pub enum Reply {
    Json(Value),
    NoContent,
}

/// Implement using the trusted shared registry and its argument validator.
/// Never derive capability effects from caller-controlled tool annotations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendFailure;

pub trait ToolBackend {
    fn validate(&self, name: &str, action: &Action) -> bool;
    fn invoke(
        &self,
        name: &str,
        action: &Action,
        timeout: Duration,
        cancelled: &Arc<AtomicBool>,
    ) -> Result<Value, BackendFailure>;

    /// A backend that waits for admission must reauthorize after acquiring
    /// its reservation, immediately before dispatching a tool.
    fn invoke_authorized(
        &self,
        name: &str,
        action: &Action,
        timeout: Duration,
        cancelled: &Arc<AtomicBool>,
        authorize: &dyn Fn() -> bool,
    ) -> Result<Value, BackendFailure> {
        if !authorize() {
            return Ok(denied("Request cancelled or permission required."));
        }
        self.invoke(name, action, timeout, cancelled)
    }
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
    grouped_tools: bool,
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
    Reply::Json(modern_mcp::reply(id, value))
}

impl RemoteHost {
    /// Host creates the grant from verified admission and owner-approved scope.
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
        if descriptors.iter().any(|(d, _)| {
            d.get("inputSchema")
                .and_then(|s| s.get("type"))
                .and_then(Value::as_str)
                != Some("object")
        }) {
            return Err("invalid tool schema");
        }
        let registry = ToolRegistry::new_scoped(descriptors)?;
        Ok(Self {
            policy,
            session_id: session_id.into(),
            scope,
            grant,
            registry,
            grouped_tools: false,
            state: Mutex::new(State {
                phase: Phase::New,
                ids: HashSet::new(),
            }),
        })
    }
    pub fn revoke(&self) {
        self.grant.revoke();
    }

    fn instructions(&self) -> &'static str {
        if self.grouped_tools {
            crate::grouped::INSTRUCTIONS
        } else {
            crate::dispatch::WEB_INSTRUCTIONS
        }
    }

    /// Same argument/profile checks and backend for both HTTP protocol eras.
    #[allow(clippy::too_many_arguments)]
    fn invoke_scoped_tool(
        &self,
        session: &Session<'_>,
        identity: &SessionIdentity,
        now: f64,
        name: &str,
        args: Option<Value>,
        cancelled: &Arc<AtomicBool>,
        clock: &impl Fn() -> f64,
        verify: &impl Fn(&str) -> Option<Claims>,
        allowed: &impl Fn(&str) -> bool,
        backend: &impl ToolBackend,
    ) -> Value {
        let mut args = args.unwrap_or_else(|| json!({}));
        let Some(name) = crate::grouped::resolve(self.grouped_tools, name, &mut args) else {
            return denied("Invalid arguments.");
        };
        let outcome = self.registry.call_scoped(
            session,
            &self.session_id,
            &self.grant,
            &self.scope,
            now,
            name,
            Some(args),
            cancelled,
            verify,
            allowed,
            |name, action, timeout, cancel| {
                if !backend.validate(name, action) || cancel.load(Ordering::Acquire) {
                    return Ok(denied("Invalid arguments or permission required."));
                }
                // Revalidate grant and live bearer after backend validation;
                // the backend also invokes this immediately before dispatch,
                // after any bounded command admission wait.
                let authorize = || {
                    !cancel.load(Ordering::Acquire)
                        && session.reauthorize(clock(), verify, allowed)
                        && self.grant.authorize(identity, action, clock()).is_ok()
                        && !cancel.load(Ordering::Acquire)
                };
                if !authorize() {
                    return Ok(denied("Request cancelled or permission required."));
                }
                backend.invoke_authorized(name, action, timeout, cancelled, &authorize)
            },
        );
        match outcome {
            Ok(value) if value.get("content").is_some_and(Value::is_array) => value,
            _ => denied("Backend operation failed."),
        }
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
        backend: &impl ToolBackend,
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
                    let Some(reply) = crate::dispatch::initialize_result(&p, self.instructions())
                    else {
                        return Ok(error(id, -32602, "Invalid params"));
                    };
                    state.phase = Phase::Initializing;
                    Ok(result(id, reply))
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
                    Ok(result(
                        id,
                        modern_mcp::tool_list(crate::grouped::catalog(self.grouped_tools, tools)),
                    ))
                }
                "tools/call" => {
                    let Some(name) = p.get("name").and_then(Value::as_str) else {
                        return Ok(error(id, -32602, "Invalid params"));
                    };
                    let args = p.get("arguments").cloned();
                    if args.as_ref().is_some_and(|v| !v.is_object()) {
                        return Ok(error(id, -32602, "Invalid params"));
                    }
                    let value = self.invoke_scoped_tool(
                        &session, &identity, now, name, args, cancelled, &clock, &verify, &allowed,
                        backend,
                    );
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

/// Concrete backend for the same native tool handlers used by stdio.
struct SharedBackend {
    scope: Scope,
    registry: Arc<crate::dispatch::Registry>,
    identity: Option<yesko_core::auth::session::SessionIdentity>,
}
impl SharedBackend {
    fn new(scope: Scope, config: ServerConfig) -> Result<Self, &'static str> {
        let root = scope.workspace();
        if config.root != root
            || root.canonicalize().ok().as_deref() != Some(root)
            || !root.is_dir()
        {
            return Err("remote workspace must be a canonical existing directory");
        }
        let registry = Arc::new(crate::server::build_web_registry(config)?);
        Ok(Self {
            scope,
            registry,
            identity: None,
        })
    }
    fn descriptors(&self) -> Result<Vec<(Value, Capability)>, &'static str> {
        self.registry
            .descriptors()
            .into_iter()
            .map(|descriptor| {
                let name = descriptor["name"]
                    .as_str()
                    .ok_or("invalid shared descriptor")?;
                let capability = web_capability(name).ok_or("missing Web capability")?;
                Ok((descriptor, capability))
            })
            .collect()
    }
}
impl ToolBackend for SharedBackend {
    fn validate(&self, name: &str, action: &Action) -> bool {
        action.scope() == &self.scope
            && web_capability(name).as_ref() == Some(action.capability())
            && self.scope.workspace().canonicalize().ok().as_deref() == Some(self.scope.workspace())
    }
    fn invoke(
        &self,
        name: &str,
        action: &Action,
        timeout: Duration,
        cancelled: &Arc<AtomicBool>,
    ) -> Result<Value, BackendFailure> {
        self.invoke_inner(name, action, timeout, cancelled, None)
    }

    fn invoke_authorized(
        &self,
        name: &str,
        action: &Action,
        timeout: Duration,
        cancelled: &Arc<AtomicBool>,
        authorize: &dyn Fn() -> bool,
    ) -> Result<Value, BackendFailure> {
        self.invoke_inner(name, action, timeout, cancelled, Some(authorize))
    }
}

impl SharedBackend {
    fn invoke_inner(
        &self,
        name: &str,
        action: &Action,
        timeout: Duration,
        cancelled: &Arc<AtomicBool>,
        authorize: Option<&dyn Fn() -> bool>,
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
            let result = self.registry.invoke_tool_for_identity(
                name,
                action.args().clone(),
                Arc::clone(cancelled),
                self.identity.clone(),
                authorize,
                timeout,
            );
            drop(done);
            result
        });
        Ok(value.unwrap_or_else(crate::dispatch::ToolFailure::result))
    }
}
/// Authenticated remote request boundary backed by the shared tool registry.
/// The trusted transport host still owns authentication, grant issuance and
/// session routing. This type does not start a listener.
pub struct SharedRemoteHost {
    host: RemoteHost,
    backend: SharedBackend,
}
impl SharedRemoteHost {
    pub fn new(
        policy: HttpPolicy,
        session_id: &str,
        scope: Scope,
        grant: SessionGrant,
    ) -> Result<Self, &'static str> {
        let config = ServerConfig::local(scope.workspace());
        Self::with_config(policy, session_id, scope, grant, config)
    }
    pub(crate) fn with_config(
        policy: HttpPolicy,
        session_id: &str,
        scope: Scope,
        grant: SessionGrant,
        config: ServerConfig,
    ) -> Result<Self, &'static str> {
        let backend = SharedBackend::new(scope, config)?;
        Self::from_backend(policy, session_id, grant, backend)
    }
    /// The transport may share an already-bound registry for the same
    /// owner-configured scope. No tool or HTTP request selects that registry.
    pub(crate) fn with_registry(
        policy: HttpPolicy,
        session_id: &str,
        scope: Scope,
        grant: SessionGrant,
        registry: Arc<crate::dispatch::Registry>,
    ) -> Result<Self, &'static str> {
        Self::from_backend(
            policy,
            session_id,
            grant,
            SharedBackend {
                scope,
                registry,
                identity: None,
            },
        )
    }
    fn from_backend(
        policy: HttpPolicy,
        session_id: &str,
        grant: SessionGrant,
        mut backend: SharedBackend,
    ) -> Result<Self, &'static str> {
        backend.identity = Some(grant.identity().clone());
        let mut host = RemoteHost::new(
            policy,
            session_id,
            backend.scope.clone(),
            grant,
            backend.descriptors()?,
        )?;
        host.grouped_tools = backend.registry.grouped_tools;
        Ok(Self { host, backend })
    }
    pub fn revoke(&self) {
        self.host.revoke();
    }
    /// Dispatch against an already admitted request and an ephemeral grant.
    /// The legacy phase/ID table is not read or updated here.
    pub(crate) fn handle_modern(
        &self,
        request: ModernRequest,
        session: &Session<'_>,
        clock: impl Fn() -> f64,
        verify: impl Fn(&str) -> Option<Claims>,
        allowed: impl Fn(&str) -> bool,
        cancelled: &Arc<AtomicBool>,
    ) -> Result<Value, Rejection> {
        let now = clock();
        if cancelled.load(Ordering::Acquire) {
            return Err(Rejection::new(408, "cancelled"));
        }
        if !session.reauthorize(now, &verify, &allowed) {
            return Err(self.host.policy.invalid_token());
        }
        let identity = session
            .identity(&self.host.session_id)
            .map_err(|_| Rejection::new(403, "permission_required"))?;
        self.host
            .grant
            .check_session(&identity, &self.host.scope, now)
            .map_err(|_| Rejection::new(403, "permission_required"))?;
        let value = match request {
            ModernRequest::Discover => modern_mcp::discover_result(self.host.instructions()),
            ModernRequest::List => modern_mcp::list_result(crate::grouped::catalog(
                self.host.grouped_tools,
                self.host.registry.tools_scoped(
                    session,
                    &self.host.session_id,
                    &self.host.grant,
                    &self.host.scope,
                    now,
                    &verify,
                    &allowed,
                ),
            )),
            ModernRequest::Call { name, args } => {
                modern_mcp::complete(self.host.invoke_scoped_tool(
                    session,
                    &identity,
                    now,
                    &name,
                    Some(args),
                    cancelled,
                    &clock,
                    &verify,
                    &allowed,
                    &self.backend,
                ))
            }
        };
        if cancelled.load(Ordering::Acquire) {
            return Err(Rejection::new(408, "cancelled"));
        }
        // A live revocation must never deliver fresh private results. An
        // operation already dispatched is not retried or implicitly rolled back.
        if !session.reauthorize(clock(), &verify, &allowed) {
            return Err(self.host.policy.invalid_token());
        }
        Ok(value)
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

#[cfg(test)]
#[path = "remote_host_wait_tests.rs"]
mod wait_tests;
