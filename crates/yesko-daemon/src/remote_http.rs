//! Bounded HTTP/1.1 loopback MCP gateway. Issuer is supplied by the trusted
//! owner. Optional static-client OAuth lifecycle is provided by remote_oauth;
//! tunnel deployment and TLS termination remain outside the process.
use crate::http_policy::{
    remote_host::{Reply, SharedRemoteHost},
    Admission, Claims, HttpPolicy, Rejection, Request as PilotRequest, HEADER_TIMEOUT, MAX_BODY,
    MAX_HEADER, MAX_OAUTH_BODY, REQUEST_TIMEOUT, TOOLS_SCOPE, TOOL_TIMEOUT,
};
use crate::server::{build_web_registry, web_capability, ServerConfig};
use crate::{
    activity::Ledger,
    dispatch::{Gate, Registry},
};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    header::{HeaderName, HeaderValue},
    server::conn::http1,
    service::service_fn,
    HeaderMap, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpListener, sync::Semaphore, task::JoinSet, time::timeout};
use yesko_core::auth::{
    admission::McpAdmission,
    grants::OAuth,
    session::{Capability, Scope, SessionGrant},
};

#[path = "remote_modern.rs"]
mod remote_modern;
#[path = "remote_oauth.rs"]
mod remote_oauth;
#[path = "remote_utcp.rs"]
mod remote_utcp;
pub use remote_oauth::{
    owner_arm_pairing, owner_decide, owner_decide_reviewed, owner_disarm_pairing,
    owner_pairing_active, owner_pending, OwnerPairing, OwnerRequest, WebConfig,
};
pub(crate) use remote_oauth::{valid_owner_request_id, verify_owner_issuer_binding};

/// Open sockets. Higher than the worker limit so idle or slow peers cannot
/// take every slot.
const MAX_CONNECTIONS: usize = 64;
const MAX_WORKERS: usize = 8;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(200);
const OVERLOAD_READ_TIMEOUT: Duration = Duration::from_millis(100);
const OVERLOAD_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_SESSIONS: usize = 32;
const MAX_SESSION_SECONDS: f64 = 300.0;
const SESSION_HEADER: &str = "mcp-session-id";
const PROTOCOL_HEADER: &str = "mcp-protocol-version";
type HttpResponse = Response<Full<Bytes>>;

struct OAuthRequest<'a> {
    method: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    content_type: Option<&'a str>,
    auth_present: bool,
    data: &'a [u8],
}

fn clock() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(f64::NAN)
}

struct Entry {
    host: Arc<SharedRemoteHost>,
    expires: f64,
    protocol: String,
}

pub struct Gateway {
    resource: String,
    server: ServerConfig,
    /// The daemon cohost registry, or one built on first use.
    registry: OnceLock<Arc<Registry>>,
    oauth_scope: String,
    scope: Scope,
    root_identity: crate::session_core::RootIdentity,
    allowed: HashSet<String>,
    capabilities: Vec<Capability>,
    issuer: Arc<Mutex<OAuth>>,
    oauth_routes: Option<remote_oauth::OAuthRoutes>,
    admission: McpAdmission,
    workers: Arc<Semaphore>,
    sessions: Mutex<HashMap<String, Entry>>,
}

fn valid_capabilities(capabilities: &[Capability]) -> bool {
    !capabilities.is_empty()
        && capabilities.len() <= crate::read_capabilities::WEB_TOOL_IDS.len()
        && capabilities
            .iter()
            .all(|cap| web_capability(cap.id()).as_ref() == Some(cap))
        && capabilities
            .iter()
            .map(Capability::id)
            .collect::<HashSet<_>>()
            .len()
            == capabilities.len()
}

impl Gateway {
    /// A trusted owner selects an existing canonical root, issuer, client allowlist
    /// and capabilities. Do not construct from HTTP inputs.
    pub fn new(
        resource: &str,
        oauth_scope: &str,
        root: PathBuf,
        allowed: Vec<String>,
        capabilities: Vec<Capability>,
        issuer: Arc<Mutex<OAuth>>,
    ) -> Result<Self, &'static str> {
        if oauth_scope != TOOLS_SCOPE
            || !root.is_dir()
            || root.canonicalize().ok().as_ref() != Some(&root)
            || allowed.is_empty()
            || allowed.len() > 128
            || allowed.iter().any(|s| s.is_empty() || s.len() > 256)
            || !valid_capabilities(&capabilities)
        {
            return Err("invalid owner gateway configuration");
        }
        HttpPolicy::new(resource, oauth_scope, true)?;
        let root_identity = crate::session_core::RootIdentity::pin(&root)?;
        let mut server = ServerConfig::local(&root);
        server.shared_gate = Some(Arc::new(Gate::new(())));
        let scope = Scope::new(root, resource).map_err(|_| "invalid workspace scope")?;
        Ok(Self {
            resource: resource.into(),
            server,
            registry: Default::default(),
            oauth_scope: oauth_scope.into(),
            scope,
            root_identity,
            allowed: allowed.into_iter().collect(),
            capabilities,
            issuer,
            oauth_routes: None,
            admission: McpAdmission::default(),
            workers: Arc::new(Semaphore::new(MAX_WORKERS)),
            sessions: Mutex::new(HashMap::new()),
        })
    }
    /// Trusted host configuration only; no MCP argument can select a worker.
    pub fn with_image_worker(mut self, path: PathBuf) -> Self {
        self.server.image_worker = Some(path);
        self
    }
    /// Cohost mode builds once after private OAuth and worker settings are
    /// finalized. Each HTTP session still owns only its own OAuth grant.
    pub(crate) fn with_daemon_gate(
        mut self,
        gate: Arc<Gate>,
        activity: Arc<Ledger>,
    ) -> Result<Self, &'static str> {
        self.server.shared_gate = Some(gate);
        self.server.activity = Some(activity);
        self.registry = Arc::new(build_web_registry(self.server.clone())?).into();
        Ok(self)
    }
    /// Revision cursors and the mutation gate live in the registry, so every
    /// request and session must observe the same one.
    fn shared_registry(&self) -> Result<Arc<Registry>, &'static str> {
        if let Some(registry) = self.registry.get() {
            return Ok(Arc::clone(registry));
        }
        let built = Arc::new(build_web_registry(self.server.clone())?);
        Ok(Arc::clone(self.registry.get_or_init(|| built)))
    }
    fn policy(&self, bound: SocketAddr) -> Result<HttpPolicy, &'static str> {
        HttpPolicy::with_admission(
            &self.resource,
            &self.oauth_scope,
            true,
            self.admission.clone(),
        )?
        .with_bound_listener(bound)
    }
    fn verify(&self, token: &str) -> Option<Claims> {
        let t = clock();
        if !t.is_finite() || t < 0.0 {
            return None;
        }
        let access = self
            .issuer
            .lock()
            .ok()?
            .verify_access(token, t as u64)
            .ok()?;
        Some(Claims {
            client_id: access.client_id,
            resource: access.resource,
            expires_at: access.expires_at,
            scopes: access.scopes,
        })
    }
    fn allowed(&self, id: &str) -> bool {
        self.allowed.contains(id)
            || self
                .oauth_routes
                .as_ref()
                .is_some_and(|r| r.browser_client_allowed(self, id))
    }
    fn handle(
        &self,
        req: &PilotRequest<'_>,
        headers: &HeaderMap,
        malformed_routing_headers: bool,
        bound: SocketAddr,
        cancel: &Arc<AtomicBool>,
    ) -> HttpResponse {
        let now = clock();
        let Ok(policy) = self.policy(bound) else {
            return failure(500, "policy_unavailable");
        };
        let verify = |t: &str| self.verify(t);
        let allowed = |id: &str| self.allowed(id);
        let admitted = match policy.admit(req, now, verify, allowed) {
            Ok(Admission::Mcp(s)) => s,
            Ok(Admission::OAuth) => return failure(404, "not_mcp"),
            Err(r) => return reject(r),
        };
        if !headers
            .get("accept")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                let types = v.split(',').map(str::trim).collect::<HashSet<_>>();
                types.contains("application/json") && types.contains("text/event-stream")
            })
        {
            return failure(406, "accept_required");
        }
        if cancel.load(Ordering::Acquire) {
            return failure(408, "cancelled");
        }
        if !self.root_identity.matches(self.scope.workspace()) {
            return failure(403, "workspace_identity_changed");
        }
        if remote_modern::is_candidate(headers, &admitted.body) {
            return remote_modern::handle(
                self,
                &admitted,
                headers,
                malformed_routing_headers,
                bound,
                cancel,
            );
        }
        if malformed_routing_headers {
            return failure(400, "invalid_headers");
        }
        let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
        let protocol = get(PROTOCOL_HEADER);
        if let Some(sid) = get(SESSION_HEADER) {
            if sid.len() != 64
                || !sid
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return failure(404, "session_not_found");
            }
            drop(admitted);
            let host = {
                let Ok(mut table) = self.sessions.lock() else {
                    return failure(503, "session_table_unavailable");
                };
                table.retain(|_, e| {
                    if e.expires <= now {
                        e.host.revoke();
                        false
                    } else {
                        true
                    }
                });
                let Some(entry) = table.get(sid) else {
                    return failure(404, "session_not_found");
                };
                // The authenticated session already pins the negotiated
                // version. An omitted legacy header must not replace it with
                // a fallback version; an explicitly mismatched header fails.
                if protocol.is_some_and(|p| p != entry.protocol) {
                    return failure(400, "protocol_version_mismatch");
                }
                Arc::clone(&entry.host)
            };
            return match host.handle(req, clock, verify, allowed, cancel) {
                Ok(reply) => reply_response(reply),
                Err(r) => reject(r),
            };
        }
        // A session cannot be minted by tools/call, a notification or arbitrary input.
        if admitted.body.get("method").and_then(Value::as_str) != Some("initialize")
            || admitted.body.get("id").is_none()
        {
            return failure(400, "session_required");
        }
        let token = match req.authorization.and_then(|h| h.split_once(' ')) {
            Some((_, t)) => t,
            None => return failure(401, "invalid_token"),
        };
        let Some(claims) = self.verify(token) else {
            return failure(401, "invalid_token");
        };
        let expires = claims.expires_at.min(now + MAX_SESSION_SECONDS);
        let mut bytes = [0u8; 32];
        if getrandom::getrandom(&mut bytes).is_err() {
            return failure(503, "entropy_unavailable");
        }
        let sid = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let Ok(identity) = admitted.identity(&sid) else {
            return failure(403, "permission_required");
        };
        let Ok(grant) = SessionGrant::new(
            identity,
            self.scope.clone(),
            self.capabilities.clone(),
            expires,
        ) else {
            return failure(403, "permission_required");
        };
        drop(admitted);
        // Reserve capacity while creating host and negotiating initialize; no lock
        // held across a tool call. Initialize has no backend invocation.
        let Ok(mut table) = self.sessions.lock() else {
            return failure(503, "session_table_unavailable");
        };
        table.retain(|_, e| {
            if e.expires <= now {
                e.host.revoke();
                false
            } else {
                true
            }
        });
        if table.len() >= MAX_SESSIONS || table.contains_key(&sid) {
            return failure(429, "session_capacity");
        }
        let Ok(p) = self.policy(bound) else {
            return failure(500, "policy_unavailable");
        };
        let Ok(registry) = self.shared_registry() else {
            return failure(503, "tool_core_unavailable");
        };
        let Ok(host) =
            SharedRemoteHost::with_registry(p, &sid, self.scope.clone(), grant, registry)
        else {
            return failure(503, "tool_core_unavailable");
        };
        let response = match host.handle(req, clock, verify, allowed, cancel) {
            Ok(r) => r,
            Err(r) => return reject(r),
        };
        let Reply::Json(v) = &response else {
            return failure(400, "invalid_initialize");
        };
        let Some(version) = v.pointer("/result/protocolVersion").and_then(Value::as_str) else {
            return reply_response(response);
        };
        if cancel.load(Ordering::Acquire) {
            return failure(408, "cancelled");
        }
        if protocol.is_some_and(|p| p != version) {
            return failure(400, "protocol_version_mismatch");
        }
        table.insert(
            sid.clone(),
            Entry {
                host: Arc::new(host),
                expires,
                protocol: version.to_owned(),
            },
        );
        let mut response = reply_response(response);
        response.headers_mut().insert(
            SESSION_HEADER,
            HeaderValue::from_str(&sid).expect("hex session id"),
        );
        response
    }
}

fn response(status: u16, body: Bytes) -> HttpResponse {
    let mut r = Response::new(Full::new(body));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    r.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    r.headers_mut()
        .insert("connection", HeaderValue::from_static("close"));
    r
}
fn failure(status: u16, error: &str) -> HttpResponse {
    response(status, Bytes::from(json!({"error":error}).to_string()))
}
fn reject(r: Rejection) -> HttpResponse {
    let mut out = failure(r.status, r.error);
    if let Some(w) = r
        .www_authenticate
        .and_then(|v| HeaderValue::from_str(&v).ok())
    {
        out.headers_mut().insert("www-authenticate", w);
    }
    if let Some(a) = r.allow {
        if let Ok(v) = HeaderValue::from_str(a) {
            out.headers_mut().insert("allow", v);
        }
    }
    out
}
fn reply_response(reply: Reply) -> HttpResponse {
    match reply {
        Reply::Json(v) => response(200, Bytes::from(v.to_string())),
        Reply::NoContent => response(202, Bytes::new()),
    }
}

struct CancelOnDrop(Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

async fn request(
    g: Arc<Gateway>,
    peer: SocketAddr,
    bound: SocketAddr,
    req: Request<Incoming>,
) -> HttpResponse {
    let (parts, mut body) = req.into_parts();
    if parts.uri.scheme().is_some() || parts.uri.authority().is_some() {
        return failure(404, "not_found");
    }
    let path = parts.uri.path();
    let query_free = parts.uri.query().is_none();
    let mcp = path == "/mcp" && query_free;
    let utcp = path == "/utcp" && query_free;
    if path == "/utcp" && !utcp {
        return failure(404, "not_found");
    }
    if !mcp && !utcp && g.oauth_routes.is_none() {
        return failure(404, "not_mcp");
    }
    // Reject ambiguous fields rather than choose one; hyper handles wire framing.
    let mut seen = HashSet::<HeaderName>::new();
    let mut size = 0usize;
    let mut malformed_routing_headers = false;
    for (name, value) in &parts.headers {
        size = size.saturating_add(name.as_str().len() + value.as_bytes().len() + 4);
        if size > MAX_HEADER {
            return failure(400, "invalid_headers");
        }
        if !seen.insert(name.clone()) || value.to_str().is_err() {
            if mcp && remote_modern::is_routing_header(name.as_str()) {
                // Modern requires a JSON-RPC HeaderMismatch with the
                // authenticated request ID. Never choose an ambiguous value.
                malformed_routing_headers = true;
            } else {
                return failure(400, "invalid_headers");
            }
        }
    }
    if parts.headers.contains_key("transfer-encoding")
        && parts.headers.contains_key("content-length")
    {
        return failure(400, "ambiguous_length");
    }
    let get = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok());
    // Apply the same exact authority and no-Origin boundary to OAuth routes.
    // The resource is trusted owner config, never forwarded header input.
    if !mcp && !utcp {
        let Ok(policy) = g.policy(bound) else {
            return failure(503, "policy_unavailable");
        };
        let pairing_submit = parts.method.as_str() == "POST" && path == "/pairing/authorize";
        let acceptable_origin = if pairing_submit {
            g.oauth_routes
                .as_ref()
                .is_some_and(|r| r.browser_form_origin(parts.method.as_str(), path, get("origin")))
        } else {
            !parts.headers.contains_key("origin")
        };
        if policy.check_peer_and_host(peer.ip(), get("host")).is_err() || !acceptable_origin {
            return failure(403, "forbidden");
        }
        if parts.uri.path() == "/mcp" {
            return failure(404, "not_mcp");
        }
    }
    // MCP authentication must precede HTTP method and representation
    // negotiation. An anonymous GET/HEAD discovery probe needs the same
    // protected-resource challenge as POST; authenticated non-POST remains
    // disallowed by PilotPolicy. No request can reach a tool before auth.
    let body_limit = if mcp {
        MAX_BODY
    } else if utcp {
        0
    } else {
        MAX_OAUTH_BODY
    };
    if get("content-length")
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|n| n > body_limit as u64)
    {
        return failure(413, "payload_too_large");
    }
    let read = async {
        let mut data = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| 400u16)?;
            let data_frame = frame.into_data().map_err(|_| 400u16)?;
            if data.len().saturating_add(data_frame.len()) > body_limit {
                return Err(413);
            }
            data.extend_from_slice(&data_frame);
        }
        Ok::<_, u16>(data)
    };
    let data = match timeout(REQUEST_TIMEOUT, read).await {
        Ok(Ok(d)) => d,
        Ok(Err(n)) => return failure(n, "invalid_body"),
        Err(_) => return failure(408, "body_timeout"),
    };
    let Ok(permit) = Arc::clone(&g.workers).try_acquire_owned() else {
        return failure(429, "busy");
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let _cancel = CancelOnDrop(Arc::clone(&cancel));
    // Blocking OAuth/registry work never occupies the async reactor; permit lives
    // in the worker even if the connection times out or disconnects.
    let work = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let get = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok());
        if !mcp && !utcp {
            if cancel.load(Ordering::Acquire) {
                return failure(408, "cancelled");
            }
            let Some(routes) = &g.oauth_routes else {
                return failure(404, "not_found");
            };
            return routes.handle(
                &g,
                OAuthRequest {
                    method: parts.method.as_str(),
                    path: parts.uri.path(),
                    query: parts.uri.query(),
                    content_type: get("content-type"),
                    auth_present: parts.headers.contains_key("authorization"),
                    data: &data,
                },
            );
        }
        let request = PilotRequest {
            peer: peer.ip(),
            host: get("host"),
            target: parts.uri.path(),
            origin_present: parts.headers.contains_key("origin"),
            method: parts.method.as_str(),
            authorization: get("authorization"),
            content_type: get("content-type"),
            body: &data,
        };
        if utcp {
            remote_utcp::handle(&g, &request, bound, &cancel)
        } else {
            g.handle(
                &request,
                &parts.headers,
                malformed_routing_headers,
                bound,
                &cancel,
            )
        }
    });
    match timeout(TOOL_TIMEOUT, work).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => failure(500, "worker_failed"),
        Err(_) => failure(504, "backend_timeout"),
    }
}

/// A full connection pool must not look like an upstream TCP failure to
/// ordinary HTTP clients. Parse and discard only a bounded request, respond
/// without authentication, gateway or backend access, then close. The caller
/// awaits this inline: there is never an unbounded queue of rejection tasks.
async fn reject_overload(stream: tokio::net::TcpStream) {
    let service = service_fn(|request: Request<Incoming>| async move {
        let mut body = request.into_body();
        // Draining a normal small POST before replying avoids closing a TCP
        // socket with unread request bytes. Never buffer or log the payload.
        let _ = timeout(OVERLOAD_READ_TIMEOUT, async {
            let mut bytes = 0usize;
            while let Some(Ok(frame)) = body.frame().await {
                if let Ok(data) = frame.into_data() {
                    bytes = bytes.saturating_add(data.len());
                    if bytes > MAX_BODY {
                        break;
                    }
                }
            }
        })
        .await;
        Ok::<_, Infallible>(failure(429, "busy"))
    });
    let mut builder = http1::Builder::new();
    builder
        .keep_alive(false)
        .max_buf_size(MAX_HEADER)
        .max_headers(32)
        .timer(TokioTimer::new())
        .header_read_timeout(OVERLOAD_READ_TIMEOUT);
    // Slow/malformed/disconnected peers have the same small hard budget;
    // existing admitted connections continue on their own tasks.
    let _ = timeout(
        OVERLOAD_TIMEOUT,
        builder.serve_connection(TokioIo::new(stream), service),
    )
    .await;
}

/// Serves one HTTP request per connection. No public binding, no TLS termination,
/// no credential bootstrap. The trusted tunnel/reverse proxy owns TLS and must
/// not rewrite authenticated session headers. Stop closes listeners/connections;
/// blocking workers receive cooperative cancellation, not hard process termination.
pub async fn serve(
    listener: TcpListener,
    gateway: Arc<Gateway>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let bound = listener.local_addr()?;
    if !bound.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "loopback only",
        ));
    }
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut tasks = JoinSet::new();
    while !stop.load(Ordering::Acquire) {
        while tasks.try_join_next().is_some() {}
        let (stream, peer) = match timeout(Duration::from_millis(100), listener.accept()).await {
            Ok(Ok(pair)) => pair,
            // Accept failures (aborted peer, descriptor pressure) are transient:
            // one must not end web access.
            Ok(Err(e)) => {
                eprintln!("Yesko web: accept failed: {}", e.kind());
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
            Err(_) => continue,
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            reject_overload(stream).await;
            continue;
        };
        let g = Arc::clone(&gateway);
        tasks.spawn(async move {
            let _permit = permit;
            let service = service_fn(move |r| {
                let g = Arc::clone(&g);
                async move { Ok::<_, Infallible>(request(g, peer, bound, r).await) }
            });
            let mut builder = http1::Builder::new();
            builder
                .keep_alive(false)
                .max_buf_size(MAX_HEADER)
                .max_headers(32)
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT);
            let _ = timeout(
                HEADER_TIMEOUT + REQUEST_TIMEOUT + TOOL_TIMEOUT + Duration::from_secs(5),
                builder.serve_connection(TokioIo::new(stream), service),
            )
            .await;
        });
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}
