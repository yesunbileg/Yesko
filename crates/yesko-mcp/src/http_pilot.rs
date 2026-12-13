//! Transport policy and backend gate. The host owns HTTP streaming, OAuth,
//! MCP framing, clocks, cancellation propagation and credential storage.
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use url::{Host, Url};
use yesko_auth::{
    admission::{McpAdmission, McpPermit},
    session::{
        Action, Approval, Capability, Effect, Principal, Scope, SessionGrant, SessionIdentity,
    },
};

pub const MAX_BODY: usize = 65_536;
pub const MAX_HEADER: usize = 8192;
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
pub const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(250);
pub const LISTEN_ADDR: &str = "127.0.0.1:18790";
pub const BACKEND_PORT: u16 = 18791;
pub const CLAUDE_REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
pub const GEMINI_CLIENT_ID: &str = "ud-gemini-personal";

pub struct Claims {
    pub client_id: String,
    pub resource: String,
    pub expires_at: f64,
    pub scopes: Vec<String>,
}

pub struct Request<'a> {
    pub peer: IpAddr,
    pub host: Option<&'a str>,
    pub target: &'a str,
    pub origin_present: bool,
    pub method: &'a str,
    pub authorization: Option<&'a str>,
    pub content_type: Option<&'a str>,
    pub body: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub struct Rejection {
    pub status: u16,
    pub error: &'static str,
    pub www_authenticate: Option<String>,
    pub allow: Option<&'static str>,
    pub close_connection: bool,
}
impl Rejection {
    fn new(status: u16, error: &'static str) -> Self {
        Self {
            status,
            error,
            www_authenticate: None,
            allow: None,
            close_connection: false,
        }
    }
}

pub struct HttpPolicy {
    resource: Url,
    authority: String,
    scope: String,
    admission: McpAdmission,
    full: bool,
}

pub enum Admission<'a> {
    /// Only hand off to the explicitly configured OAuth router.
    OAuth,
    Mcp(Session<'a>),
}

/// Do not log or serialize: this retains the bearer for per-call verification.
pub struct Session<'a> {
    policy: &'a HttpPolicy,
    _permit: McpPermit,
    token: String,
    client_id: String,
    pub body: Value,
}

fn bearer(header: Option<&str>) -> Option<&str> {
    let (scheme, token) = header?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") || token.len() > 4096 {
        return None;
    }
    let core = token.trim_end_matches('=');
    if core.is_empty()
        || token.len() - core.len() > 2
        || !core
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~+/-".contains(&b))
    {
        return None;
    }
    Some(token)
}

fn valid_json_content_type(header: Option<&str>) -> bool {
    let h = header.unwrap_or("");
    match h.split_once(';') {
        Some((mime, _)) => mime.trim_end().eq_ignore_ascii_case("application/json"),
        None => h.eq_ignore_ascii_case("application/json"),
    }
}

fn valid_host(host: &str, expected: &str) -> bool {
    host == expected || host == LISTEN_ADDR
}

impl HttpPolicy {
    pub fn new(resource: &str, scope: &str, full: bool) -> Result<Self, &'static str> {
        Self::with_admission(resource, scope, full, McpAdmission::default())
    }

    /// Share the existing process-local admission counter when adapters share a gateway.
    pub fn with_admission(
        resource: &str,
        scope: &str,
        full: bool,
        admission: McpAdmission,
    ) -> Result<Self, &'static str> {
        let url = Url::parse(resource).map_err(|_| "invalid resource")?;
        if url.scheme() != "https"
            || url.path() != "/mcp"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || resource.contains('@')
        {
            return Err("expected exact HTTPS MCP resource");
        }
        if scope.is_empty() || (full && scope != "ud:tools") {
            return Err("invalid scope");
        }
        let host = match url.host().ok_or("missing resource host")? {
            Host::Ipv6(ip) => format!("[{ip}]"),
            other => other.to_string(),
        };
        let authority = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host,
        };
        Ok(Self {
            resource: url,
            authority,
            scope: scope.into(),
            admission,
            full,
        })
    }

    fn valid_claims(&self, a: &Claims, now: f64, allowed: impl FnOnce(&str) -> bool) -> bool {
        now.is_finite()
            && a.expires_at.is_finite()
            && a.expires_at > now
            && a.resource == self.resource.as_str()
            && allowed(&a.client_id)
    }

    fn invalid_token(&self) -> Rejection {
        let mut r = Rejection::new(401, "invalid_token");
        let metadata = self
            .resource
            .join("/.well-known/oauth-protected-resource/mcp")
            .expect("validated HTTPS resource");
        r.www_authenticate = Some(format!(
            "Bearer error=\"invalid_token\", resource_metadata=\"{metadata}\""
        ));
        r
    }

    /// Body must be bounded at the socket adapter before buffering. Set
    /// Cache-Control: no-store on every response, including OAuth responses.
    /// Reject duplicate/ambiguous HTTP headers in the adapter.
    pub fn admit<'a>(
        &'a self,
        r: &Request<'_>,
        now: f64,
        verify: impl FnOnce(&str) -> Option<Claims>,
        allowed: impl FnOnce(&str) -> bool,
    ) -> Result<Admission<'a>, Rejection> {
        if r.peer != IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            && r.peer != IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        {
            return Err(Rejection::new(403, "forbidden"));
        }
        if !r.host.is_some_and(|h| valid_host(h, &self.authority)) {
            return Err(Rejection::new(403, "host_not_allowed"));
        }
        if r.target != "/mcp" {
            return Ok(Admission::OAuth);
        }
        if r.origin_present {
            return Err(Rejection::new(403, "origin_not_allowed"));
        }
        let permit = self
            .admission
            .try_acquire()
            .map_err(|busy| Rejection::new(busy.http_status(), busy.error_code()))?;
        let token = bearer(r.authorization).ok_or_else(|| self.invalid_token())?;
        let auth = verify(token)
            .filter(|a| self.valid_claims(a, now, allowed))
            .ok_or_else(|| self.invalid_token())?;
        if !auth.scopes.contains(&self.scope) {
            return Err(Rejection::new(403, "insufficient_scope"));
        }
        if r.method != "POST" {
            let mut err = Rejection::new(405, "method_not_allowed");
            err.allow = Some("POST");
            return Err(err);
        }
        if !valid_json_content_type(r.content_type) {
            return Err(Rejection::new(415, "unsupported_media_type"));
        }
        if r.body.len() > MAX_BODY {
            let mut err = Rejection::new(413, "payload_too_large");
            err.close_connection = true;
            return Err(err);
        }
        let body: Value =
            serde_json::from_slice(r.body).map_err(|_| Rejection::new(400, "invalid_json"))?;
        if body.is_array() {
            return Err(Rejection::new(400, "batch_not_supported"));
        }
        Ok(Admission::Mcp(Session {
            policy: self,
            _permit: permit,
            token: token.into(),
            client_id: auth.client_id,
            body,
        }))
    }
}

impl Session<'_> {
    /// The host supplies its authenticated session-table ID, not tool arguments.
    /// Bind to the admitted bearer and client; a different bearer cannot reuse a grant.
    pub fn identity(
        &self,
        session_id: &str,
    ) -> Result<SessionIdentity, yesko_auth::session::Denial> {
        SessionIdentity::new(
            Principal::verified_remote(
                &self.client_id,
                self.policy.resource.as_str(),
                &self.token,
            )?,
            session_id,
        )
    }

    pub fn full_tools(&self) -> bool {
        self.policy.full
    }
    pub fn reauthorize(
        &self,
        now: f64,
        verify: impl FnOnce(&str) -> Option<Claims>,
        allowed: impl FnOnce(&str) -> bool,
    ) -> bool {
        verify(&self.token).is_some_and(|a| {
            a.client_id == self.client_id
                && self.policy.valid_claims(&a, now, allowed)
                && a.scopes.contains(&self.policy.scope)
        })
    }
}

pub struct ToolRegistry {
    tools: Vec<Value>,
    names: HashSet<String>,
    capabilities: Option<HashMap<String, Capability>>,
}
fn denied(text: &str) -> Value {
    json!({"isError":true,"content":[{"type":"text","text":text}]})
}
impl ToolRegistry {
    /// Compatibility path: only the known read-only status capability is exposed.
    /// New hosts must use the typed scoped registry for every other capability.
    pub fn new(tools: Vec<Value>) -> Result<Self, &'static str> {
        let mut registry = Self::validated(tools)?;
        registry.tools.retain(|t| t["name"] == "machine_status");
        registry.names.retain(|name| name == "machine_status");
        Ok(registry)
    }

    /// Map descriptors to trusted stable capabilities; never derive effects from
    /// client annotations. Backend schemas are passed through unchanged.
    pub fn new_scoped(tools: Vec<(Value, Capability)>) -> Result<Self, &'static str> {
        let mut capabilities = HashMap::new();
        let mut ids = HashSet::new();
        let mut descriptors = Vec::new();
        for (descriptor, capability) in tools {
            let name = descriptor
                .get("name")
                .and_then(Value::as_str)
                .ok_or("invalid tool definition")?;
            if !ids.insert(capability.id().to_owned())
                || capabilities.insert(name.to_owned(), capability).is_some()
            {
                return Err("duplicate capability or tool name");
            }
            descriptors.push(descriptor);
        }
        let mut registry = Self::validated(descriptors)?;
        registry.capabilities = Some(capabilities);
        Ok(registry)
    }

    fn validated(tools: Vec<Value>) -> Result<Self, &'static str> {
        let mut names = HashSet::new();
        for tool in &tools {
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .filter(|n| !n.is_empty())
                .ok_or("invalid tool definition")?;
            if !names.insert(name.to_owned()) {
                return Err("duplicate tool name");
            }
        }
        if !names.contains("machine_status") {
            return Err("backend tool registry unavailable");
        }
        Ok(Self {
            tools,
            names,
            capabilities: None,
        })
    }
    /// Unscoped discovery cannot expose a scoped registry.
    pub fn tools(&self) -> &[Value] {
        if self.capabilities.is_some() {
            &[]
        } else {
            &self.tools
        }
    }

    fn scoped_capability(&self, session: &Session<'_>, name: &str) -> Option<&Capability> {
        let capability = self.capabilities.as_ref()?.get(name)?;
        // A status-only OAuth scope cannot authorize workspace reads or mutations.
        if !session.full_tools()
            && (name != "machine_status" || capability.effect() != Effect::Read)
        {
            return None;
        }
        Some(capability)
    }

    /// Discovery uses the same grant/effect checks as invocation.
    #[allow(clippy::too_many_arguments)]
    pub fn tools_scoped(
        &self,
        session: &Session<'_>,
        session_id: &str,
        grant: &SessionGrant,
        scope: &Scope,
        now: f64,
        verify: impl FnOnce(&str) -> Option<Claims>,
        allowed: impl FnOnce(&str) -> bool,
    ) -> Vec<Value> {
        let Ok(identity) = session.identity(session_id) else {
            return Vec::new();
        };
        if !session.reauthorize(now, verify, allowed) {
            return Vec::new();
        }
        self.tools
            .iter()
            .filter(|tool| {
                tool["name"]
                    .as_str()
                    .and_then(|name| self.scoped_capability(session, name))
                    .is_some_and(|cap| grant.permits(&identity, scope, cap, now).is_ok())
            })
            .cloned()
            .collect()
    }

    /// Host must supply a fresh trusted clock, authenticated session ID, resolved
    /// backend scope, and live OAuth verifier. Backend must use the authorized
    /// Action scope/args, validate schema, confine paths and enforce cancellation.
    /// No retry on uncertainty; revoke prevents future dispatch, not completed effects.
    #[allow(clippy::too_many_arguments)]
    pub fn call_scoped<E>(
        &self,
        session: &Session<'_>,
        session_id: &str,
        grant: &SessionGrant,
        scope: &Scope,
        now: f64,
        name: &str,
        args: Option<Value>,
        approval: Option<&Approval>,
        cancelled: &AtomicBool,
        verify: impl FnOnce(&str) -> Option<Claims>,
        allowed: impl FnOnce(&str) -> bool,
        backend: impl FnOnce(&str, &Action, Duration, &AtomicBool) -> Result<Value, E>,
    ) -> Result<Value, E> {
        let Some(capability) = self.scoped_capability(session, name) else {
            return Ok(denied("Permission required."));
        };
        let Ok(identity) = session.identity(session_id) else {
            return Ok(denied("Permission required."));
        };
        let Ok(action) = Action::new(
            scope.clone(),
            capability.clone(),
            args.unwrap_or_else(|| json!({})),
        ) else {
            return Ok(denied("Invalid arguments."));
        };
        if cancelled.load(Ordering::Acquire)
            || !session.reauthorize(now, verify, allowed)
            || cancelled.load(Ordering::Acquire)
            || grant.authorize(&identity, &action, now, approval).is_err()
            || cancelled.load(Ordering::Acquire)
        {
            return Ok(denied("Request cancelled or permission required."));
        }
        backend(name, &action, TOOL_TIMEOUT, cancelled)
    }
    /// Host must pass a live cancellation flag and enforce the timeout.
    /// No automatic retries, including denied calls.
    pub fn call<E>(
        &self,
        name: &str,
        args: Option<Value>,
        cancelled: &AtomicBool,
        reauthorize: impl FnOnce() -> bool,
        backend: impl FnOnce(&str, Value, Duration, &AtomicBool) -> Result<Value, E>,
    ) -> Result<Value, E> {
        if self.capabilities.is_some() || !self.names.contains(name) || name != "machine_status" {
            return Ok(denied("Unknown tool"));
        }
        if cancelled.load(Ordering::Acquire) || !reauthorize() || cancelled.load(Ordering::Acquire)
        {
            return Ok(denied("Request cancelled or authorization expired."));
        }
        backend(
            name,
            args.unwrap_or_else(|| json!({})),
            TOOL_TIMEOUT,
            cancelled,
        )
    }
}

/// The OAuth adapter must call this before dynamic registration.
pub fn registration_allowed(path: &str, pairing_active: bool) -> bool {
    path != "/register" || pairing_active
}

#[derive(Default)]
pub struct Pilot {
    observed: HashSet<String>,
}
impl Pilot {
    /// Diagnostic observation only; never use it to update an OAuth allowlist.
    pub fn observe<'a>(
        &mut self,
        method: &str,
        path: &str,
        pairing_active: bool,
        client_id: &str,
        redirect: &'a str,
        official_redirect: impl FnOnce(&str) -> bool,
    ) -> Option<&'a str> {
        if method != "GET"
            || path != "/authorize"
            || !pairing_active
            || client_id != GEMINI_CLIENT_ID
            || redirect.encode_utf16().count() > 600
            || self.observed.len() >= 8
            || !official_redirect(redirect)
        {
            return None;
        }
        let url = Url::parse(redirect).ok()?;
        if url.scheme() != "https" || !url.host_str()?.ends_with(".googleusercontent.com") {
            return None;
        }
        if !self.observed.insert(redirect.to_owned()) {
            return None;
        }
        Some(redirect)
    }
}

/// Structural validation only. The caller must open the private credential
/// file without following symlinks and enforce ownership, mode and size.
/// Supply the exact preconfigured callback from trusted local configuration.
pub fn valid_gemini_client(client: &Value, configured_callback: &str) -> bool {
    client.get("client_id").and_then(Value::as_str) == Some(GEMINI_CLIENT_ID)
        && client
            .get("client_secret")
            .and_then(Value::as_str)
            .is_some_and(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        && client
            .get("redirect_uris")
            .and_then(Value::as_array)
            .is_some_and(|a| a.len() == 1 && a[0].as_str() == Some(configured_callback))
        && client
            .get("token_endpoint_auth_method")
            .and_then(Value::as_str)
            == Some("client_secret_post")
}

#[path = "remote_host.rs"]
pub mod remote_host;
