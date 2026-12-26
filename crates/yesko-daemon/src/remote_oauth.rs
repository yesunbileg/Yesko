//! Static PKCE with local owner approval, plus explicitly armed, one-use
//! browser pairing for the configured Claude callback.
use super::{clock, failure, response, Gateway, HttpResponse, OAuthRequest};
use hyper::{body::Bytes, header::HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File},
    io::{self, Read},
    num::NonZeroU32,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use url::Url;
use yesko_core::auth::{
    admission::{OAuthAdmission, OAuthRoute, RateLimit, RateLimitDecision},
    grants::{AuthMethod, Client, Config, Error as GrantError, OAuth, Pairing},
    private_paths::{atomic_write_private, open_private_file},
    session::Capability,
};

#[path = "remote_pairing.rs"]
mod browser_pairing;
pub use browser_pairing::{
    owner_arm_pairing, owner_disarm_pairing, owner_pairing_active, OwnerPairing,
};

const MAX_PENDING: usize = 16;
const PENDING_TTL: u64 = 180;
const MAX_PRIVATE: usize = 65536;
const MAX_FORM: usize = 8192;
const PENDING_FILE: &str = "web-pending.json";
const DECISION_FILE: &str = "web-decision.json";
const CLIENT_SECRETS_FILE: &str = "web-client-secrets.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientSecret {
    secret: String,
    expires_at: u64,
}

struct ConsentLock(File);

impl Drop for ConsentLock {
    fn drop(&mut self) {
        // Closing this descriptor alone may leave the lock held by an
        // inherited copy until a concurrently spawned child reaches exec.
        // SAFETY: the descriptor is still open and owns this acquired lock.
        let _ = unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn consent_lock(dir: &Path) -> io::Result<ConsentLock> {
    let f = open_private_file(
        &dir.join("web-consent.lock"),
        libc::O_RDWR | libc::O_CREAT,
        0o600,
    )?;
    if f.metadata()?.nlink() != 1
        || unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
    {
        return Err(bad());
    }
    Ok(ConsentLock(f))
}

#[cfg(test)]
#[test]
fn completed_owner_operation_releases_the_lock_even_with_a_retained_descriptor() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = tempfile::tempdir_in("/tmp").unwrap();
    fs::set_permissions(fixture.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let guard = consent_lock(fixture.path()).unwrap();
    // A cloned File retains the same open file description as an inherited
    // descriptor until a concurrently spawned process has entered exec.
    let retained = guard.0.try_clone().unwrap();
    assert!(
        consent_lock(fixture.path()).is_err(),
        "must remain exclusive during the owner operation"
    );
    drop(guard);
    let next =
        consent_lock(fixture.path()).expect("completed owner operation must release its lock");
    drop(retained);
    drop(next);
}

fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "invalid private web state")
}
fn now() -> Option<u64> {
    let t = clock();
    (t.is_finite() && t >= 0.0).then_some(t as u64)
}
fn safe_dir(dir: &Path) -> io::Result<()> {
    if !dir.is_absolute() || dir.canonicalize()? != dir {
        return Err(bad());
    }
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err(bad());
    }
    Ok(())
}
fn read<T: serde::de::DeserializeOwned>(dir: &Path, name: &str) -> io::Result<Option<T>> {
    let f = match open_private_file(&dir.join(name), libc::O_RDONLY, 0o600) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let m = f.metadata()?;
    if m.nlink() != 1 || m.len() > MAX_PRIVATE as u64 {
        return Err(bad());
    }
    let mut bytes = Vec::new();
    f.take((MAX_PRIVATE + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PRIVATE {
        return Err(bad());
    }
    serde_json::from_slice(&bytes).map(Some).map_err(|_| bad())
}
fn write(dir: &Path, name: &str, v: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(v).map_err(|_| bad())?;
    if bytes.len() > MAX_PRIVATE {
        return Err(bad());
    }
    atomic_write_private(&dir.join(name), &bytes)
}
fn random_id() -> Option<String> {
    let mut b = [0; 32];
    getrandom::getrandom(&mut b).ok()?;
    Some(b.iter().map(|b| format!("{b:02x}")).collect())
}
pub(crate) fn valid_owner_request_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerRequest {
    pub id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub resource: String,
    pub scope: String,
    pub workspace: PathBuf,
    pub capabilities: Vec<String>,
    pub expires_at: u64,
}
#[derive(Serialize, Deserialize)]
struct Decision {
    id: String,
    allow: bool,
    // Private local-only one-use pairing receipt, never included in an HTTP
    // response or owner CLI output. Bound to the pending ID under consent lock.
    #[serde(default)]
    proof: Option<String>,
}
/// Read only non-secret pending authorization summaries through a private path.
pub fn owner_pending(dir: &Path) -> io::Result<Vec<OwnerRequest>> {
    safe_dir(dir)?;
    let t = now().ok_or_else(bad)?;
    Ok(read::<Vec<OwnerRequest>>(dir, PENDING_FILE)?
        .unwrap_or_default()
        .into_iter()
        .filter(|v| v.expires_at > t)
        .collect())
}
/// Local owner selects an exact, still-pending random ID. No HTTP approval route.
pub fn owner_decide(dir: &Path, id: &str, allow: bool) -> io::Result<()> {
    owner_decide_matching(dir, id, None, allow)
}

/// Native owner UI decisions must match the entire displayed pending request,
/// including the still-live expiry and exact OAuth client/callback/scope.
pub fn owner_decide_reviewed(dir: &Path, reviewed: &OwnerRequest, allow: bool) -> io::Result<()> {
    owner_decide_matching(dir, &reviewed.id, Some(reviewed), allow)
}

fn owner_decide_matching(
    dir: &Path,
    id: &str,
    reviewed: Option<&OwnerRequest>,
    allow: bool,
) -> io::Result<()> {
    if !valid_owner_request_id(id) {
        return Err(bad());
    }
    safe_dir(dir)?;
    let _lock = consent_lock(dir)?;
    let pending = owner_pending(dir)?;
    let mut candidates = pending.iter().filter(|r| r.id == id);
    if candidates
        .next()
        .is_none_or(|request| reviewed.is_some_and(|old| old != request))
        || candidates.next().is_some()
    {
        return Err(bad());
    }
    // Preserve the existing one-decision slot. Never overwrite a live receipt.
    if let Some(old) = read::<Decision>(dir, DECISION_FILE)? {
        if pending.iter().any(|r| r.id == old.id) {
            return Err(bad());
        }
    }
    let pairing = Pairing::open(dir.to_path_buf()).map_err(|_| bad())?;
    let proof = if allow {
        Some(pairing.arm(now().ok_or_else(bad)?).map_err(|_| bad())?)
    } else {
        pairing.disarm().map_err(|_| bad())?;
        None
    };
    if let Err(e) = write(
        dir,
        DECISION_FILE,
        &Decision {
            id: id.into(),
            allow,
            proof,
        },
    ) {
        let _ = pairing.disarm();
        return Err(e);
    }
    Ok(())
}
fn state_in_scope(root: &Path, dir: &Path) -> bool {
    !root.starts_with(dir)
        && (!dir.starts_with(root)
            || (yesko_core::exec::workspace_policy::state_can_be_inside_root(root, dir)
                && dir.file_name()
                    == Some(std::ffi::OsStr::new(
                        yesko_core::exec::workspace_policy::PRIVATE_WEB_STATE,
                    ))))
}

/// Validate the saved nonsecret binding, never the issuer or client secrets.
/// The directory identity prevents a reviewed snapshot authorizing a new state.
pub(crate) fn verify_owner_issuer_binding(
    dir: &Path,
    root: &Path,
    resource: &str,
    scope: &str,
    clients: &[(String, String)],
    capabilities: &[String],
) -> io::Result<(u64, u64)> {
    safe_dir(dir)?;
    if !state_in_scope(root, dir) || root.canonicalize()?.as_path() != root {
        return Err(bad());
    }
    let workspace = fs::metadata(root)?;
    if !workspace.is_dir() {
        return Err(bad());
    }
    let expected = json!({
        "version":1, "resource":resource, "scope":scope, "root":root,
        "root_dev":workspace.dev(), "root_ino":workspace.ino(),
        "clients":clients, "capabilities":capabilities,
    });
    let bound = read::<Value>(dir, "web-binding.json")?.ok_or_else(bad)?;
    if expected
        .as_object()
        .expect("literal issuer binding")
        .iter()
        .any(|(key, value)| bound.get(key) != Some(value))
    {
        return Err(bad());
    }
    let state = fs::symlink_metadata(dir)?;
    Ok((state.dev(), state.ino()))
}

#[derive(Clone, PartialEq, Eq)]
struct AuthQuery {
    client: String,
    redirect: String,
    state: String,
    challenge: String,
}
struct Pending {
    query: AuthQuery,
    summary: OwnerRequest,
}
pub(super) struct OAuthRoutes {
    dir: PathBuf,
    _lock: File,
    issuer_url: String,
    client_expirations: BTreeMap<String, u64>,
    pending: Mutex<Vec<Pending>>,
    browser: browser_pairing::BrowserPairing,
    limiter: OAuthAdmission,
}
impl OAuthRoutes {
    fn open(
        dir: PathBuf,
        root: &Path,
        resource: &str,
        scope: &str,
        clients: &[(String, String)],
        caps: &[Capability],
        client_expirations: BTreeMap<String, u64>,
    ) -> Result<Self, &'static str> {
        if !state_in_scope(root, &dir) {
            return Err("issuer state and workspace must be disjoint");
        }
        let lock = open_private_file(
            &dir.join("web-owner.lock"),
            libc::O_RDWR | libc::O_CREAT,
            0o600,
        )
        .map_err(|_| "cannot open private issuer lock")?;
        if lock.metadata().map_err(|_| "cannot inspect lock")?.nlink() != 1
            || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
        {
            return Err("issuer state is already in use");
        }
        let url = Url::parse(resource).map_err(|_| "invalid resource")?;
        if url.as_str() != resource
            || url.scheme() != "https"
            || url.path() != "/mcp"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err("invalid exact HTTPS resource");
        }
        let issuer_url = url.origin().ascii_serialization();
        let m = fs::metadata(root).map_err(|_| "workspace unavailable")?;
        // Persistent tokens must not silently acquire a different workspace,
        // capability set, client allowlist or redirect after a restart.
        let mut binding = json!({"version":1,"resource":resource,"scope":scope,"root":root,"root_dev":m.dev(),"root_ino":m.ino(),"clients":clients,"capabilities":caps.iter().map(Capability::id).collect::<Vec<_>>()});
        if !client_expirations.is_empty() {
            binding["client_expirations"] = json!(client_expirations);
        }
        match read::<Value>(&dir, "web-binding.json").map_err(|_| "invalid issuer binding")? {
            Some(old) if old != binding => {
                return Err("issuer binding changed; choose new private state")
            }
            Some(_) => {}
            None => {
                if fs::symlink_metadata(dir.join("web-issuer.json")).is_ok() {
                    return Err("unbound issuer state");
                }
                write(&dir, "web-binding.json", &binding)
                    .map_err(|_| "cannot write issuer binding")?;
            }
        }
        // Reject unexpected hardlinks or unsafe state files before OAuth::open.
        if let Ok(m) = fs::symlink_metadata(dir.join("web-issuer.json")) {
            if !m.is_file()
                || m.nlink() != 1
                || m.uid() != unsafe { libc::geteuid() }
                || m.mode() & 0o077 != 0
            {
                return Err("unsafe issuer state");
            }
        }
        write(&dir, PENDING_FILE, &Vec::<OwnerRequest>::new())
            .map_err(|_| "cannot initialize pending requests")?;
        let limit =
            |n| RateLimit::new(NonZeroU32::new(n).unwrap(), Duration::from_secs(60)).unwrap();
        Ok(Self {
            dir,
            _lock: lock,
            issuer_url,
            client_expirations,
            pending: Mutex::new(Vec::new()),
            browser: browser_pairing::BrowserPairing::new(clients),
            limiter: OAuthAdmission::new(limit(5), limit(40), limit(40), limit(40)),
        })
    }
    pub(super) fn browser_client_allowed(&self, g: &Gateway, id: &str) -> bool {
        self.browser.approved(g, id)
    }
    pub(super) fn browser_form_origin(
        &self,
        method: &str,
        path: &str,
        origin: Option<&str>,
    ) -> bool {
        self.browser.enabled()
            && method == "POST"
            && path == browser_pairing::FORM_PATH
            && origin == Some(self.issuer_url.as_str())
    }
    fn client_is_current(&self, client: &str, now: u64) -> bool {
        self.client_expirations
            .get(client)
            .is_none_or(|&expires| expires == 0 || now < expires)
    }
    fn sync_pending(&self, p: &[Pending]) -> io::Result<()> {
        write(
            &self.dir,
            PENDING_FILE,
            &p.iter().map(|x| &x.summary).collect::<Vec<_>>(),
        )
    }
    fn approve(&self, g: &Gateway, q: AuthQuery, now: u64) -> HttpResponse {
        let Ok(mut p) = self.pending.lock() else {
            return failure(503, "temporarily_unavailable");
        };
        let Ok(_consent) = consent_lock(&self.dir) else {
            return failure(503, "temporarily_unavailable");
        };
        p.retain(|r| r.summary.expires_at > now);
        if self.sync_pending(&p).is_err() {
            return failure(503, "temporarily_unavailable");
        }
        if let Some(i) = p.iter().position(|r| r.query == q) {
            let decision = match read::<Decision>(&self.dir, DECISION_FILE) {
                Ok(v) => v,
                Err(_) => return failure(503, "temporarily_unavailable"),
            };
            if let Some(d) = decision.filter(|d| d.id == p[i].summary.id) {
                // Remove pending BEFORE issuing a code; same receipt cannot replay.
                p.remove(i);
                if self.sync_pending(&p).is_err() {
                    return failure(503, "temporarily_unavailable");
                }
                if !d.allow {
                    return self.redirect(&q, "error", "access_denied");
                }
                let valid = Pairing::open(self.dir.clone())
                    .ok()
                    .zip(d.proof.as_deref())
                    .is_some_and(|(pairing, proof)| pairing.consume(proof, now).unwrap_or(false));
                // Clear the private receipt before using it; failure denies.
                if write(
                    &self.dir,
                    DECISION_FILE,
                    &Decision {
                        id: d.id,
                        allow: false,
                        proof: None,
                    },
                )
                .is_err()
                {
                    return failure(503, "temporarily_unavailable");
                }
                if !valid || !g.root_identity.matches(g.scope.workspace()) {
                    return self.redirect(&q, "error", "access_denied");
                }
                let result = match g.issuer.lock() {
                    Ok(mut o) => o.authorize(
                        &q.client,
                        &q.redirect,
                        &q.challenge,
                        Some(&g.resource),
                        &[&g.oauth_scope],
                        now,
                        |c| {
                            c.client_id == q.client
                                && c.redirect_uri == q.redirect
                                && c.resource == g.resource
                                && c.scope == g.oauth_scope
                        },
                    ),
                    Err(_) => return failure(503, "temporarily_unavailable"),
                };
                return match result {
                    Ok(code) => self.redirect(&q, "code", &code),
                    Err(e) => oauth_error(e),
                };
            }
            return pending_page(&p[i].summary.id);
        }
        if p.len() >= MAX_PENDING {
            return failure(429, "consent_capacity");
        }
        let Some(id) = random_id() else {
            return failure(503, "temporarily_unavailable");
        };
        let summary = OwnerRequest {
            id: id.clone(),
            client_id: q.client.clone(),
            redirect_uri: q.redirect.clone(),
            resource: g.resource.clone(),
            scope: g.oauth_scope.clone(),
            workspace: g.scope.workspace().into(),
            capabilities: g.capabilities.iter().map(|c| c.id().to_owned()).collect(),
            expires_at: now + PENDING_TTL,
        };
        p.push(Pending { query: q, summary });
        if self.sync_pending(&p).is_err() {
            p.pop();
            return failure(503, "temporarily_unavailable");
        }
        pending_page(&id)
    }
    fn redirect(&self, q: &AuthQuery, key: &str, value: &str) -> HttpResponse {
        let Ok(mut u) = Url::parse(&q.redirect) else {
            return failure(500, "invalid_redirect");
        };
        u.query_pairs_mut()
            .append_pair(key, value)
            .append_pair("state", &q.state)
            .append_pair("iss", &self.issuer_url);
        let Ok(location) = HeaderValue::from_str(u.as_str()) else {
            return failure(500, "invalid_redirect");
        };
        let mut r = response(302, Bytes::new());
        r.headers_mut().insert("location", location);
        harden(r)
    }
    pub(super) fn handle(&self, g: &Gateway, request: OAuthRequest<'_>) -> HttpResponse {
        let OAuthRequest {
            method,
            path,
            query,
            content_type,
            auth_present,
            data,
        } = request;
        if auth_present {
            return failure(400, "invalid_request");
        }
        let t = match now() {
            Some(t) => t,
            None => return failure(503, "temporarily_unavailable"),
        };
        match (method, path) {
            ("GET", "/.well-known/oauth-protected-resource/mcp")
                if query.is_none() && data.is_empty() =>
            {
                json_response(
                    200,
                    json!({"resource":g.resource,"authorization_servers":[self.issuer_url],"scopes_supported":[g.oauth_scope],"bearer_methods_supported":["header"]}),
                )
            }
            ("GET", "/.well-known/oauth-authorization-server")
                if query.is_none() && data.is_empty() =>
            {
                let methods = if self.client_expirations.is_empty() {
                    &["none"][..]
                } else {
                    &["none", "client_secret_post"][..]
                };
                let mut document = json!({"issuer":self.issuer_url,"authorization_endpoint":format!("{}/authorize",self.issuer_url),"token_endpoint":format!("{}/token",self.issuer_url),"revocation_endpoint":format!("{}/revoke",self.issuer_url),"response_types_supported":["code"],"grant_types_supported":["authorization_code"],"token_endpoint_auth_methods_supported":methods,"revocation_endpoint_auth_methods_supported":methods,"code_challenge_methods_supported":["S256"],"scopes_supported":[g.oauth_scope],"authorization_response_iss_parameter_supported":true});
                if self.browser.enabled() {
                    document["grant_types_supported"] =
                        json!(["authorization_code", "refresh_token"]);
                    document["token_endpoint_auth_methods_supported"] =
                        json!(["none", "client_secret_post"]);
                    document["revocation_endpoint_auth_methods_supported"] =
                        json!(["none", "client_secret_post"]);
                }
                if self.browser.armed(&self.dir, t) {
                    document["registration_endpoint"] =
                        json!(format!("{}/register", self.issuer_url));
                }
                json_response(200, document)
            }
            ("POST", "/register") if query.is_none() && self.browser.enabled() => {
                if !self.browser.armed(&self.dir, t) {
                    return failure(403, "registration_closed");
                }
                if let Some(r) = self.limit(OAuthRoute::Register) {
                    return r;
                }
                self.browser
                    .register(&self.dir, &g.oauth_scope, content_type, data, t)
            }
            ("POST", browser_pairing::FORM_PATH) if query.is_none() && self.browser.enabled() => {
                if let Some(r) = self.limit(OAuthRoute::Authorize) {
                    return r;
                }
                self.browser.finish(self, g, content_type, data, t)
            }
            ("GET", "/authorize") if data.is_empty() => {
                if let Some(r) = self.limit(OAuthRoute::Authorize) {
                    return r;
                }
                let Some(f) = query.and_then(|s| form(s.as_bytes())) else {
                    return failure(400, "invalid_request");
                };
                if !only(
                    &f,
                    &[
                        "response_type",
                        "client_id",
                        "redirect_uri",
                        "state",
                        "code_challenge",
                        "code_challenge_method",
                        "scope",
                        "resource",
                    ],
                ) || field(&f, "response_type") != Some("code")
                    || field(&f, "code_challenge_method") != Some("S256")
                    || field(&f, "resource") != Some(&g.resource)
                    || field(&f, "scope").is_some_and(|s| s != g.oauth_scope)
                {
                    return failure(400, "invalid_request");
                }
                let (Some(client), Some(redirect), Some(state), Some(challenge)) = (
                    field(&f, "client_id"),
                    field(&f, "redirect_uri"),
                    field(&f, "state"),
                    field(&f, "code_challenge"),
                ) else {
                    return failure(400, "invalid_request");
                };
                if !self.client_is_current(client, t)
                    || state.len() > 512
                    || challenge.len() != 43
                    || !challenge
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return failure(400, "invalid_request");
                }
                let q = AuthQuery {
                    client: client.into(),
                    redirect: redirect.into(),
                    state: state.into(),
                    challenge: challenge.into(),
                };
                if !g.allowed.contains(client) && browser_pairing::is_browser_client_id(client) {
                    return self.browser.begin(self, g, q, t);
                }
                if !g.allowed.contains(client) {
                    return failure(400, "invalid_request");
                }
                // Never redirect a malformed or unregistered request.
                let valid = g
                    .issuer
                    .lock()
                    .ok()
                    .and_then(|o| o.get_client(client).ok().flatten())
                    .is_some_and(|c| c.redirect_uris.iter().any(|r| r == redirect));
                if !valid {
                    return failure(400, "invalid_request");
                }
                self.approve(g, q, t)
            }
            ("POST", "/token") | ("POST", "/revoke") if query.is_none() => {
                if let Some(r) = self.limit(if path == "/token" {
                    OAuthRoute::Token
                } else {
                    OAuthRoute::Revoke
                }) {
                    return r;
                }
                if !content_type.is_some_and(|s| {
                    s.eq_ignore_ascii_case("application/x-www-form-urlencoded")
                        || s.eq_ignore_ascii_case(
                            "application/x-www-form-urlencoded; charset=utf-8",
                        )
                }) {
                    return failure(415, "invalid_request");
                }
                let Some(f) = form(data) else {
                    return failure(400, "invalid_request");
                };
                let Some(client) =
                    field(&f, "client_id").filter(|s| g.allowed(s) && self.client_is_current(s, t))
                else {
                    return failure(400, "invalid_client");
                };
                let secret = field(&f, "client_secret");
                let Ok(mut o) = g.issuer.lock() else {
                    return failure(503, "temporarily_unavailable");
                };
                if path == "/revoke" {
                    if !only(
                        &f,
                        &["client_id", "client_secret", "token", "token_type_hint"],
                    ) {
                        return failure(400, "invalid_request");
                    }
                    let Some(token) = field(&f, "token") else {
                        return failure(400, "invalid_request");
                    };
                    return match o.revoke(client, secret, token, t) {
                        Ok(()) => harden(response(200, Bytes::new())),
                        Err(e) => oauth_error(e),
                    };
                }
                let refresh_enabled = !g.allowed.contains(client)
                    && o.get_client(client)
                        .ok()
                        .flatten()
                        .is_some_and(|c| browser_pairing::supports_refresh(&c));
                if field(&f, "grant_type") == Some("refresh_token") && refresh_enabled {
                    if !only(
                        &f,
                        &[
                            "grant_type",
                            "client_id",
                            "client_secret",
                            "refresh_token",
                            "scope",
                            "resource",
                        ],
                    ) || field(&f, "scope").is_some_and(|scope| scope != g.oauth_scope)
                        || field(&f, "resource").is_some_and(|resource| resource != g.resource)
                    {
                        return failure(400, "invalid_request");
                    }
                    let Some(token) = field(&f, "refresh_token") else {
                        return failure(400, "invalid_request");
                    };
                    return match o.exchange_refresh_rotating(
                        client,
                        secret,
                        token,
                        &[&g.oauth_scope],
                        Some(&g.resource),
                        t,
                    ) {
                        Ok(v) => refresh_response(v),
                        Err(e) => oauth_error(e),
                    };
                }
                if field(&f, "grant_type") != Some("authorization_code") {
                    return failure(400, "unsupported_grant_type");
                }
                if !only(
                    &f,
                    &[
                        "grant_type",
                        "client_id",
                        "client_secret",
                        "code",
                        "code_verifier",
                        "redirect_uri",
                        "resource",
                    ],
                ) || field(&f, "resource") != Some(&g.resource)
                {
                    return failure(400, "invalid_request");
                }
                let (Some(code), Some(verifier), Some(redirect)) = (
                    field(&f, "code"),
                    field(&f, "code_verifier"),
                    field(&f, "redirect_uri"),
                ) else {
                    return failure(400, "invalid_request");
                };
                if refresh_enabled {
                    return match o.exchange_code(
                        client,
                        secret,
                        code,
                        verifier,
                        redirect,
                        Some(&g.resource),
                        t,
                    ) {
                        Ok(v) => refresh_response(v),
                        Err(e) => oauth_error(e),
                    };
                }
                match o.exchange_code_access_only(
                    client,
                    secret,
                    code,
                    verifier,
                    redirect,
                    Some(&g.resource),
                    t,
                ) {
                    Ok(v) => json_response(
                        200,
                        json!({"access_token":v.access_token,"token_type":v.token_type,"expires_in":v.expires_in,"scope":v.scope}),
                    ),
                    Err(e) => oauth_error(e),
                }
            }
            _ => failure(404, "not_found"),
        }
    }
    fn limit(&self, route: OAuthRoute) -> Option<HttpResponse> {
        match self.limiter.check(route) {
            Ok(RateLimitDecision::Allowed) => None,
            Ok(RateLimitDecision::Limited { retry_after }) => {
                let mut r = failure(429, "rate_limited");
                if let Ok(v) = HeaderValue::from_str(&retry_after.as_secs().max(1).to_string()) {
                    r.headers_mut().insert("retry-after", v);
                }
                Some(r)
            }
            Err(_) => Some(failure(503, "temporarily_unavailable")),
        }
    }
}
fn harden(mut r: HttpResponse) -> HttpResponse {
    r.headers_mut()
        .insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    r.headers_mut().insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    );
    r.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    r.headers_mut()
        .insert("pragma", HeaderValue::from_static("no-cache"));
    r
}
fn json_response(status: u16, v: Value) -> HttpResponse {
    harden(response(status, Bytes::from(v.to_string())))
}
fn refresh_response(v: yesko_core::auth::grants::Tokens) -> HttpResponse {
    json_response(
        200,
        json!({
            "access_token": v.access_token, "refresh_token": v.refresh_token,
            "token_type": v.token_type, "expires_in": v.expires_in, "scope": v.scope
        }),
    )
}
fn pending_page(id: &str) -> HttpResponse {
    let html=format!("<!doctype html><meta charset=utf-8><title>Yesko owner consent</title><h1>Local owner approval required</h1><p>Request ID: <code>{id}</code></p><p>The local owner must review and approve or deny this request using Yesko web pending or Yesko web decide. Reload this page after the decision.</p>");
    let mut r = response(200, Bytes::from(html));
    r.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    harden(r)
}
fn oauth_error(e: GrantError) -> HttpResponse {
    let (status, code) = match e {
        GrantError::InvalidClient => (400, "invalid_client"),
        GrantError::InvalidScope => (400, "invalid_scope"),
        GrantError::InvalidGrant | GrantError::InvalidToken => (400, "invalid_grant"),
        GrantError::AccessDenied => (400, "access_denied"),
        _ => (503, "temporarily_unavailable"),
    };
    json_response(status, json!({"error":code}))
}
fn form(bytes: &[u8]) -> Option<HashMap<String, String>> {
    if bytes.len() > MAX_FORM || bytes.is_empty() {
        return None;
    }
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'%'
            && !(bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
        {
            return None;
        }
    }
    let mut f = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(bytes) {
        if k.is_empty()
            || k.len() > 64
            || v.is_empty()
            || v.len() > 4096
            || k.chars()
                .chain(v.chars())
                .any(|c| c.is_control() || c == '\u{fffd}')
            || f.insert(k.into_owned(), v.into_owned()).is_some()
            || f.len() > 16
        {
            return None;
        }
    }
    Some(f)
}
fn field<'a>(f: &'a HashMap<String, String>, k: &str) -> Option<&'a str> {
    f.get(k).map(String::as_str)
}
fn only(f: &HashMap<String, String>, keys: &[&str]) -> bool {
    f.keys().all(|k| keys.contains(&k.as_str()))
}

/// Owner-selected clients and capabilities. The exact configured Claude
/// callback can also use owner-armed pairing with no implicit consent.
/// The same OAuth instance serves every route.
pub struct WebConfig {
    pub resource: String,
    pub scope: String,
    pub root: PathBuf,
    pub state_dir: PathBuf,
    pub clients: Vec<(String, String)>,
    pub capabilities: Vec<Capability>,
}
impl Gateway {
    pub fn new_web(mut cfg: WebConfig) -> Result<Self, &'static str> {
        if !cfg.root.is_dir()
            || cfg.root.canonicalize().ok().as_ref() != Some(&cfg.root)
            || cfg.clients.is_empty()
            || cfg.clients.len() > 32
        {
            return Err("invalid owner configuration");
        }
        cfg.clients.sort();
        cfg.capabilities.sort_by(|a, b| a.id().cmp(b.id()));
        let mut ids = HashSet::new();
        if cfg.clients.iter().any(|(id, redirect)| {
            id.is_empty()
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                || !ids.insert(id.clone())
                || redirect.len() > 2048
                || !Url::parse(redirect).ok().is_some_and(|u| {
                    u.scheme() == "https"
                        && u.as_str() == redirect
                        && u.query().is_none()
                        && u.fragment().is_none()
                        && u.username().is_empty()
                        && u.password().is_none()
                })
        }) {
            return Err("invalid static client or exact redirect");
        }
        // Verify the selected policy before creating durable state.
        super::HttpPolicy::new(&cfg.resource, &cfg.scope, true)?;
        if !super::valid_capabilities(&cfg.capabilities) {
            return Err("invalid tool capabilities");
        }
        safe_dir(&cfg.state_dir)
            .map_err(|_| "state directory must be existing canonical private directory")?;
        let mut secrets =
            read::<BTreeMap<String, ClientSecret>>(&cfg.state_dir, CLIENT_SECRETS_FILE)
                .map_err(|_| "invalid private OAuth client secrets")?
                .unwrap_or_default();
        if secrets.iter().any(|(id, client)| {
            !ids.contains(id)
                || client.secret.is_empty()
                || client.secret.len() > 1024
                || client.secret.chars().any(char::is_control)
        }) {
            return Err("invalid private OAuth client secrets");
        }
        let pinned = crate::session_core::RootIdentity::pin(&cfg.root)?;
        let routes = OAuthRoutes::open(
            cfg.state_dir,
            &cfg.root,
            &cfg.resource,
            &cfg.scope,
            &cfg.clients,
            &cfg.capabilities,
            secrets
                .iter()
                .map(|(id, client)| (id.clone(), client.expires_at))
                .collect(),
        )?;
        let oauth_cfg = Config::new(
            &cfg.resource,
            &cfg.scope,
            cfg.clients.iter().map(|(_, r)| r.clone()).collect(),
            None,
        )
        .map_err(|_| "invalid issuer configuration")?;
        let t = now().ok_or("clock unavailable")?;
        let mut issuer = OAuth::open(
            oauth_cfg,
            Some(routes.dir.join("web-issuer.json")),
            vec![],
            t,
        )
        .map_err(|_| "cannot open private issuer")?;
        for (id, redirect) in &cfg.clients {
            let secret = secrets.remove(id).map(|client| client.secret);
            let client = Client {
                client_id: id.clone(),
                redirect_uris: vec![redirect.clone()],
                token_endpoint_auth_method: if secret.is_some() {
                    AuthMethod::ClientSecretPost
                } else {
                    AuthMethod::None
                },
                client_secret: secret,
                grant_types: vec!["authorization_code".into()],
                extra: BTreeMap::new(),
            };
            match issuer
                .get_client(id)
                .map_err(|_| "issuer client lookup failed")?
            {
                Some(old)
                    if serde_json::to_value(&old).ok() != serde_json::to_value(&client).ok() =>
                {
                    return Err("stored client differs from owner configuration")
                }
                Some(_) => {}
                None => {
                    issuer
                        .register(client, t)
                        .map_err(|_| "static client registration failed")?;
                }
            }
        }
        let mut g = Gateway::new(
            &cfg.resource,
            &cfg.scope,
            cfg.root,
            cfg.clients.into_iter().map(|(id, _)| id).collect(),
            cfg.capabilities,
            Arc::new(Mutex::new(issuer)),
        )?;
        if !pinned.matches(g.scope.workspace()) {
            return Err("workspace identity changed during startup");
        }
        g.server.state_dir = routes.dir.join("search");
        g.server.backup_dir = routes.dir.join("backups");
        g.server.job_dir = routes.dir.join("jobs");
        if g.capabilities
            .iter()
            .any(|cap| crate::command_tools::requires_worker(cap.id()))
            && !g.server.job_worker.is_file()
        {
            return Err("background and interactive job tools require Yesko worker native");
        }
        g.oauth_routes = Some(routes);
        Ok(g)
    }
}
