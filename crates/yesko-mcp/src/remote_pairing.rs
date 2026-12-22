//! Locally armed browser pairing for the exact configured Claude callback.
//! Temporary registrations/codes require no new network access to local state.
use super::*;
use std::collections::BTreeMap;

pub(super) const CALLBACK: &str = "https://claude.ai/api/mcp/auth_callback";
pub(super) const FORM_PATH: &str = "/pairing/authorize";
const WINDOW_FILE: &str = "web-browser-pairing-window.json";
const CLIENT_PREFIX: &str = "yesko-paired-";
const OWNER_TTL: u64 = 600;
const TEMP_LIMIT: usize = 8;
const PAIRED_MARKER: &str = "yesko_owner_paired_v1";

/// Sensitive code: no Debug, cloning or serialization.
pub struct OwnerPairing {
    pub code: String,
    pub expires_at: u64,
    generation: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Window {
    expires_at: u64,
    generation: String,
}

fn pairing(dir: &Path) -> io::Result<Pairing> {
    Pairing::open_browser(dir.to_path_buf()).map_err(|_| bad())
}

fn live_window(dir: &Path, t: u64) -> io::Result<Option<Window>> {
    let window = read::<Window>(dir, WINDOW_FILE)?
        .filter(|w| w.expires_at > t && valid_owner_request_id(&w.generation));
    if window.is_some() && pairing(dir)?.active(t).map_err(|_| bad())? {
        Ok(window)
    } else {
        Ok(None)
    }
}

fn configured(dir: &Path) -> io::Result<bool> {
    // Inspect only the previously pinned issuer binding; no key or token read.
    let binding = read::<Value>(dir, "web-binding.json")?.ok_or_else(bad)?;
    let clients: Vec<(String, String)> =
        serde_json::from_value(binding.get("clients").cloned().ok_or_else(bad)?)
            .map_err(|_| bad())?;
    Ok(clients.iter().any(|(_, uri)| uri == CALLBACK))
}

/// Create/replace a ten-minute, one-use pairing by a local owner only.
pub fn owner_arm_pairing(dir: &Path) -> io::Result<OwnerPairing> {
    safe_dir(dir)?;
    let _lock = consent_lock(dir)?;
    if !configured(dir)? {
        return Err(bad());
    }
    let t = now().ok_or_else(bad)?;
    let window = Window {
        expires_at: t.checked_add(OWNER_TTL).ok_or_else(bad)?,
        generation: random_id().ok_or_else(bad)?,
    };
    let pairing = pairing(dir)?;
    let code = pairing.arm(t).map_err(|_| bad())?;
    if let Err(error) = write(dir, WINDOW_FILE, &window) {
        let _ = pairing.disarm();
        return Err(error);
    }
    Ok(OwnerPairing {
        code,
        expires_at: window.expires_at,
        generation: window.generation,
    })
}

/// A stale window never cancels a newer explicit pairing.
pub fn owner_disarm_pairing(dir: &Path, handle: &OwnerPairing) -> io::Result<()> {
    safe_dir(dir)?;
    let _lock = consent_lock(dir)?;
    if live_window(dir, now().ok_or_else(bad)?)?.is_some_and(|w| w.generation == handle.generation)
    {
        pairing(dir)?.disarm().map_err(|_| bad())?;
    }
    Ok(())
}

pub fn owner_pairing_active(dir: &Path, handle: &OwnerPairing) -> io::Result<bool> {
    safe_dir(dir)?;
    let _lock = consent_lock(dir)?;
    Ok(
        live_window(dir, now().ok_or_else(bad)?)?
            .is_some_and(|w| w.generation == handle.generation),
    )
}

pub(super) fn is_browser_client_id(id: &str) -> bool {
    id.strip_prefix(CLIENT_PREFIX)
        .is_some_and(valid_owner_request_id)
}

fn is_approved(client: &Client) -> bool {
    is_browser_client_id(&client.client_id)
        && client.redirect_uris.len() == 1
        && client.redirect_uris[0] == CALLBACK
        && client.extra.get(PAIRED_MARKER) == Some(&Value::Bool(true))
}

pub(super) fn supports_refresh(client: &Client) -> bool {
    is_approved(client)
        && client
            .grant_types
            .iter()
            .any(|grant| grant == "refresh_token")
}

#[derive(Default)]
struct Attempts {
    generation: String,
    clients: Vec<Client>,
    requests: Vec<(String, AuthQuery)>,
}
impl Attempts {
    fn switch(&mut self, generation: String) {
        if self.generation != generation {
            *self = Self {
                generation,
                ..Self::default()
            };
        }
    }
}

pub(super) struct BrowserPairing {
    enabled: bool,
    attempts: Mutex<Attempts>,
}

#[derive(Deserialize)]
struct Metadata {
    redirect_uris: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<AuthMethod>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
    #[serde(default)]
    scope: Option<String>,
}

impl BrowserPairing {
    pub(super) fn new(clients: &[(String, String)]) -> Self {
        Self {
            enabled: clients.iter().any(|(_, uri)| uri == CALLBACK),
            attempts: Mutex::new(Attempts::default()),
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.enabled
    }

    pub(super) fn armed(&self, dir: &Path, t: u64) -> bool {
        self.enabled
            && consent_lock(dir).is_ok_and(|_lock| live_window(dir, t).is_ok_and(|w| w.is_some()))
    }

    pub(super) fn approved(&self, g: &Gateway, id: &str) -> bool {
        self.enabled
            && is_browser_client_id(id)
            && g.issuer
                .lock()
                .ok()
                .and_then(|o| o.get_client(id).ok().flatten())
                .is_some_and(|c| is_approved(&c))
    }

    pub(super) fn register(
        &self,
        dir: &Path,
        scope: &str,
        content_type: Option<&str>,
        data: &[u8],
        t: u64,
    ) -> HttpResponse {
        if !content_type.is_some_and(|s| {
            s.eq_ignore_ascii_case("application/json")
                || s.eq_ignore_ascii_case("application/json; charset=utf-8")
        }) {
            return failure(415, "invalid_request");
        }
        let Ok(meta) = serde_json::from_slice::<Metadata>(data) else {
            return failure(400, "invalid_client_metadata");
        };
        if meta.redirect_uris != [CALLBACK]
            || meta
                .scope
                .as_deref()
                .is_some_and(|v| !v.is_empty() && v != scope)
            || meta.response_types.as_ref().is_some_and(|v| v != &["code"])
            || meta.grant_types.as_ref().is_some_and(|v| {
                !v.iter().any(|s| s == "authorization_code")
                    || v.len() > 2
                    || v.iter()
                        .any(|s| s != "authorization_code" && s != "refresh_token")
            })
        {
            return failure(400, "invalid_client_metadata");
        }
        let Ok(_local) = consent_lock(dir) else {
            return failure(503, "temporarily_unavailable");
        };
        let Ok(Some(window)) = live_window(dir, t) else {
            return failure(403, "registration_closed");
        };
        let Ok(mut a) = self.attempts.lock() else {
            return failure(503, "temporarily_unavailable");
        };
        a.switch(window.generation);
        if a.clients.len() >= TEMP_LIMIT {
            return failure(429, "registration_capacity");
        }
        let Some(random) = random_id() else {
            return failure(503, "temporarily_unavailable");
        };
        let method = meta
            .token_endpoint_auth_method
            .unwrap_or(AuthMethod::ClientSecretPost);
        let secret = if method == AuthMethod::ClientSecretPost {
            let Some(s) = random_id() else {
                return failure(503, "temporarily_unavailable");
            };
            Some(s)
        } else {
            None
        };
        let id = format!("{CLIENT_PREFIX}{random}");
        let mut grants = vec!["authorization_code".into()];
        if meta
            .grant_types
            .as_ref()
            .is_some_and(|v| v.iter().any(|s| s == "refresh_token"))
        {
            grants.push("refresh_token".into());
        }
        let client = Client {
            client_id: id.clone(),
            client_secret: secret,
            redirect_uris: vec![CALLBACK.into()],
            token_endpoint_auth_method: method,
            grant_types: grants,
            extra: BTreeMap::from([(PAIRED_MARKER.into(), Value::Bool(true))]),
        };
        let mut result = json!({
            "client_id": id, "client_id_issued_at": t, "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": method, "grant_types": client.grant_types,
            "response_types": ["code"], "scope": scope
        });
        if let Some(secret) = &client.client_secret {
            result["client_secret"] = json!(secret);
            result["client_secret_expires_at"] = json!(0);
        }
        a.clients.push(client);
        json_response(201, result)
    }

    pub(super) fn begin(
        &self,
        route: &OAuthRoutes,
        g: &Gateway,
        q: AuthQuery,
        t: u64,
    ) -> HttpResponse {
        if !self.enabled || q.redirect != CALLBACK {
            return failure(400, "invalid_request");
        }
        let Ok(_local) = consent_lock(&route.dir) else {
            return failure(503, "temporarily_unavailable");
        };
        let Ok(Some(window)) = live_window(&route.dir, t) else {
            return failure(403, "pairing_closed");
        };
        let Ok(mut a) = self.attempts.lock() else {
            return failure(503, "temporarily_unavailable");
        };
        a.switch(window.generation);
        if !a.clients.iter().any(|c| c.client_id == q.client) && !self.approved(g, &q.client) {
            return failure(400, "invalid_client");
        }
        if let Some((id, _)) = a.requests.iter().find(|(_, prior)| *prior == q) {
            return pairing_page(id);
        }
        if a.requests.len() >= TEMP_LIMIT {
            return failure(429, "consent_capacity");
        }
        let Some(id) = random_id() else {
            return failure(503, "temporarily_unavailable");
        };
        a.requests.push((id.clone(), q));
        pairing_page(&id)
    }

    pub(super) fn finish(
        &self,
        route: &OAuthRoutes,
        g: &Gateway,
        content_type: Option<&str>,
        data: &[u8],
        t: u64,
    ) -> HttpResponse {
        if !content_type.is_some_and(|s| {
            s.eq_ignore_ascii_case("application/x-www-form-urlencoded")
                || s.eq_ignore_ascii_case("application/x-www-form-urlencoded; charset=utf-8")
        }) {
            return failure(415, "invalid_request");
        }
        let Some(fields) = form(data) else {
            return failure(400, "invalid_request");
        };
        let (Some(id), Some(code)) = (field(&fields, "request_id"), field(&fields, "pairing_code"))
        else {
            return failure(400, "invalid_request");
        };
        if !only(&fields, &["request_id", "pairing_code"]) || !valid_owner_request_id(id) {
            return failure(400, "invalid_request");
        }
        let Ok(_local) = consent_lock(&route.dir) else {
            return failure(503, "temporarily_unavailable");
        };
        let Ok(Some(window)) = live_window(&route.dir, t) else {
            return failure(403, "pairing_closed");
        };
        let Ok(mut a) = self.attempts.lock() else {
            return failure(503, "temporarily_unavailable");
        };
        // A stale form from before a re-arm can neither consume the new code nor approve.
        if a.generation != window.generation {
            return failure(403, "invalid_pairing");
        }
        let Some(index) = a
            .requests
            .iter()
            .position(|(request_id, _)| request_id == id)
        else {
            return failure(403, "invalid_pairing");
        };
        if !g.root_identity.matches(g.scope.workspace()) {
            return failure(403, "workspace_identity_changed");
        }
        let Ok(pairing) = pairing(&route.dir) else {
            return failure(503, "temporarily_unavailable");
        };
        match pairing.consume(code, t) {
            Ok(true) => {}
            Ok(false) => return failure(403, "invalid_pairing"),
            Err(_) => return failure(503, "temporarily_unavailable"),
        }
        let (_, q) = a.requests.swap_remove(index);
        let registered = a.clients.iter().find(|c| c.client_id == q.client).cloned();
        *a = Attempts::default();
        let Ok(mut issuer) = g.issuer.lock() else {
            return failure(503, "temporarily_unavailable");
        };
        if let Some(client) = registered {
            if let Err(e) = issuer.register(client, t) {
                return oauth_error(e);
            }
        } else if !issuer
            .get_client(&q.client)
            .ok()
            .flatten()
            .is_some_and(|c| is_approved(&c))
        {
            return failure(403, "invalid_client");
        }
        let result = issuer.authorize(
            &q.client,
            &q.redirect,
            &q.challenge,
            Some(&g.resource),
            &[&g.oauth_scope],
            t,
            |c| {
                c.client_id == q.client
                    && c.redirect_uri == CALLBACK
                    && c.resource == g.resource
                    && c.scope == g.oauth_scope
            },
        );
        match result {
            Ok(code) => {
                let mut r = route.redirect(&q, "code", &code);
                if r.status() == hyper::StatusCode::FOUND {
                    *r.status_mut() = hyper::StatusCode::SEE_OTHER;
                }
                r
            }
            Err(e) => oauth_error(e),
        }
    }
}

fn pairing_page(id: &str) -> HttpResponse {
    let html = format!(
        "<!doctype html><meta charset=utf-8><title>Yesko owner pairing</title><h1>Connect Claude to Yesko</h1>\
         <p>This grants access to the configured Yesko tools. Only continue for a connection you started.</p>\
         <p>Callback: {CALLBACK}</p><form method=post action=\"{FORM_PATH}\">\
         <input type=hidden name=request_id value=\"{id}\">\
         <label>Local one-time pairing code <input type=password name=pairing_code maxlength=32 required autocomplete=off></label>\
         <button type=submit>Authorize</button></form>"
    );
    let mut r = harden(response(200, Bytes::from(html)));
    r.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    r.headers_mut()
        .insert("referrer-policy", HeaderValue::from_static("strict-origin"));
    r.headers_mut().insert("content-security-policy", HeaderValue::from_static(
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://claude.ai/api/mcp/auth_callback",
    ));
    r
}
