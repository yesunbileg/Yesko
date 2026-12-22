//! Linux OAuth grant core. A single service owns the state file.
//! HTTP routing and owner UI are deliberately delegated to the host adapter.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};
use subtle::ConstantTimeEq;
use url::Url;
#[path = "grants_store.rs"]
mod store;

const ACCESS_TTL: u64 = 300;
const REFRESH_TTL: u64 = 30 * 86400;
const CODE_TTL: u64 = 300;
const CLIENT_LIMIT: usize = 32;
const CODE_LIMIT: usize = 64;
const REFRESH_LIMIT: usize = 64;
const ACCESS_LIMIT: usize = 256;
// Enough for 30 days of 5-minute refreshes for three simultaneous typical
// families. Exhaustion rejects renewal rather than forgetting older replay evidence.
const REPLAY_LIMIT: usize = 32768;
const ISSUER_STORE_LIMIT: usize = 12 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Configuration,
    InvalidClientMetadata,
    InvalidClient,
    InvalidGrant,
    InvalidScope,
    InvalidToken,
    AccessDenied,
    Storage,
    Entropy,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
fn digest(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}
fn challenge(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(s.as_bytes()))
}
fn random() -> Result<String> {
    let mut bytes = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error::Entropy)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}
fn random_hex<const N: usize>() -> Result<String> {
    let mut bytes = [0u8; N];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error::Entropy)?;
    Ok(bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(""))
}
fn token_shape(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn hex_shape(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn same(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}
fn verifier_shape(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}
fn https_url(s: &str) -> Option<Url> {
    let u = Url::parse(s).ok()?;
    (u.scheme() == "https"
        && u.username().is_empty()
        && u.password().is_none()
        && u.fragment().is_none()
        && u.host_str().is_some())
    .then_some(u)
}
/// Matches the reference callback policy only; this does not establish provider support.
pub fn official_redirect(s: &str) -> bool {
    let Some(u) = https_url(s) else {
        return false;
    };
    if u.port().is_some() || u.query().is_some() {
        return false;
    }
    match u.host_str() {
        Some("claude.ai") => u.path() == "/api/mcp/auth_callback",
        Some(
            "oauth-redirect.googleusercontent.com"
            | "oauth-redirect-sandbox.googleusercontent.com"
            | "oauth-redirect-test.googleusercontent.com",
        ) => {
            let suffix = u
                .path()
                .strip_prefix("/r/")
                .or_else(|| u.path().strip_prefix("/a/"));
            suffix.is_some_and(|s| {
                (1..=512).contains(&s.len())
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._~%-".contains(&b))
            })
        }
        _ => false,
    }
}
pub struct Config {
    resource: String,
    scope: String,
    redirects: BTreeSet<String>,
    allow: Option<fn(&str) -> bool>,
}
impl Config {
    pub fn new(
        resource: &str,
        scope: &str,
        redirects: Vec<String>,
        allow: Option<fn(&str) -> bool>,
    ) -> Result<Self> {
        let u = https_url(resource).ok_or(Error::Configuration)?;
        if u.path() != "/mcp"
            || u.query().is_some()
            || scope.is_empty()
            || (redirects.is_empty() && allow.is_none())
            || redirects.iter().any(|s| https_url(s).is_none())
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            resource: u.to_string(),
            scope: scope.into(),
            redirects: redirects.into_iter().collect(),
            allow,
        })
    }
    fn redirect_allowed(&self, s: &str) -> bool {
        https_url(s).is_some()
            && (self.redirects.contains(s) || self.allow.is_some_and(|allow| allow(s)))
    }
    fn valid_resource(&self, r: Option<&str>) -> bool {
        r.is_none_or(|r| r == self.resource)
    }
    fn valid_scope(&self, scopes: &[&str]) -> bool {
        scopes.iter().all(|s| *s == self.scope)
    }
}
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    None,
    #[default]
    ClientSecretPost,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Client {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: AuthMethod,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl Client {
    fn valid(&self, c: &Config) -> bool {
        !self.client_id.is_empty()
            && !self.redirect_uris.is_empty()
            && self.redirect_uris.iter().all(|r| c.redirect_allowed(r))
            && self
                .grant_types
                .iter()
                .all(|g| g == "authorization_code" || g == "refresh_token")
            && (match self.token_endpoint_auth_method {
                AuthMethod::None => true,
                AuthMethod::ClientSecretPost => {
                    self.client_secret.as_ref().is_some_and(|s| !s.is_empty())
                }
            })
            && !self.extra.keys().any(|k| {
                [
                    "client_id",
                    "client_secret",
                    "redirect_uris",
                    "token_endpoint_auth_method",
                    "grant_types",
                ]
                .contains(&k.as_str())
            })
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Grant {
    client_id: String,
    family: String,
    expires_at: f64,
}
struct Code {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    expires_at: u64,
}
#[derive(Serialize, Deserialize)]
struct Disk {
    version: u32,
    resource: String,
    scope: String,
    clients: Vec<(String, Client)>,
    access: Vec<(String, Grant)>,
    refresh: Vec<(String, Grant)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    refresh_used: Vec<(String, Grant)>,
}
#[derive(Serialize)]
pub struct Tokens {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    pub refresh_token: String,
    pub scope: String,
}
pub struct Access {
    pub client_id: String,
    pub scopes: Vec<String>,
    pub resource: String,
    pub expires_at: f64,
}
pub struct Consent<'a> {
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub resource: &'a str,
    pub scope: &'a str,
}
pub struct OAuth {
    config: Config,
    path: Option<PathBuf>,
    failed: bool,
    disk_version: u32,
    clients: BTreeMap<String, Client>,
    codes: BTreeMap<String, Code>,
    access: BTreeMap<String, Grant>,
    refresh: BTreeMap<String, Grant>,
    refresh_used: BTreeMap<String, Grant>,
}
fn unique<T>(v: Vec<(String, T)>, limit: usize) -> Result<BTreeMap<String, T>> {
    let len = v.len();
    if len > limit {
        return Err(Error::Storage);
    }
    let m: BTreeMap<_, _> = v.into_iter().collect();
    if m.len() != len {
        return Err(Error::Storage);
    }
    Ok(m)
}
impl OAuth {
    pub fn open(
        config: Config,
        path: Option<PathBuf>,
        pre_registered: Vec<Client>,
        now: u64,
    ) -> Result<Self> {
        let mut o = Self {
            config,
            path,
            failed: false,
            disk_version: 1,
            clients: BTreeMap::new(),
            codes: BTreeMap::new(),
            access: BTreeMap::new(),
            refresh: BTreeMap::new(),
            refresh_used: BTreeMap::new(),
        };
        if let Some(p) = &o.path {
            store::prepare(p)?;
            if let Some(d) = store::load::<Disk>(p, ISSUER_STORE_LIMIT)? {
                if !matches!(d.version, 1 | 2)
                    || (d.version == 1 && !d.refresh_used.is_empty())
                    || d.resource != o.config.resource
                    || d.scope != o.config.scope
                {
                    return Err(Error::Storage);
                }
                o.disk_version = d.version;
                o.clients = unique(d.clients, CLIENT_LIMIT)?;
                o.access = unique(d.access, ACCESS_LIMIT)?;
                o.refresh = unique(d.refresh, REFRESH_LIMIT)?;
                o.refresh_used = unique(d.refresh_used, REPLAY_LIMIT)?;
                if o.refresh_used
                    .keys()
                    .any(|k| o.refresh.contains_key(k) || o.access.contains_key(k))
                {
                    return Err(Error::Storage);
                }
                if o.clients
                    .iter()
                    .any(|(id, c)| id != &c.client_id || !c.valid(&o.config))
                {
                    return Err(Error::Storage);
                }
                for m in [&o.access, &o.refresh, &o.refresh_used] {
                    if m.iter().any(|(k, g)| {
                        !hex_shape(k, 64)
                            || !o.clients.contains_key(&g.client_id)
                            || !g.expires_at.is_finite()
                            || !token_shape(&g.family)
                    }) {
                        return Err(Error::Storage);
                    }
                }
                // Each family must belong to only one client, even in imported snapshots.
                let mut families = BTreeMap::new();
                for g in o
                    .access
                    .values()
                    .chain(o.refresh.values())
                    .chain(o.refresh_used.values())
                {
                    if families
                        .insert(&g.family, &g.client_id)
                        .is_some_and(|id| id != &g.client_id)
                    {
                        return Err(Error::Storage);
                    }
                }
            }
        }
        for c in pre_registered {
            o.insert_client(c)?;
        }
        o.prune(now)?;
        o.persist()?;
        Ok(o)
    }
    fn check(&self) -> Result<()> {
        if self.failed {
            Err(Error::Storage)
        } else {
            Ok(())
        }
    }
    fn persist(&mut self) -> Result<()> {
        self.check()?;
        if let Some(p) = &self.path {
            let d = Disk {
                version: self.disk_version,
                resource: self.config.resource.clone(),
                scope: self.config.scope.clone(),
                clients: self.clients.clone().into_iter().collect(),
                access: self.access.clone().into_iter().collect(),
                refresh: self.refresh.clone().into_iter().collect(),
                refresh_used: self.refresh_used.clone().into_iter().collect(),
            };
            if store::save(p, &d, ISSUER_STORE_LIMIT).is_err() {
                self.failed = true;
                return Err(Error::Storage);
            }
        }
        Ok(())
    }
    fn prune(&mut self, now: u64) -> Result<()> {
        self.check()?;
        self.codes.retain(|_, c| c.expires_at > now);
        self.access.retain(|_, g| g.expires_at > now as f64);
        self.refresh.retain(|_, g| g.expires_at > now as f64);
        self.refresh_used.retain(|_, g| g.expires_at > now as f64);
        Ok(())
    }
    fn insert_client(&mut self, c: Client) -> Result<()> {
        if self.clients.len() >= CLIENT_LIMIT
            || self.clients.contains_key(&c.client_id)
            || !c.valid(&self.config)
        {
            return Err(Error::InvalidClientMetadata);
        }
        self.clients.insert(c.client_id.clone(), c);
        Ok(())
    }
    pub fn get_client(&self, id: &str) -> Result<Option<Client>> {
        self.check()?;
        Ok(self.clients.get(id).cloned())
    }
    pub fn register(&mut self, c: Client, now: u64) -> Result<Client> {
        self.prune(now)?;
        self.insert_client(c.clone())?;
        self.persist()?;
        Ok(c)
    }
    fn authenticate(&self, id: &str, secret: Option<&str>) -> Result<()> {
        self.check()?;
        let c = self.clients.get(id).ok_or(Error::InvalidClient)?;
        match c.token_endpoint_auth_method {
            AuthMethod::None if secret.is_none() => Ok(()),
            AuthMethod::ClientSecretPost
                if c.client_secret
                    .as_deref()
                    .zip(secret)
                    .is_some_and(|(a, b)| same(&digest(a), &digest(b))) =>
            {
                Ok(())
            }
            _ => Err(Error::InvalidClient),
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub fn authorize(
        &mut self,
        id: &str,
        redirect: &str,
        pkce: &str,
        resource: Option<&str>,
        scopes: &[&str],
        now: u64,
        approve: impl FnOnce(&Consent<'_>) -> bool,
    ) -> Result<String> {
        self.prune(now)?;
        let client = self.clients.get(id).ok_or(Error::InvalidGrant)?;
        if !client.redirect_uris.iter().any(|r| r == redirect)
            || !self.config.redirect_allowed(redirect)
            || !self.config.valid_resource(resource)
            || !self.config.valid_scope(scopes)
            || !token_shape(pkce)
            || self.codes.len() >= CODE_LIMIT
        {
            return Err(Error::InvalidGrant);
        }
        if !approve(&Consent {
            client_id: id,
            redirect_uri: redirect,
            resource: &self.config.resource,
            scope: &self.config.scope,
        }) {
            return Err(Error::AccessDenied);
        }
        let code = random()?;
        let key = digest(&code);
        if self.codes.contains_key(&key) {
            return Err(Error::Entropy);
        }
        self.codes.insert(
            key,
            Code {
                client_id: id.into(),
                redirect_uri: redirect.into(),
                code_challenge: pkce.into(),
                expires_at: now.checked_add(CODE_TTL).ok_or(Error::InvalidGrant)?,
            },
        );
        Ok(code)
    }
    pub fn challenge_for_code(&mut self, id: &str, code: &str, now: u64) -> Result<String> {
        self.prune(now)?;
        self.codes
            .get(&digest(code))
            .filter(|c| c.client_id == id)
            .map(|c| c.code_challenge.clone())
            .ok_or(Error::InvalidGrant)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn exchange_code(
        &mut self,
        id: &str,
        secret: Option<&str>,
        code: &str,
        verifier: &str,
        redirect: &str,
        resource: Option<&str>,
        now: u64,
    ) -> Result<Tokens> {
        self.exchange_code_inner(id, secret, code, verifier, redirect, resource, now, true)
    }
    /// Access-only authorization code exchange. Public clients must not receive
    /// an unrotated refresh token. No refresh entry or raw refresh token is created.
    #[allow(clippy::too_many_arguments)]
    pub fn exchange_code_access_only(
        &mut self,
        id: &str,
        secret: Option<&str>,
        code: &str,
        verifier: &str,
        redirect: &str,
        resource: Option<&str>,
        now: u64,
    ) -> Result<Tokens> {
        self.exchange_code_inner(id, secret, code, verifier, redirect, resource, now, false)
    }
    #[allow(clippy::too_many_arguments)]
    fn exchange_code_inner(
        &mut self,
        id: &str,
        secret: Option<&str>,
        code: &str,
        verifier: &str,
        redirect: &str,
        resource: Option<&str>,
        now: u64,
        issue_refresh: bool,
    ) -> Result<Tokens> {
        self.prune(now)?;
        self.authenticate(id, secret)?;
        let key = digest(code);
        let c = self.codes.get(&key).ok_or(Error::InvalidGrant)?;
        if c.client_id != id
            || c.redirect_uri != redirect
            || !self.config.valid_resource(resource)
            || !verifier_shape(verifier)
            || !same(&c.code_challenge, &challenge(verifier))
        {
            return Err(Error::InvalidGrant);
        }
        if (issue_refresh && self.refresh.len() >= REFRESH_LIMIT)
            || self.access.len() >= ACCESS_LIMIT
        {
            return Err(Error::InvalidGrant);
        }
        let rt = if issue_refresh {
            random()?
        } else {
            String::new()
        };
        let at = random()?;
        let family = random()?;
        let rk = digest(&rt);
        let ak = digest(&at);
        if (issue_refresh
            && (rk == ak
                || self.refresh.contains_key(&rk)
                || self.access.contains_key(&rk)
                || self.refresh_used.contains_key(&rk)))
            || self.access.contains_key(&ak)
            || self.refresh.contains_key(&ak)
            || self.refresh_used.contains_key(&ak)
            || self
                .access
                .values()
                .chain(self.refresh.values())
                .chain(self.refresh_used.values())
                .any(|g| g.family == family)
        {
            return Err(Error::Entropy);
        }
        let grant = Grant {
            client_id: id.into(),
            family,
            expires_at: now.checked_add(REFRESH_TTL).ok_or(Error::InvalidGrant)? as f64,
        };
        let access = Grant {
            expires_at: now.checked_add(ACCESS_TTL).ok_or(Error::InvalidGrant)? as f64,
            ..grant.clone()
        };
        self.codes.remove(&key);
        if issue_refresh {
            self.refresh.insert(rk, grant);
        }
        self.access.insert(ak, access);
        self.persist()?;
        Ok(self.tokens(at, rt))
    }
    fn tokens(&self, access_token: String, refresh_token: String) -> Tokens {
        Tokens {
            access_token,
            refresh_token,
            token_type: "Bearer",
            expires_in: ACCESS_TTL,
            scope: self.config.scope.clone(),
        }
    }
    pub fn exchange_refresh(
        &mut self,
        id: &str,
        secret: Option<&str>,
        token: &str,
        scopes: &[&str],
        resource: Option<&str>,
        now: u64,
    ) -> Result<Tokens> {
        self.prune(now)?;
        self.authenticate(id, secret)?;
        let key = digest(token);
        let mut g = self
            .refresh
            .get(&key)
            .filter(|g| g.client_id == id && self.config.valid_resource(resource))
            .cloned()
            .ok_or(Error::InvalidGrant)?;
        if !self.config.valid_scope(scopes) {
            return Err(Error::InvalidScope);
        }
        if self.access.len() >= ACCESS_LIMIT {
            return Err(Error::InvalidGrant);
        }
        let at = random()?;
        let ak = digest(&at);
        if self.access.contains_key(&ak)
            || self.refresh.contains_key(&ak)
            || self.refresh_used.contains_key(&ak)
        {
            return Err(Error::Entropy);
        }
        g.expires_at = now.checked_add(REFRESH_TTL).ok_or(Error::InvalidGrant)? as f64;
        let access = Grant {
            expires_at: now.checked_add(ACCESS_TTL).ok_or(Error::InvalidGrant)? as f64,
            ..g.clone()
        };
        self.refresh.insert(key, g);
        self.access.insert(ak, access);
        self.persist()?;
        Ok(self.tokens(at, token.into()))
    }
    /// Rotate an explicitly enabled client's refresh token. A used-token
    /// tombstone is durable for its family lifetime and replay revokes the
    /// family. Do not use the legacy nonrotating API for these clients.
    pub fn exchange_refresh_rotating(
        &mut self,
        id: &str,
        secret: Option<&str>,
        token: &str,
        scopes: &[&str],
        resource: Option<&str>,
        now: u64,
    ) -> Result<Tokens> {
        self.prune(now)?;
        self.authenticate(id, secret)?;
        if !token_shape(token)
            || !self.config.valid_resource(resource)
            || !self
                .clients
                .get(id)
                .is_some_and(|c| c.grant_types.iter().any(|g| g == "refresh_token"))
        {
            return Err(Error::InvalidGrant);
        }
        if !self.config.valid_scope(scopes) {
            return Err(Error::InvalidScope);
        }
        let key = digest(token);
        if let Some(family) = self
            .refresh_used
            .get(&key)
            .filter(|g| g.client_id == id)
            .map(|g| g.family.clone())
        {
            self.drop_family(&family);
            self.persist()?;
            return Err(Error::InvalidGrant);
        }
        let grant = self
            .refresh
            .get(&key)
            .filter(|g| g.client_id == id)
            .cloned()
            .ok_or(Error::InvalidGrant)?;
        if self.refresh_used.len() >= REPLAY_LIMIT || self.access.len() >= ACCESS_LIMIT {
            return Err(Error::InvalidGrant);
        }
        let access = random()?;
        let refresh = random()?;
        let ak = digest(&access);
        let rk = digest(&refresh);
        if ak == rk
            || [&ak, &rk].iter().any(|k| {
                self.access.contains_key(*k)
                    || self.refresh.contains_key(*k)
                    || self.refresh_used.contains_key(*k)
            })
        {
            return Err(Error::Entropy);
        }
        // Keep the original family's fixed expiry; rotation does not extend it.
        let access_expiry = now
            .checked_add(ACCESS_TTL)
            .ok_or(Error::InvalidGrant)?
            .min(grant.expires_at as u64);
        self.refresh.remove(&key);
        // A v1 executable must fail closed rather than drop used-token evidence.
        self.disk_version = 2;
        self.refresh_used.insert(key, grant.clone());
        self.refresh.insert(rk, grant.clone());
        self.access.insert(
            ak,
            Grant {
                expires_at: access_expiry as f64,
                ..grant
            },
        );
        self.persist()?;
        let mut tokens = self.tokens(access, refresh);
        tokens.expires_in = access_expiry - now;
        Ok(tokens)
    }

    fn drop_family(&mut self, family: &str) {
        self.access.retain(|_, g| g.family != family);
        self.refresh.retain(|_, g| g.family != family);
        self.refresh_used.retain(|_, g| g.family != family);
    }

    pub fn verify_access(&mut self, token: &str, now: u64) -> Result<Access> {
        self.prune(now)?;
        let a = self.access.get(&digest(token)).ok_or(Error::InvalidToken)?;
        Ok(Access {
            client_id: a.client_id.clone(),
            scopes: vec![self.config.scope.clone()],
            resource: self.config.resource.clone(),
            expires_at: a.expires_at,
        })
    }
    pub fn revoke(&mut self, id: &str, secret: Option<&str>, token: &str, _now: u64) -> Result<()> {
        self.authenticate(id, secret)?;
        let key = digest(token);
        let Some(g) = self
            .refresh
            .get(&key)
            .or_else(|| self.access.get(&key))
            .or_else(|| self.refresh_used.get(&key))
            .filter(|g| g.client_id == id)
        else {
            return Ok(());
        };
        let family = g.family.clone();
        self.drop_family(&family);
        self.persist()
    }
}

/// File-backed one-use owner pairing. All operations use a private advisory lock.
pub struct Pairing {
    path: PathBuf,
}
#[derive(Serialize, Deserialize)]
struct PairRecord {
    hash: String,
    expires: f64,
}
impl Pairing {
    pub fn open(dir: PathBuf) -> Result<Self> {
        Self::open_file(dir.join("pairing.json"))
    }
    /// Keep browser-visible owner codes independent of internal A/D proofs.
    pub fn open_browser(dir: PathBuf) -> Result<Self> {
        Self::open_file(dir.join("web-browser-pairing.json"))
    }
    fn open_file(path: PathBuf) -> Result<Self> {
        store::prepare(&path)?;
        Ok(Self { path })
    }
    pub fn arm(&self, now: u64) -> Result<String> {
        let _lock = store::lock(&self.path)?;
        let code = random_hex::<16>()?;
        store::save(
            &self.path,
            &PairRecord {
                hash: digest(&code),
                expires: now.checked_add(600).ok_or(Error::InvalidGrant)? as f64,
            },
            1024,
        )?;
        Ok(code)
    }
    fn valid(&self, now: u64) -> Option<PairRecord> {
        store::load::<PairRecord>(&self.path, 1024)
            .ok()
            .flatten()
            .filter(|r| r.expires.is_finite() && r.expires > now as f64 && hex_shape(&r.hash, 64))
    }
    pub fn active(&self, now: u64) -> Result<bool> {
        let _lock = store::lock(&self.path)?;
        Ok(self.valid(now).is_some())
    }
    pub fn consume(&self, code: &str, now: u64) -> Result<bool> {
        let _lock = store::lock(&self.path)?;
        if !hex_shape(code, 32)
            || !self
                .valid(now)
                .is_some_and(|r| same(&r.hash, &digest(code)))
        {
            return Ok(false);
        }
        store::remove(&self.path)?;
        Ok(true)
    }
    pub fn disarm(&self) -> Result<()> {
        let _lock = store::lock(&self.path)?;
        store::remove(&self.path)
    }
}
