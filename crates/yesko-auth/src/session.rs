//! Shared session authorization policy for trusted transport adapters.
//! Callers must authenticate principals, resolve workspace scope and validate
//! backend arguments before invoking this module. This is not filesystem confinement.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

#[derive(Clone, PartialEq, Eq)]
pub struct Principal(PrincipalKind);
#[derive(Clone, PartialEq, Eq)]
enum PrincipalKind {
    Local(String),
    Remote {
        client: String,
        resource: String,
        credential: [u8; 32],
    },
}
fn valid_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control)
}
impl Principal {
    /// Trusted local launcher identity, never an identity supplied by tool arguments.
    pub fn local(subject: &str) -> Result<Self, Denial> {
        if !valid_label(subject) {
            return Err(Denial::Invalid);
        }
        Ok(Self(PrincipalKind::Local(subject.into())))
    }

    /// Only call after verifying the bearer with the existing OAuth implementation.
    /// The credential fingerprint binds grants to the verified credential, not just
    /// a client ID. No bearer material is retained in this policy.
    pub fn verified_remote(client: &str, resource: &str, bearer: &str) -> Result<Self, Denial> {
        if !valid_label(client) || !valid_label(resource) || !valid_label(bearer) {
            return Err(Denial::Invalid);
        }
        Ok(Self(PrincipalKind::Remote {
            client: client.into(),
            resource: resource.into(),
            credential: Sha256::digest(bearer.as_bytes()).into(),
        }))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct SessionIdentity {
    principal: Principal,
    session_id: String,
}
impl SessionIdentity {
    /// Session ID must come from the trusted host's session table, never tool input.
    pub fn new(principal: Principal, session_id: &str) -> Result<Self, Denial> {
        if !valid_label(session_id) {
            return Err(Denial::Invalid);
        }
        Ok(Self {
            principal,
            session_id: session_id.into(),
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Scope {
    workspace: PathBuf,
    resource: String,
}
impl Scope {
    /// Host must resolve/canonicalize workspace and bind it to the actual backend.
    pub fn new(workspace: impl Into<PathBuf>, resource: &str) -> Result<Self, Denial> {
        let workspace = workspace.into();
        if !workspace.is_absolute()
            || workspace
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            || !valid_label(resource)
        {
            return Err(Denial::Invalid);
        }
        Ok(Self {
            workspace,
            resource: resource.into(),
        })
    }
    pub fn workspace(&self) -> &Path {
        &self.workspace
    }
    pub fn resource(&self) -> &str {
        &self.resource
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Read,
    Write,
    Execute,
    Destructive,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Capability {
    id: String,
    effect: Effect,
}
impl Capability {
    pub fn new(id: &str, effect: Effect) -> Result<Self, Denial> {
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        {
            return Err(Denial::Invalid);
        }
        Ok(Self {
            id: id.into(),
            effect,
        })
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn effect(&self) -> Effect {
        self.effect
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Action {
    scope: Scope,
    capability: Capability,
    args: Value,
}
impl Action {
    pub fn new(scope: Scope, capability: Capability, args: Value) -> Result<Self, Denial> {
        if !args.is_object() {
            return Err(Denial::Invalid);
        }
        Ok(Self {
            scope,
            capability,
            args,
        })
    }
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
    pub fn capability(&self) -> &Capability {
        &self.capability
    }
    pub fn args(&self) -> &Value {
        &self.args
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Invalid,
    Identity,
    Scope,
    Capability,
    Expired,
    Revoked,
    ApprovalRequired,
}

/// No implicit permissions. Immutable grant, shared revocation flag; no serialization.
/// A host owns issuance and revocation; dropping a host session must revoke its grant.
pub struct SessionGrant {
    identity: SessionIdentity,
    scope: Scope,
    capabilities: BTreeMap<String, Effect>,
    expires_at: f64,
    revoked: Arc<AtomicBool>,
}

pub struct Approval {
    grant: Arc<AtomicBool>,
    action: Action,
    expires_at: f64,
    used: AtomicBool,
}

impl SessionGrant {
    pub fn new(
        identity: SessionIdentity,
        scope: Scope,
        capabilities: impl IntoIterator<Item = Capability>,
        expires_at: f64,
    ) -> Result<Self, Denial> {
        if !expires_at.is_finite() || expires_at <= 0.0 {
            return Err(Denial::Invalid);
        }
        if let PrincipalKind::Remote { resource, .. } = &identity.principal.0 {
            if resource != scope.resource() {
                return Err(Denial::Scope);
            }
        }
        let mut allowed = BTreeMap::new();
        for capability in capabilities {
            if allowed.insert(capability.id, capability.effect).is_some() {
                return Err(Denial::Invalid);
            }
        }
        Ok(Self {
            identity,
            scope,
            capabilities: allowed,
            expires_at,
            revoked: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    /// Verify session identity, scope, expiry and revocation independent of tool discovery.
    pub fn check_session(
        &self,
        identity: &SessionIdentity,
        scope: &Scope,
        now: f64,
    ) -> Result<(), Denial> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(Denial::Revoked);
        }
        if !now.is_finite() || now < 0.0 || now >= self.expires_at {
            return Err(Denial::Expired);
        }
        if identity != &self.identity {
            return Err(Denial::Identity);
        }
        if scope != &self.scope {
            return Err(Denial::Scope);
        }
        Ok(())
    }

    /// Discovery permission only. Mutations still require exact, one-use approval.
    pub fn permits(
        &self,
        identity: &SessionIdentity,
        scope: &Scope,
        capability: &Capability,
        now: f64,
    ) -> Result<(), Denial> {
        self.check_session(identity, scope, now)?;
        if self.capabilities.get(capability.id()) != Some(&capability.effect()) {
            return Err(Denial::Capability);
        }
        Ok(())
    }

    /// The trusted host supplies a real user-consent callback, not an MCP argument.
    /// Receipt is bound to this grant instance, complete action and expiration.
    pub fn approve_action(
        &self,
        identity: &SessionIdentity,
        action: &Action,
        now: f64,
        expires_at: f64,
        confirm: impl FnOnce(&Action) -> bool,
    ) -> Result<Approval, Denial> {
        self.permits(identity, action.scope(), action.capability(), now)?;
        if action.capability.effect == Effect::Read
            || !expires_at.is_finite()
            || expires_at <= now
            || expires_at > self.expires_at
        {
            return Err(Denial::Invalid);
        }
        if !confirm(action) {
            return Err(Denial::ApprovalRequired);
        }
        self.permits(identity, action.scope(), action.capability(), now)?;
        Ok(Approval {
            grant: self.revoked.clone(),
            action: action.clone(),
            expires_at,
            used: AtomicBool::new(false),
        })
    }

    /// Check immediately before backend dispatch; revocation after dispatch cannot
    /// undo an operation already started. Adapter must handle live cancellation.
    pub fn authorize(
        &self,
        identity: &SessionIdentity,
        action: &Action,
        now: f64,
        approval: Option<&Approval>,
    ) -> Result<(), Denial> {
        self.permits(identity, action.scope(), action.capability(), now)?;
        if action.capability.effect != Effect::Read {
            let receipt = approval.ok_or(Denial::ApprovalRequired)?;
            if !Arc::ptr_eq(&self.revoked, &receipt.grant)
                || receipt.action != *action
                || now >= receipt.expires_at
                || receipt
                    .used
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
            {
                return Err(Denial::ApprovalRequired);
            }
        }
        self.permits(identity, action.scope(), action.capability(), now)
    }
}
