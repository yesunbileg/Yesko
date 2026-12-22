//! Trusted local registry session. Remote ingress must authorize its own grant.
use crate::{dispatch::ToolFailure, read_capabilities::capability};
use serde_json::Value;
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use yesko_auth::session::{Action, Principal, Scope, SessionGrant, SessionIdentity};
const LOCAL_RESOURCE: &str = "yesko.local.stdio";
static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);
fn now() -> Result<f64, ToolFailure> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .map_err(|_| ToolFailure::PermissionRequired)
}
/// Keep an open directory handle so its inode cannot be reused while granted.
#[derive(Debug)]
pub(crate) struct RootIdentity(File);
impl RootIdentity {
    pub(crate) fn pin(root: &Path) -> Result<Self, &'static str> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)
            .map_err(|_| "cannot pin workspace directory")?;
        let pinned = Self(file);
        if !pinned.matches(root) {
            return Err("workspace identity changed");
        }
        Ok(pinned)
    }
    pub(crate) fn matches(&self, root: &Path) -> bool {
        if root.canonicalize().ok().as_deref() != Some(root) {
            return false;
        }
        let (Ok(a), Ok(b)) = (self.0.metadata(), std::fs::symlink_metadata(root)) else {
            return false;
        };
        b.is_dir() && a.dev() == b.dev() && a.ino() == b.ino()
    }
}
pub(crate) struct SessionBinding {
    identity: SessionIdentity,
    scope: Scope,
    grant: SessionGrant,
    root: Option<Arc<RootIdentity>>,
}
impl SessionBinding {
    pub(crate) fn new(identity: SessionIdentity, scope: Scope, grant: SessionGrant) -> Self {
        let root = RootIdentity::pin(scope.workspace()).ok().map(Arc::new);
        Self {
            identity,
            scope,
            grant,
            root,
        }
    }
    pub(crate) fn local(root: &Path, tools: &[&str]) -> Result<Self, &'static str> {
        Self::local_with_root(root, tools, None)
    }
    pub(crate) fn local_with_root(
        root: &Path,
        tools: &[&str],
        pinned: Option<Arc<RootIdentity>>,
    ) -> Result<Self, &'static str> {
        let principal = Principal::local("trusted-local-stdio-launcher")
            .map_err(|_| "invalid local principal")?;
        let sequence = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
        let id = format!("local-{}-{sequence}", std::process::id());
        let identity =
            SessionIdentity::new(principal, &id).map_err(|_| "invalid session identity")?;
        let scope = Scope::new(root, LOCAL_RESOURCE).map_err(|_| "invalid session root")?;
        // Local stdio grant is process-lifetime, revoked on registry drop.
        let grant = SessionGrant::new(
            identity.clone(),
            scope.clone(),
            tools
                .iter()
                .map(|id| capability(id).expect("static capability")),
            f64::MAX,
        )
        .map_err(|_| "invalid local grant")?;
        if let Some(pinned) = pinned {
            if !pinned.matches(root) {
                return Err("workspace identity changed");
            }
            return Ok(Self {
                identity,
                scope,
                grant,
                root: Some(pinned),
            });
        }
        let binding = Self::new(identity, scope, grant);
        if binding.root.is_none() {
            return Err("cannot bind workspace identity");
        }
        Ok(binding)
    }
    pub(crate) fn permits(&self, name: &str) -> bool {
        let Some(capability) = capability(name) else {
            return false;
        };
        self.root
            .as_ref()
            .is_some_and(|r| r.matches(self.scope.workspace()))
            && now().is_ok_and(|now| {
                self.grant
                    .permits(&self.identity, &self.scope, &capability, now)
                    .is_ok()
            })
    }
    pub(crate) fn authorize(&self, name: &str, args: &Value) -> Result<(), ToolFailure> {
        let capability = capability(name).ok_or(ToolFailure::PermissionRequired)?;
        let root = self.scope.workspace();
        if !self.root.as_ref().is_some_and(|r| r.matches(root)) {
            return Err(ToolFailure::PermissionRequired);
        }
        let action = Action::new(self.scope.clone(), capability, args.clone())
            .map_err(|_| ToolFailure::InvalidArguments)?;
        self.grant
            .authorize(&self.identity, &action, now()?)
            .map_err(|_| ToolFailure::PermissionRequired)
    }
}
impl Drop for SessionBinding {
    fn drop(&mut self) {
        self.grant.revoke();
    }
}
