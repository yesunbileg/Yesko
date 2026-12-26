//! Trusted local registry session. Remote ingress must authorize its own grant.
use crate::{dispatch::ToolFailure, read_capabilities::capability};
use serde_json::Value;
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use yesko_core::auth::session::{Action, Principal, Scope, SessionGrant, SessionIdentity};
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
pub(crate) struct RootIdentity {
    dir: File,
    boundary: Option<(PathBuf, Arc<RootIdentity>)>,
}
impl RootIdentity {
    pub(crate) fn pin(root: &Path) -> Result<Self, &'static str> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)
            .map_err(|_| "cannot pin workspace directory")?;
        let pinned = Self {
            dir: file,
            boundary: None,
        };
        if !pinned.matches(root) {
            return Err("workspace identity changed");
        }
        Ok(pinned)
    }

    /// Pin a canonical descendant without following any link in its suffix.
    /// Keep the original daemon boundary alive as well as the selected inode.
    pub(crate) fn pin_beneath(
        requested: &Path,
        boundary: &Path,
        anchor: &Arc<Self>,
    ) -> Result<Arc<Self>, &'static str> {
        let invalid = "Local workspace must be a canonical directory inside the daemon root";
        let relative = requested.strip_prefix(boundary).map_err(|_| invalid)?;
        if !requested.is_absolute()
            || requested.components().collect::<PathBuf>().as_os_str() != requested.as_os_str()
            || !relative
                .components()
                .all(|p| matches!(p, Component::Normal(_)))
            || !anchor.matches(boundary)
        {
            return Err(invalid);
        }
        if relative.as_os_str().is_empty() {
            return Ok(Arc::clone(anchor));
        }

        let mut dir = anchor.dir.try_clone().map_err(|_| invalid)?;
        for part in relative.components() {
            let name = CString::new(part.as_os_str().as_bytes()).map_err(|_| invalid)?;
            // SAFETY: dir is live, name is one normal NUL-terminated component,
            // and no mode argument is required without O_CREAT/O_TMPFILE.
            let fd = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(invalid);
            }
            // SAFETY: openat returned a fresh, owned descriptor.
            dir = unsafe { File::from_raw_fd(fd) };
        }
        let selected = Self {
            dir,
            boundary: Some((boundary.to_owned(), Arc::clone(anchor))),
        };
        if !selected.matches(requested) {
            return Err(invalid);
        }
        Ok(Arc::new(selected))
    }

    pub(crate) fn matches(&self, root: &Path) -> bool {
        if self
            .boundary
            .as_ref()
            .is_some_and(|(path, pin)| !pin.matches(path))
            || root.canonicalize().ok().as_deref() != Some(root)
        {
            return false;
        }
        let (Ok(a), Ok(b)) = (self.dir.metadata(), std::fs::symlink_metadata(root)) else {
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
        Self::launcher(
            root,
            tools,
            pinned,
            "trusted-local-stdio-launcher",
            LOCAL_RESOURCE,
        )
    }

    /// This grant is minted from the owner-local launcher only. This is not
    /// reachable from HTTP and confers no Local desktop-only capabilities.
    pub(crate) fn private_web_stdio(root: &Path, tools: &[&str]) -> Result<Self, &'static str> {
        Self::launcher(
            root,
            tools,
            None,
            "trusted-private-web-stdio-launcher",
            "yesko.web.secure-tunnel.stdio",
        )
    }

    pub(crate) fn isolated_web_socket(root: &Path, tools: &[&str]) -> Result<Self, &'static str> {
        Self::launcher(
            root,
            tools,
            None,
            "trusted-isolated-secure-tunnel-supervisor",
            "yesko.web.secure-tunnel.socket",
        )
    }

    fn launcher(
        root: &Path,
        tools: &[&str],
        pinned: Option<Arc<RootIdentity>>,
        subject: &str,
        resource: &str,
    ) -> Result<Self, &'static str> {
        let principal = Principal::local(subject).map_err(|_| "invalid launcher principal")?;
        let sequence = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
        let id = format!("local-{}-{sequence}", std::process::id());
        let identity =
            SessionIdentity::new(principal, &id).map_err(|_| "invalid session identity")?;
        let scope = Scope::new(root, resource).map_err(|_| "invalid session root")?;
        let capabilities = tools
            .iter()
            .map(|id| capability(id).ok_or("invalid launcher capability"))
            .collect::<Result<Vec<_>, _>>()?;
        // The launcher grants for this session only, revoked on registry drop.
        let grant = SessionGrant::new(identity.clone(), scope.clone(), capabilities, f64::MAX)
            .map_err(|_| "invalid launcher grant")?;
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
