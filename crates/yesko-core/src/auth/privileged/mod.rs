//! Pure authorization decisions; no privileged I/O or compositor access.
//! The caller must obtain observations from trusted runtime sources, not MCP parameters.

use std::collections::BTreeSet;

pub const MAX_REQUEST: usize = 1024 * 1024;
pub const HELPER: &str = "/usr/local/libexec/yesko-file-helper";
pub const POLICY: &str = "/etc/yesko/allowed-configs.json";
pub const BACKUP_BASE: &str = "/var/lib/yesko/backups";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    OverrideDisabled,
    MalformedScope,
    Confinement,
    Authentication,
    Password,
    WrongRecipient,
    LayerUnknown,
    SeatUnknown,
    SeatChanged,
    InvalidRequest,
    NotAllowlisted,
    ControlPath,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AuthMode {
    Off,
    #[default]
    On,
    Strict,
}

impl AuthMode {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.unwrap_or("1").to_ascii_lowercase().as_str() {
            "" | "0" | "false" | "no" | "off" => Self::Off,
            "strict" | "2" | "field" | "fields" => Self::Strict,
            _ => Self::On,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Scope {
    #[default]
    Unrestricted,
    Launched,
    Class(BTreeSet<String>),
    Workspace(BTreeSet<String>),
}

impl Scope {
    pub fn parse(raw: &str) -> Result<Self, Denial> {
        let raw = raw.trim();
        match raw {
            "" => return Ok(Self::Unrestricted),
            "launched" => return Ok(Self::Launched),
            _ => {}
        }
        let (kind, rest) = raw.split_once(':').ok_or(Denial::MalformedScope)?;
        let values: BTreeSet<String> = rest
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if values.is_empty() {
            return Err(Denial::MalformedScope);
        }
        match kind {
            "class" => Ok(Self::Class(values)),
            "workspace" => Ok(Self::Workspace(values)),
            _ => Err(Denial::MalformedScope),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Client<'a> {
    pub address: &'a str,
    pub class: &'a str,
    pub workspace_id: Option<i64>,
    pub workspace_name: Option<&'a str>,
    pub agent_workspace: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub auth: AuthMode,
    pub scope: Scope,
    pub background: bool,
    pub owner_allows_override: bool,
    pub strict_seat: bool,
    owned: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputTarget {
    Window,
    Untargeted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    Clear,
    Lock,
    Auth,
    Launcher,
    Other,
}

/// A layer receipt must not be represented as successful window delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    NoKnownInterception,
    Intercepted(Layer),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seat {
    pub cursor: (i64, i64),
    pub active: Option<String>,
}

const AUTH_CLASSES: &[&str] = &[
    "hyprland-dialog",
    "hyprpolkitagent",
    "polkit-gnome-authentication-agent-1",
    "org.kde.polkit-kde-authentication-agent-1",
    "polkit-mate-authentication-agent-1",
    "lxpolkit",
    "lxqt-policykit-agent",
    "xfce-polkit",
    "gcr-prompter",
    "org.gnome.keyring.prompt",
];

impl Policy {
    pub fn note_launched(&mut self, address: &str) {
        if !address.is_empty() {
            self.owned.insert(address.to_owned());
        }
    }

    pub fn owned(&self) -> &BTreeSet<String> {
        &self.owned
    }

    fn confined(&self) -> bool {
        self.background || self.scope != Scope::Unrestricted
    }

    pub fn guard_override(&self, allow_auth: bool) -> Result<(), Denial> {
        if allow_auth && !self.owner_allows_override {
            return Err(Denial::OverrideDisabled);
        }
        Ok(())
    }

    pub fn guard_client(&self, client: &Client<'_>, allow_auth: bool) -> Result<(), Denial> {
        self.guard_override(allow_auth)?;
        let in_scope = match &self.scope {
            Scope::Unrestricted => true,
            Scope::Launched => self.owned.contains(client.address),
            Scope::Class(classes) => classes.contains(client.class),
            Scope::Workspace(workspaces) => {
                client
                    .workspace_id
                    .is_some_and(|id| workspaces.contains(&id.to_string()))
                    || client
                        .workspace_name
                        .is_some_and(|name| workspaces.contains(name))
            }
        };
        if !in_scope || (self.background && !client.agent_workspace) {
            return Err(Denial::Confinement);
        }
        if self.auth != AuthMode::Off
            && !allow_auth
            && AUTH_CLASSES
                .iter()
                .any(|class| client.class.eq_ignore_ascii_case(class))
        {
            return Err(Denial::Authentication);
        }
        Ok(())
    }

    /// A missing accessibility observation is best effort, matching the reference.
    pub fn guard_password(&self, password: Option<bool>, allow_auth: bool) -> Result<(), Denial> {
        self.guard_override(allow_auth)?;
        if self.auth == AuthMode::Strict && !allow_auth && password == Some(true) {
            return Err(Denial::Password);
        }
        Ok(())
    }

    pub fn guard_session_lock(
        &self,
        locked: bool,
        target: InputTarget,
        allow_auth: bool,
    ) -> Result<Delivery, Denial> {
        self.guard_override(allow_auth)?;
        if !locked {
            return Ok(Delivery::NoKnownInterception);
        }
        if target == InputTarget::Window {
            return Err(Denial::WrongRecipient);
        }
        if self.confined() {
            return Err(Denial::Confinement);
        }
        if !allow_auth {
            return Err(Denial::Authentication);
        }
        Ok(Delivery::Intercepted(Layer::Lock))
    }

    /// For a keyboard grab or a covering pointer layer already resolved by the caller.
    /// `None` means unreadable, not clear. Window-targeted delivery is never inferred.
    pub fn guard_layer(
        &self,
        layer: Option<Layer>,
        target: InputTarget,
        allow_auth: bool,
    ) -> Result<Delivery, Denial> {
        self.guard_override(allow_auth)?;
        let Some(layer) = layer else {
            return if self.auth != AuthMode::Off && !allow_auth {
                Err(Denial::LayerUnknown)
            } else {
                Ok(Delivery::NoKnownInterception)
            };
        };
        if layer == Layer::Clear {
            return Ok(Delivery::NoKnownInterception);
        }
        if target == InputTarget::Window {
            return Err(Denial::WrongRecipient);
        }
        if self.confined() {
            return Err(Denial::Confinement);
        }
        if !allow_auth
            && (layer == Layer::Lock || (layer == Layer::Auth && self.auth != AuthMode::Off))
        {
            return Err(Denial::Authentication);
        }
        Ok(Delivery::Intercepted(layer))
    }

    pub fn guard_seat(
        &self,
        previous: Option<&Seat>,
        current: Option<&Seat>,
    ) -> Result<(), Denial> {
        if !self.strict_seat {
            return Ok(());
        }
        let Some(previous) = previous else {
            return Ok(());
        };
        let current = current.ok_or(Denial::SeatUnknown)?;
        if current != previous {
            return Err(Denial::SeatChanged);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    Text(String),
    Restore(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRequest<'a> {
    pub path: &'a str,
    pub expected_revision: &'a str,
    pub update: Update,
}

fn canonical_absolute(path: &str) -> bool {
    path == "/"
        || (path.starts_with('/')
            && !path.contains('\0')
            && path[1..]
                .split('/')
                .all(|part| !matches!(part, "" | "." | "..")))
}

fn within(path: &str, root: &str) -> bool {
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|tail| tail.starts_with('/'))
}

fn lowercase_hex(s: &str, length: usize) -> bool {
    s.len() == length
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Preliminary validation only. `allowlist` must come from the trusted policy,
/// `wire_size` from the actual encoded bytes. This never authorizes a root write.
/// A privileged implementation must independently verify ownership, no-follow
/// descriptors, invoking UID, revision, backup integrity, and atomic readback.
pub fn validate_admin_request(
    request: &AdminRequest<'_>,
    allowlist: &[&str],
    wire_size: usize,
) -> Result<(), Denial> {
    if wire_size > MAX_REQUEST
        || request.path == "/"
        || !canonical_absolute(request.path)
        || !lowercase_hex(request.expected_revision, 64)
        || allowlist.iter().any(|path| !canonical_absolute(path))
    {
        return Err(Denial::InvalidRequest);
    }
    // Keep previously installed control files protected during migration.
    if matches!(
        request.path,
        HELPER | "/usr/local/libexec/omnimcp-file-helper"
    ) || within(request.path, "/etc/yesko")
        || within(request.path, "/var/lib/yesko")
        || within(request.path, "/etc/omnimcp")
        || within(request.path, "/var/lib/omnimcp")
    {
        return Err(Denial::ControlPath);
    }
    if !allowlist.contains(&request.path) {
        return Err(Denial::NotAllowlisted);
    }
    match &request.update {
        Update::Text(text) if text.len() <= MAX_REQUEST => Ok(()),
        Update::Restore(token) if lowercase_hex(token, 32) => Ok(()),
        _ => Err(Denial::InvalidRequest),
    }
}

pub mod admin;
pub mod scene;
pub mod skill;
pub mod state;
