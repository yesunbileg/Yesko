//! An owner-local structural snapshot, not screen scraping or a text reader.
//! See the AT-SPI Accessible interface for roles, states and object references.
use super::{Error, Object, Transport, Value, ACCESSIBLE, ACTION, PASSWORD_ROLE, ROOT};
use crate::platform::dbus::NativeBus;
use std::{
    collections::HashSet,
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const BROKER: &str = "org.freedesktop.DBus";
const REGISTRY: &str = "org.a11y.atspi.Registry";
const NULL: &str = "/org/a11y/atspi/null";
const DEADLINE: Duration = Duration::from_secs(2);
const MAX_DISCOVERY: i32 = 64;
const MAX_CHILDREN: i32 = 16;
const MAX_NODES: usize = 64;
const MAX_DEPTH: usize = 6;
const MAX_CALLS: usize = 512;
const UI_TTL: Duration = Duration::from_secs(30);

/// Evidence from the authorized local compositor/session guard. The caller must
/// obtain these fields from the live unlocked seat, not from an MCP argument,
/// AT-SPI name, or cache. Window identity should include a focus generation
/// when available; process_birth is the process start time, not a wall clock.
#[derive(Clone, PartialEq, Eq)]
pub struct ForegroundWindow {
    pub owner_uid: u32,
    pub pid: u32,
    pub process_birth: u64,
    pub session: String,
    pub window: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructureNode {
    /// Snapshot-local parent index; never an actionable or reusable handle.
    pub parent: Option<usize>,
    pub role: u32,
    pub focused: bool,
    pub redacted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructureSnapshot {
    pub nodes: Vec<StructureNode>,
    pub truncated: bool,
}

/// An opaque receipt owns the bounded structural scan. The public node index
/// is valid only in this instance; never serialize, clone or accept object
/// identifiers, D-Bus names, or paths from a remote caller.
pub struct UiSnapshot {
    target: ForegroundWindow,
    window: Object,
    evidence: UiEvidence,
    nodes: Vec<UiNode>,
    truncated: bool,
    expires: Instant,
    socket: Option<SocketStamp>,
}

#[derive(PartialEq, Eq)]
struct SocketStamp {
    directory: (u64, u64),
    socket: (u64, u64),
    name: String,
}

fn approved_socket_name(name: &str) -> bool {
    name == "bus"
        || name.strip_prefix("bus_").is_some_and(|suffix| {
            suffix.len() <= 16
                && suffix
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        })
}

fn owner_socket_directory(runtime_dir: &Path) -> Result<PathBuf, Error> {
    // SAFETY: geteuid takes no memory arguments.
    let owner = unsafe { libc::geteuid() };
    let unavailable = |_| Error::Transport("owner accessibility socket unavailable".into());
    if owner == 0
        || runtime_dir != Path::new(&format!("/run/user/{owner}"))
        || runtime_dir.canonicalize().map_err(unavailable)?.as_path() != runtime_dir
    {
        return Err(Error::Policy("invalid owner accessibility runtime"));
    }
    let directory = runtime_dir.join("at-spi");
    crate::platform::hyprland::verify_private_runtime_dir(runtime_dir)
        .map_err(|_| Error::Transport("owner accessibility socket unavailable".into()))?;
    crate::platform::hyprland::verify_private_runtime_dir(&directory)
        .map_err(|_| Error::Transport("owner accessibility socket unavailable".into()))?;
    Ok(directory)
}

fn socket_stamp(runtime_dir: &Path, socket_name: &str) -> Result<SocketStamp, Error> {
    if !approved_socket_name(socket_name) {
        return Err(Error::Policy("invalid owner accessibility socket"));
    }
    let directory = owner_socket_directory(runtime_dir)?;
    let unavailable = |_| Error::Transport("owner accessibility socket unavailable".into());
    let parent = fs::symlink_metadata(&directory).map_err(unavailable)?;
    let socket = fs::symlink_metadata(directory.join(socket_name)).map_err(unavailable)?;
    if !socket.file_type().is_socket() || socket.uid() != parent.uid() || socket.nlink() != 1 {
        return Err(Error::Policy("invalid owner accessibility socket"));
    }
    Ok(SocketStamp {
        directory: (parent.dev(), parent.ino()),
        socket: (socket.dev(), socket.ino()),
        name: socket_name.into(),
    })
}

/// Find exactly one existing owner-local AT-SPI socket. Never consult an
/// untrusted bus address or auto-start a service. Ambiguous sessions fail.
pub fn discover_owner_ui_socket(runtime_dir: &Path) -> Result<String, Error> {
    let directory = owner_socket_directory(runtime_dir)?;
    let unavailable = |_| Error::Transport("owner accessibility socket unavailable".into());
    let mut selected = None;
    for (index, item) in fs::read_dir(directory).map_err(unavailable)?.enumerate() {
        if index >= 32 {
            return Err(Error::Policy("accessibility socket discovery limit"));
        }
        let name = item.map_err(unavailable)?.file_name();
        let Some(name) = name.to_str() else { continue };
        if !approved_socket_name(name) {
            continue;
        }
        socket_stamp(runtime_dir, name)?;
        if selected.replace(name.to_owned()).is_some() {
            return Err(Error::Policy("ambiguous owner accessibility socket"));
        }
    }
    selected.ok_or(Error::Policy("no owner accessibility socket"))
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct UiNode {
    pub parent: Option<usize>,
    pub role: u32,
    pub focused: bool,
    pub redacted: bool,
    pub actionable: bool,
}

impl UiSnapshot {
    pub fn nodes(&self) -> &[UiNode] {
        &self.nodes
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }
}

#[derive(Default, PartialEq, Eq)]
struct UiEvidence {
    nodes: Vec<NodeEvidence>,
    incomplete: bool,
}

#[derive(PartialEq, Eq)]
struct NodeEvidence {
    object: Object,
    parent: Option<usize>,
    role: u32,
    state: u64,
    single_action: bool,
}

/// Read roles and structure only, without reading name, text, value, clipboard,
/// coordinates, or labels. The owner selects an existing AT-SPI socket named
/// bus or bus_<display> under their private runtime/at-spi directory. The
/// foreground callback must honor the given deadline and decline masked/locked,
/// invisible, and unauthorized seats. Missing or ambiguous proof is an error.
/// Visibility here is AT-SPI SHOWING+VISIBLE, not pixel occlusion detection.
pub fn observe_owner_window(
    runtime_dir: &Path,
    socket_name: &str,
    foreground: impl FnMut(Instant) -> Result<ForegroundWindow, Error>,
) -> Result<StructureSnapshot, Error> {
    // SAFETY: geteuid takes no memory arguments.
    let owner = unsafe { libc::geteuid() };
    with_bus(owner, foreground, |deadline| {
        NativeBus::observe_existing_atspi(runtime_dir, socket_name, deadline)
            .map_err(|_| Error::Transport("owner accessibility bus unavailable".into()))
    })
}

/// Inspect the already-authorized visible owner window. No names, values,
/// text, clipboard or screen coordinates are read. The existing bus is the
/// only transport; this neither launches apps nor switches focus.
pub fn inspect_owner_ui(
    runtime_dir: &Path,
    socket_name: &str,
    mut foreground: impl FnMut(Instant) -> Result<ForegroundWindow, Error>,
) -> Result<UiSnapshot, Error> {
    // SAFETY: geteuid takes no memory arguments.
    let owner = unsafe { libc::geteuid() };
    let stamp = socket_stamp(runtime_dir, socket_name)?;
    let mut snapshot = inspect_with_bus(
        owner,
        |deadline| {
            if socket_stamp(runtime_dir, socket_name)? != stamp {
                return Err(Error::Policy("owner accessibility socket changed"));
            }
            foreground(deadline)
        },
        |deadline| {
            NativeBus::observe_existing_atspi(runtime_dir, socket_name, deadline)
                .map_err(|_| Error::Transport("owner accessibility bus unavailable".into()))
        },
    )?;
    snapshot.socket = Some(stamp);
    Ok(snapshot)
}

/// Consume a single snapshot and invoke the only offered native action,
/// DoAction(0), on an ordinary non-editable control in the verified window.
/// Revalidation is conservative, not an atomic toolkit transaction: a
/// cooperating application may change after the final check. Never retry a
/// failure after dispatch, or use global keyboard/pointer fallback.
pub fn activate_owner_ui_node(
    runtime_dir: &Path,
    socket_name: &str,
    mut snapshot: UiSnapshot,
    index: usize,
    mut foreground: impl FnMut(Instant) -> Result<ForegroundWindow, Error>,
) -> Result<bool, Error> {
    // SAFETY: geteuid takes no memory arguments.
    let owner = unsafe { libc::geteuid() };
    let stamp = snapshot
        .socket
        .take()
        .ok_or(Error::Policy("missing accessibility socket evidence"))?;
    activate_with_bus(
        owner,
        snapshot,
        index,
        |deadline| {
            if socket_stamp(runtime_dir, socket_name)? != stamp {
                return Err(Error::Policy("owner accessibility socket changed"));
            }
            foreground(deadline)
        },
        |deadline| {
            NativeBus::observe_existing_atspi(runtime_dir, socket_name, deadline)
                .map_err(|_| Error::Transport("owner accessibility bus unavailable".into()))
        },
    )
}

pub(super) fn inspect_with_bus<T: Transport>(
    owner: u32,
    mut foreground: impl FnMut(Instant) -> Result<ForegroundWindow, Error>,
    connect: impl FnOnce(Instant) -> Result<T, Error>,
) -> Result<UiSnapshot, Error> {
    let deadline = Instant::now() + DEADLINE;
    let (mut scan, target, window) =
        scan_foreground(owner, &mut foreground, connect, deadline, true)?;
    let evidence = scan.ui.take().ok_or(Error::Policy("missing UI evidence"))?;
    let complete = !evidence.incomplete
        && !scan.result.truncated
        && evidence.nodes.len() == scan.result.nodes.len();
    let nodes = scan
        .result
        .nodes
        .iter()
        .zip(&evidence.nodes)
        .map(|(node, proof)| UiNode {
            parent: node.parent,
            role: node.role,
            focused: node.focused,
            redacted: node.redacted,
            actionable: complete && proof.single_action,
        })
        .collect();
    Ok(UiSnapshot {
        target,
        window,
        evidence,
        nodes,
        truncated: scan.result.truncated,
        expires: Instant::now() + UI_TTL,
        socket: None,
    })
}

pub(super) fn activate_with_bus<T: Transport>(
    owner: u32,
    snapshot: UiSnapshot,
    index: usize,
    mut foreground: impl FnMut(Instant) -> Result<ForegroundWindow, Error>,
    connect: impl FnOnce(Instant) -> Result<T, Error>,
) -> Result<bool, Error> {
    let deadline = (Instant::now() + DEADLINE).min(snapshot.expires);
    check_time(deadline)?;
    if snapshot.target.owner_uid != owner
        || !snapshot
            .nodes
            .get(index)
            .is_some_and(|node| node.actionable)
        || read_foreground(owner, deadline, &mut foreground)? != snapshot.target
    {
        return Err(Error::Policy("UI node is no longer authorized"));
    }
    let (mut scan, current, window) =
        scan_foreground(owner, &mut foreground, connect, deadline, true)?;
    if current != snapshot.target
        || window != snapshot.window
        || scan.result.truncated
        || scan.ui.as_ref() != Some(&snapshot.evidence)
    {
        return Err(Error::Policy("UI snapshot changed"));
    }
    let node = &snapshot.evidence.nodes[index];
    // Recheck the exact ancestry/state immediately before invoking the
    // native action. A malformed or changed tree never authorizes new nodes.
    let mut next = Some(index);
    while let Some(i) = next {
        let item = &snapshot.evidence.nodes[i];
        if scan.role(&item.object)? != item.role || scan.full_state(&item.object)? != item.state {
            return Err(Error::Policy("UI node changed"));
        }
        next = item.parent;
        if let Some(p) = next {
            if scan.parent(&item.object)?.as_ref() != Some(&snapshot.evidence.nodes[p].object) {
                return Err(Error::Policy("UI node ancestry changed"));
            }
        } else if item.object != window {
            return Err(Error::Policy("UI node left the window"));
        }
    }
    if !scan.single_action(&node.object)?
        || !scan.credentials_match(&node.object.service, &current)?
        || !scan.active_window(&window)?
        || read_foreground(owner, deadline, &mut foreground)? != current
    {
        return Err(Error::Policy("UI node changed"));
    }
    // Only these fixed arguments can ever reach the action interface.
    // A transport failure may represent a delivered action. Do not retry.
    match scan.call(&node.object, ACTION, "DoAction", "i", &[Value::I32(0)]) {
        Ok(Value::Bool(value)) => Ok(value),
        Err(Error::Refused(_)) => Ok(false),
        _ => Err(Error::Transport(
            "UI action outcome unknown; do not retry".into(),
        )),
    }
}

pub(super) fn with_bus<T: Transport>(
    owner: u32,
    mut foreground: impl FnMut(Instant) -> Result<ForegroundWindow, Error>,
    connect: impl FnOnce(Instant) -> Result<T, Error>,
) -> Result<StructureSnapshot, Error> {
    let deadline = Instant::now() + DEADLINE;
    let (scan, _, _) = scan_foreground(owner, &mut foreground, connect, deadline, false)?;
    Ok(scan.result)
}

fn read_foreground(
    owner: u32,
    deadline: Instant,
    foreground: &mut impl FnMut(Instant) -> Result<ForegroundWindow, Error>,
) -> Result<ForegroundWindow, Error> {
    check_time(deadline)?;
    let current = foreground(deadline).map_err(|_| Error::Policy("no authorized foreground"))?;
    check_time(deadline)?;
    if owner != current.owner_uid
        || current.pid <= 1
        || current.process_birth == 0
        || current.session.is_empty()
        || current.session.len() > 128
        || current.window.is_empty()
        || current.window.len() > 128
    {
        return Err(Error::Policy("no authorized foreground"));
    }
    Ok(current)
}

fn scan_foreground<T: Transport>(
    owner: u32,
    foreground: &mut impl FnMut(Instant) -> Result<ForegroundWindow, Error>,
    connect: impl FnOnce(Instant) -> Result<T, Error>,
    deadline: Instant,
    ui: bool,
) -> Result<(Scan<T>, ForegroundWindow, Object), Error> {
    let before = read_foreground(owner, deadline, foreground)?;
    let mut scan = Scan {
        bus: connect(deadline)?,
        deadline,
        calls: MAX_CALLS,
        seen: HashSet::new(),
        result: StructureSnapshot {
            nodes: Vec::new(),
            truncated: false,
        },
        ui: ui.then(UiEvidence::default),
    };
    let window = scan.find_window(&before)?;
    if read_foreground(owner, deadline, foreground)? != before {
        return Err(Error::Policy("active foreground changed"));
    }
    scan.visit(&window, None, 0)?;
    if scan.result.nodes.is_empty()
        || !scan.credentials_match(&window.service, &before)?
        || !scan.active_window(&window)?
        || read_foreground(owner, deadline, foreground)? != before
    {
        return Err(Error::Policy("active foreground changed"));
    }
    Ok((scan, before, window))
}

fn check_time(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::Transport("accessibility deadline expired".into()))
    } else {
        Ok(())
    }
}

struct Scan<T> {
    bus: T,
    deadline: Instant,
    calls: usize,
    seen: HashSet<Object>,
    result: StructureSnapshot,
    ui: Option<UiEvidence>,
}

impl<T: Transport> Scan<T> {
    fn incomplete_ui(&mut self) {
        if let Some(ui) = self.ui.as_mut() {
            ui.incomplete = true;
        }
    }

    fn single_action(&mut self, obj: &Object) -> Result<bool, Error> {
        match self.call(
            obj,
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            &[
                Value::String(ACTION.into()),
                Value::String("NActions".into()),
            ],
        ) {
            Ok(Value::I32(n)) => Ok(n == 1),
            Err(Error::Refused(_)) => Ok(false),
            Err(error) => Err(error),
            _ => Err(Error::Protocol("invalid accessibility action count")),
        }
    }
    fn call(
        &mut self,
        obj: &Object,
        interface: &str,
        member: &str,
        signature: &str,
        args: &[Value],
    ) -> Result<Value, Error> {
        check_time(self.deadline)?;
        self.calls = self
            .calls
            .checked_sub(1)
            .ok_or(Error::Policy("accessibility call limit"))?;
        let result = self.bus.call(obj, interface, member, signature, args);
        check_time(self.deadline)?;
        // Never relay peer-controlled error messages or paths to a caller.
        result.map_err(|e| match e {
            Error::Refused(_) => Error::Refused("accessibility method refused".into()),
            Error::Protocol(_) => Error::Protocol("invalid accessibility reply"),
            _ => Error::Transport("accessibility transport unavailable".into()),
        })
    }

    fn property(&mut self, obj: &Object, name: &str) -> Result<Value, Error> {
        self.call(
            obj,
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            &[Value::String(ACCESSIBLE.into()), Value::String(name.into())],
        )
    }

    fn broker(&mut self, member: &str, name: &str) -> Result<Value, Error> {
        self.call(
            &Object::new(BROKER, "/org/freedesktop/DBus"),
            BROKER,
            member,
            "s",
            &[Value::String(name.into())],
        )
    }

    fn credentials_match(&mut self, name: &str, target: &ForegroundWindow) -> Result<bool, Error> {
        let Value::U32(uid) = self.broker("GetConnectionUnixUser", name)? else {
            return Err(Error::Protocol("invalid accessibility Unix user"));
        };
        if uid != target.owner_uid {
            return Ok(false);
        }
        let Value::U32(pid) = self.broker("GetConnectionUnixProcessID", name)? else {
            return Err(Error::Protocol("invalid accessibility process"));
        };
        Ok(pid == target.pid)
    }

    fn count(&mut self, obj: &Object) -> Result<i32, Error> {
        match self.property(obj, "ChildCount")? {
            Value::I32(n) if n >= 0 => Ok(n),
            _ => Err(Error::Protocol("invalid accessibility child count")),
        }
    }

    fn child(&mut self, obj: &Object, i: i32) -> Result<Option<Object>, Error> {
        object_pair(self.call(obj, ACCESSIBLE, "GetChildAtIndex", "i", &[Value::I32(i)])?)
    }

    fn parent(&mut self, obj: &Object) -> Result<Option<Object>, Error> {
        object_pair(self.property(obj, "Parent")?)
    }

    fn state(&mut self, obj: &Object) -> Result<u32, Error> {
        Ok(self.full_state(obj)? as u32)
    }

    fn full_state(&mut self, obj: &Object) -> Result<u64, Error> {
        let Value::Array(words) = self.call(obj, ACCESSIBLE, "GetState", "", &[])? else {
            return Err(Error::Protocol("invalid accessibility state"));
        };
        match words.as_slice() {
            [Value::U32(low), Value::U32(high)] => Ok(u64::from(*low) | (u64::from(*high) << 32)),
            _ => Err(Error::Protocol("invalid accessibility state")),
        }
    }

    fn role(&mut self, obj: &Object) -> Result<u32, Error> {
        match self.call(obj, ACCESSIBLE, "GetRole", "", &[])? {
            Value::U32(role) if role <= 130 => Ok(role),
            // Future/unrecognized roles are equivalent to ATSPI_ROLE_UNKNOWN.
            Value::U32(_) => Ok(67),
            _ => Err(Error::Protocol("invalid accessibility role")),
        }
    }

    fn active_window(&mut self, obj: &Object) -> Result<bool, Error> {
        let state = self.state(obj)?;
        Ok(visible(state) && state & 2 != 0 && window_role(self.role(obj)?))
    }

    fn find_window(&mut self, target: &ForegroundWindow) -> Result<Object, Error> {
        let Value::String(service) = self.broker("GetNameOwner", REGISTRY)? else {
            return Err(Error::Protocol("invalid accessibility registry owner"));
        };
        if !unique_name(&service) {
            return Err(Error::Protocol("invalid accessibility registry owner"));
        }
        let registry = Object::new(&service, ROOT);
        let rows = self.count(&registry)?;
        if rows > MAX_DISCOVERY {
            return Err(Error::Policy("accessibility discovery limit"));
        }
        let mut chosen = None;
        let mut apps = HashSet::new();
        for i in 0..rows {
            let Some(app) = self.child(&registry, i)? else {
                continue;
            };
            if app.path != ROOT
                || app.service == registry.service
                || !apps.insert(app.clone())
                || !self.credentials_match(&app.service, target)?
            {
                continue;
            }
            let windows = self.count(&app)?;
            if windows > MAX_DISCOVERY {
                return Err(Error::Policy("accessibility discovery limit"));
            }
            for index in 0..windows {
                let Some(win) = self.child(&app, index)? else {
                    continue;
                };
                if win.service != app.service
                    || win == app
                    || !self.active_window(&win)?
                    || self.parent(&win)?.as_ref() != Some(&app)
                {
                    continue;
                }
                if chosen.as_ref().is_some_and(|previous| previous != &win) {
                    return Err(Error::Policy("ambiguous accessibility foreground"));
                }
                chosen = Some(win);
            }
        }
        chosen.ok_or(Error::Policy("no matching accessibility foreground"))
    }

    fn visit(
        &mut self,
        obj: &Object,
        parent: Option<(&Object, usize)>,
        depth: usize,
    ) -> Result<(), Error> {
        if self.seen.len() >= MAX_NODES {
            self.result.truncated = true;
            return Ok(());
        }
        if !self.seen.insert(obj.clone()) {
            self.incomplete_ui();
            return Ok(());
        }
        if let Some((expected, _)) = parent {
            if obj.service != expected.service || self.parent(obj)?.as_ref() != Some(expected) {
                self.incomplete_ui();
                return Ok(());
            }
        }
        let full_state = self.full_state(obj)?;
        let state = full_state as u32;
        if !visible(state) {
            self.incomplete_ui();
            return Ok(());
        }
        let role = self.role(obj)?;
        if parent.is_some() && window_role(role) {
            self.incomplete_ui();
            return Ok(());
        }
        if parent.is_none() && (state & 2 == 0 || !window_role(role)) {
            return Err(Error::Policy("active foreground changed"));
        }
        // SENSITIVE is an interaction state, not a password/privacy flag.
        // Never ask for strings; avoid even traversing any input-like subtree.
        let redacted = matches!(role, PASSWORD_ROLE | 60 | 61 | 77 | 79) || state & (1 << 7) != 0;
        if redacted || matches!(role, 0 | 2 | 16 | 67 | 70) {
            self.incomplete_ui();
        }
        let index = self.result.nodes.len();
        self.result.nodes.push(StructureNode {
            parent: parent.map(|(_, index)| index),
            role,
            focused: !redacted && state & (1 << 12) != 0,
            redacted,
        });
        if self.ui.is_some() {
            let enabled = (1 << 8) | (1 << 24); // ENABLED and SENSITIVE.
                                                // Known push/check/radio button; never offer editable controls.
            let single_action = !redacted
                && matches!(role, 7 | 43 | 44)
                && state & enabled == enabled
                // INVALID/BUSY/EDITABLE and the high-word READ_ONLY state.
                && full_state & ((1 << 0) | (1 << 3) | (1 << 7) | (1 << 43)) == 0
                && self.single_action(obj)?;
            self.ui.as_mut().expect("UI scan").nodes.push(NodeEvidence {
                object: obj.clone(),
                parent: parent.map(|(_, index)| index),
                role,
                state: full_state,
                single_action,
            });
        }
        if redacted {
            return Ok(());
        }
        let children = self.count(obj)?;
        if children > 0 && depth == MAX_DEPTH {
            self.result.truncated = true;
            return Ok(());
        }
        self.result.truncated |= children > MAX_CHILDREN;
        for i in 0..children.min(MAX_CHILDREN) {
            if self.seen.len() >= MAX_NODES {
                self.result.truncated = true;
                break;
            }
            if let Some(child) = self.child(obj, i)? {
                self.visit(&child, Some((obj, index)), depth + 1)?;
            } else {
                self.incomplete_ui();
            }
        }
        Ok(())
    }
}

fn visible(state: u32) -> bool {
    let required = (1 << 25) | (1 << 30); // SHOWING and VISIBLE
    let rejected = (1 << 6) | (1 << 15) | (1 << 27); // DEFUNCT, ICONIFIED, STALE
    state & required == required && state & rejected == 0
}

fn window_role(role: u32) -> bool {
    matches!(role, 16 | 23 | 69) // DIALOG, FRAME, WINDOW
}

fn unique_name(name: &str) -> bool {
    let Some(name) = name.strip_prefix(':') else {
        return false;
    };
    name.len() <= 254
        && name.contains('.')
        && name.split('.').all(|piece| {
            !piece.is_empty()
                && piece
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

fn object_pair(value: Value) -> Result<Option<Object>, Error> {
    let Value::Struct(pair) = value else {
        return Err(Error::Protocol("invalid accessibility object"));
    };
    let [Value::String(service), Value::Path(path)] = pair.as_slice() else {
        return Err(Error::Protocol("invalid accessibility object"));
    };
    if path == NULL {
        return Ok(None);
    }
    if !unique_name(service)
        || path.len() > 256
        || !path.strip_prefix('/').is_some_and(|rest| {
            rest.split('/').all(|part| {
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        })
    {
        return Err(Error::Protocol("invalid accessibility object"));
    }
    Ok(Some(Object::new(service, path)))
}
