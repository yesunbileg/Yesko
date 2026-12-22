//! An owner-local structural snapshot, not screen scraping or a text reader.
//! See the AT-SPI Accessible interface for roles, states and object references.
use super::{Error, Object, Transport, Value, ACCESSIBLE, PASSWORD_ROLE, ROOT};
use crate::dbus::NativeBus;
use std::{
    collections::HashSet,
    path::Path,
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

pub(super) fn with_bus<T: Transport>(
    owner: u32,
    mut foreground: impl FnMut(Instant) -> Result<ForegroundWindow, Error>,
    connect: impl FnOnce(Instant) -> Result<T, Error>,
) -> Result<StructureSnapshot, Error> {
    let deadline = Instant::now() + DEADLINE;
    let read_foreground =
        |foreground: &mut dyn FnMut(Instant) -> Result<ForegroundWindow, Error>| {
            check_time(deadline)?;
            let current =
                foreground(deadline).map_err(|_| Error::Policy("no authorized foreground"))?;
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
        };
    let before = read_foreground(&mut foreground)?;
    let mut scan = Scan {
        bus: connect(deadline)?,
        deadline,
        calls: MAX_CALLS,
        seen: HashSet::new(),
        result: StructureSnapshot {
            nodes: Vec::new(),
            truncated: false,
        },
    };
    let window = scan.find_window(&before)?;
    if read_foreground(&mut foreground)? != before {
        return Err(Error::Policy("active foreground changed"));
    }
    scan.visit(&window, None, 0)?;
    if scan.result.nodes.is_empty()
        || !scan.credentials_match(&window.service, &before)?
        || !scan.active_window(&window)?
        || read_foreground(&mut foreground)? != before
    {
        return Err(Error::Policy("active foreground changed"));
    }
    Ok(scan.result)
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
}

impl<T: Transport> Scan<T> {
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
        let Value::Array(words) = self.call(obj, ACCESSIBLE, "GetState", "", &[])? else {
            return Err(Error::Protocol("invalid accessibility state"));
        };
        match words.as_slice() {
            [Value::U32(low), Value::U32(_)] => Ok(*low),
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
            return Ok(());
        }
        if let Some((expected, _)) = parent {
            if obj.service != expected.service || self.parent(obj)?.as_ref() != Some(expected) {
                return Ok(());
            }
        }
        let state = self.state(obj)?;
        if !visible(state) {
            return Ok(());
        }
        let role = self.role(obj)?;
        if parent.is_some() && window_role(role) {
            return Ok(());
        }
        if parent.is_none() && (state & 2 == 0 || !window_role(role)) {
            return Err(Error::Policy("active foreground changed"));
        }
        // SENSITIVE is an interaction state, not a password/privacy flag.
        // Never ask for strings; avoid even traversing any input-like subtree.
        let redacted = matches!(role, PASSWORD_ROLE | 60 | 61 | 77 | 79) || state & (1 << 7) != 0;
        let index = self.result.nodes.len();
        self.result.nodes.push(StructureNode {
            parent: parent.map(|(_, index)| index),
            role,
            focused: !redacted && state & (1 << 12) != 0,
            redacted,
        });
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
