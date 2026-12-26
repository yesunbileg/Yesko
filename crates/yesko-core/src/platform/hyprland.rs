//! Hyprland window IPC. Callers must enforce desktop-seat authorization,
//! selected-session lifecycle and session-lock policy before acting.
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    fmt, fs,
    io::Read,
    os::unix::fs::MetadataExt,
    time::{Duration, Instant},
};

mod socket;
pub use socket::CommandRunner;
pub(crate) use socket::{connect_same_user, verify_private_runtime_dir};

const SNAPSHOT_BATCH: &str =
    "j/monitors ; j/workspaces ; j/clients ; j/activewindow ; j/cursorpos ; j/layers";
const ZOOM_LAYOUT_BATCH: &str = "j/monitors ; j/locked";
const EFFECT_GUARD_BATCH: &str = "j/locked ; j/layers ; j/locked";
const INPUT_BATCH: &str =
    "j/locked ; j/clients ; j/activewindow ; j/layers ; j/monitors ; j/cursorpos ; j/locked";
const FOREGROUND_BATCH: &str = "j/locked ; j/clients ; j/activewindow ; j/layers ; j/locked";

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid(&'static str),
    Ipc,
    Timeout,
    Json,
    Unsupported,
    StaleReference,
    DryRun,
    Locked,
    Cancelled,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "hyprland: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Lua,
    Hyprlang,
}
pub fn parse_provider(raw: &str) -> Provider {
    match serde_json::from_str::<Value>(raw) {
        Ok(v) if v["configProvider"] == "lua" => Provider::Lua,
        _ => Provider::Hyprlang,
    }
}
pub fn decode_batch(raw: &str, count: usize) -> Result<Vec<Value>, Error> {
    let values = serde_json::Deserializer::from_str(raw)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::Json)?;
    if values.len() != count {
        return Err(Error::Json);
    }
    Ok(values)
}
pub fn lua_string(text: &str) -> Result<String, Error> {
    use fmt::Write;
    if text.contains('\0') {
        return Err(Error::Invalid("NUL"));
    }
    let mut out = String::from("\"");
    for b in text.bytes() {
        if (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\' {
            out.push(char::from(b));
        } else {
            write!(&mut out, "\\{b:03}").map_err(|_| Error::Invalid("literal"))?;
        }
    }
    out.push('"');
    Ok(out)
}
fn valid_address(address: &str) -> bool {
    address
        .strip_prefix("0x")
        .is_some_and(|s| !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowAction {
    Focus,
    Close,
    /// Positive numbered workspace; named/special move selectors are not yet supported.
    MoveSilent(i64),
    ToggleFloating,
}
impl WindowAction {
    fn validate(self) -> Result<(), Error> {
        if matches!(self, Self::MoveSilent(id) if id <= 0) {
            return Err(Error::Invalid("workspace"));
        }
        Ok(())
    }
    pub fn argv(self, provider: Provider, address: &str) -> Result<Vec<String>, Error> {
        self.validate()?;
        if !valid_address(address) {
            return Err(Error::Invalid("address"));
        }
        let target = format!("address:{address}");
        let (name, argument) = match self {
            Self::Focus => ("focuswindow", target.clone()),
            Self::Close => ("closewindow", target.clone()),
            Self::MoveSilent(id) => ("movetoworkspacesilent", format!("{id},{target}")),
            Self::ToggleFloating => ("togglefloating", target.clone()),
        };
        Ok(match provider {
            Provider::Hyprlang => vec!["dispatch".into(), name.into(), argument],
            Provider::Lua => {
                let target = lua_string(&target)?;
                let expression = match self {
                    Self::Focus => format!("hl.dsp.focus({{ window = {target} }})"),
                    Self::Close => format!("hl.dsp.window.close({{ window = {target} }})"),
                    Self::MoveSilent(id) => format!(
                        "hl.dsp.window.move({{ workspace = {}, window = {target}, follow = false }})",
                        lua_string(&id.to_string())?
                    ),
                    Self::ToggleFloating => {
                        format!("hl.dsp.window.float({{ action = \"toggle\", window = {target} }})")
                    }
                };
                vec!["dispatch".into(), expression]
            }
        })
    }
}

pub fn workspace_ref(ws: &Value) -> Value {
    match ws.get("id") {
        Some(id) if id.as_i64().is_some_and(|n| n != 0) => id.clone(),
        Some(_) => Value::Null,
        None => match ws.get("name").and_then(Value::as_str) {
            Some(name) if !name.is_empty() => json!(name),
            _ => Value::Null,
        },
    }
}
fn integer(v: &Value) -> Result<i64, Error> {
    v.as_i64().ok_or(Error::Json)
}
fn array(v: &Value) -> Result<&[Value], Error> {
    v.as_array().map(Vec::as_slice).ok_or(Error::Json)
}
pub fn logical_rect(m: &Value) -> Result<[i64; 4], Error> {
    let scale = m
        .get("scale")
        .map_or(Some(1.0), Value::as_f64)
        .ok_or(Error::Json)?;
    if !scale.is_finite() || scale <= 0.0 {
        return Err(Error::Json);
    }
    let mut w = integer(&m["width"])? as f64 / scale;
    let mut h = integer(&m["height"])? as f64 / scale;
    if w <= 0.0 || h <= 0.0 || w >= i64::MAX as f64 || h >= i64::MAX as f64 {
        return Err(Error::Json);
    }
    if m["transform"].as_i64().unwrap_or(0) % 2 != 0 {
        std::mem::swap(&mut w, &mut h);
    }
    Ok([
        integer(&m["x"])?,
        integer(&m["y"])?,
        w.round_ties_even() as i64,
        h.round_ties_even() as i64,
    ])
}
pub fn contains(rect: [i64; 4], x: f64, y: f64) -> bool {
    let [rx, ry, rw, rh] = rect.map(|v| v as f64);
    rx <= x && x < rx + rw && ry <= y && y < ry + rh
}
fn field(v: &Value, key: &str, default: Value) -> Value {
    v.get(key).cloned().unwrap_or(default)
}
fn truth(v: &Value) -> bool {
    v.as_bool()
        .unwrap_or_else(|| v.as_i64().is_some_and(|n| n != 0))
}
fn layer_kind(ns: &str) -> &'static str {
    let ns = ns.to_lowercase();
    if ns.contains("polkit") {
        return "auth";
    }
    let groups: &[(&str, &[&str])] = &[
        (
            "launcher",
            &[
                "wofi",
                "rofi",
                "fuzzel",
                "tofi",
                "anyrun",
                "walker",
                "launcher",
                "omarchy-menu",
                "omarchy-clipboard",
                "omarchy-emojis",
                "omarchy-image-selector",
                "omarchy-keyboard-panel",
                "omarchy-reminders",
                "omarchy-network-qr",
                "omarchy-network-speedtest",
                "omarchy-disk-speedtest",
            ],
        ),
        (
            "bar",
            &["waybar", "hyprpanel", "ags-", "bar", "omarchy-bar"],
        ),
        (
            "notifications",
            &[
                "mako",
                "dunst",
                "swaync",
                "notification",
                "omarchy-notifications",
            ],
        ),
        ("lock-preview", &["omarchy-lock-preview"]),
        ("lock", &["hyprlock", "swaylock", "lockscreen"]),
        ("osk", &["wvkbd", "squeekboard", "osk"]),
    ];
    for (kind, prefixes) in groups {
        if prefixes.iter().any(|p| ns.starts_with(*p)) {
            return kind;
        }
    }
    "unknown"
}
pub fn parse_layers(raw: &Value) -> Result<Vec<Value>, Error> {
    let mut out = Vec::new();
    for (monitor, entry) in raw.as_object().ok_or(Error::Json)? {
        let Some(levels) = entry.get("levels") else {
            continue;
        };
        if levels.is_null() {
            continue;
        }
        for (level, surfaces) in levels.as_object().ok_or(Error::Json)? {
            let n = level.parse::<usize>().map_err(|_| Error::Json)?;
            if n == 0 {
                continue;
            }
            let name = ["background", "bottom", "top", "overlay"]
                .get(n)
                .copied()
                .unwrap_or(level);
            for s in array(surfaces)? {
                let ns = s["namespace"].as_str().unwrap_or("");
                out.push(
                    json!({"namespace":ns,"kind":layer_kind(ns),"level":name,"monitor":monitor,
                    "geometry":[s["x"],s["y"],s["w"],s["h"]]}),
                );
            }
        }
    }
    Ok(out)
}
pub fn snapshot_from(
    monitors: &Value,
    workspaces: &Value,
    clients: &Value,
    active: &Value,
    cursor: &Value,
    layers: &Value,
) -> Result<Value, Error> {
    let mut visible = Vec::new();
    let mut ms = Vec::new();
    for m in array(monitors)? {
        let active_ws = workspace_ref(&m["activeWorkspace"]);
        for ws in [&active_ws, &workspace_ref(&m["specialWorkspace"])] {
            if !ws.is_null() {
                visible.push(ws.clone());
            }
        }
        let mut item = json!({"name":m["name"],"geometry":logical_rect(m)?,
            "scale":field(m,"scale",json!(1.0)),"focused":field(m,"focused",json!(false)),
            "active_workspace":active_ws});
        if m["transform"].as_i64().unwrap_or(0) != 0 {
            item["transform"] = m["transform"].clone();
        }
        ms.push(item);
    }
    let mut ws = array(workspaces)?.to_vec();
    ws.sort_by_key(|w| {
        let r = workspace_ref(w);
        (
            r.as_i64().is_none(),
            r.as_i64().unwrap_or(0),
            r.as_str().unwrap_or("").to_owned(),
        )
    });
    let ws: Vec<_> = ws
        .iter()
        .map(|w| {
            let r = workspace_ref(w);
            json!({"visible":visible.contains(&r),"id":r,"name":field(w,"name",json!("")),
            "monitor":field(w,"monitor",json!("")),"windows":field(w,"windows",json!(0))})
        })
        .collect();
    let mut windows = Vec::new();
    validate_clients(array(clients)?)?;
    for c in array(clients)? {
        if !mapped(c) {
            continue;
        }
        if !c["address"].as_str().is_some_and(valid_address) {
            return Err(Error::Json);
        }
        let mut win = json!({"address":c["address"],"workspace":workspace_ref(&c["workspace"]),
            "class":field(c,"class",json!("")),"title":field(c,"title",json!("")),
            "at":c["at"],"size":c["size"],"floating":field(c,"floating",json!(false)),"pid":c["pid"]});
        for key in ["fullscreen", "hidden"] {
            if truth(&c[key]) {
                win[key] = json!(true);
            }
        }
        windows.push(win);
    }
    let cursor = if cursor.is_null() || cursor.as_object().is_some_and(|v| v.is_empty()) {
        Value::Null
    } else {
        json!([integer(&cursor["x"])?, integer(&cursor["y"])?])
    };
    let mut snap = json!({"monitors":ms,"workspaces":ws,"windows":windows,"active_window":active["address"],"cursor":cursor});
    let surfaces = parse_layers(layers)?;
    if !surfaces.is_empty() {
        snap["layers"] = json!(surfaces);
    }
    Ok(snap)
}

#[derive(Clone, PartialEq, Eq)]
struct Identity {
    address: String,
    stable: Value,
    pid: Option<u64>,
    birth: Option<u64>,
}
impl Identity {
    fn from_client(c: &Value, birth: &impl Fn(u64) -> Option<u64>) -> Result<Self, Error> {
        let address = c["address"]
            .as_str()
            .filter(|v| valid_address(v))
            .ok_or(Error::Json)?
            .to_owned();
        let stable = c["stableId"].clone();
        let pid = c["pid"].as_u64();
        let born = if stable.is_null() {
            pid.filter(|p| *p > 0).and_then(birth)
        } else {
            None
        };
        if stable.is_null() && born.is_none() {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            address,
            stable,
            pid,
            birth: born,
        })
    }
}
/// Linux /proc start ticks (field 22), not wall-clock time. PID birth is
/// weaker than stableId: reuse by another window in the same process is possible.
pub fn process_birth(pid: u64) -> Option<u64> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    raw.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}
// Process metadata comes from the local kernel, never caller arguments.
fn owner_birth(pid: u64, birth: &impl Fn(u64) -> Option<u64>) -> Option<u64> {
    if pid <= 1 || pid > u64::from(u32::MAX) {
        return None;
    }
    let owner = unsafe { libc::geteuid() };
    let base = format!("/proc/{pid}");
    let metadata = fs::symlink_metadata(&base).ok()?;
    if !metadata.is_dir() || metadata.uid() != owner {
        return None;
    }
    let start = process_birth(pid).filter(|ticks| *ticks != 0)?;
    let status = fs::read_to_string(format!("{base}/status")).ok()?;
    let ids: Vec<u32> = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))?
        .split_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<_, _>>()
        .ok()?;
    if ids.as_slice() != [owner; 4]
        || birth(pid) != Some(start)
        || process_birth(pid) != Some(start)
    {
        return None;
    }
    Some(start)
}
fn deadline_check(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::Timeout)
    } else {
        Ok(())
    }
}
#[derive(Clone)]
pub struct WindowRefs {
    session: String,
    prefix: String,
    entries: HashMap<String, Identity>,
    guarded_birth: HashMap<String, u64>,
    next: u64,
}
impl WindowRefs {
    /// One table per selected session/seat. Replace it when the session changes.
    pub fn new(session: &str) -> Result<Self, Error> {
        if session.is_empty() {
            return Err(Error::Invalid("session"));
        }
        let mut bytes = [0u8; 8];
        fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut bytes))
            .map_err(|_| Error::Unsupported)?;
        let prefix = format!("w{:016x}-", u64::from_ne_bytes(bytes));
        Ok(Self {
            session: session.to_owned(),
            prefix,
            entries: HashMap::new(),
            guarded_birth: HashMap::new(),
            next: 1,
        })
    }
    pub fn remember(
        &mut self,
        client: &Value,
        birth: impl Fn(u64) -> Option<u64>,
    ) -> Result<String, Error> {
        if !mapped(client) {
            return Err(Error::StaleReference);
        }
        let id = Identity::from_client(client, &birth)?;
        if let Some((key, _)) = self.entries.iter().find(|(_, saved)| *saved == &id) {
            return Ok(key.clone());
        }
        let key = format!("{}{}", self.prefix, self.next);
        self.next = self.next.checked_add(1).ok_or(Error::Unsupported)?;
        if id.stable.as_str().is_some_and(|v| {
            !v.is_empty()
                && v.len() <= 16
                && v.bytes().all(|b| b.is_ascii_hexdigit())
                && v.bytes().any(|b| b != b'0')
        }) {
            if let Some(born) = id.pid.and_then(|pid| owner_birth(pid, &birth)) {
                self.guarded_birth.insert(key.clone(), born);
            }
        }
        self.entries.insert(key.clone(), id);
        Ok(key)
    }
    pub fn resolve(
        &self,
        reference: &str,
        clients: &[Value],
        birth: impl Fn(u64) -> Option<u64>,
    ) -> Result<String, Error> {
        validate_clients(clients)?;
        let saved = self.entries.get(reference).ok_or(Error::StaleReference)?;
        if clients
            .iter()
            .filter(|c| mapped(c))
            .any(|c| Identity::from_client(c, &birth).is_ok_and(|id| &id == saved))
        {
            Ok(saved.address.clone())
        } else {
            Err(Error::StaleReference)
        }
    }
    /// Commit a complete observation atomically to the reference table. A
    /// reference retired by an observed disappearance is never reissued.
    pub fn shorten_snapshot(
        &mut self,
        snapshot: &mut Value,
        clients: &[Value],
        birth: impl Fn(u64) -> Option<u64>,
    ) -> Result<(), Error> {
        validate_clients(clients)?;
        let mut staged = self.clone();
        let mut mapping = HashMap::new();
        let mut live = HashSet::new();
        for c in clients.iter().filter(|c| mapped(c)) {
            let reference = staged.remember(c, &birth)?;
            live.insert(reference.clone());
            mapping.insert(
                c["address"].as_str().ok_or(Error::Json)?.to_owned(),
                reference,
            );
        }
        staged.entries.retain(|key, _| live.contains(key));
        staged.guarded_birth.retain(|key, _| live.contains(key));
        let mut state = snapshot.clone();
        let windows = state["windows"].as_array_mut().ok_or(Error::Json)?;
        for w in windows.iter_mut() {
            let address = w["address"].as_str().ok_or(Error::Json)?;
            w["address"] = json!(mapping.get(address).ok_or(Error::Json)?);
        }
        state["active_window"] = state["active_window"]
            .as_str()
            .and_then(|a| mapping.get(a))
            .map_or(Value::Null, |r| json!(r));
        *self = staged;
        *snapshot = state;
        Ok(())
    }
}

fn mapped(client: &Value) -> bool {
    client
        .get("mapped")
        .is_none_or(|v| v.as_bool() == Some(true))
}
fn validate_clients(clients: &[Value]) -> Result<(), Error> {
    let mut addresses = HashSet::new();
    for c in clients {
        let address = c["address"]
            .as_str()
            .filter(|a| valid_address(a))
            .ok_or(Error::Json)?;
        if !addresses.insert(address) || c.get("mapped").is_some_and(|v| !v.is_boolean()) {
            return Err(Error::Json);
        }
    }
    Ok(())
}

pub trait Runner {
    fn run(&mut self, argv: &[String]) -> Result<String, Error>;
    /// Real compositor transports must enforce the supplied deadline.
    fn run_until(&mut self, argv: &[String], deadline: Instant) -> Result<String, Error> {
        deadline_check(deadline)?;
        let value = self.run(argv)?;
        deadline_check(deadline)?;
        Ok(value)
    }
    fn session(&self) -> Option<&str> {
        None
    }
    fn dispatch_window(
        &mut self,
        action: WindowAction,
        provider: Provider,
        address: &str,
    ) -> Result<String, Error> {
        self.run(&action.argv(provider, address)?)
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    pub status: &'static str,
    pub verified: bool,
}
impl Outcome {
    fn new(verified: bool) -> Self {
        Self {
            status: if verified {
                "ok"
            } else {
                "verification_failed"
            },
            verified,
        }
    }
    /// Registry-shaped result. The nested dispatch acknowledgement is not
    /// independently verified; only the outer compositor readback is.
    pub fn desktop_response(&self, action: WindowAction, reference: &str) -> Value {
        let mut result = json!({"status": self.status, "verified": self.verified,
            "result": {"status": "ok", "verified": false}});
        if action == WindowAction::Focus {
            result["window"] = json!(reference);
        }
        result
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowCondition {
    Active,
    Closed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    Matched,
    TimedOut,
    /// The saved target is no longer in the mapped window inventory.
    /// This is not evidence that its compositor object was destroyed.
    Unmapped,
}

// Conservative overlay mask check; no pointer routing or occlusion guarantee.
fn rectangle(origin: &Value, size: &Value) -> Result<[i64; 4], Error> {
    let [x, y] = array(origin)? else {
        return Err(Error::Json);
    };
    let [w, h] = array(size)? else {
        return Err(Error::Json);
    };
    let (x, y, w, h) = (integer(x)?, integer(y)?, integer(w)?, integer(h)?);
    if w <= 0 || h <= 0 {
        return Err(Error::Json);
    }
    Ok([
        x,
        y,
        x.checked_add(w).ok_or(Error::Json)?,
        y.checked_add(h).ok_or(Error::Json)?,
    ])
}
fn layer_permits(target: &Value, surfaces: &[Value]) -> Result<bool, Error> {
    let [x1, y1, x2, y2] = rectangle(&target["at"], &target["size"])?;
    for surface in surfaces {
        if matches!(
            surface["kind"].as_str(),
            Some("auth" | "lock" | "lock-preview" | "launcher" | "osk")
        ) {
            return Ok(false);
        }
        if matches!(surface["level"].as_str(), Some("top" | "overlay")) {
            let [x, y, w, h] = array(&surface["geometry"])? else {
                return Err(Error::Json);
            };
            let [l, t, r, b] = rectangle(&json!([x, y]), &json!([w, h]))?;
            if x1 < r && l < x2 && y1 < b && t < y2 {
                return Ok(false);
            }
        }
    }
    Ok(true)
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputOutput {
    pub name: String,
    pub geometry: [i64; 4],
}

fn input_geometry(
    target: &Value,
    clients: &Value,
    monitors: &Value,
    point: [i64; 2],
) -> Result<InputOutput, Error> {
    let [x, y] = point;
    let [l, t, r, b] = rectangle(&target["at"], &target["size"])?;
    if x < l || x >= r || y < t || y >= b {
        return Err(Error::StaleReference);
    }
    // No stacking-order guess: any other visible client covering the point
    // makes raw pointer delivery ambiguous, even if the target is focused.
    for other in array(clients)? {
        if other["address"] == target["address"]
            || other["mapped"] == false
            || other["hidden"] == true
            || other["visible"] == false
        {
            continue;
        }
        let [l, t, r, b] = rectangle(&other["at"], &other["size"])?;
        if l <= x && x < r && t <= y && y < b {
            return Err(Error::Unsupported);
        }
    }
    let mut selected = None;
    for m in array(monitors)? {
        if m["disabled"] == true {
            continue;
        }
        let rect = logical_rect(m)?;
        if contains(rect, x as f64, y as f64) {
            if selected.is_some() || m["transform"].as_i64().unwrap_or(0) != 0 {
                return Err(Error::Unsupported);
            }
            let name = m["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or(Error::Json)?;
            selected = Some(InputOutput {
                name: name.to_owned(),
                geometry: rect,
            });
        }
    }
    selected.ok_or(Error::Unsupported)
}

pub struct Hyprland<R> {
    runner: R,
}
impl<R: Runner> Hyprland<R> {
    pub fn new(runner: R) -> Self {
        Self { runner }
    }
    pub fn into_runner(self) -> R {
        self.runner
    }
    fn run(&mut self, args: &[&str]) -> Result<String, Error> {
        self.runner
            .run(&args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }
    fn query(&mut self, command: &str) -> Result<Value, Error> {
        serde_json::from_str(&self.run(&["-j", command])?).map_err(|_| Error::Json)
    }
    pub fn clients(&mut self) -> Result<Value, Error> {
        let clients = self.query("clients")?;
        validate_clients(array(&clients)?)?;
        Ok(clients)
    }
    /// Observe only monitor geometry and the current screen lock, not windows or titles.
    pub fn zoom_layout(&mut self) -> Result<(Value, bool), Error> {
        let raw = self.run(&["--batch", ZOOM_LAYOUT_BATCH])?;
        let [monitors, lock]: [Value; 2] =
            decode_batch(&raw, 2)?.try_into().map_err(|_| Error::Json)?;
        array(&monitors)?;
        let locked = lock["locked"].as_bool().ok_or(Error::Json)?;
        Ok((monitors, locked))
    }
    pub fn check_effect_surface(&mut self, deadline: Instant) -> Result<(), Error> {
        let raw = self
            .runner
            .run_until(&["--batch".into(), EFFECT_GUARD_BATCH.into()], deadline)?;
        let v = decode_batch(&raw, 3)?;
        if v[0]["locked"].as_bool().ok_or(Error::Json)?
            || v[2]["locked"].as_bool().ok_or(Error::Json)?
            || parse_layers(&v[1])?.iter().any(|s| {
                matches!(
                    s["kind"].as_str(),
                    Some("auth" | "lock" | "lock-preview" | "launcher" | "osk")
                )
            })
        {
            return Err(Error::Locked);
        }
        deadline_check(deadline)
    }
    fn check_session(&self, refs: &WindowRefs) -> Result<(), Error> {
        if self.runner.session() != Some(refs.session.as_str()) {
            return Err(Error::StaleReference);
        }
        Ok(())
    }
    pub fn snapshot(
        &mut self,
        refs: &mut WindowRefs,
        birth: impl Fn(u64) -> Option<u64>,
    ) -> Result<Value, Error> {
        self.check_session(refs)?;
        let raw = self.run(&["--batch", SNAPSHOT_BATCH])?;
        let v = decode_batch(&raw, 6)?;
        let mut snap = snapshot_from(&v[0], &v[1], &v[2], &v[3], &v[4], &v[5])?;
        refs.shorten_snapshot(&mut snap, array(&v[2])?, birth)?;
        Ok(snap)
    }
    /// A bounded read against the exact previously issued owner target.
    /// None means no mapped window matches its saved address; destruction
    /// cannot be distinguished from an unmap by this safe inventory.
    fn guard_observation(
        &mut self,
        refs: &WindowRefs,
        reference: &str,
        deadline: Instant,
        birth: &impl Fn(u64) -> Option<u64>,
    ) -> Result<Option<(u32, u64, bool)>, Error> {
        self.check_session(refs)?;
        deadline_check(deadline)?;
        let saved = refs.entries.get(reference).ok_or(Error::StaleReference)?;
        let born = *refs
            .guarded_birth
            .get(reference)
            .ok_or(Error::Unsupported)?;
        let pid = saved.pid.ok_or(Error::StaleReference)?;
        // Use only mapped clients, even for a requested closure wait.
        // Hyprland 0.57.2 crashed while formatting an unmapped window in
        // an all-client batch. Absence here never proves destruction.
        let raw = self.runner.run_until(
            &["--batch".to_owned(), FOREGROUND_BATCH.to_owned()],
            deadline,
        )?;
        let v = decode_batch(&raw, 5)?;
        if v[0]["locked"].as_bool().ok_or(Error::Json)?
            || v[4]["locked"].as_bool().ok_or(Error::Json)?
        {
            return Err(Error::Locked);
        }
        let clients = array(&v[1])?;
        validate_clients(clients)?;
        let active = v[2].as_object().ok_or(Error::Json)?;
        if !active.is_empty() && !v[2]["address"].as_str().is_some_and(valid_address) {
            return Err(Error::Json);
        }
        let layers = parse_layers(&v[3])?;
        if layers.iter().any(|s| {
            matches!(
                s["kind"].as_str(),
                Some("auth" | "lock" | "lock-preview" | "launcher" | "osk")
            )
        }) {
            return Err(Error::Locked);
        }
        let target = clients
            .iter()
            .find(|c| c["address"].as_str() == Some(saved.address.as_str()));
        if clients
            .iter()
            .filter(|c| c["stableId"] == saved.stable)
            .count()
            != usize::from(target.is_some())
        {
            return Err(Error::StaleReference);
        }
        let Some(target) = target else {
            if v[2]["address"].as_str() == Some(saved.address.as_str()) {
                return Err(Error::Json);
            }
            deadline_check(deadline)?;
            return Ok(None);
        };
        if Identity::from_client(target, birth)? != *saved || owner_birth(pid, birth) != Some(born)
        {
            return Err(Error::StaleReference);
        }
        let is_active = v[2]["address"].as_str() == Some(saved.address.as_str());
        if target["mapped"] == false {
            if is_active {
                return Err(Error::Json);
            }
            deadline_check(deadline)?;
            return Ok(None);
        }
        let ready = if is_active {
            if Identity::from_client(&v[2], birth)? != *saved {
                return Err(Error::StaleReference);
            }
            target["mapped"].as_bool() == Some(true)
                && target["hidden"].as_bool() == Some(false)
                && target["visible"].as_bool() == Some(true)
                && target["acceptsInput"].as_bool() == Some(true)
                && v[2]["mapped"].as_bool() == Some(true)
                && v[2]["hidden"].as_bool() == Some(false)
                && v[2]["visible"].as_bool() == Some(true)
                && v[2]["acceptsInput"].as_bool() == Some(true)
                && layer_permits(target, &layers)?
        } else {
            false
        };
        deadline_check(deadline)?;
        Ok(Some((
            u32::try_from(pid).map_err(|_| Error::StaleReference)?,
            born,
            ready,
        )))
    }
    /// Observe only an explicit already-active target; never focus or inject.
    pub fn foreground_window(
        &mut self,
        refs: &WindowRefs,
        reference: &str,
        deadline: Instant,
        birth: impl Fn(u64) -> Option<u64>,
    ) -> Result<crate::platform::accessibility::ForegroundWindow, Error> {
        let Some((pid, process_birth, true)) =
            self.guard_observation(refs, reference, deadline, &birth)?
        else {
            return Err(Error::StaleReference);
        };
        Ok(crate::platform::accessibility::ForegroundWindow {
            owner_uid: unsafe { libc::geteuid() },
            pid,
            process_birth,
            session: refs.session.clone(),
            window: reference.to_owned(),
        })
    }
    /// Current foreground input guard; observations are not atomic with
    /// compositor events. Only the already-focused owner window is eligible.
    pub fn foreground_pointer_output(
        &mut self,
        refs: &WindowRefs,
        reference: &str,
        point: [i64; 2],
        expect_cursor: bool,
        deadline: Instant,
        birth: impl Fn(u64) -> Option<u64>,
    ) -> Result<InputOutput, Error> {
        self.foreground_window(refs, reference, deadline, &birth)?;
        let saved = refs.entries.get(reference).ok_or(Error::StaleReference)?;
        let raw = self
            .runner
            .run_until(&["--batch".to_owned(), INPUT_BATCH.to_owned()], deadline)?;
        let v = decode_batch(&raw, 7)?;
        if v[0]["locked"].as_bool() != Some(false) || v[6]["locked"].as_bool() != Some(false) {
            return Err(Error::Locked);
        }
        let clients = array(&v[1])?;
        validate_clients(clients)?;
        let target = clients
            .iter()
            .find(|c| c["address"].as_str() == Some(saved.address.as_str()))
            .ok_or(Error::StaleReference)?;
        if Identity::from_client(target, &birth)? != *saved
            || Identity::from_client(&v[2], &birth)? != *saved
            || target["mapped"] != true
            || target["hidden"] != false
            || target["visible"] != true
            || target["acceptsInput"] != true
            || !layer_permits(target, &parse_layers(&v[3])?)?
        {
            return Err(Error::StaleReference);
        }
        let output = input_geometry(target, &v[1], &v[4], point)?;
        if expect_cursor {
            let actual = [integer(&v[5]["x"])?, integer(&v[5]["y"])?];
            if actual[0].abs_diff(point[0]) > 1
                || actual[1].abs_diff(point[1]) > 1
                || input_geometry(target, &v[1], &v[4], actual)? != output
            {
                return Err(Error::StaleReference);
            }
        }
        deadline_check(deadline)?;
        Ok(output)
    }
    pub fn wait_for_window(
        &mut self,
        refs: &WindowRefs,
        reference: &str,
        condition: WindowCondition,
        timeout: Duration,
        cancelled: impl Fn() -> bool,
        birth: impl Fn(u64) -> Option<u64>,
    ) -> Result<WaitOutcome, Error> {
        if timeout.is_zero() || timeout > Duration::from_secs(5) {
            return Err(Error::Invalid("wait timeout"));
        }
        self.check_session(refs)?;
        let deadline = Instant::now() + timeout;
        loop {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            let before = Instant::now();
            if before >= deadline {
                return Ok(WaitOutcome::TimedOut);
            }
            let observed = self.guard_observation(
                refs,
                reference,
                deadline.min(before + Duration::from_millis(500)),
                &birth,
            )?;
            if cancelled() {
                return Err(Error::Cancelled);
            }
            match (condition, observed) {
                (WindowCondition::Closed, None) => return Ok(WaitOutcome::Unmapped),
                (WindowCondition::Active, Some((_, _, true))) => {
                    return Ok(WaitOutcome::Matched);
                }
                (WindowCondition::Active, None) => return Err(Error::StaleReference),
                _ => {}
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(WaitOutcome::TimedOut);
            }
            std::thread::sleep(left.min(Duration::from_millis(100)));
        }
    }
    /// No automatic replay of a failed or timed-out mutation. Verification
    /// is a readback observation, not an atomic transaction.
    pub fn act(
        &mut self,
        refs: &WindowRefs,
        reference: &str,
        action: WindowAction,
        dry_run: bool,
        birth: impl Fn(u64) -> Option<u64>,
    ) -> Result<Outcome, Error> {
        self.act_inner(refs, reference, action, dry_run, birth, None)
    }
    /// The MCP effect path rechecks saved owner target, lock/overlay and
    /// cancellation before dispatch. Compositor IPC is not atomic.
    pub fn act_checked(
        &mut self,
        refs: &WindowRefs,
        reference: &str,
        action: WindowAction,
        birth: impl Fn(u64) -> Option<u64>,
        cancelled: impl Fn() -> bool,
    ) -> Result<Outcome, Error> {
        self.act_inner(refs, reference, action, false, birth, Some(&cancelled))
    }
    fn act_inner(
        &mut self,
        refs: &WindowRefs,
        reference: &str,
        action: WindowAction,
        dry_run: bool,
        birth: impl Fn(u64) -> Option<u64>,
        cancelled: Option<&dyn Fn() -> bool>,
    ) -> Result<Outcome, Error> {
        if cancelled.is_some_and(|c| c()) {
            return Err(Error::Cancelled);
        }
        if dry_run {
            return Err(Error::DryRun);
        }
        action.validate()?;
        self.check_session(refs)?;
        let provider = parse_provider(&self.run(&["-j", "status"])?);
        let clients = self.clients()?;
        let address = refs.resolve(reference, array(&clients)?, &birth)?;
        let before_floating = if action == WindowAction::ToggleFloating {
            Some(
                array(&clients)?
                    .iter()
                    .find(|c| c["address"].as_str() == Some(address.as_str()))
                    .and_then(|c| c["floating"].as_bool())
                    .ok_or(Error::Json)?,
            )
        } else {
            None
        };
        if let Some(cancelled) = cancelled {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            if self
                .guard_observation(
                    refs,
                    reference,
                    Instant::now() + Duration::from_secs(1),
                    &birth,
                )?
                .is_none()
            {
                return Err(Error::StaleReference);
            }
            if cancelled() {
                return Err(Error::Cancelled);
            }
        }
        let reply = self.runner.dispatch_window(action, provider, &address)?;
        if reply.trim() != "ok" {
            return Err(Error::Ipc);
        }
        let verified = match action {
            WindowAction::Focus => {
                let active = self.query("activewindow")?;
                let clients = self.clients()?;
                active["address"].as_str() == Some(address.as_str())
                    && refs.resolve(reference, array(&clients)?, &birth).is_ok()
            }
            WindowAction::Close => {
                let clients = self.clients()?;
                let target_mapped = array(&clients)?
                    .iter()
                    .any(|c| c["address"].as_str() == Some(address.as_str()) && mapped(c));
                if !target_mapped {
                    // The dispatch was acknowledged and the target has
                    // disappeared from the safe inventory; its destruction
                    // was not independently observed.
                    return Ok(Outcome {
                        status: "unmapped",
                        verified: false,
                    });
                }
                false
            }
            WindowAction::MoveSilent(_) | WindowAction::ToggleFloating => {
                let clients = self.clients()?;
                let rows = array(&clients)?;
                if refs.resolve(reference, rows, &birth).is_err() {
                    false
                } else {
                    let c = rows
                        .iter()
                        .find(|c| c["address"].as_str() == Some(address.as_str()))
                        .ok_or(Error::Json)?;
                    match action {
                        WindowAction::MoveSilent(id) => {
                            workspace_ref(&c["workspace"]).as_i64() == Some(id)
                        }
                        WindowAction::ToggleFloating => c["floating"]
                            .as_bool()
                            .zip(before_floating)
                            .is_some_and(|(after, before)| after != before),
                        _ => false,
                    }
                }
            }
        };
        Ok(Outcome::new(verified))
    }
}

impl Hyprland<CommandRunner> {
    pub fn wayland_endpoint(
        &self,
        deadline: Instant,
    ) -> Result<(std::path::PathBuf, String, u32), Error> {
        self.runner.wayland_endpoint(deadline)
    }
}

#[cfg(test)]
mod input_point_tests {
    use super::*;
    #[test]
    fn input_points_must_be_inside_target_and_not_covered_by_another_visible_client() {
        let target = json!({"address":"0x1","at":[100,100],"size":[300,200],"mapped":true,"hidden":false,"visible":true});
        let mon =
            json!([{"name":"TEST","x":0,"y":0,"width":800,"height":600,"scale":1.0,"transform":0}]);
        let clients = json!([target.clone()]);
        assert_eq!(
            input_geometry(&target, &clients, &mon, [101, 101])
                .unwrap()
                .name,
            "TEST"
        );
        assert!(input_geometry(&target, &clients, &mon, [400, 100]).is_err());
        let clients = json!([target.clone(),{"address":"0x2","at":[120,120],"size":[50,50],"mapped":true,"hidden":false,"visible":true}]);
        assert!(input_geometry(&target, &clients, &mon, [130, 130]).is_err());
        assert!(input_geometry(&target, &clients, &mon, [200, 200]).is_ok());
    }
}
