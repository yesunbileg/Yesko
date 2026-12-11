//! Screenshot selection from a trusted, normalized compositor snapshot.
use super::*;

#[derive(Clone, Debug)]
pub struct Monitor {
    pub id: i32,
    pub name: String,
    pub rect: Rect,
    pub scale: f64,
    pub focused: bool,
    /// Normalized workspace identifiers, including a visible special workspace.
    pub workspaces: Vec<String>,
}
#[derive(Clone, Debug)]
pub struct Client {
    pub address: String,
    pub stable_id: Option<String>,
    pub rect: Rect,
    pub monitor: i32,
    pub workspace: String,
    pub hidden: bool,
    pub floating: bool,
    pub pinned: bool,
    pub fullscreen: bool,
    pub accepts_input: bool,
    pub xwayland: bool,
    pub mapped: bool,
}
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub monitors: Vec<Monitor>,
    pub clients: Vec<Client>,
    pub active: Option<String>,
    pub lock: LockState,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HiddenReason {
    Workspace,
    Group,
    OffMonitor,
    OffLayout,
    Fullscreen,
    Unmapped,
}
impl Snapshot {
    fn focused(&self) -> Result<&Monitor, Error> {
        self.monitors
            .iter()
            .find(|m| m.focused)
            .or(self.monitors.first())
            .ok_or(Error::NoDisplay)
    }
    pub fn find_window(&self, name: &str) -> Result<&Client, Error> {
        let address = if name == "active" {
            self.active.as_deref().ok_or(Error::Refused)?
        } else {
            name
        };
        let mut matches = self
            .clients
            .iter()
            .filter(|c| !address.is_empty() && c.address == address);
        let client = matches.next().ok_or(Error::Refused)?;
        if matches.next().is_some() {
            return Err(Error::Refused);
        }
        Ok(client)
    }
    fn workspace_shown(&self, workspace: &str) -> bool {
        !workspace.is_empty()
            && self
                .monitors
                .iter()
                .any(|m| m.workspaces.iter().any(|w| w == workspace))
    }
    pub fn hidden_reason(&self, c: &Client) -> Option<HiddenReason> {
        if !c.mapped {
            return Some(HiddenReason::Unmapped);
        }
        if !self.workspace_shown(&c.workspace) {
            return Some(HiddenReason::Workspace);
        }
        if c.hidden {
            return Some(HiddenReason::Group);
        }
        let tiled = !c.floating && !c.pinned;
        let own = self.monitors.iter().find(|m| m.id == c.monitor);
        let intersects = match (tiled, own) {
            (true, Some(m)) => m.rect.intersects(c.rect),
            _ => self.monitors.iter().any(|m| m.rect.intersects(c.rect)),
        };
        if !intersects {
            return Some(if tiled {
                HiddenReason::OffMonitor
            } else {
                HiddenReason::OffLayout
            });
        }
        if !c.accepts_input
            && !c.fullscreen
            && self
                .clients
                .iter()
                .any(|o| o.address != c.address && o.fullscreen && o.workspace == c.workspace)
        {
            return Some(HiddenReason::Fullscreen);
        }
        None
    }
    fn popup_over(&self, c: &Client) -> bool {
        c.xwayland
            && self.clients.iter().any(|o| {
                o.address != c.address
                    && o.xwayland
                    && o.mapped
                    && self.workspace_shown(&o.workspace)
                    && o.rect.intersects(c.rect)
            })
    }
    fn scale(&self, r: Rect) -> Result<f64, Error> {
        scale_for_rect(
            r,
            &self
                .monitors
                .iter()
                .map(|m| (m.rect, m.scale))
                .collect::<Vec<_>>(),
        )
    }
    /// Empty window and region select the focused output. Never captures implicitly on UD.
    pub fn target(&self, window: &str, region: &str) -> Result<Target, Error> {
        match (window.is_empty(), region.is_empty()) {
            (false, false) => Err(Error::InvalidTarget),
            (true, false) => {
                let geometry = parse_region(region)?;
                Ok(Target::Region {
                    geometry,
                    base_scale: self.scale(geometry)?,
                })
            }
            (true, true) => {
                let m = self.focused()?;
                Ok(Target::Monitor {
                    name: m.name.clone(),
                    geometry: m.rect,
                    base_scale: valid_scale(m.scale)?,
                })
            }
            (false, true) => {
                if self.lock != LockState::Unlocked {
                    return Err(Error::Refused);
                }
                let c = self.find_window(window)?;
                let screen_scale = self.scale(c.rect)?;
                let own_scale = self
                    .monitors
                    .iter()
                    .find(|m| m.id == c.monitor)
                    .map_or(screen_scale, |m| m.scale);
                Ok(Target::Window(Window {
                    geometry: c.rect,
                    stable_id: c.stable_id.clone(),
                    own_scale: valid_scale(own_scale)?,
                    screen_scale,
                    visible: self.hidden_reason(c).is_none(),
                    popup_over: self.popup_over(c),
                    lock: self.lock,
                }))
            }
        }
    }
    pub fn zoom_region(&self, x: f64, y: f64, size: &str, window: &str) -> Result<Rect, Error> {
        let (w, h) = parse_size(if size.is_empty() { "480x360" } else { size })?;
        let bounds = if !window.is_empty() {
            if self.lock != LockState::Unlocked {
                return Err(Error::Refused);
            }
            let c = self.find_window(window)?;
            if self.hidden_reason(c).is_some() {
                return Err(Error::Refused);
            }
            c.rect
        } else {
            self.monitors
                .iter()
                .find(|m| {
                    let (bx, by, bw, bh) = m.rect.geometry();
                    x >= f64::from(bx)
                        && x < f64::from(bx) + f64::from(bw)
                        && y >= f64::from(by)
                        && y < f64::from(by) + f64::from(bh)
                })
                .map_or_else(|| self.focused(), Ok)?
                .rect
        };
        clamp_box(x, y, w, h, bounds)
    }
}
/// Retry a hidden window's animation mismatch with freshly resolved state. The
/// trusted snapshot provider must fail closed if lock/visibility cannot be checked.
/// Pin the original address and stable ID; refuse a reused address on retry.
pub fn capture_snapshot(
    backend: &mut impl Backend,
    mut snapshot: impl FnMut() -> Result<Snapshot, Error>,
    window: &str,
    region: &str,
    options: Options,
    cancel: &AtomicBool,
) -> Result<Frame, Error> {
    check_cancel(cancel)?;
    let mut state = snapshot()?;
    let (address, stable_id) = if window.is_empty() {
        (String::new(), None)
    } else {
        let client = state.find_window(window)?;
        (client.address.clone(), client.stable_id.clone())
    };
    for attempt in 0..5 {
        check_cancel(cancel)?;
        if attempt > 0 && !address.is_empty() {
            let client = state.find_window(&address)?;
            if stable_id.is_none() || client.stable_id.as_ref() != stable_id.as_ref() {
                return Err(Error::Refused);
            }
        }
        let target = state.target(&address, region)?;
        let hidden = matches!(&target, Target::Window(w) if !w.visible);
        match capture_omni(backend, &target, options, cancel) {
            Err(Error::GeometryMismatch) if hidden && attempt < 4 => {
                for _ in 0..25 {
                    check_cancel(cancel)?;
                    std::thread::sleep(Duration::from_millis(10));
                }
                check_cancel(cancel)?;
                state = snapshot()?;
            }
            Err(Error::GeometryMismatch) if hidden => return Err(Error::Refused),
            result => return result,
        }
    }
    Err(Error::Refused)
}
