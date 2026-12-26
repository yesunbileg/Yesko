//! Trusted compositor observations. No IPC or input injection occurs here.
use crate::auth::privileged::{AuthMode, Client, Delivery, Denial, InputTarget, Layer, Policy};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}
impl Rect {
    pub fn contains(self, x: f64, y: f64) -> bool {
        [
            self.x,
            self.y,
            self.w,
            self.h,
            x,
            y,
            self.x + self.w,
            self.y + self.h,
        ]
        .iter()
        .all(|n| n.is_finite())
            && self.w > 0.0
            && self.h > 0.0
            && self.x <= x
            && x < self.x + self.w
            && self.y <= y
            && y < self.y + self.h
    }
}
#[derive(Debug, Clone, Copy)]
pub struct Surface {
    pub kind: Layer,
    pub bounds: Rect,
    pub level: i8,
    pub keyboard_grab: bool,
}
pub fn topmost(surfaces: &[Surface], x: f64, y: f64) -> Layer {
    surfaces
        .iter()
        .filter(|s| s.kind != Layer::Clear && s.bounds.contains(x, y))
        .max_by_key(|s| s.level)
        .map_or(Layer::Clear, |s| s.kind)
}
pub fn keyboard_layer(surfaces: &[Surface]) -> Layer {
    surfaces
        .iter()
        .filter(|s| s.keyboard_grab && s.kind != Layer::Clear)
        .max_by_key(|s| match s.kind {
            Layer::Lock => 3,
            Layer::Auth => 2,
            _ => 1,
        })
        .map_or(Layer::Clear, |s| s.kind)
}
#[derive(Debug, Clone, Copy)]
pub struct Monitor<'a> {
    pub id: i64,
    pub bounds: Rect,
    pub regular: &'a str,
    pub special: Option<&'a str>,
}
#[derive(Debug, Clone)]
pub struct Window<'a> {
    pub client: Client<'a>,
    pub bounds: Rect,
    pub monitor: i64,
    pub workspace: &'a str,
    pub special: bool,
    pub mapped: bool,
    pub visible: bool,
    pub pinned: bool,
    pub floating: bool,
    pub fullscreen: bool,
    pub grouped: &'a [&'a str],
}
#[derive(Debug, Clone, Copy)]
pub struct Scene<'a> {
    pub monitors: &'a [Monitor<'a>],
    pub windows: &'a [Window<'a>],
    pub special_fallthrough: Option<bool>,
}
fn visible(scene: Scene<'_>, ws: &str) -> bool {
    scene
        .monitors
        .iter()
        .any(|m| m.regular == ws || m.special == Some(ws))
}
fn would_cover(
    c: &Window<'_>,
    target: &Window<'_>,
    scene: Scene<'_>,
    focused: bool,
    point_monitor: i64,
) -> bool {
    if c.client.address == target.client.address
        || target.grouped.contains(&c.client.address)
        || !c.mapped
        || !c.visible
    {
        return false;
    }
    if c.client.class.eq_ignore_ascii_case("hyprland-dialog") && visible(scene, c.workspace) {
        return true;
    }
    if target.pinned {
        return c.pinned;
    }
    if c.pinned {
        return true;
    }
    if c.workspace == target.workspace {
        return c.floating || c.fullscreen;
    }
    if !visible(scene, c.workspace) {
        return false;
    }
    if c.monitor != target.monitor {
        return c.floating || (c.special && c.monitor == point_monitor);
    }
    c.special && (focused || target.special || scene.special_fallthrough != Some(false))
}
#[derive(Debug, Clone, Copy)]
pub struct Click<'a> {
    pub target: &'a Window<'a>,
    pub x: f64,
    pub y: f64,
    pub focused: bool,
    pub allow_auth: bool,
}
impl Policy {
    pub fn check_click(
        &self,
        click: Click<'_>,
        scene: Option<Scene<'_>>,
        layers: Option<&[Surface]>,
    ) -> Result<Delivery, Denial> {
        let Click {
            target,
            x,
            y,
            focused,
            allow_auth,
        } = click;
        self.guard_client(&target.client, allow_auth)?;
        if !target.mapped || !target.visible || !target.bounds.contains(x, y) {
            return Err(Denial::WrongRecipient);
        }
        let scene = scene.ok_or(Denial::LayerUnknown)?;
        let m = scene
            .monitors
            .iter()
            .find(|m| m.bounds.contains(x, y))
            .ok_or(Denial::WrongRecipient)?;
        if m.id != target.monitor {
            if !target.floating && !target.pinned {
                return Err(Denial::WrongRecipient);
            }
            if !target.pinned
                && !(target.special && visible(scene, target.workspace))
                && m.special.is_some()
                && scene.special_fallthrough != Some(true)
            {
                return Err(Denial::WrongRecipient);
            }
        }
        for c in scene
            .windows
            .iter()
            .filter(|c| c.bounds.contains(x, y) && would_cover(c, target, scene, focused, m.id))
        {
            self.guard_client(&c.client, allow_auth)?;
        }
        self.guard_layer(
            layers.map(|s| topmost(s, x, y)),
            InputTarget::Window,
            allow_auth,
        )
    }
    /// A guard result describes known interception, never proof of delivered input.
    pub fn check_pointer(
        &self,
        point: Option<(f64, f64)>,
        cursor: Option<(f64, f64)>,
        scene: Option<Scene<'_>>,
        layers: Option<&[Surface]>,
        allow_auth: bool,
    ) -> Result<(), Denial> {
        self.guard_override(allow_auth)?;
        let auth = self.auth != AuthMode::Off && !allow_auth;
        let confined =
            self.background || self.scope != crate::auth::privileged::Scope::Unrestricted;
        if !auth && !confined {
            return Ok(());
        }
        let (x, y) = point.or(cursor).ok_or(Denial::WrongRecipient)?;
        let scene = scene.ok_or(Denial::LayerUnknown)?;
        if !scene.monitors.iter().any(|m| m.bounds.contains(x, y)) {
            return Err(Denial::WrongRecipient);
        }
        for c in scene.windows.iter().filter(|c| {
            c.mapped && c.visible && visible(scene, c.workspace) && c.bounds.contains(x, y)
        }) {
            self.guard_client(&c.client, allow_auth)?;
        }
        if auth
            && layers
                .ok_or(Denial::LayerUnknown)?
                .iter()
                .any(|s| s.kind == Layer::Auth && s.bounds.contains(x, y))
        {
            return Err(Denial::Authentication);
        }
        Ok(())
    }
    pub fn check_keyboard_layers(
        &self,
        surfaces: Option<&[Surface]>,
        target: InputTarget,
        allow_auth: bool,
    ) -> Result<Delivery, Denial> {
        self.guard_layer(surfaces.map(keyboard_layer), target, allow_auth)
    }
    pub fn check_lock_observation(
        &self,
        compositor: Option<bool>,
        locker_seen: bool,
        target: InputTarget,
        allow_auth: bool,
    ) -> Result<Delivery, Denial> {
        self.guard_session_lock(compositor.unwrap_or(locker_seen), target, allow_auth)
    }
}
