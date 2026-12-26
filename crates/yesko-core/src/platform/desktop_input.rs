//! T1-28 input policy and sequencing candidate. Native transports are injected.
pub mod keyboard_wayland;
pub mod pointer_wayland;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Invalid(&'static str),
    DryRun,
    Disabled,
    SeatUnverified,
    HeldButton,
    Poisoned,
    Backend(&'static str),
    NonText(usize),
    CommandFailed(i32),
    CleanupFailed,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

pub fn parse_combo(combo: &str) -> Result<(Vec<&'static str>, Option<String>)> {
    let parts: Vec<_> = combo
        .split('+')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(Error::Invalid("empty key combo"));
    }
    let mut mods = Vec::new();
    let mut key = None;
    for (i, part) in parts.iter().enumerate() {
        let lower = part.to_lowercase();
        let modifier = match lower.as_str() {
            "ctrl" | "control" => Some("ctrl"),
            "shift" => Some("shift"),
            "alt" => Some("alt"),
            "super" | "meta" | "win" | "cmd" => Some("logo"),
            "altgr" => Some("altgr"),
            _ => None,
        };
        if let Some(m) = modifier {
            mods.push(m);
            continue;
        }
        if i + 1 != parts.len() {
            return Err(Error::Invalid("unknown modifier"));
        }
        let alias = match lower.as_str() {
            "enter" | "return" => "Return",
            "esc" | "escape" => "Escape",
            "tab" => "Tab",
            "space" => "space",
            "backspace" => "BackSpace",
            "delete" | "del" => "Delete",
            "insert" => "Insert",
            "home" => "Home",
            "end" => "End",
            "pgup" | "pageup" => "Page_Up",
            "pgdn" | "pagedown" => "Page_Down",
            "up" => "Up",
            "down" => "Down",
            "left" => "Left",
            "right" => "Right",
            _ => part,
        };
        let function_key = lower
            .strip_prefix('f')
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
        key = Some(if function_key {
            part.to_uppercase()
        } else {
            alias.to_owned()
        });
    }
    Ok((mods, key))
}

pub fn normalize_point(x: Option<f64>, y: Option<f64>, named: bool) -> Result<Option<(f64, f64)>> {
    match (x, y) {
        (None, None) => Ok(None),
        (Some(x), Some(y)) if x.is_finite() && y.is_finite() => Ok(Some(if named {
            (x, y)
        } else {
            (x.round_ties_even(), y.round_ties_even())
        })),
        (Some(_), Some(_)) => Err(Error::Invalid("non-finite coordinates")),
        _ => Err(Error::Invalid("give both x and y, or neither")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seat {
    Default,
    Named(String),
}

/// Transport contract: events must target the seat returned by `seat` for the
/// whole serialized operation. No automatic replay of possibly delivered events.
/// The default text transport is wtype with stdin; named text uses the wire.
/// The implementation must validate supported button names without device I/O.
pub trait Backend: Send {
    fn seat(&mut self) -> Result<Seat>;
    fn validate_button(&self, button: &str) -> Result<()>;
    fn move_named(&mut self, x: f64, y: f64) -> Result<()>;
    fn move_default(&mut self, x: f64, y: f64) -> Result<()>;
    fn button(&mut self, button: &str, pressed: bool) -> Result<()>;
    fn type_named(&mut self, text: &str) -> Result<()>;
    fn type_default(&mut self, text: &str) -> Result<()>;
    fn delay(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}
struct State<B> {
    backend: B,
    held: Option<String>,
}
pub struct Input<B> {
    state: Mutex<State<B>>,
    requested: Option<String>,
    dry_run: bool,
}
impl<B: Backend> Input<B> {
    pub fn new(backend: B, requested: Option<String>, dry_run: bool) -> Self {
        let requested = requested
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        Self {
            state: Mutex::new(State {
                backend,
                held: None,
            }),
            requested,
            dry_run,
        }
    }
    fn action(&self) -> Result<std::sync::MutexGuard<'_, State<B>>> {
        if self.dry_run {
            return Err(Error::DryRun);
        }
        let state = self.state.lock().map_err(|_| Error::Poisoned)?;
        if state.held.is_some() {
            return Err(Error::HeldButton);
        }
        Ok(state)
    }
    fn verify_seat(&self, backend: &mut B, text_fallback: bool) -> Result<Seat> {
        match (self.requested.as_deref(), backend.seat()) {
            (Some(requested), Ok(Seat::Named(actual))) if requested == actual => {
                Ok(Seat::Named(actual))
            }
            (Some(_), _) => Err(Error::SeatUnverified),
            (None, Ok(seat)) => Ok(seat),
            (None, Err(_)) if text_fallback => Ok(Seat::Default),
            (None, Err(e)) => Err(e),
        }
    }
    fn move_on(backend: &mut B, seat: &Seat, x: f64, y: f64) -> Result<()> {
        let named = matches!(seat, Seat::Named(_));
        let (x, y) =
            normalize_point(Some(x), Some(y), named)?.ok_or(Error::Invalid("missing point"))?;
        if named {
            backend.move_named(x, y)
        } else {
            backend.move_default(x, y)
        }
    }
    pub fn move_to(&self, x: f64, y: f64) -> Result<()> {
        let mut state = self.action()?;
        normalize_point(Some(x), Some(y), true)?;
        let seat = self.verify_seat(&mut state.backend, false)?;
        Self::move_on(&mut state.backend, &seat, x, y)
    }
    pub fn type_text(&self, text: &str) -> Result<()> {
        let mut state = self.action()?;
        if text.is_empty() {
            return Ok(());
        }
        match self.verify_seat(&mut state.backend, true)? {
            Seat::Default => state.backend.type_default(text),
            Seat::Named(_) => state.backend.type_named(text),
        }
    }
    fn with_hold<F>(state: &mut State<B>, button: &str, during: F) -> Result<()>
    where
        F: FnOnce(&mut B) -> Result<()>,
    {
        state.held = Some(button.to_owned());
        let result = state
            .backend
            .button(button, true)
            .and_then(|()| during(&mut state.backend));
        if state.backend.button(button, false).is_err() {
            return Err(Error::CleanupFailed);
        }
        state.held = None;
        result
    }
    pub fn click(&self, x: Option<f64>, y: Option<f64>, button: &str, double: bool) -> Result<()> {
        let mut state = self.action()?;
        state.backend.validate_button(button)?;
        let point = normalize_point(x, y, true)?;
        let seat = self.verify_seat(&mut state.backend, false)?;
        if let Some((x, y)) = point {
            Self::move_on(&mut state.backend, &seat, x, y)?;
            state.backend.delay(Duration::from_millis(20));
        }
        Self::with_hold(&mut state, button, |_| Ok(()))?;
        if double {
            // Candidate interval; original wire.click timing was not supplied.
            state.backend.delay(Duration::from_millis(50));
            Self::with_hold(&mut state, button, |_| Ok(()))?;
        }
        Ok(())
    }
    pub fn drag(&self, from: (f64, f64), to: (f64, f64), button: &str) -> Result<()> {
        let mut state = self.action()?;
        state.backend.validate_button(button)?;
        normalize_point(Some(from.0), Some(from.1), true)?;
        normalize_point(Some(to.0), Some(to.1), true)?;
        let seat = self.verify_seat(&mut state.backend, false)?;
        Self::move_on(&mut state.backend, &seat, from.0, from.1)?;
        state.backend.delay(Duration::from_millis(30));
        Self::with_hold(&mut state, button, |backend| {
            for i in 1..=12 {
                let t = f64::from(i) / 12.;
                Self::move_on(
                    backend,
                    &seat,
                    from.0 + (to.0 - from.0) * t,
                    from.1 + (to.1 - from.1) * t,
                )?;
                backend.delay(Duration::from_millis(15));
            }
            Ok(())
        })
    }
    /// Call from an ordinary shutdown thread after in-flight operations finish.
    /// Not async-signal-safe; the native transport must handle emergency cleanup.
    pub fn release_held(&self) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| Error::Poisoned)?;
        if let Some(button) = state.held.clone() {
            state.backend.button(&button, false)?;
            state.held = None;
        }
        Ok(())
    }
    pub fn into_backend(self) -> Result<B> {
        let state = self.state.into_inner().map_err(|_| Error::Poisoned)?;
        if state.held.is_some() {
            return Err(Error::HeldButton);
        }
        Ok(state.backend)
    }
}

const LEVEL_MODS: [&str; 4] = ["", "SHIFT", "MOD5", "SHIFT MOD5"];
#[derive(Default)]
pub struct Keymap {
    table: HashMap<char, (&'static str, String)>,
    bases: HashSet<String>,
}
impl Keymap {
    /// Feed group-zero XKB levels in keycode/level order, using the level-zero
    /// keysym as `base`. Native libxkbcommon enumeration is an integration task.
    pub fn add_level(&mut self, base: &str, level: usize, ch: Option<char>) {
        let Some(mods) = LEVEL_MODS.get(level) else {
            return;
        };
        if level == 0 {
            self.bases.insert(base.to_owned());
        }
        if let Some(ch) = ch {
            if ch != '\0' {
                self.table.entry(ch).or_insert((*mods, base.to_owned()));
            }
        }
    }
    pub fn chord(&self, ch: char) -> Option<(&str, &str)> {
        let control = match ch {
            '\n' | '\r' => "Return",
            '\t' => "Tab",
            '\x08' => "BackSpace",
            '\x1b' => "Escape",
            '\x7f' => "Delete",
            _ => "",
        };
        if !control.is_empty() {
            return Some(("", control));
        }
        self.table
            .get(&ch)
            .map(|(mods, base)| (*mods, base.as_str()))
    }
    pub fn chord_for_key(&self, name: &str, resolved_char: Option<char>) -> Option<(&str, &str)> {
        if let Some(base) = self.bases.get(name) {
            return Some(("", base.as_str()));
        }
        if name.starts_with("KP_") {
            return None;
        }
        self.chord(resolved_char.filter(|c| !c.is_control())?)
    }
}

pub struct CommandOutput {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}
/// Adapter must execute wl-paste --no-newline (capture bytes) and wl-copy
/// (stdin bytes, stdout/stderr null), without a shell, with bounded timeouts.
/// No logging of clipboard contents; registration is separately opt-in.
pub trait ClipboardRunner {
    fn paste(&mut self, timeout: Duration) -> Result<CommandOutput>;
    fn copy(&mut self, bytes: &[u8], timeout: Duration) -> Result<i32>;
}
pub struct Clipboard<R> {
    runner: R,
    enabled: bool,
    dry_run: bool,
}
impl<R: ClipboardRunner> Clipboard<R> {
    pub fn new(runner: R, enabled: bool, dry_run: bool) -> Self {
        Self {
            runner,
            enabled,
            dry_run,
        }
    }
    pub fn read(&mut self) -> Result<String> {
        if !self.enabled {
            return Err(Error::Disabled);
        }
        let output = self.runner.paste(Duration::from_secs(5))?;
        if output.code != 0 {
            return if String::from_utf8_lossy(&output.stderr).contains("Nothing is copied") {
                Ok(String::new())
            } else {
                Err(Error::CommandFailed(output.code))
            };
        }
        String::from_utf8(output.stdout).map_err(|e| Error::NonText(e.as_bytes().len()))
    }
    pub fn write(&mut self, text: &str) -> Result<()> {
        if !self.enabled {
            return Err(Error::Disabled);
        }
        if self.dry_run {
            return Err(Error::DryRun);
        }
        let code = self.runner.copy(text.as_bytes(), Duration::from_secs(5))?;
        if code == 0 {
            Ok(())
        } else {
            Err(Error::CommandFailed(code))
        }
    }
    pub fn into_runner(self) -> R {
        self.runner
    }
}
