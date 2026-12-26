//! Explicit screenshot targets and logical-pixel mapping. No implicit desktop capture.
//! A compositor adapter must supply current, trusted window visibility and lock state.
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const MAX_PIXELS: u64 = 16 * 1024 * 1024;
pub const SCREENSHOT_MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidTarget,
    InvalidScale,
    InvalidImage,
    GeometryMismatch,
    Budget,
    Cancelled,
    Busy,
    Refused,
    BackendMissing,
    BackendFailed,
    Permission,
    NoDisplay,
    Unsupported,
    Timeout,
    DiagnosticLimit,
    Io,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "screenshot: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}
impl Rect {
    pub fn new(x: i32, y: i32, width: u32, height: u32) -> Result<Self, Error> {
        if width == 0
            || height == 0
            || i64::from(x) + i64::from(width) > i64::from(i32::MAX)
            || i64::from(y) + i64::from(height) > i64::from(i32::MAX)
        {
            return Err(Error::InvalidTarget);
        }
        Ok(Self {
            x,
            y,
            width,
            height,
        })
    }
    pub fn geometry(self) -> (i32, i32, u32, u32) {
        (self.x, self.y, self.width, self.height)
    }
    fn grim(self) -> String {
        format!("{},{} {}x{}", self.x, self.y, self.width, self.height)
    }
    fn intersects(self, other: Self) -> bool {
        i64::from(self.x) < i64::from(other.x) + i64::from(other.width)
            && i64::from(other.x) < i64::from(self.x) + i64::from(self.width)
            && i64::from(self.y) < i64::from(other.y) + i64::from(other.height)
            && i64::from(other.y) < i64::from(self.y) + i64::from(self.height)
    }
}
pub fn parse_size(input: &str) -> Result<(u32, u32), Error> {
    let (w, h) = input.split_once('x').ok_or(Error::InvalidTarget)?;
    let parse = |s: &str| {
        let s = s.trim();
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidTarget);
        }
        s.parse::<u32>()
            .map_err(|_| Error::InvalidTarget)
            .and_then(|v| {
                if v == 0 {
                    Err(Error::InvalidTarget)
                } else {
                    Ok(v)
                }
            })
    };
    Ok((parse(w)?, parse(h)?))
}
pub fn parse_region(input: &str) -> Result<Rect, Error> {
    fn signed_prefix(input: &str) -> Result<(i32, &str), Error> {
        let input = input.trim_start();
        let n = input
            .bytes()
            .enumerate()
            .take_while(|(i, b)| b.is_ascii_digit() || (*i == 0 && *b == b'-'))
            .count();
        let value = input[..n].parse().map_err(|_| Error::InvalidTarget)?;
        Ok((value, &input[n..]))
    }
    let (x, rest) = signed_prefix(input)?;
    let (y, rest) = signed_prefix(
        rest.trim_start()
            .strip_prefix(',')
            .ok_or(Error::InvalidTarget)?,
    )?;
    let trimmed = rest.trim_start();
    let size = if let Some(size) = trimmed.strip_prefix(',') {
        size
    } else if trimmed.len() < rest.len() {
        trimmed
    } else {
        return Err(Error::InvalidTarget);
    };
    let (w, h) = parse_size(size)?;
    Rect::new(x, y, w, h)
}
pub fn clamp_box(x: f64, y: f64, width: u32, height: u32, bounds: Rect) -> Result<Rect, Error> {
    if !x.is_finite() || !y.is_finite() || width == 0 || height == 0 {
        return Err(Error::InvalidTarget);
    }
    let w = width.min(bounds.width);
    let h = height.min(bounds.height);
    // Python round() ties to even, including negative half-pixels.
    let round = |v: f64| {
        let floor = v.floor();
        if v - floor == 0.5 {
            if floor % 2.0 == 0.0 {
                floor
            } else {
                floor + 1.0
            }
        } else {
            v.round()
        }
    };
    let x = round(x - f64::from(w) / 2.0).clamp(
        f64::from(bounds.x),
        f64::from(bounds.x) + f64::from(bounds.width - w),
    );
    let y = round(y - f64::from(h) / 2.0).clamp(
        f64::from(bounds.y),
        f64::from(bounds.y) + f64::from(bounds.height - h),
    );
    Rect::new(x as i32, y as i32, w, h)
}
/// Select one explicitly addressed, non-overlapping crop. Do not fall back to
/// the focused/first output when the supplied point belongs to no output.
pub fn visible_zoom_region(
    point: (i32, i32),
    size: (u32, u32),
    monitors: &[(Rect, f64)],
) -> Result<(usize, Rect, f64), Error> {
    let (x, y) = (i64::from(point.0), i64::from(point.1));
    let mut matches = monitors.iter().enumerate().filter(|(_, (bounds, _))| {
        let (left, top) = (i64::from(bounds.x), i64::from(bounds.y));
        left <= x
            && x < left + i64::from(bounds.width)
            && top <= y
            && y < top + i64::from(bounds.height)
    });
    let (index, &(bounds, scale)) = matches.next().ok_or(Error::Refused)?;
    let crop = clamp_box(
        f64::from(point.0),
        f64::from(point.1),
        size.0,
        size.1,
        bounds,
    )?;
    if matches.next().is_some()
        || monitors
            .iter()
            .enumerate()
            .any(|(other, (bounds, _))| index != other && bounds.intersects(crop))
    {
        return Err(Error::Refused);
    }
    Ok((index, crop, valid_scale(scale)?))
}

fn valid_scale(s: f64) -> Result<f64, Error> {
    if s.is_finite() && s > 0.0 && s <= 16.0 {
        Ok(s)
    } else {
        Err(Error::InvalidScale)
    }
}
pub fn scale_for_rect(rect: Rect, monitors: &[(Rect, f64)]) -> Result<f64, Error> {
    let mut max: Option<f64> = None;
    for &(bounds, scale) in monitors {
        let scale = valid_scale(scale)?;
        if rect.intersects(bounds) {
            max = Some(max.map_or(scale, |v| v.max(scale)));
        }
    }
    Ok(max.unwrap_or(1.0))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Png,
    Jpeg,
}
/// Header-only dimensions; callers must still fully decode/validate before transport.
pub fn image_size(data: &[u8]) -> Result<(Format, u32, u32), Error> {
    let check = |fmt, w: u32, h: u32| {
        if w == 0 || h == 0 || u64::from(w) * u64::from(h) > MAX_PIXELS {
            Err(Error::InvalidImage)
        } else {
            Ok((fmt, w, h))
        }
    };
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        if data.len() < 24 || &data[8..16] != b"\0\0\0\x0dIHDR" {
            return Err(Error::InvalidImage);
        }
        return check(
            Format::Png,
            u32::from_be_bytes(data[16..20].try_into().map_err(|_| Error::InvalidImage)?),
            u32::from_be_bytes(data[20..24].try_into().map_err(|_| Error::InvalidImage)?),
        );
    }
    if !data.starts_with(&[0xff, 0xd8]) {
        return Err(Error::InvalidImage);
    }
    let mut i = 2;
    while i < data.len() {
        if data[i] != 0xff {
            return Err(Error::InvalidImage);
        }
        while i < data.len() && data[i] == 0xff {
            i += 1;
        }
        let marker = *data.get(i).ok_or(Error::InvalidImage)?;
        i += 1;
        if marker == 0xd9 || marker == 0xda || marker == 0 || marker == 0xd8 {
            break;
        }
        if marker == 1 || (0xd0..=0xd7).contains(&marker) {
            continue;
        }
        let len = usize::from(u16::from_be_bytes(
            data.get(i..i + 2)
                .ok_or(Error::InvalidImage)?
                .try_into()
                .map_err(|_| Error::InvalidImage)?,
        ));
        let end = i.checked_add(len).ok_or(Error::InvalidImage)?;
        if len < 2 || end > data.len() {
            return Err(Error::InvalidImage);
        }
        if matches!(marker, 0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf) {
            if len < 8 {
                return Err(Error::InvalidImage);
            }
            let components = usize::from(data[i + 7]);
            if components == 0 || len != 8 + 3 * components {
                return Err(Error::InvalidImage);
            }
            let h = u32::from(u16::from_be_bytes([data[i + 3], data[i + 4]]));
            let w = u32::from(u16::from_be_bytes([data[i + 5], data[i + 6]]));
            return check(Format::Jpeg, w, h);
        }
        i = end;
    }
    Err(Error::InvalidImage)
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), Error> {
    if cancel.load(Ordering::Acquire) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}
fn selector(value: &str) -> Result<(), Error> {
    let mut bytes = value.bytes();
    if value.len() > 128
        || !bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        || !bytes.all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    {
        return Err(Error::InvalidTarget);
    }
    Ok(())
}
/// Backend is injectable for fixture testing; arguments are constructed by capture functions.
pub trait Backend {
    fn grab(
        &mut self,
        args: &[String],
        limit: usize,
        cancel: &AtomicBool,
    ) -> Result<Vec<u8>, Error>;
}
#[derive(Clone, Debug)]
pub enum ScreenshotTarget {
    Output(String),
    Region(Rect),
}
/// Capture an explicit output or region. Returned bytes need codec validation.
pub fn capture_screenshot(
    backend: &mut impl Backend,
    target: &ScreenshotTarget,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, Error> {
    check_cancel(cancel)?;
    let mut args = ["-t", "png", "-s", "1", "-l", "1"]
        .map(String::from)
        .to_vec();
    let expected = match target {
        ScreenshotTarget::Output(name) => {
            selector(name)?;
            args.extend(["-o".into(), name.clone()]);
            None
        }
        ScreenshotTarget::Region(r) => {
            if !(-32768..=32768).contains(&r.x)
                || !(-32768..=32768).contains(&r.y)
                || r.width > 8192
                || r.height > 8192
                || u64::from(r.width) * u64::from(r.height) > MAX_PIXELS
            {
                return Err(Error::InvalidTarget);
            }
            args.extend(["-g".into(), r.grim()]);
            Some((r.width, r.height))
        }
    };
    args.push("-".into());
    let data = backend.grab(&args, SCREENSHOT_MAX_BYTES, cancel)?;
    check_cancel(cancel)?;
    if data.len() > SCREENSHOT_MAX_BYTES {
        return Err(Error::Budget);
    }
    let (fmt, w, h) = image_size(&data)?;
    if fmt != Format::Png {
        return Err(Error::InvalidImage);
    }
    if expected.is_some_and(|size| size != (w, h)) {
        return Err(Error::GeometryMismatch);
    }
    Ok(data)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockState {
    Unlocked,
    Locked,
    Unknown,
}
#[derive(Clone, Debug)]
pub struct Window {
    pub geometry: Rect,
    pub stable_id: Option<String>,
    pub own_scale: f64,
    pub screen_scale: f64,
    pub visible: bool,
    pub popup_over: bool,
    pub lock: LockState,
}
#[derive(Clone, Debug)]
pub enum Target {
    Region {
        geometry: Rect,
        base_scale: f64,
    },
    Monitor {
        name: String,
        geometry: Rect,
        base_scale: f64,
    },
    Window(Window),
}
#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub scale: f64,
    pub max_edge: Option<u32>,
    pub max_bytes: usize,
    pub lossless: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            scale: 0.0,
            max_edge: None,
            max_bytes: MAX_BYTES,
            lossless: false,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Window,
    Screen,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Frame {
    pub bytes: Vec<u8>,
    pub format: Format,
    pub image: (u32, u32),
    pub geometry: Rect,
    pub scale: f64,
    pub visible: bool,
    pub source: Source,
    pub stable: Option<bool>,
}
impl Frame {
    /// Mathematical mapping only; hidden frames must never be used for input targeting.
    pub fn global_point(&self, x: f64, y: f64) -> (f64, f64) {
        (
            f64::from(self.geometry.x) + x / self.scale,
            f64::from(self.geometry.y) + y / self.scale,
        )
    }
}
fn validate_options(o: Options) -> Result<(), Error> {
    if o.scale != 0.0 && !(0.1..=1.0).contains(&o.scale) {
        return Err(Error::InvalidScale);
    }
    if o.max_edge == Some(0) || o.max_bytes == 0 || o.max_bytes > MAX_BYTES {
        return Err(Error::Budget);
    }
    Ok(())
}
fn fitting(
    backend: &mut impl Backend,
    selection: [String; 2],
    geometry: Rect,
    native: f64,
    origin: (Source, bool),
    o: Options,
    cancel: &AtomicBool,
) -> Result<Frame, Error> {
    let (source, visible) = origin;
    let native = valid_scale(native)?;
    let physical = f64::from(geometry.width.max(geometry.height)) * native;
    let start = if o.scale != 0.0 {
        o.scale
    } else {
        o.max_edge
            .map_or(1.0, |edge| (f64::from(edge) / physical).min(1.0))
    };
    let ladder = [
        (Format::Png, 0, 1.0),
        (Format::Jpeg, 90, 1.0),
        (Format::Jpeg, 75, 1.0),
        (Format::Jpeg, 60, 1.0),
        (Format::Jpeg, 45, 1.0),
        (Format::Jpeg, 45, 0.75),
        (Format::Jpeg, 40, 0.5),
    ];
    for (format, quality, fraction) in ladder.into_iter().skip(if o.lossless { 0 } else { 1 }) {
        check_cancel(cancel)?;
        let applied = start * fraction;
        let factor = native * applied;
        let w = f64::from(geometry.width) * factor;
        let h = f64::from(geometry.height) * factor;
        if w < 1.0 || h < 1.0 || w.ceil() * h.ceil() > MAX_PIXELS as f64 {
            continue;
        }
        let mut args = Vec::new();
        if format == Format::Jpeg {
            args.extend(["-t".into(), "jpeg".into(), "-q".into(), quality.to_string()]);
        }
        if (applied - 1.0).abs() > 1e-6 {
            args.extend([
                "-s".into(),
                if source == Source::Window {
                    applied.to_string()
                } else {
                    factor.to_string()
                },
            ]);
        }
        args.extend(selection.clone());
        args.push("-".into());
        let bytes = match backend.grab(&args, o.max_bytes, cancel) {
            Err(Error::Budget) => continue,
            result => result?,
        };
        check_cancel(cancel)?;
        if bytes.len() > o.max_bytes {
            continue;
        }
        let (actual, iw, ih) = image_size(&bytes)?;
        if actual != format {
            return Err(Error::InvalidImage);
        }
        if (f64::from(iw) - w).abs() > 2.0 || (f64::from(ih) - h).abs() > 2.0 {
            return Err(Error::GeometryMismatch);
        }
        return Ok(Frame {
            bytes,
            format,
            image: (iw, ih),
            geometry,
            scale: (factor * 1_000_000.0).round() / 1_000_000.0,
            visible,
            source,
            stable: None,
        });
    }
    Err(Error::Budget)
}
/// Snapshot-based interface. Refresh lock/visibility before each call; caller must ensure
/// the compositor does not disclose a locked session's hidden windows during the capture.
pub fn capture_omni(
    backend: &mut impl Backend,
    target: &Target,
    o: Options,
    cancel: &AtomicBool,
) -> Result<Frame, Error> {
    check_cancel(cancel)?;
    validate_options(o)?;
    match target {
        Target::Region {
            geometry,
            base_scale,
        } => fitting(
            backend,
            ["-g".into(), geometry.grim()],
            *geometry,
            *base_scale,
            (Source::Screen, true),
            o,
            cancel,
        ),
        Target::Monitor {
            name,
            geometry,
            base_scale,
        } => {
            selector(name)?;
            fitting(
                backend,
                ["-o".into(), name.clone()],
                *geometry,
                *base_scale,
                (Source::Screen, true),
                o,
                cancel,
            )
        }
        Target::Window(w) => {
            if w.lock != LockState::Unlocked {
                return Err(Error::Refused);
            }
            if !w.visible || !w.popup_over {
                if let Some(id) = &w.stable_id {
                    selector(id)?;
                    match fitting(
                        backend,
                        ["-T".into(), id.clone()],
                        w.geometry,
                        w.own_scale,
                        (Source::Window, w.visible),
                        o,
                        cancel,
                    ) {
                        Ok(frame) => return Ok(frame),
                        // Refresh the trusted snapshot before retrying an animation mismatch.
                        Err(Error::GeometryMismatch) if !w.visible => {
                            return Err(Error::GeometryMismatch)
                        }
                        Err(
                            Error::GeometryMismatch | Error::Unsupported | Error::BackendFailed,
                        ) => {}
                        Err(e) => return Err(e),
                    }
                }
                if !w.visible {
                    return Err(Error::Refused);
                }
            }
            fitting(
                backend,
                ["-g".into(), w.geometry.grim()],
                w.geometry,
                w.screen_scale,
                (Source::Screen, true),
                o,
                cancel,
            )
        }
    }
}
/// Callback must take a fresh snapshot, including lock and visibility, on every invocation.
pub fn capture_stable(
    mut capture: impl FnMut() -> Result<Frame, Error>,
    interval: Duration,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<Frame, Error> {
    check_cancel(cancel)?;
    let mut last = capture()?;
    check_cancel(cancel)?;
    if !last.visible {
        return Ok(last);
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(Error::InvalidTarget)?;
    let mut failure = None;
    let mut streak = 0;
    while Instant::now() < deadline {
        let wake = Instant::now()
            .checked_add(interval)
            .ok_or(Error::InvalidTarget)?
            .min(deadline);
        while Instant::now() < wake {
            check_cancel(cancel)?;
            std::thread::sleep(
                wake.saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(10)),
            );
        }
        check_cancel(cancel)?;
        if Instant::now() >= deadline {
            break;
        }
        match capture() {
            Ok(mut next) => {
                check_cancel(cancel)?;
                failure = None;
                streak = 0;
                if !next.visible {
                    next.stable = None;
                    return Ok(next);
                }
                if next.bytes == last.bytes
                    && next.geometry == last.geometry
                    && next.scale == last.scale
                    && next.source == last.source
                {
                    next.stable = Some(true);
                    return Ok(next);
                }
                last = next;
            }
            Err(e @ (Error::Refused | Error::Cancelled | Error::Permission | Error::NoDisplay)) => {
                return Err(e)
            }
            Err(e) => {
                failure = Some(e);
                streak += 1;
            }
        }
    }
    if streak >= 2 {
        return Err(failure.unwrap_or(Error::BackendFailed));
    }
    last.stable = Some(false);
    Ok(last)
}

/// Shared single-capture gate. The caller supplies its existing
/// bounded codec validator; raw headers alone are not sufficient for MCP delivery.
pub struct ScreenshotCapture<B>(std::sync::Mutex<B>);
impl<B: Backend> ScreenshotCapture<B> {
    pub fn new(backend: B) -> Self {
        Self(std::sync::Mutex::new(backend))
    }
    pub fn capture<T>(
        &self,
        target: &ScreenshotTarget,
        cancel: &AtomicBool,
        validate: impl FnOnce(Vec<u8>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.with_backend(cancel, |backend| {
            validate(capture_screenshot(backend, target, cancel)?)
        })
    }

    /// Reuse the same capture permit and validation path for an explicitly
    /// selected screen crop. Keep native scale when it fits the image budget.
    pub fn capture_native_region<T>(
        &self,
        geometry: Rect,
        base_scale: f64,
        cancel: &AtomicBool,
        validate: impl FnOnce(Frame) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let target = Target::Region {
            geometry,
            base_scale,
        };
        let options = Options {
            max_bytes: SCREENSHOT_MAX_BYTES,
            lossless: true,
            ..Options::default()
        };
        self.with_backend(cancel, |backend| {
            validate(capture_omni(backend, &target, options, cancel)?)
        })
    }

    fn with_backend<T>(
        &self,
        cancel: &AtomicBool,
        capture: impl FnOnce(&mut B) -> Result<T, Error>,
    ) -> Result<T, Error> {
        check_cancel(cancel)?;
        let mut backend = self.0.try_lock().map_err(|e| match e {
            std::sync::TryLockError::WouldBlock => Error::Busy,
            std::sync::TryLockError::Poisoned(_) => Error::Io,
        })?;
        let value = capture(&mut backend)?;
        check_cancel(cancel)?;
        Ok(value)
    }
}

/// Linux grim adapter. No shell, files, inherited environment, or raw diagnostics.
/// External executable and Wayland session are prerequisites, not provider proof.
#[cfg(target_os = "linux")]
pub mod linux {
    use super::{check_cancel, Backend, Error, MAX_BYTES};
    use std::io::Read;
    use std::os::unix::fs::FileTypeExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::{atomic::AtomicBool, mpsc};
    use std::time::{Duration, Instant};

    const GRIM: &str = "/usr/bin/grim";
    const DIAGNOSTIC: usize = 4096;
    pub struct Grim {
        timeout: Duration,
    }
    impl Grim {
        pub fn screenshot() -> Self {
            Self {
                timeout: Duration::from_secs(5),
            }
        }
        pub fn omni() -> Self {
            Self {
                timeout: Duration::from_secs(10),
            }
        }
    }
    fn bounded(mut reader: impl Read, limit: usize, overflow: Error) -> Result<Vec<u8>, Error> {
        let mut data = Vec::new();
        let mut chunk = [0; 8192];
        loop {
            let n = reader.read(&mut chunk).map_err(|_| Error::Io)?;
            if n == 0 {
                return Ok(data);
            }
            if n > limit.saturating_sub(data.len()) {
                return Err(overflow);
            }
            data.extend_from_slice(&chunk[..n]);
        }
    }
    fn classify(data: &[u8]) -> Error {
        let s = String::from_utf8_lossy(data).to_ascii_lowercase();
        if ["denied", "not permitted", "not authorized", "forbidden"]
            .iter()
            .any(|p| s.contains(*p))
        {
            Error::Permission
        } else if s.contains("connection refused")
            || s.contains("broken pipe")
            || ((s.contains("connect") || s.contains("open") || s.contains("create"))
                && (s.contains("display") || s.contains("wayland")))
        {
            Error::NoDisplay
        } else if [
            "doesn't support",
            "not support",
            "unsupported",
            "unknown option",
            "invalid option",
        ]
        .iter()
        .any(|p| s.contains(*p))
        {
            Error::Unsupported
        } else {
            Error::BackendFailed
        }
    }
    impl Backend for Grim {
        fn grab(
            &mut self,
            args: &[String],
            limit: usize,
            cancel: &AtomicBool,
        ) -> Result<Vec<u8>, Error> {
            check_cancel(cancel)?;
            if limit == 0 || limit > MAX_BYTES {
                return Err(Error::Budget);
            }
            let display = std::env::var_os("WAYLAND_DISPLAY")
                .filter(|v| !v.is_empty())
                .ok_or(Error::NoDisplay)?;
            let runtime =
                std::env::var_os("XDG_RUNTIME_DIR").filter(|v| Path::new(v).is_absolute());
            let socket = if Path::new(&display).is_absolute() {
                PathBuf::from(&display)
            } else {
                PathBuf::from(runtime.as_ref().ok_or(Error::NoDisplay)?).join(&display)
            };
            let meta = std::fs::metadata(socket).map_err(|e| {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    Error::Permission
                } else {
                    Error::NoDisplay
                }
            })?;
            if !meta.file_type().is_socket() {
                return Err(Error::NoDisplay);
            }
            let mut cmd = Command::new(GRIM);
            cmd.args(args)
                .env_clear()
                .env("LC_ALL", "C")
                .env("WAYLAND_DISPLAY", display)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if let Some(runtime) = runtime {
                cmd.env("XDG_RUNTIME_DIR", runtime);
            }
            let mut child = cmd.spawn().map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => Error::BackendMissing,
                std::io::ErrorKind::PermissionDenied => Error::Permission,
                _ => Error::Io,
            })?;
            // Both handles exist because the child was spawned with piped stdio.
            let (Some(out), Some(err)) = (child.stdout.take(), child.stderr.take()) else {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Io);
            };
            let (tx, rx) = mpsc::channel();
            let stdout_tx = tx.clone();
            // Explicitly bounded readers drain stdout/stderr concurrently. On overflow
            // the parent kills and reaps grim rather than consuming an unbounded stream.
            let spawn_out = std::thread::Builder::new().spawn(move || {
                let _ = stdout_tx.send((true, bounded(out, limit, Error::Budget)));
            });
            if spawn_out.is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Io);
            }
            let spawn_err = std::thread::Builder::new().spawn(move || {
                let _ = tx.send((false, bounded(err, DIAGNOSTIC, Error::DiagnosticLimit)));
            });
            if spawn_err.is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Io);
            }
            let deadline = Instant::now() + self.timeout;
            let result = (|| {
                let (mut stdout, mut stderr, mut status) = (None, None, None);
                loop {
                    check_cancel(cancel)?;
                    if Instant::now() >= deadline {
                        return Err(Error::Timeout);
                    }
                    if status.is_none() {
                        status = child.try_wait().map_err(|_| Error::Io)?;
                    }
                    if status.is_some() && stdout.is_some() && stderr.is_some() {
                        break;
                    }
                    match rx.recv_timeout(Duration::from_millis(5)) {
                        Ok((true, data)) => stdout = Some(data?),
                        Ok((false, data)) => stderr = Some(data?),
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected)
                            if stdout.is_some() && stderr.is_some() =>
                        {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => return Err(Error::Io),
                    }
                }
                check_cancel(cancel)?;
                if !status.ok_or(Error::Io)?.success() {
                    return Err(classify(&stderr.ok_or(Error::Io)?));
                }
                let bytes = stdout.ok_or(Error::Io)?;
                if bytes.is_empty() {
                    return Err(Error::InvalidImage);
                }
                Ok(bytes)
            })();
            if result.is_err() {
                let _ = child.kill();
            }
            // Reap the direct, fixed executable before releasing the capture slot.
            // Reader threads are not joined on timeout: no wait on inherited pipes.
            child.wait().map_err(|_| Error::Io)?;
            result
        }
    }
}

pub mod snapshot;
