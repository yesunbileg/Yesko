//! One-shot Linux Wayland virtual pointer, using the compositor's advertised
//! wlr-virtual-pointer-unstable-v1 protocol (v2 named output association).
//!
//! This is ordinary seat input, **not** a compositor-side atomic target
//! binding. The caller must validate real session, active target, bounds and
//! cursor at every guard. Never invoke against the owner's current seat for
//! unattended tests. No uinput, shell, clipboard, X11 or global fallback.
use crate::platform::hyprland::{connect_same_user, verify_private_runtime_dir, Error as IpcError};
use std::{
    fs,
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::{Component, Path},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const DISPLAY: u32 = 1;
const REGISTRY: u32 = 2;
const MANAGER: &str = "zwlr_virtual_pointer_manager_v1";
const MAX_GLOBALS: usize = 64;
const MAX_EVENTS: usize = 512;
const MAX_MESSAGE: usize = 4096;
const MAX_EXTENT: u32 = 100_000;
const IO_SLICE: Duration = Duration::from_millis(15);
const CLEANUP_TIME: Duration = Duration::from_millis(220);
const MAX_ACTION_TIME: Duration = Duration::from_secs(5);
const DRAG_STEPS: u32 = 12;
const DRAG_DELAY: Duration = Duration::from_millis(12);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Point {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Point {
    fn validate(self) -> Result<(), PointerError> {
        if self.width > MAX_EXTENT
            || self.height > MAX_EXTENT
            || self.x >= self.width
            || self.y >= self.height
        {
            return Err(PointerError::InvalidPoint);
        }
        Ok(())
    }

    fn interpolate(self, end: Self, step: u32) -> Self {
        let axis = |start: u32, end: u32| {
            (start * (DRAG_STEPS - step) + end * step + DRAG_STEPS / 2) / DRAG_STEPS
        };
        Self {
            x: axis(self.x, end.x),
            y: axis(self.y, end.y),
            ..self
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Button {
    Left,
    Right,
    Middle,
}

impl Button {
    fn linux_code(self) -> u32 {
        match self {
            Self::Left => 0x110,
            Self::Right => 0x111,
            Self::Middle => 0x112,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardPhase {
    /// Check target and coordinate bounds; pointer is not yet at this point.
    BeforeMove,
    /// The compositor processed the move, but the caller still needs to
    /// check its actual cursor position and target.
    AtPoint,
    /// Press/release reached the compositor. This does not prove application
    /// behavior or an unchanged UI.
    AfterRelease,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PointerError {
    InvalidEndpoint,
    InvalidPoint,
    UntrustedCompositor,
    ProtocolUnavailable,
    SeatUnavailable,
    OutputUnavailable,
    TargetChanged,
    Cancelled,
    Timeout,
    Protocol,
    AlreadyUsed,
    /// A press may have been delivered. Do not automatically replay.
    Uncertain,
}

impl std::fmt::Display for PointerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Wayland pointer: {self:?}")
    }
}

impl std::error::Error for PointerError {}

/// Bind one virtual device for at most one click or intra-output drag.
pub struct Pointer<'a> {
    wire: Wire,
    pointer: u32,
    manager: u32,
    deadline: Instant,
    cancel: &'a AtomicBool,
    held: Option<Button>,
    used: bool,
}

impl<'a> Pointer<'a> {
    /// Call only with an owner-configured display and a peer PID independently
    /// verified from the selected Hyprland IPC session; never from tool input.
    pub fn connect(
        runtime: &Path,
        display: &str,
        output_name: &str,
        expected_compositor_pid: u32,
        deadline: Instant,
        cancel: &'a AtomicBool,
    ) -> Result<Self, PointerError> {
        let deadline = deadline.min(Instant::now() + MAX_ACTION_TIME);
        check(deadline, Some(cancel))?;
        if !runtime.is_absolute()
            || runtime
                .components()
                .any(|part| part == Component::ParentDir)
            || !name_ok(display, 80)
            || !name_ok(output_name, 128)
            || expected_compositor_pid == 0
        {
            return Err(PointerError::InvalidEndpoint);
        }
        if fs::canonicalize(runtime).ok().as_deref() != Some(runtime) {
            return Err(PointerError::UntrustedCompositor);
        }
        verify_private_runtime_dir(runtime).map_err(ipc)?;
        let stream = connect_same_user(&runtime.join(display), deadline).map_err(ipc)?;
        verify_compositor_pid(&stream, expected_compositor_pid)?;
        Self::from_verified_stream(stream, output_name, deadline, cancel)
    }

    /// The caller must already verify the stream's private directory, owner,
    /// and peer PID against the selected compositor. The protocol tests supply
    /// an isolated socket pair here.
    pub(super) fn from_verified_stream(
        stream: UnixStream,
        output_name: &str,
        deadline: Instant,
        cancel: &'a AtomicBool,
    ) -> Result<Self, PointerError> {
        if !name_ok(output_name, 128) {
            return Err(PointerError::InvalidEndpoint);
        }
        let deadline = deadline.min(Instant::now() + MAX_ACTION_TIME);
        let control = Control {
            deadline,
            cancel: Some(cancel),
        };
        let mut wire = Wire::new(stream);
        wire.send(&packet(DISPLAY, 1, &REGISTRY.to_ne_bytes()), control)?;
        let mut globals = Vec::new();
        wire.fence(control, |event| update_globals(&mut globals, event))?;
        let manager_global =
            unique(&globals, Kind::Manager).ok_or(PointerError::ProtocolUnavailable)?;
        if manager_global.version < 2 {
            return Err(PointerError::ProtocolUnavailable);
        }
        let seat_global = unique(&globals, Kind::Seat).ok_or(PointerError::SeatUnavailable)?;
        let manager = wire.id();
        let seat = wire.id();
        let mut binds = bind(manager_global.name, MANAGER, 2, manager);
        binds.extend(bind(seat_global.name, "wl_seat", 1, seat));
        let mut outputs: Vec<(u32, u32, Option<String>)> = Vec::new();
        for output in globals
            .iter()
            .filter(|g| g.kind == Kind::Output && g.version >= 4)
        {
            let object = wire.id();
            binds.extend(bind(output.name, "wl_output", 4, object));
            outputs.push((output.name, object, None));
        }
        if outputs.is_empty() {
            return Err(PointerError::OutputUnavailable);
        }
        wire.send(&binds, control)?;
        wire.fence(control, |event| {
            update_globals(&mut globals, event)?;
            if event.opcode == 4 {
                if let Some(out) = outputs.iter_mut().find(|out| out.1 == event.id) {
                    let (name, used) = read_string(&event.body)?;
                    if used != event.body.len() || !name_ok(name, 128) || out.2.is_some() {
                        return Err(PointerError::Protocol);
                    }
                    out.2 = Some(name.to_owned());
                }
            }
            Ok(())
        })?;
        if unique(&globals, Kind::Seat) != Some(seat_global) {
            return Err(PointerError::SeatUnavailable);
        }
        if unique(&globals, Kind::Manager) != Some(manager_global) {
            return Err(PointerError::ProtocolUnavailable);
        }
        let mut matched = outputs.iter().filter(|out| {
            out.2.as_deref() == Some(output_name)
                && globals
                    .iter()
                    .any(|global| global.kind == Kind::Output && global.name == out.0)
        });
        let output = matched.next().ok_or(PointerError::OutputUnavailable)?;
        if matched.next().is_some() {
            return Err(PointerError::OutputUnavailable);
        }
        wire.watched = Some([manager_global.name, seat_global.name, output.0]);
        let pointer = wire.id();
        // create_virtual_pointer_with_output (v2): seat, output, new_id.
        wire.send(
            &packet(manager, 2, &words(&[seat, output.1, pointer])),
            control,
        )?;
        wire.fence(control, |_| Ok(()))?;
        wire.target_current()?;
        Ok(Self {
            wire,
            pointer,
            manager,
            deadline,
            cancel,
            held: None,
            used: false,
        })
    }

    pub fn click(
        &mut self,
        at: Point,
        button: Button,
        mut guard: impl FnMut(GuardPhase, Point) -> Result<(), PointerError>,
    ) -> Result<(), PointerError> {
        at.validate()?;
        self.begin()?;
        self.move_to(at, &mut guard)?;
        // Keep press and release in one write buffer and never resend it.
        // A partial write makes the wire unusable; closing the device then
        // releases its own held buttons. A zero-byte cancelled write never
        // causes a spurious release of a button we did not press.
        let mut frames = self.button_packet(button, true);
        frames.extend(self.button_packet(button, false));
        let control = self.control();
        self.wire
            .send(&frames, control)
            .map_err(|_| PointerError::Uncertain)?;
        self.finish(at, &mut guard)
    }

    pub fn drag(
        &mut self,
        from: Point,
        to: Point,
        button: Button,
        mut guard: impl FnMut(GuardPhase, Point) -> Result<(), PointerError>,
    ) -> Result<(), PointerError> {
        from.validate()?;
        to.validate()?;
        if from.width != to.width || from.height != to.height || (from.x, from.y) == (to.x, to.y) {
            return Err(PointerError::InvalidPoint);
        }
        self.begin()?;
        self.move_to(from, &mut guard)?;
        let pressed = self.button_packet(button, true);
        let control = self.control();
        let movement = (|| {
            self.wire.send(&pressed, control)?;
            self.held = Some(button);
            self.wire.fence(control, |_| Ok(()))?;
            self.wire.target_current()?;
            let mut last = from;
            for i in 1..=DRAG_STEPS {
                let next = from.interpolate(to, i);
                if next == last {
                    continue;
                }
                if self.deadline.saturating_duration_since(Instant::now()) <= DRAG_DELAY {
                    return Err(PointerError::Timeout);
                }
                std::thread::sleep(DRAG_DELAY);
                self.move_to(next, &mut guard)?;
                last = next;
            }
            Ok::<_, PointerError>(())
        })();
        // Always attempt release, including after cancellation or a guard
        // failure. No new press or movement after a partially delivered drag.
        let release = self.release();
        if movement.is_err() || release.is_err() {
            return Err(PointerError::Uncertain);
        }
        self.finish(to, &mut guard)
    }

    fn control(&self) -> Control<'a> {
        Control {
            deadline: self.deadline,
            cancel: Some(self.cancel),
        }
    }

    fn begin(&mut self) -> Result<(), PointerError> {
        if self.used {
            return Err(PointerError::AlreadyUsed);
        }
        self.control().check()?;
        self.wire.target_current()?;
        self.used = true;
        Ok(())
    }

    fn move_to(
        &mut self,
        point: Point,
        guard: &mut impl FnMut(GuardPhase, Point) -> Result<(), PointerError>,
    ) -> Result<(), PointerError> {
        let control = self.control();
        control.check()?;
        self.wire.target_current()?;
        guard(GuardPhase::BeforeMove, point)?;
        // Use pixel centers to avoid floating-point floor to the preceding
        // logical pixel, with half-open coordinates validated above.
        let mut frames = packet(
            self.pointer,
            1,
            &words(&[
                now_ms(),
                point.x * 2 + 1,
                point.y * 2 + 1,
                point.width * 2,
                point.height * 2,
            ]),
        );
        frames.extend(packet(self.pointer, 4, &[]));
        self.wire.send(&frames, control)?;
        self.wire.fence(control, |_| Ok(()))?;
        self.wire.target_current()?;
        guard(GuardPhase::AtPoint, point)?;
        control.check()?;
        Ok(())
    }

    fn finish(
        &mut self,
        point: Point,
        guard: &mut impl FnMut(GuardPhase, Point) -> Result<(), PointerError>,
    ) -> Result<(), PointerError> {
        let control = self.control();
        self.wire
            .fence(control, |_| Ok(()))
            .map_err(|_| PointerError::Uncertain)?;
        self.wire
            .target_current()
            .map_err(|_| PointerError::Uncertain)?;
        guard(GuardPhase::AfterRelease, point).map_err(|_| PointerError::Uncertain)?;
        control.check().map_err(|_| PointerError::Uncertain)
    }

    fn button_packet(&self, button: Button, pressed: bool) -> Vec<u8> {
        let mut frames = packet(
            self.pointer,
            2,
            &words(&[now_ms(), button.linux_code(), u32::from(pressed)]),
        );
        frames.extend(packet(self.pointer, 4, &[]));
        frames
    }

    fn release(&mut self) -> Result<(), PointerError> {
        // Take before write: if processing is uncertain we refuse replay.
        let Some(button) = self.held.take() else {
            return Ok(());
        };
        let frames = self.button_packet(button, false);
        let cleanup = Control {
            deadline: Instant::now() + CLEANUP_TIME,
            cancel: None,
        };
        self.wire.send(&frames, cleanup)?;
        self.wire.fence(cleanup, |_| Ok(()))
    }
}

impl Drop for Pointer<'_> {
    fn drop(&mut self) {
        let _ = self.release();
        let cleanup = Control {
            deadline: Instant::now() + CLEANUP_TIME,
            cancel: None,
        };
        let mut frames = packet(self.pointer, 8, &[]);
        frames.extend(packet(self.manager, 1, &[]));
        if self.wire.send(&frames, cleanup).is_ok() {
            // Fence normal destruction before closing; EOF alone can cause
            // a compositor to discard pending destructor requests. If that
            // fence fails, virtual-device disconnection is still the final
            // bounded cleanup, not a reason to replay input.
            let _ = self.wire.fence(cleanup, |_| Ok(()));
        }
    }
}

fn name_ok(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn ipc(error: IpcError) -> PointerError {
    match error {
        IpcError::Timeout => PointerError::Timeout,
        _ => PointerError::UntrustedCompositor,
    }
}

fn verify_compositor_pid(stream: &UnixStream, pid: u32) -> Result<(), PointerError> {
    let mut info = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the length and writable credential buffer match the expected
    // Linux SO_PEERCRED struct; the stream owns a connected descriptor.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut info as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if result != 0
        || len as usize != size_of::<libc::ucred>()
        || u32::try_from(info.pid).ok() != Some(pid)
    {
        return Err(PointerError::UntrustedCompositor);
    }
    Ok(())
}

fn now_ms() -> u32 {
    let mut value = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: value is a live writable timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut value) } != 0 {
        return 0;
    }
    (value.tv_sec as u64)
        .wrapping_mul(1000)
        .wrapping_add(value.tv_nsec as u64 / 1_000_000) as u32
}

#[derive(Clone, Copy)]
struct Control<'a> {
    deadline: Instant,
    cancel: Option<&'a AtomicBool>,
}

impl Control<'_> {
    fn check(self) -> Result<(), PointerError> {
        check(self.deadline, self.cancel)
    }

    fn slice(self) -> Result<Duration, PointerError> {
        self.check()?;
        Ok(self
            .deadline
            .saturating_duration_since(Instant::now())
            .min(IO_SLICE)
            .max(Duration::from_micros(1)))
    }
}

fn check(deadline: Instant, cancel: Option<&AtomicBool>) -> Result<(), PointerError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Err(PointerError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(PointerError::Timeout);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Manager,
    Seat,
    Output,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Global {
    name: u32,
    kind: Kind,
    version: u32,
}

fn unique(globals: &[Global], kind: Kind) -> Option<Global> {
    let mut it = globals.iter().filter(|g| g.kind == kind);
    let first = *it.next()?;
    it.next().is_none().then_some(first)
}

fn global(event: &Event) -> Result<Option<Global>, PointerError> {
    if event.id != REGISTRY || event.opcode != 0 {
        return Ok(None);
    }
    let name = read_word(&event.body, 0)?;
    let (interface, used) = read_string(event.body.get(4..).ok_or(PointerError::Protocol)?)?;
    let version = read_word(&event.body, 4 + used)?;
    if event.body.len() != 8 + used || name == 0 || version == 0 {
        return Err(PointerError::Protocol);
    }
    let kind = match interface {
        MANAGER => Kind::Manager,
        "wl_seat" => Kind::Seat,
        "wl_output" => Kind::Output,
        _ => return Ok(None),
    };
    Ok(Some(Global {
        name,
        kind,
        version,
    }))
}

fn removal(event: &Event) -> Result<Option<u32>, PointerError> {
    if event.id != REGISTRY || event.opcode != 1 {
        return Ok(None);
    }
    if event.body.len() != 4 {
        return Err(PointerError::Protocol);
    }
    read_word(&event.body, 0).map(Some)
}

fn update_globals(globals: &mut Vec<Global>, event: &Event) -> Result<(), PointerError> {
    if let Some(g) = global(event)? {
        if globals.len() >= MAX_GLOBALS || globals.iter().any(|old| old.name == g.name) {
            return Err(PointerError::Protocol);
        }
        globals.push(g);
    }
    if let Some(name) = removal(event)? {
        globals.retain(|g| g.name != name);
    }
    Ok(())
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_ne_bytes()).collect()
}

fn packet(id: u32, opcode: u16, body: &[u8]) -> Vec<u8> {
    let size = 8 + body.len() as u32;
    let mut frame = words(&[id, (size << 16) | u32::from(opcode)]);
    frame.extend_from_slice(body);
    frame
}

fn bind(name: u32, interface: &str, version: u32, object: u32) -> Vec<u8> {
    let len = interface.len() + 1;
    let mut payload = words(&[name, len as u32]);
    payload.extend_from_slice(interface.as_bytes());
    payload.resize(8 + len.next_multiple_of(4), 0);
    payload.extend(words(&[version, object]));
    packet(REGISTRY, 0, &payload)
}

fn read_word(bytes: &[u8], offset: usize) -> Result<u32, PointerError> {
    bytes
        .get(offset..offset + 4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_ne_bytes)
        .ok_or(PointerError::Protocol)
}

fn read_string(bytes: &[u8]) -> Result<(&str, usize), PointerError> {
    let len = read_word(bytes, 0)? as usize;
    // An interface/output name is never expected to be longer than 256 bytes.
    if !(2..=256).contains(&len) {
        return Err(PointerError::Protocol);
    }
    let end = 4 + len.next_multiple_of(4);
    let text = bytes.get(4..4 + len - 1).ok_or(PointerError::Protocol)?;
    if bytes.get(4 + len - 1) != Some(&0) || bytes.len() < end || text.contains(&0) {
        return Err(PointerError::Protocol);
    }
    let text = std::str::from_utf8(text).map_err(|_| PointerError::Protocol)?;
    Ok((text, end))
}

struct Event {
    id: u32,
    opcode: u16,
    body: Vec<u8>,
}

struct Wire {
    stream: UnixStream,
    inbound: Vec<u8>,
    next_id: u32,
    broken: bool,
    watched: Option<[u32; 3]>,
    stale: Option<PointerError>,
}

impl Wire {
    fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            inbound: Vec::new(),
            next_id: 3,
            broken: false,
            watched: None,
            stale: None,
        }
    }

    fn id(&mut self) -> u32 {
        let id = self.next_id;
        // Bounded by the handshake limits and by one short operation.
        self.next_id += 1;
        id
    }

    fn send(&mut self, bytes: &[u8], control: Control<'_>) -> Result<(), PointerError> {
        if self.broken {
            return Err(PointerError::Protocol);
        }
        let mut off = 0;
        let result = (|| {
            while off < bytes.len() {
                self.stream
                    .set_write_timeout(Some(control.slice()?))
                    .map_err(|_| PointerError::Protocol)?;
                match self.stream.write(&bytes[off..]) {
                    Ok(0) => return Err(PointerError::Protocol),
                    Ok(n) => off += n,
                    Err(e) if retry_io(&e) => continue,
                    Err(_) => return Err(PointerError::Protocol),
                }
            }
            Ok(())
        })();
        if result.is_err() && off != 0 {
            // A partial frame would corrupt every later request on this
            // connection. Only closing the virtual device remains safe.
            self.broken = true;
        }
        result
    }

    fn event(&mut self, control: Control<'_>) -> Result<Event, PointerError> {
        while self.inbound.len() < 8 {
            self.read(control)?;
        }
        let id = read_word(&self.inbound, 0)?;
        let tag = read_word(&self.inbound, 4)?;
        let size = (tag >> 16) as usize;
        if id == 0 || !size.is_multiple_of(4) || !(8..=MAX_MESSAGE).contains(&size) {
            self.broken = true;
            return Err(PointerError::Protocol);
        }
        while self.inbound.len() < size {
            self.read(control)?;
        }
        let body = self.inbound[8..size].to_vec();
        self.inbound.drain(..size);
        Ok(Event {
            id,
            opcode: tag as u16,
            body,
        })
    }

    fn read(&mut self, control: Control<'_>) -> Result<(), PointerError> {
        let mut buffer = [0; MAX_MESSAGE];
        loop {
            self.stream
                .set_read_timeout(Some(control.slice()?))
                .map_err(|_| PointerError::Protocol)?;
            match self.stream.read(&mut buffer) {
                Ok(0) => return Err(PointerError::Protocol),
                Ok(n) => {
                    self.inbound.extend_from_slice(&buffer[..n]);
                    return Ok(());
                }
                Err(e) if retry_io(&e) => continue,
                Err(_) => return Err(PointerError::Protocol),
            }
        }
    }

    fn target_current(&self) -> Result<(), PointerError> {
        self.stale.map_or(Ok(()), Err)
    }

    fn fence(
        &mut self,
        control: Control<'_>,
        mut dispatch: impl FnMut(&Event) -> Result<(), PointerError>,
    ) -> Result<(), PointerError> {
        // Wayland object IDs are sequential, not arbitrary integers.
        // Cancellation before writing a sync request must not burn its ID:
        // a cleanup sync using the following ID would be a protocol error.
        let callback = self.next_id;
        self.send(&packet(DISPLAY, 0, &callback.to_ne_bytes()), control)?;
        self.next_id += 1;
        for _ in 0..MAX_EVENTS {
            control.check()?;
            let event = self.event(control)?;
            if event.id == DISPLAY && event.opcode == 0 {
                self.broken = true;
                return Err(PointerError::Protocol);
            }
            if event.id == callback {
                if event.opcode != 0 || event.body.len() != 4 {
                    return Err(PointerError::Protocol);
                }
                return Ok(());
            }
            if let Some([manager, seat, output]) = self.watched {
                if let Some(removed) = removal(&event)? {
                    self.stale = match removed {
                        x if x == manager => Some(PointerError::ProtocolUnavailable),
                        x if x == seat => Some(PointerError::SeatUnavailable),
                        x if x == output => Some(PointerError::OutputUnavailable),
                        _ => self.stale,
                    };
                }
                if global(&event)?.is_some_and(|g| g.kind == Kind::Seat || g.kind == Kind::Manager)
                {
                    self.stale = Some(PointerError::SeatUnavailable);
                }
            }
            dispatch(&event)?;
        }
        Err(PointerError::Protocol)
    }
}

fn retry_io(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
#[path = "pointer_wayland/tests.rs"]
mod tests;
