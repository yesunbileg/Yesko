//! Explicit, write-only Wayland clipboard transport for an owner-configured
//! display and seat. Not registered in Local or Web. No selection reads, no
//! keyboard events, no auxiliary surfaces, and no subprocess fallback.
use crate::platform::hyprland::{connect_same_user, verify_private_runtime_dir, Error as IpcError};
use std::{
    fs::{self, File},
    io::{self, Write},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{fs::FileTypeExt, net::UnixStream},
    },
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::Sender,
        Arc, Mutex, TryLockError,
    },
    time::{Duration, Instant},
};
use wayland_client::{
    backend::WaylandError,
    protocol::{wl_callback, wl_registry, wl_seat},
    Connection, Dispatch, EventQueue, Proxy, QueueHandle,
};
use wayland_protocols::ext::data_control::v1::client::{
    ext_data_control_device_v1 as device, ext_data_control_manager_v1 as manager,
    ext_data_control_offer_v1 as offer, ext_data_control_source_v1 as source,
};

const MIME: &str = "text/plain;charset=utf-8";
pub const MAX_TEXT_BYTES: usize = 4096;
const SETUP_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_OFFER_TIME: Duration = Duration::from_secs(60);
const POLL_SLICE: Duration = Duration::from_millis(20);
const MAX_SEATS: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidEndpoint,
    InvalidText,
    UntrustedDisplay,
    ProtocolUnavailable,
    SeatUnavailable,
    Busy,
    Cancelled,
    Timeout,
    Protocol,
    /// The request reached (or may have reached) the compositor, but no
    /// processing fence was observed. Never retry this mutation automatically.
    Uncertain,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "clipboard: {self:?}")
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OfferEnd {
    Replaced,
    Expired,
    Cancelled,
    SeatRemoved,
}

/// Future registry instances must share one handle for the same owner's
/// explicitly enabled clipboard. Never derive endpoints from tool arguments.
pub struct NativeClipboard {
    runtime: PathBuf,
    display: String,
    seat: String,
    active: Mutex<()>,
}

impl NativeClipboard {
    /// No discovery or connection. Absolute/private runtime dir and a single
    /// trusted display basename are required; inherited Wayland FDs are ignored.
    pub fn new(runtime: impl AsRef<Path>, display: &str, seat: &str) -> Result<Self, Error> {
        let runtime = runtime.as_ref();
        if !runtime.is_absolute()
            || runtime.components().any(|c| c == Component::ParentDir)
            || !valid_name(display, 80)
            || !valid_name(seat, 128)
        {
            return Err(Error::InvalidEndpoint);
        }
        Ok(Self {
            runtime: runtime.to_path_buf(),
            display: display.to_owned(),
            seat: seat.to_owned(),
            active: Mutex::new(()),
        })
    }

    /// Run on a dedicated worker. Send exactly one readiness notification after
    /// the compositor processed set_selection, not after a consumer pasted.
    /// The source lives only while this call is running (at most 60 seconds
    /// after acknowledgement). Dropping its connection never issues a global
    /// clipboard clear. A clipboard manager may independently retain a copy.
    pub fn offer_text(
        &self,
        text: &str,
        cancel: Arc<AtomicBool>,
        ready: Sender<()>,
    ) -> Result<OfferEnd, Error> {
        validate_text(text)?;
        let deadline = Instant::now() + SETUP_TIMEOUT;
        check(&cancel, deadline)?;
        let _permit = self.active.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => Error::Busy,
            TryLockError::Poisoned(_) => Error::Protocol,
        })?;
        if fs::canonicalize(&self.runtime).ok().as_ref() != Some(&self.runtime) {
            return Err(Error::UntrustedDisplay);
        }
        verify_private_runtime_dir(&self.runtime).map_err(convert_ipc)?;
        let stream =
            connect_same_user(&self.runtime.join(&self.display), deadline).map_err(convert_ipc)?;
        serve_connected(
            stream,
            &self.seat,
            text,
            cancel,
            ready,
            deadline,
            MAX_OFFER_TIME,
        )
    }
}

fn valid_name(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn validate_text(text: &str) -> Result<(), Error> {
    if text.is_empty() || text.len() > MAX_TEXT_BYTES || text.as_bytes().contains(&0) {
        return Err(Error::InvalidText);
    }
    Ok(())
}

fn convert_ipc(error: IpcError) -> Error {
    match error {
        IpcError::Timeout => Error::Timeout,
        _ => Error::UntrustedDisplay,
    }
}

fn check(cancel: &AtomicBool, deadline: Instant) -> Result<(), Error> {
    if cancel.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(Error::Timeout);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fence {
    Registry,
    SeatNames,
    Device,
    Committed,
}

struct State {
    manager_id: Option<u32>,
    seat_globals: Vec<u32>,
    seats: Vec<(u32, String)>,
    chosen: Option<u32>,
    last_fence: Option<Fence>,
    went_away: bool,
    replaced: bool,
    invalid: bool,
    submitted: bool,
    until: Instant,
    cancel: Arc<AtomicBool>,
    bytes: Vec<u8>,
}

fn serve_connected(
    stream: UnixStream,
    expected_seat: &str,
    text: &str,
    cancel: Arc<AtomicBool>,
    ready: Sender<()>,
    deadline: Instant,
    hold: Duration,
) -> Result<OfferEnd, Error> {
    check(&cancel, deadline)?;
    let connection = Connection::from_socket(stream).map_err(|_| Error::Protocol)?;
    let display = connection.display();
    let mut queue = connection.new_event_queue::<State>();
    let qh = queue.handle();
    let mut state = State {
        manager_id: None,
        seat_globals: Vec::new(),
        seats: Vec::new(),
        chosen: None,
        last_fence: None,
        went_away: false,
        replaced: false,
        invalid: false,
        submitted: false,
        until: deadline,
        cancel,
        bytes: text.as_bytes().to_vec(),
    };
    let registry = display.get_registry(&qh, ());
    display.sync(&qh, Fence::Registry);
    wait_for(&mut queue, &mut state, Fence::Registry)?;
    let manager_id = state.manager_id.ok_or(Error::ProtocolUnavailable)?;
    if state.seat_globals.is_empty() {
        return Err(Error::SeatUnavailable);
    }
    let manager: manager::ExtDataControlManagerV1 = registry.bind(manager_id, 1, &qh, ());
    let bound: Vec<(u32, wl_seat::WlSeat)> = state
        .seat_globals
        .iter()
        .map(|&id| (id, registry.bind(id, 2, &qh, id)))
        .collect();
    display.sync(&qh, Fence::SeatNames);
    wait_for(&mut queue, &mut state, Fence::SeatNames)?;
    let mut names = state
        .seats
        .iter()
        .filter(|(id, name)| name == expected_seat && state.seat_globals.contains(id));
    let id = names.next().ok_or(Error::SeatUnavailable)?.0;
    if names.next().is_some() {
        return Err(Error::SeatUnavailable);
    }
    state.chosen = Some(id);
    let seat = &bound
        .iter()
        .find(|(sid, _)| *sid == id)
        .ok_or(Error::SeatUnavailable)?
        .1;
    let device = manager.get_data_device(seat, &qh, ());
    display.sync(&qh, Fence::Device);
    wait_for(&mut queue, &mut state, Fence::Device)?;
    let source = manager.create_data_source(&qh, ());
    source.offer(MIME.to_owned());
    check(&state.cancel, deadline)?;
    state.submitted = true;
    device.set_selection(Some(&source));
    display.sync(&qh, Fence::Committed);
    wait_for(&mut queue, &mut state, Fence::Committed).map_err(|_| Error::Uncertain)?;
    state.until = Instant::now() + hold;
    if ready.send(()).is_err() {
        return Ok(OfferEnd::Cancelled);
    }

    loop {
        if state.replaced {
            return Ok(OfferEnd::Replaced);
        }
        if state.went_away {
            return Ok(OfferEnd::SeatRemoved);
        }
        if state.invalid {
            return Err(Error::Protocol);
        }
        match pump(&mut queue, &mut state) {
            Err(Error::Timeout) => return Ok(OfferEnd::Expired),
            Err(Error::Cancelled) => return Ok(OfferEnd::Cancelled),
            result => result?,
        }
    }
}

fn wait_for(queue: &mut EventQueue<State>, state: &mut State, fence: Fence) -> Result<(), Error> {
    loop {
        check(&state.cancel, state.until)?;
        if state.went_away {
            return Err(Error::SeatUnavailable);
        }
        if state.invalid || state.replaced {
            return Err(Error::Protocol);
        }
        if state.last_fence == Some(fence) {
            return Ok(());
        }
        pump(queue, state)?;
    }
}

/// Bounded poll; no Wayland blocking dispatch/roundtrip or asynchronous
/// reader detached from the lifetime of the source. Check cancel before I/O.
fn pump(queue: &mut EventQueue<State>, state: &mut State) -> Result<(), Error> {
    check(&state.cancel, state.until)?;
    if queue.dispatch_pending(state).map_err(|_| Error::Protocol)? != 0 {
        return Ok(());
    }
    let writable = match queue.flush() {
        Ok(()) => 0,
        Err(WaylandError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => libc::POLLOUT,
        Err(_) => return Err(Error::Protocol),
    };
    let Some(guard) = queue.prepare_read() else {
        return Ok(());
    };
    let mut fd = libc::pollfd {
        fd: guard.connection_fd().as_raw_fd(),
        events: libc::POLLIN | writable,
        revents: 0,
    };
    let duration = state
        .until
        .saturating_duration_since(Instant::now())
        .min(POLL_SLICE);
    let timeout_ms = duration.as_millis().max(1) as libc::c_int;
    // SAFETY: fd is an initialized one-element array of pollfd, and the
    // read guard keeps the connection alive throughout the poll.
    let n = unsafe { libc::poll(&mut fd, 1, timeout_ms) };
    if n < 0 {
        return match io::Error::last_os_error().kind() {
            io::ErrorKind::Interrupted => Ok(()),
            _ => Err(Error::Protocol),
        };
    }
    check(&state.cancel, state.until)?;
    if n > 0 && fd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
        match guard.read() {
            Ok(_) => {}
            Err(WaylandError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return Err(Error::Protocol),
        }
    }
    Ok(())
}

impl Dispatch<wl_registry::WlRegistry, ()> for State {
    fn event(
        state: &mut Self,
        _: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            wl_registry::Event::Global {
                name,
                interface,
                version,
            } if interface == manager::ExtDataControlManagerV1::interface().name
                && version >= 1 =>
            {
                if state.manager_id.replace(name).is_some() {
                    state.invalid = true;
                }
            }
            wl_registry::Event::Global {
                name,
                interface,
                version,
            } if interface == wl_seat::WlSeat::interface().name && version >= 2 => {
                if state.seat_globals.len() >= MAX_SEATS {
                    state.invalid = true;
                } else {
                    state.seat_globals.push(name);
                }
            }
            wl_registry::Event::GlobalRemove { name } => {
                if state.chosen == Some(name) || state.manager_id == Some(name) {
                    state.went_away = true;
                }
                state.seat_globals.retain(|id| *id != name);
                state.seats.retain(|(id, _)| *id != name);
            }
            _ => {}
        }
    }
}

impl Dispatch<wl_callback::WlCallback, Fence> for State {
    fn event(
        state: &mut Self,
        _: &wl_callback::WlCallback,
        _: wl_callback::Event,
        fence: &Fence,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        state.last_fence = Some(*fence);
    }
}

impl Dispatch<wl_seat::WlSeat, u32> for State {
    fn event(
        state: &mut Self,
        _: &wl_seat::WlSeat,
        event: wl_seat::Event,
        id: &u32,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_seat::Event::Name { name } = event {
            if !valid_name(&name, 128) {
                return;
            }
            if let Some((_, old)) = state.seats.iter().find(|(known, _)| known == id) {
                if old != &name && state.chosen == Some(*id) {
                    state.went_away = true;
                }
            } else if state.seat_globals.contains(id) {
                state.seats.push((*id, name));
            }
        }
    }
}

wayland_client::delegate_noop!(State: ignore manager::ExtDataControlManagerV1);
wayland_client::delegate_noop!(State: ignore offer::ExtDataControlOfferV1);

impl Dispatch<device::ExtDataControlDeviceV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &device::ExtDataControlDeviceV1,
        event: device::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            device::Event::Selection { id: Some(offer) }
            | device::Event::PrimarySelection { id: Some(offer) } => {
                // Mandatory offer lifecycle only; never request its content.
                offer.destroy();
            }
            device::Event::Finished => state.went_away = true,
            _ => {}
        }
    }

    wayland_client::event_created_child!(State, device::ExtDataControlDeviceV1, [
        device::EVT_DATA_OFFER_OPCODE => (offer::ExtDataControlOfferV1, ())
    ]);
}

impl Dispatch<source::ExtDataControlSourceV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &source::ExtDataControlSourceV1,
        event: source::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            source::Event::Cancelled => state.replaced = true,
            source::Event::Send { mime_type, fd }
                if mime_type == MIME
                    && state.submitted
                    && !state.went_away
                    && !state.replaced
                    && !state.invalid
                    && check(&state.cancel, state.until).is_ok() =>
            {
                send_text(fd, &state.bytes);
            }
            _ => {}
        }
    }
}

/// A receiver can stall. Serve only a pipe and never wait for it to drain.
/// The received FD is dropped for every result (including unknown MIME).
fn send_text(fd: OwnedFd, bytes: &[u8]) {
    let mut file = File::from(fd);
    if !file.metadata().is_ok_and(|m| m.file_type().is_fifo()) {
        return;
    }
    // SAFETY: file owns fd for both fcntl calls, which take integer arguments.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return;
    }
    let _ = file.write_all(bytes);
}

#[cfg(all(test, feature = "clipboard-fixture"))]
mod tests;
