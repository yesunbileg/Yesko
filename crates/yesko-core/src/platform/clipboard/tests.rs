// A real Wayland protocol server on an anonymous socket pair; no live desktop,
// discovery from the environment, filesystem socket, or release-time process.
use super::*;
use std::{
    io::Read,
    os::fd::AsFd,
    sync::mpsc::{self, Receiver, Sender},
    thread::{self, JoinHandle},
};
use wayland_protocols::ext::data_control::v1::server::{
    ext_data_control_device_v1 as device, ext_data_control_manager_v1 as manager,
    ext_data_control_offer_v1 as offer, ext_data_control_source_v1 as source,
};
use wayland_server::{
    protocol::wl_seat as seat, Client, DataInit, Dispatch, Display, DisplayHandle, GlobalDispatch,
    New, Resource,
};

const SETUP: Duration = Duration::from_secs(2);
const HOLD: Duration = Duration::from_secs(2);
const JOIN: Duration = Duration::from_secs(3);

#[derive(Debug, Eq, PartialEq)]
enum Trace {
    Bound(&'static str),
    Offered(String),
    Selection(&'static str),
    Clear,
    OldClipboardRead,
    PrimaryChanged,
}

enum Control {
    Paste(std::io::PipeWriter, String),
    Replace,
}

struct Compositor {
    trace: Sender<Trace>,
    selected: Option<source::ExtDataControlSourceV1>,
}

impl GlobalDispatch<seat::WlSeat, &'static str> for Compositor {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        new: New<seat::WlSeat>,
        name: &&'static str,
        init: &mut DataInit<'_, Self>,
    ) {
        let seat = init.init(new, *name);
        seat.name((*name).into());
    }
}

impl Dispatch<seat::WlSeat, &'static str> for Compositor {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &seat::WlSeat,
        _: seat::Request,
        _: &&'static str,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
    }
}

impl GlobalDispatch<manager::ExtDataControlManagerV1, ()> for Compositor {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        new: New<manager::ExtDataControlManagerV1>,
        _: &(),
        init: &mut DataInit<'_, Self>,
    ) {
        init.init(new, ());
    }
}

impl Dispatch<manager::ExtDataControlManagerV1, ()> for Compositor {
    fn request(
        state: &mut Self,
        client: &Client,
        _: &manager::ExtDataControlManagerV1,
        request: manager::Request,
        _: &(),
        display: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        match request {
            manager::Request::CreateDataSource { id } => {
                init.init(id, ());
            }
            manager::Request::GetDataDevice { id, seat } => {
                let name = *seat.data::<&'static str>().unwrap();
                let device = init.init(id, name);
                state.trace.send(Trace::Bound(name)).unwrap();
                let old = client
                    .create_resource::<offer::ExtDataControlOfferV1, (), Self>(display, 1, ())
                    .unwrap();
                device.data_offer(&old);
                old.offer("text/plain".into());
                device.selection(Some(&old));
                device.primary_selection(None);
            }
            _ => {}
        }
    }
}

impl Dispatch<device::ExtDataControlDeviceV1, &'static str> for Compositor {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &device::ExtDataControlDeviceV1,
        request: device::Request,
        seat: &&'static str,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        match request {
            device::Request::SetSelection { source: Some(src) } => {
                state.selected = Some(src);
                state.trace.send(Trace::Selection(seat)).unwrap();
            }
            device::Request::SetSelection { source: None } => {
                state.trace.send(Trace::Clear).unwrap();
            }
            device::Request::SetPrimarySelection { .. } => {
                state.trace.send(Trace::PrimaryChanged).unwrap();
            }
            _ => {}
        }
    }
}

impl Dispatch<source::ExtDataControlSourceV1, ()> for Compositor {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &source::ExtDataControlSourceV1,
        request: source::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if let source::Request::Offer { mime_type } = request {
            state.trace.send(Trace::Offered(mime_type)).unwrap();
        }
    }
}

impl Dispatch<offer::ExtDataControlOfferV1, ()> for Compositor {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &offer::ExtDataControlOfferV1,
        request: offer::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if matches!(request, offer::Request::Receive { .. }) {
            state.trace.send(Trace::OldClipboardRead).unwrap();
        }
    }
}

struct Fixture {
    client: Option<UnixStream>,
    trace: Receiver<Trace>,
    control: Sender<Control>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl Fixture {
    fn new(two_names: [&'static str; 2], advertise: bool) -> Self {
        let (client, socket) = UnixStream::pair().unwrap();
        let (trace, observations) = mpsc::channel();
        let (control, updates) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut display = Display::<Compositor>::new().unwrap();
            let mut handle = display.handle();
            if advertise {
                handle.create_global::<Compositor, manager::ExtDataControlManagerV1, _>(1, ());
            }
            for name in two_names {
                handle.create_global::<Compositor, seat::WlSeat, _>(2, name);
            }
            handle.insert_client(socket, Arc::new(())).unwrap();
            let mut state = Compositor {
                trace,
                selected: None,
            };
            while !done.load(Ordering::Acquire) {
                display.dispatch_clients(&mut state).unwrap();
                while let Ok(command) = updates.try_recv() {
                    match command {
                        Control::Paste(fd, mime) => {
                            state.selected.as_ref().unwrap().send(mime, fd.as_fd())
                        }
                        Control::Replace => state.selected.take().unwrap().cancelled(),
                    }
                }
                // Flush before checking the next command. A disconnect is normal.
                if display.flush_clients().is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
        });
        Self {
            client: Some(client),
            trace: observations,
            control,
            stop,
            join: Some(join),
        }
    }

    fn take_stream(&mut self) -> UnixStream {
        self.client.take().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.join.take().unwrap().join().unwrap();
    }
}

#[test]
fn clipboard_offers_exact_utf8_to_one_seat_and_releases_on_replacement() {
    let mut fixture = Fixture::new(["seat-first", "seat-explicit"], true);
    let stream = fixture.take_stream();
    let text = "Тоглоом → Blender\n";
    let (ready, acknowledged) = mpsc::channel();
    let client = thread::spawn(move || {
        serve_connected(
            stream,
            "seat-explicit",
            text,
            Arc::new(AtomicBool::new(false)),
            ready,
            Instant::now() + SETUP,
            HOLD,
        )
    });
    acknowledged.recv_timeout(JOIN).unwrap();
    let (mut valid, sink) = std::io::pipe().unwrap();
    fixture
        .control
        .send(Control::Paste(sink, MIME.to_owned()))
        .unwrap();
    let (mut invalid, sink) = std::io::pipe().unwrap();
    fixture
        .control
        .send(Control::Paste(sink, "text/html".to_owned()))
        .unwrap();
    // Wait for the serving thread to finish (bounded even if no paste), then
    // read the closed pipe ends. Release is driven by the compositor after
    // both replies are complete below, not by a clipboard clear command.
    let reading = thread::spawn(move || {
        let mut bytes = Vec::new();
        valid.read_to_end(&mut bytes).unwrap();
        let mut refused = Vec::new();
        invalid.read_to_end(&mut refused).unwrap();
        (bytes, refused)
    });
    let (bytes, refused) = reading.join().unwrap();
    fixture.control.send(Control::Replace).unwrap();
    assert_eq!(client.join().unwrap(), Ok(OfferEnd::Replaced));
    assert_eq!(bytes, text.as_bytes());
    assert!(refused.is_empty());
    assert_eq!(
        fixture.trace.try_iter().collect::<Vec<_>>(),
        [
            Trace::Bound("seat-explicit"),
            Trace::Offered(MIME.to_owned()),
            Trace::Selection("seat-explicit")
        ]
    );
}

#[test]
fn clipboard_missing_or_ambiguous_seat_never_sets_selection() {
    for names in [["seat1", "seat2"], ["requested", "requested"]] {
        let mut fixture = Fixture::new(names, true);
        let (ready, acknowledged) = mpsc::channel();
        let outcome = serve_connected(
            fixture.take_stream(),
            "requested",
            "not published",
            Arc::new(AtomicBool::new(false)),
            ready,
            Instant::now() + SETUP,
            HOLD,
        );
        assert_eq!(outcome, Err(Error::SeatUnavailable));
        assert!(acknowledged.try_recv().is_err());
        assert!(fixture.trace.try_iter().next().is_none());
    }
}

#[test]
fn clipboard_refuses_missing_data_control_without_fallback() {
    let mut fixture = Fixture::new(["seat1", "seat2"], false);
    let (ready, acknowledged) = mpsc::channel();
    let outcome = serve_connected(
        fixture.take_stream(),
        "seat1",
        "not published",
        Arc::new(AtomicBool::new(false)),
        ready,
        Instant::now() + SETUP,
        HOLD,
    );
    assert_eq!(outcome, Err(Error::ProtocolUnavailable));
    assert!(acknowledged.try_recv().is_err());
    assert!(fixture.trace.try_iter().next().is_none());
}

#[test]
fn clipboard_unresponsive_compositor_has_a_setup_deadline() {
    let (stream, _unresponsive) = UnixStream::pair().unwrap();
    let (ready, acknowledged) = mpsc::channel();
    let timeout = Duration::from_millis(40);
    let start = Instant::now();
    let outcome = serve_connected(
        stream,
        "seat1",
        "not published",
        Arc::new(AtomicBool::new(false)),
        ready,
        start + timeout,
        HOLD,
    );
    assert_eq!(outcome, Err(Error::Timeout));
    assert!(acknowledged.try_recv().is_err());
    assert!(start.elapsed() >= timeout && start.elapsed() < JOIN);
}

#[test]
fn clipboard_cancels_wait_before_any_acknowledgment() {
    let (stream, _unresponsive) = UnixStream::pair().unwrap();
    let (ready, acknowledged) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&cancel);
    let client = thread::spawn(move || {
        serve_connected(
            stream,
            "seat1",
            "not published",
            cancel,
            ready,
            Instant::now() + SETUP,
            HOLD,
        )
    });
    signal.store(true, Ordering::Release);
    assert_eq!(client.join().unwrap(), Err(Error::Cancelled));
    assert!(acknowledged.try_recv().is_err());
}

#[test]
fn clipboard_cancels_after_ack_without_clearing_another_source() {
    let mut fixture = Fixture::new(["seat1", "seat2"], true);
    let (ready, acknowledged) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let worker_cancel = Arc::clone(&cancel);
    let stream = fixture.take_stream();
    let client = thread::spawn(move || {
        serve_connected(
            stream,
            "seat1",
            "temporary",
            worker_cancel,
            ready,
            Instant::now() + SETUP,
            HOLD,
        )
    });
    acknowledged.recv_timeout(JOIN).unwrap();
    cancel.store(true, Ordering::Release);
    assert_eq!(client.join().unwrap(), Ok(OfferEnd::Cancelled));
    assert_eq!(
        fixture.trace.try_iter().collect::<Vec<_>>(),
        [
            Trace::Bound("seat1"),
            Trace::Offered(MIME.to_owned()),
            Trace::Selection("seat1")
        ]
    );
}

#[test]
fn clipboard_stops_serving_when_the_offer_lifetime_expires() {
    let mut fixture = Fixture::new(["seat1", "seat2"], true);
    let (ready, acknowledged) = mpsc::channel();
    let outcome = serve_connected(
        fixture.take_stream(),
        "seat1",
        "temporary",
        Arc::new(AtomicBool::new(false)),
        ready,
        Instant::now() + SETUP,
        Duration::from_millis(40),
    );
    assert_eq!(outcome, Ok(OfferEnd::Expired));
    assert_eq!(acknowledged.try_recv(), Ok(()));
    assert_eq!(
        fixture.trace.try_iter().collect::<Vec<_>>(),
        [
            Trace::Bound("seat1"),
            Trace::Offered(MIME.to_owned()),
            Trace::Selection("seat1")
        ]
    );
}

#[test]
fn clipboard_rejects_untrusted_endpoint_and_invalid_text_before_connecting() {
    assert!(NativeClipboard::new("runtime", "wayland-1", "seat0").is_err());
    assert!(NativeClipboard::new("/missing", "../wayland-1", "seat0").is_err());
    assert!(NativeClipboard::new("/missing", "wayland-1", "").is_err());
    let endpoint = NativeClipboard::new("/missing", "wayland-1", "seat0").unwrap();
    for text in ["", "test\0text", &"é".repeat(MAX_TEXT_BYTES)] {
        let (ready, acknowledged) = mpsc::channel();
        assert_eq!(
            endpoint.offer_text(text, Arc::new(AtomicBool::new(false)), ready),
            Err(Error::InvalidText)
        );
        assert!(acknowledged.try_recv().is_err());
    }
    let (ready, _) = mpsc::channel();
    assert_eq!(
        endpoint.offer_text("test", Arc::new(AtomicBool::new(true)), ready),
        Err(Error::Cancelled)
    );
}
