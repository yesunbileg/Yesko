use super::lifecycle::{self, ManagedDaemon, RestartError};
use crate::{
    terminal::{dispatch_input, render, Decoder, Frame, Input, Tone},
    tui::{Effect, Page, State},
};
use serde_json::{json, Value};
use std::{
    io::{self, IsTerminal, Write},
    mem::{size_of, MaybeUninit},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    sync::mpsc::{self, Receiver, TryRecvError},
    time::{Duration, Instant},
};
use yesko_mcp::{remote_http::owner_pending, server::local_tool_ids};

const INPUT: libc::c_int = libc::STDIN_FILENO;
const OUTPUT: libc::c_int = libc::STDOUT_FILENO;
const ESCAPE_WAIT: Duration = Duration::from_millis(50);
const REFRESH: Duration = Duration::from_secs(1);
const ENGINE_PROBE_INTERVAL: Duration = Duration::from_secs(5);
const ENTER: &[u8] = b"\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[?2004h";
const LEAVE: &[u8] = b"\x1b[0m\x1b[?1000l\x1b[?1006l\x1b[?2004l\x1b[?7h\x1b[?25h\x1b[?1049l";

struct Terminal<W: Write> {
    writer: W,
    original: libc::termios,
    color: bool,
    mouse: bool,
}

impl<W: Write> Terminal<W> {
    fn enter(writer: W, color: bool) -> io::Result<Self> {
        let mut original = MaybeUninit::uninit();
        // SAFETY: tcgetattr initializes the pointed-to termios on success.
        if unsafe { libc::tcgetattr(INPUT, original.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let original = unsafe { original.assume_init() };
        let mut raw = original;
        // SAFETY: both pointers refer to initialized local termios values.
        unsafe { libc::cfmakeraw(&mut raw) };
        raw.c_cc[libc::VMIN] = 0;
        raw.c_cc[libc::VTIME] = 0;
        if unsafe { libc::tcsetattr(INPUT, libc::TCSAFLUSH, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut terminal = Self {
            writer,
            original,
            color,
            mouse: false,
        };
        // From here on Drop restores the mode even if the writer refuses output.
        terminal.writer.write_all(ENTER)?;
        terminal.writer.flush()?;
        Ok(terminal)
    }

    fn draw(&mut self, frame: &Frame) -> io::Result<()> {
        let requested_mouse = !frame.hits.is_empty();
        let mut out = Vec::with_capacity(4096);
        if requested_mouse != self.mouse {
            self.mouse = requested_mouse;
            out.extend_from_slice(if requested_mouse {
                b"\x1b[?1000h\x1b[?1006h"
            } else {
                b"\x1b[?1000l\x1b[?1006l"
            });
        }
        out.extend_from_slice(b"\x1b[H");
        for (i, row) in frame.rows.iter().enumerate() {
            if i != 0 {
                out.extend_from_slice(b"\r\n");
            }
            if self.color {
                out.extend_from_slice(match frame.tones[i] {
                    Tone::Gold => b"\x1b[38;2;226;180;106m",
                    Tone::Text => b"\x1b[38;2;226;233;228m",
                    Tone::Border => b"\x1b[38;2;79;92;85m",
                    Tone::Muted => b"\x1b[38;2;133;147;140m",
                    Tone::Good => b"\x1b[38;2;86;211;157m",
                    Tone::Notice => b"\x1b[38;2;241;173;92m",
                });
            }
            out.extend_from_slice(row.as_bytes());
            if self.color {
                out.extend_from_slice(b"\x1b[0m");
            }
            out.extend_from_slice(b"\x1b[K");
        }
        out.extend_from_slice(b"\x1b[J");
        self.writer.write_all(&out)?;
        self.writer.flush()
    }
}

impl<W: Write> Drop for Terminal<W> {
    fn drop(&mut self) {
        // SAFETY: original was saved from stdin. Restore it even on write failure.
        unsafe { libc::tcsetattr(INPUT, libc::TCSAFLUSH, &self.original) };
        let _ = self.writer.write_all(LEAVE);
        let _ = self.writer.flush();
    }
}

struct Signals {
    fd: OwnedFd,
    prior: libc::sigset_t,
}

impl Signals {
    fn new() -> io::Result<Self> {
        let mut set = MaybeUninit::uninit();
        let mut prior = MaybeUninit::uninit();
        // SAFETY: sigemptyset initializes the set, then pthread_sigmask
        // initializes the saved mask. This command runs on one thread.
        unsafe {
            if libc::sigemptyset(set.as_mut_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut set = set.assume_init();
            for signal in [
                libc::SIGINT,
                libc::SIGTERM,
                libc::SIGHUP,
                libc::SIGQUIT,
                libc::SIGWINCH,
            ] {
                if libc::sigaddset(&mut set, signal) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            let ret = libc::pthread_sigmask(libc::SIG_BLOCK, &set, prior.as_mut_ptr());
            if ret != 0 {
                return Err(io::Error::from_raw_os_error(ret));
            }
            let prior = prior.assume_init();
            let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
            if fd < 0 {
                let err = io::Error::last_os_error();
                libc::pthread_sigmask(libc::SIG_SETMASK, &prior, std::ptr::null_mut());
                return Err(err);
            }
            Ok(Self {
                fd: OwnedFd::from_raw_fd(fd),
                prior,
            })
        }
    }

    /// Only resize returns false; termination is consumed and handled normally.
    fn exit_requested(&self) -> io::Result<bool> {
        let mut data = MaybeUninit::<libc::signalfd_siginfo>::uninit();
        // SAFETY: data is a writable signalfd_siginfo buffer of exactly this size.
        let got = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                data.as_mut_ptr().cast(),
                size_of::<libc::signalfd_siginfo>(),
            )
        };
        match got {
            n if n == size_of::<libc::signalfd_siginfo>() as isize => {
                Ok(unsafe { data.assume_init() }.ssi_signo != libc::SIGWINCH as u32)
            }
            n if n < 0 => {
                let err = io::Error::last_os_error();
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) {
                    Ok(false)
                } else {
                    Err(err)
                }
            }
            _ => Err(io::Error::other("cannot read terminal signal")),
        }
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        // SAFETY: the saved mask belongs to this thread. Terminal drops first.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.prior, std::ptr::null_mut()) };
    }
}

fn screen_size() -> (usize, usize) {
    let mut size = MaybeUninit::<libc::winsize>::uninit();
    // SAFETY: TIOCGWINSZ fills a winsize on success.
    if unsafe { libc::ioctl(OUTPUT, libc::TIOCGWINSZ, size.as_mut_ptr()) } == 0 {
        let size = unsafe { size.assume_init() };
        if size.ws_row != 0 && size.ws_col != 0 {
            return (size.ws_col.into(), size.ws_row.into());
        }
    }
    (80, 24)
}

fn hostname() -> String {
    let mut name = [0u8; 256];
    // SAFETY: gethostname writes only within the provided byte buffer.
    if unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len()) } != 0 {
        return "Local device".into();
    }
    let len = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    String::from_utf8_lossy(&name[..len]).into_owned()
}

enum EngineEvent {
    Probe(Result<(ManagedDaemon, Option<Value>), RestartError>),
    Restart(Result<(), RestartError>),
}

struct App<'a> {
    snapshot: Value,
    state: State,
    web_state: Option<&'a Path>,
    notice_until: Option<Instant>,
    engine_job: Option<Receiver<EngineEvent>>,
    next_probe: Instant,
    restart_queued: bool,
    restarting: bool,
    engine_attached: bool,
    managed_daemon: Option<ManagedDaemon>,
    restart_selected: Option<ManagedDaemon>,
    dashboard_started: Instant,
}

impl<'a> App<'a> {
    fn new(root: &Path, web_state: Option<&'a Path>) -> Self {
        Self {
            snapshot: json!({
                "host": hostname(),
                "platform": format!("{}/{} · Local MCP", std::env::consts::OS, std::env::consts::ARCH),
                "workspace": root.to_string_lossy(),
                "tunnelStatus": "unmanaged",
                "daemonStatus": "unmanaged",
                "canRestartEngine": false,
                "canStopTunnel": false,
                "registeredTools": local_tool_ids(),
                "webApprovalNote": "Native Web uses owner-approved OAuth.",
            }),
            state: State::default(),
            web_state,
            notice_until: None,
            engine_job: None,
            next_probe: Instant::now(),
            restart_queued: false,
            restarting: false,
            engine_attached: false,
            managed_daemon: None,
            restart_selected: None,
            dashboard_started: Instant::now(),
        }
    }

    fn refresh_web(&mut self) {
        self.snapshot["pendingApprovals"] = Value::Null;
        self.snapshot["webApprovalNote"] = match self.web_state {
            None => json!("For pending approvals, set --web-state-dir."),
            Some(dir) => match owner_pending(dir) {
                Ok(requests) => {
                    // Only an aggregate crosses into the renderable state.
                    self.snapshot["pendingApprovals"] = json!(requests.len());
                    Value::Null
                }
                Err(_) => json!("Cannot read private Web approval state."),
            },
        };
    }

    fn notice(&mut self, message: &'static str) {
        self.snapshot["notice"] = json!(message);
        self.notice_until = Some(Instant::now() + Duration::from_secs(5));
    }

    fn clear_activity(&mut self) {
        // Do not present stale metrics from an old process generation.
        for key in [
            "requests",
            "succeeded",
            "blocked",
            "failed",
            "interrupted",
            "active",
            "averageDurationMs",
            "webListening",
            "engineUptimeSeconds",
            "toolCalls",
            "events",
        ] {
            self.snapshot[key] = Value::Null;
        }
    }

    fn start_probe(&mut self) {
        if self.engine_job.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.engine_job = Some(rx);
        std::thread::spawn(move || {
            let probe = lifecycle::probe_managed().map(|daemon| {
                let activity = yesko_mcp::daemon::default_socket()
                    .and_then(|socket| yesko_mcp::daemon::activity_snapshot(&socket, daemon.pid))
                    .ok();
                (daemon, activity)
            });
            let _ = tx.send(EngineEvent::Probe(probe));
        });
    }

    fn begin_restart(&mut self) {
        if !self.engine_attached || self.restarting {
            return;
        }
        if self.restart_selected.is_none() {
            self.restart_selected = self.managed_daemon.clone();
        }
        if self.engine_job.is_some() {
            self.restart_queued = true;
            return;
        }
        let Some(selected) = self.restart_selected.take() else {
            return;
        };
        self.restart_queued = false;
        self.restarting = true;
        self.engine_attached = false;
        self.snapshot["canRestartEngine"] = json!(false);
        self.snapshot["daemonStatus"] = json!("starting");
        self.clear_activity();
        self.notice("Restarting Yesko engine; Local and cohosted Web sessions may end.");
        let (tx, rx) = mpsc::channel();
        self.engine_job = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(EngineEvent::Restart(lifecycle::restart_managed(&selected)));
        });
    }

    fn poll_engine(&mut self) -> bool {
        let pending = self.engine_job.as_ref().map(Receiver::try_recv);
        match pending {
            Some(Ok(event)) => {
                self.engine_job = None;
                self.next_probe = Instant::now() + ENGINE_PROBE_INTERVAL;
                match event {
                    EngineEvent::Probe(Ok((daemon, activity))) => {
                        self.managed_daemon = Some(daemon);
                        self.engine_attached = true;
                        self.snapshot["daemonStatus"] = json!("connected");
                        self.snapshot["canRestartEngine"] = json!(true);
                        self.clear_activity();
                        if let Some(activity) = activity {
                            // Only these aggregate fields cross into the renderable snapshot.
                            for key in [
                                "requests",
                                "succeeded",
                                "blocked",
                                "failed",
                                "interrupted",
                                "active",
                                "averageDurationMs",
                                "toolCalls",
                                "events",
                            ] {
                                self.snapshot[key] = activity[key].clone();
                            }
                            self.snapshot["webListening"] = activity["webListening"].clone();
                            self.snapshot["engineUptimeSeconds"] =
                                activity["uptimeSeconds"].clone();
                        }
                        if self.restart_queued {
                            self.begin_restart();
                        }
                    }
                    EngineEvent::Probe(Err(_)) => {
                        self.managed_daemon = None;
                        self.restart_selected = None;
                        if self.restart_queued {
                            self.notice("Restart not performed: managed Yesko engine unavailable.");
                        }
                        self.restart_queued = false;
                        self.engine_attached = false;
                        self.snapshot["daemonStatus"] = json!("unverified");
                        self.snapshot["canRestartEngine"] = json!(false);
                        self.clear_activity();
                    }
                    EngineEvent::Restart(result) => {
                        self.managed_daemon = None;
                        self.restart_selected = None;
                        self.restarting = false;
                        self.restart_queued = false;
                        self.clear_activity();
                        self.snapshot["daemonStatus"] = json!("unreachable");
                        self.snapshot["canRestartEngine"] = json!(false);
                        if result.is_ok() {
                            self.state = State::default();
                            self.dashboard_started = Instant::now();
                            self.notice(
                                "Yesko engine restarted and new Local connection verified.",
                            );
                        } else {
                            self.notice("Restart not confirmed. Check the managed Yesko service.");
                        }
                        self.next_probe = Instant::now();
                    }
                }
                true
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.engine_job = None;
                self.managed_daemon = None;
                self.restart_selected = None;
                self.restarting = false;
                self.restart_queued = false;
                self.engine_attached = false;
                self.next_probe = Instant::now() + ENGINE_PROBE_INTERVAL;
                self.snapshot["daemonStatus"] = json!("unreachable");
                self.snapshot["canRestartEngine"] = json!(false);
                self.clear_activity();
                self.notice("Managed engine status unavailable.");
                true
            }
            Some(Err(TryRecvError::Empty)) => false,
            None => {
                if Instant::now() >= self.next_probe {
                    self.start_probe();
                }
                false
            }
        }
    }

    fn update(&mut self, frame: &Frame, input: Input) -> Effect {
        let effect = dispatch_input(&mut self.state, frame, input);
        match effect {
            Effect::RestartEngine => {
                if self.restarting || self.restart_queued {
                    self.notice("Restart already in progress.");
                } else if self.engine_attached {
                    self.begin_restart();
                    if self.restart_queued {
                        self.notice("Restart queued; waiting for the verified engine probe.");
                    }
                } else {
                    self.notice("Managed Yesko engine unavailable; no restart performed.");
                }
            }
            Effect::StopTunnel => {
                self.notice("External tunnel unchanged. Manage it at its source.")
            }
            Effect::GenerateCode(id) => {
                self.state.connection_finished(id, false);
                self.refresh_web();
            }
            // No existing native API to issue, reveal or copy a pairing code.
            _ => {}
        }
        effect
    }

    fn render(&mut self) -> Frame {
        if self
            .notice_until
            .is_some_and(|until| Instant::now() >= until)
        {
            self.notice_until = None;
            self.snapshot["notice"] = Value::Null;
        }
        self.snapshot["uptimeSeconds"] = json!(self.dashboard_started.elapsed().as_secs());
        let (width, height) = screen_size();
        render(&self.state, &self.snapshot, width, height)
    }
}

pub(super) fn run(root: &Path, web_state: Option<&Path>) -> io::Result<()> {
    let stdout = io::stdout();
    if !io::stdin().is_terminal() || !stdout.is_terminal() {
        return Err(io::Error::other(
            "Yesko tui requires an interactive terminal",
        ));
    }
    if std::env::var_os("TERM").is_some_and(|t| t == "dumb") {
        return Err(io::Error::other(
            "Yesko tui requires an ANSI-compatible terminal",
        ));
    }
    let signals = Signals::new()?;
    let color = !std::env::var_os("NO_COLOR").is_some_and(|s| !s.is_empty());
    let mut terminal = Terminal::enter(stdout.lock(), color)?;
    let started = Instant::now();
    let mut next_tick = started + REFRESH;
    let mut escape_at: Option<Instant> = None;
    let mut decoder = Decoder::default();
    let mut app = App::new(root, web_state);
    let mut frame = Frame::default();
    let mut dirty = true;

    loop {
        let now = Instant::now();
        let tick = now >= next_tick;
        dirty |= app.poll_engine();
        if tick {
            // No polling unless the owner explicitly selected private Web
            // state and is currently looking at the connection panel.
            if app.state.page() == Page::Connection && app.web_state.is_some() {
                app.refresh_web();
            }
            next_tick = now + REFRESH;
        }
        if tick || dirty {
            frame = app.render();
            terminal.draw(&frame)?;
            dirty = false;
        }
        let deadline = escape_at.map_or(next_tick, |at| next_tick.min(at));
        let ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .clamp(1, 1000) as libc::c_int;
        let mut fds = [
            libc::pollfd {
                fd: INPUT,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: signals.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: fds is writable and contains both descriptors.
        let count = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
        if count < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if fds[1].revents & libc::POLLIN != 0 {
            if signals.exit_requested()? {
                return Ok(());
            }
            dirty = true;
        }
        let inputs = if fds[0].revents & libc::POLLIN != 0 {
            let mut buf = [0u8; 1024];
            // SAFETY: buf is a writable 1024-byte destination for the read.
            let got = unsafe { libc::read(INPUT, buf.as_mut_ptr().cast(), buf.len()) };
            if got < 0 {
                let err = io::Error::last_os_error();
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    continue;
                }
                return Err(err);
            }
            if got == 0 {
                return Ok(());
            }
            let inputs = decoder.feed(&buf[..got as usize]);
            escape_at = decoder.waiting().then(|| Instant::now() + ESCAPE_WAIT);
            inputs
        } else if fds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            return Ok(());
        } else if escape_at.is_some_and(|at| Instant::now() >= at) {
            escape_at = None;
            decoder.flush()
        } else {
            Vec::new()
        };
        for input in inputs {
            match app.update(&frame, input) {
                Effect::ExitDashboard => return Ok(()),
                Effect::None => {}
                _ => dirty = true,
            }
        }
    }
}
