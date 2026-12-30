use super::{
    connection::{self, Connection},
    lifecycle::{self, ManagedDaemon, RestartError, SecureServices},
    status::{Engine, LocalActivity, SecureObservation},
    tunnel,
};
use crate::{
    terminal::{
        dispatch_input, render, Decoder, Frame, Input, PairingSlot, Tone, PAIRING_CODE_LEN,
    },
    tui::{Effect, Page, State},
};
use serde_json::{json, Value};
use std::{
    io::{self, IsTerminal, Write},
    mem::{size_of, MaybeUninit},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc::{self, Receiver, TryRecvError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use yesko_daemon::remote_http::{owner_pending, OwnerPairing};

const INPUT: libc::c_int = libc::STDIN_FILENO;
const OUTPUT: libc::c_int = libc::STDOUT_FILENO;
const ESCAPE_WAIT: Duration = Duration::from_millis(50);
const REFRESH: Duration = Duration::from_secs(1);
const ENGINE_PROBE_INTERVAL: Duration = Duration::from_secs(5);
#[cfg(test)]
use super::status::SECURE_SNAPSHOT_TTL;
// Limit the time an old set of route checks can justify UI claims or actions.
const ROUTE_PROBE_DEADLINE: Duration = Duration::from_secs(15);
const ENTER: &[u8] = b"\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[?2004h";
const LEAVE: &[u8] = b"\x1b[0m\x1b[?1000l\x1b[?1006l\x1b[?2004l\x1b[?7h\x1b[?25h\x1b[?1049l";

struct Terminal<W: Write> {
    writer: W,
    original: libc::termios,
    color: bool,
    mouse: bool,
    sensitive: bool,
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
            sensitive: false,
        };
        // From here on Drop restores the mode even if the writer refuses output.
        terminal.writer.write_all(ENTER)?;
        terminal.writer.flush()?;
        Ok(terminal)
    }

    fn draw(&mut self, frame: &Frame, pairing_code: Option<&str>) -> io::Result<()> {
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
                let mut previous_button = false;
                for span in &frame.styles[i] {
                    if previous_button {
                        out.extend_from_slice(b"\x1b[49m");
                    }
                    out.extend_from_slice(tone_color(span.tone));
                    previous_button = matches!(span.tone, Tone::Primary | Tone::Secondary);
                    out.extend_from_slice(&row.as_bytes()[span.start..span.end]);
                }
                out.extend_from_slice(b"\x1b[0m");
            } else {
                out.extend_from_slice(row.as_bytes());
            }
            out.extend_from_slice(b"\x1b[K");
        }
        out.extend_from_slice(b"\x1b[J");
        self.writer.write_all(&out)?;
        self.sensitive = false;
        if let (Some(slot), Some(code)) = (
            frame.pairing_slot,
            pairing_code.filter(|c| valid_pairing_code(c)),
        ) {
            // The secret is never in the JSON snapshot, a debug-renderable
            // frame or the general drawing buffer.
            self.sensitive = true;
            write_pairing_code(&mut self.writer, slot, code, self.color)?;
        }
        self.writer.flush()
    }
}

fn valid_pairing_code(code: &str) -> bool {
    code.len() == PAIRING_CODE_LEN
        && code
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn write_pairing_code(
    writer: &mut impl Write,
    slot: PairingSlot,
    code: &str,
    color: bool,
) -> io::Result<()> {
    write!(writer, "\x1b[{};{}H", slot.y, slot.x)?;
    if color {
        writer.write_all(tone_color(Tone::Gold))?;
    }
    writer.write_all(code.as_bytes())?;
    if color {
        writer.write_all(b"\x1b[0m")?;
    }
    Ok(())
}

fn tone_color(tone: Tone) -> &'static [u8] {
    match tone {
        Tone::Gold => b"\x1b[38;2;226;180;106m",
        Tone::Pale => b"\x1b[38;2;244;216;166m",
        Tone::Good => b"\x1b[38;2;86;211;157m",
        Tone::Failure => b"\x1b[38;2;239;123;101m",
        Tone::Notice => b"\x1b[38;2;232;179;103m",
        Tone::Text => b"\x1b[38;2;226;233;228m",
        Tone::Muted => b"\x1b[38;2;133;147;140m",
        Tone::Dim => b"\x1b[38;2;85;100;94m",
        Tone::Border => b"\x1b[38;2;79;92;85m",
        Tone::Primary => b"\x1b[48;2;226;180;106m\x1b[38;2;18;22;20m",
        Tone::Secondary => b"\x1b[48;2;35;44;40m\x1b[38;2;226;233;228m",
    }
}

impl<W: Write> Drop for Terminal<W> {
    fn drop(&mut self) {
        // SAFETY: original was saved from stdin. Restore it even on write failure.
        unsafe { libc::tcsetattr(INPUT, libc::TCSAFLUSH, &self.original) };
        if self.sensitive {
            let _ = self.writer.write_all(b"\x1b[H\x1b[2J");
        }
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

fn consume_painted_approval(
    receipt: &mut Option<(String, u64)>,
    id: &str,
    generation: u64,
) -> bool {
    receipt
        .take()
        .is_some_and(|(shown, gen)| shown == id && gen == generation)
}

fn secure_activity_source(
    services: SecureServices,
    explicit: Option<&Path>,
    discover: impl FnOnce() -> Option<PathBuf>,
) -> Option<(u32, PathBuf)> {
    let SecureServices::Isolated {
        worker_pid: Some(pid),
    } = services
    else {
        return None;
    };
    let state = explicit.map(Path::to_path_buf).or_else(discover)?;
    Some((pid, state))
}

enum EngineEvent {
    Probe(
        Result<
            (
                ManagedDaemon,
                Option<LocalActivity>,
                tunnel::FunnelObservation,
            ),
            RestartError,
        >,
        Box<SecureObservation>,
    ),
    Restart(Result<lifecycle::Companions, RestartError>),
}

// Each job owns a single result channel. Closing the worker's stream wakes
// poll on completion or panic, including when the terminal is otherwise idle.
struct EngineJob {
    events: Receiver<EngineEvent>,
    wake: UnixStream,
}

struct Reporter {
    events: mpsc::Sender<EngineEvent>,
    _wake: UnixStream,
}

impl Reporter {
    fn send(self, event: EngineEvent) -> Result<(), ()> {
        self.events.send(event).map_err(|_| ())
    }
}

impl EngineJob {
    fn channel() -> io::Result<(Reporter, Self)> {
        let (tx, events) = mpsc::channel();
        let (signal, wake) = UnixStream::pair()?;
        Ok((
            Reporter {
                events: tx,
                _wake: signal,
            },
            Self { events, wake },
        ))
    }

    fn poll_fd(&self) -> libc::pollfd {
        libc::pollfd {
            fd: self.wake.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }
    }
}

struct PairingIntent {
    connection_generation: u64,
    first_fresh_probe: u64,
}

enum PairingAction {
    Reveal,
    CopyCode,
    CopyBoth,
    Cancel,
}

struct App<'a> {
    host: String,
    workspace: String,
    engine: Engine,
    secure: SecureObservation,
    legacy_count: Option<usize>,
    clipboard_available: bool,
    state: State,
    web_state: Option<&'a Path>,
    secure_state: Option<&'a Path>,
    connection: Option<Connection>,
    approval_index: Option<usize>,
    painted_approval: Option<(String, u64)>,
    painted_connection: Option<(u64, Option<Connection>)>,
    pairing: Option<OwnerPairing>,
    pairing_revealed: bool,
    pairing_intent: Option<PairingIntent>,
    painted_pairing: Option<u64>,
    probe_epoch: u64,
    notice: Option<(&'static str, Instant)>,
    engine_job: Option<EngineJob>,
    reopen: Option<String>,
    probe_started: Option<Instant>,
    retired_probe: Option<EngineJob>,
    discard_late_probe: bool,
    next_probe: Instant,
    dashboard_started: Instant,
}

impl<'a> App<'a> {
    fn new(root: &Path, web_state: Option<&'a Path>, secure_state: Option<&'a Path>) -> Self {
        Self {
            host: hostname(),
            workspace: root.to_string_lossy().into_owned(),
            engine: Engine::default(),
            secure: SecureObservation::default(),
            legacy_count: None,
            clipboard_available: false,
            state: State::default(),
            web_state,
            secure_state,
            connection: None,
            approval_index: None,
            painted_approval: None,
            painted_connection: None,
            pairing: None,
            pairing_revealed: false,
            pairing_intent: None,
            painted_pairing: None,
            probe_epoch: 0,
            notice: None,
            engine_job: None,
            reopen: None,
            probe_started: None,
            retired_probe: None,
            discard_late_probe: false,
            next_probe: Instant::now(),
            dashboard_started: Instant::now(),
        }
    }

    fn refresh_web(&mut self) {
        self.painted_approval = None;
        self.painted_pairing = None;
        let selected = self
            .approval_index
            .and_then(|index| {
                self.connection
                    .as_ref()
                    .and_then(|view| view.pending().get(index))
            })
            .map(|request| request.id.clone());
        self.clipboard_available = Path::new("/usr/bin/wl-copy").is_file();
        if let Some(dir) = self.web_state {
            // Legacy explicit state view remains count-only. Only the verified
            // installed config may authorize mutations of the living issuer.
            self.connection = None;
            self.clear_pairing_context();
            self.legacy_count = owner_pending(dir).ok().map(|requests| requests.len());
            return;
        }
        let installed = connection::load_installed().ok();
        if self.connection.as_ref().is_some_and(|previous| {
            !installed
                .as_ref()
                .is_some_and(|current| previous.same_issuer(current))
        }) {
            self.clear_pairing_context();
        }
        self.connection = installed;
        self.state.connection_observed(self.connection.is_some());
        if let Some(view) = &self.connection {
            // Never silently substitute a different client when the selected
            // request expired/disappeared. Tab or explicit C review selects anew.
            self.approval_index = selected
                .as_ref()
                .and_then(|id| view.pending().iter().position(|row| &row.id == id));
        } else {
            self.approval_index = None;
        }
        if self.pairing.as_ref().is_some_and(|pairing| {
            !self
                .connection
                .as_ref()
                .is_some_and(|view| view.pairing_active(pairing))
        }) {
            self.clear_pairing();
        }
    }

    fn web_mutations_ready(&self) -> bool {
        self.connection.is_some() && self.engine.web_ready()
    }

    fn can_resolve_approvals(&self) -> bool {
        self.web_mutations_ready() && self.approval_index.is_some()
    }

    fn snapshot(&self) -> Value {
        let mut view_data = json!({
            "host": self.host,
            "platform": format!("{} {}", std::env::consts::OS, if std::env::consts::ARCH == "x86_64" { "x64" } else { std::env::consts::ARCH }),
            "workspace": self.workspace,
            "uptimeSeconds": self.dashboard_started.elapsed().as_secs(),
            "notice": self.notice.filter(|(_, until)| Instant::now() < *until).map(|n| n.0),
            "canStopTunnel": false,
            "pendingApprovals": self.legacy_count,
            "canResolveApprovals": self.can_resolve_approvals(),
            "canPairWeb": self.web_mutations_ready(),
            "canCopyWebUrl": self.connection.is_some() && self.clipboard_available,
            "pairingArming": self.pairing_intent.is_some(),
            "pairingRevealed": self.pairing_revealed,
            "pairingExpiresInSeconds": self.pairing.as_ref().filter(|_| self.pairing_intent.is_none()).and_then(|code| pairing_expiry(code.expires_at)),
        });
        self.engine.project(&mut view_data);
        self.secure.project(&mut view_data);
        if let Some(view) = &self.connection {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0);
            view_data["webUrl"] = json!(view.resource());
            view_data["pendingApprovals"] = json!(view.pending().len());
            view_data["approvalRows"] = json!(view.pending().iter().map(|request|
                json!({"clientId":request.client_id, "scope":request.scope,
                       "redirectUri":request.redirect_uri, "workspace":request.workspace,
                       "capabilityCount":request.capabilities.len(), "capabilities":request.capabilities,
                       "requestRef":request.id.chars().rev().take(8).collect::<Vec<_>>().into_iter().rev().collect::<String>(),
                       "expiresInSeconds":request.expires_at.saturating_sub(now)}))
                .collect::<Vec<_>>());
            view_data["approvalIndex"] = json!(self.approval_index);
        }
        view_data
    }

    fn clear_pairing(&mut self) {
        self.pairing = None;
        self.pairing_revealed = false;
        self.painted_pairing = None;
    }

    fn clear_pairing_context(&mut self) {
        self.pairing_intent = None;
        self.clear_pairing();
    }

    fn pairing_code(&self) -> Option<&str> {
        let pairing = self.pairing.as_ref()?;
        (self.pairing_revealed
            && self.pairing_intent.is_none()
            && self.state.page() == Page::Connection
            && self.web_mutations_ready()
            && pairing_expiry(pairing.expires_at).is_some())
        .then_some(pairing.code.as_str())
    }

    /// Consume only a C key or painted C button followed by a fresh managed
    /// probe. Background refresh, resize and startup cannot create an intent.
    fn apply_pairing_intent(&mut self, frame: &Frame) -> bool {
        let Some(intent) = &self.pairing_intent else {
            return false;
        };
        if self.engine_job.is_some() || self.probe_epoch < intent.first_fresh_probe {
            return false;
        }
        let generation = intent.connection_generation;
        self.pairing_intent = None;
        if self.state.connection_generation() != Some(generation) || !self.web_mutations_ready() {
            return true;
        }
        if !frame.pairing_actions_visible() {
            self.notice("Pairing not started. Enlarge the terminal and press C.");
            return true;
        }
        match self
            .connection
            .as_ref()
            .and_then(|view| view.arm_pairing().ok())
        {
            Some(pairing)
                if valid_pairing_code(&pairing.code)
                    && pairing_expiry(pairing.expires_at).is_some() =>
            {
                self.pairing = Some(pairing);
                self.pairing_revealed = false;
                self.notice("One-use Claude code ready. Enter it only on the Yesko consent page.");
            }
            _ => self.notice("Pairing unavailable for the verified Web configuration."),
        }
        true
    }

    fn pairing_action(&mut self, generation: u64, action: PairingAction) {
        if self.painted_pairing.take() != Some(generation)
            || self.pairing_intent.is_some()
            || !self.web_mutations_ready()
        {
            return;
        }
        let Some((view, pairing)) = self.connection.as_ref().zip(self.pairing.as_ref()) else {
            return;
        };
        if pairing_expiry(pairing.expires_at).is_none()
            || !valid_pairing_code(&pairing.code)
            || !view.pairing_active(pairing)
        {
            self.clear_pairing();
            self.notice("Code expired or was replaced. Press C for a new code.");
            return;
        }
        match action {
            PairingAction::Reveal => self.pairing_revealed = !self.pairing_revealed,
            PairingAction::Cancel => {
                if view.disarm_pairing(pairing).is_ok() {
                    self.clear_pairing();
                    self.notice("Pairing code cancelled.");
                } else {
                    self.notice("Could not cancel the code; it still expires automatically.");
                }
            }
            PairingAction::CopyCode | PairingAction::CopyBoth => {
                if !self.clipboard_available {
                    return;
                }
                let parts = [view.resource().as_bytes(), b"\n", pairing.code.as_bytes()];
                let parts = if matches!(action, PairingAction::CopyBoth) {
                    &parts[..]
                } else {
                    &parts[2..]
                };
                self.notice(if copy_clipboard(parts, true) {
                    "Copied pairing information. Paste it privately."
                } else {
                    "Sensitive clipboard unavailable. Press V to view the code."
                });
            }
        }
    }

    fn approve_selected(&mut self, generation: u64, allow: bool) {
        if !self.can_resolve_approvals() {
            self.painted_approval = None;
            self.notice("No verified pending Web authorization.");
            return;
        }
        let selected = self.approval_index.and_then(|index| {
            self.connection.as_ref().and_then(|view| {
                view.pending()
                    .get(index)
                    .map(|request| (view, request.id.as_str()))
            })
        });
        // Consume only the exact request shown in the most recently painted
        // card. A Tab+A or repeated AA in a single input batch cannot retarget.
        let ok = selected.is_some_and(|(view, id)| {
            consume_painted_approval(&mut self.painted_approval, id, generation)
                && view.decide(id, allow).is_ok()
        });
        self.painted_approval = None;
        if ok {
            self.approval_index = None;
            self.notice(if allow {
                "Approval saved. Reload the client consent page."
            } else {
                "Denied selected Web authorization."
            });
        } else {
            self.notice("Request changed, expired or unavailable; no decision made.");
        }
        self.refresh_web();
    }

    fn copy_web_url(&mut self) {
        let Some(url) = self.connection.as_ref().map(|c| c.resource()) else {
            return;
        };
        if !self.clipboard_available {
            return;
        }
        let copied = copy_clipboard(&[url.as_bytes()], false);
        self.notice(if copied {
            "Web URL copied."
        } else {
            "Copy unavailable; select the URL manually."
        });
    }

    fn notice(&mut self, message: &'static str) {
        self.notice = Some((message, Instant::now() + Duration::from_secs(5)));
    }

    fn expire_stalled_probe(&mut self) -> bool {
        // Only retire read-only probes. A manager restart whose outcome is
        // uncertain is never replayed, killed, or converted into another one.
        if self
            .retired_probe
            .as_ref()
            .is_some_and(|rx| !matches!(rx.events.try_recv(), Err(TryRecvError::Empty)))
        {
            self.retired_probe = None;
        }
        if matches!(self.engine, Engine::Restarting)
            || !self
                .probe_started
                .is_some_and(|started| started.elapsed() >= ROUTE_PROBE_DEADLINE)
        {
            return false;
        }
        let first_timeout = !self.discard_late_probe;
        self.discard_late_probe = true;
        if first_timeout {
            self.clear_pairing_context();
            self.painted_approval = None;
            self.engine = Engine::Stale;
            self.secure = SecureObservation::default();
            self.notice("Route checks timed out; old status and queued restart discarded.");
        }
        // Admit at most one replacement while an old read is winding down.
        // Two stuck jobs cannot create an unbounded sequence of OS threads.
        if self.retired_probe.is_none() {
            self.retired_probe = self.engine_job.take();
            self.probe_started = None;
            self.discard_late_probe = false;
            self.next_probe = Instant::now() + ENGINE_PROBE_INTERVAL;
        }
        first_timeout
    }

    fn worker_unavailable(&mut self) {
        self.probe_started = None;
        self.discard_late_probe = false;
        self.clear_pairing_context();
        self.engine_job = None;
        self.engine = Engine::Unreachable;
        self.secure = SecureObservation::default();
        self.painted_approval = None;
        self.next_probe = Instant::now() + ENGINE_PROBE_INTERVAL;
        self.notice("Managed engine status unavailable.");
    }

    fn launch(&mut self, task: impl FnOnce() -> EngineEvent + Send + 'static) {
        let Ok((tx, job)) = EngineJob::channel() else {
            self.worker_unavailable();
            return;
        };
        if std::thread::Builder::new()
            .spawn(move || {
                let _ = tx.send(task());
            })
            .is_err()
        {
            self.worker_unavailable();
        } else {
            self.engine_job = Some(job);
        }
    }

    fn start_probe(&mut self) {
        if self.engine_job.is_some() {
            return;
        }
        self.probe_started = Some(Instant::now());
        self.discard_late_probe = false;
        self.probe_epoch = self.probe_epoch.saturating_add(1);
        let secure_state = self.secure_state.map(Path::to_path_buf);
        self.launch(move || {
            let (services, poll_timeout_age) = lifecycle::observe_secure_diagnostic();
            let recent_poll_timeout = poll_timeout_age.map(|age| (age, Instant::now()));
            let activity = secure_activity_source(
                services,
                secure_state.as_deref(),
                yesko_daemon::daemon::discover_secure_activity_state,
            )
            .and_then(|(pid, state)| {
                yesko_daemon::daemon::secure_activity_snapshot(&state, pid)
                    .ok()
                    .map(|value| (value, Instant::now()))
            });
            let probe = lifecycle::probe_managed().map(|daemon| {
                let activity = yesko_daemon::daemon::default_socket()
                    .and_then(|socket| yesko_daemon::daemon::activity_snapshot(&socket, daemon.pid))
                    .ok()
                    .map(LocalActivity::from);
                let tunnel = if activity.as_ref().is_some_and(|v| v.web_listening) {
                    connection::load_installed_route()
                        .ok()
                        .map(|(listen, resource)| {
                            tunnel::funnel_observation(&resource, &listen.to_string())
                        })
                        .unwrap_or(tunnel::FunnelObservation::DiagnosticsUnavailable)
                } else {
                    tunnel::FunnelObservation::NotVerified
                };
                (daemon, activity, tunnel)
            });
            EngineEvent::Probe(
                probe,
                Box::new(SecureObservation {
                    services,
                    recent_poll_timeout,
                    activity,
                }),
            )
        });
    }

    fn begin_restart(&mut self) {
        let Engine::Online { daemon, .. } = &self.engine else {
            return;
        };
        let selected = daemon.clone();
        self.painted_approval = None;
        if self.engine_job.is_some() {
            self.engine = Engine::RestartQueued(selected);
            return;
        }
        self.engine = Engine::Restarting;
        self.notice("Restarting Yesko engine; Local and cohosted Web sessions may end.");
        self.launch(move || {
            EngineEvent::Restart(
                lifecycle::restart_managed(&selected).map(|()| lifecycle::restart_companions()),
            )
        });
    }

    fn poll_engine(&mut self) -> bool {
        let newly_stale = self.expire_stalled_probe();
        let pending = self.engine_job.as_ref().map(|job| job.events.try_recv());
        match pending {
            Some(Ok(event)) => {
                self.engine_job = None;
                self.probe_started = None;
                if std::mem::take(&mut self.discard_late_probe) {
                    self.next_probe = Instant::now();
                    return true;
                }
                self.next_probe = Instant::now() + ENGINE_PROBE_INTERVAL;
                if self
                    .pairing_intent
                    .as_ref()
                    .is_some_and(|intent| self.probe_epoch < intent.first_fresh_probe)
                {
                    self.next_probe = Instant::now();
                }
                self.apply_event(event);
                true
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.worker_unavailable();
                true
            }
            Some(Err(TryRecvError::Empty)) => newly_stale,
            None => {
                if Instant::now() >= self.next_probe {
                    self.start_probe();
                }
                newly_stale
            }
        }
    }

    fn apply_event(&mut self, event: EngineEvent) {
        self.painted_approval = None;
        self.painted_pairing = None;
        match event {
            EngineEvent::Probe(result, secure) => {
                self.secure = *secure;
                let queued = matches!(self.engine, Engine::RestartQueued(_));
                let Ok((daemon, activity, tunnel)) = result else {
                    self.clear_pairing_context();
                    self.engine = Engine::Unverified;
                    if queued {
                        self.notice("Restart not performed: managed Yesko engine unavailable.");
                    }
                    return;
                };
                let changed = matches!(&self.engine, Engine::Online {daemon: old, ..} | Engine::RestartQueued(old) if *old != daemon);
                if changed {
                    self.clear_pairing_context();
                }
                self.engine = Engine::Online {
                    daemon,
                    activity,
                    tunnel,
                };
                if queued {
                    if changed {
                        self.notice("Restart not performed: managed Yesko engine changed.");
                    } else {
                        self.begin_restart();
                    }
                }
            }
            EngineEvent::Restart(result) => {
                self.clear_pairing_context();
                if result.is_ok() {
                    self.engine = Engine::RestartVerified;
                    // Keep the operator's navigation; only expire data tied to the old engine.
                    if let Some(id) = self.state.connection_generation() {
                        self.state.connection_expired(id);
                    }
                    self.connection = None;
                    self.painted_connection = None;
                    self.approval_index = None;
                    self.notice("Yesko engine restarted and new Local connection verified.");
                    self.reopen = result.ok().map(restart_code);
                } else {
                    self.engine = Engine::Unverified;
                    self.notice("Restart not confirmed. Check the managed Yesko service.");
                }
                self.next_probe = Instant::now();
            }
        }
    }

    fn update(&mut self, frame: &Frame, input: Input) -> Effect {
        let prior_generation = self.state.connection_generation();
        if matches!(input, Input::Key('c' | 'C'))
            && prior_generation.is_some()
            && !self
                .painted_connection
                .as_ref()
                .is_some_and(|(generation, _)| Some(*generation) == prior_generation)
        {
            // A second C in the same input batch did not come from the new card.
            return Effect::None;
        }
        let effect = dispatch_input(&mut self.state, frame, input);
        if self.state.page() != Page::Connection {
            self.painted_approval = None;
            self.clear_pairing_context();
        }
        match effect {
            Effect::RestartEngine => {
                self.painted_approval = None;
                self.clear_pairing_context();
                if self.engine.restart_pending() {
                    self.notice("Restart already in progress.");
                } else if self.engine.can_restart() {
                    self.begin_restart();
                    if matches!(self.engine, Engine::RestartQueued(_)) {
                        self.notice("Restart queued; waiting for the verified engine probe.");
                    }
                } else {
                    self.notice("Managed Yesko engine unavailable; no restart performed.");
                }
            }
            Effect::StopTunnel => {
                self.notice("External tunnel unchanged. Manage it at its source.")
            }
            Effect::RefreshConnection(id) => {
                let reviewed = self
                    .painted_connection
                    .take()
                    .and_then(|(generation, view)| {
                        (Some(generation) == prior_generation)
                            .then_some(view)
                            .flatten()
                    });
                self.pairing_intent = None;
                self.pairing_revealed = false;
                self.refresh_web();
                if self.approval_index.is_none()
                    && self
                        .connection
                        .as_ref()
                        .is_some_and(|view| !view.pending().is_empty())
                {
                    self.approval_index = Some(0);
                    self.painted_approval = None;
                    self.painted_pairing = None;
                }
                self.state
                    .connection_finished(id, self.connection.is_some());
                let unchanged = prior_generation.is_none()
                    || reviewed
                        .as_ref()
                        .zip(self.connection.as_ref())
                        .is_some_and(|(previous, current)| previous.same_issuer(current));
                if !unchanged && self.connection.is_some() {
                    self.notice("Web connection changed. Review the URL and press C again.");
                }
                if unchanged && self.connection.is_some() && !self.engine.restart_pending() {
                    self.pairing_intent = Some(PairingIntent {
                        connection_generation: id,
                        first_fresh_probe: self.probe_epoch.saturating_add(1),
                    });
                    self.next_probe = Instant::now();
                    self.start_probe();
                }
            }
            Effect::NextApproval => {
                if let Some(view) = &self.connection {
                    if !view.pending().is_empty() {
                        self.approval_index = Some(
                            self.approval_index
                                .map_or(0, |index| (index + 1) % view.pending().len()),
                        );
                        self.painted_approval = None;
                        self.painted_pairing = None;
                    }
                }
            }
            Effect::CopyUrl(_id) => self.copy_web_url(),
            Effect::TogglePairing(id) => self.pairing_action(id, PairingAction::Cancel),
            Effect::ToggleReveal(id) => self.pairing_action(id, PairingAction::Reveal),
            Effect::CopyCode(id) => self.pairing_action(id, PairingAction::CopyCode),
            Effect::CopyBoth(id) => self.pairing_action(id, PairingAction::CopyBoth),
            Effect::ApproveConnection(id)
                if frame.approval_actions_visible() && matches!(input, Input::Key('a' | 'A')) =>
            {
                self.approve_selected(id, true)
            }
            Effect::DenyConnection(id)
                if frame.approval_actions_visible() && matches!(input, Input::Key('d' | 'D')) =>
            {
                self.approve_selected(id, false)
            }
            Effect::ApproveConnection(_) | Effect::DenyConnection(_) => {
                self.notice("Exact authorization details must be visible before deciding.")
            }
            _ => {}
        }
        effect
    }

    fn render(&mut self) -> Frame {
        if self
            .pairing
            .as_ref()
            .is_some_and(|code| pairing_expiry(code.expires_at).is_none())
        {
            self.clear_pairing();
        }
        let (width, height) = screen_size();
        let frame = render(&self.state, &self.snapshot(), width, height);
        self.painted_connection = self
            .state
            .connection_generation()
            .map(|generation| (generation, self.connection.clone()));
        self.painted_pairing = if frame.pairing_actions_visible() {
            self.state.connection_generation()
        } else {
            None
        };
        self.painted_approval = if frame.approval_actions_visible() {
            self.state.connection_generation().and_then(|generation| {
                self.approval_index.and_then(|index| {
                    self.connection.as_ref().and_then(|view| {
                        view.pending()
                            .get(index)
                            .map(|request| (request.id.clone(), generation))
                    })
                })
            })
        } else {
            None
        };
        frame
    }
}

/// The public URL and explicitly requested code go only to the local
/// clipboard over stdin, never through argv, a shell, or capture/log output.
fn copy_clipboard(parts: &[&[u8]], sensitive: bool) -> bool {
    let mut command = Command::new("/usr/bin/wl-copy");
    command.args(["--type", "text/plain"]);
    if sensitive {
        command.arg("--sensitive");
    }
    let Ok(mut child) = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let written = child
        .stdin
        .take()
        .is_some_and(|mut input| parts.iter().all(|part| input.write_all(part).is_ok()));
    let deadline = Instant::now() + Duration::from_secs(2);
    while written && Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            return status.success();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    false
}

const REOPEN_ENV: &str = "YESKO_TUI_RESTARTED";

fn restart_code(parts: lifecycle::Companions) -> String {
    format!("{}{}", parts.worker as u8, parts.tunnel as u8)
}

fn restart_notice(code: &str) -> Option<&'static str> {
    macro_rules! text {
        ($w:literal, $t:literal) => {
            concat!("Engine restarted. Worker: ", $w, ". Tunnel: ", $t, ".")
        };
    }
    Some(match code {
        "00" => text!("not active", "not active"),
        "01" => text!("not active", "restarted"),
        "02" => text!("not active", "FAILED"),
        "10" => text!("restarted", "not active"),
        "11" => text!("restarted", "restarted"),
        "12" => text!("restarted", "FAILED"),
        "20" => text!("FAILED", "not active"),
        "21" => text!("FAILED", "restarted"),
        "22" => text!("FAILED", "FAILED"),
        _ => return None,
    })
}

fn pairing_expiry(expires_at: u64) -> Option<u64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let remaining = expires_at.checked_sub(now)?;
    (1..=600).contains(&remaining).then_some(remaining)
}

pub(super) fn run(
    root: &Path,
    web_state: Option<&Path>,
    secure_state: Option<&Path>,
) -> io::Result<()> {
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
    let mut app = App::new(root, web_state, secure_state);
    let mut frame = Frame::default();
    let mut dirty = true;
    if let Some(text) = std::env::var(REOPEN_ENV)
        .ok()
        .and_then(|c| restart_notice(&c))
    {
        app.notice(text);
    }

    loop {
        let now = Instant::now();
        let tick = now >= next_tick;
        dirty |= app.poll_engine();
        if let Some(code) = app.reopen.take() {
            // Restore the terminal and signal mask before replacing the image.
            drop(terminal);
            drop(signals);
            return Err(reopen(&code));
        }
        if tick {
            // Read current owner connection state without arming a code.
            if app.state.page() == Page::Connection {
                app.refresh_web();
            }
            next_tick = now + REFRESH;
        }
        if tick || dirty {
            frame = app.render();
            if app.apply_pairing_intent(&frame) {
                frame = app.render();
            }
            terminal.draw(&frame, app.pairing_code())?;
            dirty = false;
        }
        let mut deadline = escape_at.map_or(next_tick, |at| next_tick.min(at));
        if app.engine_job.is_none() {
            deadline = deadline.min(app.next_probe);
        } else if let Some(started) = app.probe_started.filter(|_| !app.discard_late_probe) {
            deadline = deadline.min(started + ROUTE_PROBE_DEADLINE);
        }
        let ms = deadline
            .saturating_duration_since(Instant::now())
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
            app.engine_job.as_ref().map_or(
                libc::pollfd {
                    fd: -1,
                    events: 0,
                    revents: 0,
                },
                EngineJob::poll_fd,
            ),
        ];
        // SAFETY: fds is writable and all descriptors remain live during poll.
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
            app.painted_approval = None;
            app.painted_pairing = None;
            // Input can be ready in this same poll. Old mouse coordinates
            // no longer identify a visible control after SIGWINCH.
            frame = Frame::default();
            dirty = true;
        }
        // A worker hangup wakes this loop even without input. Dispatch any
        // simultaneous keys against the painted generation before applying
        // the completion at the top of the loop (notably a queued restart).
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

/// Replace this process with the installed Yesko; returns only on failure.
fn reopen(code: &str) -> io::Error {
    use std::os::unix::process::CommandExt;
    let Some(home) = std::env::var_os("HOME") else {
        return io::Error::other("restarted, but HOME is unset; reopen Yesko tui");
    };
    std::process::Command::new(Path::new(&home).join(".local/bin/Yesko"))
        .args(std::env::args_os().skip(1))
        .env(REOPEN_ENV, code)
        .exec()
}

pub(super) mod cli;

#[cfg(test)]
mod tests;
