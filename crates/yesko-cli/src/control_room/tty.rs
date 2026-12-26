use super::{
    connection::{self, Connection},
    lifecycle::{self, ManagedDaemon, RestartError, SecureServices},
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
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc::{self, Receiver, TryRecvError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use yesko_mcp::{
    remote_http::{owner_pending, OwnerPairing},
    server::{isolated_web_tool_ids, local_tool_ids},
};

const INPUT: libc::c_int = libc::STDIN_FILENO;
const OUTPUT: libc::c_int = libc::STDOUT_FILENO;
const ESCAPE_WAIT: Duration = Duration::from_millis(50);
const REFRESH: Duration = Duration::from_secs(1);
const ENGINE_PROBE_INTERVAL: Duration = Duration::from_secs(5);
const SECURE_SNAPSHOT_TTL: Duration = Duration::from_secs(8);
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

#[cfg(test)]
mod approval_input_tests {
    use super::{
        consume_painted_approval, dispatch_input, render, valid_pairing_code, write_pairing_code,
        App, Effect, EngineEvent, Input, State,
    };
    use serde_json::json;
    use std::{path::Path, sync::mpsc};

    #[test]
    fn only_the_painted_request_and_generation_can_be_decided_once() {
        let mut receipt = Some(("request-a".into(), 4));
        assert!(!consume_painted_approval(&mut receipt, "request-b", 4));
        assert!(!consume_painted_approval(&mut receipt, "request-a", 4));
        receipt = Some(("request-a".into(), 4));
        assert!(!consume_painted_approval(&mut receipt, "request-a", 5));
        receipt = Some(("request-a".into(), 4));
        assert!(consume_painted_approval(&mut receipt, "request-a", 4));
        assert!(!consume_painted_approval(&mut receipt, "request-a", 4));
    }

    #[test]
    fn failed_native_probe_is_not_evidence_that_tailscale_is_unmanaged() {
        let mut app = App::new(Path::new("/"), None, None);
        let (tx, rx) = mpsc::channel();
        app.engine_job = Some(rx);
        tx.send(EngineEvent::Probe(
            Err(super::RestartError::NotReady),
            Default::default(),
        ))
        .unwrap();
        assert!(app.poll_engine());
        assert_eq!(app.snapshot["tunnelStatus"], "unverified");
    }

    #[test]
    fn stalled_read_only_probe_invalidates_actions_and_never_replays_restart() {
        use super::{ManagedDaemon, ROUTE_PROBE_DEADLINE};
        use std::time::{Duration, Instant};
        let mut app = App::new(Path::new("/"), None, None);
        let (tx, rx) = mpsc::channel();
        app.engine_job = Some(rx);
        app.probe_started = Some(Instant::now() - ROUTE_PROBE_DEADLINE - Duration::from_secs(1));
        app.engine_attached = true;
        app.restart_queued = true;
        app.managed_daemon = Some(ManagedDaemon {
            pid: 123,
            invocation_id: "test".into(),
        });
        app.snapshot["daemonStatus"] = json!("connected");
        app.snapshot["tunnelStatus"] = json!("ready");
        app.snapshot["secureTunnelServiceActive"] = json!(true);
        app.snapshot["canResolveApprovals"] = json!(true);
        assert!(app.poll_engine());
        assert_eq!(app.snapshot["engineProbeStale"], true);
        assert_eq!(app.snapshot["canResolveApprovals"], false);
        assert_eq!(app.snapshot["canRestartEngine"], false);
        assert_ne!(app.snapshot["tunnelStatus"], "ready");
        assert_ne!(app.snapshot["daemonStatus"], "connected");
        assert!(!app.engine_attached && !app.restart_queued);
        assert!(app.engine_job.is_none() && app.retired_probe.is_some());
        // Late jobs do not repaint old data, nor start a waiting restart.
        tx.send(EngineEvent::Probe(
            Err(super::RestartError::NotReady),
            Default::default(),
        ))
        .unwrap();
        assert!(!app.poll_engine());
        assert!(app.retired_probe.is_none());
        assert_eq!(app.snapshot["engineProbeStale"], true);
        // A different, fresh observation replaces the stale state.
        let (fresh, rx) = mpsc::channel();
        app.engine_job = Some(rx);
        app.probe_started = Some(Instant::now());
        fresh
            .send(EngineEvent::Probe(
                Err(super::RestartError::NotReady),
                Default::default(),
            ))
            .unwrap();
        assert!(app.poll_engine());
        assert_eq!(app.snapshot["engineProbeStale"], false);
        assert!(!app.restarting);
    }

    #[test]
    fn two_wedged_reads_do_not_spawn_more_jobs_or_cancel_a_restart() {
        use super::ROUTE_PROBE_DEADLINE;
        use std::time::Instant;
        let mut app = App::new(Path::new("/"), None, None);
        let (_old, old_rx) = mpsc::channel();
        app.retired_probe = Some(old_rx);
        let (current, rx) = mpsc::channel();
        app.engine_job = Some(rx);
        app.probe_started = Some(Instant::now() - ROUTE_PROBE_DEADLINE);
        assert!(app.poll_engine());
        assert!(!app.poll_engine());
        assert!(app.engine_job.is_some() && app.retired_probe.is_some());
        current
            .send(EngineEvent::Probe(
                Err(super::RestartError::NotReady),
                Default::default(),
            ))
            .unwrap();
        assert!(app.poll_engine());
        assert!(app.engine_job.is_none() && app.retired_probe.is_some());
        assert_eq!(app.snapshot["engineProbeStale"], true);
        app.restarting = true;
        let (_manager, rx) = mpsc::channel();
        app.engine_job = Some(rx);
        app.probe_started = Some(Instant::now() - ROUTE_PROBE_DEADLINE);
        assert!(!app.expire_stalled_probe());
        assert!(app.restarting && app.engine_job.is_some());
    }

    #[test]
    fn recent_timeout_isolated_only_and_expires_without_posing_as_success() {
        use super::{SecureObservation, SecureServices};
        use std::time::{Duration, Instant};
        let mut app = App::new(Path::new("/"), None, None);
        app.apply_secure_observation(SecureObservation {
            services: SecureServices::Isolated { worker_pid: None },
            recent_poll_timeout: Some((23, Instant::now())),
            activity: None,
        });
        assert_eq!(app.snapshot["securePollTimeoutAgeSeconds"], 23);
        app.poll_timeout_observed = Some((299, Instant::now() - Duration::from_secs(2)));
        app.update_poll_timeout_age();
        assert!(app.snapshot["securePollTimeoutAgeSeconds"].is_null());
        app.apply_secure_observation(SecureObservation {
            services: SecureServices::Canary,
            recent_poll_timeout: Some((0, Instant::now())),
            activity: None,
        });
        assert!(app.snapshot["securePollTimeoutAgeSeconds"].is_null());
    }

    #[test]
    fn restart_clears_stale_tunnel_readiness_until_a_fresh_probe() {
        // Use a pending, in-process verification job: no service or socket
        // operation is needed to exercise dashboard state during a restart.
        let mut app = App::new(Path::new("/"), None, None);
        app.engine_attached = true;
        app.snapshot["webListening"] = json!(true);
        app.snapshot["tunnelStatus"] = json!("ready");
        let (tx, rx) = mpsc::channel();
        app.engine_job = Some(rx);

        app.begin_restart();
        assert!(app.restart_queued);
        assert_ne!(app.snapshot["tunnelStatus"], "ready");

        app.snapshot["tunnelStatus"] = json!("ready");
        tx.send(EngineEvent::Restart(Ok(()))).unwrap();
        assert!(app.poll_engine());
        assert_ne!(app.snapshot["tunnelStatus"], "ready");
        assert!(app.snapshot["webListening"].is_null());
        assert_eq!(app.snapshot["daemonStatus"], "connected");
        assert_eq!(app.snapshot["canRestartEngine"], false);
    }

    #[test]
    fn secure_tunnel_probe_does_not_depend_on_local_and_replaces_old_state() {
        use super::{RestartError, SecureObservation, SecureServices};
        let mut app = App::new(Path::new("/"), None, None);
        for services in [
            SecureServices::Canary,
            SecureServices::Isolated { worker_pid: None },
            SecureServices::Unverified,
        ] {
            let (tx, rx) = mpsc::channel();
            app.engine_job = Some(rx);
            tx.send(EngineEvent::Probe(
                Err(RestartError::NotReady),
                Box::new(SecureObservation {
                    services,
                    recent_poll_timeout: None,
                    activity: None,
                }),
            ))
            .unwrap();
            assert!(app.poll_engine());
            assert_eq!(app.snapshot["daemonStatus"], "unverified");
            assert_eq!(app.snapshot["tunnelStatus"], "unverified");
            assert_eq!(
                app.snapshot["secureTunnelServiceActive"],
                services != SecureServices::Unverified
            );
            assert!(app.snapshot["secureActivity"].is_null());
        }
    }

    #[test]
    fn active_isolated_worker_uses_discovery_only_without_an_explicit_state() {
        use super::{secure_activity_source, SecureServices};
        use std::path::PathBuf;
        let active = SecureServices::Isolated {
            worker_pid: Some(101),
        };
        assert_eq!(
            secure_activity_source(active, None, || Some(PathBuf::from("/owner/state"))),
            Some((101, PathBuf::from("/owner/state")))
        );
        assert_eq!(
            secure_activity_source(active, Some(Path::new("/explicit")), || panic!("override")),
            Some((101, PathBuf::from("/explicit")))
        );
        assert_eq!(secure_activity_source(active, None, || None), None);
        for service in [
            SecureServices::Unverified,
            SecureServices::Canary,
            SecureServices::Isolated { worker_pid: None },
        ] {
            assert_eq!(
                secure_activity_source(service, None, || panic!("not an active isolated worker")),
                None
            );
        }
    }

    #[test]
    fn secure_activity_is_numeric_current_worker_data_only() {
        use super::{SecureObservation, SecureServices, SECURE_SNAPSHOT_TTL};
        use std::time::{Duration, Instant};
        let mut app = App::new(Path::new("/"), None, None);
        let stats = json!({"requests": 8, "succeeded": 7, "failed": 0, "blocked": 1,
        "interrupted": 0, "active": 0, "averageDurationMs": 19, "private": "must-not-copy",
        "toolCalls": {"list_files": 8},
        "events": [
            {"tool": "list_files", "status": "succeeded", "durationMs": 8, "ageSeconds": 1},
            {"tool": "unregistered", "status": "succeeded", "durationMs": 8, "ageSeconds": 1},
            {"tool": "list_files", "status": "succeeded", "durationMs": 8, "ageSeconds": 1,
                "arguments": "must-not-copy"}
        ]});
        let active = SecureServices::Isolated {
            worker_pid: Some(101),
        };
        app.apply_secure_observation(SecureObservation {
            services: active,
            recent_poll_timeout: None,
            activity: Some((stats.clone(), Instant::now())),
        });
        assert_eq!(app.snapshot["secureActivity"]["requests"], 8);
        assert!(app.snapshot["secureActivity"]["private"].is_null());
        assert_eq!(app.snapshot["secureActivity"]["toolCalls"]["list_files"], 8);
        assert_eq!(
            app.snapshot["secureActivity"]["events"],
            json!([{"tool": "list_files", "status": "succeeded", "durationMs": 8, "ageSeconds": 1}])
        );
        assert!(app.snapshot["requests"].is_null());
        let stale = Instant::now() - SECURE_SNAPSHOT_TTL - Duration::from_secs(1);
        app.apply_secure_observation(SecureObservation {
            services: active,
            recent_poll_timeout: None,
            activity: Some((stats.clone(), stale)),
        });
        assert!(app.snapshot["secureActivity"].is_null());
        app.apply_secure_observation(SecureObservation {
            services: SecureServices::Isolated { worker_pid: None },
            recent_poll_timeout: None,
            activity: Some((stats, Instant::now())),
        });
        assert!(app.snapshot["secureActivity"].is_null());
    }

    #[test]
    fn pairing_slot_is_safe_and_matches_terminal_coordinates() {
        let mut state = State::default();
        let Effect::RefreshConnection(id) = state.key('c') else {
            panic!("opening C must refresh connection")
        };
        state.connection_finished(id, true);
        let snapshot = json!({
            "webUrl": "https://owner.example.ts.net/mcp",
            "pendingApprovals": 0,
            "canPairWeb": true,
            "pairingExpiresInSeconds": 540,
            "pairingRevealed": true
        });
        let code = "00112233445566778899aabbccddeeff";
        assert!(valid_pairing_code(code));
        assert!(!valid_pairing_code("\x1b[20;20H778899aabbccddeeff001122"));
        for (width, height) in [
            (118, 28),
            (80, 24),
            (54, 20),
            (46, 11),
            (46, 12),
            (46, 17),
            (46, 18),
        ] {
            let frame = render(&state, &snapshot, width, height);
            let slot = frame.pairing_slot.expect("reserved code slot");
            let row = &frame.rows[slot.y - 1];
            let prefix = row.chars().take(slot.x - 1).collect::<String>();
            assert!(
                prefix.ends_with("Code: ")
                    || (prefix.ends_with("│ ") && frame.rows[slot.y - 2].contains("PAIRING CODE"))
            );
            assert_eq!(
                row.chars()
                    .skip(slot.x - 1)
                    .take(code.len())
                    .collect::<String>(),
                " ".repeat(code.len()),
            );
            assert!(!format!("{frame:?}").contains(code));
            let mut typed = Vec::new();
            write_pairing_code(&mut typed, slot, code, false).unwrap();
            assert_eq!(
                typed,
                format!("\x1b[{};{}H{code}", slot.y, slot.x).as_bytes()
            );
            assert_eq!(
                dispatch_input(&mut state, &frame, Input::Key('v')),
                Effect::ToggleReveal(id),
            );
        }
    }
}

#[derive(Default)]
struct SecureObservation {
    services: SecureServices,
    recent_poll_timeout: Option<(u64, Instant)>,
    activity: Option<(Value, Instant)>,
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

fn secure_activity_fields(input: &Value) -> Option<Value> {
    let mut fields = serde_json::Map::new();
    for key in [
        "requests",
        "succeeded",
        "failed",
        "blocked",
        "interrupted",
        "active",
    ] {
        fields.insert(key.into(), json!(input[key].as_u64()?));
    }
    fields.insert(
        "averageDurationMs".into(),
        json!(input["averageDurationMs"].as_u64()),
    );
    if let Some(calls) = input["toolCalls"].as_object().filter(|calls| {
        calls.len() <= isolated_web_tool_ids().len()
            && calls.iter().all(|(tool, count)| {
                isolated_web_tool_ids().contains(&tool.as_str()) && count.as_u64().is_some()
            })
    }) {
        fields.insert("toolCalls".into(), Value::Object(calls.clone()));
    }
    if let Some(events) = input["events"]
        .as_array()
        .filter(|events| events.len() <= 8)
    {
        let events = events
            .iter()
            .filter_map(|event| {
                let tool = event["tool"].as_str()?;
                let status = event["status"].as_str()?;
                if event.as_object()?.len() != 4
                    || !isolated_web_tool_ids().contains(&tool)
                    || !matches!(status, "succeeded" | "blocked" | "failed" | "interrupted")
                {
                    return None;
                }
                Some(json!({
                    "tool": tool,
                    "status": status,
                    "durationMs": event["durationMs"].as_u64()?,
                    "ageSeconds": event["ageSeconds"].as_u64()?,
                }))
            })
            .collect();
        fields.insert("events".into(), Value::Array(events));
    }
    Some(Value::Object(fields))
}

enum EngineEvent {
    Probe(
        Result<(ManagedDaemon, Option<Value>, tunnel::FunnelObservation), RestartError>,
        Box<SecureObservation>,
    ),
    Restart(Result<(), RestartError>),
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
    snapshot: Value,
    state: State,
    web_state: Option<&'a Path>,
    secure_state: Option<&'a Path>,
    secure_activity_observed: Option<Instant>,
    connection: Option<Connection>,
    approval_index: Option<usize>,
    painted_approval: Option<(String, u64)>,
    painted_connection: Option<(u64, Option<Connection>)>,
    pairing: Option<OwnerPairing>,
    pairing_revealed: bool,
    pairing_intent: Option<PairingIntent>,
    painted_pairing: Option<u64>,
    probe_epoch: u64,
    notice_until: Option<Instant>,
    engine_job: Option<Receiver<EngineEvent>>,
    probe_started: Option<Instant>,
    retired_probe: Option<Receiver<EngineEvent>>,
    discard_late_probe: bool,
    poll_timeout_observed: Option<(u64, Instant)>,
    next_probe: Instant,
    restart_queued: bool,
    restarting: bool,
    engine_attached: bool,
    managed_daemon: Option<ManagedDaemon>,
    restart_selected: Option<ManagedDaemon>,
    dashboard_started: Instant,
}

impl<'a> App<'a> {
    fn new(root: &Path, web_state: Option<&'a Path>, secure_state: Option<&'a Path>) -> Self {
        Self {
            snapshot: json!({
                "host": hostname(),
                "platform": format!("{} {}", std::env::consts::OS, if std::env::consts::ARCH == "x86_64" { "x64" } else { std::env::consts::ARCH }),
                "workspace": root.to_string_lossy(),
                "tunnelStatus": null,
                "engineProbeStale": false,
                "secureTunnelServiceActive": false,
                "daemonStatus": null,
                "canRestartEngine": false,
                "canStopTunnel": false,
                "registeredTools": local_tool_ids(),
                "webApprovalNote": "Native Web uses owner-approved OAuth.",
            }),
            state: State::default(),
            web_state,
            secure_state,
            secure_activity_observed: None,
            connection: None,
            approval_index: None,
            painted_approval: None,
            painted_connection: None,
            pairing: None,
            pairing_revealed: false,
            pairing_intent: None,
            painted_pairing: None,
            probe_epoch: 0,
            notice_until: None,
            engine_job: None,
            probe_started: None,
            retired_probe: None,
            discard_late_probe: false,
            poll_timeout_observed: None,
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
        self.snapshot["pendingApprovals"] = Value::Null;
        self.snapshot["webUrl"] = Value::Null;
        self.snapshot["approvalRows"] = json!([]);
        self.snapshot["canResolveApprovals"] = json!(false);
        self.snapshot["canCopyWebUrl"] = json!(false);
        self.snapshot["canPairWeb"] = json!(false);
        self.snapshot["webApprovalNote"] = Value::Null;
        if let Some(dir) = self.web_state {
            // Legacy explicit state view remains count-only. Only the verified
            // installed config may authorize mutations of the living issuer.
            self.connection = None;
            self.clear_pairing_context();
            if let Ok(requests) = owner_pending(dir) {
                self.snapshot["pendingApprovals"] = json!(requests.len());
            }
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
        self.render_connection_fields();
    }

    fn web_mutations_ready(&self) -> bool {
        self.engine_attached
            && self.snapshot["webListening"] == true
            && !self.restarting
            && !self.restart_queued
    }

    fn render_connection_fields(&mut self) {
        self.painted_approval = None;
        self.painted_pairing = None;
        if let Some(view) = &self.connection {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0);
            self.snapshot["webUrl"] = json!(view.resource());
            self.snapshot["pendingApprovals"] = json!(view.pending().len());
            self.snapshot["approvalRows"] = json!(view.pending().iter().map(|request|
                json!({"clientId":request.client_id, "scope":request.scope,
                       "redirectUri":request.redirect_uri, "workspace":request.workspace,
                       "capabilityCount":request.capabilities.len(), "capabilities":request.capabilities,
                       "requestRef":request.id.chars().rev().take(8).collect::<Vec<_>>().into_iter().rev().collect::<String>(),
                       "expiresInSeconds":request.expires_at.saturating_sub(now)}))
                .collect::<Vec<_>>());
            self.snapshot["approvalIndex"] = json!(self.approval_index);
            self.snapshot["canResolveApprovals"] =
                json!(self.web_mutations_ready() && self.approval_index.is_some());
            self.snapshot["canPairWeb"] = json!(self.web_mutations_ready());
            self.snapshot["canCopyWebUrl"] = json!(Path::new("/usr/bin/wl-copy").is_file());
        }
    }

    fn clear_pairing(&mut self) {
        self.pairing = None;
        self.pairing_revealed = false;
        self.painted_pairing = None;
        self.snapshot["pairingExpiresInSeconds"] = Value::Null;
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
                if self.snapshot["canCopyWebUrl"] != true {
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
        if self.snapshot["canResolveApprovals"] != true
            || !self.engine_attached
            || self.snapshot["webListening"] != true
            || self.restart_queued
            || self.restarting
        {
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
        if self.snapshot["canCopyWebUrl"] != true {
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
            "tunnelStatus",
            "engineUptimeSeconds",
            "toolCalls",
            "events",
            "canPairWeb",
        ] {
            self.snapshot[key] = Value::Null;
        }
    }

    fn apply_secure_observation(&mut self, secure: SecureObservation) {
        self.poll_timeout_observed = secure
            .recent_poll_timeout
            .filter(|_| matches!(secure.services, SecureServices::Isolated { .. }));
        self.update_poll_timeout_age();
        self.snapshot["secureTunnelServiceActive"] =
            json!(secure.services != SecureServices::Unverified);
        self.snapshot["secureTunnelMode"] = match secure.services {
            SecureServices::Unverified => Value::Null,
            SecureServices::Canary => json!("canary"),
            SecureServices::Isolated { .. } => json!("isolated"),
        };
        let worker_active = matches!(
            secure.services,
            SecureServices::Isolated {
                worker_pid: Some(_)
            }
        );
        self.snapshot["secureTunnelWorkerActive"] = json!(worker_active);
        if let Some((activity, observed)) = secure
            .activity
            .filter(|(_, timestamp)| worker_active && timestamp.elapsed() <= SECURE_SNAPSHOT_TTL)
        {
            self.snapshot["secureActivity"] =
                secure_activity_fields(&activity).unwrap_or(Value::Null);
            self.secure_activity_observed = Some(observed);
        } else {
            self.snapshot["secureActivity"] = Value::Null;
            self.secure_activity_observed = None;
        }
    }

    fn update_poll_timeout_age(&mut self) {
        // The age belongs to one verified supervisor generation, not to an
        // arbitrary process that happens to have the same unit name.
        let age = self
            .poll_timeout_observed
            .map(|(age, since)| age.saturating_add(since.elapsed().as_secs()))
            .filter(|&age| age <= 300);
        self.snapshot["securePollTimeoutAgeSeconds"] = json!(age);
    }

    fn expire_stalled_probe(&mut self) -> bool {
        // Only retire read-only probes. A manager restart whose outcome is
        // uncertain is never replayed, killed, or converted into another one.
        if self
            .retired_probe
            .as_ref()
            .is_some_and(|rx| !matches!(rx.try_recv(), Err(TryRecvError::Empty)))
        {
            self.retired_probe = None;
        }
        if self.restarting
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
            self.managed_daemon = None;
            self.restart_selected = None;
            self.restart_queued = false;
            self.engine_attached = false;
            self.clear_activity();
            self.apply_secure_observation(SecureObservation::default());
            self.snapshot["engineProbeStale"] = json!(true);
            self.snapshot["daemonStatus"] = json!("unverified");
            self.snapshot["tunnelStatus"] = json!("unverified");
            self.snapshot["canRestartEngine"] = json!(false);
            self.snapshot["canResolveApprovals"] = json!(false);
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

    fn start_probe(&mut self) {
        if self.engine_job.is_some() {
            return;
        }
        self.probe_started = Some(Instant::now());
        self.discard_late_probe = false;
        self.probe_epoch = self.probe_epoch.saturating_add(1);
        let (tx, rx) = mpsc::channel();
        self.engine_job = Some(rx);
        let secure_state = self.secure_state.map(Path::to_path_buf);
        std::thread::spawn(move || {
            let (services, poll_timeout_age) = lifecycle::observe_secure_diagnostic();
            let recent_poll_timeout = poll_timeout_age.map(|age| (age, Instant::now()));
            let activity = secure_activity_source(
                services,
                secure_state.as_deref(),
                yesko_mcp::daemon::discover_secure_activity_state,
            )
            .and_then(|(pid, state)| {
                yesko_mcp::daemon::secure_activity_snapshot(&state, pid)
                    .ok()
                    .map(|value| (value, Instant::now()))
            });
            let probe = lifecycle::probe_managed().map(|daemon| {
                let activity = yesko_mcp::daemon::default_socket()
                    .and_then(|socket| yesko_mcp::daemon::activity_snapshot(&socket, daemon.pid))
                    .ok();
                let tunnel = if activity.as_ref().is_some_and(|v| v["webListening"] == true) {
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
            let _ = tx.send(EngineEvent::Probe(
                probe,
                Box::new(SecureObservation {
                    services,
                    recent_poll_timeout,
                    activity,
                }),
            ));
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
            self.painted_approval = None;
            self.snapshot["canResolveApprovals"] = json!(false);
            self.snapshot["tunnelStatus"] = Value::Null;
            return;
        }
        let Some(selected) = self.restart_selected.take() else {
            return;
        };
        self.restart_queued = false;
        self.painted_approval = None;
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
        let newly_stale = self.expire_stalled_probe();
        let pending = self.engine_job.as_ref().map(Receiver::try_recv);
        match pending {
            Some(Ok(event)) => {
                self.engine_job = None;
                self.probe_started = None;
                if std::mem::take(&mut self.discard_late_probe) {
                    self.next_probe = Instant::now();
                    return true;
                }
                if matches!(&event, EngineEvent::Probe(..)) {
                    self.snapshot["engineProbeStale"] = json!(false);
                }
                self.next_probe = Instant::now() + ENGINE_PROBE_INTERVAL;
                if self
                    .pairing_intent
                    .as_ref()
                    .is_some_and(|intent| self.probe_epoch < intent.first_fresh_probe)
                {
                    self.next_probe = Instant::now();
                }
                match event {
                    EngineEvent::Probe(Ok((daemon, activity, observed_tunnel)), secure) => {
                        self.apply_secure_observation(*secure);
                        if self
                            .managed_daemon
                            .as_ref()
                            .is_some_and(|previous| previous != &daemon)
                        {
                            self.clear_pairing_context();
                        }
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
                        self.snapshot["tunnelStatus"] = json!(match observed_tunnel {
                            tunnel::FunnelObservation::Ready => "ready",
                            tunnel::FunnelObservation::NotVerified => "unverified",
                            tunnel::FunnelObservation::DiagnosticsUnavailable => "unavailable",
                        });
                        if self.state.page() == Page::Connection {
                            self.render_connection_fields();
                        }
                        if self.restart_queued {
                            self.begin_restart();
                        }
                    }
                    EngineEvent::Probe(Err(_), secure) => {
                        self.apply_secure_observation(*secure);
                        self.clear_pairing_context();
                        self.managed_daemon = None;
                        self.restart_selected = None;
                        if self.restart_queued {
                            self.notice("Restart not performed: managed Yesko engine unavailable.");
                        }
                        self.restart_queued = false;
                        self.engine_attached = false;
                        self.snapshot["daemonStatus"] = json!("unverified");
                        self.snapshot["canResolveApprovals"] = json!(false);
                        self.snapshot["canRestartEngine"] = json!(false);
                        self.clear_activity();
                        self.snapshot["tunnelStatus"] = json!("unverified");
                    }
                    EngineEvent::Restart(result) => {
                        self.clear_pairing_context();
                        self.managed_daemon = None;
                        self.restart_selected = None;
                        self.restarting = false;
                        self.restart_queued = false;
                        self.clear_activity();
                        self.snapshot["canRestartEngine"] = json!(false);
                        if result.is_ok() {
                            // The restart worker already verified a new ready
                            // Local socket. Web/tunnel and controls still need
                            // a fresh activity probe for that new generation.
                            self.snapshot["daemonStatus"] = json!("connected");
                            self.state = State::default();
                            self.dashboard_started = Instant::now();
                            self.notice(
                                "Yesko engine restarted and new Local connection verified.",
                            );
                        } else {
                            self.snapshot["daemonStatus"] = json!("unverified");
                            self.notice("Restart not confirmed. Check the managed Yesko service.");
                        }
                        self.next_probe = Instant::now();
                    }
                }
                true
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.probe_started = None;
                self.discard_late_probe = false;
                self.clear_pairing_context();
                self.engine_job = None;
                self.managed_daemon = None;
                self.restart_selected = None;
                self.restarting = false;
                self.restart_queued = false;
                self.engine_attached = false;
                self.painted_approval = None;
                self.snapshot["canResolveApprovals"] = json!(false);
                self.next_probe = Instant::now() + ENGINE_PROBE_INTERVAL;
                self.snapshot["daemonStatus"] = json!("unreachable");
                self.apply_secure_observation(SecureObservation::default());
                self.snapshot["canRestartEngine"] = json!(false);
                self.clear_activity();
                self.notice("Managed engine status unavailable.");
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
                self.snapshot["canPairWeb"] = json!(false);
                self.snapshot["canResolveApprovals"] = json!(false);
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
                    self.render_connection_fields();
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
                if unchanged
                    && self.connection.is_some()
                    && !self.restarting
                    && !self.restart_queued
                {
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
                        self.render_connection_fields();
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
            .notice_until
            .is_some_and(|until| Instant::now() >= until)
        {
            self.notice_until = None;
            self.snapshot["notice"] = Value::Null;
        }
        self.snapshot["uptimeSeconds"] = json!(self.dashboard_started.elapsed().as_secs());
        self.update_poll_timeout_age();
        if self
            .secure_activity_observed
            .is_some_and(|observed| observed.elapsed() > SECURE_SNAPSHOT_TTL)
        {
            self.snapshot["secureActivity"] = Value::Null;
            self.secure_activity_observed = None;
        }
        let expiry = self
            .pairing
            .as_ref()
            .and_then(|code| pairing_expiry(code.expires_at));
        if self.pairing.is_some() && expiry.is_none() {
            self.clear_pairing();
        }
        self.snapshot["pairingArming"] = json!(self.pairing_intent.is_some());
        self.snapshot["pairingRevealed"] = json!(self.pairing_revealed);
        self.snapshot["pairingExpiresInSeconds"] = if self.pairing_intent.is_none() {
            json!(expiry)
        } else {
            Value::Null
        };
        let (width, height) = screen_size();
        let frame = render(&self.state, &self.snapshot, width, height);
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

    loop {
        let now = Instant::now();
        let tick = now >= next_tick;
        dirty |= app.poll_engine();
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
            app.painted_approval = None;
            app.painted_pairing = None;
            // Input can be ready in this same poll. Old mouse coordinates
            // no longer identify a visible control after SIGWINCH.
            frame = Frame::default();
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
