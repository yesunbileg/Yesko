use super::{
    consume_painted_approval, dispatch_input, render, valid_pairing_code, write_pairing_code, App,
    Effect, Engine, EngineEvent, EngineJob, Input, State,
};
use serde_json::json;
use std::path::Path;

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
fn worker_completion_or_disconnect_wakes_an_idle_terminal() {
    for report in [false, true] {
        let (tx, job) = EngineJob::channel().unwrap();
        let mut fd = job.poll_fd();
        // SAFETY: one writable descriptor owned by job for both polls.
        assert_eq!(unsafe { libc::poll(&mut fd, 1, 0) }, 0);
        if report {
            tx.send(EngineEvent::Restart(Ok(Default::default())))
                .unwrap();
        } else {
            drop(tx);
        }
        // SAFETY: the receiving descriptor is still owned by job.
        assert_eq!(unsafe { libc::poll(&mut fd, 1, 100) }, 1);
        assert_ne!(fd.revents & (libc::POLLIN | libc::POLLHUP), 0);
        assert_eq!(job.events.try_recv().is_ok(), report);
    }
}

#[test]
fn queued_restart_never_targets_a_replacement_daemon() {
    let mut app = App::new(Path::new("/"), None, None);
    let daemon = |generation: &str| super::ManagedDaemon {
        pid: 123,
        invocation_id: generation.into(),
    };
    app.engine = Engine::RestartQueued(daemon("selected"));
    app.apply_event(EngineEvent::Probe(
        Ok((
            daemon("replacement"),
            None,
            super::tunnel::FunnelObservation::NotVerified,
        )),
        Default::default(),
    ));
    assert!(app.engine_job.is_none());
    assert!(app.engine.can_restart());
    assert!(!app.engine.restart_pending());
    assert!(!app.engine.web_ready());
    assert!(app.snapshot()["notice"]
        .as_str()
        .unwrap()
        .contains("changed"));
}

#[test]
fn failed_native_probe_is_not_evidence_that_tailscale_is_unmanaged() {
    let mut app = App::new(Path::new("/"), None, None);
    let (tx, rx) = EngineJob::channel().unwrap();
    app.engine_job = Some(rx);
    tx.send(EngineEvent::Probe(
        Err(super::RestartError::NotReady),
        Default::default(),
    ))
    .unwrap();
    assert!(app.poll_engine());
    assert_eq!(app.snapshot()["tunnelStatus"], "unverified");
}

#[test]
fn stalled_read_only_probe_invalidates_actions_and_never_replays_restart() {
    use super::{ManagedDaemon, ROUTE_PROBE_DEADLINE};
    use std::time::{Duration, Instant};
    let mut app = App::new(Path::new("/"), None, None);
    let (tx, rx) = EngineJob::channel().unwrap();
    app.engine_job = Some(rx);
    app.probe_started = Some(Instant::now() - ROUTE_PROBE_DEADLINE - Duration::from_secs(1));
    app.engine = Engine::RestartQueued(ManagedDaemon {
        pid: 123,
        invocation_id: "test".into(),
    });
    app.secure.services = super::SecureServices::Canary;
    assert!(app.poll_engine());
    assert_eq!(app.snapshot()["engineProbeStale"], true);
    assert_eq!(app.snapshot()["canResolveApprovals"], false);
    assert_eq!(app.snapshot()["canRestartEngine"], false);
    assert_ne!(app.snapshot()["tunnelStatus"], "ready");
    assert_ne!(app.snapshot()["daemonStatus"], "connected");
    assert!(!app.engine.can_restart() && !app.engine.restart_pending());
    assert_eq!(app.snapshot()["secureTunnelServiceActive"], false);
    assert!(app.engine_job.is_none() && app.retired_probe.is_some());
    // Late jobs do not repaint old data, nor start a waiting restart.
    tx.send(EngineEvent::Probe(
        Err(super::RestartError::NotReady),
        Default::default(),
    ))
    .unwrap();
    assert!(!app.poll_engine());
    assert!(app.retired_probe.is_none());
    assert_eq!(app.snapshot()["engineProbeStale"], true);
    // A different, fresh observation replaces the stale state.
    let (fresh, rx) = EngineJob::channel().unwrap();
    app.engine_job = Some(rx);
    app.probe_started = Some(Instant::now());
    fresh
        .send(EngineEvent::Probe(
            Err(super::RestartError::NotReady),
            Default::default(),
        ))
        .unwrap();
    assert!(app.poll_engine());
    assert_eq!(app.snapshot()["engineProbeStale"], false);
    assert!(!app.engine.restart_pending());
}

#[test]
fn two_wedged_reads_do_not_spawn_more_jobs_or_cancel_a_restart() {
    use super::ROUTE_PROBE_DEADLINE;
    use std::time::Instant;
    let mut app = App::new(Path::new("/"), None, None);
    let (_old, old_rx) = EngineJob::channel().unwrap();
    app.retired_probe = Some(old_rx);
    let (current, rx) = EngineJob::channel().unwrap();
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
    assert_eq!(app.snapshot()["engineProbeStale"], true);
    app.engine = Engine::Restarting;
    let (_manager, rx) = EngineJob::channel().unwrap();
    app.engine_job = Some(rx);
    app.probe_started = Some(Instant::now() - ROUTE_PROBE_DEADLINE);
    assert!(!app.expire_stalled_probe());
    assert!(app.engine.restart_pending() && app.engine_job.is_some());
}

#[test]
fn recent_timeout_isolated_only_and_expires_without_posing_as_success() {
    use super::{SecureObservation, SecureServices};
    use std::time::{Duration, Instant};
    let mut app = App::new(Path::new("/"), None, None);
    app.secure = SecureObservation {
        services: SecureServices::Isolated { worker_pid: None },
        recent_poll_timeout: Some((23, Instant::now())),
        activity: None,
    };
    assert_eq!(app.snapshot()["securePollTimeoutAgeSeconds"], 23);
    app.secure.recent_poll_timeout = Some((299, Instant::now() - Duration::from_secs(2)));
    assert!(app.snapshot()["securePollTimeoutAgeSeconds"].is_null());
    app.secure = SecureObservation {
        services: SecureServices::Canary,
        recent_poll_timeout: Some((0, Instant::now())),
        activity: None,
    };
    assert!(app.snapshot()["securePollTimeoutAgeSeconds"].is_null());
}

#[test]
fn restart_clears_stale_tunnel_readiness_until_a_fresh_probe() {
    // Use a pending, in-process verification job: no service or socket
    // operation is needed to exercise dashboard state during a restart.
    let mut app = App::new(Path::new("/"), None, None);
    app.engine = Engine::Online {
        daemon: super::ManagedDaemon {
            pid: 101,
            invocation_id: "a".into(),
        },
        activity: Some(json!({"webListening":true}).into()),
        tunnel: super::tunnel::FunnelObservation::Ready,
    };
    assert!(app.engine.web_ready());
    let (tx, rx) = EngineJob::channel().unwrap();
    app.engine_job = Some(rx);

    app.begin_restart();
    assert!(matches!(app.engine, Engine::RestartQueued(_)));
    assert!(!app.engine.web_ready());
    assert_eq!(app.snapshot()["canRestartEngine"], false);
    assert_ne!(app.snapshot()["tunnelStatus"], "ready");

    app.engine = Engine::Restarting;
    tx.send(EngineEvent::Restart(Ok(Default::default())))
        .unwrap();
    assert!(app.poll_engine());
    assert_ne!(app.snapshot()["tunnelStatus"], "ready");
    assert!(app.snapshot()["webListening"].is_null());
    assert_eq!(app.snapshot()["daemonStatus"], "connected");
    assert_eq!(app.snapshot()["canRestartEngine"], false);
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
        let (tx, rx) = EngineJob::channel().unwrap();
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
        assert_eq!(app.snapshot()["daemonStatus"], "unverified");
        assert_eq!(app.snapshot()["tunnelStatus"], "unverified");
        assert_eq!(
            app.snapshot()["secureTunnelServiceActive"],
            services != SecureServices::Unverified
        );
        assert!(app.snapshot()["secureActivity"].is_null());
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
    app.secure = SecureObservation {
        services: active,
        recent_poll_timeout: None,
        activity: Some((stats.clone(), Instant::now())),
    };
    assert_eq!(app.snapshot()["secureActivity"]["requests"], 8);
    assert!(app.snapshot()["secureActivity"]["private"].is_null());
    assert_eq!(
        app.snapshot()["secureActivity"]["toolCalls"]["list_files"],
        8
    );
    assert_eq!(
        app.snapshot()["secureActivity"]["events"],
        json!([{"tool": "list_files", "status": "succeeded", "durationMs": 8, "ageSeconds": 1}])
    );
    assert!(app.snapshot()["requests"].is_null());
    let stale = Instant::now() - SECURE_SNAPSHOT_TTL - Duration::from_secs(1);
    app.secure = SecureObservation {
        services: active,
        recent_poll_timeout: None,
        activity: Some((stats.clone(), stale)),
    };
    assert!(app.snapshot()["secureActivity"].is_null());
    app.secure = SecureObservation {
        services: SecureServices::Isolated { worker_pid: None },
        recent_poll_timeout: None,
        activity: Some((stats, Instant::now())),
    };
    assert!(app.snapshot()["secureActivity"].is_null());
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

#[test]
fn only_a_verified_boolean_listener_can_enable_web_actions() {
    let mut app = App::new(Path::new("/"), None, None);
    for listening in [
        json!(true),
        json!("true"),
        json!(1),
        json!(false),
        json!(null),
    ] {
        let activity = json!({
            "webListening": listening, "requests": 42, "uptimeSeconds": 8,
            "canResolveApprovals": true, "canPairWeb": true, "private": "secret"
        });
        app.apply_event(EngineEvent::Probe(
            Ok((
                super::ManagedDaemon {
                    pid: 123,
                    invocation_id: "active".into(),
                },
                Some(activity.into()),
                super::tunnel::FunnelObservation::NotVerified,
            )),
            Default::default(),
        ));
        assert_eq!(app.engine.web_ready(), listening == true);
        let view = app.snapshot();
        assert_eq!(view["webListening"], app.engine.web_ready());
        assert_eq!(view["requests"], 42);
        assert_eq!(view["engineUptimeSeconds"], 8);
        assert!(view["private"].is_null());
        // No installed issuer has been reviewed.
        assert_eq!(view["canResolveApprovals"], false);
        assert_eq!(view["canPairWeb"], false);
    }
}

#[test]
fn restart_keeps_navigation_without_retaining_connection_actions() {
    use crate::tui::Page;
    let mut app = App::new(Path::new("/"), None, None);
    app.state.key('d');
    app.state.key('\t');
    app.apply_event(EngineEvent::Restart(Ok(Default::default())));
    assert_eq!(app.state.page(), Page::Tools);
    assert_eq!(app.state.page_offset(), 1);
    let Effect::RefreshConnection(old) = app.state.key('c') else {
        panic!()
    };
    app.state.connection_finished(old, true);
    app.apply_event(EngineEvent::Restart(Ok(Default::default())));
    assert_eq!(app.state.page(), Page::Connection);
    assert!(!app.state.connection_available());
    assert_eq!(app.state.connection_finished(old, true), Effect::None);
}
