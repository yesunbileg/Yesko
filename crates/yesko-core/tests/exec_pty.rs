#![cfg(target_os = "linux")]

use std::time::{Duration, Instant};
use yesko_core::exec::terminal::{Error, PtyManager, PtyState, TerminalEvent, TerminalInput};

fn until(mut check: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(5);
    while !check() {
        assert!(Instant::now() < end, "condition timed out");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|p| p.to_string()).collect()
}

#[test]
fn controlling_terminal_input_and_exit() {
    let manager = PtyManager::new(4096);
    let started = manager.start(&args(&["/bin/sh", "-c", "test -t 0 && test -t 1 && test -t 2 && test -r /dev/tty || exit 9; printf 'READY\\n'; read -r line; printf 'RESULT:%s\\n' \"$line\"; exit 7"]), None).unwrap();
    until(|| {
        String::from_utf8_lossy(&manager.read(&started.reference, 0, 4096).unwrap())
            .contains("READY")
    });
    assert_eq!(
        manager.write(&started.reference, "synthetic\n").unwrap(),
        10
    );
    until(|| manager.status(&started.reference).unwrap().output_complete);
    let status = manager.status(&started.reference).unwrap();
    assert_eq!(status.state, PtyState::Exited);
    assert_eq!(status.exit_code, Some(7));
    assert!(
        String::from_utf8_lossy(&manager.read(&started.reference, 0, 4096).unwrap())
            .contains("RESULT:synthetic")
    );
    assert!(matches!(
        manager.write(&started.reference, "x"),
        Err(Error::StaleReference)
    ));
}

#[test]
fn bounded_capture_still_drains_and_preserves_cursor() {
    let manager = PtyManager::new(16);
    let started = manager
        .start(
            &args(&[
                "/bin/sh",
                "-c",
                "printf '0123456789abcdefghijklmnopqrstuvwxyz'",
            ]),
            None,
        )
        .unwrap();
    until(|| manager.status(&started.reference).unwrap().output_complete);
    let status = manager.status(&started.reference).unwrap();
    assert_eq!(status.bytes, 16);
    assert!(status.truncated);
    assert_eq!(
        manager.read(&started.reference, 10, 100).unwrap(),
        b"abcdef"
    );
    assert!(manager
        .read(&started.reference, 16, 100)
        .unwrap()
        .is_empty());
    assert!(matches!(
        manager.read(&started.reference, 17, 1),
        Err(Error::InvalidParams(_))
    ));
}

#[test]
fn refuses_secret_prompt_and_oversized_input() {
    let manager = PtyManager::new(4096);
    let started = manager
        .start(
            &args(&["/bin/sh", "-c", "printf 'Password: '; read -r line"]),
            None,
        )
        .unwrap();
    until(|| manager.status(&started.reference).unwrap().bytes >= 10);
    assert!(matches!(
        manager.write(&started.reference, "synthetic\n"),
        Err(Error::PermissionRequired(_))
    ));
    assert!(matches!(
        manager.write(&started.reference, &"é".repeat(4097)),
        Err(Error::InvalidParams(_))
    ));
    assert_eq!(
        manager.stop(&started.reference).unwrap().state,
        PtyState::Exited
    );
}

#[test]
fn stop_escalates_and_stale_refs_are_rejected() {
    let manager = PtyManager::new(4096);
    assert!(matches!(
        manager.status("unknown"),
        Err(Error::StaleReference)
    ));
    assert!(matches!(
        manager.start(&args(&["/usr/bin/sudo"]), None),
        Err(Error::PermissionRequired(_))
    ));
    assert!(matches!(
        manager.start(&[], None),
        Err(Error::InvalidParams(_))
    ));
    let started = manager
        .start(
            &args(&[
                "/bin/sh",
                "-c",
                "trap '' TERM; printf 'READY\\n'; while :; do sleep 1; done",
            ]),
            None,
        )
        .unwrap();
    until(|| manager.status(&started.reference).unwrap().bytes >= 5);
    assert_eq!(
        manager.stop(&started.reference).unwrap().exit_code,
        Some(-9)
    );
}

#[test]
fn fragmented_escape_sequences_and_unicode() {
    let mut parser = TerminalInput::default();
    assert_eq!(parser.feed("é"), vec![TerminalEvent::Key('é')]);
    assert!(parser.feed("\x1b[<0;12").is_empty());
    assert!(parser.waiting());
    assert_eq!(
        parser.feed(";4M"),
        vec![TerminalEvent::Mouse { x: 12, y: 4 }]
    );
    assert!(parser.feed("\x1b[<0;12;4m\x1b[A\x1bOP\x1bq").is_empty());
    assert!(parser.feed("\x1b").is_empty());
    assert_eq!(parser.flush(), vec![TerminalEvent::Key('\x1b')]);
    assert!(!parser.waiting());
}

#[test]
fn control_string_contents_do_not_become_shortcuts() {
    let mut parser = TerminalInput::default();
    assert!(parser.feed("\x1b]title q").is_empty());
    assert_eq!(parser.feed("\x07x"), vec![TerminalEvent::Key('x')]);
    assert!(parser.feed("\x1bPpayload q\x1b").is_empty());
    assert_eq!(parser.feed("\\z"), vec![TerminalEvent::Key('z')]);
}

#[test]
fn bracketed_paste_and_oversized_csi_are_not_shortcuts() {
    let mut parser = TerminalInput::default();
    assert!(parser.feed("\x1b[200~q\x1b[20").is_empty());
    assert_eq!(parser.feed("1~z"), vec![TerminalEvent::Key('z')]);
    assert!(parser.feed(&format!("\x1b[{}", "1".repeat(200))).is_empty());
    assert_eq!(parser.feed("Mx"), vec![TerminalEvent::Key('x')]);
}
