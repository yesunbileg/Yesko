use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use yesko_core::exec::{
    run, run_framed, Capture, CommandSpec, Outcome, OutputBudget, Profile, FRAMED_MAX_INPUT_BYTES,
    WORKSPACE_MAX_BYTES,
};

fn spec(args: &[&str]) -> CommandSpec {
    let mut s = CommandSpec::new("/bin/sh", Profile::Workspace);
    s.args = args.iter().map(|x| (*x).into()).collect();
    s.timeout = Duration::from_secs(2);
    s
}

#[test]
fn exact_budget_and_drain_accounting() {
    let mut b = OutputBudget::new(5, Some(2));
    assert_eq!(b.take(b"a\n"), b"a\n");
    assert_eq!(b.take(b"bc\n"), b"bc\n");
    assert!(!b.truncated());
    assert_eq!(b.take(b"x"), b"");
    assert!(b.truncated());
    assert_eq!(b.total_bytes(), 6);
    assert_eq!(b.dropped_bytes(), 1);
}

#[test]
fn line_limit_drops_fragment_and_stays_truncated() {
    let mut b = OutputBudget::new(100, Some(2));
    assert_eq!(b.take(b"one\ntwo\nthree"), b"one\ntwo\n");
    assert_eq!(b.take(b"more"), b"");
    assert_eq!(b.dropped_bytes(), 9);
}

#[test]
fn direct_arguments_and_separate_streams() {
    let mut s = CommandSpec::new("/usr/bin/printf", Profile::Workspace);
    s.args = vec!["%s".into(), "$(echo unsafe); *".into()];
    let r = run(&s, &AtomicBool::new(false)).unwrap();
    assert_eq!(r.stdout, b"$(echo unsafe); *");
    let r = run(
        &spec(&["-c", "printf out; printf err >&2; exit 7"]),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(r.stdout, b"out");
    assert_eq!(r.stderr, b"err");
    assert_eq!(r.code, Some(7));
    assert_eq!(r.outcome, Outcome::Failed);
}

#[test]
fn merged_output_preserves_sequential_writes_and_accepted_exit() {
    let mut s = spec(&["-c", "printf a; printf b >&2; printf c; exit 7"]);
    s.profile = Profile::Omni;
    s.accepted = vec![7];
    let r = run(&s, &AtomicBool::new(false)).unwrap();
    assert_eq!(r.stdout, b"abc");
    assert!(r.stderr.is_empty());
    assert_eq!(r.outcome, Outcome::Ok);
    assert_eq!(r.complete_output().unwrap(), b"abc");
}

#[test]
fn flood_drains_both_streams_after_limit() {
    let s = spec(&[
        "-c",
        "head -c 200000 /dev/zero; head -c 200000 /dev/zero >&2",
    ]);
    let r = run(&s, &AtomicBool::new(false)).unwrap();
    assert_eq!(r.outcome, Outcome::Ok);
    assert_eq!(r.stdout.len() + r.stderr.len(), 32768);
    assert_eq!(r.total_bytes, 400000);
    assert!(r.truncated);
    assert!(r.complete_output().is_err());
}

#[test]
fn pre_cancel_never_spawns() {
    let r = run(&spec(&["-c", "exit 7"]), &AtomicBool::new(true)).unwrap();
    assert_eq!(r.outcome, Outcome::Cancelled);
    assert_eq!(r.pid, None);
    assert!(!r.may_have_partially_completed);
}

#[test]
fn timeout_terminates_in_group_descendants() {
    let mut s = spec(&["-c", "trap '' TERM; sleep 30 & wait"]);
    s.timeout = Duration::from_millis(100);
    let r = run(&s, &AtomicBool::new(false)).unwrap();
    assert_eq!(r.outcome, Outcome::Timeout);
    assert!(r.may_have_partially_completed);
    assert!(!r.still_running);
}

#[test]
fn live_cancel_and_root_escape() {
    let cancel = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(100));
            cancel.store(true, Ordering::Release);
        });
        let r = run(&spec(&["-c", "sleep 30"]), &cancel).unwrap();
        assert_eq!(r.outcome, Outcome::Cancelled);
    });
    let mut s = spec(&["-c", "exit 0"]);
    s.root = Some("/proc".into());
    s.cwd = Some("/tmp".into());
    assert!(run(&s, &AtomicBool::new(false)).is_err());
}

#[test]
fn capture_profiles() {
    assert_eq!(Profile::Workspace.capture(), Capture::Separate);
    assert_eq!(Profile::Omni.capture(), Capture::Merged);
    assert!(run(
        &CommandSpec::new("/no-such-t1-06-executable", Profile::Workspace),
        &AtomicBool::new(false)
    )
    .is_err());
}

#[test]
fn omni_truncation_refuses_complete_output() {
    let mut s = spec(&["-c", "head -c 100001 /dev/zero"]);
    s.profile = Profile::Omni;
    let r = run(&s, &AtomicBool::new(false)).unwrap();
    assert_eq!(r.stdout.len(), 100000);
    assert_eq!(r.dropped_bytes, 1);
    assert!(r.truncated);
    assert!(r.complete_output().is_err());
}

fn framed_spec(program: &str, args: &[&str]) -> CommandSpec {
    let mut command = CommandSpec::new(program, Profile::Workspace);
    command.args = args.iter().map(|value| (*value).into()).collect();
    command.root = Some(std::env::current_dir().unwrap().canonicalize().unwrap());
    command.timeout = Duration::from_secs(3);
    command
}

#[test]
fn framed_echoes_raw_stdin_and_reports_child_identity() {
    let input = b"-literal prompt\n\0\xff";
    let frame = run_framed(
        &framed_spec("/bin/cat", &[]),
        input,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(frame.command.outcome, Outcome::Ok);
    assert_eq!(frame.command.stdout, input);
    assert!(frame.command.stderr.is_empty());
    assert_eq!(frame.stdin_bytes_sent, input.len());
    let child = frame.child_identity.unwrap();
    assert_eq!(Some(child.pid), frame.command.pid);
    assert_eq!(child.pid, child.pgid);
    assert!(child.start_ticks > 0);
    assert_ne!(child.boot_id, [0; 16]);
}

#[test]
fn framed_stderr_flood_does_not_consume_stdout_budget() {
    let frame = run_framed(
        &framed_spec(
            "/bin/sh",
            &[
                "-c",
                "/bin/head -c 40000 /dev/zero >&2; /bin/head -c 40000 /dev/zero; /bin/cat >/dev/null",
            ],
        ),
        b"input",
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(frame.command.outcome, Outcome::Ok);
    assert_eq!(frame.command.stdout.len(), WORKSPACE_MAX_BYTES);
    assert_eq!(frame.command.stderr.len(), WORKSPACE_MAX_BYTES);
    assert_eq!(frame.command.total_bytes, 80_000);
    assert_eq!(
        frame.command.dropped_bytes,
        80_000 - 2 * WORKSPACE_MAX_BYTES
    );
    assert!(frame.command.truncated);
    assert_eq!(frame.stdin_bytes_sent, 5);
}

#[test]
fn framed_nonreading_child_still_times_out() {
    let mut command = framed_spec("/bin/sleep", &["30"]);
    command.timeout = Duration::from_millis(100);
    let frame = run_framed(
        &command,
        &[0; FRAMED_MAX_INPUT_BYTES],
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(frame.command.outcome, Outcome::Timeout);
    assert!(!frame.command.still_running);
    assert!(frame.child_identity.is_some());
}

#[test]
fn framed_rejects_unscoped_or_oversize_input_and_honors_precancel() {
    let mut command = framed_spec("/bin/cat", &[]);
    let stopped = AtomicBool::new(true);
    let frame = run_framed(&command, b"unused", &stopped).unwrap();
    assert_eq!(frame.command.outcome, Outcome::Cancelled);
    assert!(frame.child_identity.is_none());
    assert_eq!(frame.stdin_bytes_sent, 0);
    let cancel = AtomicBool::new(false);
    let too_large = [0; FRAMED_MAX_INPUT_BYTES + 1];
    assert!(run_framed(&command, &too_large, &cancel).is_err());
    command.root = None;
    assert!(run_framed(&command, b"input", &cancel).is_err());
    command.root = Some("/".into());
    assert!(run_framed(&command, b"input", &cancel).is_err());
    command.root = Some(std::env::current_dir().unwrap());
    command.program = "cat".into();
    assert!(run_framed(&command, b"input", &cancel).is_err());
}

#[test]
fn long_output_keeps_the_end_of_both_streams() {
    let result = yesko_core::exec::command::run(
        &spec(&["-c", "seq 1 20000; echo LAST-ERROR >&2"]),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert!(result.truncated);
    assert!(result.stdout_tail.ends_with(b"20000\n"));
    assert!([&result.stderr, &result.stderr_tail]
        .iter()
        .any(|s| s.ends_with(b"LAST-ERROR\n")));
}
