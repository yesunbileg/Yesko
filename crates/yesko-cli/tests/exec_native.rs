use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};
use yesko_core::exec::{native_worker::*, Recovery, Status, Supervisor};
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("yesko-native-{}-{}", std::process::id(), {
            static C: AtomicU64 = AtomicU64::new(0);
            C.fetch_add(1, Ordering::Relaxed)
        }));
        let _ = fs::remove_dir_all(&p);
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn reopen_supervisor(root: &std::path::Path) -> Supervisor {
    for _ in 0..20 {
        match Supervisor::open(root) {
            Ok(s) => return s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(e) => panic!("{e}"),
        }
    }
    Supervisor::open(root).unwrap()
}
fn helper() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_Yesko"))
}
#[test]
fn real_worker_output_and_exit() {
    let t = Temp::new();
    let mut s = Supervisor::open(&t.0).unwrap();
    let (r, c) = launch(
        &mut s,
        &helper(),
        std::path::Path::new("/tmp"),
        "/bin/sh",
        &["-c".into(), "printf abc; printf def >&2; exit 7".into()],
        &"a".repeat(64),
        Some("real-1"),
    )
    .unwrap();
    let mut c = c.unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while !poll(&mut s, &r.job.id, &mut c).unwrap() {
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(s.job(&r.job.id).unwrap().status, Status::Failed);
    assert_eq!(s.job(&r.job.id).unwrap().exit_code, Some(7));
    let p = output(&s, &r.job.id, 0, 3).unwrap();
    assert_eq!(p.total, 6);
    assert_eq!(p.next_offset, 3);
    assert_eq!(output(&s, &r.job.id, 3, 3).unwrap().data.len(), 3);
    assert!(output(&s, &r.job.id, 0, 16385).is_err());
}
#[test]
fn stale_identity_does_not_signal() {
    let t = Temp::new();
    let mut s = Supervisor::open(&t.0).unwrap();
    let (r, c) = launch(
        &mut s,
        &helper(),
        std::path::Path::new("/tmp"),
        "/bin/sleep",
        &["30".into()],
        &"b".repeat(64),
        None,
    )
    .unwrap();
    let mut c = c.unwrap();
    let i = s.job(&r.job.id).unwrap().identity.unwrap();
    let mut stale = i;
    stale.start_ticks += 1;
    assert_eq!(stop_identity(stale), Recovery::PidReused);
    assert!(c.try_wait().unwrap().is_none());
    let result = cancel(&mut s, &r.job.id).unwrap();
    let _ = c.wait();
    assert_eq!(result, Recovery::Stopped);
    assert_eq!(s.job(&r.job.id).unwrap().status, Status::Cancelled);
}
#[test]
fn closed_gate_never_launches() {
    let t = Temp::new();
    let mut s = Supervisor::open(&t.0).unwrap();
    let r = s.reserve(&"c".repeat(64), None).unwrap();
    let status = Command::new(helper())
        .args(["worker", "native"])
        .arg(&t.0)
        .arg(&r.job.id)
        .arg("/bin/true")
        .stdin(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
    assert!(!t.0.join(format!("{}.log", r.job.id)).exists());
}
#[test]
fn recovery_after_supervisor_drop() {
    let t = Temp::new();
    let mut s = Supervisor::open(&t.0).unwrap();
    let (r, c) = launch(
        &mut s,
        &helper(),
        std::path::Path::new("/tmp"),
        "/bin/sleep",
        &["30".into()],
        &"d".repeat(64),
        None,
    )
    .unwrap();
    let mut c = c.unwrap();
    drop(s);
    let mut s = reopen_supervisor(&t.0);
    let events = s.recover(stop_identity).unwrap();
    assert_eq!(events[0].outcome, Recovery::Stopped);
    let _ = c.wait();
    assert_eq!(s.job(&r.job.id).unwrap().status, Status::Interrupted);
    assert!(s.job(&r.job.id).unwrap().identity.is_none());
}
#[test]
fn output_cap_drains_child() {
    let t = Temp::new();
    let mut s = Supervisor::open(&t.0).unwrap();
    let (r, c) = launch(
        &mut s,
        &helper(),
        std::path::Path::new("/tmp"),
        "/bin/sh",
        &["-c".into(), "head -c 4194560 /dev/zero".into()],
        &"e".repeat(64),
        None,
    )
    .unwrap();
    let mut c = c.unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while !poll(&mut s, &r.job.id, &mut c).unwrap() {
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(s.job(&r.job.id).unwrap().status, Status::Succeeded);
    assert_eq!(output(&s, &r.job.id, 0, 16384).unwrap().total, LOG_CAP);
}
#[test]
fn retention_keeps_active_and_unresolved_jobs() {
    let t = Temp::new();
    let mut s = Supervisor::open(&t.0).unwrap();
    let expired = s.reserve(&"f".repeat(64), Some("expired")).unwrap().job.id;
    s.finish(&expired, Status::Failed, None).unwrap();
    let active = s.reserve(&"1".repeat(64), None).unwrap().job.id;
    let unresolved = s.reserve(&"2".repeat(64), None).unwrap().job.id;
    s.mark_running(
        &unresolved,
        yesko_core::exec::Identity {
            pid: 4567,
            pgid: 4567,
            start_ticks: 1,
            boot_id: [1; 16],
        },
    )
    .unwrap();
    s.finish(&unresolved, Status::Failed, None).unwrap();
    let now = std::time::SystemTime::now() + Duration::from_secs(86401);
    assert_eq!(s.prune_expired(now).unwrap(), vec![expired.clone()]);
    assert!(s.job(&expired).is_none());
    assert!(s.job(&active).is_some());
    assert!(s.job(&unresolved).is_some());
    drop(s);
    let mut s = reopen_supervisor(&t.0);
    s.recover(|_| Recovery::Retry).unwrap();
    assert!(!s.reserve(&"f".repeat(64), Some("expired")).unwrap().reused);
}
#[test]
fn sigkill_supervisor_restart_stops_real_orphan() {
    const FIXTURE_ROOT: &str = "YESKO_TEST_SUPERVISOR_ROOT";
    if let Some(root) = std::env::var_os(FIXTURE_ROOT) {
        test_supervisor(Path::new(&root));
    }
    let t = Temp::new();
    let mut daemon = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "sigkill_supervisor_restart_stops_real_orphan"])
        .env(FIXTURE_ROOT, &t.0)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let ready = t.0.join("ready");
    let until = Instant::now() + Duration::from_secs(8);
    while !ready.exists() && Instant::now() < until {
        thread::sleep(Duration::from_millis(20));
    }
    let _ = daemon.kill();
    let _ = daemon.wait();
    let mut s = Supervisor::open(&t.0).unwrap();
    let events = s.recover(stop_identity).unwrap();
    assert!(ready.exists(), "fixture did not launch before timeout");
    let raw = fs::read_to_string(ready).unwrap();
    let mut fields = raw.split_whitespace();
    let id = fields.next().unwrap();
    let child_pids: Vec<u32> = fields.map(|v| v.parse().unwrap()).collect();
    assert_eq!(child_pids.len(), 2);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome, Recovery::Stopped);
    assert_eq!(s.job(id).unwrap().status, Status::Interrupted);
    assert!(s.job(id).unwrap().identity.is_none());
    for pid in child_pids {
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
            assert!(
                matches!(
                    stat.rsplit_once(") ").unwrap().1.split_whitespace().next(),
                    Some("Z" | "X")
                ),
                "child still live"
            );
        }
    }
}

#[test]
fn daemon_reaps_and_retains_result_after_bridge_disconnect() {
    use yesko_core::exec::native_runtime::{LaunchSpec, Runtime};
    let t = Temp::new();
    let runtime = Runtime::open(&t.0, &helper()).unwrap();
    let client = runtime.client();
    let spec = LaunchSpec {
        cwd: std::path::Path::new("/tmp").into(),
        command: "/bin/sh".into(),
        args: vec!["-c".into(), "sleep 0.15; printf abcdef".into()],
        fingerprint: "8".repeat(64),
        request_id: Some("bridge-disconnect".into()),
    };
    let started = client.run_long_command(spec.clone()).unwrap();
    assert!(!started.reused);
    assert!(started.persistent);
    let id = started.job.id;
    drop(client);
    // No bridge request drives completion. Observe the synthetic fixture ledger.
    let record = t.0.join(format!("{id}.job"));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if fs::read_to_string(&record).unwrap().lines().nth(2) == Some("succeeded") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not reap independently"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let client = runtime.client();
    let reused = client.run_long_command(spec).unwrap();
    assert!(reused.reused);
    assert_eq!(reused.job.id, id);
    assert_eq!(reused.job.state, "completed");
    assert_eq!(reused.job.exit_code, Some(0));
    assert_eq!(reused.job.idle_seconds, None);
    let page = client.process_output(&id, 0, 3).unwrap();
    assert_eq!(page.output, "abc");
    assert_eq!(page.next_offset, Some(3));
    let page = client.process_output(&id, 3, 3).unwrap();
    assert_eq!(page.output, "def");
    assert_eq!(page.next_offset, None);
    assert_eq!(page.total_bytes, 6);
    assert!(!page.truncated);
    assert!(client.process_input(&id, "no input", true).is_err());
    assert!(client
        .process_sessions()
        .unwrap()
        .iter()
        .any(|j| j.id == id));
    assert!(runtime.shutdown().unwrap().unresolved_jobs.is_empty());
    assert!(client.job(&id).is_err());
}

#[test]
fn daemon_stop_all_preserves_interrupted_records() {
    use yesko_core::exec::native_runtime::{LaunchSpec, Runtime};
    let t = Temp::new();
    let runtime = Runtime::open(&t.0, &helper()).unwrap();
    let client = runtime.client();
    let spec = LaunchSpec {
        cwd: std::path::Path::new("/tmp").into(),
        command: "/bin/sleep".into(),
        args: vec!["30".into()],
        fingerprint: "9".repeat(64),
        request_id: None,
    };
    let id = client.run_long_command(spec).unwrap().job.id;
    let report = client.stop_all().unwrap();
    assert!(report.events.iter().any(|e| e.job_id == id));
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let job = client.job(&id).unwrap();
        assert_eq!(job.status, Status::Interrupted);
        if !job.running && !job.cleanup_pending {
            break;
        }
        assert!(Instant::now() < until, "cleanup remained pending");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(runtime.shutdown().unwrap().unresolved_jobs.is_empty());
    let mut s = Supervisor::open(&t.0).unwrap();
    assert!(s
        .recover(|_| panic!("cleaned process identity retained"))
        .unwrap()
        .is_empty());
    assert_eq!(s.job(&id).unwrap().status, Status::Interrupted);
}

#[test]
fn invalid_argv_does_not_consume_reservation() {
    let t = Temp::new();
    let mut s = Supervisor::open(&t.0).unwrap();
    assert!(launch(
        &mut s,
        &helper(),
        std::path::Path::new("/tmp"),
        "",
        &[],
        &"7".repeat(64),
        Some("invalid")
    )
    .is_err());
    assert_eq!(s.jobs().count(), 0);
}

fn wait_for_pty_output(
    client: &yesko_core::exec::native_runtime::Client,
    id: &str,
    marker: &str,
) -> String {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let page = client.process_output(id, 0, 16384).unwrap();
        if page.output.contains(marker) {
            return page.output;
        }
        assert!(page.job.running, "PTY exited before marker: {:?}", page);
        assert!(
            Instant::now() < deadline,
            "PTY marker not received: {:?}",
            page
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn interactive_terminal_input_and_bridge_reconnect() {
    use yesko_core::exec::{
        native_runtime::{InteractiveSpec, Runtime},
        JobKind,
    };
    let t = Temp::new();
    let runtime = Runtime::open(&t.0, &helper()).unwrap();
    let client = runtime.client();
    let started = client
        .process_start(InteractiveSpec {
            cwd: "/tmp".into(),
            command: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                concat!(
                    "test -t 0 && test -t 1 && test -t 2 || exit 91; ",
                    "stty size; stty -echo; printf 'READY\\n'; ",
                    "IFS= read -r text || exit 92; printf 'GOT:%s\\n' \"$text\"; ",
                    "printf 'STDERR\\n' >&2; exit 7"
                )
                .into(),
            ],
        })
        .unwrap();
    assert_eq!(started.job.kind, JobKind::Interactive);
    assert!(started.persistent && !started.reused);
    let id = started.job.id;
    let ready = wait_for_pty_output(&client, &id, "READY");
    assert!(ready.contains("50 160"));
    drop(client);
    let client = runtime.client();
    assert!(client.process_input(&id, "bad\0input", false).is_err());
    assert!(client.process_input(&id, &"x".repeat(4097), false).is_err());
    client.process_input(&id, "hello; literal", false).unwrap();
    client.process_input(&id, "", true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let page = client.process_output(&id, 0, 16384).unwrap();
        if !page.job.running {
            assert_eq!(page.job.status, Status::Failed);
            assert_eq!(page.job.exit_code, Some(7));
            assert!(page.output.contains("GOT:hello; literal"));
            assert!(page.output.contains("STDERR"));
            assert!(page.initial_pane.is_none());
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    assert!(client.process_input(&id, "late", true).is_err());
    assert!(runtime.shutdown().unwrap().unresolved_jobs.is_empty());
    let mut s = Supervisor::open(&t.0).unwrap();
    s.recover(|_| panic!("completed PTY retained an identity"))
        .unwrap();
    assert_eq!(s.job(&id).unwrap().kind, JobKind::Interactive);
}

#[test]
fn interactive_starts_are_distinct_and_stop_all_interrupts_both() {
    use yesko_core::exec::native_runtime::{InteractiveSpec, Runtime};
    let t = Temp::new();
    let runtime = Runtime::open(&t.0, &helper()).unwrap();
    let client = runtime.client();
    let spec = InteractiveSpec {
        cwd: "/tmp".into(),
        command: "/bin/sleep".into(),
        args: vec!["30".into()],
    };
    let a = client.process_start(spec.clone()).unwrap().job.id;
    let b = client.process_start(spec).unwrap().job.id;
    assert_ne!(a, b);
    let page = client.process_output(&a, 0, 16).unwrap();
    assert!(page.job.running);
    assert_eq!(page.total_bytes, 0);
    assert_eq!(page.initial_pane.as_deref(), Some(""));
    assert_eq!(page.job.idle_seconds, None);
    let report = client.stop_all().unwrap();
    assert!(report.events.iter().any(|e| e.job_id == a));
    assert!(report.events.iter().any(|e| e.job_id == b));
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let a = client.job(&a).unwrap();
        let b = client.job(&b).unwrap();
        assert_eq!(a.status, Status::Interrupted);
        assert_eq!(b.status, Status::Interrupted);
        if !a.running && !b.running && !a.cleanup_pending && !b.cleanup_pending {
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    assert!(runtime.shutdown().unwrap().unresolved_jobs.is_empty());
}

#[test]
fn interactive_interrupt_targets_foreground_not_anchor() {
    use yesko_core::exec::native_runtime::{InteractiveSpec, Runtime};
    let t = Temp::new();
    let runtime = Runtime::open(&t.0, &helper()).unwrap();
    let client = runtime.client();
    let id = client
        .process_start(InteractiveSpec {
            cwd: "/tmp".into(),
            command: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "stty isig intr '^C'; printf 'READY\\n'; exec /bin/sleep 30".into(),
            ],
        })
        .unwrap()
        .job
        .id;
    wait_for_pty_output(&client, &id, "READY");
    client.process_input(&id, "\u{3}", false).unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let job = client.job(&id).unwrap();
        if !job.running {
            assert_eq!(job.status, Status::Failed);
            assert_eq!(job.exit_code, Some(-2));
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    assert!(runtime.shutdown().unwrap().unresolved_jobs.is_empty());
}

#[test]
fn ledger_v1_long_and_v2_interactive_coexist_without_dedup() {
    use yesko_core::exec::JobKind;
    let t = Temp::new();
    let mut s = Supervisor::open(&t.0).unwrap();
    let a = s.reserve_interactive().unwrap().job.id;
    let b = s.reserve_interactive().unwrap().job.id;
    let long = s.reserve(&"0".repeat(64), None).unwrap();
    assert!(!long.reused);
    let long = long.job.id;
    assert_ne!(a, b);
    assert_ne!(a, long);
    assert!(fs::read_to_string(t.0.join(format!("{a}.job")))
        .unwrap()
        .starts_with("yesko-job-v2\n"));
    assert!(fs::read_to_string(t.0.join(format!("{long}.job")))
        .unwrap()
        .starts_with("yesko-job-v1\n"));
    assert_eq!(s.reserve(&"0".repeat(64), None).unwrap().job.id, long);
    drop(s);
    let mut s = reopen_supervisor(&t.0);
    s.recover(|_| panic!("queued records have no identity"))
        .unwrap();
    assert_eq!(s.job(&a).unwrap().kind, JobKind::Interactive);
    assert_eq!(s.job(&b).unwrap().kind, JobKind::Interactive);
    assert_eq!(s.job(&long).unwrap().kind, JobKind::LongCommand);
    assert_eq!(s.job(&a).unwrap().status, Status::Interrupted);
}

#[test]
fn interactive_gate_rejects_non_gate_packet() {
    use std::os::{fd::OwnedFd, unix::net::UnixDatagram};
    use std::process::Stdio;
    let t = Temp::new();
    let mut s = Supervisor::open(&t.0).unwrap();
    let r = s.reserve_interactive().unwrap();
    let (parent, worker) = UnixDatagram::pair().unwrap();
    let fd: OwnedFd = worker.into();
    let mut child = Command::new(helper())
        .args(["worker", "native"])
        .arg("--interactive-worker")
        .arg(&t.0)
        .arg(&r.job.id)
        .arg("/bin/true")
        .stdin(Stdio::from(fd))
        .spawn()
        .unwrap();
    assert_eq!(parent.send(b"not a gate").unwrap(), 10);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("invalid PTY gate did not exit");
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(!t.0.join(format!("{}.log", r.job.id)).exists());
}

// The worker merges stderr into stdout in the child, not in two
// independent reader threads. Sequential writes must keep their byte order.
#[test]
fn long_command_preserves_merged_stream_order() {
    use yesko_core::exec::native_runtime::{LaunchSpec, Runtime};
    let t = Temp::new();
    let runtime = Runtime::open(&t.0, &helper()).unwrap();
    let client = runtime.client();
    let id = client
        .run_long_command(LaunchSpec {
            cwd: "/tmp".into(),
            command: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "i=0; while [ $i -lt 100 ]; do printf A; printf B >&2; i=$((i+1)); done".into(),
            ],
            fingerprint: "4".repeat(64),
            request_id: None,
        })
        .unwrap()
        .job
        .id;
    let deadline = Instant::now() + Duration::from_secs(8);
    let page = loop {
        let p = client.process_output(&id, 0, 16384).unwrap();
        if !p.job.running || Instant::now() >= deadline {
            break p;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let report = runtime.shutdown().unwrap();
    assert!(report.unresolved_jobs.is_empty());
    assert!(!page.job.running);
    assert_eq!(page.job.status, Status::Succeeded);
    assert_eq!(page.output, "AB".repeat(100));
}

fn assert_fixture_child_inactive(output: &str) {
    let pid: u32 = output
        .lines()
        .find_map(|line| line.strip_prefix("CHILD:"))
        .expect("missing synthetic child PID")
        .trim()
        .parse()
        .unwrap();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"));
    match stat {
        Ok(stat) => assert!(
            matches!(
                stat.rsplit_once(") ").unwrap().1.split_whitespace().next(),
                Some("Z" | "X")
            ),
            "fixture descendant still live"
        ),
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound),
    }
}

#[test]
fn long_command_cleans_silent_descendant_before_anchor_exits() {
    use yesko_core::exec::native_runtime::{LaunchSpec, Runtime};
    let t = Temp::new();
    let runtime = Runtime::open(&t.0, &helper()).unwrap();
    let client = runtime.client();
    let id = client
        .run_long_command(LaunchSpec {
            cwd: "/tmp".into(),
            command: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "sleep 15 </dev/null >/dev/null 2>&1 & printf 'CHILD:%s\\n' \"$!\"; exit 0".into(),
            ],
            fingerprint: "5".repeat(64),
            request_id: None,
        })
        .unwrap()
        .job
        .id;
    let deadline = Instant::now() + Duration::from_secs(8);
    let page = loop {
        let p = client.process_output(&id, 0, 16384).unwrap();
        if !p.job.running || Instant::now() >= deadline {
            break p;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let report = runtime.shutdown().unwrap();
    assert!(report.unresolved_jobs.is_empty());
    assert!(!page.job.running && !page.job.cleanup_pending);
    assert_eq!(page.job.status, Status::Succeeded);
    assert_fixture_child_inactive(&page.output);
}

#[test]
fn interactive_foreground_exit_closes_inherited_slave() {
    use yesko_core::exec::native_runtime::{InteractiveSpec, Runtime};
    let t = Temp::new();
    let runtime = Runtime::open(&t.0, &helper()).unwrap();
    let client = runtime.client();
    let id = client
        .process_start(InteractiveSpec {
            cwd: "/tmp".into(),
            command: "/bin/sh".into(),
            // Descendant inherits the slave and ignores HUP, but is still in
            // the job's session. A plain blocking master read would hang.
            args: vec![
                "-c".into(),
                "trap '' HUP; sleep 15 & printf 'CHILD:%s\\n' \"$!\"; printf 'LAST\\n'; exit 0"
                    .into(),
            ],
        })
        .unwrap()
        .job
        .id;
    let deadline = Instant::now() + Duration::from_secs(8);
    let page = loop {
        let p = client.process_output(&id, 0, 16384).unwrap();
        if !p.job.running || Instant::now() >= deadline {
            break p;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let report = runtime.shutdown().unwrap();
    assert!(report.unresolved_jobs.is_empty());
    assert!(!page.job.running && !page.job.cleanup_pending);
    assert_eq!(page.job.status, Status::Succeeded);
    assert!(page.output.contains("LAST"));
    assert_fixture_child_inactive(&page.output);
}

#[test]
fn long_command_failed_exec_has_bounded_diagnostic() {
    use yesko_core::exec::native_runtime::{LaunchSpec, Runtime};
    let t = Temp::new();
    let runtime = Runtime::open(&t.0, &helper()).unwrap();
    let client = runtime.client();
    let id = client
        .run_long_command(LaunchSpec {
            cwd: "/tmp".into(),
            command: t.0.join("not-an-executable").to_str().unwrap().into(),
            args: vec![],
            fingerprint: "6".repeat(64),
            request_id: None,
        })
        .unwrap()
        .job
        .id;
    let deadline = Instant::now() + Duration::from_secs(8);
    let page = loop {
        let p = client.process_output(&id, 0, 16384).unwrap();
        // The child may exit before its terminal receipt is committed.
        if p.job.status == Status::Failed || Instant::now() >= deadline {
            break p;
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert!(runtime.shutdown().unwrap().unresolved_jobs.is_empty());
    assert!(!page.job.running);
    assert_eq!(page.job.status, Status::Failed);
    assert_eq!(page.job.exit_code, None);
    assert!(page.output.starts_with("Launch or I/O error: "));
    assert!(page.total_bytes <= "Launch or I/O error: ".len() + 500 * 4 + 1);
}

#[test]
fn terminal_cleanup_retry_retains_zombie_anchor_until_confirmed() {
    let t = Temp::new();
    let mut s = Supervisor::open(&t.0).unwrap();
    let (r, child) = launch(
        &mut s,
        &helper(),
        std::path::Path::new("/tmp"),
        "/bin/true",
        &[],
        &"7".repeat(64),
        None,
    )
    .unwrap();
    let mut child = child.unwrap();
    let identity = s.job(&r.job.id).unwrap().identity.unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    // Wait for observable exit without Child::wait/try_wait, which would reap
    // the only remaining durable session identity anchor.
    let zombie = loop {
        let state = fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap();
        if matches!(
            state.rsplit_once(") ").unwrap().1.split_whitespace().next(),
            Some("Z" | "X")
        ) {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        thread::sleep(Duration::from_millis(20));
    };
    if !zombie {
        let _ = cancel(&mut s, &r.job.id);
        let _ = child.kill();
        let _ = child.wait();
        panic!("fixture helper did not exit");
    }
    // Model the reference's failed terminal job with denied cleanup; identity
    // remains authoritative and the next attempt may succeed.
    s.finish(&r.job.id, Status::Failed, None).unwrap();
    let event = s
        .retry_terminal_cleanup(None, |_| Recovery::Retry)
        .unwrap()
        .unwrap();
    assert_eq!(event.outcome, Recovery::Retry);
    assert!(!poll(&mut s, &r.job.id, &mut child).unwrap());
    assert_eq!(s.job(&r.job.id).unwrap().identity, Some(identity));
    assert!(fs::metadata(format!("/proc/{}", child.id())).is_ok());
    let event = s
        .retry_terminal_cleanup(None, stop_identity)
        .unwrap()
        .unwrap();
    assert_eq!(event.outcome, Recovery::Stopped);
    assert!(poll(&mut s, &r.job.id, &mut child).unwrap());
    assert_eq!(s.job(&r.job.id).unwrap().status, Status::Failed);
    assert!(s.job(&r.job.id).unwrap().identity.is_none());
}

fn test_supervisor(root: &Path) -> ! {
    let mut s = Supervisor::open(root).unwrap();
    let (r, _child) = launch(
        &mut s,
        &helper(),
        Path::new("/tmp"),
        "/bin/sh",
        &[
            "-c".into(),
            "printf '%s ' \"$$\"; sleep 30 & printf '%s\\n' \"$!\"; wait".into(),
        ],
        &"3".repeat(64),
        None,
    )
    .unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let p = output(&s, &r.job.id, 0, 1024).unwrap();
        if p.data.ends_with(b"\n") {
            let tmp = root.join("ready.tmp");
            std::fs::write(
                &tmp,
                format!("{} {}", r.job.id, String::from_utf8_lossy(&p.data)),
            )
            .unwrap();
            std::fs::rename(tmp, root.join("ready")).unwrap();
            break;
        }
        if Instant::now() >= until {
            std::process::exit(3);
        }
        thread::sleep(Duration::from_millis(10));
    }
    loop {
        thread::sleep(Duration::from_secs(1));
    }
}
