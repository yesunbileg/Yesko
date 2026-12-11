use serde_json::json;
use std::{
    collections::HashSet,
    fs,
    io::Write,
    os::unix::{fs::PermissionsExt, net::UnixStream},
    time::Duration,
};
use yesko_state::events_runtime::{
    events::{parse_event, EventStream},
    output::OutputBudget,
    retention::{prune_artifacts, record_policy},
    State,
};

fn private_temp() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).unwrap();
    d
}

#[test]
fn exact_limit_and_shared_stream_accounting() {
    let b = OutputBudget::new(8, 2);
    assert_eq!(b.take(b"a\n"), b"a\n");
    assert_eq!(b.take(b"b\n"), b"b\n");
    assert!(!b.stats().truncated);
    assert!(b.take(b"").is_empty());
    assert!(b.take(b"tail").is_empty());
    let s = b.stats();
    assert_eq!(
        (
            s.captured_bytes,
            s.captured_lines,
            s.dropped_bytes,
            s.total_bytes
        ),
        (4, 2, 4, 8)
    );
    assert!(s.truncated);
    let b = OutputBudget::new(3, 100);
    assert_eq!(b.take(b"abcd"), b"abc");
    assert_eq!(b.stats().dropped_bytes, 1);
}

#[test]
fn event_cursor_filter_and_artifact_pages() {
    let d = private_temp();
    let mut s = State::open(d.path()).unwrap();
    s.event("job", &json!({"status":"queued"})).unwrap();
    s.event("other", &json!({})).unwrap();
    s.event("job", &json!({"status":"done"})).unwrap();
    let page = s.events(0, 1, "job").unwrap();
    assert_eq!(page["cursor"], 1);
    assert_eq!(page["more"], true);
    assert_eq!(s.events(1, 2, "job").unwrap()["cursor"], 3);
    let id = s.put(b"hello", "text").unwrap();
    assert_eq!(s.read(&id, 1, 2, false).unwrap()["data"], "el");
    assert_eq!(s.read(&id, 1, 2, true).unwrap()["data"], "ZWw=");
    assert_eq!(s.read(&id, 5, 2, false).unwrap()["next"], json!(null));
    fs::remove_file(s.path(&id).unwrap()).unwrap();
    assert_eq!(
        s.read(&id, 0, 1, false).unwrap_err().code,
        "expired_artifact"
    );
    assert_eq!(s.path("missing").unwrap_err().code, "not_found");
}

#[test]
fn output_reservation_and_preview_restore() {
    let d = private_temp();
    let mut s = State::open(d.path()).unwrap();
    let (id, _) = s
        .reserve_output("command-output", 64 * 1024 * 1024, "j")
        .unwrap();
    assert_eq!(
        s.reserve_output("text", 1, "").unwrap_err().code,
        "output_limit"
    );
    s.finish_output(&id, true).unwrap();
    let id = s.put_output(b"answer", "command-output", "j").unwrap();
    let compact = s
        .job_previews(&json!({"text":"answer","output":id}), false)
        .unwrap();
    assert_eq!(compact["text"], json!({"$omnimcp_diagnostic_preview":true}));
    assert_eq!(s.job_previews(&compact, true).unwrap()["text"], "answer");
    fs::remove_file(s.path(&id).unwrap()).unwrap();
    let expired = s.job_previews(&compact, true).unwrap();
    assert_eq!(expired["text"], "");
    assert_eq!(expired["expired_previews"], json!(["text"]));
    let bounded = s
        .bound(&json!({"text":"x".repeat(20000),"status":"ok"}), "j")
        .unwrap();
    assert_eq!(bounded["complete"], false);
    assert!(bounded["artifact"].is_string());
}

#[test]
fn retention_preview_policy_and_metadata() {
    let d = private_temp();
    let mut s = State::open(d.path()).unwrap();
    assert_eq!(
        prune_artifacts(d.path(), 30.0, 0, false).unwrap_err().code,
        "busy"
    );
    let id = s.put(b"123", "text").unwrap();
    let path = s.path(&id).unwrap();
    drop(s);
    let db = rusqlite::Connection::open(d.path().join("state.sqlite3")).unwrap();
    db.execute_batch("CREATE TABLE jobs(status TEXT,pid INTEGER,pgid INTEGER,create_time REAL); CREATE TABLE processes(id TEXT);").unwrap();
    drop(db);
    record_policy(d.path(), true, false).unwrap();
    let preview = prune_artifacts(d.path(), 30.0, 0, false).unwrap();
    assert_eq!(preview["selected"], 1);
    assert_eq!(preview["removed"], 0);
    assert!(path.exists());
    assert_eq!(
        prune_artifacts(d.path(), 30.0, 0, true).unwrap_err().code,
        "permission_required"
    );
    record_policy(d.path(), false, false).unwrap();
    assert_eq!(
        prune_artifacts(d.path(), 30.0, 0, true).unwrap()["freed_bytes"],
        3
    );
    let s = State::open(d.path()).unwrap();
    assert_eq!(s.path(&id).unwrap(), path);
    assert_eq!(
        s.read(&id, 0, 8, false).unwrap_err().code,
        "expired_artifact"
    );
}

#[test]
fn retention_skips_symlinks_and_nonprivate_files_and_busy_jobs() {
    let d = private_temp();
    let mut s = State::open(d.path()).unwrap();
    let a = s.put(b"a", "text").unwrap();
    let b = s.put(b"b", "text").unwrap();
    let pa = s.path(&a).unwrap();
    let pb = s.path(&b).unwrap();
    drop(s);
    fs::remove_file(&pa).unwrap();
    std::os::unix::fs::symlink(&pb, &pa).unwrap();
    fs::set_permissions(&pb, fs::Permissions::from_mode(0o644)).unwrap();
    let db = rusqlite::Connection::open(d.path().join("state.sqlite3")).unwrap();
    db.execute_batch("CREATE TABLE jobs(status TEXT,pid INTEGER,pgid INTEGER,create_time REAL); CREATE TABLE processes(id TEXT); INSERT INTO jobs VALUES('running',NULL,NULL,NULL);").unwrap();
    assert_eq!(
        prune_artifacts(d.path(), 30.0, 0, false).unwrap_err().code,
        "busy"
    );
    db.execute("DELETE FROM jobs", []).unwrap();
    drop(db);
    record_policy(d.path(), false, false).unwrap();
    let r = prune_artifacts(d.path(), 30.0, 0, true).unwrap();
    assert_eq!(r["skipped"], 2);
    assert_eq!(r["removed"], 0);
    assert!(pb.exists());
}

#[test]
fn socket_schema_and_buffered_events() {
    let e = parse_event("openwindow>>abc,2,kitty,title,with,commas").unwrap();
    assert_eq!(e.1["address"], "0xabc");
    assert_eq!(e.1["title"], "title,with,commas");
    assert_eq!(parse_event("future>>x,y").unwrap().1["data"], "x,y");
    assert!(parse_event("bad").is_none());
    let (a, mut b) = UnixStream::pair().unwrap();
    b.write_all(b"activewindowv2>>a\nwindowtitlev2>>a,title\n")
        .unwrap();
    let mut stream = EventStream::from_stream(a);
    let names = HashSet::from(["activewindowv2", "windowtitlev2"]);
    assert_eq!(
        stream
            .wait_for(&names, None, Duration::from_secs(1))
            .unwrap()
            .unwrap()
            .0,
        "activewindowv2"
    );
    assert_eq!(
        stream
            .wait_for(&names, None, Duration::from_secs(1))
            .unwrap()
            .unwrap()
            .0,
        "windowtitlev2"
    );
}

#[test]
fn complete_output_rejects_truncated_and_unsafe_artifacts() {
    let d = private_temp();
    let mut s = State::open(d.path()).unwrap();
    assert_eq!(
        yesko_state::events_runtime::output::complete_json(
            &s,
            &json!({"text":"{","truncated":true}),
            "test"
        )
        .unwrap_err()
        .code,
        "output_limit"
    );
    let id = s.put(br#"{"ok":true}"#, "command-output").unwrap();
    assert_eq!(
        yesko_state::events_runtime::output::complete_json(&s, &json!({"output":id}), "test")
            .unwrap()["ok"],
        true
    );
    let path = s.path(&id).unwrap();
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("/dev/null", &path).unwrap();
    assert!(yesko_state::events_runtime::output::complete_output(
        &s,
        &json!({"output":id}),
        "test"
    )
    .is_err());
}

#[test]
fn interrupted_diagnostic_reservations_settle_under_worker_lock() {
    let d = private_temp();
    let mut s = State::open(d.path()).unwrap();
    let (id, path) = s
        .reserve_output("command-output", 64 * 1024 * 1024, "job")
        .unwrap();
    fs::write(&path, b"partial").unwrap();
    drop(s);
    let mut s = State::open(d.path()).unwrap();
    assert!(s.reserve_output("text", 1, "").is_err());
    assert_eq!(s.recover_diagnostics().unwrap(), 1);
    assert_eq!(s.read(&id, 0, 16, false).unwrap()["data"], "partial");
    assert!(s.reserve_output("text", 1, "").is_ok());
    assert_eq!(s.recover_diagnostics().unwrap(), 1);
}

#[test]
fn truncated_output_preserves_fault_metadata() {
    let d = private_temp();
    let s = State::open(d.path()).unwrap();
    let id = "a0123456789abcdef";
    let fault = yesko_state::events_runtime::output::complete_json(
        &s,
        &json!({"truncated":true,"output":id}),
        "test",
    )
    .unwrap_err();
    assert_eq!(fault.code, "output_limit");
    assert_eq!(fault.details["limit_bytes"], 100_000);
    assert_eq!(fault.details["limit_lines"], 1_000);
    assert_eq!(fault.details["truncated"], true);
    assert_eq!(fault.details["output"], id);
}

#[test]
fn foreground_scope_keeps_offline_retention_excluded() {
    let d = private_temp();
    let mut s = State::open(d.path()).unwrap();
    let id = s
        .hold_outputs(|state| {
            let id = state.put_output(b"foreground", "command-output", "")?;
            state.hold_outputs(|nested| {
                assert_eq!(
                    prune_artifacts(d.path(), 0.0, 0, true).unwrap_err().code,
                    "busy"
                );
                assert_eq!(nested.read(&id, 0, 32, false)?["data"], "foreground");
                Ok(())
            })?;
            Ok(id)
        })
        .unwrap();
    assert_eq!(s.read(&id, 0, 32, false).unwrap()["data"], "foreground");
}

#[test]
fn oversized_status_does_not_escape_summary_budget() {
    let d = private_temp();
    let mut s = State::open(d.path()).unwrap();
    let value = json!({"status":"x".repeat(32_768)});
    let summary = s.bound(&value, "").unwrap();
    assert!(serde_json::to_vec(&summary).unwrap().len() <= 16 * 1024);
    let id = summary["artifact"].as_str().unwrap();
    let raw = fs::read(s.path(id).unwrap()).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&raw).unwrap(),
        value
    );
}

#[test]
fn state_refuses_unsafe_sqlite_sidecar() {
    let d = private_temp();
    drop(State::open(d.path()).unwrap());
    let sidecar = d.path().join("state.sqlite3-wal");
    if sidecar.exists() {
        fs::remove_file(&sidecar).unwrap();
    }
    std::os::unix::fs::symlink("/dev/null", &sidecar).unwrap();
    match State::open(d.path()) {
        Err(fault) => assert_eq!(fault.code, "permission_required"),
        Ok(_) => panic!("unsafe sidecar accepted"),
    }
}

#[test]
fn state_and_retention_refuse_hardlinked_rollback_journal() {
    let d = private_temp();
    drop(State::open(d.path()).unwrap());
    let fixture = d.path().join("fixture");
    fs::write(&fixture, b"synthetic fixture").unwrap();
    fs::set_permissions(&fixture, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&fixture, d.path().join("state.sqlite3-journal")).unwrap();
    assert!(matches!(State::open(d.path()), Err(fault) if fault.code == "permission_required"));
    assert!(
        matches!(prune_artifacts(d.path(), 0.0, 0, false), Err(fault) if fault.code == "permission_required")
    );
    assert_eq!(fs::read(&fixture).unwrap(), b"synthetic fixture");
}
