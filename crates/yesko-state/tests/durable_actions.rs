use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use yesko_state::store::Store;
static N: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "ud-durable-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
const ID: &str = "ud-task-0123456789abcdef0123456789abcdef";
const JOB: &str = "ud-p-1234567890abcdef";
#[test]
fn durable_events_jobs_and_completion() {
    let d = Temp::new();
    let mut s = Store::open(&d.0).unwrap();
    s.start(ID, "goal", "/fixture", "requirements", "[]", "01")
        .unwrap();
    s.begin_event(ID, "e1", "run_long_command", "02", "{}")
        .unwrap();
    assert!(s.complete(ID, 0, "done", "[]", "03").is_err());
    s.finish_event(
        ID,
        "e1",
        "succeeded",
        "03",
        &format!(r#"{{"id":"{JOB}","running":true,"stdout":"PRIVATE_OUTPUT"}}"#),
    )
    .unwrap();
    assert_eq!(s.job_state(ID, JOB).unwrap().as_deref(), Some("running"));
    assert!(s.complete(ID, 0, "done", "[]", "04").is_err());
    s.begin_event(ID, "e2", "process_output", "04", "{}")
        .unwrap();
    s.finish_event(
        ID,
        "e2",
        "succeeded",
        "05",
        &format!(r#"{{"id":"{JOB}","running":false,"exitCode":7,"stdout":"PRIVATE_OUTPUT"}}"#),
    )
    .unwrap();
    assert_eq!(s.job_state(ID, JOB).unwrap().as_deref(), Some("failed"));
    assert!(!s
        .event_detail_json(ID, "e2")
        .unwrap()
        .contains("PRIVATE_OUTPUT"));
    let page = s.event_page(ID, None, 1).unwrap();
    assert_eq!(page.0.len(), 1);
    assert!(page.1.is_some());
    let second = s.event_page(ID, page.1, 1).unwrap();
    assert_eq!(second.0.len(), 1);
    assert!(second.1.is_none());
    assert_ne!(page.0, second.0);
    s.complete(ID, 0, "done", "[]", "06").unwrap();
    drop(s);
    let mut s = Store::open(&d.0).unwrap();
    assert_eq!(s.revision(ID).unwrap(), 1);
    assert!(s.begin_event(ID, "e3", "run_command", "07", "{}").is_err());
}
#[test]
fn durable_evidence_and_review_gates() {
    let d = Temp::new();
    let mut s = Store::open(&d.0).unwrap();
    s.start(ID, "goal", "/fixture", "requirements", "[]", "01")
        .unwrap();
    let e = format!(
        r#"[{{"path":"file","status":"verified","sha256":"{}"}}]"#,
        "a".repeat(64)
    );
    s.checkpoint(
        ID,
        0,
        r#"{"summary":"first","next":"next","evidence":["file"]}"#,
        "[]",
        &e,
        "02",
    )
    .unwrap();
    assert!(s.complete(ID, 1, "done", "[]", "03").is_err());
    assert!(s
        .complete(
            ID,
            1,
            "done",
            &e.replace(&"a".repeat(64), &"b".repeat(64)),
            "03"
        )
        .is_err());
    s.begin_event(ID, "e1", "run_command", "03", "{}").unwrap();
    assert!(s.review_event(ID, 1, "e1", true, "reviewed", "04").is_err());
    s.review_event(ID, 1, "e1", false, "reviewed", "04")
        .unwrap();
    assert!(s.finish_event(ID, "e1", "succeeded", "05", "{}").is_err());
    s.complete(ID, 2, "done", &e, "05").unwrap();
    assert_eq!(s.revision(ID).unwrap(), 3);
}
#[test]
fn bounded_resume_tracks_checkpoint_due() {
    let d = Temp::new();
    let mut s = Store::open(&d.0).unwrap();
    s.start(ID, "goal", "/fixture", "requirements", "[]", "00")
        .unwrap();
    let cp = format!(
        r#"{{"summary":"{}","next":"{}","evidence":[]}}"#,
        "Монгол 🧪 ".repeat(500),
        "Монгол 🧪 ".repeat(200)
    );
    s.checkpoint(ID, 0, &cp, "[]", "[]", "01").unwrap();
    for i in 0..8 {
        let id = format!("event-{i}");
        s.begin_event(ID, &id, "run_command", "02", "{}").unwrap();
        s.finish_event(ID, &id, "succeeded", "03", r#"{"outcome":"partial"}"#)
            .unwrap();
    }
    let r = s.resume_json(ID, 20).unwrap();
    assert!(r.len() <= 3600);
    assert!(r.contains("\"checkpointDue\":true"));
    assert!(r.contains("\"partial\":8"));
    assert!(r.contains("checkpoint_detail"));
}

#[test]
fn private_store_refuses_hardlinked_database_and_sidecars() {
    use std::os::unix::fs::PermissionsExt;
    use yesko_state::store::StoreError;
    let victim_dir = Temp::new();
    let victim = victim_dir.0.join("fixture");
    fs::write(&victim, b"synthetic fixture").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let d = Temp::new();
        fs::hard_link(&victim, d.0.join(format!("state.sqlite{suffix}"))).unwrap();
        assert!(
            matches!(Store::open(&d.0), Err(StoreError::UnsafePath)),
            "suffix {suffix}"
        );
        assert_eq!(fs::read(&victim).unwrap(), b"synthetic fixture");
    }
    let d = Temp::new();
    assert!(Store::open(&d.0).is_ok());
}
