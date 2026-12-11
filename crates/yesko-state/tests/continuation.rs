use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use yesko_state::{store::*, workspace::*};
static N: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "yesko-state-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
}
use std::os::unix::fs::DirBuilderExt;
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
const ID: &str = "ud-task-0123456789abcdef0123456789abcdef";
#[test]
fn durable_revision_and_atomic_rollback() {
    let dir = Temp::new();
    let mut s = Store::open(&dir.0).unwrap();
    s.start(ID, "goal", "/fixture", "requirements", "[]", "2026-01-01")
        .unwrap();
    assert_eq!(s.revision(ID).unwrap(), 0);
    assert!(s
        .checkpoint(ID, 0, "{bad}", "[]", "[]", "2026-01-02")
        .is_err());
    assert_eq!(s.revision(ID).unwrap(), 0);
    let cp = r#"{"summary":"first","next":"next","evidence":[]}"#;
    s.checkpoint(ID, 0, cp, "[]", "[]", "2026-01-02").unwrap();
    assert!(s.checkpoint(ID, 0, cp, "[]", "[]", "2026-01-03").is_err());
    drop(s);
    let s = Store::open(&dir.0).unwrap();
    assert_eq!(s.revision(ID).unwrap(), 1);
    assert_eq!(s.spec(ID).unwrap().unwrap(), "requirements");
    assert_eq!(
        s.history(ID).unwrap(),
        vec![(1, "checkpoint".into()), (0, "start".into())]
    );
}
#[test]
fn job_mapping_and_evidence_reinspection() {
    assert_eq!(
        job_outcome(JobKind::Search, Some(false), false, None, Some(1)),
        JobState::Completed
    );
    assert_eq!(
        job_outcome(JobKind::LongCommand, Some(false), false, None, Some(1)),
        JobState::Failed
    );
    assert_eq!(
        job_outcome(JobKind::Process, Some(false), false, None, Some(0)),
        JobState::ExitedUnknown
    );
    let old = Evidence {
        path: "file".into(),
        status: EvidenceStatus::Verified,
        sha256: Some("a".repeat(64)),
    };
    let result = reinspect_evidence(
        &["file".into()],
        std::slice::from_ref(&old),
        |_| {
            Ok(Evidence {
                sha256: Some("b".repeat(64)),
                ..old.clone()
            })
        },
        |s| s.to_owned(),
    );
    assert_eq!(result[0].status, EvidenceStatus::Changed);
    let result = reinspect_evidence(
        &["file".into()],
        &[],
        |_| Ok(old.clone()),
        |_| "[redacted]".into(),
    );
    assert_eq!(result[0].status, EvidenceStatus::Unverified);
    assert_eq!(result[0].sha256, None);
}
#[test]
fn spec_snapshot_and_paging() {
    let result = build_spec(
        "goal",
        Some("requirements"),
        &["file".into()],
        |_| {
            Ok(SpecFile {
                path: "file".into(),
                sha256: "a".repeat(64),
                text: "Монгол secret".into(),
            })
        },
        |s| s.replace("secret", "[redacted]"),
    )
    .unwrap();
    assert!(result.contains("SHA256 (original bytes):"));
    assert!(!result.contains("secret"));
    assert!(build_spec(
        "goal",
        None,
        &["absent".into()],
        |_| Err(Error::InvalidSpec),
        str::to_owned
    )
    .is_err());
    let rows = vec!["\"a\"".to_string(); 4];
    assert_eq!(bounded_rows(&rows, 4, 10, 21).unwrap(), 2);
    assert!(bounded_rows(&rows, 4, 10, 12).is_err());
}
#[test]
fn owner_identity_checks_pid_reuse_and_boot() {
    let owner = process_identity(std::process::id()).unwrap();
    assert!(owner_alive(Some(&owner)).unwrap());
    assert!(owner_alive(None).unwrap());
    assert!(!owner_alive(Some(&OwnerIdentity {
        start: "0".into(),
        ..owner.clone()
    }))
    .unwrap());
    assert!(!owner_alive(Some(&OwnerIdentity {
        boot: "different-boot".into(),
        ..owner
    }))
    .unwrap());
}
