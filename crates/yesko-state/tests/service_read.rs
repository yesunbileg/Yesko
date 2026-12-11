use std::{
    cell::Cell,
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering},
};
use yesko_state::{
    store::{
        CheckpointRequest, ReadAction, StartRequest, Store, StoreError, WorkspaceHost,
        WorkspaceService,
    },
    workspace::{self, Evidence, EvidenceStatus, SpecFile, Step, StepState},
};
static N: AtomicU64 = AtomicU64::new(0);
const ID: &str = "ud-task-0123456789abcdef0123456789abcdef";
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "ud-service-{}-{}",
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
#[derive(Clone)]
struct Host {
    changed: Rc<Cell<bool>>,
}
impl WorkspaceHost for Host {
    fn authorize_root(&self, root: &str) -> Result<(), StoreError> {
        if root == "/fixture" {
            Ok(())
        } else {
            Err(StoreError::UnsafePath)
        }
    }
    fn scrub(&self, text: &str) -> String {
        text.replace("TEST_SECRET", "[redacted]")
    }
    fn snapshot_spec(&self, _: &str, input: &str) -> Result<SpecFile, workspace::Error> {
        if input != "spec" {
            return Err(workspace::Error::InvalidSpec);
        }
        Ok(SpecFile {
            path: input.into(),
            sha256: "a".repeat(64),
            text: "original TEST_SECRET".into(),
        })
    }
    fn inspect_evidence(&self, _: &str, input: &str) -> Result<Evidence, workspace::Error> {
        Ok(Evidence {
            path: input.into(),
            status: EvidenceStatus::Verified,
            sha256: Some((if self.changed.get() { "b" } else { "a" }).repeat(64)),
        })
    }
}
fn host() -> Host {
    Host {
        changed: Rc::new(Cell::new(false)),
    }
}
#[test]
fn paged_reads_preserve_unicode_and_historical_snapshots() {
    let d = Temp::new();
    let mut s = Store::open(&d.0).unwrap();
    let spec = "Монгол 🧪 \" \\ ".repeat(400);
    s.start(ID, "goal", "/fixture", &spec, "[]", "01").unwrap();
    assert!(s.spec_json(ID, 0).unwrap().contains("nextOffset"));
    assert!(s.spec_json(ID, 0).unwrap().len() <= 3600);
    assert!(s.root_json(ID, 0).unwrap().contains("/fixture"));
    assert!(s.list_json(0, 1).unwrap().contains(ID));
    s.checkpoint(
        ID,
        0,
        r#"{"summary":"first","next":"next","evidence":[]}"#,
        "[]",
        "[]",
        "02",
    )
    .unwrap();
    assert!(s.history_json(ID, 0, 1).unwrap().contains("nextOffset"));
    assert!(s
        .checkpoint_detail_json(ID, Some(1), "summary", 0)
        .unwrap()
        .contains("first"));
    assert!(s.checkpoint_detail_json(ID, Some(7), "summary", 0).is_err());
    assert!(s.jobs_json(ID, 0, 5).unwrap().contains("\"items\":[]"));
    assert!(s.plan_json(ID, 0, 5).unwrap().contains("\"revision\":1"));
    assert!(s.list_json(0, 0).is_err());
}
#[test]
fn service_checks_root_plan_and_fresh_evidence() {
    let d = Temp::new();
    let h = host();
    let mut s = WorkspaceService::open(&d.0, h.clone()).unwrap();
    let files = vec!["spec".into()];
    let step = Step {
        id: "a".into(),
        title: "TEST_SECRET".into(),
        state: StepState::Pending,
        note: None,
    };
    assert!(s
        .start(StartRequest {
            id: ID,
            goal: "goal",
            root: "/denied",
            requirements: None,
            spec_files: &files,
            steps: vec![],
            now: "01"
        })
        .is_err());
    s.start(StartRequest {
        id: ID,
        goal: "goal",
        root: "/fixture",
        requirements: None,
        spec_files: &files,
        steps: vec![step.clone()],
        now: "01",
    })
    .unwrap();
    assert!(!s
        .read_json(Some(ID), ReadAction::Spec { offset: 0 })
        .unwrap()
        .contains("TEST_SECRET"));
    assert!(s
        .set_plan(ID, 0, vec![step.clone(), step.clone()], "02")
        .is_err());
    assert!(s.complete(ID, 0, "premature", "02").is_err());
    let paths = vec!["file".into()];
    let done = Step {
        state: StepState::Done,
        ..step
    };
    s.checkpoint(CheckpointRequest {
        id: ID,
        revision: 0,
        summary: "first",
        next: Some("next"),
        steps: Some(vec![done]),
        evidence: Some(&paths),
        now: "02",
    })
    .unwrap();
    h.changed.set(true);
    assert!(s
        .read_json(
            Some(ID),
            ReadAction::Evidence {
                offset: 0,
                limit: 3
            }
        )
        .unwrap()
        .contains("changed"));
    assert!(s.complete(ID, 1, "premature", "03").is_err());
    s.checkpoint(CheckpointRequest {
        id: ID,
        revision: 1,
        summary: "new baseline",
        next: None,
        steps: None,
        evidence: Some(&paths),
        now: "04",
    })
    .unwrap();
    s.complete(ID, 2, "done", "05").unwrap();
    assert!(s
        .read_json(Some(ID), ReadAction::Resume { limit: 3 })
        .unwrap()
        .contains("\"state\":\"complete\""));
}
#[test]
fn service_event_metadata_and_checkpoint_receipt() {
    let d = Temp::new();
    let mut s = WorkspaceService::open(&d.0, host()).unwrap();
    s.start(StartRequest {
        id: ID,
        goal: "goal",
        root: "/fixture",
        requirements: None,
        spec_files: &[],
        steps: vec![],
        now: "01",
    })
    .unwrap();
    for i in 0..8 {
        let event = format!("e{i}");
        s.begin_event(
            ID,
            &event,
            "run_command",
            "02",
            r#"{"owner":{"pid":0},"stdout":"RAW_BODY","path":"TEST_SECRET"}"#,
        )
        .unwrap();
        assert!(s.review_event(ID, 0, &event, "premature", "02").is_err());
        let due=s.finish_event(ID,&event,"succeeded","03",r#"{"outcome":"partial","errors":[{"path":"file","error":"TEST_SECRET","stdout":"RAW_BODY"}],"stdout":"RAW_BODY"}"#).unwrap();
        assert_eq!(due, i == 7);
    }
    let output = s
        .read_json(
            Some(ID),
            ReadAction::EventDetail {
                event: "e7",
                offset: 0,
            },
        )
        .unwrap();
    assert!(output.contains("toolStatus"));
    assert!(output.contains("[redacted]"));
    assert!(!output.contains("RAW_BODY"));
    assert!(!output.contains("TEST_SECRET"));
    assert!(!output.contains("owner"));
    let page = s
        .read_json(
            Some(ID),
            ReadAction::Events {
                cursor: None,
                offset: 0,
                limit: 2,
            },
        )
        .unwrap();
    assert!(page.contains("nextCursor"));
    assert!(page.contains("errors"));
    assert!(page.len() <= 3600);
}
#[test]
fn list_does_not_expose_unauthorized_root() {
    let d = Temp::new();
    let mut raw = Store::open(&d.0).unwrap();
    raw.start(ID, "goal", "/denied", "requirements", "[]", "01")
        .unwrap();
    drop(raw);
    let s = WorkspaceService::open(&d.0, host()).unwrap();
    assert!(s
        .read_json(
            None,
            ReadAction::List {
                offset: 0,
                limit: 10
            }
        )
        .is_err());
    assert!(s
        .read_json(Some(ID), ReadAction::Root { offset: 0 })
        .is_err());
}

#[test]
fn combined_mutation_receipts_and_atomic_completion() {
    use yesko_state::store::{MutationAction, MutationRequest};
    let d = Temp::new();
    let mut s = WorkspaceService::open(&d.0, host()).unwrap();
    let pending = Step {
        id: "a".into(),
        title: "Inspect".into(),
        state: StepState::Pending,
        note: None,
    };
    let start = s
        .start_receipt(StartRequest {
            id: ID,
            goal: "goal",
            root: "/fixture",
            requirements: None,
            spec_files: &[],
            steps: vec![pending.clone()],
            now: "01",
        })
        .unwrap();
    assert_eq!(start.mode, "resumable");
    assert_eq!(start.revision, 0);
    assert_eq!(start.root.as_deref(), Some("/fixture"));
    let paths = vec!["file".to_string()];
    let r = s
        .mutate(MutationRequest {
            id: ID,
            revision: 0,
            action: MutationAction::Plan,
            summary: "unused",
            next: Some("unused"),
            steps: None,
            evidence: Some(&paths),
            now: "02",
        })
        .unwrap();
    assert_eq!(r.revision, 1);
    assert_eq!(r.evidence.unwrap().verified, 1);
    assert!(!s
        .read_json(
            Some(ID),
            ReadAction::Checkpoint {
                revision: Some(1),
                field: "next",
                offset: 0
            }
        )
        .unwrap()
        .contains("unused"));
    assert_eq!(
        s.complete(ID, 1, "premature", "03"),
        Err(StoreError::Rejected(
            "Plan has incomplete steps; finish or explicitly skip them"
        ))
    );
    let done = Step {
        state: StepState::Done,
        ..pending
    };
    let dropped: Vec<String> = vec![];
    assert!(s
        .mutate(MutationRequest {
            id: ID,
            revision: 1,
            action: MutationAction::Complete,
            summary: "bad",
            next: None,
            steps: Some(vec![done.clone()]),
            evidence: Some(&dropped),
            now: "03"
        })
        .is_err());
    assert!(s
        .read_json(
            Some(ID),
            ReadAction::Plan {
                offset: 0,
                limit: 10
            }
        )
        .unwrap()
        .contains("pending"));
    let r = s
        .mutate(MutationRequest {
            id: ID,
            revision: 1,
            action: MutationAction::Complete,
            summary: "done",
            next: Some("final next"),
            steps: Some(vec![done]),
            evidence: None,
            now: "04",
        })
        .unwrap();
    assert_eq!(r.state, "complete");
    assert_eq!(r.revision, 2);
    assert_eq!(r.evidence.unwrap().count, 1);
    assert!(s
        .read_json(
            Some(ID),
            ReadAction::Checkpoint {
                revision: Some(2),
                field: "next",
                offset: 0
            }
        )
        .unwrap()
        .contains("final next"));
}

#[test]
fn finish_receipt_counts_only_finished_events_and_resume_projects_details() {
    let d = Temp::new();
    let mut s = WorkspaceService::open(&d.0, host()).unwrap();
    s.start(StartRequest {
        id: ID,
        goal: "goal",
        root: "/fixture",
        requirements: None,
        spec_files: &[],
        steps: vec![],
        now: "01",
    })
    .unwrap();
    for i in 0..8 {
        s.begin_event(ID, &format!("e{i}"), "run_command", "02", "{}")
            .unwrap();
    }
    for i in 0..8 {
        let due = s
            .finish_event(
                ID,
                &format!("e{i}"),
                "succeeded",
                "03",
                r#"{"outcome":"partial","stdout":"RAW_BODY"}"#,
            )
            .unwrap();
        assert_eq!(due, i == 7);
    }
    let resume = s
        .read_json(Some(ID), ReadAction::Resume { limit: 1 })
        .unwrap();
    assert!(resume.contains("\"details\""));
    assert!(resume.contains("\"outcome\":\"partial\""));
    assert!(!resume.contains("RAW_BODY"));
    assert_eq!(
        s.read_json(
            Some(ID),
            ReadAction::Status {
                cursor: None,
                offset: 0,
                limit: 1
            }
        )
        .unwrap(),
        resume
    );
    assert_eq!(
        s.read_json(
            Some(ID),
            ReadAction::Status {
                cursor: None,
                offset: 1,
                limit: 1
            }
        )
        .unwrap(),
        s.read_json(
            Some(ID),
            ReadAction::Events {
                cursor: None,
                offset: 1,
                limit: 1
            }
        )
        .unwrap()
    );
}

#[test]
fn changed_evidence_reports_previous_digest() {
    let d = Temp::new();
    let h = host();
    let mut s = WorkspaceService::open(&d.0, h.clone()).unwrap();
    s.start(StartRequest {
        id: ID,
        goal: "goal",
        root: "/fixture",
        requirements: None,
        spec_files: &[],
        steps: vec![],
        now: "01",
    })
    .unwrap();
    let paths = vec!["file".to_string()];
    s.checkpoint(CheckpointRequest {
        id: ID,
        revision: 0,
        summary: "baseline",
        next: None,
        steps: None,
        evidence: Some(&paths),
        now: "02",
    })
    .unwrap();
    h.changed.set(true);
    let page = s
        .read_json(
            Some(ID),
            ReadAction::Evidence {
                offset: 0,
                limit: 3,
            },
        )
        .unwrap();
    assert!(page.contains(&format!("\"previousSha256\":\"{}\"", "a".repeat(64))));
    assert!(page.contains("changed"));
}
