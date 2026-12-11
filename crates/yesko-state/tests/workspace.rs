use yesko_state::workspace::*;

fn step(state: StepState, note: Option<&str>) -> Step {
    Step {
        id: "a".into(),
        title: "Verify".into(),
        state,
        note: note.map(str::to_owned),
    }
}

fn task() -> Task {
    Task::start(
        "ud-task-0123456789abcdef0123456789abcdef",
        "Fixture",
        "/fixture",
        "Fixture requirements",
        vec![step(StepState::Pending, None)],
    )
    .unwrap()
}

#[test]
fn immutable_spec_revision_plan_evidence_and_history() {
    let mut t = task();
    assert_eq!(t.complete(0, "premature", None), Err(Error::IncompletePlan));
    let original = t.spec().unwrap().to_owned();
    assert_eq!(
        t.recover_requirements(0, "replacement", "fixture"),
        Err(Error::ImmutableRequirements)
    );
    let missing = Evidence {
        path: "missing.txt".into(),
        status: EvidenceStatus::Missing,
        sha256: None,
    };
    t.checkpoint(
        0,
        "First",
        Some("Next"),
        Some(vec![step(StepState::Done, None)]),
        Some(vec![missing.clone()]),
    )
    .unwrap();
    assert_eq!(
        t.checkpoint(0, "stale", None, None, None),
        Err(Error::StaleRevision)
    );
    assert_eq!(
        t.complete(1, "premature", Some(vec![missing])),
        Err(Error::UnverifiedEvidence)
    );
    let verified = Evidence {
        path: "one.txt".into(),
        status: EvidenceStatus::Verified,
        sha256: Some("a".repeat(64)),
    };
    t.checkpoint(1, "Second", None, None, Some(vec![verified.clone()]))
        .unwrap();
    let changed = Evidence {
        sha256: Some("b".repeat(64)),
        ..verified.clone()
    };
    assert_eq!(
        t.complete(2, "premature", Some(vec![changed])),
        Err(Error::UnverifiedEvidence)
    );
    assert_eq!(t.complete(2, "Done", Some(vec![verified])).unwrap(), 3);
    assert_eq!(
        t.history().iter().map(|x| x.revision).collect::<Vec<_>>(),
        vec![0, 1, 2, 3]
    );
    assert_eq!(t.history()[1].checkpoint.summary, "First");
    assert_eq!(t.spec(), Some(original.as_str()));
    assert_eq!(
        t.checkpoint(3, "late", None, None, None),
        Err(Error::Complete)
    );
}

#[test]
fn legacy_and_job_outcome_gates() {
    let mut t = Task::legacy(
        "ud-task-0123456789abcdef0123456789abcdef",
        "Fixture",
        "/fixture",
        4,
        Checkpoint {
            summary: "Old saved checkpoint".into(),
            next: "Inspect".into(),
            evidence: vec![],
        },
    )
    .unwrap();
    let id = "ud-p-1234567890abcdef";
    t.observe_job(id, Some(JobKind::LongCommand), JobState::Running, None, 1)
        .unwrap();
    assert_eq!(t.complete(4, "premature", None), Err(Error::UnresolvedJob));
    t.observe_job(id, None, JobState::Failed, Some(7), 2)
        .unwrap();
    t.observe_job(id, None, JobState::Running, None, 3).unwrap();
    assert_eq!(t.jobs().get(id).unwrap().state, JobState::Failed);
    assert_eq!(
        t.complete(4, "premature", None),
        Err(Error::MissingRequirements)
    );
    assert_eq!(
        t.recover_requirements(4, "Recovered fixture", "fixture user supplied")
            .unwrap(),
        5
    );
    assert_eq!(t.history()[0].kind, "legacy_checkpoint");
    assert_eq!(t.history()[1].checkpoint.summary, "Old saved checkpoint");
    assert_eq!(t.complete(5, "Reported failed job", None).unwrap(), 6);
}

#[test]
fn unicode_paging_and_invalid_steps() {
    let value = "Монгол 🧪 \"\\\n".repeat(320);
    let mut result = String::new();
    let mut offset = 0;
    loop {
        let page = page_text(&value, offset, 800, 2400).unwrap();
        assert!(json_string_bytes(&page.text) <= 2400);
        result.push_str(&page.text);
        match page.next_offset {
            Some(n) => {
                assert!(n > offset);
                offset = n;
            }
            None => break,
        }
    }
    assert_eq!(result, value);
    assert_eq!(
        normalize_plan(vec![step(StepState::Blocked, None)]),
        Err(Error::InvalidPlan)
    );
    assert_eq!(
        normalize_plan(vec![
            step(StepState::Done, None),
            step(StepState::Done, None)
        ]),
        Err(Error::InvalidPlan)
    );
}

#[test]
fn pending_event_requires_review_and_evidence_cannot_be_dropped_on_completion() {
    let mut t = task();
    t.checkpoint(
        0,
        "Done",
        None,
        Some(vec![step(StepState::Done, None)]),
        Some(vec![Evidence {
            path: "a".into(),
            status: EvidenceStatus::Verified,
            sha256: Some("a".repeat(64)),
        }]),
    )
    .unwrap();
    t.begin_event("event-1").unwrap();
    assert_eq!(
        t.complete(1, "Done", Some(vec![])),
        Err(Error::PendingEvent)
    );
    assert_eq!(t.review_event(1, "event-1", true), Err(Error::OwnerAlive));
    t.review_event(1, "event-1", false).unwrap();
    assert_eq!(
        t.complete(2, "Done", Some(vec![])),
        Err(Error::UnverifiedEvidence)
    );
}
