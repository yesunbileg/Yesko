use serde_json::{json, Value};
use yesko_integrations::statussa::*;

fn spec() -> Value {
    normalize_assignment(&json!({"taskId":"T1","revision":1,"agentId":"c_0123456789abcdef","environment":"own","pageId":"page_0123456789abcdef","goal":"goal","scope":"scope","acceptance":"accept","dependsOn":[]})).unwrap()
}

#[test]
fn assignment_and_page_protocol() {
    let s = spec();
    assert_eq!(s["taskKey"], "T1:r1");
    assert_eq!(
        s["requestId"],
        "ssa-v2-b8fbacfbe5570b253673956a8bd619e40cbc9594ee06d3c2"
    );
    let a = assignment_block(&s).unwrap();
    let r = receipt_block(&s, "READY_FOR_REVIEW", vec!["fixture".into()], None).unwrap();
    let page = json!({"structuredContent":{"content":{"page_id":s["pageId"],"blocks":[{"id":"a","hash":"h","markdown":a},{"id":"b","hash":"i","markdown":r}]}}});
    let decoded = decode_space_page(&page, s["pageId"].as_str().unwrap()).unwrap();
    assert_eq!(decoded.assignment, s);
    assert_eq!(decoded.receipt.unwrap()["status"], "READY_FOR_REVIEW");
    assert!(decoded.page_revision.starts_with("sha256:"));
    let mut dup = page.clone();
    let blocks = dup["structuredContent"]["content"]["blocks"]
        .as_array_mut()
        .unwrap();
    blocks.push(blocks[0].clone());
    assert!(decode_space_page(&dup, s["pageId"].as_str().unwrap()).is_err());
    assert!(decode_space_page(&page, "wrong").is_err());
}

#[test]
fn bridge_never_sends_own_to_legacy_local() {
    let s = spec();
    let mut calls = 0;
    let mut host = |_: Value| {
        calls += 1;
        Ok(json!({}))
    };
    assert!(submit(
        BridgeMode::LocalOnly,
        &s,
        "synthetic",
        s["requestId"].as_str().unwrap(),
        &mut host
    )
    .is_err());
    assert_eq!(calls, 0);
    assert!(BridgeMode::environment_aware(false).is_err());
}

#[test]
fn bridge_requires_exact_identity_environment_and_stream() {
    let s = spec();
    let id = s["requestId"].as_str().unwrap();
    let mode = BridgeMode::environment_aware(true).unwrap();
    let mut host = |req: Value| {
        assert_eq!(req["environment"], "own");
        Ok(
            json!({"request_id":id,"job_id":"jfixture","agent_id":s["agentId"],"environment":"own","report_mode":"space","status":"queued","delivery_status":"pending"}),
        )
    };
    let sub = submit(mode, &s, "synthetic", id, &mut host).unwrap();
    assert!(sub.queue_accepted);
    assert!(!sub.submitted);
    let mut observe_host = |_: Value| {
        Ok(
            json!({"request_id":id,"job_id":"jfixture","agent_id":s["agentId"],"environment":"own","report_mode":"space","status":"completed","remote_state":"finished","stream_confirmed":false}),
        )
    };
    assert_eq!(
        observe(mode, &s, id, Some("jfixture"), &mut observe_host)
            .unwrap()
            .chat_status,
        ChatStatus::Unknown
    );
    let mut wrong = |_: Value| {
        Ok(
            json!({"request_id":id,"job_id":"jfixture","agent_id":s["agentId"],"environment":"local","report_mode":"local","status":"running"}),
        )
    };
    assert!(submit(mode, &s, "synthetic", id, &mut wrong).is_err());
}

#[test]
fn receipt_and_independent_review_gates() {
    let s = spec();
    let mut r = s.clone();
    r["status"] = json!("READY_FOR_REVIEW");
    r["evidence"] = json!([]);
    assert_eq!(validated_receipt(&s, &r), Err("evidence_required"));
    r["evidence"] = json!(["fixture evidence"]);
    let (_, hash) = validated_receipt(&s, &r).unwrap();
    let mut review = s.clone();
    review["passed"] = json!(true);
    review["reportHash"] = json!(hash);
    review["artifactHash"] = json!("a".repeat(64));
    review["reviewerId"] = s["agentId"].clone();
    assert!(validate_review(&s, &hash, &review).is_err());
    review["reviewerId"] = json!("independent-reviewer");
    assert!(validate_review(&s, &hash, &review).is_ok());
}

#[test]
fn scheduler_does_not_dispatch_when_verified_chat_is_unknown() {
    struct Fixture {
        tasks: Vec<TaskSnapshot>,
        dispatched: usize,
    }
    impl SchedulerHost for Fixture {
        fn list(&self) -> Vec<TaskSnapshot> {
            self.tasks.clone()
        }
        fn perform(
            &mut self,
            key: &str,
            op: OperationKind,
        ) -> yesko_integrations::statussa::Result<()> {
            if op == OperationKind::Dispatch {
                self.dispatched += 1;
            }
            assert_ne!(key, "next");
            Ok(())
        }
    }
    let mut fixture = Fixture {
        tasks: vec![
            TaskSnapshot {
                key: "previous".into(),
                task_status: "VERIFIED_DONE".into(),
                dispatch_status: "SUBMITTED".into(),
                chat_status: "UNKNOWN".into(),
                depends_on: vec![],
            },
            TaskSnapshot {
                key: "next".into(),
                task_status: "ASSIGNED".into(),
                dispatch_status: "NOT_SENT".into(),
                chat_status: "NOT_SENT".into(),
                depends_on: vec!["previous".into()],
            },
        ],
        dispatched: 0,
    };
    let scheduler = Scheduler::new(1, 2).unwrap();
    let tick = scheduler.tick(&mut fixture, || false);
    assert_eq!(tick.status, "TICK_COMPLETE");
    assert_eq!(tick.operations.len(), 1);
    assert_eq!(tick.operations[0].kind, OperationKind::ObserveChat);
    assert_eq!(fixture.dispatched, 0);
    scheduler.stop();
    assert_eq!(scheduler.tick(&mut fixture, || false).status, "STOPPED");
}

#[test]
fn authorized_space_reader_binds_requested_page() {
    let s = spec();
    let id = s["pageId"].as_str().unwrap();
    let mut read = |request: Value| {
        assert_eq!(request, json!({"page_id": id}));
        Ok(
            json!({"structuredContent":{"content":{"page_id":id,"blocks":[{"id":"a","hash":"h","markdown":assignment_block(&s).unwrap()}]}}}),
        )
    };
    assert_eq!(read_space_page(id, &mut read).unwrap().assignment, s);
}

#[test]
fn scheduler_reports_ledger_read_error_as_hold() {
    struct Broken;
    impl SchedulerHost for Broken {
        fn list(&self) -> Vec<TaskSnapshot> {
            vec![]
        }
        fn read_error(&self) -> Option<&'static str> {
            Some("ledger_io_failed")
        }
        fn perform(
            &mut self,
            _: &str,
            _: OperationKind,
        ) -> yesko_integrations::statussa::Result<()> {
            panic!("must not dispatch")
        }
    }
    assert_eq!(
        Scheduler::new(1, 2)
            .unwrap()
            .tick(&mut Broken, || false)
            .status,
        "HOLD"
    );
}

#[test]
fn assignment_revision_matches_javascript_safe_integer_semantics() {
    let original = spec();
    let mut input = original.clone();
    input["revision"] = serde_json::from_str("1e0").unwrap();
    assert_eq!(normalize_assignment(&input).unwrap(), original);
    assert!(same_binding(&original, &input));
    for invalid in ["0", "1.5", "9007199254740992", "true", "\"1\""] {
        input["revision"] = serde_json::from_str(invalid).unwrap();
        assert_eq!(normalize_assignment(&input), Err("invalid_assignment"));
        assert!(!same_binding(&original, &input));
    }
}

#[test]
fn assignment_and_receipt_use_reference_trim_semantics() {
    let mut input = spec();
    input["goal"] = json!("\u{feff}\u{00a0}");
    assert_eq!(normalize_assignment(&input), Err("invalid_assignment"));
    input["goal"] = json!("\u{0085}"); // ECMAScript trim does not remove NEL.
    let s = normalize_assignment(&input).unwrap();
    assert_eq!(s["goal"], input["goal"]);
    let mut receipt = s.clone();
    receipt["status"] = json!("READY_FOR_REVIEW");
    receipt["evidence"] = json!(["\u{feff}"]);
    assert_eq!(validated_receipt(&s, &receipt), Err("evidence_required"));
    receipt["evidence"] = json!(["\u{0085}"]);
    assert!(validated_receipt(&s, &receipt).is_ok());
}
