use serde_json::{json, Value};
use yesko_core::exec::omni_workflow::*;

#[derive(Default)]
struct Fake {
    now: f64,
    calls: Vec<(String, Value, bool)>,
    replies: std::collections::VecDeque<Value>,
    cancelled: bool,
    unavailable: bool,
    progress: Vec<Value>,
}

impl Backend for Fake {
    fn contract(&self, action: &str) -> Result<Contract, Fault> {
        match action {
            "read" => Ok(Contract {
                readonly: true,
                idempotent: true,
            }),
            "write" => Ok(Contract {
                readonly: false,
                idempotent: false,
            }),
            _ => Err(Fault::new("unsupported", "Unknown action")),
        }
    }
    fn validate_params(&self, _: &str, params: &Value, _: bool) -> Result<(), Fault> {
        if params.is_object() {
            Ok(())
        } else {
            Err(Fault::new("invalid_params", "Expected object"))
        }
    }
    fn check_available(&self, _: &str) -> Result<(), Fault> {
        if self.unavailable {
            let details =
                json!({"availability":{"status":"missing_dependency","dependencies":["fixture"]}});
            return Err(
                Fault::new("missing_dependency", "Capability is unavailable.")
                    .with_details(details.as_object().unwrap().clone()),
            );
        }
        Ok(())
    }
    fn execute(
        &mut self,
        action: &str,
        params: Value,
        dryrun: bool,
        _deadline: f64,
    ) -> Result<Value, Fault> {
        self.calls.push((action.to_owned(), params, dryrun));
        Ok(self
            .replies
            .pop_front()
            .unwrap_or_else(|| json!({"status":"ok","value":7})))
    }
}
impl Context for Fake {
    fn now(&self) -> f64 {
        self.now
    }
    fn check(&mut self) -> Result<(), Fault> {
        if self.cancelled {
            Err(Fault::new("cancelled", "Cancelled"))
        } else {
            Ok(())
        }
    }
    fn sleep(&mut self, seconds: f64) -> Result<(), Fault> {
        self.now += seconds;
        self.check()
    }
    fn progress(&mut self, value: Value) {
        self.progress.push(value);
    }
}

#[test]
fn references_conditions_assertions_and_skip() {
    let mut f = Fake::default();
    let steps = json!([
        {"id":"a","action":"read"},
        {"id":"b","action":"write","params":{"nested":[{"$ref":"a.value"}]},"when":{"path":"a.value","equals":7},"assert":{"path":"value","equals":{"$ref":"b.value"}}},
        {"id":"c","action":"write","when":{"path":"a.value","equals":8}}
    ]);
    let result = run(&mut f, &steps, 60.0, false, false).unwrap();
    assert_eq!(result["status"], "ok");
    assert_eq!(result["steps"]["c"]["status"], "skipped");
    assert_eq!(f.calls[1].1, json!({"nested":[7]}));
    assert_eq!(f.calls.len(), 2);
    assert_eq!(f.progress.len(), 3);
}

#[test]
fn preflight_rejects_entire_workflow_before_execution() {
    let bad = [
        json!([{"id":"a","action":"read","params":{"x":{"$ref":"b.x"}}}]),
        json!([{"id":"a","action":"read"},{"id":"a","action":"read"}]),
        json!([{"id":"a","action":"write","retry":1}]),
        json!([{"id":"a","action":"write","wait":{"path":"value","equals":7}}]),
        json!([{"id":"a","action":"read","retry":true}]),
        json!([{"id":"a","action":"read","when":{"path":"a.value","equals":7}}]),
        json!([{"id":"a","action":"read","wait":{"path":"value","equals":7,"interval_s":0.01}}]),
        json!([{"id":"a","action":"read","unknown":1}]),
        json!([{"id":"a","action":"read"},{"id":"b","action":"unknown"}]),
        json!([]),
    ];
    let mut f = Fake::default();
    for steps in bad {
        assert!(run(&mut f, &steps, 60.0, false, false).is_err(), "{steps}");
    }
    assert!(f.calls.is_empty());
}

#[test]
fn retry_only_transient_and_idempotent() {
    let steps = json!([{"id":"a","action":"read","retry":2}]);
    let mut f = Fake {
        replies: [
            json!({"status":"backend_error"}),
            json!({"status":"timeout"}),
            json!({"status":"ok"}),
        ]
        .into(),
        ..Fake::default()
    };
    assert_eq!(
        run(&mut f, &steps, 60.0, false, false).unwrap()["status"],
        "ok"
    );
    assert_eq!(f.calls.len(), 3);
    let mut f = Fake {
        replies: [json!({"status":"auth_cancelled"})].into(),
        ..Fake::default()
    };
    assert_eq!(
        run(&mut f, &steps, 60.0, false, false).unwrap()["status"],
        "auth_cancelled"
    );
    assert_eq!(f.calls.len(), 1);
}

#[test]
fn polling_and_timeout_preserve_last_result() {
    let steps = json!([{"id":"a","action":"read","wait":{"path":"value","equals":9,"timeout_s":0.4,"interval_s":0.2}}]);
    let mut f = Fake {
        replies: [json!({"value":0}), json!({"value":9})].into(),
        ..Fake::default()
    };
    assert_eq!(
        run(&mut f, &steps, 60.0, false, false).unwrap()["status"],
        "ok"
    );
    assert_eq!(f.calls.len(), 2);
    let mut f = Fake::default();
    let result = run(&mut f, &steps, 60.0, false, false).unwrap();
    assert_eq!(result["status"], "timeout");
    assert_eq!(result["stopped_at"], "a");
    assert_eq!(result["steps"]["a"]["value"], 7);
    assert_eq!(f.calls.len(), 3);
}

#[test]
fn assertion_failure_keeps_completed_step_and_stops() {
    let mut f = Fake::default();
    let result = run(&mut f, &json!([{"id":"a","action":"read","assert":{"path":"value","equals":8}},{"id":"b","action":"write"}]), 60.0, false, false).unwrap();
    assert_eq!(result["status"], "verification_failed");
    assert_eq!(result["completed_steps"], json!(["a"]));
    assert_eq!(f.calls.len(), 1);
}

#[test]
fn cancellation_readonly_dryrun_and_invalid_path() {
    let steps = json!([{"id":"a","action":"write"}]);
    let mut f = Fake::default();
    assert_eq!(
        run(&mut f, &steps, 60.0, true, false).unwrap_err().status,
        "permission_required"
    );
    assert!(f.calls.is_empty());
    f.cancelled = true;
    assert_eq!(
        run(&mut f, &steps, 60.0, false, false).unwrap()["status"],
        "cancelled"
    );
    assert!(f.calls.is_empty());
    f.cancelled = false;
    let result = run(&mut f, &steps, 60.0, false, true).unwrap();
    assert_eq!(result["status"], "dry_run");
    assert!(f.calls.is_empty());
    assert_eq!(lookup(&json!({"a":[1,2]}), "a.-1").unwrap(), &json!(2));
    assert_eq!(
        lookup(&json!({}), "missing").unwrap_err().status,
        "invalid_reference"
    );
}

#[test]
fn global_timeout_stops_before_next_dispatch() {
    let mut f = Fake::default();
    let steps = json!([{"id":"a","action":"read","wait":{"path":"value","equals":9,"interval_s":0.2}},{"id":"b","action":"write"}]);
    assert_eq!(
        run(&mut f, &steps, 0.1, false, false).unwrap()["status"],
        "timeout"
    );
    assert_eq!(f.calls.len(), 1);
}

#[test]
fn admission_rejects_before_job_submission() {
    let f = Fake::default();
    let steps = json!([{"id":"a","action":"read"}]);
    assert!(validate_submission(&f, &steps, 60.0, false).is_ok());
    assert_eq!(
        validate_submission(&f, &steps, 60.0, true)
            .unwrap_err()
            .status,
        "permission_required"
    );
    assert_eq!(
        validate_submission(&f, &steps, 0.0, false)
            .unwrap_err()
            .status,
        "invalid_params"
    );
    assert!(f.calls.is_empty());
}

#[test]
fn availability_fault_keeps_structured_details_and_stops() {
    let mut f = Fake {
        unavailable: true,
        ..Fake::default()
    };
    let steps = json!([{"id":"a","action":"write"}]);
    let result = run(&mut f, &steps, 60.0, false, true).unwrap();
    assert_eq!(result["status"], "missing_dependency");
    assert_eq!(
        result["steps"]["a"]["availability"]["dependencies"],
        json!(["fixture"])
    );
    assert!(f.calls.is_empty());
}

#[test]
fn fault_details_cannot_override_envelope() {
    let details = json!({"status":"ok","message":"override","reason":"fixture"});
    let fault = Fault::new("failed", "original").with_details(details.as_object().unwrap().clone());
    assert_eq!(
        fault.result(),
        json!({"status":"failed","message":"original","reason":"fixture"})
    );
}
