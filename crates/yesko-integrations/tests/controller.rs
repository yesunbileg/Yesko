use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};
use yesko_integrations::{
    controller::*,
    statussa::{self, ChatStatus, Observation, Page, Submission},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "t120-fixture-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }
}
use std::os::unix::fs::DirBuilderExt;
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn input(id: &str, agent: &str, page: &str) -> Value {
    json!({"taskId":id,"revision":1,"agentId":agent,"environment":"own","pageId":page,"goal":"g","scope":"s","acceptance":"a","dependsOn":[]})
}
fn first() -> Value {
    input("A", "c_0123456789abcdef", "page_0123456789abcdef")
}
#[derive(Default)]
struct Host {
    allow: bool,
    receipt: Option<Value>,
    calls: usize,
    verified: bool,
    fail_submit: bool,
}
impl ControllerHost for Host {
    fn authorize(&mut self, _: &str, _: &Value) -> bool {
        self.allow
    }
    fn capabilities(&mut self) -> statussa::Result<Value> {
        Ok(json!({"environments":["own"],"localReportRequired":false}))
    }
    fn read(&mut self, spec: &Value) -> statussa::Result<Page> {
        Ok(Page {
            page_id: spec["pageId"].as_str().unwrap().into(),
            page_revision: "fixture".into(),
            assignment: spec.clone(),
            receipt: self.receipt.clone(),
        })
    }
    fn submit(&mut self, spec: &Value, _: &str) -> statussa::Result<Submission> {
        self.calls += 1;
        if self.fail_submit {
            return Err("transport_unavailable");
        }
        Ok(Submission {
            request_id: spec["requestId"].as_str().unwrap().into(),
            job_ref: "jfixture".into(),
            queue_accepted: true,
            submitted: true,
        })
    }
    fn observe(&mut self, spec: &Value, _: Option<&str>) -> statussa::Result<Observation> {
        Ok(Observation {
            request_id: spec["requestId"].as_str().unwrap().into(),
            job_ref: "jfixture".into(),
            submitted: true,
            chat_status: ChatStatus::Idle,
        })
    }
    fn verify(&mut self, spec: &Value, _: &Value, hash: &str) -> statussa::Result<Value> {
        let mut r = spec.clone();
        r["passed"] = json!(self.verified);
        r["reviewerId"] = json!("independent");
        r["artifactHash"] = json!("a".repeat(64));
        r["reportHash"] = json!(hash);
        Ok(r)
    }
}
#[test]
fn durable_reservation_and_capacity() {
    let dir = Temp::new();
    let mut h = Host {
        allow: true,
        ..Host::default()
    };
    let mut a = Controller::open(&dir.0, 1).unwrap();
    let mut b = Controller::open(&dir.0, 1).unwrap();
    a.assign(&first()).unwrap();
    let mut second = input("B", "c_1111111111111111", "page_1111111111111111");
    a.assign(&second).unwrap();
    assert!(a.reserve("A:r1", &mut h).unwrap().is_some());
    assert!(b.reserve("A:r1", &mut h).unwrap().is_none());
    assert_eq!(b.reserve("B:r1", &mut h), Err("capacity_pending"));
    drop(a);
    drop(b);
    let mut c = Controller::open(&dir.0, 1).unwrap();
    assert_eq!(
        c.get("A:r1").unwrap().unwrap()["dispatchStatus"],
        "ATTEMPTED"
    );
    assert!(c.reserve("A:r1", &mut h).unwrap().is_none());
    c.observe_chat("A:r1", &mut h).unwrap();
    assert!(c.reserve("B:r1", &mut h).unwrap().is_some());
    assert!(Controller::open(&dir.0, 2).is_err());
    second["goal"] = json!("different");
    assert_eq!(c.assign(&second), Err("revision_conflict"));
    assert_eq!(
        fs::metadata(dir.0.join("tasks.sqlite"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}
#[test]
fn owner_receipt_and_review_fail_closed() {
    let dir = Temp::new();
    let mut c = Controller::open(&dir.0, 2).unwrap();
    let mut h = Host::default();
    let t = c.assign(&first()).unwrap();
    let s = t["spec"].clone();
    assert_eq!(c.dispatch("A:r1", &mut h), Err("owner_policy_denied"));
    assert_eq!(h.calls, 0);
    h.allow = true;
    c.dispatch("A:r1", &mut h).unwrap();
    assert_eq!(h.calls, 1);
    let mut r = s;
    r["status"] = json!("READY_FOR_REVIEW");
    r["evidence"] = json!(["fixture"]);
    h.receipt = Some(r.clone());
    c.refresh_page("A:r1", &mut h).unwrap();
    assert_eq!(
        c.review("A:r1", &mut h),
        Err("independent_verification_failed")
    );
    h.verified = true;
    c.review("A:r1", &mut h).unwrap();
    assert_eq!(
        c.get("A:r1").unwrap().unwrap()["taskStatus"],
        "VERIFIED_DONE"
    );
    r["evidence"] = json!(["changed"]);
    h.receipt = Some(r);
    assert_eq!(
        c.refresh_page("A:r1", &mut h),
        Err("immutable_report_conflict")
    );
}
#[test]
fn uncertain_submission_is_never_retried() {
    let dir = Temp::new();
    let mut c = Controller::open(&dir.0, 1).unwrap();
    let mut h = Host {
        allow: true,
        fail_submit: true,
        ..Host::default()
    };
    c.assign(&first()).unwrap();
    assert_eq!(
        c.dispatch("A:r1", &mut h).unwrap()["dispatchStatus"],
        "UNKNOWN"
    );
    c.dispatch("A:r1", &mut h).unwrap();
    assert_eq!(h.calls, 1);
    assert_eq!(c.cancel_unsent("A:r1"), Err("remote_cancel_not_supported"));
}

#[test]
fn dispatch_prompt_preserves_edge_newline_runs_like_reference() {
    let dir = Temp::new();
    let mut c = Controller::open(&dir.0, 1).unwrap();
    let mut input = first();
    input["goal"] = json!("\r\nalpha\r\n\nbeta\n");
    let mut h = Host {
        allow: true,
        ..Host::default()
    };
    c.assign(&input).unwrap();
    let reservation = c.reserve("A:r1", &mut h).unwrap().unwrap();
    assert_eq!(reservation.prompt, "@StatusSA\nTask: A r1 —  alpha beta \nEnvironment: own\nPage: https://chatgpt.com/space/page_0123456789abcdef");
}
