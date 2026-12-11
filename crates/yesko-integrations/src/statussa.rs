//! Pure StatusSA v2 protocol and authorized connector adapter.
//! No browser, network, legacy fallback or background timer.
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub type Result<T> = std::result::Result<T, &'static str>;
const ASSIGNMENT: &str = "statussa.assignment.v2";
const RECEIPT: &str = "statussa.receipt.v2";
const BINDING: [&str; 6] = [
    "taskId",
    "revision",
    "agentId",
    "environment",
    "pageId",
    "requestId",
];

fn digest(v: &Value) -> String {
    format!("{:x}", Sha256::digest(v.to_string().as_bytes()))
}
fn ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}
// ECMAScript String.trim whitespace (including BOM, excluding U+0085).
// The reference uses trim only to reject empty strings, not to mutate inputs.
fn js_whitespace(c: char) -> bool {
    matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' | '\u{1680}' |
        '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' |
        '\u{205f}' | '\u{3000}' | '\u{feff}')
}
fn bounded(v: &Value, n: usize) -> bool {
    v.as_str().is_some_and(|s| {
        !s.trim_matches(js_whitespace).is_empty() && s.len() <= n && !s.contains('\0')
    })
}
// JSON.parse stores numbers as IEEE-754 doubles; Number.isSafeInteger accepts
// integral decimal/exponent spellings. Normalize to an integer before hashing.
fn safe_revision(v: &Value) -> Option<u64> {
    let n = v.as_f64()?;
    if (1.0..=9_007_199_254_740_991.0).contains(&n) && n.fract() == 0.0 {
        Some(n as u64)
    } else {
        None
    }
}
fn prebound(s: &str) -> bool {
    s.strip_prefix("c_").is_some_and(|x| {
        x.len() == 16
            && x.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn environment(s: &str) -> bool {
    matches!(s, "git" | "own" | "local")
}
fn binding(s: &Value) -> Map<String, Value> {
    BINDING
        .into_iter()
        .map(|k| (k.into(), s[k].clone()))
        .collect()
}
pub fn same_binding(a: &Value, b: &Value) -> bool {
    BINDING.iter().all(|k| {
        if *k == "revision" {
            return safe_revision(&a["revision"])
                .is_some_and(|r| safe_revision(&b["revision"]) == Some(r));
        }
        a.get(*k).is_some() && a.get(*k) == b.get(*k)
    })
}

pub fn normalize_assignment(input: &Value) -> Result<Value> {
    let err = "invalid_assignment";
    let task = input["taskId"].as_str().filter(|s| ident(s)).ok_or(err)?;
    let rev = safe_revision(&input["revision"]).ok_or(err)?;
    let agent = input["agentId"].as_str().filter(|s| ident(s)).ok_or(err)?;
    let env = input["environment"]
        .as_str()
        .filter(|s| environment(s))
        .ok_or(err)?;
    let page = input["pageId"].as_str().ok_or(err)?;
    if !page.strip_prefix("page_").is_some_and(|p| {
        (16..=80).contains(&p.len())
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    }) || !bounded(&input["goal"], 4000)
        || !bounded(&input["scope"], 8000)
        || !bounded(&input["acceptance"], 8000)
    {
        return Err(err);
    }
    let mut deps = Vec::new();
    if !input["dependsOn"].is_null() {
        for v in input["dependsOn"].as_array().ok_or(err)? {
            deps.push(v.as_str().filter(|s| ident(s)).ok_or(err)?);
        }
    }
    deps.sort_unstable();
    deps.dedup();
    // Insertion order matches the JS source's JSON.stringify hashing contract.
    let mut spec = json!({"taskId":task,"revision":rev,"agentId":agent,"environment":env,"pageId":page,
        "goal":input["goal"],"scope":input["scope"],"acceptance":input["acceptance"],"dependsOn":deps});
    let request_id = format!("ssa-v2-{}", &digest(&spec)[..48]);
    spec["taskKey"] = json!(format!("{task}:r{rev}"));
    spec["requestId"] = json!(request_id);
    Ok(spec)
}
fn block(kind: &str, data: &Value) -> Result<String> {
    let json = serde_json::to_string_pretty(&json!({"kind":kind,"data":data}))
        .map_err(|_| "invalid_protocol_json")?;
    Ok(format!("```json\n{json}\n```"))
}
pub fn assignment_block(spec: &Value) -> Result<String> {
    block(ASSIGNMENT, spec)
}
fn worker_status(s: &str) -> bool {
    matches!(s, "ACCEPTED" | "WORKING" | "BLOCKED" | "READY_FOR_REVIEW")
}
pub fn receipt_block(
    spec: &Value,
    status: &str,
    evidence: Vec<String>,
    blocker: Option<String>,
) -> Result<String> {
    if !worker_status(status) {
        return Err("invalid_worker_status");
    }
    let mut data = binding(spec);
    data.insert("status".into(), json!(status));
    data.insert("evidence".into(), json!(evidence));
    data.insert("blocker".into(), json!(blocker));
    block(RECEIPT, &Value::Object(data))
}
#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    pub page_id: String,
    pub page_revision: String,
    pub assignment: Value,
    pub receipt: Option<Value>,
}
pub fn decode_space_page(result: &Value, page_id: &str) -> Result<Page> {
    let p = result
        .get("structuredContent")
        .filter(|v| !v.is_null())
        .unwrap_or(result);
    if !matches!(
        p.get("error"),
        None | Some(Value::Null) | Some(Value::Bool(false))
    ) || p["content"]["page_id"].as_str() != Some(page_id)
    {
        return Err("page_read_failed");
    }
    let blocks = p["content"]["blocks"]
        .as_array()
        .ok_or("page_read_failed")?;
    let mut assignment = None;
    let mut receipt = None;
    let mut revision = Vec::new();
    for b in blocks {
        let md = b["markdown"].as_str().ok_or("invalid_page_block")?;
        revision.push(json!([b["id"], b["hash"], md]));
        let Some(rest) = md.strip_prefix("```json") else {
            continue;
        };
        let Some((white, rest)) = rest.split_once('\n') else {
            continue;
        };
        if !white.trim().is_empty() {
            continue;
        }
        let Some(body) = rest.trim_end().strip_suffix("\n```") else {
            continue;
        };
        let obj: Value = match serde_json::from_str(body) {
            Ok(obj) => obj,
            Err(_) if body.contains("statussa.") => return Err("invalid_protocol_json"),
            Err(_) => continue,
        };
        let slot = match obj["kind"].as_str() {
            Some(ASSIGNMENT) => &mut assignment,
            Some(RECEIPT) => &mut receipt,
            _ => continue,
        };
        if slot.is_some() || !obj["data"].is_object() {
            return Err("duplicate_or_invalid_protocol_block");
        }
        *slot = Some(obj["data"].clone());
    }
    Ok(Page {
        page_id: page_id.into(),
        page_revision: format!("sha256:{}", digest(&json!(revision))),
        assignment: assignment.ok_or("assignment_missing")?,
        receipt,
    })
}

/// Equivalent of the source spaceReader adapter: call only the authorized
/// host reader with the requested page ID, then validate its response envelope.
pub fn read_space_page<F>(page_id: &str, read: &mut F) -> Result<Page>
where
    F: FnMut(Value) -> Result<Value>,
{
    let response = read(json!({"page_id": page_id}))?;
    decode_space_page(&response, page_id)
}

pub fn validate_page(spec: &Value, page: &Page) -> Result<()> {
    let mut dependencies = page.assignment["dependsOn"]
        .as_array()
        .ok_or("page_assignment_mismatch")?
        .clone();
    dependencies.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    if spec["pageId"].as_str() != Some(page.page_id.as_str())
        || !bounded(&json!(page.page_revision), 256)
        || !same_binding(spec, &page.assignment)
        || ["goal", "scope", "acceptance"]
            .iter()
            .any(|k| spec[*k] != page.assignment[*k])
        || json!(dependencies) != spec["dependsOn"]
    {
        return Err("page_assignment_mismatch");
    }
    Ok(())
}

/// Normalized receipt and hash for a transactional ledger; no verification claim.
pub fn validated_receipt(spec: &Value, receipt: &Value) -> Result<(Value, String)> {
    let status = receipt["status"]
        .as_str()
        .filter(|s| worker_status(s))
        .ok_or("receipt_binding_mismatch")?;
    if !same_binding(spec, receipt) {
        return Err("receipt_binding_mismatch");
    }
    let evidence = if status == "READY_FOR_REVIEW" {
        let ev = receipt["evidence"].as_array().ok_or("evidence_required")?;
        if ev.is_empty() || ev.len() > 32 || ev.iter().any(|v| !bounded(v, 4096)) {
            return Err("evidence_required");
        }
        json!(ev)
    } else {
        json!([])
    };
    let blocker = if status == "BLOCKED" {
        if !bounded(&receipt["blocker"], 4096) {
            return Err("blocker_required");
        }
        receipt["blocker"].clone()
    } else {
        Value::Null
    };
    let mut normalized = binding(spec);
    normalized.insert("status".into(), json!(status));
    normalized.insert("evidence".into(), evidence);
    normalized.insert("blocker".into(), blocker);
    let v = Value::Object(normalized);
    let hash = digest(&v);
    Ok((v, hash))
}

pub fn validate_review(spec: &Value, report_hash: &str, v: &Value) -> Result<()> {
    let valid = v["passed"].as_bool() == Some(true)
        && same_binding(spec, v)
        && v["reportHash"].as_str() == Some(report_hash)
        && v["reviewerId"]
            .as_str()
            .is_some_and(|s| ident(s) && Some(s) != spec["agentId"].as_str())
        && v["artifactHash"].as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    if valid {
        Ok(())
    } else {
        Err("independent_verification_failed")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeMode {
    LocalOnly,
    EnvironmentAware(VerifiedEnvironmentSchema),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedEnvironmentSchema(());
impl BridgeMode {
    pub fn environment_aware(verified: bool) -> Result<Self> {
        if verified {
            Ok(Self::EnvironmentAware(VerifiedEnvironmentSchema(())))
        } else {
            Err("environment_schema_unverified")
        }
    }
    pub fn capabilities(self) -> Value {
        match self {
            Self::LocalOnly => json!({"environments":["local"],"localReportRequired":true}),
            Self::EnvironmentAware(_) => {
                json!({"environments":["git","own","local"],"localReportRequired":false})
            }
        }
    }
    fn check(self, spec: &Value) -> Result<()> {
        let agent = spec["agentId"].as_str().unwrap_or_default();
        let env = spec["environment"].as_str().unwrap_or_default();
        match self {
            Self::LocalOnly if env != "local" || !prebound(agent) => {
                Err("local_prebound_agent_required")
            }
            Self::EnvironmentAware(_) if !environment(env) || !prebound(agent) => {
                Err("prebound_agent_required")
            }
            _ => Ok(()),
        }
    }
    fn validate(self, response: Value, spec: &Value, request_id: &str) -> Result<Value> {
        let r: Value = match response["text"].as_str() {
            Some(t) => serde_json::from_str(t).map_err(|_| "invalid_bridge_json")?,
            None => response,
        };
        if r["request_id"].as_str() != Some(request_id)
            || !r["job_id"].is_string()
            || r["agent_id"] != spec["agentId"]
        {
            return Err("bridge_job_identity_mismatch");
        }
        if matches!(self, Self::EnvironmentAware(_))
            && (r["environment"] != spec["environment"]
                || r["report_mode"].as_str()
                    != Some(if spec["environment"] == "local" {
                        "local"
                    } else {
                        "space"
                    }))
        {
            return Err("bridge_environment_mismatch");
        }
        Ok(r)
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct Submission {
    pub request_id: String,
    pub job_ref: String,
    pub queue_accepted: bool,
    pub submitted: bool,
}
#[derive(Debug, PartialEq, Eq)]
pub enum ChatStatus {
    Idle,
    Busy,
    Unknown,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Observation {
    pub request_id: String,
    pub job_ref: String,
    pub submitted: bool,
    pub chat_status: ChatStatus,
}

/// Only an already-authorized host connector may be injected here.
pub fn submit<F>(
    mode: BridgeMode,
    spec: &Value,
    prompt: &str,
    request_id: &str,
    host: &mut F,
) -> Result<Submission>
where
    F: FnMut(Value) -> Result<Value>,
{
    mode.check(spec)?;
    if spec["requestId"].as_str() != Some(request_id) {
        return Err("bridge_job_identity_mismatch");
    }
    let mut request = json!({"action":"send_input","agent_id":spec["agentId"],"prompt":prompt,"request_id":request_id,"wait_s":0});
    if matches!(mode, BridgeMode::EnvironmentAware(_)) {
        request["environment"] = spec["environment"].clone();
    }
    let r = mode.validate(host(request)?, spec, request_id)?;
    if !matches!(
        r["status"].as_str(),
        Some("running" | "queued" | "completed" | "unknown")
    ) {
        return Err("bridge_submission_not_confirmed");
    }
    Ok(Submission {
        request_id: request_id.into(),
        job_ref: r["job_id"]
            .as_str()
            .ok_or("bridge_job_identity_mismatch")?
            .into(),
        queue_accepted: true,
        submitted: r["delivery_status"] == "confirmed",
    })
}
pub fn observe<F>(
    mode: BridgeMode,
    spec: &Value,
    request_id: &str,
    job_ref: Option<&str>,
    host: &mut F,
) -> Result<Observation>
where
    F: FnMut(Value) -> Result<Value>,
{
    mode.check(spec)?;
    if spec["requestId"].as_str() != Some(request_id) {
        return Err("bridge_job_identity_mismatch");
    }
    let mut request = json!({"action":"wait_agent","wait_s":0});
    if let Some(job) = job_ref.filter(|s| !s.is_empty()) {
        request["job_id"] = json!(job);
    } else {
        request["request_id"] = json!(request_id);
    }
    let r = mode.validate(host(request)?, spec, request_id)?;
    let job = r["job_id"].as_str().ok_or("bridge_job_identity_mismatch")?;
    if job_ref.is_some_and(|s| s != job) {
        return Err("bridge_job_identity_mismatch");
    }
    let chat_status = if r["remote_state"] == "finished"
        && r["stream_confirmed"] == true
        && r["status"] == "completed"
    {
        ChatStatus::Idle
    } else if match mode {
        BridgeMode::LocalOnly => r["remote_state"] == "running",
        BridgeMode::EnvironmentAware(_) => r["status"] == "running",
    } {
        ChatStatus::Busy
    } else {
        ChatStatus::Unknown
    };
    Ok(Observation {
        request_id: request_id.into(),
        job_ref: job.into(),
        submitted: r["delivery_status"] == "confirmed",
        chat_status,
    })
}

// One explicitly invoked tick; the host owns durable transactional reservations.
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskSnapshot {
    pub key: String,
    pub task_status: String,
    pub dispatch_status: String,
    pub chat_status: String,
    pub depends_on: Vec<String>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationKind {
    RefreshPage,
    Review,
    ObserveChat,
    Dispatch,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Operation {
    pub key: String,
    pub kind: OperationKind,
    pub status: &'static str,
    pub reason: Option<&'static str>,
    pub task_status: Option<String>,
    pub chat_status: Option<String>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Tick {
    pub status: &'static str,
    pub operations: Vec<Operation>,
    pub tasks: Vec<TaskSnapshot>,
}
/// `perform` must enforce owner policy, re-read current pages, reserve dispatch
/// transactionally, and independently verify before marking VERIFIED_DONE.
/// No automatic retry or timer is introduced by the scheduler.
pub trait SchedulerHost {
    fn list(&self) -> Vec<TaskSnapshot>;
    fn read_error(&self) -> Option<&'static str> {
        None
    }
    fn perform(&mut self, key: &str, operation: OperationKind) -> Result<()>;
    fn get(&self, key: &str) -> Option<TaskSnapshot> {
        self.list().into_iter().find(|t| t.key == key)
    }
}
pub struct Scheduler {
    active_limit: usize,
    budget: usize,
    running: AtomicBool,
    stopped: AtomicBool,
}
struct RunningGuard<'a>(&'a AtomicBool);
impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
fn safe_error(e: &'static str) -> &'static str {
    if !e.is_empty() && e.len() <= 80 && e.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
        e
    } else {
        "operation_failed"
    }
}
impl Scheduler {
    pub fn new(max_active: usize, max_operations: usize) -> Result<Self> {
        if !(1..=20).contains(&max_active) || !(1..=200).contains(&max_operations) {
            return Err("invalid_scheduler_config");
        }
        Ok(Self {
            active_limit: max_active,
            budget: max_operations,
            running: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        })
    }
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }
    pub fn resume(&self) {
        self.stopped.store(false, Ordering::Release);
    }
    pub fn tick<H, C>(&self, host: &mut H, cancelled: C) -> Tick
    where
        H: SchedulerHost,
        C: Fn() -> bool,
    {
        let early = |status| Tick {
            status,
            operations: Vec::new(),
            tasks: Vec::new(),
        };
        if self.running.load(Ordering::Acquire) {
            return early("BUSY");
        }
        let stopped = || self.stopped.load(Ordering::Acquire) || cancelled();
        if stopped() {
            return early("STOPPED");
        }
        if self
            .running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return early("BUSY");
        }
        let _guard = RunningGuard(&self.running);
        let mut operations = Vec::new();
        let available = |ops: &[Operation]| !stopped() && ops.len() < self.budget;
        let invoke = |host: &mut H, ops: &mut Vec<Operation>, key: &str, kind: OperationKind| {
            if !available(ops) || host.read_error().is_some() {
                return false;
            }
            let outcome = host.perform(key, kind);
            let snapshot = host.get(key);
            ops.push(Operation {
                key: key.into(),
                kind,
                status: if outcome.is_ok() { "ok" } else { "hold" },
                reason: outcome.err().map(safe_error),
                task_status: snapshot.as_ref().map(|t| t.task_status.clone()),
                chat_status: snapshot.map(|t| t.chat_status),
            });
            outcome.is_ok()
        };
        for snapshot in host.list() {
            if !available(&operations) || host.read_error().is_some() {
                break;
            }
            if snapshot.dispatch_status == "NOT_SENT" {
                continue;
            }
            let key = &snapshot.key;
            if !matches!(snapshot.task_status.as_str(), "VERIFIED_DONE" | "CANCELLED")
                && invoke(host, &mut operations, key, OperationKind::RefreshPage)
                && host
                    .get(key)
                    .is_some_and(|t| t.task_status == "READY_FOR_REVIEW")
            {
                invoke(host, &mut operations, key, OperationKind::Review);
            }
            if host.get(key).is_some_and(|t| t.chat_status != "IDLE") {
                invoke(host, &mut operations, key, OperationKind::ObserveChat);
            }
        }
        for snapshot in host.list() {
            if !available(&operations) || host.read_error().is_some() {
                break;
            }
            let active = host
                .list()
                .iter()
                .filter(|t| t.dispatch_status != "NOT_SENT" && t.chat_status != "IDLE")
                .count();
            if active >= self.active_limit {
                break;
            }
            if snapshot.task_status != "ASSIGNED"
                || snapshot.dispatch_status != "NOT_SENT"
                || snapshot.depends_on.iter().any(|key| {
                    !host
                        .get(key)
                        .is_some_and(|t| t.task_status == "VERIFIED_DONE")
                })
            {
                continue;
            }
            invoke(
                host,
                &mut operations,
                &snapshot.key,
                OperationKind::Dispatch,
            );
        }
        let tasks = host.list();
        Tick {
            status: if stopped() {
                "STOPPED"
            } else if host.read_error().is_some() {
                "HOLD"
            } else {
                "TICK_COMPLETE"
            },
            operations,
            tasks,
        }
    }
}
