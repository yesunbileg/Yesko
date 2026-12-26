//! Transport-independent compact workflow orchestration. The host owns durable jobs,
//! authorization, resource locking, action schemas and actual provider execution.
use serde_json::{json, Map, Value};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub status: String,
    pub message: String,
    details: Map<String, Value>,
}

impl Fault {
    pub fn new(status: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status: status.into(),
            message: message.into(),
            details: Map::new(),
        }
    }
    /// Add structured, already-sanitized fault metadata (e.g. availability).
    /// Reserved envelope fields cannot be replaced by details.
    pub fn with_details(mut self, mut details: Map<String, Value>) -> Self {
        details.remove("status");
        details.remove("message");
        self.details.extend(details);
        self
    }

    pub fn result(&self) -> Value {
        let mut result = self.details.clone();
        result.insert("status".into(), Value::String(self.status.clone()));
        result.insert("message".into(), Value::String(self.message.clone()));
        Value::Object(result)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Contract {
    pub readonly: bool,
    pub idempotent: bool,
}

/// The adapter must enforce schema validation (including static descendants of
/// unresolved references), availability, authorization and resource locking.
/// Calls to contract/validate_params must be side-effect-free.
/// `crate::exec::workflow_schema::validate_static` can assist a typed registry adapter
/// for unresolved parameters; it does not replace full resolved validation.
pub trait Backend {
    fn contract(&self, action: &str) -> Result<Contract, Fault>;
    fn validate_params(&self, action: &str, params: &Value, allow_refs: bool) -> Result<(), Fault>;
    /// Check capability availability before any execution or simulated mutation.
    fn check_available(&self, action: &str) -> Result<(), Fault>;
    /// Honor cancellation and the absolute monotonic deadline during blocking work.
    fn execute(
        &mut self,
        action: &str,
        params: Value,
        dryrun: bool,
        deadline: f64,
    ) -> Result<Value, Fault>;
}

/// Time is monotonic seconds in a single clock domain. Sleep must be interruptible.
pub trait Context {
    fn now(&self) -> f64;
    fn deadline(&self) -> f64 {
        f64::INFINITY
    }
    fn check(&mut self) -> Result<(), Fault>;
    fn sleep(&mut self, seconds: f64) -> Result<(), Fault>;
    fn progress(&mut self, value: Value);
}

fn invalid(message: &str) -> Fault {
    Fault::new("invalid_params", message)
}
fn bad_ref(message: &str) -> Fault {
    Fault::new("invalid_reference", message)
}

pub fn lookup<'a>(value: &'a Value, path: &str) -> Result<&'a Value, Fault> {
    let mut current = value;
    if path.is_empty() {
        return Ok(current);
    }
    for part in path.split('.') {
        let next = match current {
            Value::Object(map) => map.get(part),
            Value::Array(items) => part.trim().parse::<i64>().ok().and_then(|index| {
                let index = if index < 0 {
                    i64::try_from(items.len()).ok()?.checked_add(index)?
                } else {
                    index
                };
                usize::try_from(index).ok().and_then(|i| items.get(i))
            }),
            _ => None,
        };
        current = next.ok_or_else(|| bad_ref(&format!("Cannot resolve result path: {path}")))?;
    }
    Ok(current)
}

pub fn resolve(value: &Value, results: &Value) -> Result<Value, Fault> {
    match value {
        Value::Object(map) if map.len() == 1 && map.contains_key("$ref") => {
            let path = map["$ref"]
                .as_str()
                .ok_or_else(|| bad_ref("Reference must be a string."))?;
            Ok(lookup(results, path)?.clone())
        }
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| Ok((k.clone(), resolve(v, results)?)))
            .collect::<Result<Map<String, Value>, Fault>>()
            .map(Value::Object),
        Value::Array(items) => items
            .iter()
            .map(|v| resolve(v, results))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        _ => Ok(value.clone()),
    }
}

fn root(path: &str) -> &str {
    path.split('.').next().unwrap_or("")
}

fn check_refs(value: &Value, allowed: &HashSet<&str>) -> Result<(), Fault> {
    match value {
        Value::Object(map) if map.contains_key("$ref") => {
            if map.len() != 1
                || !map["$ref"]
                    .as_str()
                    .is_some_and(|p| allowed.contains(root(p)))
            {
                return Err(bad_ref("References must point to earlier steps."));
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                check_refs(v, allowed)?;
            }
        }
        Value::Array(items) => {
            for v in items {
                check_refs(v, allowed)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn identifier(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c == '_' || unicode_ident::is_xid_start(c))
        && chars.all(unicode_ident::is_xid_continue)
}

fn number(
    value: Option<&Value>,
    default: f64,
    min: f64,
    max: f64,
    exclusive_min: bool,
) -> Result<f64, Fault> {
    let n = match value {
        Some(v) => v
            .as_f64()
            .ok_or_else(|| invalid("Expected numeric timeout/interval."))?,
        None => default,
    };
    if !n.is_finite() || n > max || n < min || (exclusive_min && n == min) {
        return Err(invalid("Invalid polling interval/timeout."));
    }
    Ok(n)
}

fn retry(step: &Map<String, Value>) -> Result<u64, Fault> {
    match step.get("retry") {
        None => Ok(0),
        Some(v) => v
            .as_u64()
            .filter(|n| *n <= 3)
            .ok_or_else(|| invalid("retry must be an integer from 0 to 3.")),
    }
}

/// Validate every step before executing any action. References are permitted only
/// in params and condition equality operands, never in IDs or action names.
pub fn validate_workflow<B: Backend>(backend: &B, steps: &Value) -> Result<(), Fault> {
    let steps = steps
        .as_array()
        .filter(|s| (1..=256).contains(&s.len()))
        .ok_or_else(|| invalid("A workflow needs 1..256 steps."))?;
    let mut previous: HashSet<&str> = HashSet::new();
    for value in steps {
        let step = value
            .as_object()
            .ok_or_else(|| invalid("Every step needs id, action and optional params."))?;
        if step.keys().any(|k| {
            !matches!(
                k.as_str(),
                "id" | "action" | "params" | "when" | "assert" | "retry" | "wait"
            )
        }) {
            return Err(invalid("Unknown workflow step fields."));
        }
        let id = step
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| identifier(id) && !previous.contains(id))
            .ok_or_else(|| invalid("Step IDs must be unique identifiers."))?;
        let action = step
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Every step needs an action string."))?;
        let contract = backend.contract(action)?;
        let empty = json!({});
        let params = step.get("params").unwrap_or(&empty);
        check_refs(params, &previous)?;
        if !params.is_object() {
            return Err(invalid("Expected parameter object."));
        }
        backend.validate_params(action, params, true)?;
        if retry(step)? > 0 && !contract.idempotent {
            return Err(invalid("Retries require an idempotent capability."));
        }
        if step.contains_key("wait") && !contract.readonly {
            return Err(invalid("Wait polling can only repeat observations."));
        }
        for key in ["when", "assert", "wait"] {
            if let Some(value) = step.get(key) {
                let cond = value
                    .as_object()
                    .ok_or_else(|| invalid("Invalid condition."))?;
                let path = cond
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| invalid("Invalid condition path."))?;
                let equals = cond
                    .get("equals")
                    .ok_or_else(|| invalid("Condition requires equals."))?;
                if cond.keys().any(|k| {
                    !matches!(k.as_str(), "path" | "equals")
                        && !(key == "wait" && matches!(k.as_str(), "timeout_s" | "interval_s"))
                }) {
                    return Err(invalid("Unknown condition fields."));
                }
                if key == "when" && !previous.contains(root(path)) {
                    return Err(bad_ref("when.path must point to an earlier step."));
                }
                if key == "wait" {
                    number(cond.get("interval_s"), 0.2, 0.05, 60.0, false)?;
                    number(cond.get("timeout_s"), 30.0, 0.0, 86400.0, true)?;
                }
                let mut allowed = previous.clone();
                if key == "assert" {
                    allowed.insert(id);
                }
                check_refs(equals, &allowed)?;
            }
        }
        previous.insert(id);
    }
    Ok(())
}

// Python's JSON equality compares numeric values (including bools) recursively.
// Preserve exact integer comparison; float/integer equality checks integer range
// before casting to avoid rounding large integers into false equality.
fn numeric_eq(a: &Value, b: &Value) -> Option<bool> {
    fn integer(v: &Value) -> Option<i128> {
        v.as_i64()
            .map(i128::from)
            .or_else(|| v.as_u64().map(i128::from))
            .or_else(|| v.as_bool().map(|v| if v { 1 } else { 0 }))
    }
    let (a_int, b_int) = (integer(a), integer(b));
    match (a_int, b_int) {
        (Some(x), Some(y)) => Some(x == y),
        (Some(x), None) => b
            .as_f64()
            .map(|y| y.fract() == 0.0 && y.abs() <= 2_f64.powi(65) && x == y as i128),
        (None, Some(y)) => a
            .as_f64()
            .map(|x| x.fract() == 0.0 && x.abs() <= 2_f64.powi(65) && x as i128 == y),
        (None, None) => Some(a.as_f64()? == b.as_f64()?),
    }
}

fn equal(a: &Value, b: &Value) -> bool {
    if let Some(eq) = numeric_eq(a, b) {
        return eq;
    }
    match (a, b) {
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(a, b)| equal(a, b))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, a)| y.get(k).is_some_and(|b| equal(a, b)))
        }
        _ => a == b,
    }
}

fn matches_condition(cond: &Value, base: &Value, results: &Value) -> Result<bool, Fault> {
    let path = cond["path"]
        .as_str()
        .ok_or_else(|| invalid("Invalid condition path."))?;
    Ok(equal(
        lookup(base, path)?,
        &resolve(&cond["equals"], results)?,
    ))
}

fn check<C: Context>(ctx: &mut C, deadline: f64) -> Result<(), Fault> {
    ctx.check()?;
    if ctx.now() >= deadline {
        return Err(Fault::new("timeout", "Workflow deadline reached."));
    }
    Ok(())
}

fn sleep<C: Context>(ctx: &mut C, seconds: f64, deadline: f64) -> Result<(), Fault> {
    check(ctx, deadline)?;
    ctx.sleep(seconds.min(deadline - ctx.now()))?;
    check(ctx, deadline)
}

fn status(result: &Value) -> &str {
    match result.get("status") {
        None => "ok",
        Some(value) => value.as_str().unwrap_or("backend_error"),
    }
}

fn step_run<B: Backend + Context>(
    host: &mut B,
    step: &Map<String, Value>,
    results: &Value,
    deadline: f64,
    dryrun: bool,
) -> Result<(String, Value), Fault> {
    let action = step["action"]
        .as_str()
        .ok_or_else(|| invalid("Invalid action."))?;
    let empty = json!({});
    let wait = step.get("wait");
    let poll_deadline = if let Some(wait) = wait {
        deadline.min(host.now() + number(wait.get("timeout_s"), 30.0, 0.0, 86400.0, true)?)
    } else {
        deadline
    };
    let mut attempts = 0;
    let max_retries = retry(step)?;
    loop {
        check(host, deadline)?;
        let executed: Result<Value, Fault> = (|| {
            let params = resolve(step.get("params").unwrap_or(&empty), results)?;
            if !params.is_object() {
                return Err(invalid("Expected parameter object."));
            }
            host.validate_params(action, &params, false)?;
            host.check_available(action)?;
            check(host, deadline)?;
            // A dry-run mutation never reaches a provider.
            if dryrun && !host.contract(action)?.readonly {
                return Ok(json!({"status":"dry_run","action":action,"delivered":false}));
            }
            host.execute(action, params, dryrun, deadline)
        })();
        let result = executed.unwrap_or_else(|fault: Fault| fault.result());
        let state = status(&result).to_owned();
        if matches!(state.as_str(), "backend_error" | "failed" | "timeout")
            && attempts < max_retries
        {
            attempts += 1;
            sleep(host, 0.2, deadline)?;
            continue;
        }
        if state != "ok" || wait.is_none() {
            return Ok((state, result));
        }
        if let Some(wait) = wait {
            if matches_condition(wait, &result, results)? {
                return Ok((state, result));
            }
            if host.now() >= poll_deadline {
                return Ok(("timeout".to_owned(), result));
            }
            // Preserve the reference behavior of checking poll timeout after an observation.
            // The overall workflow deadline remains a strict bound on new dispatches.
            sleep(
                host,
                number(wait.get("interval_s"), 0.2, 0.05, 60.0, false)?,
                deadline,
            )?;
        }
    }
}

/// Admission check for the host's durable-job submission boundary. Call before
/// creating a job, and retain an owned copy of the validated request. The worker
/// revalidates in `run` so changed registry contracts cannot bypass preflight.
pub fn validate_submission<B: Backend>(
    backend: &B,
    steps: &Value,
    timeout_s: f64,
    readonly: bool,
) -> Result<(), Fault> {
    if readonly {
        return Err(Fault::new(
            "permission_required",
            "Workflows require acting access.",
        ));
    }
    validate_workflow(backend, steps)?;
    if !timeout_s.is_finite() || timeout_s <= 0.0 || timeout_s > 86400.0 {
        return Err(invalid("timeout_s must be within (0,86400]."));
    }
    Ok(())
}

/// Run an already-admitted compact workflow synchronously. The caller owns job
/// submission and persistence. Preflight failures are Err; step failures are the
/// legacy result envelope with stopped_at, completed_steps and partial results.
pub fn run<B: Backend + Context>(
    host: &mut B,
    steps: &Value,
    timeout_s: f64,
    readonly: bool,
    dryrun: bool,
) -> Result<Value, Fault> {
    validate_submission(host, steps, timeout_s, readonly)?;
    let deadline = host.deadline().min(host.now() + timeout_s);
    let steps = steps
        .as_array()
        .ok_or_else(|| invalid("Expected steps array."))?;
    let mut results = Value::Object(Map::new());
    let mut completed = Vec::<String>::new();
    for (index, value) in steps.iter().enumerate() {
        let step = value
            .as_object()
            .ok_or_else(|| invalid("Expected step object."))?;
        let id = step["id"]
            .as_str()
            .ok_or_else(|| invalid("Expected step ID."))?;
        host.progress(
            json!({"step":id,"completed":index,"total":steps.len(),"completed_steps":completed}),
        );
        let outcome: Result<String, Fault> = (|| {
            check(host, deadline)?;
            if let Some(cond) = step.get("when") {
                if !matches_condition(cond, &results, &results)? {
                    results[id] = json!({"status":"skipped"});
                    return Ok("ok".to_owned());
                }
            }
            let (mut state, result) = step_run(host, step, &results, deadline, dryrun)?;
            results[id] = result;
            if state == "ok" {
                completed.push(id.to_owned());
                if let Some(cond) = step.get("assert") {
                    if !matches_condition(cond, &results[id], &results)? {
                        state = "verification_failed".to_owned();
                    }
                }
            }
            Ok(state)
        })();
        let state = match outcome {
            Ok(state) => state,
            Err(fault) => {
                if results.get(id).is_none() {
                    results[id] = fault.result();
                }
                fault.status
            }
        };
        if state != "ok" {
            return Ok(
                json!({"status":state,"stopped_at":id,"completed_steps":completed,"steps":results}),
            );
        }
    }
    Ok(json!({"status":"ok","steps":results}))
}
