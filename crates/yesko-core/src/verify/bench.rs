//! Typed benchmark and language-inventory calculations. No provider calls.
use std::collections::{BTreeMap, BTreeSet};

pub const COMPONENT_NAMES: [&str; 6] = [
    "schema",
    "discovery",
    "arguments",
    "results",
    "screenshots",
    "retries",
];
pub const HELLO_TASK: &str = "Сайн уу";
pub const REDUCTION_TARGET: f64 = 0.5;
pub const STARTUP_TARGET: f64 = 0.9;
pub const WARM_P95_TARGET_MS: f64 = 100.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairKind {
    Legacy,
    Gateway,
}
impl PairKind {
    pub fn baseline(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Gateway => "baseline",
        }
    }
    pub fn candidate(self) -> &'static str {
        match self {
            Self::Legacy => "compact",
            Self::Gateway => "gateway",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tokens {
    Components([u64; 6]),
    ModelInput(u64),
}
impl Tokens {
    fn count(self) -> u128 {
        match self {
            Self::Components(c) => c.iter().map(|&n| u128::from(n)).sum(),
            Self::ModelInput(n) => u128::from(n),
        }
    }
    fn model_input(self) -> bool {
        matches!(self, Self::ModelInput(_))
    }
    fn schema_only(self) -> bool {
        match self {
            Self::Components(c) => c[1..].iter().all(|&n| n == 0),
            Self::ModelInput(_) => true,
        }
    }
}
#[derive(Clone, Debug)]
pub struct Trace {
    pub task: String,
    pub client: String,
    pub model: String,
    pub initial_state: String,
    pub profile: String,
    pub success: bool,
    pub tokens: Tokens,
    pub round_trips: u64,
    pub wall_time_s: Option<f64>,
    pub no_tool: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceOrigin {
    Fixture,
    Live,
}
/// Caller attests provenance of the entire paired-trace/live/latency bundle.
/// This module does not authenticate receipts or execute external providers.
#[derive(Clone, Debug)]
pub struct ReleaseEvidence {
    pub revision: String,
    pub live_passed: bool,
    pub warm_p95_ms: f64,
    pub origin: EvidenceOrigin,
}
#[derive(Clone, Debug)]
pub struct ClientReport {
    pub client: String,
    pub pairs: usize,
    pub median_token_reduction: f64,
    pub median_call_reduction: f64,
    pub median_wall_time_reduction: Option<f64>,
    pub baseline_success: usize,
    pub candidate_success: usize,
    pub baseline_wall_time_s: f64,
    pub candidate_wall_time_s: f64,
    pub startup_reduction: Option<f64>,
    pub startup_target_met: Option<bool>,
    pub trace_gate_passed: bool,
    pub qualified: bool,
    pub blockers: Vec<String>,
}
fn nonnegative(n: f64) -> bool {
    n.is_finite() && n >= 0.0
}
fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    let i = values.len() / 2;
    if values.len().is_multiple_of(2) {
        values[i - 1] / 2.0 + values[i] / 2.0
    } else {
        values[i]
    }
}
fn reduction(before: u128, after: u128) -> f64 {
    1.0 - (after as f64 / before as f64)
}

/// The exact 20 IDs must be supplied by the caller from the frozen task manifest.
/// An empty selection, duplicate tasks or clients, and malformed pairs fail closed.
pub fn compare(
    kind: PairKind,
    tasks: &[String],
    clients: &[&str],
    traces: &[Trace],
    revision: &str,
    evidence: Option<&ReleaseEvidence>,
) -> Result<Vec<ClientReport>, String> {
    let expected: BTreeSet<&str> = tasks.iter().map(String::as_str).collect();
    if tasks.len() != 20
        || expected.len() != 20
        || expected
            .iter()
            .any(|s| s.trim().is_empty() || *s == HELLO_TASK || *s == "hello")
    {
        return Err("exactly 20 unique task IDs required".into());
    }
    let selected: BTreeSet<&str> = clients.iter().copied().collect();
    if selected.is_empty()
        || selected.len() != clients.len()
        || (kind == PairKind::Legacy && clients.len() != 1)
        || (kind == PairKind::Gateway
            && selected.iter().any(|c| !matches!(*c, "codex" | "opencode")))
        || selected.iter().any(|c| c.trim().is_empty())
    {
        return Err("invalid client selection".into());
    }
    if kind == PairKind::Legacy && evidence.is_some() {
        return Err("release evidence requires gateway traces".into());
    }
    if let Some(e) = evidence {
        if !nonnegative(e.warm_p95_ms) {
            return Err("invalid warm p95".into());
        }
    }
    let mut reports = Vec::new();
    for &client in clients {
        let mut groups: BTreeMap<&str, [Option<&Trace>; 2]> = BTreeMap::new();
        let mut model = None;
        let mut counter = None;
        for row in traces {
            if kind == PairKind::Gateway && !matches!(row.client.as_str(), "codex" | "opencode") {
                return Err("unknown client".into());
            }
            if row.client != client {
                if kind == PairKind::Legacy {
                    return Err("legacy requires one client".into());
                }
                continue;
            }
            if row.model.trim().is_empty()
                || row.initial_state.trim().is_empty()
                || row.task.trim().is_empty()
            {
                return Err("empty trace identity".into());
            }
            if *model.get_or_insert(row.model.as_str()) != row.model.as_str() {
                return Err("model mismatch".into());
            }
            if kind == PairKind::Legacy && row.tokens.model_input() {
                return Err("legacy requires all six token components".into());
            }
            if *counter.get_or_insert(row.tokens.model_input()) != row.tokens.model_input() {
                return Err("mixed token counters".into());
            }
            match row.wall_time_s {
                Some(v) if !nonnegative(v) => return Err("invalid wall time".into()),
                None if kind == PairKind::Gateway => {
                    return Err("gateway requires wall time".into())
                }
                _ => {}
            }
            let hello = row.task == HELLO_TASK || row.task == "hello" || row.no_tool;
            let task = if kind == PairKind::Gateway && hello {
                HELLO_TASK
            } else {
                row.task.as_str()
            };
            if task == HELLO_TASK {
                if kind != PairKind::Gateway {
                    return Err("legacy has no hello session".into());
                }
                if !row.no_tool || !row.success || row.round_trips != 0 || !row.tokens.schema_only()
                {
                    return Err("invalid no-tool hello".into());
                }
            } else if !expected.contains(task) || row.no_tool {
                return Err("unexpected task".into());
            }
            let slot = if row.profile == kind.baseline() {
                0
            } else if row.profile == kind.candidate() {
                1
            } else {
                return Err("unexpected profile".into());
            };
            if groups.entry(task).or_insert([None, None])[slot]
                .replace(row)
                .is_some()
            {
                return Err("duplicate profile".into());
            }
        }
        let needed = 20 + (if kind == PairKind::Gateway { 1 } else { 0 });
        if groups.len() != needed || (kind == PairKind::Gateway && !groups.contains_key(HELLO_TASK))
        {
            return Err("incomplete task coverage".into());
        }
        let (mut tokens, mut calls, mut walls) = (Vec::new(), Vec::new(), Vec::new());
        let (mut base_ok, mut cand_ok) = (0, 0);
        let (mut base_wall, mut cand_wall) = (0.0, 0.0);
        let mut startup = None;
        for (task, pair) in groups {
            let [Some(old), Some(new)] = pair else {
                return Err("missing paired profile".into());
            };
            if old.initial_state != new.initial_state {
                return Err("initial-state mismatch".into());
            }
            let before = old.tokens.count();
            if before == 0 {
                return Err("zero baseline tokens".into());
            }
            let token_reduction = reduction(before, new.tokens.count());
            if task == HELLO_TASK {
                startup = Some(token_reduction);
                continue;
            }
            if old.round_trips == 0 {
                return Err("zero baseline round trips".into());
            }
            tokens.push(token_reduction);
            calls.push(reduction(
                u128::from(old.round_trips),
                u128::from(new.round_trips),
            ));
            base_ok += old.success as usize;
            cand_ok += new.success as usize;
            if let (Some(a), Some(b)) = (old.wall_time_s, new.wall_time_s) {
                base_wall += a;
                cand_wall += b;
                if a > 0.0 {
                    let ratio = 1.0 - b / a;
                    if !ratio.is_finite() {
                        return Err("wall ratio overflow".into());
                    }
                    walls.push(ratio);
                }
                if !base_wall.is_finite() || !cand_wall.is_finite() {
                    return Err("wall total overflow".into());
                }
            }
        }
        let token = median(tokens);
        let call = median(calls);
        let mut blockers = Vec::new();
        if token < REDUCTION_TARGET {
            blockers.push("median token reduction below 50%".into());
        }
        if call < REDUCTION_TARGET {
            blockers.push("median call reduction below 50%".into());
        }
        if cand_ok < base_ok {
            blockers.push("success regression".into());
        }
        // Startup is separate, but mandatory for gateway qualification.
        if kind == PairKind::Gateway && !startup.is_some_and(|x| x >= STARTUP_TARGET) {
            blockers.push("startup token reduction below 90% or missing".into());
        }
        let trace_gate_passed = blockers.is_empty();
        if revision.trim().is_empty() {
            blockers.push("missing frozen candidate revision".into());
        }
        match evidence {
            None => blockers.push("live correctness and warm p95 not recorded".into()),
            Some(e) => {
                if e.origin != EvidenceOrigin::Live {
                    blockers.push("fixture evidence cannot qualify".into());
                }
                if e.revision != revision {
                    blockers.push("evidence revision mismatch".into());
                }
                if !e.live_passed {
                    blockers.push("live checks not passed".into());
                }
                if e.warm_p95_ms >= WARM_P95_TARGET_MS {
                    blockers.push("warm gateway p95 not below 100 ms".into());
                }
            }
        }
        reports.push(ClientReport {
            client: client.into(),
            pairs: 20,
            median_token_reduction: token,
            median_call_reduction: call,
            median_wall_time_reduction: if walls.is_empty() {
                None
            } else {
                Some(median(walls))
            },
            baseline_success: base_ok,
            candidate_success: cand_ok,
            baseline_wall_time_s: base_wall,
            candidate_wall_time_s: cand_wall,
            startup_reduction: startup,
            startup_target_met: startup.map(|x| x >= STARTUP_TARGET),
            trace_gate_passed,
            qualified: blockers.is_empty(),
            blockers,
        });
    }
    Ok(reports)
}

#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub elapsed_ms: f64,
    pub backend_ms: f64,
}
#[derive(Clone, Debug)]
pub struct WarmSummary {
    pub samples: usize,
    pub warmup: usize,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub overhead_p95_ms: f64,
    pub target_met: bool,
}
/// Samples are actual caller-supplied measurements, not generated latency claims.
pub fn summarize_warm(samples: &[Sample], warmup: usize) -> Result<WarmSummary, String> {
    if warmup >= samples.len()
        || samples
            .iter()
            .any(|s| !nonnegative(s.elapsed_ms) || !nonnegative(s.backend_ms))
    {
        return Err("invalid samples or warmup".into());
    }
    let mut values: Vec<f64> = samples[warmup..].iter().map(|s| s.elapsed_ms).collect();
    let mut overhead: Vec<f64> = samples[warmup..]
        .iter()
        .map(|s| (s.elapsed_ms - s.backend_ms).max(0.0))
        .collect();
    values.sort_by(f64::total_cmp);
    overhead.sort_by(f64::total_cmp);
    let n = values.len();
    let index = n - n / 20 - 1; // ceil(0.95*n)-1 without overflow
    let p95 = values[index];
    Ok(WarmSummary {
        samples: n,
        warmup,
        p50_ms: median(values),
        p95_ms: p95,
        overhead_p95_ms: overhead[index],
        target_met: p95 < WARM_P95_TARGET_MS,
    })
}
/// UTF-8 schema size only. Never report bytes as tokens.
pub fn schema_bytes(encoded_schema: &str) -> usize {
    encoded_schema.len()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileRole {
    FirstPartyRuntime,
    NonRuntime,
    ThirdParty,
    Unclassified,
}
#[derive(Clone, Debug)]
pub struct RuntimeFile {
    pub path: String,
    pub role: FileRole,
}
#[derive(Clone, Debug)]
pub struct LanguageAudit {
    pub rust_files: usize,
    pub other_runtime: Vec<String>,
    pub unknown_runtime: Vec<String>,
    pub excluded_files: usize,
    pub complete_inventory: bool,
    pub all_rust: bool,
}
/// Classification-only audit. Caller must enumerate the frozen tree, including
/// extensionless executables, build/runtime entry points and generated code.
/// A suffix is not content proof; an all_rust result is an inventory result only.
pub fn audit_languages(
    files: &[RuntimeFile],
    complete_inventory: bool,
) -> Result<LanguageAudit, String> {
    let mut seen = BTreeSet::new();
    let mut result = LanguageAudit {
        rust_files: 0,
        other_runtime: Vec::new(),
        unknown_runtime: Vec::new(),
        excluded_files: 0,
        complete_inventory,
        all_rust: false,
    };
    for f in files {
        if f.path.is_empty()
            || f.path.contains('\\')
            || f.path.contains('\0')
            || f.path
                .split('/')
                .any(|p| p.is_empty() || p == "." || p == "..")
            || !seen.insert(f.path.as_str())
        {
            return Err("invalid or duplicate relative inventory path".into());
        }
        match f.role {
            FileRole::NonRuntime | FileRole::ThirdParty => result.excluded_files += 1,
            FileRole::Unclassified => result.unknown_runtime.push(f.path.clone()),
            FileRole::FirstPartyRuntime => match std::path::Path::new(&f.path)
                .extension()
                .and_then(|e| e.to_str())
            {
                Some("rs") => result.rust_files += 1,
                Some(
                    "py" | "pyw" | "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "go" | "sh"
                    | "bash" | "zsh" | "fish" | "c" | "cpp" | "cc" | "cs" | "java" | "kt" | "rb"
                    | "lua" | "pl" | "php" | "ps1" | "swift" | "zig" | "wasm",
                ) => result.other_runtime.push(f.path.clone()),
                _ => result.unknown_runtime.push(f.path.clone()),
            },
        }
    }
    result.other_runtime.sort();
    result.unknown_runtime.sort();
    result.all_rust = complete_inventory
        && result.rust_files > 0
        && result.other_runtime.is_empty()
        && result.unknown_runtime.is_empty();
    Ok(result)
}
