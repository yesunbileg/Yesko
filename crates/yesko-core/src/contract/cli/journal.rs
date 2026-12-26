//! Human-facing journal selection and replay preflight, ported from cli.py.
//! Storage, the canonical replayability/redaction predicates, live window list,
//! and guarded action execution belong to native runtime adapters. No file I/O
//! or action execution occurs here. Never log the raw replay plan.
use super::{frontdoor::Policy, Options, ParseResult};
use serde_json::{Map, Value};

#[derive(Debug, PartialEq, Eq)]
pub struct JournalOptions {
    pub path: String,
    pub tail: i64,
    pub acts: bool,
    pub refused: bool,
    pub verbose: bool,
}
impl JournalOptions {
    pub fn parse(args: &[String]) -> ParseResult<Self> {
        let mut positional = false;
        let mut normalized = Vec::with_capacity(args.len());
        for arg in args {
            let value = if positional {
                arg.as_str()
            } else {
                match arg.as_str() {
                    "-n" => "--tail",
                    "-v" => "--verbose",
                    _ => arg.as_str(),
                }
            };
            normalized.push(value.to_owned());
            if arg == "--" {
                positional = true;
            }
        }
        let o = Options::parse(
            &normalized,
            &["tail"],
            &["acts", "refused", "verbose"],
            true,
        )?;
        Ok(Self {
            tail: o.integer("tail", 40)?,
            acts: o.flag("acts"),
            refused: o.flag("refused"),
            verbose: o.flag("verbose"),
            path: o.target.unwrap_or_default(),
        })
    }
}
#[derive(Debug, PartialEq)]
pub struct ReplayOptions {
    pub path: String,
    pub execute: bool,
    pub start: i64,
    pub end: i64,
    pub speed: f64,
    pub max_gap: f64,
    pub skip_missing: bool,
    pub yes: bool,
}
impl ReplayOptions {
    pub fn parse(args: &[String]) -> ParseResult<Self> {
        let o = Options::parse(
            args,
            &["from", "to", "speed", "max-gap"],
            &["execute", "skip-missing", "yes"],
            true,
        )?;
        let speed = o.number("speed", 1.0)?;
        if speed <= 0.0 {
            return Err("--speed must be greater than 0".into());
        }
        Ok(Self {
            execute: o.flag("execute"),
            start: o.integer("from", 0)?,
            end: o.integer("to", 0)?,
            speed,
            max_gap: o.number("max-gap", 2.0)?,
            skip_missing: o.flag("skip-missing"),
            yes: o.flag("yes"),
            path: o.target.unwrap_or_default(),
        })
    }
}
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub actions: usize,
    pub observations: usize,
    pub refused: usize,
    pub errors: usize,
    pub dry: usize,
}
pub fn counts(entries: &[Value]) -> Counts {
    let mut c = Counts::default();
    for e in entries {
        match e["kind"].as_str() {
            Some("act") => c.actions += 1,
            Some("observe") => c.observations += 1,
            _ => {}
        }
        match e["outcome"].as_str() {
            Some("refused") => c.refused += 1,
            Some("error") => c.errors += 1,
            _ => {}
        }
        if truthy(&e["dry"]) {
            c.dry += 1;
        }
    }
    c
}
pub fn select<'a>(entries: &'a [Value], opts: &JournalOptions) -> Vec<&'a Value> {
    let mut shown: Vec<_> = entries
        .iter()
        .filter(|e| {
            (!opts.acts || matches!(e["kind"].as_str(), Some("act" | "session")))
                && (!opts.refused || e["outcome"].as_str() == Some("refused"))
        })
        .collect();
    if opts.tail > 0 {
        let tail = usize::try_from(opts.tail).unwrap_or(usize::MAX);
        let start = shown.len().saturating_sub(tail);
        shown.drain(..start);
    }
    shown
}
/// Deliberately sanitize all control characters (including newline/tab) to
/// keep untrusted journal fields from rewriting the human-visible plan.
pub fn safe(s: &str) -> String {
    let mut chars = s.chars();
    let mut out: String = chars
        .by_ref()
        .take(120)
        .map(|c| if c.is_control() { '.' } else { c })
        .collect();
    if chars.next().is_some() {
        out.push_str("...");
    }
    out
}
fn show(v: &Value) -> String {
    match v.as_str() {
        Some(s) => safe(s),
        None => safe(&v.to_string()),
    }
}
pub fn format_args(args: &Value) -> String {
    let Some(obj) = args.as_object() else {
        return show(args);
    };
    let mut pairs: Vec<_> = obj.iter().collect();
    pairs.sort_by(|a, b| a.0.cmp(b.0));
    pairs
        .into_iter()
        .filter_map(|(k, v)| {
            if v.is_null() || v.as_bool() == Some(false) || v.as_str() == Some("") {
                return None;
            }
            let s = if v.get("redacted").is_some_and(truthy) {
                format!(
                    "<{} chars>",
                    v.get("chars").map_or_else(|| "?".into(), show)
                )
            } else if let Some(a) = v.as_array() {
                format!("[{}]", a.len())
            } else {
                show(v)
            };
            Some(format!("{}={s}", safe(k)))
        })
        .collect::<Vec<_>>()
        .join(" ")
}
/// Raw arguments are for a trusted executor only, never terminal output.
/// This type intentionally has no Debug implementation.
pub struct Step {
    pub seq: i64,
    pub tool: String,
    pub args: Value,
    recorded_ts: Option<String>,
    recorded_ms: Option<f64>,
}
pub struct Plan {
    pub steps: Vec<Step>,
    pub skipped: Vec<i64>,
    pub blockers: Vec<String>,
    execute: bool,
}
impl Plan {
    pub fn can_execute(&self) -> bool {
        self.execute && !self.steps.is_empty() && self.blockers.is_empty()
    }
}
fn addresses(args: &Map<String, Value>) -> impl Iterator<Item = &str> {
    ["window", "target"]
        .into_iter()
        .filter_map(|k| args.get(k)?.as_str())
        .filter(|v| v.starts_with("0x"))
}
/// `eligible` must be the native journal's canonical replayable-entry
/// predicate; `supported` must be its action allowlist, not arbitrary names.
/// The caller must fail closed if the live window list cannot be read.
#[allow(clippy::too_many_arguments)]
pub fn plan(
    entries: &[Value],
    opts: &ReplayOptions,
    policy: Policy,
    live: &[String],
    clipboard: bool,
    eligible: impl Fn(&Value) -> bool,
    supported: impl Fn(&str) -> bool,
    redacted: impl Fn(&Value) -> bool,
) -> Plan {
    let mut p = Plan {
        steps: vec![],
        skipped: vec![],
        blockers: vec![],
        execute: opts.execute,
    };
    if opts.execute && (policy.readonly || policy.dry_run) {
        p.blockers.push("policy blocks replay execution".into());
    }
    for e in entries.iter().filter(|e| eligible(e)) {
        let Some(seq) = e["seq"].as_i64() else {
            p.blockers.push("invalid recorded sequence".into());
            continue;
        };
        if (opts.start != 0 && seq < opts.start) || (opts.end != 0 && seq > opts.end) {
            continue;
        }
        let tool = e["tool"].as_str().unwrap_or("");
        let Some(args) = e["args"].as_object() else {
            p.blockers.push(format!("seq {seq}: no recorded arguments"));
            continue;
        };
        // Original preflight checks unsupported tools before skipping stale targets.
        if !supported(tool) || tool.is_empty() {
            p.blockers.push(format!("seq {seq}: unsupported tool"));
        } else if args.is_empty() {
            p.blockers.push(format!("seq {seq}: no recorded arguments"));
        } else if tool == "click_ui" && args.get("mark").is_some_and(truthy) {
            p.blockers.push(format!(
                "seq {seq}: live numbered-control snapshot required"
            ));
        } else if tool == "clipboard" && !clipboard {
            p.blockers.push(format!("seq {seq}: clipboard is opt-in"));
        }
        let missing = addresses(args).any(|a| !live.iter().any(|v| v == a));
        if missing && opts.skip_missing {
            p.skipped.push(seq);
            continue;
        }
        if missing {
            p.blockers
                .push(format!("seq {seq}: recorded window missing"));
        }
        if args.get("text").is_some_and(&redacted) {
            p.blockers
                .push(format!("seq {seq}: recorded text redacted"));
        }
        let mut args = args.clone();
        args.remove("then");
        p.steps.push(Step {
            seq,
            tool: tool.into(),
            args: Value::Object(args),
            recorded_ts: e["ts"].as_str().map(str::to_owned),
            recorded_ms: match e.get("ms") {
                None => Some(0.0),
                Some(v) => numeric(v),
            },
        });
    }
    if p.steps.is_empty() {
        p.blockers.push("nothing left to replay".into());
    }
    p
}

// Journal presentation follows cli.py::_fmt_entry and journal_cmd. Timezone
// conversion belongs to the host: do not silently display UTC as local time.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(v) => *v,
        Value::Number(v) => v.as_f64().is_some_and(|n| n != 0.0),
        Value::String(v) => !v.is_empty(),
        Value::Array(v) => !v.is_empty(),
        Value::Object(v) => !v.is_empty(),
    }
}

fn field(entry: &Value, key: &str, default: &str) -> String {
    entry.get(key).map_or_else(|| safe(default), show)
}

/// The clock callback must convert the recorded ISO timestamp to local HH:MM:SS.
/// Missing, invalid or non-HH:MM:SS outputs use the original placeholder.
pub fn format_entry(
    entry: &Value,
    verbose: bool,
    local_clock: impl Fn(&str) -> Option<String>,
) -> String {
    let seq = field(entry, "seq", "?");
    let when = entry["ts"]
        .as_str()
        .and_then(local_clock)
        .filter(|clock| {
            let b = clock.as_bytes();
            b.len() == 8
                && b[2] == b':'
                && b[5] == b':'
                && b.iter()
                    .enumerate()
                    .all(|(i, c)| i == 2 || i == 5 || c.is_ascii_digit())
                && clock[..2].parse::<u8>().is_ok_and(|n| n < 24)
                && clock[3..5].parse::<u8>().is_ok_and(|n| n < 60)
                && clock[6..].parse::<u8>().is_ok_and(|n| n < 60)
        })
        .unwrap_or_else(|| "--:--:--".into());
    if entry["kind"].as_str() == Some("session") {
        let mut event = field(entry, "event", "");
        if truthy(&entry["source"]) {
            event.push_str(&format!(" ({})", show(&entry["source"])));
        }
        let pid = field(entry, "pid", "None");
        let tail = if entry["event"].as_str() == Some("start") {
            let flags = entry["mode"]
                .as_object()
                .map(|mode| {
                    mode.iter()
                        .filter(|(_, v)| truthy(v))
                        .map(|(k, v)| format!("{}={}", safe(k), show(v)))
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            let flags = if flags.is_empty() {
                "no trust flags set"
            } else {
                &flags
            };
            format!("{} {flags}", field(entry, "version", ""))
                .trim()
                .to_owned()
        } else {
            String::new()
        };
        return format!("{seq:>5}  {when}  session {event} pid {pid} {tail}");
    }
    let kind = if entry["kind"].as_str() == Some("act") {
        "act "
    } else {
        "look"
    };
    let tool = field(entry, "tool", "?");
    let detail = format_args(&entry["args"]);
    let mut line = format!("{seq:>5}  {when}  {kind} {tool:<10} {detail}");
    if truthy(&entry["dry"]) {
        line.push_str("  (dry)");
    }
    if truthy(&entry["source"]) {
        line.push_str(&format!("  ({})", show(&entry["source"])));
    }
    if truthy(&entry["by"]) {
        line.push_str(&format!("  (by {})", show(&entry["by"])));
    }
    let outcome = field(entry, "outcome", "?");
    if outcome != "ok" {
        let extra = format!(
            "\n                  {}  {}",
            outcome.to_uppercase(),
            field(entry, "error", "")
        );
        line.push_str(extra.trim_end());
    } else if verbose && truthy(&entry["result"]) {
        line.push_str(&format!("\n                  {}", show(&entry["result"])));
    }
    line
}

/// Full human-facing report; storage and path resolution are outside this module.
pub fn format_report(
    source: &str,
    entries: &[Value],
    opts: &JournalOptions,
    local_clock: impl Fn(&str) -> Option<String>,
) -> String {
    let mut result = format!("{}  ({} entries)\n\n", safe(source), entries.len());
    for entry in select(entries, opts) {
        result.push_str(&format_entry(entry, opts.verbose, &local_clock));
        result.push('\n');
    }
    let c = counts(entries);
    result.push_str(&format!(
        "\n{} actions ({} dry), {} observations, {} refused by a trust layer, {} errors\n",
        c.actions, c.dry, c.observations, c.refused, c.errors
    ));
    result
}

fn numeric(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str()?.trim().parse::<f64>().ok())
        .filter(|n| n.is_finite())
}

impl Step {
    /// cli.py::_gap_before: timestamp of completion minus the later call's
    /// duration. Invalid/missing timestamps or duration have zero think time.
    /// `epoch_seconds` must implement the host's ISO timestamp semantics.
    pub fn gap_before(
        &self,
        previous: Option<&Self>,
        epoch_seconds: impl Fn(&str) -> Option<f64>,
    ) -> f64 {
        let gap = (|| {
            let a = epoch_seconds(previous?.recorded_ts.as_deref()?)?;
            let b = epoch_seconds(self.recorded_ts.as_deref()?)?;
            let ms = self.recorded_ms?;
            let gap = b - a - ms / 1000.0;
            gap.is_finite().then_some(gap.max(0.0))
        })();
        gap.unwrap_or(0.0)
    }
}

impl Plan {
    /// Pure schedule for selected (not skipped) actions. Cap BEFORE scaling,
    /// as in cli.py. No sleep, countdown, or action is performed here.
    /// Reject nonfinite delays rather than constructing an unbounded sleep.
    pub fn replay_delays(
        &self,
        opts: &ReplayOptions,
        epoch_seconds: impl Fn(&str) -> Option<f64>,
    ) -> ParseResult<Vec<f64>> {
        if !opts.speed.is_finite() || opts.speed <= 0.0 || !opts.max_gap.is_finite() {
            return Err("invalid replay timing options".into());
        }
        let mut previous = None;
        let mut delays = Vec::with_capacity(self.steps.len());
        for step in &self.steps {
            let delay = step
                .gap_before(previous, &epoch_seconds)
                .min(opts.max_gap.max(0.0))
                / opts.speed;
            if !delay.is_finite() {
                return Err("replay delay is not finite".into());
            }
            delays.push(delay);
            previous = Some(step);
        }
        Ok(delays)
    }

    /// Original replay countdown is three seconds unless --yes is supplied.
    /// The host must still enforce policy, cancellation and safe seat ownership.
    pub fn countdown_seconds(&self, opts: &ReplayOptions) -> Option<u8> {
        (self.can_execute() && opts.execute && !opts.yes).then_some(3)
    }
}
