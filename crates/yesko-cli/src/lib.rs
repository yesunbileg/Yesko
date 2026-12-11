//! Pure command routing and request construction. The caller owns transport,
//! authorization, policy enforcement and terminal I/O.
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub mod frontdoor;
pub mod journal;
pub mod native_dashboard;
pub mod terminal;
pub mod tui;

#[derive(Debug, PartialEq)]
pub enum Cli {
    Serve,
    Help,
    Version,
    CommandHelp(String),
    Rpc(Value),
    Worker(Worker),
    /// Requires a native implementation in the integration workspace.
    Legacy(Vec<String>),
}

#[derive(Debug, PartialEq)]
pub enum Worker {
    Run,
    Install,
    Status,
    Start,
    Stop,
    StopAll,
    AuthReset,
    Prune {
        older_than_days: f64,
        max_bytes: i64,
        apply: bool,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Gpt {
    Dashboard,
    Tunnel,
    Stop,
    Reset,
    Help,
}

pub type ParseResult<T> = Result<T, String>;

pub fn parse_gpt(args: &[String]) -> ParseResult<Gpt> {
    // The shell entry point uses only the first argument; extra arguments
    // are deliberately rejected instead of silently ignoring them.
    match args {
        [] => Ok(Gpt::Dashboard),
        [arg] => match arg.as_str() {
            "tunnel" => Ok(Gpt::Tunnel),
            "s" | "stop" => Ok(Gpt::Stop),
            "r" | "reset" => Ok(Gpt::Reset),
            "help" | "-h" | "--help" => Ok(Gpt::Help),
            _ => Err("unknown gpt option".into()),
        },
        _ => Err("unexpected gpt arguments".into()),
    }
}

const VALUES: &[&str] = &[
    "params", "query", "action", "fields", "filter", "offset", "limit", "since", "kind", "length",
    "steps", "timeout",
];
const FLAGS: &[&str] = &["binary", "cancel", "sync", "auth-retry"];

#[derive(Default)]
struct Options {
    values: HashMap<String, String>,
    flags: HashSet<String>,
    target: Option<String>,
}

impl Options {
    fn parse(
        args: &[String],
        values: &[&str],
        flags: &[&str],
        target_allowed: bool,
    ) -> ParseResult<Self> {
        let mut result = Self::default();
        let mut positional = false;
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if !positional && arg == "--" {
                positional = true;
                continue;
            }
            if !positional && arg.starts_with("--") {
                let (key, inline) = arg[2..]
                    .split_once('=')
                    .map_or((&arg[2..], None), |(k, v)| (k, Some(v)));
                if values.contains(&key) {
                    let value = match inline {
                        Some(value) => value.to_owned(),
                        None => iter
                            .next()
                            .filter(|v| !v.starts_with("--"))
                            .cloned()
                            .ok_or_else(|| format!("missing value for --{key}"))?,
                    };
                    result.values.insert(key.into(), value);
                } else if flags.contains(&key) && inline.is_none() {
                    result.flags.insert(key.into());
                } else {
                    return Err("unknown or malformed option".into());
                }
            } else if !positional
                && arg.starts_with('-')
                && arg != "-"
                && arg.parse::<f64>().is_err()
            {
                return Err("unknown short option".into());
            } else if target_allowed && result.target.is_none() {
                result.target = Some(arg.clone());
            } else {
                return Err("unexpected positional argument".into());
            }
        }
        Ok(result)
    }

    fn string(&self, key: &str) -> &str {
        self.values.get(key).map(String::as_str).unwrap_or("")
    }
    fn flag(&self, key: &str) -> bool {
        self.flags.contains(key)
    }
    fn integer(&self, key: &str, default: i64) -> ParseResult<i64> {
        self.values.get(key).map_or(Ok(default), |s| {
            s.parse()
                .map_err(|_| format!("invalid integer for --{key}"))
        })
    }
    fn number(&self, key: &str, default: f64) -> ParseResult<f64> {
        let n = self.values.get(key).map_or(Ok(default), |s| {
            s.parse::<f64>()
                .map_err(|_| format!("invalid number for --{key}"))
        })?;
        if n.is_finite() {
            Ok(n)
        } else {
            Err(format!("non-finite --{key}"))
        }
    }
    fn value(&self, key: &str, default: Value) -> ParseResult<Value> {
        self.values.get(key).map_or(Ok(default), |s| {
            serde_json::from_str(s).map_err(|_| format!("invalid JSON for --{key}"))
        })
    }
}

fn help_requested(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == "--help" || arg == "-h")
}

/// `readonly` should come from the trusted local policy, not user arguments.
/// `dry_run` must be independently enforced by the worker retention backend.
pub fn parse_omni(args: &[String], readonly: bool) -> ParseResult<Cli> {
    let Some((op, rest)) = args.split_first() else {
        return Ok(Cli::Serve);
    };
    match op.as_str() {
        "--help" | "-h" => return Ok(Cli::Help),
        "--version" => return Ok(Cli::Version),
        "worker" => return parse_worker(rest, readonly),
        "discover" | "observe" | "act" | "workflow" | "job" | "events" | "artifact" => {}
        _ => return Ok(Cli::Legacy(args.to_vec())),
    }
    if help_requested(rest) {
        return Ok(Cli::CommandHelp(op.clone()));
    }
    let o = Options::parse(rest, VALUES, FLAGS, true)?;
    // The old parser validates all provided typed flags, even if not used by op.
    let params = o.value("params", json!({}))?;
    let fields = o.value("fields", json!([]))?;
    let filter = o.value("filter", json!({}))?;
    let steps = o.value("steps", Value::Null)?;
    let offset = o.integer("offset", 0)?;
    let limit = o.integer("limit", 30)?;
    let since = o.integer("since", 0)?;
    let length = o.integer("length", 8192)?;
    let timeout = o.number("timeout", 3600.0)?;
    let target = o.target.as_deref().unwrap_or("");
    let action = if o.string("action").is_empty() {
        target
    } else {
        o.string("action")
    };
    let request = match op.as_str() {
        "discover" => {
            json!({"op":op,"readonly":readonly,"query":if o.string("query").is_empty() { target } else { o.string("query") },"action":o.string("action"),"offset":offset,"limit":limit})
        }
        "observe" => {
            json!({"op":op,"readonly":readonly,"action":action,"params":params,"fields":fields,"filter":filter,"offset":offset,"limit":limit})
        }
        "act" => {
            json!({"op":op,"readonly":readonly,"action":action,"params":params,"background":!o.flag("sync"),"auth_retry":o.flag("auth-retry")})
        }
        "workflow" => json!({"op":op,"readonly":readonly,"steps":steps,"timeout_s":timeout}),
        "job" => {
            json!({"op":op,"readonly":readonly,"job_id":target,"cancel":o.flag("cancel"),"offset":offset,"limit":limit})
        }
        "events" => {
            json!({"op":op,"readonly":readonly,"since":since,"kind":o.string("kind"),"limit":limit})
        }
        "artifact" => {
            json!({"op":op,"readonly":readonly,"ref":target,"offset":offset,"length":length,"binary":o.flag("binary")})
        }
        _ => unreachable!(),
    };
    Ok(Cli::Rpc(request))
}

fn parse_worker(args: &[String], readonly: bool) -> ParseResult<Cli> {
    let Some((op, rest)) = args.split_first() else {
        return Err("worker operation required".into());
    };
    if help_requested(args) {
        return Ok(Cli::CommandHelp("worker".into()));
    }
    let worker = if op == "prune" {
        let o = Options::parse(rest, &["older-than-days", "max-bytes"], &["apply"], false)?;
        let apply = o.flag("apply");
        if apply && readonly {
            return Err("read-only policy blocks artifact deletion".into());
        }
        Worker::Prune {
            older_than_days: o.number("older-than-days", 30.0)?,
            max_bytes: o.integer("max-bytes", 1_073_741_824)?,
            apply,
        }
    } else {
        if !rest.is_empty() {
            return Err("unexpected worker arguments".into());
        }
        match op.as_str() {
            "run" => Worker::Run,
            "install" => Worker::Install,
            "status" => Worker::Status,
            "start" => Worker::Start,
            "stop" => Worker::Stop,
            "stop-all" => Worker::StopAll,
            "auth-reset" => Worker::AuthReset,
            _ => return Err("unknown worker operation".into()),
        }
    };
    Ok(Cli::Worker(worker))
}

/// Match compact CLI exit mapping. Only the transport can certify success.
pub fn rpc_exit(reply: &Value) -> i32 {
    let Some(obj) = reply.as_object() else {
        return 1;
    };
    match obj.get("status") {
        None => 0,
        Some(Value::String(status))
            if matches!(
                status.as_str(),
                "ok" | "queued" | "running" | "succeeded" | "cancellation_requested"
            ) =>
        {
            0
        }
        _ => 1,
    }
}
