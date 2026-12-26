//! Host-neutral request mapping for the compact CLI front door.
//!
//! The CLI host owns argument parsing, printing, and policy resolution. Worker
//! installation, local authentication reset, and artifact retention are not
//! implemented here: their backing services are outside the supplied transport.
use crate::compact::{Transport, DEFAULT_TIMEOUT};
use serde_json::{json, Value};
use std::time::Duration;

/// Parsed compact arguments, with defaults from the reference core_cli.py.
#[derive(Debug, Clone)]
pub struct CompactCliArgs {
    pub target: String,
    pub params: Value,
    pub query: String,
    pub action: String,
    pub fields: Value,
    pub filter: Value,
    pub offset: i64,
    pub limit: i64,
    pub since: i64,
    pub kind: String,
    pub length: i64,
    pub binary: bool,
    pub cancel: bool,
    pub sync: bool,
    pub auth_retry: bool,
    pub steps: Option<Value>,
    pub timeout_s: f64,
}

impl Default for CompactCliArgs {
    fn default() -> Self {
        Self {
            target: String::new(),
            params: json!({}),
            query: String::new(),
            action: String::new(),
            fields: json!([]),
            filter: json!({}),
            offset: 0,
            limit: 30,
            since: 0,
            kind: String::new(),
            length: 8192,
            binary: false,
            cancel: false,
            sync: false,
            auth_retry: false,
            steps: None,
            timeout_s: 3600.0,
        }
    }
}

impl CompactCliArgs {
    /// Map only the seven owned compact verbs. Unknown or worker lifecycle
    /// verbs are rejected, rather than passed through as arbitrary operations.
    pub fn request(&self, op: &str, readonly: bool) -> Result<Value, &'static str> {
        let action = if self.action.is_empty() {
            &self.target
        } else {
            &self.action
        };
        let query = if self.query.is_empty() {
            &self.target
        } else {
            &self.query
        };
        let request = match op {
            "discover" => {
                json!({"query":query,"action":self.action,"offset":self.offset,"limit":self.limit})
            }
            "observe" => {
                json!({"action":action,"params":self.params,"fields":self.fields,"filter":self.filter,"offset":self.offset,"limit":self.limit})
            }
            "act" => {
                json!({"action":action,"params":self.params,"background":!self.sync,"auth_retry":self.auth_retry})
            }
            "workflow" => {
                if !self.timeout_s.is_finite() {
                    return Err("Invalid workflow timeout.");
                }
                json!({"steps":self.steps,"timeout_s":self.timeout_s})
            }
            "job" => {
                json!({"job_id":self.target,"cancel":self.cancel,"offset":self.offset,"limit":self.limit})
            }
            "events" => json!({"since":self.since,"kind":self.kind,"limit":self.limit}),
            "artifact" => {
                json!({"ref":self.target,"offset":self.offset,"length":self.length,"binary":self.binary})
            }
            _ => return Err("Unsupported compact CLI operation."),
        };
        let mut request = request;
        request["op"] = json!(op);
        request["readonly"] = json!(readonly);
        Ok(request)
    }

    pub fn run<T: Transport + ?Sized>(
        &self,
        transport: &T,
        op: &str,
        readonly: bool,
    ) -> Result<(Value, i32), &'static str> {
        let reply = transport.rpc(&self.request(op, readonly)?, DEFAULT_TIMEOUT);
        let code = cli_exit_code(&reply);
        Ok((reply, code))
    }
}

/// Preserve the compact CLI's accepted-status set, including missing status.
pub fn cli_exit_code(reply: &Value) -> i32 {
    match reply.get("status") {
        None => 0,
        Some(status)
            if matches!(
                status.as_str(),
                Some("ok" | "queued" | "running" | "succeeded" | "cancellation_requested")
            ) =>
        {
            0
        }
        _ => 1,
    }
}

/// Host must authorize this explicit worker lifecycle command before calling.
/// Reference CLI stop-all sends no readonly field and uses a ten-second timeout.
pub fn worker_stop_all<T: Transport + ?Sized>(transport: &T) -> (Value, i32) {
    let reply = transport.rpc(&json!({"op":"worker_stop_all"}), Duration::from_secs(10));
    let code = if reply["status"] == "ok" { 0 } else { 1 };
    (reply, code)
}

/// Parse the seven compact CLI verbs and their explicit long options.
/// `argv` excludes the program name. The caller owns help/usage rendering,
/// environment policy resolution and worker lifecycle dispatch. This parser
/// deliberately rejects argparse's implicit long-option abbreviations,
/// nonfinite timeouts and integers outside the signed 64-bit range.
/// Errors contain only static diagnostic text, never rejected argument values.
pub fn parse_compact_args(argv: &[&str]) -> Result<(String, CompactCliArgs), &'static str> {
    let (&op, tail) = argv.split_first().ok_or("Missing compact operation.")?;
    if !matches!(
        op,
        "discover" | "observe" | "act" | "workflow" | "job" | "events" | "artifact"
    ) {
        return Err("Unsupported compact CLI operation.");
    }
    let mut args = CompactCliArgs::default();
    let mut positional = false;
    let mut options = true;
    let mut input = tail.iter().copied();
    while let Some(token) = input.next() {
        if options && token == "--" {
            options = false;
            continue;
        }
        if options && token.starts_with("--") {
            let (key, inline) = match token.split_once('=') {
                Some((key, value)) => (key, Some(value)),
                None => (token, None),
            };
            match key {
                "--binary" | "--cancel" | "--sync" | "--auth-retry" => {
                    if inline.is_some() {
                        return Err("Boolean flag does not accept a value.");
                    }
                    match key {
                        "--binary" => args.binary = true,
                        "--cancel" => args.cancel = true,
                        "--sync" => args.sync = true,
                        "--auth-retry" => args.auth_retry = true,
                        _ => unreachable!(),
                    }
                    continue;
                }
                "--params" | "--query" | "--action" | "--fields" | "--filter" | "--offset"
                | "--limit" | "--since" | "--kind" | "--length" | "--steps" | "--timeout" => {}
                _ => return Err("Unknown compact CLI option."),
            }
            let value = match inline {
                Some(value) => value,
                None => input
                    .next()
                    .filter(|v| !v.starts_with("--"))
                    .ok_or("Missing compact CLI option value.")?,
            };
            let json_value =
                || serde_json::from_str::<Value>(value).map_err(|_| "Invalid JSON option value.");
            let integer = || {
                value
                    .parse::<i64>()
                    .map_err(|_| "Invalid integer option value.")
            };
            match key {
                "--params" => args.params = json_value()?,
                "--query" => args.query = value.into(),
                "--action" => args.action = value.into(),
                "--fields" => args.fields = json_value()?,
                "--filter" => args.filter = json_value()?,
                "--offset" => args.offset = integer()?,
                "--limit" => args.limit = integer()?,
                "--since" => args.since = integer()?,
                "--kind" => args.kind = value.into(),
                "--length" => args.length = integer()?,
                "--steps" => args.steps = Some(json_value()?),
                "--timeout" => {
                    args.timeout_s = value
                        .parse::<f64>()
                        .map_err(|_| "Invalid workflow timeout.")?;
                    if !args.timeout_s.is_finite() {
                        return Err("Invalid workflow timeout.");
                    }
                }
                _ => unreachable!(),
            }
        } else {
            // A single dash is a valid target. Negative numeric targets are
            // also accepted; other option-like targets require `--`.
            if options && token.starts_with('-') && token != "-" && token.parse::<f64>().is_err() {
                return Err("Unknown compact CLI option.");
            }
            if positional {
                return Err("Unexpected extra compact CLI argument.");
            }
            args.target = token.into();
            positional = true;
        }
    }
    Ok((op.into(), args))
}
