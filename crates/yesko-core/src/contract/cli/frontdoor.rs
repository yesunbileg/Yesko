//! Native CLI front door. The runtime adapter is injected; no Python or shell fallback.
use super::{
    journal::{JournalOptions, ReplayOptions},
    rpc_exit, Cli, Gpt, Worker,
};
use serde_json::{json, Value};

#[derive(Debug, Default, Clone, Copy)]
pub struct Policy {
    pub readonly: bool,
    pub dry_run: bool,
}
#[derive(Debug, PartialEq)]
pub enum Route {
    Serve,
    Rpc(Value),
    Worker(Worker),
    Gpt(Gpt),
    Doctor {
        quick: bool,
    },
    ConfigMigrate,
    EmergencyStop,
    Journal(JournalOptions),
    Replay(ReplayOptions, (bool, bool)),
    // Native integration handles these verbs; no automatic legacy process.
    NativeVerb {
        name: String,
        args: Vec<String>,
        policy: (bool, bool),
    },
}
pub trait Host {
    fn run(&mut self, route: Route) -> Result<Value, String>;
}
#[derive(Debug, PartialEq)]
pub struct Output {
    pub exit_code: i32,
    pub body: Value,
}
const HELP: &str = "Yesko Local: discover observe act workflow job events artifact worker\nOwner: doctor config migrate stop journal replay skill serve\nNo arguments: MCP stdio server. Use VERB --help.";
const GPT_HELP: &str = "gpt: dashboard; tunnel: start; stop: stop; reset: clear counters\nDashboard: Q close, R restart Local engine only, Space modules, C Web authorization, ? help. Secure Tunnel recovery is a separate local administrator action.";
fn output(code: i32, body: Value) -> Output {
    Output {
        exit_code: code,
        body,
    }
}
fn run(host: &mut impl Host, route: Route, compact: bool) -> Result<Output, String> {
    let result = host.run(route)?;
    // Unlike compact RPC, native backends must explicitly return a result status.
    let code = if compact {
        rpc_exit(&result)
    } else {
        match result.get("status").and_then(Value::as_str) {
            Some("ok") => 0,
            Some("refused" | "permission_required") => 3,
            Some("usage") => 2,
            Some("no_result") => 4,
            _ => 1,
        }
    };
    Ok(output(code, result))
}
pub fn dispatch(cli: Cli, policy: Policy, host: &mut impl Host) -> Result<Output, String> {
    match cli {
        Cli::Help => Ok(output(0, json!(HELP))),
        Cli::Version => Ok(output(0, json!(concat!("yesko-cli ", env!("CARGO_PKG_VERSION"))))),
        Cli::CommandHelp(command) => Ok(output(0, json!(match command.as_str() {
            "worker" => "worker run|install|status|start|stop|stop-all|auth-reset|prune [--older-than-days N] [--max-bytes N] [--apply]",
            "discover" | "observe" | "act" | "workflow" | "job" | "events" | "artifact" => "[target] [--params JSON] [--query TEXT] [--action TEXT] [--fields JSON] [--filter JSON] [--offset N] [--limit N] [--since N] [--kind TEXT] [--length N] [--binary] [--cancel] [--sync] [--auth-retry] [--steps JSON] [--timeout S]",
            _ => return Err("unknown help topic".into()),
        }))),
        Cli::Serve => run(host, Route::Serve, false),
        Cli::Rpc(mut request) => {
            let obj = request.as_object_mut().ok_or("RPC request must be an object")?;
            if policy.readonly { obj.insert("readonly".into(), json!(true)); }
            // Dry-run is a runtime policy; do not invent a wire field.
            if policy.dry_run && matches!(obj.get("op").and_then(Value::as_str), Some("act" | "workflow")) {
                return Err("dry-run action requires runtime rehearsal adapter".into());
            }
            run(host, Route::Rpc(request), true)
        }
        Cli::Worker(worker) => {
            if matches!(worker, Worker::Prune { apply: true, .. }) && (policy.readonly || policy.dry_run) {
                return Err("read-only/dry-run policy blocks artifact deletion".into());
            }
            run(host, Route::Worker(worker), false)
        }
        Cli::Legacy(args) => {
            let (name, tail) = args.split_first().ok_or("empty native command")?;
            if matches!(name.as_str(), "journal" | "replay") && tail.iter().take_while(|s| s.as_str() != "--").any(|s| s == "--help" || s == "-h") {
                return Ok(output(0,json!(if name == "journal" {"journal [path] [-n N] [--acts] [--refused] [-v]"} else {"replay [path] [--execute] [--from N] [--to N] [--speed F] [--max-gap S] [--skip-missing] [--yes]"})));
            }
            let route = match name.as_str() {
                "journal" => Route::Journal(JournalOptions::parse(tail)?),
                "replay" => { let o = ReplayOptions::parse(tail)?; if o.execute && (policy.readonly || policy.dry_run) { return Err("policy blocks replay execution".into()); } Route::Replay(o,(policy.readonly,policy.dry_run)) },
                "doctor" if tail.is_empty() => Route::Doctor { quick: false },
                "doctor" if tail == ["--quick"] => Route::Doctor { quick: true },
                "config" if tail == ["migrate"] => Route::ConfigMigrate,
                "stop" if tail.is_empty() => Route::EmergencyStop,
                "desktop" | "screenshot" | "zoom" | "ui" | "marks" | "binds" | "wait_for" | "wait-for" | "pointer" | "keyboard" | "click_ui" | "click-ui" | "hypr" | "launch" | "sequence" | "clipboard" | "skill" | "codex-usage" | "serve" => {
                    let name = match name.as_str() { "wait-for" => "wait_for", "click-ui" => "click_ui", other => other };
                    Route::NativeVerb { name: name.into(), args: tail.to_vec(), policy: (policy.readonly, policy.dry_run) }
                }
                _ => return Err("unsupported native command or arguments".into()),
            };
            run(host, route, false)
        }
    }
}
pub fn dispatch_gpt(command: Gpt, host: &mut impl Host) -> Result<Output, String> {
    if command == Gpt::Help {
        Ok(output(0, json!(GPT_HELP)))
    } else {
        run(host, Route::Gpt(command), false)
    }
}
