//! Non-interactive form of the control room. It drives the same `App` checks as
//! the terminal view, so both surfaces authorize actions identically.
use super::*;
use crate::control_room::lifecycle::{probe_managed, restart_companions, restart_managed, Part};
use yesko_daemon::server::{
    isolated_web_tool_ids, local_tool_ids, secure_web_tool_ids, web_tool_ids,
};

const USAGE: &str = "Usage: Yesko ctl <command>
  status [--json] [--secure-state-dir ABSOLUTE_DIRECTORY]
                           Engine, Web, Funnel and Secure Tunnel state
  activity [--secure-state-dir ABSOLUTE_DIRECTORY]
                           Tool call counts and recent events
  tools [--json]           Compiled Local, Secure Tunnel and Web tool inventory
  restart                  Restart the engine, active worker and tunnel
  url [--copy]             Print or copy the Web MCP URL
  pair [--both|--show]     Arm a one-use code and copy it (--both: URL and code; --show: print it)
  pair --cancel            Invalidate any armed code
  pending [--json]         List Web authorization requests
  approve REF              Allow one request shown by pending
  deny REF                 Deny one request shown by pending";

/// One verified probe, then the current owner connection state.
fn observe(secure_state: Option<&Path>) -> App<'_> {
    let root = std::env::current_dir().unwrap_or_default();
    let mut app = App::new(&root, None, secure_state);
    app.start_probe();
    while app.engine_job.is_some() {
        std::thread::sleep(Duration::from_millis(20));
        app.poll_engine();
    }
    app.refresh_web();
    app
}

fn parse_observe_args<'a>(
    args: &'a [&'a str],
    allow_json: bool,
) -> Result<(bool, Option<&'a Path>), String> {
    let mut json_out = false;
    let mut secure_state = None;
    let mut iter = args.iter();
    while let Some(&flag) = iter.next() {
        match flag {
            "--json" if allow_json && !json_out => json_out = true,
            "--secure-state-dir" if secure_state.is_none() => {
                let raw = iter.next().ok_or_else(|| USAGE.to_string())?;
                let path = Path::new(raw);
                if !path.is_absolute() {
                    return Err("--secure-state-dir must be an absolute path".into());
                }
                secure_state = Some(path);
            }
            _ => return Err(USAGE.into()),
        }
    }
    Ok((json_out, secure_state))
}

fn installed() -> Result<Connection, String> {
    connection::load_installed().map_err(|_| "managed Web configuration unavailable".to_string())
}

/// Web mutations need a verified engine with an active Web listener.
fn ready() -> Result<(App<'static>, Connection), String> {
    let app = observe(None);
    if !app.web_mutations_ready() {
        return Err("verified managed Web engine unavailable".into());
    }
    let view = app
        .connection
        .clone()
        .ok_or("managed Web configuration unavailable")?;
    Ok((app, view))
}

fn short_ref(id: &str) -> &str {
    id.get(id.len().saturating_sub(8)..).unwrap_or(id)
}

fn text(value: &Value) -> String {
    match value {
        Value::Null => "-".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn tool_inventory() -> Value {
    let local = local_tool_ids();
    let web = web_tool_ids();
    let mut files = Vec::new();
    let mut process = Vec::new();
    let mut search = Vec::new();
    let mut desktop = Vec::new();
    for &name in web {
        if name.starts_with("process_") || name.starts_with("run_") {
            process.push(name);
        } else if name.starts_with("search_") || name == "list_searches" {
            search.push(name);
        } else if name.starts_with("desktop_")
            || name.starts_with("app_")
            || matches!(name, "capture_screenshot" | "window_action")
        {
            desktop.push(name);
        } else {
            files.push(name);
        }
    }
    json!({
        "local": local,
        "secureIsolatedMax": isolated_web_tool_ids().len(),
        "secureCanaryMax": secure_web_tool_ids().len(),
        "web": web,
        "webGroups": {
            "Files": files,
            "Process": process,
            "Search": search,
            "Desktop": desktop,
        },
    })
}

fn pending_row(request: &yesko_daemon::remote_http::OwnerRequest, now: u64) -> Value {
    json!({
        "requestRef": short_ref(&request.id),
        "clientId": request.client_id,
        "redirectUri": request.redirect_uri,
        "workspace": request.workspace,
        "scope": request.scope,
        "capabilities": request.capabilities,
        "expiresInSeconds": request.expires_at.saturating_sub(now),
    })
}

const WORKER_IMAGE: &str = "/usr/local/libexec/yesko-secure-tunnel/Yesko";

/// A reason to look at, never a verification result.
fn secure_hint(image: &Path) -> String {
    if image.exists() {
        "installation could not be verified; check the secure units".into()
    } else {
        format!("reviewed worker binary {} is missing", image.display())
    }
}

fn write_status_text(view: &Value, out: &mut impl Write) -> io::Result<()> {
    for (label, key) in [
        ("Engine", "daemonStatus"),
        ("Probe stale", "engineProbeStale"),
        ("Engine uptime (s)", "engineUptimeSeconds"),
        ("Web listening", "webListening"),
        ("Web URL", "webUrl"),
        ("Funnel", "tunnelStatus"),
        ("Pending approvals", "pendingApprovals"),
        ("Secure Tunnel", "secureTunnelMode"),
        ("Secure worker", "secureTunnelWorkerActive"),
        ("Secure poll timeout age (s)", "securePollTimeoutAgeSeconds"),
        ("Requests", "requests"),
        ("Succeeded", "succeeded"),
        ("Failed", "failed"),
        ("Blocked", "blocked"),
        ("Interrupted", "interrupted"),
        ("Active", "active"),
        ("Average duration (ms)", "averageDurationMs"),
    ] {
        writeln!(out, "{label}: {}", text(&view[key]))?;
    }
    if view["secureTunnelMode"].is_null() {
        writeln!(
            out,
            "Secure Tunnel note: {}",
            secure_hint(Path::new(WORKER_IMAGE))
        )?;
    }
    Ok(())
}

fn write_tools_text(inventory: &Value, out: &mut impl Write) -> io::Result<()> {
    let join_array = |value: &Value| {
        value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" · ")
    };
    let local_count = inventory["local"].as_array().map_or(0, Vec::len);
    let web_count = inventory["web"].as_array().map_or(0, Vec::len);
    writeln!(out, "Local default capabilities ({local_count}):")?;
    writeln!(out, "  {}", join_array(&inventory["local"]))?;
    writeln!(
        out,
        "Secure Tunnel eligible capabilities: max {} (canary max {}; app groups: Blender, Messenger)",
        text(&inventory["secureIsolatedMax"]),
        text(&inventory["secureCanaryMax"])
    )?;
    writeln!(out, "Web built-in capabilities ({web_count}):")?;
    for group in ["Files", "Process", "Search", "Desktop"] {
        let joined = join_array(&inventory["webGroups"][group]);
        if !joined.is_empty() {
            writeln!(out, "  {group}: {joined}")?;
        }
    }
    Ok(())
}

fn write_pending(
    pending: &[yesko_daemon::remote_http::OwnerRequest],
    now: u64,
    as_json: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    let rows: Vec<Value> = pending.iter().map(|r| pending_row(r, now)).collect();
    if as_json {
        return writeln!(out, "{}", Value::Array(rows));
    }
    if rows.is_empty() {
        return writeln!(out, "No pending requests.");
    }
    for row in rows {
        writeln!(
            out,
            "{}\n  client: {}\n  redirect: {}\n  workspace: {}\n  scope: {}\n  capabilities: {}\n  expires_in: {} s",
            text(&row["requestRef"]),
            row["clientId"],
            row["redirectUri"],
            row["workspace"],
            row["scope"],
            row["capabilities"],
            text(&row["expiresInSeconds"]),
        )?;
    }
    Ok(())
}

fn run_command(args: &[&str], out: &mut impl Write) -> Result<(), String> {
    let io = |e: io::Error| e.to_string();
    match args {
        [] | ["help" | "--help" | "-h"] => writeln!(out, "{USAGE}").map_err(io),
        ["status", rest @ ..] => {
            let (as_json, secure_state) = parse_observe_args(rest, true)?;
            let view = observe(secure_state).snapshot();
            if as_json {
                writeln!(out, "{view}").map_err(io)
            } else {
                write_status_text(&view, out).map_err(io)
            }
        }
        ["activity", rest @ ..] => {
            let (_, secure_state) = parse_observe_args(rest, false)?;
            let view = observe(secure_state).snapshot();
            let activity = json!({
                "toolCalls": view["toolCalls"],
                "events": view["events"],
                "secureActivity": view["secureActivity"],
            });
            writeln!(out, "{activity:#}").map_err(io)
        }
        ["tools"] => write_tools_text(&tool_inventory(), out).map_err(io),
        ["tools", "--json"] => writeln!(out, "{}", tool_inventory()).map_err(io),
        ["restart"] => {
            let daemon = probe_managed().map_err(|e| e.to_string())?;
            restart_managed(&daemon).map_err(|e| e.to_string())?;
            writeln!(out, "Engine restarted and verified.").map_err(io)?;
            let parts = restart_companions();
            let word = |part| match part {
                Part::Skipped => "not active",
                Part::Restarted => "restarted",
                Part::Failed => "FAILED",
            };
            writeln!(out, "Worker: {}", word(parts.worker)).map_err(io)?;
            writeln!(out, "Tunnel: {}", word(parts.tunnel)).map_err(io)?;
            if parts.worker == Part::Failed || parts.tunnel == Part::Failed {
                return Err("worker or tunnel restart failed".into());
            }
            Ok(())
        }
        ["url"] => writeln!(out, "{}", installed()?.resource()).map_err(io),
        ["url", "--copy"] => {
            if !copy_clipboard(&[installed()?.resource().as_bytes()], false) {
                return Err("clipboard unavailable".into());
            }
            writeln!(out, "Web URL copied.").map_err(io)
        }
        ["pair", "--cancel"] => {
            let (_, view) = ready()?;
            // Arming replaces any earlier code; disarming then leaves none.
            view.arm_pairing()
                .and_then(|pairing| view.disarm_pairing(&pairing))
                .map_err(|_| "could not cancel; the code still expires automatically")?;
            writeln!(out, "Pairing codes cancelled.").map_err(io)
        }
        ["pair", rest @ ..] if matches!(rest, [] | ["--both"] | ["--show"]) => {
            let show = rest == ["--show"];
            if show && !io::stdout().is_terminal() {
                return Err("--show requires an interactive terminal".into());
            }
            let (_, view) = ready()?;
            let pairing = view
                .arm_pairing()
                .map_err(|_| "owner pairing unavailable")?;
            let expires = pairing_expiry(pairing.expires_at);
            let delivered = valid_pairing_code(&pairing.code)
                && expires.is_some()
                && if show {
                    writeln!(out, "{}\n{}", view.resource(), pairing.code).is_ok()
                } else {
                    let parts = [view.resource().as_bytes(), b"\n", pairing.code.as_bytes()];
                    let from = if rest.is_empty() { 2 } else { 0 };
                    copy_clipboard(&parts[from..], true)
                };
            if !delivered {
                let _ = view.disarm_pairing(&pairing);
                return Err("pairing code could not be delivered; try pair --show".into());
            }
            let done = if show { "ready" } else { "copied" };
            writeln!(
                out,
                "One-use code {done}; expires in {} s. Enter it only on the Yesko consent page.",
                expires.unwrap_or(0)
            )
            .map_err(io)
        }
        ["pending", rest @ ..] if matches!(rest, [] | ["--json"]) => {
            let view = installed()?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0);
            write_pending(view.pending(), now, rest == ["--json"], out).map_err(io)
        }
        [verb @ ("approve" | "deny"), wanted] => {
            let (_, view) = ready()?;
            let mut matches = view
                .pending()
                .iter()
                .filter(|r| r.id == *wanted || short_ref(&r.id) == *wanted);
            let (Some(request), None) = (matches.next(), matches.next()) else {
                return Err("no unique pending request with that REF".into());
            };
            let allow = *verb == "approve";
            view.decide(&request.id, allow)
                .map_err(|_| "request changed, expired or unavailable; no decision made")?;
            let done = if allow { "Approved" } else { "Denied" };
            writeln!(out, "{done} {wanted}.").map_err(io)
        }
        _ => Err(USAGE.into()),
    }
}

pub(in crate::control_room) fn run(args: &[String]) -> Result<(), String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    run_command(&args, &mut io::stdout().lock())
}

#[cfg(test)]
mod tests {
    use super::*;
    use yesko_daemon::remote_http::OwnerRequest;

    #[test]
    fn help_and_unknown_commands() {
        let mut out = Vec::new();
        run_command(&["--help"], &mut out).unwrap();
        let help = String::from_utf8(out).unwrap();
        for needle in [
            "tools [--json]",
            "pending [--json]",
            "approve REF",
            "--secure-state-dir",
        ] {
            assert!(help.contains(needle), "missing {needle:?} in {help}");
        }
        for args in [
            &["nope"][..],
            &["approve"],
            &["pair", "--x"],
            &["tools", "--xml"],
            &["pending", "--bad"],
        ] {
            assert!(run_command(args, &mut Vec::new()).is_err(), "{args:?}");
        }
    }

    #[test]
    fn observe_argument_validation() {
        assert_eq!(parse_observe_args(&[], true), Ok((false, None)));
        assert_eq!(parse_observe_args(&["--json"], true), Ok((true, None)));
        assert_eq!(
            parse_observe_args(&["--secure-state-dir", "/tmp/yesko-state"], true),
            Ok((false, Some(Path::new("/tmp/yesko-state"))))
        );
        assert_eq!(
            parse_observe_args(&["--secure-state-dir", "/tmp/yesko-state", "--json"], true),
            Ok((true, Some(Path::new("/tmp/yesko-state"))))
        );
        assert!(parse_observe_args(&["--json"], false).is_err());
        assert!(parse_observe_args(&["--json", "--json"], true).is_err());
        assert!(parse_observe_args(&["--secure-state-dir"], true).is_err());
        assert!(parse_observe_args(&["--secure-state-dir", "relative"], true).is_err());
        assert!(parse_observe_args(
            &[
                "--secure-state-dir",
                "/tmp/a",
                "--secure-state-dir",
                "/tmp/b"
            ],
            true
        )
        .is_err());
    }

    #[test]
    fn tools_command_matches_compiled_catalogs() {
        let mut raw = Vec::new();
        run_command(&["tools", "--json"], &mut raw).unwrap();
        let data: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(data["local"], json!(local_tool_ids()));
        assert_eq!(data["web"], json!(web_tool_ids()));
        assert_eq!(
            data["secureIsolatedMax"],
            json!(isolated_web_tool_ids().len())
        );
        assert_eq!(data["secureCanaryMax"], json!(secure_web_tool_ids().len()));

        let mut text_out = Vec::new();
        run_command(&["tools"], &mut text_out).unwrap();
        let text = String::from_utf8(text_out).unwrap();
        assert!(text.contains("Local default capabilities"));
        assert!(text.contains("Files:"));
        assert!(text.contains("Desktop:"));
    }

    #[test]
    fn status_text_and_pending_formatting() {
        let mut status_out = Vec::new();
        write_status_text(
            &json!({
                "daemonStatus": "connected",
                "engineProbeStale": false,
                "interrupted": 1,
                "averageDurationMs": 42,
            }),
            &mut status_out,
        )
        .unwrap();
        let status = String::from_utf8(status_out).unwrap();
        assert!(status.contains("Engine: connected"));
        assert!(status.contains("Probe stale: false"));
        assert!(status.contains("Interrupted: 1"));
        assert!(status.contains("Average duration (ms): 42"));

        let req = OwnerRequest {
            id: "0123456789abcdef".repeat(4),
            client_id: "fixture-client".into(),
            redirect_uri: "https://client.example/cb".into(),
            resource: "https://yesko.example/mcp".into(),
            scope: "yesko:tools".into(),
            workspace: "/workspace".into(),
            capabilities: vec!["list_files".into()],
            expires_at: 190,
        };
        let mut pending_text = Vec::new();
        write_pending(std::slice::from_ref(&req), 100, false, &mut pending_text).unwrap();
        let text = String::from_utf8(pending_text).unwrap();
        assert!(text.contains("89abcdef"));
        assert!(text.contains("expires_in: 90 s"));
        assert!(!text.contains(&req.id));

        let mut pending_json = Vec::new();
        write_pending(&[req], 100, true, &mut pending_json).unwrap();
        let rows: Value = serde_json::from_slice(&pending_json).unwrap();
        assert_eq!(rows[0]["requestRef"], "89abcdef");
        assert_eq!(rows[0]["expiresInSeconds"], 90);
        assert!(rows[0].get("id").is_none());
    }

    #[test]
    fn refs_are_the_last_eight_characters() {
        assert_eq!(short_ref("0123456789abcdef"), "89abcdef");
        assert_eq!(short_ref("abc"), "abc");
    }
}
