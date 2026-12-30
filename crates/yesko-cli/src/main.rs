//! Yesko CLI, service and isolated worker entry points.
mod codex_launcher;
mod daemon;
mod image_worker;
mod native_worker;
mod search_worker;
mod tool;
mod web;

use serde_json::{json, Value};
use std::{
    env,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use yesko_daemon::server::{admit_mcp_root, serve_stdio, ServerConfig};

const HELP: &str = "Yesko Rust MCP
Usage:
  Yesko                         Open TUI in an interactive Linux terminal
  Yesko mcp --root ABSOLUTE_DIRECTORY
  Yesko mcp --socket ABSOLUTE_SOCKET [--root ABSOLUTE_CANONICAL_DIRECTORY]
  Yesko call <tool> [--args JSON_OBJECT] [--socket ABSOLUTE_SOCKET]
  Yesko tool list|<name> <op> [key=value...]  (see Yesko tool --help)
  Yesko serve --root ABSOLUTE_DIRECTORY
  Yesko daemon --root ABSOLUTE_DIRECTORY [--socket ABSOLUTE_SOCKET] [--web-config PRIVATE_JSON] [--clipboard-config PRIVATE_JSON]
  Yesko web serve|pending|decide|pair-clipboard [options]  (see Yesko web --help)
  Yesko worker image|search|native   Internal isolated worker entry points
  Yesko codex-launcher [MCP arguments]
  Yesko tui [--root ABSOLUTE_DIRECTORY] [--web-state-dir ABSOLUTE_DIRECTORY] [--secure-state-dir ABSOLUTE_DIRECTORY]
  Yesko ctl <command>           TUI actions as commands (see Yesko ctl --help)
  Yesko web tunnel-config --web-config ABSOLUTE_PRIVATE_JSON
  Yesko web secure-stdio --web-config ABSOLUTE_PRIVATE_JSON
  Yesko web secure-socket --web-config /etc/yesko-secure-worker/profile.json
  Yesko web secure-shim
  Yesko --help | --version

Web secure-stdio is a private, explicitly scoped Secure MCP Tunnel target.
It does not open a network listener or replace the Tailscale OAuth server.
Web secure-socket and secure-shim are the root-pinned owner-session cross-UID route.
Yesko call uses the existing Local daemon, with a read-only tool in a fresh session.
Its default socket is $XDG_RUNTIME_DIR/.yesko-web-private/yesko.sock.
A socket session uses the daemon root unless explicitly given a canonical descendant.
YESKO_MCP_ROOT may supply the root for non-socket commands.
YESKO_SEARCH_STATE_DIR may select a private state directory outside the workspace.
This binary does not expose agent, database, or status tools.";

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Help,
    Version,
    Serve(PathBuf),
    Shim {
        socket: PathBuf,
        root: Option<PathBuf>,
    },
    TunnelConfig(PathBuf),
    SecureWebStdio(PathBuf),
    SecureWebSocket(PathBuf),
    SecureWebShim,
    Call {
        tool: String,
        arguments: Value,
        socket: Option<PathBuf>,
    },
    Tui {
        root: PathBuf,
        web_state: Option<PathBuf>,
        secure_state: Option<PathBuf>,
    },
}

fn parse_tui(args: &[String]) -> Result<Action, &'static str> {
    if matches!(args, [arg] if matches!(arg.as_str(), "--help" | "-h")) {
        return Ok(Action::Help);
    }
    let mut root = None;
    let mut web_state = None;
    let mut secure_state = None;
    let mut options = args.iter();
    while let Some(key) = options.next() {
        let value = options
            .next()
            .ok_or("expected Yesko tui options with their directory arguments")?;
        let path = PathBuf::from(value);
        if !path.is_absolute() {
            return Err("Yesko tui directories must be absolute");
        }
        match key.as_str() {
            "--root" if root.is_none() => root = Some(path),
            "--web-state-dir" if web_state.is_none() => web_state = Some(path),
            "--secure-state-dir" if secure_state.is_none() => secure_state = Some(path),
            _ => return Err("unknown or repeated Yesko tui option"),
        }
    }
    let requested = root
        .or_else(|| {
            env::var_os("YESKO_MCP_ROOT")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .map(Ok)
        .unwrap_or_else(env::current_dir)
        .map_err(|_| "cannot resolve the current workspace")?;
    Ok(Action::Tui {
        root: admit_mcp_root(&requested)?,
        web_state,
        secure_state,
    })
}

fn parse_call(args: &[String]) -> Result<Action, &'static str> {
    if matches!(args, [arg] if matches!(arg.as_str(), "--help" | "-h")) {
        return Ok(Action::Help);
    }
    let Some((tool, rest)) = args.split_first() else {
        return Err("expected a Local tool name");
    };
    if tool.is_empty() || tool.starts_with('-') {
        return Err("expected a Local tool name");
    }
    let mut socket = None;
    let mut arguments = None;
    let mut options = rest.iter();
    while let Some(flag) = options.next() {
        let value = options
            .next()
            .ok_or("expected a value for the call option")?;
        match flag.as_str() {
            "--args" if arguments.is_none() => {
                let parsed: Value =
                    serde_json::from_str(value).map_err(|_| "call --args must be a JSON object")?;
                if !parsed.is_object() {
                    return Err("call --args must be a JSON object");
                }
                arguments = Some(parsed);
            }
            "--socket" if socket.is_none() => {
                let path = PathBuf::from(value);
                if !path.is_absolute() {
                    return Err("Yesko socket path must be absolute");
                }
                socket = Some(path);
            }
            _ => return Err("unknown or repeated call option"),
        }
    }
    Ok(Action::Call {
        tool: tool.clone(),
        arguments: arguments.unwrap_or_else(|| json!({})),
        socket,
    })
}

fn call(tool: &str, arguments: Value, socket: Option<PathBuf>) -> io::Result<bool> {
    let socket = socket
        .map(Ok)
        .unwrap_or_else(yesko_daemon::daemon::default_socket)?;
    let result = yesko_daemon::daemon::call_local(&socket, tool, arguments)?;
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    serde_json::to_writer(&mut writer, &result).map_err(io::Error::other)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(result["isError"] != true)
}

fn parse_shim(args: &[String]) -> Result<Action, &'static str> {
    let mut socket = None;
    let mut root = None;
    let mut options = args.iter();
    while let Some(flag) = options.next() {
        let value = options
            .next()
            .ok_or("expected a value for the mcp option")?;
        let path = PathBuf::from(value);
        if !path.is_absolute() {
            return Err("Yesko socket and workspace paths must be absolute");
        }
        match flag.as_str() {
            "--socket" if socket.is_none() => socket = Some(path),
            "--root" if root.is_none() => root = Some(path),
            _ => return Err("unknown or repeated socket mcp option"),
        }
    }
    Ok(Action::Shim {
        socket: socket.ok_or("explicit --socket required")?,
        root,
    })
}

fn parse(args: &[String]) -> Result<Action, &'static str> {
    match args {
        [] => return Ok(Action::Help),
        [one] if matches!(one.as_str(), "--help" | "-h") => return Ok(Action::Help),
        [one] if one == "--version" => return Ok(Action::Version),
        [web, sub, help]
            if web == "web"
                && matches!(
                    sub.as_str(),
                    "tunnel-config" | "secure-stdio" | "secure-socket" | "secure-shim"
                )
                && matches!(help.as_str(), "--help" | "-h") =>
        {
            return Ok(Action::Help);
        }
        [web, sub, flag, raw]
            if web == "web" && sub == "secure-socket" && flag == "--web-config" =>
        {
            if raw != "/etc/yesko-secure-worker/profile.json" {
                return Err("isolated worker requires its fixed provisioned profile");
            }
            return Ok(Action::SecureWebSocket(PathBuf::from(raw)));
        }
        [web, sub] if web == "web" && sub == "secure-shim" => {
            return Ok(Action::SecureWebShim);
        }
        [web, sub, flag, raw]
            if web == "web"
                && matches!(sub.as_str(), "tunnel-config" | "secure-stdio")
                && flag == "--web-config" =>
        {
            let path = PathBuf::from(raw);
            if !path.is_absolute() {
                return Err("Web config path must be absolute");
            }
            return Ok(if sub == "secure-stdio" {
                Action::SecureWebStdio(path)
            } else {
                Action::TunnelConfig(path)
            });
        }
        [sub, rest @ ..] if sub == "tui" => return parse_tui(rest),
        [sub, rest @ ..] if sub == "call" => return parse_call(rest),
        [sub, rest @ ..]
            if sub == "mcp" && rest.iter().step_by(2).any(|flag| flag == "--socket") =>
        {
            return parse_shim(rest);
        }
        [sub, flag]
            if (sub == "mcp" || sub == "serve") && matches!(flag.as_str(), "--help" | "-h") =>
        {
            return Ok(Action::Help);
        }
        _ => {}
    }
    let requested_root = match args {
        [sub] if sub == "mcp" || sub == "serve" => env::var_os("YESKO_MCP_ROOT")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or("explicit --root or YESKO_MCP_ROOT required")?,
        [sub, opt, raw] if (sub == "mcp" || sub == "serve") && opt == "--root" => {
            PathBuf::from(raw)
        }
        _ => return Err("unsupported Yesko command"),
    };
    Ok(Action::Serve(admit_mcp_root(&requested_root)?))
}

// Preserve existing launch configurations that use symlinks to the single
// executable. Select a role by exact basename, never by directory or suffix.
fn legacy_prefix(program: &Path) -> &'static [&'static str] {
    match program.file_name().and_then(|name| name.to_str()) {
        Some("yeskod") => &["daemon"],
        Some("yesko-mcp") => &["mcp"],
        Some("yesko-web") => &["web"],
        Some("yesko-codex-launcher") => &["codex-launcher"],
        Some("yesko-image-worker") => &["worker", "image"],
        Some("yesko-native-worker") => &["worker", "native"],
        Some("yesko-search-worker") => &["worker", "search"],
        _ => &[],
    }
}

fn main() -> ExitCode {
    let mut argv = env::args_os();
    let program = argv.next().unwrap_or_default();
    let mut args = legacy_prefix(Path::new(&program))
        .iter()
        .map(std::ffi::OsString::from)
        .chain(argv)
        .peekable();
    // The daemon accepts Unix paths and the launcher forwards arbitrary argv.
    match args.peek().and_then(|arg| arg.to_str()) {
        Some("daemon") => return daemon::main(args.skip(1)),
        Some("codex-launcher") => codex_launcher::main(args.skip(1)),
        _ => {}
    }
    let args = match args.map(|s| s.into_string()).collect::<Result<Vec<_>, _>>() {
        Ok(args) => args,
        Err(_) => {
            eprintln!("Yesko: invalid command arguments");
            return ExitCode::from(2);
        }
    };
    match args.as_slice() {
        [cmd, tail @ ..] if cmd == "tool" => return tool::main(tail),
        [cmd, role] if cmd == "worker" && role == "image" => image_worker::main(),
        [cmd, role, tail @ ..] if cmd == "worker" && role == "native" => {
            return native_worker::main(tail);
        }
        [cmd, role, tail @ ..] if cmd == "worker" && role == "search" => {
            return search_worker::main(tail);
        }
        [cmd, sub, ..]
            if cmd == "web"
                && matches!(
                    sub.as_str(),
                    "serve" | "pending" | "decide" | "--help" | "-h" | "help"
                ) =>
        {
            return web::main(&args[1..]);
        }
        [cmd, rest @ ..] if cmd == "ctl" => {
            return match yesko_tui::control_room::cli(rest) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("Yesko ctl: {error}");
                    ExitCode::FAILURE
                }
            };
        }
        _ => {}
    }
    let action = if cfg!(target_os = "linux")
        && args.is_empty()
        && io::stdin().is_terminal()
        && io::stdout().is_terminal()
    {
        parse_tui(&[])
    } else {
        parse(&args)
    };
    match action {
        Ok(Action::Help) => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        Ok(Action::Version) => {
            println!("Yesko Rust {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Action::Shim { socket, root }) => {
            let result = match root {
                Some(root) => yesko_daemon::daemon::shim_stdio_at_root(&socket, &root),
                None => yesko_daemon::daemon::shim_stdio(&socket),
            };
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("Yesko: Local socket transport unavailable: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Action::TunnelConfig(path)) => {
            let output = yesko_daemon::daemon::web_tunnel_route(&path)
                .and_then(|(address, origin)| {
                    yesko_core::integrations::openai_tunnel::web_tunnel_profile(address, &origin)
                })
                .and_then(|profile| io::stdout().lock().write_all(profile.as_bytes()));
            match output {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("Yesko Web tunnel-config: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Action::SecureWebStdio(path)) => {
            match yesko_daemon::daemon::serve_private_web_stdio(&path) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("Yesko Web secure-stdio: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Action::SecureWebSocket(config)) => {
            match yesko_daemon::daemon::serve_isolated_web_socket(&config) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("Yesko Web secure-socket: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Action::SecureWebShim) => match yesko_daemon::secure_tunnel_socket::shim_stdio() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Yesko Web secure-shim: {error}");
                ExitCode::FAILURE
            }
        },
        Ok(Action::Call {
            tool,
            arguments,
            socket,
        }) => match call(&tool, arguments, socket) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(error) => {
                eprintln!("Yesko Local call: {error}");
                ExitCode::FAILURE
            }
        },
        Ok(Action::Serve(root)) => {
            let cfg = ServerConfig::local(root);
            match serve_stdio(cfg) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => {
                    eprintln!("Yesko: MCP transport unavailable");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Action::Tui {
            root,
            web_state,
            secure_state,
        }) => {
            match yesko_tui::control_room::run(&root, web_state.as_deref(), secure_state.as_deref())
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("Yesko tui: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(message) => {
            eprintln!("Yesko: {message}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn symlink_names_select_only_the_matching_role() {
        for (program, prefix) in [
            ("/bin/yeskod", &["daemon"][..]),
            ("yesko-mcp", &["mcp"]),
            ("yesko-web", &["web"]),
            ("yesko-codex-launcher", &["codex-launcher"]),
            ("yesko-image-worker", &["worker", "image"]),
            ("yesko-native-worker", &["worker", "native"]),
            ("yesko-search-worker", &["worker", "search"]),
            ("Yesko", &[]),
            ("/yeskod/custom-yeskod", &[]),
        ] {
            assert_eq!(legacy_prefix(Path::new(program)), prefix);
        }
    }

    #[test]
    fn removed_status_verbs_are_rejected() {
        for verb in ["status", "omni", "ud"] {
            assert!(parse(&[verb.into()]).is_err(), "{verb}");
        }
        assert_eq!(parse(&[]), Ok(Action::Help));
    }
    #[test]
    fn help_version_and_mutations() {
        assert_eq!(parse(&["--help".into()]), Ok(Action::Help));
        assert_eq!(parse(&["--version".into()]), Ok(Action::Version));
        assert!(parse(&["mcp".into(), "--read-write".into()]).is_err());
        assert!(parse(&["act".into(), "write_file".into()]).is_err());
    }
    #[test]
    fn secure_web_stdio_has_a_separate_explicit_entry_point() {
        let args = |values: &[&str]| {
            values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
        };
        let path = "/private/tunnel-web.json";
        assert_eq!(
            parse(&args(&["web", "secure-stdio", "--web-config", path])),
            Ok(Action::SecureWebStdio(path.into()))
        );
        assert_eq!(
            parse(&args(&["web", "tunnel-config", "--web-config", path])),
            Ok(Action::TunnelConfig(path.into()))
        );
        for invalid in [
            vec!["web", "secure-stdio"],
            vec!["web", "secure-stdio", "--web-config", "relative.json"],
            vec!["web", "secure-stdio", "--root", "/workspace"],
            vec!["web", "secure-stdio", "--web-config", path, "--no-auth"],
        ] {
            assert!(parse(&args(&invalid)).is_err());
        }
    }
    #[test]
    fn socket_selection_preserves_tui_and_mcp_help() {
        let socket = "/run/user/1000/yesko.sock";
        assert_eq!(
            parse(&["mcp".into(), "--socket".into(), socket.into()]),
            Ok(Action::Shim {
                socket: PathBuf::from(socket),
                root: None,
            })
        );
        let workspace = "/home/owner/my project";
        assert_eq!(
            parse(&[
                "mcp".into(),
                "--root".into(),
                workspace.into(),
                "--socket".into(),
                socket.into(),
            ]),
            Ok(Action::Shim {
                socket: PathBuf::from(socket),
                root: Some(PathBuf::from(workspace)),
            })
        );
        assert!(parse(&[
            "mcp".into(),
            "--socket".into(),
            socket.into(),
            "--root".into(),
            workspace.into(),
            "--root".into(),
            workspace.into(),
        ])
        .is_err());
        assert!(parse(&["mcp".into(), "--socket".into(), "relative".into()]).is_err());
        assert_eq!(parse(&["mcp".into(), "--help".into()]), Ok(Action::Help));
        assert_eq!(parse(&["tui".into(), "--help".into()]), Ok(Action::Help));
        assert!(HELP.contains("Yesko mcp --socket ABSOLUTE_SOCKET"));
        assert!(HELP.contains("Yesko tui [--root"));
        assert!(HELP.contains("Yesko ctl <command>"));
    }
    #[test]
    fn explicit_safe_root_and_rejections() {
        let dir = tempfile::tempdir().unwrap();
        let home = env::var("HOME").unwrap();
        assert_eq!(
            parse(&["mcp".into(), "--root".into(), home.clone()]),
            Ok(Action::Serve(PathBuf::from(home).canonicalize().unwrap()))
        );
        assert!(parse(&["serve".into(), "--root".into(), "/".into()]).is_err());
        assert!(parse(&["mcp".into(), "--root".into(), "relative".into()]).is_err());
        assert_eq!(
            parse(&[
                "mcp".into(),
                "--root".into(),
                dir.path().to_str().unwrap().into()
            ]),
            Ok(Action::Serve(dir.path().canonicalize().unwrap()))
        );
    }
}
