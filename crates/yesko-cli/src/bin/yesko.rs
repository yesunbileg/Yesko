//! Yesko's native Rust front door. Bare Yesko opens a read-only operator TUI;
//! MCP protocol is opt-in via Yesko mcp (or serve), never started implicitly.
use std::{env, path::PathBuf, process::ExitCode};
use yesko_cli::{native_dashboard, parse_omni};
use yesko_mcp::server::{admit_mcp_root, serve_stdio, ServerConfig};

const HELP: &str = "Yesko Rust | OmniMCP | Universal Developer
Usage:
  Yesko                     Native Rust service dashboard (interactive TTY)
  Yesko tui                 Same dashboard
  Yesko status [--json] [--probe]  Observe state (--probe adds a live MCP handshake)
  Yesko omni                Observe existing OmniMCP service
  Yesko ud                  Observe existing UD services
  Yesko mcp --root DIR      Native Rust read-only MCP stdio server (or YESKO_MCP_ROOT)
  Yesko serve [--root DIR]  Alias of 'mcp'
  Yesko --help | --version

Note: OmniMCP and UD are existing services, not replaced by this command.
Service status does not prove a live client connection.";

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Dashboard,
    Status { json: bool, probe: bool },
    Omni,
    Ud,
    Help,
    Version,
    Serve(PathBuf),
}

fn parse(args: &[String]) -> Result<Action, &'static str> {
    match args {
        [] => return Ok(Action::Dashboard),
        [only] if only == "tui" => return Ok(Action::Dashboard),
        [only] if only == "status" => {
            return Ok(Action::Status {
                json: false,
                probe: false,
            })
        }
        [only, rest @ ..]
            if only == "status"
                && !rest.is_empty()
                && rest.len() <= 2
                && rest.iter().all(|a| a == "--json" || a == "--probe")
                && (rest.len() == 1 || rest[0] != rest[1]) =>
        {
            return Ok(Action::Status {
                json: rest.iter().any(|a| a == "--json"),
                probe: rest.iter().any(|a| a == "--probe"),
            });
        }
        [only] if only == "omni" => return Ok(Action::Omni),
        [only] if only == "ud" => return Ok(Action::Ud),
        [only] if only == "--help" || only == "-h" => return Ok(Action::Help),
        [sub, flag]
            if matches!(
                sub.as_str(),
                "mcp" | "serve" | "status" | "omni" | "ud" | "tui"
            ) && (flag == "--help" || flag == "-h") =>
        {
            return Ok(Action::Help);
        }
        [only] if only == "--version" => return Ok(Action::Version),
        _ => {}
    }
    let raw = match args {
        [only] if only == "mcp" || only == "serve" => None,
        [only, opt, root] if (only == "mcp" || only == "serve") && opt == "--root" => {
            Some(PathBuf::from(root))
        }
        _ => {
            // Existing legacy verbs remain denied instead of falling through
            // to the Python OmniMCP, UD bridge or a shell.
            let _ = parse_omni(args, true).map_err(|_| "invalid CLI arguments")?;
            return Err("CLI operation not yet wired to an authorized Rust host");
        }
    };
    let root = match raw {
        Some(root) => root,
        None => match env::var("YESKO_MCP_ROOT") {
            Ok(v) if !v.trim().is_empty() => PathBuf::from(v),
            _ => return Err("explicit --root or YESKO_MCP_ROOT required"),
        },
    };
    let canon = admit_mcp_root(&root)?;
    Ok(Action::Serve(canon))
}

fn main() -> ExitCode {
    let args: Vec<_> = match env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<Result<_, _>>()
    {
        Ok(args) => args,
        Err(_) => {
            eprintln!("Yesko: arguments must be valid UTF-8");
            return ExitCode::from(2);
        }
    };
    match parse(&args) {
        Ok(Action::Help) => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        Ok(Action::Version) => {
            println!("Yesko Rust {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Action::Status { json, probe }) => {
            let status = if probe {
                native_dashboard::Status::probe()
            } else {
                native_dashboard::Status::probe_light()
            };
            if json {
                println!("{}", status.json());
            } else {
                print!("{}", status.text());
            }
            ExitCode::SUCCESS
        }
        Ok(Action::Omni) => {
            let status = native_dashboard::Status::probe_light();
            println!(
                "OmniMCP [omnimcp.service]: {} (service only)",
                status.omnimcp
            );
            ExitCode::SUCCESS
        }
        Ok(Action::Ud) => {
            let status = native_dashboard::Status::probe_light();
            println!(
                "UD remote: {}, UD tunnel: {} (service only, connection unverified)",
                status.ud_remote, status.ud_tunnel
            );
            ExitCode::SUCCESS
        }
        Ok(Action::Dashboard) => match native_dashboard::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("Yesko: {err}");
                ExitCode::FAILURE
            }
        },
        Ok(Action::Serve(root)) => {
            let mut cfg = ServerConfig::new(&root, &root);
            cfg.read_only = true;
            match serve_stdio(cfg) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => {
                    // MCP protocol owns stdout; diagnostics go only to stderr.
                    eprintln!("Yesko: read-only MCP server unavailable");
                    ExitCode::FAILURE
                }
            }
        }
        Err(message) => {
            eprintln!("Yesko: {message}\n{HELP}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_dashboard_and_requires_explicit_mcp() {
        assert_eq!(parse(&[]), Ok(Action::Dashboard));
        assert_eq!(parse(&["tui".into()]), Ok(Action::Dashboard));
        assert_eq!(
            parse(&["status".into()]),
            Ok(Action::Status {
                json: false,
                probe: false
            })
        );
        assert_eq!(
            parse(&["status".into(), "--json".into()]),
            Ok(Action::Status {
                json: true,
                probe: false
            })
        );
        assert_eq!(
            parse(&["status".into(), "--json".into(), "--probe".into()]),
            Ok(Action::Status {
                json: true,
                probe: true
            })
        );
        assert!(parse(&["status".into(), "--probe".into(), "--probe".into()]).is_err());
        assert_eq!(parse(&["ud".into()]), Ok(Action::Ud));
        assert_eq!(parse(&["omni".into()]), Ok(Action::Omni));
        assert_eq!(parse(&["--help".into()]), Ok(Action::Help));
        assert_eq!(parse(&["mcp".into(), "--help".into()]), Ok(Action::Help));
        assert_eq!(parse(&["serve".into(), "-h".into()]), Ok(Action::Help));
        assert_eq!(parse(&["status".into(), "--help".into()]), Ok(Action::Help));
        assert_eq!(parse(&["--version".into()]), Ok(Action::Version));
    }

    #[test]
    fn mutations_and_invalid_roots_stay_disabled() {
        assert!(parse(&["worker".into(), "stop-all".into()]).is_err());
        assert!(parse(&["act".into(), "something".into()]).is_err());
        assert!(parse(&["serve".into(), "--read-write".into()]).is_err());
        assert!(parse(&["mcp".into(), "--read-write".into()]).is_err());
        assert!(parse(&["mcp".into(), "--root".into(), "relative".into()]).is_err());
        assert!(parse(&["serve".into(), "--root".into()]).is_err());
    }

    #[test]
    fn mcp_root_admission_denies_home_and_filesystem_root() {
        assert!(parse(&["mcp".into(), "--root".into(), "/".into()]).is_err());
        let home = std::env::var("HOME").expect("test requires HOME");
        assert!(parse(&["mcp".into(), "--root".into(), home]).is_err());
        if std::env::var_os("YESKO_MCP_ROOT").is_none() {
            assert!(parse(&["mcp".into()]).is_err());
        }
    }

    #[test]
    fn mcp_root_is_canonicalized() {
        let Ok(Action::Serve(path)) = parse(&["mcp".into(), "--root".into(), "/tmp".into()]) else {
            panic!("expected native MCP");
        };
        assert_eq!(path, PathBuf::from("/tmp").canonicalize().unwrap());
    }
}
