//! Minimal first-party CLI for the read-only Yesko Rust MCP preview.
//! Routes only verified entrypoints; no legacy process or implicit shell fallback.
use std::{env, path::PathBuf, process::ExitCode};
use yesko_cli::parse_omni;
use yesko_mcp::server::{serve_stdio, ServerConfig};

const HELP: &str = "Yesko Rust preview\nUsage: yesko [serve [--root ABSOLUTE_DIRECTORY] | --help | --version]\n\nNo arguments starts the read-only MCP stdio server.\nOther CLI commands require a reviewed native transport and owner authorization.";

enum Action {
    Help,
    Version,
    Serve(PathBuf),
}

fn parse(args: &[String]) -> Result<Action, &'static str> {
    if args == ["--help"] || args == ["-h"] {
        return Ok(Action::Help);
    }
    if args == ["--version"] {
        return Ok(Action::Version);
    }
    let root = match args {
        [] => None,
        [only] if only == "serve" => None,
        [serve, opt, root] if serve == "serve" && opt == "--root" => Some(PathBuf::from(root)),
        _ => {
            // Route known historical verbs through the Rust parser so that
            // unfinished behavior fails closed rather than falling back.
            let _ = parse_omni(args, true).map_err(|_| "invalid CLI arguments")?;
            return Err("CLI operation not yet wired to an authorized Rust host");
        }
    };
    let root = match root {
        Some(root) => root,
        None => env::current_dir().map_err(|_| "cannot determine working directory")?,
    };
    if !root.is_absolute() {
        return Err("root must be absolute");
    }
    let root = root
        .canonicalize()
        .map_err(|_| "root does not exist or is inaccessible")?;
    if !root.is_dir() {
        return Err("root must be a directory");
    }
    Ok(Action::Serve(root))
}

fn main() -> ExitCode {
    let args: Vec<_> = match env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<Result<_, _>>()
    {
        Ok(args) => args,
        Err(_) => {
            eprintln!("yesko: arguments must be valid UTF-8");
            return ExitCode::from(2);
        }
    };
    match parse(&args) {
        Ok(Action::Help) => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        Ok(Action::Version) => {
            println!("yesko {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Action::Serve(root)) => {
            let mut cfg = ServerConfig::new(&root, &root);
            cfg.read_only = true;
            match serve_stdio(cfg) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => {
                    // The MCP protocol owns stdout; diagnostics go to stderr.
                    eprintln!("yesko: read-only MCP server unavailable");
                    ExitCode::FAILURE
                }
            }
        }
        Err(message) => {
            eprintln!("yesko: {message}\n{HELP}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn help_and_version_are_offline() {
        assert!(matches!(parse(&["--help".into()]), Ok(Action::Help)));
        assert!(matches!(parse(&["--version".into()]), Ok(Action::Version)));
    }
    #[test]
    fn unsupported_or_mutating_commands_fail_closed() {
        assert!(parse(&["worker".into(), "stop-all".into()]).is_err());
        assert!(parse(&["act".into(), "something".into()]).is_err());
        assert!(parse(&["serve".into(), "--read-write".into()]).is_err());
        assert!(parse(&["serve".into(), "--root".into(), "relative".into()]).is_err());
        assert!(parse(&["serve".into(), "--root".into()]).is_err());
    }
    #[test]
    fn serve_root_is_explicitly_canonical() {
        let Action::Serve(path) = parse(&["serve".into(), "--root".into(), "/tmp".into()]).unwrap()
        else {
            panic!("expected serve")
        };
        assert_eq!(path, PathBuf::from("/tmp").canonicalize().unwrap());
    }
}
