//! Opt-in standalone Rust MCP preview. Never starts or replaces a user service.
use std::{env, io, path::PathBuf, process::ExitCode};
use yesko_mcp::server::{admit_mcp_root, serve_stdio, ServerConfig};

enum Action {
    Help,
    Serve(PathBuf),
}

fn usage() -> &'static str {
    "Usage: yesko-mcp --root ABSOLUTE_DIRECTORY [--help] (or YESKO_MCP_ROOT)\n\
     Yesko Local MCP stdio for desktop tools."
}

fn parse(args: impl Iterator<Item = String>) -> Result<Action, &'static str> {
    let args: Vec<_> = args.collect();
    let root = match args.as_slice() {
        [] => env::var_os("YESKO_MCP_ROOT")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or("explicit --root or YESKO_MCP_ROOT required")?,
        [flag] if flag == "--help" || flag == "-h" => return Ok(Action::Help),
        [flag, raw] if flag == "--root" && PathBuf::from(raw).is_absolute() => PathBuf::from(raw),
        [flag] if flag == "--root" => return Err("missing --root value"),
        [flag, _] if flag == "--root" => return Err("--root must be an absolute path"),
        _ => return Err("unknown or repeated argument"),
    };
    let canonical = admit_mcp_root(&root)?;
    Ok(Action::Serve(canonical))
}

fn main() -> ExitCode {
    match parse(env::args().skip(1)) {
        Ok(Action::Help) => {
            println!("{}", usage());
            ExitCode::SUCCESS
        }
        Ok(Action::Serve(root)) => {
            let cfg = ServerConfig::local(root);
            match serve_stdio(cfg) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("yesko-mcp: {}", io_error_kind(&e));
                    ExitCode::FAILURE
                }
            }
        }
        Err(e) => {
            eprintln!("yesko-mcp: {e}\n{}", usage());
            ExitCode::from(2)
        }
    }
}

fn io_error_kind(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::PermissionDenied => "permission denied",
        io::ErrorKind::InvalidData => "invalid MCP configuration",
        _ => "MCP transport unavailable",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn help_and_reject_write_flags() {
        assert!(matches!(
            parse(vec!["--help".into()].into_iter()),
            Ok(Action::Help)
        ));
        assert!(parse(vec!["--read-write".into()].into_iter()).is_err());
        assert!(parse(vec!["--root".into(), "relative".into()].into_iter()).is_err());
        assert!(parse(vec!["--root".into()].into_iter()).is_err());
        assert!(parse(
            vec!["--root".into(), "/tmp".into(), "--root".into(), "/".into()].into_iter()
        )
        .is_err());
    }

    #[test]
    fn root_admission_accepts_home_and_denies_filesystem_root() {
        assert!(parse(vec!["--root".into(), "/".into()].into_iter()).is_err());
        let home = std::env::var("HOME").expect("test requires HOME");
        assert!(matches!(
            parse(vec!["--root".into(), home.clone()].into_iter()),
            Ok(Action::Serve(root)) if root == PathBuf::from(home).canonicalize().unwrap()
        ));
        if std::env::var_os("YESKO_MCP_ROOT").is_none() {
            assert!(parse(Vec::<String>::new().into_iter()).is_err());
        }
    }

    #[test]
    fn explicit_root_canonicalizes() {
        let Action::Serve(path) = parse(vec!["--root".into(), "/tmp".into()].into_iter()).unwrap()
        else {
            panic!("expected Serve");
        };
        assert_eq!(path, std::path::Path::new("/tmp").canonicalize().unwrap());
    }
}
