//! Standalone CLI acceptance harness; host CLI registration is separate.
use std::process::ExitCode;
use yesko_integrations::codex_usage::{read_usage, DEFAULT_TIMEOUT_S};

fn main() -> ExitCode {
    let mut timeout = DEFAULT_TIMEOUT_S;
    let mut timezone = String::new();
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let Some(arg) = arg.to_str() else {
            return invalid();
        };
        let (key, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        match key {
            "--help" | "-h" if inline.is_none() => {
                println!("Usage: codex-usage [--timeout-s SECONDS] [--timezone IANA_ZONE]");
                return ExitCode::SUCCESS;
            }
            "--timeout-s" | "--timezone" => {
                let value = match inline {
                    Some(value) => value.to_owned(),
                    None => match args.next().and_then(|v| v.into_string().ok()) {
                        Some(value) => value,
                        None => return invalid(),
                    },
                };
                if key == "--timeout-s" {
                    match value.parse() {
                        Ok(n) => timeout = n,
                        Err(_) => return invalid(),
                    }
                } else {
                    timezone = value;
                }
            }
            _ => return invalid(),
        }
    }
    let result = read_usage(timeout, &timezone);
    println!("{result}");
    if result["status"] == "ok" {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
fn invalid() -> ExitCode {
    eprintln!("Usage: codex-usage [--timeout-s SECONDS] [--timezone IANA_ZONE]");
    ExitCode::from(2)
}
