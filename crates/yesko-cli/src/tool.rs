//! Owner terminal access to the workspace tools that remote MCP clients use.
//! The registry runs in this process: no daemon, listener or OAuth state.
use serde_json::{json, Map, Value};
use std::{env, io::Cursor, path::PathBuf, process::ExitCode};
use yesko_daemon::{
    dispatch::serve,
    server::{admit_mcp_root, build_web_registry, ServerConfig},
};

const USAGE: &str = "Usage:
  Yesko tool list [--root DIR]
  Yesko tool <name> <op> [key=text | key:=JSON]... [--root DIR] [--json]
Examples:
  Yesko tool read list path=.
  Yesko tool read file path=README.md line_count:=40
  Yesko tool search text pattern=fn path=crates
  Yesko tool shell run command=git args:='[\"status\",\"--short\"]'
  Yesko tool write mkdir path=notes
The default root is the current directory. write, edit and shell act immediately.";

/// These keep state in the serving process, which ends after one command.
fn needs_session(name: &str, op: &str) -> bool {
    name == "job" || (name == "shell" && op != "run") || (name == "search" && op != "text")
}

#[derive(Debug)]
struct Request {
    call: Option<(String, Value)>,
    root: Option<PathBuf>,
    raw: bool,
}

fn parse(args: &[String]) -> Result<Request, String> {
    let mut words = Vec::new();
    let mut fields = Map::new();
    let mut root = None;
    let mut raw = false;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if arg == "--json" {
            raw = true;
        } else if arg == "--root" && root.is_none() {
            root = Some(PathBuf::from(
                rest.next().ok_or("--root needs a directory")?,
            ));
        } else if words.len() < 2 {
            words.push(arg.as_str());
        } else {
            let (key, text) = arg
                .split_once('=')
                .ok_or_else(|| format!("expected key=value, got {arg}"))?;
            let (key, value) = match key.strip_suffix(':') {
                Some(key) => (
                    key,
                    serde_json::from_str(text).map_err(|_| format!("{key} is not valid JSON"))?,
                ),
                None => (key, Value::String(text.into())),
            };
            if key == "op" || fields.insert(key.into(), value).is_some() {
                return Err(format!("repeated or reserved field {key}"));
            }
        }
    }
    let call = match words.as_slice() {
        ["list"] => None,
        [name, op] if needs_session(name, op) => {
            return Err(format!(
                "{name} {op} needs a persistent session; use an MCP client"
            ))
        }
        [name, op] => {
            fields.insert("op".into(), json!(op));
            Some((name.to_string(), json!({ "call": fields })))
        }
        _ => return Err(USAGE.into()),
    };
    Ok(Request { call, root, raw })
}

fn exchange(request: &Request) -> Result<Value, String> {
    let root = match &request.root {
        Some(root) => env::current_dir()
            .map_err(|_| "cannot resolve the current directory")?
            .join(root),
        None => env::current_dir().map_err(|_| "cannot resolve the current directory")?,
    };
    let mut config = ServerConfig::local(admit_mcp_root(&root)?);
    config.grouped_tools = true;
    let registry = build_web_registry(config)?;
    let (method, params) = match &request.call {
        Some((name, arguments)) => ("tools/call", json!({"name":name, "arguments":arguments})),
        None => ("tools/list", json!({})),
    };
    let input = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",
            "capabilities":{},"clientInfo":{"name":"Yesko tool","version":env!("CARGO_PKG_VERSION")}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":method,"params":params}),
    ]
    .map(|message| format!("{message}\n"))
    .concat();
    let mut output = Vec::new();
    serve(Cursor::new(input), &mut output, &registry).map_err(|error| error.to_string())?;
    let mut reply = output
        .split(|&byte| byte == b'\n')
        .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
        .find(|message| message["id"] == 2)
        .ok_or("no reply from the tool")?;
    if let Some(message) = reply["error"]["message"].as_str() {
        return Err(message.into());
    }
    Ok(reply["result"].take())
}

fn show(request: &Request, result: &Value) {
    if request.raw {
        println!("{result}");
    } else if let Some(tools) = result["tools"].as_array() {
        for tool in tools {
            let name = tool["name"].as_str().unwrap_or_default();
            let ops: Vec<&str> = tool["inputSchema"]["properties"]["call"]["anyOf"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|branch| branch["properties"]["op"]["enum"][0].as_str())
                .filter(|op| !needs_session(name, op))
                .collect();
            if !ops.is_empty() {
                println!("{name:<14}{}", ops.join(" "));
            }
        }
    } else {
        for block in result["content"].as_array().into_iter().flatten() {
            match block["text"].as_str() {
                Some(text) => println!("{text}"),
                None => println!("{block}"),
            }
        }
    }
}

pub fn main(args: &[String]) -> ExitCode {
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let request = match parse(args) {
        Ok(request) => request,
        Err(message) => {
            eprintln!("Yesko tool: {message}");
            return ExitCode::from(2);
        }
    };
    match exchange(&request) {
        Ok(result) => {
            show(&request, &result);
            if result["isError"] == true {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(message) => {
            eprintln!("Yesko tool: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split(' ').map(Into::into).collect()
    }

    #[test]
    fn text_and_json_fields_are_distinct() {
        let request = parse(&words("read file path=123 line_count:=4")).unwrap();
        assert_eq!(
            request.call.unwrap().1,
            json!({"call":{"path":"123","line_count":4,"op":"file"}})
        );
    }

    #[test]
    fn session_tools_and_bad_fields_are_rejected() {
        for line in [
            "job list",
            "shell background",
            "search start",
            "read file path",
            "read file op=list",
        ] {
            assert!(parse(&words(line)).is_err(), "{line}");
        }
    }
}
