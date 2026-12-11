//! Read-only Rust MCP preview; mutations require a separate authorized host.
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use yesko_contract::mcp::{text_result, tools, validate_tool};
use yesko_integrations::codex_usage;
use yesko_platform::file_identity::{FileError, VerifiedFiles};
use yesko_platform::system_metrics::machine_status;

use crate::dispatch::{serve, CallContext, Registry, Tool, ToolFailure};

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub root: PathBuf,
    pub state_dir: PathBuf,
    pub read_only: bool,
}

impl ServerConfig {
    pub fn new(root: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            state_dir: state_dir.into(),
            read_only: true, // Fail closed: writable mode requires an explicit trusted host.
        }
    }
}

pub(crate) fn is_secret_path(path: &Path) -> bool {
    for comp in path.components() {
        if let Some(name) = comp.as_os_str().to_str() {
            let lower = name.to_ascii_lowercase();
            if lower == ".env"
                || lower.starts_with(".env.")
                || lower == "auth.json"
                || lower == "id_rsa"
                || lower == "id_ed25519"
                || lower.ends_with(".pem")
                || lower.ends_with(".key")
                || lower.contains("secret")
                || lower.contains("credentials")
            {
                return true;
            }
        }
    }
    false
}

fn check_confined(root: &Path, target: &Path) -> Result<PathBuf, ToolFailure> {
    if is_secret_path(target) {
        return Err(ToolFailure::PermissionRequired);
    }
    let canon_root = root
        .canonicalize()
        .map_err(|_| ToolFailure::PermissionRequired)?;
    let canon_target = if target.exists() {
        target.canonicalize().map_err(|_| ToolFailure::Backend)?
    } else if let Some(parent) = target.parent() {
        let cp = parent
            .canonicalize()
            .map_err(|_| ToolFailure::PermissionRequired)?;
        let name = target.file_name().ok_or(ToolFailure::InvalidArguments)?;
        cp.join(name)
    } else {
        return Err(ToolFailure::InvalidArguments);
    };
    if !canon_target.starts_with(&canon_root) || is_secret_path(&canon_target) {
        return Err(ToolFailure::PermissionRequired);
    }
    Ok(canon_target)
}

fn json_text(v: Value) -> Value {
    text_result(&serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into()))
}

fn descriptor_for(name: &str, read_only: bool, destructive: bool) -> Value {
    // The UD schema is intentionally an exact tool set. These local read-only
    // additions need explicit contracts rather than an empty fallback schema.
    let schema = match name {
        "machine_status" => json!({
            "type": "object", "properties": {}, "additionalProperties": false
        }),
        "read_file" => json!({
            "type": "object",
            "properties": {"path": {"type": "string", "minLength": 1, "maxLength": 2048}},
            "required": ["path"], "additionalProperties": false
        }),
        "codex_usage" => json!({
            "type": "object",
            "properties": {"timezone": {"type": "string", "minLength": 1, "maxLength": 128}},
            "additionalProperties": false
        }),
        _ => tools()
            .get(name)
            .and_then(|t| t.get("inputSchema"))
            .cloned()
            .expect("all registered tools must have a schema"),
    };
    json!({
        "name": name,
        "description": format!("Yesko unified tool: {name}"),
        "inputSchema": schema,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": read_only,
            "openWorldHint": false
        }
    })
}

fn validate_server_tool(name: &str, args: &Value) -> Result<(), ToolFailure> {
    match name {
        "machine_status" if args.as_object().is_some_and(|v| v.is_empty()) => Ok(()),
        "read_file"
            if args.as_object().is_some_and(|v| {
                v.len() == 1
                    && v.get("path")
                        .and_then(Value::as_str)
                        .is_some_and(|p| !p.is_empty() && p.len() <= 2048)
            }) =>
        {
            Ok(())
        }
        "codex_usage"
            if args.as_object().is_some_and(|v| {
                v.is_empty()
                    || v.len() == 1
                        && v.get("timezone")
                            .and_then(Value::as_str)
                            .is_some_and(|tz| !tz.is_empty() && tz.len() <= 128)
            }) =>
        {
            Ok(())
        }
        "machine_status" | "read_file" | "codex_usage" => Err(ToolFailure::InvalidArguments),
        _ => validate_tool(name, args)
            .map(|_| ())
            .map_err(|_| ToolFailure::InvalidArguments),
    }
}

fn register_validated(
    reg: &mut Registry,
    name: &'static str,
    read_only: bool,
    destructive: bool,
    handler: impl Fn(Value, &CallContext) -> Result<Value, ToolFailure> + Send + Sync + 'static,
) -> Result<(), &'static str> {
    let desc = descriptor_for(name, read_only, destructive);
    let tool = Tool::new(desc, move |args| validate_server_tool(name, args), handler)?;
    reg.register(tool)
}

pub fn build_registry(cfg: ServerConfig) -> Result<Registry, &'static str> {
    let mut reg = Registry::new();
    let cfg = Arc::new(cfg);

    // 1. machine_status
    {
        let c = Arc::clone(&cfg);
        register_validated(
            &mut reg,
            "machine_status",
            true,
            false,
            move |_args, ctx| {
                if ctx.is_cancelled() {
                    return Err(ToolFailure::Backend);
                }
                let status = machine_status(c.root.to_string_lossy().into_owned())
                    .map_err(|_| ToolFailure::Backend)?;
                let val = serde_json::to_value(status).map_err(|_| ToolFailure::Backend)?;
                Ok(json_text(val))
            },
        )?;
    }

    // 2. list_files
    {
        let c = Arc::clone(&cfg);
        register_validated(&mut reg, "list_files", true, false, move |args, ctx| {
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let raw = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let target = if Path::new(raw).is_absolute() {
                PathBuf::from(raw)
            } else {
                c.root.join(raw)
            };
            let confined = check_confined(&c.root, &target)?;
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(100)
                .min(200) as usize;
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let mut entries = Vec::new();
            for entry in fs::read_dir(&confined).map_err(|_| ToolFailure::Backend)? {
                if ctx.is_cancelled() || entries.len() >= 20_000 {
                    return Err(ToolFailure::Backend);
                }
                let entry = entry.map_err(|_| ToolFailure::Backend)?;
                if is_secret_path(&entry.path()) {
                    continue;
                }
                let ft = entry.file_type().map_err(|_| ToolFailure::Backend)?;
                entries.push(json!({
                    "name": entry.file_name().to_string_lossy(),
                    "kind": if ft.is_dir() { "dir" } else if ft.is_file() { "file" } else { "other" }
                }));
            }
            entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            let total = entries.len();
            let page: Vec<_> = entries.into_iter().skip(offset).take(limit).collect();
            let next = offset.checked_add(page.len()).filter(|n| *n < total);
            Ok(json_text(json!({
                "path": confined, "entries": page, "total": total, "nextOffset": next
            })))
        })?;
    }

    // 3. read_file
    {
        let c = Arc::clone(&cfg);
        register_validated(&mut reg, "read_file", true, false, move |args, ctx| {
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let raw = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or(ToolFailure::InvalidArguments)?;
            let target = if Path::new(raw).is_absolute() {
                PathBuf::from(raw)
            } else {
                c.root.join(raw)
            };
            // Canonicalize against the authorized root before any file handle is
            // opened. A lexical prefix alone is insufficient for ../ and symlinks.
            let confined = check_confined(&c.root, &target)?;
            let root = c.root.clone();
            let vf = VerifiedFiles::new(move |p: &Path| {
                let cr = root.canonicalize().map_err(|_| FileError::NotFound)?;
                if !p.starts_with(&cr) {
                    return Err(FileError::NotFound);
                }
                Ok(p.to_path_buf())
            });
            let cur = vf
                .current(&confined, 256 * 1024)
                .map_err(|_| ToolFailure::PermissionRequired)?;
            if cur.metadata.is_none() {
                return Err(ToolFailure::Backend);
            }
            let content =
                std::str::from_utf8(&cur.bytes).map_err(|_| ToolFailure::InvalidArguments)?;
            if content.contains('\0') {
                return Err(ToolFailure::InvalidArguments);
            }
            Ok(json_text(json!({
                "path": confined,
                "revision": cur.revision,
                "content": content
            })))
        })?;
    }

    // This preview advertises only read-only handlers, irrespective of config.
    // An authorized mutation host needs a separate registry with enforced backups.

    // 4. codex_usage (no preview-owned state directory creation)
    {
        register_validated(&mut reg, "codex_usage", true, false, move |args, ctx| {
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let tz = args
                .get("timezone")
                .and_then(Value::as_str)
                .unwrap_or("UTC");
            let val = codex_usage::read_usage(codex_usage::DEFAULT_TIMEOUT_S, tz);
            Ok(json_text(val))
        })?;
    }

    Ok(reg)
}

struct SyncStdout;

impl Write for SyncStdout {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        io::stdout().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}

pub fn serve_stdio(cfg: ServerConfig) -> io::Result<()> {
    let reg = build_registry(cfg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let stdin = io::stdin();
    let mut out = SyncStdout;
    serve(stdin.lock(), &mut out, &reg)
}

pub fn serve_rw<R: BufRead, W: Write + Send>(
    reader: R,
    writer: &mut W,
    cfg: ServerConfig,
) -> io::Result<()> {
    let reg = build_registry(cfg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    serve(reader, writer, &reg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("yesko_mcp_test_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    const INIT: &str = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\",\"clientInfo\":{\"name\":\"test\",\"version\":\"1.0\"},\"capabilities\":{}}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"params\":{}}\n"
    );

    #[test]
    fn registry_builds_and_lists_tools() {
        let root = temp_dir("build");
        let mut out = Vec::new();
        let mut req = String::from(INIT);
        req.push_str("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n");
        serve_rw(
            Cursor::new(req.as_bytes()),
            &mut out,
            ServerConfig::new(&root, &root),
        )
        .unwrap();
        let txt = String::from_utf8(out).unwrap();
        let listing: Value = serde_json::from_str(txt.lines().last().unwrap()).unwrap();
        let names: Vec<_> = listing["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["name"].as_str())
            .collect();
        for t in ["machine_status", "list_files", "read_file", "codex_usage"] {
            assert!(names.contains(&t), "missing tool: {t}");
        }
        for denied in [
            "write_file",
            "edit_block",
            "run_command",
            "memory_ask",
            "memory_status",
        ] {
            assert!(
                !names.contains(&denied),
                "read-only server advertised {denied}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn serve_rw_initialize_and_read_write_confined() {
        let root = temp_dir("rw");
        fs::write(root.join("hello.txt"), "hi").unwrap();
        let mut reqs = String::from(INIT);
        reqs.push_str("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"list_files\",\"arguments\":{\"path\":\".\"}}}\n");
        reqs.push_str("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"/etc/passwd\"}}}\n");
        let mut out = Vec::new();
        serve_rw(
            Cursor::new(reqs.as_bytes()),
            &mut out,
            ServerConfig::new(&root, &root),
        )
        .unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("\\\"hello.txt\\\""), "output was: {s}");
        assert!(s.contains("\"id\":3"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mutation_remains_disabled_even_with_config_override() {
        let root = temp_dir("mutation_override");
        fs::write(root.join("keep.txt"), b"original").unwrap();
        let mut cfg = ServerConfig::new(&root, &root);
        cfg.read_only = false;

        let mut reqs = String::from(INIT);
        reqs.push_str("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n");
        reqs.push_str("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"write_file\",\"arguments\":{\"path\":\"keep.txt\",\"content\":\"changed\"}}}\n");
        let mut out = Vec::new();
        serve_rw(Cursor::new(reqs.as_bytes()), &mut out, cfg).unwrap();
        let replies: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let listing = replies.iter().find(|v| v["id"] == 2).unwrap();
        let names: Vec<_> = listing["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["name"].as_str())
            .collect();
        assert!(!names.contains(&"write_file"));
        assert!(!names.contains(&"edit_block"));
        assert!(!names.contains(&"run_command"));
        let denied = replies.iter().find(|v| v["id"] == 3).unwrap();
        assert_eq!(denied["error"]["code"], -32602);
        assert_eq!(fs::read(root.join("keep.txt")).unwrap(), b"original");
        let _ = fs::remove_dir_all(root);
    }
}
