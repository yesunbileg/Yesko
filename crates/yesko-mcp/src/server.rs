//! Read-only Rust MCP preview; mutations require a separate authorized host.
#[cfg(test)]
use serde_json::Value;
#[cfg(test)]
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use crate::dispatch::{serve, Registry};

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub root: PathBuf,
    pub state_dir: PathBuf,
    pub read_only: bool,
    pub image_worker: Option<PathBuf>,
}

impl ServerConfig {
    pub fn new(root: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            state_dir: state_dir.into(),
            image_worker: std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("yesko-image-worker"))),
            read_only: true, // Fail closed: writable mode requires an explicit trusted host.
        }
    }
}

/// Explicit, narrow local workspace admission shared by native launchers.
pub fn admit_mcp_root(root: &Path) -> Result<PathBuf, &'static str> {
    if !root.is_absolute() {
        return Err("MCP root must be an absolute path");
    }
    let canonical = root.canonicalize().map_err(|_| "cannot resolve MCP root")?;
    if !canonical.is_dir() {
        return Err("MCP root must be a directory");
    }
    let home = std::env::var_os("HOME").ok_or("HOME must be known for safe MCP root")?;
    let home = PathBuf::from(home)
        .canonicalize()
        .map_err(|_| "cannot resolve HOME for safe MCP root")?;
    if canonical == Path::new("/") || canonical == home {
        return Err("MCP root cannot be filesystem root or HOME");
    }
    Ok(canonical)
}

pub fn build_registry(cfg: ServerConfig) -> Result<Registry, &'static str> {
    let root = admit_mcp_root(&cfg.root)?;
    let session = crate::session_core::SessionBinding::local(&root)?;
    let mut reg = Registry::new();
    crate::read_capabilities::register_shared(&mut reg, root, cfg.image_worker, false, || Ok(()))?;
    reg.bind_session(session)?;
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
        assert_eq!(
            names,
            [
                "get_file_info",
                "list_files",
                "read_file",
                "read_multiple_files",
                "search_text",
                "view_image"
            ]
        );
        for removed in ["machine_status", "codex_usage", "chatgpt_agent"] {
            assert!(
                !names.contains(&removed),
                "removed tool still exposed: {removed}"
            );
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

#[cfg(test)]
mod session_regression {
    use super::*;
    use std::sync::{atomic::AtomicBool, Arc};
    #[test]
    fn invalid_root_cannot_create_local_session() {
        let dir = tempfile::tempdir().unwrap();
        assert!(build_registry(ServerConfig::new(dir.path().join("absent"), dir.path())).is_err());
    }
    #[test]
    fn local_core_returns_same_content_and_denies_writes() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::fs::write(dir.path().join("doc.txt"), b"hello").unwrap();
        let registry = build_registry(ServerConfig::new(dir.path(), &state)).unwrap();
        let result = registry
            .invoke_read_only(
                "read_file",
                serde_json::json!({"path":"doc.txt"}),
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap();
        let payload: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload["content"], "hello");
        assert!(registry
            .invoke_read_only(
                "write_file",
                serde_json::json!({}),
                Arc::new(AtomicBool::new(false))
            )
            .is_err());
        assert!(!state.exists());
    }
}

#[cfg(test)]
mod root_session_regression {
    use super::*;
    use serde_json::json;
    use std::{
        os::unix::fs::symlink,
        sync::{atomic::AtomicBool, Arc},
    };

    #[test]
    fn replaced_directory_cannot_extend_grant() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("doc.txt"), b"inside").unwrap();
        let registry = build_registry(ServerConfig::new(&root, dir.path().join("state"))).unwrap();
        std::fs::rename(&root, dir.path().join("old-root")).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("doc.txt"), b"replacement").unwrap();
        assert!(registry.descriptors().is_empty());
        assert_eq!(
            registry.invoke_read_only(
                "read_file",
                json!({"path":"doc.txt"}),
                Arc::new(AtomicBool::new(false))
            ),
            Err(crate::dispatch::ToolFailure::PermissionRequired)
        );
    }

    #[test]
    fn replaced_root_symlink_cannot_extend_grant() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        let outside = dir.path().join("other");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(root.join("doc.txt"), b"inside").unwrap();
        std::fs::write(outside.join("doc.txt"), b"outside").unwrap();
        let registry = build_registry(ServerConfig::new(&root, dir.path().join("state"))).unwrap();
        std::fs::rename(&root, dir.path().join("old-root")).unwrap();
        symlink(&outside, &root).unwrap();
        assert_eq!(
            registry.invoke_read_only(
                "read_file",
                json!({"path":"doc.txt"}),
                Arc::new(AtomicBool::new(false))
            ),
            Err(crate::dispatch::ToolFailure::PermissionRequired)
        );
    }
}
