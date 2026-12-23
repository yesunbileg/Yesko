//! Shared Rust MCP registry and local stdio entry point.
#[cfg(test)]
use serde_json::Value;
#[cfg(test)]
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{atomic::AtomicBool, Arc, Mutex};

use crate::{
    activity::Ledger,
    command_tools,
    desktop_tools::{self, LOCAL_TOOL_IDS},
    dispatch::{serve, serve_until_shutdown, Gate, Registry},
    file_backups::BackupStore,
    file_mutations,
    read_capabilities::{self, WEB_TOOL_IDS},
    session_core::{RootIdentity, SessionBinding},
};
use yesko_auth::session::Capability;
use yesko_exec::jobs::native_runtime::Runtime;
use yesko_exec::workspace_policy::WorkspacePolicy;

/// Default Local desktop inventory; an opted-in daemon may advertise more.
pub fn local_tool_ids() -> &'static [&'static str] {
    &LOCAL_TOOL_IDS
}

/// Compiled Web catalog, not a user's configured or authorized tool set.
pub fn web_tool_ids() -> &'static [&'static str] {
    &WEB_TOOL_IDS
}

/// Fixed typed-workspace subset for the separate private Web stdio transport.
/// New Web tools are never enabled here automatically. Arbitrary programs
/// would share the tunnel parent's OS account; background rg doesn't yet use
/// the typed read/search secret policy. Neither family is exposed here.
pub fn secure_web_tool_ids() -> &'static [&'static str] {
    &[
        "capture_screenshot",
        "create_directory",
        "delete_file",
        "desktop_zoom",
        "edit_block",
        "get_file_info",
        "list_files",
        "move_file",
        "read_file",
        "read_multiple_files",
        "search_text",
        "view_image",
        "write_file",
    ]
}

pub fn web_capability(name: &str) -> Option<Capability> {
    WEB_TOOL_IDS
        .contains(&name)
        .then(|| read_capabilities::capability(name))
        .flatten()
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub root: PathBuf,
    pub state_dir: PathBuf,
    pub backup_dir: PathBuf,
    pub job_dir: PathBuf,
    pub job_worker: PathBuf,
    pub image_worker: Option<PathBuf>,
    pub search_worker: PathBuf,
    pub(crate) jobs: Arc<Mutex<Option<Runtime>>>,
    pub(crate) local_root: Option<Arc<RootIdentity>>,
    pub(crate) shared_gate: Option<Arc<Gate>>,
    pub(crate) activity: Option<Arc<Ledger>>,
    pub(crate) isolated_policy: Option<Arc<WorkspacePolicy>>,
    #[cfg(feature = "native-clipboard")]
    pub(crate) local_clipboard: Option<Arc<crate::desktop_clipboard::LocalClipboard>>,
}

impl ServerConfig {
    pub fn new(root: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let key = yesko_platform::file_ops::revision(root.as_os_str().as_encoded_bytes());
        let bin_dir = std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(Path::to_path_buf));
        Self {
            root,
            state_dir: state_dir.into(),
            backup_dir: default_state_base().join("backups"),
            job_dir: default_state_base().join("jobs").join(key),
            job_worker: bin_dir
                .as_ref()
                .map_or_else(PathBuf::new, |dir| dir.join("yesko-native-worker")),
            image_worker: bin_dir.as_ref().map(|dir| dir.join("yesko-image-worker")),
            search_worker: bin_dir.map_or_else(PathBuf::new, |dir| dir.join("yesko-search-worker")),
            jobs: Arc::default(),
            local_root: None,
            shared_gate: None,
            activity: None,
            isolated_policy: None,
            #[cfg(feature = "native-clipboard")]
            local_clipboard: None,
        }
    }

    pub fn local(root: impl Into<PathBuf>) -> Self {
        let state = std::env::var_os("YESKO_SEARCH_STATE_DIR")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| default_state_base().join("search"));
        Self::new(root, state)
    }
}

fn default_state_base() -> PathBuf {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .map(|path| path.join("yesko"))
        .unwrap_or_default()
}

/// Validate the location used by the desktop-only Local session.
pub fn admit_mcp_root(root: &Path) -> Result<PathBuf, &'static str> {
    if !root.is_absolute() {
        return Err("MCP root must be an absolute path");
    }
    let canonical = root.canonicalize().map_err(|_| "cannot resolve MCP root")?;
    if !canonical.is_dir() {
        return Err("MCP root must be a directory");
    }
    if canonical == Path::new("/") {
        return Err("Yesko Local root cannot be filesystem root");
    }
    Ok(canonical)
}

pub fn build_web_registry(cfg: ServerConfig) -> Result<Registry, &'static str> {
    build_web_registry_for(cfg, WebIngress::PublicOAuth)
}

/// Owner-local stdio: the same Web handlers, but an independent narrowed grant
/// selected at startup. This function is never called by the HTTP gateway.
pub(crate) fn build_private_web_registry(
    cfg: ServerConfig,
    allowed: &[&str],
) -> Result<Registry, &'static str> {
    if allowed.is_empty() || allowed.iter().any(|id| !secure_web_tool_ids().contains(id)) {
        return Err("invalid private Web capability");
    }
    build_web_registry_for(cfg, WebIngress::PrivateStdio(allowed))
}

/// The full catalog is reserved for the verified cross-UID socket worker.
/// The caller verifies systemd activation and peer credentials before serving.
pub(crate) fn build_isolated_web_registry(
    cfg: ServerConfig,
    allowed: &[&str],
) -> Result<Registry, &'static str> {
    let Some(policy) = cfg.isolated_policy.as_ref() else {
        return Err("isolated Web requires a verified workspace policy");
    };
    if policy.allowed_directories.is_empty()
        || policy.allowed_directories.iter().any(|dir| {
            !dir.starts_with(&cfg.root)
                || !dir.is_dir()
                || dir.canonicalize().ok().as_ref() != Some(dir)
        })
    {
        return Err("invalid isolated Web workspace policy");
    }
    let unique: std::collections::HashSet<_> = allowed.iter().copied().collect();
    if allowed.is_empty()
        || unique.len() != allowed.len()
        || allowed.iter().any(|id| !web_tool_ids().contains(id))
    {
        return Err("invalid isolated Web capability");
    }
    build_web_registry_for(cfg, WebIngress::IsolatedSocket(allowed))
}

enum WebIngress<'a> {
    PublicOAuth,
    PrivateStdio(&'a [&'a str]),
    IsolatedSocket(&'a [&'a str]),
}

fn build_web_registry_for(
    cfg: ServerConfig,
    ingress: WebIngress<'_>,
) -> Result<Registry, &'static str> {
    if !cfg.root.is_absolute()
        || !cfg.root.is_dir()
        || cfg.root.canonicalize().ok().as_ref() != Some(&cfg.root)
    {
        return Err("Web root must be an existing canonical absolute directory");
    }
    let root = cfg.root.clone();
    let (session, private, confined_search) = match ingress {
        WebIngress::PublicOAuth => (SessionBinding::local(&root, &WEB_TOOL_IDS)?, None, false),
        WebIngress::PrivateStdio(allowed) => (
            SessionBinding::private_web_stdio(&root, allowed)?,
            Some(allowed),
            false,
        ),
        WebIngress::IsolatedSocket(allowed) => (
            SessionBinding::isolated_web_socket(&root, allowed)?,
            Some(allowed),
            true,
        ),
    };
    let mut reg =
        Registry::with_shared_gate(cfg.shared_gate.clone()).with_activity(cfg.activity.clone());
    desktop_tools::register_screenshot(&mut reg, cfg.image_worker.clone())?;
    if private.is_none() || confined_search {
        command_tools::register(&mut reg, &root, &cfg)?;
    }
    let backups = BackupStore::new(cfg.backup_dir, root.clone(), cfg.state_dir.clone());
    file_mutations::register(&mut reg, &root, backups)?;
    read_capabilities::register_shared(
        &mut reg,
        root,
        cfg.image_worker,
        cfg.state_dir,
        cfg.search_worker,
        false,
        confined_search
            .then_some(cfg.isolated_policy.as_ref())
            .flatten()
            .map(|policy| Arc::new(policy.allowed_directories.clone())),
        || Ok(()),
    )?;
    if let Some(allowed) = private {
        reg.retain_tools(allowed);
        reg = reg.with_instructions(
            "Yesko Web via private Secure Tunnel. Only the owner-enabled workspace tools are available.",
        );
    }
    reg.bind_session(session)?;
    Ok(reg)
}

pub fn build_local_registry(cfg: ServerConfig) -> Result<Registry, &'static str> {
    let root = admit_mcp_root(&cfg.root)?;
    #[cfg(not(feature = "native-clipboard"))]
    let tools = LOCAL_TOOL_IDS;
    #[cfg(feature = "native-clipboard")]
    let tools = {
        let mut tools = LOCAL_TOOL_IDS.to_vec();
        if cfg.local_clipboard.is_some() {
            if cfg.shared_gate.is_none() {
                return Err("Local clipboard requires the daemon effect gate");
            }
            tools.push(crate::desktop_clipboard::ID);
        }
        tools
    };
    let session = SessionBinding::local_with_root(&root, &tools, cfg.local_root)?;
    let mut reg = Registry::with_shared_gate(cfg.shared_gate).with_activity(cfg.activity);
    desktop_tools::register_local(&mut reg, cfg.image_worker)?;
    #[cfg(feature = "native-clipboard")]
    if let Some(clipboard) = cfg.local_clipboard {
        crate::desktop_clipboard::register(&mut reg, clipboard)?;
    }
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
    let reg =
        build_local_registry(cfg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    serve_stdio_registry(&reg)
}

pub(crate) fn serve_stdio_registry(reg: &Registry) -> io::Result<()> {
    let stdin = io::stdin();
    let mut out = SyncStdout;
    serve(stdin.lock(), &mut out, reg)
}

pub fn serve_rw<R: BufRead, W: Write + Send>(
    reader: R,
    writer: &mut W,
    cfg: ServerConfig,
) -> io::Result<()> {
    let reg =
        build_local_registry(cfg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    serve(reader, writer, &reg)
}

pub(crate) fn serve_socket<R: BufRead, W: Write + Send>(
    reader: R,
    writer: &mut W,
    cfg: ServerConfig,
    shutdown: &Arc<AtomicBool>,
) -> io::Result<()> {
    let registry =
        build_local_registry(cfg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    serve_until_shutdown(reader, writer, &registry, Some(shutdown))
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
    fn isolated_registry_full_wire_parity_requires_an_explicit_pinned_policy() {
        use serde_json::json;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("workspace");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("proof.txt"), "synthetic scope marker").unwrap();
        let cfg = ServerConfig::new(&root, tmp.path().join("search"));
        assert!(build_isolated_web_registry(cfg.clone(), web_tool_ids()).is_err());
        let public = build_web_registry(cfg.clone()).unwrap();
        let mut cfg = cfg;
        cfg.isolated_policy = Some(Arc::new(WorkspacePolicy {
            allowed_directories: vec![root.clone()],
            blocked_commands: vec!["yesko-blocked-fixture".into()],
        }));
        let full = build_isolated_web_registry(cfg.clone(), web_tool_ids()).unwrap();
        let contract = |registry: &Registry| {
            registry
                .descriptors()
                .into_iter()
                .map(|tool| json!([tool["name"], tool["inputSchema"], tool["annotations"]]))
                .collect::<Vec<_>>()
        };
        assert_eq!(contract(&full), contract(&public));
        assert_eq!(full.descriptors().len(), 24);
        assert!(build_isolated_web_registry(cfg.clone(), &["desktop_snapshot"]).is_err());
        assert!(build_isolated_web_registry(cfg, &["list_files", "list_files"]).is_err());
        let request = [
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
                "name":"list_files","arguments":{"path":"."}
            }}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{
                "name":"run_command","arguments":{"cwd":".","command":"/usr/bin/printf","args":["isolated proof"],"timeoutMs":1000}
            }}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{
                "name":"run_command","arguments":{"cwd":".","command":"yesko-blocked-fixture","args":[],"timeoutMs":1000}
            }}),
        ];
        let wire = format!(
            "{INIT}{}\n",
            request
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        );
        let mut out = Vec::new();
        serve(Cursor::new(wire), &mut out, &full).unwrap();
        let frames = std::str::from_utf8(&out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        let reply = |id| frames.iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(reply(2)["result"]["tools"].as_array().unwrap().len(), 24);
        assert!(reply(3).to_string().contains("proof.txt"));
        assert!(
            reply(4).to_string().contains("isolated proof"),
            "{}",
            reply(4)
        );
        assert_ne!(reply(4)["result"]["isError"], true);
        assert!(reply(5)["error"].is_object() || reply(5)["result"]["isError"] == true);
    }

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
        assert_eq!(names, LOCAL_TOOL_IDS);
        let web = build_web_registry(ServerConfig::new(&root, &root)).unwrap();
        let web_screenshot = web
            .descriptors()
            .into_iter()
            .find(|tool| tool["name"] == "capture_screenshot")
            .unwrap();
        assert_eq!(listing["result"]["tools"][0], web_screenshot);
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
                "server advertised an unmigrated tool: {denied}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn local_stdio_does_not_dispatch_web_tools() {
        let root = temp_dir("rw");
        let mut reqs = String::from(INIT);
        for (id, name) in [
            "list_files",
            "create_directory",
            "delete_file",
            "edit_block",
            "move_file",
            "write_file",
        ]
        .into_iter()
        .enumerate()
        {
            reqs.push_str(
                &serde_json::json!({
                    "jsonrpc": "2.0", "id": id + 2, "method": "tools/call",
                    "params": {"name": name, "arguments": {}}
                })
                .to_string(),
            );
            reqs.push('\n');
        }
        let mut out = Vec::new();
        serve_rw(
            Cursor::new(reqs.as_bytes()),
            &mut out,
            ServerConfig::new(&root, &root),
        )
        .unwrap();
        let s = String::from_utf8(out).unwrap();
        assert_eq!(s.lines().count(), 7);
        for line in s.lines().skip(1) {
            let reply: Value = serde_json::from_str(line).unwrap();
            assert_eq!(reply["error"]["message"], "Unknown tool");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn local_and_web_registry_dispatch_share_activity_without_private_data() {
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let state_dir = root.join("ledger-test-unused-state");
        let filename = "fixture-ledger-private.txt";
        let content = "fixture-content-not-in-activity";
        fs::write(root.join(filename), content).unwrap();
        let ledger = Arc::new(Ledger::default());
        let mut config = ServerConfig::new(&root, &state_dir);
        config.activity = Some(Arc::clone(&ledger));
        let web = build_web_registry(config.clone()).unwrap();
        let reply = web
            .invoke_tool(
                "read_file",
                json!({"path": filename}),
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap();
        assert!(reply.to_string().contains(content));

        let requests = [
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":"ledger-fixture-request-id","method":"tools/call",
                "params":{"name":"capture_screenshot","arguments":{"unrecognized":"argument-secret-marker"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call",
                "params":{"name":"forged-tool-name","arguments":{}}}),
        ];
        let input = format!("{INIT}{}", requests.map(|p| format!("{p}\n")).concat());
        let mut replies = Vec::new();
        serve_rw(Cursor::new(input.as_bytes()), &mut replies, config).unwrap();
        let replies = std::str::from_utf8(&replies).unwrap();
        assert!(replies.contains("Invalid tool arguments."));
        assert!(replies.contains("Unknown tool"));
        assert!(!state_dir.exists());

        let snapshot = serde_json::to_value(ledger.snapshot().unwrap()).unwrap();
        assert_eq!(snapshot["requests"], 2);
        assert_eq!(snapshot["succeeded"], 1);
        assert_eq!(snapshot["failed"], 1);
        assert_eq!(snapshot["active"], 0);
        assert_eq!(
            snapshot["toolCalls"],
            json!({"read_file":1,"capture_screenshot":1})
        );
        assert_eq!(snapshot["events"][0]["tool"], "capture_screenshot");
        assert_eq!(snapshot["events"][0]["status"], "failed");
        assert_eq!(snapshot["events"][1]["tool"], "read_file");
        assert_eq!(snapshot["events"][1]["status"], "succeeded");
        let serialized = snapshot.to_string();
        for forbidden in [
            filename,
            content,
            "argument-secret-marker",
            "forged-tool-name",
            "ledger-fixture-request-id",
        ] {
            assert!(!serialized.contains(forbidden));
        }
    }

    #[test]
    fn invalid_root_cannot_create_local_session() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            build_local_registry(ServerConfig::new(dir.path().join("absent"), dir.path())).is_err()
        );
    }
    #[test]
    fn web_read_does_not_create_search_state() {
        use std::sync::{atomic::AtomicBool, Arc};
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::fs::write(dir.path().join("doc.txt"), b"hello").unwrap();
        let registry = build_web_registry(ServerConfig::new(dir.path(), &state)).unwrap();
        let result = registry
            .invoke_tool(
                "read_file",
                serde_json::json!({"path":"doc.txt"}),
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap();
        let payload: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload["content"], "hello");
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
        let registry =
            build_web_registry(ServerConfig::new(&root, dir.path().join("state"))).unwrap();
        std::fs::rename(&root, dir.path().join("old-root")).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("doc.txt"), b"replacement").unwrap();
        assert!(registry.descriptors().is_empty());
        assert_eq!(
            registry.invoke_tool(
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
        let registry =
            build_web_registry(ServerConfig::new(&root, dir.path().join("state"))).unwrap();
        std::fs::rename(&root, dir.path().join("old-root")).unwrap();
        symlink(&outside, &root).unwrap();
        assert_eq!(
            registry.invoke_tool(
                "read_file",
                json!({"path":"doc.txt"}),
                Arc::new(AtomicBool::new(false))
            ),
            Err(crate::dispatch::ToolFailure::PermissionRequired)
        );
    }
}
