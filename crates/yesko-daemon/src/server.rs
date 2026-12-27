//! Shared Rust MCP registry and local stdio entry point.
#[cfg(test)]
use serde_json::Value;
#[cfg(test)]
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{atomic::AtomicBool, Arc, Mutex, OnceLock};

use crate::{
    activity::{Ledger, Route},
    command_tools,
    desktop_tools::{self, LOCAL_TOOL_IDS},
    dispatch::{serve, serve_until_shutdown, Gate, Registry},
    file_backups::BackupStore,
    file_mutations, private_modules,
    read_capabilities::{self, WEB_TOOL_IDS},
    session_core::{RootIdentity, SessionBinding},
};
use yesko_core::auth::session::Capability;
use yesko_core::exec::jobs::native_runtime::Runtime;
use yesko_core::exec::workspace_policy::WorkspacePolicy;

/// Default Local MCP inventory; opted-in daemon clipboard is separate.
pub fn local_tool_ids() -> &'static [&'static str] {
    static CATALOG: OnceLock<Vec<&'static str>> = OnceLock::new();
    CATALOG.get_or_init(|| with_private_modules(&LOCAL_TOOL_IDS))
}

/// Compiled Web catalog, not a user's configured or authorized tool set.
pub fn web_tool_ids() -> &'static [&'static str] {
    &WEB_TOOL_IDS
}

/// Eligible names for the root-provisioned, peer-verified Secure socket only.
/// This is not an enabled profile and cannot widen a stored Public OAuth grant.
pub fn isolated_web_tool_ids() -> &'static [&'static str] {
    static CATALOG: OnceLock<Vec<&'static str>> = OnceLock::new();
    CATALOG.get_or_init(|| with_private_modules(&WEB_TOOL_IDS))
}

fn with_private_modules(base: &[&'static str]) -> Vec<&'static str> {
    let mut ids = base
        .iter()
        .copied()
        .chain(private_modules::IDS)
        .collect::<Vec<_>>();
    ids.sort_unstable();
    ids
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
    /// Opt in to the grouped MCP wire catalog, leaving capability IDs unchanged.
    pub grouped_tools: bool,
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
        let key = yesko_core::platform::file_ops::revision(root.as_os_str().as_encoded_bytes());
        let executable = std::env::current_exe().ok();
        Self {
            root,
            grouped_tools: std::env::var_os("YESKO_MCP_GROUPED").as_deref()
                == Some(std::ffi::OsStr::new("1")),
            state_dir: state_dir.into(),
            backup_dir: default_state_base().join("backups"),
            job_dir: default_state_base().join("jobs").join(key),
            job_worker: executable.clone().unwrap_or_default(),
            image_worker: executable.clone(),
            search_worker: executable.unwrap_or_default(),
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

/// The isolated catalog is reserved for the verified cross-UID socket worker.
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
                || (cfg.root == Path::new("/")
                    && yesko_core::exec::workspace_policy::is_isolated_owner_private_path(dir))
                || !dir.is_dir()
                || dir.canonicalize().ok().as_ref() != Some(dir)
        })
    {
        return Err("invalid isolated Web workspace policy");
    }
    let unique: std::collections::HashSet<_> = allowed.iter().copied().collect();
    if allowed.is_empty()
        || unique.len() != allowed.len()
        || allowed
            .iter()
            .any(|id| !isolated_web_tool_ids().contains(id))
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
    let (session, private, confined_search, route) = match ingress {
        WebIngress::PublicOAuth => (
            SessionBinding::local(&root, &WEB_TOOL_IDS)?,
            None,
            false,
            Route::Tailscale,
        ),
        WebIngress::PrivateStdio(allowed) => (
            SessionBinding::private_web_stdio(&root, allowed)?,
            Some(allowed),
            false,
            Route::Secure,
        ),
        WebIngress::IsolatedSocket(allowed) => (
            SessionBinding::isolated_web_socket(&root, allowed)?,
            Some(allowed),
            true,
            Route::Secure,
        ),
    };
    let isolated_owner_root = confined_search && root == Path::new("/");
    let mut reg = Registry::with_shared_gate(cfg.shared_gate.clone())
        .with_activity(cfg.activity.clone(), route);
    desktop_tools::register_local(&mut reg, cfg.image_worker.clone())?;
    if private.is_none() || confined_search {
        command_tools::register(&mut reg, &root, &cfg, isolated_owner_root)?;
    }
    let backups = BackupStore::new(cfg.backup_dir, root.clone(), cfg.state_dir.clone());
    file_mutations::register(&mut reg, &root, backups, isolated_owner_root)?;
    read_capabilities::register_shared(
        &mut reg,
        crate::async_search::AsyncSearch {
            root,
            state: cfg.state_dir,
            worker: cfg.search_worker,
            fixed_directories: confined_search
                .then_some(cfg.isolated_policy.as_ref())
                .flatten()
                .map(|policy| Arc::new(policy.allowed_directories.clone())),
        },
        cfg.image_worker,
        false,
        isolated_owner_root,
    )?;
    if confined_search {
        private_modules::register(&mut reg, true)?;
    }
    if let Some(allowed) = private {
        reg.retain_tools(allowed);
        reg = reg.with_instructions(
            "Yesko Web via private Secure Tunnel. Only the owner-enabled workspace tools are available.",
        );
    }
    reg.grouped_tools = cfg.grouped_tools;
    reg.bind_session(session)?;
    Ok(reg)
}

pub fn build_local_registry(cfg: ServerConfig) -> Result<Registry, &'static str> {
    let root = admit_mcp_root(&cfg.root)?;
    #[cfg(not(feature = "native-clipboard"))]
    let tools = local_tool_ids();
    #[cfg(feature = "native-clipboard")]
    let tools = {
        let mut tools = local_tool_ids().to_vec();
        if cfg.local_clipboard.is_some() {
            if cfg.shared_gate.is_none() {
                return Err("Local clipboard requires the daemon effect gate");
            }
            tools.push(crate::desktop_clipboard::ID);
        }
        tools
    };
    #[cfg(feature = "native-clipboard")]
    let tools = tools.as_slice();
    let session = SessionBinding::local_with_root(&root, tools, cfg.local_root)?;
    let mut reg =
        Registry::with_shared_gate(cfg.shared_gate).with_activity(cfg.activity, Route::Local);
    desktop_tools::register_local(&mut reg, cfg.image_worker)?;
    private_modules::register(&mut reg, false)?;
    #[cfg(feature = "native-clipboard")]
    if let Some(clipboard) = cfg.local_clipboard {
        crate::desktop_clipboard::register(&mut reg, clipboard)?;
    }
    reg.grouped_tools = cfg.grouped_tools;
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

    fn owner_root_fixture() -> (tempfile::TempDir, ServerConfig) {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().canonicalize().unwrap();
        fs::write(path.join("marker.txt"), "synthetic owner root marker").unwrap();
        let state = path.join(".yesko-web-private");
        let mut cfg = ServerConfig::new("/", state.join("search"));
        cfg.backup_dir = state.join("backups");
        cfg.job_dir = state.join("jobs");
        cfg.isolated_policy = Some(Arc::new(WorkspacePolicy {
            allowed_directories: vec![PathBuf::from("/")],
            blocked_commands: vec![],
        }));
        (fixture, cfg)
    }

    #[test]
    fn isolated_owner_root_directory_filters_protected_names_only_in_isolated_registry() {
        use serde_json::json;
        let (_fixture, cfg) = owner_root_fixture();
        let isolated = build_isolated_web_registry(cfg.clone(), &["list_files"]).unwrap();
        let public = build_web_registry(cfg).unwrap();
        let list = |registry: &Registry| {
            let response = registry
                .invoke_tool(
                    "list_files",
                    json!({"path":"/"}),
                    Arc::new(AtomicBool::new(false)),
                )
                .unwrap();
            serde_json::from_str::<Value>(response["content"][0]["text"].as_str().unwrap()).unwrap()
        };
        let named = |page: &Value, name| {
            page["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["name"] == name)
        };
        let own = list(&isolated);
        let old = list(&public);
        assert_eq!(own["path"], "/");
        assert!(named(&own, "etc"));
        for name in ["proc", "sys", "dev"] {
            assert!(!named(&own, name), "{name}");
            assert_eq!(
                named(&old, name),
                Path::new("/").join(name).symlink_metadata().is_ok(),
                "{name}"
            );
        }
    }

    #[test]
    fn isolated_owner_root_read_surfaces_deny_protected_and_alias_paths() {
        use crate::dispatch::ToolFailure;
        use serde_json::json;
        use std::os::unix::fs::symlink;
        let (fixture, cfg) = owner_root_fixture();
        let isolated = build_isolated_web_registry(
            cfg,
            &[
                "get_file_info",
                "list_files",
                "read_file",
                "read_multiple_files",
                "search_text",
            ],
        )
        .unwrap();
        let call = |name, args| isolated.invoke_tool(name, args, Arc::new(AtomicBool::new(false)));
        let root = fixture.path();
        let marker = root.join("marker.txt");
        let blocked = "/etc/yesko-secure-tunnel/yesko-synthetic-nonexisting";
        for path in [
            "/dev",
            "/etc/yesko-secure-worker",
            blocked,
            "/run/yesko-secure-supervisor/nonexisting",
        ] {
            assert_eq!(
                call("get_file_info", json!({"path":path})),
                Err(ToolFailure::PermissionRequired),
                "{path}"
            );
        }
        assert!(call("read_file", json!({"path":marker})).is_ok());
        let batch = call("read_multiple_files", json!({"paths":[blocked, marker]})).unwrap();
        let data: Value =
            serde_json::from_str(batch["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(data["results"][0]["error"], "Permission denied.");
        assert_eq!(data["results"][1]["text"], "synthetic owner root marker");
        assert_eq!(
            call(
                "search_text",
                json!({"path":"/dev", "pattern":"fixture-marker"})
            ),
            Err(ToolFailure::PermissionRequired)
        );
        let ordinary = call(
            "search_text",
            json!({"path":root, "pattern":"synthetic owner root marker"}),
        )
        .unwrap();
        assert!(ordinary.to_string().contains("marker.txt"));
        let alias = root.join("harmless-alias");
        symlink(root, &alias).unwrap();
        for target in [alias.join("marker.txt"), alias.join("nonexisting")] {
            assert_eq!(
                call("get_file_info", json!({"path":target})),
                Err(ToolFailure::External(crate::read_capabilities::SYMLINK))
            );
        }
        let listed = call("list_files", json!({"path":root})).unwrap();
        assert!(!listed.to_string().contains("harmless-alias"));
        let config = root.join(".config");
        fs::create_dir_all(config.join("gh")).unwrap();
        fs::write(config.join("ordinary.txt"), "synthetic ordinary data").unwrap();
        let listed = call("list_files", json!({"path":config})).unwrap();
        let listed: Value =
            serde_json::from_str(listed["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            listed["entries"],
            json!([{"name":"ordinary.txt","kind":"file"}])
        );
    }

    #[test]
    fn isolated_owner_root_keeps_regular_owner_writes_and_commands() {
        use crate::dispatch::ToolFailure;
        use serde_json::json;
        use std::os::unix::fs::{symlink, MetadataExt};
        let (fixture, cfg) = owner_root_fixture();
        let isolated = build_isolated_web_registry(
            cfg,
            &["create_directory", "move_file", "run_command", "write_file"],
        )
        .unwrap();
        let call = |name, args| isolated.invoke_tool(name, args, Arc::new(AtomicBool::new(false)));
        let root = fixture.path();
        let ordinary_dir = root.join("ordinary");
        let changed = ordinary_dir.join("marker.txt");
        call("create_directory", json!({"path":ordinary_dir})).unwrap();
        call(
            "move_file",
            json!({"source":root.join("marker.txt"), "destination":changed}),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(&changed).unwrap(),
            "synthetic owner root marker"
        );
        // The backup guard requires a root-owned '/'. Some restricted CI
        // runtimes remap that inode to a non-root owner. Verify the backed
        // write there by also running this test in a mapped user namespace.
        if fs::metadata("/").unwrap().uid() == 0 {
            call(
                "write_file",
                json!({"path":changed,"content":"updated","overwrite":true}),
            )
            .unwrap();
            assert_eq!(fs::read_to_string(&changed).unwrap(), "updated");
        }
        assert_eq!(
            call(
                "run_command",
                json!({"cwd":"/dev","command":"/usr/bin/printf","args":["%s","marker"],"timeoutMs":1000})
            ),
            Err(ToolFailure::PermissionRequired)
        );
        for cwd in [Path::new("/"), root] {
            let output = call(
                "run_command",
                json!({"cwd":cwd,"command":"/usr/bin/printf","args":["%s","owner command"],"timeoutMs":1000}),
            )
            .unwrap();
            assert!(output.to_string().contains("owner command"));
        }
        let alias = root.join("fixture-link");
        symlink(root, &alias).unwrap();
        assert_eq!(
            call(
                "run_command",
                json!({"cwd":alias,"command":"/usr/bin/printf","args":["%s","marker"],"timeoutMs":1000})
            ),
            Err(ToolFailure::External(crate::read_capabilities::SYMLINK))
        );
        for (name, args) in [
            ("create_directory", json!({"path":alias.join("new-dir")})),
            (
                "move_file",
                json!({"source":changed, "destination":alias.join("new-file")}),
            ),
        ] {
            assert_eq!(
                call(name, args),
                Err(ToolFailure::External(crate::read_capabilities::SYMLINK))
            );
        }
        assert!(!root.join("new-dir").exists());
        assert!(!root.join("new-file").exists());
    }

    #[test]
    fn app_groups_are_local_and_explicit_isolated_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let cfg = ServerConfig::new(&root, root.join("search"));
        let names = |registry: &Registry| {
            registry
                .descriptors()
                .into_iter()
                .map(|tool| tool["name"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let sorted = |values: &[&str]| {
            let mut names = values
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>();
            names.sort();
            names
        };
        let groups = ["Blender", "Messenger"];

        let public = build_web_registry(cfg.clone()).unwrap();
        assert_eq!(web_tool_ids().len(), 34);
        assert_eq!(names(&public), sorted(web_tool_ids()));
        let legacy_ids = secure_web_tool_ids();
        assert_eq!(legacy_ids.len(), 13);
        let legacy = build_private_web_registry(cfg.clone(), legacy_ids).unwrap();
        assert_eq!(names(&legacy), sorted(legacy_ids));
        for id in groups {
            assert!(web_capability(id).is_none());
            assert!(build_private_web_registry(cfg.clone(), &[id]).is_err());
            assert!(build_isolated_web_registry(cfg.clone(), &[id]).is_err());
        }

        // Assert exact registered names, not just a count or a constant.
        let local = build_local_registry(cfg.clone()).unwrap();
        let mut expected_local = LOCAL_TOOL_IDS.to_vec();
        expected_local.extend(groups);
        assert_eq!(names(&local), sorted(&expected_local));
        assert!(local
            .descriptors()
            .iter()
            .filter(|tool| groups.iter().any(|id| tool["name"] == *id))
            .all(|tool| tool["annotations"]["readOnlyHint"] != true));

        let mut isolated_cfg = cfg;
        isolated_cfg.isolated_policy = Some(Arc::new(WorkspacePolicy {
            allowed_directories: vec![root],
            blocked_commands: Vec::new(),
        }));
        let legacy_selection =
            build_isolated_web_registry(isolated_cfg.clone(), web_tool_ids()).unwrap();
        assert_eq!(names(&legacy_selection), sorted(web_tool_ids()));
        let blender_only = build_isolated_web_registry(isolated_cfg.clone(), &["Blender"]).unwrap();
        assert_eq!(names(&blender_only), sorted(&["Blender"]));
        let mut full = web_tool_ids().to_vec();
        full.extend(groups);
        let opted_in = build_isolated_web_registry(isolated_cfg, &full).unwrap();
        assert_eq!(names(&opted_in), sorted(&full));
    }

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
        assert_eq!(full.descriptors().len(), 34);
        assert_eq!(
            build_isolated_web_registry(cfg.clone(), &["desktop_snapshot"])
                .unwrap()
                .descriptors()
                .len(),
            1
        );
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
        assert_eq!(reply(2)["result"]["tools"].as_array().unwrap().len(), 34);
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
        assert_eq!(names, local_tool_ids());
        let web = build_web_registry(ServerConfig::new(&root, &root)).unwrap();
        let web_screenshot = web
            .descriptors()
            .into_iter()
            .find(|tool| tool["name"] == "capture_screenshot")
            .unwrap();
        let local_screenshot = listing["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "capture_screenshot")
            .unwrap();
        assert_eq!(local_screenshot, &web_screenshot);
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
        assert_eq!(snapshot["events"][0]["route"], "local");
        assert_eq!(snapshot["events"][1]["route"], "tailscale");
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
    fn registry_ingress_not_request_metadata_labels_the_same_tool() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let ledger = Arc::new(Ledger::default());
        let mut config = ServerConfig::new(&root, root.join("unused-state"));
        config.activity = Some(Arc::clone(&ledger));
        config.isolated_policy = Some(Arc::new(WorkspacePolicy {
            allowed_directories: vec![root.clone()],
            blocked_commands: vec![],
        }));
        let registries = [
            (build_local_registry(config.clone()).unwrap(), "local"),
            (build_web_registry(config.clone()).unwrap(), "tailscale"),
            (
                build_private_web_registry(config.clone(), &["capture_screenshot"]).unwrap(),
                "secure",
            ),
            (
                build_isolated_web_registry(config, &["capture_screenshot"]).unwrap(),
                "secure",
            ),
        ];
        for (registry, route) in registries {
            // This invalid argument is deliberately rejected before a desktop
            // action. A caller claiming another route must not change accounting.
            assert!(registry
                .invoke_tool(
                    "capture_screenshot",
                    serde_json::json!({"route":"forged", "fromSecureWorker":true}),
                    Arc::new(AtomicBool::new(false)),
                )
                .is_err());
            let snapshot = serde_json::to_value(ledger.snapshot().unwrap()).unwrap();
            assert_eq!(snapshot["events"][0]["route"], route);
            assert_eq!(snapshot["events"][0]["tool"], "capture_screenshot");
            assert_eq!(snapshot["events"][0]["status"], "failed");
            assert!(!snapshot.to_string().contains("forged"));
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
