//! Separate, owner-configured stdio endpoint for a private Secure MCP Tunnel.
//! This child does not create a listener or read any HTTP/OAuth state. The
//! authenticated tunnel parent, not a client-supplied MCP field, admits the
//! caller to these pipes. Run only in an owner-controlled private workspace.
use crate::{
    activity::Ledger,
    dispatch::Registry,
    read_capabilities::is_secret_path,
    server::{
        build_isolated_web_registry, build_private_web_registry, secure_web_tool_ids,
        serve_stdio_registry, web_tool_ids, ServerConfig,
    },
};
use serde::Deserialize;
use std::{
    collections::HashSet,
    env,
    fs::{self, OpenOptions},
    io::{self, BufReader, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
};
use yesko_auth::private_paths::{open_private_file, verify_private_parent};

use yesko_exec::workspace_policy::{
    is_isolated_owner_private_path, is_private_web_state, WorkspacePolicy,
};

const MAX_PROFILE: u64 = 64 * 1024;
const ISOLATED_PROFILE: &str = "/etc/yesko-secure-worker/profile.json";
const ISOLATED_POLICY: &str = "/etc/yesko-secure-worker/workspace-policy.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    root: PathBuf,
    state_dir: PathBuf,
    capabilities: Vec<String>,
}

fn bad(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn exact_absolute(path: &Path) -> bool {
    path.is_absolute()
        && !path.components().any(|part| part == Component::ParentDir)
        && path.components().collect::<PathBuf>().as_os_str() == path.as_os_str()
}

impl Profile {
    fn read(path: &Path) -> io::Result<Self> {
        if !exact_absolute(path) {
            return Err(bad(
                "private Web profile path must be absolute and canonical",
            ));
        }
        // Prevent replacement by another user and avoid interpreting even a
        // valid Web OAuth config as an opt-in to this different transport.
        verify_private_parent(path)?;
        let file = open_private_file(path, libc::O_RDONLY, 0o600)?;
        if file.metadata()?.nlink() != 1 {
            return Err(bad("private Web profile must not be hard-linked"));
        }
        let mut data = Vec::new();
        file.take(MAX_PROFILE + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_PROFILE {
            return Err(bad("private Web profile is too large"));
        }
        let parsed: Self =
            serde_json::from_slice(&data).map_err(|_| bad("invalid private Web profile"))?;
        parsed.validate_for(path, secure_web_tool_ids())?;
        Ok(parsed)
    }

    #[cfg(test)]
    fn validate(&self, path: &Path) -> io::Result<()> {
        self.validate_for(path, secure_web_tool_ids())
    }

    fn validate_for(&self, path: &Path, catalog: &[&str]) -> io::Result<()> {
        let root = &self.root;
        if !exact_absolute(root)
            || root.canonicalize().ok().as_ref() != Some(root)
            || root == Path::new("/")
            || root == Path::new("/tmp")
            || ["/proc", "/sys", "/dev", "/run"]
                .iter()
                .any(|system| root.starts_with(system))
            || is_secret_path(root)
        {
            return Err(bad(
                "private Web requires a canonical, non-system workspace",
            ));
        }
        // The reachable workspace is owner-only, with descriptor-relative
        // no-follow checks on all ancestors and on the directory itself.
        verify_private_parent(&root.join("workspace-check"))?;
        if !exact_absolute(&self.state_dir)
            || path.starts_with(root)
            || self.state_dir.starts_with(root)
            || root.starts_with(&self.state_dir)
            || env::current_exe()?.canonicalize()?.starts_with(root)
        {
            return Err(bad(
                "private Web workspace must exclude its profile, state and executable",
            ));
        }
        // A fictitious leaf lets the no-follow helper validate the existing
        // owner-only state directory and every ancestor without creating it.
        verify_private_parent(&self.state_dir.join("state-check"))?;
        self.validate_capabilities(catalog)
    }

    fn validate_capabilities(&self, catalog: &[&str]) -> io::Result<()> {
        let mut ids = HashSet::new();
        if self.capabilities.is_empty()
            || self.capabilities.len() > catalog.len()
            || self
                .capabilities
                .iter()
                .any(|id| !ids.insert(id) || !catalog.contains(&id.as_str()))
        {
            return Err(bad(if catalog == secure_web_tool_ids() {
                "private Web requires unique enabled typed tools; programs, jobs and background search are unsupported"
            } else {
                "isolated Web requires unique explicitly enabled Web tools"
            }));
        }
        Ok(())
    }

    fn filesystem_root(&self) -> bool {
        // This opt-in is the literal '/' in an already root-provisioned
        // isolated profile. Aliases and the ordinary stdio profile never
        // enter the full-desktop branch.
        self.root.as_os_str() == "/"
    }

    fn validate_isolated(&self, path: &Path, home: &Path) -> io::Result<()> {
        if self.filesystem_root() {
            self.validate_activity_state(path, Some(home))?;
            return self.validate_capabilities(web_tool_ids());
        }

        self.validate_for(path, web_tool_ids())?;
        if home.starts_with(&self.root) {
            return Err(bad(
                "isolated worker workspace must not contain the desktop home",
            ));
        }
        Ok(())
    }

    fn validate_activity_state(&self, profile_path: &Path, home: Option<&Path>) -> io::Result<()> {
        let state = &self.state_dir;
        if !exact_absolute(&self.root)
            || !exact_absolute(state)
            || profile_path.starts_with(state)
            || self.root.starts_with(state)
        {
            return Err(bad("secure worker state overlaps its workspace or profile"));
        }

        if self.filesystem_root() {
            let os_root = fs::symlink_metadata("/")?;
            if !os_root.is_dir() || os_root.uid() != 0 || os_root.mode() & 0o022 != 0 {
                return Err(bad("isolated desktop root must be owned by the OS"));
            }

            let home = home.ok_or_else(|| bad("isolated desktop root needs the desktop home"))?;
            if !exact_absolute(home)
                || home == Path::new("/")
                || !home.is_dir()
                || home.canonicalize().ok().as_deref() != Some(home)
                || !state
                    .strip_prefix(home)
                    .ok()
                    .is_some_and(is_private_web_state)
            {
                return Err(bad(
                    "isolated desktop state must be under .yesko-web-private in the desktop home",
                ));
            }
            let metadata = fs::symlink_metadata(state)?;
            if !metadata.is_dir() || metadata.mode() & 0o7777 != 0o700 {
                return Err(bad(
                    "isolated desktop state must be a private 0700 directory",
                ));
            }
        } else if state.starts_with(&self.root) {
            return Err(bad("secure worker state overlaps its workspace"));
        }

        // Open the existing owner-controlled directory without following a
        // symlink in it or its ancestors. Never create or relocate state.
        verify_private_parent(&state.join("state-check"))
    }

    fn registry(self) -> io::Result<Registry> {
        let cfg = self.server_config();
        let allowed = self
            .capabilities
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        build_private_web_registry(cfg, &allowed).map_err(bad)
    }

    fn server_config(&self) -> ServerConfig {
        let mut cfg = ServerConfig::new(self.root.clone(), self.state_dir.join("search"));
        cfg.backup_dir = self.state_dir.join("backups");
        cfg.job_dir = self.state_dir.join("jobs");
        cfg
    }
}

// Fixed values are provisioned by root. No worker or supervisor can rewrite
// the selected files or their ancestors, including between check and open.
fn root_provisioned(path: &Path, worker_gid: u32) -> io::Result<Vec<u8>> {
    if !exact_absolute(path) {
        return Err(bad("invalid provisioned path"));
    }
    let parents: Vec<_> = path.ancestors().skip(1).collect();
    for parent in parents.into_iter().rev() {
        let meta = fs::symlink_metadata(parent)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(bad(
                "provisioned path ancestors must be immutable to the worker",
            ));
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.gid() != worker_gid
        || meta.mode() & 0o7777 != 0o640
        || meta.nlink() != 1
        || meta.len() > MAX_PROFILE
    {
        return Err(bad(
            "provisioned files require single-link root:worker-group 0640 mode",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_PROFILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PROFILE {
        return Err(bad("provisioned file is too large"));
    }
    Ok(bytes)
}

fn read_provisioned_profile(path: &Path, worker_gid: u32) -> io::Result<Profile> {
    serde_json::from_slice(&root_provisioned(path, worker_gid)?)
        .map_err(|_| bad("invalid provisioned Web profile"))
}

fn desktop_home() -> io::Result<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|p| p.canonicalize().ok())
        .ok_or_else(|| bad("isolated worker requires the desktop home for its scope check"))
}

fn secure_activity_state_from_profile(path: &Path, worker_gid: u32) -> io::Result<PathBuf> {
    let profile = read_provisioned_profile(path, worker_gid)?;
    let home = profile.filesystem_root().then(desktop_home).transpose()?;
    profile.validate_activity_state(path, home.as_deref())?;
    Ok(profile.state_dir)
}

/// Read only the approved activity location after an owned isolated worker
/// was observed. Never consult the tunnel API key, policy or OAuth files.
pub fn discover_secure_activity_state() -> Option<PathBuf> {
    // SAFETY: querying process identity has no memory effects.
    let (real_uid, uid, gid) = unsafe { (libc::getuid(), libc::geteuid(), libc::getegid()) };
    if uid == 0 || real_uid != uid {
        return None;
    }
    secure_activity_state_from_profile(Path::new(ISOLATED_PROFILE), gid).ok()
}

/// Reject direct launches that inherit known parent credential references.
/// Check presence only, without copying or displaying any value. The launcher
/// must still exec with an allowlisted environment and keep the credentials
/// outside the granted workspace. This is not a same-UID sandbox.
fn check_launch_environment() -> io::Result<()> {
    for key in [
        c"CONTROL_PLANE_API_KEY",
        c"OPENAI_API_KEY",
        c"CONTROL_PLANE_CLIENT_KEY",
        c"CONTROL_PLANE_EXTRA_HEADERS",
        c"CREDENTIALS_DIRECTORY",
        c"TUNNEL_CLIENT_CONFIG",
        c"TUNNEL_CLIENT_PROFILE",
        c"TUNNEL_CLIENT_PROFILE_FILE",
    ] {
        // SAFETY: a static NUL-terminated name is passed to getenv. No
        // returned pointer is dereferenced, and no environment is modified.
        if !unsafe { libc::getenv(key.as_ptr()) }.is_null() {
            return Err(bad("private Web launcher requires a sanitized environment"));
        }
    }
    Ok(())
}

/// Serve only the configured private Web capabilities over stdin/stdout.
/// No broker sockets, OAuth grants, or HTTP services are opened here.
pub fn serve_private_web_stdio(path: &Path) -> io::Result<()> {
    check_launch_environment()?;
    serve_stdio_registry(&Profile::read(path)?.registry()?)
}

/// Full private Web, exposed only by the separately authenticated socket.
/// Shell tools retain desktop account authority. The tunnel key belongs to
/// a different account and isn't in the worker or subprocess environment.
pub fn serve_isolated_web_socket(path: &Path, supervisor_uid: u32) -> io::Result<()> {
    check_launch_environment()?;
    if path.as_os_str() != ISOLATED_PROFILE || unsafe { libc::geteuid() } == 0 {
        return Err(bad(
            "isolated worker requires its fixed provisioned profile and a non-root owner",
        ));
    }
    let worker_gid = unsafe { libc::getegid() };
    let profile = read_provisioned_profile(path, worker_gid)?;
    profile.validate_isolated(path, &desktop_home()?)?;
    let policy =
        WorkspacePolicy::parse(&root_provisioned(Path::new(ISOLATED_POLICY), worker_gid)?)?;
    if policy.allowed_directories.iter().any(|dir| {
        !exact_absolute(dir)
            || !dir.starts_with(&profile.root)
            || dir.canonicalize().ok().as_ref() != Some(dir)
            || !dir.is_dir()
            || is_secret_path(dir)
            || (profile.filesystem_root() && is_isolated_owner_private_path(dir))
    }) {
        return Err(bad(
            "provisioned workspace policy must stay below the selected root",
        ));
    }
    let ledger = Arc::new(Ledger::default());
    let published = Mutex::new(false);
    let mut cfg = profile.server_config();
    cfg.shared_gate = Some(Arc::default());
    cfg.isolated_policy = Some(Arc::new(policy));
    cfg.activity = Some(ledger.clone());
    crate::secure_tunnel_socket::serve_owner_socket(supervisor_uid, move |mut socket| {
        let allowed: Vec<_> = profile.capabilities.iter().map(String::as_str).collect();
        let registry = build_isolated_web_registry(cfg.clone(), &allowed).map_err(bad)?;
        if let Ok(mut published) = published.lock() {
            if !*published && crate::secure_activity::publish(&profile.state_dir, &ledger).is_ok() {
                *published = true;
            }
        }
        let input = BufReader::new(socket.try_clone()?);
        crate::dispatch::serve(input, &mut socket, &registry)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::web_tool_ids;
    use serde_json::json;
    use std::{
        fs::{self, DirBuilder, OpenOptions},
        io::Write,
        os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt},
    };

    fn private_dir(path: &Path) {
        DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    #[test]
    fn portable_stdio_uses_only_the_owner_enabled_web_handlers() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        fs::write(root.join("proof.txt"), "synthetic workspace fixture").unwrap();
        fs::write(root.join(".env"), "synthetic non-secret sentinel").unwrap();
        let mut cfg = ServerConfig::new(&root, root.join("unused-search"));
        cfg.backup_dir = root.join("unused-backup");
        // Exercise the real registry/dispatcher without invoking OS private
        // profile admission. Separate tests exercise production profile IO.
        let reg = build_private_web_registry(cfg, &["list_files"]).unwrap();
        let requests = [
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{
                "protocolVersion":"2025-03-26","capabilities":{},
                "clientInfo":{"name":"fixture","version":"1"}
            }}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{
                "name":"list_files","arguments":{"path":"."}
            }}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{
                "name":"read_file","arguments":{"path":"proof.txt"}
            }}),
        ];
        let mut input = requests
            .iter()
            .map(serde_json::Value::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        input.push('\n');
        let mut output = Vec::new();
        crate::dispatch::serve(std::io::Cursor::new(input), &mut output, &reg).unwrap();
        let replies: Vec<serde_json::Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let reply = |id| replies.iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(reply(1)["error"]["code"], -32002);
        assert!(reply(2)["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("private Secure Tunnel"));
        let tools = reply(3)["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "list_files");
        let actual = reply(4)["result"]["content"][0]["text"].as_str().unwrap();
        assert!(actual.contains("proof.txt"));
        assert!(!actual.contains(".env"));
        assert_eq!(reply(5)["error"]["code"], -32602);
    }

    #[test]
    fn private_profile_cannot_widen_its_scope() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let root = base.join("workspace");
        let state = base.join("state");
        let path = base.join("private.json");
        private_dir(&root);
        private_dir(&state);

        let mut profile = Profile {
            root: root.clone(),
            state_dir: state.clone(),
            capabilities: vec!["list_files".into(), "read_file".into()],
        };
        assert!(profile.validate(&path).is_ok());
        assert!(profile.validate(&root.join("profile.json")).is_err());
        for root in [
            PathBuf::from("/"),
            PathBuf::from("/tmp"),
            PathBuf::from("/proc"),
            root.join("..").join("workspace"),
        ] {
            profile.root = root;
            assert!(profile.validate(&path).is_err());
        }
        profile.root = root.clone();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(profile.validate(&path).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

        let state_link = base.join("linked-state");
        symlink(&state, &state_link).unwrap();
        profile.state_dir = state_link;
        assert!(profile.validate(&path).is_err());
        profile.state_dir = root.join("inside-state");
        assert!(profile.validate(&path).is_err());
        profile.state_dir = state;

        for caps in [
            vec![],
            vec!["list_files", "list_files"],
            vec!["desktop_snapshot"],
            vec!["run_command"],
            vec!["process_output"],
            vec!["search_start"],
            vec!["search_results"],
            vec!["unknown"],
        ] {
            profile.capabilities = caps.into_iter().map(str::to_owned).collect();
            assert!(profile.validate(&path).is_err());
        }
        let ids = secure_web_tool_ids();
        assert_eq!(13, ids.len());
        assert!(ids.iter().all(|id| web_tool_ids().contains(id)));
        profile.capabilities = ids.iter().map(|s| (*s).to_owned()).collect();
        assert!(profile.validate(&path).is_ok());
        let descriptors = profile.registry().unwrap().descriptors();
        assert_eq!(descriptors.len(), ids.len());
        assert!(descriptors
            .iter()
            .all(|tool| ids.contains(&tool["name"].as_str().unwrap())));
    }

    #[test]
    fn isolated_activity_requires_provisioned_profile_and_private_state() {
        // The positive case creates a root-owned fixture in a Linux user
        // namespace; ordinary non-root tests confirm the same fixture is refused.
        let fixture = tempfile::tempdir_in(".").unwrap();
        let base = fixture.path().canonicalize().unwrap();
        let root = base.join("workspace");
        let state = base.join("state");
        let path = base.join("profile.json");
        private_dir(&root);
        private_dir(&state);
        let profile = json!({
            "root": root, "state_dir": state, "capabilities": ["list_files"]
        });
        let euid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        assert!(secure_activity_state_from_profile(&path, gid).is_err());
        fs::write(&path, profile.to_string()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        if euid != 0 {
            assert!(secure_activity_state_from_profile(&path, gid).is_err());
            return;
        }
        assert_eq!(
            secure_activity_state_from_profile(&path, gid).unwrap(),
            state
        );
        assert!(secure_activity_state_from_profile(&path, gid ^ 1).is_err());
        let alias = base.join("alias");
        symlink(&path, &alias).unwrap();
        assert!(secure_activity_state_from_profile(&alias, gid).is_err());
        fs::remove_file(&alias).unwrap();
        fs::hard_link(&path, &alias).unwrap();
        assert!(secure_activity_state_from_profile(&path, gid).is_err());
        fs::remove_file(&alias).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(secure_activity_state_from_profile(&path, gid).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let nested = root.join("inside-workspace");
        private_dir(&nested);
        let mut disallowed = profile.clone();
        disallowed["state_dir"] = json!(nested);
        fs::write(&path, disallowed.to_string()).unwrap();
        assert!(secure_activity_state_from_profile(&path, gid).is_err());
        symlink(&state, &alias).unwrap();
        disallowed["state_dir"] = json!(alias);
        fs::write(&path, disallowed.to_string()).unwrap();
        assert!(secure_activity_state_from_profile(&path, gid).is_err());
        fs::write(&path, profile.to_string()).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(secure_activity_state_from_profile(&path, gid).is_err());
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o720)).unwrap();
        assert!(secure_activity_state_from_profile(&path, gid).is_err());
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&path, vec![b' '; MAX_PROFILE as usize + 1]).unwrap();
        assert!(secure_activity_state_from_profile(&path, gid).is_err());
        fs::write(&path, "not a profile").unwrap();
        assert!(secure_activity_state_from_profile(&path, gid).is_err());
    }

    #[test]
    fn filesystem_root_requires_a_root_provisioned_isolated_profile_and_reserved_state() {
        let fixture = tempfile::tempdir().unwrap();
        let base = fixture.path().canonicalize().unwrap();
        let home = base.join("desktop");
        let reserved = home.join(".yesko-web-private");
        let state = reserved.join("secure-state");
        let path = base.join("profile.json");
        for dir in [&home, &reserved, &state] {
            private_dir(dir);
        }
        let mut profile = Profile {
            root: PathBuf::from("/"),
            state_dir: state.clone(),
            capabilities: web_tool_ids().iter().map(|id| (*id).to_owned()).collect(),
        };
        // Private stdio selection does not inherit filesystem-root authority.
        assert!(profile.validate_for(&path, secure_web_tool_ids()).is_err());
        // The local executor may map / to the desktop UID; such a filesystem
        // is not trusted by the production root-ownership checks.
        if fs::symlink_metadata("/").unwrap().uid() != 0 {
            assert!(profile.validate_isolated(&path, &home).is_err());
            return;
        }
        assert!(profile.validate_isolated(&path, &home).is_ok());
        assert!(profile.validate_activity_state(&path, Some(&home)).is_ok());
        assert!(profile.validate_activity_state(&path, None).is_err());

        let elsewhere = base.join(".yesko-web-private");
        let similar = home.join(".yesko-web-private-copy");
        for dir in [&elsewhere, &similar] {
            private_dir(dir);
            profile.state_dir = dir.clone();
            assert!(profile.validate_isolated(&path, &home).is_err());
        }
        let alias = reserved.join("alias");
        symlink(&state, &alias).unwrap();
        profile.state_dir = alias;
        assert!(profile.validate_isolated(&path, &home).is_err());
        profile.state_dir = state.clone();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(profile.validate_isolated(&path, &home).is_err());
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(profile
            .validate_isolated(&state.join("profile.json"), &home)
            .is_err());
        profile.root = PathBuf::from("/.");
        assert!(profile.validate_isolated(&path, &home).is_err());
    }

    #[test]
    fn profile_file_is_owner_only_and_has_a_separate_schema() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let root = base.join("workspace");
        let state = base.join("state");
        let path = base.join("private.json");
        private_dir(&root);
        private_dir(&state);
        let mut json = json!({"root": root, "state_dir": state, "capabilities": ["list_files"]});
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        write!(file, "{json}").unwrap();
        drop(file);
        assert!(Profile::read(&path).is_ok());
        let alias = base.join("link.json");
        fs::hard_link(&path, &alias).unwrap();
        assert!(Profile::read(&path).is_err());
        fs::remove_file(&alias).unwrap();
        symlink(&path, &alias).unwrap();
        assert!(Profile::read(&alias).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Profile::read(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        json["listen"] = json!("127.0.0.1:18790");
        fs::write(&path, json.to_string()).unwrap();
        assert!(Profile::read(&path).is_err());
    }
}
