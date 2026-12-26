//! Native owner-only connection view. Never starts or changes a tunnel.
use std::{
    env, io,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use yesko_daemon::{
    daemon::{owner_web_config, web_tunnel_route, OwnerWebConfig},
    remote_http::{
        owner_arm_pairing, owner_decide_reviewed, owner_disarm_pairing, owner_pairing_active,
        owner_pending, OwnerPairing, OwnerRequest,
    },
};

const MANAGED_CONFIG: &str = ".local/state/yesko/.yesko-web-private/yeskod-config.json";
const MAX_PENDING: usize = 16;

/// Keep the exact review snapshot while the user selects a request.
/// A background refresh must not substitute another snapshot at decision time.
#[derive(Clone)]
pub(super) struct Connection {
    config_path: PathBuf,
    config: OwnerWebConfig,
    pending: Vec<OwnerRequest>,
}

impl Connection {
    pub(super) fn resource(&self) -> &str {
        &self.config.resource
    }

    pub(super) fn same_issuer(&self, other: &Self) -> bool {
        self.config_path == other.config_path && self.config == other.config
    }

    pub(super) fn pending(&self) -> &[OwnerRequest] {
        &self.pending
    }

    pub(super) fn arm_pairing(&self) -> io::Result<OwnerPairing> {
        self.verify_unchanged()?;
        owner_arm_pairing(&self.config.state_dir)
    }

    pub(super) fn disarm_pairing(&self, pairing: &OwnerPairing) -> io::Result<()> {
        self.verify_unchanged()?;
        owner_disarm_pairing(&self.config.state_dir, pairing)
    }

    pub(super) fn pairing_active(&self, pairing: &OwnerPairing) -> bool {
        self.verify_unchanged().is_ok()
            && owner_pairing_active(&self.config.state_dir, pairing).unwrap_or(false)
    }

    fn verify_unchanged(&self) -> io::Result<()> {
        if owner_web_config(&self.config_path)? != self.config {
            return Err(changed());
        }
        Ok(())
    }

    /// Called only for an explicit A/D selection by the terminal owner.
    /// The exact old summary is checked again under the consent lock.
    pub(super) fn decide(&self, exact_id: &str, allow: bool) -> io::Result<()> {
        let reviewed = self
            .pending
            .iter()
            .find(|req| req.id == exact_id)
            .ok_or_else(changed)?;
        self.verify_unchanged()?;
        owner_decide_reviewed(&self.config.state_dir, reviewed, allow)
    }
}

fn changed() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "The native Web configuration or pending request changed; review it again.",
    )
}

fn installed_home() -> io::Result<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::other("The owner home is unavailable."))
}

pub(super) fn load_installed() -> io::Result<Connection> {
    load_in_home(&installed_home()?)
}

/// Read the configured loopback listener and resource for diagnostics only.
/// Do not read pairing/approval state or infer reachability from this pair.
pub(super) fn load_installed_route() -> io::Result<(SocketAddr, String)> {
    load_route_in_home(&installed_home()?)
}

fn load_route_in_home(home: &Path) -> io::Result<(SocketAddr, String)> {
    let (listen, origin) = web_tunnel_route(&home.join(MANAGED_CONFIG))?;
    // The daemon helper returns a validated HTTPS *origin*. The diagnostic
    // needs its exact MCP resource, including /mcp, not the issuer/base URL.
    Ok((listen, format!("{origin}/mcp")))
}

fn load_in_home(home: &Path) -> io::Result<Connection> {
    let config_path = home.join(MANAGED_CONFIG);
    let config = owner_web_config(&config_path)?;
    let pending = owner_pending(&config.state_dir)?;
    if pending.len() > MAX_PENDING
        || pending.iter().enumerate().any(|(index, request)| {
            !config.matches_request(request)
                || pending[..index].iter().any(|prior| prior.id == request.id)
        })
    {
        return Err(changed());
    }
    Ok(Connection {
        config_path,
        config,
        pending,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        time::{SystemTime, UNIX_EPOCH},
    };

    const RESOURCE: &str = "https://yesko.fixture.example/mcp";
    const CALLBACK: &str = "https://native-client.fixture.example/oauth/callback";

    struct Fixture {
        home: tempfile::TempDir,
        state: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let home = tempfile::tempdir().unwrap();
            let config = home.path().join(MANAGED_CONFIG);
            let parent = config.parent().unwrap();
            fs::create_dir_all(parent).unwrap();
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
            let state = parent.join("issuer").join(".yesko-web-private");
            fs::create_dir_all(&state).unwrap();
            fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
            write(
                &config,
                &json!({
                    "listen": "127.0.0.1:18790", "resource": RESOURCE, "scope": "yesko:tools", "root": "/",
                    "state_dir": state, "clients": [["fixture-client", CALLBACK]], "capabilities": ["list_files", "read_file"]
                }),
            );
            let root = fs::metadata("/").unwrap();
            write(
                &state.join("web-binding.json"),
                &json!({
                    "version": 1, "resource": RESOURCE, "scope": "yesko:tools", "root": "/",
                    "root_dev": root.dev(), "root_ino": root.ino(),
                    "clients": [["fixture-client", CALLBACK]], "capabilities": ["list_files", "read_file"]
                }),
            );
            Self { home, state }
        }

        fn load(&self) -> io::Result<Connection> {
            load_in_home(self.home.path())
        }

        fn set_pending(&self, rows: &[Value]) {
            write(&self.state.join("web-pending.json"), &json!(rows));
        }

        fn change_config(&self, field: &str, value: Value) {
            let config = self.home.path().join(MANAGED_CONFIG);
            let mut data: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
            data[field] = value;
            write(&config, &data);
        }
    }

    fn write(path: &Path, data: &Value) {
        let mut stream = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        stream.write_all(data.to_string().as_bytes()).unwrap();
    }

    fn pending(id: char) -> Value {
        let expires_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 120;
        json!({
            "id": id.to_string().repeat(64), "client_id": "fixture-client",
            "redirect_uri": CALLBACK, "resource": RESOURCE, "scope": "yesko:tools",
            "workspace": "/", "capabilities": ["list_files", "read_file"], "expires_at": expires_at
        })
    }

    #[test]
    fn local_funnel_endpoint_can_be_read_with_an_unavailable_consent_queue() {
        let fixture = Fixture::new();
        fixture.set_pending(&[]);
        fs::write(fixture.state.join("web-pending.json"), b"not JSON").unwrap();
        assert!(fixture.load().is_err());

        let (listen, resource) = load_route_in_home(fixture.home.path()).unwrap();
        assert_eq!(listen.to_string(), "127.0.0.1:18790");
        assert_eq!(resource, RESOURCE);

        let alternate_resource = "https://yesko.fixture.example:8443/mcp";
        fixture.change_config("resource", json!(alternate_resource));
        let (alternate_listen, actual_resource) = load_route_in_home(fixture.home.path()).unwrap();
        assert_eq!(alternate_listen, listen);
        assert_eq!(actual_resource, alternate_resource);
        assert!(!fixture.state.join("web-decision.json").exists());
    }

    #[test]
    fn loads_exact_installed_url_listener_and_pending_without_secrets() {
        let fixture = Fixture::new();
        // A live credential file is not required and must not be parsed by this read-only view.
        fs::write(fixture.state.join("web-client-secrets.json"), b"not JSON").unwrap();
        fixture.set_pending(&[pending('a')]);

        let view = fixture.load().unwrap();
        assert_eq!(view.resource(), RESOURCE);
        assert_eq!(view.config.listen.to_string(), "127.0.0.1:18790");
        assert_eq!(view.pending().len(), 1);
        assert_eq!(view.pending()[0].client_id, "fixture-client");
        assert!(fixture
            .state
            .join("web-decision.json")
            .symlink_metadata()
            .is_err());
    }

    #[test]
    fn refuses_urls_or_scope_not_bound_to_the_private_issuer() {
        let fixture = Fixture::new();
        for value in [
            "http://yesko.fixture.example/mcp",
            "https://yesko.fixture.example/mcp?untrusted=hidden",
            "https://name:pass@yesko.fixture.example/mcp",
            "https://YESKO.fixture.example/mcp",
            "https://other.fixture.example/mcp",
        ] {
            fixture.change_config("resource", json!(value));
            assert!(fixture.load().is_err());
        }
        fixture.change_config("resource", json!(RESOURCE));
        fixture.change_config("capabilities", json!(["list_files"]));
        assert!(fixture.load().is_err());
        fixture.change_config("capabilities", json!(["list_files", "read_file"]));
        fs::set_permissions(&fixture.state, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(fixture.load().is_err());
    }

    #[test]
    fn decision_uses_exact_reviewed_id_not_the_current_sort_order() {
        let fixture = Fixture::new();
        let a = pending('a');
        let b = pending('b');
        fixture.set_pending(&[a.clone(), b.clone()]);
        let display = fixture.load().unwrap();
        fixture.set_pending(&[b, a]);

        display.decide(&"a".repeat(64), false).unwrap();
        let saved: Value =
            serde_json::from_slice(&fs::read(fixture.state.join("web-decision.json")).unwrap())
                .unwrap();
        assert_eq!(
            saved,
            json!({"id":"a".repeat(64), "allow":false, "proof":null})
        );
    }

    #[test]
    fn refuses_changed_summary_or_config_without_publishing_a_decision() {
        let fixture = Fixture::new();
        let a = pending('a');
        fixture.set_pending(std::slice::from_ref(&a));
        let display = fixture.load().unwrap();
        let mut changed = a.clone();
        changed["expires_at"] = json!(a["expires_at"].as_u64().unwrap() + 1);
        fixture.set_pending(&[changed]);
        assert!(display.decide(&"a".repeat(64), true).is_err());
        assert!(display.decide(&"b".repeat(64), true).is_err());

        fixture.set_pending(&[a]);
        fixture.change_config("listen", json!("127.0.0.1:18791"));
        assert!(display.decide(&"a".repeat(64), true).is_err());
        assert!(fixture
            .state
            .join("web-decision.json")
            .symlink_metadata()
            .is_err());
    }
}
