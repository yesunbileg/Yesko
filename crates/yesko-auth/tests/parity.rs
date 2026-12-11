use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
};
use yesko_auth::{
    config::{CliOptions, Config},
    local_api, private_paths, remote, safety,
};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).unwrap();
        let path =
            Path::new("/tmp").join(format!("yesko-auth-test-{}", u128::from_ne_bytes(random)));
        private_paths::private_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn config_precedence_and_validation() {
    let tmp = Scratch::new();
    let mut env = BTreeMap::new();
    env.insert(
        "XDG_CONFIG_HOME".into(),
        tmp.0.to_string_lossy().into_owned(),
    );
    let dir = tmp.0.join("omnimcp");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("config.toml"), "profile = 'compact'\n[worker]\nsocket = '~/worker.sock'\n[browser]\ncommand = ['browser', '--arg']\n").unwrap();
    let config = Config::new(env.clone(), tmp.0.clone(), 42);
    assert_eq!(config.profile().unwrap(), "compact");
    assert_eq!(config.socket_path().unwrap(), tmp.0.join("worker.sock"));
    assert_eq!(
        config.browser_command().unwrap().unwrap(),
        ["browser", "--arg"]
    );
    env.insert("OMNIMCP_PROFILE".into(), "gateway".into());
    assert_eq!(
        Config::new(env.clone(), tmp.0.clone(), 42)
            .profile()
            .unwrap(),
        "gateway"
    );
    env.insert("OMNIMCP_PROFILE".into(), "invalid".into());
    assert!(Config::new(env, tmp.0.clone(), 42).profile().is_err());
}
#[test]
fn cli_stops_at_opaque_arguments() {
    let args = [
        "worker",
        "run",
        "--profile=gateway",
        "--socket",
        "/tmp/example.sock",
        "opaque",
        "--profile",
        "legacy",
    ]
    .map(str::to_owned);
    let parsed = CliOptions::parse(&args).unwrap();
    assert_eq!(parsed.overrides["OMNIMCP_PROFILE"], "gateway");
    assert_eq!(
        parsed.remaining,
        ["worker", "run", "opaque", "--profile", "legacy"]
    );
    assert!(CliOptions::parse(&["--profile".into(), "invalid".into()]).is_err());
}
#[test]
fn remote_resource_checks_exact_dns_and_running_state() {
    use serde_json::json;
    assert_eq!(
        remote::remote_mcp_resource(
            &json!({"BackendState":"Running","Self":{"DNSName":"host.tail.ts.net."}})
        )
        .unwrap(),
        "https://host.tail.ts.net/mcp"
    );
    for dns in [
        "host.tail.ts.net..",
        "HOST.tail.ts.net",
        "host.tail.ts.net/evil",
        "host.tail.ts.net\n",
        "host.tail.ts.net.evil",
        "tail.ts.net",
    ] {
        assert!(remote::remote_mcp_resource(
            &json!({"BackendState":"Running","Self":{"DNSName":dns}})
        )
        .is_err());
    }
    assert!(remote::remote_mcp_resource(
        &json!({"BackendState":"Stopped","Self":{"DNSName":"host.tail.ts.net"}})
    )
    .is_err());
    assert_eq!(
        remote::shared_policy_file(Path::new("/repo/mcp/core/remote-config.mjs")).unwrap(),
        Path::new("/repo/runtime/remote-workflows/security-policy.json")
    );
}
#[test]
fn private_paths_reject_links_and_validate_before_truncating() {
    let tmp = Scratch::new();
    let file = tmp.0.join("file");
    fs::write(&file, b"preserve").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        private_paths::open_private_file(&file, libc::O_WRONLY | libc::O_TRUNC, 0o600).is_err()
    );
    assert_eq!(fs::read(&file).unwrap(), b"preserve");
    let link = tmp.0.join("link");
    symlink(&file, &link).unwrap();
    assert!(private_paths::open_private_file(&link, libc::O_RDONLY, 0o600).is_err());
    let directory_link = tmp.0.join("dirlink");
    symlink(&tmp.0, &directory_link).unwrap();
    assert!(private_paths::atomic_write_private(&directory_link.join("file"), b"bad").is_err());
    private_paths::atomic_write_private(&file, b"replacement").unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"replacement");
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
}
#[test]
fn local_token_is_stable_private_and_exact() {
    let tmp = Scratch::new();
    let path = tmp.0.join("local-api-token");
    assert_eq!(
        local_api::local_api_token(&path, false).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    let token = local_api::local_api_token(&path, true).unwrap();
    assert_eq!(token.len(), 64);
    assert!(local_api::has_local_api_token(&token, &token));
    assert!(
        !local_api::has_local_api_token(&token.to_uppercase(), &token)
            || token == token.to_uppercase()
    );
    assert!(!local_api::has_local_api_token("", &token));
    assert!(!local_api::has_local_api_token(&token, "invalid"));
    assert!(token == local_api::local_api_token(&path, true).unwrap());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}
#[test]
fn beacon_sanitizes_and_cleanup_does_not_remove_other_pid() {
    let tmp = Scratch::new();
    let path = tmp.0.join("state.json");
    let mut beacon = safety::Beacon::init(path.clone(), 1.0).unwrap();
    beacon.touch("pointer:click\n雪!").unwrap();
    let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(value["last_action"], "pointer:click");
    assert_eq!(value["create_time"], 1.0);
    private_paths::atomic_write_private(&path, br#"{"pid":0}"#).unwrap();
    beacon.shutdown().unwrap();
    assert!(path.exists());
}
#[test]
fn backup_does_not_replace_existing_file_and_invalid_config_fails() {
    let tmp = Scratch::new();
    let mut env = BTreeMap::new();
    env.insert(
        "XDG_CONFIG_HOME".into(),
        tmp.0.to_string_lossy().into_owned(),
    );
    let dir = tmp.0.join("omnimcp");
    private_paths::private_dir(&dir).unwrap();
    let config = Config::new(env, tmp.0.clone(), 42);
    fs::write(dir.join("browser.json"), br#"{"command":["browser"]}"#).unwrap();
    assert_eq!(config.browser_command().unwrap().unwrap(), ["browser"]);
    let backup = config.backup_browser_config().unwrap().unwrap();
    let original = fs::read(&backup).unwrap();
    fs::write(dir.join("browser.json"), br#"{"command":["changed"]}"#).unwrap();
    assert!(config.backup_browser_config().unwrap().is_none());
    assert_eq!(fs::read(backup).unwrap(), original);
    fs::write(dir.join("config.toml"), "browser = 1").unwrap();
    assert!(config.browser_command().is_err());
    fs::write(dir.join("config.toml"), "[broken").unwrap();
    assert!(config.profile().is_err());
}
#[test]
fn runtime_directory_and_cleanup_lifo() {
    let tmp = Scratch::new();
    let runtime = private_paths::runtime_dir(Some(&tmp.0)).unwrap();
    assert_eq!(runtime, tmp.0.join("omnimcp"));
    let path = runtime.join("state.json");
    let order = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut beacon = safety::Beacon::init(path.clone(), 1.0).unwrap();
    for i in [1, 2] {
        let order = order.clone();
        beacon.on_shutdown(move || order.lock().unwrap().push(i));
    }
    beacon.shutdown().unwrap();
    assert!(!path.exists());
    assert_eq!(*order.lock().unwrap(), vec![2, 1]);
}
