//! Dry-run entrypoint: no tunnel binary, daemon, or network is needed.
#![cfg(target_os = "linux")]

use serde_json::json;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Command, Output},
};

fn fixture(path: &Path, listen: &str) {
    fixture_with_resource(path, listen, "https://private-pilot.example:19443/mcp");
}

fn fixture_with_resource(path: &Path, listen: &str, resource: &str) {
    let body = json!({
        "listen": listen,
        "resource": resource,
        "scope": "yesko:tools",
        "root": "/fixture/only-workspace",
        "state_dir": "/fixture/only-private-state",
        "clients": [["private-client-label", "https://private-callback.example/done"]],
        "capabilities": ["list_files"]
    });
    let mut file = OpenOptions::new()
        .mode(0o600)
        .create_new(true)
        .write(true)
        .open(path)
        .unwrap();
    writeln!(file, "{body}").unwrap();
}

fn export(path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_Yesko"))
        .env_clear()
        .env("CONTROL_PLANE_API_KEY", "local-fixture-must-not-appear")
        .env("MCP_SERVER_URL", "https://wrong-fixture.example/mcp")
        .args(["web", "tunnel-config", "--web-config"])
        .arg(path)
        .output()
        .unwrap()
}

#[test]
fn native_export_uses_the_configured_listener_and_no_private_values() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let path = temp.path().join("web.json");
    fixture(&path, "[::1]:19237");
    let before = fs::read(&path).unwrap();
    let artifact = export(&path);
    assert!(
        artifact.status.success(),
        "{}",
        String::from_utf8_lossy(&artifact.stderr)
    );
    assert!(artifact.stderr.is_empty());
    let text = String::from_utf8(artifact.stdout).unwrap();
    assert!(text.starts_with("config_version: 1\n"));
    assert!(text.contains("url: 'http://[::1]:19237/mcp'"));
    assert!(text.contains("poll_channels: [main]"));
    assert!(text.contains("api_key: env:CONTROL_PLANE_API_KEY"));
    assert!(
        text.contains("oauth_trusted_origins:\n    - \"https://private-pilot.example:19443\"\n")
    );

    for value in [
        "local-fixture-must-not-appear",
        "wrong-fixture.example",
        "private-pilot.example:19443/mcp",
        "oauth_forward_origins",
        "/fixture/only-workspace",
        "/fixture/only-private-state",
        "private-client-label",
        "private-callback.example",
        "extra_headers",
    ] {
        assert!(!text.contains(value), "unexpected config content: {value}");
    }
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);
}

#[test]
fn dry_run_refuses_unstable_or_untrusted_listener_config() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    for (name, listen) in [
        ("wildcard", "0.0.0.0:19237"),
        ("ephemeral", "127.0.0.1:0"),
        ("dns", "not-a-literal.example:19237"),
    ] {
        let path = temp.path().join(name);
        fixture(&path, listen);
        let result = export(&path);
        assert!(!result.status.success(), "unexpected output for {listen}");
        assert!(
            result.stdout.is_empty(),
            "invalid config cannot produce a profile"
        );
    }
    let noncanonical = temp.path().join("noncanonical");
    fixture_with_resource(
        &noncanonical,
        "127.0.0.1:19237",
        "https://PRIVATE-PILOT.example:19443/mcp",
    );
    assert!(!export(&noncanonical).status.success());
    let path = temp.path().join("permissive");
    fixture(&path, "127.0.0.1:19237");
    let linked = temp.path().join("symlink");
    symlink(&path, &linked).unwrap();
    assert!(!export(&linked).status.success());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!export(&path).status.success());
}
