//! Black-box negative checks run without a native socket or production state.
//! Cross-UID live validation is separate; see the offline native smoke driver.
#![cfg(target_os = "linux")]

use serde_json::json;
use std::{
    fs::{self, DirBuilder, OpenOptions, Permissions},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_Yesko");
const TIMEOUT: Duration = Duration::from_secs(8);
const FIXED_PROFILE: &str = "/etc/yesko-secure-worker/profile.json";

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn cli(base: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("HOME", base)
        .env("XDG_RUNTIME_DIR", base)
        .current_dir(base);
    cmd
}

fn output(mut cmd: Command) -> Output {
    let mut guard = ChildGuard(Some(
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start packaged CLI"),
    ));
    let deadline = Instant::now() + TIMEOUT;
    let child = guard.0.as_mut().unwrap();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "an inadmissible CLI invocation remained active"
        );
        thread::sleep(Duration::from_millis(10));
    }
    guard.0.take().unwrap().wait_with_output().unwrap()
}

fn rejected(cmd: Command) {
    let answer = output(cmd);
    assert!(!answer.status.success(), "inadmissible CLI launch");
    assert!(
        answer.stdout.is_empty(),
        "startup rejection entered MCP stdout"
    );
    let diag = String::from_utf8_lossy(&answer.stderr);
    assert!(!diag.contains("synthetic-do-not-print"));
}

struct Fixture {
    base: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    config: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let base = tempfile::Builder::new()
            .prefix("yk-full-fixture-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let root = base.path().join("workspace");
        let state = base.path().join("state");
        let config = base.path().join("fixture.json");
        for path in [&root, &state] {
            DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&config)
            .unwrap();
        serde_json::to_writer(
            file,
            &json!({"root":root,"state_dir":state,"capabilities":["list_files"]}),
        )
        .unwrap();
        Self {
            base,
            root,
            state,
            config,
        }
    }

    fn worker(&self) -> Command {
        let mut cmd = cli(self.base.path());
        cmd.args(["web", "secure-socket", "--web-config"])
            .arg(&self.config);
        cmd
    }
}

#[test]
fn compiled_help_has_separate_local_private_and_full_web_modes() {
    let fixture = Fixture::new();
    let mut cmd = cli(fixture.base.path());
    cmd.arg("--help");
    let answer = output(cmd);
    assert!(answer.status.success());
    let help = String::from_utf8(answer.stdout).unwrap();
    for mode in [
        "Yesko mcp",
        "Yesko web secure-stdio",
        "Yesko web secure-socket",
        "Yesko web secure-shim",
    ] {
        assert!(help.contains(mode), "missing usage for {mode}");
    }
}

#[test]
fn owner_session_contract_has_only_the_fixed_identity_free_commands() {
    let fixture = Fixture::new();
    let mut cmd = cli(fixture.base.path());
    cmd.arg("--help");
    let answer = output(cmd);
    assert!(answer.status.success());
    let help = String::from_utf8(answer.stdout).unwrap();
    assert!(help.lines().any(|line| line.trim()
        == "Yesko web secure-socket --web-config /etc/yesko-secure-worker/profile.json"));
    assert!(help
        .lines()
        .any(|line| line.trim() == "Yesko web secure-shim"));
    assert!(!help.contains("--supervisor-uid"));
    assert!(!help.contains("--supervisor-gid"));
}

#[test]
fn absent_or_invalid_activation_never_falls_back_to_stdio_or_http() {
    let fixture = Fixture::new();
    let before = fs::read(&fixture.config).unwrap();
    rejected(fixture.worker());
    let mut wrong_activation = fixture.worker();
    wrong_activation
        .env("LISTEN_PID", "0")
        .env("LISTEN_FDS", "1")
        .env("LISTEN_FDNAMES", "yesko-secure-mcp");
    rejected(wrong_activation);
    // Correct lexical entry, but an inherited synthetic credential must
    // be rejected before opening root configuration or reaching a socket.
    for entry in ["secure-socket", "secure-shim"] {
        let mut credential = cli(fixture.base.path());
        credential.args(["web", entry]);
        if entry == "secure-socket" {
            credential.args(["--web-config", FIXED_PROFILE]);
        }
        credential.env("CONTROL_PLANE_API_KEY", "synthetic-do-not-print");
        let answer = output(credential);
        assert!(!answer.status.success());
        assert!(answer.stdout.is_empty());
        let diagnostic = String::from_utf8_lossy(&answer.stderr);
        assert!(diagnostic.contains("sanitized environment"), "{diagnostic}");
        assert!(!diagnostic.contains("synthetic-do-not-print"));
    }
    assert_eq!(fs::read_dir(&fixture.root).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&fixture.state).unwrap().count(), 0);
    assert_eq!(fs::read(&fixture.config).unwrap(), before);
}

#[test]
fn neither_native_endpoint_accepts_transport_or_identity_overrides() {
    let fixture = Fixture::new();
    for arguments in [
        &["--socket", "/tmp/unexpected.sock"][..],
        &["--listen", "127.0.0.1:0"][..],
        &["--owner-uid", "1000"][..],
        &["--transport-config", "/tmp/unexpected.json"][..],
        &["--supervisor-uid", "55102"][..],
    ] {
        let mut cmd = cli(fixture.base.path());
        cmd.args(["web", "secure-socket", "--web-config", FIXED_PROFILE]);
        cmd.args(arguments);
        rejected(cmd);
    }
    // Invalid arguments are rejected without contacting the fixed real socket.
    for arguments in [
        &["--supervisor-gid", "55101"][..],
        &["--supervisor-uid", "55101"][..],
        &["--owner-uid", "1000"][..],
        &["--transport-config", "/tmp/unexpected.json"][..],
        &["--socket", "/tmp/unexpected.sock"][..],
        &["--supervisor-gid", "not-a-group"][..],
        &[
            "--supervisor-gid",
            "55101",
            "--socket",
            "/tmp/unexpected.sock",
        ][..],
        &["--supervisor-gid", "55101", "--supervisor-gid", "55102"][..],
    ] {
        let mut cmd = cli(fixture.base.path());
        cmd.args(["web", "secure-shim"]).args(arguments);
        rejected(cmd);
    }
}
