//! One-shot CLI against the actual private daemon and a hermetic compositor.
#![cfg(target_os = "linux")]

use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(8);

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Fixture {
    root: PathBuf,
    runtime: PathBuf,
    _temp: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::Builder::new()
            .prefix("yk-call-")
            .tempdir_in("/tmp")
            .unwrap();
        let base = temp.path().canonicalize().unwrap();
        let root = base.join("root");
        let runtime = base.join("run");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&runtime).unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            root,
            runtime,
            _temp: temp,
        }
    }

    fn command(&self, binary: &str) -> Command {
        let mut command = Command::new(binary);
        command
            .env_clear()
            .env("HOME", &self.root)
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .current_dir(&self.root);
        command
    }

    fn daemon(&self, socket: &Path, compositor: Option<&str>) -> Running {
        let mut command = self.command(env!("CARGO_BIN_EXE_Yesko"));
        command.arg("daemon");
        command
            .arg("--root")
            .arg(&self.root)
            .arg("--socket")
            .arg(socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        if let Some(signature) = compositor {
            command.env("HYPRLAND_INSTANCE_SIGNATURE", signature);
        }
        let mut daemon = Running(command.spawn().unwrap());
        let until = Instant::now() + TIMEOUT;
        loop {
            assert!(daemon.0.try_wait().unwrap().is_none(), "daemon exited");
            if fs::symlink_metadata(socket).is_ok_and(|m| m.permissions().mode() & 0o777 == 0o600) {
                return daemon;
            }
            assert!(
                Instant::now() < until,
                "daemon did not publish a private socket"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn call(&self, args: &[&str]) -> Output {
        self.command(env!("CARGO_BIN_EXE_Yesko"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }
}

#[test]
fn local_call_returns_snapshot_over_owner_socket() {
    let fixture = Fixture::new();
    let signature = "yesko_call_fixture";
    let instance = fixture.runtime.join("hypr").join(signature);
    fs::create_dir_all(&instance).unwrap();
    let listener = UnixListener::bind(instance.join(".socket.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let peer = thread::spawn(move || {
        let until = Instant::now() + TIMEOUT;
        let mut io = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < until,
                        "daemon did not request the snapshot"
                    );
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("fixture compositor: {error}"),
            }
        };
        io.set_read_timeout(Some(TIMEOUT)).unwrap();
        let request =
            b"[[BATCH]]j/monitors ; j/workspaces ; j/clients ; j/activewindow ; j/cursorpos ; j/layers";
        let mut received = vec![0; request.len()];
        io.read_exact(&mut received).unwrap();
        assert_eq!(received.as_slice(), &request[..]);
        io.write_all(b"[]\n\n\n[]\n\n\n[]\n\n\n{}\n\n\n{\"x\":5,\"y\":9}\n\n\n{}")
            .unwrap();
    });

    let private = fixture.runtime.join(".yesko-web-private");
    fs::create_dir(&private).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = private.join("yesko.sock");
    let _daemon = fixture.daemon(&socket, Some(signature));
    let output = fixture.call(&["call", "desktop_snapshot"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    peer.join().unwrap();
    assert!(output.stderr.is_empty());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    let snapshot: Value =
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(snapshot["cursor"], json!([5, 9]));
    assert_eq!(snapshot["windows"], json!([]));
}

#[test]
fn local_call_obeys_registry_and_preserves_mcp_tool_errors() {
    let fixture = Fixture::new();
    let socket = fixture.runtime.join("explicit.sock");
    let _daemon = fixture.daemon(&socket, None);
    let socket = socket.to_str().unwrap();
    let invalid = fixture.call(&[
        "call",
        "capture_screenshot",
        "--socket",
        socket,
        "--args",
        "{}",
    ]);
    assert_eq!(
        invalid.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&invalid.stderr)
    );
    let result: Value = serde_json::from_slice(&invalid.stdout).unwrap();
    assert_eq!(result["isError"], true);
    assert_eq!(result["content"][0]["text"], "Invalid tool arguments.");
    for tool in ["list_files", "window_action"] {
        let denied = fixture.call(&["call", tool, "--socket", socket]);
        assert_eq!(denied.status.code(), Some(1));
        assert!(
            denied.stdout.is_empty(),
            "{tool} must not dispatch as a one-shot Local tool"
        );
    }
}

#[test]
fn local_call_without_daemon_never_falls_back() {
    let fixture = Fixture::new();
    let absent = fixture.call(&["call", "desktop_snapshot"]);
    assert_eq!(absent.status.code(), Some(1));
    assert!(absent.stdout.is_empty());
    let malformed = fixture.call(&["call", "desktop_snapshot", "--args", "[]"]);
    assert_eq!(malformed.status.code(), Some(2));
    assert!(malformed.stdout.is_empty());
    let missing_socket = fixture.call(&["call", "desktop_snapshot", "--socket", "relative.sock"]);
    assert_eq!(missing_socket.status.code(), Some(2));
    let help = fixture.call(&["call", "--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("Yesko call <tool>"));
}
