//! Hermetic socket1 check: the child sees only the fixture runtime directory,
//! and PATH is empty, so a subprocess-based backend cannot pass.
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use yesko_core::platform::hyprland::{CommandRunner, Hyprland, WindowAction, WindowRefs};

const SESSION: &str = "yesko_fixture_0";
const CHILD: &str = "YESKO_TEST_HYPRLAND_SOCKET_CHILD";
const CLIENTS: &str = r#"[{"address":"0x1","pid":7,"stableId":1,"title":"Fixture"}]"#;
const SNAPSHOT: &str = concat!(
    "[]\n\n\n[]\n\n\n",
    r#"[{"address":"0x1","pid":7,"stableId":1,"title":"Fixture"}]"#,
    "\n\n\n",
    r#"{"address":"0x1"}"#,
    "\n\n\n",
    r#"{"x":2,"y":3}"#,
    "\n\n\n{}"
);
const BATCH: &str =
    "[[BATCH]]j/monitors ; j/workspaces ; j/clients ; j/activewindow ; j/cursorpos ; j/layers";

fn accept_until(listener: &UnixListener, deadline: Instant) -> Option<UnixStream> {
    loop {
        match listener.accept() {
            Ok((stream, _)) => return Some(stream),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return None,
            Err(e) => panic!("fixture accept failed: {e}"),
        }
    }
}

#[test]
fn snapshot_and_typed_focus_use_native_socket() {
    if std::env::var_os(CHILD).is_some() {
        let mut hyprland = Hyprland::new(CommandRunner::new(SESSION).unwrap());
        let mut refs = WindowRefs::new(SESSION).unwrap();
        let snapshot = hyprland
            .snapshot(&mut refs, |_| None)
            .expect("snapshot without hyprctl");
        assert_eq!(snapshot["cursor"], serde_json::json!([2, 3]));
        assert_eq!(snapshot["windows"][0]["title"], "Fixture");
        let target = snapshot["active_window"].as_str().unwrap();
        assert_ne!(target, "0x1", "the external contract uses a short ref");
        assert!(
            hyprland
                .act(&refs, target, WindowAction::Focus, false, |_| None)
                .expect("focus requested and verified over the fixture socket")
                .verified
        );
        return;
    }

    // Use an OS temp path: sockaddr_un has a short filesystem-path budget.
    let runtime = tempfile::tempdir_in("/tmp").unwrap();
    fs::set_permissions(runtime.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let instance = runtime.path().join("hypr").join(SESSION);
    fs::create_dir_all(&instance).unwrap();
    let listener = UnixListener::bind(instance.join(".socket.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let peer = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        let exchanges = [
            (BATCH, SNAPSHOT),
            ("j/status", r#"{"configProvider":"lua"}"#),
            ("j/clients", CLIENTS),
            (
                r#"/dispatch hl.dsp.focus({ window = "address:0x1" })"#,
                "ok",
            ),
            ("j/activewindow", r#"{"address":"0x1"}"#),
            ("j/clients", CLIENTS),
        ];
        for (request, reply) in exchanges {
            let Some(mut stream) = accept_until(&listener, deadline) else {
                return Err(request);
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut bytes = vec![0; request.len()];
            stream.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, request.as_bytes());
            // Success responses can span multiple writes before the peer closes.
            let bytes = reply.as_bytes();
            let middle = bytes.len() / 2;
            stream.write_all(&bytes[..middle]).unwrap();
            stream.write_all(&bytes[middle..]).unwrap();
        }
        Ok(())
    });
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "snapshot_and_typed_focus_use_native_socket"])
        .env(CHILD, "1")
        .env("XDG_RUNTIME_DIR", runtime.path())
        .env("PATH", "")
        .output()
        .unwrap();
    let exchange = peer.join().unwrap();
    assert!(
        output.status.success(),
        "fixture client failed ({:?}):\n{}\n{}",
        exchange,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(exchange.is_ok(), "missing fixture exchange: {exchange:?}");
}

#[test]
fn relative_runtime_directory_is_refused_before_socket_connect() {
    const INVALID_CHILD: &str = "YESKO_TEST_HYPRLAND_RELATIVE_CHILD";
    if std::env::var_os(INVALID_CHILD).is_some() {
        assert!(
            matches!(
                CommandRunner::new(SESSION),
                Err(yesko_core::platform::hyprland::Error::Invalid(
                    "runtime directory"
                ))
            ),
            "native runtime directory must be absolute before any IPC"
        );
        return;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "relative_runtime_directory_is_refused_before_socket_connect",
        ])
        .env(INVALID_CHILD, "1")
        .env("XDG_RUNTIME_DIR", "relative")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "relative-path fixture client failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
