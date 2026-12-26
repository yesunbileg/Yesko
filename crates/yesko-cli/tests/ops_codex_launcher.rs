#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const LAUNCHER: &str = env!("CARGO_BIN_EXE_Yesko");
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        loop {
            let dir = std::env::temp_dir().join(format!(
                "yesko-codex-launcher-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&dir) {
                Ok(()) => return Self(dir),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("fixture directory: {e}"),
            }
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn script(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, contents).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(LAUNCHER);
        cmd.arg("codex-launcher")
            .env_clear()
            .env("PATH", &self.0)
            .current_dir(&self.0);
        cmd
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_missing(output: Output) {
    assert_eq!(output.status.code(), Some(127));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Yesko Local plugin:"));
}

#[test]
fn explicit_override_preserves_argv_environment_stdio_and_exit() {
    let f = Fixture::new();
    let runtime = f.script(
        "runtime with spaces",
        "#!/bin/sh\nprintf '%s\\n' \"$1\" \"$2\" \"$YESKO_PROFILE\" \"$WAYLAND_DISPLAY\" \"$HYPRLAND_INSTANCE_SIGNATURE\" \"$XDG_RUNTIME_DIR\" \"$DBUS_SESSION_BUS_ADDRESS\"\nIFS= read -r line\nprintf '%s\\n' \"$line\"\nprintf 'fixture stderr\\n' >&2\nexit 23\n",
    );
    let mut child = f
        .command()
        .env("YESKO_MCP_BIN", runtime)
        .env("YESKO_PROFILE", "legacy")
        .env("WAYLAND_DISPLAY", "wayland-test")
        .env("HYPRLAND_INSTANCE_SIGNATURE", "test-signature")
        .env("XDG_RUNTIME_DIR", "/synthetic/runtime")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/synthetic/bus")
        .args(["argument with spaces", "$(not a shell command)"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"fixture input\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(23));
    assert_eq!(output.stdout, b"argument with spaces\n$(not a shell command)\nlegacy\nwayland-test\ntest-signature\n/synthetic/runtime\nunix:path=/synthetic/bus\nfixture input\n");
    assert_eq!(output.stderr, b"fixture stderr\n");
}

#[test]
fn selects_only_the_mcp_runtime_on_path() {
    let f = Fixture::new();
    f.script("Yesko", "#!/bin/sh\nprintf 'cli'\n");
    assert_missing(f.command().output().unwrap());
    f.script("yesko-mcp", "#!/bin/sh\nprintf 'mcp'\n");
    let output = f.command().output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"mcp");
}

#[test]
fn skips_self_symlink_and_finds_later_same_name() {
    let f = Fixture::new();
    symlink(LAUNCHER, f.path("yesko-mcp")).unwrap();
    fs::create_dir(f.path("next")).unwrap();
    f.script("next/yesko-mcp", "#!/bin/sh\nprintf 'later'\n");
    let path = std::env::join_paths([&f.0, &f.path("next")]).unwrap();
    let output = f.command().env("PATH", path).output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"later");
}

#[test]
fn skips_non_executable_and_directory_then_uses_next_mcp_binary() {
    let f = Fixture::new();
    fs::create_dir(f.path("yesko-mcp")).unwrap();
    fs::create_dir(f.path("next")).unwrap();
    fs::write(f.path("next/yesko-mcp"), "not executable").unwrap();
    fs::create_dir(f.path("last")).unwrap();
    f.script("last/yesko-mcp", "#!/bin/sh\nprintf 'last'\n");
    let path = std::env::join_paths([&f.0, &f.path("next"), &f.path("last")]).unwrap();
    let output = f.command().env("PATH", path).output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"last");
}

#[test]
fn invalid_explicit_override_does_not_fall_back() {
    let f = Fixture::new();
    f.script("yesko-mcp", "#!/bin/sh\nprintf 'unexpected'\n");
    assert_missing(
        f.command()
            .env("YESKO_MCP_BIN", f.path("missing"))
            .output()
            .unwrap(),
    );
    assert_missing(f.command().env("YESKO_MCP_BIN", LAUNCHER).output().unwrap());
}

#[test]
fn empty_override_falls_back_but_empty_path_without_runtime_fails() {
    let f = Fixture::new();
    assert_missing(f.command().output().unwrap());
    f.script("yesko-mcp", "#!/bin/sh\nprintf 'mcp'\n");
    let output = f.command().env("YESKO_MCP_BIN", "").output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"mcp");
}

#[test]
fn relative_override_is_resolved_from_working_directory() {
    let f = Fixture::new();
    f.script("runtime", "#!/bin/sh\nprintf 'relative'\n");
    let output = f
        .command()
        .env("YESKO_MCP_BIN", Path::new("runtime"))
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"relative");
}

#[test]
fn skips_hardlink_and_byte_identical_copy_in_path() {
    let f = Fixture::new();
    fs::hard_link(LAUNCHER, f.path("yesko-mcp")).unwrap_or_else(|_| {
        // The fixture and Cargo target may be on different filesystems.
        // A symlink still exercises the inode path in that environment.
        symlink(LAUNCHER, f.path("yesko-mcp")).unwrap();
    });
    fs::create_dir(f.path("next")).unwrap();
    fs::copy(LAUNCHER, f.path("next/yesko-mcp")).unwrap();
    fs::create_dir(f.path("last")).unwrap();
    f.script("last/yesko-mcp", "#!/bin/sh\nprintf 'last'\n");
    let path = std::env::join_paths([&f.0, &f.path("next"), &f.path("last")]).unwrap();
    let output = f.command().env("PATH", path).output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"last");
}

#[test]
fn rejects_explicit_byte_identical_copy_without_fallback() {
    let f = Fixture::new();
    let copy = f.path("copy");
    fs::copy(LAUNCHER, &copy).unwrap();
    f.script("yesko-mcp", "#!/bin/sh\nprintf 'unexpected'\n");
    assert_missing(f.command().env("YESKO_MCP_BIN", copy).output().unwrap());
}
