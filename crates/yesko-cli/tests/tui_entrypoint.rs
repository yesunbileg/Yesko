#![cfg(target_os = "linux")]

use std::{
    fs::File,
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_Yesko");

#[test]
fn tui_help_is_explicit_and_a_pipe_gets_no_terminal_control_bytes() {
    let help = Command::new(BIN).args(["tui", "--help"]).output().unwrap();
    assert!(help.status.success(), "{:?}", help);
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(
        help.contains("Yesko tui")
            && help.contains("--web-state-dir")
            && help.contains("--secure-state-dir")
    );
    let run = Command::new(BIN).arg("tui").output().unwrap();
    assert!(!run.status.success());
    assert!(run.stdout.is_empty());
    assert!(String::from_utf8(run.stderr)
        .unwrap()
        .contains("interactive terminal"));
}

struct Tty {
    master: File,
    slave: File,
    child: Child,
    starting: libc::termios,
}

impl Tty {
    fn run(root: &Path, web: Option<&Path>) -> Self {
        Self::run_mode(root, web, false)
    }

    fn run_mode(root: &Path, web: Option<&Path>, bare: bool) -> Self {
        let size = libc::winsize {
            ws_row: 30,
            ws_col: 132,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let (mut master, mut slave) = (-1, -1);
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    &size,
                )
            },
            0
        );
        let master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        let start = settings(&slave);
        let mut cmd = Command::new(BIN);
        if bare {
            cmd.current_dir(root).env_remove("YESKO_MCP_ROOT");
        } else {
            cmd.args(["tui", "--root"]).arg(root);
        }
        cmd.env("TERM", "xterm-256color")
            .env("NO_COLOR", "1")
            // PTYs use the fixture, not the host's installed Yesko or clipboard.
            .env("HOME", root)
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("WAYLAND_SOCKET")
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave.try_clone().unwrap()));
        if let Some(web) = web {
            cmd.arg("--web-state-dir").arg(web);
        }
        let child = cmd.spawn().unwrap();
        Self {
            master,
            slave,
            child,
            starting: start,
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).unwrap();
    }

    fn signal(&self, signal: libc::c_int) {
        assert_eq!(
            unsafe { libc::kill(self.child.id() as libc::pid_t, signal) },
            0
        );
    }

    fn resize(&self, cols: u16, rows: u16) {
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        assert_eq!(
            unsafe { libc::ioctl(self.slave.as_raw_fd(), libc::TIOCSWINSZ, &size) },
            0
        );
        self.signal(libc::SIGWINCH);
    }

    fn see(&mut self, needle: &str) -> String {
        self.read_until(needle, |output| {
            output.contains(needle).then(|| output.to_owned())
        })
    }

    fn see_frame(&mut self, needle: &str) -> String {
        self.read_until(needle, |output| {
            output
                .split_inclusive("\x1b[J")
                .find(|frame| frame.ends_with("\x1b[J") && frame.contains(needle))
                .map(str::to_owned)
        })
    }

    fn read_until(
        &mut self,
        needle: &str,
        mut match_output: impl FnMut(&str) -> Option<String>,
    ) -> String {
        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let mut fd = libc::pollfd {
                fd: self.master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut fd, 1, 100) };
            if ready > 0 && fd.revents & libc::POLLIN != 0 {
                let mut buf = [0; 8192];
                let n = self.master.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                if let Some(screen) = match_output(&String::from_utf8_lossy(&got)) {
                    return screen;
                }
            }
        }
        panic!("missing {needle:?} in {}", String::from_utf8_lossy(&got));
    }

    fn wait_restored(&mut self) {
        let finish = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < finish, "dashboard did not exit");
            thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "{status}");
        let end = settings(&self.slave);
        assert_eq!(self.starting.c_iflag, end.c_iflag);
        assert_eq!(self.starting.c_oflag, end.c_oflag);
        assert_eq!(self.starting.c_cflag, end.c_cflag);
        assert_eq!(self.starting.c_lflag, end.c_lflag);
        assert_eq!(self.starting.c_cc, end.c_cc);
    }
}

impl Drop for Tty {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn settings(slave: &File) -> libc::termios {
    let mut data = std::mem::MaybeUninit::uninit();
    assert_eq!(
        unsafe { libc::tcgetattr(slave.as_raw_fd(), data.as_mut_ptr()) },
        0
    );
    unsafe { data.assume_init() }
}

fn assert_no_pairing_controls(screen: &str) {
    for action in ["[U]", "[V]", "[Y]", "[B]"] {
        assert!(!screen.contains(action), "unexpected {action} in {screen}");
    }
}

#[test]
fn actual_tui_handles_resize_modules_paste_copy_guard_and_clean_exit() {
    let root = tempfile::tempdir().unwrap();
    let mut tty = Tty::run(root.path(), None);
    let wide = tty.see_frame("REQUEST SUMMARY");
    assert!(wide.contains("\x1b[?1049h"));
    assert!(!wide.contains("\x1b[38;"));
    assert!(wide.contains("SECURE UNVERIFIED"), "{wide}");
    assert!(wide.contains("LOCAL NOT CHECKED"), "{wide}");
    assert!(wide.contains("TUNNEL NOT CHECKED"), "{wide}");
    assert!(wide.contains("TAILSCALE UNVERIFIED"), "{wide}");
    tty.resize(80, 24);
    let compact = tty.see_frame("SESSION");
    assert!(compact.contains("SECURE UNVERIFIED"), "{compact}");
    // The asynchronous probe can finish before the resize. Either phase
    // must keep the header and device detail in agreement, not claim ready.
    assert!(
        [
            ("TUNNEL NOT CHECKED", "TAILSCALE UNVERIFIED"),
            ("FUNNEL NOT VERIFIED", "TAILSCALE NOT VERIFIED"),
            ("FUNNEL UNAVAILABLE", "TAILSCALE UNAVAILABLE"),
            ("FUNNEL PROBE STALE", "TAILSCALE STALE"),
        ]
        .into_iter()
        .any(|(header, detail)| compact.contains(header) && compact.contains(detail)),
        "{compact}"
    );
    assert!(!compact.contains("FUNNEL LOCAL OK"), "{compact}");
    assert!(!compact.contains("TAILSCALE LOCAL OK"), "{compact}");
    tty.resize(54, 15);
    let narrow = tty.see_frame("RECENT ACTIVITY");
    assert!(narrow.contains("SECURE UNVERIFIED"), "{narrow}");
    tty.send(b" ");
    tty.see("1 Remote Desktop");
    // A real 1 only opens Remote Desktop if the paste left us in Modules.
    tty.send(b"\x1b[200~qrsCcvyb\x1b[201~1");
    tty.see("REMOTE DESKTOP");
    tty.send(b" 4");
    tty.see("DEVELOPER TOOLS");
    tty.send(b"c");
    assert_no_pairing_controls(&tty.see_frame("CONNECT AN AI CLIENT"));
    tty.resize(46, 11);
    let compact = tty.see_frame("YESKO  LOCAL CONTROL ROOM");
    assert!(compact.contains("CONNECT AN AI CLIENT") && compact.contains("Esc/Q back"));
    assert_no_pairing_controls(&compact);
    tty.resize(54, 15);
    tty.send(b"\x1b");
    tty.see("RECENT ACTIVITY");
    tty.send(b"\x03");
    tty.see("\x1b[?1049l");
    tty.wait_restored();
}

#[test]
fn actual_tui_shows_only_count_of_native_pending_approvals_and_restores_on_signal() {
    let root = tempfile::tempdir().unwrap();
    let web = tempfile::tempdir().unwrap();
    std::fs::set_permissions(web.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut pending = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(web.path().join("web-pending.json"))
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let body = serde_json::json!([{"id":"dummy-private-id","client_id":"dummy-private-client",
        "redirect_uri":"https://fixture.invalid/callback","resource":"https://fixture.invalid/mcp",
        "scope":"yesko:tools","workspace":root.path(),"capabilities":[],
        "expires_at":now+120}]);
    write!(pending, "{body}").unwrap();
    drop(pending);
    let mut tty = Tty::run(root.path(), Some(web.path()));
    tty.see("REQUEST SUMMARY");
    tty.send(b"c");
    let screen = tty.see_frame("Pending owner approvals: 1");
    assert!(!screen.contains("dummy-private") && !screen.contains("fixture.invalid"));
    assert_no_pairing_controls(&screen);
    // Help is an output barrier after these explicit presses, without sleeps.
    tty.send(b"uvyb?");
    let help = tty.see_frame("KEYBOARD HELP").to_ascii_lowercase();
    for receipt in ["url copied", "code copied", "copied pairing code"] {
        assert!(!help.contains(receipt), "{help}");
    }

    assert_eq!(
        std::fs::read_to_string(web.path().join("web-pending.json")).unwrap(),
        body.to_string()
    );
    tty.send(b"c");
    assert_no_pairing_controls(&tty.see_frame("Pending owner approvals: 1"));
    let replacement = web.path().join("updated-pending.json");
    let mut expired = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&replacement)
        .unwrap();
    let mut body = body;
    body[0]["expires_at"] = serde_json::json!(now - 1);
    write!(expired, "{body}").unwrap();
    drop(expired);
    std::fs::rename(replacement, web.path().join("web-pending.json")).unwrap();
    tty.see("Pending owner approvals: 0");
    tty.signal(libc::SIGTERM);
    tty.see("\x1b[?1049l");
    tty.wait_restored();
    assert_eq!(
        std::fs::read_to_string(web.path().join("web-pending.json")).unwrap(),
        body.to_string()
    );
}

#[test]
fn mcp_runtime_is_still_raw_stdio_with_the_same_local_inventory() {
    let root = tempfile::tempdir().unwrap();
    let mut child = Command::new(BIN)
        .args(["mcp", "--root"])
        .arg(root.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\",\"clientInfo\":{\"name\":\"fixture\",\"version\":\"1.0\"},\"capabilities\":{}}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n",
    ).as_bytes()).unwrap();
    drop(input);
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    assert!(!result.stdout.contains(&0x1b));
    let output = String::from_utf8(result.stdout).unwrap();
    let items: Vec<serde_json::Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let tool_list = items.iter().find(|message| message["id"] == 2).unwrap();
    let names: Vec<_> = tool_list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "Blender",
            "Messenger",
            "app_launch",
            "app_list",
            "capture_screenshot",
            "desktop_click",
            "desktop_drag",
            "desktop_keyboard",
            "desktop_snapshot",
            "desktop_ui",
            "desktop_ui_action",
            "desktop_wait",
            "desktop_zoom",
            "window_action",
        ]
    );
}

#[test]
fn ctl_help_tools_and_invalid_command() {
    let help = Command::new(BIN).args(["ctl", "--help"]).output().unwrap();
    assert!(help.status.success(), "{:?}", help);
    let help = String::from_utf8(help.stdout).unwrap();
    for needle in [
        "status",
        "activity",
        "tools",
        "restart",
        "url",
        "pair",
        "pending",
        "approve REF",
        "deny REF",
    ] {
        assert!(help.contains(needle), "missing {needle:?} in {help}");
    }
    let tools = Command::new(BIN)
        .args(["ctl", "tools", "--json"])
        .output()
        .unwrap();
    assert!(tools.status.success(), "{:?}", tools);
    let inventory: serde_json::Value = serde_json::from_slice(&tools.stdout).unwrap();
    assert!(inventory["local"].is_array() && inventory["web"].is_array());
    let bad = Command::new(BIN).args(["ctl", "unknown"]).output().unwrap();
    assert!(!bad.status.success());
    assert!(bad.stdout.is_empty());
    assert!(String::from_utf8(bad.stderr)
        .unwrap()
        .contains("Usage: Yesko ctl"));
}

#[test]
fn bare_yesko_opens_dashboard_only_on_interactive_terminal() {
    let pipe = Command::new(BIN).output().unwrap();
    assert!(pipe.status.success());
    let help = String::from_utf8(pipe.stdout).unwrap();
    assert!(help.contains("Usage:"));
    assert!(!help.contains("\x1b[?1049h"));
    let root = tempfile::tempdir().unwrap();
    let mut tty = Tty::run_mode(root.path(), None, true);
    let screen = tty.see("REQUEST SUMMARY");
    assert!(screen.contains("\x1b[?1049h"));
    tty.send(b"q");
    tty.see("\x1b[?1049l");
    tty.wait_restored();
}
