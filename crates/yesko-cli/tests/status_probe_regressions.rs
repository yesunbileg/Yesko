//! F-01/F-02: probe timeout and strict MCP contract regressions.
//! Uses synthetic binaries in temporary directories; never touches a live service.
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("yesko-status-qa-{}-{nonce}", std::process::id()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn fake(&self, code: &str) -> PathBuf {
        let path = self.0.join("fake-server");
        fs::write(&path, format!("#!/usr/bin/env python3\n{code}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
    fn probe(&self, binary: &PathBuf, limit: Duration) -> Value {
        let mut p = Command::new(env!("CARGO_BIN_EXE_Yesko"))
            .args(["status", "--probe", "--json"])
            .env("YESKO_MCP_BIN", binary)
            .env("YESKO_MCP_ROOT", &self.0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = p.try_wait().unwrap() {
                let result = p.wait_with_output().unwrap();
                assert!(status.success(), "Yesko status failed: {:?}", result);
                return serde_json::from_slice(&result.stdout).unwrap();
            }
            if Instant::now() >= deadline {
                let _ = p.kill();
                let _ = p.wait();
                panic!("F-01: status --probe exceeded bounded deadline");
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn f01_oversized_output_never_hangs_probe() {
    let tmp = Fixture::new();
    let fake = tmp.fake("import sys,time\nsys.stdout.write('x' * (1024*1024 + 4))\nsys.stdout.flush()\ntime.sleep(30)");
    let status = tmp.probe(&fake, Duration::from_secs(7));
    assert_eq!(status["mcp"]["ready"], false);
    assert_eq!(status["mcp"]["mcp_connected"], false);
}

#[test]
fn f02_unrelated_tool_and_arbitrary_content_never_report_ready() {
    let tmp = Fixture::new();
    let fake = tmp.fake(r#"import json
print(json.dumps({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"Universal Developer"},"capabilities":{"tools":{}}}}))
print(json.dumps({"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"wrong_tool"}]}}))
print(json.dumps({"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"arbitrary text"}]}}))
"#);
    let status = tmp.probe(&fake, Duration::from_secs(4));
    assert_eq!(status["mcp"]["mcp_connected"], false);
    assert_eq!(status["mcp"]["verified_by_test_call"], false);
    assert_eq!(status["mcp"]["ready"], false);
}

#[test]
fn f02_correct_tools_but_wrong_machine_payload_never_report_ready() {
    let tmp = Fixture::new();
    let fake = tmp.fake(r#"import json
print(json.dumps({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"Universal Developer"},"capabilities":{"tools":{}}}}))
print(json.dumps({"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":n,"inputSchema":{"type":"object"},"annotations":{"readOnlyHint":True}} for n in ("machine_status","read_file","list_files","codex_usage")]}}))
print(json.dumps({"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"{}"}]}}))
"#);
    let status = tmp.probe(&fake, Duration::from_secs(4));
    assert_eq!(status["mcp"]["mcp_connected"], true);
    assert_eq!(status["mcp"]["verified_by_test_call"], false);
    assert_eq!(status["mcp"]["ready"], false);
}

#[test]
fn stalled_dashboard_first_frame_navigation_and_exit() {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    let tmp = Fixture::new();
    let fake = tmp.fake("import os,time\nopen(os.environ['TEST_PID_FILE'], 'a').write(str(os.getpid())+chr(10))\ntime.sleep(30)");
    let pidfile = tmp.0.join("pid");
    let service_pidfile = tmp.0.join("systemctl-pid");
    let systemctl = tmp.0.join("systemctl");
    fs::write(&systemctl, "#!/usr/bin/python3\nimport os,time\nopen(os.environ['TEST_SERVICE_PID_FILE'], 'a').write(str(os.getpid())+chr(10))\ntime.sleep(30)\n").unwrap();
    fs::set_permissions(&systemctl, fs::Permissions::from_mode(0o700)).unwrap();
    let path = std::env::join_paths(std::iter::once(tmp.0.clone()).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();

    let (mut master, mut slave) = (-1, -1);
    let size = libc::winsize {
        ws_row: 24,
        ws_col: 100,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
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
    let mut master = unsafe { fs::File::from_raw_fd(master) };
    let slave = unsafe { fs::File::from_raw_fd(slave) };
    let fd = master.as_raw_fd();
    assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) },
        0
    );
    let mut p = Command::new(env!("CARGO_BIN_EXE_Yesko"))
        .env("YESKO_MCP_BIN", fake)
        .env("YESKO_MCP_ROOT", &tmp.0)
        .env("TEST_PID_FILE", &pidfile)
        .env("TEST_SERVICE_PID_FILE", &service_pidfile)
        .env("PATH", path)
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave)
        .spawn()
        .unwrap();
    let result = (|| {
        let mut output = String::new();
        let mut wait_for = |needle: &str, input: Option<&[u8]>| {
            if let Some(input) = input {
                master.write_all(input).unwrap();
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                let mut buf = [0u8; 4096];
                if let Ok(n) = master.read(&mut buf) {
                    output.push_str(&String::from_utf8_lossy(&buf[..n]));
                }
                if output.contains(needle) {
                    return true;
                }
                thread::sleep(Duration::from_millis(10));
            }
            false
        };
        if !wait_for("YESKO   |", None) {
            return Err("first frame blocked");
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while (!pidfile.exists() || !service_pidfile.exists()) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        if !pidfile.exists() || !service_pidfile.exists() {
            return Err("probe did not start");
        }
        if !wait_for("UD REMOTE SERVICE", Some(b"3")) {
            return Err("navigation blocked");
        }
        // Wait for navigation after refresh keys, proving input was consumed.
        if !wait_for("OMNIMCP SERVICE", Some(b"rrr2")) {
            return Err("navigation after refresh blocked");
        }
        for file in [&pidfile, &service_pidfile] {
            if fs::read_to_string(file).unwrap().lines().count() != 1 {
                return Err("refresh was not coalesced");
            }
        }
        master.write_all(b"q").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Some(status) = p.try_wait().unwrap() {
                if !status.success() {
                    return Err("dashboard exit failed");
                }
                for file in [&pidfile, &service_pidfile] {
                    let pid: i32 = fs::read_to_string(file).unwrap().trim().parse().unwrap();
                    if unsafe { libc::kill(pid, 0) } == 0 {
                        return Err("probe child leaked");
                    }
                }
                return Ok(());
            }
            thread::sleep(Duration::from_millis(10));
        }
        Err("quit blocked")
    })();
    if result.is_err() {
        let _ = p.kill();
    }
    // Always reap the dashboard, including the successful try_wait path.
    let _ = p.wait();
    if result.is_err() {
        for file in [&pidfile, &service_pidfile] {
            if let Ok(pids) = fs::read_to_string(file) {
                for pid in pids.lines().filter_map(|p| p.parse::<i32>().ok()) {
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                    }
                }
            }
        }
    }
    assert_eq!(result, Ok(()));
}

#[test]
fn stalled_systemctl_light_status_has_a_deadline() {
    let tmp = Fixture::new();
    let pidfile = tmp.0.join("systemctl-pid");
    let script = tmp.0.join("systemctl");
    fs::write(&script, "#!/usr/bin/python3\nimport os,time\nopen(os.environ['TEST_SERVICE_PID_FILE'], 'w').write(str(os.getpid()))\ntime.sleep(30)\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    let mut p = Command::new(env!("CARGO_BIN_EXE_Yesko"))
        .args(["status", "--json"])
        .env("PATH", &tmp.0)
        .env("TEST_SERVICE_PID_FILE", &pidfile)
        .env("YESKO_MCP_BIN", tmp.0.join("missing"))
        .env("YESKO_MCP_ROOT", &tmp.0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        if let Some(status) = p.try_wait().unwrap() {
            assert!(status.success());
            let result = p.wait_with_output().unwrap();
            let value: Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(value["omnimcp"]["service_state"], "unavailable");
            assert!(value["mcp"]["ready"].is_null());
            let pid: i32 = fs::read_to_string(&pidfile).unwrap().parse().unwrap();
            assert_ne!(
                unsafe { libc::kill(pid, 0) },
                0,
                "service probe child leaked"
            );
            return;
        }
        if Instant::now() >= deadline {
            let _ = p.kill();
            let _ = p.wait();
            if let Ok(pid) = fs::read_to_string(&pidfile) {
                if let Ok(pid) = pid.parse::<i32>() {
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                    }
                }
            }
            panic!("systemctl probe exceeded bounded deadline");
        }
        thread::sleep(Duration::from_millis(10));
    }
}
