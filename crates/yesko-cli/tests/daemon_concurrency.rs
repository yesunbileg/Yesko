//! Shipped-entrypoint smoke tests for the shared Local/Web daemon.
#![cfg(target_os = "linux")]

use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};
use yesko_daemon::{
    http_policy::TOOLS_SCOPE,
    remote_http::{owner_decide, owner_pending},
};

const TIMEOUT: Duration = Duration::from_secs(8);

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for<T>(description: &str, mut poll: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(value) = poll() {
            return value;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn private_dir(path: &Path) {
    DirBuilder::new().mode(0o700).create(path).unwrap();
}

struct Fixture {
    root: PathBuf,
    socket: PathBuf,
    _temp: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        // Web's private path policy also covers ancestor directories. Use the
        // system fixture area instead of assuming writable project mounts.
        let temp = tempfile::Builder::new()
            .prefix("yk-qa-")
            .tempdir_in("/tmp")
            .unwrap();
        let base = temp.path().canonicalize().unwrap();
        let root = base.join("root");
        let runtime = base.join("run");
        private_dir(&root);
        private_dir(&runtime);
        Self {
            root,
            socket: runtime.join("yesko.sock"),
            _temp: temp,
        }
    }

    fn command(&self, binary: &str) -> Command {
        let mut cmd = Command::new(binary);
        cmd.env_clear()
            .env("HOME", &self.root)
            .env("XDG_RUNTIME_DIR", self.socket.parent().unwrap())
            .env("XDG_STATE_HOME", self.root.join("state"))
            .current_dir(&self.root);
        cmd
    }

    fn daemon(&self, web_config: Option<&Path>) -> (Running, Option<SocketAddr>) {
        let mut cmd = self.command(env!("CARGO_BIN_EXE_Yesko"));
        cmd.arg("daemon");
        cmd.arg("--root")
            .arg(&self.root)
            .arg("--socket")
            .arg(&self.socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        if let Some(config) = web_config {
            cmd.arg("--web-config").arg(config).stderr(Stdio::piped());
        }
        let mut daemon = Running(cmd.spawn().expect("start same-user daemon fixture"));
        let web_addr = daemon.0.stderr.take().map(|stderr| {
            let (send, recv) = mpsc::sync_channel(1);
            thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    if let Some(addr) = line.strip_prefix("LISTEN ") {
                        let _ = send.try_send(addr.parse::<SocketAddr>());
                    }
                }
            });
            let addr = recv
                .recv_timeout(TIMEOUT)
                .expect("Web listener receipt")
                .expect("Web listener address");
            assert!(addr.ip().is_loopback());
            addr
        });
        wait_for("private daemon socket", || {
            if let Some(status) = daemon.0.try_wait().unwrap() {
                panic!("daemon exited before publishing its socket: {status}");
            }
            fs::symlink_metadata(&self.socket).ok().and_then(|meta| {
                (meta.file_type().is_socket() && meta.permissions().mode() & 0o777 == 0o600)
                    .then_some(())
            })
        });
        (daemon, web_addr)
    }

    fn shim(&self) -> Command {
        let mut cmd = self.command(env!("CARGO_BIN_EXE_Yesko"));
        cmd.args(["mcp", "--socket"]).arg(&self.socket);
        cmd
    }
}

struct Shim {
    stdin: ChildStdin,
    _child: Running,
    replies: Receiver<io::Result<String>>,
}

impl Shim {
    fn spawn(mut cmd: Command) -> Self {
        let mut child = Running(
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start shim fixture"),
        );
        let stdin = child.0.stdin.take().unwrap();
        let stdout = child.0.stdout.take().unwrap();
        let (tx, replies) = mpsc::sync_channel(8);
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            stdin,
            _child: child,
            replies,
        }
    }

    fn send(&mut self, frame: Value) {
        writeln!(self.stdin, "{frame}").expect("write MCP frame");
        self.stdin.flush().expect("flush MCP frame");
    }

    fn recv(&self, id: u64) -> Value {
        let line = self
            .replies
            .recv_timeout(TIMEOUT)
            .expect("working shim has a bounded reply")
            .expect("UTF-8 protocol reply");
        let frame: Value = serde_json::from_str(&line).expect("stdout is JSON-RPC only");
        assert_eq!(frame["jsonrpc"], "2.0");
        assert_eq!(frame["id"], id);
        frame
    }
}

fn initialize(protocol: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": protocol,
            "clientInfo": {"name": "yesko-test", "version": "1"},
            "capabilities": {}
        }
    })
}

fn initialized() -> Value {
    json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
}

fn tools_list(id: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/list", "params": {}})
}

fn tool_names(reply: &Value) -> BTreeSet<&str> {
    let tools = reply["result"]["tools"].as_array().expect("tool result");
    let names: BTreeSet<_> = tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(names.len(), tools.len());
    names
}

#[test]
fn three_live_shims_keep_negotiation_and_ids_isolated() {
    let fixture = Fixture::new();
    let (_daemon, web_addr) = fixture.daemon(None);
    assert!(web_addr.is_none());
    let mut shims: Vec<_> = (0..3).map(|_| Shim::spawn(fixture.shim())).collect();
    let versions = ["2025-06-18", "2025-03-26", "2024-11-05"];
    for (shim, protocol) in shims.iter_mut().zip(versions).take(2) {
        shim.send(initialize(protocol));
    }
    for (shim, protocol) in shims.iter().zip(versions).take(2) {
        let reply = shim.recv(1);
        assert_eq!(reply["result"]["protocolVersion"], protocol);
        assert_eq!(reply["result"]["serverInfo"]["name"], "Yesko");
    }
    for shim in &mut shims[..2] {
        shim.send(initialized());
    }
    // Leave the other two sessions open and initialized while checking the third.
    shims[2].send(tools_list(42));
    assert_eq!(shims[2].recv(42)["error"]["code"], -32002);
    shims[2].send(initialize(versions[2]));
    assert_eq!(shims[2].recv(1)["result"]["protocolVersion"], versions[2]);
    shims[2].send(initialized());
    for shim in &mut shims {
        shim.send(tools_list(2));
    }
    let replies: Vec<_> = shims.iter().map(|shim| shim.recv(2)).collect();
    let reference = tool_names(&replies[0]);
    for local in [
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
    ] {
        assert!(reference.contains(local), "missing Local {local}");
    }
    for excluded in ["read_file", "run_command", "chatgpt_agent"] {
        assert!(!reference.contains(excluded), "unexpected Local {excluded}");
    }
    for reply in &replies[1..] {
        assert_eq!(tool_names(reply), reference);
    }
    // Ending a client must not end the shared daemon or the other sessions.
    drop(shims.pop().unwrap());
    shims[0].send(json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}));
    assert_eq!(shims[0].recv(3)["result"], json!({}));
}

#[test]
fn an_explicit_missing_socket_never_falls_back_to_an_inline_engine() {
    let fixture = Fixture::new();
    let mut child = Running(
        fixture
            .shim()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start missing-socket shim fixture"),
    );
    // Keep input open: an inline server would block rather than exit on EOF.
    let status = wait_for("failed shim with absent socket", || {
        child.0.try_wait().unwrap()
    });
    assert!(!status.success());
    assert!(!fixture.socket.exists());
    let mut stdout = Vec::new();
    child
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    assert!(stdout.is_empty());
}

struct HttpReply {
    status: u16,
    headers: String,
    body: String,
}

impl HttpReply {
    fn header(&self, name: &str) -> &str {
        self.headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
            .expect("fixture HTTP response header")
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect("fixture HTTP JSON")
    }
}

fn http(addr: SocketAddr, method: &str, target: &str, headers: &str, body: &str) -> HttpReply {
    assert!(addr.ip().is_loopback());
    let mut stream = TcpStream::connect_timeout(&addr, TIMEOUT).expect("connect fixture loopback");
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
    write!(
        stream,
        "{method} {target} HTTP/1.1\r\nHost: yesko.fixture\r\nConnection: close\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .expect("write fixture HTTP request");
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap_or_else(|err| {
        let route = target.split('?').next().unwrap_or("");
        panic!(
            "read fixture {method} {route}: {err} ({} bytes received)",
            reply.len()
        );
    });
    let (headers, body) = reply.split_once("\r\n\r\n").expect("HTTP response framing");
    HttpReply {
        status: headers.split_whitespace().nth(1).unwrap().parse().unwrap(),
        headers: headers.into(),
        body: body.into(),
    }
}

fn web_mcp(
    addr: SocketAddr,
    token: Option<&str>,
    session: Option<&str>,
    frame: Value,
) -> HttpReply {
    let mut headers = String::from(
        "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n",
    );
    if let Some(token) = token {
        headers.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if let Some(session) = session {
        headers.push_str(&format!(
            "Mcp-Session-Id: {session}\r\nMCP-Protocol-Version: 2025-03-26\r\n"
        ));
    }
    http(addr, "POST", "/mcp", &headers, &frame.to_string())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CohostCheck {
    Profiles,
    ProcessOutput,
    QueuedCommand,
}

#[test]
fn one_daemon_hosts_isolated_local_and_owner_approved_web_profiles() {
    assert_cohosted_profiles(false, CohostCheck::Profiles);
}

#[test]
fn filesystem_root_web_and_private_local_socket_share_one_daemon() {
    assert_cohosted_profiles(true, CohostCheck::Profiles);
}

#[test]
fn public_process_output_remains_available_during_unrelated_command() {
    assert_cohosted_profiles(false, CohostCheck::ProcessOutput);
}

#[test]
fn public_short_command_waits_for_competing_session_without_replay() {
    assert_cohosted_profiles(false, CohostCheck::QueuedCommand);
}

fn assert_cohosted_profiles(filesystem_root: bool, check: CohostCheck) {
    const RESOURCE: &str = "https://yesko.fixture/mcp";
    const REDIRECT: &str = "https://client.fixture/callback";
    // RFC PKCE example values, never used with an external endpoint.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const PUBLIC_MARKER: &str = "cohost public fixture content";
    const PRIVATE_MARKER: &str = "never return this private fixture content";
    let mut fixture = Fixture::new();
    let base = fixture.root.parent().unwrap().to_owned();
    let web_files = base.join("web");
    let web_state = base.join(if filesystem_root {
        ".yesko-web-private"
    } else {
        "web-state"
    });
    let web_root = if filesystem_root {
        Path::new("/")
    } else {
        &web_files
    };
    let capabilities: &[&str] = if filesystem_root {
        &["list_files", "read_file"]
    } else {
        match check {
            CohostCheck::Profiles => &["list_files"],
            CohostCheck::ProcessOutput => &[
                "list_files",
                "process_output",
                "process_sessions",
                "run_command",
                "run_long_command",
                "write_file",
            ],
            CohostCheck::QueuedCommand => &["list_files", "run_command"],
        }
    };
    private_dir(&web_files);
    private_dir(&web_state);
    let public = web_files.join("from-web.txt");
    fs::write(&public, PUBLIC_MARKER).unwrap();
    let config = if filesystem_root {
        let runtime = fixture.socket.parent().unwrap().join(".yesko-web-private");
        private_dir(&runtime);
        fs::write(runtime.join("private-marker.txt"), PRIVATE_MARKER).unwrap();
        fixture.socket = runtime.join("yesko.sock");
        web_state.join("web.json")
    } else {
        base.join("web.json")
    };
    let out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&config)
        .unwrap();
    serde_json::to_writer(
        out,
        &json!({
            "listen": "127.0.0.1:0", "resource": RESOURCE,
            "scope": TOOLS_SCOPE, "root": web_root, "state_dir": web_state,
            "clients": [["fixture-client", REDIRECT]], "capabilities": capabilities
        }),
    )
    .unwrap();
    let (daemon, addr) = fixture.daemon(Some(&config));
    let addr = addr.expect("Web cohost enabled");

    let mut local = Shim::spawn(fixture.shim());
    local.send(initialize("2025-06-18"));
    assert_eq!(local.recv(1)["result"]["protocolVersion"], "2025-06-18");
    local.send(initialized());
    assert_eq!(
        web_mcp(addr, None, None, initialize("2025-03-26")).status,
        401
    );

    let authorize = format!(
        concat!(
            "/authorize?response_type=code&client_id=fixture-client",
            "&redirect_uri=https%3A%2F%2Fclient.fixture%2Fcallback",
            "&resource=https%3A%2F%2Fyesko.fixture%2Fmcp&scope=yesko%3Atools",
            "&state=fixture-state&code_challenge={}&code_challenge_method=S256"
        ),
        CHALLENGE
    );
    assert_eq!(http(addr, "GET", &authorize, "", "").status, 200);
    let pending = owner_pending(&web_state).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].workspace, web_root);
    assert_eq!(pending[0].capabilities, capabilities);
    owner_decide(&web_state, &pending[0].id, true).unwrap();
    let approved = http(addr, "GET", &authorize, "", "");
    assert_eq!(approved.status, 302);
    let code = approved
        .header("Location")
        .strip_prefix(REDIRECT)
        .and_then(|rest| rest.strip_prefix('?'))
        .and_then(|query| query.split('&').find_map(|pair| pair.strip_prefix("code=")))
        .expect("authorized fixture code");
    assert!(!code.is_empty());
    assert!(code
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)));
    let form = format!(
        concat!(
            "grant_type=authorization_code&client_id=fixture-client&code={}",
            "&code_verifier={}&redirect_uri=https%3A%2F%2Fclient.fixture%2Fcallback",
            "&resource=https%3A%2F%2Fyesko.fixture%2Fmcp"
        ),
        code, VERIFIER
    );
    let issued = http(
        addr,
        "POST",
        "/token",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &form,
    );
    assert_eq!(issued.status, 200);
    let payload = issued.json();
    let token = payload["access_token"].as_str().expect("fixture bearer");
    let opened = web_mcp(addr, Some(token), None, initialize("2025-03-26"));
    assert_eq!(opened.status, 200);
    let session = Some(opened.header("Mcp-Session-Id"));
    assert_eq!(
        web_mcp(addr, Some(token), session, initialized()).status,
        202
    );
    let web_list = web_mcp(addr, Some(token), session, tools_list(2));
    assert_eq!(web_list.status, 200);
    assert_eq!(
        tool_names(&web_list.json()),
        capabilities.iter().copied().collect::<BTreeSet<_>>()
    );
    assert_eq!(http(addr, "GET", "/utcp", "", "").status, 401);
    let discovery = http(
        addr,
        "GET",
        "/utcp",
        &format!("Authorization: Bearer {token}\r\n"),
        "",
    );
    assert_eq!(discovery.status, 200);
    let manual = discovery.json();
    let templates = manual["tools"].as_array().unwrap();
    assert_eq!(templates.len(), capabilities.len());
    let tools = web_list.json();
    for name in capabilities {
        let qualified = format!("yesko.{name}");
        let template = templates.iter().find(|t| t["name"] == qualified).unwrap();
        let descriptor = tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["name"] == *name)
            .unwrap();
        assert_eq!(template["inputs"], descriptor["inputSchema"]);
    }
    let list_target = if filesystem_root {
        web_files.as_path()
    } else {
        Path::new(".")
    };
    let listed = web_mcp(
        addr,
        Some(token),
        session,
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "list_files", "arguments": {"path": list_target}}
        }),
    );
    assert_eq!(listed.status, 200);
    let listed = listed.json();
    assert_ne!(listed["result"]["isError"], true);
    let files: Value =
        serde_json::from_str(listed["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(files["entries"][0]["name"], "from-web.txt");

    local.send(tools_list(2));
    let local_list = local.recv(2);
    let local_tools = tool_names(&local_list);
    assert_eq!(
        local_tools,
        BTreeSet::from([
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
        ])
    );

    if check != CohostCheck::Profiles {
        assert_command_contention(
            check,
            addr,
            token,
            session,
            &web_files,
            &fixture,
            daemon.0.id(),
        );
    }

    if filesystem_root {
        let call = |id: u64, name: &str, path: &Path| {
            let reply = web_mcp(
                addr,
                Some(token),
                session,
                json!({
                    "jsonrpc":"2.0", "id":id, "method":"tools/call",
                    "params":{"name":name,"arguments":{"path":path}}
                }),
            );
            assert_eq!(reply.status, 200);
            let message = reply.json();
            assert_eq!(message["id"], id);
            message["result"].clone()
        };
        let read = call(4, "read_file", &public);
        assert_ne!(read["isError"], true);
        let contents: Value =
            serde_json::from_str(read["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(contents["content"], PUBLIC_MARKER);

        let private_dir = fixture.socket.parent().unwrap();
        let private = call(5, "read_file", &private_dir.join("private-marker.txt"));
        assert_eq!(private["isError"], true);
        assert!(!private.to_string().contains(PRIVATE_MARKER));
        let parent = call(6, "list_files", private_dir.parent().unwrap());
        assert_ne!(parent["isError"], true);
        assert!(!parent.to_string().contains(".yesko-web-private"));

        // Invalid parameters are recorded but cannot touch a real compositor.
        local.send(json!({
            "jsonrpc":"2.0", "id":3, "method":"tools/call",
            "params":{"name":"capture_screenshot","arguments":{"invalid_fixture_marker":true}}
        }));
        assert_eq!(local.recv(3)["result"]["isError"], true);
        let activity = yesko_daemon::daemon::activity_snapshot(&fixture.socket, daemon.0.id())
            .expect("same-UID, exact spawned daemon PID");
        assert_eq!(activity["active"], 0);
        assert_eq!(
            activity["toolCalls"],
            json!({"capture_screenshot":1,"list_files":2,"read_file":2})
        );
        assert!(
            yesko_daemon::daemon::activity_snapshot(&fixture.socket, std::process::id()).is_err()
        );
        let receipt = activity.to_string();
        for forbidden in [
            public.to_str().unwrap(),
            PUBLIC_MARKER,
            PRIVATE_MARKER,
            token,
            "fixture-client",
            "invalid_fixture_marker",
        ] {
            assert!(!receipt.contains(forbidden));
        }
    }
}

fn web_tool(
    addr: SocketAddr,
    token: &str,
    session: Option<&str>,
    id: u64,
    name: &str,
    args: Value,
) -> Value {
    let reply = web_mcp(
        addr,
        Some(token),
        session,
        json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": args}
        }),
    );
    assert_eq!(reply.status, 200, "fixture tool {name}: {}", reply.body);
    let frame = reply.json();
    assert_eq!(frame["id"], id);
    frame["result"].clone()
}

fn tool_payload(result: Value) -> Value {
    assert_ne!(result["isError"], true, "fixture tool rejected: {result}");
    serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
}

fn assert_command_contention(
    check: CohostCheck,
    addr: SocketAddr,
    token: &str,
    session: Option<&str>,
    web_files: &Path,
    fixture: &Fixture,
    daemon_pid: u32,
) {
    // Two distinct legacy MCP sessions share a single daemon execution gate.
    // Concurrent calls on one legacy session hit its own 429 guard instead.
    let other = web_mcp(addr, Some(token), None, initialize("2025-03-26"));
    assert_eq!(other.status, 200);
    let other_session = Some(other.header("Mcp-Session-Id"));
    assert_ne!(session, other_session);
    assert_eq!(
        web_mcp(addr, Some(token), other_session, initialized()).status,
        202
    );

    let call = |id, name: &str, args| web_tool(addr, token, session, id, name, args);
    let retained_job = if check == CohostCheck::ProcessOutput {
        // The existing background queue already admits more than one job:
        // neither child may finish until both have entered and we release
        // them. The self-imposed loop budget also bounds unwind cleanup.
        let first = web_files.join("background.first");
        let second = web_files.join("background.second");
        let go = web_files.join("background.release");
        let launch = |id, marker: &Path, output: &str| {
            let job = tool_payload(call(
                id,
                "run_long_command",
                json!({
                    "command":"/usr/bin/sh",
                    "args":[
                        "-c",
                        "printf started > \"$1\"; n=0; while [ ! -f \"$2\" ] && [ \"$n\" -lt 300 ]; do /usr/bin/sleep 0.02; n=$((n+1)); done; [ -f \"$2\" ] || exit 124; printf '%s' \"$3\"",
                        "fixture", marker, &go, output
                    ]
                }),
            ));
            job["id"].as_str().unwrap().to_owned()
        };
        let job_id = launch(80, &first, "retained fixture");
        let other_id = launch(84, &second, "second fixture");
        assert_ne!(job_id, other_id);
        wait_for("both background fixture jobs entered", || {
            (first.is_file() && second.is_file()).then_some(())
        });
        let running = tool_payload(call(85, "process_sessions", json!({})));
        let rows = running["sessions"].as_array().unwrap();
        for expected in [&job_id, &other_id] {
            assert!(
                rows.iter()
                    .any(|row| row["id"] == expected.as_str() && row["running"] == true),
                "expected overlapping background job: {running}"
            );
        }
        assert!(!go.exists());
        fs::write(&go, b"release").unwrap();
        let mut id = 100;
        for (completed_id, expected) in
            [(&job_id, "retained fixture"), (&other_id, "second fixture")]
        {
            wait_for("completed fixture job", || {
                id += 1;
                let page = tool_payload(call(id, "process_output", json!({"id":completed_id})));
                (page["state"] == "completed").then(|| {
                    assert_eq!(page["output"], expected);
                    assert_eq!(page["exitCode"], 0);
                })
            });
        }
        Some(job_id)
    } else {
        None
    };

    let marker = web_files.join("foreground.started");
    let release = web_files.join("foreground.release");
    let once = web_files.join("second.once");
    // The fixture command touches only its private temp directory and has a
    // bounded hard timeout even if an assertion aborts before writing release.
    thread::scope(|scope| {
        let foreground = scope.spawn(|| {
            web_tool(
                addr,
                token,
                other_session,
                80,
                "run_command",
                json!({
                    "command": "/usr/bin/sh",
                    "args": [
                        "-c",
                        "printf started > \"$1\"; while [ ! -f \"$2\" ]; do /usr/bin/sleep 0.02; done; printf released",
                        "fixture", &marker, &release
                    ],
                    "timeoutMs": 6000
                }),
            )
        });
        wait_for("foreground command entry", || {
            marker.is_file().then_some(())
        });
        let observed = if let Some(job_id) = retained_job.as_ref() {
            // Read while the first command is still held, rather than proving
            // only that it works once the unrelated effect has completed.
            let unauthenticated = web_mcp(
                addr,
                None,
                session,
                json!({
                    "jsonrpc": "2.0", "id": 82, "method": "tools/call",
                    "params": {"name":"process_output","arguments":{"id":job_id}}
                }),
            );
            assert_eq!(unauthenticated.status, 401);
            let observed = call(81, "process_output", json!({"id":job_id}));
            let sessions = tool_payload(call(86, "process_sessions", json!({})));
            assert!(sessions["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["id"] == job_id.as_str() && row["state"] == "completed"));
            let blocked = call(
                87,
                "write_file",
                json!({
                    "path":"must-not-exist.txt",
                    "content":"fixture typed mutation"
                }),
            );
            assert_eq!(blocked["isError"], true, "{blocked}");
            assert_eq!(
                blocked["content"][0]["text"], "Yesko execution is busy.",
                "{blocked}"
            );
            assert!(!web_files.join("must-not-exist.txt").exists());
            observed
        } else {
            let (send, recv) = mpsc::sync_channel(1);
            let once_path = &once;
            let call = &call;
            scope.spawn(move || {
                let reply = call(
                    81,
                    "run_command",
                    json!({
                        "command":"/usr/bin/sh",
                        "args":["-c","printf once >> \"$1\"; printf second","fixture",once_path],
                        "timeoutMs":3000
                    }),
                );
                send.send(reply).unwrap();
            });
            // Don't release merely because the client thread exists. Observe
            // the actual second invocation's metadata receipt in the fixture
            // daemon. On the old code Busy returns immediately; allow a brief
            // bounded window for that reply before releasing the first effect.
            wait_for("second command admission", || {
                let snapshot =
                    yesko_daemon::daemon::activity_snapshot(&fixture.socket, daemon_pid).unwrap();
                (snapshot["toolCalls"]["run_command"] == 2).then_some(())
            });
            match recv.recv_timeout(Duration::from_millis(100)) {
                Ok(reply) => {
                    assert!(
                        !once.exists(),
                        "second effect ran before the first released"
                    );
                    reply
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    assert!(
                        !once.exists(),
                        "second effect ran before the first released"
                    );
                    fs::write(&release, b"release").unwrap();
                    recv.recv_timeout(TIMEOUT).unwrap()
                }
                Err(error) => panic!("second fixture command lost its reply: {error}"),
            }
        };
        // Signal the gate holder before asserting the observed response, so a
        // deliberate RED failure cannot leave the fixture blocked.
        fs::write(&release, b"release").unwrap();
        let foreground = tool_payload(foreground.join().unwrap());
        assert_eq!(foreground["code"], 0, "{foreground}");
        assert_eq!(foreground["stdout"], "released");
        let observed = tool_payload(observed);
        if retained_job.is_some() {
            assert_eq!(observed["output"], "retained fixture");
            assert_eq!(observed["exitCode"], 0);
        } else {
            assert_eq!(observed["code"], 0);
            assert_eq!(observed["stdout"], "second");
            assert_eq!(fs::read(&once).unwrap(), b"once");
        }
    });
}

// Wire acceptance for the final 2026-07-28 revision. Keep the legacy tests
// above: the two eras deliberately have different lifecycle and result shapes.
mod modern_local {
    use super::*;

    const MODERN: &str = "2026-07-28";
    const FUTURE: &str = "2099-01-01";
    const VERSION: &str = "io.modelcontextprotocol/protocolVersion";
    const CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

    fn frame(id: u64, method: &str, version: &str, has_capabilities: bool) -> Value {
        let mut metadata = json!({});
        metadata[VERSION] = json!(version);
        if has_capabilities {
            metadata[CAPABILITIES] = json!({});
        }
        json!({
            "jsonrpc": "2.0", "id": id, "method": method,
            "params": { "_meta": metadata }
        })
    }

    fn cacheable(reply: &Value) -> &Value {
        let result = &reply["result"];
        assert_eq!(result["resultType"], "complete", "{reply}");
        assert!(result["ttlMs"].as_u64().is_some(), "{reply}");
        assert!(matches!(
            result["cacheScope"].as_str(),
            Some("private" | "public")
        ));
        result
    }

    fn inline(fixture: &Fixture) -> Command {
        let mut cmd = fixture.command(env!("CARGO_BIN_EXE_Yesko"));
        cmd.args(["mcp", "--root"]).arg(&fixture.root);
        cmd
    }

    fn assert_dual_era(make_client: impl Fn() -> Command) -> Value {
        // The first request on this transport is a tools/list, not a discover
        // or initialize. A discover-only implementation cannot pass.
        let mut modern = Shim::spawn(make_client());
        modern.send(frame(1, "tools/list", MODERN, true));
        let list = modern.recv(1);
        let descriptors = cacheable(&list)["tools"].clone();
        let names = tool_names(&list);
        assert_eq!(
            names,
            yesko_daemon::server::local_tool_ids()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
        );
        for item in ["read_file", "run_command", "chatgpt_agent"] {
            assert!(
                !names.contains(item),
                "unexpected Local profile tool {item}"
            );
        }

        // A second fresh client can discover immediately; its identity or
        // capabilities are not inherited from the first connection.
        let mut probe = Shim::spawn(make_client());
        probe.send(frame(1, "server/discover", MODERN, true));
        let reply = probe.recv(1);
        let discover = cacheable(&reply);
        assert!(discover["supportedVersions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == MODERN));
        assert!(discover["capabilities"]["tools"].is_object());
        if let Some(info) = discover.pointer("/_meta/io.modelcontextprotocol~1serverInfo") {
            assert_eq!(info["name"], "Yesko");
            assert!(info["version"].as_str().is_some_and(|s| !s.is_empty()));
        }

        modern.send(frame(2, "tools/list", MODERN, false));
        assert_eq!(modern.recv(2)["error"]["code"], -32602);
        modern.send(frame(3, "tools/list", FUTURE, true));
        let unsupported = modern.recv(3);
        assert_eq!(unsupported["error"]["code"], -32022);
        assert_eq!(unsupported["error"]["data"]["requested"], FUTURE);
        assert!(unsupported["error"]["data"]["supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == MODERN));

        // ping is legacy-only, not a member of this revision.
        modern.send(frame(4, "ping", MODERN, true));
        assert_eq!(modern.recv(4)["error"]["code"], -32601);
        modern.send(frame(5, "tools/list", MODERN, true));
        assert_eq!(cacheable(&modern.recv(5))["tools"], descriptors);

        // Legacy keeps its own handshake, result format, and tool schemas.
        let mut legacy = Shim::spawn(make_client());
        legacy.send(initialize("2025-06-18"));
        let opened = legacy.recv(1);
        assert_eq!(opened["result"]["protocolVersion"], "2025-06-18");
        assert!(opened["result"].get("resultType").is_none());
        legacy.send(initialized());
        legacy.send(tools_list(2));
        let legacy_tools = legacy.recv(2);
        assert!(legacy_tools["result"].get("resultType").is_none());
        assert_eq!(legacy_tools["result"]["tools"], descriptors);
        legacy.send(json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}));
        assert_eq!(legacy.recv(3)["result"], json!({}));
        descriptors
    }

    #[test]
    fn modern_stdio_has_no_handshake_and_keeps_legacy_unchanged() {
        let fixture = Fixture::new();
        assert_dual_era(|| inline(&fixture));
    }

    #[test]
    fn modern_owner_socket_uses_exactly_the_stdio_local_profile() {
        let fixture = Fixture::new();
        let (_daemon, _) = fixture.daemon(None);
        let standalone = assert_dual_era(|| inline(&fixture));
        let daemon = assert_dual_era(|| fixture.shim());
        assert_eq!(standalone, daemon);
    }
}

mod per_client_roots {
    use super::*;
    use std::{
        net::Shutdown,
        os::unix::{ffi::OsStrExt, fs::symlink, net::UnixStream},
    };

    fn rooted(fixture: &Fixture, root: &Path) -> Command {
        let mut cmd = fixture.shim();
        cmd.arg("--root").arg(root);
        cmd
    }

    fn expected_profile() -> BTreeSet<&'static str> {
        BTreeSet::from([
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
        ])
    }

    fn begin(shim: &mut Shim, protocol: &str) {
        shim.send(initialize(protocol));
        assert_eq!(shim.recv(1)["result"]["protocolVersion"], protocol);
        shim.send(initialized());
    }

    fn replace(path: &Path) {
        // Keep the old inode alive at a different path. The replacement at
        // the same canonical pathname may not inherit the earlier grant.
        fs::rename(path, path.with_extension("old")).unwrap();
        private_dir(path);
    }

    #[test]
    fn two_selected_roots_pin_independent_identities_without_changing_raw_profile() {
        let fixture = Fixture::new();
        let a = fixture.root.join("alpha");
        let b = fixture.root.join("bravo");
        private_dir(&a);
        private_dir(&b);
        let (_daemon, _) = fixture.daemon(None);
        let mut alpha = Shim::spawn(rooted(&fixture, &a));
        let mut bravo = Shim::spawn(rooted(&fixture, &b));
        let mut raw = Shim::spawn(fixture.shim());
        begin(&mut alpha, "2025-06-18");
        begin(&mut bravo, "2025-03-26");
        begin(&mut raw, "2024-11-05");
        // Use the same request IDs on all simultaneous connections.
        for client in [&mut alpha, &mut bravo, &mut raw] {
            client.send(tools_list(2));
        }
        for client in [&alpha, &bravo, &raw] {
            assert_eq!(tool_names(&client.recv(2)), expected_profile());
        }

        replace(&a);
        for client in [&mut alpha, &mut bravo, &mut raw] {
            client.send(tools_list(3));
        }
        assert!(tool_names(&alpha.recv(3)).is_empty());
        assert_eq!(tool_names(&bravo.recv(3)), expected_profile());
        assert_eq!(tool_names(&raw.recv(3)), expected_profile());

        // An explicit new connection may select the new inode, never the
        // existing grant. Replace the second root to check it was also pinned
        // independently rather than silently bound to the configured parent.
        let mut alpha_new = Shim::spawn(rooted(&fixture, &a));
        begin(&mut alpha_new, "2025-06-18");
        replace(&b);
        for client in [&mut alpha, &mut alpha_new, &mut bravo, &mut raw] {
            client.send(tools_list(4));
        }
        assert!(tool_names(&alpha.recv(4)).is_empty());
        assert_eq!(tool_names(&alpha_new.recv(4)), expected_profile());
        assert!(tool_names(&bravo.recv(4)).is_empty());
        assert_eq!(tool_names(&raw.recv(4)), expected_profile());
    }

    fn assert_refused(fixture: &Fixture, root: &Path) {
        let mut cmd = rooted(fixture, root);
        let mut child = Running(
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("start rejected-root shim fixture"),
        );
        // With no input, even an incorrectly accepted root may exit with
        // empty stdout. Probe initialize to distinguish refusal from a quiet
        // connection or accidental fallback to the parent scope.
        let mut input = child.0.stdin.take().unwrap();
        match writeln!(input, "{}", initialize("2025-06-18")) {
            Ok(()) => {}
            Err(error) if closed(&error) => {}
            Err(error) => panic!("unexpected rejected-root probe error: {error}"),
        }
        drop(input);
        let status = wait_for("refused root shim exit", || child.0.try_wait().unwrap());
        assert!(!status.success(), "accepted invalid root: {root:?}");
        let mut stdout = Vec::new();
        child
            .0
            .stdout
            .take()
            .unwrap()
            .read_to_end(&mut stdout)
            .unwrap();
        assert!(
            stdout.is_empty(),
            "denied private preface leaked to MCP stdout"
        );
    }

    #[test]
    fn socket_root_rejects_escape_alias_and_non_directory_without_fallback() {
        let fixture = Fixture::new();
        let a = fixture.root.join("alpha");
        let sibling = fixture.root.with_file_name("root-sibling");
        private_dir(&a);
        private_dir(&sibling);
        let inside_alias = fixture.root.join("inside-alias");
        let outside_alias = fixture.root.join("outside-alias");
        symlink(&a, &inside_alias).unwrap();
        symlink(&sibling, &outside_alias).unwrap();
        private_dir(&a.join("nested"));
        let regular_file = fixture.root.join("regular-file");
        fs::write(&regular_file, b"test fixture, not a directory").unwrap();
        let (_daemon, _) = fixture.daemon(None);
        for invalid in [
            PathBuf::from("alpha"),
            sibling,
            inside_alias.clone(),
            inside_alias.join("nested"),
            outside_alias,
            a.join("../alpha"),
            regular_file,
            fixture.root.join("absent"),
        ] {
            assert_refused(&fixture, &invalid);
        }
        let mut healthy = Shim::spawn(rooted(&fixture, &a));
        begin(&mut healthy, "2025-06-18");
        healthy.send(tools_list(2));
        assert_eq!(tool_names(&healthy.recv(2)), expected_profile());
    }

    fn selection(root: &Path) -> Vec<u8> {
        // Independent wire fixture: verify byte order and handshake framing,
        // rather than calling the implementation's encoder.
        let payload = root.as_os_str().as_bytes();
        let mut frame = b"\0YESKO-LOCAL\x01".to_vec();
        frame.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn raw_recv(stream: &mut BufReader<UnixStream>) -> Option<Value> {
        let mut line = String::new();
        match stream.read_line(&mut line) {
            Ok(0) => None,
            Ok(_) => Some(serde_json::from_str(&line).expect("MCP stdout remains newline JSON")),
            Err(error) if closed(&error) => None,
            Err(error) => panic!("expected bounded MCP reply or intentional shutdown: {error}"),
        }
    }

    fn closed(error: &io::Error) -> bool {
        matches!(
            error.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        )
    }

    fn raw_send(stream: &mut BufReader<UnixStream>, frame: &Value) {
        writeln!(stream.get_mut(), "{frame}").unwrap();
    }

    #[test]
    fn a_second_private_preface_cannot_rebind_an_open_mcp_connection() {
        let fixture = Fixture::new();
        let a = fixture.root.join("alpha");
        let b = fixture.root.join("bravo");
        private_dir(&a);
        private_dir(&b);
        let (_daemon, _) = fixture.daemon(None);
        let mut peer = UnixStream::connect(&fixture.socket).unwrap();
        peer.set_read_timeout(Some(TIMEOUT)).unwrap();
        peer.set_write_timeout(Some(TIMEOUT)).unwrap();
        peer.write_all(&selection(&a)).unwrap();
        let mut admitted = [0u8; 1];
        peer.read_exact(&mut admitted).unwrap();
        assert_eq!(admitted, [1]);
        let mut peer = BufReader::new(peer);
        raw_send(&mut peer, &initialize("2025-06-18"));
        assert_eq!(
            raw_recv(&mut peer).unwrap()["result"]["protocolVersion"],
            "2025-06-18"
        );
        raw_send(&mut peer, &initialized());
        raw_send(&mut peer, &tools_list(2));
        assert_eq!(
            tool_names(&raw_recv(&mut peer).unwrap()),
            expected_profile()
        );
        replace(&a);
        raw_send(&mut peer, &tools_list(3));
        assert!(tool_names(&raw_recv(&mut peer).unwrap()).is_empty());

        let mut second_preface = selection(&b);
        second_preface.push(b'\n');
        writeln!(&mut second_preface, "{}", tools_list(4)).unwrap();
        match peer.get_mut().write_all(&second_preface) {
            Ok(()) => {
                // Shutdown or a normal framing error is safe. If it stays
                // open, the original invalidated root still has no tools.
                let _ = peer.get_mut().shutdown(Shutdown::Write);
                if let Some(first) = raw_recv(&mut peer) {
                    if first["id"] == 4 {
                        assert!(tool_names(&first).is_empty());
                    } else {
                        assert!(first["error"].is_object(), "second preface was accepted");
                        if let Some(list) = raw_recv(&mut peer) {
                            assert_eq!(list["id"], 4);
                            assert!(tool_names(&list).is_empty());
                        }
                    }
                }
            }
            Err(error) if closed(&error) => {}
            Err(error) => panic!("unexpected root-rebind outcome: {error}"),
        }

        let mut healthy = Shim::spawn(rooted(&fixture, &b));
        begin(&mut healthy, "2025-03-26");
        healthy.send(tools_list(2));
        assert_eq!(tool_names(&healthy.recv(2)), expected_profile());
    }
}
