//! Offline smoke tests of the shipped binaries, not of a mocked tool registry.
#![cfg(target_os = "linux")]

use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, DirBuilder, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};
use yesko_daemon::{
    daemon::web_tunnel_route,
    http_policy::TOOLS_SCOPE,
    remote_http::{self, owner_decide, owner_pending, Gateway, WebConfig},
    server::web_capability,
};

const TIMEOUT: Duration = Duration::from_secs(10);
const PROTOCOL: &str = "2025-06-18";
const RESOURCE: &str = "https://yesko.fixture/mcp";
const REDIRECT: &str = "https://client.fixture/callback";
const PUBLIC_MARKER: &str = "ordinary synthetic workspace content";
const PRIVATE_MARKER: &str = "synthetic private content never returned";
const CAPABILITIES: &[&str] = &["list_files", "read_file"];

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Loopback {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for Loopback {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Fixture {
    temp: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    private_state: PathBuf,
    runtime: PathBuf,
    public_config: PathBuf,
    private_config: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::Builder::new()
            .prefix("yk-priv-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .expect("synthetic privately-owned parent");
        let base = temp.path().canonicalize().unwrap();
        let f = Self {
            root: base.join("workspace"),
            state: base.join("web-state"),
            private_state: base.join("secure-state"),
            runtime: base.join("run"),
            public_config: base.join("web.json"),
            private_config: base.join("secure.json"),
            temp,
        };
        for dir in [&f.root, &f.state, &f.private_state, &f.runtime] {
            DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        fs::write(f.root.join("marker.txt"), PUBLIC_MARKER).unwrap();
        fs::write(f.root.join(".env"), PRIVATE_MARKER).unwrap();
        fs::write(f.private_state.join("private-marker.txt"), PRIVATE_MARKER).unwrap();
        symlink(
            f.private_state.join("private-marker.txt"),
            f.root.join("linked-marker.txt"),
        )
        .unwrap();
        f.write_config(&f.private_config, CAPABILITIES);
        Self::write_json(
            &f.public_config,
            json!({
                "listen": "127.0.0.1:19237",
                "resource": RESOURCE,
                "scope": TOOLS_SCOPE,
                "root": f.root,
                "state_dir": f.state,
                "clients": [["test-client", REDIRECT]],
                "capabilities": CAPABILITIES
            }),
        );
        f
    }

    fn write_config(&self, path: &Path, capabilities: &[&str]) {
        Self::write_json(
            path,
            json!({
                "root": self.root,
                "state_dir": self.private_state,
                "capabilities": capabilities
            }),
        );
    }

    fn write_json(path: &Path, body: Value) {
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        serde_json::to_writer(file, &body).unwrap();
    }

    fn command(&self) -> Command {
        // Explicit opt-in for repeating these smoke tests against packaged binaries.
        // Neither the binaries nor any configuration are discovered from a live service.
        let binary = env::var_os("YESKO_QA_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_Yesko")));
        assert!(
            binary.is_absolute(),
            "YESKO_QA_BIN must be an absolute path"
        );
        let mut command = Command::new(binary);
        command
            .env_clear()
            .env("HOME", self.temp.path())
            .env("XDG_STATE_HOME", self.temp.path().join("state"))
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .current_dir(&self.root);
        command
    }

    fn secure_command(&self, path: &Path) -> Command {
        let mut command = self.command();
        command
            .args(["web", "secure-stdio", "--web-config"])
            .arg(path);
        command
    }

    fn public_gateway(&self) -> (Loopback, SocketAddr) {
        // Use the production Web gateway without starting yeskod's independent
        // Local Unix socket, which may be restricted in a test sandbox.
        let gateway = Arc::new(
            Gateway::new_web(WebConfig {
                resource: RESOURCE.to_owned(),
                scope: TOOLS_SCOPE.to_owned(),
                root: self.root.clone(),
                state_dir: self.state.clone(),
                clients: vec![("test-client".to_owned(), REDIRECT.to_owned())],
                capabilities: CAPABILITIES
                    .iter()
                    .map(|id| web_capability(id).unwrap())
                    .collect(),
            })
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                remote_http::serve(listener, gateway, cancel).await.unwrap();
            });
        });
        (
            Loopback {
                stop,
                thread: Some(handle),
            },
            addr,
        )
    }
}

struct PipeClient {
    stdin: ChildStdin,
    child: Running,
    messages: mpsc::Receiver<std::io::Result<String>>,
}

impl PipeClient {
    fn start(mut command: Command) -> Self {
        let mut child = Running(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("start private stdio subprocess"),
        );
        let stdin = child.0.stdin.take().unwrap();
        let stdout = child.0.stdout.take().unwrap();
        let stderr = child.0.stderr.take().unwrap();
        let (tx, messages) = mpsc::sync_channel(8);
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        // A failure message is useful, but do not echo diagnostics or state.
        thread::spawn(move || {
            let _ = std::io::copy(&mut BufReader::new(stderr), &mut std::io::sink());
        });
        Self {
            stdin,
            child,
            messages,
        }
    }

    fn emit(&mut self, frame: &Value) {
        writeln!(self.stdin, "{frame}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn request(&mut self, frame: Value) -> Value {
        self.emit(&frame);
        let raw = self
            .messages
            .recv_timeout(TIMEOUT)
            .expect("bounded stdio response")
            .expect("read MCP response");
        let response: Value = serde_json::from_str(&raw).expect("JSON-RPC-only stdout");
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["id"], frame["id"]);
        response
    }

    fn initialize(&mut self) {
        let reply = self.request(init());
        assert_eq!(reply["result"]["protocolVersion"], PROTOCOL, "{reply}");
        assert_eq!(reply["result"]["serverInfo"]["name"], "Yesko");
        self.emit(&initialized());
    }

    fn no_open_sockets(&self) {
        let fd_path = format!("/proc/{}/fd", self.child.0.id());
        assert!(fs::read_dir(fd_path).unwrap().all(|entry| {
            let fd = fs::read_link(entry.unwrap().path()).unwrap();
            !fd.to_string_lossy().starts_with("socket:[")
        }));
    }
}

fn rpc(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn init() -> Value {
    rpc(
        1,
        "initialize",
        json!({
            "protocolVersion":PROTOCOL,
            "clientInfo":{"name":"stdio-qa","version":"1"},
            "capabilities":{}
        }),
    )
}

fn initialized() -> Value {
    json!({"jsonrpc":"2.0","method":"notifications/initialized"})
}

fn list() -> Value {
    rpc(2, "tools/list", json!({}))
}

fn call(id: u64, name: &str, arguments: Value) -> Value {
    rpc(id, "tools/call", json!({"name":name,"arguments":arguments}))
}

fn descriptors(reply: &Value) -> BTreeMap<String, Value> {
    let items = reply["result"]["tools"]
        .as_array()
        .expect("tools/list result");
    let map: BTreeMap<_, _> = items
        .iter()
        .map(|item| (item["name"].as_str().unwrap().to_owned(), item.clone()))
        .collect();
    assert_eq!(map.len(), items.len(), "unique tool IDs");
    map
}

fn content(reply: &Value) -> Value {
    assert_ne!(reply["result"]["isError"], true, "{reply}");
    serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

fn denied(reply: &Value) {
    assert!(
        reply["result"]["isError"] == true || reply["error"].is_object(),
        "expected rejection"
    );
    assert!(!reply.to_string().contains(PRIVATE_MARKER));
}

#[test]
fn private_stdio_uses_only_the_owner_workspace_and_capabilities() {
    let fixture = Fixture::new();
    let before = fs::read(&fixture.private_config).unwrap();
    let mut private = PipeClient::start(fixture.secure_command(&fixture.private_config));
    assert_eq!(private.request(list())["error"]["code"], -32002);
    private.initialize();
    let tools = descriptors(&private.request(list()));
    assert_eq!(
        tools.keys().map(String::as_str).collect::<Vec<_>>(),
        CAPABILITIES
    );
    for tool in tools.values() {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
    }
    let listed = content(&private.request(call(3, "list_files", json!({"path":"."}))));
    assert!(listed["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["name"] == "marker.txt"));
    assert!(!listed.to_string().contains(".env"));
    let read = content(&private.request(call(4, "read_file", json!({"path":"marker.txt"}))));
    assert_eq!(read["content"], PUBLIC_MARKER);
    for (n, path) in [
        fixture.root.join(".env"),
        fixture.root.join("linked-marker.txt"),
        fixture.private_state.join("private-marker.txt"),
    ]
    .into_iter()
    .enumerate()
    {
        denied(&private.request(call(5 + n as u64, "read_file", json!({"path":path}))));
    }
    denied(&private.request(call(
        8,
        "write_file",
        json!({"path":"should-not-exist.txt","content":"disabled"}),
    )));
    assert!(!fixture.root.join("should-not-exist.txt").exists());
    private.no_open_sockets();
    assert_eq!(fs::read_dir(&fixture.runtime).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&fixture.state).unwrap().count(), 0);
    assert_eq!(fs::read(&fixture.private_config).unwrap(), before);
}

fn startup_rejected(mut command: Command) {
    let mut child = Running(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + TIMEOUT;
    let exit = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "invalid private server did not exit"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert!(
        !exit.success(),
        "invalid private server configuration accepted"
    );
    let mut stdout = String::new();
    child
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    assert!(stdout.is_empty(), "startup error entered the MCP wire");
}

#[test]
fn private_stdio_rejects_implicit_or_unsafe_owner_configuration() {
    let fixture = Fixture::new();
    let mut missing = fixture.command();
    missing.args(["web", "secure-stdio"]);
    startup_rejected(missing);
    startup_rejected(fixture.secure_command(Path::new("web.json")));
    assert!(web_tunnel_route(&fixture.public_config).is_ok());
    assert!(web_tunnel_route(&fixture.private_config).is_err());
    startup_rejected(fixture.secure_command(&fixture.public_config));
    let mut extra = fixture.secure_command(&fixture.private_config);
    extra.args(["--listen", "127.0.0.1:0"]);
    startup_rejected(extra);
    let alias = fixture.temp.path().join("alias.json");
    symlink(&fixture.private_config, &alias).unwrap();
    startup_rejected(fixture.secure_command(&alias));
    let second_name = fixture.temp.path().join("second-name.json");
    fs::hard_link(&fixture.private_config, &second_name).unwrap();
    startup_rejected(fixture.secure_command(&fixture.private_config));
    fs::remove_file(second_name).unwrap();
    let workspace_config = fixture.root.join("embedded-web.json");
    fixture.write_config(&workspace_config, CAPABILITIES);
    startup_rejected(fixture.secure_command(&workspace_config));
    let nested_state = fixture.root.join("nested-state");
    DirBuilder::new().mode(0o700).create(&nested_state).unwrap();
    let overlaps = fixture.temp.path().join("overlap.json");
    Fixture::write_json(
        &overlaps,
        json!({"root":fixture.root,"state_dir":nested_state,"capabilities":CAPABILITIES}),
    );
    startup_rejected(fixture.secure_command(&overlaps));
    let shared_parent = fixture.temp.path().join("shared-config");
    DirBuilder::new()
        .mode(0o750)
        .create(&shared_parent)
        .unwrap();
    fs::set_permissions(&shared_parent, fs::Permissions::from_mode(0o750)).unwrap();
    let shared_config = shared_parent.join("web.json");
    fixture.write_config(&shared_config, CAPABILITIES);
    startup_rejected(fixture.secure_command(&shared_config));

    let mut inherited_credential = fixture.secure_command(&fixture.private_config);
    inherited_credential.env("CONTROL_PLANE_API_KEY", "synthetic-invalid-key");
    startup_rejected(inherited_credential);

    fs::set_permissions(&fixture.private_config, fs::Permissions::from_mode(0o644)).unwrap();
    startup_rejected(fixture.secure_command(&fixture.private_config));
    for (name, caps) in [
        ("empty", &[][..]),
        ("duplicate", &["list_files", "list_files"][..]),
        ("unknown", &["desktop_snapshot"][..]),
        ("unisolated-click", &["desktop_click"][..]),
        ("unisolated-drag", &["desktop_drag"][..]),
        ("unisolated-keyboard", &["desktop_keyboard"][..]),
        ("unisolated-blender", &["Blender"][..]),
        ("unisolated-messenger", &["Messenger"][..]),
        ("unisolated-process", &["list_files", "run_command"][..]),
        ("isolated-search-not-supported", &["search_start"][..]),
    ] {
        let config = fixture.temp.path().join(format!("{name}.json"));
        fixture.write_config(&config, caps);
        startup_rejected(fixture.secure_command(&config));
    }
}

#[test]
fn local_stdio_exposes_twelve_desktop_tools_and_two_private_app_groups() {
    let fixture = Fixture::new();
    let mut command = fixture.command();
    command.args(["mcp", "--root"]).arg(&fixture.root);
    let mut local = PipeClient::start(command);
    local.initialize();
    let tools = descriptors(&local.request(list()));
    assert_eq!(
        tools.keys().map(String::as_str).collect::<BTreeSet<_>>(),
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
            "window_action"
        ])
    );
}

struct HttpReply {
    status: u16,
    headers: String,
    body: String,
}

impl HttpReply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then(|| value.trim()))
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect("synthetic response JSON")
    }
}

fn http(addr: SocketAddr, method: &str, path: &str, headers: &str, body: &str) -> HttpReply {
    assert!(addr.ip().is_loopback());
    let mut conn = TcpStream::connect_timeout(&addr, TIMEOUT).unwrap();
    conn.set_read_timeout(Some(TIMEOUT)).unwrap();
    conn.set_write_timeout(Some(TIMEOUT)).unwrap();
    write!(
        conn,
        "{method} {path} HTTP/1.1\r\nHost: yesko.fixture\r\nConnection: close\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut raw = String::new();
    conn.read_to_string(&mut raw).unwrap();
    let (headers, body) = raw.split_once("\r\n\r\n").unwrap();
    HttpReply {
        status: headers.split_whitespace().nth(1).unwrap().parse().unwrap(),
        headers: headers.to_owned(),
        body: body.to_owned(),
    }
}

fn public_mcp(addr: SocketAddr, token: Option<&str>, sid: Option<&str>, frame: Value) -> HttpReply {
    let mut headers =
        "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n"
            .to_owned();
    if let Some(token) = token {
        headers.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if let Some(sid) = sid {
        headers.push_str(&format!(
            "Mcp-Session-Id: {sid}\r\nMCP-Protocol-Version: {PROTOCOL}\r\n"
        ));
    }
    http(addr, "POST", "/mcp", &headers, &frame.to_string())
}

fn approve_fixture(addr: SocketAddr, state: &Path) -> String {
    // RFC 7636 public example only. Neither this value nor the token minted by
    // this isolated daemon can be used against a real user or provider.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let path = format!(
        concat!(
            "/authorize?response_type=code&client_id=test-client",
            "&redirect_uri=https%3A%2F%2Fclient.fixture%2Fcallback",
            "&resource=https%3A%2F%2Fyesko.fixture%2Fmcp&scope=yesko%3Atools",
            "&state=stdio-qa&code_challenge={}&code_challenge_method=S256",
        ),
        CHALLENGE
    );
    assert_eq!(http(addr, "GET", &path, "", "").status, 200);
    let requests = owner_pending(state).unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].capabilities, CAPABILITIES);
    owner_decide(state, &requests[0].id, true).unwrap();
    let approved = http(addr, "GET", &path, "", "");
    assert_eq!(approved.status, 302);
    let code = approved
        .header("Location")
        .and_then(|url| url.strip_prefix(REDIRECT))
        .and_then(|query| query.strip_prefix('?'))
        .and_then(|query| query.split('&').find_map(|pair| pair.strip_prefix("code=")))
        .expect("fixture consent code");
    let agreed = format!(
        concat!(
            "grant_type=authorization_code&client_id=test-client&code={}",
            "&code_verifier={}&redirect_uri=https%3A%2F%2Fclient.fixture%2Fcallback",
            "&resource=https%3A%2F%2Fyesko.fixture%2Fmcp",
        ),
        code, VERIFIER
    );
    let issued = http(
        addr,
        "POST",
        "/token",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &agreed,
    );
    assert_eq!(issued.status, 200);
    issued.json()["access_token"].as_str().unwrap().to_owned()
}

#[test]
fn public_oauth_stays_required_and_uses_the_same_enabled_web_schemas() {
    let fixture = Fixture::new();
    let (_running, addr) = fixture.public_gateway();
    let anonymous = public_mcp(addr, None, None, init());
    assert_eq!(anonymous.status, 401);
    assert!(anonymous
        .header("WWW-Authenticate")
        .unwrap()
        .starts_with("Bearer "));
    let mut private = PipeClient::start(fixture.secure_command(&fixture.private_config));
    private.initialize();
    let private_list = descriptors(&private.request(list()));

    let token = approve_fixture(addr, &fixture.state);
    let opened = public_mcp(addr, Some(&token), None, init());
    assert_eq!(opened.status, 200);
    let sid = opened.header("Mcp-Session-Id").unwrap();
    assert_eq!(
        public_mcp(addr, Some(&token), Some(sid), initialized()).status,
        202
    );
    let public_list = public_mcp(addr, Some(&token), Some(sid), list());
    assert_eq!(public_list.status, 200);
    assert_eq!(private_list, descriptors(&public_list.json()));
    let round_trip = call(3, "list_files", json!({"path":"."}));
    let public_call = public_mcp(addr, Some(&token), Some(sid), round_trip.clone());
    assert_eq!(public_call.status, 200);
    let public_entries = content(&public_call.json())["entries"].clone();
    let private_entries = content(&private.request(round_trip))["entries"].clone();
    assert_eq!(private_entries, public_entries);
    assert_eq!(public_mcp(addr, None, Some(sid), list()).status, 401);
}
