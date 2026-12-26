use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Cursor, Read, Write},
    net::{SocketAddr, TcpStream},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
const RESOURCE: &str = "https://fixture.example/mcp";
const REDIRECT: &str = "https://client.fixture/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct Response {
    status: u16,
    headers: String,
    body: String,
}
impl Response {
    fn header(&self, key: &str) -> Option<&str> {
        self.headers.lines().find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v.trim())
        })
    }
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
}
fn request(addr: SocketAddr, method: &str, target: &str, headers: &str, body: &str) -> Response {
    request_with_host(addr, "fixture.example", method, target, headers, body)
}
fn request_with_host(
    addr: SocketAddr,
    host: &str,
    method: &str,
    target: &str,
    headers: &str,
    body: &str,
) -> Response {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    write!(s,"{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{headers}Content-Length: {}\r\n\r\n{body}",body.len()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (headers, body) = out.split_once("\r\n\r\n").unwrap();
    Response {
        status: headers.split_whitespace().nth(1).unwrap().parse().unwrap(),
        headers: headers.into(),
        body: body.into(),
    }
}
fn list_only_fixture() -> (tempfile::TempDir, std::path::PathBuf, Running, SocketAddr) {
    use std::{fs, os::unix::fs::DirBuilderExt};
    let fixture = tempfile::tempdir_in("/tmp").unwrap();
    let root = fixture.path().join("workspace");
    let state = fixture.path().join("state");
    fs::create_dir(&root).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let mut server = web_command();
    server
        .args(["serve", "--root"])
        .arg(&root)
        .arg("--state-dir")
        .arg(&state)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--resource",
            RESOURCE,
            "--scope",
            yesko_daemon::http_policy::TOOLS_SCOPE,
            "--client",
            "a=https://client.fixture/callback",
            "--capability",
            "list_files",
            "--loopback-only",
        ]);
    let (server, addr) = start_command(server);
    (fixture, state, server, addr)
}

#[test]
fn anonymous_mcp_discovery_get_and_post_return_oauth_challenge() {
    let (_fixture, state, _server, addr) = list_only_fixture();
    for method in ["GET", "HEAD", "POST"] {
        let response = request(addr, method, "/mcp", "", "");
        assert_eq!(response.status, 401, "{method} did not advertise OAuth");
        assert!(response.header("www-authenticate").is_some_and(|v|
            v.contains("resource_metadata=\"https://fixture.example/.well-known/oauth-protected-resource/mcp\"")));
    }
    assert_eq!(
        request(
            addr,
            "GET",
            "/mcp",
            "Origin: https://foreign.example\r\n",
            ""
        )
        .status,
        403
    );
    assert_eq!(
        request_with_host(addr, "wrong.example", "GET", "/mcp", "", "").status,
        403
    );

    let auth_code = code(&approve(
        addr,
        &state,
        &authorize("discovery", "a"),
        "--allow",
    ));
    let issued = token(addr, &auth_code, "a", VERIFIER).json();
    let auth = format!(
        "Authorization: Bearer {}\r\n",
        issued["access_token"].as_str().unwrap()
    );
    let authenticated_get = request(addr, "GET", "/mcp", &auth, "");
    assert_eq!(authenticated_get.status, 405);
    assert_eq!(authenticated_get.header("allow"), Some("POST"));
    let headers = format!("{auth}Content-Type: application/json\r\n");
    assert_eq!(
        request(addr, "POST", "/mcp", &headers, &init().to_string()).status,
        406
    );
}

#[test]
fn legacy_http_uses_the_negotiated_version_when_the_header_is_omitted() {
    let (_fixture, state, _server, addr) = list_only_fixture();
    let auth_code = code(&approve(
        addr,
        &state,
        &authorize("legacy-negotiation", "a"),
        "--allow",
    ));
    let issued = token(addr, &auth_code, "a", VERIFIER).json();
    let access = issued["access_token"].as_str().unwrap();
    let mut initialize = init();
    initialize["params"]["protocolVersion"] = json!("2025-06-18");
    let initialized = mcp(addr, access, None, initialize);
    assert_eq!(initialized.status, 200);
    assert_eq!(
        initialized.json()["result"]["protocolVersion"],
        "2025-06-18"
    );
    let sid = initialized.header("mcp-session-id").unwrap();
    let headers = format!(
        "Authorization: Bearer {access}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMcp-Session-Id: {sid}\r\n"
    );
    let notify = json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string();
    let admitted = request(addr, "POST", "/mcp", &headers, &notify);
    assert_eq!(admitted.status, 202, "{}", admitted.body);

    let list = rpc(2, "tools/list", json!({})).to_string();
    let explicit_mismatch = format!("{headers}MCP-Protocol-Version: 2025-03-26\r\n");
    let rejected = request(addr, "POST", "/mcp", &explicit_mismatch, &list);
    assert_eq!(rejected.status, 400);
    assert_eq!(rejected.json()["error"], "protocol_version_mismatch");

    let listed = request(addr, "POST", "/mcp", &headers, &list);
    assert_eq!(listed.status, 200);
    let listed = listed.json();
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "list_files");
}

#[test]
fn listener_authority_is_exact_without_loosening_web_auth() {
    use std::{fs, os::unix::fs::DirBuilderExt};
    let fixture = tempfile::tempdir_in("/tmp").unwrap();
    let root = fixture.path().join("workspace");
    let state = fixture.path().join("state");
    fs::create_dir(&root).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let (_server, addr) = start(&root, &state);
    let bound_host = addr.to_string();
    let metadata = "/.well-known/oauth-protected-resource/mcp";
    assert_eq!(
        request_with_host(addr, &bound_host, "GET", metadata, "", "").status,
        200
    );
    assert_eq!(request(addr, "GET", metadata, "", "").status, 200);
    let wire = "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n";
    let init = init();
    let body = init.to_string();
    assert_eq!(
        request_with_host(addr, &bound_host, "POST", "/mcp", wire, &body).status,
        401
    );
    assert_eq!(
        request_with_host(addr, &bound_host, "GET", "/utcp", "", "").status,
        401
    );
    let code = code(&approve(
        addr,
        &state,
        &authorize("exact-loopback", "a"),
        "--allow",
    ));
    let issue = token(addr, &code, "a", VERIFIER).json();
    let access = issue["access_token"].as_str().unwrap();
    let auth = format!("Authorization: Bearer {access}\r\n");
    let headers = format!("{wire}{auth}");
    let legacy = request_with_host(addr, &bound_host, "POST", "/mcp", &headers, &body);
    assert_eq!(legacy.status, 200);
    assert_eq!(legacy.json()["result"]["protocolVersion"], "2025-03-26");
    assert!(legacy.header("mcp-session-id").is_some());
    assert_eq!(
        request_with_host(addr, &bound_host, "GET", "/utcp", &auth, "").status,
        200
    );
    let origin = format!("{headers}Origin: https://fixture.example\r\n");
    assert_eq!(
        request_with_host(addr, &bound_host, "POST", "/mcp", &origin, &body).status,
        403
    );
    let wrong = if addr.port() == 18790 {
        "127.0.0.1:18791"
    } else {
        "127.0.0.1:18790"
    };
    assert_eq!(
        request_with_host(addr, wrong, "POST", "/mcp", &headers, &body).status,
        403
    );
    assert_eq!(
        request_with_host(addr, wrong, "GET", metadata, "", "").status,
        403
    );
}

fn form(fields: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().copied())
        .finish()
}
fn authorize(state: &str, client: &str) -> String {
    format!(
        "/authorize?{}",
        form(&[
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", REDIRECT),
            ("resource", RESOURCE),
            ("scope", yesko_daemon::http_policy::TOOLS_SCOPE),
            ("state", state),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256")
        ])
    )
}
fn token(addr: SocketAddr, code: &str, client: &str, verifier: &str) -> Response {
    token_with_secret(addr, code, client, verifier, None)
}
fn token_with_secret(
    addr: SocketAddr,
    code: &str,
    client: &str,
    verifier: &str,
    secret: Option<&str>,
) -> Response {
    let mut fields = vec![
        ("grant_type", "authorization_code"),
        ("client_id", client),
        ("code", code),
        ("code_verifier", verifier),
        ("redirect_uri", REDIRECT),
        ("resource", RESOURCE),
    ];
    fields.extend(secret.map(|secret| ("client_secret", secret)));
    request(
        addr,
        "POST",
        "/token",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &form(&fields),
    )
}

#[test]
fn filesystem_root_keeps_private_state_out_of_workspace_tools() {
    use std::{fs, os::unix::fs::DirBuilderExt, path::Path};
    let fixture = tempfile::tempdir().unwrap();
    let state = fixture.path().join(".yesko-web-private");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    yesko_core::auth::private_paths::atomic_write_private(
        &state.join("web-client-secrets.json"),
        br#"{"a":{"secret":"fixture-client-secret","expires_at":0}}"#,
    )
    .unwrap();
    fs::write(state.join("internal.txt"), "visible-test-marker").unwrap();
    fs::write(fixture.path().join("public.txt"), "visible-test-marker").unwrap();

    let (_running, addr) = start(Path::new("/"), &state);
    let issued_code = code(&approve(addr, &state, &authorize("root", "a"), "--allow"));
    assert_eq!(token(addr, &issued_code, "a", VERIFIER).status, 400);
    assert_eq!(
        token_with_secret(addr, &issued_code, "a", VERIFIER, Some("incorrect")).status,
        400
    );
    let token = token_with_secret(
        addr,
        &issued_code,
        "a",
        VERIFIER,
        Some("fixture-client-secret"),
    );
    assert_eq!(token.status, 200);
    let token = token.json();
    let access = token["access_token"].as_str().unwrap();
    let initialized = mcp(addr, access, None, init());
    let sid = initialized.header("mcp-session-id").unwrap();
    assert_eq!(
        mcp(
            addr,
            access,
            Some(sid),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .status,
        202
    );
    let call = |id, name, args| {
        mcp(
            addr,
            access,
            Some(sid),
            rpc(id, "tools/call", json!({"name": name, "arguments": args})),
        )
        .json()["result"]
            .clone()
    };
    let payload = |result: Value| -> Value {
        assert_ne!(result["isError"], true, "{result}");
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
    };
    assert_eq!(
        call(2, "read_file", json!({"path": state.join("internal.txt")}))["isError"],
        true
    );
    assert_eq!(
        call(
            3,
            "search_start",
            json!({"directory": state, "pattern":"visible-test-marker"})
        )["isError"],
        true
    );
    assert_ne!(
        call(
            4,
            "write_file",
            json!({"path": fixture.path().join("written.txt"), "content":"test"})
        )["isError"],
        true
    );
    assert_eq!(
        payload(call(
            5,
            "read_file",
            json!({"path": fixture.path().join("written.txt")})
        ))["content"],
        "test"
    );
    assert!(state.join("backups").is_dir());
    let started = payload(call(
        6,
        "search_start",
        json!({"directory":fixture.path(),"pattern":"visible-test-marker","fileGlob":"**/*"}),
    ));
    let limit = Instant::now() + Duration::from_secs(3);
    for index in 7.. {
        let found = payload(call(index, "search_results", json!({"id":started["id"]})));
        if found["running"] == false {
            let matches = found["results"].as_array().unwrap();
            assert_eq!(matches.len(), 1, "{found}");
            assert!(matches[0]["path"]
                .as_str()
                .unwrap()
                .ends_with("/public.txt"));
            break;
        }
        assert!(Instant::now() < limit);
        std::thread::sleep(Duration::from_millis(20));
    }
}
fn mcp(addr: SocketAddr, token: &str, sid: Option<&str>, body: Value) -> Response {
    let headers=format!("Authorization: Bearer {token}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\n{}",sid.map(|v|format!("Mcp-Session-Id: {v}\r\nMCP-Protocol-Version: 2025-03-26\r\n")).unwrap_or_default());
    request(addr, "POST", "/mcp", &headers, &body.to_string())
}
fn rpc(id: u32, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}
fn init() -> Value {
    rpc(
        1,
        "initialize",
        json!({"protocolVersion":"2025-03-26","clientInfo":{"name":"fixture","version":"1"},"capabilities":{}}),
    )
}
fn owner(state: &std::path::Path, args: &[&str]) -> Value {
    let out = web_command()
        .args(args)
        .arg("--state-dir")
        .arg(state)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}
fn approve(addr: SocketAddr, state: &std::path::Path, query: &str, decision: &str) -> Response {
    let pending = request(addr, "GET", query, "", "");
    assert_eq!(pending.status, 200);
    assert!(!pending.body.contains("access_token"));
    let records = owner(state, &["pending"]);
    let id = records.as_array().unwrap().last().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    owner(state, &["decide", "--request", &id, decision]);
    request(addr, "GET", query, "", "")
}
fn command(root: &std::path::Path, state: &std::path::Path, listen: &str) -> Command {
    let mut cmd = web_command();
    cmd.args(["serve", "--root"])
        .arg(root)
        .arg("--state-dir")
        .arg(state)
        .args([
            "--listen",
            listen,
            "--resource",
            RESOURCE,
            "--scope",
            yesko_daemon::http_policy::TOOLS_SCOPE,
            "--client",
            "a=https://client.fixture/callback",
            "--client",
            "b=https://client.fixture/callback",
            "--capability",
            "capture_screenshot",
            "--capability",
            "list_files",
            "--capability",
            "read_file",
            "--capability",
            "search_start",
            "--capability",
            "search_results",
            "--capability",
            "list_searches",
            "--capability",
            "write_file",
            "--capability",
            "run_command",
            "--capability",
            "run_long_command",
            "--capability",
            "process_output",
            "--capability",
            "process_start",
            "--capability",
            "process_input",
            "--capability",
            "process_sessions",
            "--capability",
            "process_stop",
            "--loopback-only",
        ]);
    cmd
}
fn start(root: &std::path::Path, state: &std::path::Path) -> (Running, SocketAddr) {
    start_command(command(root, state, "127.0.0.1:0"))
}
fn start_command(mut command: Command) -> (Running, SocketAddr) {
    let mut child = Running(
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (send, recv) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
        let _ = send.send(line);
    });
    let line = recv
        .recv_timeout(Duration::from_secs(5))
        .expect("bounded startup receipt");
    let addr = line
        .trim()
        .strip_prefix("LISTEN ")
        .expect("startup failed")
        .parse()
        .unwrap();
    (child, addr)
}
fn rejected_launch(mut cmd: Command) {
    let mut child = Running(
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(!status.success());
            return;
        }
        assert!(
            Instant::now() < deadline,
            "unsafe launch did not fail closed"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}
fn code(r: &Response) -> String {
    assert_eq!(r.status, 302);
    url::Url::parse(r.header("location").unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned()
}
#[test]
fn executable_full_oauth_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("fixture.txt"), "web lifecycle proof").unwrap();
    let state = tmp.path().join("state");
    std::fs::DirBuilder::new().create(&state).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (child, addr) = start(&root, &state);
    rejected_launch(command(&root, &state, "127.0.0.1:0"));
    let meta = request(
        addr,
        "GET",
        "/.well-known/oauth-protected-resource/mcp",
        "",
        "",
    );
    assert_eq!(meta.json()["resource"], RESOURCE);
    assert_eq!(
        meta.json()["authorization_servers"][0],
        "https://fixture.example"
    );
    let asmeta = request(
        addr,
        "GET",
        "/.well-known/oauth-authorization-server",
        "",
        "",
    );
    assert_eq!(asmeta.json()["code_challenge_methods_supported"][0], "S256");
    assert!(asmeta.json().get("registration_endpoint").is_none());
    assert_eq!(
        request(
            addr,
            "POST",
            "/register",
            "Content-Type: application/json\r\n",
            "{}"
        )
        .status,
        404
    );
    let bad = authorize("bad", "a").replace("client.fixture", "evil.fixture");
    assert_eq!(request(addr, "GET", &bad, "", "").status, 400);
    let denied = approve(addr, &state, &authorize("deny", "a"), "--deny");
    assert_eq!(denied.status, 302);
    assert!(denied
        .header("location")
        .unwrap()
        .contains("error=access_denied"));
    let query = authorize("allow-a", "a");
    let waiting = request(addr, "GET", &query, "", "");
    assert_eq!(waiting.status, 200);
    assert!(waiting.header("location").is_none());
    let records = owner(&state, &["pending"]);
    let id = records.as_array().unwrap().last().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    owner(&state, &["decide", "--request", &id, "--allow"]);
    let duplicate = web_command()
        .args(["decide", "--request", &id, "--deny", "--state-dir"])
        .arg(&state)
        .output()
        .unwrap();
    assert!(!duplicate.status.success());
    let changed = request(addr, "GET", &authorize("other-state", "a"), "", "");
    assert_eq!(changed.status, 200);
    assert!(changed.header("location").is_none());
    let first = request(addr, "GET", &query, "", "");
    let acode = code(&first);
    assert!(first.header("location").unwrap().contains("state=allow-a"));
    assert_eq!(request(addr, "GET", &query, "", "").status, 200);
    assert_eq!(token(addr, &acode, "a", &"x".repeat(43)).status, 400);
    let issued = token(addr, &acode, "a", VERIFIER);
    assert_eq!(issued.status, 200);
    assert!(issued.json().get("refresh_token").is_none());
    let at = issued.json()["access_token"].as_str().unwrap().to_owned();
    assert_eq!(token(addr, &acode, "a", VERIFIER).status, 400);
    let bcode = code(&approve(
        addr,
        &state,
        &authorize("allow-b", "b"),
        "--allow",
    ));
    let bt = token(addr, &bcode, "b", VERIFIER).json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let initialized = mcp(addr, &at, None, init());
    assert_eq!(initialized.status, 200);
    let sid = initialized.header("mcp-session-id").unwrap();
    assert_eq!(
        mcp(
            addr,
            &bt,
            Some(sid),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .status,
        403
    );
    assert_eq!(
        mcp(
            addr,
            &at,
            Some(sid),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .status,
        202
    );
    let read = mcp(
        addr,
        &at,
        Some(sid),
        rpc(
            2,
            "tools/call",
            json!({"name":"read_file","arguments":{"path":"fixture.txt"}}),
        ),
    );
    assert_eq!(read.status, 200);
    assert!(read.body.contains("web lifecycle proof"));
    let call = |id, name, args| {
        mcp(
            addr,
            &at,
            Some(sid),
            rpc(id, "tools/call", json!({"name":name,"arguments":args})),
        )
    };
    let payload = |reply: Response| -> Value {
        assert_eq!(reply.status, 200);
        let json = reply.json();
        serde_json::from_str(
            json["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_else(|| panic!("missing tool payload: {json}")),
        )
        .unwrap()
    };
    let tools = mcp(addr, &at, Some(sid), rpc(3, "tools/list", json!({}))).json();
    let advertised = tools["result"]["tools"].as_array().unwrap();
    let screenshot = advertised
        .iter()
        .find(|tool| tool["name"] == "capture_screenshot")
        .unwrap();
    assert_eq!(
        screenshot,
        &yesko_core::contract::mcp::tools()["capture_screenshot"]
    );
    assert!(
        !advertised.iter().any(|tool| tool["name"] == "desktop_zoom"),
        "screenshot approval does not also grant desktop_zoom"
    );
    let ungranted_zoom = call(999, "desktop_zoom", json!({"x":0,"y":0}));
    assert_eq!(ungranted_zoom.status, 200);
    assert_eq!(ungranted_zoom.json()["result"]["isError"], true);
    assert_eq!(
        ungranted_zoom.json()["result"]["content"][0]["text"],
        "Request cancelled or permission required."
    );
    let invalid_capture = call(
        0,
        "capture_screenshot",
        json!({"target":{"kind":"region","x":0,"y":0,"width":0,"height":1}}),
    );
    assert_eq!(invalid_capture.status, 200);
    assert_eq!(
        invalid_capture.json()["result"]["content"][0]["text"],
        "Invalid tool arguments."
    );
    assert!(
        advertised
            .iter()
            .any(|tool| tool["name"] == "write_file"
                && tool["annotations"]["destructiveHint"] == true)
    );
    assert!(!advertised.iter().any(|tool| tool["name"] == "delete_file"));
    let content = "\u{1}".repeat(262_144);
    let wrote = call(
        4,
        "write_file",
        json!({"path":"large.fixture","content":content}),
    );
    assert_eq!(wrote.status, 200);
    assert_eq!(
        wrote.json()["result"]["content"][0]["text"],
        "Wrote 262144 bytes to large.fixture."
    );
    assert_eq!(
        std::fs::read(root.join("large.fixture")).unwrap(),
        content.as_bytes()
    );
    assert!(state.join("backups").is_dir());
    assert_eq!(
        call(5, "delete_file", json!({"path":"large.fixture"})).json()["result"]["isError"],
        true
    );
    assert!(root.join("large.fixture").exists());
    let ran = payload(call(
        6,
        "run_command",
        json!({
            "command": "/usr/bin/printf", "args": ["%s", "literal $HOME"]
        }),
    ));
    assert_eq!(ran, json!({"code":0, "stdout":"literal $HOME"}));
    assert_eq!(
        call(
            14,
            "run_command",
            json!({"command":"/usr/bin/printf","cwd":".."})
        )
        .json()["result"]["isError"],
        true
    );
    let job_args = json!({
        "command": "/usr/bin/printf", "args": ["%s", "job result"], "requestId": "lifecycle-job"
    });
    let job = payload(call(7, "run_long_command", job_args.clone()));
    assert!(job["id"].as_str().unwrap().starts_with("yesko-p-"));
    let job_replayed = payload(call(8, "run_long_command", job_args));
    assert_eq!(job_replayed["id"], job["id"]);
    assert_eq!(job_replayed["reused"], true);
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut job_request_id = 1000;
    loop {
        let output = payload(call(
            job_request_id,
            "process_output",
            json!({"id":job["id"]}),
        ));
        job_request_id += 1;
        if output["state"] == "completed" {
            assert_eq!(output["output"], "job result");
            assert_eq!(output["exitCode"], 0);
            break;
        }
        assert!(Instant::now() < deadline, "job did not finish: {output}");
        std::thread::sleep(Duration::from_millis(20));
    }
    let interactive = payload(call(10, "process_start", json!({"command":"/usr/bin/cat"})));
    let process_args = json!({"id":interactive["id"]});
    assert_eq!(interactive["running"], true);
    assert_eq!(
        payload(call(
            11,
            "process_input",
            json!({
                "id":interactive["id"], "input":"yesko interactive fixture"
            })
        ))["accepted"],
        true
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let output = payload(call(job_request_id, "process_output", process_args.clone()));
        job_request_id += 1;
        if output["output"]
            .as_str()
            .unwrap()
            .contains("yesko interactive fixture")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "process output did not arrive: {output}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let sessions = payload(call(12, "process_sessions", json!({})));
    assert!(sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["id"] == interactive["id"] && row["running"] == true));
    assert_eq!(
        payload(call(13, "process_stop", process_args))["stopped"],
        true
    );
    assert_eq!(
        call(20, "search_stop", json!({"id":"ud-s-0000000000000000"})).json()["result"]["isError"],
        true
    );
    let started = payload(call(
        21,
        "search_start",
        json!({"directory":".","pattern":"lifecycle"}),
    ));
    let id = started["id"].as_str().unwrap();
    assert!(id.starts_with("yesko-s-"));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut request_id = 22;
    let results = loop {
        let page = payload(call(request_id, "search_results", json!({"id":id})));
        request_id += 1;
        if page["running"] == false {
            break page;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(15));
    };
    assert_eq!(results["results"][0]["text"], "web lifecycle proof");
    assert_eq!(results["exitCode"], "0");
    std::fs::write(
        state.join("search/security-policy.json"),
        json!({"allowedDirectories": [&root], "blockedCommands":["printf"]}).to_string(),
    )
    .unwrap();
    assert_eq!(
        call(
            15,
            "run_command",
            json!({"command":"/usr/bin/printf", "args":["blocked"]})
        )
        .json()["result"]["isError"],
        true
    );
    assert_eq!(
        payload(call(request_id, "list_searches", json!({})))["searches"][0],
        json!({"id":id,"state":"succeeded","resultCount":1})
    );
    // Reopen the same Web store and verify the retained page.
    let packet = [
        init(),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        rpc(
            2,
            "tools/call",
            json!({"name":"search_results","arguments":{"id":id}}),
        ),
    ]
    .map(|message| format!("{message}\n"))
    .concat();
    let mut local = Vec::new();
    let registry = yesko_daemon::server::build_web_registry(
        yesko_daemon::server::ServerConfig::new(&root, state.join("search")),
    )
    .unwrap();
    yesko_daemon::dispatch::serve(Cursor::new(packet), &mut local, &registry).unwrap();
    let reply: Value =
        serde_json::from_str(String::from_utf8(local).unwrap().lines().last().unwrap()).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(reply["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap(),
        results
    );
    assert_eq!(
        request(
            addr,
            "POST",
            "/revoke",
            "Content-Type: application/x-www-form-urlencoded\r\n",
            &form(&[("client_id", "b"), ("token", &at)])
        )
        .status,
        200
    );
    assert_eq!(
        mcp(addr, &at, Some(sid), rpc(9, "tools/list", json!({}))).status,
        200
    );
    let revoke = request(
        addr,
        "POST",
        "/revoke",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &form(&[("client_id", "a"), ("token", &at)]),
    );
    assert_eq!(revoke.status, 200);
    assert_eq!(
        mcp(addr, &at, Some(sid), rpc(3, "tools/list", json!({}))).status,
        401
    );

    drop(child);
    let issuer = std::fs::read_to_string(state.join("web-issuer.json")).unwrap();
    assert!(!issuer.contains(&at));
    assert!(!issuer.contains(&bt));
    let persisted: Value = serde_json::from_str(&issuer).unwrap();
    assert!(persisted["refresh"].as_array().unwrap().is_empty());
    assert_eq!(
        std::fs::metadata(state.join("web-issuer.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let (again, addr2) = start(&root, &state);
    assert_eq!(mcp(addr2, &at, None, init()).status, 401);
    assert_eq!(mcp(addr2, &bt, None, init()).status, 200);
    drop(again);
    let other = tmp.path().join("other");
    std::fs::create_dir(&other).unwrap();
    rejected_launch(command(&other, &state, "127.0.0.1:0"));
    rejected_launch(command(&root, &state, "0.0.0.0:0"));
    std::fs::rename(&root, tmp.path().join("old-root")).unwrap();
    std::fs::create_dir(&root).unwrap();
    rejected_launch(command(&root, &state, "127.0.0.1:0"));
}

#[test]
fn utcp_discovery_is_authenticated_and_matches_the_web_registry() {
    use std::{fs, os::unix::fs::DirBuilderExt};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("workspace");
    let state = tmp.path().join("state");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("utcp.txt"), "UTCP shared backend fixture").unwrap();
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let (_running, addr) = start(&root, &state);

    let anonymous = request(addr, "GET", "/utcp", "", "");
    assert_eq!(anonymous.status, 401);
    assert!(anonymous
        .header("www-authenticate")
        .is_some_and(|h| h.contains("oauth-protected-resource/mcp")));

    let auth_code = code(&approve(addr, &state, &authorize("utcp", "a"), "--allow"));
    let issued = token(addr, &auth_code, "a", VERIFIER);
    assert_eq!(issued.status, 200);
    let issued = issued.json();
    let access = issued["access_token"].as_str().unwrap();
    let auth = format!("Authorization: Bearer {access}\r\n");
    let denied_origin = format!("{auth}Origin: https://fixture.example\r\n");
    assert_eq!(
        request(addr, "GET", "/utcp", &denied_origin, "").status,
        403
    );
    let bad_method = request(addr, "POST", "/utcp", &auth, "");
    assert_eq!(bad_method.status, 405);
    assert_eq!(bad_method.header("allow"), Some("GET"));

    let discovery = request(addr, "GET", "/utcp", &auth, "");
    assert_eq!(discovery.status, 200);
    assert_eq!(discovery.header("cache-control"), Some("no-store"));
    assert!(!discovery.body.contains(access));
    let manual = discovery.json();
    assert_eq!(manual["manual_version"], "1.0.0");
    assert_eq!(manual["utcp_version"], "1.0.1");
    let manifest = manual["tools"].as_array().unwrap();

    let initialized = mcp(addr, access, None, init());
    assert_eq!(initialized.status, 200);
    let sid = initialized.header("mcp-session-id").unwrap();
    assert_eq!(
        mcp(
            addr,
            access,
            Some(sid),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .status,
        202
    );
    let listed = mcp(addr, access, Some(sid), rpc(2, "tools/list", json!({}))).json();
    let advertised = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(manifest.len(), advertised.len());
    for descriptor in advertised {
        let id = descriptor["name"].as_str().unwrap();
        let name = format!("yesko.{id}");
        let tool = manifest
            .iter()
            .find(|tool| tool["name"].as_str() == Some(name.as_str()))
            .unwrap_or_else(|| panic!("missing approved tool {id}"));
        assert_eq!(tool["inputs"], descriptor["inputSchema"]);
        let route = &tool["tool_call_template"];
        assert_eq!(route["call_template_type"], "mcp");
        let remote = &route["config"]["mcpServers"]["yesko"];
        assert_eq!(remote["transport"], "http");
        assert_eq!(remote["url"], RESOURCE);
        assert_eq!(
            remote["headers"]["Authorization"],
            "Bearer ${YESKO_WEB_ACCESS_TOKEN}"
        );
    }
    assert!(!manifest
        .iter()
        .any(|tool| tool["name"] == "yesko.delete_file"));
    assert!(!manifest
        .iter()
        .any(|tool| tool["name"] == "yesko.desktop_snapshot"));

    let read = mcp(
        addr,
        access,
        Some(sid),
        rpc(
            3,
            "tools/call",
            json!({"name":"read_file","arguments":{"path":"utcp.txt"}}),
        ),
    );
    assert_eq!(read.status, 200);
    assert!(read.body.contains("UTCP shared backend fixture"));

    let revoke = request(
        addr,
        "POST",
        "/revoke",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &form(&[("token", access), ("client_id", "a")]),
    );
    assert_eq!(revoke.status, 200);
    assert_eq!(request(addr, "GET", "/utcp", &auth, "").status, 401);
}

mod modern_web {
    use super::*;

    const MODERN: &str = "2026-07-28";
    const FUTURE: &str = "2099-01-01";
    const VERSION: &str = "io.modelcontextprotocol/protocolVersion";
    const CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

    fn frame(id: u32, method: &str, version: &str, mut params: Value, complete: bool) -> Value {
        let mut metadata = json!({});
        metadata[VERSION] = json!(version);
        if complete {
            metadata[CAPABILITIES] = json!({});
        }
        params["_meta"] = metadata;
        rpc(id, method, params)
    }

    fn post(
        addr: SocketAddr,
        token: Option<&str>,
        version: &str,
        method: &str,
        name: Option<&str>,
        body: &Value,
    ) -> Response {
        let mut headers = format!(
            "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
             Mcp-Protocol-Version: {version}\r\nMcp-Method: {method}\r\n"
        );
        if let Some(token) = token {
            headers.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if let Some(name) = name {
            headers.push_str(&format!("Mcp-Name: {name}\r\n"));
        }
        // Never pass Mcp-Session-Id on a modern request.
        request(addr, "POST", "/mcp", &headers, &body.to_string())
    }

    fn reply(response: &Response, id: u32) -> Value {
        // Yesko uses JSON for the short synchronous methods in this fixture.
        // The general Streamable HTTP spec also permits request-scoped SSE.
        assert!(response
            .header("content-type")
            .is_some_and(|t| t.split(';').next() == Some("application/json")));
        let body = response.json();
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["id"], id);
        body
    }

    fn completed(response: Response, id: u32) -> Value {
        assert_eq!(response.status, 200);
        assert!(response.header("mcp-session-id").is_none());
        let message = reply(&response, id);
        let result = &message["result"];
        assert_eq!(result["resultType"], "complete", "{message}");
        result.clone()
    }

    fn cacheable(result: &Value) {
        assert!(result["ttlMs"].as_u64().is_some());
        assert!(matches!(
            result["cacheScope"].as_str(),
            Some("public" | "private")
        ));
    }

    fn rejected(response: Response, status: u16, id: u32, error: i32) -> Value {
        assert_eq!(response.status, status);
        assert!(response.header("mcp-session-id").is_none());
        let message = reply(&response, id);
        assert_eq!(message["error"]["code"], error);
        message
    }

    #[test]
    fn modern_http_is_stateless_scoped_and_preserves_legacy_on_the_same_endpoint() {
        use std::{fs, os::unix::fs::DirBuilderExt};
        let fixture = tempfile::tempdir_in("/tmp").unwrap();
        let root = fixture.path().join("workspace");
        let state = fixture.path().join("state");
        fs::create_dir(&root).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        let text = "modern fixture marker, workspace only";
        fs::write(root.join("modern-fixture.txt"), text).unwrap();
        let (_running, addr) = start(&root, &state);
        let list = frame(1, "tools/list", MODERN, json!({}), true);
        let anonymous = post(addr, None, MODERN, "tools/list", None, &list);
        assert_eq!(anonymous.status, 401);
        assert!(anonymous.header("mcp-session-id").is_none());

        let code_a = code(&approve(
            addr,
            &state,
            &authorize("modern-a", "a"),
            "--allow",
        ));
        let issued_a = token(addr, &code_a, "a", VERIFIER);
        assert_eq!(issued_a.status, 200);
        let grant_a = issued_a.json();
        let access_a = grant_a["access_token"].as_str().unwrap();
        let a = Some(access_a);
        // No initialize, discovery, or session ID is needed to list tools.
        let first = post(addr, a, MODERN, "tools/list", None, &list);
        assert_eq!(first.header("cache-control"), Some("no-store"));
        let tools = completed(first, 1);
        cacheable(&tools);
        assert_eq!(
            tools["cacheScope"], "private",
            "authenticated Yesko catalog"
        );
        let names: Vec<_> = tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"read_file"));
        assert!(names.contains(&"list_files"));
        for name in ["desktop_snapshot", "delete_file", "chatgpt_agent"] {
            assert!(!names.contains(&name), "unexpected Web fixture tool {name}");
        }
        let unavailable = frame(
            100,
            "tools/call",
            MODERN,
            json!({"name":"delete_file","arguments":{"path":"modern-fixture.txt"}}),
            true,
        );
        rejected(
            post(
                addr,
                a,
                MODERN,
                "tools/call",
                Some("delete_file"),
                &unavailable,
            ),
            400,
            100,
            -32602,
        );
        assert_eq!(
            fs::read_to_string(root.join("modern-fixture.txt")).unwrap(),
            text
        );

        // Independent HTTP requests and a second authorization context do not
        // inherit metadata from earlier requests. Same fixture grants give
        // the same deterministic catalog.
        let code_b = code(&approve(
            addr,
            &state,
            &authorize("modern-b", "b"),
            "--allow",
        ));
        let issued_b = token(addr, &code_b, "b", VERIFIER);
        assert_eq!(issued_b.status, 200);
        let grant_b = issued_b.json();
        let b = Some(grant_b["access_token"].as_str().unwrap());
        let discover = frame(2, "server/discover", MODERN, json!({}), true);
        let found = completed(post(addr, b, MODERN, "server/discover", None, &discover), 2);
        cacheable(&found);
        assert!(found["supportedVersions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == MODERN));
        assert!(found["capabilities"]["tools"].is_object());
        let other = frame(3, "tools/list", MODERN, json!({}), true);
        assert_eq!(
            completed(post(addr, b, MODERN, "tools/list", None, &other), 3)["tools"],
            tools["tools"]
        );

        let incomplete = frame(4, "tools/list", MODERN, json!({}), false);
        rejected(
            post(addr, a, MODERN, "tools/list", None, &incomplete),
            400,
            4,
            -32602,
        );
        let incompatible = frame(5, "tools/list", FUTURE, json!({}), true);
        let error = rejected(
            post(addr, a, FUTURE, "tools/list", None, &incompatible),
            400,
            5,
            -32022,
        );
        assert_eq!(error["error"]["data"]["requested"], FUTURE);
        assert!(error["error"]["data"]["supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == MODERN));
        let mismatched = frame(6, "tools/list", MODERN, json!({}), true);
        rejected(
            post(addr, a, MODERN, "server/discover", None, &mismatched),
            400,
            6,
            -32020,
        );
        let old_ping = frame(7, "ping", MODERN, json!({}), true);
        rejected(
            post(addr, a, MODERN, "ping", None, &old_ping),
            404,
            7,
            -32601,
        );

        let read = json!({"name": "read_file", "arguments": {"path": "modern-fixture.txt"}});
        let no_name = frame(8, "tools/call", MODERN, read.clone(), true);
        rejected(
            post(addr, a, MODERN, "tools/call", None, &no_name),
            400,
            8,
            -32020,
        );
        let call = frame(9, "tools/call", MODERN, read, true);
        let read = completed(
            post(addr, a, MODERN, "tools/call", Some("read_file"), &call),
            9,
        );
        assert_ne!(read["isError"], true);
        assert!(read.to_string().contains(text));

        // Same Web process, unchanged legacy wire representation.
        let legacy = mcp(addr, access_a, None, init());
        assert_eq!(legacy.status, 200);
        let legacy_body = legacy.json();
        assert_eq!(legacy_body["result"]["protocolVersion"], "2025-03-26");
        assert!(legacy_body["result"].get("resultType").is_none());
        let sid = Some(legacy.header("mcp-session-id").unwrap());
        let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        assert_eq!(mcp(addr, access_a, sid, ready).status, 202);
        let old_tools = mcp(addr, access_a, sid, rpc(10, "tools/list", json!({}))).json();
        assert_eq!(old_tools["result"]["tools"], tools["tools"]);
        assert!(old_tools["result"].get("resultType").is_none());

        let revoked = request(
            addr,
            "POST",
            "/revoke",
            "Content-Type: application/x-www-form-urlencoded\r\n",
            &form(&[("token", access_a), ("client_id", "a")]),
        );
        assert_eq!(revoked.status, 200);
        let after = frame(11, "tools/list", MODERN, json!({}), true);
        assert_eq!(
            post(addr, a, MODERN, "tools/list", None, &after).status,
            401
        );
        // This checks per-request bearer admission, not merely transport liveness.
        assert_eq!(
            completed(post(addr, b, MODERN, "tools/list", None, &after), 11)["tools"],
            tools["tools"]
        );
    }
}

const CLAUDE_CALLBACK: &str = "https://claude.ai/api/mcp/auth_callback";
const REGISTRATION_METADATA: &str = "/.well-known/oauth-authorization-server";

fn start_claude_pairing(root: &std::path::Path, state: &std::path::Path) -> (Running, SocketAddr) {
    let mut cmd = web_command();
    cmd.args(["serve", "--root"])
        .arg(root)
        .arg("--state-dir")
        .arg(state)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--resource",
            RESOURCE,
            "--scope",
            yesko_daemon::http_policy::TOOLS_SCOPE,
            "--client",
            "existing-claude=https://claude.ai/api/mcp/auth_callback",
            "--capability",
            "list_files",
            "--loopback-only",
        ]);
    start_command(cmd)
}

fn claude_workspace() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    use std::{fs, os::unix::fs::DirBuilderExt};
    let tmp = tempfile::tempdir_in("/tmp").unwrap();
    let root = tmp.path().join("workspace");
    let state = tmp.path().join("state");
    fs::create_dir(&root).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    fs::write(root.join("claude-pairing-fixture.txt"), b"fixture").unwrap();
    (tmp, root, state)
}

fn register_claude(addr: SocketAddr, callback: &str) -> Response {
    register_claude_with_grants(addr, callback, &["authorization_code"])
}

fn register_claude_with_grants(addr: SocketAddr, callback: &str, grants: &[&str]) -> Response {
    request(
        addr,
        "POST",
        "/register",
        "Content-Type: application/json\r\n",
        &json!({
            "client_name": "Claude fixture",
            "redirect_uris": [callback],
            "token_endpoint_auth_method": "none",
            "grant_types": grants,
            "response_types": ["code"]
        })
        .to_string(),
    )
}

#[test]
fn claude_registration_is_only_advertised_and_available_while_armed() {
    let (_tmp, root, state) = claude_workspace();
    let (_server, addr) = start_claude_pairing(&root, &state);
    let metadata = request(addr, "GET", REGISTRATION_METADATA, "", "");
    assert_eq!(metadata.status, 200);
    assert!(metadata.json().get("registration_endpoint").is_none());
    let closed = register_claude(addr, CLAUDE_CALLBACK);
    assert_eq!(closed.status, 403);
    assert!(closed.json().get("client_id").is_none());
    let _pairing = yesko_daemon::remote_http::owner_arm_pairing(&state).unwrap();
    let armed = request(addr, "GET", REGISTRATION_METADATA, "", "");
    assert_eq!(armed.status, 200);
    assert_eq!(
        armed.json()["registration_endpoint"],
        "https://fixture.example/register"
    );
}

#[test]
fn preconfigured_claude_client_keeps_the_original_local_approval() {
    let (_tmp, root, state) = claude_workspace();
    let (_server, addr) = start_claude_pairing(&root, &state);
    let client_id = "existing-claude";
    let accepted = approve(addr, &state, &claude_authorization(client_id), "--allow");
    let issued = claude_token(addr, client_id, &code(&accepted), VERIFIER);
    assert_eq!(issued.status, 200);
    assert!(issued.json().get("refresh_token").is_none());
}

#[test]
fn armed_registration_does_not_accept_an_unconfigured_redirect() {
    let (_tmp, root, state) = claude_workspace();
    let (_server, addr) = start_claude_pairing(&root, &state);
    let _pairing = yesko_daemon::remote_http::owner_arm_pairing(&state).unwrap();
    let rejected = register_claude(addr, "https://fixture.example/unconfigured");
    assert_eq!(rejected.status, 400);
    assert!(rejected.json().get("client_id").is_none());
}

fn claude_authorization(client_id: &str) -> String {
    format!(
        "/authorize?{}",
        form(&[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", CLAUDE_CALLBACK),
            ("resource", RESOURCE),
            ("scope", yesko_daemon::http_policy::TOOLS_SCOPE),
            ("state", "fixture-oauth-state"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
        ])
    )
}

fn claude_token(addr: SocketAddr, client_id: &str, code: &str, verifier: &str) -> Response {
    request(
        addr,
        "POST",
        "/token",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("code_verifier", verifier),
            ("redirect_uri", CLAUDE_CALLBACK),
            ("resource", RESOURCE),
        ]),
    )
}

fn claude_list_only(addr: SocketAddr, token: &str) {
    let init = mcp(addr, token, None, init());
    assert_eq!(init.status, 200);
    let sid = init.header("mcp-session-id");
    assert!(sid.is_some());
    let ready = mcp(
        addr,
        token,
        sid,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    );
    assert_eq!(ready.status, 202);
    let list = mcp(addr, token, sid, rpc(2, "tools/list", json!({})));
    assert_eq!(list.status, 200);
    let list = list.json();
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["list_files"]);
    let call = mcp(
        addr,
        token,
        sid,
        rpc(
            3,
            "tools/call",
            json!({"name": "list_files", "arguments": {"path": "."}}),
        ),
    );
    assert_eq!(call.status, 200);
    let call = call.json();
    assert_ne!(call["result"]["isError"], true);
    let payload: Value =
        serde_json::from_str(call["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["entries"][0]["name"], "claude-pairing-fixture.txt");
}

// Consent HTML is a browser-facing contract. Read its real form rather than
// hard-coding backend request IDs or duplicating its route/field naming.
struct PairingForm<'a> {
    action: &'a str,
    hidden: Vec<(&'a str, &'a str)>,
    password_field: &'a str,
    cookie: Option<&'a str>,
}

fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    tag.split_ascii_whitespace().find_map(|piece| {
        let (key, value) = piece.split_once('=')?;
        (key == name).then(|| value.trim_matches(['"', '\'']))
    })
}

fn read_pairing_form(page: &Response) -> PairingForm<'_> {
    let (_, form) = page.body.split_once("<form ").unwrap();
    let (tag, fields) = form.split_once('>').unwrap();
    let (fields, _) = fields.split_once("</form>").unwrap();
    assert!(attribute(tag, "method")
        .unwrap()
        .eq_ignore_ascii_case("post"));
    let action = attribute(tag, "action").unwrap();
    assert_eq!(action, "/pairing/authorize");
    let mut hidden = Vec::new();
    let mut password_field = None;
    for input in fields.split("<input ").skip(1) {
        let (input, _) = input.split_once('>').unwrap();
        match attribute(input, "type") {
            Some("hidden") => hidden.push((
                attribute(input, "name").unwrap(),
                attribute(input, "value").unwrap(),
            )),
            Some("password") => {
                assert!(password_field.is_none());
                password_field = attribute(input, "name");
            }
            _ => {}
        }
    }
    assert!(!hidden.is_empty());
    PairingForm {
        action,
        hidden,
        password_field: password_field.unwrap(),
        cookie: page.header("set-cookie").and_then(|v| v.split(';').next()),
    }
}

fn post_claude_pairing(
    addr: SocketAddr,
    page: &PairingForm<'_>,
    pairing_code: &str,
    origin: &str,
) -> Response {
    let mut headers =
        format!("Content-Type: application/x-www-form-urlencoded\r\nOrigin: {origin}\r\n");
    if let Some(cookie) = page.cookie {
        headers.push_str(&format!("Cookie: {cookie}\r\n"));
    }
    let mut fields = page.hidden.clone();
    fields.push((page.password_field, pairing_code));
    request(addr, "POST", page.action, &headers, &form(&fields))
}

#[test]
fn one_use_claude_pairing_reaches_only_the_configured_read_tool() {
    use yesko_daemon::remote_http::{owner_arm_pairing, owner_pairing_active};

    let (_tmp, root, state) = claude_workspace();
    let (_server, addr) = start_claude_pairing(&root, &state);
    let pairing = owner_arm_pairing(&state).unwrap();
    assert!(owner_pairing_active(&state, &pairing).unwrap());
    let registered = register_claude(addr, CLAUDE_CALLBACK);
    assert_eq!(registered.status, 201);
    let registration = registered.json();
    assert_eq!(registration["redirect_uris"], json!([CLAUDE_CALLBACK]));
    let client_id = registration["client_id"].as_str().unwrap();
    assert!(!client_id.is_empty() && client_id != "existing-claude");

    let waiting = request(addr, "GET", &claude_authorization(client_id), "", "");
    assert_eq!(waiting.status, 200);
    assert!(waiting.header("location").is_none());
    assert!(!waiting.body.contains(pairing.code.as_str()));
    assert!(waiting
        .header("cache-control")
        .unwrap()
        .contains("no-store"));
    assert!(waiting
        .header("content-security-policy")
        .unwrap()
        .contains("form-action 'self'"));
    assert_eq!(waiting.header("referrer-policy"), Some("strict-origin"));
    let page = read_pairing_form(&waiting);

    let blocked_origin = post_claude_pairing(addr, &page, &pairing.code, "https://other.fixture");
    assert_eq!(blocked_origin.status, 403);
    assert!(blocked_origin.header("location").is_none());
    let wrong_code = if pairing.code.starts_with('0') {
        "1".repeat(pairing.code.len())
    } else {
        "0".repeat(pairing.code.len())
    };
    let mistaken = post_claude_pairing(addr, &page, &wrong_code, "https://fixture.example");
    assert!((400..500).contains(&mistaken.status));
    assert!(mistaken.header("location").is_none());
    assert!(owner_pairing_active(&state, &pairing).unwrap());

    let approved = post_claude_pairing(addr, &page, &pairing.code, "https://fixture.example");
    assert_eq!(approved.status, 303);
    let redirect = url::Url::parse(approved.header("location").unwrap()).unwrap();
    let authorization_code = redirect
        .query_pairs()
        .find(|(name, _)| name == "code")
        .unwrap()
        .1
        .into_owned();
    assert_eq!(redirect.origin().ascii_serialization(), "https://claude.ai");
    assert_eq!(redirect.path(), "/api/mcp/auth_callback");
    assert!(redirect
        .query_pairs()
        .any(|(name, value)| name == "state" && value == "fixture-oauth-state"));
    let used = post_claude_pairing(addr, &page, &pairing.code, "https://fixture.example");
    assert!((400..500).contains(&used.status));
    assert!(used.header("location").is_none());
    assert!(!owner_pairing_active(&state, &pairing).unwrap());
    let closed_metadata = request(addr, "GET", REGISTRATION_METADATA, "", "");
    assert_eq!(closed_metadata.status, 200);
    assert!(closed_metadata
        .json()
        .get("registration_endpoint")
        .is_none());

    assert_eq!(
        claude_token(addr, client_id, &authorization_code, &"x".repeat(43)).status,
        400
    );
    let issued = claude_token(addr, client_id, &authorization_code, VERIFIER);
    assert_eq!(issued.status, 200);
    let tokens = issued.json();
    // No rotation was requested for this registration. It is access-only.
    assert_eq!(tokens["expires_in"], 300);
    assert!(tokens.get("refresh_token").is_none());
    let access_token = tokens["access_token"].as_str().unwrap();
    assert!(!access_token.is_empty());
    assert_eq!(
        claude_token(addr, client_id, &authorization_code, VERIFIER).status,
        400
    );
    claude_list_only(addr, access_token);
}

fn claude_refresh(addr: SocketAddr, client_id: &str, refresh: &str) -> Response {
    request(
        addr,
        "POST",
        "/token",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &form(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", refresh),
            ("resource", RESOURCE),
        ]),
    )
}

#[test]
fn public_claude_refresh_replay_after_restart_revokes_the_paired_family() {
    use yesko_daemon::remote_http::{owner_arm_pairing, owner_pairing_active};

    let (_tmp, root, state) = claude_workspace();
    let (server, addr) = start_claude_pairing(&root, &state);
    let pairing = owner_arm_pairing(&state).unwrap();
    let registration = register_claude_with_grants(
        addr,
        CLAUDE_CALLBACK,
        &["authorization_code", "refresh_token"],
    );
    assert_eq!(registration.status, 201);
    let registration = registration.json();
    assert_eq!(registration["token_endpoint_auth_method"], "none");
    assert_eq!(
        registration["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    let client_id = registration["client_id"].as_str().unwrap();
    let waiting = request(addr, "GET", &claude_authorization(client_id), "", "");
    assert_eq!(waiting.status, 200);
    let approved = post_claude_pairing(
        addr,
        &read_pairing_form(&waiting),
        &pairing.code,
        "https://fixture.example",
    );
    assert_eq!(approved.status, 303);
    let redirect = url::Url::parse(approved.header("location").unwrap()).unwrap();
    let code = redirect
        .query_pairs()
        .find(|(name, _)| name == "code")
        .unwrap()
        .1;
    assert!(!owner_pairing_active(&state, &pairing).unwrap());

    let first = claude_token(addr, client_id, &code, VERIFIER);
    assert_eq!(first.status, 200);
    let first = first.json();
    let old_refresh = first["refresh_token"].as_str().unwrap();
    let old_access = first["access_token"].as_str().unwrap();
    let renewed = claude_refresh(addr, client_id, old_refresh);
    assert_eq!(renewed.status, 200);
    let renewed = renewed.json();
    let new_refresh = renewed["refresh_token"].as_str().unwrap();
    let new_access = renewed["access_token"].as_str().unwrap();
    // No token values are printed even if a comparison fails.
    assert!(old_refresh != new_refresh && old_access != new_access);
    claude_list_only(addr, new_access);

    drop(server);
    let (_server, addr) = start_claude_pairing(&root, &state);
    claude_list_only(addr, new_access);
    let replayed = claude_refresh(addr, client_id, old_refresh);
    assert_eq!(replayed.status, 400);
    assert_eq!(replayed.json()["error"], "invalid_grant");
    assert_eq!(mcp(addr, old_access, None, init()).status, 401);
    assert_eq!(mcp(addr, new_access, None, init()).status, 401);
    let revoked = claude_refresh(addr, client_id, new_refresh);
    assert_eq!(revoked.status, 400);
    assert_eq!(revoked.json()["error"], "invalid_grant");
}

fn web_command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_Yesko"));
    cmd.arg("web");
    cmd
}
