use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use yesko_auth::{
    grants::{AuthMethod, Client, Config, OAuth},
    session::{Capability, Effect},
};
use yesko_mcp::http_policy::TOOLS_SCOPE;
use yesko_mcp::remote_http::*;
const RESOURCE: &str = "https://fixture.example/mcp";
const REDIRECT: &str = "https://client.fixture/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn issue(o: &mut OAuth, id: &str) -> String {
    issue_at(o, id, now())
}
fn issue_at(o: &mut OAuth, id: &str, n: u64) -> String {
    o.register(
        Client {
            client_id: id.into(),
            client_secret: None,
            redirect_uris: vec![REDIRECT.into()],
            token_endpoint_auth_method: AuthMethod::None,
            grant_types: vec!["authorization_code".into()],
            extra: Default::default(),
        },
        n,
    )
    .unwrap();
    let code = o
        .authorize(
            id,
            REDIRECT,
            CHALLENGE,
            Some(RESOURCE),
            &[TOOLS_SCOPE],
            n,
            |_| true,
        )
        .unwrap();
    o.exchange_code(id, None, &code, VERIFIER, REDIRECT, Some(RESOURCE), n)
        .unwrap()
        .access_token
}
struct Response {
    status: u16,
    headers: String,
    body: String,
}
impl Response {
    fn sid(&self) -> String {
        self.headers
            .lines()
            .find_map(|l| {
                l.split_once(':')
                    .filter(|(k, _)| k.eq_ignore_ascii_case("mcp-session-id"))
                    .map(|(_, v)| v.trim().to_string())
            })
            .unwrap()
    }
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
}
fn raw(
    addr: std::net::SocketAddr,
    token: &str,
    sid: Option<&str>,
    body: &str,
    extra: &str,
) -> Response {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(s,"POST /mcp HTTP/1.1\r\nHost: fixture.example\r\nAuthorization: Bearer {token}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nConnection: close\r\n{}{}Content-Length: {}\r\n\r\n",sid.map(|v|format!("Mcp-Session-Id: {v}\r\nMCP-Protocol-Version: 2025-03-26\r\n")).unwrap_or_default(),extra,body.len()).unwrap();
    if body.len() <= yesko_mcp::http_policy::MAX_BODY {
        s.write_all(body.as_bytes()).unwrap();
    }
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (headers, body) = out.split_once("\r\n\r\n").unwrap();
    Response {
        status: headers.split_whitespace().nth(1).unwrap().parse().unwrap(),
        headers: headers.into(),
        body: body.into(),
    }
}
fn rpc(id: u32, method: &str, params: Value) -> String {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}).to_string()
}
fn initialize() -> String {
    rpc(
        1,
        "initialize",
        json!({"protocolVersion":"2025-03-26","clientInfo":{"name":"socket-fixture","version":"1"},"capabilities":{}}),
    )
}
#[test]
fn real_loopback_oauth_session_read_and_revoke() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("fixture.txt"), "socket proof").unwrap();
    let png = include_bytes!("../../yesko-platform/tests/fixtures/png");
    std::fs::write(root.join("fixture.png"), png).unwrap();
    let mut o = OAuth::open(
        Config::new(RESOURCE, TOOLS_SCOPE, vec![REDIRECT.into()], None).unwrap(),
        None,
        vec![],
        now(),
    )
    .unwrap();
    let expired = issue_at(&mut o, "expired", now() - 301);
    let not_allowed = issue(&mut o, "not-allowed");
    let a = issue(&mut o, "a");
    let b = issue(&mut o, "b");
    let oauth = Arc::new(Mutex::new(o));
    let caps = [
        "get_file_info",
        "list_files",
        "read_file",
        "read_multiple_files",
        "search_text",
        "view_image",
    ]
    .map(|id| Capability::new(id, Effect::Read).unwrap())
    .to_vec();
    // Owner explicitly removed status tools: legacy scope may not start an HTTP gateway.
    assert!(Gateway::new(
        RESOURCE,
        "ud:status",
        root.canonicalize().unwrap(),
        vec!["a".into()],
        caps.clone(),
        oauth.clone()
    )
    .is_err());
    assert!(Gateway::new_web(WebConfig {
        resource: RESOURCE.into(),
        scope: "ud:status".into(),
        root: root.canonicalize().unwrap(),
        state_dir: tmp.path().join("status-state"),
        clients: vec![("a".into(), REDIRECT.into())],
        capabilities: caps.clone(),
    })
    .is_err());
    let g = Arc::new(
        Gateway::new(
            RESOURCE,
            TOOLS_SCOPE,
            root.canonicalize().unwrap(),
            vec!["a".into(), "b".into(), "expired".into()],
            caps,
            oauth.clone(),
        )
        .unwrap()
        .with_image_worker(
            std::path::Path::new(env!("CARGO_BIN_EXE_yesko-mcp"))
                .with_file_name("yesko-image-worker"),
        ),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            serve(
                tokio::net::TcpListener::from_std(listener).unwrap(),
                g,
                stop2,
            )
            .await
            .unwrap()
        });
    });
    struct Cleanup(Arc<AtomicBool>, Option<std::thread::JoinHandle<()>>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
            self.1.take().unwrap().join().unwrap();
        }
    }
    let _cleanup = Cleanup(stop, Some(thread));
    assert_eq!(raw(addr, "invalid", None, &initialize(), "").status, 401);
    assert_eq!(raw(addr, &expired, None, &initialize(), "").status, 401);
    assert_eq!(raw(addr, &not_allowed, None, &initialize(), "").status, 401);
    let init = raw(addr, &a, None, &initialize(), "");
    assert_eq!(init.status, 200);
    let sid = init.sid();
    assert_eq!(sid.len(), 64);
    let ready = json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string();
    assert_eq!(raw(addr, &b, Some(&sid), &ready, "").status, 403);
    assert_eq!(raw(addr, &a, Some(&sid), &ready, "").status, 202);
    let list = raw(addr, &a, Some(&sid), &rpc(2, "tools/list", json!({})), "");
    assert_eq!(list.status, 200);
    let names: Vec<_> = list.json()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        names,
        [
            "get_file_info",
            "list_files",
            "read_file",
            "read_multiple_files",
            "search_text",
            "view_image"
        ]
    );
    let read = raw(
        addr,
        &a,
        Some(&sid),
        &rpc(
            3,
            "tools/call",
            json!({"name":"read_file","arguments":{"path":"fixture.txt"}}),
        ),
        "",
    );
    assert_eq!(read.status, 200);
    assert!(read.body.contains("socket proof"), "{}", read.body);
    // Same verified metadata implementation as the Local MCP, behind OAuth.
    let info = raw(
        addr,
        &a,
        Some(&sid),
        &rpc(
            33,
            "tools/call",
            json!({"name":"get_file_info","arguments":{"path":"fixture.txt"}}),
        ),
        "",
    );
    assert_eq!(info.status, 200);
    let document = info.json();
    let info_text = document["result"]["content"][0]["text"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(info_text).unwrap();
    assert_eq!(parsed["type"], "file");
    assert_eq!(parsed["sizeBytes"], 12);
    assert!(parsed["modifiedAt"].as_str().unwrap().ends_with('Z'));
    // Web OAuth authorizes the same shared Rust batch-read implementation.
    let batch = raw(
        addr,
        &a,
        Some(&sid),
        &rpc(
            34,
            "tools/call",
            json!({"name":"read_multiple_files","arguments":{
                "paths":["fixture.txt","missing.txt","../outside.txt"]
            }}),
        ),
        "",
    );
    assert_eq!(batch.status, 200);
    let batch_body = batch.json();
    let batch_text = batch_body["result"]["content"][0]["text"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(batch_text).unwrap();
    assert_eq!(parsed["totalBytes"], 12);
    assert_eq!(parsed["results"][0]["text"], "socket proof");
    assert_eq!(parsed["results"][1]["ok"], false);
    assert_eq!(parsed["results"][2]["ok"], false);
    let search = raw(
        addr,
        &a,
        Some(&sid),
        &rpc(
            35,
            "tools/call",
            json!({"name":"search_text","arguments":{"pattern":"socket"}}),
        ),
        "",
    );
    assert_eq!(search.status, 200);
    let response = search.json();
    let value: Value =
        serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        value["matches"],
        json!([{"path":"fixture.txt","line":1,"text":"socket proof"}])
    );
    assert_eq!(value["truncated"], false);
    let outside = raw(
        addr,
        &a,
        Some(&sid),
        &rpc(
            36,
            "tools/call",
            json!({"name":"search_text","arguments":{"pattern":"socket","path":".."}}),
        ),
        "",
    );
    assert_eq!(outside.json()["result"]["isError"], true);
    let image = raw(
        addr,
        &a,
        Some(&sid),
        &rpc(
            37,
            "tools/call",
            json!({"name":"view_image","arguments":{"path":"fixture.png"}}),
        ),
        "",
    );
    assert_eq!(image.status, 200);
    let response = image.json();
    let block = &response["result"]["content"][0];
    assert_eq!(block["type"], "image");
    assert_eq!(block["mimeType"], "image/png");
    use base64::{engine::general_purpose::STANDARD, Engine};
    assert_eq!(
        STANDARD.decode(block["data"].as_str().unwrap()).unwrap(),
        png
    );
    let blocked = raw(
        addr,
        &a,
        Some(&sid),
        &rpc(
            38,
            "tools/call",
            json!({"name":"view_image","arguments":{"path":"../fixture.png"}}),
        ),
        "",
    );
    assert_eq!(blocked.json()["result"]["isError"], true);
    assert_eq!(
        raw(
            addr,
            &b,
            Some(&sid),
            &rpc(
                39,
                "tools/call",
                json!({"name":"view_image","arguments":{"path":"fixture.png"}})
            ),
            ""
        )
        .status,
        403
    );
    let denied = raw(
        addr,
        &a,
        Some(&sid),
        &rpc(4, "tools/call", json!({"name":"write_file","arguments":{}})),
        "",
    );
    assert_eq!(denied.json()["result"]["isError"], true);
    assert_eq!(raw(addr, &a, Some(&sid), "not-json", "").status, 400);
    assert_eq!(
        raw(
            addr,
            &a,
            Some(&sid),
            &" ".repeat(yesko_mcp::http_policy::MAX_BODY + 1),
            ""
        )
        .status,
        413
    );
    assert_eq!(
        raw(
            addr,
            &a,
            Some(&sid),
            &rpc(5, "tools/list", json!({})),
            "Origin: https://evil.example\r\n"
        )
        .status,
        403
    );
    let dup = raw(
        addr,
        &a,
        Some(&sid),
        &rpc(5, "tools/list", json!({})),
        "Authorization: Bearer duplicate\r\n",
    );
    assert_eq!(dup.status, 400);
    let second = raw(addr, &b, None, &initialize(), "");
    assert_eq!(second.status, 200);
    assert_ne!(second.sid(), sid);
    assert_eq!(raw(addr, &a, Some(&second.sid()), &ready, "").status, 403);
    for _ in 0..30 {
        assert_eq!(raw(addr, &b, None, &initialize(), "").status, 200);
    }
    assert_eq!(raw(addr, &b, None, &initialize(), "").status, 429);
    oauth.lock().unwrap().revoke("a", None, &a, now()).unwrap();
    assert_eq!(
        raw(addr, &a, Some(&sid), &rpc(6, "tools/list", json!({})), "").status,
        401
    );

    // Fill all eight connection slots without invoking a tool. A reverse
    // proxy must receive a real overload response on the ninth connection,
    // rather than EOF/reset (which can be surfaced to clients as 502).
    std::thread::sleep(Duration::from_millis(100));
    let held: Vec<_> = (0..8)
        .map(|_| {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream.write_all(b"POST /mcp HTTP/1.1\r\n").unwrap();
            stream
        })
        .collect();
    let mut excess = TcpStream::connect(addr).unwrap();
    excess
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let second_session = second.sid();
    let ping = rpc(77, "ping", json!({}));
    let full_request = format!(
        "POST /mcp HTTP/1.1\r\nHost: fixture.example\r\nAuthorization: Bearer {b}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMcp-Session-Id: {second_session}\r\nMCP-Protocol-Version: 2025-03-26\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{ping}",
        ping.len()
    );
    excess
        .write_all(full_request.as_bytes())
        .expect("send complete over-cap request");
    let mut overload = String::new();
    excess
        .read_to_string(&mut overload)
        .expect("over-cap request must receive an HTTP reply, not a reset");
    let (headers, body) = overload
        .split_once("\r\n\r\n")
        .expect("over-cap request must receive an HTTP reply, not EOF");
    assert!(matches!(
        headers.split_whitespace().nth(1),
        Some("429" | "503")
    ));
    let headers = headers.to_ascii_lowercase();
    assert!(headers
        .lines()
        .any(|line| line == "cache-control: no-store"));
    assert!(headers.lines().any(|line| line == "connection: close"));
    assert!(!headers.contains("mcp-session-id:"));
    assert!(!headers.contains("www-authenticate:"));
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        json!({"error":"busy"})
    );
    drop(held);
    std::thread::sleep(Duration::from_millis(150));
    // Same authenticated, read-only ping ID is still unused: overload was
    // rejected before protocol/session dispatch, and capacity recovered.
    let recovered = raw(addr, &b, Some(&second_session), &ping, "");
    assert_eq!(recovered.status, 200);
    assert_eq!(recovered.json()["result"], json!({}));
    std::fs::rename(&root, tmp.path().join("old-workspace")).unwrap();
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("fixture.txt"), "replacement").unwrap();
    assert_eq!(
        raw(
            addr,
            &b,
            Some(&second.sid()),
            &rpc(9, "tools/list", json!({})),
            ""
        )
        .status,
        403
    );
    assert_eq!(raw(addr, &b, None, &initialize(), "").status, 403);
}
