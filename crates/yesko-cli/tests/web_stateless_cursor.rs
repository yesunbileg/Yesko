#![allow(dead_code)]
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
use yesko_core::auth::{
    grants::{AuthMethod, Client, Config, OAuth},
    session::{Capability, Effect},
};
use yesko_daemon::http_policy::TOOLS_SCOPE;
use yesko_daemon::remote_http::*;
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
    if body.len() <= yesko_daemon::http_policy::MAX_BODY {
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

#[test]
fn revision_cursor_survives_separate_stateless_requests() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    for n in ["a", "b", "c"] {
        std::fs::write(root.join(n), "x").unwrap();
    }
    let mut o = OAuth::open(
        Config::new(RESOURCE, TOOLS_SCOPE, vec![REDIRECT.into()], None).unwrap(),
        None,
        vec![],
        now(),
    )
    .unwrap();
    let token = issue_at(&mut o, "a", now());
    let g = Arc::new(
        Gateway::new(
            RESOURCE,
            TOOLS_SCOPE,
            root.canonicalize().unwrap(),
            vec!["a".into()],
            vec![Capability::new("list_files", Effect::Read).unwrap()],
            Arc::new(Mutex::new(o)),
        )
        .unwrap(),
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
    let call = |id: u32, args: Value| {
        let body = rpc(
            id,
            "tools/call",
            json!({"name":"list_files","arguments":args,"_meta":{
            "io.modelcontextprotocol/protocolVersion":"2026-07-28",
            "io.modelcontextprotocol/clientCapabilities":{}}}),
        );
        raw(addr, &token, None, &body,
            "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: list_files\r\n").json()
    };
    let first = call(1, json!({"path":"","limit":1}));
    let page: Value =
        serde_json::from_str(first["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let second = call(
        2,
        json!({"path":"","revision_cursor":page["nextRevisionCursor"]}),
    );
    assert_ne!(second["result"]["isError"], true);
    stop.store(true, Ordering::Release);
    thread.join().unwrap();
}
