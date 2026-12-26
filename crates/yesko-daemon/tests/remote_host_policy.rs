use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;
use yesko_core::auth::session::{Action, Capability, Effect, Scope, SessionGrant};
use yesko_daemon::http_policy::{remote_host::*, *};
const RESOURCE: &str = "https://synthetic.example/mcp";
fn verify(token: &str) -> Option<Claims> {
    let client = match token {
        "synthetic-a" => "client-a",
        "synthetic-b" => "client-b",
        "synthetic-other" => "client-a",
        _ => return None,
    };
    Some(Claims {
        client_id: client.into(),
        resource: RESOURCE.into(),
        expires_at: 200.0,
        scopes: vec![TOOLS_SCOPE.into()],
    })
}
fn allow(_: &str) -> bool {
    true
}
fn request<'a>(body: &'a [u8], auth: &'a str) -> Request<'a> {
    Request {
        peer: "127.0.0.1".parse().unwrap(),
        host: Some("synthetic.example"),
        target: "/mcp",
        origin_present: false,
        method: "POST",
        authorization: Some(auth),
        content_type: Some("application/json"),
        body,
    }
}
fn message(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}
fn init() -> Value {
    message(
        1,
        "initialize",
        json!({"protocolVersion":"2025-03-26","clientInfo":{"name":"fixture","version":"1"},"capabilities":{}}),
    )
}
fn ready() -> Value {
    json!({"jsonrpc":"2.0","method":"notifications/initialized"})
}
struct Backend {
    calls: AtomicUsize,
}
impl ToolBackend for Backend {
    fn validate(&self, name: &str, action: &Action) -> bool {
        matches!(name, "list_files" | "write_file") && action.args() == &json!({})
            || name == "read_file" && action.args() == &json!({"path":"fixture"})
    }
    fn invoke(
        &self,
        name: &str,
        action: &Action,
        _: Duration,
        _: &Arc<AtomicBool>,
    ) -> Result<Value, BackendFailure> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(
            action.scope().workspace(),
            std::path::Path::new("/synthetic/workspace")
        );
        Ok(json!({"content":[{"type":"text","text":name}]}))
    }
}
fn host() -> RemoteHost {
    let p = HttpPolicy::new(RESOURCE, TOOLS_SCOPE, true).unwrap();
    let Admission::Mcp(s) = p
        .admit(&request(b"{}", "Bearer synthetic-a"), 100.0, verify, allow)
        .unwrap()
    else {
        panic!()
    };
    let scope = Scope::new("/synthetic/workspace", RESOURCE).unwrap();
    let status = Capability::new("file.list", Effect::Read).unwrap();
    let read = Capability::new("file.read", Effect::Read).unwrap();
    let write = Capability::new("file.write", Effect::Write).unwrap();
    let grant = SessionGrant::new(
        s.identity("host-session").unwrap(),
        scope.clone(),
        [status.clone(), read.clone(), write.clone()],
        150.0,
    )
    .unwrap();
    let descriptors = vec![
        (
            json!({"name":"list_files","inputSchema":{"type":"object"}}),
            status,
        ),
        (
            json!({"name":"read_file","inputSchema":{"type":"object"}}),
            read,
        ),
        (
            json!({"name":"write_file","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}}),
            write,
        ),
    ];
    RemoteHost::new(p, "host-session", scope, grant, descriptors).unwrap()
}
fn send(h: &RemoteHost, b: &Backend, v: Value, auth: &str, now: f64) -> Result<Reply, Rejection> {
    let bytes = serde_json::to_vec(&v).unwrap();
    h.handle(
        &request(&bytes, auth),
        || now,
        verify,
        allow,
        &Arc::new(AtomicBool::new(false)),
        b,
    )
}
fn rpc(r: Reply) -> Value {
    match r {
        Reply::Json(v) => v,
        _ => panic!("expected response"),
    }
}
#[test]
fn lifecycle_dispatches_granted_effects_exactly_once() {
    let h = host();
    let b = Backend {
        calls: AtomicUsize::new(0),
    };
    let a = "Bearer synthetic-a";
    assert_eq!(
        rpc(send(&h, &b, message(9, "tools/list", json!({})), a, 101.0).unwrap())["error"]["code"],
        -32002
    );
    assert_eq!(
        rpc(send(&h, &b, init(), a, 101.0).unwrap())["result"]["protocolVersion"],
        "2025-03-26"
    );
    assert!(matches!(
        send(&h, &b, ready(), a, 101.0).unwrap(),
        Reply::NoContent
    ));
    let listed = rpc(send(&h, &b, message(2, "tools/list", json!({})), a, 101.0).unwrap());
    assert_eq!(
        listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["list_files", "read_file", "write_file"]
    );
    let call = message(
        3,
        "tools/call",
        json!({"name":"read_file","arguments":{"path":"fixture"}}),
    );
    assert_eq!(
        rpc(send(&h, &b, call.clone(), a, 101.0).unwrap())["result"]["content"][0]["text"],
        "read_file"
    );
    assert!(rpc(send(&h, &b, call, a, 101.0).unwrap())["error"].is_object());
    assert_eq!(
        rpc(send(
            &h,
            &b,
            message(4, "tools/call", json!({"name":"write_file","arguments":{}})),
            a,
            101.0
        )
        .unwrap())["result"]["content"][0]["text"],
        "write_file"
    );
    assert!(
        rpc(send(
            &h,
            &b,
            message(
                5,
                "tools/call",
                json!({"name":"read_file","arguments":{"path":"invalid"}})
            ),
            a,
            101.0
        )
        .unwrap())["result"]["isError"]
            == true
    );
    assert_eq!(b.calls.load(Ordering::SeqCst), 2);
}
#[test]
fn wrong_principal_expiry_revocation_and_bad_envelopes() {
    let h = host();
    let b = Backend {
        calls: AtomicUsize::new(0),
    };
    let a = "Bearer synthetic-a";
    for other in ["Bearer synthetic-b", "Bearer synthetic-other"] {
        assert_eq!(
            send(&h, &b, init(), other, 101.0).err().unwrap().status,
            403
        );
    }
    assert!(rpc(send(
        &h,
        &b,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","result":{}}),
        a,
        101.0
    )
    .unwrap())["error"]
        .is_object());
    assert!(rpc(send(&h, &b, init(), a, 101.0).unwrap())["result"].is_object());
    assert!(matches!(
        send(&h, &b, ready(), a, 101.0).unwrap(),
        Reply::NoContent
    ));
    let call = message(2, "tools/call", json!({"name":"list_files"}));
    assert_eq!(
        send(&h, &b, call.clone(), a, 150.0).err().unwrap().status,
        403
    );
    h.revoke();
    assert_eq!(send(&h, &b, call, a, 102.0).err().unwrap().status, 403);
    assert_eq!(b.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn expiry_during_validation_and_notifications_do_not_invoke() {
    use std::cell::Cell;
    struct Slow<'a> {
        clock: &'a Cell<f64>,
        calls: AtomicUsize,
    }
    impl ToolBackend for Slow<'_> {
        fn validate(&self, _: &str, _: &Action) -> bool {
            self.clock.set(150.0);
            true
        }
        fn invoke(
            &self,
            _: &str,
            _: &Action,
            _: Duration,
            _: &Arc<AtomicBool>,
        ) -> Result<Value, BackendFailure> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(json!({"content":[]}))
        }
    }
    let h = host();
    let b = Backend {
        calls: AtomicUsize::new(0),
    };
    let a = "Bearer synthetic-a";
    send(&h, &b, init(), a, 101.0).unwrap();
    send(&h, &b, ready(), a, 101.0).unwrap();
    assert!(matches!(
        send(
            &h,
            &b,
            json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"list_files"}}),
            a,
            101.0
        )
        .unwrap(),
        Reply::NoContent
    ));
    let time = Cell::new(101.0);
    let slow = Slow {
        clock: &time,
        calls: AtomicUsize::new(0),
    };
    let data = serde_json::to_vec(&message(2, "tools/call", json!({"name":"list_files"}))).unwrap();
    let result = rpc(h
        .handle(
            &request(&data, a),
            || time.get(),
            verify,
            allow,
            &Arc::new(AtomicBool::new(false)),
            &slow,
        )
        .unwrap());
    assert_eq!(result["result"]["isError"], true);
    assert_eq!(slow.calls.load(Ordering::SeqCst), 0);
    assert_eq!(b.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn remote_host_uses_the_web_registry_for_workspace_reads() {
    use std::io::Cursor;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::write(root.join("fixture.txt"), b"shared-core-proof\n").unwrap();
    let state = root.join("unused-state");
    let policy = HttpPolicy::new(RESOURCE, TOOLS_SCOPE, true).unwrap();
    let scope = Scope::new(&root, RESOURCE).unwrap();
    let identity = {
        let Admission::Mcp(s) = policy
            .admit(&request(b"{}", "Bearer synthetic-a"), 100.0, verify, allow)
            .unwrap()
        else {
            panic!("expected admission")
        };
        s.identity("shared-session").unwrap()
    };
    let grant = SessionGrant::new(
        identity,
        scope.clone(),
        [
            Capability::new("list_files", Effect::Read).unwrap(),
            Capability::new("read_file", Effect::Read).unwrap(),
        ],
        150.0,
    )
    .unwrap();
    let host = SharedRemoteHost::new(policy, "shared-session", scope, grant).unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let send = |value: Value, auth: &str| {
        let body = serde_json::to_vec(&value).unwrap();
        host.handle(&request(&body, auth), || 101.0, verify, allow, &cancel)
    };
    let auth = "Bearer synthetic-a";
    assert!(send(init(), auth).is_ok());
    assert!(matches!(send(ready(), auth).unwrap(), Reply::NoContent));
    let listed = rpc(send(message(2, "tools/list", json!({})), auth).unwrap());
    let remote_tools = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(remote_tools.len(), 2);
    assert!(remote_tools.iter().any(|t| t["name"] == "read_file"));
    let read = message(
        3,
        "tools/call",
        json!({"name":"read_file","arguments":{"path":"fixture.txt"}}),
    );
    let remote = rpc(send(read.clone(), auth).unwrap());
    let packet = [
        init(),
        ready(),
        message(2, "tools/list", json!({})),
        read.clone(),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";
    let mut out = Vec::new();
    let registry = yesko_daemon::server::build_web_registry(
        yesko_daemon::server::ServerConfig::new(&root, &state),
    )
    .unwrap();
    yesko_daemon::dispatch::serve(Cursor::new(packet.as_bytes()), &mut out, &registry).unwrap();
    let local: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let local_list = &local.iter().find(|v| v["id"] == 2).unwrap()["result"]["tools"];
    for tool in remote_tools {
        assert!(local_list.as_array().unwrap().contains(tool));
    }
    let local_read = local.iter().find(|v| v["id"] == 3).unwrap();
    assert_eq!(local_read["result"], remote["result"]);
    let payload: Value =
        serde_json::from_str(remote["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["content"], "shared-core-proof\n");
    assert_eq!(payload["path"], root.join("fixture.txt").to_str().unwrap());
    assert!(send(
        message(
            4,
            "tools/call",
            json!({"name":"read_file","arguments":{"path":"fixture.txt"}})
        ),
        "Bearer synthetic-other"
    )
    .is_err());
    let deny = rpc(send(
        message(
            5,
            "tools/call",
            json!({"name":"write_file","arguments":{"path":"fixture.txt","content":"changed"}}),
        ),
        auth,
    )
    .unwrap());
    assert_eq!(deny["result"]["isError"], true);
    assert_eq!(
        std::fs::read(root.join("fixture.txt")).unwrap(),
        b"shared-core-proof\n"
    );
    assert!(!state.exists());
    host.revoke();
    assert!(send(message(6, "tools/list", json!({})), auth).is_err());
}
