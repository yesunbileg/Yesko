#![cfg(target_os = "linux")]
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use yesko_daemon::compact::{Gateway, Transport, UnixTransport, MAX_REQUEST};

struct Fixture(RefCell<VecDeque<Value>>, RefCell<Vec<Value>>);
impl Fixture {
    fn new(replies: Vec<Value>) -> Self {
        Self(RefCell::new(replies.into()), RefCell::new(vec![]))
    }
}
impl Transport for Fixture {
    fn rpc(&self, request: &Value, _: Duration) -> Value {
        self.1.borrow_mut().push(request.clone());
        self.0.borrow_mut().pop_front().expect("unexpected RPC")
    }
}

#[test]
fn discover_defaults_and_text_envelope() {
    let fixture = Fixture::new(vec![json!({"status":"ok","actions":[]})]);
    let gateway = Gateway::new(&fixture, true, false);
    let result = gateway.call("discover_tools", &json!({})).unwrap();
    assert_eq!(result["content"][0]["type"], "text");
    assert_eq!(
        serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(),
        json!({"status":"ok","actions":[]})
    );
    assert_eq!(
        fixture.1.borrow()[0],
        json!({"op":"discover","query":"","action":"","offset":0,"limit":5,"readonly":true,"exact":true})
    );
}

#[test]
fn wait_polls_job_and_propagates_policy() {
    let fixture = Fixture::new(vec![
        json!({"status":"queued","job_id":"j"}),
        json!({"id":"j","status":"running"}),
        json!({"id":"j","status":"succeeded"}),
    ]);
    let gateway = Gateway::new(&fixture, true, true);
    let result = gateway
        .call(
            "execute_script",
            &json!({"op":"act","action":"synthetic","params":{},"wait_s":1,"auth_retry":null}),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap()
            ["status"],
        "succeeded"
    );
    let calls = fixture.1.borrow();
    assert_eq!(
        calls[0],
        json!({"op":"act","action":"synthetic","params":{},"readonly":true,"dryrun":true})
    );
    assert_eq!(calls[1], json!({"op":"job","job_id":"j","readonly":true}));
    assert_eq!(calls.len(), 3);
}

#[test]
fn invalid_values_are_not_reflected_or_forwarded() {
    let fixture = Fixture::new(vec![]);
    let gateway = Gateway::new(&fixture, false, false);
    for args in [
        json!({"op":"PRIVATE_VALUE"}),
        json!({"op":"act","wait_s":11}),
        json!({"op":"act","params":"PRIVATE_VALUE"}),
        json!({"op":"act","readonly":true}),
    ] {
        let error = gateway.call("execute_script", &args).unwrap_err();
        assert!(!error.contains("PRIVATE_VALUE"));
    }
    let reply = gateway
        .call("execute_script", &json!({"op":"observe","wait_s":1}))
        .unwrap();
    assert!(reply["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("invalid_params"));
    assert!(fixture.1.borrow().is_empty());
}

#[test]
fn queued_lookup_error_and_dryrun_cancel() {
    let fixture = Fixture::new(vec![
        json!({"status":"queued","job_id":"j"}),
        json!({"status":"worker_unavailable"}),
        json!({"status":"ok"}),
    ]);
    let gateway = Gateway::new(&fixture, false, true);
    let reply = gateway
        .call(
            "execute_script",
            &json!({"op":"workflow","steps":[],"wait_s":1}),
        )
        .unwrap();
    let body: Value = serde_json::from_str(reply["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["job_lookup"], "worker_unavailable");
    gateway
        .call(
            "execute_script",
            &json!({"op":"job","job_id":"j","cancel":true}),
        )
        .unwrap();
    assert_eq!(fixture.1.borrow()[2]["dryrun"], true);
}

static NEXT: AtomicUsize = AtomicUsize::new(0);
struct SocketDir(PathBuf);
impl SocketDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "yesko-mcp-fixture-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new()
            .recursive(false)
            .create(&path)
            .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn path(&self) -> PathBuf {
        self.0.join("worker.sock")
    }
}
impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn exchange(reply: Vec<u8>) -> Value {
    let dir = SocketDir::new();
    let path = dir.path();
    let listener = UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = String::new();
        BufReader::new(&stream).read_line(&mut request).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&request).unwrap(),
            json!({"op":"discover"})
        );
        let _ = stream.write_all(&reply);
    });
    let result = UnixTransport::new(path).rpc(&json!({"op":"discover"}), Duration::from_secs(2));
    worker.join().unwrap();
    result
}

#[test]
fn unix_framing_and_unknown_outcome() {
    assert_eq!(exchange(b"{\"status\":\"ok\"}\n".to_vec())["status"], "ok");
    assert_eq!(exchange(vec![])["status"], "client_disconnected");
    assert_eq!(exchange(b"{}".to_vec())["status"], "backend_error");
    assert_eq!(exchange(b"invalid\n".to_vec())["status"], "backend_error");
    assert_eq!(
        exchange(vec![b'x'; MAX_REQUEST + 1])["status"],
        "backend_error"
    );
}

#[test]
fn reject_oversize_and_insecure_endpoint_before_send() {
    let dir = SocketDir::new();
    let path = dir.path();
    let transport = UnixTransport::new(path.clone());
    assert_eq!(
        transport.rpc(
            &json!({"data":"x".repeat(MAX_REQUEST)}),
            Duration::from_secs(1)
        )["status"],
        "invalid_params"
    );
    assert_eq!(
        transport.rpc(&json!({}), Duration::from_secs(1))["status"],
        "worker_unavailable"
    );
    let _listener = UnixListener::bind(&path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(
        transport.rpc(&json!({}), Duration::from_secs(1))["status"],
        "permission_required"
    );
}

#[test]
fn compact_tool_budget_and_nullable_types() {
    let fixture = Fixture::new(vec![]);
    let tools = Gateway::new(&fixture, false, false).tools();
    // Previously 2241 bytes with an anyOf and default per optional field.
    assert!(tools.to_string().len() <= 1800);
    let schema = &tools["tools"][1]["inputSchema"];
    assert_eq!(schema["required"], json!(["op"]));
    let props = &schema["properties"];
    assert_eq!(props["params"]["type"], json!(["object", "null"]));
    assert_eq!(props["steps"]["type"], json!(["array", "null"]));
    assert_eq!(props["steps"]["items"]["type"], "object");
    assert_eq!(props["fields"]["items"]["type"], "string");
    assert_eq!(props["wait_s"]["type"], "number");
}
