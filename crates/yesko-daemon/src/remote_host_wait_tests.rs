//! Regression tests for bounded, reauthorized command admission at the real Web boundary.
use super::*;
use crate::dispatch::{Gate, Registry, Tool, ToolFailure};
use std::{
    sync::{
        atomic::AtomicUsize,
        mpsc::{self, Receiver},
    },
    thread,
};
use yesko_core::contract::mcp::{tools, validate_tool};

const RESOURCE: &str = "https://synthetic.example/mcp";
const TOKEN: &str = "Bearer synthetic-wait-fixture";
const TEST_TIMEOUT: Duration = Duration::from_secs(4);

fn verify(token: &str) -> Option<Claims> {
    (token == "synthetic-wait-fixture").then(|| Claims {
        client_id: "fixture-client".into(),
        resource: RESOURCE.into(),
        expires_at: 200.0,
        scopes: vec![TOOLS_SCOPE.into()],
    })
}

fn request(body: &[u8]) -> Request<'_> {
    Request {
        peer: "127.0.0.1".parse().unwrap(),
        host: Some("synthetic.example"),
        target: "/mcp",
        origin_present: false,
        method: "POST",
        authorization: Some(TOKEN),
        content_type: Some("application/json"),
        body,
    }
}

fn message(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}

fn command_call() -> Value {
    message(
        2,
        "tools/call",
        json!({"name":"run_command","arguments":{"command":"/usr/bin/true"}}),
    )
}

fn rpc(reply: Reply) -> Value {
    match reply {
        Reply::Json(value) => value,
        Reply::NoContent => panic!("expected JSON response"),
    }
}

struct Fixture {
    _workspace: tempfile::TempDir,
    host: SharedRemoteHost,
    gate: Arc<Gate>,
    validated: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
    time: AtomicUsize,
    cancel: Arc<AtomicBool>,
}

impl Fixture {
    fn new() -> Self {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path().canonicalize().unwrap();
        let scope = Scope::new(root, RESOURCE).unwrap();
        let policy = HttpPolicy::new(RESOURCE, TOOLS_SCOPE, true).unwrap();
        let Admission::Mcp(session) = policy
            .admit(&request(b"{}"), 101.0, verify, |_| true)
            .unwrap()
        else {
            panic!("synthetic MCP admission")
        };
        let grant = SessionGrant::new(
            session.identity("wait-fixture-session").unwrap(),
            scope.clone(),
            [web_capability("run_command").unwrap()],
            150.0,
        )
        .unwrap();
        drop(session);

        let gate = Arc::new(Gate::new(()));
        let validated = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let validated_in_tool = Arc::clone(&validated);
        let calls_in_tool = Arc::clone(&calls);
        let mut registry = Registry::with_shared_gate(Some(Arc::clone(&gate)));
        registry
            .register(
                Tool::new(
                    tools()["run_command"].clone(),
                    move |args| {
                        validate_tool("run_command", args)
                            .map_err(|_| ToolFailure::InvalidArguments)?;
                        validated_in_tool.store(true, Ordering::Release);
                        Ok(())
                    },
                    move |_, _| {
                        calls_in_tool.fetch_add(1, Ordering::SeqCst);
                        Ok(json!({"content":[{"type":"text","text":"executed once"}]}))
                    },
                )
                .unwrap(),
            )
            .unwrap();
        let host = SharedRemoteHost::with_registry(
            policy,
            "wait-fixture-session",
            scope,
            grant,
            Arc::new(registry),
        )
        .unwrap();
        let fixture = Self {
            _workspace: workspace,
            host,
            gate,
            validated,
            calls,
            time: AtomicUsize::new(101),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let initialized = rpc(fixture
            .send(message(
                1,
                "initialize",
                json!({
                    "protocolVersion":"2025-03-26",
                    "clientInfo":{"name":"wait-fixture","version":"1"},
                    "capabilities":{}
                }),
            ))
            .unwrap());
        assert_eq!(initialized["result"]["protocolVersion"], "2025-03-26");
        assert!(matches!(
            fixture
                .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
                .unwrap(),
            Reply::NoContent
        ));
        fixture
    }

    fn send(&self, body: Value) -> Result<Reply, Rejection> {
        let data = serde_json::to_vec(&body).unwrap();
        self.host.handle(
            &request(&data),
            || self.time.load(Ordering::Acquire) as f64,
            verify,
            |_| true,
            &self.cancel,
        )
    }
}

enum Event {
    // The fresh grant check after tool validation occurs specifically on the
    // first contended acquisition, while the test still owns the write gate.
    Waiting,
    Finished(Result<Reply, Rejection>),
}

fn finished(events: &Receiver<Event>) -> Result<Reply, Rejection> {
    match events.recv_timeout(TEST_TIMEOUT) {
        Ok(Event::Finished(result)) => result,
        _ => panic!("bounded command admission did not finish"),
    }
}

#[derive(Clone, Copy, Debug)]
enum DuringWait {
    Release,
    Expire,
    Revoke,
    Cancel,
    Timeout,
    FinalAuthTimeout,
}

fn exercise_wait(case: DuringWait) {
    let fixture = Fixture::new();
    let (events, receiver) = mpsc::channel();
    let holder = fixture.gate.write().unwrap();
    let final_auth_entered = AtomicBool::new(false);
    let outcome = thread::scope(|scope| {
        let f = &fixture;
        let final_auth_entered = &final_auth_entered;
        scope.spawn(move || {
            let data = serde_json::to_vec(&command_call()).unwrap();
            let observed_fresh_check = AtomicBool::new(false);
            let signalled = AtomicBool::new(false);
            let outcome = f.host.handle(
                &request(&data),
                || {
                    let now = f.time.load(Ordering::Acquire);
                    if observed_fresh_check.swap(false, Ordering::AcqRel)
                        && !signalled.swap(true, Ordering::AcqRel)
                    {
                        // Capture the still-valid clock sample before waking
                        // the holder. Expiry of the grant after this sample
                        // must be caught by a later check, not the old sample.
                        let _ = events.send(Event::Waiting);
                    }
                    now as f64
                },
                |token| {
                    if f.validated.load(Ordering::Acquire) {
                        observed_fresh_check.store(true, Ordering::Release);
                        if matches!(case, DuringWait::FinalAuthTimeout)
                            && signalled.load(Ordering::Acquire)
                        {
                            // This second post-validation grant check can only
                            // occur after the test releases the reservation.
                            final_auth_entered.store(true, Ordering::Release);
                            thread::sleep(Duration::from_millis(2100));
                        }
                    }
                    verify(token)
                },
                |_| true,
                &f.cancel,
            );
            let _ = events.send(Event::Finished(outcome));
        });

        // No sleep-based ordering: wait until the real authorization boundary
        // reports contention, or observe the old immediate-Busy behavior.
        let event = receiver.recv_timeout(TEST_TIMEOUT);
        if !matches!(event, Ok(Event::Waiting)) {
            drop(holder);
            panic!("run_command returned without entering bounded contention wait: {case:?}");
        }
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
        match case {
            DuringWait::Release => (),
            DuringWait::Expire => fixture.time.store(150, Ordering::Release),
            DuringWait::Revoke => fixture.host.revoke(),
            DuringWait::Cancel => fixture.cancel.store(true, Ordering::Release),
            DuringWait::Timeout | DuringWait::FinalAuthTimeout => (),
        }

        // Cancellation and the wait deadline must terminate while another
        // operation still owns the gate. Other cases release it to test the
        // fresh auth check immediately before effect dispatch.
        if matches!(case, DuringWait::Cancel | DuringWait::Timeout) {
            let result = finished(&receiver);
            drop(holder);
            result
        } else {
            drop(holder);
            finished(&receiver)
        }
    });

    if matches!(case, DuringWait::FinalAuthTimeout) {
        assert!(
            final_auth_entered.load(Ordering::Acquire),
            "final authorizer was not reached"
        );
    }
    match case {
        DuringWait::Release => {
            let value = rpc(outcome.unwrap());
            assert_eq!(value["result"]["content"][0]["text"], "executed once");
            assert_eq!(fixture.calls.load(Ordering::SeqCst), 1);
            let replay = rpc(fixture.send(command_call()).unwrap());
            assert_eq!(replay["error"]["message"], "Duplicate request ID");
            assert_eq!(fixture.calls.load(Ordering::SeqCst), 1);
        }
        DuringWait::Expire
        | DuringWait::Revoke
        | DuringWait::Cancel
        | DuringWait::Timeout
        | DuringWait::FinalAuthTimeout => {
            assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
            match outcome {
                Ok(reply) => {
                    let value = rpc(reply);
                    assert_eq!(value["result"]["isError"], true, "{value}");
                    let text = value["result"]["content"][0]["text"]
                        .as_str()
                        .expect("tool error text")
                        .to_lowercase();
                    if matches!(case, DuringWait::Expire | DuringWait::Revoke) {
                        assert!(text.contains("permission"), "{text}");
                    } else if matches!(case, DuringWait::FinalAuthTimeout) {
                        assert!(
                            text.contains("busy") && text.contains("not started"),
                            "{text}"
                        );
                    } else if matches!(case, DuringWait::Timeout) {
                        assert!(text.contains("busy") || text.contains("wait"), "{text}");
                    } else {
                        assert!(
                            text.contains("cancel") || text.contains("partially completed"),
                            "{text}"
                        );
                    }
                }
                Err(rejection) => {
                    let statuses: &[u16] = match case {
                        DuringWait::Expire | DuringWait::Revoke => &[401, 403],
                        DuringWait::Cancel => &[408, 409],
                        DuringWait::Timeout => &[429],
                        DuringWait::FinalAuthTimeout => {
                            panic!("expected explicit admission deadline tool error")
                        }
                        DuringWait::Release => unreachable!(),
                    };
                    assert!(
                        statuses.contains(&rejection.status),
                        "unexpected rejection: {}",
                        rejection.status
                    );
                }
            }
        }
    }
}

#[test]
fn command_waits_then_runs_exactly_once() {
    exercise_wait(DuringWait::Release);
}

#[test]
fn grant_expiry_during_wait_prevents_dispatch() {
    exercise_wait(DuringWait::Expire);
}

#[test]
fn grant_revocation_during_wait_prevents_dispatch() {
    exercise_wait(DuringWait::Revoke);
}

#[test]
fn cancellation_during_wait_never_dispatches() {
    exercise_wait(DuringWait::Cancel);
}

#[test]
fn deadline_during_wait_never_dispatches() {
    exercise_wait(DuringWait::Timeout);
}

#[test]
fn deadline_expiring_inside_final_authorizer_never_dispatches() {
    exercise_wait(DuringWait::FinalAuthTimeout);
}

#[test]
fn grouped_http_uses_only_the_granted_action_in_both_protocols() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::write(root.join("sample.txt"), "read proof").unwrap();
    let scope = Scope::new(&root, RESOURCE).unwrap();
    let policy = HttpPolicy::new(RESOURCE, TOOLS_SCOPE, true).unwrap();
    let Admission::Mcp(session) = policy
        .admit(&request(b"{}"), 101.0, verify, |_| true)
        .unwrap()
    else {
        panic!("MCP admission")
    };
    let sid = "grouped-host";
    let grant = SessionGrant::new(
        session.identity(sid).unwrap(),
        scope.clone(),
        [web_capability("read_file").unwrap()],
        150.0,
    )
    .unwrap();
    let mut config = ServerConfig::new(&root, root.join("state"));
    config.grouped_tools = true;
    let host = SharedRemoteHost::with_config(
        HttpPolicy::new(RESOURCE, TOOLS_SCOPE, true).unwrap(),
        sid,
        scope,
        grant,
        config,
    )
    .unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let legacy = |msg: Value| {
        let bytes = serde_json::to_vec(&msg).unwrap();
        host.handle(&request(&bytes), || 101.0, verify, |_| true, &cancel)
            .unwrap()
    };
    let modern = |request| {
        host.handle_modern(request, &session, || 101.0, verify, |_| true, &cancel)
            .unwrap()
    };
    rpc(legacy(message(
        1,
        "initialize",
        json!({"protocolVersion":"2025-03-26","clientInfo":{"name":"test","version":"1"},"capabilities":{}}),
    )));
    legacy(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    let listing = rpc(legacy(message(2, "tools/list", json!({}))));
    let tools = &listing["result"]["tools"];
    assert_eq!(tools, &modern(ModernRequest::List)["tools"]);
    assert_eq!(tools.as_array().unwrap().len(), 1);
    assert_eq!(tools[0]["name"], "read");
    let branches = tools[0]["inputSchema"]["properties"]["call"]["anyOf"]
        .as_array()
        .unwrap();
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0]["properties"]["op"]["enum"], json!(["file"]));
    for (id, call, allowed) in [
        (3, json!({"op":"file","path":"sample.txt"}), true),
        (4, json!({"op":"list"}), false),
    ] {
        let args = json!({"call":call});
        let response = rpc(legacy(message(
            id,
            "tools/call",
            json!({"name":"read","arguments":args}),
        )));
        let modern_result = modern(ModernRequest::Call {
            name: "read".into(),
            args,
        });
        for value in [&response["result"], &modern_result] {
            if allowed {
                assert!(value.to_string().contains("read proof"), "{value}");
            } else {
                assert_eq!(value["isError"], true);
                assert!(!value.to_string().contains("sample.txt"));
            }
        }
    }
}
