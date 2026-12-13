use serde_json::{json, Value};
use std::io::Cursor;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use yesko_mcp::dispatch::{serve, Registry, Tool, ToolFailure, MAX_FRAME_BYTES};

fn registry(calls: Arc<AtomicUsize>) -> Registry {
    let mut registry = Registry::new();
    registry
        .register(
            Tool::new(
                json!({"name":"sample", "description":"Synthetic fixture", "inputSchema":{
            "type":"object", "properties":{"value":{"type":"string"}}, "required":["value"]
        }, "annotations":{"readOnlyHint":true,"openWorldHint":false}}),
                |args| {
                    if args.get("value").and_then(Value::as_str).is_some() {
                        Ok(())
                    } else {
                        Err(ToolFailure::InvalidArguments)
                    }
                },
                move |args, _context| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(json!({"content":[{"type":"text","text":args["value"]}]}))
                },
            )
            .unwrap(),
        )
        .unwrap();
    registry
}

fn request(id: Value, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}
fn init() -> Vec<Value> {
    vec![
        request(
            json!(0),
            "initialize",
            json!({"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}),
        ),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    ]
}
fn exchange(messages: Vec<Value>, registry: &Registry) -> Vec<Value> {
    let wire = messages
        .iter()
        .map(|v| v.to_string() + "\n")
        .collect::<String>();
    let mut output = Vec::new();
    serve(Cursor::new(wire.as_bytes()), &mut output, registry).unwrap();
    String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}
fn response<'a>(rows: &'a [Value], id: &Value) -> &'a Value {
    rows.iter().find(|v| &v["id"] == id).unwrap()
}

#[test]
fn initialize_list_call_ping_and_notification() {
    let calls = Arc::new(AtomicUsize::new(0));
    let registry = registry(calls.clone());
    let mut messages = init();
    messages.extend([
        request(json!("list"), "tools/list", json!({})),
        request(
            json!(2),
            "tools/call",
            json!({"name":"sample","arguments":{"value":"hello"}}),
        ),
        request(json!(3), "ping", json!({})),
        json!({"jsonrpc":"2.0","method":"notifications/unknown"}),
    ]);
    let rows = exchange(messages, &registry);
    assert_eq!(rows.len(), 4);
    assert_eq!(
        response(&rows, &json!(0))["result"]["serverInfo"]["name"],
        "Universal Developer"
    );
    assert_eq!(
        response(&rows, &json!(0))["result"]["protocolVersion"],
        "2025-03-26"
    );
    assert_eq!(
        response(&rows, &json!("list"))["result"]["tools"][0]["annotations"]["readOnlyHint"],
        true
    );
    assert_eq!(
        response(&rows, &json!(2))["result"]["content"][0]["text"],
        "hello"
    );
    assert_eq!(response(&rows, &json!(3))["result"], json!({}));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn invalid_arguments_unknown_tools_and_notifications_never_execute() {
    let calls = Arc::new(AtomicUsize::new(0));
    let registry = registry(calls.clone());
    let mut messages = init();
    messages.extend([
        request(json!(1),"tools/call",json!({"name":"sample","arguments":{"value":{"secret":"fixture-sensitive"}}})),
        request(json!(2),"tools/call",json!({"name":"missing"})),
        request(json!(3),"unknown",json!({})),
        json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"sample","arguments":{"value":"skip"}}}),
    ]);
    let rows = exchange(messages, &registry);
    assert_eq!(rows.len(), 4);
    assert_eq!(response(&rows, &json!(1))["result"]["isError"], true);
    assert!(!response(&rows, &json!(1))
        .to_string()
        .contains("fixture-sensitive"));
    assert_eq!(response(&rows, &json!(2))["error"]["code"], -32602);
    assert_eq!(response(&rows, &json!(3))["error"]["code"], -32601);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn lifecycle_and_protocol_fallback() {
    let registry = Registry::new();
    let rows = exchange(
        vec![
            request(json!(1), "tools/list", json!({})),
            request(
                json!(2),
                "initialize",
                json!({"protocolVersion":"unsupported","clientInfo":{"name":"fixture","version":"1"},"capabilities":{}}),
            ),
            request(json!(3), "tools/list", json!({})),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            request(json!(4), "tools/list", json!({})),
        ],
        &registry,
    );
    assert_eq!(response(&rows, &json!(1))["error"]["code"], -32002);
    assert_eq!(
        response(&rows, &json!(2))["result"]["protocolVersion"],
        "2025-06-18"
    );
    assert_eq!(response(&rows, &json!(3))["error"]["code"], -32002);
    assert_eq!(response(&rows, &json!(4))["result"]["tools"], json!([]));
}

#[test]
fn oversized_and_invalid_frames_recover_without_echo() {
    let mut wire = vec![b'x'; MAX_FRAME_BYTES + 1];
    wire.extend_from_slice(
        b"\n{broken fixture-sensitive}\n[]\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n",
    );
    let mut output = Vec::new();
    serve(Cursor::new(wire), &mut output, &Registry::new()).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(!text.contains("fixture-sensitive"));
    let rows: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0]["error"]["code"], -32700);
    assert_eq!(rows[1]["error"]["code"], -32700);
    assert_eq!(rows[2]["error"]["code"], -32600);
    assert_eq!(rows[3]["result"], json!({}));
}

#[test]
fn duplicate_registration_is_rejected() {
    let mut registry = registry(Arc::new(AtomicUsize::new(0)));
    let tool = Tool::new(
        json!({"name":"sample","inputSchema":{"type":"object"}}),
        |_| Ok(()),
        |_, _| Ok(json!({"content":[]})),
    )
    .unwrap();
    assert!(registry.register(tool).is_err());
}

#[cfg(unix)]
#[test]
fn cancellation_reaches_running_handler() {
    use std::io::{BufReader, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let (server, mut client) = UnixStream::pair().unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let (started_tx, started_rx) = mpsc::channel();
    let mut registry = Registry::new();
    registry
        .register(
            Tool::new(
                json!({"name":"wait","inputSchema":{"type":"object"}}),
                |_| Ok(()),
                move |_, context| {
                    started_tx.send(()).unwrap();
                    let deadline = Instant::now() + Duration::from_secs(3);
                    while !context.is_cancelled() && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    assert!(context.is_cancelled());
                    Err(ToolFailure::PossiblyCompleted)
                },
            )
            .unwrap(),
        )
        .unwrap();
    let handle = std::thread::spawn(move || {
        let mut output = Vec::new();
        serve(BufReader::new(server), &mut output, &registry).unwrap();
        output
    });
    let mut messages = init();
    messages.push(request(json!("work"), "tools/call", json!({"name":"wait"})));
    for msg in messages {
        writeln!(client, "{msg}").unwrap();
    }
    started_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    writeln!(client, "{}", json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"work","reason":"fixture"}})).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let bytes = handle.join().unwrap();
    let rows: Vec<Value> = String::from_utf8(bytes)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(response(&rows, &json!("work"))["error"]["code"], -32800);
}

#[test]
fn incomplete_frame_cannot_invoke_tool() {
    let calls = Arc::new(AtomicUsize::new(0));
    let registry = registry(calls.clone());
    let mut wire = init()
        .iter()
        .map(|v| v.to_string() + "\n")
        .collect::<String>();
    wire.push_str(
        &request(
            json!(1),
            "tools/call",
            json!({"name":"sample","arguments":{"value":"not framed"}}),
        )
        .to_string(),
    );
    let mut output = Vec::new();
    serve(Cursor::new(wire.as_bytes()), &mut output, &registry).unwrap();
    let rows: Vec<Value> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["error"]["code"], -32700);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn mixed_request_response_envelopes_never_execute() {
    let calls = Arc::new(AtomicUsize::new(0));
    let registry = registry(calls.clone());
    let mut messages = init();
    let mut mixed_result = request(
        json!(1),
        "tools/call",
        json!({"name":"sample","arguments":{"value":"skip"}}),
    );
    mixed_result["result"] = json!(null);
    let mut mixed_error = request(
        json!(2),
        "tools/call",
        json!({"name":"sample","arguments":{"value":"skip"}}),
    );
    mixed_error["error"] = json!({"code":-32603,"message":"fixture"});
    messages.extend([mixed_result, mixed_error]);
    let rows = exchange(messages, &registry);
    assert_eq!(rows.len(), 3);
    for row in &rows[1..] {
        assert_eq!(row["id"], Value::Null);
        assert_eq!(row["error"]["code"], -32600);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

fn timed_tool(
    name: &'static str,
    read_only: bool,
    log: Arc<std::sync::Mutex<Vec<String>>>,
    active: Arc<AtomicUsize>,
    max_active: Arc<AtomicUsize>,
) -> Tool {
    let mut descriptor = json!({"name": name, "inputSchema": {"type": "object"}});
    if read_only {
        descriptor["annotations"] = json!({"readOnlyHint": true});
    }
    Tool::new(
        descriptor,
        |_| Ok(()),
        move |args, _| {
            let label = args
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or(name)
                .to_owned();
            log.lock().unwrap().push(format!("start:{label}"));
            let now = active.fetch_add(1, Ordering::SeqCst) + 1;
            max_active.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(120));
            active.fetch_sub(1, Ordering::SeqCst);
            log.lock().unwrap().push(format!("end:{label}"));
            Ok(json!({"content":[{"type":"text","text":label}]}))
        },
    )
    .unwrap()
}

#[test]
fn read_only_calls_overlap_in_the_pool() {
    let (log, active, max) = (
        Default::default(),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
    );
    let mut registry = Registry::new();
    registry
        .register(timed_tool("read", true, log, active, max.clone()))
        .unwrap();
    let mut messages = init();
    for id in 1..=3 {
        messages.push(request(json!(id), "tools/call", json!({"name":"read"})));
    }
    let rows = exchange(messages, &registry);
    assert_eq!(rows.len(), 4);
    assert!(
        max.load(Ordering::SeqCst) >= 2,
        "read-only calls never overlapped"
    );
}

#[test]
fn change_runs_exclusively_and_in_arrival_order() {
    let log: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let (active, max) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let mut registry = Registry::new();
    registry
        .register(timed_tool(
            "read",
            true,
            log.clone(),
            active.clone(),
            max.clone(),
        ))
        .unwrap();
    registry
        .register(timed_tool("write", false, log.clone(), active, max))
        .unwrap();
    let mut messages = init();
    messages.push(request(
        json!(1),
        "tools/call",
        json!({"name":"read","arguments":{"label":"a"}}),
    ));
    messages.push(request(
        json!(2),
        "tools/call",
        json!({"name":"write","arguments":{"label":"w"}}),
    ));
    messages.push(request(
        json!(3),
        "tools/call",
        json!({"name":"read","arguments":{"label":"b"}}),
    ));
    let rows = exchange(messages, &registry);
    assert_eq!(rows.len(), 4);
    let log = log.lock().unwrap().clone();
    let pos = |e: &str| {
        log.iter()
            .position(|x| x == e)
            .unwrap_or_else(|| panic!("{e} missing in {log:?}"))
    };
    assert!(
        pos("end:a") < pos("start:w"),
        "write started before earlier read finished: {log:?}"
    );
    assert!(
        pos("end:w") < pos("start:b"),
        "later read started during write: {log:?}"
    );
}
