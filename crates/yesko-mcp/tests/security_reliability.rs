//! Security and reliability tests for Yesko Rust MCP (Step 2).
#![cfg(target_os = "linux")]

use serde_json::{json, Value};
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use std::{fs, io::Cursor, path::Path};
use yesko_auth::admission::McpAdmission;
use yesko_mcp::authorized::{
    serve_authorized_rw, ApprovalGate, AuthorizedConfig, AuthorizedProfile,
};

struct AllowAllApprovals {
    calls: AtomicUsize,
}

impl ApprovalGate for AllowAllApprovals {
    fn approve(&self, _action: &str, _args: &Value) -> bool {
        self.calls.fetch_add(1, Ordering::AcqRel);
        true
    }
}

fn request_input(calls: &[(&str, Value)]) -> String {
    let init = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "clientInfo": {"name": "sec-test", "version": "1"},
            "capabilities": {}
        }
    });
    let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}});
    let mut input = format!("{init}\n{ready}\n");
    for (index, (name, arguments)) in calls.iter().enumerate() {
        let msg = if *name == "tools/list" {
            json!({"jsonrpc": "2.0", "id": index + 2, "method": "tools/list", "params": {}})
        } else {
            json!({
                "jsonrpc": "2.0", "id": index + 2, "method": "tools/call",
                "params": {"name": name, "arguments": arguments}
            })
        };
        input.push_str(&format!("{msg}\n"));
    }
    input
}

fn parse_rows(output: Vec<u8>) -> Vec<Value> {
    String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn exchange(cfg: AuthorizedConfig, calls: &[(&str, Value)]) -> Vec<Value> {
    let mut output = Vec::new();
    serve_authorized_rw(
        Cursor::new(request_input(calls).into_bytes()),
        &mut output,
        cfg,
    )
    .unwrap();
    parse_rows(output)
}

fn preview(root: &Path, state: &Path, calls: &[(&str, Value)]) -> Vec<Value> {
    let mut output = Vec::new();
    yesko_mcp::server::serve_rw(
        Cursor::new(request_input(calls).into_bytes()),
        &mut output,
        yesko_mcp::server::ServerConfig::new(root, state),
    )
    .unwrap();
    parse_rows(output)
}

fn by_id(rows: &[Value], id: usize) -> &Value {
    rows.iter()
        .find(|r| r["id"].as_u64() == Some(id as u64))
        .unwrap()
}

fn payload(row: &Value) -> Value {
    serde_json::from_str(row["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[test]
fn read_only_profile_has_no_mutation_tools() {
    let dir = tempfile::tempdir().unwrap();
    let cfg =
        AuthorizedConfig::read_only(dir.path(), dir.path().join("state"), "tok-123", "tok-123");
    let replies = exchange(cfg, &[("tools/list", json!({}))]);
    let names: Vec<_> = by_id(&replies, 2)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"get_file_info"));
    for blocked in ["write_file", "edit_block", "run_command", "delete_file"] {
        assert!(!names.contains(&blocked), "unexpected {blocked}");
    }
}

#[test]
fn invalid_token_and_secret_files_fail_closed_without_leakage() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("work");
    fs::create_dir(&root).unwrap();
    fs::write(root.join(".env"), b"API_KEY=supersecretvalue\n").unwrap();
    fs::write(root.join("auth.json"), b"{\"token\":\"leaked\"}\n").unwrap();
    fs::write(root.join("ok.txt"), b"public\n").unwrap();

    // Bad token must fail closed and never leak the expected token.
    let bad_cfg = AuthorizedConfig::read_only(
        &root,
        dir.path().join("state"),
        "expected-secret-token",
        "wrong-token",
    );
    let bad_replies = exchange(bad_cfg, &[("read_file", json!({"path": "ok.txt"}))]);
    let err_txt = by_id(&bad_replies, 2).to_string();
    assert_eq!(by_id(&bad_replies, 2)["result"]["isError"], true);
    assert!(!err_txt.contains("expected-secret-token"));
    assert!(!err_txt.contains("wrong-token"));

    // Valid token still blocks .env and auth.json and hides them from list_files.
    let ok_cfg = AuthorizedConfig::read_only(&root, dir.path().join("state"), "tok", "tok");
    let replies = exchange(
        ok_cfg,
        &[
            ("list_files", json!({"path": "."})),
            ("read_file", json!({"path": ".env"})),
            ("read_file", json!({"path": "auth.json"})),
        ],
    );
    let listed = payload(by_id(&replies, 2));
    let names: Vec<_> = listed["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    assert_eq!(names, vec!["ok.txt"]);
    assert_eq!(by_id(&replies, 3)["result"]["isError"], true);
    assert_eq!(by_id(&replies, 4)["result"]["isError"], true);
}

#[test]
fn symlink_escape_and_unapproved_mutations_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let outside = dir.path().join("outside.txt");
    fs::write(&outside, b"outside-secret").unwrap();
    symlink(&outside, root.join("link.txt")).unwrap();

    let mut cfg = AuthorizedConfig::read_only(&root, dir.path().join("state"), "tok", "tok");
    cfg.profile = AuthorizedProfile::Authorized; // Default DenyAllApprovals still blocks!
    let replies = exchange(
        cfg,
        &[
            ("read_file", json!({"path": "link.txt"})),
            (
                "write_file",
                json!({"path": "new.txt", "content": "blocked"}),
            ),
            (
                "run_command",
                json!({"program": "/bin/echo", "args": ["hi"]}),
            ),
        ],
    );
    assert_eq!(by_id(&replies, 2)["result"]["isError"], true);
    assert_eq!(by_id(&replies, 3)["result"]["isError"], true);
    assert_eq!(by_id(&replies, 4)["result"]["isError"], true);
    assert!(!root.join("new.txt").exists());
}

#[test]
fn authorized_write_edit_revision_check_backup_and_command_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let state = dir.path().join("state");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("doc.txt"), b"hello world").unwrap();

    let approvals = Arc::new(AllowAllApprovals {
        calls: AtomicUsize::new(0),
    });
    let cfg = AuthorizedConfig {
        root: root.clone(),
        state_dir: state.clone(),
        profile: AuthorizedProfile::Authorized,
        expected_token: "tok".into(),
        presented_token: "tok".into(),
        approval: approvals.clone(),
        admission: McpAdmission::default(),
        command_timeout: Duration::from_millis(200),
    };

    let read_res = exchange(cfg.clone(), &[("read_file", json!({"path": "doc.txt"}))]);
    let rev = payload(by_id(&read_res, 2))["revision"]
        .as_str()
        .unwrap()
        .to_string();

    let replies = exchange(
        cfg,
        &[
            (
                "edit_block",
                json!({
                    "path": "doc.txt",
                    "old_text": "world",
                    "new_text": "rust",
                    "expected_revision": "stale-rev"
                }),
            ),
            (
                "edit_block",
                json!({
                    "path": "doc.txt",
                    "old_text": "world",
                    "new_text": "rust",
                    "expected_revision": rev
                }),
            ),
            (
                "run_command",
                json!({"program": "/bin/echo", "args": ["ok"]}),
            ),
            (
                "run_command",
                json!({"program": "/bin/sleep", "args": ["2"]}),
            ),
        ],
    );

    // Stale revision rejected
    assert_eq!(by_id(&replies, 2)["result"]["isError"], true);
    // Valid revision succeeded and created backup
    assert!(by_id(&replies, 3)["result"]["isError"].is_null());
    let edit_out = payload(by_id(&replies, 3));
    let backup_path = Path::new(edit_out["backup"].as_str().unwrap());
    assert!(backup_path.exists());
    assert_eq!(fs::read(backup_path).unwrap(), b"hello world");
    assert_eq!(fs::read(root.join("doc.txt")).unwrap(), b"hello rust");
    // Command ok
    let cmd_ok = payload(by_id(&replies, 4));
    assert_eq!(cmd_ok["outcome"], "ok");
    assert_eq!(cmd_ok["stdout"], "ok\n");
    // Timed-out command fails closed without auto-retry
    assert_eq!(by_id(&replies, 5)["result"]["isError"], true);
    assert_eq!(approvals.calls.load(Ordering::Acquire), 4);
    // Reopen the durable store, not an in-memory result, and correlate the wire job ID.
    let store = yesko_state::store::Store::open(&state).unwrap();
    let listing: Value = serde_json::from_str(&store.list_json(0, 10).unwrap()).unwrap();
    let tasks = listing["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 3);
    let bodies: Vec<Value> = tasks
        .iter()
        .map(|task| {
            let id = task["id"].as_str().unwrap();
            assert!(id.starts_with("ud-task-"));
            serde_json::from_str(&store.spec(id).unwrap().unwrap()).unwrap()
        })
        .collect();
    assert!(bodies
        .iter()
        .any(|v| v["job_id"] == cmd_ok["job_id"] && v["outcome"] == "ok"));
    assert!(bodies
        .iter()
        .any(|v| v["action"] == "edit_block" && v["outcome"] == "ok"));
    assert!(bodies
        .iter()
        .any(|v| v["action"] == "run_command" && v["outcome"] == "timeout"));
}

#[test]
fn shared_read_profiles_reject_final_symlink_and_avoid_state_creation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let state = dir.path().join("state");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("a.txt"), b"alpha\nbeta\n").unwrap();
    fs::write(root.join("z.txt"), b"z").unwrap();
    symlink(root.join("a.txt"), root.join("link.txt")).unwrap();
    let calls = [
        ("read_file", json!({"path":"a.txt"})),
        ("list_files", json!({"path":".","limit":1,"offset":0})),
        ("read_file", json!({"path":"link.txt"})),
        ("read_file", json!({"path":"a.txt","unknown":true})),
    ];
    let rows = exchange(
        AuthorizedConfig::read_only(&root, &state, "tok", "tok"),
        &calls,
    );
    assert_eq!(payload(by_id(&rows, 2))["content"], "alpha\nbeta\n");
    assert_eq!(payload(by_id(&rows, 3))["entries"][0]["name"], "a.txt");
    assert_eq!(payload(by_id(&rows, 3))["nextOffset"], 1);
    assert_eq!(by_id(&rows, 4)["result"]["isError"], true);
    assert_eq!(by_id(&rows, 5)["result"]["isError"], true);
    assert!(!state.exists(), "read-only registry created mutation state");
}

#[test]
fn shared_read_wire_versions_preserve_results_and_budgets() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let state = dir.path().join("state");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("a.txt"), "alpha\nbeta\n").unwrap();
    fs::write(root.join("big.txt"), vec![b'x'; 40 * 1024]).unwrap();
    fs::write(root.join("huge.txt"), vec![b'x'; 256 * 1024 + 1]).unwrap();
    let common = [
        ("read_file", json!({"path":"a.txt"})),
        ("list_files", json!({"path":".","limit":1,"offset":1})),
        ("read_file", json!({"path":"big.txt"})),
        ("read_file", json!({"path":"huge.txt"})),
        ("read_file", json!({"path":"../outside"})),
        ("machine_status", json!({"unknown":true})),
        ("codex_usage", json!({"timezone":42})),
    ];
    let local = preview(&root, &state, &common);
    let auth = exchange(
        AuthorizedConfig::read_only(&root, &state, "tok", "tok"),
        &common,
    );
    let l = payload(by_id(&local, 2));
    let a = payload(by_id(&auth, 2));
    for key in ["path", "revision", "content"] {
        assert_eq!(l[key], a[key], "{key}");
    }
    assert_eq!(a.as_object().unwrap().len(), 3);
    assert_eq!(l["truncated"], false);
    let l = payload(by_id(&local, 3));
    let a = payload(by_id(&auth, 3));
    for key in ["path", "entries", "total", "nextOffset"] {
        assert_eq!(l[key], a[key], "{key}");
    }
    assert_eq!(a.as_object().unwrap().len(), 4);
    assert_eq!(l["nextCursor"], "big.txt");
    assert_eq!(
        payload(by_id(&local, 4))["content"].as_str().unwrap().len(),
        32 * 1024
    );
    assert_eq!(
        payload(by_id(&auth, 4))["content"].as_str().unwrap().len(),
        40 * 1024
    );
    for id in 5..=8 {
        assert_eq!(by_id(&local, id)["result"]["isError"], true);
        assert_eq!(by_id(&auth, id)["result"]["isError"], true);
    }
    let extended = [
        (
            "read_file",
            json!({"path":"a.txt","start_line":2,"line_count":1}),
        ),
        ("list_files", json!({"path":".","pattern":"a.txt"})),
    ];
    let local = preview(&root, &state, &extended);
    let auth = exchange(
        AuthorizedConfig::read_only(&root, &state, "tok", "tok"),
        &extended,
    );
    assert_eq!(payload(by_id(&local, 2))["content"], "beta\n");
    assert_eq!(payload(by_id(&local, 3))["total"], 1);
    for id in 2..=3 {
        assert_eq!(by_id(&auth, id)["result"]["isError"], true);
    }
    let denied = [
        ("machine_status", json!({})),
        ("list_files", json!({})),
        ("read_file", json!({"path":"a.txt"})),
        ("codex_usage", json!({})),
    ];
    let auth = exchange(
        AuthorizedConfig::read_only(&root, &state, "tok", "bad"),
        &denied,
    );
    for id in 2..=5 {
        assert_eq!(by_id(&auth, id)["result"]["isError"], true);
    }
    assert!(!state.exists());
}

#[test]
fn authorized_midflight_cancel_stops_synthetic_child() {
    use std::io::{BufReader, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::time::Instant;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let mut cfg = AuthorizedConfig::read_only(&root, dir.path().join("state"), "tok", "tok");
    cfg.profile = AuthorizedProfile::Authorized;
    cfg.approval = Arc::new(AllowAllApprovals {
        calls: AtomicUsize::new(0),
    });
    cfg.command_timeout = Duration::from_secs(8);
    let (server, mut client) = UnixStream::pair().unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let worker = std::thread::spawn(move || {
        let mut output = Vec::new();
        serve_authorized_rw(BufReader::new(server), &mut output, cfg).unwrap();
        parse_rows(output)
    });
    let calls = [(
        "run_command",
        json!({"program":"/bin/sh","args":["-c","printf started > started; /bin/sleep 3; printf finished > finished"]}),
    )];
    client.write_all(request_input(&calls).as_bytes()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !root.join("started").exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        root.join("started").exists(),
        "child never reached execution marker"
    );
    writeln!(
        client,
        "{}",
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}})
    )
    .unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let rows = worker.join().unwrap();
    let reply = by_id(&rows, 2);
    assert_eq!(reply["error"]["code"], -32800);
    assert!(reply["error"]["message"]
        .as_str()
        .unwrap()
        .contains("inspect state before retrying"));
    assert!(
        !root.join("finished").exists(),
        "cancelled child reached final side effect"
    );
    let store = yesko_state::store::Store::open(&dir.path().join("state")).unwrap();
    let rows: Value = serde_json::from_str(&store.list_json(0, 10).unwrap()).unwrap();
    let tasks = rows["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 1);
    let spec: Value = serde_json::from_str(
        &store
            .spec(tasks[0]["id"].as_str().unwrap())
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(spec["action"], "run_command");
    assert!(matches!(
        spec["outcome"].as_str(),
        Some("cancelled" | "uncertain")
    ));
}
