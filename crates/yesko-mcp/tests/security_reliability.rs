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

fn exchange(cfg: AuthorizedConfig, calls: &[(&str, Value)]) -> Vec<Value> {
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
    let mut output = Vec::new();
    serve_authorized_rw(Cursor::new(input.into_bytes()), &mut output, cfg).unwrap();
    String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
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
}
