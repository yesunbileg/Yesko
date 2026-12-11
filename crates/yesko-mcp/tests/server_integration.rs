//! Source-level regression gates for the standalone, non-deployed Rust MCP preview.
#![cfg(target_os = "linux")]
use serde_json::{json, Value};
use std::{fs, io::Cursor, path::Path};
use yesko_mcp::server::{serve_rw, ServerConfig};

fn exchange(root: &Path, calls: &[(&str, Value)]) -> Vec<Value> {
    let init = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "clientInfo": {"name": "yesko-mcp-test", "version": "1"},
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
    serve_rw(
        Cursor::new(input.into_bytes()),
        &mut output,
        ServerConfig::new(root, root),
    )
    .expect("valid stdio exchange");
    let text = String::from_utf8(output).expect("JSON-RPC output is UTF-8");
    text.lines()
        .map(|line| serde_json::from_str(line).expect("JSON-RPC line"))
        .collect()
}

fn result(rows: &[Value], id: usize) -> &Value {
    rows.iter()
        .find(|row| row["id"].as_u64() == Some(id as u64))
        .expect("reply for request ID")
}

fn text_payload(row: &Value) -> Value {
    let value = row["result"]["content"][0]["text"]
        .as_str()
        .expect("MCP text");
    serde_json::from_str(value).expect("JSON text tool result")
}

#[test]
fn read_only_discovery_never_advertises_mutation_or_legacy_memory() {
    let dir = tempfile::tempdir().unwrap();
    let replies = exchange(dir.path(), &[("tools/list", json!({}))]);
    let listing = &result(&replies, 2)["result"]["tools"];
    let names: Vec<_> = listing
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in ["machine_status", "list_files", "read_file", "codex_usage"] {
        assert!(names.contains(&expected), "missing {expected}");
    }
    for prohibited in [
        "write_file",
        "edit_block",
        "run_command",
        "memory_status",
        "memory_ask",
    ] {
        assert!(!names.contains(&prohibited), "unexpected {prohibited}");
    }
}

#[test]
fn paging_is_sorted_and_bounded() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("z.txt"), b"Z").unwrap();
    fs::write(dir.path().join("a.txt"), b"A").unwrap();
    let replies = exchange(
        dir.path(),
        &[
            ("list_files", json!({"path": ".", "limit": 1, "offset": 0})),
            ("list_files", json!({"path": ".", "limit": 1, "offset": 1})),
        ],
    );
    let first = text_payload(result(&replies, 2));
    let second = text_payload(result(&replies, 3));
    assert_eq!(first["entries"][0]["name"], "a.txt");
    assert_eq!(second["entries"][0]["name"], "z.txt");
    assert_eq!(first["nextOffset"], 1);
    assert!(second["nextOffset"].is_null());
}

#[test]
fn read_file_denies_traversal_and_invalid_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("allowed");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("hello.txt"), b"hello").unwrap();
    fs::write(dir.path().join("outside.txt"), b"private").unwrap();
    let replies = exchange(
        &root,
        &[
            ("read_file", json!({"path": "hello.txt"})),
            ("read_file", json!({"path": "../outside.txt"})),
            ("read_file", json!({"path": "hello.txt", "bad": true})),
            (
                "write_file",
                json!({"path": "hello.txt", "content": "OVERWRITTEN"}),
            ),
        ],
    );
    assert_eq!(text_payload(result(&replies, 2))["content"], "hello");
    assert_eq!(result(&replies, 3)["result"]["isError"], true);
    assert_eq!(result(&replies, 4)["result"]["isError"], true);
    assert!(result(&replies, 5).get("error").is_some());
    assert_eq!(fs::read(root.join("hello.txt")).unwrap(), b"hello");
    assert_eq!(
        fs::read(dir.path().join("outside.txt")).unwrap(),
        b"private"
    );
}

#[test]
fn machine_status_refuses_nonempty_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let rows = exchange(
        dir.path(),
        &[("machine_status", json!({"unapproved": true}))],
    );
    assert_eq!(result(&rows, 2)["result"]["isError"], true);
}

#[test]
fn read_file_rejects_missing_and_non_utf8_content() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("binary.bin"), [0xff, 0x00]).unwrap();
    let rows = exchange(
        dir.path(),
        &[
            ("read_file", json!({"path": "missing.txt"})),
            ("read_file", json!({"path": "binary.bin"})),
        ],
    );
    assert_eq!(result(&rows, 2)["result"]["isError"], true);
    assert_eq!(result(&rows, 3)["result"]["isError"], true);
}

#[test]
fn read_only_preview_blocks_secret_files_and_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    fs::create_dir_all(root.join("nested")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    fs::write(root.join("visible.txt"), b"synthetic-public-ok\n").unwrap();
    fs::write(root.join(".env"), b"SYNTHETIC_SECRET=12345\n").unwrap();
    fs::write(root.join(".env.local"), b"SYNTHETIC_LOCAL=67890\n").unwrap();
    fs::write(root.join("auth.json"), b"{\"token\":\"synthetic\"}\n").unwrap();
    fs::write(root.join("tls.key"), b"SYNTHETIC-KEY\n").unwrap();
    fs::write(root.join("nested/.env"), b"SYNTHETIC_NESTED=abc\n").unwrap();
    fs::write(outside.join(".env"), b"SYNTHETIC_OUTSIDE=xyz\n").unwrap();

    symlink(root.join(".env"), root.join("alias.txt")).unwrap();
    symlink(outside.join(".env"), root.join("nested/escape.txt")).unwrap();

    let rows = exchange(
        &root,
        &[
            ("list_files", json!({"path": "."})),
            ("read_file", json!({"path": ".env"})),
            ("read_file", json!({"path": ".env.local"})),
            ("read_file", json!({"path": "auth.json"})),
            ("read_file", json!({"path": "tls.key"})),
            ("read_file", json!({"path": "nested/.env"})),
            ("read_file", json!({"path": "alias.txt"})),
            ("read_file", json!({"path": "nested/escape.txt"})),
            ("read_file", json!({"path": "../outside/.env"})),
            ("read_file", json!({"path": "visible.txt"})),
        ],
    );

    let listed = text_payload(result(&rows, 2));
    let names: Vec<_> = listed["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    assert!(names.contains(&"visible.txt"));
    for hidden in [".env", ".env.local", "auth.json", "tls.key"] {
        assert!(!names.contains(&hidden), "leaked {hidden} in list_files");
    }

    for id in 3..=10 {
        let reply = result(&rows, id);
        assert_eq!(reply["result"]["isError"], true, "call {id} should fail");
        assert!(
            !reply.to_string().contains("SYNTHETIC_"),
            "call {id} leaked secret content"
        );
    }
    assert_eq!(
        text_payload(result(&rows, 11))["content"],
        "synthetic-public-ok\n"
    );
}
