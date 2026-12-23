//! Workspace tool regression gates against the same registry used by Yesko Web.
#![cfg(target_os = "linux")]
use serde_json::{json, Value};
use std::{fs, io::Cursor, path::Path};
use yesko_mcp::{
    dispatch::serve,
    server::{build_web_registry, ServerConfig},
};

fn exchange(root: &Path, calls: &[(&str, Value)]) -> Vec<Value> {
    exchange_with_config(ServerConfig::new(root, root), calls)
}

fn exchange_with_config(mut config: ServerConfig, calls: &[(&str, Value)]) -> Vec<Value> {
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
    let binary = Path::new(env!("CARGO_BIN_EXE_yesko-mcp"));
    config.image_worker = Some(binary.with_file_name("yesko-image-worker"));
    config.search_worker = binary.with_file_name("yesko-search-worker");
    let registry = build_web_registry(config).unwrap();
    serve(Cursor::new(input.into_bytes()), &mut output, &registry).expect("valid tool exchange");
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
fn discovery_advertises_the_complete_web_contract() {
    let dir = tempfile::tempdir().unwrap();
    let replies = exchange(dir.path(), &[("tools/list", json!({}))]);
    let listing = &result(&replies, 2)["result"]["tools"];
    let names: Vec<_> = listing
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        names,
        [
            "app_launch",
            "app_list",
            "capture_screenshot",
            "create_directory",
            "delete_file",
            "desktop_click",
            "desktop_drag",
            "desktop_keyboard",
            "desktop_snapshot",
            "desktop_ui",
            "desktop_ui_action",
            "desktop_wait",
            "desktop_zoom",
            "edit_block",
            "get_file_info",
            "list_files",
            "list_searches",
            "move_file",
            "process_input",
            "process_output",
            "process_sessions",
            "process_start",
            "process_stop",
            "read_file",
            "read_multiple_files",
            "run_command",
            "run_long_command",
            "search_results",
            "search_start",
            "search_stop",
            "search_text",
            "view_image",
            "window_action",
            "write_file",
        ]
    );
    for prohibited in ["machine_status", "memory_status", "memory_ask"] {
        assert!(!names.contains(&prohibited), "unexpected {prohibited}");
    }
    let contract = yesko_contract::mcp::tools();
    assert_eq!(
        listing.as_array().unwrap().len(),
        contract.as_object().unwrap().len()
    );
    for descriptor in listing.as_array().unwrap() {
        let name = descriptor["name"].as_str().unwrap();
        assert_eq!(
            descriptor["inputSchema"], contract[name]["inputSchema"],
            "{name}"
        );
        assert_eq!(
            descriptor["annotations"], contract[name]["annotations"],
            "{name}"
        );
        assert!(descriptor["description"].is_string(), "{name}");
    }
    for name in [
        "create_directory",
        "delete_file",
        "edit_block",
        "move_file",
        "write_file",
        "search_start",
        "search_results",
        "search_stop",
        "list_searches",
    ] {
        let descriptor = listing
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .unwrap();
        assert!(descriptor["title"].is_string());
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
fn get_file_info_preserves_metadata_contract_and_denies_unsafe_paths() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("workspace");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("fixture.txt"), b"safe!").unwrap();
    fs::write(root.join(".env"), b"test-only-secret").unwrap();
    fs::write(dir.path().join("outside.txt"), b"outside").unwrap();
    symlink(dir.path().join("outside.txt"), root.join("link.txt")).unwrap();

    let rows = exchange(
        &root,
        &[
            ("get_file_info", json!({"path":"fixture.txt"})),
            ("get_file_info", json!({"path":"."})),
            ("get_file_info", json!({"path":"../outside.txt"})),
            ("get_file_info", json!({"path":".env"})),
            ("get_file_info", json!({"path":"link.txt"})),
            ("get_file_info", json!({"path":"missing.txt"})),
            ("get_file_info", json!({"path":"fixture.txt","extra":true})),
        ],
    );
    let file = text_payload(result(&rows, 2));
    assert_eq!(file["type"], "file");
    assert_eq!(file["sizeBytes"], 5);
    let timestamp = file["modifiedAt"].as_str().expect("UTC timestamp");
    assert!(
        timestamp.ends_with('Z') && timestamp.contains('T'),
        "{timestamp}"
    );
    let directory = text_payload(result(&rows, 3));
    assert_eq!(directory["type"], "directory");
    assert!(directory["sizeBytes"].is_null());
    for id in 4..=8 {
        assert_eq!(result(&rows, id)["result"]["isError"], true, "request {id}");
    }
}

#[test]
fn read_multiple_files_retains_order_budget_and_per_item_errors() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("workspace");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("large.txt"), vec![b'A'; 250_000]).unwrap();
    fs::write(root.join("too-big.txt"), vec![b'B'; 20_000]).unwrap();
    fs::write(root.join("last.txt"), b"ok").unwrap();
    fs::write(root.join("invalid.bin"), [0xff, 0x00]).unwrap();
    fs::write(root.join(".env"), b"SYNTHETIC_SECRET").unwrap();
    fs::write(dir.path().join("outside.txt"), b"outside").unwrap();
    symlink(dir.path().join("outside.txt"), root.join("link.txt")).unwrap();
    let names = [
        "large.txt",
        "missing.txt",
        "too-big.txt",
        "last.txt",
        "invalid.bin",
        ".env",
        "link.txt",
        "../outside.txt",
    ];
    let rows = exchange(
        &root,
        &[
            ("read_multiple_files", json!({"paths":names})),
            ("read_multiple_files", json!({"paths":[]})),
            (
                "read_multiple_files",
                json!({"paths": vec!["last.txt"; 11]}),
            ),
            (
                "read_multiple_files",
                json!({"paths":["last.txt"], "unexpected":true}),
            ),
        ],
    );
    let batch = text_payload(result(&rows, 2));
    assert_eq!(batch["totalBytes"], 250_002);
    let results = batch["results"].as_array().unwrap();
    assert_eq!(results.len(), names.len());
    for (index, original) in names.iter().enumerate() {
        assert_eq!(results[index]["path"], *original);
    }
    for index in [0, 3] {
        assert_eq!(results[index]["ok"], true, "{index}");
    }
    assert_eq!(results[3]["text"], "ok");
    assert_eq!(results[0]["text"].as_str().unwrap().len(), 250_000);
    for index in [1, 2, 4, 5, 6, 7] {
        assert_eq!(results[index]["ok"], false, "{index}");
        let error = results[index]["error"].as_str().expect("item-local error");
        assert!(!error.contains("SYNTHETIC_SECRET"));
        assert!(!error.contains("outside.txt"));
    }
    for id in [3, 4, 5] {
        assert_eq!(result(&rows, id)["result"]["isError"], true, "{id}");
    }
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
    assert_eq!(result(&replies, 5)["result"]["isError"], true);
    assert_eq!(
        result(&replies, 5)["result"]["content"][0]["text"],
        "File already exists. Ask the user before replacing it, then set overwrite=true."
    );
    assert_eq!(fs::read(root.join("hello.txt")).unwrap(), b"hello");
    assert_eq!(
        fs::read(dir.path().join("outside.txt")).unwrap(),
        b"private"
    );
}

#[test]
fn web_mutations_preserve_wire_receipts_and_reject_unsafe_targets() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    use yesko_platform::file_ops::revision;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let search = dir.path().join("state/search");
    let mut config = ServerConfig::new(&root, &search);
    config.backup_dir = dir.path().join("state/backups");
    let call =
        |name, args| exchange_with_config(config.clone(), &[(name, args)])[1]["result"].clone();
    let text = |result: &Value| result["content"][0]["text"].as_str().unwrap().to_owned();
    let payload = |name, args| serde_json::from_str::<Value>(&text(&call(name, args))).unwrap();

    let args = json!({"path": "sub\\nested/"});
    assert_eq!(
        payload("create_directory", args.clone()),
        json!({"path":"sub\\nested/","created":true})
    );
    assert_eq!(
        payload("create_directory", args),
        json!({"path":"sub\\nested/","created":false})
    );
    assert_eq!(
        fs::metadata(root.join("sub/nested"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        text(&call(
            "write_file",
            json!({"path":"sub/a.txt","content":"é é"})
        )),
        "Wrote 5 bytes to sub/a.txt."
    );
    let path = root.join("sub/a.txt");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let edit = |sha: &str, n| {
        json!({
            "path": "sub/a.txt", "oldString": "é", "newString": "new",
            "expectedReplacements": n, "expectedSha256": sha
        })
    };
    let previous = revision("é é".as_bytes());
    assert_eq!(
        call("edit_block", edit(&"0".repeat(64), 2))["isError"],
        true
    );
    assert_eq!(call("edit_block", edit(&previous, 1))["isError"], true);
    assert_eq!(fs::read_to_string(&path).unwrap(), "é é");
    assert_eq!(
        payload("edit_block", edit(&previous, 2)),
        json!({
            "path": path, "previousSha256": previous, "sha256": revision(b"new new"), "replacements": 2
        })
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    fs::write(root.join("taken.txt"), "existing").unwrap();
    let move_args = |destination| json!({"source":"sub\\a.txt","destination":destination});
    assert_eq!(call("move_file", move_args("taken.txt"))["isError"], true);
    assert_eq!(
        payload("move_file", move_args("sub/nested/b.txt")),
        json!({
            "source":"sub\\a.txt", "destination":"sub/nested/b.txt", "moved":true
        })
    );

    symlink(root.join("sub/nested/b.txt"), root.join("linked")).unwrap();
    for (name, args) in [
        (
            "write_file",
            json!({"path":"linked","content":"no","overwrite":true}),
        ),
        ("write_file", json!({"path":"sub\\.env","content":"no"})),
        (
            "write_file",
            json!({"path":"large.txt","content":"é".repeat(131_073)}),
        ),
        ("delete_file", json!({"path":"linked"})),
        ("delete_file", json!({"path":"sub/nested"})),
        (
            "move_file",
            json!({"source":"sub/nested/b.txt","destination":"../escaped"}),
        ),
        ("create_directory", json!({"path":"sub/../escape"})),
    ] {
        assert_eq!(call(name, args)["isError"], true, "{name}");
    }
    assert_eq!(fs::read(root.join("taken.txt")).unwrap(), b"existing");
    assert_eq!(fs::read(root.join("sub/nested/b.txt")).unwrap(), b"new new");
    assert_eq!(
        text(&call("delete_file", json!({"path":"sub/nested/b.txt"}))),
        "Deleted sub/nested/b.txt."
    );
    assert!(fs::symlink_metadata(root.join("linked"))
        .unwrap()
        .is_symlink());
    assert!(!search.exists());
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

#[test]
fn error_messages_and_next_steps_are_distinct_and_accurate() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("binary.bin"), [0xff, 0xfe, 0x00]).unwrap();
    let big = "line of log data for testing partial read\n".repeat(7000); // > 256 KiB
    fs::write(dir.path().join("big.log"), &big).unwrap();

    let rows = exchange(
        dir.path(),
        &[
            ("read_file", json!({"path": "missing.txt"})),
            ("read_file", json!({"path": "binary.bin"})),
            ("read_file", json!({"path": "big.log"})),
            (
                "read_file",
                json!({"path": "big.log", "start_line": 6990, "line_count": 5}),
            ),
        ],
    );

    let missing_txt = result(&rows, 2)["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert_eq!(result(&rows, 2)["result"]["isError"], true);
    assert!(missing_txt.contains("not_found"), "got: {missing_txt}");
    assert!(!missing_txt.contains("Tool operation failed"));

    let bin_txt = result(&rows, 3)["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert_eq!(result(&rows, 3)["result"]["isError"], true);
    assert!(bin_txt.contains("non_utf8"), "got: {bin_txt}");
    assert!(!bin_txt.contains("Invalid tool arguments"));

    let big_txt = result(&rows, 4)["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert_eq!(result(&rows, 4)["result"]["isError"], true);
    assert!(big_txt.contains("file_too_large"), "got: {big_txt}");
    assert!(big_txt.contains("read in parts"), "got: {big_txt}");
    assert!(!big_txt.contains("Permission required"));

    assert_ne!(result(&rows, 5)["result"]["isError"], true);
    let partial = text_payload(result(&rows, 5));
    assert_eq!(partial["start_line"], 6990);
    assert_eq!(partial["end_line"], 6994);
    assert_eq!(partial["total_lines"], 7000);
    assert_eq!(partial["truncated"], true);
    assert_eq!(partial["next_line"], 6995);
}

#[test]
fn list_files_supports_pattern_filter_and_cursor_pagination() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["alpha.log", "beta.txt", "gamma.log", "delta.log"] {
        fs::write(dir.path().join(name), b"x").unwrap();
    }
    let rows = exchange(
        dir.path(),
        &[
            (
                "list_files",
                json!({"path": ".", "pattern": "*.log", "limit": 2}),
            ),
            (
                "list_files",
                json!({"path": ".", "pattern": "*.log", "limit": 2, "cursor": "delta.log"}),
            ),
        ],
    );
    let p1 = text_payload(result(&rows, 2));
    assert_eq!(p1["total"], 3);
    assert_eq!(p1["entries"][0]["name"], "alpha.log");
    assert_eq!(p1["entries"][1]["name"], "delta.log");
    assert_eq!(p1["nextCursor"], "delta.log");
    assert_eq!(p1["truncated"], true);

    let p2 = text_payload(result(&rows, 3));
    assert_eq!(p2["entries"].as_array().unwrap().len(), 1);
    assert_eq!(p2["entries"][0]["name"], "gamma.log");
    assert!(p2["nextCursor"].is_null());
    assert_eq!(p2["truncated"], false);
}

#[test]
fn revision_cursor_descriptor_is_additive() {
    let dir = tempfile::tempdir().unwrap();
    let rows = exchange(dir.path(), &[("tools/list", json!({}))]);
    let tools = result(&rows, 2)["result"]["tools"].as_array().unwrap();
    let list = tools.iter().find(|v| v["name"] == "list_files").unwrap();
    assert_eq!(
        list["inputSchema"]["properties"]["revision_cursor"]["type"],
        "string"
    );
    assert_eq!(
        list["inputSchema"]["properties"]["cursor"]["type"],
        "string"
    );
    assert_eq!(
        list["inputSchema"]["properties"]["offset"]["type"],
        "integer"
    );
}

#[test]
fn revision_cursor_first_page_preserves_legacy_fields() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["a.txt", "b.txt", "c.txt"] {
        fs::write(dir.path().join(name), b"x").unwrap();
    }
    let rows = exchange(dir.path(), &[("list_files", json!({"limit":1}))]);
    let page = text_payload(result(&rows, 2));
    assert_eq!(page["nextCursor"], "a.txt");
    assert_eq!(page["nextOffset"], 1);
    assert!(page["nextRevisionCursor"]
        .as_str()
        .is_some_and(|s| s.starts_with("r1:")));
}

#[test]
fn revision_cursor_stale_result_over_live_stdio() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    for name in ["a.txt", "b.txt", "c.txt"] {
        fs::write(dir.path().join(name), b"x").unwrap();
    }
    let config = ServerConfig::new(dir.path(), dir.path().join("unused-state"));
    let (server, mut client) = UnixStream::pair().unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let worker = std::thread::spawn(move || {
        let mut writer = server.try_clone().unwrap();
        let registry = build_web_registry(config).unwrap();
        serve(BufReader::new(server), &mut writer, &registry).unwrap();
    });
    let mut reader = BufReader::new(client.try_clone().unwrap());
    let mut receive = || {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        serde_json::from_str::<Value>(&line).unwrap()
    };
    writeln!(client,"{}",json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"paging-test","version":"1"},"capabilities":{}}})).unwrap();
    assert_eq!(receive()["id"], 1);
    writeln!(
        client,
        "{}",
        json!({"jsonrpc":"2.0","method":"notifications/initialized"})
    )
    .unwrap();
    let request = |id, args: Value| json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"list_files","arguments":args}});
    writeln!(client, "{}", request(2, json!({"limit":1}))).unwrap();
    let first = text_payload(&receive());
    let token = first["nextRevisionCursor"].as_str().unwrap();
    writeln!(
        client,
        "{}",
        request(3, json!({"limit":1,"revision_cursor":token}))
    )
    .unwrap();
    let second = text_payload(&receive());
    assert_eq!(second["entries"][0]["name"], "b.txt");
    fs::write(dir.path().join("new.txt"), b"x").unwrap();
    writeln!(
        client,
        "{}",
        request(4, json!({"revision_cursor":second["nextRevisionCursor"]}))
    )
    .unwrap();
    let stale = receive();
    assert_eq!(stale["id"], 4);
    assert_eq!(stale["result"]["isError"], true);
    assert!(stale["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("[stale_cursor]"));
    client.shutdown(Shutdown::Write).unwrap();
    worker.join().unwrap();
    assert!(!dir.path().join("unused-state").exists());
}

#[test]
fn shared_search_is_confined_strict_utf8_and_bounded() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("workspace");
    fs::create_dir_all(root.join("nested")).unwrap();
    fs::write(root.join("nested/a.txt"), "first\nNeedle next\n").unwrap();
    fs::write(root.join(".env"), "Needle secret").unwrap();
    fs::write(root.join("binary"), b"Needle\0").unwrap();
    fs::write(root.join("large"), vec![b'x'; 32769]).unwrap();
    fs::write(tmp.path().join("outside"), "Needle outside").unwrap();
    symlink(tmp.path(), root.join("alias")).unwrap();
    let rows = exchange(
        &root,
        &[
            (
                "search_text",
                json!({"pattern":"needle","ignore_case":true}),
            ),
            ("search_text", json!({"pattern":"Needle","path":".."})),
            ("search_text", json!({"pattern":"Needle","limit":0})),
            ("search_text", json!({"pattern":"Needle","limit":1})),
        ],
    );
    let value = text_payload(result(&rows, 2));
    assert_eq!(
        value["matches"],
        json!([{"path":"nested/a.txt","line":2,"text":"Needle next"}])
    );
    assert_eq!(value["truncated"], true);
    assert_eq!(value["skippedFiles"], 2);
    for id in [3, 4] {
        assert_eq!(result(&rows, id)["result"]["isError"], true);
    }
    assert_eq!(
        text_payload(result(&rows, 5))["matches"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn background_search_retains_pages_across_registry_reopens() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("workspace");
    let state = fixture.path().join("private/search");
    let config = ServerConfig::new(&root, &state);
    fs::create_dir(&root).unwrap();
    fs::write(root.join("fixture.txt"), "needle one\nNeedle two\n").unwrap();
    let call = |name, args| {
        let rows = exchange_with_config(config.clone(), &[(name, args)]);
        result(&rows, 2).clone()
    };
    let started = text_payload(&call(
        "search_start",
        json!({"directory":".","pattern":"needle"}),
    ));
    let id = started["id"].as_str().unwrap();
    assert!(id.starts_with("yesko-s-"));
    let deadline = Instant::now() + Duration::from_secs(5);
    let first = loop {
        let page = text_payload(&call("search_results", json!({"id":id,"limit":1})));
        if page["running"] == false {
            break page;
        }
        assert!(Instant::now() < deadline, "{page}");
        std::thread::sleep(Duration::from_millis(15));
    };
    assert_eq!(first["totalSoFar"], 2);
    assert_eq!(first["nextOffset"], 1);
    assert_eq!(first["results"][0]["text"], "needle one\n");
    assert_eq!(first["exitCode"], "0");
    let next = text_payload(&call("search_results", json!({"id":id,"offset":1.0})));
    assert_eq!(next["results"][0]["text"], "Needle two\n");
    assert_eq!(next["nextOffset"], Value::Null);
    assert_eq!(
        text_payload(&call("search_stop", json!({"id":id}))),
        json!({"id":id,"stopped":true})
    );
    let inventory = text_payload(&call("list_searches", json!({})));
    assert_eq!(
        inventory["searches"],
        json!([{"id":id,"state":"succeeded","resultCount":2}])
    );
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let outside = call(
        "search_start",
        json!({"directory":fixture.path(),"pattern":"needle"}),
    );
    assert_eq!(
        outside["result"]["content"][0]["text"],
        "Outside desktop root"
    );
    let incorrect_prefix = call("search_stop", json!({"id":"ud-p-0000000000000000"}));
    assert_eq!(
        incorrect_prefix["result"]["content"][0]["text"],
        "Invalid tool arguments."
    );
    fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
    let unsafe_state = call("list_searches", json!({}));
    assert_eq!(unsafe_state["result"]["isError"], true);
    assert_eq!(
        unsafe_state["result"]["content"][0]["text"],
        "local tool operation failed"
    );
}

#[test]
fn view_image_returns_verified_png_and_rejects_unsafe_inputs() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let png = include_bytes!("../../yesko-platform/tests/fixtures/png");
    fs::write(root.join("valid.png"), png).unwrap();
    fs::write(root.join("invalid.png"), b"not an image").unwrap();
    fs::write(root.join(".env.png"), png).unwrap();
    fs::write(tmp.path().join("outside.png"), png).unwrap();
    symlink(tmp.path().join("outside.png"), root.join("link.png")).unwrap();
    fs::write(root.join("oversize.png"), vec![0; 2 * 1024 * 1024 + 1]).unwrap();
    let replies = exchange(
        &root,
        &[
            ("view_image", json!({"path":"valid.png"})),
            ("view_image", json!({"path":"invalid.png"})),
            ("view_image", json!({"path":"../outside.png"})),
            ("view_image", json!({"path":"link.png"})),
            ("view_image", json!({"path":".env.png"})),
            ("view_image", json!({"path":"oversize.png"})),
            ("view_image", json!({"path":"valid.png","extra":1})),
        ],
    );
    let image = &result(&replies, 2)["result"]["content"][0];
    assert_eq!(image["type"], "image");
    assert_eq!(image["mimeType"], "image/png");
    use base64::{engine::general_purpose::STANDARD, Engine};
    assert_eq!(
        STANDARD.decode(image["data"].as_str().unwrap()).unwrap(),
        png
    );
    for id in 3..=8 {
        assert_eq!(
            result(&replies, id)["result"]["isError"],
            true,
            "request {id}"
        );
    }
}

#[test]
fn root_web_socket_subtree_hidden_and_ancestors_not_mutable() {
    use std::os::unix::{
        fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt},
        net::UnixListener,
    };

    let fixture = tempfile::tempdir().unwrap();
    let ancestor = fixture.path().join("runtime");
    let private = ancestor.join(yesko_exec::workspace_policy::PRIVATE_WEB_STATE);
    fs::create_dir(&ancestor).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&private).unwrap();
    let socket = private.join("yesko.sock");
    let _listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    let socket_inode = fs::symlink_metadata(&socket).unwrap().ino();
    let protected = private.join("notes.txt");
    fs::write(&protected, b"fixture-private-marker\n").unwrap();
    let ordinary = ancestor.join("allowed.txt");
    fs::write(&ordinary, b"fixture-private-marker\n").unwrap();
    let alias = fixture.path().join("alias");
    symlink(&private, &alias).unwrap();
    let calls = [
        ("get_file_info", json!({"path": socket})),
        ("read_file", json!({"path": protected})),
        ("read_file", json!({"path": alias.join("notes.txt")})),
        ("list_files", json!({"path": private})),
        (
            "write_file",
            json!({"path": protected, "content":"changed","overwrite":true}),
        ),
        (
            "create_directory",
            json!({"path": private.join("subdirectory")}),
        ),
        ("delete_file", json!({"path": socket})),
        ("delete_file", json!({"path": ancestor})),
        (
            "move_file",
            json!({"source": ancestor, "destination": fixture.path().join("moved")}),
        ),
        (
            "move_file",
            json!({"source": ordinary, "destination": private.join("moved.txt")}),
        ),
        ("list_files", json!({"path": ancestor})),
        (
            "search_text",
            json!({"path": ancestor, "pattern":"fixture-private-marker"}),
        ),
    ];
    let rows = exchange(Path::new("/"), &calls);
    for id in 2..=11 {
        assert_eq!(result(&rows, id)["result"]["isError"], true, "request {id}");
    }
    assert_eq!(
        text_payload(result(&rows, 12))["entries"],
        json!([{"name":"allowed.txt", "kind":"file"}])
    );
    let matched = text_payload(result(&rows, 13));
    assert_eq!(matched["matches"].as_array().unwrap().len(), 1);
    assert_eq!(
        matched["matches"][0]["path"],
        ordinary.strip_prefix("/").unwrap().to_str().unwrap()
    );
    assert_eq!(fs::read(protected).unwrap(), b"fixture-private-marker\n");
    assert_eq!(fs::symlink_metadata(socket).unwrap().ino(), socket_inode);
}
