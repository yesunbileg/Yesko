//! Private module capabilities must not appear in the public Web contract.
#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use std::{io::Cursor, path::Path};
use yesko_mcp::{
    dispatch::serve,
    server::{ServerConfig, build_web_registry, web_capability, web_tool_ids},
};

fn reply(rows: &[Value], id: u64) -> &Value {
    rows.iter()
        .find(|row| row["id"].as_u64() == Some(id))
        .expect("JSON-RPC response for each request")
}

#[test]
fn public_registry_excludes_private_module_discovery_and_calls() {
    let root = tempfile::tempdir().expect("synthetic public workspace");
    let root = root.path().canonicalize().unwrap();
    let mut cfg = ServerConfig::new(&root, &root);
    let binary = Path::new(env!("CARGO_BIN_EXE_yesko-mcp"));
    cfg.image_worker = Some(binary.with_file_name("yesko-image-worker"));
    cfg.search_worker = binary.with_file_name("yesko-search-worker");
    let registry = build_web_registry(cfg).expect("public registry");
    let requests = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "clientInfo": {"name": "private-module-public-regression", "version": "1"},
                "capabilities": {}
            }
        }),
        json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"Blender","arguments":{"mode":"list"}}
        }),
        json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"Messenger","arguments":{"mode":"list"}}
        }),
    ];
    let input: String = requests
        .iter()
        .map(|request| format!("{request}\n"))
        .collect();
    let mut output = Vec::new();
    // The real public registry and normal MCP dispatcher; no TCP listener.
    serve(Cursor::new(input.as_bytes()), &mut output, &registry).unwrap();
    let rows: Vec<Value> = std::str::from_utf8(&output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let descriptors = reply(&rows, 2)["result"]["tools"].as_array().unwrap();
    assert!(descriptors.iter().any(|tool| tool["name"] == "list_files"));
    for (name, id) in [("Blender", 3), ("Messenger", 4)] {
        assert!(!web_tool_ids().contains(&name), "public tool ID {name}");
        assert!(web_capability(name).is_none(), "public grant lookup {name}");
        assert!(
            descriptors.iter().all(|tool| tool["name"] != name),
            "public discovery exposed {name}"
        );
        let response = reply(&rows, id);
        assert!(
            response["error"].is_object() || response["result"]["isError"] == true,
            "public dispatch did not deny {name}"
        );
    }
}
