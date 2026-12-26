//! Optional MCP presentation of an already authorized inventory. Backend
//! identity, grants, validation, activity and scheduling always use native IDs.
use serde_json::{json, Value};

pub(crate) const INSTRUCTIONS: &str =
    "For grouped tools, put one op and its fields inside call. Use only listed operations. Verify effects before retrying.";

// Group, short operation, native ID. Never derive a backend name from user input.
const ACTIONS: &[(&str, &str, &str)] = &[
    ("read", "file", "read_file"),
    ("read", "multiple", "read_multiple_files"),
    ("read", "list", "list_files"),
    ("read", "info", "get_file_info"),
    ("read", "image", "view_image"),
    ("search", "text", "search_text"),
    ("search", "start", "search_start"),
    ("search", "results", "search_results"),
    ("search", "list", "list_searches"),
    ("search", "stop", "search_stop"),
    ("edit", "block", "edit_block"),
    ("write", "file", "write_file"),
    ("write", "delete", "delete_file"),
    ("write", "mkdir", "create_directory"),
    ("write", "move", "move_file"),
    ("shell", "run", "run_command"),
    ("shell", "background", "run_long_command"),
    ("shell", "interactive", "process_start"),
    ("job", "input", "process_input"),
    ("job", "output", "process_output"),
    ("job", "list", "process_sessions"),
    ("job", "stop", "process_stop"),
    ("desktop_look", "snapshot", "desktop_snapshot"),
    ("desktop_look", "apps", "app_list"),
    ("desktop_look", "screenshot", "capture_screenshot"),
    ("desktop_look", "zoom", "desktop_zoom"),
    ("desktop_look", "ui", "desktop_ui"),
    ("desktop_look", "wait", "desktop_wait"),
    ("desktop_act", "launch", "app_launch"),
    ("desktop_act", "window", "window_action"),
    ("desktop_act", "activate", "desktop_ui_action"),
    ("desktop_act", "click", "desktop_click"),
    ("desktop_act", "drag", "desktop_drag"),
    ("desktop_act", "keyboard", "desktop_keyboard"),
];

const GROUPS: &[(&str, &str)] = &[
    ("read", "Read workspace files, metadata or directory pages."),
    ("search", "Search workspace files. Use nextOffset for more pages."),
    ("edit", "Replace exact literal matches in a UTF-8 file. Check expectedSha256 to avoid stale edits."),
    ("write", "Change workspace files or directories. Deletion is permanent. Moves never overwrite."),
    ("shell", "Execute one program directly with argument strings in the workspace."),
    ("job", "Manage retained program sessions by ID. Input is literal."),
    ("desktop_look", "Inspect the visible desktop. Coordinates are global logical points. UI references require the focused unlocked window."),
    ("desktop_act", "Control the desktop. Input requires the exact focused unlocked window. Never replay automatically."),
];

/// Resolve without modifying the request, including for HTTP preflight.
/// Ungrouped IDs remain valid for existing integrations during rollout.
pub(crate) fn target<'a>(enabled: bool, name: &'a str, args: &Value) -> Option<&'a str> {
    if !enabled || !GROUPS.iter().any(|(group, _)| *group == name) {
        return Some(name);
    }
    if args.as_object()?.len() != 1 {
        return None;
    }
    let op = args["call"]["op"].as_str()?;
    ACTIONS
        .iter()
        .find_map(|&(group, operation, id)| (group == name && operation == op).then_some(id))
}

pub(crate) fn resolve<'a>(enabled: bool, name: &'a str, args: &mut Value) -> Option<&'a str> {
    let id = target(enabled, name, args)?;
    if id != name {
        *args = args["call"].take();
        args.as_object_mut()?.remove("op")?;
    }
    Some(id)
}

pub(crate) fn catalog(enabled: bool, mut descriptors: Vec<Value>) -> Vec<Value> {
    if !enabled {
        return descriptors;
    }
    let mut result = Vec::new();
    for &(group, description) in GROUPS {
        let mut branches = Vec::new();
        let mut read_only = true;
        let mut destructive = false;
        let mut open_world = false;
        for &(family, op, id) in ACTIONS {
            if family != group {
                continue;
            }
            let Some(tool) = descriptors.iter_mut().find(|t| t["name"] == id) else {
                continue;
            };
            let hints = &tool["annotations"];
            read_only &= hints["readOnlyHint"] == true;
            destructive |= hints["readOnlyHint"] != true && hints["destructiveHint"] != false;
            open_world |= hints["openWorldHint"] != false;
            // Preserve conflicting types, defaults, limits and required fields
            // per action. Avoid a top-level union for MCP client compatibility.
            let mut branch = tool["inputSchema"].take();
            branch["properties"]["op"] = json!({"type":"string","enum":[op]});
            if let Some(required) = branch["required"].as_array_mut() {
                required.push(json!("op"));
            } else {
                branch["required"] = json!(["op"]);
            }
            branches.push(branch);
        }
        if branches.is_empty() {
            continue;
        }
        let mut tool = json!({
            "name":group,"description":description,
            "annotations":{"readOnlyHint":read_only,"destructiveHint":destructive,"openWorldHint":open_world},
            "inputSchema":{"type":"object","additionalProperties":false,"required":["call"],"properties":{"call":{}}}
        });
        tool["inputSchema"]["properties"]["call"]["anyOf"] = Value::Array(branches);
        result.push(tool);
    }
    // Private modules and optional clipboard keep their original contracts.
    result.extend(
        descriptors
            .into_iter()
            .filter(|t| !t["inputSchema"].is_null()),
    );
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dispatch::serve,
        modern_mcp,
        server::{
            build_isolated_web_registry, build_local_registry, build_private_web_registry,
            build_web_registry, isolated_web_tool_ids, ServerConfig,
        },
    };
    use std::{collections::BTreeSet, io::Cursor};

    fn fixture() -> (tempfile::TempDir, ServerConfig) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = ServerConfig::new(dir.path(), dir.path().join("state"));
        cfg.grouped_tools = true;
        (dir, cfg)
    }

    #[test]
    fn every_action_round_trips_with_its_own_schema() {
        let (_dir, cfg) = fixture();
        let native = build_web_registry(cfg).unwrap().descriptors();
        assert_eq!(catalog(false, native.clone()), native);
        let grouped = catalog(true, native.clone());
        assert_eq!(grouped.len(), 8);
        let mut seen = BTreeSet::new();
        for tool in &grouped {
            let group = tool["name"].as_str().unwrap();
            let branches = tool["inputSchema"]["properties"]["call"]["anyOf"]
                .as_array()
                .unwrap();
            for branch in branches {
                let op = &branch["properties"]["op"]["enum"][0];
                let mut args = json!({"call":{"op":op,"action":{"kind":"key","combo":"Tab"}}});
                let id = resolve(true, group, &mut args).unwrap();
                assert!(seen.insert(id));
                assert_eq!(args, json!({"action":{"kind":"key","combo":"Tab"}}));
                let source = native.iter().find(|t| t["name"] == id).unwrap();
                let mut expected = source["inputSchema"].clone();
                expected["properties"]["op"] = json!({"type":"string","enum":[op]});
                if expected["required"].is_null() {
                    expected["required"] = json!([]);
                }
                expected["required"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("op"));
                assert_eq!(&expected, branch, "{id}");
                if source["annotations"]["readOnlyHint"] != true {
                    assert_eq!(tool["annotations"]["readOnlyHint"], false);
                }
            }
        }
        assert_eq!(seen.len(), 34);
        assert_eq!(native.len(), seen.len());
        assert!(
            serde_json::to_vec(&grouped).unwrap().len()
                < serde_json::to_vec(&native).unwrap().len()
        );
    }

    #[test]
    fn local_modules_are_unchanged_and_envelope_is_closed() {
        let (_dir, cfg) = fixture();
        let native = build_local_registry(cfg).unwrap().descriptors();
        let grouped = catalog(true, native.clone());
        assert_eq!(grouped.len(), 4);
        for name in ["Messenger", "Blender"] {
            assert!(grouped.contains(native.iter().find(|d| d["name"] == name).unwrap()));
        }
        for mut invalid in [
            json!({"op":"file"}),
            json!({"call":{"op":"file"},"extra":1}),
            json!({"call":{"op":"delete"}}),
            json!({"call":[{"op":"list"}]}),
        ] {
            assert!(resolve(true, "read", &mut invalid).is_none());
        }
    }

    #[test]
    fn private_stdio_filters_before_grouping_and_dispatches_both_protocols() {
        let (dir, cfg) = fixture();
        std::fs::write(dir.path().join("sample.txt"), "read proof").unwrap();
        let registry = build_private_web_registry(cfg, &["read_file"]).unwrap();
        let meta = json!({(modern_mcp::VERSION_KEY):modern_mcp::VERSION,"io.modelcontextprotocol/clientCapabilities":{}});
        let args = json!({"call":{"op":"file","path":"sample.txt"}});
        let messages = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"fixture","version":"1"},"capabilities":{}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":meta}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read","arguments":args}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"_meta":meta,"name":"read","arguments":args}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"read","arguments":{"call":{"op":"list"}}}}),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read","arguments":{"call":{"op":"file","path":"sample.txt","extra":true}}}}),
        ];
        let input: String = messages.iter().map(|m| format!("{m}\n")).collect();
        let mut out = Vec::new();
        serve(Cursor::new(input), &mut out, &registry).unwrap();
        let rows: Vec<Value> = std::str::from_utf8(&out)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        let reply = |id| rows.iter().find(|r| r["id"] == id).unwrap();
        let tools = &reply(2)["result"]["tools"];
        assert_eq!(tools, &reply(3)["result"]["tools"]);
        assert_eq!(tools.as_array().unwrap().len(), 1);
        assert_eq!(tools[0]["name"], "read");
        let calls = &tools[0]["inputSchema"]["properties"]["call"]["anyOf"];
        assert_eq!(calls.as_array().unwrap().len(), 1);
        assert_eq!(calls[0]["properties"]["op"]["enum"], json!(["file"]));
        for id in [4, 5] {
            assert!(
                reply(id).to_string().contains("read proof"),
                "{}",
                reply(id)
            );
        }
        assert_eq!(reply(6)["error"]["code"], -32602);
        assert_eq!(reply(7)["result"]["isError"], true);
    }

    #[test]
    #[ignore = "writes both MCP catalogs to a new temporary directory for external token measurement"]
    fn dump_grouped_catalogs() {
        let (_dir, cfg) = fixture();
        let out = tempfile::Builder::new()
            .prefix("yesko-catalog-")
            .tempdir()
            .unwrap()
            .keep();
        let mut secure = cfg.clone();
        secure.isolated_policy = Some(std::sync::Arc::new(
            yesko_core::exec::workspace_policy::WorkspacePolicy {
                allowed_directories: vec![cfg.root.clone()],
                blocked_commands: vec![],
            },
        ));
        for (name, registry) in [
            (
                "secure",
                build_isolated_web_registry(secure, isolated_web_tool_ids()).unwrap(),
            ),
            ("web", build_web_registry(cfg.clone()).unwrap()),
            ("local", build_local_registry(cfg).unwrap()),
        ] {
            for (suffix, enabled) in [("before", false), ("after", true)] {
                let tools = catalog(enabled, registry.descriptors());
                let json = modern_mcp::tool_list(tools).to_string();
                let file = out.join(format!("{name}-{suffix}.json"));
                std::fs::write(&file, &json).unwrap();
                println!("{} {} bytes", file.display(), json.len());
            }
        }
    }
}
