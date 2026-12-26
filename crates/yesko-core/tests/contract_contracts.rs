use serde_json::json;
use yesko_core::contract::{mcp, omni, wire, Registry};

#[test]
fn omni_defaults_and_required_fields() {
    assert_eq!(
        omni::validate(&json!({"op":"act","action":"demo"})).unwrap(),
        json!({"op":"act","readonly":false,"action":"demo","params":{},"background":true,"auth_retry":false,"dryrun":false})
    );
    for input in [
        json!({"op":"observe"}),
        json!({"op":"events","limit":true}),
        json!({"op":"events","limit":"2"}),
        json!({"op":"workflow","steps":[1]}),
        json!({"op":"observe","action":"x","fields":[1]}),
        json!({"op":"job","extra":"SECRET"}),
    ] {
        let err = omni::validate(&input).unwrap_err();
        assert_eq!(err.code, "invalid_params");
        assert!(!err.message.contains("SECRET"));
    }
    assert_eq!(
        omni::validate(&json!({"op":[]})).unwrap_err().code,
        "unsupported"
    );
    assert_eq!(
        omni::validate(&json!({"op":"artifact","ref":"x"})).unwrap()["length"],
        8192
    );
}

#[test]
fn registry_readonly_order_and_pagination() {
    let mut registry = Registry::default();
    for (name, readonly) in [
        ("demo.write", false),
        ("demo.read", true),
        ("demo.list", true),
    ] {
        registry.add(json!({"action":name,"description":"sample","readonly":readonly,"availability":{"status":"available"},"parameters":{"type":"object","properties":{},"additionalProperties":false}})).unwrap();
    }
    assert_eq!(
        registry.discover("demo sample", "", 0, 1, true).unwrap(),
        json!({"items":[{"action":"demo.read","readonly":true,"status":"available"}],"total":2,"next":1})
    );
    assert_eq!(
        registry
            .discover("", "demo.write", 0, 30, true)
            .unwrap_err()
            .code,
        "permission_required"
    );
    assert!(registry
        .validate("demo.read", &json!({"unknown":1}), true)
        .is_err());
}

#[test]
fn web_defaults_and_legacy_job_ids() {
    assert_eq!(
        mcp::validate_tool("process_output", &json!({"id":"ud-p-0123456789abcdef"})).unwrap(),
        json!({"id":"ud-p-0123456789abcdef","offset":0,"limitBytes":8192})
    );
    assert_eq!(
        mcp::validate_tool("list_files", &json!({})).unwrap(),
        json!({"path":".","limit":100,"offset":0})
    );
    assert_eq!(
        mcp::text_result("x"),
        json!({"content":[{"type":"text","text":"x"}]})
    );
}

#[test]
fn web_file_read_accepts_donor_offset_or_length_but_not_mixed_modes() {
    for args in [
        json!({"path":"sample.txt","offset":-2.0}),
        json!({"path":"sample.txt","length":1}),
        json!({"path":"sample.txt","start_line":2,"max_bytes":16}),
    ] {
        assert!(mcp::validate_tool("read_file", &args).is_ok(), "{args}");
    }
    for args in [
        json!({"path":"sample.txt","offset":-9_007_199_254_740_992_i64}),
        json!({"path":"sample.txt","offset":-0.5}),
        json!({"path":"sample.txt","length":1001}),
        json!({"path":"sample.txt","offset":0,"start_line":1}),
        json!({"path":"sample.txt","length":1,"line_count":1}),
        json!({"path":"sample.txt","offset":0,"max_bytes":1}),
        json!({"path":"sample.txt","offset":0,"byte_offset":1}),
    ] {
        assert!(mcp::validate_tool("read_file", &args).is_err(), "{args}");
    }
}

#[test]
fn web_search_results_accepts_continuations_past_one_hundred_thousand() {
    let id = "yesko-s-0123456789abcdef";
    for offset in [100_001, 2_097_152] {
        assert!(mcp::validate_tool("search_results", &json!({"id":id,"offset":offset})).is_ok());
    }
    assert!(mcp::validate_tool("search_results", &json!({"id":id,"offset":2_097_153})).is_err());
    assert!(mcp::validate_tool("list_searches", &json!({"offset":100_001})).is_err());
}

#[test]
fn every_web_tool_validates_arguments() {
    let process = "yesko-p-0123456789abcdef";
    let search = "yesko-s-0123456789abcdef";
    let cases = [
        ("app_list", json!({}), json!({"path":"/"})),
        (
            "app_launch",
            json!({"id":"foo.desktop"}),
            json!({"id":"../bad.desktop"}),
        ),
        ("desktop_snapshot", json!({}), json!({"window":"any"})),
        (
            "window_action",
            json!({"window":"w0123456789abcdef-1","action":"focus"}),
            json!({"window":"w0123456789abcdef-1","action":"raw"}),
        ),
        (
            "desktop_wait",
            json!({"window":"w0123456789abcdef-1","condition":"active","timeout_ms":100}),
            json!({"window":"w0123456789abcdef-1","condition":"anything"}),
        ),
        (
            "desktop_ui",
            json!({"window":"w0123456789abcdef-1"}),
            json!({"window":"0x12345"}),
        ),
        (
            "desktop_ui_action",
            json!({"window":"w0123456789abcdef-1","node":"u0123456789abcdef0123456789abcdef-0"}),
            json!({"window":"w0123456789abcdef-1","node":"org.freedesktop.DBus"}),
        ),
        (
            "desktop_click",
            json!({"window":"w0123456789abcdef-1","x":-700,"y":20}),
            json!({"window":"w0123456789abcdef-1","x":0,"y":0,"button":"forward"}),
        ),
        (
            "desktop_drag",
            json!({"window":"w0123456789abcdef-1","from":{"x":-700,"y":20},"to":{"x":-650,"y":100},"button":"middle"}),
            json!({"window":"w0123456789abcdef-1","from":{"x":0,"y":0},"to":{"x":0}}),
        ),
        (
            "desktop_keyboard",
            json!({"window":"w0123456789abcdef-1","action":{"kind":"text","text":"Сайн уу ☀"}}),
            json!({"window":"w0123456789abcdef-1","action":{"kind":"key","combo":"Ctrl++c"}}),
        ),
        (
            "capture_screenshot",
            json!({"target":{"kind":"output","name":"DP-1"}}),
            json!({"target":{"kind":"window","name":"DP-1"}}),
        ),
        (
            "desktop_zoom",
            json!({"x":-700,"y":20}),
            json!({"x":-700,"y":20,"width":2049}),
        ),
        (
            "create_directory",
            json!({"path":"tmp"}),
            json!({"path":""}),
        ),
        (
            "delete_file",
            json!({"path":"sample.txt"}),
            json!({"path":42}),
        ),
        (
            "edit_block",
            json!({"path":"sample.txt","oldString":"a","newString":"b"}),
            json!({"path":"sample.txt","oldString":"","newString":"b"}),
        ),
        (
            "get_file_info",
            json!({"path":"sample.txt"}),
            json!({"path":"x".repeat(2049)}),
        ),
        (
            "list_files",
            json!({"pattern":"*.txt","cursor":"sample.txt"}),
            json!({"limit":201}),
        ),
        ("list_searches", json!({}), json!({"offset":-1})),
        (
            "move_file",
            json!({"source":"a","destination":"b"}),
            json!({"source":"a"}),
        ),
        (
            "process_input",
            json!({"id":process,"input":"hello"}),
            json!({"id":process,"pressEnter":"true"}),
        ),
        ("process_output", json!({"id":process}), json!({"id":"bad"})),
        ("process_sessions", json!({}), json!({"extra":true})),
        (
            "process_start",
            json!({"command":"printf"}),
            json!({"command":""}),
        ),
        ("process_stop", json!({"id":process}), json!({"id":search})),
        (
            "read_file",
            json!({"path":"sample.txt","byte_offset":128,"max_bytes":1024}),
            json!({"path":"sample.txt","start_line":0}),
        ),
        (
            "read_multiple_files",
            json!({"paths":["a","b"]}),
            json!({"paths":[]}),
        ),
        (
            "run_command",
            json!({"command":"printf"}),
            json!({"command":"printf","timeoutMs":60001}),
        ),
        (
            "run_long_command",
            json!({"command":"printf","requestId":"demo"}),
            json!({"command":"printf","requestId":"has spaces"}),
        ),
        (
            "search_results",
            json!({"id":search,"limit":2}),
            json!({"id":search,"limit":0}),
        ),
        (
            "search_start",
            json!({"directory":".","pattern":"needle"}),
            json!({"directory":".","pattern":"needle","searchType":"unknown"}),
        ),
        ("search_stop", json!({"id":search}), json!({"id":process})),
        (
            "search_text",
            json!({"pattern":"needle","ignore_case":true}),
            json!({"pattern":""}),
        ),
        (
            "view_image",
            json!({"path":"sample.png"}),
            json!({"path":""}),
        ),
        (
            "write_file",
            json!({"path":"sample.txt","content":"a"}),
            json!({"path":"sample.txt","content":"a","overwrite":"true"}),
        ),
    ];
    assert_eq!(mcp::tools().as_object().unwrap().len(), cases.len());
    for (name, valid, invalid) in cases {
        assert_eq!(mcp::tools()[name]["name"], name);
        assert!(mcp::validate_tool(name, &valid).is_ok(), "{name}");
        assert_eq!(
            mcp::validate_tool(name, &invalid).unwrap_err().code,
            "invalid_params",
            "{name}"
        );
    }
}

#[test]
fn desktop_pointer_coordinates_are_exact_bounded_integers() {
    let window = "w0123456789abcdef-1";
    let click = json!({"window":window,"x":-32768.0,"y":32768});
    let click = mcp::validate_tool("desktop_click", &click).unwrap();
    assert_eq!(click["button"], "left");
    assert_eq!(click["x"].as_i64(), Some(-32768));
    let drag = json!({"window":window,"from":{"x":-700.0,"y":20.0},"to":{"x":-650,"y":100.0}});
    let drag = mcp::validate_tool("desktop_drag", &drag).unwrap();
    assert_eq!(drag["button"], "left");
    assert_eq!(drag["from"]["x"].as_i64(), Some(-700));
    assert_eq!(drag["to"]["y"].as_i64(), Some(100));
    for args in [
        json!({"x":0,"y":0}),
        json!({"window":"0x12345","x":0,"y":0}),
        json!({"window":window,"x":32769,"y":0}),
        json!({"window":window,"x":0,"y":-32769}),
        json!({"window":window,"x":0.5,"y":0}),
        json!({"window":window,"x":0,"y":0,"target":"cursor"}),
    ] {
        assert!(
            mcp::validate_tool("desktop_click", &args).is_err(),
            "{args}"
        );
    }
    for args in [
        json!({"window":window,"from":{"x":0,"y":0},"to":{"x":0,"y":0,"z":0}}),
        json!({"window":window,"from":[0,0],"to":{"x":0,"y":0}}),
        json!({"window":window,"from":{"x":0,"y":0},"to":{"x":0,"y":0.9}}),
    ] {
        assert!(mcp::validate_tool("desktop_drag", &args).is_err(), "{args}");
    }
}

#[test]
fn desktop_keyboard_selects_one_bounded_action() {
    let window = "w0123456789abcdef-1";
    let validate = |action| {
        mcp::validate_tool(
            "desktop_keyboard",
            &json!({"window":window,"action":action}),
        )
    };
    for action in [
        json!({"kind":"text","text":"🙂".repeat(256)}),
        json!({"kind":"key","combo":"Ctrl+Shift+Page_Up"}),
    ] {
        assert!(validate(action.clone()).is_ok(), "{action}");
    }
    for action in [
        json!({"kind":"text","text":""}),
        json!({"kind":"text","text":"🙂".repeat(257)}),
        json!({"kind":"text","text":"first\nsecond"}),
        json!({"kind":"text","text":"null\u{0000}byte"}),
        json!({"kind":"text","text":"control\u{0085}character"}),
        json!({"kind":"text","text":"a","combo":"Ctrl+c"}),
        json!({"kind":"key","combo":"Ctrl+c\n"}),
        json!({"kind":"key","combo":"Ctrl+A+B+C+D+E"}),
        json!({"kind":"key","combo":"x".repeat(65)}),
        json!({"kind":"other","text":"a"}),
    ] {
        assert!(validate(action.clone()).is_err(), "{action}");
    }
}

#[test]
fn screenshot_variants_and_revision_cursor_are_strict() {
    let region = json!({"target":{"kind":"region","x":-40,"y":0,"width":80,"height":60}});
    assert_eq!(
        mcp::validate_tool("capture_screenshot", &region).unwrap(),
        region
    );
    for target in [
        json!({"name":"DP-1"}),
        json!({"kind":"output","name":"DP-1","width":100}),
        json!({"kind":"region","x":0,"y":0,"width":0,"height":20}),
    ] {
        assert!(mcp::validate_tool("capture_screenshot", &json!({"target":target})).is_err());
    }
    let cursor = "r1:0123456789abcdef0123456789abcdef";
    let page = mcp::validate_tool("list_files", &json!({"revision_cursor":cursor})).unwrap();
    assert_eq!(
        page,
        json!({"path":".","limit":100,"revision_cursor":cursor})
    );
    assert_eq!(mcp::validate_tool("list_files", &page).unwrap(), page);
    for args in [
        json!({"revision_cursor":cursor,"offset":0}),
        json!({"revision_cursor":cursor,"cursor":"sample.txt"}),
        json!({"revision_cursor":"invalid"}),
    ] {
        assert!(mcp::validate_tool("list_files", &args).is_err());
    }
}

#[test]
fn wire_golden_and_fragmentation() {
    assert_eq!(wire::wl_string("abc").unwrap(), [4, 0, 0, 0, 97, 98, 99, 0]);
    let frame = wire::encode_msg(1, 1, &[2, 0, 0, 0]).unwrap();
    assert_eq!(frame, [1, 0, 0, 0, 1, 0, 12, 0, 2, 0, 0, 0]);
    for n in 0..frame.len() {
        let (events, remainder) = wire::parse_events(&frame[..n]).unwrap();
        assert!(events.is_empty());
        assert_eq!(remainder, &frame[..n]);
    }
    assert_eq!(
        wire::parse_events(&frame).unwrap().0[0].body,
        vec![2, 0, 0, 0]
    );
    assert!(wire::parse_events(&[1, 0, 0, 0, 0, 0, 4, 0]).is_err());
    assert!(wire::encode_msg(1, 0, &[1]).is_err());
    assert_eq!(wire::to_fixed(0.5 / 256.0).unwrap(), 0);
    assert_eq!(wire::to_fixed(1.5 / 256.0).unwrap(), 2);
    assert!(wire::to_fixed(f64::NAN).is_err());
    let mut global = 7u32.to_le_bytes().to_vec();
    global.extend(wire::wl_string("wl_seat").unwrap());
    global.extend(9u32.to_le_bytes());
    assert_eq!(
        wire::parse_global(&global).unwrap(),
        (7, "wl_seat".into(), 9)
    );
    assert!(wire::parse_global(&global[..global.len() - 1]).is_err());
}

#[test]
fn mcp_line_codec() {
    let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let encoded = mcp::encode_line(&request, 4096).unwrap();
    assert_eq!(encoded.last(), Some(&b'\n'));
    assert_eq!(mcp::decode_line(&encoded, 4096).unwrap(), request);
    assert!(mcp::decode_line(b"{}\n", 4096).is_err());
    assert!(mcp::decode_line(&encoded, 4).is_err());
}

#[test]
fn all_compact_operations() {
    for (op, params) in [
        ("discover", json!({})),
        ("observe", json!({"action":"x"})),
        ("act", json!({"action":"x"})),
        ("workflow", json!({"steps":[]})),
        ("job", json!({})),
        ("events", json!({})),
        ("artifact", json!({"ref":"x"})),
    ] {
        let mut request = params;
        request["op"] = json!(op);
        assert_eq!(omni::validate(&request).unwrap()["readonly"], false);
    }
}

#[test]
fn removed_or_local_only_tools_have_no_web_contract() {
    for name in [
        "developer_route",
        "remote_security_update",
        "remote_security_status",
        "remote_tool_history",
        "workspace",
        "memory_ask",
        "desktop_pointer",
    ] {
        assert_eq!(
            mcp::validate_tool(name, &json!({})).unwrap_err().code,
            "unsupported"
        );
    }
}

#[test]
fn wire_invalid_and_multiple_frames() {
    let frame = wire::encode_msg(1, 0, &[]).unwrap();
    let mut data = frame.clone();
    data.extend(&frame);
    data.extend(&frame[..4]);
    let (events, remainder) = wire::parse_events(&data).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(remainder, &frame[..4]);
    assert!(wire::wl_string("a\0b").is_err());
    assert!(wire::encode_msg(1, 0, &vec![0; 65528]).is_err());
    let mut error = 1u32.to_le_bytes().to_vec();
    error.extend(2u32.to_le_bytes());
    error.extend(wire::wl_string("bad").unwrap());
    assert_eq!(wire::parse_error(&error).unwrap(), (1, 2, "bad".into()));
    assert!(wire::parse_error(&error[..11]).is_err());
}
