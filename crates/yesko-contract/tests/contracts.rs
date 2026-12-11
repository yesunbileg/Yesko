use serde_json::json;
use yesko_contract::{mcp, omni, wire, Registry};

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
fn ud_workflow_schema_and_local_route() {
    assert_eq!(
        mcp::validate_tool("process_output", &json!({"id":"ud-p-0123456789abcdef"})).unwrap(),
        json!({"id":"ud-p-0123456789abcdef","offset":0,"limitBytes":8192})
    );
    assert!(mcp::validate_tool("process_output", &json!({"id":"bad"})).is_err());
    assert!(mcp::validate_tool("run_command", &json!({"command":"x","timeoutMs":60001})).is_err());
    assert!(
        mcp::validate_local_action(&json!({"name":"run_command","arguments":{"command":"x"}}))
            .is_err()
    );
    assert_eq!(
        mcp::validate_local_action(&json!({"name":"developer_route","arguments":{"task":"x"}}))
            .unwrap(),
        json!({"task":"x"})
    );
    assert_eq!(
        mcp::text_result("x"),
        json!({"content":[{"type":"text","text":"x"}]})
    );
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
fn all_omni_operations_and_ud_boundaries() {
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
    assert_eq!(mcp::tools().as_object().unwrap().len(), 21);
    assert!(
        mcp::validate_tool("remote_security_update", &json!({"allowedDirectories":[]})).is_err()
    );
    assert!(mcp::validate_tool("developer_route", &json!({"task":"x","kind":"unknown"})).is_err());
    assert!(mcp::validate_tool(
        "write_file",
        &json!({"path":"x","content":"a","overwrite":"true"})
    )
    .is_err());
    assert!(mcp::validate_tool("missing_tool", &json!({})).is_err());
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
