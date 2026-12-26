use super::*;
use serde_json::json;

fn run(module: Module, data: Value, allowed: &[&str]) -> Result<Value, ToolFailure> {
    let names = allowed.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let req = Request::parse(&data)?;
    route(module, req, &names, |_, _, _| {
        panic!("backend started unexpectedly")
    })
}

#[test]
fn compact_module_descriptors_never_expose_backend_schema() {
    for m in [Module::Blender, Module::Messenger] {
        let d = descriptor(m);
        assert_eq!(d["name"], m.id());
        assert_eq!(d["annotations"]["readOnlyHint"], false);
        assert!(d.to_string().len() < 1500);
        assert!(!d.to_string().contains("connection_status"));
        assert!(!d.to_string().contains("inputSchemas"));
    }
}

#[test]
fn module_list_is_owner_scoped_paginated_and_schema_free() {
    let none = run(Module::Messenger, json!({"mode":"list"}), &[]).unwrap();
    assert_eq!(none["structuredContent"]["total"], 23);
    assert!(none["structuredContent"]["actions"]
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["callable"] == false));
    let page = run(
        Module::Messenger,
        json!({"mode":"list","limit":1}),
        &["connection_status", "listener_health", "send_message"],
    )
    .unwrap();
    let body = &page["structuredContent"];
    assert_eq!(body["total"], 23);
    assert_eq!(body["nextOffset"], 1);
    assert_eq!(body["actions"].as_array().unwrap().len(), 1);
    assert!(!page.to_string().contains("inputSchema"));
    let second = run(
        Module::Messenger,
        json!({"mode":"list","limit":1,"offset":1}),
        &["connection_status", "listener_health"],
    )
    .unwrap();
    assert_eq!(second["structuredContent"]["nextOffset"], 2);
    assert_ne!(
        body["actions"][0]["name"],
        second["structuredContent"]["actions"][0]["name"]
    );
}

#[test]
fn describe_only_the_exact_enabled_action_without_a_process() {
    let one = run(
        Module::Messenger,
        json!({"mode":"describe","action":"connection_status"}),
        &["connection_status"],
    )
    .unwrap();
    assert_eq!(one["structuredContent"]["name"], "connection_status");
    assert_eq!(one["structuredContent"]["inputSchema"]["type"], "object");
    assert!(!one["structuredContent"]["inputSchema"]
        .to_string()
        .contains("send_message"));
    let blocked = run(
        Module::Messenger,
        json!({"mode":"describe","action":"send_message"}),
        &["send_message"],
    )
    .unwrap();
    assert_eq!(blocked["structuredContent"]["supported"], false);
    assert_eq!(blocked["structuredContent"]["callable"], false);
    assert!(blocked["structuredContent"]["inputSchema"].is_object());
}

#[test]
fn denied_invalid_or_unsupported_effect_never_starts_child() {
    for val in [
        json!({"mode":"call","action":"send_message","arguments":{"confirm":true}}),
        json!({"mode":"call","action":"connection_status","arguments":{"endpoint":"test"}}),
        json!({"mode":"bogus"}),
        json!({"mode":"list","arguments":{}}),
        json!({"mode":"list","limit":0}),
        json!({"mode":"list","offset":-1}),
        json!({"mode":"describe","action":"../../../secret"}),
        json!({"mode":"call","action":"connection_status","arguments":[]}),
    ] {
        assert!(run(
            Module::Messenger,
            val,
            &["send_message", "connection_status"]
        )
        .is_err());
    }
}
#[test]
fn granted_valid_call_forwards_only_known_action_and_original_args() {
    let value = json!({"mode":"call","action":"connection_status","arguments":{}});
    let actual = route(
        Module::Messenger,
        Request::parse(&value).unwrap(),
        &["connection_status".into()],
        |name, args, is_write| {
            assert!(!is_write);
            assert_eq!(name, "connection_status");
            assert_eq!(args, &json!({}));
            Ok(json!({"content":[{"type":"text","text":"fixture"}],"isError":false}))
        },
    )
    .unwrap();
    assert_eq!(actual["content"][0]["text"], "fixture");
}

#[test]
fn describe_text_projects_only_the_executable_contract() {
    for m in [Module::Blender, Module::Messenger] {
        let mut text_bytes = 0;
        for action in m.catalog().unwrap() {
            let reply = run(
                m,
                json!({"mode":"describe","action":action.name}),
                &[&action.name],
            )
            .unwrap();
            let text = reply["content"][0]["text"].as_str().unwrap();
            text_bytes += text.len();
            let mut expected = reply["structuredContent"].clone();
            assert_eq!(expected["inputSchema"], action.input_schema);
            if matches!(m, Module::Blender) {
                let fields = expected.as_object_mut().unwrap();
                fields.remove("inputSchema");
                fields.remove("nativeDescription");
                assert_eq!(fields.get("callSchema"), action.call_schema.as_ref());
            }
            assert_eq!(serde_json::from_str::<Value>(text).unwrap(), expected);
        }
        if matches!(m, Module::Blender) {
            // All 21 descriptions formerly repeated over 95 KB of donor metadata and contracts.
            assert!(text_bytes < 26_000, "{text_bytes} bytes");
        }
    }
}
