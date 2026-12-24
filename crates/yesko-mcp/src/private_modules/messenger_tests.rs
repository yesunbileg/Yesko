use super::{validate_call, CATALOG, READ_ACTIONS};
use serde_json::{json, Value};

#[test]
fn catalogs_all_native_schemas_but_only_eleven_read_actions_are_supported() {
    let catalog: Vec<Value> = serde_json::from_str(CATALOG).unwrap();
    assert_eq!(catalog.len(), 23);

    let mut supported = Vec::new();
    let mut blocked = Vec::new();
    for entry in &catalog {
        let name = entry["name"].as_str().unwrap();
        assert_eq!(entry["inputSchema"]["type"], "object");
        assert_eq!(entry["inputSchema"]["additionalProperties"], false);
        if entry["supported"].as_bool().unwrap() {
            assert_eq!(entry["effect"], "read");
            supported.push(name);
        } else {
            blocked.push(name);
            assert!(validate_call(name, &json!({"confirm": true})).is_err());
        }
    }
    supported.sort_unstable();
    let mut expected = READ_ACTIONS.to_vec();
    expected.sort_unstable();
    assert_eq!(supported, expected);
    assert_eq!(blocked.len(), 12);

    for name in ["send_message", "reply_message", "react_message"] {
        let entry = catalog
            .iter()
            .find(|entry| entry["name"].as_str() == Some(name))
            .unwrap();
        assert_eq!(entry["effect"], "external");
        assert_eq!(entry["supported"], false);
        assert_eq!(entry["inputSchema"]["properties"]["confirm"]["const"], true);
    }
}

#[test]
fn validates_exact_argument_shapes_and_ascii_id_patterns() {
    assert!(validate_call("connection_status", &json!({})).is_ok());
    assert!(validate_call("connection_status", &Value::Null).is_err());
    assert!(validate_call("connection_status", &json!({"confirm": true})).is_err());
    assert!(validate_call("read_messages", &json!({})).is_err());
    assert!(validate_call("read_messages", &json!({"thread_id": 1})).is_err());
    for id in [
        "",
        "１２３",
        "1\n",
        "1 2",
        "1/2",
        "12345678901234567890123456",
    ] {
        assert!(validate_call("read_messages", &json!({"thread_id": id})).is_err());
    }
    assert!(validate_call(
        "read_messages",
        &json!({"thread_id": "1234567890123456789012345", "limit": 100})
    )
    .is_ok());
    assert!(validate_call("send_status", &json!({"correlation_id": "y01.a_b:job-2"})).is_ok());
    assert!(validate_call("send_status", &json!({"correlation_id": "../bad"})).is_err());
    assert!(validate_call("send_status", &json!({"correlation_id": "a".repeat(129)})).is_err());
}

#[test]
fn bounds_integers_booleans_and_unicode_names_before_ipc() {
    assert!(validate_call("list_chats", &json!({})).is_ok());
    for bad in [json!(0), json!(101), json!(1.0), json!(true), json!("1")] {
        assert!(validate_call("list_chats", &json!({"limit": bad})).is_err());
    }
    assert!(validate_call("read_messages", &json!({"thread_id": "1", "cursor": -1})).is_err());
    assert!(validate_call(
        "read_messages",
        &json!({"thread_id": "1", "cursor": u64::MAX})
    )
    .is_err());
    assert!(validate_call(
        "read_messages",
        &json!({"thread_id": "1", "cursor": i64::MAX})
    )
    .is_ok());
    assert!(validate_call(
        "poll_inbox",
        &json!({"name":"с".repeat(200), "wait_seconds":20, "from_now":true})
    )
    .is_ok());
    assert!(validate_call("poll_inbox", &json!({"name":"с".repeat(201)})).is_err());
    assert!(validate_call("poll_inbox", &json!({"name":"a", "from_now":0})).is_err());
    assert!(validate_call(
        "wait_delivery",
        &json!({"message_id":"1", "wait_seconds":21})
    )
    .is_err());
}

#[test]
fn model_confirmation_never_enables_an_effect_or_excluded_read() {
    for name in [
        "send_message",
        "reply_message",
        "react_message",
        "start_listener",
        "stop_listener",
        "recover_listener",
        "download_captured_media",
        "read_updates",
        "read_archive_events",
        "read_reactions",
        "health",
        "history_status",
        "unregistered_action",
    ] {
        assert!(validate_call(name, &json!({"confirm": true})).is_err());
    }
}
