use serde_json::{json, Value};
use yesko_core::contract::mcp;
use yesko_core::verify::{
    verify_compact_inventory, verify_exact_golden, verify_mcp_error, verify_status,
    verify_web_inventory, verify_web_selection, VerifyError,
};

fn fixture(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn web_listing() -> Value {
    let spec = fixture(include_str!("../fixtures/web-inventory-contract.json"));
    let tools: Vec<_> = spec["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| mcp::tools()[name.as_str().unwrap()].clone())
        .collect();
    json!({"tools": tools})
}

#[test]
fn compact_exact_names_and_no_output_schema() {
    let mut listing = fixture(include_str!("../fixtures/compact-inventory.json"));
    assert_eq!(verify_compact_inventory(&listing), Ok(()));
    listing["tools"].as_array_mut().unwrap().reverse();
    listing["tools"][0]["outputSchema"] = Value::Null;
    assert_eq!(verify_compact_inventory(&listing), Ok(()));
    listing["tools"][0]["outputSchema"] = json!({"type":"object"});
    assert!(verify_compact_inventory(&listing).is_err());
    listing["tools"][0]["outputSchema"] = Value::Null;
    listing["tools"].as_array_mut().unwrap().pop();
    assert!(verify_compact_inventory(&listing).is_err());
    listing["tools"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"extra"}));
    assert!(verify_compact_inventory(&listing).is_err());
}

#[test]
fn inventory_rejects_malformed_and_duplicate_rows() {
    for bad in [
        json!({}),
        json!({"tools":{}}),
        json!({"tools":[{}]}),
        json!({"tools":[{"name":42}]}),
        json!({"tools":[{"name":""}]}),
        json!({"tools":[{"name":"act"},{"name":"act"}]}),
    ] {
        assert!(verify_compact_inventory(&bad).is_err());
        assert!(verify_web_inventory(&bad).is_err());
    }
}

#[test]
fn web_memory_and_removed_tools_fail_closed() {
    for bad in [
        "memory_ask",
        "memory_status",
        "memory_unknown",
        "agent_start",
        "agent_unknown",
        "developer_settings_update",
        "developer_settings_future",
        "developer_route",
        "remote_tool_history",
        "remote_security_status",
        "remote_security_update",
        "workspace",
    ] {
        let mut listing = web_listing();
        listing["tools"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":bad}));
        assert_eq!(
            verify_web_inventory(&listing),
            Err(VerifyError::ForbiddenName),
            "{bad}"
        );
    }
}

#[test]
fn web_inventory_requires_exact_names_and_annotations() {
    let listing = web_listing();
    assert_eq!(verify_web_inventory(&listing), Ok(()));
    let mut wrong = listing.clone();
    wrong["tools"][0]["annotations"]["readOnlyHint"] = json!("true");
    assert_eq!(
        verify_web_inventory(&wrong),
        Err(VerifyError::AnnotationMismatch)
    );
    for replacement in [None, Some(json!({"name":"synthetic_extra"}))] {
        let mut wrong = listing.clone();
        let rows = wrong["tools"].as_array_mut().unwrap();
        rows.pop();
        rows.extend(replacement);
        assert_eq!(
            verify_web_inventory(&wrong),
            Err(VerifyError::InventoryMismatch)
        );
    }
}

#[test]
fn legacy_and_opt_in_web_grants_require_exact_explicit_selection() {
    let spec = fixture(include_str!("../fixtures/web-inventory-contract.json"));
    let names = |key: &str| -> Vec<&str> {
        spec[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| name.as_str().unwrap())
            .collect()
    };
    let legacy = names("legacy_tools");
    let desktop = names("desktop_tools");
    let full = names("tools");
    assert_eq!((legacy.len(), desktop.len(), full.len()), (24, 31, 34));
    let added: Vec<_> = full
        .iter()
        .copied()
        .filter(|id| !desktop.contains(id))
        .collect();
    assert_eq!(added, ["desktop_click", "desktop_drag", "desktop_keyboard"]);
    let listing = |names: &[&str]| json!({"tools": names.iter().map(|name|mcp::tools()[*name].clone()).collect::<Vec<_>>()});
    let old = listing(&legacy);
    let expanded = listing(&desktop);
    let latest = listing(&full);
    for (observed, approved) in [(&old, &legacy), (&expanded, &desktop), (&latest, &full)] {
        assert_eq!(verify_web_selection(observed, approved), Ok(()));
        assert_eq!(
            verify_web_inventory(observed),
            if approved.len() == full.len() {
                Ok(())
            } else {
                Err(VerifyError::InventoryMismatch)
            }
        );
        for wrong in [&legacy, &desktop, &full] {
            if wrong != approved {
                assert_eq!(
                    verify_web_selection(observed, wrong),
                    Err(VerifyError::InventoryMismatch)
                );
            }
        }
    }
    for name in added {
        let descriptor = &mcp::tools()[name];
        assert_eq!(descriptor["annotations"]["readOnlyHint"], false);
        assert_eq!(descriptor["annotations"]["idempotentHint"], false);
    }
    let chosen = &["list_files", "desktop_drag"];
    assert_eq!(verify_web_selection(&listing(chosen), chosen), Ok(()));
    assert_eq!(
        verify_web_selection(&listing(chosen), &["list_files", "list_files"]),
        Err(VerifyError::InventoryMismatch)
    );
    assert_eq!(
        verify_web_selection(&listing(chosen), &["list_files", "unknown_tool"]),
        Err(VerifyError::InventoryMismatch)
    );
    assert_eq!(
        verify_web_selection(&json!({"tools":[]}), &[]),
        Err(VerifyError::InventoryMismatch)
    );
    let mut altered = old.clone();
    altered["tools"][0]["annotations"]["readOnlyHint"] = json!(false);
    assert_eq!(
        verify_web_selection(&altered, &legacy),
        Err(VerifyError::AnnotationMismatch)
    );
    assert_eq!(
        verify_web_selection(&json!({"tools":[{"name":"agent_start"}]}), &["agent_start"]),
        Err(VerifyError::ForbiddenName)
    );
}

#[test]
fn exact_golden_ignores_object_order_but_not_array_order_or_types() {
    let expected = fixture(include_str!("../fixtures/compact-projection.json"));
    assert_eq!(
        verify_exact_golden(
            &expected,
            &json!({"next":3,"total":5,"items":[{"id":3},{"id":5}]})
        ),
        Ok(())
    );
    assert_eq!(
        verify_exact_golden(
            &expected,
            &json!({"next":3,"total":5,"items":[{"id":5},{"id":3}]})
        ),
        Err(VerifyError::GoldenMismatch)
    );
    assert!(verify_exact_golden(
        &expected,
        &json!({"next":"3","total":5,"items":[{"id":3},{"id":5}]})
    )
    .is_err());
}

#[test]
fn status_assertion_does_not_confuse_false_or_missing_values() {
    let cases = fixture(include_str!("../fixtures/compact-status-cases.json"));
    for case in cases.as_array().unwrap() {
        let status = case["status"].as_str().unwrap();
        assert_eq!(verify_status(&json!({"status":status}), status), Ok(()));
        assert!(verify_status(&json!({"status":"ok"}), status).is_err());
        assert!(verify_status(&json!({}), status).is_err());
    }
}

#[test]
fn mcp_errors_fail_closed() {
    let cases = fixture(include_str!("../fixtures/web-rejected-calls.json"));
    for case in cases.as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        assert_eq!(
            mcp::validate_tool(name, &case["arguments"])
                .unwrap_err()
                .code,
            "unsupported",
            "{name}"
        );
    }
    assert_eq!(
        verify_mcp_error(&json!({"error":{"code":-32602,"message":"invalid"}})),
        Ok(())
    );
    assert_eq!(
        verify_mcp_error(&json!({"result":{"isError":true}})),
        Ok(())
    );
    for malformed in [
        json!({}),
        json!({"error":null}),
        json!({"error":{}}),
        json!({"result":{"isError":"true"}}),
        json!({"result":{"isError":false}}),
        json!({"error":{"code":-32602,"message":"invalid"},"result":{"isError":false}}),
    ] {
        assert!(verify_mcp_error(&malformed).is_err());
    }
}
