use serde_json::{json, Value};
use yesko_verify::{
    verify_bridge_inventory, verify_compact_inventory, verify_exact_golden, verify_mcp_error,
    verify_status, verify_ud_inventory, VerifyError,
};

fn fixture(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn contract() -> Value {
    fixture(include_str!("fixtures/ud-inventory-contract.json"))
}

// This is deliberately synthetic, not the unavailable full legacy TOOLS registry.
fn bridge() -> Vec<String> {
    contract()["required_bridge_subset"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}

fn ud_listing() -> Value {
    let spec = contract();
    let mut names = bridge();
    names.extend(
        spec["additional_mcp_tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned()),
    );
    let tools: Vec<Value> = names
        .iter()
        .map(|name| {
            let mut row = json!({"name":name});
            if let Some(annotations) = spec["annotations"].get(name.as_str()) {
                row["annotations"] = annotations.clone();
            }
            row
        })
        .collect();
    json!({"tools": tools})
}

#[test]
fn compact_exact_names_and_no_output_schema() {
    let mut listing = fixture(include_str!("fixtures/compact-inventory.json"));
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
    }
}

#[test]
fn bridge_memory_and_removed_tools_fail_closed() {
    let expected = bridge();
    assert_eq!(verify_bridge_inventory(&expected), Ok(()));
    for bad in [
        "memory_ask",
        "memory_status",
        "memory_unknown",
        "agent_start",
        "developer_settings_update",
    ] {
        let mut names = expected.clone();
        names.push(bad.to_owned());
        assert!(verify_bridge_inventory(&names).is_err());
    }
    assert!(verify_bridge_inventory(&expected[..3]).is_err());
    let mut duplicate = expected.clone();
    duplicate.push(expected[0].clone());
    assert!(verify_bridge_inventory(&duplicate).is_err());
}

#[test]
fn ud_inventory_strict_without_legacy_memory_tools() {
    let bridge = bridge();
    let listing = ud_listing();
    assert_eq!(verify_ud_inventory(&listing, &bridge), Ok(()));
    let mut wrong = listing.clone();
    let rows = wrong["tools"].as_array_mut().unwrap();
    let route = rows
        .iter_mut()
        .find(|row| row["name"] == "developer_route")
        .unwrap();
    route["annotations"]["readOnlyHint"] = json!("true");
    assert!(verify_ud_inventory(&wrong, &bridge).is_err());
    let mut extra = listing.clone();
    extra["tools"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"memory_ask"}));
    assert_eq!(
        verify_ud_inventory(&extra, &bridge),
        Err(VerifyError::InventoryMismatch)
    );
    let mut missing = listing;
    missing["tools"].as_array_mut().unwrap().pop();
    assert!(verify_ud_inventory(&missing, &bridge).is_err());
}

#[test]
fn ud_inventory_requires_authoritative_bridge_extras() {
    let mut names = bridge();
    names.push("synthetic_extra".into());
    let mut listing = ud_listing();
    assert!(verify_ud_inventory(&listing, &names).is_err());
    listing["tools"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"synthetic_extra"}));
    assert_eq!(verify_ud_inventory(&listing, &names), Ok(()));
}

#[test]
fn exact_golden_ignores_object_order_but_not_array_order_or_types() {
    let expected = fixture(include_str!("fixtures/compact-projection.json"));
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
    let cases = fixture(include_str!("fixtures/compact-status-cases.json"));
    for case in cases.as_array().unwrap() {
        let status = case["status"].as_str().unwrap();
        assert_eq!(verify_status(&json!({"status":status}), status), Ok(()));
        assert!(verify_status(&json!({"status":"ok"}), status).is_err());
        assert!(verify_status(&json!({}), status).is_err());
    }
}

#[test]
fn mcp_errors_fail_closed() {
    let cases = fixture(include_str!("fixtures/ud-rejected-calls.json"));
    assert_eq!(cases.as_array().unwrap().len(), 6);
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
