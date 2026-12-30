use serde_json::{json, Value};
use yesko_core::exec::omni_workflow::Fault;
use yesko_core::exec::workflow_schema::{validate_static, Extra, Field, PathPart, Shape};

fn integer(value: &Value) -> Result<(), Fault> {
    if value.as_i64().is_some() {
        Ok(())
    } else {
        Err(Fault::new("invalid_params", "Expected integer."))
    }
}

fn string(value: &Value) -> Result<(), Fault> {
    if value.is_string() {
        Ok(())
    } else {
        Err(Fault::new("invalid_params", "Expected string."))
    }
}

fn key(name: &str) -> Result<(), Fault> {
    if name.starts_with("item_") {
        Ok(())
    } else {
        Err(Fault::new("invalid_params", "Invalid map key."))
    }
}

#[test]
fn static_siblings_are_checked_even_with_references() {
    let int = Shape::Leaf(integer);
    let array = Shape::Array {
        item: &int,
        min: 1,
        max: 2,
    };
    let fields = [Field {
        name: "items",
        inputs: &[&[PathPart::Key("items")]],
        required: true,
        schema: &array,
    }];
    let object = Shape::Object {
        fields: &fields,
        extra: Extra::Forbid,
    };
    assert!(validate_static(&object, &json!({"items":[{"$ref":"a.value"}, 4]})).is_ok());
    assert!(validate_static(&object, &json!({"items":[{"$ref":"a.value"}, "bad"]})).is_err());
    assert!(validate_static(&object, &json!({"items":[{"$ref":"a.value"}, 1, 2]})).is_err());
    assert!(validate_static(&object, &json!({"items":[{"$ref":"a.value"}],"extra":true})).is_err());
    assert!(validate_static(&object, &json!({})).is_err());
    assert!(validate_static(&object, &json!({"$ref":"a.params"})).is_ok());
}

#[test]
fn alias_paths_and_union_preserve_static_validation() {
    let int = Shape::Leaf(integer);
    let text = Shape::Leaf(string);
    let union = Shape::Union(&[&int, &text]);
    let fields = [Field {
        name: "value",
        inputs: &[
            &[PathPart::Key("alias"), PathPart::Index(0)],
            &[PathPart::Key("value")],
        ],
        required: true,
        schema: &union,
    }];
    let object = Shape::Object {
        fields: &fields,
        extra: Extra::Forbid,
    };
    assert!(validate_static(&object, &json!({"alias":[{"$ref":"a.value"}]})).is_ok());
    assert!(validate_static(&object, &json!({"value":"hello"})).is_ok());
    assert!(validate_static(&object, &json!({"alias":[false]})).is_err());
    assert!(validate_static(&object, &json!({"alias":[]})).is_err());
    assert!(validate_static(&object, &json!({"alias":[3],"value":4})).is_err());
}

#[test]
fn map_checks_keys_and_values_and_opaque_types_fail_closed() {
    let int = Shape::Leaf(integer);
    let map = Shape::Map {
        key,
        item: &int,
        min: 1,
        max: 3,
    };
    assert!(validate_static(&map, &json!({"item_a":{"$ref":"a.value"},"item_b":1})).is_ok());
    assert!(validate_static(&map, &json!({"bad":{"$ref":"a.value"}})).is_err());
    assert!(validate_static(&map, &json!({"item_a":{"$ref":"a.value"},"item_b":false})).is_err());
    assert!(validate_static(&int, &json!([{"$ref":"a.value"}])).is_err());
}
