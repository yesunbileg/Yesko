//! Compact local RPC parameter validation.
use crate::contract::{normalize, unsupported, Fault, SchemaMode};
use serde_json::Value;
use std::sync::OnceLock;

pub fn schemas() -> &'static Value {
    static SCHEMAS: OnceLock<Value> = OnceLock::new();
    SCHEMAS.get_or_init(|| {
        serde_json::from_str(include_str!("../../schemas/omni.json")).expect("embedded Omni schema")
    })
}

pub fn validate(request: &Value) -> Result<Value, Fault> {
    let op = request
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(unsupported)?;
    let schema = schemas().get(op).ok_or_else(unsupported)?;
    let mut params = request.clone();
    params.as_object_mut().ok_or_else(unsupported)?.remove("op");
    let mut result = normalize(schema, &params, SchemaMode::Compact)?;
    result
        .as_object_mut()
        .ok_or_else(unsupported)?
        .insert("op".into(), Value::String(op.into()));
    Ok(result)
}
