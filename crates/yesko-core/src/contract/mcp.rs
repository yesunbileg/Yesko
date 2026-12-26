//! Web tool argument contracts and bounded JSON-RPC stdio line helpers.
use crate::contract::{invalid, normalize, unsupported, Fault, SchemaMode};
use serde_json::{json, Value};
use std::sync::OnceLock;

pub fn tools() -> &'static Value {
    static TOOLS: OnceLock<Value> = OnceLock::new();
    TOOLS.get_or_init(|| {
        serde_json::from_str(include_str!("../../schemas/web.json")).expect("embedded Web schema")
    })
}

/// Validate advertised Web arguments and apply schema defaults. Ingress and
/// backend validators still enforce byte budgets, native types and runtime state.
pub fn validate_tool(name: &str, arguments: &Value) -> Result<Value, Fault> {
    let tool = tools().get(name).ok_or_else(unsupported)?;
    validate_web_tool_schema(name, &tool["inputSchema"], arguments, SchemaMode::Web)
}

/// Validate the native read tools with their existing UTF-8 byte budgets and
/// unsigned integer representation. `schema` may be a legacy projection of the tool.
pub fn validate_native_read(name: &str, schema: &Value, arguments: &Value) -> Result<Value, Fault> {
    validate_web_tool_schema(name, schema, arguments, SchemaMode::NativeRead)
}

/// Supplying either field opts in to the donor's offset/length line page.
pub fn uses_donor_line_range(arguments: &Value) -> bool {
    arguments.get("offset").is_some() || arguments.get("length").is_some()
}

fn validate_web_tool_schema(
    name: &str,
    schema: &Value,
    arguments: &Value,
    mode: SchemaMode,
) -> Result<Value, Fault> {
    let revision_page = name == "list_files" && arguments.get("revision_cursor").is_some();
    if revision_page && (arguments.get("offset").is_some() || arguments.get("cursor").is_some()) {
        return Err(invalid());
    }
    if name == "read_file" && uses_donor_line_range(arguments) {
        if ["start_line", "line_count", "max_bytes", "byte_offset"]
            .iter()
            .any(|key| arguments.get(*key).is_some())
        {
            return Err(invalid());
        }
        if matches!(mode, SchemaMode::NativeRead) {
            // Preserve the native path's UTF-8 byte limit while accepting the
            // donor's signed and integral JavaScript JSON numbers.
            normalize(&schema["properties"]["path"], &arguments["path"], mode)?;
        }
        return normalize(schema, arguments, SchemaMode::Web);
    }
    let mut validated = normalize(schema, arguments, mode)?;
    match name {
        "desktop_click" => canonicalize_desktop_point(&mut validated)?,
        "desktop_drag" => {
            canonicalize_desktop_point(&mut validated["from"])?;
            canonicalize_desktop_point(&mut validated["to"])?;
        }
        _ => {}
    }
    if revision_page {
        // A revision continuation carries its own position.
        validated
            .as_object_mut()
            .ok_or_else(invalid)?
            .remove("offset");
    }
    Ok(validated)
}

fn canonicalize_desktop_point(value: &mut Value) -> Result<(), Fault> {
    // Web schema accepts integral JSON numbers such as 1.0. Convert them
    // to signed integer JSON so Rust consumers can deserialize them directly.
    for key in ["x", "y"] {
        let coordinate = value[key]
            .as_f64()
            .filter(|n| n.fract() == 0.0 && (-32768.0..=32768.0).contains(n))
            .ok_or_else(invalid)?;
        value[key] = json!(coordinate as i32);
    }
    Ok(())
}

/// Validate a trusted MCP schema with Web's JavaScript-compatible string and number rules.
pub fn validate_arguments(schema: &Value, arguments: &Value) -> Result<Value, Fault> {
    normalize(schema, arguments, SchemaMode::Web)
}

pub fn text_result(text: &str) -> Value {
    json!({"content":[{"type":"text","text":text}]})
}

fn check_envelope(value: &Value) -> Result<(), Fault> {
    let obj = value.as_object().ok_or_else(invalid)?;
    if value["jsonrpc"] != "2.0" {
        return Err(invalid());
    }
    let id = obj.get("id");
    if id.is_some_and(|v| !(v.is_string() || v.is_i64() || v.is_u64() || v.is_null())) {
        return Err(invalid());
    }
    if let Some(method) = obj.get("method") {
        if !method.is_string()
            || value.get("result").is_some()
            || value.get("error").is_some()
            || id.is_some_and(Value::is_null)
        {
            return Err(invalid());
        }
        if obj
            .get("params")
            .is_some_and(|p| !(p.is_object() || p.is_array()))
        {
            return Err(invalid());
        }
    } else {
        if id.is_none()
            || obj.contains_key("result") == obj.contains_key("error")
            || obj.contains_key("params")
        {
            return Err(invalid());
        }
        if let Some(error) = obj.get("error") {
            if !error["code"].is_i64() || !error["message"].is_string() {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

pub fn encode_line(value: &Value, max_bytes: usize) -> Result<Vec<u8>, Fault> {
    check_envelope(value)?;
    let mut line = serde_json::to_vec(value).map_err(|_| invalid())?;
    if line.len() >= max_bytes {
        return Err(invalid());
    }
    line.push(b'\n');
    Ok(line)
}

pub fn decode_line(line: &[u8], max_bytes: usize) -> Result<Value, Fault> {
    if line.len() > max_bytes
        || line.last() != Some(&b'\n')
        || line[..line.len() - 1].contains(&b'\n')
    {
        return Err(invalid());
    }
    let value = serde_json::from_slice(line).map_err(|_| invalid())?;
    check_envelope(&value)?;
    Ok(value)
}
