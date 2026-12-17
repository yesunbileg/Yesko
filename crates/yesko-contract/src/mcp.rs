//! Web tool argument contracts and bounded JSON-RPC stdio line helpers.
use crate::{invalid, normalize, unsupported, Fault};
use serde_json::{json, Value};
use std::sync::OnceLock;

pub fn tools() -> &'static Value {
    static TOOLS: OnceLock<Value> = OnceLock::new();
    TOOLS.get_or_init(|| {
        serde_json::from_str(include_str!("../schemas/web.json")).expect("embedded Web schema")
    })
}

/// Strict validation of the known subset. Workspace tags and schemas imported
/// from absent modules must be added by the integrator, not guessed here.
pub fn validate_tool(name: &str, arguments: &Value) -> Result<Value, Fault> {
    let tool = tools().get(name).ok_or_else(unsupported)?;
    normalize(&tool["inputSchema"], arguments, true)
}

/// Only the body contract. Caller must enforce token, method, origin and host.
pub fn validate_local_action(body: &Value) -> Result<Value, Fault> {
    let obj = body.as_object().ok_or_else(invalid)?;
    if obj.len() != 2 || body["name"] != "developer_route" || !obj.contains_key("arguments") {
        return Err(invalid());
    }
    validate_tool("developer_route", &body["arguments"])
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
