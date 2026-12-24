//! Read-only surface pinned to the audited Messenger Direct MCP v1.2.0 catalog.
//! Donor `main.py` SHA-256: 895f28d87cfedc7a6d2357a6d3613c1893f9d52f8b5dbd88af2e6b410b747c03.
//! Includes no process, account, socket, or approval handling. The private
//! dispatcher independently requires explicit owner admission for each action.

use serde_json::Value;
use std::sync::OnceLock;

pub(super) const CATALOG: &str = include_str!("messenger.json");

const READ_ACTIONS: &[&str] = &[
    "connection_status",
    "listener_health",
    "sync_diagnostics",
    "poll_inbox",
    "read_messages",
    "read_recipient_replies",
    "message_status",
    "wait_delivery",
    "send_status",
    "list_chats",
    "resolve_recipient",
];

const ID_PATTERN: &str = "^[0-9]{1,25}$";
const CORRELATION_PATTERN: &str = "^[a-zA-Z0-9_.:-]{1,128}$";
const CATALOG_ERROR: &str = "invalid pinned Messenger schema";
const ARGUMENT_ERROR: &str = "invalid Messenger argument";

static PINNED: OnceLock<Result<Vec<Value>, serde_json::Error>> = OnceLock::new();

pub(super) fn validate_call(action: &str, args: &Value) -> Result<(), &'static str> {
    if !READ_ACTIONS.contains(&action) {
        return Err("Messenger action is not exposed");
    }

    let catalog = PINNED.get_or_init(|| serde_json::from_str(CATALOG));
    let spec = catalog
        .as_ref()
        .map_err(|_| CATALOG_ERROR)?
        .iter()
        .find(|entry| entry["name"].as_str() == Some(action))
        .ok_or(CATALOG_ERROR)?;

    // Known schema metadata does not make an action executable.
    if spec["supported"].as_bool() != Some(true) || spec["effect"].as_str() != Some("read") {
        return Err(CATALOG_ERROR);
    }
    let schema = &spec["inputSchema"];
    if schema["type"].as_str() != Some("object")
        || schema["additionalProperties"].as_bool() != Some(false)
    {
        return Err(CATALOG_ERROR);
    }
    let properties = schema["properties"].as_object().ok_or(CATALOG_ERROR)?;
    let required = schema["required"].as_array().ok_or(CATALOG_ERROR)?;
    let args = args
        .as_object()
        .ok_or("Messenger arguments must be an object")?;

    for value in required {
        let key = value.as_str().ok_or(CATALOG_ERROR)?;
        if !args.contains_key(key) {
            return Err("missing required Messenger argument");
        }
    }

    for (key, value) in args {
        let field = properties.get(key).ok_or("unknown Messenger argument")?;
        validate_value(field, value)?;
    }

    Ok(())
}

fn validate_value(field: &Value, value: &Value) -> Result<(), &'static str> {
    if let Some(choices) = field.get("enum") {
        if !choices.as_array().ok_or(CATALOG_ERROR)?.contains(value) {
            return Err(ARGUMENT_ERROR);
        }
    }
    match field["type"].as_str() {
        Some("string") => {
            let value = value.as_str().ok_or(ARGUMENT_ERROR)?;
            let len = value.chars().count() as u64;
            if let Some(min) = field.get("minLength") {
                if len < min.as_u64().ok_or(CATALOG_ERROR)? {
                    return Err(ARGUMENT_ERROR);
                }
            }
            if let Some(max) = field.get("maxLength") {
                if len > max.as_u64().ok_or(CATALOG_ERROR)? {
                    return Err(ARGUMENT_ERROR);
                }
            }
            if let Some(pattern) = field.get("pattern") {
                let valid = match pattern.as_str() {
                    Some(ID_PATTERN) => {
                        (1..=25).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
                    }
                    Some(CORRELATION_PATTERN) => {
                        (1..=128).contains(&value.len())
                            && value
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
                    }
                    _ => return Err(CATALOG_ERROR),
                };
                if !valid {
                    return Err(ARGUMENT_ERROR);
                }
            }
        }
        Some("integer") => {
            // The donor has an open upper bound on file cursors. Refuse values
            // outside the signed file-offset domain before handing off to IPC.
            let value = value.as_i64().ok_or(ARGUMENT_ERROR)?;
            if let Some(min) = field.get("minimum") {
                if value < min.as_i64().ok_or(CATALOG_ERROR)? {
                    return Err(ARGUMENT_ERROR);
                }
            }
            if let Some(max) = field.get("maximum") {
                if value > max.as_i64().ok_or(CATALOG_ERROR)? {
                    return Err(ARGUMENT_ERROR);
                }
            }
        }
        Some("boolean") => {
            if !value.is_boolean() {
                return Err(ARGUMENT_ERROR);
            }
        }
        _ => return Err(CATALOG_ERROR),
    }
    Ok(())
}

#[cfg(test)]
#[path = "messenger_tests.rs"]
mod tests;
