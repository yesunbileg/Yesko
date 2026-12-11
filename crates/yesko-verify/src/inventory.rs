//! Pure, offline assertions for the reference MCP inventory and golden fixtures.
//! Callers supply observed responses; this crate never invokes a provider.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const COMPACT: &[&str] = &[
    "discover", "observe", "act", "workflow", "job", "events", "artifact",
];
const BRIDGE_REQUIRED: &[&str] = &[
    "developer_route",
    "process_start",
    "process_sessions",
    "search_start",
];
const UD_EXTRA: &[&str] = &[
    "machine_status",
    "list_files",
    "read_file",
    "write_file",
    "delete_file",
    "run_command",
    "view_image",
    "get_file_info",
    "create_directory",
    "move_file",
    "read_multiple_files",
    "capture_screenshot",
    "chatgpt_agent",
    "workspace",
];
const REMOVED: &[&str] = &[
    "agent_start",
    "agent_status",
    "agent_send",
    "agent_stop",
    "developer_settings",
    "developer_settings_update",
];

/// Errors deliberately omit input values, which may contain private material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    MalformedInventory,
    DuplicateName,
    InventoryMismatch,
    ForbiddenName,
    AnnotationMismatch,
    OutputSchemaPresent,
    GoldenMismatch,
    StatusMismatch,
    ExpectedMcpError,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "verification failed: {self:?}")
    }
}
impl std::error::Error for VerifyError {}

type Check = Result<(), VerifyError>;

fn inventory(result: &Value) -> Result<BTreeMap<&str, &Value>, VerifyError> {
    let rows = result
        .get("tools")
        .and_then(Value::as_array)
        .ok_or(VerifyError::MalformedInventory)?;
    let mut by_name = BTreeMap::new();
    for row in rows {
        let name = row
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.trim().is_empty())
            .ok_or(VerifyError::MalformedInventory)?;
        if by_name.insert(name, row).is_some() {
            return Err(VerifyError::DuplicateName);
        }
    }
    Ok(by_name)
}

fn exact_names(rows: &BTreeMap<&str, &Value>, expected: BTreeSet<&str>) -> Check {
    if rows.keys().copied().collect::<BTreeSet<_>>() == expected {
        Ok(())
    } else {
        Err(VerifyError::InventoryMismatch)
    }
}

/// Accepts a complete `tools/list` result object, not a JSON-RPC envelope.
pub fn verify_compact_inventory(result: &Value) -> Check {
    let rows = inventory(result)?;
    exact_names(&rows, COMPACT.iter().copied().collect())?;
    if rows
        .values()
        .any(|row| matches!(row.get("outputSchema"), Some(v) if !v.is_null()))
    {
        return Err(VerifyError::OutputSchemaPresent);
    }
    Ok(())
}

/// Checks only the documented bridge invariants, not its unknown full inventory.
pub fn verify_bridge_inventory(names: &[String]) -> Check {
    let mut unique = BTreeSet::new();
    for name in names {
        let name = name.as_str();
        if name.trim().is_empty() {
            return Err(VerifyError::MalformedInventory);
        }
        if name.starts_with("memory_") || REMOVED.contains(&name) {
            return Err(VerifyError::ForbiddenName);
        }
        if !unique.insert(name) {
            return Err(VerifyError::DuplicateName);
        }
    }
    if !BRIDGE_REQUIRED.iter().all(|name| unique.contains(name)) {
        return Err(VerifyError::InventoryMismatch);
    }
    Ok(())
}

/// The caller must supply the independently frozen full legacy bridge inventory.
/// Passing only the documented subset cannot establish full legacy parity.
pub fn verify_ud_inventory(result: &Value, bridge_names: &[String]) -> Check {
    verify_bridge_inventory(bridge_names)?;
    let rows = inventory(result)?;
    let mut expected: BTreeSet<&str> = bridge_names.iter().map(String::as_str).collect();
    expected.extend(UD_EXTRA.iter().copied());
    exact_names(&rows, expected)?;
    let checks = [
        ("developer_route", "readOnlyHint", true),
        ("chatgpt_agent", "openWorldHint", true),
    ];
    for (name, key, expected_value) in checks {
        let observed = rows
            .get(name)
            .and_then(|row| row.get("annotations"))
            .and_then(|annotations| annotations.get(key))
            .and_then(Value::as_bool);
        if observed != Some(expected_value) {
            return Err(VerifyError::AnnotationMismatch);
        }
    }
    Ok(())
}

/// Semantic JSON equality; preserves array order and value types. No redaction or
/// volatile-field normalization is performed. Only use with synthetic fixtures.
pub fn verify_exact_golden(expected: &Value, observed: &Value) -> Check {
    if expected == observed {
        Ok(())
    } else {
        Err(VerifyError::GoldenMismatch)
    }
}

pub fn verify_status(observed: &Value, expected: &str) -> Check {
    if observed.get("status").and_then(Value::as_str) == Some(expected) {
        Ok(())
    } else {
        Err(VerifyError::StatusMismatch)
    }
}

/// Checks the error shape of an already correlated MCP reply, not framing or IDs.
/// Rejects ambiguous responses containing both `error` and `result`.
pub fn verify_mcp_error(reply: &Value) -> Check {
    let valid = match (reply.get("error"), reply.get("result")) {
        (Some(error), None) => {
            error.get("code").and_then(Value::as_i64).is_some()
                && error.get("message").and_then(Value::as_str).is_some()
        }
        (None, Some(result)) => result.get("isError").and_then(Value::as_bool) == Some(true),
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(VerifyError::ExpectedMcpError)
    }
}
