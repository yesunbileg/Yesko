//! Pure, offline assertions for the reference MCP inventory and golden fixtures.
//! Callers supply observed responses; this crate never invokes a provider.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use yesko_contract::mcp::tools;

const COMPACT: &[&str] = &[
    "discover", "observe", "act", "workflow", "job", "events", "artifact",
];
const REMOVED: &[&str] = &[
    "chatgpt_agent",
    "codex_usage",
    "developer_route",
    "machine_status",
    "remote_security_status",
    "remote_security_update",
    "remote_tool_history",
    "workspace",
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

/// Accepts a complete `tools/list` result object, not a JSON-RPC envelope.
pub fn verify_compact_inventory(result: &Value) -> Check {
    let rows = inventory(result)?;
    if rows.len() != COMPACT.len() || !COMPACT.iter().all(|name| rows.contains_key(name)) {
        return Err(VerifyError::InventoryMismatch);
    }
    if rows
        .values()
        .any(|row| matches!(row.get("outputSchema"), Some(v) if !v.is_null()))
    {
        return Err(VerifyError::OutputSchemaPresent);
    }
    Ok(())
}

/// Check a `tools/list` result from a Web session granted the complete catalog.
pub fn verify_web_inventory(result: &Value) -> Check {
    let expected = tools().as_object().expect("embedded Web catalog");
    let names = expected.keys().map(String::as_str).collect::<Vec<_>>();
    verify_web_selection(result, &names)
}

/// Verify the *explicit* owner-approved Web selection, not a guessed profile
/// or a permissive subset. Existing 24-name grants and expanded 31-name grants
/// use the same catalog and must match the supplied selection exactly.
pub fn verify_web_selection(result: &Value, approved: &[&str]) -> Check {
    let rows = inventory(result)?;
    if rows.keys().any(|name| {
        name.starts_with("memory_")
            || name.starts_with("agent_")
            || name.starts_with("developer_settings")
            || REMOVED.contains(name)
    }) {
        return Err(VerifyError::ForbiddenName);
    }
    let expected = tools().as_object().expect("embedded Web catalog");
    let selection = approved.iter().copied().collect::<BTreeSet<_>>();
    if selection.is_empty()
        || selection.len() != approved.len()
        || !selection.iter().all(|name| expected.contains_key(*name))
        || rows.len() != selection.len()
        || !rows.keys().all(|name| selection.contains(name))
    {
        return Err(VerifyError::InventoryMismatch);
    }
    for (name, row) in rows {
        if row.get("annotations") != expected[name].get("annotations") {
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
