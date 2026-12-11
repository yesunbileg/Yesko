//! Host-neutral compact catalog and legacy MCP boundary. The host owns registry
//! registration; both paths use the same native, read-only implementation.
use super::{
    read_usage, Zone, CAPABILITY_ID, DEFAULT_TIMEOUT_S, IDEMPOTENT, LEGACY_TOOL, READONLY,
    VERIFICATION,
};
use serde_json::{json, Value};

/// Descriptive metadata, not an assertion that the host has registered the action.
pub fn descriptor() -> Value {
    json!({
        "id": CAPABILITY_ID,
        "legacy_tool": LEGACY_TOOL,
        "readonly": READONLY,
        "idempotent": IDEMPOTENT,
        "verification": VERIFICATION,
        "example": {"timezone": "Asia/Ulaanbaatar"},
        "input_schema": {
            "type": "object",
            "properties": {
                "timeout_s": {"type": "number", "exclusiveMinimum": 0, "maximum": 60, "default": DEFAULT_TIMEOUT_S},
                "timezone": {"type": "string", "maxLength": 100, "default": ""}
            },
            "additionalProperties": false
        }
    })
}

#[derive(Debug, PartialEq)]
struct Params<'a> {
    timeout_s: f64,
    timezone: &'a str,
}

fn parse(params: &Value) -> Result<Params<'_>, &'static str> {
    let obj = params
        .as_object()
        .ok_or("Parameters must be a JSON object.")?;
    if obj
        .keys()
        .any(|key| key != "timeout_s" && key != "timezone")
    {
        return Err("Unknown Codex usage parameter.");
    }
    let timeout_s = match obj.get("timeout_s") {
        None => DEFAULT_TIMEOUT_S,
        Some(value) => value.as_f64().ok_or("timeout_s must be within (0,60].")?,
    };
    if !timeout_s.is_finite() || timeout_s <= 0.0 || timeout_s > 60.0 {
        return Err("timeout_s must be within (0,60].");
    }
    let timezone = match obj.get("timezone") {
        None => "",
        Some(value) => value
            .as_str()
            .ok_or("timezone must be an IANA timezone or empty.")?,
    };
    Zone::parse(timezone).map_err(|err| err.message)?;
    Ok(Params {
        timeout_s,
        timezone,
    })
}

fn dispatch(params: &Value, handler: impl FnOnce(f64, &str) -> Value) -> Value {
    match parse(params) {
        Ok(params) => handler(params.timeout_s, params.timezone),
        Err(message) => json!({"status": "invalid_params", "message": message}),
    }
}

/// Compact `codex.usage` action. Call with `{}` for default arguments.
pub fn observe(params: &Value) -> Value {
    dispatch(params, read_usage)
}

/// Legacy `codex_usage` returns a JSON string, not a second backend request.
pub fn legacy(params: &Value) -> String {
    observe(params).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_and_default_params_match_reference() {
        let meta = descriptor();
        assert_eq!(meta["id"], "codex.usage");
        assert_eq!(meta["legacy_tool"], "codex_usage");
        assert_eq!(meta["readonly"], true);
        assert_eq!(meta["idempotent"], true);
        assert_eq!(meta["example"]["timezone"], "Asia/Ulaanbaatar");
        assert_eq!(
            dispatch(&json!({}), |seconds, zone| json!([seconds, zone])),
            json!([25.0, ""])
        );
        assert_eq!(
            dispatch(
                &json!({"timeout_s":60,"timezone":"Asia/Ulaanbaatar"}),
                |seconds, zone| json!([seconds, zone])
            ),
            json!([60.0, "Asia/Ulaanbaatar"])
        );
    }

    #[test]
    fn invalid_params_do_not_call_backend_or_echo_input() {
        for params in [
            json!(null),
            json!([]),
            json!({"timeout_s": true}),
            json!({"timeout_s": 0}),
            json!({"timeout_s": 61}),
            json!({"timeout_s": "25"}),
            json!({"timezone": null}),
            json!({"timezone": "unknown/fixture-secret"}),
            json!({"fixture-secret": "ignored"}),
        ] {
            let result = dispatch(&params, |_, _| panic!("must not invoke backend"));
            assert_eq!(result["status"], "invalid_params");
            assert!(!result.to_string().contains("fixture-secret"));
        }
        let params = json!({"timeout_s": false});
        assert_eq!(
            serde_json::from_str::<Value>(&legacy(&params)).unwrap(),
            observe(&params)
        );
    }
}
