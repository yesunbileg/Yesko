//! Per-request MCP wire types shared by Local and authenticated Web.
//! See https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning.
//! This module neither authorizes calls nor selects their tool registry.
use serde_json::{json, Value};

pub(crate) const VERSION: &str = "2026-07-28";
pub(crate) const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
const CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

#[derive(Debug)]
pub(crate) enum Request {
    Discover,
    List,
    Call { name: String, args: Value },
}

#[derive(Debug)]
pub(crate) enum Fault {
    InvalidParams,
    UnsupportedVersion(String),
    MethodNotFound,
}

impl Fault {
    pub(crate) fn reply(self, id: Value) -> Value {
        let details = match self {
            Self::InvalidParams => json!({"code": -32602, "message": "Invalid params"}),
            Self::UnsupportedVersion(requested) => json!({
                "code": -32022,
                "message": "Unsupported protocol version",
                "data": {"supported": [VERSION], "requested": requested},
            }),
            Self::MethodNotFound => json!({"code": -32601, "message": "Method not found"}),
        };
        json!({"jsonrpc": "2.0", "id": id, "error": details})
    }
}

/// Unmarked messages remain in the legacy transport's handshake path.
/// In particular, legacy `_meta.progressToken` alone does not opt in.
pub(crate) fn is_candidate(method: &str, params: Option<&Value>) -> bool {
    method == "server/discover"
        || params.and_then(|p| p.get("_meta")).is_some_and(|meta| {
            [VERSION_KEY, CLIENT_CAPABILITIES, CLIENT_INFO]
                .iter()
                .any(|name| meta.get(*name).is_some())
        })
}

/// Parse each request independently. Client identity, capability and other
/// metadata are not credentials and never alter trusted tool permissions.
pub(crate) fn parse(method: &str, params: Option<&Value>) -> Result<Request, Fault> {
    let params = params
        .and_then(Value::as_object)
        .ok_or(Fault::InvalidParams)?;
    let meta = params
        .get("_meta")
        .and_then(Value::as_object)
        .ok_or(Fault::InvalidParams)?;
    let requested = meta
        .get(VERSION_KEY)
        .and_then(Value::as_str)
        .ok_or(Fault::InvalidParams)?;
    if !meta.get(CLIENT_CAPABILITIES).is_some_and(Value::is_object) {
        return Err(Fault::InvalidParams);
    }
    if meta.get(CLIENT_INFO).is_some_and(|info| {
        info.get("name").and_then(Value::as_str).is_none()
            || info.get("version").and_then(Value::as_str).is_none()
    }) {
        return Err(Fault::InvalidParams);
    }
    if requested != VERSION {
        return Err(Fault::UnsupportedVersion(requested.to_owned()));
    }
    match method {
        "server/discover" | "tools/list" if params.len() != 1 => Err(Fault::InvalidParams),
        "server/discover" => Ok(Request::Discover),
        "tools/list" => Ok(Request::List),
        "tools/call" => {
            // The catalog has no multi-round-trip tools, and emits no initial
            // challenge. Never interpret caller-provided retry state as a call.
            if params
                .keys()
                .any(|key| !matches!(key.as_str(), "_meta" | "name" | "arguments"))
            {
                return Err(Fault::InvalidParams);
            }
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .ok_or(Fault::InvalidParams)?;
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !args.is_object() {
                return Err(Fault::InvalidParams);
            }
            Ok(Request::Call {
                name: name.to_owned(),
                args,
            })
        }
        _ => Err(Fault::MethodNotFound),
    }
}

/// Authenticated/owner-scoped snapshots are never shared or given cached
/// freshness. Legacy version negotiation belongs to initialize, not to this list.
pub(crate) fn discover_result(instructions: &str) -> Value {
    complete(json!({
        "supportedVersions": [VERSION],
        "capabilities": {"tools": {}},
        "instructions": instructions,
        "ttlMs": 0,
        "cacheScope": "private",
    }))
}

pub(crate) fn list_result(tools: Vec<Value>) -> Value {
    let mut result = tool_list(tools);
    result["ttlMs"] = json!(0);
    result["cacheScope"] = json!("private");
    complete(result)
}

pub(crate) fn tool_list(tools: Vec<Value>) -> Value {
    let mut result = json!({});
    result["tools"] = Value::Array(tools);
    result
}

/// Keep the backend data and errors, adding only modern wire metadata.
pub(crate) fn complete(mut value: Value) -> Value {
    if !value.is_object() {
        value = json!({
            "content": [{"type": "text", "text": "Invalid backend result."}],
            "isError": true,
        });
    }
    value["resultType"] = json!("complete");
    if !value["_meta"].is_object() {
        value["_meta"] = json!({});
    }
    value["_meta"][SERVER_INFO] = json!({"name": "Yesko", "version": env!("CARGO_PKG_VERSION")});
    value
}

pub(crate) fn reply(id: Value, value: Value) -> Value {
    // json! serializes interpolated values again, including entire screenshot strings.
    let mut response = json!({"jsonrpc": "2.0"});
    response["id"] = id;
    response["result"] = value;
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_and_reply_move_large_payloads_without_copying() {
        let payload = "x".repeat(1024 * 1024);
        let original = payload.as_ptr();
        let reply = reply(json!(1), list_result(vec![Value::String(payload)]));
        assert_eq!(
            reply["result"]["tools"][0].as_str().unwrap().as_ptr(),
            original
        );
    }

    fn params() -> Value {
        json!({"_meta": {(VERSION_KEY): VERSION, (CLIENT_CAPABILITIES): {}}})
    }

    #[test]
    fn requires_supported_version_and_capabilities_on_every_request() {
        let mut p = params();
        assert!(matches!(parse("tools/list", Some(&p)), Ok(Request::List)));
        p["_meta"]
            .as_object_mut()
            .unwrap()
            .remove(CLIENT_CAPABILITIES);
        assert!(is_candidate("tools/list", Some(&p)));
        assert!(matches!(
            parse("tools/list", Some(&p)),
            Err(Fault::InvalidParams)
        ));
        assert!(matches!(
            parse("server/discover", None),
            Err(Fault::InvalidParams)
        ));
        p["_meta"][CLIENT_CAPABILITIES] = json!({});
        p["_meta"][VERSION_KEY] = json!("2099-01-01");
        let reply = parse("tools/list", Some(&p)).unwrap_err().reply(json!(5));
        assert_eq!(reply["id"], 5);
        assert_eq!(reply["error"]["code"], -32022);
        assert_eq!(reply["error"]["data"]["requested"], "2099-01-01");
        assert_eq!(reply["error"]["data"]["supported"], json!([VERSION]));
    }

    #[test]
    fn discover_and_list_have_private_cache_metadata_and_ping_is_legacy_only() {
        assert!(matches!(
            parse("server/discover", Some(&params())),
            Ok(Request::Discover)
        ));
        assert!(matches!(
            parse("ping", Some(&params())),
            Err(Fault::MethodNotFound)
        ));
        assert!(!is_candidate(
            "tools/list",
            Some(&json!({"_meta": {"progressToken": "legacy"}}))
        ));
        let discover = discover_result("fixture instructions");
        assert_eq!(discover["supportedVersions"], json!([VERSION]));
        assert_eq!(discover["capabilities"]["tools"], json!({}));
        let tools = vec![json!({"name": "fixture"})];
        let list = list_result(tools);
        assert_eq!(list["tools"][0]["name"], "fixture");
        for value in [discover, list] {
            assert_eq!(value["resultType"], "complete");
            assert_eq!(value["ttlMs"], 0);
            assert_eq!(value["cacheScope"], "private");
            assert_eq!(value["_meta"][SERVER_INFO]["name"], "Yesko");
        }
    }

    #[test]
    fn call_accepts_only_the_shipped_non_interactive_shape() {
        let mut p = params();
        p["name"] = json!("fixture");
        assert!(matches!(
            parse("tools/call", Some(&p)),
            Ok(Request::Call { name, args })
                if name == "fixture" && args == json!({})
        ));
        p["arguments"] = json!([]);
        assert!(matches!(
            parse("tools/call", Some(&p)),
            Err(Fault::InvalidParams)
        ));
        p["arguments"] = json!({});
        p["requestState"] = json!("nonexistent-retry");
        assert!(matches!(
            parse("tools/call", Some(&p)),
            Err(Fault::InvalidParams)
        ));
        let reply = complete(json!({"content": [], "isError": true, "_meta": {"fixture": "keep"}}));
        assert_eq!(reply["resultType"], "complete");
        assert_eq!(reply["isError"], true);
        assert_eq!(reply["_meta"]["fixture"], "keep");
    }
}
