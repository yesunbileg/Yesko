//! Stateless 2026-07-28 HTTP binding. Only already-admitted bearer requests
//! can reach the shared Web tool registry. No protocol session is allocated.
use super::{
    clock, failure, reject, response, Gateway, HttpResponse, SessionGrant, SharedRemoteHost,
    PROTOCOL_HEADER,
};
use crate::{
    http_policy::Session,
    modern_mcp::{self, Fault, VERSION, VERSION_KEY},
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use hyper::{body::Bytes, HeaderMap};
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

const METHOD_HEADER: &str = "mcp-method";
const NAME_HEADER: &str = "mcp-name";
// Request-local grant binding. Never a client input or a protocol session ID.
const REQUEST_BINDING: &str = "yesko-web-stateless-request";

pub(super) fn is_routing_header(name: &str) -> bool {
    matches!(name, PROTOCOL_HEADER | METHOD_HEADER | NAME_HEADER)
}

fn get<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

pub(super) fn is_candidate(headers: &HeaderMap, body: &Value) -> bool {
    headers
        .get_all(PROTOCOL_HEADER)
        .iter()
        .any(|value| value.as_bytes() == VERSION.as_bytes())
        || modern_mcp::is_candidate(
            body.get("method").and_then(Value::as_str).unwrap_or(""),
            body.get("params"),
        )
}

fn name_matches(header: &str, expected: &str) -> bool {
    if let Some(encoded) = header
        .strip_prefix("=?base64?")
        .and_then(|value| value.strip_suffix("?="))
    {
        STANDARD
            .decode(encoded)
            .is_ok_and(|bytes| bytes == expected.as_bytes())
    } else {
        header == expected && header.trim_matches([' ', '\t']) == header
    }
}

fn headers_match(headers: &HeaderMap, method: &str, params: Option<&Value>) -> bool {
    let version = params
        .and_then(|value| value.get("_meta"))
        .and_then(|meta| meta.get(VERSION_KEY))
        .and_then(Value::as_str)
        .filter(|version| !version.is_empty());
    if version.is_none()
        || get(headers, PROTOCOL_HEADER) != version
        || get(headers, METHOD_HEADER) != Some(method)
        // The current Web schemas do not define custom mirrored parameters.
        || headers.keys().any(|key| key.as_str().starts_with("mcp-param-"))
    {
        return false;
    }
    let required_key = match method {
        "tools/call" | "prompts/get" => Some("name"),
        "resources/read" => Some("uri"),
        _ => None,
    };
    if let Some(key) = required_key {
        let expected = params.and_then(|p| p.get(key)).and_then(Value::as_str);
        return get(headers, NAME_HEADER)
            .zip(expected)
            .is_some_and(|(actual, expected)| name_matches(actual, expected));
    }
    !headers.contains_key(NAME_HEADER)
}

fn reply(status: u16, body: Value) -> HttpResponse {
    response(status, Bytes::from(body.to_string()))
}

fn invalid_envelope() -> HttpResponse {
    reply(
        400,
        json!({"jsonrpc":"2.0", "error":{"code":-32600, "message":"Invalid Request"}}),
    )
}

pub(super) fn handle(
    g: &Gateway,
    session: &Session<'_>,
    headers: &HeaderMap,
    malformed_routing_headers: bool,
    bound: SocketAddr,
    cancel: &Arc<AtomicBool>,
) -> HttpResponse {
    let body = &session.body;
    if body["jsonrpc"] != "2.0" || body.get("result").is_some() || body.get("error").is_some() {
        return invalid_envelope();
    }
    let Some(method) = body
        .get("method")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return invalid_envelope();
    };
    // This revision defines no HTTP client notifications. As for legacy, IDs
    // are bounded and cannot carry arbitrary arrays/objects.
    let Some(id) = body.get("id").filter(|value| {
        value.is_i64()
            || value.is_u64()
            || value.as_str().is_some_and(|s| s.len() <= 512) && value.to_string().len() <= 512
    }) else {
        return invalid_envelope();
    };
    let params = body.get("params");
    if malformed_routing_headers || !headers_match(headers, method, params) {
        return reply(
            400,
            json!({
                "jsonrpc":"2.0", "id":id, "error":{"code":-32020, "message":"Missing or mismatched MCP request headers"}
            }),
        );
    }
    let request = match modern_mcp::parse(method, params) {
        Ok(request) => request,
        Err(fault) => {
            let status = if matches!(&fault, Fault::MethodNotFound) {
                404
            } else {
                400
            };
            return reply(status, fault.reply(id.clone()));
        }
    };
    if let modern_mcp::Request::Call { name, args } = &request {
        let target = crate::grouped::target(g.server.grouped_tools, name, args);
        if !g.capabilities.iter().any(|cap| Some(cap.id()) == target) {
            return reply(400, Fault::InvalidParams.reply(id.clone()));
        }
    }
    let Ok(identity) = session.identity(REQUEST_BINDING) else {
        return failure(403, "permission_required");
    };
    let Ok(grant) = SessionGrant::new(
        identity,
        g.scope.clone(),
        g.capabilities.clone(),
        session.expires_at(),
    ) else {
        return failure(403, "permission_required");
    };
    let Ok(policy) = g.policy(bound) else {
        return failure(500, "policy_unavailable");
    };
    let Ok(registry) = g.shared_or_new_registry() else {
        return failure(503, "tool_core_unavailable");
    };
    let Ok(host) =
        SharedRemoteHost::with_registry(policy, REQUEST_BINDING, g.scope.clone(), grant, registry)
    else {
        return failure(503, "tool_core_unavailable");
    };
    if cancel.load(Ordering::Acquire) {
        return failure(408, "cancelled");
    }
    if !g.root_identity.matches(g.scope.workspace()) {
        return failure(403, "workspace_identity_changed");
    }
    let result = host.handle_modern(
        request,
        session,
        clock,
        |token| g.verify(token),
        |id| g.allowed(id),
        cancel,
    );
    if !g.root_identity.matches(g.scope.workspace()) {
        return failure(403, "workspace_identity_changed");
    }
    match result {
        Ok(value) => reply(200, modern_mcp::reply(id.clone(), value)),
        Err(rejection) => reject(rejection),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    #[test]
    fn modern_routing_fields_are_not_alternate_inputs() {
        let mut headers = HeaderMap::new();
        headers.insert(PROTOCOL_HEADER, HeaderValue::from_static(VERSION));
        headers.insert(METHOD_HEADER, HeaderValue::from_static("tools/call"));
        let params = json!({"name":"read_file","_meta":{VERSION_KEY:VERSION}});
        assert!(!headers_match(&headers, "tools/call", Some(&params)));
        headers.insert(
            NAME_HEADER,
            HeaderValue::from_static("=?base64?cmVhZF9maWxl?="),
        );
        assert!(headers_match(&headers, "tools/call", Some(&params)));
        assert!(!headers_match(&headers, "tools/list", Some(&params)));
        headers.insert(
            NAME_HEADER,
            HeaderValue::from_static("=?base64?not!base64?="),
        );
        assert!(!headers_match(&headers, "tools/call", Some(&params)));
        headers.insert(NAME_HEADER, HeaderValue::from_static("write_file"));
        assert!(!headers_match(&headers, "tools/call", Some(&params)));
        headers.insert(NAME_HEADER, HeaderValue::from_static("read_file"));
        headers.insert(
            "mcp-param-path",
            HeaderValue::from_static("not-a-defined-mirror"),
        );
        assert!(!headers_match(&headers, "tools/call", Some(&params)));
    }

    #[test]
    fn legacy_headers_do_not_select_stateless_execution() {
        let mut headers = HeaderMap::new();
        headers.insert(PROTOCOL_HEADER, HeaderValue::from_static("2025-03-26"));
        let mut body = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
        assert!(!is_candidate(&headers, &body));
        body["params"] = json!({"_meta":{VERSION_KEY:"2099-01-01"}});
        assert!(is_candidate(&headers, &body));
        assert!(!headers_match(&headers, "tools/list", body.get("params")));
    }
}
