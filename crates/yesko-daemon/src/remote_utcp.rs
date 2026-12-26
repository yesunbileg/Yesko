//! Authenticated UTCP discovery of the existing Web MCP tools.
//! Calls stay on MCP: no additional execution endpoint or grant.
use super::{clock, failure, reject, response, Gateway, HttpResponse, PilotRequest};
use hyper::body::Bytes;
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};

fn manual(g: &Gateway) -> Result<Value, &'static str> {
    let catalog = g.shared_or_new_registry()?.descriptors();
    let enabled: HashSet<_> = g.capabilities.iter().map(|c| c.id()).collect();
    let call_template = json!({
        "name": "yesko_web",
        "call_template_type": "mcp",
        "config": {
            "mcpServers": {
                "yesko": {
                    "transport": "http",
                    "url": &g.resource,
                    "headers": {"Authorization": "Bearer ${YESKO_WEB_ACCESS_TOKEN}"},
                    "terminate_on_close": false
                }
            }
        }
    });
    let mut tools = Vec::with_capacity(enabled.len());
    for descriptor in catalog {
        let id = descriptor["name"]
            .as_str()
            .ok_or("invalid Web descriptor")?;
        if enabled.contains(id) {
            tools.push(json!({
                "name": format!("yesko.{id}"),
                "description": descriptor["description"].as_str().unwrap_or_default(),
                "inputs": &descriptor["inputSchema"],
                "outputs": descriptor.get("outputSchema").cloned().unwrap_or_else(|| json!({})),
                "tags": ["yesko_web"],
                "tool_call_template": &call_template
            }));
        }
    }
    if tools.len() != enabled.len() {
        return Err("Web capability descriptor unavailable");
    }
    Ok(json!({"manual_version":"1.0.0","utcp_version":"1.0.1","tools":tools}))
}

pub(super) fn handle(
    g: &Gateway,
    request: &PilotRequest<'_>,
    bound: SocketAddr,
    cancel: &AtomicBool,
) -> HttpResponse {
    let Ok(policy) = g.policy(bound) else {
        return failure(500, "policy_unavailable");
    };
    let _permit = match policy.admit_utcp_manual(
        request,
        clock(),
        |token| g.verify(token),
        |client_id| g.allowed(client_id),
    ) {
        Ok(permit) => permit,
        Err(error) => return reject(error),
    };
    if cancel.load(Ordering::Acquire) {
        return failure(408, "cancelled");
    }
    if !g.root_identity.matches(g.scope.workspace()) {
        return failure(403, "workspace_identity_changed");
    }
    let Ok(manual) = manual(g) else {
        return failure(503, "tool_core_unavailable");
    };
    response(200, Bytes::from(manual.to_string()))
}
