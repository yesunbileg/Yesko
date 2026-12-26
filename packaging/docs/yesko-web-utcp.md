# Yesko Web: UTCP discovery and private transport

`GET /utcp` returns an authenticated UTCP manual on the Yesko Web HTTP gateway.
Use the same owner-approved Web OAuth access token as `/mcp`. The manual describes
only the tools the owner enabled for Web and takes each schema from the same
native registry as MCP discovery. Local-only tools do not appear.

Each template targets the configured HTTPS `/mcp` resource via UTCP's
[MCP protocol plugin](https://www.utcp.io/protocols/mcp). No new tool execution
route, grant, or protocol listener is added. Yesko performs its usual MCP
authorization, session, workspace, and argument checks on the subsequent calls.
The manual contains an environment-variable placeholder, not the token, client
secret, workspace path, or OAuth state.

An example UTCP 1.1 configuration, with both HTTP and MCP plugins installed:

```json
{
  "manual_call_templates": [
    {
      "name": "yesko_web",
      "call_template_type": "http",
      "url": "https://owner.example/utcp",
      "http_method": "GET",
      "allowed_communication_protocols": ["mcp"],
      "headers": {"Authorization": "Bearer ${YESKO_WEB_ACCESS_TOKEN}"}
    }
  ]
}
```

Use your SDK's private variable configuration for the placeholder in both
the discovery request and the returned call templates, including any
SDK-specific manual-name prefix. Obtain a short-lived access token with the
normal Yesko Web static-client PKCE flow. Do not put literal tokens in
checked-in config or paste them in chat. Renew the token and reconnect when it
expires; the manual does not implement or relax OAuth. Restrict the manual to
MCP only rather than allowing it to run local CLI commands.
[UTCP 1.1 manual configuration](https://www.utcp.io/migration-v1.0-to-v1.1).

## Secure MCP Tunnel

For a private ChatGPT plugin using **No authentication**, use the dedicated
[Yesko Secure Tunnel stdio path](../secure-tunnel/README.md) instead.
The HTTP adapter below preserves its existing OAuth requirement; it is not
the stdio profile and does not remove or replace HTTP authentication.

The official `tunnel-client` can forward HTTP to the already-running
`Yesko daemon --web-config` listener. Generate a dry-run profile from the same
owner-private JSON file:

```sh
Yesko web tunnel-config --web-config /absolute/private/yesko-web.json
```

Review stdout, or save it to a new private YAML file. The generator reads
only that config, does not open the OAuth state or read environment secrets,
and never starts a process or connects to a network. It requires a fixed
numeric loopback port: use a fixed port rather than `:0` for a future
persistent tunnel. The profile targets the exact configured HTTP `/mcp` URL,
polls only the main channel, and leaves OAuth discovery enabled. It lists
only the HTTPS origin of the validated Yesko Web resource under
`mcp.oauth_trusted_origins`: the local HTTP upstream and its advertised
protected-resource metadata have different origins. This permits discovery,
not OAuth credential forwarding or another route. There is no stdio command,
Harpoon forwarding, public listener, or static bearer header.
The health listener is loopback-only and the optional admin UI is disabled.
Yesko verifies the Host against the exact bound address or the configured
HTTPS resource; it still denies Origin and checks caller OAuth separately.

The tunnel control-plane key is **not** a Yesko Web bearer. For a separately
authorized canary, keep `CONTROL_PLANE_API_KEY` and
`CONTROL_PLANE_TUNNEL_ID` in the operator environment via the local credential
flow, never in the file, command arguments, shell history, screenshots, or
chat. A clean owner shell and a restricted runtime key with Tunnels Read +
Use are required. Inherited tunnel flags or environment settings can override
YAML; do not carry over a donor profile, MCP headers, proxies, or raw HTTP logs.

For later approved validation:

1. Start only a separate Yesko fixture with a private state/workspace and
   `list_files` as its sole capability. Verify the generated origin matches
   its startup address. An anonymous MCP POST should receive 401; an
   owner-approved read-only fixture request should succeed.
2. Compare the profile to the installed official client's configuration
   reference before any `tunnel-client doctor --config /absolute/private/pilot.yaml`
   or `tunnel-client run --config /absolute/private/pilot.yaml` call. Those
   commands can reach the external control plane and are not part of dry run.
3. Verify the exact issuer/resource, static client's callback and PKCE flow
   before sending any private data. The tunnel can forward the connector's
   Authorization header and discover metadata, but it does not automatically
   make the browser-facing authorization server reachable. Do not inject a
   static backend bearer or publish an unauthenticated endpoint to get past
   that check.
4. If a future canary fails, stop only its foreground client, revoke its
   fixture access token, and remove its unused preview profile. Leave existing
   middleware, owner service, and Local socket untouched. No rollback action
   is required for a dry run.

[OpenAI Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels.md) ·
[Official client configuration](https://github.com/openai/tunnel-client/blob/master/docs/configuration.md) ·
[Authentication and data flow](https://github.com/openai/tunnel-client/blob/master/docs/architecture.md).

## Verification

In an isolated checkout, run the executable loopback fixture and the
command-builder test using the repository's build coordinator:

```sh
python3 -B packaging/build_coordinator.py -- cargo test --locked -p yesko-cli --test remote_web_lifecycle utcp_discovery_is_authenticated_and_matches_the_web_registry
python3 -B packaging/build_coordinator.py -- cargo test --locked -p yesko-core --test integrations_openai_tunnel web_tunnel_routes_to_existing_yesko_http_without_a_child_server
```

The fixture uses an ephemeral port and temporary workspace, approves and
revokes a fixture bearer through existing OAuth routes, checks protected
discovery against actual MCP `tools/list`, and performs a harmless MCP read.
It does not run the external tunnel.
