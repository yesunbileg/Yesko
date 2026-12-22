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

The official `tunnel-client` can forward HTTP to the already running Web
gateway. For a clean tunnel-client profile select `MCP_SERVER_URL=http://127.0.0.1:18790/mcp`
instead of `MCP_COMMAND`; do not start the donor Node server or a second MCP
instance for this binding. The Rust `openai_tunnel::Config::start_web_command`
builder prepares that route for an operator-supplied official client binary,
without starting it. The tunnel control-plane key is separate from the
short-lived Web OAuth access token.

Use the existing exact HTTPS resource and static-client PKCE authorization.
The tunnel's HTTP transport forwards the connector's Authorization header
but does not automatically host Yesko's OAuth endpoints. Verify those endpoints
using the supported authenticated setup before enabling any live client.
Never use a hidden path as the only protection for a remote shell. The Yesko
listener stays on loopback; public HTTPS publication, service installation,
and live ChatGPT/Tailscale interoperability are not implied by this change.
[OpenAI Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels.md) ·
[Tunnel client authentication and data flow](https://github.com/openai/tunnel-client/blob/master/docs/architecture.md).

## Verification

In an isolated checkout, run the executable loopback fixture and the
command-builder test using the repository's build coordinator:

```sh
python3 -B packaging/build_coordinator.py -- cargo test --locked -p yesko-mcp --test remote_web_lifecycle utcp_discovery_is_authenticated_and_matches_the_web_registry
python3 -B packaging/build_coordinator.py -- cargo test --locked -p yesko-integrations --test openai_tunnel web_tunnel_routes_to_existing_yesko_http_without_a_child_server
```

The fixture uses an ephemeral port and temporary workspace, approves and
revokes a fixture bearer through existing OAuth routes, checks protected
discovery against actual MCP `tools/list`, and performs a harmless MCP read.
It does not run the external tunnel.
