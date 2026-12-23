# Yesko Web: private ChatGPT Secure Tunnel

Use a dedicated OpenAI Secure MCP Tunnel for one trusted ChatGPT workspace.
It starts **`Yesko web secure-stdio`** as a child and passes MCP over pipes.
The child does not listen for HTTP or receive any OAuth or API credentials.
In ChatGPT, select **Connection: Tunnel**, the dedicated tunnel ID, and
**Authentication: No authentication**. This means no *additional MCP-server*
authentication. The tunnel and workspace remain authenticated by OpenAI.
Tool arguments and results still pass through OpenAI; this is not offline.

The three entry points remain independent:

| Client | Entry point | Security boundary |
| --- | --- | --- |
| Codex, OpenCode, Claude Code (local) | `Yesko mcp` | Local stdio or verified owner socket, four Local tools |
| ChatGPT (private workspace) | Secure Tunnel → `Yesko web secure-stdio` | Scoped OpenAI tunnel plus a dedicated config, narrow workspace and explicit tool allowlist |
| Claude and other OAuth clients (remote) | Tailscale HTTPS → existing Yesko Web HTTP | Unchanged OAuth/PKCE, bearer scope, owner approval and pairing |

**Never reuse the public Web config as the private config.** In particular,
do not expose the owner's filesystem root, a home directory containing
credentials, or the Yesko executable, configuration and state. The stock
Secure Tunnel entry point refuses process/command tools and asynchronous
background search; both classes can reach beyond the narrow typed-file trust
boundary. Same-user arbitrary commands are not an OS sandbox and could read
the tunnel parent's files even if all credentials were removed from the
child environment. The public OAuth Web contract is not narrowed by this
change.

## Prepare a read-only canary

1. Put the tested, matching Yesko binaries and workers in their normal
   owner-controlled release directory. Use the separately installed
   official `tunnel-client` runtime. Do not use or modify the UD unit, its
   executable, config, or runtime key. A dedicated tunnel ID must have only
   one active tunnel-client instance.
2. Create an empty, owner-controlled canary workspace (mode 0700, absolute
   canonical path with trusted, nonsymlink ancestors) and place a harmless
   marker file in it. In a **different** private directory (mode 0700) save
   a separate owner-owned 0600 JSON file. Create the private state directory
   in advance (0700), separate from the workspace and from the public Web
   state. Example `yesko-web.json`, replacing only the absolute paths:

   ```json
   {
     "root": "/absolute/path/to/yesko-canary",
     "state_dir": "/absolute/private/path/to/secure-state",
     "capabilities": ["list_files"]
   }
   ```

   This is the dedicated stdio schema. Do not add Web HTTP listener, OAuth
   resource or client fields, or configure any Tailscale route for it.
3. Create or select a **dedicated** Secure MCP Tunnel associated only with the
   intended workspace and organization. Use a restricted runtime API key with
   **Tunnels Read + Use**. Render a reviewed profile for that tunnel:

   ```bash
   umask 077
   python3 -B packaging/secure-tunnel/profile.py \
     --tunnel-id '<dedicated tunnel ID>' \
     --yesko /absolute/path/to/Yesko \
     --web-config /absolute/private/path/to/yesko-web.json
   ```

   The generator prints the profile and does not read the Web JSON, install
   anything, use the network, or receive a key. Review it, then save it to
   `~/.config/yesko/.yesko-web-private/secure-tunnel/client.yaml` (0600).
   It selects one `main` channel and starts Yesko through a clean environment
   with a fixed `PATH`. The runtime credential is not passed to Yesko or
   any tool-worker environment. `--desktop-session` explicitly pins only
   the active Wayland/Hyprland names, not login or provider variables. Regenerate a
   desktop profile if those display names change. Enable no desktop tools
   until their access to the active screen is wanted and separately tested.
4. Review [the user unit example](yesko-secure-tunnel.service.example). Set its
   binary path to the verified official runtime if not installed at
   `~/.local/bin/tunnel-client`. Have the owner enter the runtime key directly
   into an owner-only credential location, not in chat, command-line
   arguments, the profile or logs. The example uses systemd
   `LoadCredential` from a 0600 file named `runtime-api-key` in the private
   profile directory; operators with encrypted user-service credentials can
   use `LoadCredentialEncrypted` instead. Keep the key and its parent
   directory outside the workspace. Install the reviewed unit as
   `~/.config/systemd/user/yesko-secure-tunnel.service`. Do not overwrite
   unrelated units or create a second active client for the same tunnel ID.
5. As an explicit operator action, start only the dedicated service:

   ```bash
   systemctl --user daemon-reload
   systemctl --user start yesko-secure-tunnel.service
   systemctl --user is-active yesko-secure-tunnel.service
   ```

   The loopback health URL is stored at
   `$XDG_RUNTIME_DIR/yesko-secure-tunnel/health-url` in a 0700 directory.
   Check `/readyz` at that exact loopback address and confirm successful
   control-plane polling. A live process or ready health check is not
   proof of a successful ChatGPT tool call.

## ChatGPT verification and rollback

In **Plugins → Add custom MCP server**, use the dedicated tunnel ID and
**No authentication**. Restrict this plugin to that trusted workspace.
Verify that ChatGPT can discover the tool list and call `list_files` to
see the harmless canary marker. Confirm disallowed tools are not listed.
Only then expand the explicit allowlist to needed, supported capabilities.
Do not claim a live connection from offline tests or a local service status.

To stop this path, stop **only** `yesko-secure-tunnel.service` and disconnect
its plugin. Leave Yesko Local, the Tailscale OAuth listener, and the
Universal Developer service untouched. Revoke the dedicated test key in
Platform when done. No switch, install, active polling, or key reads are
performed by the profile generator or the TUI.

## Full Web parity is a separate deployment

The canary is not a 24-tool deployment. This stdio build can expose up to
13 explicitly selected tools: 10 typed file tools, `search_text`, and
two desktop tools. Seven command/process tools and four asynchronous
search tools are deliberately not admitted. More tools cannot be enabled
by adding them to the canary config.

For full parity, first give the tunnel supervisor a dedicated OS identity
that alone can access the control-plane credential. Its narrowly scoped
stdio shim could connect to the owner tool worker through a Unix socket
in a restricted directory. The worker must verify the peer UID with
`SO_PEERCRED` and deny other peers; the configured directory permissions
or ACL must allow only the intended identities. There must be no TCP
listener and no inherited credential in the worker environment. Verify
with synthetic credentials that neither owner tools nor their children can
read the supervisor's key or process environment through a routed request,
and that every tool follows the existing workspace/capability policy.
Background search additionally needs the same protected-path enforcement
as the typed file tools. This design still needs independent security
review, owner-approved provisioning, and end-to-end validation. The
packaging here does not create OS users or change any existing services.

[Secure MCP Tunnel guide](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels)
· [Official client configuration](https://github.com/openai/tunnel-client/blob/master/docs/configuration.md)
· [Tunnel authentication and data flow](https://github.com/openai/tunnel-client/blob/master/docs/architecture.md)
