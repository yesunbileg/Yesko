# Yesko Local: opt-in same-daemon clients

Generate one isolated Local MCP registration without modifying settings,
running a client, reading credentials, or starting another runtime.

```sh
python3 -B packaging/local/client_config.py --client codex --yesko "$YESKO_EXE" --socket "$SOCK"
python3 -B packaging/local/client_config.py --client opencode --yesko "$YESKO_EXE" --socket "$SOCK"
python3 -B packaging/local/client_config.py --client claude-code --yesko "$YESKO_EXE" --socket "$SOCK"
```

The inputs must be literal absolute Linux paths. Optional `--root` selects a
canonical subworkspace beneath the daemon's verified root. The daemon verifies
socket/peer/workspace when connecting; this generator only renders config.

Codex outputs TOML, OpenCode V2 outputs `mcp.servers.yesko` JSON, Claude Code
outputs `mcpServers.yesko` JSON. Save only to fresh private pilot configuration
directories, not normal profiles. Use this instead of, not in addition to,
legacy standalone plugin registration. See [Yesko pilot and rollback](../docs/YESKO_PILOT.md).
The actual installed client versions and live credentials/connection behavior
remain separate owner-approved acceptance gates.

Fixture: `python3 -B -m unittest discover -s packaging/release -p 'test_local_client_config.py' -v`.

## Managed owner engine

The fixed user service example `yesko-native.service.example` binds the Local
socket in the owner-private runtime directory `$XDG_RUNTIME_DIR/.yesko-web-private`
and uses one verified owner Web configuration. For this personal full-filesystem
Web deployment, set the Web root to `/`. Typed file, directory and search
adapters exclude the reserved private component; existing OAuth decisions,
canonical roots, and loopback-only listener checks remain in force. Authorized
Web command execution is owner-equivalent, not a sandbox around the owner's
files or processes.

After a verified installation, R in the native dashboard requests a true restart
of that single fixed user service, not a redraw. Systemd stops the service
cgroup and restarts it; Yesko checks a different PID and invocation ID and a
matching owner socket handshake before reporting success. External UD/GPT
connector/tunnel services are not owned by Yesko and are never changed. Activity
counts and the last 16 tool names/outcomes/durations are RAM-only, reset on
engine restart, and exposed only through the private owner-socket preface.
There is no new MCP tool, HTTP telemetry route, or activity log on disk.

Open `C` in the installed owner's dashboard to see the configured Web HTTPS
resource and current local OAuth requests. `A`/`D` still act only on the
selected, fully visible, unexpired request. The client's PKCE callback
receives its authorization code; the terminal does not show OAuth tokens.

For Claude using the configured Tailscale Funnel URL, press `P` on the
verified managed connection card to create a one-use pairing code. Add the
public URL in Claude, choose **Connect**, and enter the code only on the Yesko
consent page. The code is displayed in the local terminal, expires within ten
minutes, and is not copied by `U`. Press `P` again while the code is visible to
cancel it. Leaving the card hides the code; creating a new one replaces it.
`U` explicitly copies only the public URL when `wl-copy` is installed.

Tailscale Funnel and OpenAI Secure MCP Tunnel are different transports.
The dashboard checks the configured Funnel URL and loopback mapping without
changing them. Reusing the existing UD Secure Tunnel for Yesko means pointing
that tunnel at the Yesko MCP listener instead of UD. It does not require a
second permanent tunnel, but does require a separate operator cutover and an
end-to-end client check. This dashboard neither switches that service nor
confirms the Secure Tunnel is connected to Yesko.
