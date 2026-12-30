# Yesko owner pilot and rollback

The source and schema-3 release candidate are opt-in. They do not start a
service, change a client, or turn off either donor.

## Owner-only pilot

Use a clean checkout of the verified main commit; build the actual native
executable with the one-build coordinator.

```sh
python3 -B packaging/build_coordinator.py -- cargo +1.100.1 build --locked -p yesko-cli --bin Yesko
BIN="$PWD/target/debug"
umask 077
PILOT=$(mktemp -d "$XDG_RUNTIME_DIR/yesko-pilot.XXXXXXXX")
mkdir -p "$PILOT/local" "$PILOT/web" "$PILOT/web-state" "$PILOT/codex"
SOCK="$PILOT/yesko.sock"
"$BIN/Yesko" tui --root "$PILOT/local"
```

Bare `Yesko` opens the dashboard in an interactive Linux terminal; non-interactive no-argument invocation prints help. Q exits the UI. In a dedicated terminal, launch only the foreground pilot:

```sh
"$BIN/Yesko" daemon --root "$PILOT/local" --socket "$SOCK"
```

Use the current authenticated owner's Wayland/Hyprland session. For the
read-only native desktop canary: `"$BIN/Yesko" call desktop_snapshot --socket "$SOCK"`.
In a headless fixture a display failure is a failed live gate, not a missing tool.

## Same-daemon Local clients

Register direct STDIO command `/absolute/path/Yesko mcp --socket /absolute/path/yesko.sock`.
Do not use the standalone legacy installer in the same client profile;
the older Codex/OpenCode packaging launches its own stdio server with --root,
not the daemon shim.

- Codex isolated profile: `CODEX_HOME="$PILOT/codex" codex mcp add yesko -- "$BIN/Yesko" mcp --socket "$SOCK"`, then `CODEX_HOME="$PILOT/codex" codex mcp list`. Remove the pilot entry using the same CODEX_HOME and `codex mcp remove yesko`.
- OpenCode: place a direct local MCP entry in a separate pilot project's config, matching the installed client version ([MCP server guide](https://opencode.ai/docs/mcp-servers/)). Do not register the legacy plugin and direct MCP simultaneously. Check tool inventory and a real read-only call.
- Claude Code: isolated private MCP JSON `{"mcpServers":{"yesko":{"type":"stdio","command":"/absolute/path/Yesko","args":["mcp","--socket","/absolute/path/yesko.sock"]}}}`. Launch with `claude --strict-mcp-config --mcp-config /absolute/pilot/claude-mcp.json`. Inspect /mcp; verify actual read-only call.

### Observed isolated client pilot (2026-12-22)

OpenCode 2.6.5 connected to the dc9ac92 release daemon using one direct
`mcp.servers.yesko` local entry with absolute Yesko shim/socket paths.
An initially empty one-shot `mcp list --standalone` was not a reliable
connection test: the configuration plugin activates asynchronously. An
isolated HOME/config/state/cache/project, explicit OPENCODE_CONFIG_DIR, and
password-protected loopback OpenCode server were used; polling the local
plugin and MCP status returned config plugin active, MCP pending, then
MCP connected. No provider prompt/model call or user client config was
modified, and both pilot processes were stopped. This proves registration
and connection, not a real read-only tool invocation. Codex separately
recognized the generated config but its actual connection remains unverified;
Claude Code was unavailable. Existing normal client configs were untouched.

Pinned upstream [OpenCode v2.6.5 config plugin](https://github.com/anomalyco/opencode/blob/v2.6.5/packages/core/src/config/plugin/mcp.ts)
and [MCP schema](https://github.com/anomalyco/opencode/blob/v2.6.5/packages/schema/src/mcp.ts).


## Web on the same daemon

Follow the README private Web configuration with exact owner-registered
HTTPS resource and client callback, a separate canonical workspace and a
0700 state directory outside both exposed scopes. Initially enable only
`list_files`. Pass `--web-config /private/yesko-web.json` to the single
foreground daemon, not a second gateway. Use `Yesko web pending` and
`Yesko web decide` from the same release as local owner sidecar commands for
the exact state directory; never write a token into the repo. Verify anonymous
/mcp and /utcp deny; owner-approved PKCE, exact scoped tool list, harmless read,
revocation denial. For tunnel config use the documented dry-run generator if
present; never start a public tunnel just to test it. See [Web/UTCP](yesko-web-utcp.md).

## Release and rollback

The schema 3 package includes every role in one executable. Use `--profile release`
and a private target/output outside the checkout. Run the packaging command
through `python3 -B packaging/build_coordinator.py -- …` to keep one build slot.
If Cargo is a pinned rustup shim or not under `/usr/bin`, pass its absolute
`cargo` path with `--cargo`; keep the shim name and pinned toolchain environment.
Release readiness additionally needs the existing check receipts plus
independently reviewed `daemon_cohost_e2e` evidence. A valid archive does not
imply production approval.

### Stage the executable before selecting a release

Use an existing absolute, owner-private (`0700`) store in a private parent
directory. Use the expected SHA-256 from the reviewed package receipt, not
a fresh hash of an untrusted download. Staging verifies the archive,
manifest and exact binary inventory, and preserves any current selection:

```sh
python3 -B packaging/release/managed_release.py stage \
  --store "$RELEASE_STORE" --archive "$CANDIDATE" --sha256 "$REVIEWED_SHA"
```

For an **authorized** cutover with the managed daemon stopped, `select` with
the same store and SHA sets one atomic `current` pointer and reports the
previous SHA for rollback:

```sh
python3 -B packaging/release/managed_release.py select \
  --store "$RELEASE_STORE" --sha256 "$REVIEWED_SHA"
```

Point the normal launcher at `$RELEASE_STORE/current/bin/Yesko` and
start the service with `Yesko daemon`. Staging creates relative aliases for
legacy launchers such as `yeskod`. Workers run as separate processes using
the same executable. For rollback to schema 2, retain the old daemon
command or restore it before starting that service. The utility does not edit normal
launchers, configs, symlinks outside the store, or any systemd service. A new
disk selection is not a new running engine. Start only the managed Yesko unit
with its existing private configuration, then check that the live daemon is
running the selected executable in daemon mode, the owner socket and Local catalog respond, and the Web
connector passes the agreed test. If this fails, stop only the managed unit,
reselect the previous SHA and verify the prior running release. Keep both
versions until verification and rollback sign-off. Do not weaken runtime
identity checks or repoint an unrelated tunnel to hide a version mismatch.

Rollback the pilot without touching normal client configuration: close pilot
clients, stop only the foreground pilot daemon with Ctrl-C, verify its socket
is removed, and confirm the client fails closed. Retain normal profiles and
donor services. Before a later production cutover, separately back up exact
affected configurations and prove old clients can be restored; do not overwrite
existing profiles during this pilot. Live Hyprland/clipboard/full tool parity,
actual client auth and secure-tunnel validation remain separate gates.
