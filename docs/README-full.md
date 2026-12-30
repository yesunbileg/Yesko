# Yesko — Rust Workspace

The Arch Linux workspace builds one executable, `Yesko`.

## Layout

- `yesko-core` contains protocol contracts, grants, Linux and Hyprland adapters, filesystem operations, execution, integrations and verification.
- `yesko-daemon` owns MCP sessions, transports, scoped dispatch and services.
- `yesko-tui` owns terminal input, typed engine state, worker events and rendering.
- `yesko-cli` routes commands and starts the selected role. Image, search and native job workers still run in separate child processes with their own limits and IPC.

## Grouped MCP compatibility trial

Set `YESKO_MCP_GROUPED=1` in the serving process to test the grouped catalog. For a socket client, configure the daemon that owns the registry. Leave the variable unset for the existing catalog. Keep the original capability IDs in grants, profiles and configuration. Grouping only projects authorized operations. The full isolated profile can expose all eight groups plus Blender and Messenger. The normal Local profile exposes two desktop groups plus those adapters. A restricted profile sees fewer operations.

Each core tool publishes every permitted action schema under `inputSchema.properties.call.anyOf`. Send one `tools/call` request, for example `{"name":"read","arguments":{"call":{"op":"file","path":"README.md"}}}`. No discovery call is needed to execute a core action. The Blender and Messenger contracts stay separate.

| Tool | Operations |
| --- | --- |
| read | file, multiple, list, info, image |
| search | text, start, results, list, stop |
| edit | block |
| write | file, delete, mkdir, move |
| shell | run, background, interactive |
| job | input, output, list, stop |
| desktop_look | snapshot, apps, screenshot, zoom, ui, wait |
| desktop_act | launch, window, activate, click, drag, keyboard |

## Deprecated AI Memory integration removed

The old AI Memory bridge providing `memory_status` and `memory_ask` has been removed **from this workspace**. Its dedicated Rust module, stdio tests and legacy conditional inventory support were removed. Negative inventory tests reject obsolete Memory tool names. A replacement feature can be designed later independently.

## Repository and deployment status

`yesunbileg/Yesko` is **experimental / not production ready**.

## Yesko: Local and Web

- On an interactive Linux terminal, `Yesko` and `Yesko tui` open the native control room. Without a terminal, bare `Yesko` prints help. `Yesko --help` and `Yesko --version` work without opening the UI. MCP status tools remain removed.
- **Local** is the `yesko` stdio server for OpenCode and Codex. It advertises twelve desktop/app tools: `capture_screenshot`, `desktop_snapshot`, `desktop_zoom`, `window_action`, `app_list`, `app_launch`, `desktop_wait`, `desktop_ui`, `desktop_ui_action`, `desktop_click`, `desktop_drag` and `desktop_keyboard`, plus the `Blender` and `Messenger` groups. Each group is one MCP descriptor; discover individual actions on demand. With no trusted adapter configuration, the groups remain unavailable. Agents use their client's file, search and shell tools for development.
- **Web / Secure Tunnel** is the private ChatGPT path, with no HTTP listener or additional app OAuth. The official tunnel client starts `Yesko web secure-stdio --web-config /absolute/private/config.json` over local pipes for the [default typed profile](../packaging/secure-tunnel/README.md), which excludes process tools and asynchronous background search. The [separately provisioned full profile](../packaging/secure-tunnel/full-access.md) supports up to 36 explicitly selected tools. `Blender` and `Messenger` are separate opt-ins with root-owned adapter configuration; existing profiles and Public OAuth grants do not expand. Its hardened system supervisor uses a dedicated tunnel UID and a peer-checked Unix socket to an ordinary desktop-owner worker activated by the desktop's systemd user manager. Use a dedicated tunnel, narrow owner-approved workspace and explicit allowlist.
- **Web / Tailscale OAuth** is authenticated MCP over HTTP for Claude and other remote OAuth clients, served by managed `Yesko daemon` when Web is configured, or by the standalone `Yesko web serve` command. Clients see their explicit owner grants, not the whole [Web contract](../crates/yesko-core/schemas/web.json). Existing 24- and 31-tool selections remain unchanged, and this upgrade does not add input access to a Tailscale deployment. Tailscale catalog changes require a new private issuer state and fresh approval. See [desktop scope and migration](../packaging/docs/yesko-desktop-controls.md).
- Start Local with `Yesko mcp --root /absolute/workspace`. Register Local with your local MCP client. For ChatGPT use the dedicated Secure Tunnel, and for Claude and other remote clients use the Web HTTPS endpoint and OAuth. These paths advertise the name **Yesko**.
- The HTTP endpoint uses OAuth scope `yesko:tools`. Select tools in the managed Web config's `capabilities` array, or with `--capability` for standalone Web. Background search uses `/usr/bin/rg` (or `/usr/local/bin/rg` if absent) and `Yesko worker search`. Its state lives in `search/` under the private Web state directory, where `security-policy.json` can further restrict `allowedDirectories`.
- HTTP Web supports an explicit `--root /` with its private `.yesko-web-private` state. The separately provisioned [isolated Secure Tunnel worker](../packaging/secure-tunnel/full-access.md#optional-whole-filesystem-scope) supports a separately reviewed literal `"root": "/"` profile; the same-owner `secure-stdio` canary does not. This widens the filesystem scope, not the account's permissions.
- Static OAuth clients are public by default. For an existing `client_secret_post` client, use a `0600` `web-client-secrets.json` file in the private `--state-dir`. Its keys are the configured client IDs and each value has `secret` and `expires_at` (Unix seconds; `0` for no expiration). The owner must still approve the PKCE authorization request.
- Web saves private, bounded backups for `write_file` and `edit_block` under `backups/` in `--state-dir`. `write_file` requires `overwrite=true` to replace an existing file. `delete_file` permanently removes a single file.
- Web also offers `run_command`, `run_long_command`, `process_start`, `process_input`, `process_output`, `process_sessions`, and `process_stop`. Commands start as the desktop user with a workspace working directory. Background and interactive jobs use `Yesko worker native` and retain their records under `jobs/` in `--state-dir`. The workspace policy can restrict working directories and block named commands. The isolated full worker has [ordinary desktop-account execution in the user manager](../packaging/secure-tunnel/full-access.md#os-authorization-not-yesko-approval), not a root service or a separate Yesko approval step. Native OS authorization uses the actual desktop session and rules; a graphical or fresh prompt is not guaranteed. The dedicated system supervisor alone holds the tunnel credential.
- Public Web on the cohosted daemon preserves the shared workspace mutation gate. A competing synchronous `run_command` can wait up to two seconds for admission, with the bearer/grant and cancellation rechecked immediately before dispatch. If the gate stays busy, the command does not start. For independent longer workloads, start bounded background jobs with `run_long_command`, retain each returned job ID, and poll `process_output`; the retained-job observation tools use their own worker queue and do not require the workspace gate. Background commands can still interfere with each other if they modify the same resources. Legacy MCP sessions accept only one request at a time; independent sessions are needed for overlapping requests. Never automatically replay a request with an uncertain outcome. At HTTP connection saturation, an ordinary complete over-cap request receives a bounded 429 rejection before any tool dispatch; upstream network/TLS failures remain possible.
- Screenshot capture uses the active Wayland display and `/usr/bin/grim`; window inspection and actions use the active Hyprland session. Click, drag and keyboard require an already focused, unlocked Wayland window. See [input limitations](../packaging/docs/yesko-desktop-controls.md#foreground-input).
- Capitalization matters on Linux. `Yesko` is the new native Rust CLI; any existing lowercase `yesko` launcher may belong to an older unrelated dashboard.

## Native terminal control room

Build and open the capitalized Rust executable on Linux:

```sh
python3 -B packaging/build_coordinator.py -- cargo build --locked -p yesko-cli --bin Yesko
./target/debug/Yesko tui --root /absolute/workspace
```

The control room follows Universal Developer's dashboard, overlay and
connection-panel design at donor revision `095911c` (including the gold
frame, responsive panels and shortcut bar). The interface itself is native
Rust and needs no UD process, Node, shell wrapper or display connection.
Desktop tools and the Wayland clipboard still need the corresponding live
desktop session. The TUI's `--root` defaults to `YESKO_MCP_ROOT` or the
current directory. `Yesko mcp` remains the separate stdio command.

- `Space`: modules, then `1` Remote Desktop or `4` Developer Tools. `D`
  opens Developer Tools from the dashboard; `?`/`H` opens help.
- `Tab`: next overlay page. `Esc`/`Q`: back; `Q` on the dashboard or
  `Ctrl+C`: quit without stopping other services.
- `C`: open the Web connection card and make a fresh one-use Claude pairing
  code after verifying the managed Yesko Web listener. Press `C` again to renew,
  `V` to show or hide the code, or `P` to cancel where shown. The code is masked
  by default, expires within ten minutes, and should be entered only on the
  Yesko consent page. `U` copies the URL, `Y` the code, and `B` both via the
  local Wayland clipboard. Code copying requires wl-clipboard 2.3 or newer
  for sensitive clipboard marking. Use `Tab` to select an exact visible owner
  OAuth request, then `A` to approve or `D` to deny. An explicit
  `--web-state-dir` remains a read-only count view. The URL is the
  configured Web MCP resource; seeing it or an active local listener is
  not proof that a remote client has signed in. The TUI does not start,
  stop, or switch a Tailscale Funnel or [Secure MCP Tunnel](../packaging/secure-tunnel/README.md).
- For the full non-interactive CLI equivalent of the TUI, run `Yesko ctl <command>`
  (`status [--json] [--secure-state-dir DIR]`, `activity [--secure-state-dir DIR]`,
  `tools [--json]`, `restart`, `url [--copy]`, `pair [--both|--show|--cancel]`,
  `pending [--json]`, `approve REF`, `deny REF`). Run `Yesko ctl --help` for usage.
- For an explicit owner-authorized Claude connection without opening the TUI,
  run `Yesko web pair-clipboard --resource <exact configured MCP URL>`.
  The managed resource and listener are checked; the one-use code goes only
  to the sensitive Wayland clipboard. Paste only in the matching consent page.
  Generate a fresh code for each account. No service restart is required.
- `Yesko tool list` and `Yesko tool <name> <op> [key=value...]` run the Web
  workspace tools from your own terminal (`Yesko tool --help`). `write`, `edit`
  and `shell` act immediately; commands that need a session are not offered.
- `R`: restart the verified, owner-managed `yesko-native.service` engine; a new
  process identity and owner Local MCP handshake must succeed. After that the
  secure worker and tunnel are restarted only if already active (the tunnel is a
  system unit, so `pkexec` asks for the password), and the TUI reopens itself.
  `Yesko ctl restart` restarts the same services. An unattached dashboard never
  restarts unrelated services. Dashboard telemetry holds
  Local/Web counters and metadata for the most recent sixteen calls in RAM,
  without tool arguments, results, secrets, or file data. This is separate
  from the job and backup state described above. Set `NO_COLOR=1` to disable color.

## Codex and OpenCode plugin QA

From the repository root, build the executable. Set the environment **before starting Codex**:

```sh
python3 -B packaging/build_coordinator.py -- cargo build --locked -p yesko-cli --bin Yesko
export YESKO_MCP_BIN="$PWD/target/debug/Yesko"
export YESKO_MCP_ROOT="/absolute/path/to/your/project"
```

Start Codex from that shell to use `YESKO_MCP_ROOT`, or save a default workspace with `sh packaging/codex/install.sh --root /absolute/path/to/your/project`. The [Codex launcher](../packaging/codex/yesko/bin/yesko-mcp) requires an explicit workspace and does not use the plugin cache as a default.

- [Codex](../packaging/codex/yesko/README.md): `sh packaging/codex/install.sh` registers the local marketplace. Check `codex plugin list --json --marketplace yesko-local` for enabled `yesko@yesko-local` and `codex mcp list --json` for one enabled `yesko` server. These lists show registration, not a live connection.
- [OpenCode v2](../packaging/opencode/README.md): `sh packaging/opencode/install.sh` installs the auto-discovered plugin and records the binary path. Use `/reload` if the plugin has not appeared.
- Isolated smoke tests require the built binaries and the corresponding client CLI. [The Codex smoke test](../packaging/codex/tests/live_smoke.py) exercises the registered launcher and checks the default Local catalog and an invalid-argument rejection. [The OpenCode smoke test](../packaging/opencode/tests/live_smoke.py) checks plugin activation, MCP connection and uninstall. Neither is a live Hyprland tool-action test or a signed-in Web test.
- Plugin uninstall: `sh packaging/codex/uninstall.sh` or `sh packaging/opencode/uninstall.sh`.

## Opt-in native daemon and Local shim

`Yesko mcp --root /absolute/workspace` remains the standalone compatibility path.
To test a single foreground Rust process, build and start the daemon:

```sh
python3 -B packaging/build_coordinator.py -- cargo build --locked -p yesko-cli --bin Yesko
target/debug/Yesko daemon --root /absolute/workspace
# In a separate MCP client configuration:
# command: /absolute/checkout/target/debug/Yesko
# args: mcp --socket /run/user/<owner-uid>/.yesko-web-private/yesko.sock
# Optionally append: --root /absolute/workspace/my-project
```

The default socket lives at `$XDG_RUNTIME_DIR/.yesko-web-private/yesko.sock`. An explicit
`Yesko daemon --socket /absolute/private/yesko.sock` requires an existing owner-private
directory. The socket is private to the daemon's user, and both the shim and
daemon verify the other process's Linux user ID. With `--socket`, the shim
relays to the already-running daemon and never launches a fallback. Without
`--root`, it keeps the daemon workspace. Pass an explicit canonical directory
at or beneath that workspace to scope a single Local session. Symlinks and
traversal components are rejected rather than normalized. The selection is
fixed for the life of that connection and does not change the daemon's
working directory, tool set, Web configuration, or another session.

For one-shot read-only Local calls from a terminal, use
`Yesko call desktop_snapshot`. The JSON result goes to stdout; a tool or
transport failure exits nonzero. Use `--args '{"key":"value"}'` for tool
arguments and `--socket /absolute/private/yesko.sock` for a nondefault socket.
This uses the running daemon, does not open Yesko Web, and does not call tools
outside the Local profile. Stateful window actions still require a persistent
MCP session; a window reference from a one-shot call will not carry over.

To cohost Yesko Web in the same process, explicitly pass
`--web-config /absolute/private/web.json` (owner-owned, mode `0600`). For example:

```json
{
  "listen": "127.0.0.1:18790",
  "resource": "https://owner.example/mcp",
  "scope": "yesko:tools",
  "root": "/absolute/canonical/web-workspace",
  "state_dir": "/absolute/private/yesko-web-state",
  "clients": [["client-id", "https://client.example/callback"]],
  "capabilities": ["list_files"]
}
```

Use existing owner-private state and keep the Local socket outside a normal Web workspace. For the personal Web root `/`, use only the reserved `.yesko-web-private` directory for config, state and the owner socket. Typed file/search tools exclude that component; authorized owner shell commands are not isolated by path filters. The existing Yesko Web owner approval,
PKCE, client allowlist, exact HTTPS resource, and capability scoping still
apply. The loopback Web address is written to stderr only. Existing
`Yesko web pending` and `Yesko web decide` commands can manage pending approval
locally. This does not start a tunnel, change client configurations, or
replace running services. See the separate Web instructions for transport
and worker binaries. Local and Web keep the older initialized MCP protocol
versions. The 2026-07-28 stateless tool subset supports `server/discover`,
`tools/list` and `tools/call` with per-request version and capabilities metadata.
Modern HTTP requires matching routing headers and authenticates every request;
it does not allocate a legacy session. Optional subscriptions, prompts,
resources, interactive retries and transports not advertised by discovery are
not implemented.

## One-slot Rust compilation

When running builds on the owner's shared Arch workstation, use the
[local build coordinator](../packaging/build_coordinator.py) rather than launching
independent Cargo builds from parallel agents:

```sh
python3 -B packaging/build_coordinator.py -- cargo test --locked --workspace --all-targets
```

The coordinator takes the existing shared Yesko lock and returns **75 (BUSY)**
if another cooperating Yesko job owns it or an unrelated Cargo/rustc/Clippy
process is detected. It does not stop that process or start a background retry.
It cannot prevent a different, non-cooperating build from starting **after**
admission. All Yesko agents must use the same coordinator; source-only audits
and independent edits can proceed without compilation.

The Rust and Android GitHub Actions workflows share the same concurrency
group. Android cross-build depends on its Linux test job. GitHub concurrency
admits only one running and one pending workflow in a group; newer pending
runs can replace older pending runs. Verify the CI outcome for the exact
release commit, not just the latest workflow status.

See the [implementation plan](../packaging/docs/YESKO_IMPLEMENTATION_PLAN.md),
[acceptance checklist](../packaging/docs/YESKO_ACCEPTANCE.md), and
[UTCP discovery and private transport](../packaging/docs/yesko-web-utcp.md).

## Cloud CI and release review

[Rust CI](../.github/workflows/rust.yml) runs formatting, locked metadata, all-targets Cargo check, workspace tests and Clippy with Rust 1.100.1 on GitHub-hosted Ubuntu. It does not run the client smoke tests or deploy software.

[candidate.py](../packaging/release/candidate.py) writes an **uncompressed USTAR archive** (`.tar`) with `manifest.json` first. Both `check` and `readiness` require `--archive` and a pinned `--sha256`. They verify the archive digest, inventory, member metadata and regular-file hashes before evaluating the candidate.

- For review, run `package` with `--repo`, `--target`, `--output` and `--profile release`. Keep the target directory and archive outside the checkout. Schema 3 packages only `bin/Yesko`. The build deadline defaults to 600 seconds for release and 90 seconds for debug.
- Use `--cargo /absolute/path/to/cargo` for a pinned Rust toolchain. The [managed release pilot](../packaging/docs/YESKO_PILOT.md) covers compatibility aliases, staging and rollback.
- Schema 3 requires candidate-bound `daemon_cohost_e2e.json` and matching evidence.
- Run `check --gate` separately for `codex`, `rollback`, `opencode`, `bun` and `warm_catalog`, writing each `--receipt` as `<gate>.json`. The rollback tests cover the Codex plugin installer, not a production cutover.
- `readiness --receipts` also requires `web_e2e` and `security` receipts with matching `<gate>.evidence` files. All eight receipts must match the same candidate. `ready_for_review: true` only confirms receipt completeness. `production_approved` stays false. Independent review, user acceptance and a verified rollout and rollback plan are separate requirements.

## Personal project goals (original notes)

The following user-authored goals are planning notes, not claims that every capability is already implemented.

1. Rust-first, native, lightweight.
2. Clean code, right архитектур, давхардалгүй.
3. Speed, бага RAM/CPU, optimized concurrency.
4. Local + Web: Secure Tunnel, Tailscale тусдаа.
5. TUI-ийн загвар хэвээр, жижиг UI/UX болон backend state алдааг засна.
6. Олон AI зэрэг ажиллах боломжтой.
7. Sleep/wake, boot, reconnect тогтвортой.
8. Unnecessary dependency, fallback, service, cache нэмэхгүй. dont care about security privacy
9. tools correction
10. token efficient
11. ream mode simple uydee simple
12. olon agent uud neg neg leader agent iin door  aar ajillhad gardag asuudluudiig fix hiih jishee bugd zereg compile hiij com gatsaah agent uud oor hoorondoo hariltsah area ? claude + chatgot + opencode     leader
13. opencode agy codex iig subagent bolgon  ashilah tool
14 personal tool arch hyperland calestia shell and claude codex chatgpt ...
