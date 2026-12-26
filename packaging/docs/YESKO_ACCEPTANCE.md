# Yesko acceptance checklist

Yesko is a native Rust product with one engine and two distinct ways to
connect. Universal Developer is the visual reference, not a running
dependency. OmniMCP is a contract reference, not a second service.

## Terminal

- Open **Yesko** in a real terminal. Compare the dashboard, modules, Remote
  Desktop, tools, help, and connection card with the pinned donor in the
  [implementation plan](YESKO_IMPLEMENTATION_PLAN.md). Check keyboard and
  mouse controls, resize through 80×24 and a short terminal, then quit and
  confirm the terminal is restored. Do not equate a layout fixture with an
  owner's live screen.
- Show Local and Web tool inventories separately. A compiled Web tool name
  is not an OAuth grant. Unavailable actions must show why they cannot run;
  do not display fabricated telemetry or use an old process's counters.
- In a controlled managed installation, press **R** once. Require a new
  `yesko-native.service` PID and invocation ID and a matching Local MCP
  readiness probe. No unrelated unit may restart. Old Web and tunnel
  readiness must disappear until a new probe provides evidence.
- With correctly configured managed Web, **C** must open the exact URL and
  request a fresh one-use code. Test masked/revealed states, local copy,
  cancellation, expiry and one use. An unavailable pairing action must not
  silently choose a different issuer. Never record real codes in a QA frame.

## Connections and tools

- Local stdio must advertise exactly fourteen tools: the `Blender` and
  `Messenger` groups and these twelve desktop/app tools:
  `capture_screenshot`, `desktop_snapshot`, `desktop_zoom`, `window_action`,
  `app_list`, `app_launch`, `desktop_wait`, `desktop_ui`, `desktop_ui_action`,
  `desktop_click`, `desktop_drag`, `desktop_keyboard`.
  Confirm exact owner-socket identity independently of standalone registration.
  An explicitly opted-in native daemon adds `clipboard_write` only.
- Full private Secure Tunnel can select up to 36 tools: 10 file, 7 process,
  5 search, 12 desktop/app and two app groups. Existing selections, the
  13-name legacy private stdio catalog and 34-name Public catalog must remain unchanged.
  The running registry must expose only the explicitly authorized subset. Check exact source paths, bounded byte/line reads, continuation
  cursors, job results, and explicit errors. Missing programs must not
  produce a successful-looking empty job. Never widen a file root or scope
  to get a test to pass.
- Separately exercise click, drag, text and key in a disposable foreground
  app with an observed state change. Confirm invalid refs and focus changes
  are rejected, and no implicit focus or replay occurs. A list of schemas is
  not a live input test.
- Test anonymous GET, HEAD and POST discovery against `/mcp`, protected
  OAuth metadata, a configured client's PKCE and owner approval, and a
  harmless authorized tool call. Legacy sessions must keep the negotiated
  protocol; an explicit incompatible version must still fail.
- For Tailscale, verify the local proxy mapping and the origin's expected
  challenge before reporting local readiness. Test public reachability,
  signed-in pairing and an authorized read separately. For Secure MCP
  Tunnel, validate the [separate official adapter](yesko-web-utcp.md#secure-mcp-tunnel)
  and its own signed-in read. Neither test authorizes removing or switching
  an existing owner tunnel.
- A successful fixture or client registration is not a successful live
  Hyprland action, real owner-managed restart, signed-in OpenCode session,
  or remote Claude/ChatGPT call. Record these separately.

## Release

- Run format, workspace tests, and Clippy with the pinned toolchain and
  one active Rust build slot. Record the exact revision and toolchain. Do
  not relabel environment-blocked tests as passed. Local native fixtures
  need Unix sockets; background search requires `/usr/bin/rg` or `/usr/local/bin/rg`.
- Verify all same-release executable digests before selecting a candidate.
  Confirm both launchers resolve to siblings and that the previous release
  can be selected again. Selecting a release on disk never proves the
  running daemon changed. Follow the [pilot procedure](YESKO_PILOT.md).
- Retired ChatGPT Direct API/agent, SQLite, and MCP status tools remain
  excluded. A missing live prerequisite never triggers an implicit
  fallback or weakens authorization.
