# Yesko Local + Web — implementation plan

**Goal:** One personal native Rust Yesko product, combining the useful capabilities of UD and OmniMCP without modifying or starting either donor. Yesko Local and Yesko Web are profiles of one shared execution core. Keep `Yesko tui` as the native terminal UI.

Pinned source: Yesko 3f3f59c6d13e11164bd90ecbeed53e5bd01de92d; UD 095911cb7d46b139d1ac4e55aa1fffb0c84d9ced; OmniMCP f32cfd229f6603ada11f7ba68fda855f56bf323d. TUI source tree eb0e4fec07a0f389af719cbd7bc77f8c250d617c.

## Architecture and boundaries

```
OpenCode / Codex -> Yesko mcp --socket -> owner-private Unix socket
Web AI -> authenticated transport -> loopback HTTP
                                                    |
                           Yesko daemon (one foreground native process)
                           shared handlers + effect coordination
                           Local / Web schema profiles
```

- Rust first, Linux/Wayland/Hyprland. No Node donor process, extra execution engine, ChatGPT Direct API/agent, SQLite, status tools, Memory bridge, or X11.
- Maintain existing private paths, scoped auth, socket ownership, and loopback bindings. A hidden URL alone is not authentication. Do not introduce public anonymous shell or automatic changes to live services.
- Local connection contexts remain isolated; current daemon has a configured Local workspace with per-client narrowing, and a separately configured optional Web workspace. Web tools require existing authenticated profile and workspace scope. Read-only work can proceed concurrently; mutation effects need a coherent shared gate.
- Cloud first; use exactly one Rust compilation/testing slot. Never modify a donor checkout or live config as part of this port. Report proposed code separately from runtime-verified behavior.

## Donor mapping

| Area | Keep / merge / drop |
| --- | --- |
| UD Web | Keep get_file_info/list_files/read_file/read_multiple_files/view_image; create_directory/write_file/edit_block/move_file/delete_file; run_command/run_long_command/process_start/process_input/process_output/process_sessions/process_stop; search_start/search_results/search_stop/list_searches; capture_screenshot. Keep Yesko search_text. |
| UD removed | Drop machine_status, remote_tool_history, remote_security_status, remote_security_update, developer_route, workspace, chatgpt_agent and opt-in Memory wrappers. Keep underlying workspace and safety enforcement. |
| Omni desktop | Merge desktop.state/screenshot/hypr/focus/close into native desktop_snapshot/capture_screenshot/window_action. Port typed pointer/keyboard/UI/marks/zoom/binds/wait/click/launch/sequence/clipboard only through existing platform capabilities. |
| Omni files/jobs | Reuse Web file/command/job equivalents. No raw unscoped compositor commands or arbitrary external process admission. Optional authorized OpenCode/codex exec only after standalone verification; never import ChatGPT agent. |
| Other donor features | Do not port unrelated admin/network/package/container/SSH/Bluetooth, X11, raw browser automation or legacy agent flows by default. |

## Verification and milestones

### 0. Baseline and donor inventory
- [x] Pinned GitHub CI: 386/386 Rust tests, 25/25 release tests. Reported legacy / workspace timeout was not reproduced by exact main CI.
- [x] Scan 186/186 tracked text files at pinned Yesko: chatgpt_agent only appears in absence tests/removed inventory, no implementation to import. Preserve negative tests.
- [ ] Refresh full Local/Web inventory and benchmark on final candidate; establish cold/warm startup, p95 IPC and RSS, process count. Distinguish cloud from real Hyprland.

## Verified increment

- [x] GitHub main `dc9ac92e938662db5dbd66cd9b6fd061ce415fb7`: 445/445 default Rust tests and 5/5 optional clipboard integration tests, 40/40 packaging tests, fmt and Clippy. Verified schema-2 archive (7 binaries, SHA256 ea816e1dbb16ffecf64f1a99246dd7aa4c11cbffbf49be7fce1bc6a67a474208). One daemon 5.926 MiB RSS; three shims 3.574–3.645 MiB RSS; paired p95 IPC delta 0.322 ms (300 warm legacy pings). Codex accepted the isolated generated config; its actual connection, clipboard on real Hyprland, and live cutover remain unverified. OpenCode 2.6.5 subsequently connected to the isolated dc9ac92 daemon using the direct Local shim (see pilot receipt).

- [x] GitHub main `7527022d2951af4eba8d754e3d130de2f3067ff9`: 411/411 Rust tests, 25/25 packaging tests, formatting and Clippy. Own cloud compiled the code; isolated Linux validated socket and authenticated cohost fixtures. Native daemon was source-built and opt-in at that commit; later schema-2 packaging exists; live cutover remains pending.

- [x] GitHub main `8f6769cbb71c4bc5c1e2bdec263afb9d0682b679`: 417/417 Rust tests, 26/26 packaging tests, formatting and Clippy; four Local and 24 selectable Web tools, read-only Local call CLI, opt-in daemon archive inventory.

- [x] GitHub main `725d4313500f497d112f1a4eaed9b1e148774503`: 426/426 Rust tests, 26/26 packaging tests, Clippy and fmt; modern Local/socket/Web stateless subset passed along with legacy wire. Schema-2 release archive valid (7 binaries; SHA256 dc8cc905daa868b82f6958e883f5c7eb21e443a26ce4c5bf1def736e8b165ad4). Warm same-build protocol benchmark on isolated Arch Linux: one verified daemon, 3 shims 3.3633–3.6094 MiB RSS, pooled paired IPC p95 delta 0.1551ms (300 pings); not a real desktop workload.

- [x] GitHub main `1198e46bdf7f19ab7dc12d07e54c8fbdf305b9b4`: 441/441 default Rust tests, 35/35 packaging tests; native clipboard optional platform fixture 8/8. Per-client Local workspace narrowing, exact listener authority, token-free tunnel profile, framed process foundation and release timeout fixes. Clipboard not enabled by default.

### A. Native TUI
- [x] Donor dashboard layout, responsive panels, shortcuts, input/signal cleanup, native Rust Yesko tui. Exact source tree passed 393/393 workspace tests and 25/25 release tests in isolated prior validation.
- [ ] Re-verify the integrated candidate against the pinned donor in a real terminal at common and narrow sizes. Include input, resize, dashboard/overlay/card layout, raw MCP stdout, and terminal restoration. Layout fixtures alone do not prove key behavior or live service parity.
- [ ] Verify managed `C` pairing and real `R` restart end to end. The managed card can arm a local one-use code and review owner OAuth requests after checking the installed listener. The explicit state-directory card only reads the pending count. The TUI does not start an external tunnel. A restart only reports success after a different managed process identity and matching Local handshake; a changed screen is not enough.

### B. Single daemon and Local/Web profiles
- [x] Validate staged yeskod listener, same-UID socket/shim, owner-private socket path, one authenticated cohosted Web listener, shared effect gate, legacy MCP compatibility.
- [x] Three simultaneously connected Local shims; session isolation, missing-socket fail-closed and queued cancellation/EOF; authenticated Web and Local cohost. Run `cargo test --locked -p yesko-cli --test daemon_concurrency`.
- [ ] Recheck the twelve-tool Local inventory, 34 selectable private Secure Tunnel tools, and unchanged 24- and 31-tool selections. Confirm an enabled subset is listed at runtime. The explicitly selected standalone MCP command remains a compatibility path; the managed socket shim must never switch to it after a failure. Modern MCP 2026-07-28 stateless tool subset verified with per-request metadata and explicit old/new protocol fixtures at 725d431. Optional unadvertised methods are not implemented.
- [x] Native performance targets measured on the isolated dc9ac92 candidate (warm serial ping workload, not general tool latency): three clients, one daemon; shim RSS <5 MiB and incremental IPC p95 <2 ms. Use `python3 packaging/docs/measure_local_daemon.py --help` with built binaries and a pinned inline baseline. Measured values required.

### C. Desktop parity
- [ ] Verify staged native Hyprland socket1 IPC; current typed desktop APIs must work without spawning hyprctl. Hermetic test then owner-approved real compositor smoke.
- [ ] Implement and expose missing typed platform capabilities (pointer, keyboard, accessibility UI, marks, zoom, clipboard, wait/sequence, launch/binds) in Local/Web, with stale ref, resize, input release, serial mutation and cancellation tests. Stop action must release only its own held input.
- [ ] Preserve native xdg/Wayland session behavior; no X11.
- [x] Bounded owner-local structural AT-SPI observer foundation: four synthetic bus/wire tests; no live MCP registration or content reads. Seven synthetic keyboard transaction tests; no live input driver. See [keyboard gate](yesko-local-keyboard.md) and [pointer gate](yesko-native-pointer-gate.md). Hyprland seat selection and output/foreground fencing are not proved; keep live pointer/keyboard disabled pending a compositor-backed solution. These foundations do not claim desktop parity.

### D. Web terminal/file/search parity
- [ ] Verify staged truthful asynchronous search stop, bounded elapsed time, live output and retained results. `cargo test --locked -p yesko-cli --test exec_search`.
- [ ] Verify native durable PTY/job reconnect and scoped file operations; Local does not duplicate host client's generic terminal/files.
- [ ] Optional native local provider adapter for authorized OpenCode/codex exec; not ChatGPT agent. Verify integration before enabling.

### E. Web / UTCP
- [ ] Validate authenticated GET /utcp generated from the same enabled Web registry and existing authenticated /mcp route; denial/revocation/catalog equality tests.
- [ ] Verify the managed URL and one-use code flow with a signed-in Web client and an authorized scoped read. Keep the mocked Claude/PKCE fixture distinct from live provider sign-in. A response from the metadata or MCP challenge route alone does not verify either client.
- [ ] Verify the official Secure MCP Tunnel HTTP profile builder without spawning donor Node or a second MCP server. Test actual authenticated forwarding through this tunnel and through Tailscale Funnel separately, without interrupting the active donor service. See [UTCP guide](yesko-web-utcp.md).
- [ ] Complete Yesko call CLI only against shared validated transport contract. Never put literal token in docs or test outputs.
- [ ] Real secure tunnel and owner-approved temporary read/write QA after code gates pass; no public unauthenticated access.

### F. Integrated release and migration
- [ ] Serialized fmt, locked check, workspace tests, Clippy and packaging tests against the exact candidate tree. Schema 2 can add the daemon to the candidate; validate its matching cohost gate and other release receipts before considering a cutover. Keep schema 1 compatible.
- [ ] Gate real socket/HTTP/PTY tests on a normal authorized environment if own sandbox denies socket or PTY access. Report blocked tests as blocked; do not weaken tests to force green.
- [ ] Verify production local clients, Web auth, real device performance and rollback before touching owner service/config. Donor services remain untouched until user approves cutover.
- [ ] Commit tested Yesko changes to main with fast-forward, no force. An isolated tested patch is not a pushed commit.

## References
- [MCP 2026-07-28 changes](https://modelcontextprotocol.io/specification/2026-07-28/changelog)
- [OpenAI Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels.md)
- [UTCP](https://www.utcp.io/)
