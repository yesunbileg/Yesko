# Yesko — Rust Workspace

This is the local **Yesko** Rust source workspace containing 10 first-party crates.

## Layout

- `crates/yesko-contract` — MCP and protocol contracts.
- `crates/yesko-verify` — offline contract and parity verification.
- `crates/yesko-auth` — authorization and private path protections.
- `crates/yesko-platform` — Linux, Hyprland, filesystem, screenshot and image handling.
- `crates/yesko-exec` — command, workflow, search and native jobs.
- `crates/yesko-state` — durable state, SQLite and events.
- `crates/yesko-mcp` — MCP transport and dispatch building blocks.
- `crates/yesko-integrations` — adapters including OpenCode, Codex and StatusSA.
- `crates/yesko-cli` — CLI and TUI routing modules.
- `crates/yesko-ops` — operations helpers and Codex launcher.

## Deprecated AI Memory integration removed

The old AI Memory bridge providing `memory_status` and `memory_ask` has been removed **from this workspace**. Its dedicated Rust module, stdio tests and legacy conditional inventory support were removed. Negative inventory tests reject obsolete Memory tool names. A replacement feature can be designed later independently.

This change **does not modify or uninstall** the separate AI Memory repository or running Universal Developer/OmniMCP services.

## Repository and deployment status

Source is in `yesunbileg/Yesko`, with production changes developed in draft PRs rather than merged into `main`. Build outputs and secrets are not committed. The Rust MCP has not replaced the live OmniMCP worker or Universal Developer tunnel.

## Native Rust CLI and read-only MCP

- `Yesko`: open the native Rust **read-only operator TUI** in an interactive terminal. It shows **systemd service activity**, not proof of an authenticated cloud connection. This is a minimal status dashboard, not a full TUI with tool management.
- `Yesko status --json`: machine-readable Rust, OmniMCP and UD *service* status.
- `Yesko omni`, `Yesko ud`: inspect the existing services; neither command starts or stops them.
- `Yesko mcp --root /absolute/allowed/folder`: start the native **read-only** MCP stdio transport.
- `yesko-mcp --root /absolute/allowed/folder`: standalone read-only MCP stdio binary for Codex/OpenCode plugins.
- Only `machine_status`, `list_files`, `read_file`, and `codex_usage` are exposed by the standalone preview. Legacy `memory_status` and `memory_ask` are not present.
- Mutations remain unavailable from this standalone preview, even with write options; the authorized host is separately gated. The running legacy OmniMCP and UD services remain unchanged.
- Capitalization matters on Linux. `Yesko` is the new native Rust CLI; any existing lowercase `yesko` launcher may belong to an older unrelated dashboard.

## Codex and OpenCode plugin QA

- Build: `cargo build --locked -p yesko-mcp --bin yesko-mcp` (or `--release`).
- To test without installing a global binary, export `YESKO_MCP_BIN=/absolute/path/to/Yesko/target/debug/yesko-mcp` in the launching client environment.
- Codex: `sh packaging/codex/install.sh`, then `codex plugin list --json` and `codex mcp list --json`. Installer uses the official Codex marketplace, and does not replace OmniMCP.
- OpenCode v2: `sh packaging/opencode/install.sh` copies the package to `~/.config/opencode/plugins/yesko` for native automatic discovery. It does not add duplicate MCP entries to `opencode.json`. It removes only a legacy Yesko-generated `file://` config entry, keeping a backup of that file.
- Independent, isolated E2E: `python3 packaging/codex/tests/live_smoke.py` and `python3 packaging/opencode/tests/live_smoke.py`. Both require their respective client CLI. The OpenCode test checks `/api/plugin` for `active` and `/api/mcp` for `connected` after cold-start activation.
- Plugin uninstall: `sh packaging/codex/uninstall.sh` or `sh packaging/opencode/uninstall.sh`.

## Cloud CI

`.github/workflows/rust.yml` checks Rust 1.100.0 formatting, locked metadata, all-targets Cargo check, workspace tests and Clippy on GitHub-hosted Ubuntu. It never deploys software. Plugin E2E requires locally installed Codex/OpenCode binaries and is verified separately; user acceptance and production cutover remain pending.

Source status remains **experimental / not production ready** until user acceptance and verified ZIP archive + rollback. The live Universal Developer and OmniMCP services remain separate and untouched.
