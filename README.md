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

`yesunbileg/Yesko` is **experimental / not production ready**. Building the workspace or installing a preview plugin does not replace the OmniMCP worker or Universal Developer tunnel.

## Native Rust CLI and read-only MCP

- `Yesko`: open the native Rust **read-only operator TUI** in an interactive terminal. It shows **systemd service activity**, not proof of an authenticated cloud connection. This is a minimal status dashboard, not a full TUI with tool management.
- `Yesko status --json`: machine-readable Rust, OmniMCP and UD *service* status.
- `Yesko omni`, `Yesko ud`: inspect the existing services; neither command starts or stops them.
- `Yesko mcp --root /absolute/allowed/folder`: start the native **read-only** MCP stdio transport.
- `yesko-mcp --root /absolute/allowed/folder`: standalone read-only MCP stdio binary for Codex/OpenCode plugins.
- Only `machine_status`, `list_files`, `read_file`, and `codex_usage` are exposed by the standalone preview. Legacy `memory_status` and `memory_ask` are not present.
- The standalone preview rejects write flags. Mutations require a separate authorized host.
- Capitalization matters on Linux. `Yesko` is the new native Rust CLI; any existing lowercase `yesko` launcher may belong to an older unrelated dashboard.

## Codex and OpenCode plugin QA

From the repository root, build the debug binary and set the environment **before starting Codex**. Replace the example root with an existing absolute directory you intend the file tools to read.

```sh
cargo build --locked -p yesko-mcp --bin yesko-mcp
export YESKO_MCP_BIN="$PWD/target/debug/yesko-mcp"
export YESKO_MCP_ROOT="/absolute/path/to/your/project"
```

Start or restart Codex from that shell. The [Codex launcher](packaging/codex/yesko/bin/yesko-mcp) requires `YESKO_MCP_ROOT` in the Codex process environment unless you pass `--root` directly. It refuses to use the plugin cache as a default workspace. The installer tests a temporary directory, so a successful install does not configure your project root.

- [Codex](packaging/codex/yesko/README.md): `sh packaging/codex/install.sh` registers the local marketplace. Check `codex plugin list --json` for enabled `yesko@yesko-local` and `codex mcp list --json` for one enabled `yesko` server. These lists show registration, not a live connection.
- [OpenCode v2](packaging/opencode/README.md): `sh packaging/opencode/install.sh` installs the auto-discovered plugin and records the binary path. Restart OpenCode after installation.
- Isolated smoke tests require the built binary and the corresponding client CLI. `python3 packaging/codex/tests/live_smoke.py` invokes the registered launcher, checks the four tools and reads a temporary file. `python3 packaging/opencode/tests/live_smoke.py` checks for an active plugin and connected MCP on a loopback server. Neither test runs a model conversation.
- Plugin uninstall: `sh packaging/codex/uninstall.sh` or `sh packaging/opencode/uninstall.sh`.

## Cloud CI and release review

[Rust CI](.github/workflows/rust.yml) runs formatting, locked metadata, all-targets Cargo check, workspace tests and Clippy with Rust 1.100.0 on GitHub-hosted Ubuntu. It does not run the client smoke tests or deploy software.

[candidate.py](packaging/release/candidate.py) writes an **uncompressed USTAR archive** (`.tar`) with `manifest.json` first. Both `check` and `readiness` require `--archive` and a pinned `--sha256`. They verify the archive digest, inventory, member metadata and regular-file hashes before evaluating the candidate.

- For review, run `package` with `--repo`, `--target`, `--output` and `--profile release --include-web`. Keep the target directory and archive outside the checkout. The candidate must include `Yesko`, `yesko-mcp` and `yesko-web`. The default debug package does not qualify.
- Run `check --gate` separately for `codex`, `rollback`, `opencode`, `bun` and `warm_read`, writing each `--receipt` as `<gate>.json`. The rollback tests cover the Codex plugin installer, not a production cutover.
- `readiness --receipts` also requires `web_e2e` and `security` receipts with matching `<gate>.evidence` files. All seven receipts must match the same candidate. `ready_for_review: true` only confirms receipt completeness. `production_approved` stays false. Independent review, user acceptance and a verified rollout and rollback plan are separate requirements.
