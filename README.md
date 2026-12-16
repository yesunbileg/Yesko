# Yesko — Rust Workspace

This is the local **Yesko** Rust source workspace containing 9 first-party crates.

## Layout

- `crates/yesko-contract` — MCP and protocol contracts.
- `crates/yesko-verify` — offline contract and parity verification.
- `crates/yesko-auth` — authorization and private path protections.
- `crates/yesko-platform` — Linux, Hyprland, filesystem, screenshot and image handling.
- `crates/yesko-exec` — command, workflow, search and native jobs.
- `crates/yesko-mcp` — MCP transport and dispatch building blocks.
- `crates/yesko-integrations` — retained browser, OpenCode, and tunnel adapters.
- `crates/yesko-cli` — minimal native MCP CLI and preserved helper libraries.
- `crates/yesko-ops` — operations helpers and Codex launcher.

## Deprecated AI Memory integration removed

The old AI Memory bridge providing `memory_status` and `memory_ask` has been removed **from this workspace**. Its dedicated Rust module, stdio tests and legacy conditional inventory support were removed. Negative inventory tests reject obsolete Memory tool names. A replacement feature can be designed later independently.

This change **does not modify or uninstall** the separate AI Memory repository or running Universal Developer/OmniMCP services.

## Repository and deployment status

`yesunbileg/Yesko` is **experimental / not production ready**. Building the workspace or installing a preview plugin does not replace the OmniMCP worker or Universal Developer tunnel.

## Native Rust CLI and MCP

- `Yesko` (no args): display help; `Yesko --version` displays version. Status/dashboard subcommands have been removed.
- `Yesko mcp --root /absolute/allowed/folder` and `yesko-mcp --root /absolute/allowed/folder` start the local stdio server.
- File tools: `get_file_info`, `list_files`, `read_file`, `read_multiple_files`, and `view_image`.
- Search tools: `search_text` for synchronous literal matching, and `search_start`, `search_results`, `search_stop`, and `list_searches` for UD background search. Background search uses `/usr/bin/rg` and the sibling `yesko-search-worker` executable.
- Local search state defaults to `$XDG_STATE_HOME/yesko/search` (fallback: `~/.local/state/yesko/search`). Set `YESKO_SEARCH_STATE_DIR` to choose a private directory outside the workspace. `yesko-web` stores searches in `search/` under its private `--state-dir`; pass each desired search tool as a `--capability` when configuring Web OAuth.
- Searches honor the existing UD `allowedDirectories` policy when `security-policy.json` is present in the search state directory or `UD_SHARED_POLICY_FILE` points to a shared policy. The configured workspace remains the upper bound.
- Capitalization matters on Linux. `Yesko` is the new native Rust CLI; any existing lowercase `yesko` launcher may belong to an older unrelated dashboard.

## Codex and OpenCode plugin QA

From the repository root, build the debug binary and set the environment **before starting Codex**. Replace the example root with an existing absolute directory you intend the file tools to read.

```sh
python3 -B packaging/build_coordinator.py -- cargo build --locked -p yesko-mcp -p yesko-platform -p yesko-exec --bin yesko-mcp --bin yesko-image-worker --bin yesko-search-worker
export YESKO_MCP_BIN="$PWD/target/debug/yesko-mcp"
export YESKO_MCP_ROOT="/absolute/path/to/your/project"
```

Start or restart Codex from that shell. The [Codex launcher](packaging/codex/yesko/bin/yesko-mcp) requires `YESKO_MCP_ROOT` in the Codex process environment unless you pass `--root` directly. It refuses to use the plugin cache as a default workspace. The installer tests a temporary directory, so a successful install does not configure your project root.

- [Codex](packaging/codex/yesko/README.md): `sh packaging/codex/install.sh` registers the local marketplace. Check `codex plugin list --json` for enabled `yesko@yesko-local` and `codex mcp list --json` for one enabled `yesko` server. These lists show registration, not a live connection.
- [OpenCode v2](packaging/opencode/README.md): `sh packaging/opencode/install.sh` installs the auto-discovered plugin and records the binary path. Restart OpenCode after installation.
- Isolated smoke tests require the built binaries and the corresponding client CLI. `python3 packaging/codex/tests/live_smoke.py` checks the advertised tools, reads a temporary file and reopens a retained search through the registered launcher. `python3 packaging/opencode/tests/live_smoke.py` checks for an active plugin and connected MCP on a loopback server. Neither test runs a model conversation.
- Plugin uninstall: `sh packaging/codex/uninstall.sh` or `sh packaging/opencode/uninstall.sh`.

## One-slot Rust compilation

When running builds on the owner's shared Arch workstation, use the
[local build coordinator](packaging/build_coordinator.py) rather than launching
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

## Cloud CI and release review

[Rust CI](.github/workflows/rust.yml) runs formatting, locked metadata, all-targets Cargo check, workspace tests and Clippy with Rust 1.100.0 on GitHub-hosted Ubuntu. It does not run the client smoke tests or deploy software.

[candidate.py](packaging/release/candidate.py) writes an **uncompressed USTAR archive** (`.tar`) with `manifest.json` first. Both `check` and `readiness` require `--archive` and a pinned `--sha256`. They verify the archive digest, inventory, member metadata and regular-file hashes before evaluating the candidate.

- For review, run `package` with `--repo`, `--target`, `--output` and `--profile release --include-web`. Keep the target directory and archive outside the checkout. The candidate includes `Yesko`, `yesko-mcp`, `yesko-web`, `yesko-image-worker` and `yesko-search-worker`. The default debug package does not qualify.
- Run `check --gate` separately for `codex`, `rollback`, `opencode`, `bun` and `warm_read`, writing each `--receipt` as `<gate>.json`. The rollback tests cover the Codex plugin installer, not a production cutover.
- `readiness --receipts` also requires `web_e2e` and `security` receipts with matching `<gate>.evidence` files. All seven receipts must match the same candidate. `ready_for_review: true` only confirms receipt completeness. `production_approved` stays false. Independent review, user acceptance and a verified rollout and rollback plan are separate requirements.
