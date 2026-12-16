# Yesko Codex Plugin

Codex plugin for the native Yesko Rust MCP workspace and search tools.

## Install

1. Build `yesko-mcp` and its image and search workers using the command in the [workspace README](../../../README.md#codex-and-opencode-plugin-qa).
2. Ensure `yesko-mcp` is on PATH or set `YESKO_MCP_BIN` in the Codex environment.
3. Set `YESKO_MCP_ROOT=/absolute/path/to/your/project` in the **Codex process environment** before starting Codex, or pass an explicit `--root` to the MCP launcher. The plugin will **fail closed** without an explicit root; Codex starts plugins from its cache, which is not your workspace.
4. Run `sh packaging/codex/install.sh` from the repository root.

The installer calls Codex's official `plugin marketplace add` and `plugin add` commands, then verifies that `yesko@yesko-local` and its MCP server are enabled. It does not manually write to `config.toml` or replace other plugins.

## Verification

- `codex plugin list --json` — `yesko@yesko-local` must be enabled.
- `codex mcp list --json` — exactly one `yesko` MCP server.
- `python3 packaging/codex/tests/live_smoke.py` — isolated marketplace installation, MCP handshake, file read, retained search, and uninstall.

Update with `sh packaging/codex/update.sh`; uninstall with `sh packaging/codex/uninstall.sh`. Both use Codex's plugin manager and preserve unrelated plugins.

The local marketplace points at this repository's `packaging/codex` directory; keep the checkout at the same location until you uninstall. This preview does not deploy or replace production services.
