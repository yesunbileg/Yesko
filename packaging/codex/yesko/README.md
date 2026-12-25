# Yesko Codex Plugin

Codex plugin for Yesko's Local Wayland and Hyprland tools.

## Install

1. Build `yesko-mcp` and `yesko-image-worker` using the [workspace build command](../../../docs/README-full.md#codex-and-opencode-plugin-qa).
2. Ensure `yesko-mcp` is on PATH or set `YESKO_MCP_BIN` in the Codex environment.
3. From the repository root, run `sh packaging/codex/install.sh --root /absolute/path/to/your/project` to save the default workspace in Codex's plugin data directory. Alternatively, install without `--root` and set `YESKO_MCP_ROOT` in the **Codex process environment**. An explicit launcher `--root` or `YESKO_MCP_ROOT` overrides the saved root. The plugin requires one of those sources; Codex starts plugins from its cache, which is not your workspace.

The installer calls Codex's official `plugin marketplace add` and `plugin add` commands, then verifies that `yesko@yesko-local` and its MCP server are enabled. It does not manually write to `config.toml` or replace other plugins.

## Verification

- `codex plugin list --json --marketplace yesko-local` — `yesko@yesko-local` must be enabled.
- `codex mcp list --json` — exactly one `yesko` MCP server.
- `python3 packaging/codex/tests/live_smoke.py` — isolated marketplace installation, MCP handshake, Local tool discovery, dispatch, and uninstall.

Update with `sh packaging/codex/update.sh`; uninstall with `sh packaging/codex/uninstall.sh`. Both use Codex's plugin manager and preserve unrelated plugins.

The local marketplace points at this repository's `packaging/codex` directory; keep the checkout at the same location until you uninstall. This preview does not deploy or replace production services.
