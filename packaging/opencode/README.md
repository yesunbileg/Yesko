# Yesko OpenCode v2 Native Plugin

For OpenCode v2.4.6. The server plugin registers the Yesko Rust MCP workspace and search tools through `ctx.mcp.transform`.

## Install

1. Build `yesko-mcp` and its image and search workers using the command in the [workspace README](../../README.md#codex-and-opencode-plugin-qa).
2. Set `YESKO_MCP_BIN=/absolute/path/to/yesko-mcp` if the installer cannot find your build or an installed binary.
3. Run `sh packaging/opencode/install.sh`.
4. Restart/reload OpenCode if it is already running.

The installer copies the plugin to the global `plugins/yesko` auto-discovery directory and records the absolute path of the binary it verified. That path is used when the running OpenCode server has no `YESKO_MCP_BIN` override. Run the installer again if you move the binary. It safely removes only a duplicate `file://` entry written by the older Yesko installer, preserving a backup of the JSON file when modified.

## Verify

`opencode plugin list` is for managed package plugins and does **not** reliably list local auto-discovered plugins. Its first response, and even a cold `/api/plugin`, can be empty before location activation finishes.

Run `python3 packaging/opencode/tests/live_smoke.py` to start an isolated authenticated loopback OpenCode server, then poll `/api/plugin` for an active Yesko plugin and `/api/mcp` for a connected Yesko MCP server. It makes no model calls and does not touch the user's OpenCode configuration.

Unit tests: `cd packaging/opencode && bun test ./tests/plugin.test.ts`.

Update: `sh packaging/opencode/update.sh`. Uninstall: `sh packaging/opencode/uninstall.sh`.

Read-only mode forbids mutation and agent delegation. The native plugin requires a running standalone Rust MCP binary; installation of the plugin alone does not install that binary.
