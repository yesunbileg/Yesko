# Yesko OpenCode v2 Native Plugin

For OpenCode v2.4.6. The server plugin registers the Yesko Rust MCP read-only preview through `ctx.mcp.transform`, without replacing OmniMCP or UD services.

## Install

1. Build `yesko-mcp`: `cargo build --locked -p yesko-mcp --bin yesko-mcp`.
2. Ensure the OpenCode **server process** can find `yesko-mcp` on PATH or receives `YESKO_MCP_BIN=/absolute/path/to/yesko-mcp`.
3. Run `sh packaging/opencode/install.sh`.
4. Restart/reload OpenCode if it is already running.

The installer copies the plugin to the global `plugins/yesko` auto-discovery directory. It **does not** append another plugin to the config. It safely removes only a duplicate `file://` entry written by the older Yesko installer, preserving a backup of the JSON file when modified.

## Verify

`opencode plugin list` is for managed package plugins and does **not** reliably list local auto-discovered plugins. Its first response, and even a cold `/api/plugin`, can be empty before location activation finishes.

Run `python3 packaging/opencode/tests/live_smoke.py` to start an isolated authenticated loopback OpenCode server, then poll `/api/plugin` for an active Yesko plugin and `/api/mcp` for a connected Yesko MCP server. It makes no model calls and does not touch the user's OpenCode configuration.

Unit tests: `cd packaging/opencode && bun test ./tests/plugin.test.ts`.

Update: `sh packaging/opencode/update.sh`. Uninstall: `sh packaging/opencode/uninstall.sh`.

Read-only mode forbids mutation and agent delegation. The native plugin requires a running standalone Rust MCP binary; installation of the plugin alone does not install that binary.
