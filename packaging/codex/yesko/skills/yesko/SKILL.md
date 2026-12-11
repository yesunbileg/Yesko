---
name: yesko
description: Operate local workspace and system diagnostics through the Yesko Rust MCP server.
---

# Yesko Rust MCP Workflow

Use the `yesko` MCP server for confined, fail-closed workspace inspection and system diagnostics:

- `machine_status`: inspect host health, CPU, memory, and disk status.
- `list_files`: list files and directories within the authorized `--root` tree with bounded paging (`limit`, `offset`).
- `read_file`: read UTF-8 text files within `--root` with verified file identity and revision metadata.
- `codex_usage`: inspect local Codex usage statistics.

## Safety Rules

1. Never attempt path traversal (`..`) or symlink escapes outside `--root`.
2. In read-only preview mode, mutation and execution tools are disabled by construction.
3. Never fall back to legacy `omnimcp` or removed `memory_*` tools.
