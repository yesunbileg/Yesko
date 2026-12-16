---
name: yesko
description: Inspect and search a local workspace using the Yesko Rust MCP tools.
---

# Yesko Rust MCP Workflow

Use the `yesko` MCP server for confined, fail-closed workspace file inspection:

- `get_file_info`: inspect verified file/directory type, exact size, and UTC modification time.
- `read_multiple_files`: read 1-10 verified UTF-8 text files in original order with a shared 256 KiB accepted-text budget; per-item failures never authorize outside-root access.
- `search_text`: bounded synchronous literal UTF-8 workspace search, with explicit truncation.
- `search_start`: start a background filename or content search. Page matches with `search_results` and its `nextOffset`.
- `list_searches`: recover retained search IDs, states, and counts. `search_stop` cancels a running search and preserves captured matches.
- `view_image`: verified PNG, JPEG or WebP up to 2 MiB, decoded by the trusted companion worker.
- `list_files`: list files and directories within the authorized `--root` tree with bounded paging (`limit`, `offset`).
- `read_file`: read UTF-8 text files within `--root` with verified file identity and revision metadata.

## Safety Rules

1. Never attempt path traversal (`..`) or symlink escapes outside `--root`.
2. Use the tools advertised by the configured server.
