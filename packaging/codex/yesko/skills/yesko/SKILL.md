---
name: yesko
description: Inspect a local workspace using the Yesko Rust MCP file tools.
---

# Yesko Rust MCP Workflow

Use the `yesko` MCP server for confined, fail-closed workspace file inspection:

- `get_file_info`: inspect verified file/directory type, exact size, and UTC modification time.
- `read_multiple_files`: read 1-10 verified UTF-8 text files in original order with a shared 256 KiB accepted-text budget; per-item failures never authorize outside-root access.
- `search_text`: bounded literal UTF-8 workspace search, with explicit truncation; not the legacy asynchronous search API.
- `view_image`: verified PNG, JPEG or WebP up to 2 MiB, decoded by the trusted companion worker.
- `list_files`: list files and directories within the authorized `--root` tree with bounded paging (`limit`, `offset`).
- `read_file`: read UTF-8 text files within `--root` with verified file identity and revision metadata.

## Safety Rules

1. Never attempt path traversal (`..`) or symlink escapes outside `--root`.
2. In read-only preview mode, mutation and execution tools are disabled by construction.
3. Never fall back to legacy `omnimcp` or removed `memory_*` tools.
