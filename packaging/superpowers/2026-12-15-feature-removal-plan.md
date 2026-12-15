# Yesko Feature Removal — implementation plan

> Superpowers: TDD (RED → GREEN), systematic debugging, verification before completion.

**Goal:** Permanently remove ChatGPT-agent tooling, SQLite database features, and status/diagnostic tools from the Yesko source distribution, leaving useful read-only file MCP operations.

**Scope:** Source, build graph, tool descriptors, client entrypoints, tests, docs, and packaging. Do **not** delete any user-owned SQLite database files, installed services, tokens, or personal data.

**Keep:** Rust MCP stdio `list_files` and `read_file`, optional remote read-only OAuth gateway (uses its separate private JSON grants, not SQLite), Codex/OpenCode installation, unrelated desktop/browser helpers.

**Remove:**
1. ChatGPT-specific agent/StatusSA modules and legacy `chatgpt_agent` tool catalogue and tests.
2. SQLite state crate, SQLite-backed controller, health DB check, authorized host prototype dependent on the DB, and `rusqlite`/libsqlite3-sys from Cargo manifests/lock.
3. Exposed `machine_status`, `codex_usage` tools, Codex usage-status binary, status-only dashboard/CLI commands and client docs.
4. Status-only HTTP pilot if its generic OAuth policy can be retained separately without losing remote file MCP.

**Tradeoff:** Removing the authorized write prototype and historical DB fixtures necessarily removes old write/migration tests; restoring those needs new persistence separately. No implicit fallback or replacement DB.

## Tasks
- [x] Write failing acceptance checks: file-only MCP tool inventory, CLI refuses status/dashboard, Cargo.lock free of SQLite.
- [x] Remove status MCP catalog/handlers and adapt remote capability admission; update protocol tests.
- [x] Remove status-only desktop UI/code and Codex usage integration binaries/test suites.
- [x] Remove ChatGPT agent/StatusSA source and stale legacy catalog references.
- [x] Remove SQLite source and reverse dependencies; resolve crate compile and test failures.
- [x] Update Codex/OpenCode plugin contract and release docs/tests.
- [x] Verify Rust workspace test/check, Clippy, fmt, Android, Bun, release packaging, and live file MCP handshake.
- [ ] Push last verified main fast-forward only, then verify GitHub CI and local/remote branch state.

**Acceptance:** `cargo tree` has no `rusqlite` or `libsqlite3-sys`, `tools/list` exposes exactly file read/list, and removed feature tests/modules are not compiled. No deletion of live DB files.

## Local verification (2026-12-15)
- RED observed: file-only tools/list and removed CLI status verbs failed before implementation.
- GREEN: Rust workspace cargo test --locked --workspace --all-targets --offline.
- GREEN: strict Clippy via Rust 1.100 driver, cargo fmt, Android crate tests, Bun plugin tests, Python release tests.
- GREEN: synthetic subprocess confirmed exactly two live file tools, read_file works, removed tool invocations denied.
- GREEN: Cargo.lock contains no rusqlite, libsqlite3-sys, sqlite-wasm-rs, rsqlite-vfs.
- Source removal applies only to tracked repository code. No user database files deleted.
- Cloud CI and remote synchronization still require verification after the commit.
