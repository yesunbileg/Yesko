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

## Repository status

The initial Git repository contains source and Cargo manifests only; build outputs and local secrets are ignored. This repository is not automatically the deployed production runtime. A standalone unified MCP/CLI release still requires source integration and independent validation.

No remote is configured by default; repository pushes or deployments require a separate decision.
