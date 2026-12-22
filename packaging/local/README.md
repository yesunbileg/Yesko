# Yesko Local: opt-in same-daemon clients

Generate one isolated Local MCP registration without modifying settings,
running a client, reading credentials, or starting another runtime.

```sh
python3 -B packaging/local/client_config.py --client codex --yesko "$YESKO_EXE" --socket "$SOCK"
python3 -B packaging/local/client_config.py --client opencode --yesko "$YESKO_EXE" --socket "$SOCK"
python3 -B packaging/local/client_config.py --client claude-code --yesko "$YESKO_EXE" --socket "$SOCK"
```

The inputs must be literal absolute Linux paths. Optional `--root` selects a
canonical subworkspace beneath the daemon's verified root. The daemon verifies
socket/peer/workspace when connecting; this generator only renders config.

Codex outputs TOML, OpenCode V2 outputs `mcp.servers.yesko` JSON, Claude Code
outputs `mcpServers.yesko` JSON. Save only to fresh private pilot configuration
directories, not normal profiles. Use this instead of, not in addition to,
legacy standalone plugin registration. See [Yesko pilot and rollback](../docs/YESKO_PILOT.md).
The actual installed client versions and live credentials/connection behavior
remain separate owner-approved acceptance gates.

Fixture: `python3 -B -m unittest discover -s packaging/release -p 'test_local_client_config.py' -v`.
