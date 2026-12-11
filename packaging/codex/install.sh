#!/bin/sh
# Install through the supported Codex marketplace API; never touch OmniMCP.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
if ! command -v codex >/dev/null 2>&1; then
  echo 'Yesko Codex plugin: codex CLI is not installed' >&2
  exit 127
fi

# Codex must register both the marketplace and the plugin itself. Merely
# copying a manifest into plugins/cache is not a usable installation.
codex plugin marketplace add "$script_dir" >/dev/null
codex plugin add yesko@yesko-local >/dev/null

# Check the client registry, not a copied file.
codex plugin list --json | python3 -c '
import json, sys
plugins = json.load(sys.stdin).get("installed", [])
if not any(p.get("pluginId") == "yesko@yesko-local" and p.get("enabled") for p in plugins):
    sys.exit("Yesko Codex plugin not found or disabled after installation")
'
codex mcp list --json | python3 -c '
import json, sys
servers = json.load(sys.stdin)
if not any(s.get("name") == "yesko" and s.get("enabled") for s in servers):
    sys.exit("Yesko MCP not registered in Codex after plugin installation")
'
echo "Installed Yesko Codex plugin (yesko@yesko-local)."
echo "Use a built yesko-mcp on PATH or set YESKO_MCP_BIN in the Codex environment."
