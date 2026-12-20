#!/bin/sh
# Remove only this Yesko plugin.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
if ! command -v codex >/dev/null 2>&1; then
  echo 'Yesko Codex plugin: codex CLI is missing' >&2
  exit 127
fi
plugin_list=$(codex plugin list --json --marketplace yesko-local)
if printf '%s\n' "$plugin_list" | python3 -c '
import json,sys
a=json.load(sys.stdin).get("installed",[])
sys.exit(0 if any(p.get("pluginId")=="yesko@yesko-local" for p in a) else 1)
'; then
  codex plugin remove yesko@yesko-local >/dev/null
fi
# Only unregister the marketplace when it points to this installer source.
marketplace_owner=$(python3 -B "$script_dir/marketplace_owner.py" "$script_dir")
if [ "$marketplace_owner" = owned ]; then
  codex plugin marketplace remove yesko-local >/dev/null
fi
echo "Uninstalled Yesko Codex plugin."
