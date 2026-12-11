#!/bin/sh
# Remove only this Yesko plugin, never any OmniMCP or unrelated plugin.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
if ! command -v codex >/dev/null 2>&1; then
  echo 'Yesko Codex plugin: codex CLI is missing' >&2
  exit 127
fi
if codex plugin list --json | python3 -c '
import json,sys
a=json.load(sys.stdin).get("installed",[])
sys.exit(0 if any(p.get("pluginId")=="yesko@yesko-local" for p in a) else 1)
'; then
  codex plugin remove yesko@yesko-local >/dev/null
fi
# Only unregister the marketplace when it points to this installer source.
if codex plugin marketplace list --json | python3 -c '
import json,sys,os
root=sys.argv[1]
a=json.load(sys.stdin).get("marketplaces",[])
sys.exit(0 if any(m.get("name")=="yesko-local" and
os.path.realpath(m.get("root",""))==os.path.realpath(root) for m in a) else 1)
' "$script_dir"; then
  codex plugin marketplace remove yesko-local >/dev/null
fi
echo "Uninstalled Yesko Codex plugin."
