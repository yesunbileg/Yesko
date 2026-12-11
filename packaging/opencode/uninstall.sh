#!/bin/sh
# Remove only Yesko's installed plugin; keep all other OpenCode plugins.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
config_dir=$(python3 -c 'import os; print(os.environ.get("OPENCODE_CONFIG_DIR") or os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.environ["HOME"], ".config"), "opencode"))')
plugin_dir="$config_dir/plugins/yesko"

if [ -e "$plugin_dir" ] || [ -L "$plugin_dir" ]; then
  if [ -L "$plugin_dir" ] || [ ! -d "$plugin_dir" ]; then
    echo "Refusing to delete unexpected Yesko OpenCode path" >&2
    exit 2
  fi
  python3 - "$plugin_dir/package.json" <<'PY'
import json,sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        pkg = json.load(f)
except (OSError, ValueError) as e:
    sys.exit(f"Refusing to delete unknown plugin: {e}")
if pkg.get("name") != "yesko-opencode-plugin":
    sys.exit("Refusing to delete a plugin not owned by Yesko")
PY
  rm -rf -- "$plugin_dir"
fi
python3 "$script_dir/migrate_config.py" "$config_dir/opencode.json" "file://$plugin_dir"
echo "Uninstalled Yesko OpenCode plugin."
