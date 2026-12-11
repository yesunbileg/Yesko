#!/bin/sh
# Install Yesko via OpenCode v2's built-in global plugin discovery.
# Does not modify other plugins, credentials, or the running OpenCode service.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
config_dir=$(python3 -c 'import os; print(os.environ.get("OPENCODE_CONFIG_DIR") or os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.environ["HOME"], ".config"), "opencode"))')
plugin_root="$config_dir/plugins"
plugin_dir="$plugin_root/yesko"
stage="$plugin_root/.yesko-staging-$$"
old="$plugin_root/.yesko-previous-$$"

mkdir -p "$plugin_root"
if [ -e "$plugin_dir" ] || [ -L "$plugin_dir" ]; then
  if [ -L "$plugin_dir" ] || [ ! -d "$plugin_dir" ]; then
    echo "Yesko OpenCode plugin: existing path is not an owned plugin directory" >&2
    exit 2
  fi
  python3 - "$plugin_dir/package.json" <<'PY'
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        pkg = json.load(f)
except (OSError, ValueError) as e:
    sys.exit(f"Refusing to replace unknown plugin: {e}")
if pkg.get("name") != "yesko-opencode-plugin":
    sys.exit("Refusing to replace a plugin not owned by Yesko")
PY
fi
if [ -e "$stage" ] || [ -e "$old" ]; then
  echo "Yesko OpenCode plugin: temporary path collision" >&2
  exit 2
fi

mkdir -p "$stage/src"
trap 'if [ -d "$old" ] && [ ! -e "$plugin_dir" ]; then mv "$old" "$plugin_dir"; fi; rm -rf "$stage"' EXIT
cp -a "$script_dir/package.json" "$stage/package.json"
cp -a "$script_dir/tsconfig.json" "$stage/tsconfig.json"
cp -a "$script_dir/src/index.ts" "$stage/src/index.ts"
if [ -d "$plugin_dir" ]; then mv "$plugin_dir" "$old"; fi
mv "$stage" "$plugin_dir"
if [ -d "$old" ]; then rm -rf "$old"; fi
trap - EXIT

# Earlier installer added an unnecessary file:// config entry in addition to
# automatic discovery. Remove only that exact duplicate, after a safe backup.
python3 "$script_dir/migrate_config.py" "$config_dir/opencode.json" "file://$plugin_dir"
echo "Installed Yesko OpenCode v2 plugin: $plugin_dir (global auto-discovery)"
