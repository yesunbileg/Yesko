#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
config_dir="${OPENCODE_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/opencode}"
plugin_dir="$config_dir/plugins/yesko"

mkdir -p "$config_dir/plugins"
rm -rf "${plugin_dir}.tmp"
mkdir -p "${plugin_dir}.tmp/src"
cp -a "$script_dir/package.json" "${plugin_dir}.tmp/package.json"
cp -a "$script_dir/tsconfig.json" "${plugin_dir}.tmp/tsconfig.json"
cp -a "$script_dir/src/index.ts" "${plugin_dir}.tmp/src/index.ts"
rm -rf "$plugin_dir"
mv "${plugin_dir}.tmp" "$plugin_dir"

echo "Installed Yesko OpenCode plugin to $plugin_dir"
