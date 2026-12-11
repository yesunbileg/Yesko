#!/bin/sh
set -eu

config_dir="${OPENCODE_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/opencode}"
plugin_dir="$config_dir/plugins/yesko"
rm -rf "$plugin_dir"
echo "Uninstalled Yesko OpenCode plugin from $plugin_dir"
