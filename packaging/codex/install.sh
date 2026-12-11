#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
codex_home="${CODEX_HOME:-$HOME/.codex}"
cache_root="$codex_home/plugins/cache/yesko-local"
target_plugin="$cache_root/yesko"
target_market="$cache_root/.agents/plugins"
config_file="$codex_home/config.toml"

mkdir -p "$cache_root" "$target_market"
rm -rf "${target_plugin}.tmp"
cp -a "$script_dir/yesko" "${target_plugin}.tmp"
chmod +x "${target_plugin}.tmp/bin/yesko-mcp"
rm -rf "$target_plugin"
mv "${target_plugin}.tmp" "$target_plugin"
cp -a "$script_dir/.agents/plugins/marketplace.json" "$target_market/marketplace.json"

if [ -f "$config_file" ]; then
    cp -a "$config_file" "${config_file}.bak-yesko"
    python3 - "$config_file" << 'PYEOF'
import sys
from pathlib import Path

cfg_path = Path(sys.argv[1])
text = cfg_path.read_text()
plugin_header = '[plugins."yesko@yesko-local"]'
if plugin_header not in text:
    if text and not text.endswith("\n"):
        text += "\n"
    text += f'\n{plugin_header}\nenabled = true\n'
    cfg_path.write_text(text)
PYEOF
fi

echo "Installed Yesko Codex plugin to $target_plugin"
