#!/bin/sh
set -eu

codex_home="${CODEX_HOME:-$HOME/.codex}"
cache_root="$codex_home/plugins/cache/yesko-local"
config_file="$codex_home/config.toml"

rm -rf "$cache_root"

if [ -f "$config_file" ]; then
    python3 - "$config_file" << 'PYEOF'
import re, sys
from pathlib import Path

cfg_path = Path(sys.argv[1])
text = cfg_path.read_text()
cleaned = re.sub(
    r'\n?\[plugins\."yesko@yesko-local"\]\s*\nenabled\s*=\s*(?:true|false)\s*\n?',
    '\n',
    text,
)
if cleaned != text:
    cfg_path.write_text(cleaned)
PYEOF
fi

echo "Uninstalled Yesko Codex plugin from $cache_root"
