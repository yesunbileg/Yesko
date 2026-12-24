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

# 1. Pre-flight config check BEFORE touching any installed plugin files.
python3 "$script_dir/migrate_config.py" --check "$config_dir/opencode.json"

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

installed_new=0
rollback() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    if [ -d "$old" ]; then
      rm -rf "$plugin_dir"
      mv "$old" "$plugin_dir"
      echo "active_version=previous (rolled back after failure)" >&2
    elif [ "$installed_new" = 1 ]; then
      rm -rf "$plugin_dir"
      echo "active_version=none (removed failed first install)" >&2
    elif [ ! -e "$plugin_dir" ]; then
      echo "active_version=none" >&2
    fi
  fi
  rm -rf "$stage"
}
trap rollback EXIT

mkdir -p "$stage/src"
cp -a "$script_dir/package.json" "$stage/package.json"
cp -a "$script_dir/tsconfig.json" "$stage/tsconfig.json"
cp -a "$script_dir/src/index.ts" "$stage/src/index.ts"

# Verify and record the binary before publishing the staged package.
python3 - "$script_dir" "$stage" <<'PY'
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

script_dir = Path(sys.argv[1])
stage = Path(sys.argv[2])

def find_binary():
    env_bin = os.environ.get("YESKO_MCP_BIN", "").strip()
    if env_bin:
        return env_bin if os.path.isfile(env_bin) and os.access(env_bin, os.X_OK) else None
    candidates = [
        str(Path.home() / ".local/bin/yesko-mcp"),
        "/usr/local/bin/yesko-mcp",
        shutil.which("yesko-mcp"),
        str(script_dir.parent.parent / "target/release/yesko-mcp"),
        str(script_dir.parent.parent / "target/debug/yesko-mcp"),
    ]
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None

binary = find_binary()
binary_found = binary is not None
print(f"binary_found={str(binary_found).lower()}")
if not binary_found:
    print("mcp_connected=false")
    print("test_dispatch_ok=false")
    print("ready=false")
    print("Yesko OpenCode plugin requires yesko-mcp binary (set YESKO_MCP_BIN or install yesko-mcp).", file=sys.stderr)
    sys.exit(127)
binary = str(Path(binary).resolve())

mcp_connected = False
test_dispatch_ok = False
with tempfile.TemporaryDirectory(prefix="yesko-opencode-verify-") as root:
    packet = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-03-26",
                    "clientInfo": {"name": "yesko-opencode-installer", "version": "0.3.0"},
                    "capabilities": {}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
          "params": {"name": "capture_screenshot", "arguments": {
              "target": {"kind": "region", "x": 0, "y": 0, "width": 0, "height": 1}}}},
    ]
    proc = subprocess.run(
        [binary, "--root", root],
        input="\n".join(json.dumps(p) for p in packet) + "\n",
        text=True, capture_output=True, timeout=12,
    )
    if proc.returncode == 0:
        rows = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        r2 = next((r for r in rows if r.get("id") == 2), {})
        tools = r2.get("result", {}).get("tools", [])
        mcp_connected = {t.get("name") for t in tools} == {
            "Blender", "Messenger",
            "app_launch", "app_list", "capture_screenshot",
            "desktop_click", "desktop_drag", "desktop_keyboard", "desktop_snapshot",
            "desktop_ui", "desktop_ui_action", "desktop_wait", "desktop_zoom", "window_action",
        }
        r3 = next((r for r in rows if r.get("id") == 3), {})
        res3 = r3.get("result", {})
        test_dispatch_ok = res3.get("isError") is True and (
            res3.get("content") == [{"type": "text", "text": "Invalid tool arguments."}])

ready = binary_found and mcp_connected and test_dispatch_ok
print(f"mcp_connected={str(mcp_connected).lower()}")
print(f"test_dispatch_ok={str(test_dispatch_ok).lower()}")
print(f"ready={str(ready).lower()}")
if not ready:
    print("Yesko OpenCode plugin verification failed during MCP handshake/dispatch.", file=sys.stderr)
    sys.exit(1)
(stage / "runtime.json").write_text(json.dumps(binary) + "\n", encoding="utf-8")
PY

if [ -d "$plugin_dir" ]; then mv "$plugin_dir" "$old"; fi
mv "$stage" "$plugin_dir"
installed_new=1

# Config is changed only after the new plugin is verified; migrate_config.py replaces the
# file atomically, so a failure here leaves the config untouched and rollback restores the plugin.
# Earlier installer added an unnecessary file:// config entry in addition to
# automatic discovery. Remove only that exact duplicate, after a safe backup.
python3 "$script_dir/migrate_config.py" "$config_dir/opencode.json" "file://$plugin_dir"
echo "installed=true ($plugin_dir)"

if [ -d "$old" ]; then rm -rf "$old"; fi
trap - EXIT
echo "Installed and verified Yesko OpenCode v2 plugin: $plugin_dir (global auto-discovery)"
