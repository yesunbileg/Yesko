#!/bin/sh
# Install Yesko Local through the Codex marketplace API.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
workspace=
if [ "$#" -ne 0 ]; then
    if [ "$#" -ne 2 ] || [ "$1" != "--root" ]; then
        echo 'Usage: install.sh [--root ABSOLUTE_DIRECTORY]' >&2
        exit 2
    fi
    workspace=$(python3 - "$2" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
if not root.is_absolute() or not root.is_dir():
    sys.exit("Yesko Codex plugin: --root must be an existing absolute directory")
root = root.resolve()
if root == Path("/") or "\n" in str(root):
    sys.exit("Yesko Codex plugin: invalid workspace root")
print(root)
PY
)
fi
if ! command -v codex >/dev/null 2>&1; then
  echo 'Yesko Codex plugin: codex CLI is not installed' >&2
  exit 127
fi

# Fail before registering anything when the Rust runtime is missing.
# All verification is performed inside a synthetic temporary root.
python3 - "$script_dir" <<'PY'
import os, shutil, sys
from pathlib import Path
script = Path(sys.argv[1])
explicit = os.environ.get("YESKO_MCP_BIN", "").strip()
candidates = ([explicit] if explicit else [
    shutil.which("yesko-mcp"),
    str(Path.home() / ".local/bin/yesko-mcp"),
    "/usr/local/bin/yesko-mcp",
    str(script.parent.parent / "target/release/yesko-mcp"),
    str(script.parent.parent / "target/debug/yesko-mcp"),
])
if not any(p and os.path.isfile(p) and os.access(p, os.X_OK) for p in candidates):
    sys.exit("Yesko Codex plugin: yesko-mcp is not executable; no plugin was registered.")
PY

# Capture what was installed before this invocation so a post-registration
# failure cannot leave a new plugin or marketplace behind.
plugin_list=$(codex plugin list --json --marketplace yesko-local)
was_plugin=$(printf '%s\n' "$plugin_list" | python3 -c '
import json, sys
items = [p for p in json.load(sys.stdin).get("installed", [])
         if p.get("pluginId") == "yesko@yesko-local"]
if items and not all(p.get("enabled") for p in items):
    sys.exit("Existing Yesko plugin is disabled; refusing to change its state")
print("1" if items else "0")
')
codex_home="${CODEX_HOME:-${HOME:?}/.codex}"
case "$codex_home" in /*) ;; *) echo 'CODEX_HOME must be absolute' >&2; exit 2 ;; esac
marketplace_owner=$(python3 -B "$script_dir/marketplace_owner.py" "$script_dir")
if [ "$marketplace_owner" = foreign ]; then
    echo 'Marketplace yesko-local belongs to another source; refusing to modify' >&2
    exit 2
fi
# Reinstall/update can replace the existing plugin's cached files even
# when subsequent verification fails. Snapshot ONLY Yesko's cache, never
# another marketplace or plugin. A failed update restores those exact bytes.
rollback_dir=
cache_dir=
if [ "$was_plugin" -eq 1 ]; then
    cache_base="$codex_home/plugins/cache/yesko-local"
    cache_dir="$cache_base/yesko"
    if [ -L "$cache_base" ] || [ -L "$cache_dir" ] || [ ! -d "$cache_dir" ]; then
        echo 'Existing Yesko plugin cache cannot be backed up safely' >&2
        exit 2
    fi
    rollback_dir=$(mktemp -d "$cache_base/.yesko-rollback-XXXXXXXX")
    cp -a "$cache_dir" "$rollback_dir/original"
fi

added_plugin=0
added_marketplace=0
rollback() {
    rc=$?
    trap - EXIT
    if [ "$rc" -ne 0 ]; then
        if [ "$added_plugin" -eq 1 ]; then
            codex plugin remove yesko@yesko-local >/dev/null 2>&1 || true
        fi
        if [ "$added_marketplace" -eq 1 ]; then
            codex plugin marketplace remove yesko-local >/dev/null 2>&1 || true
        fi
        if [ -n "$rollback_dir" ] && [ -d "$rollback_dir/original" ]; then
            if ! rm -rf -- "$cache_dir" || ! mv -- "$rollback_dir/original" "$cache_dir"; then
                echo "Yesko cache restore failed; backup retained at $rollback_dir" >&2
                exit "$rc"
            fi
        fi
    fi
    if [ -n "$rollback_dir" ]; then rm -rf -- "$rollback_dir"; fi
    exit "$rc"
}
trap rollback EXIT

if [ "$marketplace_owner" = missing ]; then added_marketplace=1; fi
codex plugin marketplace add "$script_dir" >/dev/null
if [ "$was_plugin" -eq 0 ]; then added_plugin=1; fi
codex plugin add yesko@yesko-local >/dev/null

# Check the client registry, not a copied file.
codex plugin list --json --marketplace yesko-local | python3 -c '
import json, sys
plugins = json.load(sys.stdin).get("installed", [])
if not any(p.get("pluginId") == "yesko@yesko-local" and p.get("enabled") for p in plugins):
    sys.exit("Yesko Codex plugin not found or disabled after installation")
'
launcher_json=$(codex mcp list --json | python3 -c '
import json, sys
servers = json.load(sys.stdin)
matches = [s for s in servers if s.get("name") == "yesko" and s.get("enabled")]
if not matches:
    sys.exit("Yesko MCP not registered in Codex after plugin installation")
print(json.dumps(matches[0].get("transport", {})))
')

echo "installed=true (yesko@yesko-local)"

# Verify the binary, MCP handshake and dispatch before saving the workspace.
python3 - "$launcher_json" "$script_dir" "$workspace" <<'PY'
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

transport = json.loads(sys.argv[1])
script_dir = Path(sys.argv[2])
workspace = sys.argv[3]

def find_binary():
    env_bin = os.environ.get("YESKO_MCP_BIN", "").strip()
    if env_bin:
        return env_bin if os.path.isfile(env_bin) and os.access(env_bin, os.X_OK) else None
    candidates = [
        shutil.which("yesko-mcp"),
        str(Path.home() / ".local/bin/yesko-mcp"),
        "/usr/local/bin/yesko-mcp",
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
    print("Yesko Codex plugin installed, but yesko-mcp binary is missing or not executable.", file=sys.stderr)
    sys.exit(127)

cmd = [transport["command"], *transport.get("args", [])]
mcp_connected = False
test_dispatch_ok = False
with tempfile.TemporaryDirectory(prefix="yesko-codex-verify-") as root:
    env = os.environ.copy()
    env["YESKO_MCP_ROOT"] = root
    packet = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-03-26",
                    "clientInfo": {"name": "yesko-installer", "version": "0.3.0"},
                    "capabilities": {}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
          "params": {"name": "capture_screenshot", "arguments": {
              "target": {"kind": "region", "x": 0, "y": 0, "width": 0, "height": 1}}}},
    ]
    proc = subprocess.run(
        cmd,
        input="\n".join(json.dumps(p) for p in packet) + "\n",
        text=True, capture_output=True, env=env, cwd=root, timeout=12,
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
if not ready:
    print("ready=false")
    print("Yesko Codex plugin installed, but MCP handshake or dispatch probe failed.", file=sys.stderr)
    sys.exit(1)
if workspace:
    plugin_env = transport.get("env", {})
    plugin_data = Path(plugin_env.get("PLUGIN_DATA", ""))
    plugin_root = Path(plugin_env.get("PLUGIN_ROOT", ""))
    if not plugin_data.is_absolute() or not plugin_root.is_absolute() or (
        Path(cmd[0]).resolve() != (plugin_root / "bin/yesko-mcp").resolve()
    ):
        sys.exit("Yesko Codex plugin: Codex did not provide a plugin data directory")
    plugin_data.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=plugin_data, delete=False) as stage:
        staged = Path(stage.name)
        try:
            stage.write((workspace + "\n").encode("utf-8"))
            stage.close()
            staged.replace(plugin_data / "workspace-root")
        finally:
            staged.unlink(missing_ok=True)
    print("workspace_root=" + workspace)
print("ready=true")
PY
echo "Installed and verified Yesko Codex plugin (yesko@yesko-local)."
