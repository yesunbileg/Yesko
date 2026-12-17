"""Exercise the installed Yesko launcher in an isolated CODEX_HOME."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[3]
PLUGIN = REPO / "packaging/codex"
BIN = Path(os.environ.get("YESKO_MCP_BIN", REPO / "target/debug/yesko-mcp"))


def cmd(args, env):
    return subprocess.run(args, cwd=REPO, env=env, capture_output=True,
                          text=True, timeout=15, check=True).stdout


def main():
    if not shutil.which("codex") or not os.access(BIN, os.X_OK):
        raise SystemExit("codex CLI and executable yesko-mcp are required")
    with tempfile.TemporaryDirectory(prefix="yesko-codex-smoke-") as tmp:
        root = Path(tmp) / "workspace"
        root.mkdir()
        env = dict(os.environ, CODEX_HOME=tmp, YESKO_MCP_BIN=str(BIN.resolve()),
                   YESKO_MCP_ROOT=str(root))
        cmd(["sh", str(PLUGIN / "install.sh")], env)
        cmd(["sh", str(PLUGIN / "install.sh")], env)
        plugins = json.loads(cmd(["codex", "plugin", "list", "--json"], env))
        assert any(p.get("pluginId") == "yesko@yesko-local" and p.get("enabled")
                   for p in plugins["installed"])
        servers = json.loads(cmd(["codex", "mcp", "list", "--json"], env))
        yesko = [s for s in servers if s.get("name") == "yesko" and s.get("enabled")]
        assert len(yesko) == 1
        transport = yesko[0]["transport"]
        packet = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-03-26",
                        "clientInfo": {"name": "codex-smoke", "version": "1"},
                        "capabilities": {}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "capture_screenshot", "arguments": {
                 "target": {"kind": "region", "x": 0, "y": 0, "width": 0, "height": 1}}}},
        ]
        reply = subprocess.run(
            [transport["command"], *transport.get("args", [])],
            input="".join(json.dumps(row) + "\n" for row in packet),
            text=True, capture_output=True, env=env, cwd=root, timeout=12, check=True,
        ).stdout
        rows = {row["id"]: row for row in map(json.loads, reply.splitlines())}
        assert rows[1]["result"]["serverInfo"]["name"] == "Yesko"
        names = [tool["name"] for tool in rows[2]["result"]["tools"]]
        assert sorted(names) == ["capture_screenshot", "desktop_snapshot", "window_action"], names
        rejected = rows[3]["result"]
        assert rejected["isError"] and rejected["content"][0]["text"] == "Invalid tool arguments."
        print("CODEX_YESKO_LOCAL_CATALOG_PASS")
        cmd(["sh", str(PLUGIN / "uninstall.sh")], env)
        remaining = json.loads(cmd(["codex", "mcp", "list", "--json"], env))
        assert not any(s.get("name") == "yesko" for s in remaining)
        print("CODEX_UNINSTALL_PASS")


if __name__ == "__main__":
    main()
