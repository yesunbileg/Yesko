"""Exercise the installed Yesko launcher in an isolated CODEX_HOME."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "packaging"))
from local_probe import probe

PLUGIN = REPO / "packaging/codex"
BIN = Path(os.environ.get("YESKO_MCP_BIN", REPO / "target/debug/Yesko"))


def cmd(args, env):
    return subprocess.run(args, cwd=REPO, env=env, capture_output=True,
                          text=True, timeout=15, check=True).stdout


def main():
    if not shutil.which("codex") or not os.access(BIN, os.X_OK):
        raise SystemExit("codex CLI and executable Yesko are required")
    with tempfile.TemporaryDirectory(prefix="yesko-codex-smoke-") as tmp:
        root = Path(tmp) / "workspace"
        root.mkdir()
        config = Path(tmp) / "config.toml"
        broken = {"source_type": "local", "source": str(Path(tmp) / "missing-marketplace")}
        config.write_text(
            "[marketplaces.broken-marketplace]\n"
            f"source_type = {json.dumps(broken['source_type'])}\n"
            f"source = {json.dumps(broken['source'])}\n",
            encoding="utf-8",
        )
        env = dict(os.environ, CODEX_HOME=tmp, YESKO_MCP_BIN=str(BIN.resolve()))
        env.pop("YESKO_MCP_ROOT", None)
        cmd(["sh", str(PLUGIN / "install.sh"), "--root", str(root)], env)
        cmd(["sh", str(PLUGIN / "install.sh")], env)
        plugins = json.loads(cmd(
            ["codex", "plugin", "list", "--json", "--marketplace", "yesko-local"], env
        ))
        assert any(p.get("pluginId") == "yesko@yesko-local" and p.get("enabled")
                   for p in plugins["installed"])
        servers = json.loads(cmd(["codex", "mcp", "list", "--json"], env))
        yesko = [s for s in servers if s.get("name") == "yesko" and s.get("enabled")]
        assert len(yesko) == 1
        transport = yesko[0]["transport"]
        assert "YESKO_MCP_GROUPED" in transport["env_vars"]
        env.update(transport.get("env") or {})
        command = [transport["command"], *transport.get("args", [])]
        assert probe(command, root, env) == (True, True)
        print("CODEX_YESKO_LOCAL_CATALOG_PASS")
        cmd(["sh", str(PLUGIN / "uninstall.sh")], env)
        remaining = json.loads(cmd(["codex", "mcp", "list", "--json"], env))
        assert not any(s.get("name") == "yesko" for s in remaining)
        assert tomllib.loads(config.read_text())["marketplaces"] == {
            "broken-marketplace": broken
        }
        print("CODEX_UNINSTALL_PASS")


if __name__ == "__main__":
    main()
