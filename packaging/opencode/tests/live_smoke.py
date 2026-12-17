"""Isolated OpenCode 2 server E2E (no model calls, user config, or service changes).

Run: YESKO_MCP_BIN=.../target/debug/yesko-mcp python3 packaging/opencode/tests/live_smoke.py
"""
import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request

REPO = Path(__file__).resolve().parents[3]
PLUGIN = REPO / "packaging/opencode"
BINARY = Path(os.environ.get("YESKO_MCP_BIN", REPO / "target/debug/yesko-mcp"))


def api(port: int, password: str, endpoint: str) -> object:
    auth = base64.b64encode(("opencode:" + password).encode()).decode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{endpoint}",
        headers={"Authorization": "Basic " + auth},
    )
    with urllib.request.urlopen(request, timeout=3) as response:
        return json.load(response)


def main() -> None:
    opencode = shutil.which("opencode")
    if not opencode or not BINARY.is_file() or not os.access(BINARY, os.X_OK):
        raise SystemExit("OpenCode and executable yesko-mcp are required")
    with tempfile.TemporaryDirectory(prefix="yesko-opencode-smoke-") as temp:
        base = Path(temp)
        config = base / "config"
        work = base / "work"
        work.mkdir()
        password = secrets.token_urlsafe(24)
        env = os.environ.copy()
        env.update({
            "HOME": str(work),
            "OPENCODE_CONFIG_DIR": str(config),
            "OPENCODE_PASSWORD": password,
            "YESKO_MCP_BIN": str(BINARY.resolve()),
            "XDG_DATA_HOME": str(base / "data"),
            "XDG_CACHE_HOME": str(base / "cache"),
            "XDG_STATE_HOME": str(base / "state"),
        })
        env.pop("YESKO_MCP_ROOT", None)
        subprocess.run(["sh", str(PLUGIN / "install.sh")], cwd=work, env=env,
                       check=True, capture_output=True, timeout=10)
        assert (config / "plugins/yesko/package.json").exists()
        assert json.loads((config / "plugins/yesko/runtime.json").read_text()) == str(BINARY.resolve())
        assert not (config / "opencode.json").exists(), "installer must not rewrite user config"
        # The installed package must find the verified binary from a different directory
        # without relying on the launching client inheriting YESKO_MCP_BIN.
        env.pop("YESKO_MCP_BIN")

        with socket.socket() as candidate:
            candidate.bind(("127.0.0.1", 0))
            port = candidate.getsockname()[1]
        with (base / "server.log").open("wb") as logs:
            server = subprocess.Popen(
                [opencode, "serve", "--hostname", "127.0.0.1", "--port", str(port)],
                cwd=work, env=env, stdin=subprocess.DEVNULL,
                stdout=logs, stderr=subprocess.STDOUT,
            )
            try:
                active = connected = False
                limit = time.monotonic() + 18
                while time.monotonic() < limit:
                    if server.poll() is not None:
                        raise AssertionError("OpenCode exited before plugin activation")
                    try:
                        # Cold OpenCode V2 locations return empty plugin lists until activation.
                        api(port, password, "/api/model")
                        plugins = api(port, password, "/api/plugin")["data"]
                        mcps = api(port, password, "/api/mcp")["data"]
                        matching_plugins = [p for p in plugins if p.get("id") == "yesko"]
                        matching_mcps = [m for m in mcps if m.get("name") == "yesko"]
                        assert len(matching_plugins) <= 1, "Duplicate Yesko plugin"
                        assert len(matching_mcps) <= 1, "Duplicate Yesko MCP registration"
                        active = len(matching_plugins) == 1 and matching_plugins[0].get("state", {}).get("status") == "active"
                        connected = len(matching_mcps) == 1 and matching_mcps[0].get("status", {}).get("status") == "connected"
                        if active and connected:
                            break
                    except (OSError, KeyError, ValueError):
                        pass
                    time.sleep(0.4)
                if not (active and connected):
                    raise AssertionError(
                        f"Yesko not active/connected: plugin={active}, mcp={connected}"
                    )
                print("OPENCODE_V2_PLUGIN_ACTIVE_AND_MCP_CONNECTED_PASS")
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
        subprocess.run(["sh", str(PLUGIN / "uninstall.sh")], cwd=work,
                       env=env, check=True, capture_output=True, timeout=10)
        assert not (config / "plugins/yesko").exists()
        print("OPENCODE_UNINSTALL_PASS")


if __name__ == "__main__":
    main()
