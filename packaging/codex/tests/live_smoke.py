"""Isolated Codex CLI marketplace, plugin and MCP stdio smoke test.

Requires codex CLI, a built Yesko Rust MCP. Does not touch a real CODEX_HOME.
"""
import json
import base64
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

REPO = Path(__file__).resolve().parents[3]
PLUGIN = REPO / "packaging/codex"
BIN = Path(os.environ.get("YESKO_MCP_BIN", REPO / "target/debug/yesko-mcp"))


def cmd(args: list[str], env: dict[str, str]) -> str:
    return subprocess.run(
        args, cwd=REPO, env=env, capture_output=True, text=True,
        timeout=15, check=True,
    ).stdout


def main() -> None:
    if not shutil.which("codex") or not BIN.exists() or not os.access(BIN, os.X_OK):
        raise SystemExit("codex CLI and executable yesko-mcp are required")
    with tempfile.TemporaryDirectory(prefix="yesko-codex-smoke-") as tmp:
        env = os.environ.copy()
        env["CODEX_HOME"] = tmp
        env["YESKO_MCP_BIN"] = str(BIN.resolve())
        cmd(["sh", str(PLUGIN / "install.sh")], env)
        cmd(["sh", str(PLUGIN / "install.sh")], env)  # idempotence
        plugins = json.loads(cmd(["codex", "plugin", "list", "--json"], env))
        assert any(
            p.get("pluginId") == "yesko@yesko-local" and p.get("enabled")
            for p in plugins["installed"]
        ), "Codex plugin not installed/enabled"
        servers = json.loads(cmd(["codex", "mcp", "list", "--json"], env))
        yesko = [s for s in servers if s.get("name") == "yesko" and s.get("enabled")]
        assert len(yesko) == 1, "MCP missing or duplicated"

        # Invoke the exact launcher returned by Codex; no sign-in/model required.
        transport = yesko[0]["transport"]
        packet = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-03-26",
                        "clientInfo": {"name": "codex-smoke", "version": "1"},
                        "capabilities": {}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
        with tempfile.TemporaryDirectory(prefix="yesko-codex-root-") as root:
            env["YESKO_MCP_ROOT"] = root
            env["YESKO_SEARCH_STATE_DIR"] = str(Path(tmp) / "search")
            marker = Path(root) / "candidate-proof.txt"
            marker.write_text("YESKO_CANDIDATE_READ_PROOF", encoding="utf-8")
            packet.append({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                           "params": {"name": "read_file", "arguments": {"path": marker.name}}})
            packet.append({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                           "params": {"name": "search_text", "arguments": {"pattern": "CANDIDATE_READ_PROOF"}}})
            png = (REPO / "crates/yesko-platform/tests/fixtures/png").read_bytes()
            (Path(root) / "candidate.png").write_bytes(png)
            packet.append({"jsonrpc":"2.0","id":5,"method":"tools/call",
                            "params":{"name":"view_image","arguments":{"path":"candidate.png"}}})
            packet.append({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                           "params": {"name": "search_start", "arguments": {
                               "directory": ".", "pattern": "CANDIDATE_READ_PROOF", "literal": True,
                           }}})

            def exchange(requests):
                reply = subprocess.run(
                    [transport["command"], *transport.get("args", [])],
                    input="\n".join(json.dumps(p) for p in requests) + "\n",
                    text=True, capture_output=True, env=env,
                    cwd=root, timeout=12, check=True,
                ).stdout
                return [json.loads(line) for line in reply.splitlines() if line.strip()]

            responses = exchange(packet)
            started = next(row["result"] for row in responses if row.get("id") == 6)
            assert not started.get("isError"), started
            search_id = json.loads(started["content"][0]["text"])["id"]
            request = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                       "params": {"name": "search_results", "arguments": {"id": search_id}}}
            deadline = time.monotonic() + 5
            while True:
                page = exchange([*packet[:2], request])[-1]["result"]
                assert not page.get("isError"), page
                results = json.loads(page["content"][0]["text"])
                if not results["running"]:
                    break
                assert time.monotonic() < deadline, results
                time.sleep(0.02)
            assert results["exitCode"] == "0", results
            assert results["totalSoFar"] == 1, results
            assert results["results"][0]["text"] == "YESKO_CANDIDATE_READ_PROOF"
            print("CODEX_CANDIDATE_UD_SEARCH_PASS")
        tool_list = next(row["result"]["tools"] for row in responses if row.get("id") == 2)
        names = {item["name"] for item in tool_list}
        assert names == {
            "get_file_info", "list_files", "read_file", "read_multiple_files",
            "search_text", "view_image", "search_start", "search_results", "search_stop",
            "list_searches",
        }, names
        assert len(tool_list) == len(names), "Duplicate tool descriptors"
        read = next(row["result"] for row in responses if row.get("id") == 3)
        assert not read.get("isError"), read
        payload = json.loads(read["content"][0]["text"])
        assert Path(payload["path"]) == Path(root) / marker.name
        assert payload["content"] == "YESKO_CANDIDATE_READ_PROOF"
        print("CODEX_PLUGIN_MCP_HANDSHAKE_10_TOOLS_PASS")
        print("CODEX_CANDIDATE_EXACT_ROOT_READ_PASS")
        search = next(row["result"] for row in responses if row.get("id") == 4)
        assert not search.get("isError"), search
        found = json.loads(search["content"][0]["text"])
        assert found["matches"] == [{"path": marker.name, "line": 1, "text": "YESKO_CANDIDATE_READ_PROOF"}]
        print("CODEX_CANDIDATE_SHARED_SEARCH_PASS")
        image = next(row["result"] for row in responses if row.get("id") == 5)
        assert not image.get("isError"), image
        block = image["content"][0]
        assert block["type"] == "image" and block["mimeType"] == "image/png"
        assert base64.b64decode(block["data"], validate=True) == png
        print("CODEX_CANDIDATE_VERIFIED_IMAGE_PASS")

        cmd(["sh", str(PLUGIN / "uninstall.sh")], env)
        removed = json.loads(cmd(["codex", "plugin", "list", "--json"], env))
        assert not any(p.get("name") == "yesko" for p in removed["installed"])
        remaining = json.loads(cmd(["codex", "mcp", "list", "--json"], env))
        assert not any(s.get("name") == "yesko" for s in remaining)
        print("CODEX_UNINSTALL_PASS")


if __name__ == "__main__":
    main()
