"""Exercise the same-daemon config CLI without running any MCP client."""
import json
from pathlib import Path
import subprocess
import sys
import tomllib
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "local/client_config.py"
BINARY = '/fixture/Yesko Lab "Монгол" \\bin/Yesko'
SOCKET = "/run/user/1234/yesko pilot/yesko.sock"
ARGS = ["mcp", "--socket", SOCKET]

class LocalClientConfigTests(unittest.TestCase):
    def invoke(self, client, binary=BINARY, socket=SOCKET):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--client", client,
             "--yesko", binary, "--socket", socket],
            env={"HOME": "/nonexistent", "PATH": "/nonexistent", "LC_ALL": "C.UTF-8"},
            capture_output=True, text=True, timeout=5,
        )

    def render(self, client, parser):
        result = self.invoke(client)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        return parser(result.stdout)

    def test_codex_toml_registers_only_the_socket_shim(self):
        self.assertEqual(self.render("codex", tomllib.loads), {
            "mcp_servers": {"yesko": {"command": BINARY, "args": ARGS}},
        })

    def test_opencode_v2_json_registers_only_the_socket_shim(self):
        self.assertEqual(self.render("opencode", json.loads), {
            "mcp": {"servers": {"yesko": {"type": "local", "command": [BINARY] + ARGS}}},
        })

    def test_claude_json_registers_only_the_socket_shim(self):
        self.assertEqual(self.render("claude-code", json.loads), {
            "mcpServers": {"yesko": {"type": "stdio", "command": BINARY, "args": ARGS}},
        })

    def test_explicit_root_is_forwarded_without_shell(self):
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), "--client", "codex",
            "--yesko", BINARY, "--socket", SOCKET, "--root", "/fixture/project one"],
            capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(tomllib.loads(result.stdout)["mcp_servers"]["yesko"]["args"],
                         ARGS + ["--root", "/fixture/project one"])

    def test_invalid_input_never_emits_a_partial_config(self):
        for client, binary, socket in (
            ("legacy", BINARY, SOCKET),
            ("codex", "target/debug/Yesko", SOCKET),
            ("codex", "/fixture/bin/yesko", SOCKET),
            ("codex", "/fixture/bin/yesko-mcp", SOCKET),
            ("codex", "/fixture/../bin/Yesko", SOCKET),
            ("opencode", "/{file:unsafe}/Yesko", SOCKET),
            ("claude-code", BINARY, "/run/user/1234/${UNEXPECTED}/yesko.sock"),
            ("codex", BINARY, "relative/yesko.sock"),
            ("codex", BINARY, "//run/user/1234/yesko.sock"),
            ("opencode", BINARY, "/run/user/1234/bad\nname.sock"),
            ("claude-code", BINARY, "/" + "x" * 108),
        ):
            with self.subTest(client=client, binary=binary, socket=socket):
                result = self.invoke(client, binary, socket)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr)

if __name__ == "__main__":
    unittest.main()
