"""F-04/F-05 end-to-end failure regressions in an isolated CODEX_HOME."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
PLUGIN = REPO / "packaging/codex"
RUNTIME = Path(os.environ.get("YESKO_MCP_BIN", REPO / "target/debug/yesko-mcp")).resolve()
CODEX = shutil.which("codex")
INIT = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize",
     "params": {"protocolVersion": "2025-03-26",
                "clientInfo": {"name": "root-audit", "version": "1"},
                "capabilities": {}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
]


def run(args, env, cwd=REPO, timeout=15):
    return subprocess.run(
        [str(x) for x in args], env=env, cwd=cwd, text=True,
        capture_output=True, timeout=timeout,
        input="\n".join(json.dumps(p) for p in INIT) + "\n"
        if Path(str(args[0])).name == "yesko-mcp" else None
    )


class ManifestContract(unittest.TestCase):
    def test_legacy_and_modern_manifest_identity_and_description_match(self):
        legacy = json.loads((PLUGIN / "yesko/.codex-plugin/plugin.json").read_text())
        modern = json.loads((PLUGIN / "yesko/plugin.json").read_text())
        self.assertEqual(legacy["name"], modern["name"])
        self.assertEqual(legacy["version"], modern["version"])
        self.assertEqual(legacy["interface"], modern["extensions"]["com.openai"]["interface"])
        for data in [legacy, modern]:
            self.assertNotIn("machine_status", json.dumps(data))
            self.assertNotIn("codex_usage", json.dumps(data))
            self.assertNotIn("chatgpt_agent", json.dumps(data))

    def test_mcp_registry_names_and_launcher_are_consistent(self):
        legacy = json.loads((PLUGIN / "yesko/.mcp.json").read_text())["mcpServers"]["yesko"]
        modern = json.loads((PLUGIN / "yesko/mcp.json").read_text())["mcpServers"]["yesko"]
        for key in ("type", "command"):
            self.assertEqual(legacy[key], modern[key])
        self.assertEqual(legacy.get("env", {}), modern.get("env", {}))
        self.assertNotIn("YESKO_MCP_PROFILE", legacy.get("env", {}))


@unittest.skipUnless(CODEX and RUNTIME.is_file(), "Codex and built yesko-mcp required")
class RootAndRollback(unittest.TestCase):
    def test_f04_missing_explicit_root_fails_closed_not_plugin_cache(self):
        with tempfile.TemporaryDirectory(prefix="yesko-root-test-") as tmp:
            env = os.environ.copy()
            env["YESKO_MCP_BIN"] = str(RUNTIME)
            env.pop("YESKO_MCP_ROOT", None)
            # Simulate Codex's current configured cwd: plugin cache, not the project.
            result = run([PLUGIN / "yesko/bin/yesko-mcp"], env, cwd=PLUGIN / "yesko")
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("YESKO_MCP_ROOT", result.stderr)

    def test_f04_explicit_root_can_start_local_desktop_registry(self):
        with tempfile.TemporaryDirectory(prefix="yesko-root-test-") as tmp:
            env = os.environ.copy()
            env["YESKO_MCP_BIN"] = str(RUNTIME)
            env["YESKO_MCP_ROOT"] = tmp
            result = run([PLUGIN / "yesko/bin/yesko-mcp"], env, cwd=PLUGIN / "yesko")
            self.assertEqual(result.returncode, 0, result.stderr)
            message = next(x for x in map(json.loads, result.stdout.splitlines())
                           if x.get("id") == 2)
            self.assertEqual(
                sorted(tool["name"] for tool in message["result"]["tools"]),
                [
                    "Blender", "Messenger",
                    "app_launch", "app_list", "capture_screenshot",
                    "desktop_click", "desktop_drag", "desktop_keyboard", "desktop_snapshot",
                    "desktop_ui", "desktop_ui_action", "desktop_wait", "desktop_zoom", "window_action",
                ],
            )

    def test_f05_missing_binary_must_not_leave_new_plugin(self):
        with tempfile.TemporaryDirectory(prefix="yesko-rollback-") as tmp:
            env = os.environ.copy()
            env["CODEX_HOME"] = tmp
            env["YESKO_MCP_BIN"] = str(Path(tmp) / "nonexistent-mcp")
            install = run(["sh", PLUGIN / "install.sh"], env, timeout=20)
            self.assertNotEqual(install.returncode, 0)
            plugins = run([CODEX, "plugin", "list", "--json"], env)
            self.assertEqual(plugins.returncode, 0, plugins.stderr)
            installed = json.loads(plugins.stdout).get("installed", [])
            self.assertFalse(any(p.get("pluginId") == "yesko@yesko-local" for p in installed),
                             "Failed installer left an enabled plugin behind")
            markets = run([CODEX, "plugin", "marketplace", "list", "--json"], env)
            self.assertFalse(any(m.get("name") == "yesko-local" for m in
                                 json.loads(markets.stdout).get("marketplaces", [])))

    def test_f05_failed_reinstall_preserves_existing_plugin(self):
        with tempfile.TemporaryDirectory(prefix="yesko-reinstall-") as tmp:
            env = os.environ.copy()
            env["CODEX_HOME"] = tmp
            env["YESKO_MCP_BIN"] = str(RUNTIME)
            install = run(["sh", PLUGIN / "install.sh"], env, timeout=20)
            self.assertEqual(install.returncode, 0, install.stderr)
            baseline = run([CODEX, "plugin", "list", "--json"], env).stdout
            env["YESKO_MCP_BIN"] = str(Path(tmp) / "missing")
            attempt = run(["sh", PLUGIN / "install.sh"], env, timeout=20)
            self.assertNotEqual(attempt.returncode, 0)
            current = run([CODEX, "plugin", "list", "--json"], env).stdout
            self.assertEqual(json.loads(current)["installed"], json.loads(baseline)["installed"])

    def test_f05_failed_update_preserves_prior_cached_plugin(self):
        with tempfile.TemporaryDirectory(prefix="yesko-upgrade-") as tmp:
            temp = Path(tmp)
            source = temp / "source"
            shutil.copytree(PLUGIN, source)
            home = temp / "home"
            home.mkdir()
            env = os.environ.copy()
            env["CODEX_HOME"] = str(home)
            env["YESKO_MCP_BIN"] = str(RUNTIME)
            first = run(["sh", source / "install.sh"], env, timeout=20)
            self.assertEqual(first.returncode, 0, first.stderr)
            cache = home / "plugins/cache/yesko-local/yesko/0.3.0/README.md"
            baseline = cache.read_bytes()
            (source / "yesko/README.md").write_text("SYNTHETIC_UPGRADE_NOT_ACCEPTED")
            stub = temp / "bin"
            stub.mkdir()
            fake = stub / "codex"
            fake.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = mcp ] && [ \"$2\" = list ]; then echo '[]'; exit 0; fi\n"
                f"exec '{CODEX}' \"$@\"\n"
            )
            fake.chmod(0o700)
            env["PATH"] = f"{stub}:{env['PATH']}"
            attempted = run(["sh", source / "install.sh"], env, timeout=20)
            self.assertNotEqual(attempted.returncode, 0)
            self.assertEqual(cache.read_bytes(), baseline,
                             "Failed update destroyed an existing installed plugin")

    def test_f05_post_registration_error_rolls_back(self):
        with tempfile.TemporaryDirectory(prefix="yesko-rollback-") as tmp:
            tmp = Path(tmp)
            stub = tmp / "bin"
            stub.mkdir()
            fake = stub / "codex"
            # Let registration run, but force a post-registration verification failure.
            fake.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = mcp ] && [ \"$2\" = list ]; then echo '[]'; exit 0; fi\n"
                f"exec '{CODEX}' \"$@\"\n"
            )
            fake.chmod(0o700)
            env = os.environ.copy()
            (tmp / "home").mkdir()
            env["CODEX_HOME"] = str(tmp / "home")
            env["YESKO_MCP_BIN"] = str(RUNTIME)
            env["PATH"] = f"{stub}:{env['PATH']}"
            install = run(["sh", PLUGIN / "install.sh"], env, timeout=20)
            self.assertNotEqual(install.returncode, 0, install.stdout)
            original = os.environ.copy()
            original["CODEX_HOME"] = str(tmp / "home")
            state = run([CODEX, "plugin", "list", "--json"], original)
            self.assertEqual(state.returncode, 0, state.stderr)
            self.assertFalse(any(p.get("pluginId") == "yesko@yesko-local"
                                 for p in json.loads(state.stdout).get("installed", [])),
                             "Failed post-registration verification left plugin installed")
            markets = run([CODEX, "plugin", "marketplace", "list", "--json"], original)
            self.assertFalse(any(m.get("name") == "yesko-local" for m in
                                 json.loads(markets.stdout).get("marketplaces", [])))


if __name__ == "__main__":
    unittest.main(verbosity=2)
