"""Offline acceptance for the reviewed private ChatGPT stdio profile."""

import importlib.util
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1] / "secure-tunnel"
SPEC = importlib.util.spec_from_file_location("yesko_tunnel_profile", ROOT / "profile.py")
profile = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(profile)
TUNNEL = "tunnel_" + "a" * 32


class SecureTunnelProfile(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name).resolve()
        # Spaces, quotes and shell metacharacters are literal path characters;
        # they must not split/expand when tunnel-client builds argv.
        self.binary = root / "test's build #1" / "Yesko"
        self.binary.parent.mkdir()
        self.binary.write_text(
            "#!/usr/bin/python3\n"
            "import json, os, sys\n"
            "print(json.dumps({'args':sys.argv[1:],"
            "'blocked':[name in os.environ for name in ('CONTROL_PLANE_API_KEY',"
            "'OPENAI_API_KEY','CREDENTIALS_DIRECTORY','BASH_ENV','LD_LIBRARY_PATH')],"
            "'path':os.environ['PATH']}))\n",
            encoding="utf-8",
        )
        self.binary.chmod(0o700)
        self.config = root / "private config $.json"
        self.config.write_text("{}", encoding="utf-8")
        self.config.chmod(0o600)

    def make_profile(self, **kw):
        return json.loads(profile.render(TUNNEL, str(self.binary), str(self.config), **kw))

    def test_single_stdio_channel_and_clean_child_environment(self):
        config = self.make_profile()
        self.assertEqual(config["control_plane"], {"tunnel_id": TUNNEL, "poll_channels": ["main"]})
        self.assertEqual(set(config["mcp"]),
                         {"commands", "max_concurrent_requests", "stdio_send_initialized_notification"})
        self.assertIs(config["mcp"]["stdio_send_initialized_notification"], True)
        self.assertEqual(len(config["mcp"]["commands"]), 1)
        binding = config["mcp"]["commands"][0]
        self.assertEqual(binding["channel"], "main")
        isolated = dict(os.environ)
        for name in ("CONTROL_PLANE_API_KEY", "OPENAI_API_KEY", "CREDENTIALS_DIRECTORY",
                     "BASH_ENV", "LD_LIBRARY_PATH"):
            isolated[name] = "not-a-real-credential"
        receipt = json.loads(subprocess.check_output(
            shlex.split(binding["command"]), env=isolated, timeout=5, text=True,
        ))
        self.assertEqual(receipt["blocked"], [False] * 5)
        self.assertEqual(receipt["path"], "/usr/bin:/bin")
        self.assertEqual(receipt["args"], ["web", "secure-stdio", "--web-config", str(self.config)])

    def test_bad_identity_mode_and_path_are_rejected(self):
        with self.assertRaises(ValueError):
            profile.render("sk-not-a-real-key", str(self.binary), str(self.config))
        with self.assertRaises(ValueError):
            profile.render(TUNNEL, "./Yesko", str(self.config))
        self.config.chmod(0o644)
        with self.assertRaises(ValueError):
            self.make_profile()
        self.config.chmod(0o600)
        symlink = self.config.with_name("symlink.json")
        symlink.symlink_to(self.config)
        with self.assertRaises(ValueError):
            profile.render(TUNNEL, str(self.binary), str(symlink))
        self.config.with_name("hardlink.json").hardlink_to(self.config)
        with self.assertRaises(ValueError):
            self.make_profile()

    def test_optional_desktop_values_are_allowlisted(self):
        config = self.make_profile(
            desktop={
                "XDG_RUNTIME_DIR": f"/run/user/{os.geteuid()}", "WAYLAND_DISPLAY": "wayland-1",
                "HYPRLAND_INSTANCE_SIGNATURE": "test-session_1", "OPENAI_API_KEY": "not-a-real-key",
                "DBUS_SESSION_BUS_ADDRESS": "private-bus-is-omitted",
            },
        )
        cmd = shlex.split(config["mcp"]["commands"][0]["command"])
        self.assertIn("WAYLAND_DISPLAY=wayland-1", cmd)
        self.assertIn("HYPRLAND_INSTANCE_SIGNATURE=test-session_1", cmd)
        self.assertNotIn("not-a-real-key", " ".join(cmd))
        self.assertNotIn("private-bus-is-omitted", " ".join(cmd))
        with self.assertRaises(ValueError):
            self.make_profile(desktop={"XDG_RUNTIME_DIR": "/tmp", "WAYLAND_DISPLAY": "arbitrary"})

    def test_unit_uses_credential_reference_and_exact_health_path(self):
        unit = (ROOT / "yesko-secure-tunnel.service.example").read_text(encoding="utf-8")
        self.assertIn("RuntimeDirectory=yesko-secure-tunnel\n", unit)
        self.assertIn("RuntimeDirectoryMode=0700", unit)
        self.assertIn("LoadCredential=runtime-api-key:", unit)
        self.assertIn("--control-plane.api-key=file:%d/runtime-api-key", unit)
        self.assertIn("--health.url-file=%t/yesko-secure-tunnel/health-url", unit)
        self.assertIn("ExecStart=/usr/bin/env -i PATH=/usr/bin:/bin", unit)
        self.assertNotIn("EnvironmentFile=", unit)
        self.assertNotIn(" --mcp.server-url", unit)
        self.assertNotIn("universal-developer", unit)


if __name__ == "__main__":
    unittest.main()
