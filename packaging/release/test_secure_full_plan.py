"""Offline checks of the full Secure Tunnel staging and privilege boundary."""

import grp
import importlib.util
import json
import os
from pathlib import Path
import pwd
import shlex
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1] / "secure-tunnel"


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


with patch.dict(sys.modules, {"profile": load("profile")}):
    plan = load("full_plan")

TUNNEL = "tunnel_" + "a" * 32
PROFILE = {
    "root": "/home/desktop/fixture",
    "state_dir": "/home/desktop/private/state",
    "capabilities": ["list_files"],
}
POLICY = {"allowedDirectories": [PROFILE["root"]], "blockedCommands": ["sudo"]}


class FullSecurePlanTests(unittest.TestCase):
    def make(self, **overrides):
        args = {
            "tunnel_id": TUNNEL,
            "desktop_uid": 1000, "desktop_gid": 1000,
            "supervisor_uid": 623, "supervisor_gid": 623,
            "desktop_home": '/home/desktop "%u$test"',
            "worker": PROFILE, "policy": POLICY,
        }
        return plan.render(**(args | overrides))

    def test_supervisor_only_holds_credential_and_command_child_is_clean(self):
        files = self.make()
        profile = json.loads(files["client.yaml"])
        self.assertEqual(profile["control_plane"], {"tunnel_id": TUNNEL, "poll_channels": ["main"]})
        self.assertTrue(profile["mcp"]["stdio_send_initialized_notification"])
        self.assertNotIn("server_urls", profile["mcp"])
        (binding,) = profile["mcp"]["commands"]
        self.assertEqual(binding["channel"], "main")
        self.assertEqual(shlex.split(binding["command"]), [
            "/usr/bin/env", "-i", "PATH=/usr/bin:/bin",
            plan.LIBEXEC + "/Yesko", "web", "secure-shim", "--supervisor-gid", "623",
        ])
        supervisor = files["yesko-secure-tunnel.service"]
        self.assertIn("User=yesko-tunnel\nGroup=yesko-tunnel\n", supervisor)
        self.assertIn("LoadCredential=runtime-api-key:/etc/yesko-secure-tunnel/runtime-api-key", supervisor)
        self.assertIn("file:%d/runtime-api-key", supervisor)
        self.assertIn("ProtectHome=yes", supervisor)
        self.assertIn("ProcSubset=pid", supervisor)
        worker = files["yesko-secure-worker.service"]
        self.assertNotIn("LoadCredential", worker)
        self.assertNotIn("runtime-api-key", worker)
        self.assertIn("User=1000\nGroup=1000\n", worker)
        self.assertIn("NoNewPrivileges=yes", worker)
        self.assertIn("InaccessiblePaths=-/etc/yesko-secure-tunnel ", worker)
        self.assertIn('ExecStart=/usr/bin/env -i "PATH=/usr/bin:/bin"', worker)
        self.assertIn('HOME=/home/desktop \\"%%u$$test', worker)
        self.assertIn('"LISTEN_PID=${LISTEN_PID}" "LISTEN_FDS=${LISTEN_FDS}" "LISTEN_FDNAMES=${LISTEN_FDNAMES}"', worker)
        self.assertIn('"/etc/yesko-secure-worker/profile.json" "--supervisor-uid" "623"', worker)

    def test_only_fixed_root_socket_and_reviewed_worker_configuration(self):
        files = self.make()
        sock = files["yesko-secure-tunnel.socket"]
        self.assertIn("ListenStream=/run/yesko-secure-tunnel/mcp.sock\n", sock)
        self.assertIn("SocketUser=root\nSocketGroup=yesko-tunnel\nSocketMode=0660\n", sock)
        self.assertIn("DirectoryMode=0755", sock)
        self.assertIn("Accept=no\nService=yesko-secure-worker.service\n", sock)
        self.assertIn("FileDescriptorName=yesko-secure-mcp", sock)
        self.assertEqual(json.loads(files["profile.json"]), PROFILE)
        self.assertEqual(json.loads(files["workspace-policy.json"]), POLICY)
        self.assertEqual(len(files), 6)

    def test_reject_colliding_identities_or_broader_profiles(self):
        for overrides in (
            {"supervisor_uid": 1000}, {"desktop_gid": 623}, {"desktop_uid": 0},
            {"supervisor_uid": -1}, {"tunnel_id": "not-a-tunnel"},
            {"worker": PROFILE | {"listen": "127.0.0.1:18790"}},
            {"worker": PROFILE | {"capabilities": ["list_files", "list_files"]}},
            {"worker": PROFILE | {"root": PROFILE["state_dir"]}},
            {"policy": POLICY | {"allowedDirectories": ["/home/elsewhere"]}},
            {"desktop_home": "/home/desktop\n[Service]"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                self.make(**overrides)

    def test_stage_refuses_existing_destination_and_keeps_files_private(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp).resolve() / "staged"
            plan.stage(str(output), self.make())
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)
            self.assertTrue(all(item.stat().st_mode & 0o777 == 0o600 for item in output.iterdir()))
            with self.assertRaises(FileExistsError):
                plan.stage(str(output), self.make())

    def test_dedicated_account_is_not_shared_or_interactive(self):
        supervisor = pwd.struct_passwd(("yesko-tunnel", "x", 623, 623, "", "/nonexistent", "/usr/bin/nologin"))
        desktop = pwd.struct_passwd(("desktop", "x", 1000, 1000, "", "/home/desktop", "/bin/bash"))
        group = grp.struct_group(("yesko-tunnel", "x", 623, []))
        get_groups = lambda name, gid: [gid]
        self.assertEqual(plan.account_ids(
            desktop, 1000, get_user=lambda _: supervisor,
            get_group=lambda _: group, groups=get_groups,
        ), (623, 623))
        with self.assertRaises(ValueError):
            plan.account_ids(desktop, 1000, get_user=lambda _: supervisor,
                             get_group=lambda _: group, groups=lambda name, gid: [gid, 623, 1000])


if __name__ == "__main__":
    unittest.main()
