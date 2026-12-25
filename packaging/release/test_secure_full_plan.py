"""Offline checks of the full Secure Tunnel staging and privilege boundary."""

import grp
import importlib.util
import json
import os
from pathlib import Path
import pwd
import shlex
import shutil
import subprocess
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace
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
        self.assertEqual(profile["mcp"]["max_concurrent_requests"], 4)
        self.assertNotIn("server_urls", profile["mcp"])
        (binding,) = profile["mcp"]["commands"]
        self.assertEqual(binding["channel"], "main")
        self.assertEqual(shlex.split(binding["command"]), [
            "/usr/bin/env", "-i", "PATH=/usr/bin:/bin",
            plan.LIBEXEC + "/Yesko", "web", "secure-shim",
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
        self.assertIn("ConditionUser=1000\n", worker)
        self.assertNotIn("\nUser=", worker)
        self.assertNotIn("\nGroup=", worker)
        self.assertNotIn("Requires=yesko-secure-tunnel.socket", supervisor)
        self.assertNotIn("After=yesko-secure-tunnel.socket", supervisor)
        # The owner worker starts as an ordinary desktop UID. OS admin
        # authorization (if ever requested) is not decided by this renderer.
        self.assertIn("NoNewPrivileges=no\n", worker)
        self.assertNotIn("CapabilityBoundingSet=", worker)
        for incompatible in ("AmbientCapabilities=", "ProtectSystem=", "ProtectProc=", "PrivateUsers=", "InaccessiblePaths="):
            self.assertNotIn(incompatible, worker)
        self.assertIn("NoNewPrivileges=yes\n", supervisor)
        self.assertIn("CapabilityBoundingSet=\n", supervisor)
        self.assertIn("AmbientCapabilities=\n", supervisor)
        self.assertIn('ExecStart=/usr/bin/env -i "PATH=/usr/bin:/bin"', worker)
        self.assertIn('HOME=/home/desktop \\"%%u$$test', worker)
        self.assertIn('"LISTEN_PID=${LISTEN_PID}" "LISTEN_FDS=${LISTEN_FDS}" "LISTEN_FDNAMES=${LISTEN_FDNAMES}"', worker)
        self.assertIn('"/etc/yesko-secure-worker/profile.json"\n', worker)
        self.assertNotIn("--supervisor-uid", worker)

    def test_only_fixed_owner_socket_and_reviewed_worker_configuration(self):
        files = self.make()
        sock = files["yesko-secure-tunnel.socket"]
        self.assertIn("ConditionUser=1000\n", sock)
        self.assertIn("ConditionPathIsDirectory=/run/yesko-secure-tunnel/owner\n", sock)
        self.assertIn("ListenStream=/run/yesko-secure-tunnel/owner/mcp.sock\n", sock)
        self.assertIn("SocketMode=0660\n", sock)
        self.assertNotIn("SocketUser=", sock)
        self.assertNotIn("SocketGroup=", sock)
        self.assertIn("[Install]\nWantedBy=sockets.target\n", sock)
        self.assertIn("Accept=no\nService=yesko-secure-worker.service\n", sock)
        self.assertIn("FileDescriptorName=yesko-secure-mcp", sock)
        self.assertEqual(json.loads(files["profile.json"]), PROFILE)
        self.assertEqual(json.loads(files["workspace-policy.json"]), POLICY)
        self.assertEqual(set(files), {
            "client.yaml", "profile.json", "workspace-policy.json", "transport.json",
            "yesko-secure-tunnel.conf", "yesko-secure-tunnel.socket",
            "yesko-secure-worker.service", "yesko-secure-tunnel.service",
            "yesko-secure-resume.service",
        })
        self.assertEqual(json.loads(files["transport.json"]), {
            "version": 1, "owner_uid": 1000, "owner_gid": 1000,
            "supervisor_uid": 623, "supervisor_gid": 623,
        })
        self.assertEqual(files["yesko-secure-tunnel.conf"].splitlines(), [
            "d /run/yesko-secure-tunnel 0755 root root -",
            "d /run/yesko-secure-tunnel/owner 02710 1000 623 -",
        ])

    @unittest.skipUnless(shutil.which("systemctl"), "requires systemd's offline install tool")
    def test_resume_unit_enables_only_under_sleep_target(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp).resolve()
            reviewed = temp / "staged"
            plan.stage(str(reviewed), self.make())
            name = "yesko-secure-resume.service"
            source = reviewed / name
            self.assertTrue(source.is_file(), "reviewed plan has no post-sleep reconnect unit")
            units = temp / "root/etc/systemd/system"
            units.mkdir(parents=True)
            (units / name).write_bytes(source.read_bytes())
            subprocess.run(
                ["systemctl", "--root", str(temp / "root"), "enable", name],
                capture_output=True, text=True, timeout=5, check=True,
            )
            self.assertEqual(
                {entry.relative_to(units).as_posix() for entry in units.rglob("*") if entry.is_symlink()},
                {"sleep.target.wants/yesko-secure-resume.service"},
            )

    @unittest.skipUnless(shutil.which("systemctl"), "requires systemd's offline install tool")
    def test_supervisor_enables_under_multi_user_target(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            units = root / "etc/systemd/system"
            units.mkdir(parents=True)
            name = "yesko-secure-tunnel.service"
            (units / name).write_text(self.make()[name], encoding="utf-8")
            subprocess.run(
                ["systemctl", "--root", str(root), "enable", name],
                capture_output=True, text=True, timeout=5, check=True,
            )
            link = units / "multi-user.target.wants" / name
            self.assertTrue(link.is_symlink(), "supervisor is not pulled in at boot")
            self.assertIn(Path(os.readlink(link)), (Path("/etc/systemd/system") / name, Path("..") / name))
            self.assertEqual(
                {entry.relative_to(units).as_posix() for entry in units.rglob("*") if entry.is_symlink()},
                {f"multi-user.target.wants/{name}"},
            )

    def test_resume_stop_only_enqueues_safe_restart_for_running_system(self):
        files = self.make()
        self.assertIn("yesko-secure-resume.service", files, "no post-sleep action was generated")
        unit = files["yesko-secure-resume.service"]
        # Execute the exact generated action, replacing only systemd's
        # external IPC boundary with a recorder. Never talk to host PID 1.
        (command,) = [line.removeprefix("ExecStop=") for line in unit.splitlines()
                      if line.startswith("ExecStop=")]
        argv = shlex.split(command)
        self.assertEqual(argv[:2], [":/usr/bin/sh", "-c"])
        self.assertIn("Before=sleep.target", unit)
        self.assertIn("RemainAfterExit=yes", unit)
        self.assertIn("StopWhenUnneeded=yes", unit)
        self.assertNotIn("LoadCredential", unit)
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / "calls.jsonl"
            systemctl = Path(temp) / "fixture-systemctl"
            systemctl.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "with open(os.environ['CALL_LOG'], 'a') as out:\n"
                "    print(json.dumps(sys.argv[1:]), file=out)\n"
                "if sys.argv[1:] == ['--system', 'is-system-running']:\n"
                "    print(os.environ['SYSTEM_STATE'])\n"
                "    sys.exit(os.environ['SYSTEM_STATE'] != 'running')\n"
            )
            systemctl.chmod(0o700)
            action = argv[2].replace("/usr/bin/systemctl", shlex.quote(str(systemctl)))
            self.assertNotIn("/usr/bin/systemctl", action)
            for state in ("running", "degraded", "stopping", "offline", "unknown"):
                with self.subTest(state=state):
                    log.write_text("")
                    subprocess.run(
                        ["/usr/bin/sh", "-c", action], timeout=5, check=True,
                        env={"CALL_LOG": str(log), "SYSTEM_STATE": state},
                    )
                    calls = [json.loads(l) for l in log.read_text().splitlines()]
                    expected = [["--system", "is-system-running"]]
                    if state in ("running", "degraded"):
                        expected.append(["--system", "--no-block", "--job-mode=fail",
                                         "try-restart", "yesko-secure-tunnel.service"])
                    self.assertEqual(calls, expected)

    def test_transport_manifest_pins_independent_uid_and_gid(self):
        files = self.make(desktop_gid=1001, supervisor_gid=624)
        self.assertEqual(json.loads(files["transport.json"]), {
            "version": 1, "owner_uid": 1000, "owner_gid": 1001,
            "supervisor_uid": 623, "supervisor_gid": 624,
        })
        self.assertIn("02710 1000 624 -", files["yesko-secure-tunnel.conf"])

    def test_reject_colliding_identities_or_broader_profiles(self):
        for overrides in (
            {"supervisor_uid": 1000}, {"desktop_gid": 623}, {"desktop_uid": 0},
            {"supervisor_uid": -1}, {"tunnel_id": "not-a-tunnel"},
            {"worker": PROFILE | {"listen": "127.0.0.1:18790"}},
            {"worker": PROFILE | {"capabilities": ["list_files", "list_files"]}},
            {"worker": PROFILE | {"root": PROFILE["state_dir"]}},
            {"policy": POLICY | {"allowedDirectories": ["/"]}},
            {"policy": POLICY | {"allowedDirectories": ["/home/elsewhere"]}},
            {"desktop_home": "/home/desktop\n[Service]"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                self.make(**overrides)

    def test_explicit_desktop_catalog_preserves_legacy_and_rejects_unknown(self):
        legacy = sorted(plan.LEGACY_WEB_TOOL_IDS)
        desktop = sorted(plan.DESKTOP_WEB_ADDITIONS)
        raw_input = ["desktop_click", "desktop_drag", "desktop_keyboard"]
        self.assertEqual((len(legacy), len(desktop)), (24, 7))
        self.assertEqual(plan.FULL_WEB_TOOL_IDS, set(legacy + desktop + raw_input))
        schema = json.loads((ROOT.parents[1] / "crates/yesko-contract/schemas/web.json").read_text())
        self.assertEqual(set(schema), plan.FULL_WEB_TOOL_IDS)
        private_apps = ["Blender", "Messenger"]
        self.assertEqual(set(private_apps), plan.PRIVATE_APP_TOOL_IDS)
        self.assertEqual(plan.ISOLATED_WEB_TOOL_IDS, set(schema) | set(private_apps))
        baseline = self.make(worker=PROFILE | {"capabilities": legacy})
        for selected in (legacy, legacy + desktop, legacy + desktop + raw_input,
                         ["desktop_keyboard"], ["desktop_drag", "desktop_click"],
                         ["Blender"], ["Messenger"], legacy + desktop + raw_input + private_apps):
            with self.subTest(selected=selected):
                files = self.make(worker=PROFILE | {"capabilities": selected})
                self.assertEqual(json.loads(files["profile.json"])["capabilities"], selected)
                self.assertEqual({k: v for k, v in files.items() if k != "profile.json"},
                                 {k: v for k, v in baseline.items() if k != "profile.json"})
        for bad in (["app_launch", "app_launch"], ["desktop_drag", "desktop_drag"],
                    ["desktop_pointer"], ["unknown_tool"]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.make(worker=PROFILE | {"capabilities": bad})

    def test_desktop_identity_is_optional_and_bounded(self):
        desktop = {"XDG_RUNTIME_DIR": f"/run/user/{os.geteuid()}",
                   "WAYLAND_DISPLAY": "wayland-1", "XDG_CURRENT_DESKTOP": "Hyprland:wlroots",
                   "XDG_DATA_HOME": "/custom/private-data",
                   "DBUS_SESSION_BUS_ADDRESS": "private-bus-not-copied"}
        unit = self.make(desktop=desktop)["yesko-secure-worker.service"]
        self.assertIn('"XDG_CURRENT_DESKTOP=Hyprland:wlroots"', unit)
        self.assertNotIn("XDG_CURRENT_DESKTOP=", self.make()["yesko-secure-worker.service"])
        self.assertNotIn("private-data", unit)
        self.assertNotIn("private-bus-not-copied", unit)
        for invalid in ("Hyprland\n[Service]", "Hyprland:", "a"*129):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.make(desktop=desktop | {"XDG_CURRENT_DESKTOP": invalid})

    def test_stage_refuses_existing_destination_and_keeps_files_private(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp).resolve() / "staged"
            plan.stage(str(output), self.make())
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)
            self.assertTrue(all(item.stat().st_mode & 0o777 == 0o600 for item in output.iterdir()))
            with self.assertRaises(FileExistsError):
                plan.stage(str(output), self.make())

    def test_explicit_filesystem_root_changes_only_reviewed_config(self):
        home = "/home/desktop"
        worker = PROFILE | {
            "root": "/", "state_dir": home + "/.yesko-web-private/secure-root",
        }
        policy = POLICY | {"allowedDirectories": ["/", "/mnt/projects"]}
        actual = self.make(desktop_home=home, worker=worker, policy=policy)
        narrow = self.make(desktop_home=home)
        self.assertEqual(json.loads(actual["profile.json"]), worker)
        self.assertEqual(json.loads(actual["workspace-policy.json"]), policy)
        for name in set(actual) - {"profile.json", "workspace-policy.json"}:
            self.assertEqual(actual[name], narrow[name])

    def test_root_requires_desktop_private_state_and_rejects_path_aliases(self):
        home = "/home/desktop"
        state = home + "/.yesko-web-private/secure-root"
        for bad_state in (
            home, home + "/private/state", home + "/.yesko-web-private-copy/state",
            "/home/another/.yesko-web-private/state", home + "/../.yesko-web-private/state",
        ):
            with self.subTest(state=bad_state), self.assertRaises(ValueError):
                self.make(desktop_home=home, worker=PROFILE | {"root": "/", "state_dir": bad_state})
        for bad_root in ("//", "/.", "/tmp/..", " /", ""):
            with self.subTest(root=bad_root), self.assertRaises(ValueError):
                self.make(desktop_home=home, worker=PROFILE | {"root": bad_root, "state_dir": state})

    def test_explicit_root_requires_immutable_root_and_owner_state(self):
        root, state = Path("/"), Path("/home/desktop/.yesko-web-private/secure-root")
        policy = POLICY | {"allowedDirectories": ["/"]}
        def check(root_uid=0, root_mode=0o755, root_writable=False, state_mode=0o700, state_alias=False):
            def metadata(path):
                uid, mode = (root_uid, root_mode) if path == root else (1000, state_mode)
                return SimpleNamespace(st_uid=uid, st_mode=stat.S_IFDIR | mode)
            def resolve(path, *, strict=False):
                return Path("/home/desktop/alias") if path == state and state_alias else path
            with patch.object(Path, "is_dir", return_value=True), patch.object(Path, "stat", metadata), \
                    patch.object(Path, "resolve", resolve), patch.object(plan.os, "access", return_value=root_writable):
                plan.check_directories(root, state, policy, 1000)
        check()
        for kwargs in (
            {"root_uid": 1000}, {"root_mode": 0o775}, {"root_writable": True},
            {"state_mode": 0o755}, {"state_alias": True},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                check(**kwargs)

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
