"""Offline tests for the distinct ordinary worker and hardened supervisor."""

import importlib.util
import json
import stat
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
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
    with patch.dict(sys.modules, {"full_plan": plan}):
        preflight = load("full_preflight")
        with patch.dict(sys.modules, {"full_preflight": preflight}):
            smoke = load("full_native_smoke")


def status(uid, gid, nnp, bounding, **changes):
    fields = {
        "Uid": " ".join([str(uid)] * 4),
        "Gid": " ".join([str(gid)] * 4),
        "NoNewPrivs": str(nnp),
        "CapInh": "0000000000000000",
        "CapPrm": "0000000000000000",
        "CapEff": "0000000000000000",
        "CapBnd": f"{bounding:016x}",
        "CapAmb": "0000000000000000",
    }
    fields.update(changes)
    return "\n".join(f"{key}:\t{value}" for key, value in fields.items()) + "\n"


class NativeWorkerIdentityTests(unittest.TestCase):
    def test_preflight_rejects_missing_or_wrong_supervisor_boot_link(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            staged = root / "staged"
            staged.mkdir(mode=0o700)
            units = root / "units"
            resume = units / "sleep.target.wants" / "yesko-secure-resume.service"
            resume.parent.mkdir(parents=True)
            resume.symlink_to("../yesko-secure-resume.service")
            boot = units / "multi-user.target.wants" / "yesko-secure-tunnel.service"
            boot.parent.mkdir()

            def check_metadata(path, *, kind=stat.S_ISREG, **kwargs):
                # Only the root-owner check is stubbed; inspect actual fixture links.
                if kind is stat.S_ISLNK and not path.is_symlink():
                    raise ValueError("missing activation link")

            identities = {"version": 1, "owner_uid": 1000, "owner_gid": 1001,
                          "supervisor_uid": 623, "supervisor_gid": 624}
            with patch.object(preflight, "UNIT_DIRECTORY", units), \
                    patch.object(preflight, "root_path", side_effect=check_metadata), \
                    patch.object(preflight, "bounded_read", return_value=b"fixture"), \
                    patch.object(preflight, "read_transport", return_value=identities), \
                    patch.object(preflight.os, "access", return_value=False):
                with self.assertRaises(ValueError):
                    preflight.check_installed(staged, 1000, 1001, 623, 624)
                boot.symlink_to("../other.service")
                with self.assertRaises(ValueError):
                    preflight.check_installed(staged, 1000, 1001, 623, 624)
                boot.unlink()
                boot.symlink_to("../yesko-secure-tunnel.service")
                preflight.check_installed(staged, 1000, 1001, 623, 624)

    def test_owner_inheritable_matches_stock_user_manager(self):
        fixture = status(1000, 1001, 0, 0x1ffffffffff, CapInh="0000000800000000")
        preflight.validate_proc_identity(fixture.splitlines(), 1000, 1001, role="owner", owner_inheritable=0x800000000)
        for baseline in (0, 1, None):
            with self.subTest(baseline=baseline), self.assertRaises(ValueError):
                preflight.validate_proc_identity(fixture.splitlines(), 1000, 1001, role="owner", owner_inheritable=baseline)
        for field in ("CapPrm", "CapEff", "CapAmb"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                preflight.validate_proc_identity(status(1000, 1001, 0, 0x1ffffffffff,
                    CapInh="0000000800000000", **{field: "0000000800000000"}).splitlines(),
                    1000, 1001, role="owner", owner_inheritable=0x800000000)

    def test_capability_baseline_comes_from_exact_live_user_manager(self):
        group = "/user.slice/user-1000.slice/user@1000.service"
        props = {"LoadState": "loaded", "ActiveState": "active", "SubState": "running",
                 "MainPID": "321", "ControlGroup": group}
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp) / "321"
            proc.mkdir()
            fixture = status(1000, 1001, 0, 0x1ffffffffff, CapInh="0000000800000000",
                             CapPrm="0000000800000000", CapEff="0000000800000000")
            (proc / "status").write_text(fixture)
            (proc / "stat").write_text("321 (systemd) S " + "0 " * 18 + "12345\n")
            with patch.object(preflight, "Path", return_value=Path(tmp)), \
                    patch.object(preflight, "unit_properties", return_value=props) as show:
                for suffix in ("", "/init.scope"):
                    (proc / "cgroup").write_text("0::" + group + suffix + "\n")
                    self.assertEqual(preflight.read_owner_manager_inheritable(1000, 1001), 0x800000000)
                self.assertEqual(show.call_args.args[0], "user@1000.service")
                self.assertEqual(show.call_args.kwargs, {"manager": "system"})
                for bad_group in ("/system.slice/user@1000.service", group + "/app.slice"):
                    (proc / "cgroup").write_text("0::" + bad_group + "\n")
                    with self.assertRaises(ValueError):
                        preflight.read_owner_manager_inheritable(1000, 1001)
                (proc / "cgroup").write_text("0::" + group + "/init.scope\n")
                for malformed in (fixture.replace("Uid:\t1000", "Uid:\t0"),
                                  fixture.replace("Gid:\t1001", "Gid:\t0"),
                                  fixture.replace("CapInh:\t0000000800000000", "CapInh:\tbad-mask")):
                    (proc / "status").write_text(malformed)
                    with self.assertRaises(ValueError):
                        preflight.read_owner_manager_inheritable(1000, 1001)
                (proc / "status").write_text(fixture)
                show.return_value = props | {"ActiveState": "inactive"}
                with self.assertRaises(ValueError):
                    preflight.read_owner_manager_inheritable(1000, 1001)
                show.side_effect = [props, props | {"MainPID": "322"}]
                with self.assertRaises(ValueError):
                    preflight.read_owner_manager_inheritable(1000, 1001)

    def test_owner_worker_fragment_is_root_installed_user_unit(self):
        unit = "yesko-secure-worker.service"
        props = {"FragmentPath": "/etc/systemd/user/" + unit, "DropInPaths": "", "NeedDaemonReload": "no"}
        preflight.exact_fragment(unit, props)
        with self.assertRaises(ValueError):
            preflight.exact_fragment(unit, props | {"FragmentPath": "/etc/systemd/system/" + unit})
        with self.assertRaises(ValueError):
            preflight.exact_fragment(unit, props | {"DropInPaths": "/home/foo/replacement.conf"})
        supervisor = "yesko-secure-tunnel.service"
        preflight.exact_fragment(supervisor, props | {"FragmentPath": "/etc/systemd/system/" + supervisor})

    def test_transport_identity_pin_rejects_extra_fields_colliding_or_root_ids(self):
        pin = {"version": 1, "owner_uid": 1000, "owner_gid": 1001, "supervisor_uid": 623, "supervisor_gid": 624}
        self.assertEqual(preflight.transport_value(json.dumps(pin).encode()), pin)
        self.assertEqual(preflight.SOCKET, Path("/run/yesko-secure-tunnel/owner/mcp.sock"))
        self.assertEqual(str(plan.SOCKET), str(preflight.SOCKET))
        for changes in ({"owner_uid": 0}, {"version": True}, {"owner_gid": 624},
                        {"supervisor_uid": 1000}, {"unexpected": "fixture"}, {"owner_uid": "1000"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                preflight.transport_value(json.dumps(pin | changes).encode())
        with self.assertRaises(ValueError):
            preflight.transport_value(json.dumps(pin).replace('"owner_uid": 1000', '"owner_uid":1000,"owner_uid":1000').encode())
        with self.assertRaises(ValueError):
            preflight.transport_value(json.dumps(pin).encode() + b" " * 4096)

    def test_only_pinned_delegated_socket_metadata_is_accepted(self):
        fixed = preflight.SOCKET
        outer = SimpleNamespace(st_dev=77, st_ino=121)
        parent = SimpleNamespace(st_mode=stat.S_IFDIR | 0o2710, st_uid=1000, st_gid=624,
                                 st_dev=77, st_ino=122)
        node = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=1000, st_gid=624,
                               st_nlink=1, st_dev=77, st_ino=123)
        def verify(parent_info, node_info):
            def metadata(path):
                return parent_info if path == fixed.parent else node_info
            with patch.object(preflight, "root_path", return_value=outer), patch.object(Path, "lstat", metadata):
                return preflight.exact_socket(1000, 624)
        self.assertEqual(verify(parent, node), ((77, 121), (77, 122), (77, 123)))
        for changes in ({"st_mode": stat.S_IFDIR | 0o770}, {"st_gid": 1001}, {"st_uid": 0}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                verify(SimpleNamespace(**(vars(parent) | changes)), node)
        for changes in ({"st_mode": stat.S_IFSOCK | 0o666}, {"st_mode": stat.S_IFLNK | 0o777},
                        {"st_uid": 0}, {"st_gid": 1001}, {"st_nlink": 2}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                verify(parent, SimpleNamespace(**(vars(node) | changes)))

    def test_old_system_route_must_be_absent_or_inactive_and_masked(self):
        with patch.object(preflight.os.path, "lexists", return_value=False), \
                patch.object(preflight, "unit_properties") as show:
            show.return_value = {"LoadState": "not-found", "ActiveState": "inactive", "UnitFileState": ""}
            preflight.verify_retired_system_route()
            show.return_value = {"LoadState": "masked", "ActiveState": "inactive", "UnitFileState": "masked"}
            preflight.verify_retired_system_route()
            for changes in ({}, {"ActiveState": "active"}, {"UnitFileState": "enabled"}, {"UnitFileState": "masked-runtime"}):
                show.return_value = {"LoadState": "loaded", "ActiveState": "inactive", "UnitFileState": "disabled"} | changes
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    preflight.verify_retired_system_route()
            show.return_value = {"LoadState": "not-found", "ActiveState": "inactive", "UnitFileState": ""}
            with patch.object(preflight.os.path, "lexists", return_value=True), self.assertRaises(ValueError):
                preflight.verify_retired_system_route()

    def test_owner_cgroup_is_exact_unified_service_hierarchy(self):
        group = "/user.slice/user-1000.slice/user@1000.service/app.slice/yesko-secure-worker.service"
        self.assertEqual(preflight.owner_cgroup(["0::" + group], 1000, group), group)
        self.assertEqual(preflight.owner_cgroup(["0::" + group], 1000), group)
        for changed in ("/system.slice/yesko-secure-worker.service", group.replace("user@1000", "user@1001"),
                        group.replace("/app.slice/", "/../"), group + "/child", group + "-other"):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                preflight.owner_cgroup(["0::" + changed], 1000)
        with self.assertRaises(ValueError):
            preflight.owner_cgroup(["0::" + group], 1000, group.replace("app.slice", "other.slice"))
        with self.assertRaises(ValueError):
            preflight.owner_cgroup(["0::" + group, "0::" + group], 1000)

    def test_stock_owner_uid_query_failure_or_wrong_uid_fails_closed(self):
        group = "/user.slice/user-1000.slice/user@1000.service/app.slice/yesko-secure-worker.service"
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp) / "321"
            proc.mkdir()
            (proc / "cgroup").write_text("0::" + group + "\n")
            def lookup(result, uid):
                def get_owner(pid, output):
                    self.assertEqual(pid, 321)
                    output._obj.value = uid
                    return result
                return patch.object(preflight.ctypes, "CDLL", return_value=SimpleNamespace(sd_pid_get_owner_uid=get_owner))
            with lookup(0, 1000):
                preflight.verify_owner_manager(proc, 1000, group)
            for result, uid in ((-2, 0), (-61, 1000), (0, 1001)):
                with self.subTest(result=result, uid=uid), lookup(result, uid), self.assertRaises(ValueError):
                    preflight.verify_owner_manager(proc, 1000, group)

    def test_manager_queries_stay_split(self):
        with patch.object(preflight.subprocess, "run") as run:
            run.return_value = SimpleNamespace(returncode=0, stdout="ActiveState=active\n")
            for unit, manager in (("yesko-secure-tunnel.service", "--system"),
                                  ("yesko-secure-worker.service", "--user"), ("yesko-secure-tunnel.socket", "--user")):
                self.assertEqual(preflight.unit_properties(unit, ("ActiveState",)), {"ActiveState": "active"})
                self.assertEqual(run.call_args.args[0][1], manager)
            run.return_value = SimpleNamespace(returncode=0, stdout="ActiveState=active\nActiveState=inactive\n")
            with self.assertRaises(ValueError):
                preflight.unit_properties("yesko-secure-worker.service", ("ActiveState",))

    def test_direct_owner_fixture_requires_connected_peer_and_no_mcp_bytes(self):
        with patch.object(preflight, "exact_socket", return_value=(77, 123)), \
                patch.object(preflight.socket, "socket") as opened:
            client = opened.return_value.__enter__.return_value
            client.recv.return_value = b""
            preflight.owner_peer_denied(1000, 624)
            client.connect.assert_called_with(str(preflight.SOCKET))
            frame = json.loads(client.sendall.call_args.args[0])
            self.assertEqual(frame["method"], "initialize")
            client.recv.return_value = b"x"
            with self.assertRaises(ValueError):
                preflight.owner_peer_denied(1000, 624)
            client.connect.side_effect = PermissionError("fixture denied before handshake")
            with self.assertRaises(PermissionError):
                preflight.owner_peer_denied(1000, 624)

    def test_supervisor_must_not_hold_permitted_capabilities(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "status").write_text(
                status(623, 623, 1, 0, CapPrm="0000000000000001")
            )
            with self.assertRaises(ValueError):
                preflight.proc_identity(Path(tmp), 623, 623, role="supervisor")

    def test_owner_needs_ordinary_host_bound_not_one_exact_mask(self):
        for bound in (0xc0, 0x7ffffff, 0x1ffffffffff):
            with self.subTest(bound=bound), tempfile.TemporaryDirectory() as tmp:
                Path(tmp, "status").write_text(status(1000, 1001, 0, bound))
                preflight.proc_identity(Path(tmp), 1000, 1001, role="owner", owner_inheritable=0)

    def test_roles_have_distinct_hardening_and_no_permanent_privileges(self):
        preflight.validate_proc_identity(status(623, 624, 1, 0).splitlines(), 623, 624, role="supervisor")
        for role, uid, gid, nnp, bound in (("supervisor", 623, 624, 1, 0), ("owner", 1000, 1001, 0, 0xff)):
            for changes in (
                {"Uid": f"{uid} 0 {uid} {uid}"}, {"Gid": f"{gid} {gid} 0 {gid}"},
                {"NoNewPrivs": str(1-nnp)}, {"CapBnd": "0" if bound else "3"},
                {"CapInh": "1"}, {"CapPrm": "1"}, {"CapEff": "1"}, {"CapAmb": "1"},
                {"CapBnd": "not hexadecimal"},
            ):
                with self.subTest(role=role, changes=changes), self.assertRaises(ValueError):
                    preflight.validate_proc_identity(
                        status(uid, gid, nnp, bound, **changes).splitlines(), uid, gid, role=role,
                        owner_inheritable=0 if role == "owner" else None,
                    )

    def test_missing_duplicate_or_root_identity_is_not_admitted(self):
        fixture = status(1000, 1000, 0, 0xff)
        for text in (
            fixture + "Uid: 1000 1000 1000 1000\n",
            "\n".join(line for line in fixture.splitlines() if not line.startswith("CapPrm:")),
            status(0, 1000, 0, 0xff),
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                preflight.validate_proc_identity(text.splitlines(), 1000, 1000, role="owner", owner_inheritable=0)
        with self.assertRaises(ValueError):
            preflight.validate_proc_identity(status(0, 0, 0, 0xff).splitlines(), 0, 0, role="owner", owner_inheritable=0)

    def test_owner_bound_lacking_either_uid_gid_capability_fails_closed(self):
        for bound in (0, 1, 0x40, 0x80, 0x10003f):
            with self.subTest(bound=bound), self.assertRaises(ValueError):
                preflight.validate_proc_identity(status(1000, 1001, 0, bound).splitlines(), 1000, 1001, role="owner", owner_inheritable=0)

    @staticmethod
    def fake_mcp(owner_status=None, timed_out=True, stopped=True, pending=False, manager=True):
        calls = []
        group = "/user.slice/user-1000.slice/user@1000.service/app.slice/yesko-secure-worker.service"
        results = {
            "run_command": [
                {"code": 0, "stdout": owner_status if owner_status is not None else status(1000, 1001, 0, 0xff)},
                {"code": 0, "stdout": "0::" + (group if manager else "/system.slice/yesko-secure-worker.service") + "\n"},
                {"code": None, "stdout": "", "timedOut": timed_out, "mayHavePartiallyCompleted": True,
                 "signal": None if pending else "SIGTERM", "truncated": pending},
            ],
            "run_long_command": [{"id": "yesko-p-fixture", "running": True}],
            "process_stop": [{"id": "yesko-p-fixture", "running": False, "stopped": stopped, "cleanupPending": False}],
        }
        def call(frame):
            args = frame["params"]
            calls.append((args["name"], args["arguments"]))
            return {"result": {"content": [{"text": json.dumps(results[args["name"]].pop(0))}]}}
        return call, calls

    def test_native_program_fixture_uses_only_safe_read_timeout_and_owned_stop(self):
        call, calls = self.fake_mcp()
        with patch.object(smoke, "read_owner_manager_inheritable", return_value=0):
            smoke.check_owner_commands(call, 1000, 1001)
        self.assertEqual([(name, args.get("command")) for name, args in calls], [
            ("run_command", "/usr/bin/grep"), ("run_command", "/usr/bin/cat"), ("run_command", "/usr/bin/sleep"),
            ("run_long_command", "/usr/bin/sleep"), ("process_stop", None),
        ])
        self.assertEqual(calls[0][1]["args"][-1], "/proc/self/status")
        self.assertEqual(calls[1][1]["args"], ["/proc/self/cgroup"])
        self.assertEqual(calls[2][1]["timeoutMs"], 1000)
        self.assertEqual(calls[-1][1], {"id": "yesko-p-fixture"})

    def test_native_program_fixture_needs_the_same_manager_inheritable_mask(self):
        fixture = status(1000, 1001, 0, 0x1ffffffffff, CapInh="0000000800000000")
        call, calls = self.fake_mcp(owner_status=fixture)
        with patch.object(smoke, "read_owner_manager_inheritable", return_value=0x800000000):
            smoke.check_owner_commands(call, 1000, 1001)
        self.assertEqual(len(calls), 5)
        call, calls = self.fake_mcp(owner_status=fixture)
        with patch.object(smoke, "read_owner_manager_inheritable", return_value=0), self.assertRaises(ValueError):
            smoke.check_owner_commands(call, 1000, 1001)
        self.assertEqual(len(calls), 1)

    def test_native_program_fixture_rejects_wrong_identity_or_unconfirmed_cancellation(self):
        for settings, expected_calls in (({"owner_status": status(0, 0, 0, 0xff)}, 1),
                                         ({"owner_status": status(1000, 1001, 1, 0xff)}, 1),
                                         ({"manager": False}, 2),
                                         ({"timed_out": False}, 3), ({"pending": True}, 3), ({"stopped": False}, 5)):
            with self.subTest(settings=settings):
                call, calls = self.fake_mcp(**settings)
                with patch.object(smoke, "read_owner_manager_inheritable", return_value=0), self.assertRaises(ValueError):
                    smoke.check_owner_commands(call, 1000, 1001)
                self.assertEqual(len(calls), expected_calls)


if __name__ == "__main__":
    unittest.main()
