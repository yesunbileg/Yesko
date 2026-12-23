"""Offline tests for the distinct ordinary worker and hardened supervisor."""

import importlib.util
import json
from pathlib import Path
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
                preflight.proc_identity(Path(tmp), 1000, 1001, role="owner")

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
                    )

    def test_missing_duplicate_or_root_identity_is_not_admitted(self):
        fixture = status(1000, 1000, 0, 0xff)
        for text in (
            fixture + "Uid: 1000 1000 1000 1000\n",
            "\n".join(line for line in fixture.splitlines() if not line.startswith("CapPrm:")),
            status(0, 1000, 0, 0xff),
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                preflight.validate_proc_identity(text.splitlines(), 1000, 1000, role="owner")
        with self.assertRaises(ValueError):
            preflight.validate_proc_identity(status(0, 0, 0, 0xff).splitlines(), 0, 0, role="owner")

    def test_owner_bound_lacking_either_uid_gid_capability_fails_closed(self):
        for bound in (0, 1, 0x40, 0x80, 0x10003f):
            with self.subTest(bound=bound), self.assertRaises(ValueError):
                preflight.validate_proc_identity(status(1000, 1001, 0, bound).splitlines(), 1000, 1001, role="owner")

    @staticmethod
    def fake_mcp(owner_status=None, timed_out=True, stopped=True, pending=False):
        calls = []
        results = {
            "run_command": [
                {"code": 0, "stdout": owner_status if owner_status is not None else status(1000, 1001, 0, 0xff)},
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
        smoke.check_owner_commands(call, 1000, 1001)
        self.assertEqual([(name, args.get("command")) for name, args in calls], [
            ("run_command", "/usr/bin/grep"), ("run_command", "/usr/bin/sleep"),
            ("run_long_command", "/usr/bin/sleep"), ("process_stop", None),
        ])
        self.assertEqual(calls[0][1]["args"][-1], "/proc/self/status")
        self.assertEqual(calls[1][1]["timeoutMs"], 1000)
        self.assertEqual(calls[-1][1], {"id": "yesko-p-fixture"})

    def test_native_program_fixture_rejects_wrong_identity_or_unconfirmed_cancellation(self):
        for settings, expected_calls in (({"owner_status": status(0, 0, 0, 0xff)}, 1),
                                         ({"owner_status": status(1000, 1001, 1, 0xff)}, 1),
                                         ({"timed_out": False}, 2), ({"pending": True}, 2), ({"stopped": False}, 4)):
            with self.subTest(settings=settings):
                call, calls = self.fake_mcp(**settings)
                with self.assertRaises(ValueError):
                    smoke.check_owner_commands(call, 1000, 1001)
                self.assertEqual(len(calls), expected_calls)


if __name__ == "__main__":
    unittest.main()
