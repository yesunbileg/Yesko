"""Source-only acceptance tests: the local build gate never starts concurrent heavy work."""
import fcntl
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "build_coordinator.py"
SPEC = importlib.util.spec_from_file_location("yesko_build_coordinator", SCRIPT)
coordinator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(coordinator)


class LocalBuildCoordinatorTests(unittest.TestCase):
    def test_detects_external_rustc_and_cargo_build_but_not_cargo_fmt(self):
        with tempfile.TemporaryDirectory() as temp:
            proc = Path(temp)
            for number, command, arguments in [
                (4400001, "rustc", b"/bin/rustc\x00--crate-name\x00"),
                (4400002, "cargo", b"/bin/cargo\x00build\x00--release\x00"),
                (4400003, "cargo", b"/bin/cargo\x00fmt\x00--all\x00"),
            ]:
                folder = proc / str(number)
                folder.mkdir()
                (folder / "comm").write_text(command)
                (folder / "cmdline").write_bytes(arguments)
            self.assertEqual(
                sorted(coordinator.active_other_rust_jobs(proc)),
                [(4400001, "rustc"), (4400002, "cargo")],
            )

    def test_external_build_refuses_new_command(self):
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(coordinator, "LOCK", Path(temp) / "coordinator.lock"), \
             patch.object(coordinator, "active_other_rust_jobs", return_value=[(444, "rustc")]), \
             patch.object(coordinator.subprocess, "call") as launch:
            self.assertEqual(coordinator.main(["--", "/usr/bin/true"]), 75)
            launch.assert_not_called()

    def test_lock_is_nonblocking_and_rejects_second_coordinator(self):
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(coordinator, "LOCK", Path(temp) / "coordinator.lock"), \
             patch.object(coordinator.subprocess, "call") as launch:
            fd = os.open(coordinator.LOCK, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertEqual(coordinator.main(["--", "/usr/bin/true"]), 75)
            finally:
                os.close(fd)
            launch.assert_not_called()

    def test_idle_can_run_exact_command_under_lock(self):
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(coordinator, "LOCK", Path(temp) / "coordinator.lock"), \
             patch.object(coordinator, "active_other_rust_jobs", return_value=[]), \
             patch.object(coordinator.subprocess, "call", return_value=0) as launch:
            self.assertEqual(coordinator.main(["--", "cargo", "test", "--offline"]), 0)
            launch.assert_called_once_with(["cargo", "test", "--offline"])

    def test_uses_preexisting_shared_worker_build_lock(self):
        self.assertEqual(
            str(coordinator.LOCK), "/tmp/yesko-rust-merged-build.lock"
        )

    def test_missing_command_is_rejected(self):
        self.assertEqual(coordinator.main([]), 2)


if __name__ == "__main__":
    unittest.main()
