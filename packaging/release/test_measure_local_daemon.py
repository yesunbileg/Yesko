"""Hermetic receipt/profile tests. Never launch Yesko or open a socket."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

SCRIPT = Path(__file__).resolve().parents[1] / "docs" / "measure_local_daemon.py"
SPEC = importlib.util.spec_from_file_location("yesko_bench", SCRIPT)
bench = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bench)

PRE_DESKTOP_INPUT = (
    "app_launch", "app_list", "capture_screenshot", "desktop_snapshot",
    "desktop_ui", "desktop_ui_action", "desktop_wait", "desktop_zoom", "window_action",
)
PRE_PRIVATE_APP = tuple(sorted((*PRE_DESKTOP_INPUT, "desktop_click", "desktop_drag", "desktop_keyboard")))
CURRENT = tuple(sorted((*PRE_PRIVATE_APP, "Blender", "Messenger")))
PRE_DESKTOP_CONTROLS = ("capture_screenshot", "desktop_snapshot", "desktop_zoom", "window_action")
PRE_ZOOM = ("capture_screenshot", "desktop_snapshot", "window_action")
SHA_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def client_with_catalog(names):
    client = bench.Mcp(None)
    client.request = Mock(side_effect=[
        {"protocolVersion": "2025-06-18"},
        {"tools": [{"name": name} for name in names]},
    ])
    client.send = Mock()
    return client


class BenchmarkReceipt(unittest.TestCase):
    def test_current_profile_requires_all_fourteen_and_no_extras_or_duplicates(self):
        for catalog in [PRE_ZOOM, PRE_DESKTOP_CONTROLS, PRE_DESKTOP_INPUT, PRE_PRIVATE_APP, CURRENT + ("run_command",),
                        CURRENT + ("desktop_snapshot",)]:
            with self.subTest(catalog=catalog):
                with self.assertRaisesRegex(RuntimeError, "profile"):
                    client_with_catalog(catalog).setup()
        self.assertEqual(client_with_catalog(CURRENT[::-1]).setup(), list(CURRENT))

    def test_only_a_different_build_can_use_a_known_historical_baseline(self):
        self.assertTrue(hasattr(bench, "PRE_ZOOM_PROFILE"),
                        "historical pre-zoom baseline must be explicitly recognized")
        self.assertEqual(getattr(bench, "PRE_DESKTOP_INPUT_PROFILE", None), frozenset(PRE_DESKTOP_INPUT))
        profiles = (bench.LOCAL_PROFILE, bench.PRE_PRIVATE_APP_PROFILE, bench.PRE_DESKTOP_INPUT_PROFILE,
                    bench.PRE_DESKTOP_CONTROLS_PROFILE, bench.PRE_ZOOM_PROFILE)
        self.assertEqual(client_with_catalog(PRE_PRIVATE_APP).setup(profiles), list(PRE_PRIVATE_APP))
        self.assertEqual(client_with_catalog(PRE_DESKTOP_INPUT).setup(profiles), list(PRE_DESKTOP_INPUT))
        self.assertEqual(client_with_catalog(PRE_DESKTOP_CONTROLS).setup(profiles), list(PRE_DESKTOP_CONTROLS))
        self.assertEqual(client_with_catalog(PRE_ZOOM).setup(profiles), list(PRE_ZOOM))
        with self.assertRaisesRegex(RuntimeError, "profile"):
            client_with_catalog(PRE_ZOOM + ("run_command",)).setup(profiles)

    def test_receipt_hashes_exact_bytes_and_binds_to_executable_identity(self):
        self.assertTrue(hasattr(bench, "snapshot_executable"),
                        "release receipt must hash the exact executable bytes")
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            binary = directory / "Yesko"
            suffix = directory / "proc-exe"
            binary.write_bytes(b"abc")
            suffix.symlink_to(binary)
            recorded = bench.snapshot_executable(binary)
            self.assertEqual(recorded.public(), {"sha256": SHA_ABC, "size_bytes": 3})
            bench.verify_executable(suffix, recorded)
            other = directory / "other"
            other.write_bytes(b"abc")
            suffix.unlink()
            suffix.symlink_to(other)
            with self.assertRaisesRegex(RuntimeError, "does not match"):
                bench.verify_executable(suffix, recorded)

    def test_baseline_classes_do_not_confuse_byte_identical_with_pinned_historical(self):
        self.assertTrue(hasattr(bench, "baseline_kind"),
                        "release receipt must distinguish comparison kinds")
        self.assertEqual(bench.baseline_kind(SHA_ABC, None, None), "not_provided")
        self.assertEqual(bench.baseline_kind(SHA_ABC, SHA_ABC, None), "same_build_inline")
        other = "0" * 64
        self.assertEqual(bench.baseline_kind(SHA_ABC, other, None),
                         "different_build_unpinned_inline")
        self.assertEqual(bench.baseline_kind(SHA_ABC, other, other),
                         "historical_pinned_inline")
        with self.assertRaisesRegex(RuntimeError, "SHA-256"):
            bench.baseline_kind(SHA_ABC, other, SHA_ABC)

    def test_only_same_build_delta_can_evaluate_the_transport_threshold(self):
        self.assertTrue(hasattr(bench, "ipc_goal"),
                        "a historical delta must not prove transport overhead")
        faster = [0.50] * 19 + [8.00]
        slower = [2.00] * 20
        self.assertIs(bench.ipc_goal("same_build_inline", faster), True)
        self.assertIs(bench.ipc_goal("same_build_inline", slower), False)
        self.assertIsNone(bench.ipc_goal("historical_pinned_inline", faster))
        self.assertIsNone(bench.ipc_goal("different_build_unpinned_inline", faster))
        self.assertIsNone(bench.ipc_goal("not_provided", []))

    def test_pss_is_optional_and_not_confused_with_rss_or_dirty_pss(self):
        self.assertTrue(hasattr(bench, "memory_mib"),
                        "receipt must collect PSS when Linux exposes it")
        with tempfile.TemporaryDirectory() as directory:
            memory = Path(directory) / "smaps_rollup"
            self.assertIsNone(bench.memory_mib(memory, "Pss"))
            memory.write_text("Rss: 2048 kB\nPss_Dirty: 256 kB\nPss: 1536 kB\n")
            self.assertEqual(bench.memory_mib(memory, "Pss"), 1.5)
            self.assertEqual(bench.memory_mib(memory, "Rss"), 2.0)
            self.assertIsNone(bench.memory_mib(memory, "VmRSS"))


if __name__ == "__main__":
    unittest.main()
