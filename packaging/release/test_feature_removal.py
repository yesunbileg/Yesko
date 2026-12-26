"""Release acceptance for permanently removed features. Checks only the repository checkout."""
import tomllib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class RemovedFeatures(unittest.TestCase):
    def test_sqlite_is_absent_from_lock_and_workspace(self):
        with (ROOT / "Cargo.lock").open("rb") as file:
            packages = tomllib.load(file)["package"]
        forbidden = {"rusqlite", "libsqlite3-sys", "sqlite-wasm-rs", "rsqlite-vfs"}
        self.assertFalse(forbidden.intersection(p["name"] for p in packages))
        with (ROOT / "Cargo.toml").open("rb") as file:
            workspace = tomllib.load(file)
        self.assertNotIn("crates/yesko-state", workspace["workspace"]["members"])
        self.assertNotIn("rusqlite", workspace["workspace"]["dependencies"])

    def test_removed_modules_are_not_shipped(self):
        for path in (
            "crates/yesko-state",
            "crates/yesko-daemon/src/authorized.rs",
            "crates/yesko-daemon/src/omni_legacy.rs",
            "crates/yesko-tui/src/native_dashboard.rs",
            "crates/yesko-core/src/integrations/chatgpt_lifecycle.rs",
            "crates/yesko-core/src/integrations/chatgpt_supported.rs",
            "crates/yesko-core/src/integrations/controller.rs",
            "crates/yesko-core/src/integrations/statussa.rs",
            "crates/yesko-core/src/integrations/codex_usage.rs",
            "crates/yesko-core/src/platform/system_metrics.rs",
        ):
            self.assertFalse((ROOT / path).exists(), path)


class SharedBuildCoordinator(unittest.TestCase):
    """Static acceptance for build coordination, not a GitHub queue proof."""

    def test_rust_and_android_workflows_share_one_non_cancelling_group(self):
        workflows = [
            ROOT / ".github/workflows/rust.yml",
            ROOT / ".github/workflows/android-mcp.yml",
        ]
        for path in workflows:
            contents = path.read_text(encoding="utf-8")
            self.assertEqual(contents.count("group: yesko-rust-build-global"), 1, path)
            self.assertEqual(contents.count("cancel-in-progress: false"), 1, path)
            self.assertNotIn("cancel-in-progress: true", contents, path)

    def test_android_release_build_waits_for_protocol_tests(self):
        contents = (ROOT / ".github/workflows/android-mcp.yml").read_text(
            encoding="utf-8"
        )
        release = contents.split("  android-aarch64:", 1)[1]
        self.assertIn("    needs: [linux-tests]", release.split("    steps:", 1)[0])

    def test_deleted_status_scope_cannot_create_a_web_gateway(self):
        for path in [
            "crates/yesko-daemon/src/remote_http.rs",
            "crates/yesko-daemon/src/remote_oauth.rs",
            "crates/yesko-daemon/src/http_policy.rs",
        ]:
            source = (ROOT / path).read_text(encoding="utf-8")
            self.assertNotIn('"ud:status"', source, path)


if __name__ == "__main__":
    unittest.main()
