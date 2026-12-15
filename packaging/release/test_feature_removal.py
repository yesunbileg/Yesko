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
            "crates/yesko-mcp/src/authorized.rs",
            "crates/yesko-mcp/src/omni_legacy.rs",
            "crates/yesko-cli/src/native_dashboard.rs",
            "crates/yesko-integrations/src/chatgpt_lifecycle.rs",
            "crates/yesko-integrations/src/chatgpt_supported.rs",
            "crates/yesko-integrations/src/controller.rs",
            "crates/yesko-integrations/src/statussa.rs",
            "crates/yesko-integrations/src/codex_usage.rs",
            "crates/yesko-platform/src/system_metrics.rs",
        ):
            self.assertFalse((ROOT / path).exists(), path)


if __name__ == "__main__":
    unittest.main()
