"""Managed release receipts and selection, entirely inside private fixtures."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import candidate as c
import managed_release as release


class ManagedReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.store = self.base / "store"
        self.store.mkdir(mode=0o700)

    def fixture(self, version, *, profile="release", daemon=True):
        build = self.base / f"target-{version}"
        build.mkdir()
        binaries = {}
        for name in c.candidate_bins(daemon, daemon):
            path = build / name
            path.write_text(f"synthetic fixture {name} {version}")
            path.chmod(0o755)
            binaries[name] = path
        source = self.repo / "Cargo.toml"
        source.write_text(f"synthetic source {version}")
        files = {"source/Cargo.toml": {"mode": 0o644, "size": source.stat().st_size,
                                       "sha256": c.file_hash(source)}}
        archive = self.base / f"{version}.tar"
        with patch.object(c, "source_snapshot", return_value=(version, files)), \
             patch.object(c, "build_executables", return_value=binaries):
            c.package(self.repo, build, archive, profile, daemon, include_daemon=daemon)
        return archive, c.file_hash(archive)

    def stage(self, version):
        archive, sha = self.fixture(version)
        result = release.stage(archive, sha, self.store)
        self.assertEqual(result["archive_sha256"], sha)
        self.assertEqual(result["revision"], version)
        self.assertEqual(result["bin_dir"], str(self.store / sha / "bin"))
        self.assertFalse(result["service_changed"])
        return sha

    def test_staging_never_selects_and_installs_one_executable(self):
        sha = self.stage("A")
        self.assertEqual(list(self.store.iterdir()), [self.store / sha])
        self.assertFalse((self.store / "current").is_symlink())
        folder = self.store / sha / "bin"
        self.assertEqual({p.name for p in folder.iterdir() if not p.is_symlink()}, {"Yesko"})
        for alias in release.ALIASES:
            self.assertEqual((folder / alias).readlink(), Path("Yesko"))
        self.assertFalse((self.store / sha / "source").exists())

    def test_one_selection_pointer_keeps_stable_launchers_together_and_rolls_back(self):
        first, second = self.stage("A"), self.stage("B")
        launchers = self.base / "launchers"
        launchers.mkdir()
        for name in ("Yesko", "yeskod"):
            (launchers / name).symlink_to(self.store / "current" / "bin" / name)

        def assert_launchers(sha):
            cli = (launchers / "Yesko").resolve(strict=True)
            daemon = (launchers / "yeskod").resolve(strict=True)
            self.assertEqual(cli.parent, self.store / sha / "bin")
            self.assertEqual(daemon, cli)
            self.assertEqual(Path((self.store / "current").readlink()), Path(sha))

        selected = release.select(first, self.store)
        self.assertIsNone(selected["previous_sha256"])
        self.assertFalse(selected["service_changed"])
        assert_launchers(first)
        self.assertEqual(release.select(second, self.store)["previous_sha256"], first)
        assert_launchers(second)
        self.assertEqual(release.select(first, self.store)["previous_sha256"], second)
        assert_launchers(first)
        self.assertTrue((self.store / second).is_dir())

    def test_bad_hash_incomplete_or_debug_archive_never_publishes(self):
        archive, _ = self.fixture("A")
        with self.assertRaisesRegex(ValueError, "archive SHA256"):
            release.stage(archive, "0" * 64, self.store)
        archive, sha = self.fixture("debug", profile="debug")
        with self.assertRaisesRegex(ValueError, "schema 2 or 3 release"):
            release.stage(archive, sha, self.store)
        self.assertEqual(list(self.store.iterdir()), [])

    def test_existing_stage_is_preserved_and_missing_executable_does_not_switch(self):
        first = self.stage("A")
        release.select(first, self.store)
        archive, second = self.fixture("B")
        release.stage(archive, second, self.store)
        worker = self.store / second / "bin" / "Yesko"
        worker.unlink()
        with self.assertRaisesRegex(ValueError, "already staged"):
            release.stage(archive, second, self.store)
        with self.assertRaisesRegex(ValueError, "inventory"):
            release.select(second, self.store)
        self.assertFalse(worker.exists())
        self.assertEqual((self.store / "current").readlink(), Path(first))

    def test_selection_rejects_redirected_worker_alias(self):
        sha = self.stage("redirect")
        link = self.store / sha / "bin" / "yesko-image-worker"
        link.unlink()
        link.symlink_to("/bin/true")
        with self.assertRaisesRegex(ValueError, "alias"):
            release.select(sha, self.store)
        self.assertFalse((self.store / "current").is_symlink())

    def test_selection_preserves_rollback_to_legacy_daemon_inventory(self):
        current = self.stage("new")
        release.select(current, self.store)
        sha = "e" * 64
        directory = self.store / sha
        directory.mkdir(mode=0o700)
        binaries = directory / "bin"
        binaries.mkdir(mode=0o700)
        hashes = {}
        for name in c.LEGACY_DAEMON:
            path = binaries / name
            path.write_text(name)
            path.chmod(0o755)
            hashes[name] = c.file_hash(path)
        receipt = directory / release.RECEIPT
        receipt.write_bytes(c.canonical({"archive_sha256": sha, "executables": hashes}))
        receipt.chmod(0o600)
        self.assertEqual(release.select(sha, self.store)["previous_sha256"], current)
        self.assertEqual(release.select(current, self.store)["previous_sha256"], sha)

    def test_selection_rechecks_same_size_contents(self):
        first = self.stage("A")
        release.select(first, self.store)
        second = self.stage("B")
        cli = self.store / second / "bin" / "Yesko"
        data = cli.read_bytes()
        cli.write_bytes(data[:-1] + b"C")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            release.select(second, self.store)
        self.assertEqual((self.store / "current").readlink(), Path(first))

    def test_rollback_recovers_when_current_release_becomes_unusable(self):
        first, second = self.stage("A"), self.stage("B")
        release.select(first, self.store)
        release.select(second, self.store)
        (self.store / second / "bin" / "Yesko").unlink()
        self.assertEqual(release.select(first, self.store)["previous_sha256"], second)
        self.assertEqual((self.store / "current").readlink(), Path(first))
        self.assertTrue((self.store / second).is_dir())

    def test_refuses_non_private_store_and_does_not_replace_foreign_current(self):
        sha = self.stage("A")
        current = self.store / "current"
        current.write_text("existing unmanaged file")
        with self.assertRaisesRegex(ValueError, "unmanaged current"):
            release.select(sha, self.store)
        self.assertEqual(current.read_text(), "existing unmanaged file")
        self.store.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "owner-private"):
            release.select(sha, self.store)
        self.store.chmod(0o700)
        alias = self.base / "store-alias"
        alias.symlink_to(self.store)
        with self.assertRaisesRegex(ValueError, "canonical"):
            release.select(sha, alias)

    def test_selection_io_failure_keeps_the_previous_pointer_and_cleans_up(self):
        first, second = self.stage("A"), self.stage("B")
        release.select(first, self.store)
        with patch.object(release.os, "replace", side_effect=OSError("synthetic failure")):
            with self.assertRaisesRegex(OSError, "synthetic failure"):
                release.select(second, self.store)
        self.assertEqual((self.store / "current").readlink(), Path(first))
        self.assertEqual({p.name for p in self.store.iterdir()}, {first, second, "current"})


if __name__ == "__main__":
    unittest.main()
