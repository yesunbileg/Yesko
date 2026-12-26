import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

import candidate as c


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        (self.repo / "Cargo.toml").write_text("fixture")
        self.target = self.base / "target"
        (self.target / "debug").mkdir(parents=True)
        for name in c.BINS:
            p = self.target / "debug" / name
            p.write_text("fixture " + name)
            p.chmod(0o755)
        p = self.repo / "Cargo.toml"
        self.sources = {"source/Cargo.toml": {"sha256": c.file_hash(p),
                                            "size": p.stat().st_size, "mode": 0o644}}

    def make(self, name="candidate.tar", profile="debug", include_web=False, *, include_daemon=False):
        archive = self.base / name
        names = c.BINS + (c.WEB_BINS if include_web else ()) + ((c.DAEMON_BIN,) if include_daemon else ())
        folder = self.target / profile
        folder.mkdir(exist_ok=True)
        for n in names:
            path = folder / n
            path.write_text("fixture " + n)
            path.chmod(0o755)
        with patch.object(c, "source_snapshot", return_value=("fixture-revision", self.sources)), \
             patch.object(c, "build_executables", return_value={n: folder / n for n in names}) as build:
            m = c.package(self.repo, self.target, archive, profile, include_web, include_daemon=include_daemon)
            build.assert_called_once_with(self.repo, self.target, profile, include_web,
                                          include_daemon=include_daemon, build_timeout_secs=None,
                                          cargo=None)
        return archive, m

    @staticmethod
    def fixture_details(gate):
        if gate == "warm_catalog":
            return {"samples": 20, "p50_ms": 1, "p95_ms": 2,
                    "scope": "Local stdio tools/list"}
        return {"command": c.LOCAL_COMMANDS[gate], "exit": 0,
                "client_version": "synthetic fixture", "output": " ".join(c.LOCAL_MARKERS[gate])}

    def commit_fixture(self):
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        subprocess.run(["git", "add", "-f", "."], cwd=self.repo, check=True)
        subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                        "commit", "--no-gpg-sign", "-qm", "fixture"], cwd=self.repo, check=True)

    def test_snapshot_includes_standalone_android_sources(self):
        expected = {}
        for name in ("Cargo.toml", "Cargo.lock", "README.md", "src/main.rs"):
            rel = "android/yesko-mcp/" + name
            path = self.repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            data = ("fixture " + name).encode()
            path.write_bytes(data)
            expected["source/" + rel] = hashlib.sha256(data).hexdigest()
        self.commit_fixture()
        _, files = c.source_snapshot(self.repo)
        for path, sha in expected.items():
            self.assertEqual(files[path]["sha256"], sha)

    def test_snapshot_includes_audit_and_rejects_unknown_root_file(self):
        audit = self.repo / "AUDIT.md"
        audit.write_text("# Synthetic audit fixture\\n")
        self.commit_fixture()
        _, files = c.source_snapshot(self.repo)
        self.assertIn("source/AUDIT.md", files)
        self.assertEqual(files["source/AUDIT.md"]["sha256"], c.file_hash(audit))
        unapproved = self.repo / "unapproved.md"
        unapproved.write_text("not an allowlisted source")
        with self.assertRaisesRegex(ValueError, "unexpected source path"):
            c.source_snapshot(self.repo)

    def test_snapshot_only_includes_documented_assets(self):
        docs = self.repo / "docs"
        (docs / "images").mkdir(parents=True)
        for name in ("README-full.md", "images/yesko-dashboard.png",
                     "images/yesko-developer-tools.png"):
            (docs / name).write_bytes(b"fixture")
        self.commit_fixture()
        _, files = c.source_snapshot(self.repo)
        for path in docs.rglob("*"):
            if path.is_file():
                self.assertIn("source/" + path.relative_to(self.repo).as_posix(), files)
        (docs / "images/private.png").write_bytes(b"private")
        with self.assertRaisesRegex(ValueError, "unexpected source path"):
            c.source_snapshot(self.repo)

    def test_snapshot_rejects_unexpected_android_paths(self):
        self.commit_fixture()
        for name in ("android/other/Cargo.toml", "android/yesko-mcp/notes.txt",
                     "android/yesko-mcp/src/other.rs"):
            with self.subTest(path=name):
                path = self.repo / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("not a release input")
                with self.assertRaisesRegex(ValueError, "unexpected source path"):
                    c.source_snapshot(self.repo)
                path.unlink()

    def test_snapshot_rejects_android_source_symlink(self):
        path = self.repo / "android/yesko-mcp/Cargo.toml"
        path.parent.mkdir(parents=True)
        path.symlink_to("../../Cargo.toml")
        self.commit_fixture()
        with self.assertRaisesRegex(ValueError, "unsupported source symlink"):
            c.source_snapshot(self.repo)

    def test_deterministic_bytes_and_pinned_hash(self):
        a, m = self.make()
        b, _ = self.make("second.tar")
        self.assertEqual(c.file_hash(a), c.file_hash(b))
        self.assertEqual(c.verify_archive(a, c.file_hash(a), self.base / "extract"), m)
        with self.assertRaises(ValueError):
            c.verify_archive(a, "0"*64, self.base / "wrong")

    def test_rejects_tampered_member_and_duplicate(self):
        a, _ = self.make()
        with tarfile.open(a) as tar:
            position = tar.getmember("bin/Yesko").offset_data
        with a.open("r+b") as f:
            f.seek(position)
            f.write(b"X")
        with self.assertRaisesRegex(ValueError, "member digest"):
            c.unpack(a, self.base / "tampered")
        b, _ = self.make("duplicate.tar")
        with tarfile.open(b, "a") as tar:
            tar.addfile(c.info("bin/Yesko", 1, 0o755), io.BytesIO(b"x"))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            c.unpack(b, self.base / "duplicate")

    def test_no_overwrite_and_source_change(self):
        a, _ = self.make()
        with self.assertRaises(FileExistsError):
            c.package(self.repo, self.target, a)
        with patch.object(c, "source_snapshot", side_effect=[("old", self.sources), ("new", self.sources)]), \
             patch.object(c, "build_executables", return_value={n: self.target / "debug" / n for n in c.BINS}):
            with self.assertRaisesRegex(ValueError, "source changed"):
                c.package(self.repo, self.target, self.base / "changed.tar")

    def test_external_gates_fail_closed_and_bind_candidate(self):
        a, m = self.make()
        sha = c.file_hash(a)
        receipts = self.base / "receipts"
        receipts.mkdir()
        m["build_profile"] = "release"
        for name in c.WEB_BINS:
            m["files"]["bin/" + name] = {"sha256": "a"*64, "size": 1, "mode": 0o755}
        binding = c.binding(m, sha)
        def write(gate, **extra):
            (receipts / (gate + ".json")).write_bytes(c.canonical({
                "gate": gate, "status": "pass", "binding": binding, **extra}))
        for gate in c.LOCAL:
            write(gate, details=self.fixture_details(gate))
        result = c.readiness(m, sha, receipts)
        self.assertEqual(result["missing_or_invalid_gates"], ["web_e2e", "security"])
        self.assertFalse(result["ready_for_review"])
        for gate in ("web_e2e", "security"):
            e = receipts / (gate + ".evidence")
            e.write_bytes(b"synthetic test only")
            write(gate, evidence_sha256=c.file_hash(e))
        self.assertTrue(c.readiness(m, sha, receipts)["ready_for_review"])
        self.assertFalse(c.readiness(m, sha, receipts)["production_approved"])
        (receipts / "security.evidence").write_bytes(b"tampered")
        self.assertFalse(c.readiness(m, sha, receipts)["ready_for_review"])
        self.assertFalse(c.readiness(m, "f"*64, receipts)["ready_for_review"])

    def test_production_profile_and_gateway_required(self):
        a, m = self.make()
        sha = c.file_hash(a)
        receipts = self.base / "receipts"
        receipts.mkdir()
        def fill():
            for gate in c.REQUIRED:
                row = {"gate": gate, "status": "pass", "binding": c.binding(m, sha),
                       "details": self.fixture_details(gate) if gate in c.LOCAL else {}}
                if gate not in c.LOCAL:
                    e = receipts / (gate + ".evidence")
                    e.write_bytes(b"fixture evidence")
                    row["evidence_sha256"] = c.file_hash(e)
                (receipts / (gate + ".json")).write_bytes(c.canonical(row))
        fill()
        self.assertFalse(c.readiness(m, sha, receipts)["ready_for_review"])
        m["build_profile"] = "release"
        fill()
        self.assertFalse(c.readiness(m, sha, receipts)["ready_for_review"])
        for name in c.WEB_BINS:
            m["files"]["bin/" + name] = {"sha256": "a"*64, "size": 1, "mode": 0o755}
        fill()
        self.assertTrue(c.readiness(m, sha, receipts)["ready_for_review"])
        self.assertFalse(c.readiness(m, sha, receipts)["production_approved"])
        stale = receipts / "security.json"
        row = json.loads(stale.read_text())
        row["binding"]["executables"]["yesko-web"] = "b"*64
        stale.write_bytes(c.canonical(row))
        self.assertFalse(c.readiness(m, sha, receipts)["ready_for_review"])

    def test_release_archive_preserves_gateway_and_hash(self):
        a, m = self.make("release.tar", "release", True)
        self.assertEqual(m["build_profile"], "release")
        self.assertEqual(set(c.binding(m, c.file_hash(a))["executables"]), set(c.BINS) | set(c.WEB_BINS))
        self.assertEqual(c.verify_archive(a, c.file_hash(a), self.base / "unpacked"), m)
        self.assertEqual(c.file_hash(self.base / "unpacked/bin/yesko-web"),
                         m["files"]["bin/yesko-web"]["sha256"])

    def test_daemon_archive_requires_web_and_bound_cohost_evidence(self):
        # Opt-in changes inventory and receipt rules; schema 1 stays valid.
        old, m0 = self.make("legacy.tar", "release", True)
        self.assertEqual(m0["schema"], 1)
        self.assertNotIn("bin/yeskod", m0["files"])
        self.assertEqual(c.verify_archive(old, c.file_hash(old), self.base / "legacy"), m0)
        with self.assertRaisesRegex(ValueError, "requires --include-web"):
            c.package(self.repo, self.target, self.base / "invalid.tar", include_daemon=True)
        archive, m = self.make("daemon.tar", "release", True, include_daemon=True)
        sha = c.file_hash(archive)
        self.assertEqual(m["schema"], 2)
        self.assertEqual(c.verify_archive(archive, sha, self.base / "daemon"), m)
        self.assertEqual(c.binding(m, sha)["executables"]["yeskod"],
                         c.file_hash(self.base / "daemon/bin/yeskod"))
        receipts = self.base / "daemon-receipts"
        receipts.mkdir()
        def write(gate):
            r = {"gate": gate, "status": "pass", "binding": c.binding(m, sha)}
            if gate in c.LOCAL:
                r["details"] = self.fixture_details(gate)
            else:
                e = receipts / (gate + ".evidence")
                e.write_bytes(b"synthetic fixture")
                r["evidence_sha256"] = c.file_hash(e)
            (receipts / (gate + ".json")).write_bytes(c.canonical(r))
        for gate in c.REQUIRED:
            write(gate)
        self.assertEqual(c.readiness(m, sha, receipts)["missing_or_invalid_gates"], [c.DAEMON_GATE])
        write(c.DAEMON_GATE)
        self.assertTrue(c.readiness(m, sha, receipts)["ready_for_review"])
        self.assertFalse(c.readiness(m, sha, receipts)["production_approved"])
        (receipts / (c.DAEMON_GATE + ".evidence")).write_bytes(b"tampered")
        self.assertEqual(c.readiness(m, sha, receipts)["missing_or_invalid_gates"], [c.DAEMON_GATE])

    def test_release_build_uses_a_longer_budget_without_changing_debug(self):
        for profile, expected in (("release", 600), ("debug", 90)):
            with self.subTest(profile=profile), patch.object(c, "command", return_value="") as run:
                with self.assertRaisesRegex(ValueError, "missing requested Cargo artifacts"):
                    c.build_executables(self.repo, self.target, profile, False)
                self.assertEqual(run.call_args.args[3], expected)

    def test_explicit_cargo_is_used_for_metadata_and_build_without_resolving_shim(self):
        binary = self.target / "fixture-rustup"
        binary.write_text("synthetic toolchain executable")
        binary.chmod(0o755)
        cargo = self.target / "cargo"
        cargo.symlink_to(binary.name)
        names = c.candidate_bins(True, True)
        for name in names:
            path = self.target / "debug" / name
            path.write_text(name)
            path.chmod(0o755)
        meta = json.dumps({"workspace_members": ["fixture"], "packages": [{
            "id": "fixture", "name": "yesko-daemon", "targets": [
                {"name": name, "kind": ["bin"]} for name in (c.WEB_BIN, c.DAEMON_BIN)
            ],
        }]})
        artifacts = "\n".join(json.dumps({
            "reason": "compiler-artifact", "target": {"name": name, "kind": ["bin"]},
            "executable": str(self.target / "debug" / name),
        }) for name in names)
        with patch.object(c, "command", side_effect=[meta, artifacts]) as run:
            built = c.build_executables(self.repo, self.target, "debug", True,
                                        include_daemon=True, cargo=cargo)
        self.assertEqual(set(built), set(names))
        self.assertEqual([args[0][:2] for args, _ in run.call_args_list],
                         [[str(cargo), "metadata"], [str(cargo), "build"]])

    def test_explicit_cargo_must_be_an_absolute_executable(self):
        for bad in (Path("cargo"), self.target / "missing", self.target,
                    self.repo / "Cargo.toml"):
            with self.subTest(cargo=bad), patch.object(c, "command") as run:
                with self.assertRaisesRegex(ValueError, "Cargo must be an absolute executable"):
                    c.build_executables(self.repo, self.target, "debug", False, cargo=bad)
                run.assert_not_called()

    def test_package_forwards_explicit_cargo_to_builder(self):
        cargo = self.base / "my-toolchain/bin/cargo"
        output = self.base / "candidate.tar"
        bins = {n: self.target / "debug" / n for n in c.BINS}
        with patch.object(c, "build_executables", return_value=bins) as build, \
             patch.object(c, "source_snapshot", return_value=("fixture-revision", self.sources)):
            c.package(self.repo, self.target, output, cargo=cargo)
        self.assertEqual(build.call_args.kwargs["cargo"], cargo)

    def test_cargo_build_budget_override_is_bounded(self):
        with patch.object(c, "command", return_value="") as run:
            with self.assertRaisesRegex(ValueError, "missing requested Cargo artifacts"):
                c.build_executables(self.repo, self.target, "release", False, build_timeout_secs=1800)
            self.assertEqual(run.call_args.args[3], 1800)
        for seconds in (0, 1801, True):
            with self.subTest(seconds=seconds), patch.object(c, "command") as run:
                with self.assertRaisesRegex(ValueError, "between 1 and 1800 seconds"):
                    c.build_executables(self.repo, self.target, "release", False, build_timeout_secs=seconds)
                run.assert_not_called()

    def test_cargo_deadline_stops_the_spawned_worker(self):
        program = (
            "import subprocess, sys, time\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(6)'], "
            "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            "print(child.pid, flush=True)\n"
            "time.sleep(6)\n"
        )
        with self.assertRaises(subprocess.TimeoutExpired) as caught:
            c.command([sys.executable, "-c", program], self.repo, timeout=2, scoped_cargo=True)
        pid = int(caught.exception.stdout.strip())
        def state():
            try:
                return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
            except (FileNotFoundError, ProcessLookupError):
                return None
        limit = time.monotonic() + 1
        observed = state()
        while observed not in (None, "Z", "X") and time.monotonic() < limit:
            time.sleep(0.01)
            observed = state()
        self.assertIn(observed, (None, "Z", "X"), "Cargo worker still running after deadline")

    def test_missing_gateway_target_and_stale_cargo_file(self):
        (self.target / "release").mkdir()
        stale = self.target / "release/yesko-web"
        stale.write_text("stale")
        stale.chmod(0o755)
        with patch.object(c, "command", return_value=json.dumps({"workspace_members": [], "packages": []})):
            with self.assertRaisesRegex(ValueError, "workspace Cargo target"):
                c.build_executables(self.repo, self.target, "release", True)
        with patch.object(c, "command", return_value="") as run:
            with self.assertRaisesRegex(ValueError, "missing requested Cargo artifacts"):
                c.build_executables(self.repo, self.target, "release", False)
            self.assertIn("--release", run.call_args.args[0])

    def test_wrong_profile_cargo_artifact_rejected(self):
        row = {"reason": "compiler-artifact", "target": {"name": "Yesko", "kind": ["bin"]},
               "executable": str(self.target / "debug/Yesko")}
        with patch.object(c, "command", return_value=json.dumps(row)):
            with self.assertRaisesRegex(ValueError, "unexpected candidate artifact"):
                c.build_executables(self.repo, self.target, "release", False)

    def test_bad_receipt_details_and_nonempty_destination(self):
        for gate in c.LOCAL:
            self.assertTrue(c.valid_local_details(gate, self.fixture_details(gate)))
            self.assertFalse(c.valid_local_details(gate, {"fixture": True}))
        bad = self.fixture_details("warm_catalog")
        bad["p95_ms"] = float("nan")
        self.assertFalse(c.valid_local_details("warm_catalog", bad))
        bad = self.fixture_details("codex")
        bad["exit"] = 1
        self.assertFalse(c.valid_local_details("codex", bad))
        a, _ = self.make()
        dest = self.base / "occupied"
        dest.mkdir()
        (dest / "existing").write_text("preserve")
        with self.assertRaisesRegex(ValueError, "empty private"):
            c.unpack(a, dest)

    def test_unsafe_member_paths(self):
        for name in ("../escape", "/absolute", "source/../../escape", "source//file"):
            with self.assertRaises(ValueError):
                c.safe_name(name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
