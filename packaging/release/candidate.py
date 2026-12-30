#!/usr/bin/env python3
"""Build and verify an isolated content-addressed Yesko release candidate."""
import argparse
import hashlib
import io
import json
import math
import os
from pathlib import Path, PurePosixPath
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time

REQUIRED = ("codex", "rollback", "opencode", "bun", "warm_catalog", "web_e2e", "security")
BINS = ("Yesko",)
# Read old archives for verification and rollback. Never build these inventories.
LEGACY_LOCAL = ("Yesko", "yesko-mcp", "yesko-image-worker", "yesko-search-worker")
LEGACY_WEB = LEGACY_LOCAL + ("yesko-web", "yesko-native-worker")
LEGACY_DAEMON = LEGACY_WEB + ("yeskod",)
INVENTORIES = {1: (LEGACY_LOCAL, LEGACY_WEB), 2: (LEGACY_DAEMON,), 3: (BINS,)}
DAEMON_GATE = "daemon_cohost_e2e"
PROFILES = ("debug", "release")
DEFAULT_CARGO = Path("/usr/bin/cargo")
MAX_BUILD_TIMEOUT_SECS = 1800
SOURCE_FILES = frozenset({
    "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "README.md", "AUDIT.md", ".gitignore",
    "docs/README-full.md", "docs/images/yesko-dashboard.png",
    "docs/images/yesko-developer-tools.png",
    # The standalone crate is source only. Do not admit arbitrary Android files.
    "android/yesko-mcp/Cargo.toml",
    "android/yesko-mcp/Cargo.lock",
    "android/yesko-mcp/README.md",
    "android/yesko-mcp/src/main.rs",
})

def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()

def digest(data):
    return hashlib.sha256(data).hexdigest()

def file_hash(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def command(args, cwd, env=None, timeout=40, *, scoped_cargo=False):
    if not scoped_cargo:
        return subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True,
                              check=True, timeout=timeout).stdout
    # A Cargo timeout must stop its own rustc/build-script children as well.
    with subprocess.Popen(args, cwd=cwd, env=env, text=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise
        if proc.returncode:
            raise subprocess.CalledProcessError(proc.returncode, args, output=stdout, stderr=stderr)
        return stdout

def safe_name(name):
    p = PurePosixPath(name)
    if p.is_absolute() or not p.parts or ".." in p.parts or str(p) != name:
        raise ValueError("unsafe archive path")
    return p

def source_snapshot(repo):
    revision = command(["git", "rev-parse", "HEAD"], repo).strip()
    raw = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=repo, timeout=10)
    files = {}
    for name in sorted(set(os.fsdecode(n) for n in raw.split(b"\0") if n)):
        safe_name(name)
        p = repo / name
        if p.is_symlink():
            # The tracked Codex alias is the only permitted symlink.
            if name != "packaging/codex/yesko/bin/Yesko" or os.readlink(p) != "yesko-mcp":
                raise ValueError("unsupported source symlink: " + name)
            if not p.resolve().is_relative_to(repo) or not p.is_file():
                raise ValueError("invalid launcher alias")
            files["source/" + name] = {"link": "yesko-mcp", "mode": 0o777, "size": 0}
            continue
        if not p.is_file() or not p.resolve().is_relative_to(repo):
            raise ValueError("unsupported source path: " + name)
        if name not in SOURCE_FILES and not name.startswith(("crates/", "packaging/", ".github/")):
            raise ValueError("unexpected source path: " + name)
        files["source/" + name] = {"sha256": file_hash(p), "size": p.stat().st_size,
                                   "mode": 0o755 if p.stat().st_mode & 0o111 else 0o644}
    return revision, files

def info(name, size, mode):
    x = tarfile.TarInfo(name)
    x.size, x.mode, x.mtime, x.uid, x.gid = size, mode, 0, 0, 0
    x.uname = x.gname = ""
    return x

def candidate_bins(include_web, include_daemon=False):
    if include_daemon and not include_web:
        raise ValueError("--include-daemon requires --include-web")
    return BINS


def build_budget(profile, override):
    if override is None:
        return 600 if profile == "release" else 90
    if type(override) is not int or not 1 <= override <= MAX_BUILD_TIMEOUT_SECS:
        raise ValueError(f"build timeout must be between 1 and {MAX_BUILD_TIMEOUT_SECS} seconds")
    return override


def build_executables(repo, target, profile, include_web, *, include_daemon=False,
                      build_timeout_secs=None, cargo=None):
    """Require Cargo artifact receipts for every requested bin, not stale files."""
    timeout = build_budget(profile, build_timeout_secs)
    if cargo is None:
        cargo = DEFAULT_CARGO
    elif not cargo.is_absolute() or not cargo.is_file() or not os.access(cargo, os.X_OK):
        raise ValueError("Cargo must be an absolute executable path")
    # A rustup cargo shim selects the tool by argv[0]; resolving it would
    # invoke rustup itself instead of Cargo.
    cargo = os.fspath(cargo)
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_BUILD_JOBS="2")
    packages = {"yesko-cli"}
    names = candidate_bins(include_web, include_daemon)
    if include_web:
        meta = json.loads(command([cargo, "metadata", "--offline", "--locked",
                                   "--no-deps", "--format-version", "1"], repo, env, 15))
        members = set(meta["workspace_members"])
        for name in names:
            owners = [p["name"] for p in meta["packages"] if p["id"] in members
                      for t in p["targets"] if t["name"] == name and "bin" in t["kind"]]
            if owners != ["yesko-cli"]:
                raise ValueError(f"requested {name} binary must have exactly one workspace Cargo target")
    args = [cargo, "build", "--offline", "--locked", "--message-format=json"]
    if profile == "release":
        args.append("--release")
    for package_name in sorted(packages):
        args.extend(["-p", package_name])
    for name in names:
        args.extend(["--bin", name])
    rows = command(args, repo, env, timeout, scoped_cargo=True)
    built = {}
    for line in rows.splitlines():
        row = json.loads(line)
        t = row.get("target", {})
        name = t.get("name")
        if (row.get("reason") == "compiler-artifact" and name in names and
                "bin" in t.get("kind", []) and row.get("executable")):
            expected = target / profile / name
            actual = Path(row["executable"])
            if actual != expected or actual.is_symlink() or not actual.is_file() or not os.access(actual, os.X_OK):
                raise ValueError("unexpected candidate artifact: " + name)
            if name in built:
                raise ValueError("duplicate Cargo artifact: " + name)
            built[name] = actual
    if set(built) != set(names):
        raise ValueError("missing requested Cargo artifacts: " + str(sorted(set(names) - set(built))))
    return built

def package(repo, target, output, profile='debug', include_web=False, *, include_daemon=False,
            build_timeout_secs=None, cargo=None):
    candidate_bins(include_web, include_daemon)
    if profile not in PROFILES:
        raise ValueError('unsupported build profile')
    repo, target, output = map(Path.resolve, (repo, target, output))
    if target.is_relative_to(repo) or output.is_relative_to(repo):
        raise ValueError("target and archive must be outside source tree")
    if output.exists():
        raise FileExistsError(output)
    revision, sources = source_snapshot(repo)
    built = build_executables(repo, target, profile, include_web, include_daemon=include_daemon,
                              build_timeout_secs=build_timeout_secs, cargo=cargo)
    if source_snapshot(repo) != (revision, sources):
        raise ValueError("source changed during build; retry on frozen tree")
    files = dict(sources)
    for name, p in built.items():
        if not p.is_file() or not os.access(p, os.X_OK):
            raise ValueError("candidate executable missing: " + name)
        files["bin/" + name] = {"sha256": file_hash(p), "size": p.stat().st_size, "mode": 0o755}
    manifest = {"schema": 3, "revision": revision, "source_digest": digest(canonical(sources)),
                "files": files, "build_profile": profile}
    with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".yesko-rc-", delete=False) as temp:
        staging = Path(temp.name)
    try:
        with tarfile.open(staging, "w", format=tarfile.USTAR_FORMAT) as tar:
            data = canonical(manifest)
            tar.addfile(info("manifest.json", len(data), 0o644), io.BytesIO(data))
            for name, meta in sorted(files.items()):
                p = repo / name.removeprefix("source/") if name.startswith("source/") else built[Path(name).name]
                if "link" in meta:
                    member = info(name, 0, 0o777)
                    member.type, member.linkname = tarfile.SYMTYPE, meta["link"]
                    tar.addfile(member)
                else:
                    with p.open("rb") as f:
                        tar.addfile(info(name, meta["size"], meta["mode"]), f)
        with tempfile.TemporaryDirectory(prefix="yesko-rc-check-") as temp:
            unpack(staging, Path(temp))
        if source_snapshot(repo) != (revision, sources):
            raise ValueError("source changed during packaging")
        os.link(staging, output)
    finally:
        staging.unlink(missing_ok=True)
    return manifest


def unpack(archive, dest):
    if dest.is_symlink() or (dest.exists() and (not dest.is_dir() or any(dest.iterdir()))):
        raise ValueError("extraction requires an empty private directory")
    with tarfile.open(archive, "r:") as tar:
        first = tar.next()
        if first is None or first.name != "manifest.json" or not first.isfile() or first.size > 2**20:
            raise ValueError("missing or invalid manifest")
        data = tar.extractfile(first).read()
        manifest = json.loads(data)
        schema = manifest.get("schema") if isinstance(manifest, dict) else None
        if canonical(manifest) != data or type(schema) is not int or schema not in INVENTORIES:
            raise ValueError("noncanonical manifest")
        files = manifest["files"]
        sources = {k: v for k, v in files.items() if k.startswith("source/")}
        bins = set(files) - set(sources)
        inventories = INVENTORIES[schema]
        if not sources or not any(bins == {"bin/" + n for n in names} for names in inventories):
            raise ValueError("invalid inventory")
        if manifest.get("build_profile") not in PROFILES:
            raise ValueError("invalid build profile")
        for name in bins:
            meta = files[name]
            if (meta.get("mode") != 0o755 or type(meta.get("size")) is not int or
                    meta["size"] <= 0 or not isinstance(meta.get("sha256"), str) or
                    len(meta["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in meta["sha256"])):
                raise ValueError("invalid executable metadata")
        if digest(canonical(sources)) != manifest["source_digest"]:
            raise ValueError("source digest mismatch")
        seen = set()
        while (member := tar.next()) is not None:
            name = member.name
            path = safe_name(name)
            if name not in files or name in seen:
                raise ValueError("unexpected or duplicate archive member: " + name)
            meta = files[name]
            if "link" in meta:
                if (name != "source/packaging/codex/yesko/bin/Yesko" or
                    meta != {"link": "yesko-mcp", "mode": 0o777, "size": 0} or
                    not member.issym() or member.linkname != "yesko-mcp" or
                    member.size != 0 or member.mode != 0o777):
                    raise ValueError("unsafe launcher alias")
                # Defer creating the symlink until all regular files are extracted.
                seen.add(name)
                continue
            if not member.isfile() or member.size != meta["size"] or member.mode != meta["mode"] or member.mode not in (0o644, 0o755):
                raise ValueError("member metadata mismatch")
            output = dest / path
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("xb") as f:
                shutil.copyfileobj(tar.extractfile(member), f)
            if file_hash(output) != meta["sha256"]:
                raise ValueError("member digest mismatch: " + name)
            output.chmod(member.mode)
            seen.add(name)
        if seen != set(files):
            raise ValueError("archive inventory incomplete")
        alias = "source/packaging/codex/yesko/bin/Yesko"
        if alias in files and "link" in files[alias]:
            target = dest / alias
            if not (target.parent / "yesko-mcp").is_file():
                raise ValueError("launcher alias target missing")
            target.symlink_to("yesko-mcp")
    return manifest

def isolated_env(base, binary):
    home = base / "home"
    home.mkdir()
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "LANG": "C.UTF-8",
           "YESKO_MCP_BIN": str(binary), "PYTHONDONTWRITEBYTECODE": "1"}
    for name in ("CONFIG", "DATA", "CACHE", "STATE"):
        env["XDG_" + name + "_HOME"] = str(base / name.lower())
    env["CODEX_HOME"] = str(base / "codex")
    env["OPENCODE_CONFIG_DIR"] = str(base / "opencode")
    return env

def warm_catalog(binary, base, env):
    import select
    import signal
    root = base / "warm"
    root.mkdir()
    command = [str(binary)] + (["mcp"] if binary.name == "Yesko" else [])
    proc = subprocess.Popen([*command, "--root", str(root)], env=env,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, start_new_session=True)
    pending = bytearray()
    def call(packet, expect=True):
        proc.stdin.write(canonical(packet))
        proc.stdin.flush()
        if not expect:
            return
        deadline = time.monotonic() + 5
        while b"\n" not in pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([proc.stdout], [], [], remaining)[0]:
                raise TimeoutError("MCP reply timed out")
            chunk = os.read(proc.stdout.fileno(), 8192)
            if not chunk or len(pending) + len(chunk) > 2**20:
                raise ValueError("MCP EOF or oversized reply")
            pending.extend(chunk)
        line, _, tail = pending.partition(b"\n")
        pending[:] = tail
        reply = json.loads(line)
        if reply.get("id") != packet["id"] or "error" in reply or reply.get("result", {}).get("isError"):
            raise ValueError("invalid MCP reply")
        return reply["result"]
    try:
        call({"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{
            "protocolVersion":"2025-03-26", "clientInfo":{"name":"release-smoke","version":"1"}, "capabilities":{}}})
        call({"jsonrpc":"2.0", "method":"notifications/initialized","params":{}}, False)
        samples = []
        for i in range(25):
            start = time.perf_counter_ns()
            result = call({"jsonrpc":"2.0","id":i+2,"method":"tools/list","params":{}})
            elapsed = (time.perf_counter_ns() - start) / 1e6
            if sorted(tool["name"] for tool in result["tools"]) != [
                "Blender", "Messenger",
                "app_launch", "app_list", "capture_screenshot",
                "desktop_click", "desktop_drag", "desktop_keyboard", "desktop_snapshot",
                "desktop_ui", "desktop_ui_action", "desktop_wait", "desktop_zoom", "window_action",
            ]:
                raise ValueError("incorrect Local catalog")
            if i >= 5:
                samples.append(elapsed)
        samples.sort()
        return {"samples":len(samples), "p50_ms":(samples[9]+samples[10])/2,
                 "p95_ms":samples[18], "scope":"Local stdio tools/list"}
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=2)
        proc.stdout.close()


LOCAL = REQUIRED[:5]

LOCAL_COMMANDS = {
    "codex": ["python3", "packaging/codex/tests/live_smoke.py"],
    "rollback": ["python3", "packaging/codex/tests/root_and_rollback.py"],
    "opencode": ["python3", "packaging/opencode/tests/live_smoke.py"],
    "bun": ["bun", "test", "packaging/opencode/tests/plugin.test.ts"],
}
LOCAL_MARKERS = {
    "codex": ["CODEX_YESKO_LOCAL_CATALOG_PASS", "CODEX_UNINSTALL_PASS"],
    "rollback": ["Ran 8 tests", "OK"],
    "opencode": ["OPENCODE_V2_PLUGIN_ACTIVE_AND_MCP_CONNECTED_PASS", "OPENCODE_UNINSTALL_PASS"],
    "bun": ["6 pass", "0 fail"],
}

def valid_local_details(gate, details):
    if not isinstance(details, dict):
        return False
    if gate == "warm_catalog":
        p50, p95 = details.get("p50_ms"), details.get("p95_ms")
        return (details.get("samples") == 20 and
                details.get("scope") == "Local stdio tools/list" and
                all(type(x) in (int, float) and math.isfinite(x) for x in (p50, p95)) and
                0 <= p50 <= p95)
    output, version = details.get("output"), details.get("client_version")
    return (details.get("command") == LOCAL_COMMANDS[gate] and
            type(details.get("exit")) is int and details["exit"] == 0 and
            isinstance(version, str) and bool(version.strip()) and
            isinstance(output, str) and "skipped=" not in output and
            all(mark in output for mark in LOCAL_MARKERS[gate]))

def binding(manifest, archive_sha):
    return {"archive_sha256": archive_sha, "source_digest": manifest["source_digest"],
            "revision": manifest["revision"],
            "executables": {name.removeprefix("bin/"): meta["sha256"]
                            for name, meta in manifest["files"].items() if name.startswith("bin/")}}

def verify_archive(archive, expected, dest):
    if file_hash(archive) != expected:
        raise ValueError("archive SHA256 does not match pinned candidate")
    return unpack(archive, dest)

def local_check(archive, expected, gate, receipt):
    with tempfile.TemporaryDirectory(prefix="yesko-release-check-") as temp:
        base = Path(temp)
        manifest = verify_archive(archive, expected, base)
        repo = base / "source"
        binary = base / ("bin/Yesko" if manifest["schema"] == 3 else "bin/yesko-mcp")
        env = isolated_env(base, binary)
        if gate == "warm_catalog":
            details = warm_catalog(binary, base, env)
        else:
            args = LOCAL_COMMANDS[gate]
            # Never inherit provider credentials or production config.
            result = subprocess.run(args, cwd=repo, env=env, capture_output=True,
                                    text=True, timeout=45)
            output = result.stdout + result.stderr
            print(output, end="")
            if result.returncode:
                raise RuntimeError(f"{gate} exited {result.returncode}")
            details = {"command": args, "exit": result.returncode, "output": output,
                       "client_version": command([{"codex":"codex","rollback":"codex",
                                                    "opencode":"opencode","bun":"bun"}[gate],
                                                   "--version"], repo, env).strip()}
        if not valid_local_details(gate, details):
            raise ValueError("invalid local check receipt")
        for name, sha in binding(manifest, expected)["executables"].items():
            if file_hash(base / "bin" / name) != sha:
                raise ValueError("candidate changed during check: " + name)
        payload = {"gate": gate, "status": "pass", "binding": binding(manifest, expected),
                   "details": details}
        with receipt.open("xb") as f:
            f.write(canonical(payload))
        print(json.dumps(payload, sort_keys=True))

def readiness(manifest, expected, directory):
    bind = binding(manifest, expected)
    blockers = []
    if manifest.get("build_profile") != "release":
        blockers.append("release_profile")
    if manifest.get("schema") == 1 and "bin/yesko-web" not in manifest["files"]:
        blockers.append("web_executable")
    gates = REQUIRED + ((DAEMON_GATE,) if manifest.get("schema") in (2, 3) else ())
    for gate in gates:
        try:
            p = directory / (gate + ".json")
            r = json.loads(p.read_text())
            if r.get("gate") != gate or r.get("status") != "pass" or r.get("binding") != bind:
                raise ValueError("wrong status or candidate binding")
            if gate not in LOCAL:
                # External evidence is independently reviewed by the leader;
                # a hash binds a receipt to bytes, not to a trusted signer.
                evidence = directory / (gate + ".evidence")
                if not evidence.is_file() or evidence.stat().st_size == 0 or file_hash(evidence) != r.get("evidence_sha256"):
                    raise ValueError("external evidence missing or mismatched")
            elif not valid_local_details(gate, r.get("details")):
                raise ValueError("local check details invalid")
        except (OSError, ValueError, TypeError, AttributeError):
            blockers.append(gate)
    return {"ready_for_review": not blockers, "production_approved": False,
            "binding": bind, "missing_or_invalid_gates": blockers,
            "note": "Receipt completeness only; independent leader review is required."}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    pack = sub.add_parser("package")
    for arg in ("repo", "target", "output"):
        pack.add_argument("--" + arg, type=Path, required=True)
    pack.add_argument("--profile", choices=PROFILES, default="debug")
    pack.add_argument("--cargo", type=Path, metavar="ABSOLUTE_PATH",
                      help=f"operator-selected Cargo executable (default: {DEFAULT_CARGO})")
    pack.add_argument("--build-timeout-secs", type=int, metavar="SECONDS",
                      help=f"Cargo deadline: 1–{MAX_BUILD_TIMEOUT_SECS} seconds (release 600, debug 90)")
    pack.add_argument("--include-web", action="store_true",
                      help="compatibility flag, Web is included in Yesko")
    pack.add_argument("--include-daemon", action="store_true",
                      help="compatibility flag, the daemon is included in Yesko (requires --include-web)")
    for action in ("check", "readiness"):
        p = sub.add_parser(action)
        p.add_argument("--archive", type=Path, required=True)
        p.add_argument("--sha256", required=True)
        if action == "check":
            p.add_argument("--gate", choices=LOCAL, required=True)
            p.add_argument("--receipt", type=Path, required=True)
        else:
            p.add_argument("--receipts", type=Path, required=True)
    args = parser.parse_args()
    if args.action == "package":
        if args.include_daemon and not args.include_web:
            pack.error("--include-daemon requires --include-web")
        try:
            build_budget(args.profile, args.build_timeout_secs)
        except ValueError as error:
            pack.error(str(error))
        try:
            m = package(args.repo, args.target, args.output, args.profile, args.include_web,
                        include_daemon=args.include_daemon, build_timeout_secs=args.build_timeout_secs,
                        cargo=args.cargo)
        except subprocess.TimeoutExpired as error:
            pack.exit(1, f"Candidate command exceeded {error.timeout:g}s; no archive published.\n")
        except FileNotFoundError as error:
            if args.cargo is None and error.filename == os.fspath(DEFAULT_CARGO):
                pack.exit(1, f"{DEFAULT_CARGO} is missing; supply --cargo /absolute/path/to/cargo.\n")
            raise
        except ValueError as error:
            pack.exit(1, f"Candidate rejected: {error}; no archive published.\n")
        print(json.dumps(binding(m, file_hash(args.output)), sort_keys=True))
    elif args.action == "check":
        local_check(args.archive, args.sha256, args.gate, args.receipt)
    else:
        with tempfile.TemporaryDirectory(prefix="yesko-release-readiness-") as t:
            m = verify_archive(args.archive, args.sha256, Path(t))
            result = readiness(m, args.sha256, args.receipts)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["ready_for_review"] else 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
