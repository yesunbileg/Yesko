#!/usr/bin/env python3
"""Measure private fixture-only Yesko IPC with exact release-binary receipts.

Cold timings include fresh process launch and readiness, not cold OS caches.
Warm pings are sequential, with three clients connected; no tools are invoked.
Only an identical Yesko executable in inline mode scopes a paired delta to the
transport path. A different baseline includes other version/build differences.
"""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import select
import socket
import stat
import statistics
import struct
import subprocess
import tempfile
import time
from typing import NamedTuple

TIMEOUT = 8.0
PROTOCOL = "2025-06-18"
MAX_REPLY_BYTES = 1 << 20
PRE_DESKTOP_INPUT_PROFILE = frozenset((
    "app_launch", "app_list", "capture_screenshot", "desktop_snapshot",
    "desktop_ui", "desktop_ui_action", "desktop_wait", "desktop_zoom", "window_action",
))
PRE_PRIVATE_APP_PROFILE = PRE_DESKTOP_INPUT_PROFILE | frozenset(("desktop_click", "desktop_drag", "desktop_keyboard"))
LOCAL_PROFILE = PRE_PRIVATE_APP_PROFILE | frozenset(("Blender", "Messenger"))
PRE_DESKTOP_CONTROLS_PROFILE = frozenset(
    ("capture_screenshot", "desktop_snapshot", "desktop_zoom", "window_action")
)
PRE_ZOOM_PROFILE = frozenset(
    ("capture_screenshot", "desktop_snapshot", "window_action")
)


def executable(value):
    binary = Path(value).expanduser().resolve(strict=True)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise argparse.ArgumentTypeError(f"Not an executable: {binary}")
    return binary


class ExecutableSnapshot(NamedTuple):
    sha256: str
    size_bytes: int
    identity: tuple

    def public(self):
        return {"sha256": self.sha256, "size_bytes": self.size_bytes}


def executable_identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def snapshot_executable(path):
    digest = hashlib.sha256()
    with path.open("rb") as binary:
        before = os.fstat(binary.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise RuntimeError("benchmark executable is not a regular file")
        for block in iter(lambda: binary.read(1 << 20), b""):
            digest.update(block)
        after = os.fstat(binary.fileno())
    identity = executable_identity(before)
    if executable_identity(after) != identity or executable_identity(path.stat()) != identity:
        raise RuntimeError("benchmark executable changed while hashing")
    return ExecutableSnapshot(digest.hexdigest(), before.st_size, identity)


def verify_executable(live_exe, snapshot):
    # Follow /proc/<fixture pid>/exe to the image actually executed. Wrapper
    # scripts or replaced binaries are not comparable release artifacts.
    if executable_identity(live_exe.stat()) != snapshot.identity:
        raise RuntimeError("running benchmark executable does not match the hashed file")


def baseline_kind(shim_sha, inline_sha, expected_sha):
    if expected_sha is not None and expected_sha != inline_sha:
        raise RuntimeError("inline baseline SHA-256 does not match the supplied pin")
    if inline_sha is None:
        return "not_provided"
    if inline_sha == shim_sha:
        return "same_build_inline"
    if expected_sha is not None:
        return "historical_pinned_inline"
    return "different_build_unpinned_inline"


def sha256_argument(value):
    value = value.lower()
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise argparse.ArgumentTypeError("expected a 64-digit SHA-256")
    return value


def elapsed_ms(start):
    return (time.perf_counter_ns() - start) / 1_000_000


@contextmanager
def launch(argv, root, runtime, *, stdio=False):
    child = subprocess.Popen(
        argv,
        cwd=root,
        env={"HOME": str(root), "XDG_RUNTIME_DIR": str(runtime),
             "XDG_STATE_HOME": str(root / "state")},
        stdin=subprocess.PIPE if stdio else subprocess.DEVNULL,
        stdout=subprocess.PIPE if stdio else subprocess.DEVNULL,
        bufsize=0,
    )
    try:
        yield child
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=TIMEOUT)
        for pipe in (child.stdin, child.stdout):
            if pipe is not None:
                pipe.close()


def await_socket(child, path):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise RuntimeError(f"daemon exited before bind: {child.returncode}")
        try:
            info = path.lstat()
        except FileNotFoundError:
            time.sleep(0.01)
            continue
        if stat.S_ISSOCK(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600:
            if info.st_uid != os.geteuid():
                raise RuntimeError("fixture socket owner mismatch")
            return
        time.sleep(0.01)
    raise RuntimeError("timed out waiting for the private fixture socket")


def confirm_peer_pid(child, path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(TIMEOUT)
        probe.connect(str(path))
        pid, uid, _gid = struct.unpack(
            "3i", probe.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        )
    if pid != child.pid or uid != os.geteuid():
        raise RuntimeError("fixture listener is not owned by the launched daemon")


class Mcp:
    def __init__(self, child):
        self.child = child
        self.buffer = bytearray()
        self.seq = 0

    def send(self, method, params=None, request_id=None):
        frame = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            frame["params"] = params
        if request_id is not None:
            frame["id"] = request_id
        data = json.dumps(frame, separators=(",", ":")).encode() + b"\n"
        if self.child.stdin.write(data) != len(data):
            raise RuntimeError("short fixture MCP write")

    def request(self, method, params=None):
        self.seq += 1
        request_id = self.seq
        self.send(method, params, request_id)
        fd = self.child.stdout.fileno()
        deadline = time.monotonic() + TIMEOUT
        while (newline := self.buffer.find(b"\n")) == -1:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise RuntimeError(f"fixture {method} reply timed out")
            data = os.read(fd, 4096)
            if not data:
                raise RuntimeError(f"fixture {method} reply EOF")
            self.buffer.extend(data)
            if len(self.buffer) > MAX_REPLY_BYTES:
                raise RuntimeError("fixture reply exceeded its byte budget")
        raw = bytes(self.buffer[:newline])
        del self.buffer[:newline + 1]
        frame = json.loads(raw)
        if (
            not isinstance(frame, dict)
            or frame.get("jsonrpc") != "2.0"
            or frame.get("id") != request_id
            or "error" in frame
            or "result" not in frame
        ):
            raise RuntimeError(f"incompatible fixture {method} reply")
        return frame["result"]

    def setup(self, expected_profiles=(LOCAL_PROFILE,)):
        result = self.request(
            "initialize",
            {"protocolVersion": PROTOCOL,
             "clientInfo": {"name": "yesko-ipc-fixture", "version": "1"},
             "capabilities": {}},
        )
        if result.get("protocolVersion") != PROTOCOL:
            raise RuntimeError("fixture did not negotiate the expected legacy protocol")
        self.send("notifications/initialized")
        rows = self.request("tools/list", {})["tools"]
        names = frozenset(row["name"] for row in rows)
        if len(rows) != len(names) or names not in expected_profiles:
            raise RuntimeError("unexpected Local tool profile")
        return sorted(names)

    def ping_ms(self):
        start = time.perf_counter_ns()
        result = self.request("ping", {})
        elapsed = elapsed_ms(start)
        if result != {}:
            raise RuntimeError("unexpected fixture ping result")
        return elapsed


def memory_mib(path, label):
    try:
        with path.open() as metrics:
            for line in metrics:
                if line.startswith(f"{label}:"):
                    parts = line.split()
                    if len(parts) != 3 or parts[2] != "kB" or not parts[1].isdigit():
                        return None
                    return int(parts[1]) / 1024
    except OSError:
        pass
    return None


def rss_mib(pid):
    value = memory_mib(Path(f"/proc/{pid}/status"), "VmRSS")
    if value is None:
        raise RuntimeError("fixture RSS is unavailable")
    return value


def pss_mib(pid):
    value = memory_mib(Path(f"/proc/{pid}/smaps_rollup"), "Pss")
    return round(value, 4) if value is not None else None


def p95(ordered):
    return ordered[math.ceil(len(ordered) * 0.95) - 1]


def summary(samples):
    ordered = sorted(samples)
    return {"p50": round(statistics.median(ordered), 4),
            "p95": round(p95(ordered), 4),
            "max": round(ordered[-1], 4)}


def ipc_goal(kind, deltas):
    if kind != "same_build_inline" or not deltas:
        return None
    return p95(sorted(deltas)) < 2


def measure(args):
    def verify(child, snapshot):
        verify_executable(Path(f"/proc/{child.pid}/exe"), snapshot)

    daemon_binary = args.yeskod or args.shim
    daemon_command = [daemon_binary] + (["daemon"] if daemon_binary.name == "Yesko" else [])
    daemon_exec = snapshot_executable(daemon_binary)
    shim_exec = snapshot_executable(args.shim)
    baseline_exec = (
        snapshot_executable(args.inline_baseline) if args.inline_baseline is not None else None
    )
    kind = baseline_kind(
        shim_exec.sha256,
        baseline_exec.sha256 if baseline_exec is not None else None,
        args.inline_baseline_sha256,
    )
    with tempfile.TemporaryDirectory(prefix="yk-bench-", dir="/tmp") as temp, ExitStack() as stack:
        base = Path(temp).resolve()
        root, runtime = base / "root", base / "run"
        root.mkdir(mode=0o700)
        runtime.mkdir(mode=0o700)
        endpoint = runtime / "yesko.sock"
        started = time.perf_counter_ns()
        daemon = stack.enter_context(
            launch([*daemon_command, "--root", root, "--socket", endpoint], root, runtime)
        )
        await_socket(daemon, endpoint)
        confirm_peer_pid(daemon, endpoint)
        daemon_cold_ms = elapsed_ms(started)
        verify(daemon, daemon_exec)

        shims, shim_profiles, shim_cold_ms = [], [], []
        for _ in range(3):
            started = time.perf_counter_ns()
            client = Mcp(stack.enter_context(
                launch([args.shim, "mcp", "--socket", endpoint], root, runtime, stdio=True)
            ))
            shim_profiles.append(client.setup())
            shim_cold_ms.append(round(elapsed_ms(started), 4))
            verify(client.child, shim_exec)
            shims.append(client)

        baseline = baseline_cold_ms = baseline_profile = None
        if baseline_exec is not None:
            started = time.perf_counter_ns()
            baseline = Mcp(stack.enter_context(
                launch([args.inline_baseline, "mcp", "--root", root], root, runtime, stdio=True)
            ))
            profiles = (LOCAL_PROFILE,) if kind == "same_build_inline" else (
                LOCAL_PROFILE, PRE_PRIVATE_APP_PROFILE, PRE_DESKTOP_INPUT_PROFILE,
                PRE_DESKTOP_CONTROLS_PROFILE, PRE_ZOOM_PROFILE
            )
            baseline_profile = baseline.setup(profiles)
            baseline_cold_ms = round(elapsed_ms(started), 4)
            verify(baseline.child, baseline_exec)

        for client in shims + ([baseline] if baseline else []):
            for _ in range(args.warmups):
                client.ping_ms()

        per_client, per_client_deltas = ([[] for _ in shims] for _ in range(2))
        base_times = []
        for i in range(args.iterations):
            for j, client in enumerate(shims):
                if baseline is None:
                    duration = client.ping_ms()
                else:
                    if (i + j) % 2 == 0:
                        t0, duration = baseline.ping_ms(), client.ping_ms()
                    else:
                        duration, t0 = client.ping_ms(), baseline.ping_ms()
                    base_times.append(t0)
                    per_client_deltas[j].append(duration - t0)
                per_client[j].append(duration)
        paired_deltas = [delta for samples in per_client_deltas for delta in samples]
        shim_rss = [rss_mib(client.child.pid) for client in shims]
        verify(daemon, daemon_exec)
        for client in shims:
            verify(client.child, shim_exec)
        if baseline is not None:
            verify(baseline.child, baseline_exec)
        return {
            "receipt_version": 2,
            "protocol": PROTOCOL,
            "measurement": "fresh_process_startup_and_warmed_serial_legacy_pings",
            "executables": {
                "yeskod": daemon_exec.public(),
                "shim": shim_exec.public(),
                "inline_baseline": baseline_exec.public() if baseline_exec is not None else None,
            },
            "baseline_kind": kind,
            "inline_baseline_pin_verified": args.inline_baseline_sha256 is not None,
            "local_clients": len(shims),
            "socket_owned_by_launched_daemon": True,
            "shim_tool_profiles": shim_profiles,
            "inline_tool_profile": baseline_profile,
            "cold_start_ms": {
                "daemon_until_verified_socket": round(daemon_cold_ms, 4),
                "shim_until_mcp_catalog": shim_cold_ms,
                "inline_until_mcp_catalog": baseline_cold_ms,
            },
            "ping_warmups_per_client": args.warmups,
            "ping_samples_per_client": args.iterations,
            "shim_ping_ms": [summary(samples) for samples in per_client],
            "daemon_rss_mib": round(rss_mib(daemon.pid), 4),
            "daemon_pss_mib": pss_mib(daemon.pid),
            "shim_rss_mib": [round(value, 4) for value in shim_rss],
            "shim_pss_mib": [pss_mib(client.child.pid) for client in shims],
            "inline_rss_mib": round(rss_mib(baseline.child.pid), 4) if baseline else None,
            "inline_pss_mib": pss_mib(baseline.child.pid) if baseline else None,
            "inline_ping_ms": summary(base_times) if base_times else None,
            "ipc_paired_delta_ms": summary(paired_deltas) if paired_deltas else None,
            "ipc_paired_delta_per_shim_ms": (
                [summary(samples) for samples in per_client_deltas] if paired_deltas else None
            ),
            "all_shims_under_5_mib": all(value < 5 for value in shim_rss),
            "ipc_p95_delta_under_2_ms": ipc_goal(kind, paired_deltas),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--yeskod", type=executable, help="Optional daemon override (default: --shim daemon)")
    parser.add_argument("--shim", type=executable, required=True, help="New Yesko binary")
    parser.add_argument(
        "--inline-baseline", type=executable,
        help="Use the same --shim binary for measured transport overhead, or an older binary for comparison",
    )
    parser.add_argument(
        "--inline-baseline-sha256", type=sha256_argument,
        help="Expected digest of an independently pinned baseline; mismatch aborts before launches",
    )
    parser.add_argument("--iterations", type=int, default=60)
    parser.add_argument("--warmups", type=int, default=8)
    args = parser.parse_args()
    if args.inline_baseline_sha256 is not None and args.inline_baseline is None:
        parser.error("--inline-baseline-sha256 requires --inline-baseline")
    if not 10 <= args.iterations <= 500 or not 0 <= args.warmups <= 100:
        parser.error("need 10–500 measurements per client and 0–100 warmups")
    result = measure(args)
    print(json.dumps(result, indent=2))
    return 1 if (
        not result["all_shims_under_5_mib"] or result["ipc_p95_delta_under_2_ms"] is False
    ) else 0


if __name__ == "__main__":
    raise SystemExit(main())
