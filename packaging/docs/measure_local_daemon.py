#!/usr/bin/env python3
"""Measure fixture-only Yesko IPC, using release binaries and optional old inline baseline."""

import argparse
from contextlib import ExitStack, contextmanager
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

TIMEOUT = 8.0
PROTOCOL = "2025-06-18"
MAX_REPLY_BYTES = 1 << 20


def executable(value):
    binary = Path(value).expanduser().resolve(strict=True)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise argparse.ArgumentTypeError(f"Not an executable: {binary}")
    return binary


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

    def setup(self):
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
        names = {row["name"] for row in rows}
        if "desktop_snapshot" not in names or "run_command" in names:
            raise RuntimeError("unexpected Local tool profile")

    def ping_ms(self):
        start = time.perf_counter_ns()
        result = self.request("ping", {})
        elapsed = (time.perf_counter_ns() - start) / 1_000_000
        if result != {}:
            raise RuntimeError("unexpected fixture ping result")
        return elapsed


def rss_mib(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            _, value, unit = line.split()
            if unit != "kB":
                raise RuntimeError("unknown RSS unit")
            return int(value) / 1024
    raise RuntimeError("fixture RSS is unavailable")


def summary(samples):
    ordered = sorted(samples)
    return {"p50": round(statistics.median(ordered), 4),
            "p95": round(ordered[math.ceil(len(ordered) * 0.95) - 1], 4),
            "max": round(ordered[-1], 4)}


def measure(args):
    with tempfile.TemporaryDirectory(prefix="yk-bench-", dir="/tmp") as temp, ExitStack() as stack:
        base = Path(temp).resolve()
        root, runtime = base / "root", base / "run"
        root.mkdir(mode=0o700)
        runtime.mkdir(mode=0o700)
        endpoint = runtime / "yesko.sock"
        daemon = stack.enter_context(
            launch([args.yeskod, "--root", root, "--socket", endpoint], root, runtime)
        )
        await_socket(daemon, endpoint)
        confirm_peer_pid(daemon, endpoint)
        shims = [
            Mcp(stack.enter_context(
                launch([args.shim, "mcp", "--socket", endpoint], root, runtime, stdio=True)
            ))
            for _ in range(3)
        ]
        baseline = None
        if args.inline_baseline is not None:
            baseline = Mcp(stack.enter_context(
                launch([args.inline_baseline, "mcp", "--root", root], root, runtime, stdio=True)
            ))
        for client in shims + ([baseline] if baseline else []):
            client.setup()
            for _ in range(args.warmups):
                client.ping_ms()

        per_client = [[] for _ in shims]
        base_times = []
        paired_deltas = []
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
                    paired_deltas.append(duration - t0)
                per_client[j].append(duration)
        shim_rss = [rss_mib(client.child.pid) for client in shims]
        delta = summary(paired_deltas) if paired_deltas else None
        p95_delta = sorted(paired_deltas)[math.ceil(len(paired_deltas) * 0.95) - 1] if paired_deltas else None
        return {
            "protocol": PROTOCOL,
            "local_clients": len(shims),
            "socket_owned_by_launched_daemon": True,
            "ping_samples_per_client": args.iterations,
            "shim_ping_ms": [summary(samples) for samples in per_client],
            "daemon_rss_mib": round(rss_mib(daemon.pid), 4),
            "shim_rss_mib": [round(value, 4) for value in shim_rss],
            "inline_ping_ms": summary(base_times) if base_times else None,
            "ipc_paired_delta_ms": delta,
            "all_shims_under_5_mib": all(value < 5 for value in shim_rss),
            "ipc_p95_delta_under_2_ms": p95_delta < 2 if p95_delta is not None else None,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--yeskod", type=executable, required=True)
    parser.add_argument("--shim", type=executable, required=True, help="New Yesko binary")
    parser.add_argument("--inline-baseline", type=executable, help="Pinned pre-daemon Yesko binary")
    parser.add_argument("--iterations", type=int, default=60)
    parser.add_argument("--warmups", type=int, default=8)
    args = parser.parse_args()
    if not 10 <= args.iterations <= 500 or not 0 <= args.warmups <= 100:
        parser.error("need 10–500 measurements per client and 0–100 warmups")
    result = measure(args)
    print(json.dumps(result, indent=2))
    return 1 if (
        not result["all_shims_under_5_mib"] or result["ipc_p95_delta_under_2_ms"] is False
    ) else 0


if __name__ == "__main__":
    raise SystemExit(main())
