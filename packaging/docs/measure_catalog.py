#!/usr/bin/env python3
"""Paired Local MCP measurements on Linux. Both arguments are Yesko binaries.

This runs no desktop tools. Each sample starts a fresh process and measures
its own user + system CPU time. RSS comes from the child's Linux status file.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import statistics
import subprocess
import tempfile
import time


def frame(method, params, request_id=None):
    data = {"jsonrpc": "2.0", "method": method, "params": params}
    if request_id is not None:
        data["id"] = request_id
    return (json.dumps(data) + "\n").encode()


def sample(binary, grouped, root):
    init = frame("initialize", {
        "clientInfo": {"name": "catalog-bench", "version": "1"},
        "protocolVersion": "2025-03-26", "capabilities": {},
    }, 1) + frame("notifications/initialized", {})
    start = time.perf_counter_ns()
    with subprocess.Popen(
        [binary, "mcp", "--root", root], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        env=dict(os.environ, YESKO_MCP_GROUPED=str(int(grouped)))
    ) as proc:
        def request(data, request_id):
            proc.stdin.write(data)
            proc.stdin.flush()
            raw = proc.stdout.readline(1 << 20)
            end = time.perf_counter_ns()
            reply = json.loads(raw)
            if reply.get("id") != request_id or "result" not in reply:
                raise RuntimeError("Invalid MCP response")
            return end, reply["result"]

        try:
            ready, server = request(init, 1)
            if server["serverInfo"]["name"] != "Yesko":
                raise RuntimeError("Unexpected server")
            times = []
            for i in range(2, 102):
                data = frame("tools/list", {}, i)
                t = time.perf_counter_ns()
                end, result = request(data, i)
                times.append((end - t) / 1e6)
                tools = result["tools"]
                if len(tools) != (4 if grouped else 14):
                    raise RuntimeError("Unexpected Local inventory")
                if i == 2:
                    catalog = result
                elif result != catalog:
                    raise RuntimeError("Catalog changed during measurement")
            status = Path(f"/proc/{proc.pid}/status").read_text()
            peak = next(int(line.split()[1]) for line in status.splitlines()
                        if line.startswith("VmHWM:"))
            proc.stdin.close()
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
            if proc.returncode:
                raise RuntimeError("MCP failed on shutdown")
        finally:
            if proc.returncode is None:
                proc.kill()
    return {
        "init_ms": (ready - start) / 1e6,
        "first_list_ms": times[0],
        "warm_list_ms": statistics.median(times[1:]),
        "peak_rss_kib": peak,
        "cpu_ms": (usage.ru_utime + usage.ru_stime) * 1000,
        "catalog_bytes": len(json.dumps(catalog, ensure_ascii=False, separators=(",", ":")).encode()),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    args = parser.parse_args()
    variants = {"before": (args.before.resolve(), False),
                "after_native": (args.after.resolve(), False),
                "after_grouped": (args.after.resolve(), True)}
    rows = {name: [] for name in variants}
    signal.signal(signal.SIGALRM, lambda *_: exit("MCP sample timed out"))
    with tempfile.TemporaryDirectory() as root:
        order = list(variants)
        for i in range(15):
            for key in order:
                signal.alarm(15)
                rows[key].append(sample(*variants[key], root))
                signal.alarm(0)
            order = order[1:] + order[:1]
    for key, results in rows.items():
        with variants[key][0].open("rb") as binary:
            digest = hashlib.file_digest(binary, "sha256").hexdigest()
        print(json.dumps({"variant": key, "sha256": digest, "samples": len(results),
                          "medians": {k: statistics.median(r[k] for r in results)
                                      for k in results[0]}}))


if __name__ == "__main__":
    main()
