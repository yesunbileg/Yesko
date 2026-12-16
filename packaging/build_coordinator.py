#!/usr/bin/env python3
"""One-slot local Yesko build gate. Never kills or pauses another owner's process.

This cooperative gate serializes all Yesko workers that use it and rejects
startup when an unrelated Cargo/rustc/Clippy job is already running.
An unrelated process can start later without the gate, so this is NOT
system-wide exclusive control of non-cooperating build tools.
"""
from __future__ import annotations

import fcntl
import os
from pathlib import Path
import stat
import subprocess
import sys

LOCK = Path("/tmp/yesko-rust-merged-build.lock")
RUST_PROCESSES = {"rustc", "clippy-driver"}
CARGO_VERBS = {"build", "test", "check", "clippy", "bench", "install", "run"}


def active_other_rust_jobs(proc: Path = Path("/proc")) -> list[tuple[int, str]]:
    found = []
    for entry in proc.iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            command = (entry / "comm").read_text().strip()
            if command in RUST_PROCESSES:
                found.append((int(entry.name), command))
            elif command == "cargo":
                arguments = (entry / "cmdline").read_bytes().split(b"\x00")
                if any(arg.decode(errors="replace") in CARGO_VERBS for arg in arguments[1:]):
                    found.append((int(entry.name), command))
        except (OSError, ValueError):
            continue
    return found


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] != "--":
        print("Usage: python3 packaging/build_coordinator.py -- COMMAND [ARGS ...]", file=sys.stderr)
        return 2
    fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            print("Coordinator lock is not a private owner-owned file.", file=sys.stderr)
            return 1
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("BUSY: another cooperating Yesko build holds the lock.", file=sys.stderr)
            return 75
        jobs = active_other_rust_jobs()
        if jobs:
            print("BUSY: unrelated Rust build active; Yesko heavy work must pause.", file=sys.stderr)
            print("Active PIDs: " + ", ".join(str(pid) for pid, _ in jobs[:16]), file=sys.stderr)
            return 75
        return subprocess.call(argv[1:])
    finally:
        os.close(fd)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
