#!/usr/bin/env python3
"""Check the full Secure Tunnel transport using an already-isolated Linux fixture.

This driver does not provision accounts, enable services, use OpenAI, or take
credentials. Run only on a disposable offline fixture with the isolated owner
user-manager worker and synthetic clients. The wrong-peer probe shares the test
socket group; the owner-deny probe uses the actual fixture owner identity.
Only the configured supervisor UID/GID is admitted. Never point this at an
operator's active plugin or a real workspace.
"""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import socket
import stat
import subprocess
import sys
import time

from full_plan import (LEGACY_WEB_TOOL_IDS, EXPANDED_DESKTOP_WEB_TOOL_IDS,
                       FULL_WEB_TOOL_IDS, ISOLATED_WEB_TOOL_IDS)
from full_preflight import (SOCKET, exact_socket, owner_cgroup, read_owner_manager_inheritable,
                            read_transport, validate_proc_identity)


MARKER = "yesko-native-canary.txt"
MARKER_TEXT = "yesko-full-native-fixture-v1"
COMMAND_TEXT = "yesko-native-printf-ok"
PROTOCOL = "2025-06-18"


class CheckError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise CheckError(message)


def rpc(id_, method, params):
    return {"jsonrpc": "2.0", "id": id_, "method": method, "params": params}


def init():
    return rpc(1, "initialize", {
        "protocolVersion": PROTOCOL,
        "clientInfo": {"name": "yesko-offline-native-smoke", "version": "1"},
        "capabilities": {},
    })


def tools_call(id_, name, arguments):
    return rpc(id_, "tools/call", {"name": name, "arguments": arguments})


def check_binary(binary):
    path = Path(binary)
    require(
        path.is_absolute() and path.resolve(strict=True) == path and path.name == "Yesko",
        "select the exact packaged native Yesko binary, without symlinks",
    )
    info = path.lstat()
    require(
        stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
        and os.access(path, os.X_OK),
        "the packaged fixture binary must be root-owned and not writable by clients",
    )
    return path


@contextmanager
def through_shim(binary):
    proc = subprocess.Popen(
        [str(binary), "web", "secure-shim"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin"},
    )
    buffered = bytearray()

    def send(frame):
        proc.stdin.write(json.dumps(frame).encode("utf-8") + b"\n")
        proc.stdin.flush()

    def ask(frame):
        send(frame)
        deadline = time.monotonic() + 6
        while b"\n" not in buffered:
            remaining = deadline - time.monotonic()
            require(
                remaining > 0 and bool(select.select([proc.stdout], [], [], remaining)[0]),
                "fixture did not return a bounded MCP reply",
            )
            chunk = os.read(proc.stdout.fileno(), 4096)
            require(chunk, "fixture closed before its MCP reply")
            buffered.extend(chunk)
            require(len(buffered) <= 512 * 1024, "fixture MCP reply exceeds the canary bound")
        end = buffered.index(b"\n")
        answer = json.loads(buffered[:end])
        del buffered[:end + 1]
        require(
            answer.get("jsonrpc") == "2.0" and answer.get("id") == frame["id"],
            "unexpected response framing",
        )
        return answer

    try:
        answered = ask(init()).get("result", {})
        require(answered.get("protocolVersion") == PROTOCOL, "wrong negotiated MCP protocol")
        require(answered.get("serverInfo", {}).get("name") == "Yesko", "unexpected MCP server name")
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        yield ask
        proc.stdin.close()
        require(proc.wait(timeout=4) == 0, "packaged shim failed to close after the fixture")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdin.close()
        proc.stdout.close()


def payload(frame):
    result = frame.get("result")
    require(isinstance(result, dict) and not result.get("isError"), "fixture call rejected")
    values = result.get("content")
    require(isinstance(values, list) and len(values) == 1, "unexpected result data")
    return json.loads(values[0]["text"])


def check_allowed(args):
    require(os.geteuid() == args.supervisor_uid, "run the allow probe as the fixture supervisor")
    binary = check_binary(args.yesko)
    with through_shim(binary) as call:
        tools = call(rpc(2, "tools/list", {})).get("result", {}).get("tools", [])
        expected = {
            "legacy": LEGACY_WEB_TOOL_IDS,
            "desktop": EXPANDED_DESKTOP_WEB_TOOL_IDS,
            "desktop-input": FULL_WEB_TOOL_IDS,
            "private-apps": ISOLATED_WEB_TOOL_IDS,
        }[args.catalog]
        require(
            len(tools) == len(expected)
            and {item.get("name") for item in tools} == expected
            and all(item.get("inputSchema", {}).get("type") == "object" for item in tools),
            "full explicitly configured fixture inventory did not match",
        )
        listed = payload(call(tools_call(3, "list_files", {"path": "."}))).get("entries", [])
        require(
            len(listed) == 1 and listed[0].get("name") == MARKER,
            "worker is not serving the dedicated empty fixture workspace",
        )
        proof = payload(call(tools_call(4, "read_file", {"path": MARKER})))
        require(
            proof.get("content", "").rstrip("\n") == MARKER_TEXT,
            "workspace did not contain the expected synthetic marker",
        )
        if args.program_tools:
            check_programs(call, args)
    print(f"PASS: configured supervisor, {len(expected)} schemas, isolated marker list/read")
    if args.program_tools:
        print("PASS: fixed workspace printf and OS denial of supervisor-only placeholder")
        print("PASS: ordinary owner command identity, owner-manager cgroup, bounded timeout and explicit job stop")
    else:
        print("NOT RUN: isolated program and supervisor-only placeholder boundary")
    print("NOT RUN: graphical authorization or elevated commands")
    return 0


def check_programs(call, args):
    # Credential-shaped placeholder only, never a real credential: the
    # operator creates an empty file under the supervisor's 0700 fixture dir.
    marker = Path(args.synthetic_boundary)
    require(
        marker.is_absolute() and marker.resolve(strict=True) == marker
        and marker.name == "synthetic-control-plane-marker"
        and marker.parent.parent == Path("/tmp")
        and marker.parent.name.startswith("yesko-full-native-"),
        "synthetic boundary marker does not belong to a native fixture",
    )
    info = marker.lstat()
    parent = marker.parent.lstat()
    require(
        stat.S_ISREG(info.st_mode) and info.st_uid == args.supervisor_uid
        and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 0
        and info.st_nlink == 1 and parent.st_uid == args.supervisor_uid
        and stat.S_IMODE(parent.st_mode) == 0o700,
        "synthetic marker must be an empty supervisor-only fixture file",
    )
    proof = payload(call(tools_call(5, "run_command", {
            "command": "/usr/bin/printf", "args": ["%s", COMMAND_TEXT],
            "cwd": ".", "timeoutMs": 3000,
    })))
    require(
        proof.get("code") == 0 and proof.get("stdout") == COMMAND_TEXT,
        "fixed harmless printf failed in the fixture workspace",
    )
    boundary = payload(call(tools_call(6, "run_command", {
        "command": "/usr/bin/test", "args": ["!", "-r", str(marker)],
        "cwd": ".", "timeoutMs": 3000,
    })))
    require(
        boundary.get("code") == 0,
        "owner worker can read the supervisor-only synthetic fixture marker",
    )
    check_owner_commands(call, args.desktop_uid, args.desktop_gid)


def check_owner_commands(call, desktop_uid, desktop_gid):
    expected_inheritable = read_owner_manager_inheritable(desktop_uid, desktop_gid)
    # Only the non-elevated fixture command's own identity fields are read.
    # This does NOT test Polkit, prompt freshness or a privileged action.
    proof = payload(call(tools_call(7, "run_command", {
        "command": "/usr/bin/grep", "args": ["-E", "^(Uid|Gid|NoNewPrivs|CapInh|CapPrm|CapEff|CapBnd|CapAmb):", "/proc/self/status"],
        "cwd": ".", "timeoutMs": 3000,
    })))
    output = proof.get("stdout")
    require(proof.get("code") == 0 and isinstance(output, str) and len(output) <= 2048
            and not proof.get("truncated"), "ordinary owner metadata probe failed")
    validate_proc_identity(output.splitlines(), desktop_uid, desktop_gid, role="owner",
                           owner_inheritable=expected_inheritable)

    context = payload(call(tools_call(8, "run_command", {
        "command": "/usr/bin/cat", "args": ["/proc/self/cgroup"], "cwd": ".", "timeoutMs": 3000,
    })))
    membership = context.get("stdout")
    require(context.get("code") == 0 and isinstance(membership, str) and len(membership) <= 2048
            and not context.get("truncated"), "ordinary child cgroup probe failed")
    owner_cgroup(membership.splitlines(), desktop_uid)
    require(read_owner_manager_inheritable(desktop_uid, desktop_gid) == expected_inheritable,
            "desktop manager inheritable baseline changed during the fixture")

    timer = payload(call(tools_call(9, "run_command", {
        "command": "/usr/bin/sleep", "args": ["15"], "cwd": ".", "timeoutMs": 1000,
    })))
    # TimeoutPending also sets timedOut, but yields truncated output and no
    # collected exit status. Require the actual signalled child result.
    require(timer.get("timedOut") is True and timer.get("requestInterrupted") is not True
            and "code" in timer and timer["code"] is None
            and timer.get("signal") in ("SIGTERM", "SIGKILL")
            and timer.get("mayHavePartiallyCompleted") is True
            and timer.get("truncated") is not True and timer.get("stdout") == "",
            "isolated foreground timeout did not yield a reaped fixture child")

    # A separate short-lived inert job proves that stop is functional on
    # ordinary user processes. Stop only the exact returned job ID, never
    # an existing session; there is no privileged process or real data.
    job = payload(call(tools_call(10, "run_long_command", {
        "command": "/usr/bin/sleep", "args": ["15"], "cwd": ".",
    })))
    job_id = job.get("id")
    require(isinstance(job_id, str) and job_id.startswith("yesko-p-")
            and 8 < len(job_id) <= 128 and job.get("running") is True,
            "fixture background sleep did not return a running job")
    stopped = payload(call(tools_call(11, "process_stop", {"id": job_id})))
    require(stopped.get("id") == job_id and stopped.get("stopped") is True
            and stopped.get("running") is False and stopped.get("cleanupPending") is False,
            "fixture background job stop was not confirmed")


def check_denied(args):
    require(os.geteuid() != args.supervisor_uid, "deny probe needs a distinct non-root fixture UID")
    # Use an ordinary fixture transport handshake. A completed connect proves
    # DAC allowed the test group. The admitted UID, not the group alone, must
    # decide access. Never request a tool from the denial probe.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        try:
            client.connect(str(SOCKET))
        except PermissionError:
            require(args.role != "owner-deny", "owner probe must reach the kernel peer check")
            print("PASS: DAC denial; NOT PROVEN: peer UID check (fixture group could not connect)")
            return 77
        try:
            client.sendall(json.dumps(init()).encode("utf-8") + b"\n")
            reply = client.recv(4096)
        except (BrokenPipeError, ConnectionResetError):
            reply = b""
        require(not reply, "worker should close before sending any MCP reply to this UID")
    print("PASS: direct socket connection received no MCP reply from the worker")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("allow", "deny", "owner-deny"))
    parser.add_argument("--fixture-only", action="store_true", required=True)
    parser.add_argument("--supervisor-uid", type=int, required=True)
    parser.add_argument("--supervisor-gid", type=int, required=True)
    parser.add_argument("--yesko", help="exact root-owned packaged binary for the allow probe")
    parser.add_argument("--program-tools", action="store_true")
    catalogs = parser.add_mutually_exclusive_group()
    catalogs.add_argument("--expanded-desktop-catalog", dest="catalog", action="store_const",
                          const="desktop", default="legacy",
                          help="expect the explicitly configured 31-name disposable fixture")
    catalogs.add_argument("--desktop-input-catalog", dest="catalog", action="store_const",
                          const="desktop-input",
                          help="expect the explicitly configured 34-name disposable fixture")
    catalogs.add_argument("--private-app-catalog", dest="catalog", action="store_const",
                          const="private-apps",
                          help="expect the explicitly configured 36-name disposable fixture")
    parser.add_argument("--desktop-uid", type=int, help="expected non-root owner fixture UID")
    parser.add_argument("--desktop-gid", type=int, help="expected non-root owner fixture GID")
    parser.add_argument("--synthetic-boundary", help="empty 0600 synthetic placeholder, never a key")
    args = parser.parse_args()
    try:
        transport = read_transport()
        uid, gid = os.geteuid(), os.getegid()
        require(
            uid != 0 and gid != 0 and os.getuid() == uid and os.getgid() == gid
            and args.supervisor_uid == transport["supervisor_uid"]
            and args.supervisor_gid == transport["supervisor_gid"]
            and ((args.role == "owner-deny" and uid == transport["owner_uid"] and gid == transport["owner_gid"])
                 or (args.role == "allow" and uid == args.supervisor_uid and gid == args.supervisor_gid)
                 or (args.role == "deny" and uid not in (transport["owner_uid"], args.supervisor_uid)
                     and gid == args.supervisor_gid)),
            "use the exact pinned non-root fixture identity for this role",
        )
        require(
            args.role == "owner-deny" or "NoNewPrivs:\t1" in Path("/proc/self/status").read_text().splitlines(),
            "launch the fixture probe with no_new_privs",
        )
        require(
            args.role == "allow" and bool(args.yesko)
            or args.role != "allow" and not args.yesko and not args.program_tools and args.catalog == "legacy",
            "the allow probe needs the packaged binary; the deny probe takes no program",
        )
        require(
            args.program_tools == bool(args.synthetic_boundary),
            "explicit program check needs an empty synthetic boundary placeholder",
        )
        require(
            (args.program_tools and args.desktop_uid == transport["owner_uid"]
             and args.desktop_gid == transport["owner_gid"])
            or (not args.program_tools and args.desktop_uid is None and args.desktop_gid is None),
            "program check needs the distinct non-root desktop fixture UID and GID",
        )
        before = exact_socket(transport["owner_uid"], args.supervisor_gid)
        result = check_allowed(args) if args.role == "allow" else check_denied(args)
        require(exact_socket(transport["owner_uid"], args.supervisor_gid) == before,
                "fixture listener changed during the probe")
        return result
    except CheckError as error:
        print(f"FAIL: {error}", file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        # Never echo tool output, profile contents, environment or keys.
        print("FAIL: isolated native fixture did not yield a valid response", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
