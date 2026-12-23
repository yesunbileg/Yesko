#!/usr/bin/env python3
"""Check the full Secure Tunnel transport using an already-isolated Linux fixture.

This driver does not provision accounts, enable services, use OpenAI, or take
credentials. Run only on a disposable offline fixture with a pre-created owner
worker and two non-root client UIDs. The two clients must share the test socket
group; only the configured supervisor UID is admitted by the worker. Never
point this at an operator's active plugin or a real workspace.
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


SOCKET = Path("/run/yesko-secure-tunnel/mcp.sock")
MARKER = "yesko-native-canary.txt"
MARKER_TEXT = "yesko-full-native-fixture-v1"
COMMAND_TEXT = "yesko-native-printf-ok"
PROTOCOL = "2025-06-18"
IDS = {
    "capture_screenshot", "create_directory", "delete_file", "desktop_zoom",
    "edit_block", "get_file_info", "list_files", "list_searches", "move_file",
    "process_input", "process_output", "process_sessions", "process_start",
    "process_stop", "read_file", "read_multiple_files", "run_command",
    "run_long_command", "search_results", "search_start", "search_stop",
    "search_text", "view_image", "write_file",
}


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


def exact_socket(supervisor_gid):
    info = SOCKET.lstat()
    require(
        SOCKET.resolve(strict=True) == SOCKET
        and stat.S_ISSOCK(info.st_mode)
        and info.st_uid == 0
        and info.st_gid == supervisor_gid
        and stat.S_IMODE(info.st_mode) == 0o660,
        "the expected root-owned 0660 fixture socket is absent",
    )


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
def through_shim(binary, supervisor_gid):
    proc = subprocess.Popen(
        [str(binary), "web", "secure-shim", "--supervisor-gid", str(supervisor_gid)],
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
    with through_shim(binary, args.supervisor_gid) as call:
        tools = call(rpc(2, "tools/list", {})).get("result", {}).get("tools", [])
        require(
            len(tools) == 24
            and {item.get("name") for item in tools} == IDS
            and all(item.get("inputSchema", {}).get("type") == "object" for item in tools),
            "full explicitly configured 24-tool fixture inventory did not match",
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
    print("PASS: configured supervisor, 24 schemas, isolated marker list/read")
    if args.program_tools:
        print("PASS: fixed workspace printf and OS denial of supervisor-only placeholder")
    else:
        print("NOT RUN: isolated program and supervisor-only placeholder boundary")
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
            print("PASS: DAC denial; NOT PROVEN: peer UID check (fixture group could not connect)")
            return 77
        try:
            client.sendall(json.dumps(init()).encode("utf-8") + b"\n")
            reply = client.recv(4096)
        except (BrokenPipeError, ConnectionResetError):
            reply = b""
        require(not reply, "worker should close before sending any MCP reply to this UID")
    print("PASS: socket group allowed connect, distinct peer UID was denied before MCP")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("allow", "deny"))
    parser.add_argument("--fixture-only", action="store_true", required=True)
    parser.add_argument("--supervisor-uid", type=int, required=True)
    parser.add_argument("--supervisor-gid", type=int, required=True)
    parser.add_argument("--yesko", help="exact root-owned packaged binary for the allow probe")
    parser.add_argument("--program-tools", action="store_true")
    parser.add_argument("--synthetic-boundary", help="empty 0600 synthetic placeholder, never a key")
    args = parser.parse_args()
    try:
        require(
            os.geteuid() != 0 and os.getegid() == args.supervisor_gid
            and 0 < args.supervisor_uid < 2**32 - 1 and 0 < args.supervisor_gid < 2**32 - 1,
            "use existing non-root test identities with the dedicated primary socket group",
        )
        require(
            "NoNewPrivs:\t1" in Path("/proc/self/status").read_text().splitlines(),
            "launch the fixture probe with no_new_privs",
        )
        require(
            args.role == "allow" and bool(args.yesko)
            or args.role == "deny" and not args.yesko and not args.program_tools,
            "the allow probe needs the packaged binary; the deny probe takes no program",
        )
        require(
            args.program_tools == bool(args.synthetic_boundary),
            "explicit program check needs an empty synthetic boundary placeholder",
        )
        exact_socket(args.supervisor_gid)
        return check_allowed(args) if args.role == "allow" else check_denied(args)
    except CheckError as error:
        print(f"FAIL: {error}", file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        # Never echo tool output, profile contents, environment or keys.
        print("FAIL: isolated native fixture did not yield a valid response", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
