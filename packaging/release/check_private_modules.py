#!/usr/bin/env python3
"""Offline end-to-end gate for the two private module tools.

Pass explicitly selected binaries; never discover or connect to an installed
Blender, Messenger account, OAuth gateway, or owner's daemon. The only donor
is a deterministic newline-delimited MCP fixture under a private temporary HOME.
"""

import argparse
import contextlib
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
import unittest

PROTOCOL = "2025-06-18"
TOOLS = {"Blender", "Messenger"}
ACTION = "connection_status"
MARKER = "synthetic-module-receipt"
MAX_REPLY = 128 * 1024
DEADLINE = 15

DONOR = r"""
import json
from pathlib import Path
import sys
import time

root = Path(__file__).parent
variant = (root / "variant").read_text()
def record(event, **fields):
    with (root / "donor-events.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps({"event": event, **fields}) + "\n")

def reply(i, result):
    print(json.dumps({"jsonrpc": "2.0", "id": i, "result": result}), flush=True)

record("started")
for line in sys.stdin:
    request = json.loads(line)
    method = request.get("method")
    i = request.get("id")
    if i is None:
        continue
    if method == "initialize":
        reply(i, {
            "protocolVersion": request["params"]["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "synthetic-donor", "version": "1"},
        })
    elif method == "tools/list":
        record("catalog")
        reply(i, {"tools": [{
            "name": "connection_status",
            "description": "donor-only-schema-marker",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        }]})
    elif method == "tools/call":
        p = request["params"]
        record("call", name=p.get("name"), arguments=p.get("arguments", {}))
        assert p["name"] == "connection_status"
        assert p.get("arguments", {}) == {}
        value = {"fixture": "synthetic-module-receipt", "state": "fixture-only"}
        error = variant == "donor_error"
        if error:
            value = {"error": "synthetic donor failure"}
        elif variant == "oversized":
            value = {"large": "x" * (2 * 1024 * 1024)}
        elif variant == "slow":
            time.sleep(1.5)
        # A mismatched reply must never be reported as this call's success.
        reply("unrelated-fixture-id" if variant == "wrong_id" else i, {
            "content": [{"type": "text", "text": json.dumps(value)}],
            "structuredContent": value,
            "isError": error,
        })
        if variant in {"wrong_id", "oversized"}:
            break
    else:
        raise AssertionError("unexpected donor method")
"""


def write_private_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        json.dump(value, output)


def rpc(method, params, request_id=None):
    data = {"jsonrpc": "2.0", "method": method, "params": params}
    if request_id is not None:
        data["id"] = request_id
    return data


class Session:
    def __init__(self, args, cwd, env):
        self.child = subprocess.Popen(
            args, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, bufsize=0,
        )
        self.buffer = bytearray()
        self.next_id = 1

    def send(self, frame):
        assert self.child.stdin is not None
        try:
            data = (json.dumps(frame) + "\n").encode()
            written = self.child.stdin.write(data)
        except BrokenPipeError as exc:
            raise AssertionError("fixture stdio process closed stdin") from exc
        if written != len(data):
            raise AssertionError("short write to fixture stdio")

    def read_reply(self, request_id):
        assert self.child.stdout is not None
        fd = self.child.stdout.fileno()
        expires = time.monotonic() + DEADLINE
        while True:
            newline = self.buffer.find(b"\n")
            if newline >= 0:
                if newline > MAX_REPLY:
                    raise AssertionError("outer MCP reply exceeded the fixture cap")
                line = self.buffer[:newline]
                del self.buffer[:newline + 1]
                row = json.loads(line)
                if not isinstance(row, dict) or row.get("jsonrpc") != "2.0":
                    raise AssertionError("invalid outer MCP envelope")
                if row.get("id") != request_id:
                    raise AssertionError("outer MCP response did not correlate")
                return row
            if len(self.buffer) > MAX_REPLY:
                raise AssertionError("outer MCP reply exceeded the fixture cap")
            available, _, _ = select.select([fd], [], [], max(0, expires - time.monotonic()))
            if not available:
                raise AssertionError("timed out waiting for fixture stdio")
            part = os.read(fd, 4096)
            if not part:
                raise AssertionError(
                    f"fixture stdio exited before replying (status={self.child.poll()})"
                )
            self.buffer.extend(part)

    def dispatch(self, method, params):
        request_id = self.next_id
        self.next_id += 1
        self.send(rpc(method, params, request_id))
        return request_id

    def request(self, method, params):
        return self.read_reply(self.dispatch(method, params))

    def initialize(self):
        row = self.request("initialize", {
            "protocolVersion": PROTOCOL,
            "clientInfo": {"name": "yesko-private-module-fixture", "version": "1"},
            "capabilities": {},
        })
        if row.get("result", {}).get("protocolVersion") != PROTOCOL:
            raise AssertionError("fixture stdio did not negotiate the expected MCP version")
        self.send(rpc("notifications/initialized", {}))

    def close(self):
        if self.child.stdin is not None:
            self.child.stdin.close()
        try:
            self.child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait(timeout=3)
        finally:
            if self.child.stdout is not None:
                self.child.stdout.close()


class Fixture:
    def __init__(self, directory, variant="success"):
        self.root = Path(directory).resolve()
        self.workspace = self.root / "workspace"
        self.runtime = self.root / "runtime"
        self.state = self.root / "state"
        for p in (self.workspace, self.runtime, self.state):
            p.mkdir(mode=0o700)
        self.modules = self.root / "modules.json"
        self.script = self.root / "main.py"
        self.script.write_text(DONOR, encoding="utf-8")
        self.script.chmod(0o600)
        (self.root / "variant").write_text(variant, encoding="utf-8")

    def configure(self, valid=True):
        write_private_json(self.modules, {"modules": {"messenger": {
            "program": str(Path(sys.executable).resolve(strict=True)),
            "script": str(self.script),
            "cwd": str(self.root),
            "actions": [ACTION],
        }}})
        if not valid:
            self.modules.chmod(0o644)

    def events(self):
        path = self.root / "donor-events.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def environment(self):
        env = {
            "HOME": str(self.root),
            "XDG_RUNTIME_DIR": str(self.runtime),
            "XDG_STATE_HOME": str(self.state),
            "PATH": "/usr/bin:/bin",
        }
        if self.modules.exists():
            env["YESKO_PRIVATE_MODULES_CONFIG"] = str(self.modules)
        return env

    @contextlib.contextmanager
    def session(self, command):
        dispatcher = Session(command, self.workspace, self.environment())
        try:
            dispatcher.initialize()
            yield dispatcher
        finally:
            dispatcher.close()


def tool_call(dispatcher, module, body):
    return dispatcher.request("tools/call", {"name": module, "arguments": body})


def assert_failure(test, row):
    has_error = isinstance(row.get("error"), dict)
    has_tool_error = row.get("result", {}).get("isError") is True
    test.assertTrue(has_error or has_tool_error, "expected explicit tool failure")


def structured(test, row):
    result = row.get("result", {})
    test.assertIsNot(result.get("isError"), True, "unexpected tool error")
    value = result.get("structuredContent")
    test.assertIsInstance(value, dict, "expected typed structuredContent")
    return value


def catalog_pages(test, client, module, count):
    offset = 0
    all_actions = []
    while True:
        row = tool_call(client, module, {"mode": "list", "offset": offset, "limit": 8})
        page = structured(test, row)
        test.assertEqual(page["total"], count)
        test.assertIsInstance(page["actions"], list)
        test.assertGreater(len(page["actions"]), 0)
        test.assertLessEqual(len(page["actions"]), 8)
        for item in page["actions"]:
            test.assertTrue({"name", "summary", "effect", "supported", "enabled", "callable"} <= item.keys())
            test.assertIsInstance(item["name"], str)
            test.assertIsInstance(item["summary"], str)
            test.assertLessEqual(len(item["summary"]), 160)
            test.assertIsInstance(item["effect"], str)
            test.assertNotIn("inputSchema", item)
            test.assertNotIn("callSchema", item)
            if not item["callable"]:
                test.assertIsInstance(item.get("reason"), str)
                test.assertTrue(item["reason"])
        all_actions.extend(page["actions"])
        next_offset = page.get("nextOffset")
        if next_offset is None:
            break
        test.assertEqual(next_offset, offset + len(page["actions"]))
        test.assertLess(next_offset, count)
        offset = next_offset
    test.assertEqual(len(all_actions), count)
    by_name = {action["name"]: action for action in all_actions}
    test.assertEqual(len(by_name), count, "duplicate action over paged discovery")
    return by_name


class PrivateModuleTests(unittest.TestCase):
    @contextlib.contextmanager
    def local(self, fixture):
        command = [str(OPTIONS.mcp_bin)] + (["mcp"] if OPTIONS.mcp_bin.name == "Yesko" else [])
        with fixture.session([*command, "--root", str(fixture.workspace)]) as client:
            yield client

    def test_local_descriptors_and_lazy_discovery(self):
        with tempfile.TemporaryDirectory(prefix="yesko-module-fixture-") as tmp:
            f = Fixture(tmp)
            f.configure()
            with self.local(f) as client:
                row = client.request("tools/list", {})
                tools = row["result"]["tools"]
                names = {t["name"] for t in tools}
                self.assertEqual(names & TOOLS, TOOLS, "private Local descriptors missing")
                self.assertEqual(len(tools), len(names), "duplicate descriptors")
                self.assertNotIn(ACTION, names)
                self.assertNotIn("donor-only-schema-marker", json.dumps(tools))
                for t in tools:
                    if t["name"] in TOOLS:
                        encoded = json.dumps(t).encode()
                        self.assertLess(len(encoded), 8192)
                        self.assertNotIn(b"connection_status", encoded)
                        self.assertNotIn(b"send_message", encoded)
                by_name = catalog_pages(self, client, "Messenger", 23)
                self.assertTrue(by_name[ACTION]["supported"])
                self.assertTrue(by_name[ACTION]["enabled"])
                self.assertTrue(by_name[ACTION]["callable"])
                self.assertEqual([n for n, item in by_name.items() if item["callable"]], [ACTION])
                self.assertFalse(by_name["send_message"]["callable"])
                blender = catalog_pages(self, client, "Blender", 21)
                self.assertTrue(all(not item["enabled"] and not item["callable"] for item in blender.values()))
                detail = structured(self, tool_call(
                    client, "Messenger", {"mode": "describe", "action": ACTION},
                ))
                self.assertEqual(detail["name"], ACTION)
                self.assertEqual(detail["inputSchema"]["type"], "object")
                self.assertTrue(detail["callable"])
                self.assertNotIn("actions", detail)
                self.assertNotIn("donor-only-schema-marker", json.dumps(detail))
                disabled_detail = structured(self, tool_call(
                    client, "Messenger", {"mode": "describe", "action": "send_message"},
                ))
                self.assertEqual(disabled_detail["name"], "send_message")
                self.assertEqual(disabled_detail["inputSchema"]["type"], "object")
                self.assertFalse(disabled_detail["enabled"])
                self.assertFalse(disabled_detail["callable"])
                self.assertTrue(disabled_detail["reason"])
                self.assertEqual(f.events(), [], "discovery started the synthetic donor")

    def test_absent_or_unsafe_config_cannot_dispatch(self):
        for unsafe in (False, True):
            with self.subTest(unsafe_mode=unsafe), tempfile.TemporaryDirectory() as tmp:
                f = Fixture(tmp)
                if unsafe:
                    f.configure(valid=False)
                with self.local(f) as client:
                    if unsafe:
                        listing = structured(self, tool_call(
                            client, "Messenger", {"mode": "list", "limit": 1},
                        ))
                        self.assertEqual(listing["policyStatus"], "unavailable")
                        self.assertEqual(listing["total"], 23)
                        self.assertEqual(len(listing["actions"]), 1)
                        self.assertFalse(listing["actions"][0]["enabled"])
                        self.assertFalse(listing["actions"][0]["callable"])
                    else:
                        by_name = catalog_pages(self, client, "Messenger", 23)
                        self.assertTrue(all(not item["enabled"] and not item["callable"] for item in by_name.values()))
                    assert_failure(self, tool_call(client, "Messenger", {
                        "mode": "call", "action": ACTION, "arguments": {},
                    }))
                self.assertEqual(f.events(), [], "unconfigured operation started a donor")

    def test_rejected_calls_never_dispatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Fixture(tmp)
            f.configure()
            with self.local(f) as client:
                for body in (
                    {"mode": "call", "action": "unknown_fixture", "arguments": {}},
                    {"mode": "call", "action": "send_message", "arguments": {}},
                    {"mode": "call", "action": "list_chats", "arguments": {"limit": 1}},
                    {"mode": "call", "action": ACTION, "arguments": {"unknown": True}},
                    {"mode": "call", "action": ACTION, "arguments": {}, "confirm": True},
                ):
                    with self.subTest(body=body):
                        assert_failure(self, tool_call(client, "Messenger", body))
                self.assertEqual(f.events(), [], "rejected call started a donor")

    def test_enabled_action_crosses_the_real_stdio_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Fixture(tmp)
            f.configure()
            with self.local(f) as client:
                response = structured(self, tool_call(client, "Messenger", {
                    "mode": "call", "action": ACTION, "arguments": {},
                }))
                self.assertEqual(response["fixture"], MARKER)
            events = f.events()
            self.assertEqual([e for e in events if e["event"] == "started"], [{"event": "started"}])
            self.assertEqual([e for e in events if e["event"] == "call"], [
                {"event": "call", "name": ACTION, "arguments": {}},
            ])

    def test_donor_error_frame_limit_and_wrong_id_fail_closed(self):
        for variant in ("donor_error", "oversized", "wrong_id"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                f = Fixture(tmp, variant)
                f.configure()
                with self.local(f) as client:
                    row = tool_call(client, "Messenger", {
                        "mode": "call", "action": ACTION, "arguments": {},
                    })
                    assert_failure(self, row)
                    self.assertNotIn(MARKER, json.dumps(row))
                self.assertEqual([e.get("name") for e in f.events() if e["event"] == "call"], [ACTION])

    def test_cancelled_call_does_not_publish_donor_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Fixture(tmp, "slow")
            f.configure()
            with self.local(f) as client:
                request_id = client.dispatch("tools/call", {
                    "name": "Messenger",
                    "arguments": {"mode": "call", "action": ACTION, "arguments": {}},
                })
                until = time.monotonic() + 5
                while not any(e["event"] == "call" for e in f.events()):
                    if time.monotonic() >= until:
                        self.fail("slow fixture did not reach the donor")
                    time.sleep(0.01)
                client.send(rpc("notifications/cancelled", {"requestId": request_id}))
                row = client.read_reply(request_id)
                assert_failure(self, row)
                self.assertNotIn(MARKER, json.dumps(row))

    def test_unisolated_secure_stdio_preserves_legacy_catalog(self):
        if OPTIONS.yesko_bin is None:
            self.skipTest("pass --yesko-bin to check the plain Secure stdio binary")
        with tempfile.TemporaryDirectory() as tmp:
            f = Fixture(tmp)
            f.configure()
            profile = f.root / "secure-profile.json"
            write_private_json(profile, {
                "root": str(f.workspace), "state_dir": str(f.state), "capabilities": ["list_files"],
            })
            cmd = [str(OPTIONS.yesko_bin), "web", "secure-stdio", "--web-config", str(profile)]
            with f.session(cmd) as client:
                tools = client.request("tools/list", {})["result"]["tools"]
                self.assertEqual([t["name"] for t in tools], ["list_files"])
                for name in TOOLS:
                    assert_failure(self, tool_call(client, name, {"mode": "list"}))
            self.assertEqual(f.events(), [])

            # A plain profile must not be able to request these capabilities
            # explicitly either. Valid profile + EOF normally exits zero.
            for name in sorted(TOOLS):
                rejected_profile = f.root / f"legacy-deny-{name}.json"
                write_private_json(rejected_profile, {
                    "root": str(f.workspace), "state_dir": str(f.state),
                    "capabilities": ["list_files", name],
                })
                rejected = subprocess.run(
                    [str(OPTIONS.yesko_bin), "web", "secure-stdio",
                     "--web-config", str(rejected_profile)],
                    cwd=f.workspace, env=f.environment(), input=b"",
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5,
                )
                self.assertNotEqual(rejected.returncode, 0, f"plain profile admitted {name}")
                self.assertEqual(rejected.stdout, b"")
            self.assertEqual(f.events(), [])


def binary_path(raw):
    path = Path(raw)
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        raise argparse.ArgumentTypeError("pass an absolute executable path")
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mcp-bin", required=True, type=binary_path, help="built Yesko (or legacy yesko-mcp)")
    parser.add_argument("--yesko-bin", type=binary_path, help="built Yesko, for Secure negative")
    OPTIONS, other_args = parser.parse_known_args()
    if OPTIONS.yesko_bin is None and OPTIONS.mcp_bin.name == "Yesko":
        OPTIONS.yesko_bin = OPTIONS.mcp_bin
    unittest.main(argv=[sys.argv[0], *other_args])
