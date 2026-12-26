"""Exercise the exact Local MCP catalog and an invalid, non-capturing tool call."""
import json
import subprocess


GROUPS = {
    "desktop_look": {"snapshot", "apps", "screenshot", "zoom", "ui", "wait"},
    "desktop_act": {"launch", "window", "activate", "click", "drag", "keyboard"},
}
DESKTOP = {
    "app_launch", "app_list", "capture_screenshot",
    "desktop_click", "desktop_drag", "desktop_keyboard", "desktop_snapshot",
    "desktop_ui", "desktop_ui_action", "desktop_wait", "desktop_zoom", "window_action",
}


def check_catalog(tools, grouped):
    expected = {"Blender", "Messenger"} | (set(GROUPS) if grouped else DESKTOP)
    if sorted(tool["name"] for tool in tools) != sorted(expected):
        return False
    if grouped:
        for tool in tools:
            operations = GROUPS.get(tool["name"])
            if operations:
                choices = tool["inputSchema"]["properties"]["call"]["anyOf"]
                if sorted(branch["properties"]["op"]["enum"] for branch in choices) != sorted(
                    [op] for op in operations
                ):
                    return False
    return True


def probe(command, root, env):
    grouped = env.get("YESKO_MCP_GROUPED") == "1"
    args = {"target": {"kind": "region", "x": 0, "y": 0, "width": 0, "height": 1}}
    call = ({"name": "desktop_look", "arguments": {"call": {"op": "screenshot", **args}}}
            if grouped else {"name": "capture_screenshot", "arguments": args})
    packets = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-03-26",
                    "clientInfo": {"name": "yesko-installer", "version": "0.3.0"},
                    "capabilities": {}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": call},
    ]
    proc = subprocess.run(command, input="".join(json.dumps(p) + "\n" for p in packets),
                          text=True, capture_output=True, env=env, cwd=root, timeout=12)
    if proc.returncode:
        return False, False
    rows = {row["id"]: row.get("result", {}) for row in map(json.loads, proc.stdout.splitlines())}
    connected = (rows[1]["serverInfo"]["name"] == "Yesko"
                 and check_catalog(rows[2]["tools"], grouped))
    rejected = (rows[3].get("isError") is True
                and rows[3].get("content") == [{"type": "text", "text": "Invalid tool arguments."}])
    return connected, rejected
