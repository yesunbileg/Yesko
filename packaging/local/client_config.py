"""Print one isolated Yesko Local configuration; never install or run a client."""
import argparse
import json
from pathlib import PurePosixPath
import sys
import unicodedata

CLIENTS = ("codex", "opencode", "claude-code")
MAX_SOCKET_PATH_BYTES = 107

def literal_path(value, label):
    path = PurePosixPath(value)
    if path.root != "/" or not path.name or ".." in path.parts or str(path) != value:
        raise ValueError(f"{label} must be a normalized absolute Linux path")
    if any(c in "${}" or unicodedata.category(c) in ("Cc", "Cs") for c in value):
        raise ValueError(f"{label} must not contain substitution or control characters")
    return path

def render(client, binary, socket, root=None):
    if literal_path(binary, "--yesko").name != "Yesko":
        raise ValueError("--yesko must name the native capitalized Yesko executable")
    literal_path(socket, "--socket")
    if len(socket.encode("utf-8")) > MAX_SOCKET_PATH_BYTES:
        raise ValueError("--socket exceeds the Linux Unix socket pathname limit")
    if binary == socket:
        raise ValueError("--yesko and --socket must name different paths")
    args = ["mcp", "--socket", socket]
    if root is not None:
        literal_path(root, "--root")
        args += ["--root", root]
    if client == "codex":
        return (
            "[mcp_servers.yesko]\n"
            f"command = {json.dumps(binary, ensure_ascii=False)}\n"
            f"args = {json.dumps(args, ensure_ascii=False)}\n"
        )
    if client == "opencode":
        config = {"mcp": {"servers": {
            "yesko": {"type": "local", "command": [binary, *args]},
        }}}
    elif client == "claude-code":
        config = {"mcpServers": {
            "yesko": {"type": "stdio", "command": binary, "args": args},
        }}
    else:
        raise ValueError("unknown client")
    return json.dumps(config, ensure_ascii=False, indent=2) + "\n"

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, choices=CLIENTS)
    parser.add_argument("--yesko", required=True, help="absolute path to native Yesko")
    parser.add_argument("--socket", required=True, help="absolute daemon socket path")
    parser.add_argument("--root", help="optional canonical subworkspace within daemon root")
    a = parser.parse_args(argv)
    try:
        config = render(a.client, a.yesko, a.socket, a.root)
    except ValueError as error:
        parser.error(str(error))
    sys.stdout.buffer.write(config.encode("utf-8"))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
