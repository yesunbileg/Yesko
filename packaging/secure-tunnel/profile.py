"""Render a private stdio tunnel profile, without credentials or service changes."""

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import stat
import sys
import unicodedata


TUNNEL_ID = re.compile(r"tunnel_[a-z0-9]{32}")
WAYLAND_NAME = re.compile(r"wayland-[0-9]{1,5}")
HYPRLAND_SIGNATURE = re.compile(r"[a-zA-Z0-9_-]{1,200}")


def literal_path(value, label):
    """Refuse relative paths, alternate spellings and unsafe input characters."""
    if not isinstance(value, str):
        raise ValueError(f"{label} requires a literal absolute Linux path")
    path = PurePosixPath(value)
    if (path.root != "/" or not path.name or ".." in path.parts or str(path) != value
            or any(unicodedata.category(c) in ("Cc", "Cs", "Cf", "Zl", "Zp") for c in value)):
        raise ValueError(f"{label} requires a literal absolute Linux path")
    return Path(path)


def existing_file(value, label, *, private=False, executable=False):
    path = literal_path(value, label)
    if path.resolve(strict=True) != path:
        raise ValueError(f"{label} must be canonical and cannot follow symlinks")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()):
        raise ValueError(f"{label} must be a regular file owned by you or root")
    mode = stat.S_IMODE(info.st_mode)
    if private:
        if info.st_uid != os.geteuid() or info.st_nlink != 1 or mode != 0o600:
            raise ValueError(f"{label} must be a single-link owner-owned 0600 file")
    if executable and (mode & 0o022 or not os.access(path, os.X_OK)):
        raise ValueError(f"{label} must be executable and not group/world writable")
    return str(path)


def desktop_args(environment):
    """Only copy known non-credential session names, and only on explicit opt-in."""
    runtime = environment.get("XDG_RUNTIME_DIR")
    display = environment.get("WAYLAND_DISPLAY", "")
    if runtime != f"/run/user/{os.geteuid()}" or not WAYLAND_NAME.fullmatch(display):
        raise ValueError("--desktop-session requires the owner's active Wayland session")
    args = [f"XDG_RUNTIME_DIR={runtime}", f"WAYLAND_DISPLAY={display}"]
    signature = environment.get("HYPRLAND_INSTANCE_SIGNATURE", "")
    if signature:
        if not HYPRLAND_SIGNATURE.fullmatch(signature):
            raise ValueError("invalid Hyprland session name")
        args.append(f"HYPRLAND_INSTANCE_SIGNATURE={signature}")
    return args


def render(tunnel_id, binary, web_config, *, desktop=None):
    if not isinstance(tunnel_id, str) or TUNNEL_ID.fullmatch(tunnel_id) is None:
        raise ValueError("expected the dedicated tunnel ID, not an API key")
    binary = existing_file(binary, "--yesko", executable=True)
    if Path(binary).name != "Yesko":
        raise ValueError("--yesko must name the capitalized native Yesko binary")
    web_config = existing_file(web_config, "--web-config", private=True)
    if binary == web_config:
        raise ValueError("Yesko binary and private config must differ")
    arguments = ["/usr/bin/env", "-i", "PATH=/usr/bin:/bin"]
    if desktop is not None:
        arguments.extend(desktop_args(desktop))
    arguments.extend([binary, "web", "secure-stdio", "--web-config", web_config])

    # The official client's strict YAML parser also accepts JSON. Its stdio
    # parser removes shell-style quotes but execs argv without a shell.
    # No control-plane API key or alternate routing channels belong here.
    return json.dumps({
        "config_version": 1,
        "control_plane": {"tunnel_id": tunnel_id, "poll_channels": ["main"]},
        "mcp": {
            "commands": [{"channel": "main", "command": shlex.join(arguments)}],
            "stdio_send_initialized_notification": True,
            "max_concurrent_requests": 1,
        },
        "health": {"listen_addr": "127.0.0.1:0", "show_details": False},
        "log": {"level": "info", "format": "json", "http_raw_unsafe": False},
    }, indent=2, ensure_ascii=False) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tunnel-id", required=True, help="dedicated tunnel ID, not an API key")
    parser.add_argument("--yesko", required=True, help="absolute path to the native Yesko binary")
    parser.add_argument("--web-config", required=True, help="separate owner-private Web config")
    parser.add_argument("--desktop-session", action="store_true", help="pin this Wayland session")
    options = parser.parse_args(argv)
    try:
        result = render(
            options.tunnel_id, options.yesko, options.web_config,
            desktop=os.environ if options.desktop_session else None,
        )
    except ValueError as error:
        parser.error(str(error))
    except OSError:
        parser.error("the selected Yesko binary, config, or policy could not be verified")
    sys.stdout.buffer.write(result.encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
