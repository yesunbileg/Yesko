"""Stage reviewable, credential-free system units for full Yesko Web access."""

import argparse
import grp
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import stat
import sys

from profile import TUNNEL_ID, desktop_args, existing_file, literal_path


ACCOUNT = "yesko-tunnel"
LIBEXEC = "/usr/local/libexec/yesko-secure-tunnel"
CONFIG = "/etc/yesko-secure-tunnel"
WORKER_CONFIG = "/etc/yesko-secure-worker"
RUNTIME_PARENT = "/run/yesko-secure-tunnel"
OWNER_RUNTIME = RUNTIME_PARENT + "/owner"
SOCKET = OWNER_RUNTIME + "/mcp.sock"
KEY_SOURCE = CONFIG + "/runtime-api-key"
HEALTH_DIR = "yesko-secure-supervisor"
FD_NAME = "yesko-secure-mcp"
RESUME_UNIT = "yesko-secure-resume.service"
PRIVATE_WEB_STATE = ".yesko-web-private"
# Existing grants remain explicit; the expanded catalog adds only named tools.
LEGACY_WEB_TOOL_IDS = frozenset((
    "capture_screenshot", "create_directory", "delete_file", "desktop_zoom",
    "edit_block", "get_file_info", "list_files", "list_searches",
    "move_file", "process_input", "process_output", "process_sessions",
    "process_start", "process_stop", "read_file", "read_multiple_files",
    "run_command", "run_long_command", "search_results", "search_start",
    "search_stop", "search_text", "view_image", "write_file",
))
DESKTOP_WEB_ADDITIONS = frozenset((
    "app_list", "app_launch", "desktop_snapshot", "window_action",
    "desktop_wait", "desktop_ui", "desktop_ui_action",
))
# These are capabilities the owner may explicitly add; never expand a stored grant.
EXPANDED_DESKTOP_WEB_TOOL_IDS = LEGACY_WEB_TOOL_IDS | DESKTOP_WEB_ADDITIONS
DESKTOP_INPUT_ADDITIONS = frozenset(("desktop_click", "desktop_drag", "desktop_keyboard"))
FULL_WEB_TOOL_IDS = EXPANDED_DESKTOP_WEB_TOOL_IDS | DESKTOP_INPUT_ADDITIONS
PRIVATE_APP_TOOL_IDS = frozenset(("Blender", "Messenger"))
ISOLATED_WEB_TOOL_IDS = FULL_WEB_TOOL_IDS | PRIVATE_APP_TOOL_IDS

MAX_PROFILE_BYTES = 64 * 1024
MAX_POLICY_BYTES = 256 * 1024


def require_id(value, label):
    if type(value) is not int or not 1 <= value < 2**32 - 1:
        raise ValueError(f"{label} must be a nonzero Linux numeric identity")


def account_ids(desktop_user, desktop_group, *, get_user=pwd.getpwnam,
                get_group=grp.getgrnam, groups=os.getgrouplist):
    """Require an existing dedicated non-login account; never create it."""
    account = get_user(ACCOUNT)
    group = get_group(ACCOUNT)
    if (account.pw_uid in (0, desktop_user.pw_uid)
            or group.gr_gid in (0, desktop_group)
            or account.pw_gid != group.gr_gid
            or Path(account.pw_shell).name not in ("nologin", "false")
            or account.pw_dir != "/nonexistent"
            or set(groups(ACCOUNT, account.pw_gid)) != {group.gr_gid}
            or group.gr_mem
            or group.gr_gid in groups(desktop_user.pw_name, desktop_group)):
        raise ValueError("yesko-tunnel must be a distinct dedicated non-login account and group")
    return account.pw_uid, group.gr_gid


def systemd_arg(value):
    """Single literal ExecStart argument, without manager substitutions."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'


def read_authorized_json(path, label, maximum):
    path = existing_file(path, label, private=True)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > maximum):
            raise ValueError(f"{label} is not a bounded, single-link owner-private file")
        raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        raise ValueError(f"{label} is too large")
    def unique_pairs(pairs):
        values = {}
        for key, value in pairs:
            if key in values:
                raise ValueError("duplicate JSON field")
            values[key] = value
        return values
    try:
        return json.loads(raw, object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeDecodeError):
        raise ValueError(f"{label} must contain a valid JSON object") from None


def workspace_path(value, label):
    # Only the exact literal root is an explicit full-filesystem selection.
    return Path("/") if value == "/" else literal_path(value, label)


def validate_documents(worker, policy, desktop_home):
    if not isinstance(worker, dict) or set(worker) != {"root", "state_dir", "capabilities"}:
        raise ValueError("expected exactly root, state_dir and capabilities in the worker profile")
    root = workspace_path(worker["root"], "workspace root")
    state = literal_path(worker["state_dir"], "workspace state directory")
    if root == Path("/"):
        home = literal_path(desktop_home, "desktop home")
        if not state.is_relative_to(home) or PRIVATE_WEB_STATE not in state.relative_to(home).parts:
            raise ValueError("root workspace state must be in an owner-private .yesko-web-private path beneath the desktop home")
    elif root.is_relative_to(state) or state.is_relative_to(root):
        raise ValueError("workspace and state must be separate")
    caps = worker["capabilities"]
    if (not isinstance(caps, list) or not 1 <= len(caps) <= len(ISOLATED_WEB_TOOL_IDS)
            or any(not isinstance(item, str) or item not in ISOLATED_WEB_TOOL_IDS for item in caps)
            or len(caps) != len(set(caps))):
        raise ValueError("expected unique supported, explicitly selected Web capability names")
    if not isinstance(policy, dict) or set(policy) != {"allowedDirectories", "blockedCommands"}:
        raise ValueError("expected exactly allowedDirectories and blockedCommands in the policy")
    dirs = policy["allowedDirectories"]
    if not isinstance(dirs, list) or not 1 <= len(dirs) <= 8:
        raise ValueError("explicit policy must select 1–8 allowed directories")
    if any(not workspace_path(item, "policy directory").is_relative_to(root) for item in dirs):
        raise ValueError("policy directory must be inside its selected workspace")
    blocked = policy["blockedCommands"]
    if not isinstance(blocked, list) or any(not isinstance(item, str) or not item for item in blocked):
        raise ValueError("blockedCommands must be an explicit list of command names")
    return root, state


def check_directories(root, state, policy, owner_uid):
    for path in (root, state, *map(Path, policy["allowedDirectories"])):
        if not path.is_dir() or path.resolve(strict=True) != path:
            raise ValueError("workspace, state and policy directories must exist and be canonical")
    for path in (root, state):
        info = path.stat()
        if path == Path("/"):
            if info.st_uid != 0 or info.st_mode & 0o022 or os.access(path, os.W_OK):
                raise ValueError("filesystem root must remain root-owned and nonwritable by the desktop owner")
        elif info.st_uid != owner_uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("non-root workspace and state must be owner-owned 0700 directories")


def render(tunnel_id, desktop_uid, desktop_gid, supervisor_uid, supervisor_gid,
           desktop_home, worker, policy, *, desktop=None):
    for value, label in ((desktop_uid, "desktop UID"), (desktop_gid, "desktop GID"),
                         (supervisor_uid, "supervisor UID"), (supervisor_gid, "supervisor GID")):
        require_id(value, label)
    if desktop_uid == supervisor_uid or desktop_gid == supervisor_gid:
        raise ValueError("the desktop worker and tunnel supervisor must use distinct identities")
    if TUNNEL_ID.fullmatch(tunnel_id) is None:
        raise ValueError("expected a dedicated tunnel ID, not an API key")
    home = str(literal_path(desktop_home, "desktop home"))
    validate_documents(worker, policy, home)

    profile = {
        "config_version": 1,
        "control_plane": {"tunnel_id": tunnel_id, "poll_channels": ["main"]},
        "mcp": {
            "commands": [{
                "channel": "main",
                "command": shlex.join([
                    "/usr/bin/env", "-i", "PATH=/usr/bin:/bin",
                    LIBEXEC + "/Yesko", "web", "secure-shim",
                ]),
            }],
            "stdio_send_initialized_notification": True,
            # One authenticated stdio stream feeds the native dispatcher.
            # It can run four reads in parallel but still serializes effects.
            "max_concurrent_requests": 4,
        },
        "health": {"listen_addr": "127.0.0.1:0", "show_details": False},
        "log": {"level": "info", "format": "json", "http_raw_unsafe": False},
    }

    desktop_env = ["PATH=/usr/bin:/bin", f"HOME={home}"]
    if desktop is not None:
        desktop_env.extend(desktop_args(desktop))
        current = desktop.get("XDG_CURRENT_DESKTOP", "")
        if current:
            if (not isinstance(current, str) or len(current) > 128
                    or re.fullmatch(r"[A-Za-z0-9_.-]+(?::[A-Za-z0-9_.-]+)*", current) is None):
                raise ValueError("invalid desktop identity")
            desktop_env.append(f"XDG_CURRENT_DESKTOP={current}")
    # env(1) execs in place, preserving LISTEN_PID and the inherited FD. These
    # three names alone are expanded by systemd, not a shell.
    fd_env = ' "LISTEN_PID=${LISTEN_PID}" "LISTEN_FDS=${LISTEN_FDS}" "LISTEN_FDNAMES=${LISTEN_FDNAMES}"'
    worker_args = [
        LIBEXEC + "/Yesko", "web", "secure-socket", "--web-config", WORKER_CONFIG + "/profile.json",
    ]
    worker_exec = (
        "/usr/bin/env -i " + " ".join(map(systemd_arg, desktop_env))
        + fd_env + " " + " ".join(map(systemd_arg, worker_args))
    )
    return {
        "client.yaml": json.dumps(profile, ensure_ascii=False, indent=2) + "\n",
        "profile.json": json.dumps(worker, ensure_ascii=False, indent=2) + "\n",
        "workspace-policy.json": json.dumps(policy, ensure_ascii=False, indent=2) + "\n",
        "transport.json": json.dumps({
            "version": 1,
            "owner_uid": desktop_uid, "owner_gid": desktop_gid,
            "supervisor_uid": supervisor_uid, "supervisor_gid": supervisor_gid,
        }, indent=2) + "\n",
        # Root provisions this one delegated leaf before user socket startup.
        # The setgid directory supplies the socket group without adding the
        # desktop account to the supervisor's group.
        "yesko-secure-tunnel.conf": (
            f"d {RUNTIME_PARENT} 0755 root root -\n"
            f"d {OWNER_RUNTIME} 02710 {desktop_uid} {supervisor_gid} -\n"
        ),
        "yesko-secure-tunnel.socket": f"""[Unit]
Description=Yesko private Unix socket for the dedicated ChatGPT tunnel
ConditionUser={desktop_uid}
ConditionPathIsDirectory={OWNER_RUNTIME}

[Socket]
ListenStream={SOCKET}
SocketMode=0660
RemoveOnStop=yes
Accept=no
Service=yesko-secure-worker.service
FileDescriptorName={FD_NAME}

[Install]
WantedBy=sockets.target
""",
        "yesko-secure-worker.service": f"""[Unit]
Description=Yesko owner Web worker for a private Secure MCP Tunnel
ConditionUser={desktop_uid}
Requires=yesko-secure-tunnel.socket
After=yesko-secure-tunnel.socket

[Service]
Type=simple
ExecStart={worker_exec}
UMask=0077
NoNewPrivileges=no
LimitCORE=0
KillMode=control-group
TimeoutStopSec=15s
""",
        # systemd holds this oneshot through the sleep transaction. Its stop
        # action only queues a restart of the already active system supervisor;
        # it never waits on the desktop worker or changes its credentials.
        RESUME_UNIT: """[Unit]
Description=Reconnect the Yesko private ChatGPT tunnel after system sleep
Before=sleep.target
StopWhenUnneeded=yes
RefuseManualStart=yes
RefuseManualStop=yes

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/true
ExecStop=:/usr/bin/sh -c 'case "$(/usr/bin/systemctl --system is-system-running)" in running|degraded) exec /usr/bin/systemctl --system --no-block --job-mode=fail try-restart yesko-secure-tunnel.service ;; esac'
TimeoutStartSec=5s
TimeoutStopSec=5s
NoNewPrivileges=yes
CapabilityBoundingSet=
LimitCORE=0

[Install]
WantedBy=sleep.target
""",
        "yesko-secure-tunnel.service": f"""[Unit]
Description=Yesko ChatGPT Secure MCP Tunnel supervisor

[Service]
Type=simple
User={ACCOUNT}
Group={ACCOUNT}
RuntimeDirectory={HEALTH_DIR}
RuntimeDirectoryMode=0700
LoadCredential=runtime-api-key:{KEY_SOURCE}
ExecStart=/usr/bin/env -i PATH=/usr/bin:/bin {LIBEXEC}/tunnel-client-runtime run --config {CONFIG}/client.yaml "--control-plane.api-key=file:%d/runtime-api-key" "--health.url-file=%t/{HEALTH_DIR}/health-url"
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectHome=yes
ProtectSystem=strict
ProtectProc=invisible
ProcSubset=pid
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LimitCORE=0
KillMode=control-group
TimeoutStopSec=15s
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
""",
    }


def stage(output, contents):
    output = literal_path(output, "--output")
    if output.parent.resolve(strict=True) != output.parent:
        raise ValueError("--output must have an existing canonical parent")
    output.mkdir(mode=0o700)
    for name, text in contents.items():
        path = output / name
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                       "w", encoding="utf-8") as stream:
            stream.write(text)
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tunnel-id", required=True)
    parser.add_argument("--web-config", required=True)
    parser.add_argument("--workspace-policy", required=True)
    parser.add_argument("--output", required=True, help="fresh absolute staging directory")
    parser.add_argument("--desktop-session", action="store_true", help="pin the active Wayland session")
    options = parser.parse_args(argv)
    try:
        owner_uid, owner_gid = os.geteuid(), os.getegid()
        if owner_uid == 0:
            raise ValueError("run the generator as the desktop owner, never as root")
        owner = pwd.getpwuid(owner_uid)
        tunnel_uid, tunnel_gid = account_ids(owner, owner_gid)
        worker = read_authorized_json(options.web_config, "--web-config", MAX_PROFILE_BYTES)
        policy = read_authorized_json(options.workspace_policy, "--workspace-policy", MAX_POLICY_BYTES)
        root, state = validate_documents(worker, policy, owner.pw_dir)
        check_directories(root, state, policy, owner_uid)
        plan = render(
            options.tunnel_id, owner_uid, owner_gid, tunnel_uid, tunnel_gid,
            owner.pw_dir, worker, policy,
            desktop=os.environ if options.desktop_session else None,
        )
        staged = stage(options.output, plan)
    except KeyError:
        parser.error("the dedicated yesko-tunnel account or group is not provisioned")
    except ValueError as error:
        parser.error(str(error))
    except OSError:
        parser.error("could not verify the selected Web config or stage a fresh directory")
    print(f"Staged {len(plan)} files for operator review at {staged}. Nothing was installed or started.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
