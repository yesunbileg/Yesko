"""Check a reviewed installation without service-manager actions or reading its key.

The optional runtime peer probe sends only initialize to an existing socket;
socket activation could wake a stopped worker if it changes during the check.
"""

import argparse
import ctypes
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess
import sys

from full_plan import ACCOUNT, CONFIG, FD_NAME, KEY_SOURCE, LIBEXEC, RESUME_UNIT, WORKER_CONFIG, account_ids
from profile import literal_path


UNITS = ("yesko-secure-tunnel.socket", "yesko-secure-tunnel.service", "yesko-secure-worker.service")
PROGRAMS = ("Yesko", "yesko-native-worker", "yesko-search-worker", "yesko-image-worker",
            "tunnel-client-runtime")
UNIT_DIRECTORY = Path("/etc/systemd/system")
USER_UNIT_DIRECTORY = Path("/etc/systemd/user")
TMPFILES_DIRECTORY = Path("/etc/tmpfiles.d")
TRANSPORT = Path(WORKER_CONFIG) / "transport.json"
SOCKET = Path("/run/yesko-secure-tunnel/owner/mcp.sock")
LEGACY_SOCKET = Path("/run/yesko-secure-tunnel/mcp.sock")
MAX_STAGE_BYTES = 256 * 1024
MAX_TRANSPORT_BYTES = 4096


def root_path(path, *, mode=None, kind=stat.S_ISREG, gid=0):
    """Check only metadata, including every ancestor; never follow symlinks."""
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError(f"untrusted root-owned ancestor: {parent}")
    info = path.lstat()
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_gid != gid:
        raise ValueError(f"unexpected owner or file type: {path}")
    if mode is not None and stat.S_IMODE(info.st_mode) != mode:
        raise ValueError(f"unexpected access mode: {path}")
    if kind is stat.S_ISREG and info.st_nlink != 1:
        raise ValueError(f"installed file must be a single-link regular file: {path}")
    return info


def bounded_read(path, maximum=MAX_STAGE_BYTES):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise ValueError("plan file must be small and regular")
        data = stream.read(maximum + 1)
    if not data or len(data) > maximum:
        raise ValueError("plan file is missing content or not bounded")
    return data


def transport_value(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_TRANSPORT_BYTES:
        raise ValueError("transport identity file is not bounded")
    def unique(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate transport identity field")
            result[key] = value
        return result
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    ids = ("owner_uid", "owner_gid", "supervisor_uid", "supervisor_gid")
    if (not isinstance(data, dict) or set(data) != {"version", *ids}
            or type(data["version"]) is not int or data["version"] != 1
            or any(type(data[key]) is not int or not 1 <= data[key] < 2**32 - 1 for key in ids)
            or data["owner_uid"] == data["supervisor_uid"]
            or data["owner_gid"] == data["supervisor_gid"]):
        raise ValueError("invalid fixed transport identities")
    return data


def read_transport():
    root_path(TRANSPORT, mode=0o644)
    return transport_value(bounded_read(TRANSPORT, MAX_TRANSPORT_BYTES))


def unit_directory(unit):
    return UNIT_DIRECTORY if unit in (UNITS[1], RESUME_UNIT) else USER_UNIT_DIRECTORY


def check_installed(plan, desktop_uid, desktop_gid, tunnel_uid, tunnel_gid):
    directory = plan.lstat()
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid()
            or stat.S_IMODE(directory.st_mode) != 0o700
            or plan.resolve(strict=True) != plan):
        raise ValueError("reviewed plan must be an owner-private 0700 directory")
    for filename in PROGRAMS:
        root_path(Path(LIBEXEC) / filename, mode=0o755)
    for filename in (*UNITS, RESUME_UNIT, "client.yaml", "transport.json", "yesko-secure-tunnel.conf"):
        installed_dir = (
            Path(CONFIG) if filename == "client.yaml" else
            Path(WORKER_CONFIG) if filename == "transport.json" else
            TMPFILES_DIRECTORY if filename == "yesko-secure-tunnel.conf" else unit_directory(filename)
        )
        target = installed_dir / filename
        root_path(target, mode=0o644)
        if bounded_read(plan / filename) != bounded_read(target):
            raise ValueError(f"installed file differs from the reviewed plan: {filename}")
    for target, unit in (("sleep.target", RESUME_UNIT), ("multi-user.target", UNITS[1])):
        link = UNIT_DIRECTORY / f"{target}.wants" / unit
        root_path(link, kind=stat.S_ISLNK)
        if Path(os.readlink(link)) not in (UNIT_DIRECTORY / unit, Path("..") / unit):
            raise ValueError(f"unexpected {target} activation link for the reviewed {unit}")
    if read_transport() != {"version": 1, "owner_uid": desktop_uid, "owner_gid": desktop_gid,
                            "supervisor_uid": tunnel_uid, "supervisor_gid": tunnel_gid}:
        raise ValueError("root-installed transport identities differ from the checked accounts")
    for filename in ("profile.json", "workspace-policy.json"):
        target = Path(WORKER_CONFIG) / filename
        root_path(target, mode=0o640, gid=desktop_gid)
        if bounded_read(plan / filename) != bounded_read(target):
            raise ValueError(f"installed file differs from the reviewed plan: {filename}")

    # KEY_SOURCE is metadata only. Do not read, hash, open or print the key.
    key = Path(KEY_SOURCE)
    root_path(key, mode=0o400)
    if os.access(key, os.R_OK):
        raise ValueError("the desktop owner unexpectedly has read access to the key source")
    if os.access(Path("/run/credentials/yesko-secure-tunnel.service/runtime-api-key"), os.R_OK):
        raise ValueError("the desktop owner unexpectedly has access to the supervisor runtime credential")
    if any(os.access(Path(path), os.W_OK) for path in (CONFIG, LIBEXEC, WORKER_CONFIG)):
        raise ValueError("the desktop owner must not be able to change supervisor paths")


def unit_properties(unit, names, *, manager=None, allow_missing=False):
    manager = manager or ("system" if unit_directory(unit) == UNIT_DIRECTORY else "user")
    if manager not in ("system", "user"):
        raise ValueError("unexpected service manager")
    command = ["/usr/bin/systemctl", "--" + manager, "show", "--no-pager", "--all",
               *[f"--property={name}" for name in names], unit]
    result = subprocess.run(command, check=False, capture_output=True, text=True, timeout=4)
    pairs = [line.split("=", 1) for line in result.stdout.splitlines() if "=" in line]
    values = dict(pairs)
    if (set(values) != set(names) or len(pairs) != len(values)
            or (result.returncode != 0 and not (allow_missing and values.get("LoadState") == "not-found"))):
        raise ValueError(f"could not verify necessary properties of {unit}")
    return values


def exact_fragment(unit, properties):
    if (properties["FragmentPath"] != str(unit_directory(unit) / unit)
            or properties["DropInPaths"] or properties["NeedDaemonReload"] != "no"):
        raise ValueError(f"loaded unit differs from the reviewed unit: {unit}")


def verify_retired_system_route():
    for unit in (UNITS[0], UNITS[2]):
        props = unit_properties(unit, ("LoadState", "ActiveState", "UnitFileState"),
                                manager="system", allow_missing=True)
        if (props["ActiveState"] != "inactive"
                or not ((props["LoadState"] == "not-found" and not props["UnitFileState"])
                        or (props["LoadState"] == "masked" and props["UnitFileState"] == "masked"))):
            raise ValueError(f"legacy system route remains active or enabled: {unit}")
    if os.path.lexists(LEGACY_SOCKET):
        raise ValueError("legacy root socket remains after migration")


def exact_socket(owner_uid, supervisor_gid):
    outer = root_path(SOCKET.parent.parent, mode=0o755, kind=stat.S_ISDIR)
    parent, node = SOCKET.parent.lstat(), SOCKET.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != owner_uid or parent.st_gid != supervisor_gid
            or stat.S_IMODE(parent.st_mode) != 0o2710
            or not stat.S_ISSOCK(node.st_mode) or node.st_uid != owner_uid or node.st_gid != supervisor_gid
            or stat.S_IMODE(node.st_mode) != 0o660 or node.st_nlink != 1):
        raise ValueError("unexpected delegated socket ownership, mode or type")
    return tuple((item.st_dev, item.st_ino) for item in (outer, parent, node))


def owner_peer_denied(owner_uid, supervisor_gid):
    before = exact_socket(owner_uid, supervisor_gid)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        # A DAC refusal does not reach the worker. Ask no tool and record
        # only the observed no-MCP result: an occupied worker also refuses
        # another session. The separate idle native fixture proves peers.
        client.connect(str(SOCKET))
        try:
            client.sendall(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"fixture-owner-identity","version":"1"},"capabilities":{}}}\n')
            reply = client.recv(1)
        except (ConnectionResetError, BrokenPipeError):
            reply = b""
    if reply or exact_socket(owner_uid, supervisor_gid) != before:
        raise ValueError("owner direct connection was not refused without MCP data")


def owner_cgroup(lines, uid, expected=None):
    groups = [line[3:] for line in lines if line.startswith("0::")]
    prefix = f"/user.slice/user-{uid}.slice/user@{uid}.service/"
    if (len(groups) != 1 or not groups[0].startswith(prefix)
            or not groups[0].endswith("/" + UNITS[2])
            or any(part in ("", ".", "..") for part in groups[0][1:].split("/"))
            or (expected is not None and groups[0] != expected)):
        raise ValueError("ordinary worker is not in the expected owner-manager service cgroup")
    return groups[0]


def process_start_time(proc):
    stat_line = (proc / "stat").read_text(encoding="ascii")
    close = stat_line.rfind(")")
    fields = stat_line[close + 1:].split()
    if close < 0 or len(fields) < 20:
        raise ValueError("could not verify process start identity")
    start = fields[19]
    if not start.isdigit() or int(start) <= 0:
        raise ValueError("could not verify process start identity")
    return start


def verify_owner_manager(proc, uid, group):
    # Authoritative stock systemd query. A failed session/owner lookup is
    # not silently replaced with a guessed user name or environment value.
    library = ctypes.CDLL("libsystemd.so.0")
    get_owner = library.sd_pid_get_owner_uid
    get_owner.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_uint))
    get_owner.restype = ctypes.c_int
    owner = ctypes.c_uint()
    if get_owner(int(proc.name), ctypes.byref(owner)) < 0 or owner.value != uid:
        raise ValueError("systemd could not verify the desktop owner-manager identity")
    owner_cgroup((proc / "cgroup").read_text(encoding="ascii").splitlines(), uid, group)


IDENTITY_FIELDS = frozenset(("Uid", "Gid", "NoNewPrivs", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
# Stock OS UID/GID switching requires these bits to be available to its
# authorized helper. This is only a necessary bound, not an effective
# capability grant or proof of any particular Polkit authorization.
OWNER_BOUND_REQUIRED = (1 << 6) | (1 << 7)  # CAP_SETGID | CAP_SETUID


def identity_fields(lines, fields=IDENTITY_FIELDS):
    selected = {}
    for line in lines:
        key, sep, values = line.partition(":")
        if sep and key in fields:
            if key in selected:
                raise ValueError("duplicate process identity metadata")
            selected[key] = values.strip()
    return selected


def valid_identity(uid, gid):
    return all(type(value) is int and 1 <= value < 2**32 - 1 for value in (uid, gid))


def cap_mask(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{1,16}", value):
        raise ValueError("invalid process capability metadata")
    return int(value, 16)


def read_owner_manager_inheritable(uid, gid):
    """Read the stock user manager's inheritable baseline, never its environment."""
    if not valid_identity(uid, gid):
        raise ValueError("expected an ordinary desktop manager identity")
    unit = f"user@{uid}.service"
    group = f"/user.slice/user-{uid}.slice/{unit}"
    fields = ("LoadState", "ActiveState", "SubState", "MainPID", "ControlGroup")
    props = unit_properties(unit, fields, manager="system")
    if (props["LoadState"] != "loaded" or props["ActiveState"] != "active"
            or props["SubState"] != "running" or props["ControlGroup"] != group
            or not props["MainPID"].isdigit() or int(props["MainPID"]) <= 1):
        raise ValueError("could not verify the expected desktop user manager")
    proc = Path("/proc") / props["MainPID"]
    start = process_start_time(proc)
    def snapshot():
        with (proc / "status").open("r", encoding="ascii", errors="replace") as source:
            selected = identity_fields(source, {"Uid", "Gid", "CapInh"})
        if (selected.get("Uid", "").split() != [str(uid)] * 4
                or selected.get("Gid", "").split() != [str(gid)] * 4):
            raise ValueError("desktop user manager has an unexpected process identity")
        mask = cap_mask(selected.get("CapInh"))
        groups = [line[3:] for line in (proc / "cgroup").read_text(encoding="ascii").splitlines()
                  if line.startswith("0::")]
        # systemd may move its own PID into the matching unit's init.scope.
        # No other descendant (including an application unit) is equivalent.
        if groups not in ([group], [group + "/init.scope"]):
            raise ValueError("desktop user manager is outside its exact system cgroup")
        return mask, groups[0]
    before = snapshot()
    if (snapshot() != before or process_start_time(proc) != start
            or unit_properties(unit, fields, manager="system") != props):
        raise ValueError("desktop user manager changed during the identity check")
    return before[0]


def validate_proc_identity(lines, expected_uid, expected_gid, *, role, owner_inheritable=None):
    """Validate kernel identity fields for the two intentionally distinct roles."""
    if (role not in ("supervisor", "owner") or not valid_identity(expected_uid, expected_gid)
            or (role == "supervisor" and owner_inheritable is not None)
            or (role == "owner" and (type(owner_inheritable) is not int
                                      or not 0 <= owner_inheritable < 2**64))):
        raise ValueError("expected a known unprivileged role and verified owner-manager capability baseline")
    expected_inheritable = 0 if role == "supervisor" else owner_inheritable
    selected = identity_fields(lines)

    # An ordinary worker/child holds no effective, permitted or ambient
    # capabilities. Inheritable bits must match precisely the genuine user
    # manager baseline, not a supplied mask or a guess. Bounding sets follow
    # host policy; a bound or inheritable bit is not an effective grant.
    cap_fields = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
    matches = (
        set(selected) == IDENTITY_FIELDS
        and selected.get("Uid", "").split() == [str(expected_uid)] * 4
        and selected.get("Gid", "").split() == [str(expected_gid)] * 4
        and all(re.fullmatch(r"[0-9a-fA-F]{1,16}", selected.get(key, "")) for key in cap_fields)
        and all(int(selected[key], 16) == 0 for key in ("CapPrm", "CapEff", "CapAmb"))
        and int(selected["CapInh"], 16) == expected_inheritable
        and selected.get("NoNewPrivs") == ("1" if role == "supervisor" else "0")
        and (int(selected["CapBnd"], 16) == 0 if role == "supervisor"
             else int(selected["CapBnd"], 16) & OWNER_BOUND_REQUIRED == OWNER_BOUND_REQUIRED)
    )
    if not matches:
        raise ValueError(f"{role} process identity or capability policy does not match the reviewed plan")


def proc_identity(proc, expected_uid, expected_gid, *, role, owner_inheritable=None):
    # Read only kernel-generated identity/capability fields, not argv/environ.
    with (proc / "status").open("r", encoding="ascii", errors="replace") as source:
        validate_proc_identity(source, expected_uid, expected_gid, role=role, owner_inheritable=owner_inheritable)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, help="reviewed staged plan directory")
    parser.add_argument("--check-socket", action="store_true", help="also check an existing socket")
    parser.add_argument("--check-runtime", action="store_true", help="also check running UID separation")
    options = parser.parse_args(argv)
    try:
        uid, gid = os.geteuid(), os.getegid()
        if uid == 0 or gid == 0 or os.getuid() != uid or os.getgid() != gid:
            raise ValueError("run this access check as the unprivileged desktop owner")
        tunnel_uid, tunnel_gid = account_ids(pwd.getpwuid(uid), gid)
        check_installed(literal_path(options.plan, "--plan"), uid, gid, tunnel_uid, tunnel_gid)
        print("Installation matches the reviewed plan; the desktop UID cannot read the key source.")

        if options.check_socket or options.check_runtime:
            verify_retired_system_route()
            exact_socket(uid, tunnel_gid)
            fragment_fields = ("FragmentPath", "DropInPaths", "NeedDaemonReload")
            props = unit_properties(UNITS[0], ("ActiveState", "FileDescriptorName", *fragment_fields))
            exact_fragment(UNITS[0], props)
            if props["ActiveState"] != "active" or props["FileDescriptorName"] != FD_NAME:
                raise ValueError("the exact socket is not active with the expected descriptor")
            print("Exact owner-manager socket active; dedicated group and retired system route verified.")

        if options.check_runtime:
            exact_fragment(RESUME_UNIT, unit_properties(RESUME_UNIT, fragment_fields))
            owner_inheritable = read_owner_manager_inheritable(uid, gid)
            fields = ("ActiveState", "SubState", "MainPID", "User", "Group", "NoNewPrivileges", "ControlGroup", *fragment_fields)
            for unit, user, group, worker_uid, worker_gid, role in (
                (UNITS[1], ACCOUNT, ACCOUNT, tunnel_uid, tunnel_gid, "supervisor"),
                (UNITS[2], str(uid), str(gid), uid, gid, "owner"),
            ):
                props = unit_properties(unit, fields)
                exact_fragment(unit, props)
                if (props["ActiveState"] != "active" or props["SubState"] != "running"
                        or (role == "supervisor" and (props["User"] != user or props["Group"] != group))
                        or props["NoNewPrivileges"] != ("yes" if role == "supervisor" else "no")
                        or not props["MainPID"].isdigit()
                        or int(props["MainPID"]) <= 1):
                    raise ValueError(f"unexpected unit identity/state: {unit}")
                proc = Path("/proc") / props["MainPID"]
                start = process_start_time(proc)
                proc_identity(proc, worker_uid, worker_gid, role=role,
                              owner_inheritable=owner_inheritable if role == "owner" else None)
                if role == "owner":
                    verify_owner_manager(proc, uid, props["ControlGroup"])
                elif props["ControlGroup"] != "/system.slice/" + UNITS[1]:
                    raise ValueError("supervisor is not in its dedicated system unit cgroup")
                if role == "supervisor" and os.access(proc / "environ", os.R_OK):
                    raise ValueError("desktop UID unexpectedly has OS read access to supervisor environment")
                if (process_start_time(proc) != start or unit_properties(unit, ("MainPID", "ControlGroup"))
                        != {key: props[key] for key in ("MainPID", "ControlGroup")}):
                    raise ValueError("worker or supervisor changed during identity check")
            if os.access(Path("/run/credentials/yesko-secure-tunnel.service/runtime-api-key"), os.R_OK):
                raise ValueError("desktop owner unexpectedly has access to the running supervisor credential")
            if read_owner_manager_inheritable(uid, gid) != owner_inheritable:
                raise ValueError("desktop user manager inheritable baseline changed during preflight")
            owner_peer_denied(uid, tunnel_gid)
            print("Owner direct connection reached the socket but received no MCP data.")
            print("Distinct live worker and supervisor identities verified: ordinary non-root owner, hardened supervisor.")
            print("No graphical authorization or elevated command was tested.")
    except (KeyError, OSError, ValueError, AttributeError, subprocess.SubprocessError) as error:
        if isinstance(error, ValueError):
            parser.error(str(error))
        parser.error("could not verify account, installed metadata, or unit state")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
