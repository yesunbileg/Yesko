"""Check a reviewed full-access installation without starting it or reading its key."""

import argparse
import grp
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys

from full_plan import ACCOUNT, CONFIG, FD_NAME, KEY_SOURCE, LIBEXEC, SOCKET, WORKER_CONFIG, account_ids
from profile import literal_path


UNITS = ("yesko-secure-tunnel.socket", "yesko-secure-tunnel.service", "yesko-secure-worker.service")
PROGRAMS = ("Yesko", "yesko-native-worker", "yesko-search-worker", "yesko-image-worker",
            "tunnel-client-runtime")
UNIT_DIRECTORY = Path("/etc/systemd/system")
MAX_STAGE_BYTES = 256 * 1024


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


def bounded_read(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_STAGE_BYTES:
            raise ValueError("plan file must be small and regular")
        data = stream.read(MAX_STAGE_BYTES + 1)
    if not data or len(data) > MAX_STAGE_BYTES:
        raise ValueError("plan file is missing content or not bounded")
    return data


def check_installed(plan, desktop_gid):
    directory = plan.lstat()
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid()
            or stat.S_IMODE(directory.st_mode) != 0o700
            or plan.resolve(strict=True) != plan):
        raise ValueError("reviewed plan must be an owner-private 0700 directory")
    for filename in PROGRAMS:
        root_path(Path(LIBEXEC) / filename, mode=0o755)
    for filename in (*UNITS, "client.yaml"):
        installed_dir = Path(CONFIG) if filename == "client.yaml" else UNIT_DIRECTORY
        target = installed_dir / filename
        root_path(target, mode=0o644)
        if bounded_read(plan / filename) != bounded_read(target):
            raise ValueError(f"installed file differs from the reviewed plan: {filename}")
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
    if any(os.access(Path(path), os.W_OK) for path in (CONFIG, LIBEXEC, WORKER_CONFIG)):
        raise ValueError("the desktop owner must not be able to change supervisor paths")


def unit_properties(unit, names):
    command = ["/usr/bin/systemctl", "--system", "show", "--no-pager", "--all",
               *[f"--property={name}" for name in names], unit]
    result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=4)
    values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if set(values) != set(names):
        raise ValueError(f"could not verify necessary properties of {unit}")
    return values


def exact_fragment(unit, properties):
    if (properties["FragmentPath"] != str(UNIT_DIRECTORY / unit)
            or properties["DropInPaths"] or properties["NeedDaemonReload"] != "no"):
        raise ValueError(f"loaded unit differs from the reviewed system unit: {unit}")


IDENTITY_FIELDS = frozenset(("Uid", "Gid", "NoNewPrivs", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
# Stock OS UID/GID switching requires these bits to be available to its
# authorized helper. This is only a necessary bound, not an effective
# capability grant or proof of any particular Polkit authorization.
OWNER_BOUND_REQUIRED = (1 << 6) | (1 << 7)  # CAP_SETGID | CAP_SETUID


def validate_proc_identity(lines, expected_uid, expected_gid, *, role):
    """Validate kernel identity fields for the two intentionally distinct roles."""
    if (role not in ("supervisor", "owner")
            or any(type(value) is not int or not 1 <= value < 2**32 - 1
                   for value in (expected_uid, expected_gid))):
        raise ValueError("expected a known unprivileged process role and identities")

    selected = {}
    for line in lines:
        key, sep, values = line.partition(":")
        if sep and key in IDENTITY_FIELDS:
            if key in selected:
                raise ValueError("duplicate process identity metadata")
            selected[key] = values.strip()

    # A normal desktop process has no effective, permitted, ambient or
    # inheritable capabilities. Its capability bounding set, unlike the
    # dedicated supervisor's, follows the host's ordinary policy. Don't
    # assume one kernel's numerical mask or equate the bound with a grant.
    cap_fields = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
    matches = (
        set(selected) == IDENTITY_FIELDS
        and selected.get("Uid", "").split() == [str(expected_uid)] * 4
        and selected.get("Gid", "").split() == [str(expected_gid)] * 4
        and all(re.fullmatch(r"[0-9a-fA-F]{1,16}", selected.get(key, "")) for key in cap_fields)
        and all(int(selected[key], 16) == 0 for key in cap_fields if key != "CapBnd")
        and selected.get("NoNewPrivs") == ("1" if role == "supervisor" else "0")
        and (int(selected["CapBnd"], 16) == 0 if role == "supervisor"
             else int(selected["CapBnd"], 16) & OWNER_BOUND_REQUIRED == OWNER_BOUND_REQUIRED)
    )
    if not matches:
        raise ValueError(f"{role} process identity or capability policy does not match the reviewed plan")


def proc_identity(proc, expected_uid, expected_gid, *, role):
    # Read only kernel-generated identity/capability fields, not argv/environ.
    with (proc / "status").open("r", encoding="ascii", errors="replace") as source:
        validate_proc_identity(source, expected_uid, expected_gid, role=role)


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
        check_installed(literal_path(options.plan, "--plan"), gid)
        print("Installation matches the reviewed plan; the desktop UID cannot read the key source.")

        if options.check_socket or options.check_runtime:
            node = Path(SOCKET)
            root_path(node, mode=0o660, kind=stat.S_ISSOCK, gid=tunnel_gid)
            if os.access(node, os.W_OK):
                raise ValueError("the desktop user should not be in the supervisor socket group")
            fragment_fields = ("FragmentPath", "DropInPaths", "NeedDaemonReload")
            props = unit_properties(UNITS[0], ("ActiveState", "FileDescriptorName", *fragment_fields))
            exact_fragment(UNITS[0], props)
            if props["ActiveState"] != "active" or props["FileDescriptorName"] != FD_NAME:
                raise ValueError("the exact socket is not active with the expected descriptor")
            print("Dedicated root-owned socket active; desktop UID cannot connect directly.")

        if options.check_runtime:
            fields = ("ActiveState", "SubState", "MainPID", "User", "Group", "NoNewPrivileges", *fragment_fields)
            for unit, user, group, worker_uid, worker_gid, role in (
                (UNITS[1], ACCOUNT, ACCOUNT, tunnel_uid, tunnel_gid, "supervisor"),
                (UNITS[2], str(uid), str(gid), uid, gid, "owner"),
            ):
                props = unit_properties(unit, fields)
                exact_fragment(unit, props)
                if (props["ActiveState"] != "active" or props["SubState"] != "running"
                        or props["User"] != user or props["Group"] != group
                        or props["NoNewPrivileges"] != ("yes" if role == "supervisor" else "no")
                        or not props["MainPID"].isdigit()
                        or int(props["MainPID"]) <= 1):
                    raise ValueError(f"unexpected unit identity/state: {unit}")
                proc = Path("/proc") / props["MainPID"]
                proc_identity(proc, worker_uid, worker_gid, role=role)
                if role == "supervisor" and os.access(proc / "environ", os.R_OK):
                    raise ValueError("desktop UID unexpectedly has OS read access to supervisor environment")
            print("Distinct live worker and supervisor identities verified: ordinary non-root owner, hardened supervisor.")
            print("No graphical authorization or elevated command was tested.")
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        if isinstance(error, ValueError):
            parser.error(str(error))
        parser.error("could not verify account, installed metadata, or unit state")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
