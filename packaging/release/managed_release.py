#!/usr/bin/env python3
"""Stage and select a hash-pinned Linux Yesko release in a private directory.

Never installs launchers, changes client/config files, or manages services.
Selection is a disk operation, not proof of the running daemon's identity.
"""
import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile

import candidate

INVENTORIES = (set(candidate.BINS), set(candidate.LEGACY_DAEMON))
# Stable launchers may still point at current/bin/yeskod or a worker name.
# Only create these relative aliases ourselves after verifying the sole binary.
ALIASES = (set(candidate.LEGACY_DAEMON) - {"Yesko"}) | {"yesko-codex-launcher"}
RECEIPT = "release.json"
SHA256 = re.compile(r"[0-9a-f]{64}")


def valid_hash(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def require_hash(sha):
    if not valid_hash(sha):
        raise ValueError("expected a lowercase SHA256 release identifier")


def own_private_dir(info):
    return (stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) & 0o077 == 0)


@contextmanager
def locked_store(store):
    if not store.is_absolute() or store.resolve() != store:
        raise ValueError("release store must be a canonical absolute directory")
    fd = os.open(store, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if not own_private_dir(os.fstat(fd)):
            raise ValueError("release store must be an owner-private directory")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("another Yesko release operation is running") from error
        yield
    finally:
        os.close(fd)


def stage(archive, sha, store):
    require_hash(sha)
    with locked_store(store):
        dest = store / sha
        if dest.exists() or dest.is_symlink():
            raise ValueError("candidate already staged; existing release preserved")
        if not archive.is_file():
            raise ValueError("candidate must be a regular archive file")
        with tempfile.TemporaryDirectory(prefix=".stage-", dir=store) as temp:
            work = Path(temp)
            # Verify and unpack the same private snapshot; the input archive
            # may still be moved or updated by another download process.
            archive_copy = work / "candidate.tar"
            shutil.copyfile(archive, archive_copy)
            extracted = work / "contents"
            manifest = candidate.verify_archive(archive_copy, sha, extracted)
            if manifest["schema"] not in (2, 3) or manifest["build_profile"] != "release":
                raise ValueError("managed staging requires a schema 2 or 3 release candidate")
            staged = work / "staged"
            staged.mkdir(mode=0o700)
            (extracted / "bin").rename(staged / "bin")
            (staged / "bin").chmod(0o700)
            if manifest["schema"] == 3:
                for name in ALIASES:
                    (staged / "bin" / name).symlink_to("Yesko")
            receipt = candidate.binding(manifest, sha)
            receipt_path = staged / RECEIPT
            receipt_path.write_bytes(candidate.canonical(receipt))
            receipt_path.chmod(0o600)
            staged.rename(dest)
        return {**receipt, "bin_dir": str(dest / "bin"), "service_changed": False}


def owned_regular(path, mode):
    info = path.lstat()
    return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == mode)


def verify_staged(store, sha):
    folder = store / sha
    bin_dir = folder / "bin"
    receipt = folder / RECEIPT
    if not own_private_dir(folder.lstat()) or not own_private_dir(bin_dir.lstat()):
        raise ValueError("staged release must have owner-private directories")
    if not owned_regular(receipt, 0o600) or receipt.stat().st_size > 65536:
        raise ValueError("invalid staged release receipt")
    data = json.loads(receipt.read_bytes())
    if not isinstance(data, dict) or data.get("archive_sha256") != sha:
        raise ValueError("invalid staged release receipt")
    digests = data.get("executables")
    if not isinstance(digests, dict) or set(digests) not in INVENTORIES:
        raise ValueError("invalid staged executable inventory")
    aliases = ALIASES if set(digests) == set(candidate.BINS) else set()
    if {p.name for p in bin_dir.iterdir()} != set(digests) | aliases:
        raise ValueError("invalid staged executable inventory")
    for name in aliases:
        link = bin_dir / name
        if not link.is_symlink() or os.readlink(link) != "Yesko":
            raise ValueError("invalid staged executable alias: " + name)
    for name, digest in digests.items():
        executable = bin_dir / name
        if not valid_hash(digest) or not owned_regular(executable, 0o755):
            raise ValueError("invalid staged executable: " + name)
        if candidate.file_hash(executable) != digest:
            raise ValueError("staged executable digest mismatch: " + name)


def select(sha, store):
    require_hash(sha)
    with locked_store(store):
        current = store / "current"
        previous = None
        if current.is_symlink():
            previous = os.readlink(current)
            if not valid_hash(previous):
                raise ValueError("refusing to replace unmanaged current pointer")
        elif current.exists():
            raise ValueError("refusing to replace unmanaged current path")
        # A broken currently selected release must not prevent selecting an
        # intact rollback. Only report the old pointer; verify the new target.
        verify_staged(store, sha)
        if previous != sha:
            with tempfile.TemporaryDirectory(prefix=".select-", dir=store) as temp:
                new = Path(temp) / "current"
                new.symlink_to(sha)
                os.replace(new, current)
        return {"selected_sha256": sha, "previous_sha256": previous,
                "bin_dir": str(current / "bin"), "service_changed": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for choice in ("stage", "select"):
        action = actions.add_parser(choice)
        action.add_argument("--store", required=True, type=Path,
                            help="existing canonical, owner-private release directory")
        action.add_argument("--sha256", required=True)
        if choice == "stage":
            action.add_argument("--archive", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = (stage(args.archive, args.sha256, args.store) if args.action == "stage"
                  else select(args.sha256, args.store))
    except (ValueError, OSError) as error:
        parser.exit(1, f"Managed release rejected: {error}\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
