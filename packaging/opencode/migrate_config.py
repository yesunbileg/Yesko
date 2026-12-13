"""Remove only the legacy Yesko file:// registration.

OpenCode 2 auto-discovers plugins under its global plugins directory, so an
extra plugins[] entry can double-load it. Never edit unknown or invalid JSON.
"""
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile

def validate_config(config: Path) -> dict | None:
    if not config.exists():
        return None
    if config.is_symlink() or not config.is_file():
        raise SystemExit("Refusing to update unexpected OpenCode config file")
    try:
        data = json.loads(config.read_text(encoding="utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise SystemExit(f"OpenCode config cannot be migrated safely: {exc}")
    if not isinstance(data, dict):
        raise SystemExit("OpenCode config must be a JSON object")
    return data

def main() -> None:
    args = sys.argv[1:]
    check_only = False
    if args and args[0] == "--check":
        check_only = True
        args = args[1:]
    config = Path(args[0])
    data = validate_config(config)
    if check_only or data is None:
        return
    uri = args[1]
    plugins = data.get("plugins")
    if not isinstance(plugins, list) or uri not in plugins:
        return
    data["plugins"] = [item for item in plugins if item != uri]
    backup = config.with_name(config.name + f".bak-yesko-{os.getpid()}")
    if backup.exists():
        raise SystemExit("OpenCode config backup already exists; refusing overwrite")
    shutil.copy2(config, backup)
    fd, temp = tempfile.mkstemp(prefix=".yesko-config-", dir=config.parent)
    try:
        os.fchmod(fd, stat.S_IMODE(config.stat().st_mode))
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(data, out, indent=2, ensure_ascii=False)
            out.write("\n")
        os.replace(temp, config)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    print(f"Removed old duplicate Yesko config entry; backup: {backup}")

if __name__ == "__main__":
    main()
