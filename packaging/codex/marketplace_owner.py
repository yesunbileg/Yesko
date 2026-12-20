"""Read the saved Yesko marketplace source without loading unrelated marketplaces."""
import os
import sys
import tomllib
from pathlib import Path


def marketplace_owner(source: Path) -> str:
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    if not home.is_absolute():
        raise ValueError("CODEX_HOME must be absolute")
    try:
        with (home / "config.toml").open("rb") as file:
            marketplace = tomllib.load(file).get("marketplaces", {}).get("yesko-local")
    except FileNotFoundError:
        return "missing"
    if marketplace is None:
        return "missing"
    if marketplace.get("source_type") == "local" and (
        Path(marketplace.get("source", "")).resolve() == source.resolve()
    ):
        return "owned"
    return "foreign"


if __name__ == "__main__":
    try:
        print(marketplace_owner(Path(sys.argv[1])))
    except (OSError, ValueError) as error:
        sys.exit(f"Could not read the Codex marketplace configuration: {error}")
