#!/bin/bash
# Build the committed HEAD, install it as a verified release, restart the engine,
# and select the previous release again if the new engine does not stay up.
set -euo pipefail
umask 077
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
store=$HOME/.local/lib/Yesko/verified-releases
unit=yesko-native.service
work=$(mktemp -d "${XDG_CACHE_HOME:-$HOME/.cache}/yesko-deploy.XXXXXX")
target=${XDG_CACHE_HOME:-$HOME/.cache}/yesko-release/target
trap 'rm -rf "$work"' EXIT
mkdir -p "$target"
git clone -q --no-hardlinks "$repo" "$work/src"
cargo=$(cd "$work/src" && rustup which cargo)
PATH=$(dirname "$cargo"):$PATH RUSTC=$(dirname "$cargo")/rustc \
  python3 "$work/src/packaging/release/candidate.py" package --repo "$work/src" \
  --target "$target" --output "$work/candidate.tar" --profile release \
  --cargo "$cargo" --build-timeout-secs 900 | tee "$work/package.json"
sha=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["archive_sha256"])' "$work/package.json")
manage=$work/src/packaging/release/managed_release.py
previous=$(readlink "$store/current")
previous=${previous##*/}
python3 "$manage" stage --store "$store" --sha256 "$sha" --archive "$work/candidate.tar"
python3 "$manage" select --store "$store" --sha256 "$sha"
if systemctl --user restart "$unit" && sleep 10 && systemctl --user is-active -q "$unit"; then
  echo "Installed $sha (previous $previous)"
  # The secure worker runs a root-owned copy; keep it on the same release.
  image=/usr/local/libexec/yesko-secure-tunnel/Yesko
  if [ -e "$image" ]; then
    /usr/bin/pkexec /usr/bin/install -o root -g root -m 0755 "$store/$sha/bin/Yesko" "$image"
    systemctl --user try-restart yesko-secure-worker.service
    echo "Secure worker updated"
  fi
else
  echo "New engine failed; restoring $previous" >&2
  python3 "$manage" select --store "$store" --sha256 "$previous"
  systemctl --user restart "$unit"
  exit 1
fi
