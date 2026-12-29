#!/usr/bin/env bash
# Finds the compiled engine, checks its SHA-256 against scripts/SHA256SUMS, and runs it.
# Order: verified copy in the cache, bin/ in this folder, the GitHub release, a local build from src/.
# It never runs a file whose hash does not match.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
fail() { echo "psaudit.sh: $*" >&2; exit 1; }
[ "$(uname -s)" = Linux ] || fail "the engine runs on Linux only (Linux hosts, VMs, containers or WSL)."
case $(uname -m) in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) fail "no build for $(uname -m)" ;; esac
name=psaudit-linux-$arch
want=$(awk -v n="$name" '$2==n{print $1}' "$here/SHA256SUMS")
[ ${#want} = 64 ] || fail "SHA256SUMS has no entry for $name"
cache=${XDG_CACHE_HOME:-$HOME/.cache}/psaudit
exe=$cache/engine-$want
good() { [ -f "$1" ] && [ "$(sha256sum < "$1" | cut -d' ' -f1)" = "$want" ]; }
if ! good "$exe"; then
  mkdir -p "$cache"; tmp=$(mktemp -d "$cache/get.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
  got=
  if [ -f "$here/../bin/$name" ]; then
    good "$here/../bin/$name" || fail "HASH MISMATCH for bin/$name. The file is not the one this skill was built with. Not running it."
    cp "$here/../bin/$name" "$tmp/e"; got=1
  fi
  REPO= TAG=; . "$here/release.conf"
  if [ -z "$got" ] && [ -n "$REPO" ]; then
    echo "Downloading $name from github.com/$REPO, release $TAG" >&2
    if curl -fsSL --proto '=https' -o "$tmp/e" "https://github.com/$REPO/releases/download/$TAG/$name" 2>/dev/null ||
       { command -v gh >/dev/null && gh release download "$TAG" -R "$REPO" -p "$name" -O "$tmp/e" --clobber 2>/dev/null; }; then
      good "$tmp/e" || fail "HASH MISMATCH for the downloaded $name. Not running it. Compare the release with scripts/SHA256SUMS."
      got=1
    fi
  fi
  if [ -z "$got" ] && command -v go >/dev/null; then
    echo "Building the engine from src/" >&2
    ( cd "$here/../src" && CGO_ENABLED=0 GOFLAGS= go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$tmp/e" . )
    good "$tmp/e" || fail "the local build does not match SHA256SUMS. It needs go$(cat "$here/GO_VERSION"), and this is $(go version | awk '{print $3}')."
    got=1
  fi
  [ -n "$got" ] || fail "no engine found. Put $name in bin/, set REPO in scripts/release.conf, or install Go."
  chmod 755 "$tmp/e"; mv -f "$tmp/e" "$exe"; rm -rf "$tmp"; trap - EXIT
fi
exec "$exe" "$@"
