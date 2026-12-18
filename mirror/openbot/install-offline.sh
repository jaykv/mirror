#!/usr/bin/env bash
# Offline install of OpenBot's dependencies from an openbot-deps bundle.
#
#   tar -xzf openbot-deps-<date>.tar.gz
#   ./openbot-deps/install-offline.sh [--bun DIR] /path/to/OpenBot   # a checkout at a commit this bundle covers
#   export PATH="$PWD/openbot-deps/bin:$PATH"                        # the bundled bun
#   cd /path/to/OpenBot && cp -n .env.example .env && bun run build
#
# bun: uses bun from the bundle's bin/ if set up already, else the
# bun-<version>-<target>.tgz for this machine from --bun DIR (default: the
# directory holding the bundle), checked against BUN.sha256; else a bun of the
# right version already on PATH. Nothing here uses the network: bun runs with
# --offline against the bundled cache.
set -euo pipefail

usage() { echo "usage: $0 [--allow-other-lockfile] [--skip-cache-check] [--bun DIR] /path/to/OpenBot" >&2; exit 2; }
ALLOW_OTHER=0
SKIP_CACHE=0
BUN_DIR=""
PROJECT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --allow-other-lockfile) ALLOW_OTHER=1 ;;
    --skip-cache-check) SKIP_CACHE=1 ;;
    --bun) shift; [ $# -gt 0 ] || usage; BUN_DIR="$1" ;;
    -h|--help) usage ;;
    -*) usage ;;
    *) [ -z "$PROJECT" ] || usage; PROJECT="$1" ;;
  esac
  shift
done
[ -n "$PROJECT" ] || usage
BUNDLE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -n "$BUN_DIR" ] || BUN_DIR="$(dirname "$BUNDLE")"
BUN_DIR="$(cd "$BUN_DIR" && pwd)"
PROJECT="$(cd "$PROJECT" && pwd)"
[ -f "$PROJECT/bun.lock" ] || { echo "no bun.lock in $PROJECT" >&2; exit 1; }

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
check_list() {  # file with "sum  path" lines, relative to $2
  ( cd "$2" && if command -v sha256sum >/dev/null; then sha256sum --quiet -c "$1"; else shasum -a 256 -q -c "$1"; fi )
}

echo "== Checking the bundle's own files"
( cd "$BUNDLE" && while read -r sum file; do
    [ -f "$file" ] || { echo "missing $file" >&2; exit 1; }
    [ "$(sha256 "$file")" = "$sum" ] || { echo "checksum mismatch: $file" >&2; exit 1; }
  done < FILES.sha256 )
if [ "$SKIP_CACHE" = 0 ]; then
  echo "== Checking the package cache ($(wc -l < "$BUNDLE/CACHE.sha256") files)"
  check_list "$BUNDLE/CACHE.sha256" "$BUNDLE" || { echo "package cache does not match CACHE.sha256" >&2; exit 1; }
fi

lock_sum="$(sha256 "$PROJECT/bun.lock")"
if grep -qx "$lock_sum" "$BUNDLE/LOCKFILES"; then
  echo "== Lockfile $lock_sum is covered by this bundle"
elif [ "$ALLOW_OTHER" = 1 ]; then
  echo "== WARNING: lockfile $lock_sum is not one this bundle was made for; packages may be missing" >&2
else
  echo "This checkout's bun.lock ($lock_sum) is not one this bundle covers:" >&2
  sed 's/^/  /' "$BUNDLE/LOCKFILES" >&2
  echo "Check out a covered commit (see manifest.json), or pass --allow-other-lockfile to try anyway." >&2
  exit 1
fi

want_ver="$(sed -n 's/^[0-9a-f]\{64\}  bun-\([0-9][0-9.]*\)-.*\.tgz$/\1/p' "$BUNDLE/BUN.sha256" | head -n1)"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=linux-x64 ;;
  Linux-aarch64|Linux-arm64) target=linux-aarch64 ;;
  Darwin-x86_64) target=darwin-x64 ;;
  Darwin-arm64) target=darwin-aarch64 ;;
  *) target="" ;;
esac
mkdir -p "$BUNDLE/bin"
BUN=""
if [ -x "$BUNDLE/bin/bun" ]; then
  BUN="$BUNDLE/bin/bun"
elif [ -n "$target" ] && [ -f "$BUN_DIR/bun-$want_ver-$target.tgz" ]; then
  tgz="$BUN_DIR/bun-$want_ver-$target.tgz"
  want="$(awk -v f="bun-$want_ver-$target.tgz" '$2 == f {print $1}' "$BUNDLE/BUN.sha256")"
  [ -n "$want" ] && [ "$(sha256 "$tgz")" = "$want" ] || { echo "$tgz does not match BUN.sha256" >&2; exit 1; }
  echo "== Unpacking bun $want_ver ($target)"
  rm -rf "$BUNDLE/tools/bun" && mkdir -p "$BUNDLE/tools/bun"
  tar -xzf "$tgz" -C "$BUNDLE/tools/bun"
  chmod +x "$BUNDLE/tools/bun/package/bin/bun"
  ln -sfn "$BUNDLE/tools/bun/package/bin/bun" "$BUNDLE/bin/bun"
  BUN="$BUNDLE/bin/bun"
elif command -v bun >/dev/null && [ "$(bun --version)" = "$want_ver" ]; then
  BUN="$(command -v bun)"
  ln -sfn "$BUN" "$BUNDLE/bin/bun"
else
  echo "Need bun $want_ver: put bun-$want_ver-${target:-<target>}.tgz next to the bundle (or pass --bun DIR)," >&2
  echo "or put bun $want_ver on PATH." >&2
  exit 1
fi
[ "$("$BUN" --version)" = "$want_ver" ] || { echo "$BUN is not bun $want_ver" >&2; exit 1; }

echo "== Installing from the bundled cache (offline)"
export BUN_INSTALL_CACHE_DIR="$BUNDLE/cache"
export DO_NOT_TRACK=1 PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1
( cd "$PROJECT" && "$BUN" install --offline --frozen-lockfile )

echo
echo "Done. Next:"
echo "  export PATH=\"$BUNDLE/bin:\$PATH\""
echo "  cd \"$PROJECT\" && cp -n .env.example .env && bun run build"
