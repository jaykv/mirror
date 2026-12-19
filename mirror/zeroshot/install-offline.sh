#!/usr/bin/env bash
# Offline install of zeroshot from a zeroshot-deps bundle and its release files.
#
#   tar -xzf zeroshot-deps-<date>.tar.gz
#   ./zeroshot-deps/install-offline.sh --assets DIR [--npm-prefix PREFIX] [/path/to/zeroshot-source]
#   . ./zeroshot-deps/env.sh
#
# DIR (default: the directory holding the bundle) holds the release files you
# downloaded; each is checked against the bundle's ASSETS.sha256 before use.
#   - Your platform's native archive (zeroshot-v<version>-<target>.tar.gz) is
#     unpacked into zeroshot-deps/bin, which env.sh puts on PATH.
#   - --npm-prefix PREFIX also installs the npm package into PREFIX (as
#     `npm install --global --prefix PREFIX` would), with the native executables
#     from that archive and the managed agent skills (ZEROSHOT_SKIP_SKILLS=1 skips
#     them). Needs Node.js 18+ and npm.
#   - With a zeroshot source checkout (or the release's source archive, unpacked),
#     its .cargo/config.toml is pointed at the bundled crates, and env.sh sets
#     npm's cache to the bundled one, so `npm --prefix ui ci --ignore-scripts`,
#     `npm --prefix ui run build` and `cargo build --offline --locked` work
#     without a network. The Rust toolchain is not included.
# Nothing here uses the network. Linux and macOS.
set -euo pipefail

usage() { echo "usage: $0 [--assets DIR] [--npm-prefix PREFIX] [--allow-other-lockfile] [--skip-cache-check] [/path/to/zeroshot-source]" >&2; exit 2; }
ALLOW_OTHER=0
SKIP_CACHE=0
ASSETS=""
NPM_PREFIX=""
PROJECT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --allow-other-lockfile) ALLOW_OTHER=1 ;;
    --skip-cache-check) SKIP_CACHE=1 ;;
    --assets) shift; [ $# -gt 0 ] || usage; ASSETS="$1" ;;
    --npm-prefix) shift; [ $# -gt 0 ] || usage; NPM_PREFIX="$1" ;;
    -h|--help) usage ;;
    -*) usage ;;
    *) [ -z "$PROJECT" ] || usage; PROJECT="$1" ;;
  esac
  shift
done
BUNDLE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -n "$ASSETS" ] || ASSETS="$(dirname "$BUNDLE")"
ASSETS="$(cd "$ASSETS" && pwd)"
case "$BUNDLE" in *"'"*|*'"'*) echo "the bundle's path must not contain quotes" >&2; exit 1 ;; esac
VERSION="$(cat "$BUNDLE/VERSION")"

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
asset_sum() { awk -v f="$1" '$2 == f {print $1}' "$BUNDLE/ASSETS.sha256"; }
verify_asset() {  # verify_asset <file name>: exits unless $ASSETS/<file> matches ASSETS.sha256
  local f="$1" want
  want="$(asset_sum "$f")"
  [ -n "$want" ] && [ -f "$ASSETS/$f" ] && [ "$(sha256 "$ASSETS/$f")" = "$want" ] || { echo "$ASSETS/$f is missing or does not match ASSETS.sha256" >&2; exit 1; }
}

echo "== Checking the bundle's own files"
( cd "$BUNDLE" && while read -r sum file; do
    [ -f "$file" ] || { echo "missing $file" >&2; exit 1; }
    [ "$(sha256 "$file")" = "$sum" ] || { echo "checksum mismatch: $file" >&2; exit 1; }
  done < FILES.sha256 )
if [ "$SKIP_CACHE" = 0 ]; then
  echo "== Checking the crates and npm cache ($(wc -l < "$BUNDLE/CACHE.sha256") files)"
  ( cd "$BUNDLE" && if command -v sha256sum >/dev/null; then sha256sum --quiet -c CACHE.sha256; else shasum -a 256 -q -c CACHE.sha256; fi ) \
    || { echo "crates or npm cache do not match CACHE.sha256" >&2; exit 1; }
fi

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) TARGET=x86_64-unknown-linux-musl ;;
  Linux-aarch64|Linux-arm64) TARGET=aarch64-unknown-linux-musl ;;
  Darwin-x86_64) TARGET=x86_64-apple-darwin ;;
  Darwin-arm64) TARGET=aarch64-apple-darwin ;;
  *) TARGET="" ;;
esac
ARCHIVE="zeroshot-v$VERSION-$TARGET.tar.gz"
if [ -n "$TARGET" ] && [ -f "$ASSETS/$ARCHIVE" ]; then
  verify_asset "$ARCHIVE"
  mkdir -p "$BUNDLE/bin"
  tar -xzf "$ASSETS/$ARCHIVE" -C "$BUNDLE/bin" zeroshot restic
  chmod 0755 "$BUNDLE/bin/zeroshot" "$BUNDLE/bin/restic"
  echo "== zeroshot $VERSION ($TARGET) unpacked into $BUNDLE/bin"
elif [ -n "$NPM_PREFIX" ]; then
  echo "--npm-prefix needs $ARCHIVE in $ASSETS" >&2; exit 1
else
  echo "== No native archive for this machine in $ASSETS ($ARCHIVE); skipping the CLI"
fi

if [ -n "$NPM_PREFIX" ]; then
  TGZ="the-open-engine-company-zeroshot-$VERSION.tgz"
  verify_asset "$TGZ"
  mkdir -p "$NPM_PREFIX"
  NPM_PREFIX="$(cd "$NPM_PREFIX" && pwd)"
  case "$NPM_PREFIX" in *"'"*|*'"'*) echo "the npm prefix must not contain quotes" >&2; exit 1 ;; esac
  echo "== Installing the npm package into $NPM_PREFIX"
  npm install --global --prefix "$NPM_PREFIX" --offline --ignore-scripts --no-audit --no-fund \
    --cache "$BUNDLE/npm-cache" "$ASSETS/$TGZ"
  PKG="$NPM_PREFIX/lib/node_modules/@the-open-engine-company/zeroshot"
  [ -d "$PKG" ] || PKG="$NPM_PREFIX/node_modules/@the-open-engine-company/zeroshot"
  mkdir -p "$PKG/bin/native"
  cp "$BUNDLE/bin/zeroshot" "$BUNDLE/bin/restic" "$PKG/bin/native/"
  # The package's own postinstall downloads the archive; this does the rest of it (the skills).
  node -e '
    const s = require(process.argv[1] + "/lib/skills");
    s.requireCompleteSkillInstall(s.installSkills({ packageRoot: process.argv[1] }));
  ' "$PKG"
  echo "== npm package installed; $NPM_PREFIX/bin/zeroshot is the launcher"
fi

if [ -n "$PROJECT" ]; then
  PROJECT="$(cd "$PROJECT" && pwd)"
  [ -f "$PROJECT/Cargo.lock" ] || { echo "no Cargo.lock in $PROJECT" >&2; exit 1; }
  while read -r sum path; do
    [ -f "$PROJECT/$path" ] || continue
    if [ "$(sha256 "$PROJECT/$path")" != "$sum" ]; then
      if [ "$ALLOW_OTHER" = 1 ]; then
        echo "== WARNING: $path differs from the zeroshot $VERSION one this bundle covers; packages may be missing" >&2
      else
        echo "$path in $PROJECT is not the zeroshot $VERSION one this bundle covers." >&2
        echo "Use the v$VERSION source, or pass --allow-other-lockfile to try anyway." >&2
        exit 1
      fi
    fi
  done < "$BUNDLE/LOCKFILES"
  mkdir -p "$PROJECT/.cargo"
  CONF="$PROJECT/.cargo/config.toml"
  if [ -f "$CONF" ] && ! grep -q '^# Written by zeroshot-deps install-offline.sh' "$CONF"; then
    echo "$CONF exists; add the lines from $BUNDLE/cargo-config.toml to it yourself (with @VENDOR_DIR@ = $BUNDLE/cargo-vendor)" >&2
    exit 1
  fi
  sed "s|@VENDOR_DIR@|$BUNDLE/cargo-vendor|" "$BUNDLE/cargo-config.toml" > "$CONF"
  echo "== cargo in $PROJECT now builds from $BUNDLE/cargo-vendor"
fi

{
  echo "# Source this file: . $BUNDLE/env.sh"
  echo "export npm_config_cache='$BUNDLE/npm-cache'"
  echo "export npm_config_offline='true'"
  echo "export CARGO_NET_OFFLINE='true'"
  [ -d "$BUNDLE/bin" ] && echo "export PATH='$BUNDLE/bin':\"\$PATH\""
  [ -n "$NPM_PREFIX" ] && echo "export PATH='$NPM_PREFIX/bin':\"\$PATH\""
  true
} > "$BUNDLE/env.sh"
echo "== Wrote $BUNDLE/env.sh"
