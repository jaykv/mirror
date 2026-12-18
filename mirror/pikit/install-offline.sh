#!/usr/bin/env bash
# Offline install of pi-kit's dependencies from a pi-kit-deps bundle.
#
#   tar -xzf pi-kit-deps-<date>.tar.gz
#   ./pi-kit-deps/install-offline.sh /path/to/pi-kit      # a checkout at a commit this bundle covers
#   export PATH="$PWD/pi-kit-deps/bin:$PATH"               # the bundled pnpm
#   cd /path/to/pi-kit && pnpm build
#
# Needs Node 24 and, on Linux, python3, make and a C++ compiler (node-pty compiles
# against the bundled Node headers). Nothing here uses the network: pnpm runs with
# --offline against the bundled store, and the store's own integrity checks stay on.
set -euo pipefail

usage() { echo "usage: $0 [--allow-other-lockfile] /path/to/pi-kit" >&2; exit 2; }
ALLOW_OTHER=0
PROJECT=""
for arg in "$@"; do
  case "$arg" in
    --allow-other-lockfile) ALLOW_OTHER=1 ;;
    -h|--help) usage ;;
    -*) usage ;;
    *) [ -z "$PROJECT" ] || usage; PROJECT="$arg" ;;
  esac
done
[ -n "$PROJECT" ] || usage
BUNDLE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="$(cd "$PROJECT" && pwd)"
[ -f "$PROJECT/pnpm-lock.yaml" ] || { echo "no pnpm-lock.yaml in $PROJECT" >&2; exit 1; }
cd "$PROJECT"  # node resolves from the working directory; keep it inside the project

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

echo "== Checking the bundle's own files"
( cd "$BUNDLE" && while read -r sum file; do
    [ -f "$file" ] || { echo "missing $file" >&2; exit 1; }
    [ "$(sha256 "$file")" = "$sum" ] || { echo "checksum mismatch: $file" >&2; exit 1; }
  done < FILES.sha256 )

lock_sum="$(sha256 "$PROJECT/pnpm-lock.yaml")"
if grep -qx "$lock_sum" "$BUNDLE/LOCKFILES"; then
  echo "== Lockfile $lock_sum is covered by this bundle"
elif [ "$ALLOW_OTHER" = 1 ]; then
  echo "== WARNING: lockfile $lock_sum is not one this bundle was made for; packages may be missing" >&2
else
  echo "This checkout's pnpm-lock.yaml ($lock_sum) is not one this bundle covers:" >&2
  sed 's/^/  /' "$BUNDLE/LOCKFILES" >&2
  echo "Check out a covered commit (see manifest.json), or pass --allow-other-lockfile to try anyway." >&2
  exit 1
fi

node_major="$(node -p 'process.versions.node.split(".")[0]')"
[ "$node_major" -ge 24 ] || { echo "pi-kit needs Node 24 or newer (found $(node -v))" >&2; exit 1; }

echo "== Unpacking the bundled pnpm"
PNPM_DIR="$BUNDLE/tools/pnpm"
if [ ! -f "$PNPM_DIR/package/bin/pnpm.mjs" ]; then
  mkdir -p "$PNPM_DIR"
  tar -xzf "$BUNDLE"/tools/pnpm-*.tgz -C "$PNPM_DIR"
fi
mkdir -p "$BUNDLE/bin"
printf '#!/bin/sh\nexec node "%s/package/bin/pnpm.mjs" "$@"\n' "$PNPM_DIR" > "$BUNDLE/bin/pnpm"
chmod +x "$BUNDLE/bin/pnpm"

# node-gyp (node-pty on Linux) reads headers from here instead of downloading them.
HEADERS_TGZ="$(ls "$BUNDLE"/node-headers/node-v*-headers.tar.gz 2>/dev/null | head -n1 || true)"
if [ -n "$HEADERS_TGZ" ]; then
  HDIR="$BUNDLE/node-headers/unpacked"
  if [ ! -d "$HDIR" ]; then mkdir -p "$HDIR" && tar -xzf "$HEADERS_TGZ" -C "$HDIR"; fi
  export npm_config_nodedir="$(ls -d "$HDIR"/node-v* | head -n1)"
fi

echo "== Installing from the bundled store (offline)"
export PATH="$BUNDLE/bin:$PATH"
export ELECTRON_SKIP_BINARY_DOWNLOAD=1 PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1
export npm_config_offline=true NX_NO_CLOUD=true
( cd "$PROJECT" && pnpm install --offline --frozen-lockfile --store-dir "$BUNDLE/store" --cache-dir "$BUNDLE/cache" )

# Electron's runtime is not on npm; the bundle carries it as Electron's own zip,
# checked here against the checksums.json inside the (lockfile-verified) electron package.
EL="$PROJECT/node_modules/electron"
if [ -f "$EL/package.json" ] && [ ! -f "$EL/path.txt" ]; then
  ev="$(node -p "require('$EL/package.json').version")"
  plat="$(node -p 'process.platform')"; arch="$(node -p 'process.arch')"
  zip="electron-v$ev-$plat-$arch.zip"
  if [ -f "$BUNDLE/electron/$zip" ]; then
    want="$(node -p "require('$EL/checksums.json')['$zip'] || ''")"
    got="$(sha256 "$BUNDLE/electron/$zip")"
    [ -n "$want" ] && [ "$want" = "$got" ] || { echo "Electron zip $zip does not match electron's checksums.json" >&2; exit 1; }
    echo "== Unpacking $zip into node_modules/electron/dist"
    rm -rf "$EL/dist" && mkdir -p "$EL/dist"
    if command -v unzip >/dev/null; then unzip -q "$BUNDLE/electron/$zip" -d "$EL/dist"; else (cd "$EL/dist" && python3 -m zipfile -e "$BUNDLE/electron/$zip" .); fi
    case "$plat" in
      darwin) printf 'Electron.app/Contents/MacOS/Electron' > "$EL/path.txt" ;;
      win32) printf 'electron.exe' > "$EL/path.txt" ;;
      *) printf 'electron' > "$EL/path.txt"; chmod +x "$EL/dist/electron" "$EL/dist/chrome_crashpad_handler" 2>/dev/null || true ;;
    esac
  else
    echo "== No Electron runtime for $plat-$arch in this bundle (pnpm build does not need it; pnpm run dev does)"
  fi
fi

echo
echo "Done. Next:"
echo "  export PATH=\"$BUNDLE/bin:\$PATH\""
echo "  cd \"$PROJECT\" && pnpm build"
