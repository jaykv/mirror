#!/usr/bin/env bash
# Offline install of Software Factory's dependencies from a software-factory-deps bundle.
#
#   tar -xzf software-factory-deps-<date>.tar.gz
#   ./software-factory-deps/install-offline.sh --assets DIR /path/to/software-factory
#   . ./software-factory-deps/env.sh
#   cd /path/to/software-factory && bun run web:build
#
# DIR (default: the directory holding the bundle) is where you put the separate
# downloads for this machine: bun-<version>-<target>.tgz, go<version>-<target>.zip
# and gitleaks_<version>_<target>.tar.gz. Each is checked against ASSETS.sha256.
# bun: from DIR, else a bun of the right version on PATH. Go: the bundled module
# cache is used through GOPROXY; the Go toolchain zip lets any Go 1.21+ switch to
# the version the project asks for. Nothing here uses the network.
set -euo pipefail

usage() { echo "usage: $0 [--allow-other-lockfile] [--skip-cache-check] [--assets DIR] /path/to/software-factory" >&2; exit 2; }
ALLOW_OTHER=0
SKIP_CACHE=0
ASSETS=""
PROJECT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --allow-other-lockfile) ALLOW_OTHER=1 ;;
    --skip-cache-check) SKIP_CACHE=1 ;;
    --assets|--bun) shift; [ $# -gt 0 ] || usage; ASSETS="$1" ;;
    -h|--help) usage ;;
    -*) usage ;;
    *) [ -z "$PROJECT" ] || usage; PROJECT="$1" ;;
  esac
  shift
done
[ -n "$PROJECT" ] || usage
BUNDLE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -n "$ASSETS" ] || ASSETS="$(dirname "$BUNDLE")"
ASSETS="$(cd "$ASSETS" && pwd)"
PROJECT="$(cd "$PROJECT" && pwd)"
case "$BUNDLE" in *"'"*) echo "the bundle's path must not contain a single quote" >&2; exit 1 ;; esac
[ -f "$PROJECT/bun.lock" ] || { echo "no bun.lock in $PROJECT" >&2; exit 1; }

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
check_list() {  # file with "sum  path" lines, relative to $2
  ( cd "$2" && if command -v sha256sum >/dev/null; then sha256sum --quiet -c "$1"; else shasum -a 256 -q -c "$1"; fi )
}
version_of() { sed -n "s/^$1=//p" "$BUNDLE/VERSIONS"; }
verify_asset() {  # verify_asset <file name>: exits unless $ASSETS/<file> matches ASSETS.sha256
  local f="$1" want
  want="$(awk -v f="$f" '$2 == f {print $1}' "$BUNDLE/ASSETS.sha256")"
  [ -n "$want" ] && [ "$(sha256 "$ASSETS/$f")" = "$want" ] || { echo "$ASSETS/$f does not match ASSETS.sha256" >&2; exit 1; }
}
not_covered() {
  if [ "$ALLOW_OTHER" = 1 ]; then
    echo "== WARNING: $1; packages may be missing" >&2
  else
    echo "$1." >&2
    echo "Check out a covered commit (see manifest.json), or pass --allow-other-lockfile to try anyway." >&2
    exit 1
  fi
}

echo "== Checking the bundle's own files"
( cd "$BUNDLE" && while read -r sum file; do
    [ -f "$file" ] || { echo "missing $file" >&2; exit 1; }
    [ "$(sha256 "$file")" = "$sum" ] || { echo "checksum mismatch: $file" >&2; exit 1; }
  done < FILES.sha256 )
if [ "$SKIP_CACHE" = 0 ]; then
  echo "== Checking the package caches ($(wc -l < "$BUNDLE/CACHE.sha256") files)"
  check_list "$BUNDLE/CACHE.sha256" "$BUNDLE" || { echo "package cache does not match CACHE.sha256" >&2; exit 1; }
fi

lock_sum="$(sha256 "$PROJECT/bun.lock")"
if grep -qx "$lock_sum" "$BUNDLE/LOCKFILES"; then
  echo "== bun.lock $lock_sum is covered by this bundle"
else
  not_covered "This checkout's bun.lock ($lock_sum) is not one this bundle covers"
fi
while read -r path; do
  [ -f "$PROJECT/$path/go.sum" ] || continue
  have="$(sha256 "$PROJECT/$path/go.sum")"
  if awk -v s="$have" -v p="$path" '$1 == s && $2 == p {f=1} END {exit !f}' "$BUNDLE/GOSUMS"; then :; else
    not_covered "This checkout's $path/go.sum ($have) is not one this bundle covers"
  fi
done < <(awk '{print $2}' "$BUNDLE/GOSUMS" | sort -u)

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) bun_t=linux-x64 go_t=linux-amd64 gl_t=linux_x64 ;;
  Linux-aarch64|Linux-arm64) bun_t=linux-aarch64 go_t=linux-arm64 gl_t=linux_arm64 ;;
  Darwin-x86_64) bun_t=darwin-x64 go_t=darwin-amd64 gl_t=darwin_x64 ;;
  Darwin-arm64) bun_t=darwin-aarch64 go_t=darwin-arm64 gl_t=darwin_arm64 ;;
  *) bun_t="" go_t="" gl_t="" ;;
esac
mkdir -p "$BUNDLE/bin" "$BUNDLE/tools"

want_bun="$(version_of bun)"
BUN=""
if [ -x "$BUNDLE/bin/bun" ] && [ "$("$BUNDLE/bin/bun" --version)" = "$want_bun" ]; then
  BUN="$BUNDLE/bin/bun"
elif [ -n "$bun_t" ] && [ -f "$ASSETS/bun-$want_bun-$bun_t.tgz" ]; then
  tgz="$ASSETS/bun-$want_bun-$bun_t.tgz"
  verify_asset "bun-$want_bun-$bun_t.tgz"
  echo "== Unpacking bun $want_bun ($bun_t)"
  rm -rf "$BUNDLE/tools/bun" && mkdir -p "$BUNDLE/tools/bun"
  tar -xzf "$tgz" -C "$BUNDLE/tools/bun"
  chmod +x "$BUNDLE/tools/bun/package/bin/bun"
  ln -sfn "$BUNDLE/tools/bun/package/bin/bun" "$BUNDLE/bin/bun"
  BUN="$BUNDLE/bin/bun"
elif command -v bun >/dev/null && [ "$(bun --version)" = "$want_bun" ]; then
  BUN="$(command -v bun)"
  ln -sfn "$BUN" "$BUNDLE/bin/bun"
else
  echo "Need bun $want_bun: put bun-$want_bun-${bun_t:-<target>}.tgz in $ASSETS (or pass --assets DIR)," >&2
  echo "or put bun $want_bun on PATH." >&2
  exit 1
fi
[ "$("$BUN" --version)" = "$want_bun" ] || { echo "$BUN is not bun $want_bun" >&2; exit 1; }
ln -sfn "$BUN" "$BUNDLE/bin/bunx"  # bun acts as bunx when called by that name; the npm tgz has no bunx

want_go="$(version_of go)"
if [ -n "$want_go" ]; then
  tcdir="$BUNDLE/go/download/golang.org/toolchain/@v"
  goos="${go_t%-*}" goarch="${go_t#*-}"
  if [ -n "$go_t" ] && [ -f "$tcdir/v0.0.1-go$want_go.$goos-$goarch.zip" ]; then
    echo "== Go toolchain $want_go ($go_t) already in place"
  elif [ -n "$go_t" ] && [ -f "$ASSETS/go$want_go-$go_t.zip" ]; then
    zip="$ASSETS/go$want_go-$go_t.zip"
    verify_asset "go$want_go-$go_t.zip"
    echo "== Adding the Go $want_go toolchain ($go_t) to the Go cache"
    cp "$zip" "$tcdir/v0.0.1-go$want_go.$goos-$goarch.zip"
  else
    echo "== Note: no go$want_go-${go_t:-<target>}.zip in $ASSETS; Go builds need a local Go $want_go or newer" >&2
  fi
fi

GITLEAKS=""
want_gl="$(version_of gitleaks)"
if [ -n "$want_gl" ] && [ -n "$gl_t" ]; then
  if [ -f "$ASSETS/gitleaks_${want_gl}_$gl_t.tar.gz" ]; then
    tgz="$ASSETS/gitleaks_${want_gl}_$gl_t.tar.gz"
    verify_asset "gitleaks_${want_gl}_$gl_t.tar.gz"
    echo "== Unpacking gitleaks $want_gl ($gl_t)"
    rm -rf "$BUNDLE/tools/gitleaks" && mkdir -p "$BUNDLE/tools/gitleaks"
    tar -xzf "$tgz" -C "$BUNDLE/tools/gitleaks" gitleaks
    chmod 0755 "$BUNDLE/tools/gitleaks/gitleaks"
    ln -sfn "$BUNDLE/tools/gitleaks/gitleaks" "$BUNDLE/bin/gitleaks"
    GITLEAKS="$BUNDLE/bin/gitleaks"
  else
    echo "== Note: no gitleaks_${want_gl}_$gl_t.tar.gz in $ASSETS (upstream pins only some platforms)" >&2
  fi
fi

{
  echo "# Written by install-offline.sh. Source it: . $BUNDLE/env.sh"
  echo "export PATH='$BUNDLE/bin':\"\$PATH\""
  echo "export BUN_INSTALL_CACHE_DIR='$BUNDLE/cache'"
  if [ -n "$want_go" ]; then
    echo "export GOPROXY='file://$BUNDLE/go/download'"
    echo "export GOSUMDB='off'"
    echo "export GOTOOLCHAIN='auto'"
  fi
  [ -z "$GITLEAKS" ] || echo "export FACTORY_GITLEAKS_PATH='$GITLEAKS'"
  echo "export DO_NOT_TRACK='1'"
} > "$BUNDLE/env.sh"

echo "== Installing from the bundled bun cache (offline)"
export BUN_INSTALL_CACHE_DIR="$BUNDLE/cache"
export DO_NOT_TRACK=1 PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1
( cd "$PROJECT" && "$BUN" install --offline --frozen-lockfile )

echo
echo "Done. Next:"
echo "  . \"$BUNDLE/env.sh\""
echo "  cd \"$PROJECT\" && bun run web:build"
