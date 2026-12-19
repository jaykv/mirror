#!/usr/bin/env python3
"""OpenBot offline dependency bundle: everything `bun install` needs for
CopilotKit/OpenBot's root workspace (app, shared, extension, management-agent,
tokens), verified and packed into one tar.gz so it installs and builds offline.

Subcommands (run by .github/workflows/openbot-deps.yml):

  plan     Find the upstream commits to cover (main and the newest vX.Y.Z tag),
           hash their bun.lock, and compare with the lockfiles already covered
           by earlier openbot-YYMMDD releases. Writes plan.json.
  build    Check every lockfile package, and the bun release itself, against the
           npm registry's pinned signing keys (npm_verify.mjs), fill a bun cache
           from the lockfiles only (lifecycle scripts off, every OS and CPU bun
           knows), then write the archive, the bun binaries, SHA256SUMS,
           manifest.json and a CycloneDX SBOM.
  test     Unpack the archive and run install-offline.sh plus `bun run build` on a
           clean checkout. The workflow runs this as an unprivileged user with
           networking off, so it proves the install needs no network and package
           code never sees the publish token.
  publish  Re-check SHA256SUMS, then create the release (draft first, made
           public only once every asset is uploaded).

Shares its network, git and release helpers with pikit_deps.py, and its registry
check with pikit/npm_verify.mjs. Same rules: https only to allowlisted hosts
(checked on every redirect), nothing downloaded is executed while building the
bundle except the signature-checked bun release with scripts off, and every
failed check stops the run.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pikit_deps as common  # noqa: E402  (shared helpers; its CONFIG is set by load_config below)

OPENBOT = os.path.join(HERE, "openbot")
KEYS = os.path.join(HERE, "pikit", "npm-registry-keys.json")
VERIFY = os.path.join(HERE, "pikit", "npm_verify.mjs")
LOCK_MARKER = "<!-- openbot-lockfiles: "
BundleError = common.BundleError
sha256_file = common.sha256_file
run = common.run


def log(msg):
    print(f"[openbot] {msg}", flush=True)


def load_config(path):
    return common.load_config(path)


def cfg():
    return common.CONFIG


# ---------------------------------------------------------------- releases

def covered_lockfiles(releases):
    rx = re.compile(rf"^{re.escape(cfg()['tag_prefix'])}-\d{{6}}(-\d+)?$")
    seen = set()
    for r in releases:
        if r.get("draft") or not rx.match(r["tag_name"]):
            continue
        for line in (r.get("body") or "").splitlines():
            line = line.strip()
            if line.startswith(LOCK_MARKER) and line.endswith("-->"):
                seen.update(x.strip() for x in line[len(LOCK_MARKER):-3].split(",") if x.strip())
    return seen


# ---------------------------------------------------------------- plan

def cmd_plan(a):
    load_config(a.config)
    refs = common.resolve_refs()
    work = tempfile.mkdtemp(prefix="openbot-plan-")
    for r in refs:
        src = os.path.join(work, r["commit"])
        if not os.path.isdir(src):
            common.checkout(r["commit"], src)
        r["lockfile_sha256"] = sha256_file(os.path.join(src, cfg()["lockfile"]))
        with open(os.path.join(src, "package.json"), encoding="utf-8") as f:
            pkg = json.load(f)
        r["version"] = pkg.get("version")
        r["package_manager"] = pkg.get("packageManager")
    shutil.rmtree(work, ignore_errors=True)
    releases = common.list_releases(a.repo) if a.repo else []
    covered = covered_lockfiles(releases)
    wanted = sorted({r["lockfile_sha256"] for r in refs})
    new = [h for h in wanted if h not in covered]
    date = datetime.now(timezone.utc).strftime("%y%m%d")
    plan = {
        "repo": a.repo,
        "date": date,
        "created_at": common.now_iso(),
        "upstream": cfg()["upstream"],
        "refs": refs,
        "lockfiles": wanted,
        "new_lockfiles": new,
        "publish": bool(new) or a.force,
        "tag": common.next_tag(releases, date),
    }
    for r in refs:
        log(f"{r['label']} {r['commit'][:12]} lockfile {r['lockfile_sha256'][:12]}"
            f"{' (already mirrored)' if r['lockfile_sha256'] in covered else ' (new)'}")
    log("nothing new to mirror" if not plan["publish"] else f"will publish {plan['tag']}")
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=1)
    gho = os.environ.get("GITHUB_OUTPUT")
    if gho:
        with open(gho, "a", encoding="utf-8") as f:
            f.write(f"publish={'true' if plan['publish'] else 'false'}\n")
    return 0


# ---------------------------------------------------------------- build

def bun_version(refs):
    vs = {r["package_manager"] for r in refs}
    if len(vs) != 1:
        raise BundleError(f"upstream refs pin different package managers: {sorted(map(str, vs))}")
    pm = vs.pop() or ""
    m = re.fullmatch(r"bun@(\d+\.\d+\.\d+)", pm.split("+")[0])
    if not m:
        raise BundleError(f"unexpected packageManager field: {pm!r}")
    return m.group(1)


def strip_trailing_commas(text):
    """bun.lock is JSON with trailing commas; drop those outside strings."""
    out, in_str, i = [], False, 0
    while i < len(text):
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif c == ",":
            j = i + 1
            while j < len(text) and text[j].isspace():
                j += 1
            if j >= len(text) or text[j] not in "}]":
                out.append(c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def read_bunlock(path):
    with open(path, encoding="utf-8") as f:
        return json.loads(strip_trailing_commas(f.read()))


def workspace_dirs(lock):
    """Workspace paths from bun.lock itself, refused if any would leave the project."""
    out = []
    for p in (lock.get("workspaces") or {}):
        if p == "":
            continue
        norm = os.path.normpath(p)
        if os.path.isabs(norm) or norm.startswith("..") or "\\" in p:
            raise BundleError(f"bun.lock workspace path not inside the project: {p!r}")
        out.append(norm)
    return sorted(out)


def cache_entries(cache):
    """{name@version} of the packages a bun cache holds (dirs named name@version@@@N)."""
    have = set()
    for d in os.listdir(cache):
        full = os.path.join(cache, d)
        if "@@@" in d:
            have.add(d.split("@@@")[0])
        elif d.startswith("@") and os.path.isdir(full) and not os.path.islink(full):
            have.update(f"{d}/{x.split('@@@')[0]}" for x in os.listdir(full) if "@@@" in x)
    return have


def lock_packages(lock):
    """name@version -> lockfile meta, for registry packages."""
    out = {}
    for ent in (lock.get("packages") or {}).values():
        if len(ent) >= 4 and isinstance(ent[3], str):
            out[ent[0]] = ent[2] if isinstance(ent[2], dict) else {}
    return out


def platform_only(meta):
    """True when a package only exists for a platform bun did not fetch for (musl, wasm, rare CPUs)."""
    return any(k in meta for k in ("os", "cpu", "libc"))


def drop_links(root):
    """Remove every symlink under root, then the directories left empty. Returns the count."""
    n = 0
    for dirpath, dirs, fns in os.walk(root):
        for x in dirs + fns:
            full = os.path.join(dirpath, x)
            if os.path.islink(full):
                os.unlink(full)
                n += 1
    for dirpath, dirs, fns in os.walk(root, topdown=False):
        if dirpath != root and not os.listdir(dirpath):
            os.rmdir(dirpath)
    return n


def write_cache_sums(cache, dest):
    n = 0
    with open(dest, "w", encoding="utf-8") as f:
        for root, dirs, fns in os.walk(cache):
            dirs.sort()
            for fn in sorted(fns):
                full = os.path.join(root, fn)
                if os.path.islink(full):
                    continue
                f.write(f"{sha256_file(full)}  {os.path.relpath(full, os.path.dirname(cache))}\n")
                n += 1
    return n


def sbom(packages, refs):
    comps = []
    for p in packages:
        if p.get("extra"):
            continue
        purl_name = p["name"].replace("@", "%40", 1) if p["name"].startswith("@") else p["name"]
        comps.append({
            "type": "library",
            "bom-ref": f"pkg:npm/{purl_name}@{p['version']}",
            "name": p["name"],
            "version": p["version"],
            "purl": f"pkg:npm/{purl_name}@{p['version']}",
            "hashes": [{"alg": "SHA-512", "content": base64.b64decode(p["integrity"][7:]).hex()}],
            "externalReferences": [{"type": "distribution", "url": p["tarball"]}],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": common.now_iso(),
            "component": {"type": "application", "name": "openbot",
                          "version": ",".join(sorted({str(r.get("version")) for r in refs}))},
            "tools": [{"vendor": common.tool_vendor(), "name": "openbot_deps.py"}],
        },
        "components": comps,
    }


def cmd_build(a):
    load_config(a.config)
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    work = os.path.abspath(a.work)
    if os.path.exists(work):
        shutil.rmtree(work)
    bundle = os.path.join(work, "openbot-deps")
    out = os.path.join(work, "out")
    tools = os.path.join(work, "bun-tgz")
    for d in (bundle, out, tools):
        os.makedirs(d)
    lockname = cfg()["lockfile"]

    # 1. The upstream commits, checked against the plan.
    srcs = []
    for r in plan["refs"]:
        src = os.path.join(work, "src", r["commit"])
        if not os.path.isdir(src):
            common.checkout(r["commit"], src)
            if sha256_file(os.path.join(src, lockname)) != r["lockfile_sha256"]:
                raise BundleError(f"{r['label']}: lockfile changed since plan")
            for rc in (".npmrc", "bunfig.toml"):
                if os.path.exists(os.path.join(src, rc)):
                    log(f"note: {r['label']} has a {rc}; it is not copied, and the registry is forced to npmjs")
            srcs.append(src)

    # 2. Registry signatures for every package, and for the bun release itself.
    bver = bun_version(plan["refs"])
    targets = cfg()["bun_targets"]
    report = os.path.join(work, "npm-verify.json")
    cmd = ["node", VERIFY, "--keys", KEYS, "--out", report, "--extra-dir", tools]
    for t in targets:
        cmd += ["--extra", f"@oven/bun-{t}@{bver}"]
    for s in srcs:
        cmd += ["--bunlock", os.path.join(s, lockname)]
    p = subprocess.run(cmd, cwd=work)
    if p.returncode != 0:
        raise BundleError("registry signature check failed (see npm-verify.json)")
    with open(report, encoding="utf-8") as f:
        verified = json.load(f)
    bun_assets = []
    for t in targets:
        e = next((x for x in verified["packages"] if x.get("extra") and x["name"] == f"@oven/bun-{t}"), None)
        if not e:
            raise BundleError(f"bun {bver} for {t} was not verified")
        name = f"bun-{bver}-{t}.tgz"
        os.replace(os.path.join(tools, e["file"]), os.path.join(out, name))
        bun_assets.append({"file": name, "target": t, "npm_package": f"@oven/bun-{t}@{bver}",
                           "integrity": e["integrity"], "sha256": e["sha256"], "keyid": e["keyid"],
                           "size": os.path.getsize(os.path.join(out, name))})
    host = next(b for b in bun_assets if b["target"] == "linux-x64")
    bun_dir = os.path.join(work, "bun")
    os.makedirs(bun_dir)
    with tarfile.open(os.path.join(out, host["file"])) as t:
        t.extractall(bun_dir, filter="data")
    bun = os.path.join(bun_dir, "package", "bin", "bun")
    os.chmod(bun, 0o755)
    got = run([bun, "--version"]).strip()
    if got != bver:
        raise BundleError(f"bundled bun reports {got}, expected {bver}")

    # 3. Fill the cache from the lockfiles alone, for every platform, scripts off.
    #    Only package.json files and the lockfile are copied, so no project config
    #    can point bun at another registry. bun checks each tarball against the
    #    lockfile's sha512, which step 2 matched to the registry's signed one.
    cache = os.path.join(bundle, "cache")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GH_", "GITHUB_TOKEN", "ACTIONS_", "NPM_", "BUN_"))}
    env.update({"CI": "true", "BUN_INSTALL_CACHE_DIR": cache, "HOME": os.path.join(work, "home"),
                "DO_NOT_TRACK": "1", "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD": "1"})
    os.makedirs(env["HOME"])
    want = {}
    for s in srcs:
        lock = read_bunlock(os.path.join(s, lockname))
        want.update(lock_packages(lock))
        scratch = os.path.join(work, "fill", os.path.basename(s))
        os.makedirs(scratch)
        shutil.copy2(os.path.join(s, "package.json"), scratch)
        shutil.copy2(os.path.join(s, lockname), scratch)
        for w in workspace_dirs(lock):
            os.makedirs(os.path.join(scratch, w), exist_ok=True)
            shutil.copy2(os.path.join(s, w, "package.json"), os.path.join(scratch, w))
        log(f"filling cache from {os.path.basename(s)[:12]}")
        p = subprocess.run([bun, "install", "--frozen-lockfile", "--ignore-scripts", "--os=*", "--cpu=*",
                            "--registry=https://registry.npmjs.org/", "--no-progress"],
                           cwd=scratch, env=env)
        if p.returncode != 0:
            raise BundleError("bun could not fill the cache from the lockfile")
    # bun also keeps name/version symlinks with absolute paths into this machine's
    # cache. It recreates them on install, so drop them: the archive then holds no links.
    nlinks = drop_links(cache)
    log(f"dropped {nlinks} cache symlinks (bun recreates them)")
    have = cache_entries(cache)
    missing = sorted(k for k in want if k not in have)
    not_platform = [k for k in missing if not platform_only(want[k])]
    skipped_platform = [k for k in missing if platform_only(want[k])]
    if skipped_platform:
        log(f"{len(skipped_platform)} platform-only packages bun does not fetch here (musl, wasm, rare CPUs)")
    if not_platform:
        # Packages bun leaves out because nothing installs them (unused optional peers).
        log(f"{len(not_platform)} lockfile packages not needed by any install: {', '.join(not_platform[:8])}")

    # 4. Bundle files.
    shutil.copy2(os.path.join(OPENBOT, "install-offline.sh"), bundle)
    os.chmod(os.path.join(bundle, "install-offline.sh"), 0o755)
    with open(os.path.join(bundle, "LOCKFILES"), "w", encoding="utf-8") as f:
        f.write("".join(f"{h}\n" for h in plan["lockfiles"]))
    with open(os.path.join(bundle, "BUN.sha256"), "w", encoding="utf-8") as f:
        f.write("".join(f"{b['sha256']}  {b['file']}\n" for b in bun_assets))
    log("hashing cache files")
    ncache = write_cache_sums(cache, os.path.join(bundle, "CACHE.sha256"))

    manifest = {
        "schema": 1,
        "product": "openbot-deps",
        "tag": plan["tag"],
        "created_at": common.now_iso(),
        "upstream": plan["upstream"],
        "refs": plan["refs"],
        "lockfiles": plan["lockfiles"],
        "bun": {"version": bver, "assets": bun_assets},
        "cache": {"files": ncache, "packages": len(have & set(want)),
                  "not_included_platform_only": skipped_platform, "not_included_unused": not_platform},
        "registry_check": {"registry": verified["registry"], "packages_checked": verified["checked"],
                           "by_key": verified["by_key"], "pinned_keys": "mirror/pikit/npm-registry-keys.json"},
        "packages": [{k: x[k] for k in ("name", "version", "integrity", "keyid")}
                     for x in verified["packages"] if not x.get("extra")],
    }
    with open(os.path.join(bundle, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=1)
    files = []
    for root, _, fns in os.walk(bundle):
        if os.path.relpath(root, bundle).split(os.sep)[0] == "cache":
            continue
        for fn in fns:
            rel = os.path.relpath(os.path.join(root, fn), bundle)
            if rel != "FILES.sha256":
                files.append(rel)
    with open(os.path.join(bundle, "FILES.sha256"), "w", encoding="utf-8") as f:
        for rel in sorted(files):
            f.write(f"{sha256_file(os.path.join(bundle, rel))}  {rel}\n")
    shutil.copy2(os.path.join(bundle, "manifest.json"), os.path.join(out, "manifest.json"))
    if not a.no_sbom:
        with open(os.path.join(out, "sbom.cdx.json"), "w", encoding="utf-8") as f:
            json.dump(sbom(verified["packages"], plan["refs"]), f, indent=1)
    shutil.copy2(os.path.join(OPENBOT, "install-offline.sh"), os.path.join(out, "install-offline.sh"))

    archive = os.path.join(out, f"openbot-deps-{plan['date']}.tar.gz")
    log("packing archive")
    gz = "pigz" if shutil.which("pigz") else "gzip"
    run(["tar", "--sort=name", "--owner=0", "--group=0", "--numeric-owner", "--mtime=@0",
         f"--use-compress-program={gz} -n -6", "-cf", archive, "-C", work, "openbot-deps"], timeout=7200)
    size = os.path.getsize(archive)
    if size > cfg()["max_asset_bytes"]:
        raise BundleError(f"archive is {size} bytes, over GitHub's per-asset limit")
    assets = [os.path.basename(archive), "manifest.json", "install-offline.sh"]
    if not a.no_sbom:
        assets.append("sbom.cdx.json")
    assets += [b["file"] for b in bun_assets]
    with open(os.path.join(out, "SHA256SUMS"), "w", encoding="utf-8") as f:
        for rel in assets:
            f.write(f"{sha256_file(os.path.join(out, rel))}  {os.path.basename(rel)}\n")
    with open(os.path.join(out, "assets.json"), "w", encoding="utf-8") as f:
        json.dump(assets, f)
    shutil.rmtree(os.path.join(work, "fill"), ignore_errors=True)
    shutil.rmtree(bundle, ignore_errors=True)
    log(f"bundle ready: {archive} ({size / 1e6:.0f} MB), {verified['checked']} packages checked")
    return 0


# ---------------------------------------------------------------- test

def cmd_test(a):
    """Offline install and build. The caller turns networking off; this refuses to start if it can connect."""
    import socket
    try:
        socket.create_connection(("registry.npmjs.org", 443), timeout=5).close()
        if not a.allow_network:
            raise BundleError("network is reachable; run the test with networking off (or pass --allow-network)")
    except OSError:
        log("network is unreachable, as intended")
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    work = os.path.abspath(a.work)
    os.makedirs(work, exist_ok=True)
    with tarfile.open(a.archive) as t:
        t.extractall(work, filter="data")
    bundle = os.path.join(work, "openbot-deps")
    results = {}
    for r in plan["refs"]:
        if r["commit"] in results:
            continue
        src = os.path.join(a.sources, r["commit"])
        proj = os.path.join(work, "proj", r["commit"])
        shutil.copytree(src, proj, ignore=shutil.ignore_patterns("node_modules", ".git"))
        env = dict(os.environ)
        env["DO_NOT_TRACK"] = "1"
        log(f"offline install of {r['label']}")
        p = subprocess.run(["bash", os.path.join(bundle, "install-offline.sh"), "--bun", a.bun_dir, proj],
                           env=env, cwd=work)
        if p.returncode != 0:
            raise BundleError(f"{r['label']}: offline install failed")
        if not os.path.exists(os.path.join(proj, ".env")) and os.path.exists(os.path.join(proj, ".env.example")):
            shutil.copy2(os.path.join(proj, ".env.example"), os.path.join(proj, ".env"))
        env["PATH"] = os.path.join(bundle, "bin") + os.pathsep + env["PATH"]
        log(f"offline build of {r['label']}")
        p = subprocess.run(["bun", "run", "build"], cwd=proj, env=env)
        if p.returncode != 0:
            raise BundleError(f"{r['label']}: offline build failed")
        results[r["commit"]] = "ok"
        shutil.rmtree(proj, ignore_errors=True)
    log(f"offline install and build passed for {len(results)} commit(s)")
    return 0


# ---------------------------------------------------------------- publish

def cmd_publish(a):
    load_config(a.config)
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    out = os.path.abspath(a.out_dir)
    with open(os.path.join(out, "assets.json"), encoding="utf-8") as f:
        assets = json.load(f)
    sums = {}
    with open(os.path.join(out, "SHA256SUMS"), encoding="utf-8") as f:
        for line in f:
            h, fn = line.split()
            sums[fn] = h
    for rel in assets:
        if sha256_file(os.path.join(out, rel)) != sums[os.path.basename(rel)]:
            raise BundleError(f"{rel} changed after it was built")
    with open(os.path.join(out, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    archive = assets[0]
    tag, repo = plan["tag"], plan["repo"]
    bver = manifest["bun"]["version"]
    run_url = None
    if os.environ.get("GITHUB_RUN_ID"):
        run_url = (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
                   f"{os.environ.get('GITHUB_REPOSITORY')}/actions/runs/{os.environ['GITHUB_RUN_ID']}")
    refs = "\n".join(f"| `{r['label']}` | `{r['commit'][:12]}` | {r.get('version') or ''} | `{r['lockfile_sha256'][:16]}` |"
                     for r in plan["refs"])
    targets = ", ".join(b["target"] for b in manifest["bun"]["assets"])
    notes = f"""Offline dependencies for [CopilotKit/OpenBot]({plan['upstream']}), for building it without a
network connection: bun's package cache for every package in its root `bun.lock` (all OS and CPU
variants bun fetches: Linux glibc, macOS and Windows), plus bun {bver} itself as separate downloads
({targets}). Not `node_modules`: bun installs from the cache with `--offline`.

| Upstream | Commit | Version | bun.lock sha256 |
|---|---|---|---|
{refs}

**Checked before packing:** every package's lockfile sha512 matches the npm registry's and carries a
valid registry signature by a key pinned in this repo ({manifest['registry_check']['packages_checked']} packages,
the bun downloads included). The archive was then installed and built with networking off.

**Use** (Linux or macOS; download the archive, `install-offline.sh`, `SHA256SUMS` and your platform's
bun tgz, or have bun {bver} on your PATH):

```sh
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf {archive}
./openbot-deps/install-offline.sh --bun . /path/to/OpenBot
export PATH="$PWD/openbot-deps/bin:$PATH"
cd /path/to/OpenBot && cp -n .env.example .env && bun run build
```

On Windows: `$env:BUN_INSTALL_CACHE_DIR="<path>\\openbot-deps\\cache"` then
`bun install --offline --frozen-lockfile` in the checkout.

{LOCK_MARKER}{','.join(plan['lockfiles'])} -->
"""
    if run_url:
        notes += f"\nBuilt by {run_url}\n"
    notes_path = os.path.join(out, "notes.md")
    with open(notes_path, "w", encoding="utf-8") as f:
        f.write(notes)
    if a.dry_run:
        log(f"dry run: would publish {tag} with {len(assets) + 1} assets")
        return 0
    title = f"OpenBot dependencies {', '.join(r['label'] for r in plan['refs'])} ({plan['date']})"
    common.gh(["release", "create", tag, "-R", repo, "--draft", "--title", title, "--notes-file", notes_path,
               "--target", os.environ.get("GITHUB_SHA", "main")])
    try:
        for rel in assets + ["SHA256SUMS"]:
            common.gh(["release", "upload", tag, "-R", repo, os.path.join(out, rel)])
        common.gh(["release", "edit", tag, "-R", repo, "--draft=false", "--latest=false"])
    except BundleError:
        subprocess.run(["gh", "release", "delete", tag, "-R", repo, "--yes", "--cleanup-tag"])
        raise
    log(f"published {tag}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--config", default=os.path.join(OPENBOT, "config.json"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--repo", default="")
    p.add_argument("--out", required=True)
    p.add_argument("--force", action="store_true")
    p = sub.add_parser("build")
    p.add_argument("--plan", required=True)
    p.add_argument("--work", required=True)
    p.add_argument("--no-sbom", action="store_true")
    p = sub.add_parser("test")
    p.add_argument("--plan", required=True)
    p.add_argument("--archive", required=True)
    p.add_argument("--sources", required=True, help="directory holding one checkout per commit")
    p.add_argument("--bun-dir", required=True, help="directory holding the bun-<version>-<target>.tgz files")
    p.add_argument("--work", required=True)
    p.add_argument("--allow-network", action="store_true")
    p = sub.add_parser("publish")
    p.add_argument("--plan", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    try:
        return {"plan": cmd_plan, "build": cmd_build, "test": cmd_test, "publish": cmd_publish}[a.cmd](a)
    except BundleError as e:
        print(f"::error::openbot-deps: {e}", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
