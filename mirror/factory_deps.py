#!/usr/bin/env python3
"""Software Factory offline dependency bundle: what agentrail-co/software-factory
needs to install, build and run its quickstart with no network connection, for
personal offline use. One tar.gz holds bun's package cache for the root
`bun.lock` and a Go module download cache for its Go modules; bun, the Go
toolchain and the gitleaks scanner it pins come as separate per-platform assets.

Subcommands (run by .github/workflows/software-factory-deps.yml):

  plan     Find the upstream commits to cover (main and the newest vX.Y.Z tag)
           and hash their inputs (bun.lock, each Go module's go.sum, the
           gitleaks pins). Compare with the inputs that earlier
           software-factory-YYMMDD releases cover. Writes plan.json.
  build    Check every bun.lock package, and the bun release itself, against
           the npm registry's pinned signing keys (pikit/npm_verify.mjs); fill a
           bun cache from the lockfiles only (lifecycle scripts off, every OS
           and CPU bun knows); download the Go modules and Go toolchains through
           the Go module proxy, checked against go.sum and the Go checksum
           database; download gitleaks and check it against the sha256 that
           upstream pins. Then write the archive, SHA256SUMS, manifest.json and
           a CycloneDX SBOM.
  test     Unpack the archive, run install-offline.sh on a clean checkout of
           each commit, then build the web UI, run the CLI's validate and
           simulate, and build every Go module with the bundled Go toolchain.
           The workflow runs this as an unprivileged user with networking off.
  publish  Re-check SHA256SUMS, then create the release (draft first, made
           public only once every asset is uploaded).

Shares its network, git, release and bun helpers with pikit_deps.py and
openbot_deps.py. Same rules: https only to allowlisted hosts (checked on every
redirect), nothing downloaded is executed while building the bundle except the
signature-checked bun release (scripts off) and the checksum-database-checked
Go toolchain, and every failed check stops the run.
"""

import argparse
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
import openbot_deps as ob  # noqa: E402  (bun.lock and bun cache helpers)
import pikit_deps as common  # noqa: E402  (network, git and release helpers; CONFIG is set by load_config)

FACTORY = os.path.join(HERE, "factory")
KEYS = os.path.join(HERE, "pikit", "npm-registry-keys.json")
VERIFY = os.path.join(HERE, "pikit", "npm_verify.mjs")
LOCK_MARKER = "<!-- software-factory-inputs: "
NAME = "software-factory-deps"
BundleError = common.BundleError
sha256_file = common.sha256_file
run = common.run


def log(msg):
    print(f"[software-factory] {msg}", flush=True)


def load_config(path):
    return common.load_config(path)


def cfg():
    return common.CONFIG


# ---------------------------------------------------------------- inputs

GO_LINE = re.compile(r"^go\s+(\d+\.\d+(?:\.\d+)?)\s*$", re.M)
TOOLCHAIN_LINE = re.compile(r"^toolchain\s+go(\d+\.\d+\.\d+)\s*$", re.M)


def go_version_key(v):
    parts = [int(x) for x in v.split(".")]
    return tuple(parts + [0] * (3 - len(parts)))


def go_requirement(gomod_text):
    """The Go version a go.mod asks for: its toolchain line, else its go line (X.Y means X.Y.0)."""
    m = TOOLCHAIN_LINE.search(gomod_text)
    if m:
        return m.group(1)
    m = GO_LINE.search(gomod_text)
    if not m:
        raise BundleError("go.mod has no go line")
    v = m.group(1)
    return v if v.count(".") == 2 else v + ".0"


def safe_rel(path):
    norm = os.path.normpath(path)
    if os.path.isabs(norm) or norm.startswith("..") or "\\" in path:
        raise BundleError(f"path not inside the project: {path!r}")
    return norm


def parse_gitleaks_script(text):
    """{version, assets: {asset: sha256}} from upstream's install-gitleaks.sh pins."""
    m = re.search(r'^VERSION="(\d+\.\d+\.\d+)"\s*$', text, re.M)
    if not m:
        raise BundleError("install-gitleaks.sh: no VERSION pin")
    ver = m.group(1)
    assets = {}
    for am, sm in re.findall(r'asset="([^"]+)"\s*\n\s*sha256="([0-9a-f]{64})"', text):
        name = am.replace("${VERSION}", ver)
        if not re.fullmatch(r"gitleaks_\d+\.\d+\.\d+_[a-z0-9_]+\.tar\.gz", name):
            raise BundleError(f"install-gitleaks.sh: unexpected asset name {name!r}")
        assets[name] = sm
    if not assets:
        raise BundleError("install-gitleaks.sh: no asset pins")
    return {"version": ver, "assets": assets}


def ref_inputs(src):
    """What one upstream commit needs: bun.lock hash, Go modules, gitleaks pins, and one hash over all of it."""
    out = {"lockfile_sha256": sha256_file(os.path.join(src, cfg()["lockfile"])), "go_modules": {}}
    for m in cfg()["go_modules"]:
        d = os.path.join(src, safe_rel(m))
        if not os.path.isfile(os.path.join(d, "go.mod")):
            continue
        with open(os.path.join(d, "go.mod"), encoding="utf-8") as f:
            gomod = f.read()
        gosum = os.path.join(d, "go.sum")
        out["go_modules"][m] = {
            "go": go_requirement(gomod),
            "go_mod_sha256": sha256_file(os.path.join(d, "go.mod")),
            "go_sum_sha256": sha256_file(gosum) if os.path.exists(gosum) else None,
        }
    gl = os.path.join(src, safe_rel(cfg()["gitleaks_script"]))
    if os.path.isfile(gl):
        with open(gl, encoding="utf-8") as f:
            out["gitleaks"] = parse_gitleaks_script(f.read())
    else:
        out["gitleaks"] = None
    key = json.dumps({"bun.lock": out["lockfile_sha256"],
                      "go": {k: [v["go_mod_sha256"], v["go_sum_sha256"]] for k, v in out["go_modules"].items()},
                      "gitleaks": out["gitleaks"]}, sort_keys=True)
    out["inputs_sha256"] = hashlib.sha256(key.encode()).hexdigest()
    with open(os.path.join(src, "package.json"), encoding="utf-8") as f:
        pkg = json.load(f)
    out["version"] = pkg.get("version")
    out["package_manager"] = pkg.get("packageManager")
    return out


# ---------------------------------------------------------------- releases

def covered_inputs(releases):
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
    work = tempfile.mkdtemp(prefix="factory-plan-")
    for r in refs:
        src = os.path.join(work, r["commit"])
        if not os.path.isdir(src):
            common.checkout(r["commit"], src)
        r.update(ref_inputs(src))
    shutil.rmtree(work, ignore_errors=True)
    releases = common.list_releases(a.repo) if a.repo else []
    covered = covered_inputs(releases)
    wanted = sorted({r["inputs_sha256"] for r in refs})
    new = [h for h in wanted if h not in covered]
    date = datetime.now(timezone.utc).strftime("%y%m%d")
    plan = {
        "repo": a.repo,
        "date": date,
        "created_at": common.now_iso(),
        "upstream": cfg()["upstream"],
        "refs": refs,
        "inputs": wanted,
        "lockfiles": sorted({r["lockfile_sha256"] for r in refs}),
        "new_inputs": new,
        "publish": bool(new) or a.force,
        "tag": common.next_tag(releases, date),
    }
    for r in refs:
        log(f"{r['label']} {r['commit'][:12]} inputs {r['inputs_sha256'][:12]}"
            f"{' (already mirrored)' if r['inputs_sha256'] in covered else ' (new)'}")
    log("nothing new to mirror" if not plan["publish"] else f"will publish {plan['tag']}")
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=1)
    gho = os.environ.get("GITHUB_OUTPUT")
    if gho:
        with open(gho, "a", encoding="utf-8") as f:
            f.write(f"publish={'true' if plan['publish'] else 'false'}\n")
    return 0


# ---------------------------------------------------------------- build: Go

def go_toolchain_version(refs):
    vs = {m["go"] for r in refs for m in r["go_modules"].values()}
    if not vs:
        return None
    return max(vs, key=go_version_key)


def go_env(work, toolchain):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("GO", "GH_", "GITHUB_TOKEN", "ACTIONS_", "CGO_"))}
    env.update({
        "HOME": os.path.join(work, "home"),
        "GOENV": "off",
        "GOMODCACHE": os.path.join(work, "gomod"),
        "GOPATH": os.path.join(work, "gopath"),
        "GOCACHE": os.path.join(work, "gocache"),
        "GOFLAGS": "-modcacherw",
        "GOPROXY": cfg()["go_proxy"],
        "GOSUMDB": cfg()["go_sumdb"],
        "GONOSUMDB": "", "GONOPROXY": "", "GOPRIVATE": "", "GOINSECURE": "",
        "GOWORK": "off",
        "GOTOOLCHAIN": f"go{toolchain}",
        "GOTELEMETRY": "off",
        "CGO_ENABLED": "0",
    })
    for k in ("HOME", "GOPATH", "GOCACHE"):
        os.makedirs(env[k], exist_ok=True)
    return env


def go_json_stream(text):
    dec, i, out = json.JSONDecoder(), 0, []
    text = text.strip()
    while i < len(text):
        obj, j = dec.raw_decode(text, i)
        out.append(obj)
        i = j
        while i < len(text) and text[i].isspace():
            i += 1
    return out


REPLACE_LOCAL = re.compile(r"=>\s*(\.{1,2}/[^\s]*)\s*$")


def local_go_tree(src, module_dir):
    """module_dir plus every directory its go.mod reaches through local replaces, as project-relative paths."""
    seen, todo = [], [safe_rel(module_dir)]
    while todo:
        rel = todo.pop()
        if rel in seen:
            continue
        gm = os.path.join(src, rel, "go.mod")
        if not os.path.isfile(gm):
            raise BundleError(f"local Go module {rel} has no go.mod")
        seen.append(rel)
        with open(gm, encoding="utf-8") as f:
            for line in f:
                m = REPLACE_LOCAL.search(line.split("//")[0].rstrip() if "//" in line else line.rstrip())
                if m:
                    todo.append(safe_rel(os.path.normpath(os.path.join(rel, m.group(1)))))
    return seen


def fill_go(srcs, refs, work, out):
    """Download every Go module the upstream modules need, plus Go toolchains, into one proxy-layout tree."""
    gobin = shutil.which("go")
    tver = go_toolchain_version(refs)
    if not tver:
        return None
    if not gobin:
        raise BundleError("no go command to bootstrap the Go download")
    env = go_env(work, tver)
    got = run([gobin, "env", "GOVERSION"], env=env, cwd=env["HOME"]).strip()
    if got != f"go{tver}":
        raise BundleError(f"Go toolchain switch gave {got}, expected go{tver}")
    modules = {}
    for src, r in zip(srcs, refs):
        # One scratch tree per commit holding only go.mod/go.sum files at their own paths,
        # so local `replace => ../x` targets resolve without copying any source code.
        root = os.path.join(work, "gofill", r["commit"][:12])
        for m in r["go_modules"]:
            for rel in local_go_tree(src, m):
                os.makedirs(os.path.join(root, rel), exist_ok=True)
                for fn in ("go.mod", "go.sum"):
                    if os.path.exists(os.path.join(src, rel, fn)):
                        shutil.copy2(os.path.join(src, rel, fn), os.path.join(root, rel, fn))
        for m in r["go_modules"]:
            scratch = os.path.join(root, safe_rel(m))
            log(f"Go modules for {r['label']} {m}")
            text = run([gobin, "mod", "download", "-json", "all"], cwd=scratch, env=env, timeout=3600)
            for e in go_json_stream(text):
                if e.get("Error"):
                    raise BundleError(f"go mod download {m}: {e['Path']}@{e.get('Version')}: {e['Error']}")
                if e.get("Version") and e.get("Sum"):
                    modules[(e["Path"], e["Version"])] = e["Sum"]
            run([gobin, "mod", "verify"], cwd=scratch, env=env)
    # Toolchains for other platforms, checked against the checksum database like any module.
    tc_dir = os.path.join(work, "gotc")
    os.makedirs(tc_dir)
    toolchains = []
    for t in cfg()["go_toolchain_targets"]:
        goos, goarch = t.split("-")
        mod = f"golang.org/toolchain@v0.0.1-go{tver}.{goos}-{goarch}"
        e = go_json_stream(run([gobin, "mod", "download", "-json", mod], cwd=tc_dir, env=env))[0]
        if e.get("Error") or not e.get("Zip"):
            raise BundleError(f"go mod download {mod}: {e.get('Error')}")
        name = f"go{tver}-{t}.zip"
        shutil.copy2(e["Zip"], os.path.join(out, name))
        toolchains.append({"file": name, "target": t, "module": mod, "h1": e["Sum"],
                           "sha256": sha256_file(os.path.join(out, name)),
                           "size": os.path.getsize(os.path.join(out, name))})
    # Ship only the proxy-layout download cache, without the toolchain zips (separate assets)
    # or the checksum-database tiles (not needed offline: go.sum is complete).
    dl = os.path.join(env["GOMODCACHE"], "cache", "download")
    shutil.rmtree(os.path.join(dl, "sumdb"), ignore_errors=True)
    tcz = os.path.join(dl, "golang.org", "toolchain", "@v")
    for root, _, fns in os.walk(dl):
        for fn in fns:
            full = os.path.join(root, fn)
            if fn.endswith((".lock", ".partial", ".tmp")) or (root == tcz and fn.endswith(".zip")):
                os.unlink(full)
    return {"toolchain": tver, "download_dir": dl, "toolchains": toolchains,
            "modules": sorted(({"path": p, "version": v, "h1": s} for (p, v), s in modules.items()),
                              key=lambda x: (x["path"], x["version"]))}


# ---------------------------------------------------------------- build: gitleaks

def fetch_gitleaks(refs, out):
    want = {}
    for r in refs:
        g = r.get("gitleaks")
        if not g:
            continue
        for asset, sha in g["assets"].items():
            if want.get(asset, (g["version"], sha)) != (g["version"], sha):
                raise BundleError(f"refs pin different sha256 for {asset}")
            want[asset] = (g["version"], sha)
    got = []
    for asset, (ver, sha) in sorted(want.items()):
        url = cfg()["gitleaks_release_url"].format(version=ver, asset=asset)
        dest = os.path.join(out, asset)
        h = common.download(url, dest)
        if h != sha:
            raise BundleError(f"{asset}: sha256 {h} does not match upstream's pin {sha}")
        got.append({"file": asset, "version": ver, "sha256": sha, "url": url, "size": os.path.getsize(dest)})
        log(f"gitleaks {asset} matches upstream's pin")
    return got


# ---------------------------------------------------------------- build

def tree_sums(bundle, subdirs, dest):
    n = 0
    with open(dest, "w", encoding="utf-8") as f:
        for sd in subdirs:
            top = os.path.join(bundle, sd)
            if not os.path.isdir(top):
                continue
            for root, dirs, fns in os.walk(top):
                dirs.sort()
                for fn in sorted(fns):
                    full = os.path.join(root, fn)
                    if os.path.islink(full):
                        continue
                    f.write(f"{sha256_file(full)}  {os.path.relpath(full, bundle)}\n")
                    n += 1
    return n


def sbom(npm_packages, go, gitleaks, refs):
    doc = ob.sbom(npm_packages, refs)
    doc["metadata"]["component"]["name"] = "software-factory"
    doc["metadata"]["component"]["version"] = ",".join(sorted({r["commit"][:12] for r in refs}))
    doc["metadata"]["tools"] = [{"vendor": common.tool_vendor(), "name": "factory_deps.py"}]
    for m in (go or {}).get("modules", []):
        purl = f"pkg:golang/{m['path']}@{m['version']}"
        doc["components"].append({"type": "library", "bom-ref": purl, "name": m["path"], "version": m["version"],
                                  "purl": purl, "properties": [{"name": "go:h1", "value": m["h1"]}]})
    for g in gitleaks:
        purl = f"pkg:github/gitleaks/gitleaks@v{g['version']}"
        if any(c["bom-ref"] == purl for c in doc["components"]):
            continue
        doc["components"].append({"type": "application", "bom-ref": purl, "name": "gitleaks", "version": g["version"],
                                  "purl": purl, "licenses": [{"license": {"id": "MIT"}}]})
    return doc


def cmd_build(a):
    load_config(a.config)
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    work = os.path.abspath(a.work)
    if os.path.exists(work):
        shutil.rmtree(work)
    bundle = os.path.join(work, NAME)
    out = os.path.join(work, "out")
    tools = os.path.join(work, "bun-tgz")
    for d in (bundle, out, tools):
        os.makedirs(d)
    lockname = cfg()["lockfile"]

    # 1. The upstream commits, checked against the plan.
    srcs, refs = [], []
    for r in plan["refs"]:
        src = os.path.join(work, "src", r["commit"])
        if os.path.isdir(src):
            continue
        common.checkout(r["commit"], src)
        if ref_inputs(src)["inputs_sha256"] != r["inputs_sha256"]:
            raise BundleError(f"{r['label']}: inputs changed since plan")
        for rc in (".npmrc", "bunfig.toml"):
            if os.path.exists(os.path.join(src, rc)):
                log(f"note: {r['label']} has a {rc}; it is not copied, and the registry is forced to npmjs")
        srcs.append(src)
        refs.append(r)

    # 2. Registry signatures for every package, and for the bun release itself.
    bver = ob.bun_version(plan["refs"])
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

    # 3. Fill bun's cache from the lockfiles alone, for every platform, scripts off.
    #    Only package.json files and the lockfile are copied, so no project config
    #    can point bun at another registry. bun checks each tarball against the
    #    lockfile's sha512, which step 2 matched to the registry's signed one.
    cache = os.path.join(bundle, "cache")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GH_", "GITHUB_TOKEN", "ACTIONS_", "NPM_", "BUN_"))}
    env.update({"CI": "true", "BUN_INSTALL_CACHE_DIR": cache, "HOME": os.path.join(work, "bunhome"),
                "DO_NOT_TRACK": "1", "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD": "1"})
    os.makedirs(env["HOME"])
    want = {}
    for s in srcs:
        lock = ob.read_bunlock(os.path.join(s, lockname))
        want.update(ob.lock_packages(lock))
        scratch = os.path.join(work, "fill", os.path.basename(s))
        os.makedirs(scratch)
        shutil.copy2(os.path.join(s, "package.json"), scratch)
        shutil.copy2(os.path.join(s, lockname), scratch)
        for w in ob.workspace_dirs(lock):
            os.makedirs(os.path.join(scratch, w), exist_ok=True)
            shutil.copy2(os.path.join(s, w, "package.json"), os.path.join(scratch, w))
        log(f"filling bun cache from {os.path.basename(s)[:12]}")
        p = subprocess.run([bun, "install", "--frozen-lockfile", "--ignore-scripts", "--os=*", "--cpu=*",
                            "--registry=https://registry.npmjs.org/", "--no-progress"],
                           cwd=scratch, env=env)
        if p.returncode != 0:
            raise BundleError("bun could not fill the cache from the lockfile")
    nlinks = ob.drop_links(cache)
    log(f"dropped {nlinks} cache symlinks (bun recreates them)")
    have = ob.cache_entries(cache)
    missing = sorted(k for k in want if k not in have)
    not_platform = [k for k in missing if not ob.platform_only(want[k])]
    skipped_platform = [k for k in missing if ob.platform_only(want[k])]
    if skipped_platform:
        log(f"{len(skipped_platform)} platform-only packages bun does not fetch here (musl, wasm, rare CPUs)")
    if not_platform:
        log(f"{len(not_platform)} lockfile packages not needed by any install: {', '.join(not_platform[:8])}")

    # 4. Go modules and toolchains, then gitleaks.
    go = fill_go(srcs, refs, work, out)
    if go:
        shutil.move(go["download_dir"], os.path.join(bundle, "go", "download"))
        log(f"{len(go['modules'])} Go modules, Go toolchain {go['toolchain']} for "
            f"{', '.join(t['target'] for t in go['toolchains'])}")
    gitleaks = fetch_gitleaks(plan["refs"], out)

    # 5. Bundle files.
    shutil.copy2(os.path.join(FACTORY, "install-offline.sh"), bundle)
    os.chmod(os.path.join(bundle, "install-offline.sh"), 0o755)
    with open(os.path.join(bundle, "LOCKFILES"), "w", encoding="utf-8") as f:
        f.write("".join(f"{h}\n" for h in plan["lockfiles"]))
    with open(os.path.join(bundle, "GOSUMS"), "w", encoding="utf-8") as f:
        f.write("".join(sorted({f"{m['go_sum_sha256']}  {path}\n" for r in plan["refs"]
                                for path, m in r["go_modules"].items() if m["go_sum_sha256"]})))
    with open(os.path.join(bundle, "ASSETS.sha256"), "w", encoding="utf-8") as f:
        for x in bun_assets + (go["toolchains"] if go else []) + gitleaks:
            f.write(f"{x['sha256']}  {x['file']}\n")
    with open(os.path.join(bundle, "VERSIONS"), "w", encoding="utf-8") as f:
        f.write(f"bun={bver}\n")
        if go:
            f.write(f"go={go['toolchain']}\n")
        if gitleaks:
            f.write(f"gitleaks={max((g['version'] for g in gitleaks), key=go_version_key)}\n")
    log("hashing cache files")
    ncache = tree_sums(bundle, ["cache", "go"], os.path.join(bundle, "CACHE.sha256"))

    manifest = {
        "schema": 1,
        "product": NAME,
        "tag": plan["tag"],
        "created_at": common.now_iso(),
        "upstream": plan["upstream"],
        "refs": plan["refs"],
        "inputs": plan["inputs"],
        "lockfiles": plan["lockfiles"],
        "bun": {"version": bver, "assets": bun_assets},
        "cache": {"files": ncache, "packages": len(have & set(want)),
                  "not_included_platform_only": skipped_platform, "not_included_unused": not_platform},
        "go": None if not go else {
            "toolchain": go["toolchain"], "toolchains": go["toolchains"],
            "proxy": cfg()["go_proxy"], "sumdb": cfg()["go_sumdb"], "modules": go["modules"]},
        "gitleaks": gitleaks,
        "registry_check": {"registry": verified["registry"], "packages_checked": verified["checked"],
                           "by_key": verified["by_key"], "pinned_keys": "mirror/pikit/npm-registry-keys.json"},
        "packages": [{k: x[k] for k in ("name", "version", "integrity", "keyid")}
                     for x in verified["packages"] if not x.get("extra")],
    }
    with open(os.path.join(bundle, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=1)
    files = []
    for root, _, fns in os.walk(bundle):
        if os.path.relpath(root, bundle).split(os.sep)[0] in ("cache", "go"):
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
            json.dump(sbom(verified["packages"], go, gitleaks, plan["refs"]), f, indent=1)
    shutil.copy2(os.path.join(FACTORY, "install-offline.sh"), os.path.join(out, "install-offline.sh"))

    archive = os.path.join(out, f"{NAME}-{plan['date']}.tar.gz")
    log("packing archive")
    gz = "pigz" if shutil.which("pigz") else "gzip"
    run(["tar", "--sort=name", "--owner=0", "--group=0", "--numeric-owner", "--mtime=@0",
         f"--use-compress-program={gz} -n -6", "-cf", archive, "-C", work, NAME], timeout=7200)
    size = os.path.getsize(archive)
    if size > cfg()["max_asset_bytes"]:
        raise BundleError(f"archive is {size} bytes, over GitHub's per-asset limit")
    assets = [os.path.basename(archive), "manifest.json", "install-offline.sh"]
    if not a.no_sbom:
        assets.append("sbom.cdx.json")
    assets += [b["file"] for b in bun_assets] + [t["file"] for t in (go["toolchains"] if go else [])]
    assets += [g["file"] for g in gitleaks]
    with open(os.path.join(out, "SHA256SUMS"), "w", encoding="utf-8") as f:
        for rel in assets:
            f.write(f"{sha256_file(os.path.join(out, rel))}  {os.path.basename(rel)}\n")
    with open(os.path.join(out, "assets.json"), "w", encoding="utf-8") as f:
        json.dump(assets, f)
    for d in ("fill", "gofill", "gotc", "gomod", "gocache", "gopath"):
        p = os.path.join(work, d)
        if os.path.isdir(p):
            subprocess.run(["chmod", "-R", "u+w", p])
            shutil.rmtree(p, ignore_errors=True)
    shutil.rmtree(bundle, ignore_errors=True)
    log(f"bundle ready: {archive} ({size / 1e6:.0f} MB), {verified['checked']} npm packages checked")
    return 0


# ---------------------------------------------------------------- test

def cmd_test(a):
    """Offline install, web build, CLI smoke run and Go builds. The caller turns networking off."""
    import socket
    load_config(a.config)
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
    bundle = os.path.join(work, NAME)
    with open(os.path.join(bundle, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    extra_path = [p for p in (a.path_extra or "").split(os.pathsep) if p]
    done = set()
    for r in plan["refs"]:
        if r["commit"] in done:
            continue
        src = os.path.join(a.sources, r["commit"])
        proj = os.path.join(work, "proj", r["commit"])
        shutil.copytree(src, proj, ignore=shutil.ignore_patterns("node_modules", ".git"))
        log(f"offline install of {r['label']}")
        p = subprocess.run(["bash", os.path.join(bundle, "install-offline.sh"), "--assets", a.assets_dir, proj],
                           cwd=work, env=dict(os.environ, DO_NOT_TRACK="1"))
        if p.returncode != 0:
            raise BundleError(f"{r['label']}: offline install failed")
        env = dict(os.environ)
        env.update(read_env_sh(os.path.join(bundle, "env.sh")))
        env["PATH"] = os.pathsep.join([os.path.join(bundle, "bin")] + extra_path + [env.get("PATH", "")])
        env.update({"DO_NOT_TRACK": "1", "HOME": os.path.join(work, "home"), "GOMODCACHE": os.path.join(work, "gomod"),
                    "GOCACHE": os.path.join(work, "gocache"), "GOPATH": os.path.join(work, "gopath")})
        os.makedirs(env["HOME"], exist_ok=True)
        for cmd in cfg()["test"]["bun"]:
            if cmd[1].endswith(".ts") and not os.path.exists(os.path.join(proj, cmd[1])):
                log(f"{r['label']}: skipping {' '.join(cmd)} (not in this commit)")
                continue
            log(f"{r['label']}: {' '.join(cmd)}")
            if subprocess.run(cmd, cwd=proj, env=env).returncode != 0:
                raise BundleError(f"{r['label']}: {' '.join(cmd)} failed offline")
        if manifest.get("go") and r["go_modules"]:
            # Force the bundled toolchain, so the test also proves the toolchain download works offline.
            genv = dict(env, GOTOOLCHAIN=f"go{manifest['go']['toolchain']}")
            v = subprocess.run(["go", "env", "GOVERSION"], cwd=proj, env=genv, capture_output=True, text=True)
            if v.returncode != 0 or v.stdout.strip() != f"go{manifest['go']['toolchain']}":
                raise BundleError(f"bundled Go toolchain did not start offline: {v.stdout.strip()} {v.stderr[-500:]}")
            for m in r["go_modules"]:
                for cmd in cfg()["test"]["go"]:
                    log(f"{r['label']} {m}: {' '.join(cmd)}")
                    if subprocess.run(cmd, cwd=os.path.join(proj, m), env=genv).returncode != 0:
                        raise BundleError(f"{r['label']} {m}: {' '.join(cmd)} failed offline")
        done.add(r["commit"])
        subprocess.run(["chmod", "-R", "u+w", proj])
        shutil.rmtree(proj, ignore_errors=True)
    gl = read_env_sh(os.path.join(bundle, "env.sh")).get("FACTORY_GITLEAKS_PATH")
    if manifest.get("gitleaks") and gl:
        v = subprocess.run([gl, "version"], capture_output=True, text=True)
        log(f"gitleaks: {v.stdout.strip()}")
        if v.returncode != 0:
            raise BundleError("bundled gitleaks does not run")
    log(f"offline install, build and checks passed for {len(done)} commit(s)")
    return 0


def read_env_sh(path):
    """KEY=VALUE pairs from the env.sh that install-offline.sh writes (export KEY='VALUE' lines only)."""
    out = {}
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"^export ([A-Z_][A-Z0-9_]*)='([^']*)'$", line.rstrip("\n"))
            if m and m.group(1) != "PATH":
                out[m.group(1)] = m.group(2)
    return out


# ---------------------------------------------------------------- publish

def release_notes(plan, manifest, archive, run_url):
    bver = manifest["bun"]["version"]
    refs = "\n".join(f"| `{r['label']}` | `{r['commit'][:12]}` | `{r['lockfile_sha256'][:16]}` | "
                     f"{', '.join(f'`{m}`' for m in r['go_modules']) or '-'} |" for r in plan["refs"])
    btargets = ", ".join(b["target"] for b in manifest["bun"]["assets"])
    go = manifest.get("go")
    gl = manifest.get("gitleaks") or []
    go_line = ""
    if go:
        go_line = (f"\n- **Go:** a Go module download cache for those modules ({len(go['modules'])} modules), and the "
                   f"Go {go['toolchain']} toolchain as separate downloads "
                   f"({', '.join(t['target'] for t in go['toolchains'])}).")
    gl_line = ""
    if gl:
        gl_line = (f"\n- **gitleaks {gl[0]['version']}** (the secret scanner the quickstart's local gates use), "
                   f"for the platforms upstream pins: {', '.join(g['file'] for g in gl)}.")
    notes = f"""Dependencies of [agentrail-co/software-factory]({plan['upstream']}) for personal offline use: everything
its quickstart needs to install, build the web UI and run the CLI without a network connection.

- **bun:** bun's package cache for every package in its root `bun.lock` (all OS and CPU variants bun
  fetches: Linux glibc, macOS and Windows), plus bun {bver} itself as separate downloads ({btargets}).
  Not `node_modules`: bun installs from the cache with `--offline`.{go_line}{gl_line}

| Upstream | Commit | bun.lock sha256 | Go modules |
|---|---|---|---|
{refs}

**Checked before packing:** every npm package's lockfile sha512 matches the npm registry's and carries a
valid registry signature by a key pinned in this repo ({manifest['registry_check']['packages_checked']} packages,
the bun downloads included). Go modules and toolchains match `go.sum` and the Go checksum database.
gitleaks matches the sha256 that upstream's `install-gitleaks.sh` pins. The archive was then installed,
the web UI built, `factory validate` and `factory simulate` run, and the Go modules built with networking off.

**Use** (Linux or macOS; download the archive, `install-offline.sh`, `SHA256SUMS` and your platform's
bun, Go and gitleaks files into one directory). Node.js 24 and a Go 1.21+ `go` command are not included:

```sh
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf {archive}
./{NAME}/install-offline.sh --assets . /path/to/software-factory
. ./{NAME}/env.sh
cd /path/to/software-factory && bun run web:build
```

`env.sh` sets bun's cache, `GOPROXY` to the bundled Go cache, and `FACTORY_GITLEAKS_PATH`.

{LOCK_MARKER}{','.join(plan['inputs'])} -->
"""
    if run_url:
        notes += f"\nBuilt by {run_url}\n"
    return notes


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
    tag, repo = plan["tag"], plan["repo"]
    run_url = None
    if os.environ.get("GITHUB_RUN_ID"):
        run_url = (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
                   f"{os.environ.get('GITHUB_REPOSITORY')}/actions/runs/{os.environ['GITHUB_RUN_ID']}")
    notes_path = os.path.join(out, "notes.md")
    with open(notes_path, "w", encoding="utf-8") as f:
        f.write(release_notes(plan, manifest, assets[0], run_url))
    if a.dry_run:
        log(f"dry run: would publish {tag} with {len(assets) + 1} assets")
        return 0
    title = f"Software Factory dependencies {', '.join(r['label'] for r in plan['refs'])} ({plan['date']})"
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
    ap.add_argument("--config", default=os.path.join(FACTORY, "config.json"))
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
    p.add_argument("--assets-dir", required=True, help="directory holding the bun, Go and gitleaks downloads")
    p.add_argument("--work", required=True)
    p.add_argument("--path-extra", default="", help="extra PATH entries (Node.js 24 and a go command)")
    p.add_argument("--allow-network", action="store_true")
    p = sub.add_parser("publish")
    p.add_argument("--plan", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    try:
        return {"plan": cmd_plan, "build": cmd_build, "test": cmd_test, "publish": cmd_publish}[a.cmd](a)
    except BundleError as e:
        print(f"::error::software-factory-deps: {e}", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
