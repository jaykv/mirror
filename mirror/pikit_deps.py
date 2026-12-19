#!/usr/bin/env python3
"""pi-kit offline dependency bundle: everything `pnpm install` needs for
soverius-ai/pi-kit, verified and packed into one tar.gz for offline builds.

Subcommands (run by .github/workflows/pi-kit-deps.yml):

  plan     Find the upstream commits to cover (main and the newest vX.Y.Z tag),
           hash their pnpm-lock.yaml, and compare with the lockfiles already
           covered by earlier pi-kit-YYMMDD releases. Writes plan.json.
  build    Check every lockfile package against the npm registry's pinned
           signing keys (npm_verify.mjs), fill a pnpm store from the lockfiles
           only (install scripts off, every OS and CPU), add the pnpm release,
           the Node headers node-gyp needs and Electron's runtime zips, then write
           the archive, SHA256SUMS, manifest.json and a CycloneDX SBOM.
  test     Unpack the archive and run install-offline.sh plus `pnpm build` on a
           clean checkout. The workflow runs this as an unprivileged user in a
           network namespace with no route out, so it proves the install is
           offline and package code never sees the publish token.
  publish  Re-check SHA256SUMS, then create the release (draft first, made
           public only once every asset is uploaded).

Design rules, shared with mirror.py: https only to allowlisted hosts (checked
on every redirect), nothing that is downloaded is executed while building the
bundle, and every failed check stops the run.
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
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
PIKIT = os.path.join(HERE, "pikit")
CONFIG = {}
LOCK_MARKER = "<!-- pi-kit-lockfiles: "


class BundleError(Exception):
    pass


def log(msg):
    print(f"[pi-kit] {msg}", flush=True)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_config(path):
    global CONFIG
    with open(path, encoding="utf-8") as f:
        CONFIG = json.load(f)
    return CONFIG


def tool_vendor():
    """Who made a bundle, for SBOMs: the repository running the workflow (a fork names itself)."""
    return os.environ.get("GITHUB_REPOSITORY") or "binary-mirror"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------- network

def check_url(url):
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https":
        raise BundleError(f"refusing non-https URL: {url}")
    if (u.hostname or "").lower() not in CONFIG["allowed_hosts"]:
        raise BundleError(f"refusing host not in allowlist: {u.hostname} ({url})")
    if u.username or u.password or u.port not in (None, 443):
        raise BundleError(f"refusing URL with credentials or a port: {url}")
    return url


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_Redirects())


def _open(url):
    check_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": "binary-mirror/1.0 (pi-kit-deps)"})
    last = None
    for attempt in range(4):
        try:
            r = _OPENER.open(req, timeout=120)
            check_url(r.geturl())
            return r
        except urllib.error.HTTPError as e:
            if e.code in (400, 403, 404, 410):
                raise BundleError(f"{url}: HTTP {e.code}")
            last = e
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last = e
        time.sleep(2 * (attempt + 1))
    raise BundleError(f"{url}: {last}")


def get_text(url, limit=8 << 20):
    with _open(url) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise BundleError(f"{url}: response too large")
    return data.decode("utf-8")


def download(url, dest):
    tmp = dest + ".part"
    n = 0
    with _open(url) as r, open(tmp, "wb") as f:
        clen = r.headers.get("Content-Length")
        for b in iter(lambda: r.read(1 << 20), b""):
            n += len(b)
            if n > CONFIG["max_asset_bytes"]:
                raise BundleError(f"{url}: too large")
            f.write(b)
    if clen is not None and int(clen) != n:
        raise BundleError(f"{url}: truncated ({n} of {clen} bytes)")
    os.replace(tmp, dest)
    return sha256_file(dest)


# ---------------------------------------------------------------- git

def run(cmd, cwd=None, env=None, timeout=3600):
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise BundleError(f"{' '.join(cmd[:3])} failed ({p.returncode}): {(p.stderr or p.stdout)[-2000:]}")
    return p.stdout


def git_env():
    e = dict(os.environ)
    e.update({"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "GIT_CONFIG_NOSYSTEM": "1"})
    return e


def semver_key(tag, rx):
    m = rx.match(tag)
    return tuple(int(x) for x in m.groups()) if m else None


def resolve_refs():
    """main's head and the newest release tag, as {label, ref, commit}."""
    url = CONFIG["upstream"]
    out = run(["git", "ls-remote", "--heads", "--tags", url], env=git_env())
    heads, tags = {}, {}
    for line in out.splitlines():
        sha, ref = line.split("\t")
        if ref.startswith("refs/heads/"):
            heads[ref[11:]] = sha
        elif ref.startswith("refs/tags/"):
            name = ref[10:]
            if name.endswith("^{}"):
                tags[name[:-3]] = sha  # peeled commit wins over the tag object
            else:
                tags.setdefault(name, sha)
    branch = CONFIG["track"]["branch"]
    if branch not in heads:
        raise BundleError(f"upstream has no branch {branch}")
    refs = [{"label": branch, "ref": f"refs/heads/{branch}", "commit": heads[branch]}]
    rx = re.compile(CONFIG["track"]["release_tag_pattern"])
    rel = sorted((t for t in tags if semver_key(t, rx)), key=lambda t: semver_key(t, rx))
    if rel:
        t = rel[-1]
        refs.append({"label": t, "ref": f"refs/tags/{t}", "commit": tags[t]})
    return refs


def checkout(commit, dest):
    """Shallow fetch of one commit into dest. The upstream code is never run here."""
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    env = git_env()
    run(["git", "init", "-q"], cwd=dest, env=env)
    run(["git", "fetch", "-q", "--depth", "1", CONFIG["upstream"], commit], cwd=dest, env=env, timeout=1800)
    run(["git", "-c", "core.hooksPath=/dev/null", "checkout", "-q", "FETCH_HEAD"], cwd=dest, env=env)
    got = run(["git", "rev-parse", "HEAD"], cwd=dest, env=env).strip()
    if got != commit:
        raise BundleError(f"fetched {got}, expected {commit}")


# ---------------------------------------------------------------- releases

def gh(args):
    p = subprocess.run(["gh"] + args, capture_output=True, text=True)
    if p.returncode != 0:
        raise BundleError(f"gh {' '.join(args[:3])} failed: {(p.stderr or '').strip()[:500]}")
    return p.stdout


def list_releases(repo):
    out, page = [], 1
    while True:
        rs = json.loads(gh(["api", f"repos/{repo}/releases?per_page=100&page={page}"]))
        out += rs
        if len(rs) < 100:
            return out
        page += 1


def covered_lockfiles(releases):
    rx = re.compile(rf"^{re.escape(CONFIG['tag_prefix'])}-\d{{6}}(-\d+)?$")
    seen = set()
    for r in releases:
        if r.get("draft") or not rx.match(r["tag_name"]):
            continue
        for line in (r.get("body") or "").splitlines():
            line = line.strip()
            if line.startswith(LOCK_MARKER) and line.endswith("-->"):
                seen.update(x.strip() for x in line[len(LOCK_MARKER):-3].split(",") if x.strip())
    return seen


def next_tag(releases, date):
    existing = {r["tag_name"] for r in releases}
    tag, n = f"{CONFIG['tag_prefix']}-{date}", 2
    while tag in existing:
        tag, n = f"{CONFIG['tag_prefix']}-{date}-{n}", n + 1
    return tag


# ---------------------------------------------------------------- plan

def cmd_plan(a):
    load_config(a.config)
    refs = resolve_refs()
    work = tempfile.mkdtemp(prefix="pikit-plan-")
    for r in refs:
        src = os.path.join(work, r["commit"])
        if not os.path.isdir(src):
            checkout(r["commit"], src)
        r["lockfile_sha256"] = sha256_file(os.path.join(src, "pnpm-lock.yaml"))
        with open(os.path.join(src, "package.json"), encoding="utf-8") as f:
            pkg = json.load(f)
        r["version"] = pkg.get("version")
        r["package_manager"] = pkg.get("packageManager")
    shutil.rmtree(work, ignore_errors=True)
    releases = list_releases(a.repo) if a.repo else []
    covered = covered_lockfiles(releases)
    wanted = sorted({r["lockfile_sha256"] for r in refs})
    new = [h for h in wanted if h not in covered]
    date = datetime.now(timezone.utc).strftime("%y%m%d")
    plan = {
        "repo": a.repo,
        "date": date,
        "created_at": now_iso(),
        "upstream": CONFIG["upstream"],
        "refs": refs,
        "lockfiles": wanted,
        "new_lockfiles": new,
        "publish": bool(new) or a.force,
        "tag": next_tag(releases, date),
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

def pnpm_version(refs):
    vs = {r["package_manager"] for r in refs}
    if len(vs) != 1:
        raise BundleError(f"upstream refs pin different package managers: {sorted(map(str, vs))}")
    pm = vs.pop() or ""
    m = re.fullmatch(r"pnpm@(\d+\.\d+\.\d+)", pm.split("+")[0])
    if not m:
        raise BundleError(f"unexpected packageManager field: {pm!r}")
    return m.group(1)


def node_headers(dest_dir):
    """Headers for the Node major that pi-kit needs, from nodejs.org, checked against SHASUMS256."""
    major = CONFIG["node_major"]
    v = run(["node", "-p", "process.version"]).strip()
    if not v.startswith(f"v{major}."):
        raise BundleError(f"build machine runs Node {v}, expected {major}.x")
    base = f"https://nodejs.org/dist/{v}"
    sums = get_text(f"{base}/SHASUMS256.txt")
    name = f"node-{v}-headers.tar.gz"
    want = next((ln.split()[0] for ln in sums.splitlines() if ln.split()[-1:] == [name]), None)
    if not want:
        raise BundleError(f"{name} not listed in SHASUMS256.txt")
    os.makedirs(dest_dir, exist_ok=True)
    got = download(f"{base}/{name}", os.path.join(dest_dir, name))
    if got != want:
        raise BundleError(f"{name}: sha256 {got} != {want}")
    with open(os.path.join(dest_dir, "SHASUMS256.txt"), "w", encoding="utf-8") as f:
        f.write(sums)
    return {"file": f"node-headers/{name}", "node_version": v, "sha256": got, "source": f"{base}/{name}"}


def electron_zips(installed_root, dest_dir):
    """Electron's runtime zips, checked against checksums.json in the lockfile-verified npm package."""
    epkg = os.path.join(installed_root, "node_modules", "electron")
    with open(os.path.join(epkg, "package.json"), encoding="utf-8") as f:
        ver = json.load(f)["version"]
    with open(os.path.join(epkg, "checksums.json"), encoding="utf-8") as f:
        sums = json.load(f)
    os.makedirs(dest_dir, exist_ok=True)
    out = []
    for target in CONFIG["electron_targets"]:
        name = f"electron-v{ver}-{target}.zip"
        want = sums.get(name)
        if not want:
            raise BundleError(f"{name} not in electron's checksums.json")
        url = f"https://github.com/electron/electron/releases/download/v{ver}/{name}"
        got = download(url, os.path.join(dest_dir, name))
        if got != want:
            raise BundleError(f"{name}: sha256 {got} != electron checksums.json {want}")
        out.append({"file": name, "target": target, "electron_version": ver, "sha256": got,
                    "size": os.path.getsize(os.path.join(dest_dir, name)), "source": url})
        log(f"electron {name} ok")
    return out


def sbom(packages, refs):
    comps = []
    for p in packages:
        if p.get("extra"):
            continue
        purl_name = p["name"].replace("@", "%40", 1) if p["name"].startswith("@") else p["name"]
        hexd = __import__("base64").b64decode(p["integrity"][7:]).hex()
        comps.append({
            "type": "library",
            "bom-ref": f"pkg:npm/{purl_name}@{p['version']}",
            "name": p["name"],
            "version": p["version"],
            "purl": f"pkg:npm/{purl_name}@{p['version']}",
            "hashes": [{"alg": "SHA-512", "content": hexd}],
            "externalReferences": [{"type": "distribution", "url": p["tarball"]}],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": now_iso(),
            "component": {"type": "application", "name": "pi-kit",
                          "version": ",".join(sorted({str(r.get("version")) for r in refs}))},
            "tools": [{"vendor": tool_vendor(), "name": "pikit_deps.py"}],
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
    bundle = os.path.join(work, "pi-kit-deps")
    out = os.path.join(work, "out")
    for d in (bundle, out, os.path.join(bundle, "tools")):
        os.makedirs(d)

    # 1. The upstream commits, checked against the plan.
    srcs = []
    for r in plan["refs"]:
        src = os.path.join(work, "src", r["commit"])
        if not os.path.isdir(src):
            checkout(r["commit"], src)
            if sha256_file(os.path.join(src, "pnpm-lock.yaml")) != r["lockfile_sha256"]:
                raise BundleError(f"{r['label']}: lockfile changed since plan")
            if os.path.exists(os.path.join(src, ".npmrc")):
                log(f"note: {r['label']} has an .npmrc; the registry is forced to npmjs anyway")
            srcs.append(src)

    # 2. Registry signatures for every package, and the pnpm release itself.
    pver = pnpm_version(plan["refs"])
    report = os.path.join(work, "npm-verify.json")
    cmd = ["node", os.path.join(PIKIT, "npm_verify.mjs"), "--keys", os.path.join(PIKIT, "npm-registry-keys.json"),
           "--out", report, "--extra", f"pnpm@{pver}", "--extra-dir", os.path.join(bundle, "tools")]
    for s in srcs:
        cmd += ["--lockfile", os.path.join(s, "pnpm-lock.yaml")]
    p = subprocess.run(cmd, cwd=work)
    if p.returncode != 0:
        raise BundleError("registry signature check failed (see npm-verify.json)")
    with open(report, encoding="utf-8") as f:
        verified = json.load(f)
    pnpm_entry = next(x for x in verified["packages"] if x.get("extra"))
    pnpm_tgz = os.path.join(bundle, "tools", pnpm_entry["file"])
    pnpm_dir = os.path.join(work, "pnpm")
    os.makedirs(pnpm_dir)
    with tarfile.open(pnpm_tgz) as t:
        t.extractall(pnpm_dir, filter="data")
    pnpm = ["node", os.path.join(pnpm_dir, "package", "bin", "pnpm.mjs")]

    # 3. Fill the store from the lockfiles alone, for every platform, scripts off.
    store = os.path.join(bundle, "store")
    cache = os.path.join(bundle, "cache")
    arch = CONFIG["supported_architectures"]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GH_", "GITHUB_TOKEN", "ACTIONS_"))}
    env.update({"CI": "true", "npm_config_ignore_scripts": "true", "ELECTRON_SKIP_BINARY_DOWNLOAD": "1",
                "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD": "1", "NX_NO_CLOUD": "true"})
    installed_root = None
    for s in srcs:
        scratch = os.path.join(work, "fill", os.path.basename(s))
        os.makedirs(scratch)
        for fn in ("package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"):
            if os.path.exists(os.path.join(s, fn)):
                shutil.copy2(os.path.join(s, fn), scratch)
        if os.path.isdir(os.path.join(s, "patches")):
            shutil.copytree(os.path.join(s, "patches"), os.path.join(scratch, "patches"))
        with open(os.path.join(scratch, "pnpm-workspace.yaml"), "a", encoding="utf-8") as f:
            f.write("\n# added by pikit_deps.py: fetch prebuilt binaries for every platform\n"
                    "supportedArchitectures:\n"
                    f"  os: {json.dumps(arch['os'])}\n  cpu: {json.dumps(arch['cpu'])}\n"
                    f"  libc: {json.dumps(arch['libc'])}\n")
        log(f"filling store from {os.path.basename(s)[:12]}")
        p = subprocess.run(pnpm + ["install", "--frozen-lockfile", "--ignore-scripts", "--store-dir", store,
                                   "--cache-dir", cache, "--registry=https://registry.npmjs.org/"],
                           cwd=scratch, env=env)
        if p.returncode != 0:
            raise BundleError("pnpm could not fill the store from the lockfile")
        installed_root = installed_root or scratch
    for d in os.listdir(store):
        shutil.rmtree(os.path.join(store, d, "projects"), ignore_errors=True)
    # pnpm 11 checks the lockfile against its supply-chain policies (release age and
    # so on) before installing, using registry metadata it cannot fetch offline. It
    # also keeps a record of each lockfile, by content hash, that passed the check.
    # Ship only those records, made just now online, without this machine's paths:
    # the offline install then trusts exactly these lockfile bytes under the same policy.
    verdicts = []
    with open(os.path.join(cache, "lockfile-verified.jsonl"), encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rec = json.loads(line)
                rec["lockfile"] = {"hash": rec["lockfile"]["hash"], "path": "", "size": 0, "mtimeNs": "", "inode": ""}
                verdicts.append(rec)
    if len({v["lockfile"]["hash"] for v in verdicts}) < len(plan["lockfiles"]):
        raise BundleError("pnpm did not record a supply-chain verdict for every lockfile")
    shutil.rmtree(cache)
    os.makedirs(cache)
    with open(os.path.join(cache, "lockfile-verified.jsonl"), "w", encoding="utf-8") as f:
        f.write("".join(json.dumps(v, separators=(",", ":")) + "\n" for v in verdicts))

    # 4. Things that live outside the lockfile.
    headers = node_headers(os.path.join(bundle, "node-headers"))
    electron = [] if a.skip_electron else electron_zips(installed_root, os.path.join(out, "electron"))

    # 5. Bundle files.
    shutil.copy2(os.path.join(PIKIT, "install-offline.sh"), bundle)
    os.chmod(os.path.join(bundle, "install-offline.sh"), 0o755)
    with open(os.path.join(bundle, "LOCKFILES"), "w", encoding="utf-8") as f:
        f.write("".join(f"{h}\n" for h in plan["lockfiles"]))
    files = []
    for root, _, fns in os.walk(bundle):
        if os.path.relpath(root, bundle).split(os.sep)[0] in ("store", "cache"):
            continue  # the store checks itself (files are named by hash); cache holds pnpm verdicts
        for fn in fns:
            rel = os.path.relpath(os.path.join(root, fn), bundle)
            if rel != "FILES.sha256":
                files.append(rel)
    with open(os.path.join(bundle, "FILES.sha256"), "w", encoding="utf-8") as f:
        for rel in sorted(files):
            f.write(f"{sha256_file(os.path.join(bundle, rel))}  {rel}\n")

    manifest = {
        "schema": 1,
        "product": "pi-kit-deps",
        "tag": plan["tag"],
        "created_at": now_iso(),
        "upstream": plan["upstream"],
        "refs": plan["refs"],
        "lockfiles": plan["lockfiles"],
        "pnpm": {"version": pver, "file": f"tools/{pnpm_entry['file']}", "integrity": pnpm_entry["integrity"],
                 "sha256": pnpm_entry["sha256"]},
        "node_headers": headers,
        "electron": electron,
        "supported_architectures": arch,
        "registry_check": {"registry": verified["registry"], "packages_checked": verified["checked"],
                           "by_key": verified["by_key"], "pinned_keys": "mirror/pikit/npm-registry-keys.json"},
        "packages": [{k: x[k] for k in ("name", "version", "integrity", "keyid")}
                     for x in verified["packages"] if not x.get("extra")],
    }
    with open(os.path.join(bundle, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=1)
    shutil.copy2(os.path.join(bundle, "manifest.json"), os.path.join(out, "manifest.json"))
    with open(os.path.join(out, "sbom.cdx.json"), "w", encoding="utf-8") as f:
        json.dump(sbom(verified["packages"], plan["refs"]), f, indent=1)
    shutil.copy2(os.path.join(PIKIT, "install-offline.sh"), os.path.join(out, "install-offline.sh"))

    archive = os.path.join(out, f"pi-kit-deps-{plan['date']}.tar.gz")
    log("packing archive")
    gz = "pigz" if shutil.which("pigz") else "gzip"
    run(["tar", "--sort=name", "--owner=0", "--group=0", "--numeric-owner", "--mtime=@0",
         f"--use-compress-program={gz} -n -6", "-cf", archive, "-C", work, "pi-kit-deps"], timeout=7200)
    size = os.path.getsize(archive)
    if size > CONFIG["max_asset_bytes"]:
        raise BundleError(f"archive is {size} bytes, over GitHub's per-asset limit")
    assets = [os.path.basename(archive), "manifest.json", "sbom.cdx.json", "install-offline.sh"]
    assets += [f"electron/{e['file']}" for e in electron]
    with open(os.path.join(out, "SHA256SUMS"), "w", encoding="utf-8") as f:
        for rel in assets:
            f.write(f"{sha256_file(os.path.join(out, rel))}  {os.path.basename(rel)}\n")
    with open(os.path.join(out, "assets.json"), "w", encoding="utf-8") as f:
        json.dump(assets, f)
    # Free disk for the offline test: the unpacked bundle and scratch installs are in the archive now.
    shutil.rmtree(os.path.join(work, "fill"), ignore_errors=True)
    shutil.rmtree(bundle, ignore_errors=True)
    log(f"bundle ready: {archive} ({size / 1e6:.0f} MB), {verified['checked']} packages")
    return 0


# ---------------------------------------------------------------- test

def cmd_test(a):
    """Offline install and build. The caller cuts the network; this also refuses to start if it can connect."""
    import socket
    try:
        socket.create_connection(("registry.npmjs.org", 443), timeout=5).close()
        if not a.allow_network:
            raise BundleError("network is reachable; run the test with networking cut (or pass --allow-network)")
    except OSError:
        log("network is unreachable, as intended")
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    work = os.path.abspath(a.work)
    os.makedirs(work, exist_ok=True)
    with tarfile.open(a.archive) as t:
        t.extractall(work, filter="data")
    bundle = os.path.join(work, "pi-kit-deps")
    if a.electron_dir and os.path.isdir(a.electron_dir):
        os.makedirs(os.path.join(bundle, "electron"), exist_ok=True)
        for fn in os.listdir(a.electron_dir):
            shutil.copy2(os.path.join(a.electron_dir, fn), os.path.join(bundle, "electron", fn))
    results = {}
    for r in plan["refs"]:
        if r["commit"] in results:
            continue
        src = os.path.join(a.sources, r["commit"])
        proj = os.path.join(work, "proj", r["commit"])
        shutil.copytree(src, proj, ignore=shutil.ignore_patterns("node_modules", ".git"))
        env = dict(os.environ)
        env["NX_DAEMON"] = "false"
        env["NX_NO_CLOUD"] = "true"
        log(f"offline install of {r['label']}")
        p = subprocess.run(["bash", os.path.join(bundle, "install-offline.sh"), proj], env=env, cwd=work)
        if p.returncode != 0:
            raise BundleError(f"{r['label']}: offline install failed")
        env["PATH"] = os.path.join(bundle, "bin") + os.pathsep + env["PATH"]
        log(f"offline build of {r['label']}")
        p = subprocess.run(["pnpm", "build"], cwd=proj, env=env)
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
    run_url = None
    if os.environ.get("GITHUB_RUN_ID"):
        run_url = (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
                   f"{os.environ.get('GITHUB_REPOSITORY')}/actions/runs/{os.environ['GITHUB_RUN_ID']}")
    refs = "\n".join(f"| `{r['label']}` | `{r['commit'][:12]}` | {r.get('version') or ''} | `{r['lockfile_sha256'][:16]}` |"
                     for r in plan["refs"])
    notes = f"""Offline dependencies for [soverius-ai/pi-kit]({plan['upstream']}): the pnpm store for every
package in its lockfile (all OS and CPU variants), pnpm {manifest['pnpm']['version']} itself and the
Node {manifest['node_headers']['node_version']} headers that node-pty needs. Not `node_modules`: pnpm
installs from the store with `--offline`.

| Upstream | Commit | Version | pnpm-lock.yaml sha256 |
|---|---|---|---|
{refs}

**Checked before packing:** every package's lockfile sha512 matches the npm registry's, and carries a
valid registry signature by a key pinned in this repo ({manifest['registry_check']['packages_checked']} packages).
Electron runtime zips are checked against `checksums.json` inside the verified `electron` package.
The archive was then installed and built with networking cut.

**To use it offline** (Node 24; on Linux also python3, make and a C++ compiler):

```sh
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf {archive}
# optional, for `pnpm run dev`: put your platform's electron-v*.zip into pi-kit-deps/electron/
./pi-kit-deps/install-offline.sh /path/to/pi-kit
export PATH="$PWD/pi-kit-deps/bin:$PATH"
cd /path/to/pi-kit && pnpm build
```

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
    title = f"pi-kit dependencies {', '.join(r['label'] for r in plan['refs'])} ({plan['date']})"
    gh(["release", "create", tag, "-R", repo, "--draft", "--title", title, "--notes-file", notes_path,
        "--target", os.environ.get("GITHUB_SHA", "main")])
    try:
        for rel in assets + ["SHA256SUMS"]:
            gh(["release", "upload", tag, "-R", repo, os.path.join(out, rel)])
        gh(["release", "edit", tag, "-R", repo, "--draft=false", "--latest=false"])
    except BundleError:
        subprocess.run(["gh", "release", "delete", tag, "-R", repo, "--yes", "--cleanup-tag"])
        raise
    log(f"published {tag}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--config", default=os.path.join(PIKIT, "config.json"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--repo", default="")
    p.add_argument("--out", required=True)
    p.add_argument("--force", action="store_true")
    p = sub.add_parser("build")
    p.add_argument("--plan", required=True)
    p.add_argument("--work", required=True)
    p.add_argument("--skip-electron", action="store_true")
    p = sub.add_parser("test")
    p.add_argument("--plan", required=True)
    p.add_argument("--archive", required=True)
    p.add_argument("--sources", required=True, help="directory holding one checkout per commit")
    p.add_argument("--work", required=True)
    p.add_argument("--electron-dir")
    p.add_argument("--allow-network", action="store_true")
    p = sub.add_parser("publish")
    p.add_argument("--plan", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    try:
        return {"plan": cmd_plan, "build": cmd_build, "test": cmd_test, "publish": cmd_publish}[a.cmd](a)
    except BundleError as e:
        print(f"::error::pi-kit-deps: {e}", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
