#!/usr/bin/env python3
"""zeroshot release mirror and offline dependency bundle: each zeroshot release
(the-open-engine/zeroshot vX.Y.Z) with everything it ships and everything its
source needs to build, for personal offline use, as one zeroshot-YYMMDD release.

What a release holds:
  - the upstream native archives (zeroshot + its restic sidecar for Linux musl
    x64/arm64, macOS x64/arm64 and Windows x64), the managed skill files and
    upstream's own SHA256SUMS;
  - the Python SDK wheels (they carry the same executables);
  - the npm package @the-open-engine-company/zeroshot;
  - the target Helm chart, and, where allowed (see config.json "image"), the
    target container image as an OCI archive that `docker load` reads;
  - a `git archive` of the release tag;
  - zeroshot-deps-YYMMDD.tar.gz: `cargo vendor` of the release's Cargo.lock and
    an npm cache for its package-lock.json files, with install-offline.sh.

Subcommands (run by .github/workflows/zeroshot-deps.yml):

  plan        Find the newest vX.Y.Z tag and compare its version with the ones
              earlier zeroshot-YYMMDD releases cover. A new version is only
              planned once every upstream piece is published (GitHub release,
              npm, Python wheels, chart and, if wanted, image). Writes plan.json.
  build       Download and check every piece (see "Checks" in the README), vendor
              the Rust crates, fill the npm cache, and write the bundle,
              SHA256SUMS, manifest.json and a CycloneDX SBOM.
  test        Offline: install from the bundle, run the native binary, install
              the npm package and the Linux wheel from the bundled files, then
              build the web UI and the zeroshot CLI from source with cargo
              --offline. The workflow runs this as an unprivileged user with
              networking off.
  test-extras Render the Helm chart with `helm template` and, when the image was
              bundled, `docker load` it and run `zeroshot --version` in it with
              networking off.
  publish     Re-check SHA256SUMS, then create the release (draft first, made
              public only once every asset is uploaded).

Shares its network, git and release helpers with pikit_deps.py. Same rules:
https only to allowlisted hosts (checked on every redirect), nothing downloaded
is run before the offline test, fail closed on any mismatch.
"""

import argparse
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pikit_deps as common  # noqa: E402  (network, git and release helpers; CONFIG is set by load_config)

ZS = os.path.join(HERE, "zeroshot")
KEYS = os.path.join(HERE, "pikit", "npm-registry-keys.json")
VERIFY = os.path.join(HERE, "pikit", "npm_verify.mjs")
MARKER = "<!-- zeroshot-version: "
NAME = "zeroshot-deps"
GIB2 = 2 * 1024 ** 3 - 1024 ** 2  # GitHub's per-asset limit, with a margin

BundleError = common.BundleError
sha256_file = common.sha256_file
run = common.run


def log(msg):
    print(f"[zeroshot] {msg}", flush=True)


def load_config(path):
    return common.load_config(path)


def cfg():
    return common.CONFIG


SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")


def safe_name(n):
    if not SAFE_NAME.match(n) or ".." in n:
        raise BundleError(f"unexpected file name {n!r}")
    return n


# ---------------------------------------------------------------- upstream tag

def newest_release():
    """{tag, version, commit} of the newest vX.Y.Z tag (peeled to its commit)."""
    out = run(["git", "ls-remote", "--tags", cfg()["upstream"]], env=common.git_env())
    tags = {}
    for line in out.splitlines():
        sha, ref = line.split("\t")
        if not ref.startswith("refs/tags/"):
            continue
        name = ref[10:]
        if name.endswith("^{}"):
            tags[name[:-3]] = sha
        else:
            tags.setdefault(name, sha)
    rx = re.compile(cfg()["track"]["release_tag_pattern"])
    rel = sorted((t for t in tags if common.semver_key(t, rx)), key=lambda t: common.semver_key(t, rx))
    if not rel:
        raise BundleError("upstream has no vX.Y.Z tag")
    t = rel[-1]
    return {"tag": t, "version": t[1:], "commit": tags[t]}


def covered_versions(releases):
    rx = re.compile(rf"^{re.escape(cfg()['tag_prefix'])}-\d{{6}}(-\d+)?$")
    seen = set()
    for r in releases:
        if r.get("draft") or not rx.match(r["tag_name"]):
            continue
        for line in (r.get("body") or "").splitlines():
            line = line.strip()
            if line.startswith(MARKER) and line.endswith("-->"):
                seen.update(x.strip() for x in line[len(MARKER):-3].split(",") if x.strip())
    return seen


def parse_sums(text):
    """{name: sha256} from a SHA256SUMS text; refuses odd names and duplicates."""
    out = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        m = re.fullmatch(r"([0-9a-f]{64})\s+\*?(\S+)", line.strip())
        if not m:
            raise BundleError(f"cannot parse SHA256SUMS line {line!r}")
        name = safe_name(m.group(2))
        if name in out:
            raise BundleError(f"SHA256SUMS lists {name} twice")
        out[name] = m.group(1)
    return out


def archive_name(version, target):
    return f"zeroshot-v{version}-{target}.tar.gz"


def wheel_name(version, plat):
    p = cfg()["python"]
    return f"{p['dist_name']}-{p['version'].format(version=version)}-py3-none-{plat}.whl"


# ---------------------------------------------------------------- OCI registry (anonymous pulls)

class _NoAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        common.check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_REG_OPENER = urllib.request.build_opener(_NoAuthOnRedirect())

MANIFEST_TYPES = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


class Registry:
    def __init__(self, host, repo):
        self.host, self.repo, self.token = host, repo, None

    def _auth(self):
        if self.token is None:
            q = urllib.parse.urlencode({"scope": f"repository:{self.repo}:pull", "service": self.host})
            self.token = json.loads(common.get_text(f"https://{self.host}/token?{q}"))["token"]
        return self.token

    def open(self, path, accept=None):
        url = common.check_url(f"https://{self.host}/v2/{self.repo}/{path}")
        req = urllib.request.Request(url, headers={"User-Agent": "binary-mirror/1.0 (zeroshot-deps)"})
        if accept:
            req.add_header("Accept", accept)
        # Unredirected: the bearer token is never sent on to the blob storage host.
        req.add_unredirected_header("Authorization", f"Bearer {self._auth()}")
        try:
            r = _REG_OPENER.open(req, timeout=300)
        except urllib.error.HTTPError as e:
            raise BundleError(f"{url}: HTTP {e.code}")
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            raise BundleError(f"{url}: {e}")
        common.check_url(r.geturl())
        return r

    def manifest(self, ref):
        """(bytes, media type, digest) of a manifest by tag or digest; the digest is checked."""
        with self.open(f"manifests/{ref}", MANIFEST_TYPES) as r:
            body = r.read(4 << 20)
            mt = (r.headers.get("Content-Type") or "").split(";")[0]
            served = r.headers.get("Docker-Content-Digest")
        digest = "sha256:" + hashlib.sha256(body).hexdigest()
        if ref.startswith("sha256:") and digest != ref:
            raise BundleError(f"{self.repo}@{ref}: manifest digest mismatch")
        if served and served != digest:
            raise BundleError(f"{self.repo}:{ref}: registry says {served}, content hashes to {digest}")
        return body, mt, digest

    def exists(self, ref):
        try:
            self.manifest(ref)
            return True
        except BundleError as e:
            if "HTTP 404" in str(e):
                return False
            raise

    def blob(self, digest, size):
        """A reader for one blob that checks its size and digest when it is read to the end."""
        return _CheckedBlob(self.open(f"blobs/{digest}"), digest, size)


class _CheckedBlob(io.RawIOBase):
    def __init__(self, resp, digest, size):
        self.resp, self.digest, self.size = resp, digest, size
        self.h, self.n = hashlib.sha256(), 0

    def readable(self):
        return True

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.n
        b = self.resp.read(min(n, self.size - self.n))
        self.h.update(b)
        self.n += len(b)
        return b

    def readinto(self, buf):
        b = self.read(len(buf))
        buf[:len(b)] = b
        return len(b)

    def finish(self):
        if self.resp.read(1):
            raise BundleError(f"blob {self.digest} is longer than its descriptor says")
        self.resp.close()
        if self.n != self.size or "sha256:" + self.h.hexdigest() != self.digest:
            raise BundleError(f"blob {self.digest} does not match its digest ({self.n} of {self.size} bytes)")


def reg(kind):
    c = cfg()[kind]
    return Registry(c["registry"], c["repository"])


# ---------------------------------------------------------------- plan

def head_ok(url):
    try:
        common._open(url).close()
        return True
    except BundleError as e:
        if re.search(r"HTTP (404|410)", str(e)):
            return False
        raise


def pypi_files(version):
    """{filename: {url, sha256}} for the SDK release on PyPI, or None if PyPI does not have it."""
    p = cfg()["python"]
    v = p["version"].format(version=version)
    try:
        doc = json.loads(common.get_text(f"https://pypi.org/pypi/{p['pypi_project']}/{v}/json"))
    except BundleError as e:
        if "HTTP 404" in str(e):
            return None
        raise
    return {u["filename"]: {"url": u["url"], "sha256": u["digests"]["sha256"]} for u in doc.get("urls", [])}


def upstream_missing(rel, include_image):
    """Upstream publishes a release in steps; list the pieces not out yet."""
    v, missing = rel["version"], []
    if not head_ok(f"{cfg()['release_download']}/{rel['tag']}/SHA256SUMS"):
        missing.append("GitHub release")
    pkg = cfg()["npm_package"]
    if not head_ok(f"https://registry.npmjs.org/{pkg.replace('/', '%2f')}/{v}"):
        missing.append("npm package")
    files = pypi_files(v)
    wheels = [wheel_name(v, plat) for plat in cfg()["python"]["wheels"]]
    if files is None or any(w not in files for w in wheels):
        gh_tag = cfg()["python"]["github_tag"].format(version=v)
        if not head_ok(f"{cfg()['release_download']}/{gh_tag}/{wheels[0]}"):
            missing.append("Python wheels")
    if not reg("chart").exists(v):
        missing.append("Helm chart")
    if include_image and not reg("image").exists(v):
        missing.append("container image")
    return missing


def repo_is_private(repo):
    try:
        return json.loads(common.gh(["api", f"repos/{repo}"])).get("private") is True
    except BundleError:
        return False


def cmd_plan(a):
    load_config(a.config)
    rel = newest_release()
    releases = common.list_releases(a.repo) if a.repo else []
    covered = covered_versions(releases)
    img = cfg()["image"]
    image_reason = None
    if img.get("allow_public_redistribution"):
        image_reason = "allowed in config.json"
    elif a.repo and repo_is_private(a.repo):
        image_reason = "this repository is private"
    elif a.include_image:
        image_reason = "requested for this dry run"
    include_image = image_reason is not None
    new = rel["version"] not in covered
    missing = upstream_missing(rel, include_image) if (new or a.force) else []
    toolchain = None
    if (new or a.force) and not missing:
        tmp = tempfile.mkdtemp(prefix="zeroshot-plan-")
        common.checkout(rel["commit"], tmp)
        toolchain = rust_channel(tmp)
        shutil.rmtree(tmp, ignore_errors=True)
        if toolchain and not re.fullmatch(r"\d+\.\d+\.\d+", toolchain):
            raise BundleError(f"rust-toolchain.toml asks for {toolchain!r}, not a pinned X.Y.Z release")
    date = datetime.now(timezone.utc).strftime("%y%m%d")
    plan = {
        "repo": a.repo,
        "date": date,
        "created_at": common.now_iso(),
        "upstream": cfg()["upstream"],
        "release": rel,
        "rust_toolchain": toolchain,
        "include_image": include_image,
        "image_reason": image_reason,
        "upstream_missing": missing,
        "publish": (new or a.force) and not missing,
        "tag": common.next_tag(releases, date),
    }
    log(f"newest upstream release {rel['tag']} ({rel['commit'][:12]})"
        f"{' already mirrored' if not new else ' not mirrored yet'}")
    if missing:
        log(f"upstream has not published all of {rel['tag']} yet (missing: {', '.join(missing)}); trying again next run")
    log(f"container image: {'included (' + image_reason + ')' if include_image else 'left out (' + img['redistribution'] + ', and this repository is public)'}")
    log("nothing new to mirror" if not plan["publish"] else f"will publish {plan['tag']}")
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=1)
    gho = os.environ.get("GITHUB_OUTPUT")
    if gho:
        with open(gho, "a", encoding="utf-8") as f:
            f.write(f"publish={'true' if plan['publish'] else 'false'}\n")
            f.write(f"include_image={'true' if include_image else 'false'}\n")
            f.write(f"rust_toolchain={toolchain or ''}\n")
    return 0


# ---------------------------------------------------------------- build: release files

def fetch_release_files(rel, out):
    """Upstream's SHA256SUMS and every file it lists; returns (files, sums)."""
    base = f"{cfg()['release_download']}/{rel['tag']}"
    sums = parse_sums(common.get_text(f"{base}/SHA256SUMS", limit=1 << 20))
    want = [archive_name(rel["version"], t) for t in cfg()["archive_targets"]] + cfg()["skills"]
    extra = sorted(set(sums) - set(want))
    if extra:
        raise BundleError(f"upstream SHA256SUMS lists files this mirror does not know: {extra}")
    files = []
    for n in want:
        if n not in sums:
            raise BundleError(f"upstream SHA256SUMS has no entry for {n}")
        got = common.download(f"{base}/{n}", os.path.join(out, n))
        if got != sums[n]:
            raise BundleError(f"{n}: sha256 {got} does not match upstream SHA256SUMS {sums[n]}")
        files.append({"file": n, "sha256": got, "size": os.path.getsize(os.path.join(out, n)),
                      "source": f"{base}/{n}", "check": "upstream SHA256SUMS"})
        log(f"{n} matches upstream SHA256SUMS")
    up = f"zeroshot-v{rel['version']}-SHA256SUMS"
    common.download(f"{base}/SHA256SUMS", os.path.join(out, up))
    if parse_sums(open(os.path.join(out, up), encoding="utf-8").read()) != sums:
        raise BundleError("upstream SHA256SUMS changed while this run was downloading it")
    files.append({"file": up, "sha256": sha256_file(os.path.join(out, up)), "source": f"{base}/SHA256SUMS",
                  "check": "upstream's own checksum list"})
    return files, sums


def archive_members(path):
    """{name: sha256} of the regular files in a native archive (exactly zeroshot and restic)."""
    out = {}
    with tarfile.open(path, "r:gz") as t:
        for m in t.getmembers():
            if not m.isfile() or "/" in m.name:
                raise BundleError(f"{os.path.basename(path)}: unexpected entry {m.name!r}")
            out[m.name] = hashlib.sha256(t.extractfile(m).read()).hexdigest()
    if sorted(n.removesuffix(".exe") for n in out) != ["restic", "zeroshot"]:
        raise BundleError(f"{os.path.basename(path)}: expected zeroshot and restic, found {sorted(out)}")
    return out


def wheel_binaries(path):
    out = {}
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            m = re.search(r"(?:^|/)zeroshot/_bin/([^/]+)$", n)
            if m and not n.endswith("/"):
                out[m.group(1)] = hashlib.sha256(z.read(n)).hexdigest()
    return out


def fetch_wheels(rel, out):
    v = rel["version"]
    files = pypi_files(v) or {}
    gh_tag = cfg()["python"]["github_tag"].format(version=v)
    got = []
    for plat, target in cfg()["python"]["wheels"].items():
        n = wheel_name(v, plat)
        dest = os.path.join(out, n)
        if n in files:
            src, check = files[n]["url"], "PyPI sha256"
            h = common.download(src, dest)
            if h != files[n]["sha256"]:
                raise BundleError(f"{n}: sha256 {h} does not match PyPI's {files[n]['sha256']}")
        else:
            src, check = f"{cfg()['release_download']}/{gh_tag}/{n}", "upstream wheel release"
            h = common.download(src, dest)
        arch = archive_members(os.path.join(out, archive_name(v, target)))
        whl = wheel_binaries(dest)
        if whl != arch:
            raise BundleError(f"{n}: its executables differ from {archive_name(v, target)}")
        got.append({"file": n, "sha256": h, "size": os.path.getsize(dest), "source": src,
                    "check": f"{check}; executables identical to {archive_name(v, target)}"})
        log(f"{n}: {check}, executables identical to the native archive")
    return got


def chart_pull(rel, out):
    r = reg("chart")
    body, mt, digest = r.manifest(rel["version"])
    m = json.loads(body)
    ann = m.get("annotations") or {}
    if ann.get("org.opencontainers.image.version") != rel["version"]:
        raise BundleError(f"chart {rel['version']}: manifest names version {ann.get('org.opencontainers.image.version')}")
    if ann.get("org.opencontainers.image.revision") != rel["commit"]:
        raise BundleError(f"chart {rel['version']}: built from {ann.get('org.opencontainers.image.revision')}, "
                          f"not {rel['tag']}'s commit {rel['commit']}")
    layers = [x for x in m.get("layers", []) if x.get("mediaType") == "application/vnd.cncf.helm.chart.content.v1.tar+gzip"]
    if len(layers) != 1:
        raise BundleError("chart manifest does not hold exactly one chart layer")
    n = f"{cfg()['chart']['name']}-{rel['version']}.tgz"
    dest = os.path.join(out, n)
    b = r.blob(layers[0]["digest"], layers[0]["size"])
    with open(dest, "wb") as f:
        shutil.copyfileobj(b, f, 1 << 20)
    b.finish()
    with tarfile.open(dest, "r:gz") as t:
        member = t.getmember(f"{cfg()['chart']['name']}/Chart.yaml")
        chart = t.extractfile(member).read().decode("utf-8")
    for key in ("version", "appVersion"):
        mm = re.search(rf"^{key}:\s*'?\"?([^'\"\s]+)", chart, re.M)
        if not mm or mm.group(1) != rel["version"]:
            raise BundleError(f"chart's Chart.yaml {key} is {mm.group(1) if mm else None}, not {rel['version']}")
    log(f"{n}: chart layer {layers[0]['digest'][:19]} from {rel['tag']}'s commit")
    return {"file": n, "sha256": sha256_file(dest), "size": os.path.getsize(dest),
            "source": f"oci://{cfg()['chart']['registry']}/{cfg()['chart']['repository']}:{rel['version']}",
            "manifest_digest": digest, "check": "OCI digests; manifest names the release commit"}


def image_pull(rel, out):
    """Write the platform image as one tar that is both an OCI image layout and a `docker save` archive.

    Blobs stream straight from the registry into the tar; each is checked against its
    content digest, so a bad byte fails the build."""
    c = cfg()["image"]
    r = reg("image")
    v = rel["version"]
    body, mt, index_digest = r.manifest(v)
    idx = json.loads(body)
    if "manifests" in idx:
        plats = [d for d in idx["manifests"] if (d.get("platform") or {}).get("os") == c["platform"]["os"]
                 and (d.get("platform") or {}).get("architecture") == c["platform"]["architecture"]]
        if len(plats) != 1:
            raise BundleError(f"image {v}: index has {len(plats)} {c['platform']} manifests")
        desc = plats[0]
        mbody, mmt, mdigest = r.manifest(desc["digest"])
    else:
        mbody, mmt, mdigest, desc = body, mt, index_digest, None
    man = json.loads(mbody)
    cfgdesc = man["config"]
    cb = r.blob(cfgdesc["digest"], cfgdesc["size"])
    cbody = cb.read()
    cb.finish()
    conf = json.loads(cbody)
    labels = (conf.get("config") or {}).get("Labels") or {}
    if labels.get("org.opencontainers.image.version") != v:
        raise BundleError(f"image {v}: label version is {labels.get('org.opencontainers.image.version')}")
    if labels.get("org.opencontainers.image.revision") != rel["commit"]:
        raise BundleError(f"image {v}: built from {labels.get('org.opencontainers.image.revision')}, "
                          f"not {rel['tag']}'s commit {rel['commit']}")
    layers = man["layers"]
    total = sum(x["size"] for x in layers) + len(mbody) + len(cbody)
    if total > GIB2 - (64 << 20):
        raise BundleError(f"image {v} is {total} bytes, over GitHub's 2 GB asset limit")
    ref = f"{c['registry']}/{c['repository']}:{v}"
    n = f"zeroshot-target-{v}-{c['platform']['os']}-{c['platform']['architecture']}.oci.tar"
    dest = os.path.join(out, n)

    def add_bytes(t, name, data):
        ti = tarfile.TarInfo(name)
        ti.size, ti.mode, ti.mtime = len(data), 0o644, 0
        t.addfile(ti, io.BytesIO(data))

    def hexd(d):
        return d.split(":", 1)[1]

    mdesc = {"mediaType": mmt or man.get("mediaType"), "digest": mdigest, "size": len(mbody),
             "annotations": {"org.opencontainers.image.ref.name": v, "io.containerd.image.name": ref}}
    docker_manifest = [{"Config": f"blobs/sha256/{hexd(cfgdesc['digest'])}", "RepoTags": [ref],
                        "Layers": [f"blobs/sha256/{hexd(x['digest'])}" for x in layers]}]
    with tarfile.open(dest + ".part", "w", format=tarfile.PAX_FORMAT) as t:
        add_bytes(t, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        add_bytes(t, "index.json", json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                                               "manifests": [mdesc]}).encode())
        add_bytes(t, "manifest.json", json.dumps(docker_manifest).encode())
        add_bytes(t, f"blobs/sha256/{hexd(mdigest)}", mbody)
        add_bytes(t, f"blobs/sha256/{hexd(cfgdesc['digest'])}", cbody)
        seen = set()
        for i, x in enumerate(layers):
            if x["digest"] in seen:
                continue
            seen.add(x["digest"])
            b = r.blob(x["digest"], x["size"])
            ti = tarfile.TarInfo(f"blobs/sha256/{hexd(x['digest'])}")
            ti.size, ti.mode, ti.mtime = x["size"], 0o644, 0
            t.addfile(ti, io.BufferedReader(b, 1 << 20))
            b.finish()
            log(f"image layer {i + 1}/{len(layers)} {x['digest'][:19]} ({x['size'] >> 20} MiB) matches its digest")
    os.replace(dest + ".part", dest)
    size = os.path.getsize(dest)
    if size > GIB2:
        raise BundleError(f"{n} is {size} bytes, over GitHub's 2 GB asset limit")
    log(f"{n}: {size >> 20} MiB, manifest {mdigest[:19]}, built from {rel['tag']}'s commit")
    return {"file": n, "sha256": sha256_file(dest), "size": size, "source": f"docker://{ref}",
            "index_digest": index_digest, "manifest_digest": mdigest, "platform": c["platform"],
            "check": "OCI digests; image labels name the release version and commit"}


# ---------------------------------------------------------------- build: dependencies

def rust_channel(src):
    p = os.path.join(src, "rust-toolchain.toml")
    if not os.path.exists(p):
        return None
    with open(p, "rb") as f:
        return (tomllib.load(f).get("toolchain") or {}).get("channel")


def cargo_packages(lock_path):
    with open(lock_path, "rb") as f:
        lock = tomllib.load(f)
    out = []
    for p in lock.get("package", []):
        s = p.get("source")
        if not s:
            continue  # a path (workspace) crate
        if s == "registry+https://github.com/rust-lang/crates.io-index":
            if not re.fullmatch(r"[0-9a-f]{64}", p.get("checksum") or ""):
                raise BundleError(f"Cargo.lock: {p['name']} {p['version']} has no checksum")
            out.append({"name": p["name"], "version": p["version"], "source": "crates.io", "checksum": p["checksum"]})
        elif s.startswith("git+https://github.com/"):
            m = re.fullmatch(r"git\+(https://github\.com/[\w.-]+/[\w.-]+)\?rev=([0-9a-f]{40})#([0-9a-f]{40})", s)
            if not m or m.group(2) != m.group(3):
                raise BundleError(f"Cargo.lock: git source for {p['name']} is not pinned to a full commit: {s}")
            out.append({"name": p["name"], "version": p["version"], "source": m.group(1), "commit": m.group(3)})
        else:
            raise BundleError(f"Cargo.lock: unsupported source for {p['name']}: {s}")
    return out


def cargo_vendor(src, bundle, work):
    """`cargo vendor --locked` with a fresh CARGO_HOME. cargo checks each crate against Cargo.lock."""
    env = dict(os.environ)
    env.update({"CARGO_HOME": os.path.join(work, "cargo-home"), "CARGO_NET_GIT_FETCH_WITH_CLI": "false",
                "CARGO_REGISTRIES_CRATES_IO_PROTOCOL": "sparse"})
    vendor = os.path.join(bundle, "cargo-vendor")
    lock_before = sha256_file(os.path.join(src, "Cargo.lock"))
    out = run(["cargo", "vendor", "--locked", "--versioned-dirs", vendor], cwd=src, env=env, timeout=3600)
    if sha256_file(os.path.join(src, "Cargo.lock")) != lock_before:
        raise BundleError("cargo vendor changed Cargo.lock")
    # cargo prints the source replacement it needs; keep it, with the directory left for install-offline.sh.
    cfgtext = out[out.index("[source.crates-io]"):]
    cfgtext = re.sub(r'(\[source\.vendored-sources\]\s*\ndirectory\s*=\s*)"[^"]*"', r'\1"@VENDOR_DIR@"', cfgtext)
    if "@VENDOR_DIR@" not in cfgtext:
        raise BundleError("unexpected cargo vendor output")
    with open(os.path.join(bundle, "cargo-config.toml"), "w", encoding="utf-8") as f:
        f.write("# Written by zeroshot-deps install-offline.sh: build from the bundled crates.\n" + cfgtext)
    pk = cargo_packages(os.path.join(src, "Cargo.lock"))
    for p in pk:
        d = os.path.join(vendor, f"{p['name']}-{p['version']}")
        if not os.path.isdir(d):
            raise BundleError(f"cargo vendor left out {p['name']} {p['version']}")
        if p["source"] == "crates.io":
            with open(os.path.join(d, ".cargo-checksum.json"), encoding="utf-8") as f:
                if json.load(f).get("package") != p["checksum"]:
                    raise BundleError(f"vendored {p['name']} {p['version']} does not match Cargo.lock's checksum")
    log(f"cargo vendor: {len(pk)} crates, each matching Cargo.lock")
    return pk


def npm_lock_entries(path):
    with open(path, encoding="utf-8") as f:
        lock = json.load(f)
    out = []
    for key, ent in (lock.get("packages") or {}).items():
        if key == "" or ent.get("link") or not ent.get("resolved"):
            continue
        out.append({"resolved": ent["resolved"], "integrity": ent["integrity"]})
    return out


def cacache_path(cache, integrity):
    algo, b64 = integrity.split("-", 1)
    hx = base64.b64decode(b64).hex()
    return os.path.join(cache, "_cacache", f"content-v2", algo, hx[:2], hx[2:4], hx[4:])


def fill_npm_cache(src, bundle, work):
    """`npm cache add` every lockfile tarball (all platforms' optional packages too), then check
    that each lockfile integrity is in the cache with matching content."""
    cache = os.path.join(bundle, "npm-cache")
    ents = {}
    for lf in cfg()["npm_lockfiles"]:
        p = os.path.join(src, lf)
        if os.path.exists(p):
            for e in npm_lock_entries(p):
                ents[e["resolved"]] = e
    urls = sorted(ents)
    for u in urls:
        common.check_url(u)
    env = dict(os.environ, npm_config_cache=cache, npm_config_ignore_scripts="true", npm_config_audit="false",
               npm_config_fund="false", npm_config_update_notifier="false", npm_config_registry="https://registry.npmjs.org/")
    scratch = os.path.join(work, "npm-scratch")
    os.makedirs(scratch, exist_ok=True)
    for i in range(0, len(urls), 40):
        run(["npm", "cache", "add"] + urls[i:i + 40], cwd=scratch, env=env, timeout=1800)
    for e in ents.values():
        p = cacache_path(cache, e["integrity"])
        if not os.path.exists(p):
            raise BundleError(f"npm cache has no content for {e['resolved']}")
        algo = e["integrity"].split("-", 1)[0]
        h = hashlib.new(algo)
        with open(p, "rb") as f:
            for b in iter(lambda: f.read(1 << 20), b""):
                h.update(b)
        if algo + "-" + base64.b64encode(h.digest()).decode() != e["integrity"]:
            raise BundleError(f"npm cache content for {e['resolved']} does not match the lockfile")
    shutil.rmtree(os.path.join(cache, "_logs"), ignore_errors=True)
    log(f"npm cache: {len(ents)} lockfile tarballs, each matching its lockfile integrity")
    return len(ents)


def tree_sums(bundle, subdirs, dest):
    n = 0
    with open(dest, "w", encoding="utf-8") as f:
        for sd in subdirs:
            for root, dirs, fns in os.walk(os.path.join(bundle, sd)):
                dirs.sort()
                for fn in sorted(fns):
                    full = os.path.join(root, fn)
                    if os.path.islink(full):
                        raise BundleError(f"unexpected symlink in the bundle: {full}")
                    f.write(f"{sha256_file(full)}  {os.path.relpath(full, bundle)}\n")
                    n += 1
    return n


def sbom(rel, crates, npm_pkgs):
    comps = [{"type": "application", "bom-ref": f"pkg:github/the-open-engine/zeroshot@{rel['tag']}",
              "name": "zeroshot", "version": rel["version"], "purl": f"pkg:github/the-open-engine/zeroshot@{rel['tag']}",
              "licenses": [{"license": {"id": "MIT"}}]}]
    for c in crates:
        if c["source"] == "crates.io":
            purl = f"pkg:cargo/{c['name']}@{c['version']}"
            comps.append({"type": "library", "bom-ref": purl, "name": c["name"], "version": c["version"], "purl": purl,
                          "hashes": [{"alg": "SHA-256", "content": c["checksum"]}]})
        else:
            purl = f"pkg:github/{c['source'].split('github.com/', 1)[1]}@{c['commit']}"
            comps.append({"type": "library", "bom-ref": f"{purl}#{c['name']}", "name": c["name"], "version": c["version"],
                          "purl": purl})
    for p in npm_pkgs:
        if p.get("extra"):
            continue
        pn = p["name"].replace("@", "%40", 1) if p["name"].startswith("@") else p["name"]
        purl = f"pkg:npm/{pn}@{p['version']}"
        comps.append({"type": "library", "bom-ref": purl, "name": p["name"], "version": p["version"], "purl": purl,
                      "hashes": [{"alg": "SHA-512", "content": base64.b64decode(p["integrity"][7:]).hex()}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"timestamp": common.now_iso(),
                         "component": {"type": "application", "name": "zeroshot", "version": rel["version"]},
                         "tools": [{"vendor": common.tool_vendor(), "name": "zeroshot_deps.py"}]},
            "components": comps}


def cmd_build(a):
    load_config(a.config)
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    rel = plan["release"]
    v = rel["version"]
    work = os.path.abspath(a.work)
    out = os.path.join(work, "out")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(out)
    src = os.path.join(work, "src", rel["commit"])
    common.checkout(rel["commit"], src)

    files, _ = fetch_release_files(rel, out)
    files += fetch_wheels(rel, out)

    tools = os.path.join(work, "npm-tools")
    report = os.path.join(work, "npm-verify.json")
    empty = os.path.join(work, "npm-verify-cwd")
    os.makedirs(empty)
    cmd = ["node", VERIFY, "--keys", KEYS, "--out", report, "--extra-dir", tools,
           "--extra", f"{cfg()['npm_package']}@{v}"]
    for lf in cfg()["npm_lockfiles"]:
        if os.path.exists(os.path.join(src, lf)):
            cmd += ["--npmlock", os.path.join(src, lf)]
    p = subprocess.run(cmd, cwd=empty)
    if p.returncode != 0:
        raise BundleError("npm registry signature check failed")
    with open(report, encoding="utf-8") as f:
        rep = json.load(f)
    shim = [x for x in rep["packages"] if x.get("extra")][0]
    shim_name = f"the-open-engine-company-zeroshot-{v}.tgz"
    shutil.copyfile(os.path.join(tools, shim["file"]), os.path.join(out, shim_name))
    files.append({"file": shim_name, "sha256": shim["sha256"], "size": os.path.getsize(os.path.join(out, shim_name)),
                  "source": shim["tarball"], "check": f"npm registry signature by pinned key {shim['keyid']}"})

    files.append(chart_pull(rel, out))
    if plan.get("include_image"):
        files.append(image_pull(rel, out))

    srcname = f"zeroshot-v{v}-source.tar.gz"
    run(["git", "-c", "core.hooksPath=/dev/null", "archive", "--format=tar.gz", f"--prefix=zeroshot-v{v}/",
         "-o", os.path.join(out, srcname), rel["commit"]], cwd=src, env=common.git_env())
    files.append({"file": srcname, "sha256": sha256_file(os.path.join(out, srcname)),
                  "size": os.path.getsize(os.path.join(out, srcname)), "source": f"{cfg()['upstream']} {rel['tag']}",
                  "commit": rel["commit"], "check": "git archive of the commit the tag names"})

    # The dependency bundle.
    bundle = os.path.join(work, NAME)
    os.makedirs(bundle)
    crates = cargo_vendor(src, bundle, work)
    n_npm = fill_npm_cache(src, bundle, work)
    shutil.copyfile(os.path.join(ZS, "install-offline.sh"), os.path.join(bundle, "install-offline.sh"))
    os.chmod(os.path.join(bundle, "install-offline.sh"), 0o755)
    locks = []
    for lf in cfg()["cargo_lockfiles"] + cfg()["npm_lockfiles"]:
        if os.path.exists(os.path.join(src, lf)):
            locks.append(f"{sha256_file(os.path.join(src, lf))}  {lf}")
    with open(os.path.join(bundle, "LOCKFILES"), "w", encoding="utf-8") as f:
        f.write("\n".join(locks) + "\n")
    with open(os.path.join(bundle, "VERSION"), "w", encoding="utf-8") as f:
        f.write(v + "\n")
    with open(os.path.join(bundle, "ASSETS.sha256"), "w", encoding="utf-8") as f:
        for x in files:
            f.write(f"{x['sha256']}  {x['file']}\n")
    n_cache = tree_sums(bundle, ["cargo-vendor", "npm-cache"], os.path.join(bundle, "CACHE.sha256"))

    manifest = {
        "name": NAME,
        "created_at": common.now_iso(),
        "upstream": cfg()["upstream"],
        "release": rel,
        "rust_toolchain": rust_channel(src),
        "lockfiles": [dict(zip(("sha256", "path"), x.split("  "))) for x in locks],
        "cargo": {"crates": len(crates), "git_sources": [c for c in crates if c["source"] != "crates.io"]},
        "npm": {"tarballs": n_npm, "registry_check": {"packages_checked": rep["checked"], "by_key": rep["by_key"]}},
        "cache_files": n_cache,
        "image": {"included": bool(plan.get("include_image")), "reason": plan.get("image_reason"),
                  "redistribution": cfg()["image"]["redistribution"]},
        "files": files,
    }
    with open(os.path.join(bundle, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=1)
    with open(os.path.join(bundle, "FILES.sha256"), "w", encoding="utf-8") as f:
        for fn in ("install-offline.sh", "cargo-config.toml", "LOCKFILES", "VERSION", "ASSETS.sha256",
                   "CACHE.sha256", "manifest.json"):
            f.write(f"{sha256_file(os.path.join(bundle, fn))}  {fn}\n")

    archive = f"{NAME}-{plan['date']}.tar.gz"
    with tarfile.open(os.path.join(out, archive), "w:gz", compresslevel=6) as t:
        t.add(bundle, arcname=NAME, filter=lambda ti: (setattr(ti, "uid", 0), setattr(ti, "gid", 0),
                                                         setattr(ti, "uname", ""), setattr(ti, "gname", ""), ti)[-1])
    size = os.path.getsize(os.path.join(out, archive))
    if size > GIB2:
        raise BundleError(f"{archive} is {size} bytes, over GitHub's 2 GB asset limit")
    log(f"{archive}: {size >> 20} MiB ({len(crates)} crates, {n_npm} npm tarballs)")
    shutil.copyfile(os.path.join(bundle, "manifest.json"), os.path.join(out, "manifest.json"))
    shutil.copyfile(os.path.join(ZS, "install-offline.sh"), os.path.join(out, "install-offline.sh"))
    assets = [archive] + [x["file"] for x in files] + ["manifest.json", "install-offline.sh"]
    if not a.no_sbom:
        with open(os.path.join(out, "sbom.cdx.json"), "w", encoding="utf-8") as f:
            json.dump(sbom(rel, crates, rep["packages"]), f, indent=1)
        assets.append("sbom.cdx.json")
    with open(os.path.join(out, "SHA256SUMS"), "w", encoding="utf-8") as f:
        for n in assets:
            f.write(f"{sha256_file(os.path.join(out, n))}  {n}\n")
    with open(os.path.join(out, "assets.json"), "w", encoding="utf-8") as f:
        json.dump(assets, f)
    # Keep the checkout for the offline test.
    shutil.rmtree(os.path.join(work, "cargo-home"), ignore_errors=True)
    shutil.rmtree(bundle)
    return 0


# ---------------------------------------------------------------- test

def host_target():
    import platform
    m = platform.machine().lower()
    return {"x86_64": "x86_64-unknown-linux-musl", "amd64": "x86_64-unknown-linux-musl",
            "aarch64": "aarch64-unknown-linux-musl", "arm64": "aarch64-unknown-linux-musl"}[m]


def read_env_sh(path):
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"^export ([A-Za-z_][A-Za-z0-9_]*)='([^']*)'$", line.rstrip("\n"))
            if m and m.group(1) != "PATH":
                out[m.group(1)] = m.group(2)
    return out


def check_version(cmd, want, env=None):
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    got = (p.stdout or "").strip()
    if p.returncode != 0 or got != want:
        raise BundleError(f"{' '.join(cmd)}: {got or p.stderr[-500:]!r}, expected {want!r}")
    log(f"{os.path.basename(cmd[0])} {' '.join(cmd[1:])}: {got}")


def cmd_test(a):
    """Offline install and builds. The caller turns networking off."""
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
    rel = plan["release"]
    v = rel["version"]
    work = os.path.abspath(a.work)
    os.makedirs(work, exist_ok=True)
    with tarfile.open(a.archive) as t:
        t.extractall(work, filter="data")
    bundle = os.path.join(work, NAME)
    proj = os.path.join(work, "proj")
    shutil.copytree(os.path.join(a.sources, rel["commit"]), proj, ignore=shutil.ignore_patterns(".git"))
    home = os.path.join(work, "home")
    os.makedirs(home, exist_ok=True)
    extra_path = [p for p in (a.path_extra or "").split(os.pathsep) if p]
    base_env = dict(os.environ, HOME=home, DO_NOT_TRACK="1")
    base_env["PATH"] = os.pathsep.join(extra_path + [base_env.get("PATH", "")])
    npm_prefix = os.path.join(work, "npm-global")
    log("install-offline.sh")
    p = subprocess.run(["bash", os.path.join(bundle, "install-offline.sh"), "--assets", os.path.abspath(a.assets_dir),
                        "--npm-prefix", npm_prefix, proj], cwd=work, env=base_env)
    if p.returncode != 0:
        raise BundleError("install-offline.sh failed")
    env = dict(base_env)
    env.update(read_env_sh(os.path.join(bundle, "env.sh")))
    env["PATH"] = os.pathsep.join([os.path.join(bundle, "bin"), os.path.join(npm_prefix, "bin"), base_env["PATH"]])
    env["CARGO_HOME"] = os.path.join(work, "cargo-home")
    env["CARGO_TARGET_DIR"] = os.path.join(work, "target")
    want = f"zeroshot {v}"
    check_version([os.path.join(bundle, "bin", "zeroshot"), "--version"], want, env)
    check_version([os.path.join(npm_prefix, "bin", "zeroshot"), "--version"], want, env)
    skills = os.path.join(home, ".agents", "skills", "zeroshot", "SKILL.md")
    if not os.path.exists(skills):
        raise BundleError("the npm package did not install its skills")

    # The Linux wheel, from the release file, with no index.
    plat = [k for k, t in cfg()["python"]["wheels"].items() if t == host_target()][0]
    whl = os.path.join(os.path.abspath(a.assets_dir), wheel_name(v, plat))
    venv = os.path.join(work, "venv")
    run([sys.executable, "-m", "venv", venv])
    run([os.path.join(venv, "bin", "pip"), "install", "--no-index", "--disable-pip-version-check", whl], env=env)
    p = subprocess.run([os.path.join(venv, "bin", "python"), "-I", "-c",
                        "import importlib.util, pathlib; print(pathlib.Path(importlib.util.find_spec('zeroshot').origin).parent)"],
                       capture_output=True, text=True)
    if p.returncode != 0:
        raise BundleError(f"the wheel's zeroshot package does not import: {p.stderr[-500:]}")
    check_version([os.path.join(p.stdout.strip(), "_bin", "zeroshot"), "--version"], want, env)

    # Build from source, offline.
    for cmd in cfg()["test"]["npm"] + cfg()["test"]["cargo"]:
        log(" ".join(cmd))
        if subprocess.run(cmd, cwd=proj, env=env).returncode != 0:
            raise BundleError(f"{' '.join(cmd)} failed offline")
    built = os.path.join(env["CARGO_TARGET_DIR"], "debug", "zeroshot")
    p = subprocess.run([built, "--version"], capture_output=True, text=True)
    if p.returncode != 0 or not p.stdout.startswith("zeroshot "):
        raise BundleError(f"the zeroshot built from source does not run: {p.stdout} {p.stderr[-300:]}")
    log(f"built from source offline: {p.stdout.strip()} (source builds carry upstream's development version)")
    subprocess.run(["chmod", "-R", "u+w", work])
    log("offline install, wheel, npm package and source build all passed")
    return 0


def cmd_test_extras(a):
    """Helm chart render and container image load + run. Needs helm / docker, not the network."""
    load_config(a.config)
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    v = plan["release"]["version"]
    chart = os.path.join(a.assets_dir, f"{cfg()['chart']['name']}-{v}.tgz")
    if shutil.which("helm"):
        p = subprocess.run(["helm", "template", "zeroshot", chart], capture_output=True, text=True)
        if p.returncode != 0 or f"{cfg()['image']['repository']}:{v}" not in p.stdout:
            raise BundleError(f"helm template failed or does not use image {v}: {p.stderr[-500:]}")
        log(f"helm template renders {os.path.basename(chart)} with image tag {v}")
    else:
        log("helm not installed; chart render skipped")
    if not plan.get("include_image"):
        log("image not bundled in this run")
        return 0
    c = cfg()["image"]
    tar = os.path.join(a.assets_dir, f"zeroshot-target-{v}-{c['platform']['os']}-{c['platform']['architecture']}.oci.tar")
    ref = f"{c['registry']}/{c['repository']}:{v}"
    subprocess.run(["docker", "image", "rm", "-f", ref], capture_output=True)
    run(["docker", "load", "--input", tar], timeout=3600)
    try:
        check_version(["docker", "run", "--rm", "--network", "none", "--entrypoint", "zeroshot", ref, "--version"],
                      f"zeroshot {v}")
    finally:
        subprocess.run(["docker", "image", "rm", "-f", ref], capture_output=True)
    return 0


# ---------------------------------------------------------------- publish

def release_notes(plan, manifest, archive, run_url):
    rel = plan["release"]
    v = rel["version"]
    img = manifest["image"]
    img_line = (f"- **Container image:** `zeroshot-target-{v}-linux-amd64.oci.tar`, the `ghcr.io/the-open-engine/zeroshot-target:{v}` "
                f"image for linux/amd64 (`docker load -i` it).\n" if img["included"] else
                "- **Container image:** not included here. It ships Claude Code, GitHub Copilot CLI and the Antigravity CLI, "
                "whose licences give no right to redistribute them, so this mirror only carries it from a private repository "
                "(see the README).\n")
    return f"""Everything [zeroshot]({plan['upstream']}) {rel['tag']} ships, plus what its source needs to build, for
personal offline use. Upstream commit `{rel['commit']}`. zeroshot is MIT licensed.

- **CLI:** the native archives (`zeroshot` and its `restic` sidecar) for Linux musl x64/arm64, macOS x64/arm64 and
  Windows x64, the four managed skill files, and upstream's own checksum list (`zeroshot-v{v}-SHA256SUMS`).
- **npm package:** `the-open-engine-company-zeroshot-{v}.tgz`, and **Python SDK** wheels for the same five platforms.
- **Helm chart:** `{cfg()['chart']['name']}-{v}.tgz`.
{img_line}- **Source:** `zeroshot-v{v}-source.tar.gz`, and `{archive}`: the Rust crates its `Cargo.lock` needs
  (`cargo vendor`, {manifest['cargo']['crates']} crates) and an npm cache for its `package-lock.json` files
  ({manifest['npm']['tarballs']} tarballs, every platform's optional packages included), with `install-offline.sh`.
  The Rust toolchain ({manifest.get('rust_toolchain') or 'see rust-toolchain.toml'}) and Node.js are not included.

**Checked before publishing:** the native archives and skills match upstream's `SHA256SUMS`; each wheel matches PyPI's
sha256 (or comes from upstream's wheel release) and carries byte-identical executables to the native archive for its platform; the npm package and every npm
lockfile package carry a valid npm registry signature by a pinned key; the chart (and image) match their OCI digests
and name {rel['tag']}'s commit; cargo checked each crate against `Cargo.lock`. Then, with networking off, the bundle was
installed, the native, npm and wheel executables ran, and the web UI and the zeroshot CLI were built from source.

**Use** (download the files you need, `install-offline.sh` and `SHA256SUMS` into one directory):

```sh
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf {archive}
./{NAME}/install-offline.sh --assets . [--npm-prefix ~/.local] [/path/to/zeroshot-source]
. ./{NAME}/env.sh          # puts zeroshot on PATH; sets the npm cache for offline installs
```

With a source checkout, the script also points cargo at the bundled crates; then `npm --prefix ui ci --ignore-scripts`,
`npm --prefix ui run build` and `cargo build --offline --locked -p zeroshot --features ui` work offline.

{MARKER}{v} -->
""" + (f"\nBuilt by {run_url}\n" if run_url else "")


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
        if sha256_file(os.path.join(out, rel)) != sums[rel]:
            raise BundleError(f"{rel} changed after it was built")
        if os.path.getsize(os.path.join(out, rel)) > GIB2:
            raise BundleError(f"{rel} is over GitHub's 2 GB asset limit")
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
        with open(notes_path, encoding="utf-8") as f:
            print(f.read())
        return 0
    title = f"zeroshot {plan['release']['tag']} ({plan['date']})"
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
    ap.add_argument("--config", default=os.path.join(ZS, "config.json"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--repo", default="")
    p.add_argument("--out", required=True)
    p.add_argument("--force", action="store_true")
    p.add_argument("--include-image", action="store_true", help="bundle the image in this run (used for dry runs)")
    p = sub.add_parser("build")
    p.add_argument("--plan", required=True)
    p.add_argument("--work", required=True)
    p.add_argument("--no-sbom", action="store_true")
    p = sub.add_parser("test")
    p.add_argument("--plan", required=True)
    p.add_argument("--archive", required=True)
    p.add_argument("--sources", required=True, help="directory holding the upstream checkout, by commit")
    p.add_argument("--assets-dir", required=True, help="directory holding the release files")
    p.add_argument("--work", required=True)
    p.add_argument("--path-extra", default="", help="extra PATH entries (Node.js and rustup's cargo)")
    p.add_argument("--allow-network", action="store_true")
    p = sub.add_parser("test-extras")
    p.add_argument("--plan", required=True)
    p.add_argument("--assets-dir", required=True)
    p = sub.add_parser("publish")
    p.add_argument("--plan", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    try:
        return {"plan": cmd_plan, "build": cmd_build, "test": cmd_test, "test-extras": cmd_test_extras,
                "publish": cmd_publish}[a.cmd](a)
    except BundleError as e:
        print(f"::error::zeroshot-deps: {e}", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
