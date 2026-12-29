#!/usr/bin/env python3
"""Binary mirror: resolve vendor builds, verify them, publish GitHub releases.

Subcommands (all run by .github/workflows/mirror.yml):

  plan             Resolve every enabled product's current upstream builds from
                   the vendor's own feeds, compare with the newest mirrored
                   release, and write plan.json listing the products to publish.
  verify-platform  On a macOS or Windows runner: download that platform's files
                   from the plan, check the vendor code signature with the OS's
                   own tools, and write the results (with SHA-256) to JSON.
  publish          On Linux: download every file of one product, run all checks
                   (size, feed hashes, apt/GPG, Sparkle EdDSA, the per-platform
                   results above, signer pins), write SHA256SUMS and
                   manifest.json, then create the GitHub release.

Design rules: only https to hosts in config.allowed_hosts (checked on every
redirect hop), nothing downloaded is ever executed, every failure is fatal for
that product (fail closed), and releases are created as drafts and only
published once every asset is uploaded.
"""

import argparse
import base64
import gzip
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
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from html.parser import HTMLParser
from xml.etree import ElementTree

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ed25519_verify  # noqa: E402

SPARKLE_NS = "http://www.andymatuschak.org/xml-namespaces/sparkle"
MAX_TEXT_BYTES = 32 * 1024 * 1024
CONFIG = {}


class MirrorError(Exception):
    pass


def log(msg):
    print(f"[mirror] {msg}", file=sys.stderr, flush=True)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_config(path):
    global CONFIG
    with open(path, "r", encoding="utf-8") as f:
        CONFIG = json.load(f)
    return CONFIG


# --------------------------------------------------------------------------
# Network: https only, allowlisted hosts on every hop
# --------------------------------------------------------------------------

def check_url(url):
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https":
        raise MirrorError(f"refusing non-https URL: {url}")
    host = (u.hostname or "").lower()
    if host not in CONFIG["allowed_hosts"]:
        raise MirrorError(f"refusing host not in allowlist: {host} ({url})")
    if u.username or u.password or (u.port not in (None, 443)):
        raise MirrorError(f"refusing URL with credentials or odd port: {url}")
    return url


class _Redirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_Redirects())


def _request(url, method="GET", headers=None):
    check_url(url)
    h = {"User-Agent": CONFIG.get("user_agent", "binary-mirror/1.0")}
    h.update(headers or {})
    req = urllib.request.Request(url, method=method, headers=h)
    last = None
    attempts = 6
    for attempt in range(attempts):
        try:
            resp = _OPENER.open(req, timeout=120)
            check_url(resp.geturl())
            return resp
        except urllib.error.HTTPError as e:
            if e.code in (404, 403, 410, 400):
                raise
            last = e
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last = e
        if attempt + 1 < attempts:
            # Some vendor hosts time out for minutes at a time; back off 5..60 s.
            time.sleep(min(60, 5 * 2 ** attempt))
    raise MirrorError(f"request failed after retries: {url}: {last}")


def get_bytes(url, limit=MAX_TEXT_BYTES):
    with _request(url) as r:
        data = r.read(limit + 1)
        if len(data) > limit:
            raise MirrorError(f"response too large: {url}")
        return data


def get_bytes_final(url, limit=MAX_TEXT_BYTES):
    """Like get_bytes, but also return the URL after redirects (each hop allowlisted)."""
    with _request(url) as r:
        final = r.geturl()
        data = r.read(limit + 1)
    if len(data) > limit:
        raise MirrorError(f"response too large: {url}")
    return data, check_url(final)


def get_text(url):
    return get_bytes(url).decode("utf-8", errors="strict")


def get_json(url):
    return json.loads(get_bytes(url, 4 * 1024 * 1024))


def head(url):
    """Return final URL and a fingerprint of a 'latest' style URL."""
    try:
        r = _request(url, method="HEAD")
    except urllib.error.HTTPError as e:
        if e.code != 405:
            raise
        r = _request(url, headers={"Range": "bytes=0-0"})
    with r:
        hd = r.headers
        fp = {
            "final_url": r.geturl(),
            "etag": hd.get("ETag"),
            "last_modified": hd.get("Last-Modified"),
            "content_length": hd.get("Content-Length") if r.status == 200 else None,
            "content_md5": hd.get("Content-MD5"),
        }
    return fp


def download(url, dest, expected_size=None):
    """Stream to dest, hashing as we go. Never executes anything."""
    maxb = int(CONFIG["max_asset_bytes"])
    tmp = dest + ".part"
    h256, h512, hmd5 = hashlib.sha256(), hashlib.sha512(), hashlib.md5()
    n = 0
    with _request(url) as r:
        final_url = r.geturl()
        clen = r.headers.get("Content-Length")
        if clen is not None and int(clen) > maxb:
            raise MirrorError(f"{url}: {clen} bytes exceeds max_asset_bytes")
        with open(tmp, "wb") as f:
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                n += len(b)
                if n > maxb:
                    raise MirrorError(f"{url}: exceeds max_asset_bytes")
                h256.update(b)
                h512.update(b)
                hmd5.update(b)
                f.write(b)
    if clen is not None and int(clen) != n:
        raise MirrorError(f"{url}: truncated download ({n} of {clen} bytes)")
    if expected_size is not None and int(expected_size) != n:
        raise MirrorError(f"{url}: size {n} != vendor-declared {expected_size}")
    os.replace(tmp, dest)
    return {
        "final_url": final_url,
        "size": n,
        "sha256": h256.hexdigest(),
        "sha512": h512.hexdigest(),
        "sha512_b64": base64.b64encode(h512.digest()).decode(),
        "md5_b64": base64.b64encode(hmd5.digest()).decode(),
    }


def safe_name(name):
    name = urllib.parse.unquote(name)
    name = re.sub(r"[^A-Za-z0-9._+-]+", "-", name)
    name = re.sub(r"-{2,}", "-", name).strip("-.")
    if not name or name in (".", ".."):
        raise MirrorError("empty asset name")
    return name[:200]


# --------------------------------------------------------------------------
# GPG helpers (apt InRelease, Arch detached signatures)
# --------------------------------------------------------------------------

class GPG:
    def __init__(self, key_bytes, fingerprint):
        self.home = tempfile.mkdtemp(prefix="mirror-gnupg-")
        os.chmod(self.home, 0o700)
        self.fpr = fingerprint.replace(" ", "").upper()
        keyfile = os.path.join(self.home, "key")
        with open(keyfile, "wb") as f:
            f.write(key_bytes)
        out = self._run(["--with-colons", "--show-keys", keyfile]).stdout
        primaries = [l.split(":")[9] for l in out.splitlines() if l.startswith("fpr:")]
        if not primaries or primaries[0].upper() != self.fpr:
            raise MirrorError(f"signing key fingerprint mismatch: got {primaries[:1]}, pinned {self.fpr}")
        self._run(["--import", keyfile])

    def _run(self, args, check=True):
        p = subprocess.run(["gpg", "--homedir", self.home, "--batch", "--no-tty",
                            "--trust-model", "always"] + args,
                           capture_output=True, text=True)
        if check and p.returncode != 0:
            raise MirrorError(f"gpg failed: {p.stderr.strip()[:500]}")
        return p

    def _validsig(self, status):
        for line in status.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "VALIDSIG":
                if parts[-1].upper() == self.fpr:
                    return True
        return False

    def clearsigned(self, data: bytes) -> bytes:
        """Verify a clearsigned document; return ONLY the signed content."""
        d = tempfile.mkdtemp(prefix="mirror-cs-", dir=self.home)
        src, out, st = (os.path.join(d, x) for x in ("in", "out", "status"))
        with open(src, "wb") as f:
            f.write(data)
        p = self._run(["--status-file", st, "--output", out, "--decrypt", src], check=False)
        status = open(st).read() if os.path.exists(st) else ""
        if p.returncode != 0 or not self._validsig(status):
            raise MirrorError("clearsigned document failed GPG verification")
        return open(out, "rb").read()

    def detached(self, sig_path, file_path):
        st = os.path.join(self.home, "status-det")
        p = self._run(["--status-file", st, "--verify", sig_path, file_path], check=False)
        status = open(st).read() if os.path.exists(st) else ""
        return p.returncode == 0 and self._validsig(status)

    def close(self):
        shutil.rmtree(self.home, ignore_errors=True)


# --------------------------------------------------------------------------
# Debian version comparison (for picking the newest package in Packages)
# --------------------------------------------------------------------------

def _deb_order(c):
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _deb_cmp_part(a, b):
    while a or b:
        na = re.match(r"^[^0-9]*", a).group(0)
        nb = re.match(r"^[^0-9]*", b).group(0)
        for i in range(max(len(na), len(nb))):
            ca = _deb_order(na[i]) if i < len(na) else 0
            cb = _deb_order(nb[i]) if i < len(nb) else 0
            if ca != cb:
                return -1 if ca < cb else 1
        a, b = a[len(na):], b[len(nb):]
        da = re.match(r"^[0-9]*", a).group(0)
        db = re.match(r"^[0-9]*", b).group(0)
        ia, ib = int(da or 0), int(db or 0)
        if ia != ib:
            return -1 if ia < ib else 1
        a, b = a[len(da):], b[len(db):]
    return 0


def deb_version_cmp(a, b):
    def split(v):
        ep, _, rest = v.partition(":") if ":" in v else ("0", "", v)
        up, _, rev = rest.rpartition("-") if "-" in rest else (rest, "", "0")
        return int(ep), up, rev
    ea, ua, ra = split(a)
    eb, ub, rb = split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _deb_cmp_part(ua, ub) or _deb_cmp_part(ra, rb)


def parse_deb822(text):
    stanzas, cur, last = [], {}, None
    for line in text.splitlines():
        if not line.strip():
            if cur:
                stanzas.append(cur)
            cur, last = {}, None
            continue
        if line[0] in " \t" and last:
            cur[last] += "\n" + line.strip()
            continue
        k, _, v = line.partition(":")
        last = k.strip()
        cur[last] = v.strip()
    if cur:
        stanzas.append(cur)
    return stanzas


# --------------------------------------------------------------------------
# Resolvers: each returns {"version": str, "assets": [asset, ...]}
# asset = {key, name, url, platform, arch, kind, version, upstream_filename,
#          latest_url (bool), fingerprint {...}, expect {...}, optional}
# --------------------------------------------------------------------------

def asset(key, name, url, platform, arch, kind, version=None, latest=False, expect=None, **extra):
    check_url(url)
    a = {
        "key": key,
        "name": safe_name(name),
        "url": url,
        "upstream_filename": urllib.parse.unquote(url.rsplit("/", 1)[-1]),
        "platform": platform,
        "arch": arch,
        "kind": kind,
        "version": version,
        "latest_url": latest,
        "expect": expect or {},
    }
    a.update(extra)
    if latest:
        a["fingerprint"] = head(url)
        fp = a["fingerprint"]
        a["fingerprint_key"] = {k: fp.get(k) for k in ("etag", "last_modified", "content_length")}
        if fp.get("content_md5"):
            a["expect"]["md5_b64"] = fp["content_md5"]
    else:
        a["fingerprint_key"] = {"url": url}
    return a


def resolve_claude(p):
    assets = []
    versions = set()
    prefix = p["download_path_prefix"]
    for t in p["targets"]:
        api = f"{p['api_base']}/{t['platform']}/{t['arch']}/{t['format']}/latest"
        j = get_json(api)
        url, ver = j.get("url"), str(j.get("version", ""))
        if not url or not re.fullmatch(r"[0-9][0-9A-Za-z.+-]{0,63}", ver):
            raise MirrorError(f"unexpected update API answer from {api}")
        check_url(url)
        if not urllib.parse.urlsplit(url).path.startswith(prefix):
            raise MirrorError(f"download URL outside {prefix}: {url}")
        ext = os.path.splitext(urllib.parse.urlsplit(url).path)[1]
        base = "ClaudeSetup" if t["format"] == "setup" else "Claude"
        name = f"{base}-{ver}-{t['platform']}-{t['arch']}{ext}"
        versions.add(ver)
        assets.append(asset(f"{t['platform']}-{t['arch']}-{t['format']}", name, url,
                            t["platform"], t["arch"], t["format"], ver,
                            api_endpoint=api))
    apt = p.get("apt")
    if apt:
        assets += resolve_apt(apt)
        versions |= {a["version"] for a in assets if a["kind"] == "deb"}
    return {"version": ", ".join(sorted(versions)), "assets": assets}


def resolve_apt(apt):
    key = get_bytes(apt["key_url"], 1024 * 1024)
    gpg = GPG(key, apt["key_fingerprint"])
    try:
        base = apt["base_url"].rstrip("/")
        signed = gpg.clearsigned(get_bytes(f"{base}/dists/{apt['suite']}/InRelease"))
        rel = parse_deb822(signed.decode("utf-8"))[0]
        sums = {}
        for line in rel.get("SHA256", "").splitlines():
            parts = line.split()
            if len(parts) == 3:
                sums[parts[2]] = (parts[0].lower(), int(parts[1]))
        out = []
        for arch in apt["archs"]:
            rel_path = f"{apt['component']}/binary-{arch}/Packages"
            if rel_path not in sums:
                raise MirrorError(f"InRelease has no SHA256 entry for {rel_path}")
            raw = get_bytes(f"{base}/dists/{apt['suite']}/{rel_path}")
            if hashlib.sha256(raw).hexdigest() != sums[rel_path][0] or len(raw) != sums[rel_path][1]:
                raise MirrorError(f"{rel_path} does not match signed InRelease")
            best = None
            for s in parse_deb822(raw.decode("utf-8")):
                if s.get("Package") != apt["package"] or s.get("Architecture") not in (arch, "all"):
                    continue
                if best is None or deb_version_cmp(s["Version"], best["Version"]) > 0:
                    best = s
            if not best:
                raise MirrorError(f"no {apt['package']} package for {arch}")
            fn = best["Filename"]
            if ".." in fn or fn.startswith("/") or not re.fullmatch(r"[A-Za-z0-9._+~/-]+", fn):
                raise MirrorError(f"suspicious Filename in Packages: {fn}")
            url = f"{base}/{fn}"
            out.append(asset(f"linux-{arch}-deb", fn.rsplit("/", 1)[-1], url, "linux", arch, "deb",
                             best["Version"],
                             expect={"sha256": best["SHA256"].lower(), "size": int(best["Size"]),
                                     "source": "apt Packages (signed InRelease)"},
                             gpg_key_fingerprint=apt["key_fingerprint"]))
        return out
    finally:
        gpg.close()


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            for k, v in attrs:
                if k == "href" and v:
                    self.links.append(v)


def _parse_yml_files(text):
    """Minimal parser for electron-updater channel files (files: url/sha512/size)."""
    files, cur, version = [], None, None
    for line in text.splitlines():
        m = re.match(r"^version:\s*['\"]?([^'\"\s]+)", line)
        if m:
            version = m.group(1)
        m = re.match(r"^\s*-\s*url:\s*['\"]?([^'\"]+?)['\"]?\s*$", line)
        if m:
            cur = {"url": m.group(1)}
            files.append(cur)
            continue
        m = re.match(r"^\s+(sha512|size):\s*['\"]?([^'\"\s]+)", line)
        if m and cur is not None:
            cur[m.group(1)] = m.group(2)
    return version, files


def resolve_hermes(p):
    base = p["base_url"].rstrip("/")
    ch = p["channel"]
    index_url = f"{base}/{ch}/index.html"
    parser = _Links()
    parser.feed(get_text(index_url))
    exts = tuple(p["asset_extensions"])
    found = {}
    tags = set()
    for href in parser.links:
        url = urllib.parse.urljoin(index_url, href)
        sp = urllib.parse.urlsplit(url)
        if sp.scheme != "https" or (sp.hostname or "") not in CONFIG["allowed_hosts"]:
            continue
        m = re.fullmatch(r"/releases/tag/([A-Za-z0-9._-]+)/([^/]+)", sp.path)
        if not m or not m.group(2).endswith(exts):
            continue
        url = urllib.parse.urlunsplit(("https", sp.hostname, sp.path, "", ""))
        tags.add(m.group(1))
        found[url] = m.group(2)
    if not found:
        raise MirrorError(f"no downloadable assets found on {index_url}")
    if len(tags) != 1:
        raise MirrorError(f"expected one upstream tag on {index_url}, found {sorted(tags)}")
    upstream_tag = tags.pop()
    # Optional electron-updater feeds add hashes and files the index does not link.
    sha512 = {}
    for tmpl in p.get("optional_feeds", []):
        furl = tmpl.format(base=base, channel=ch)
        try:
            _, files = _parse_yml_files(get_text(furl))
        except (urllib.error.HTTPError, MirrorError) as e:
            log(f"optional feed unavailable: {furl} ({e})")
            continue
        for f in files:
            u = urllib.parse.urljoin(furl, f["url"])
            try:
                check_url(u)
            except MirrorError:
                continue
            fname = urllib.parse.unquote(u.rsplit("/", 1)[-1])
            sha512[fname] = {"sha512_b64": f.get("sha512"), "size": f.get("size"), "feed": furl}
            if u.endswith(exts) and f"/releases/tag/{upstream_tag}/" in u and u not in found:
                found[u] = fname
    assets, versions = [], set()
    for url, fname in sorted(found.items()):
        m = re.match(r"^[A-Za-z]+-(\d+\.\d+\.\d+[0-9A-Za-z.+-]*?)-(mac|win|linux)-([A-Za-z0-9_]+)\.", fname)
        ver = m.group(1) if m else upstream_tag
        plat = {"mac": "darwin", "win": "win32", "linux": "linux"}.get(m.group(2) if m else "", "unknown")
        arch = m.group(3) if m else "unknown"
        kind = fname.rsplit(".", 1)[-1].lower()
        versions.add(ver)
        exp = {}
        if fname in sha512 and sha512[fname].get("sha512_b64"):
            exp = {"sha512_b64": sha512[fname]["sha512_b64"], "source": sha512[fname]["feed"]}
            if sha512[fname].get("size"):
                exp["size"] = int(sha512[fname]["size"])
        assets.append(asset(f"{plat}-{arch}-{kind}", fname, url, plat, arch, kind, ver,
                            expect=exp, upstream_tag=upstream_tag))
    # Record the Windows App Installer descriptor's version for the manifest.
    try:
        x = get_text(f"{base}/win32/{ch}/{ch}.appinstaller")
        m = re.search(r'<AppInstaller[^>]*\bVersion="([0-9.]+)"', x)
        if m:
            for a in assets:
                if a["platform"] == "win32":
                    a["appinstaller_version"] = m.group(1)
    except (urllib.error.HTTPError, MirrorError, UnicodeDecodeError) as e:
        log(f"appinstaller descriptor unavailable: {e}")
    return {"version": ", ".join(sorted(versions)), "upstream_tag": upstream_tag, "assets": assets}


def resolve_codex(p):
    root = ElementTree.fromstring(get_bytes(p["appcast_url"], 8 * 1024 * 1024))
    best = None
    for item in root.iter("item"):
        bv = item.findtext(f"{{{SPARKLE_NS}}}version")
        enc = item.find("enclosure")
        if bv is None or enc is None or not bv.isdigit():
            continue
        if best is None or int(bv) > int(best[0]):
            best = (bv, item, enc)
    if not best:
        raise MirrorError("appcast has no usable items")
    bv, item, enc = best
    short = item.findtext(f"{{{SPARKLE_NS}}}shortVersionString") or enc.get(f"{{{SPARKLE_NS}}}shortVersionString")
    url = enc.get("url")
    sig = enc.get(f"{{{SPARKLE_NS}}}edSignature")
    length = enc.get("length")
    hw = item.findtext(f"{{{SPARKLE_NS}}}hardwareRequirements") or "arm64"
    if not (url and sig and length and short):
        raise MirrorError("appcast item missing url, length, edSignature or version")
    assets = [asset(f"darwin-{hw}-zip", f"ChatGPT-darwin-{hw}-{short}.zip", url, "darwin", hw, "zip",
                    short, expect={"size": int(length), "sparkle_ed_signature": sig,
                                   "source": p["appcast_url"]},
                    sparkle_build=bv)]
    for f in p["latest_files"]:
        assets.append(asset(f["key"], f["name"], f["url"], f["platform"], f["arch"], f["kind"],
                            None, latest=True))
    ar = p.get("arch_repo")
    if ar:
        for arch in ar["archs"]:
            pkg = f"chatgpt-bin-{short}-1-{arch}.pkg.tar.zst"
            u = f"{ar['base_url']}/{short}/{arch}/{pkg}"
            try:
                a = asset(f"linux-{arch}-pkg", pkg, u, "linux", arch, "pkg.tar.zst", short,
                          sig_url=u + ".sig",
                          gpg_key_url=f"{ar['base_url']}/{short}/repository-signing-key.gpg",
                          gpg_key_fingerprint=ar["key_fingerprint"])
                head(u)  # existence check; Linux builds can lag the Mac feed
                assets.append(a)
            except urllib.error.HTTPError as e:
                if not ar.get("optional"):
                    raise
                log(f"optional Arch package not available yet: {u} ({e.code})")
    return {"version": short, "assets": assets}


BERRY_TARGET_RE = re.compile(r"(linux|darwin|win32)-(x64|arm64)")


def resolve_berry(p):
    """Berry's own installer endpoint: /install?target=T redirects to the immutable
    /v1/packages/<package>/<build>/<T>/files/berry.tar.gz.sha256 of the latest build."""
    origin = p["origin"].rstrip("/")
    host = urllib.parse.urlsplit(origin).hostname
    pkg = p["package"]
    assets, builds = [], {}
    for t in p["targets"]:
        if not BERRY_TARGET_RE.fullmatch(t):
            raise MirrorError(f"bad berry target {t!r}")
        data, final = get_bytes_final(f"{origin}/install?target={t}", 4096)
        sp = urllib.parse.urlsplit(final)
        m = re.fullmatch(rf"/v1/packages/{re.escape(pkg)}/([1-9][0-9]{{0,11}})/{re.escape(t)}/files/berry\.tar\.gz\.sha256",
                         sp.path)
        if sp.hostname != host or sp.query or sp.fragment or not m:
            raise MirrorError(f"{t}: unexpected install redirect {final}")
        digest = data.decode("ascii", errors="strict").strip()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise MirrorError(f"{t}: install checksum is not a SHA-256 hex digest")
        build = m.group(1)
        url = urllib.parse.urlunsplit(("https", host, sp.path[:-len(".sha256")], "", ""))
        plat, arch = t.split("-")
        assets.append(asset(f"{t}-tar.gz", f"berry-{build}-{t}.tar.gz", url, plat, arch, "tar.gz", build,
                            expect={"sha256": digest, "source": final}, berry_build=int(build),
                            platform_verify=False))
        builds[t] = build
    if not assets:
        raise MirrorError("no berry targets configured")
    uniq = sorted(set(builds.values()), key=int)
    version = uniq[0] if len(uniq) == 1 else ", ".join(f"{t} {b}" for t, b in sorted(builds.items()))
    return {"version": version, "upstream_tag": None, "assets": assets}


def inspect_berry_bundle(path, limit=1024 * 1024):
    """Read build.json and repository.json from a Berry bundle without extracting
    anything to disk. Only regular files under the size limit are read."""
    want = {"build.json", "repository.json"}
    found = {}
    with tarfile.open(path, "r:gz") as tf:
        for m in tf:
            n = m.name[2:] if m.name.startswith("./") else m.name
            if n not in want:
                continue
            if n in found or not m.isreg() or m.size > limit:
                raise MirrorError(f"{os.path.basename(path)}: unexpected {n} entry")
            f = tf.extractfile(m)
            found[n] = json.loads(f.read(limit + 1).decode("utf-8", errors="strict"))
            if len(found) == len(want):
                break
    missing = want - set(found)
    if missing:
        raise MirrorError(f"{os.path.basename(path)}: bundle has no {sorted(missing)}")
    b, r = found["build.json"], found["repository.json"]
    if not isinstance(b, dict) or not re.fullmatch(r"[0-9a-f]{40}", str(b.get("revision", ""))) \
            or not isinstance(b.get("build"), int) or isinstance(b.get("build"), bool):
        raise MirrorError(f"{os.path.basename(path)}: build.json lacks revision/build")
    if not isinstance(r, dict) or not isinstance(r.get("origin"), str) or not isinstance(r.get("root"), dict):
        raise MirrorError(f"{os.path.basename(path)}: repository.json lacks origin/root")
    root_sha = hashlib.sha256(json.dumps(r["root"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"revision": b["revision"], "build": b["build"], "repository_origin": r["origin"],
            "tuf_root_sha256": root_sha}


# --------------------------------------------------------------------------
# Tern (stencil-hq/tern): builds live on Stencil's build service, and every
# build carries a manifest signed with Stencil's release key that lists each
# file's SHA-256 and size and the source commit. This is the same check Tern's
# installers and updater make (install.sh, app/tern/src/signed.rs upstream).
# --------------------------------------------------------------------------

TERN_CONTEXT = b"stencil.build-manifest.v1\n"
TERN_MANIFEST_MAX = 64 * 1024
TERN_SIGNATURE_MAX = 1024
TERN_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?")
TERN_TARGET_RE = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*-(arm64|x86_64|universal|wasm32)")
TERN_FILE_RE = re.compile(r"[A-Za-z0-9._+-]{1,200}")
TERN_PLATFORMS = {"macos": "darwin", "windows": "win32", "linux": "linux", "linux-musl": "linux",
                  "android": "android"}
TERN_EXTS = ((".tar.gz", "tar.gz"), ("-setup.exe", "exe"), (".zip", "zip"), (".dmg", "dmg"), (".apk", "apk"))


def parse_tern_manifest(data):
    """Parse a Stencil build manifest, refusing anything outside its format."""
    if any(b > 0x7e or (b < 0x20 and b != 0x0a) for b in data):
        raise MirrorError("tern manifest is not printable ASCII")
    text = data.decode("ascii")
    if not text.endswith("\n"):
        raise MirrorError("tern manifest doesn't end with a newline")
    single, files, trees = {}, {}, {}
    for line in text[:-1].split("\n"):
        f = line.split(" ")
        if any(x == "" for x in f):
            raise MirrorError("tern manifest has an empty field or line")
        key, vals = f[0], f[1:]
        if key in ("product", "version", "channel", "source"):
            if len(vals) != 1 or key in single:
                raise MirrorError(f"tern manifest has a bad or repeated {key} line")
            single[key] = vals[0]
        elif key == "file":
            if len(vals) != 4:
                raise MirrorError("tern manifest lists an invalid file")
            sha, size, target, name = vals
            if not re.fullmatch(r"[0-9a-f]{64}", sha) or not re.fullmatch(r"[1-9][0-9]{0,15}", size) \
                    or not TERN_TARGET_RE.fullmatch(target) or not TERN_FILE_RE.fullmatch(name):
                raise MirrorError("tern manifest lists an invalid file")
            if name in files:
                raise MirrorError("tern manifest lists a file twice")
            files[name] = {"sha256": sha, "size": int(size), "target": target}
        elif key == "tree":
            if len(vals) != 2 or not re.fullmatch(r"[0-9a-f]{64}", vals[0]) or not TERN_TARGET_RE.fullmatch(vals[1]):
                raise MirrorError("tern manifest has a malformed tree line")
            if vals[1] in trees:
                raise MirrorError("tern manifest lists a tree twice")
            trees[vals[1]] = vals[0]
        # other keys are later additions upstream and are skipped, as Tern does
    for k in ("product", "version", "channel", "source"):
        if k not in single:
            raise MirrorError(f"tern manifest has no {k}")
    m = re.fullmatch(r"([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)@([0-9a-f]{40})", single["source"])
    if not m or not TERN_VERSION_RE.fullmatch(single["version"]) or single["channel"] not in ("stable", "canary"):
        raise MirrorError("tern manifest has an invalid source, version or channel")
    if not files:
        raise MirrorError("tern manifest lists no files")
    return {"product": single["product"], "version": single["version"], "channel": single["channel"],
            "source_repo": m.group(1), "source_commit": m.group(2), "files": files, "trees": trees}


def _spki_sha256(pem):
    p = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pem.encode(),
                       capture_output=True, timeout=60)
    if p.returncode != 0:
        raise MirrorError("cannot read a pinned tern release key")
    return hashlib.sha256(p.stdout).hexdigest()


def verify_tern_signature(p, manifest, signature):
    """RSA PKCS#1 v1.5 / SHA-256 over CONTEXT + manifest with a pinned key.
    Returns the SPKI SHA-256 of the key that verified it."""
    keys = p["release_keys"]
    pins = set(p["release_key_spki_sha256"])
    work = tempfile.mkdtemp(prefix="mirror-tern-")
    try:
        msg, sig = os.path.join(work, "message"), os.path.join(work, "signature")
        with open(msg, "wb") as f:
            f.write(TERN_CONTEXT + manifest)
        with open(sig, "wb") as f:
            f.write(signature)
        for i, pem in enumerate(keys):
            spki = _spki_sha256(pem)
            if spki not in pins:
                raise MirrorError(f"tern release key {i} is not pinned by SPKI SHA-256 ({spki})")
            kp = os.path.join(work, f"key{i}.pem")
            with open(kp, "w", encoding="ascii") as f:
                f.write(pem)
            r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", kp, "-signature", sig, msg],
                               capture_output=True, timeout=60)
            if r.returncode == 0:
                return spki
    finally:
        shutil.rmtree(work, ignore_errors=True)
    raise MirrorError("tern manifest signature doesn't verify with Stencil's release key")


def fetch_tern_manifest(p, version):
    """Download, verify and parse the signed manifest of one Tern version."""
    if not TERN_VERSION_RE.fullmatch(version or ""):
        raise MirrorError(f"bad tern version {version!r}")
    base = f"{p['origin'].rstrip('/')}/web/{p['product']}/{version}/{p['product']}-build-manifest.txt"
    data = get_bytes(base, TERN_MANIFEST_MAX)
    sig = get_bytes(base + ".sig", TERN_SIGNATURE_MAX)
    if not data or not sig:
        raise MirrorError("tern manifest or signature is empty")
    key = verify_tern_signature(p, data, sig)
    m = parse_tern_manifest(data)
    if m["product"] != p["product"] or m["version"] != version:
        raise MirrorError(f"tern manifest is for {m['product']} {m['version']}, not {p['product']} {version}")
    if m["channel"] != p.get("channel", "stable"):
        raise MirrorError(f"tern manifest is for the {m['channel']} channel")
    if m["source_repo"].lower() != p["source"]["github_repo"].lower():
        raise MirrorError(f"tern manifest names source {m['source_repo']}")
    m.update({"url": base, "sig_url": base + ".sig", "key_spki_sha256": key,
              "sha256": hashlib.sha256(data).hexdigest(), "sig_sha256": hashlib.sha256(sig).hexdigest(),
              "raw": data, "raw_sig": sig})
    return m


def _tern_build_answer(p, version=None):
    origin, prod, probe = p["origin"].rstrip("/"), p["product"], p["probe_target"]
    if version:
        url = f"{origin}/api/products/{prod}/versions/{version}/{probe}"
    else:
        url = f"{origin}/api/products/{prod}/latest/{probe}?channel={p.get('channel', 'stable')}"
    ans = get_json(url)
    b = ans.get("build") if isinstance(ans, dict) else None
    if not isinstance(b, dict) or not TERN_VERSION_RE.fullmatch(str(b.get("version", ""))) \
            or not isinstance(b.get("files"), list):
        raise MirrorError(f"unexpected answer from {url}")
    if version and b["version"] != version:
        raise MirrorError(f"{url} answered {b['version']}, not {version}")
    return b


def _tern_file_url(p, f):
    u = f.get("url") if isinstance(f, dict) else None
    if not isinstance(u, str) or not u.startswith("/") or u.startswith("//") or "\\" in u:
        return None
    return check_url(p["origin"].rstrip("/") + u)


def tern_current_urls(p, version, _cache={}):
    """name -> download URL from a fresh build-service answer (its links may be short-lived)."""
    k = (p["origin"], version)
    if k not in _cache:
        b = _tern_build_answer(p, version)
        _cache[k] = {f.get("name"): _tern_file_url(p, f) for f in b["files"] if isinstance(f, dict)}
    return _cache[k]


def resolve_tern(p):
    b = _tern_build_answer(p)
    version = b["version"]
    man = fetch_tern_manifest(p, version)
    targets, kinds = set(p["targets"]), set(p["kinds"])
    assets, seen = [], set()
    for f in b["files"]:
        if not isinstance(f, dict):
            continue
        name, kind = f.get("name"), f.get("kind")
        target = f"{f.get('platform')}-{f.get('arch')}"
        if target not in targets or kind not in kinds:
            continue
        if not isinstance(name, str) or not TERN_FILE_RE.fullmatch(name) \
                or not name.startswith(f"Tern-{version}-{target}"):
            raise MirrorError(f"unexpected tern file name {name!r}")
        ext = next((k for s, k in TERN_EXTS if name == f"Tern-{version}-{target}{s}"), None)
        if not ext:
            raise MirrorError(f"unexpected tern file name {name!r}")
        signed = man["files"].get(name)
        if not signed or signed["target"] != target:
            raise MirrorError(f"{name} is not in the signed manifest for {target}")
        url = _tern_file_url(p, f)
        if not url:
            raise MirrorError(f"{name}: build service gave no usable link")
        plat = TERN_PLATFORMS.get(f.get("platform"))
        if not plat:
            raise MirrorError(f"unknown tern platform {f.get('platform')!r}")
        verify = (plat == "darwin" and ext in ("zip", "dmg")) or (plat == "win32" and ext == "exe")
        a = asset(f"{target}-{ext}", name, url, plat, f["arch"], ext, version,
                  expect={"sha256": signed["sha256"], "size": signed["size"], "source": man["url"]},
                  platform_verify=verify, tern_target=target, tern_kind=kind)
        a["fingerprint_key"] = {"sha256": signed["sha256"]}
        assets.append(a)
        seen.add(target)
    missing = targets - seen
    if missing:
        raise MirrorError(f"tern {version} has no files for {sorted(missing)}")
    wc = p.get("web_client")
    if wc:
        wtarget = wc["target"]
        for name in wc["pkg_files"]:
            signed = man["files"].get(name)
            if not signed or signed["target"] != wtarget:
                raise MirrorError(f"{name} is not in the signed manifest for {wtarget}")
    return {"version": version, "upstream_tag": f"v{version}", "assets": assets,
            "tern_manifest": {k: man[k] for k in ("url", "sha256", "sig_sha256", "source_commit",
                                                    "source_repo", "key_spki_sha256", "channel")},
            "upstream_build_id": b.get("id"), "upstream_commit": b.get("commit")}


def asset_url(pconf, entry, x):
    """URL to download x from now: Tern's build links are re-asked for, the rest are as planned."""
    if pconf and pconf.get("resolver") == "tern":
        u = tern_current_urls(pconf, entry["version"]).get(x["name"])
        if not u:
            raise MirrorError(f"{x['name']}: build service no longer lists it")
        return u
    return x["url"]


RESOLVERS = {"claude": resolve_claude, "hermes": resolve_hermes, "codex": resolve_codex,
             "berry": resolve_berry, "tern": resolve_tern}


# --------------------------------------------------------------------------
# GitHub (via the preinstalled gh CLI and GITHUB_TOKEN)
# --------------------------------------------------------------------------

def gh(args, check=True, capture=True):
    p = subprocess.run(["gh"] + args, capture_output=capture, text=True)
    if check and p.returncode != 0:
        raise MirrorError(f"gh {' '.join(args[:3])} failed: {(p.stderr or '').strip()[:500]}")
    return p


def repo_is_private(repo):
    return json.loads(gh(["api", f"repos/{repo}"]).stdout)["private"] is True


def list_releases(repo):
    out = []
    page = 1
    while True:
        rs = json.loads(gh(["api", f"repos/{repo}/releases?per_page=100&page={page}"]).stdout)
        out += rs
        if len(rs) < 100:
            return out
        page += 1


def tag_re(prefix):
    return re.compile(rf"^{re.escape(prefix)}-\d{{6}}(-\d+)?$")


def previous_manifest(repo, prefix, releases):
    rx = tag_re(prefix)
    mine = [r for r in releases if rx.match(r["tag_name"]) and not r["draft"]]
    if not mine:
        return None
    mine.sort(key=lambda r: r["created_at"], reverse=True)
    rel = mine[0]
    d = tempfile.mkdtemp(prefix="mirror-prev-")
    gh(["release", "download", rel["tag_name"], "-R", repo, "-p", "manifest.json", "-D", d])
    with open(os.path.join(d, "manifest.json"), encoding="utf-8") as f:
        m = json.load(f)
    shutil.rmtree(d, ignore_errors=True)
    return m


VERSION_MARKER = "<!-- mirror-upstream-version: "


def captured_versions(prefix, releases, prev_manifest_doc):
    """Every upstream version already mirrored under this product's tags."""
    rx = tag_re(prefix)
    seen = set()
    for r in releases:
        if r.get("draft") or not rx.match(r["tag_name"]):
            continue
        for line in (r.get("body") or "").splitlines():
            if line.startswith(VERSION_MARKER) and line.rstrip().endswith("-->"):
                seen.add(line[len(VERSION_MARKER):].rstrip()[:-3].strip())
    if prev_manifest_doc and prev_manifest_doc.get("upstream_version"):
        seen.add(prev_manifest_doc["upstream_version"])
    return seen


def next_tag(prefix, releases, date):
    existing = {r["tag_name"] for r in releases}
    tag = f"{prefix}-{date}"
    n = 2
    while tag in existing:
        tag = f"{prefix}-{date}-{n}"
        n += 1
    return tag


# --------------------------------------------------------------------------
# plan
# --------------------------------------------------------------------------

def cmd_plan(a):
    load_config(a.config)
    repo = a.repo
    wanted = [x for x in (a.products or "").split(",") if x]
    private = repo_is_private(repo)
    releases = list_releases(repo)
    date = datetime.now(timezone.utc).strftime("%y%m%d")
    plan = {"repo": repo, "repo_private": private, "date": date, "created_at": now_iso(), "products": {}}
    errors = []
    for name, p in CONFIG["products"].items():
        if wanted and name not in wanted:
            continue
        entry = {"display_name": p["display_name"], "tag_prefix": p["tag_prefix"]}
        plan["products"][name] = entry
        if not p.get("enabled", True):
            entry["status"] = "disabled"
            continue
        if p.get("redistribution") == "proprietary" and not private and not p.get("allow_public_redistribution"):
            entry["status"] = "blocked-public-repo"
            log(f"{name}: proprietary and repo is public; not publishing (see README)")
            continue
        try:
            res = RESOLVERS[p["resolver"]](p)
            prev = previous_manifest(repo, p["tag_prefix"], releases)
        except Exception as e:  # noqa: BLE001 - one product's failure must not stop the others
            entry["status"] = "error"
            entry["error"] = str(e)
            errors.append(f"{name}: {e}")
            log(f"{name}: resolve failed: {e}")
            continue
        names = [x["name"] for x in res["assets"]]
        if len(names) != len(set(names)):
            entry["status"] = "error"
            entry["error"] = "duplicate asset names"
            errors.append(f"{name}: duplicate asset names")
            continue
        prev_fp = {x["key"]: x.get("fingerprint_key") for x in (prev or {}).get("assets", [])}
        changed = [x["key"] for x in res["assets"] if prev_fp.get(x["key"]) != x["fingerprint_key"]]
        entry.update(res)
        entry["previous_tag"] = (prev or {}).get("tag")
        entry["previous_pins"] = (prev or {}).get("pins", {})
        entry["changed_keys"] = changed
        # A release is cut only when the upstream VERSION is new. Files that change
        # under an already-mirrored version (CDN re-uploads, ETag churn) are ignored.
        captured = captured_versions(p["tag_prefix"], releases, prev)
        if res["version"] not in captured or a.force:
            entry["status"] = "publish"
            entry["tag"] = next_tag(p["tag_prefix"], releases, date)
            log(f"{name}: new upstream version {res['version']} -> {entry['tag']}")
        elif p.get("source") and prev and prev.get("upstream_version") == res["version"] \
                and not any(x.get("kind") == "source" for x in prev.get("assets", [])) \
                and not prev.get("source_unavailable"):
            entry["status"] = "backfill-source"
            entry["tag"] = prev["tag"]
            log(f"{name}: {res['version']} already mirrored in {prev['tag']}; adding its source archive")
        elif p.get("web_client") and prev and prev.get("upstream_version") == res["version"] \
                and not any(x.get("kind") == "web-client" for x in prev.get("assets", [])):
            entry["status"] = "backfill-web"
            entry["tag"] = prev["tag"]
            log(f"{name}: {res['version']} already mirrored in {prev['tag']}; adding its web client bundle")
        else:
            entry["status"] = "unchanged"
            log(f"{name}: version {res['version']} already mirrored ({entry['previous_tag']}); no release")
    to_publish = [k for k, v in plan["products"].items()
                  if v.get("status") in ("publish", "backfill-source", "backfill-web")]
    need_plat_verify = any(
        plan["products"][k].get("status") == "publish"
        and any(x.get("platform") in ("darwin", "win32") and x.get("platform_verify", True)
                for x in plan["products"][k].get("assets", []))
        for k in to_publish
    )
    plan["publish"] = to_publish
    plan["errors"] = errors
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=2)
    gho = os.environ.get("GITHUB_OUTPUT")
    if gho:
        with open(gho, "a", encoding="utf-8") as f:
            delim = "PLAN_" + hashlib.sha256(os.urandom(16)).hexdigest()
            f.write(f"plan<<{delim}\n{json.dumps(plan, separators=(',', ':'))}\n{delim}\n")
            f.write(f"products={json.dumps(to_publish)}\n")
            f.write(f"any={'true' if to_publish else 'false'}\n")
            f.write(f"verify_platform={'true' if need_plat_verify else 'false'}\n")
            f.write(f"errors={'true' if errors else 'false'}\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("## Mirror plan\n\n| product | status | upstream version | tag |\n|---|---|---|---|\n")
            for k, v in plan["products"].items():
                f.write(f"| {k} | {v.get('status')} | {v.get('version', '')} | {v.get('tag', '')} |\n")
    return 0


# --------------------------------------------------------------------------
# verify-platform (macOS / Windows runners)
# --------------------------------------------------------------------------

def _run(cmd, timeout=1800, env=None, stdin_text=None):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env,
                       input=stdin_text if stdin_text is not None else "")
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _verify_mac_app(app):
    import plistlib
    r = {"app": os.path.basename(app)}
    rc, out = _run(["codesign", "--verify", "--deep", "--strict", "--verbose=2", app])
    r["codesign_verify"] = "pass" if rc == 0 else "fail"
    r["codesign_output"] = out.strip()[-800:]
    rc, out = _run(["codesign", "--verify", "--check-notarization", "-R=notarized", app])
    r["notarization"] = "pass" if rc == 0 else "fail"
    r["notarization_output"] = out.strip()[-800:]
    rc, out = _run(["codesign", "-dvv", app])
    m = re.search(r"^TeamIdentifier=(\S+)", out, re.M)
    r["team_id"] = m.group(1) if m else None
    r["authority"] = re.findall(r"^Authority=(.+)$", out, re.M)
    rc, out = _run(["spctl", "--assess", "--type", "execute", "-vv", app])
    r["gatekeeper"] = ("not-evaluated" if "override=security disabled" in out
                       else ("pass" if rc == 0 else "fail"))
    r["gatekeeper_output"] = out.strip()[-400:]
    try:
        with open(os.path.join(app, "Contents", "Info.plist"), "rb") as f:
            info = plistlib.load(f)
        r["bundle_id"] = info.get("CFBundleIdentifier")
        r["bundle_version"] = info.get("CFBundleShortVersionString")
        r["bundle_build"] = info.get("CFBundleVersion")
        if info.get("SUPublicEDKey"):
            r["sparkle_public_key"] = info["SUPublicEDKey"]
    except Exception as e:  # noqa: BLE001
        r["info_plist_error"] = str(e)
    r["ok"] = r["codesign_verify"] == "pass" and r["notarization"] == "pass" and bool(r["team_id"])
    return r


def _find_apps(root):
    apps = []
    for name in sorted(os.listdir(root)):
        pth = os.path.join(root, name)
        if name.endswith(".app") and os.path.isdir(pth) and not os.path.islink(pth):
            apps.append(pth)
    return apps


def verify_macos_file(path, kind):
    work = tempfile.mkdtemp(prefix="mirror-mac-")
    res = {}
    try:
        if kind == "dmg":
            rc, out = _run(["codesign", "--verify", "--verbose=2", path])
            res["dmg_signature"] = "pass" if rc == 0 else "unsigned-or-fail"
            mnt = os.path.join(work, "mnt")
            os.mkdir(mnt)
            rc, out = _run(["hdiutil", "attach", "-nobrowse", "-readonly", "-noautoopen",
                            "-mountpoint", mnt, path], timeout=900, stdin_text="Y\n")
            if rc != 0:
                raise MirrorError(f"hdiutil attach failed: {out[-300:]}")
            try:
                apps = _find_apps(mnt)
                if len(apps) != 1:
                    raise MirrorError(f"expected one .app in DMG, found {len(apps)}")
                res.update(_verify_mac_app(apps[0]))
            finally:
                _run(["hdiutil", "detach", mnt, "-force"])
        elif kind == "zip":
            dest = os.path.join(work, "x")
            rc, out = _run(["ditto", "-x", "-k", path, dest], timeout=1800)
            if rc != 0:
                raise MirrorError(f"ditto failed: {out[-300:]}")
            apps = _find_apps(dest)
            if len(apps) != 1:
                raise MirrorError(f"expected one .app in zip, found {len(apps)}")
            res.update(_verify_mac_app(apps[0]))
        else:
            raise MirrorError(f"no macOS check for kind {kind}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return res


_PS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$s = Get-AuthenticodeSignature -LiteralPath $env:MIRROR_FILE
[pscustomobject]@{
  Status = [string]$s.Status
  StatusMessage = [string]$s.StatusMessage
  Subject = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { $null }
  Issuer = if ($s.SignerCertificate) { $s.SignerCertificate.Issuer } else { $null }
  Thumbprint = if ($s.SignerCertificate) { $s.SignerCertificate.Thumbprint } else { $null }
  NotAfter = if ($s.SignerCertificate) { $s.SignerCertificate.NotAfter.ToString('o') } else { $null }
  TimeStamper = if ($s.TimeStamperCertificate) { $s.TimeStamperCertificate.Subject } else { $null }
} | ConvertTo-Json -Compress
"""


def _signtool():
    import glob
    c = sorted(glob.glob(r"C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe"))
    return c[-1] if c else None


def _msix_version(path):
    with zipfile.ZipFile(path) as z:
        for member in ("AppxManifest.xml", "AppxMetadata/AppxBundleManifest.xml"):
            try:
                data = z.read(member)[:1024 * 1024].decode("utf-8", "replace")
            except KeyError:
                continue
            m = re.search(r"<Identity\b[^>]*?\bVersion=\"([0-9.]+)\"", data)
            n = re.search(r"<Identity\b[^>]*?\bName=\"([^\"]+)\"", data)
            p = re.search(r"<Identity\b[^>]*?\bPublisher=\"([^\"]+)\"", data)
            return {"package_version": m.group(1) if m else None,
                    "package_name": n.group(1) if n else None,
                    "package_publisher": p.group(1) if p else None}
    return {}


def verify_windows_file(path, kind):
    env = dict(os.environ, MIRROR_FILE=path)
    rc, out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_SCRIPT], env=env)
    res = {"method": "Get-AuthenticodeSignature"}
    try:
        j = json.loads(out.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        j = {"Status": "Error", "StatusMessage": out[-400:]}
    res.update({k.lower(): v for k, v in j.items()})
    if res.get("status") != "Valid" and kind in ("msix", "msixbundle", "appx"):
        st = _signtool()
        if st:
            rc, out = _run([st, "verify", "/pa", "/v", path])
            res["signtool_rc"] = rc
            res["signtool_output"] = out.strip()[-1200:]
            m = re.findall(r"Issued to:\s*(.+)", out)
            if rc == 0:
                res["method"] = "signtool verify /pa"
                res["status"] = "Valid"
                res["subject"] = m[0].strip() if m else res.get("subject")
    if kind in ("msix", "msixbundle", "appx"):
        try:
            res.update(_msix_version(path))
        except zipfile.BadZipFile as e:
            res["package_error"] = str(e)
    res["ok"] = res.get("status") == "Valid" and bool(res.get("subject"))
    return res


def cmd_verify_platform(a):
    load_config(a.config)
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    plat = a.platform
    results = {}
    failed = False
    os.makedirs(a.work, exist_ok=True)
    for pname in plan.get("publish", []):
        entry = plan["products"][pname]
        if entry.get("status") != "publish":
            continue
        results[pname] = {}
        for x in entry["assets"]:
            if x["platform"] != plat or not x.get("platform_verify", True):
                continue
            dest = os.path.join(a.work, f"{pname}--{x['name']}")
            try:
                info = download(asset_url(CONFIG["products"].get(pname), entry, x), dest, x["expect"].get("size"))
                if plat == "darwin":
                    r = verify_macos_file(dest, x["kind"])
                    if x["expect"].get("sparkle_ed_signature") and r.get("sparkle_public_key"):
                        r["sparkle_signature"] = "pass" if ed25519_verify.verify_file(
                            base64.b64decode(r["sparkle_public_key"]),
                            base64.b64decode(x["expect"]["sparkle_ed_signature"]), dest) else "fail"
                        r["ok"] = r["ok"] and r["sparkle_signature"] == "pass"
                else:
                    r = verify_windows_file(dest, x["kind"])
                r["sha256"] = info["sha256"]
                r["size"] = info["size"]
            except Exception as e:  # noqa: BLE001
                r = {"ok": False, "error": str(e)[:800]}
            finally:
                if os.path.exists(dest):
                    os.remove(dest)
            if not r.get("ok"):
                failed = True
                log(f"{pname} {x['key']}: platform verification FAILED: {json.dumps(r)[:600]}")
            else:
                log(f"{pname} {x['key']}: verified ({r.get('team_id') or r.get('subject')})")
            results[pname][x["key"]] = r
    doc = {"platform": plat, "verified_at": now_iso(), "results": results}
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    gho = os.environ.get("GITHUB_OUTPUT")
    if gho:
        with open(gho, "a", encoding="utf-8") as f:
            delim = "VERIFY_" + hashlib.sha256(os.urandom(16)).hexdigest()
            f.write(f"result<<{delim}\n{json.dumps(doc, separators=(',', ':'))}\n{delim}\n")
    # A failure here blocks only that product: publish refuses assets without ok=true.
    if failed:
        log("one or more files failed verification; affected products will not be published")
    return 0


# --------------------------------------------------------------------------
# publish
# --------------------------------------------------------------------------

def _git(args, cwd=None):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    p = subprocess.run(["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
                        "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false"] + args,
                       cwd=cwd, capture_output=True, text=True, env=env, timeout=1800)
    if p.returncode != 0:
        raise MirrorError(f"git {args[0]} failed: {p.stderr.strip()[:400]}")
    return p.stdout


def build_source_archive(src, upstream_tag, version, out_dir):
    """git archive of the upstream tag, checked against the remote's tag -> commit."""
    url = src["git_url"]
    sp = urllib.parse.urlsplit(url)
    if sp.scheme != "https" or (sp.hostname or "") not in CONFIG.get("source_hosts", []):
        raise MirrorError(f"source repo not allowed: {url}")
    m = re.fullmatch(src["tag_pattern"], upstream_tag or "") or re.fullmatch(src["tag_pattern"], version or "")
    if not m:
        raise MirrorError(f"cannot map upstream tag {upstream_tag!r} to a git tag")
    gtag = src.get("tag_template", "{0}").format(*m.groups())
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", gtag):
        raise MirrorError(f"bad git tag {gtag!r}")
    refs = {}
    for line in _git(["ls-remote", "--tags", url, f"refs/tags/{gtag}", f"refs/tags/{gtag}^{{}}"]).splitlines():
        sha, ref = line.split("\t", 1)
        refs[ref] = sha
    commit = refs.get(f"refs/tags/{gtag}^{{}}") or refs.get(f"refs/tags/{gtag}")
    if not commit:
        raise MirrorError(f"tag {gtag} not found in {url}")
    work = tempfile.mkdtemp(prefix="mirror-src-")
    try:
        _git(["init", "-q", "--bare", work])
        _git(["fetch", "-q", "--depth", "1", "--no-tags", url, f"+refs/tags/{gtag}:refs/tags/{gtag}"], cwd=work)
        got = _git(["rev-parse", f"refs/tags/{gtag}^{{commit}}"], cwd=work).strip()
        if got != commit:
            raise MirrorError(f"fetched {gtag} is {got}, remote advertises {commit}")
        annotated = _git(["cat-file", "-t", f"refs/tags/{gtag}"], cwd=work).strip() == "tag"
        name = safe_name(f"{src['name']}-{gtag}-source.tar.gz")
        dest = os.path.abspath(os.path.join(out_dir, name))
        _git(["archive", "--format=tar.gz", f"--prefix={src['name']}-{gtag}/", "-o", dest, commit], cwd=work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    h256, h512 = hashlib.sha256(), hashlib.sha512()
    with open(dest, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h256.update(b)
            h512.update(b)
    return {
        "key": "source", "name": name, "platform": "any", "arch": "any", "kind": "source",
        "version": gtag, "upstream_url": f"{url}/tree/{gtag}", "upstream_final_url": url,
        "upstream_filename": None, "size": os.path.getsize(dest), "sha256": h256.hexdigest(),
        "sha512": h512.hexdigest(), "fetched_at": now_iso(), "fingerprint_key": {"git_commit": commit},
        "git_tag": gtag, "git_commit": commit, "annotated_tag": annotated,
        "verification": [{"method": "git-tag-matches-remote-commit", "result": "pass",
                          "commit": commit, "note": "built with git archive from the upstream tag"}],
    }


def source_repo_missing(src):
    """True when the upstream source repo can no longer be read (made private or
    deleted). Other errors (rate limits, outages) return False so they still fail."""
    gh_repo = src.get("github_repo", "")
    if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", gh_repo):
        return False
    p = gh(["api", f"repos/{gh_repo}"], check=False)
    return p.returncode != 0 and "HTTP 404" in ((p.stderr or "") + (p.stdout or ""))


def source_unavailable_record(src, reason):
    last = src.get("when_unavailable") or {}
    return {"github_repo": src.get("github_repo"), "checked_at": now_iso(), "reason": reason,
            "last_public_source_release": last.get("last_public_source_release"),
            "last_public_commit": last.get("last_public_commit")}


def build_source_archive_commit(src, commit, label, out_dir):
    """git archive of an upstream commit that must be on the upstream default branch."""
    url = src["git_url"]
    sp = urllib.parse.urlsplit(url)
    if sp.scheme != "https" or (sp.hostname or "") not in CONFIG.get("source_hosts", []):
        raise MirrorError(f"source repo not allowed: {url}")
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        raise MirrorError(f"bad source commit {commit!r}")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,60}", label or ""):
        raise MirrorError(f"bad source label {label!r}")
    gh_repo, branch = src["github_repo"], src.get("branch", "main")
    if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", gh_repo) or not re.fullmatch(r"[A-Za-z0-9._/-]+", branch):
        raise MirrorError("bad source github_repo/branch")
    # GitHub serves commits from a whole fork network by SHA, so prove the commit is
    # in the upstream branch's history (branch is identical to or ahead of it).
    cmp_p = gh(["api", f"repos/{gh_repo}/compare/{commit}...{branch}"], check=False)
    cmp = json.loads(cmp_p.stdout) if cmp_p.returncode == 0 else {}
    on_branch = (cmp.get("status") in ("identical", "ahead") and cmp.get("behind_by") == 0
                 and (cmp.get("base_commit") or {}).get("sha") == commit)
    bundle_commit = commit
    if not on_branch:
        if not src.get("fallback_to_branch_head"):
            raise MirrorError(f"{commit} is not in {gh_repo}@{branch} history")
        # Some upstreams build from a private trunk and publish a rewritten public
        # history, so the bundle's commit is not public. Archive the public branch
        # head instead and say plainly that it is not proven to match the build.
        commit = json.loads(gh(["api", f"repos/{gh_repo}/commits/{branch}"]).stdout)["sha"]
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise MirrorError(f"bad {gh_repo}@{branch} head {commit!r}")
        label = f"{branch}-{commit[:12]}"
        log(f"bundle commit {bundle_commit} is not public; archiving public {branch} head {commit}")
    work = tempfile.mkdtemp(prefix="mirror-src-")
    try:
        _git(["init", "-q", "--bare", work])
        _git(["fetch", "-q", "--depth", "1", "--no-tags", url, commit], cwd=work)
        got = _git(["rev-parse", "FETCH_HEAD^{commit}"], cwd=work).strip()
        if got != commit:
            raise MirrorError(f"fetched {got}, expected {commit}")
        name = safe_name(f"{src['name']}-{label}-source.tar.gz")
        dest = os.path.abspath(os.path.join(out_dir, name))
        _git(["archive", "--format=tar.gz", f"--prefix={src['name']}-{label}/", "-o", dest, commit], cwd=work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    h256, h512 = hashlib.sha256(), hashlib.sha512()
    with open(dest, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h256.update(b)
            h512.update(b)
    return {
        "key": "source", "name": name, "platform": "any", "arch": "any", "kind": "source",
        "version": label, "upstream_url": f"{url}/tree/{commit}", "upstream_final_url": url,
        "upstream_filename": None, "size": os.path.getsize(dest), "sha256": h256.hexdigest(),
        "sha512": h512.hexdigest(), "fetched_at": now_iso(), "fingerprint_key": {"git_commit": commit},
        "git_commit": commit, "git_branch": branch, "bundle_commit": bundle_commit,
        "matches_bundle": on_branch,
        "verification": [{"method": "commit-on-upstream-branch", "result": "pass", "commit": commit,
                          "branch": branch, "note": "built with git archive from the commit in the bundle's build.json"}
                         if on_branch else
                         {"method": "public-branch-head", "result": "pass", "commit": commit, "branch": branch,
                          "note": f"the bundle's commit {bundle_commit} is not in the public repo; this is the public "
                                  f"{branch} head at mirror time and is not proven to match the build"}],
    }


def _tern_source(pconf, entry, man, out_dir):
    """Source of the signed build: the upstream tag when it points at the commit the
    signed manifest names, else that very commit (which must be on the upstream branch)."""
    want = man["source_commit"]
    note = {"method": "commit-matches-signed-manifest", "result": "pass", "commit": want,
            "note": "the signed build manifest names this commit as the build's source"}
    try:
        src = build_source_archive(pconf["source"], entry.get("upstream_tag"), entry["version"], out_dir)
    except MirrorError as e:
        log(f"tag archive not usable ({e}); archiving the signed commit instead")
        src = None
    if src and src["git_commit"] == want:
        src["verification"].append(note)
        src["matches_bundle"] = True
        return src
    if src:
        log(f"tag {src['git_tag']} is {src['git_commit']}, signed manifest names {want}; archiving {want}")
        os.remove(os.path.join(out_dir, src["name"]))
    src = build_source_archive_commit(dict(pconf["source"], fallback_to_branch_head=False), want,
                                      f"{entry['version']}-{want[:12]}", out_dir)
    src["verification"].append(note)
    return src


def _extract_tern_shell_files(source_tarball, shell_specs):
    """Extract Tern's web shell files (index.html, bootstrap, manifest, icons) from the
    verified source archive. Each spec is either a repo-relative file path or a directory
    path ending with '/' (taking every regular file directly inside that directory)."""
    exact = [s for s in shell_specs if not s.endswith("/")]
    dirs = [s for s in shell_specs if s.endswith("/")]
    found_exact = {}
    found_dirs = {d: {} for d in dirs}
    with tarfile.open(source_tarball, "r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            raw = m.name[2:] if m.name.startswith("./") else m.name
            if "/" not in raw:
                continue
            rel = raw.split("/", 1)[1]
            if rel in exact:
                if rel in found_exact:
                    raise MirrorError(f"tern source archive lists {rel} twice")
                f = tf.extractfile(m)
                if f is None:
                    raise MirrorError(f"cannot read {rel} from tern source archive")
                found_exact[rel] = f.read()
                continue
            for d in dirs:
                if rel.startswith(d):
                    rest = rel[len(d):]
                    if not rest or "/" in rest:
                        continue
                    if rest in found_dirs[d]:
                        raise MirrorError(f"tern source archive lists {rel} twice")
                    f = tf.extractfile(m)
                    if f is None:
                        raise MirrorError(f"cannot read {rel} from tern source archive")
                    found_dirs[d][rest] = f.read()
    missing = [s for s in exact if s not in found_exact]
    if missing:
        raise MirrorError(f"tern source archive is missing web shell files: {missing}")
    empty_dirs = [d for d in dirs if not found_dirs[d]]
    if empty_dirs:
        raise MirrorError(f"tern source archive has no web shell files under: {empty_dirs}")
    out = {}
    for rel, data in found_exact.items():
        base = os.path.basename(rel)
        if base in out:
            raise MirrorError(f"duplicate web shell filename {base}")
        out[base] = data
    for d in dirs:
        for base, data in sorted(found_dirs[d].items()):
            if base in out:
                raise MirrorError(f"duplicate web shell filename {base}")
            out[base] = data
    return out


def build_tern_web_client(pconf, version, tern_man, source_tarball, out_dir):
    """Build byte-exact tern-web-<version>.tar.gz and SHA256SUMS.txt for offline
    `tern web serve --assets DIR`."""
    if not TERN_VERSION_RE.fullmatch(version or ""):
        raise MirrorError(f"bad tern version {version!r}")
    wc = pconf["web_client"]
    wtarget = wc["target"]
    base_url = f"{pconf['origin'].rstrip('/')}/web/{pconf['product']}/{version}"
    pkg_dir = f"tern-web-{version}"
    tar_name = f"{pkg_dir}.tar.gz"
    sums_name = "SHA256SUMS.txt"

    shell = _extract_tern_shell_files(source_tarball, wc["shell_files"])
    reserved = {"tern-build-manifest.txt", "tern-build-manifest.txt.sig", "pkg"}
    if any(k in reserved for k in shell):
        raise MirrorError(f"web shell file collides with reserved name: {sorted(reserved & set(shell))}")

    work = tempfile.mkdtemp(prefix="mirror-tern-web-")
    try:
        # entries maps relative path inside tern-web-<version>/ to (size, sha256, bytes_or_path)
        entries = {}
        entries["tern-build-manifest.txt"] = (
            len(tern_man["raw"]), hashlib.sha256(tern_man["raw"]).hexdigest(), tern_man["raw"])
        entries["tern-build-manifest.txt.sig"] = (
            len(tern_man["raw_sig"]), hashlib.sha256(tern_man["raw_sig"]).hexdigest(), tern_man["raw_sig"])
        for fn, data in shell.items():
            entries[fn] = (len(data), hashlib.sha256(data).hexdigest(), data)

        pkg_checks = []
        for fn in wc["pkg_files"]:
            signed = tern_man["files"].get(fn)
            if not signed or signed["target"] != wtarget:
                raise MirrorError(f"{fn} is not in the signed manifest for {wtarget}")
            url = check_url(f"{base_url}/{fn}")
            tmp_path = os.path.join(work, fn)
            log(f"downloading {fn} (tern web client)")
            info = download(url, tmp_path, signed["size"])
            if info["sha256"] != signed["sha256"] or info["size"] != signed["size"]:
                raise MirrorError(f"{fn}: sha256/size does not match signed manifest")
            entries[f"pkg/{fn}"] = (info["size"], info["sha256"], tmp_path)
            pkg_checks.append({"file": f"pkg/{fn}", "sha256": info["sha256"], "size": info["size"]})

        tar_path = os.path.join(out_dir, tar_name)
        with open(tar_path, "wb") as raw_f:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_f, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w") as tf:
                    for dname in (pkg_dir, f"{pkg_dir}/pkg"):
                        di = tarfile.TarInfo(dname)
                        di.type = tarfile.DIRTYPE
                        di.mode = 0o755
                        di.uid = di.gid = 0
                        di.uname = di.gname = ""
                        di.mtime = 0
                        tf.addfile(di)
                    for rel in sorted(entries):
                        size, _sha, payload = entries[rel]
                        ti = tarfile.TarInfo(f"{pkg_dir}/{rel}")
                        ti.mode = 0o644
                        ti.uid = ti.gid = 0
                        ti.uname = ti.gname = ""
                        ti.mtime = 0
                        ti.size = size
                        if isinstance(payload, bytes):
                            tf.addfile(ti, io.BytesIO(payload))
                        else:
                            with open(payload, "rb") as pf:
                                tf.addfile(ti, pf)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    h256, h512 = hashlib.sha256(), hashlib.sha512()
    with open(tar_path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h256.update(b)
            h512.update(b)
    tar_sha256 = h256.hexdigest()
    tar_sha512 = h512.hexdigest()
    tar_size = os.path.getsize(tar_path)

    sums_lines = [f"{tar_sha256}  {tar_name}"]
    for rel in sorted(entries):
        sums_lines.append(f"{entries[rel][1]}  {pkg_dir}/{rel}")
    sums_bytes = ("\n".join(sums_lines) + "\n").encode("utf-8")
    sums_path = os.path.join(out_dir, sums_name)
    with open(sums_path, "wb") as f:
        f.write(sums_bytes)

    fetched = now_iso()
    web_asset = {
        "key": "web-client", "name": tar_name, "platform": "web", "arch": "wasm32",
        "kind": "web-client", "version": version, "upstream_url": f"{base_url}/",
        "size": tar_size, "sha256": tar_sha256, "sha512": tar_sha512,
        "fetched_at": fetched, "fingerprint_key": {"sha256": tar_sha256},
        "tern_target": wtarget, "tern_kind": "web-client",
        "contents": {f"{pkg_dir}/{rel}": {"size": entries[rel][0], "sha256": entries[rel][1]}
                     for rel in sorted(entries)},
        "verification": [
            {"method": "signed-build-manifest", "result": "pass", "source": tern_man["url"],
             "key_spki_sha256": tern_man["key_spki_sha256"], "pkg_files": pkg_checks},
            {"method": "commit-matches-signed-manifest", "result": "pass",
             "commit": tern_man["source_commit"],
             "note": "shell files extracted from the source archive matching the signed manifest commit"},
        ],
    }
    sums_asset = {
        "key": "web-client-checksums", "name": sums_name, "platform": "web", "arch": "wasm32",
        "kind": "web-client-checksums", "version": version, "upstream_url": f"{base_url}/",
        "size": len(sums_bytes), "sha256": hashlib.sha256(sums_bytes).hexdigest(),
        "sha512": hashlib.sha512(sums_bytes).hexdigest(), "fetched_at": fetched,
        "verification": [{"method": "signed-build-manifest", "result": "pass",
                          "note": "SHA-256 sums for the verified tern-web tarball and every file inside it"}],
    }
    return [web_asset, sums_asset]


def _backfill_tern_web(a, plan, entry, pconf):
    repo, tag = plan["repo"], entry["tag"]
    version = entry["version"]
    d = os.path.join(a.work, tag + "-backfill-web")
    os.makedirs(d, exist_ok=True)
    gh(["release", "download", tag, "-R", repo, "-p", "manifest.json", "-p", "SHA256SUMS", "-D", d, "--clobber"])
    with open(os.path.join(d, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    if any(x.get("kind") == "web-client" for x in manifest["assets"]):
        log(f"{tag} already has a web client bundle")
        return 0
    if manifest.get("upstream_version") != version:
        raise MirrorError(f"{tag}: manifest version is {manifest.get('upstream_version')!r}, not {version!r}")
    tern_man = fetch_tern_manifest(pconf, version)
    if tern_man["sha256"] != entry["tern_manifest"]["sha256"]:
        raise MirrorError(f"{tag}: signed manifest changed since the plan; run again")
    prev_sm = next((x for x in manifest["assets"] if x.get("kind") == "signed-manifest"), None)
    if prev_sm and prev_sm.get("sha256") != tern_man["sha256"]:
        raise MirrorError(f"{tag}: upstream signed manifest differs from the one originally mirrored")
    src_rec = next((x for x in manifest["assets"] if x.get("kind") == "source"), None)
    src_tmp = tempfile.mkdtemp(prefix="mirror-tern-web-src-")
    try:
        if src_rec:
            gh(["release", "download", tag, "-R", repo, "-p", src_rec["name"], "-D", src_tmp, "--clobber"])
            src_path = os.path.join(src_tmp, src_rec["name"])
            h = hashlib.sha256()
            with open(src_path, "rb") as f:
                for b in iter(lambda: f.read(1 << 20), b""):
                    h.update(b)
            if h.hexdigest() != src_rec["sha256"]:
                raise MirrorError(f"{tag}: downloaded {src_rec['name']} does not match manifest.json sha256")
        else:
            src_built = _tern_source(pconf, entry, tern_man, src_tmp)
            src_path = os.path.join(src_tmp, src_built["name"])
        added = build_tern_web_client(pconf, version, tern_man, src_path, d)
    finally:
        shutil.rmtree(src_tmp, ignore_errors=True)
    manifest["assets"].extend(added)
    manifest["web_client_added_at"] = now_iso()
    with open(os.path.join(d, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    with open(os.path.join(d, "SHA256SUMS"), "a", encoding="utf-8") as f:
        for item in added:
            f.write(f"{item['sha256']}  {item['name']}\n")
    if a.dry_run:
        log(f"dry run: would add {[x['name'] for x in added]} to {tag} (artifacts in {d})")
        return 0
    for item in added:
        gh(["release", "upload", tag, "-R", repo, os.path.join(d, item["name"])])
    gh(["release", "upload", tag, "-R", repo, "--clobber",
        os.path.join(d, "SHA256SUMS"), os.path.join(d, "manifest.json")])
    log(f"added {[x['name'] for x in added]} to {tag}")
    return 0


def _backfill_source(a, plan, entry, pconf):
    repo, tag = plan["repo"], entry["tag"]
    d = os.path.join(a.work, tag + "-backfill")
    os.makedirs(d, exist_ok=True)
    gh(["release", "download", tag, "-R", repo, "-p", "manifest.json", "-p", "SHA256SUMS", "-D", d, "--clobber"])
    with open(os.path.join(d, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    if any(x.get("kind") == "source" for x in manifest["assets"]):
        log(f"{tag} already has a source archive")
        return 0
    if pconf["source"].get("mode") == "commit":
        if not manifest.get("upstream_revision"):
            raise MirrorError(f"{tag}: manifest has no upstream_revision for the source archive")
        src = build_source_archive_commit(pconf["source"], manifest["upstream_revision"],
                                          manifest.get("upstream_build_label") or manifest["upstream_revision"][:12], d)
    else:
        src = build_source_archive(pconf["source"], manifest.get("upstream_tag") or entry.get("upstream_tag"),
                                   manifest.get("upstream_version"), d)
    manifest["assets"].append(src)
    manifest["source_added_at"] = now_iso()
    with open(os.path.join(d, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    with open(os.path.join(d, "SHA256SUMS"), "a", encoding="utf-8") as f:
        f.write(f"{src['sha256']}  {src['name']}\n")
    if a.dry_run:
        log(f"dry run: would add {src['name']} to {tag}")
        return 0
    gh(["release", "upload", tag, "-R", repo, os.path.join(d, src["name"])])
    gh(["release", "upload", tag, "-R", repo, "--clobber",
        os.path.join(d, "SHA256SUMS"), os.path.join(d, "manifest.json")])
    log(f"added {src['name']} to {tag}")
    return 0


def _signer_identity(x, rec):
    if x["platform"] == "darwin":
        return ("apple_team_id", rec.get("team_id"))
    if x["platform"] == "win32":
        return ("windows_signer_subject", rec.get("subject"))
    return (None, None)


def cmd_publish(a):
    load_config(a.config)
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    pname = a.product
    entry = plan["products"][pname]
    pconf = CONFIG["products"][pname]
    if entry.get("status") == "backfill-source":
        return _backfill_source(a, plan, entry, pconf)
    if entry.get("status") == "backfill-web":
        return _backfill_tern_web(a, plan, entry, pconf)
    if entry.get("status") != "publish":
        log(f"{pname}: nothing to publish ({entry.get('status')})")
        return 0
    if pconf.get("redistribution") == "proprietary" and not pconf.get("allow_public_redistribution"):
        if not repo_is_private(plan["repo"]):
            raise MirrorError(f"{pname}: repo became public; refusing to publish proprietary builds")
    platform_results = {}
    for path in a.verified or []:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                v = json.load(f)
            platform_results.update({(v["platform"], k): r
                                     for k, r in v["results"].get(pname, {}).items()})
    out_dir = os.path.join(a.work, entry["tag"])
    os.makedirs(out_dir, exist_ok=True)
    pins = dict(entry.get("previous_pins") or {})
    explicit = {k: v for k, v in (pconf.get("pins") or {}).items() if v}
    manifest_assets = []
    problems = []
    gpg_cache = {}
    tern_man = None
    if pconf.get("resolver") == "tern":
        tern_man = fetch_tern_manifest(pconf, entry["version"])
        if tern_man["sha256"] != entry["tern_manifest"]["sha256"]:
            raise MirrorError(f"{pname}: signed manifest changed since the plan; run again")
        for fn, data, kind in (("tern-build-manifest.txt", tern_man["raw"], "signed-manifest"),
                               ("tern-build-manifest.txt.sig", tern_man["raw_sig"], "signed-manifest-signature")):
            with open(os.path.join(out_dir, fn), "wb") as f:
                f.write(data)
            manifest_assets.append({
                "key": kind, "name": fn, "platform": "any", "arch": "any", "kind": kind,
                "version": entry["version"], "upstream_url": tern_man["url"] + (".sig" if fn.endswith(".sig") else ""),
                "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                "sha512": hashlib.sha512(data).hexdigest(), "fetched_at": now_iso(),
                "verification": [{"method": "rsa-sha256-signature-with-pinned-key", "result": "pass",
                                  "key_spki_sha256": tern_man["key_spki_sha256"]}]})
    for x in entry["assets"]:
        dest = os.path.join(out_dir, x["name"])
        checks = []
        log(f"downloading {x['name']}")
        info = download(asset_url(pconf, entry, x), dest, x["expect"].get("size"))
        exp = x["expect"]
        if exp.get("size") is not None:
            checks.append({"method": "size-vs-vendor", "result": "pass", "source": exp.get("source")})
        if exp.get("sha256"):
            ok = info["sha256"] == exp["sha256"]
            checks.append({"method": "sha256-vs-vendor", "result": "pass" if ok else "fail",
                           "source": exp.get("source")})
        if tern_man is not None:
            signed = tern_man["files"].get(x["name"])
            ok = bool(signed) and signed["sha256"] == info["sha256"] and signed["size"] == info["size"] \
                and signed["target"] == x.get("tern_target")
            checks.append({"method": "signed-build-manifest", "result": "pass" if ok else "fail",
                           "source": tern_man["url"], "key_spki_sha256": tern_man["key_spki_sha256"]})
        if exp.get("sha512_b64"):
            ok = info["sha512_b64"] == exp["sha512_b64"]
            checks.append({"method": "sha512-vs-electron-updater-feed", "result": "pass" if ok else "fail",
                           "source": exp.get("source")})
        if exp.get("md5_b64"):
            ok = info["md5_b64"] == exp["md5_b64"]
            checks.append({"method": "md5-vs-cdn-content-md5", "result": "pass" if ok else "fail",
                           "weak": True})
        if x.get("sig_url"):
            kfp = x["gpg_key_fingerprint"]
            if x["gpg_key_url"] not in gpg_cache:
                gpg_cache[x["gpg_key_url"]] = GPG(get_bytes(x["gpg_key_url"], 1024 * 1024), kfp)
            sig = dest + ".sig"
            download(x["sig_url"], sig)
            ok = gpg_cache[x["gpg_key_url"]].detached(sig, dest)
            checks.append({"method": "gpg-detached-signature", "result": "pass" if ok else "fail",
                           "key_fingerprint": kfp})
            os.replace(sig, os.path.join(out_dir, x["name"] + ".sig"))
        if x.get("berry_build") is not None:
            bundle = inspect_berry_bundle(dest)
            x["bundle"] = bundle
            ok = bundle["build"] == x["berry_build"]
            checks.append({"method": "bundle-build-matches-feed", "result": "pass" if ok else "fail",
                           "build": bundle["build"], "revision": bundle["revision"]})
            ok = bundle["repository_origin"].rstrip("/") == pconf["origin"].rstrip("/")
            checks.append({"method": "bundle-repository-origin", "result": "pass" if ok else "fail",
                           "origin": bundle["repository_origin"]})
            want = explicit.get("berry_tuf_root_sha256") or pins.get("berry_tuf_root_sha256")
            got = bundle["tuf_root_sha256"]
            if want and want != got and not a.accept_signer_change:
                checks.append({"method": "tuf-root-pin", "result": "fail", "expected": want, "got": got})
            else:
                checks.append({"method": "tuf-root-pin", "result": "pass" if want else "first-seen", "value": got})
                pins["berry_tuf_root_sha256"] = got
        if x["platform"] in ("darwin", "win32") and x.get("platform_verify", True):
            rec = platform_results.get((x["platform"], x["key"]))
            if not rec:
                checks.append({"method": "platform-signature", "result": "missing"})
            else:
                same = rec.get("sha256") == info["sha256"]
                checks.append({"method": "platform-verified-same-bytes",
                               "result": "pass" if same else "fail"})
                vrec = {k: v for k, v in rec.items() if not k.endswith("_output")}
                checks.append({"method": "apple-codesign+notarization" if x["platform"] == "darwin"
                               else "authenticode", "result": "pass" if rec.get("ok") else "fail",
                               "details": vrec})
                pk, pv = _signer_identity(x, rec)
                if pk and pv:
                    want = explicit.get(pk) or pins.get(pk)
                    if want and want != pv and not a.accept_signer_change:
                        checks.append({"method": "signer-pin", "result": "fail",
                                       "expected": want, "got": pv})
                    else:
                        checks.append({"method": "signer-pin", "result": "pass" if want else "first-seen",
                                       "value": pv})
                        pins[pk] = pv
                if x["version"] is None:
                    x["version"] = rec.get("bundle_version") or rec.get("package_version")
                if rec.get("sparkle_public_key") and exp.get("sparkle_ed_signature"):
                    key = rec["sparkle_public_key"]
                    want = explicit.get("sparkle_ed_public_key") or pins.get("sparkle_ed_public_key")
                    if want and want != key and not a.accept_signer_change:
                        checks.append({"method": "sparkle-key-pin", "result": "fail"})
                    else:
                        pins["sparkle_ed_public_key"] = key
                    ok = ed25519_verify.verify_file(base64.b64decode(key),
                                                    base64.b64decode(exp["sparkle_ed_signature"]), dest)
                    checks.append({"method": "sparkle-eddsa-signature", "result": "pass" if ok else "fail"})
        if x["platform"] == "linux" and x["kind"] == "deb" and x["version"] is None:
            rc, out = _run(["dpkg-deb", "-f", dest, "Version"])
            if rc == 0:
                x["version"] = out.strip()
        if x["platform"] == "linux" and x["kind"] == "rpm" and x["version"] is None:
            rc, out = _run(["rpm", "-qp", "--nosignature", "--qf", "%{VERSION}", dest])
            if rc == 0:
                x["version"] = out.strip()
        failed = [c for c in checks if c["result"] in ("fail", "missing")]
        strong = [c for c in checks if c["result"] == "pass" and not c.get("weak")
                  and c["method"] not in ("size-vs-vendor", "signer-pin", "platform-verified-same-bytes",
                                          "bundle-build-matches-feed", "bundle-repository-origin", "tuf-root-pin")]
        if failed:
            problems.append(f"{x['key']}: {[c['method'] for c in failed]}")
        elif not strong:
            if x["kind"] in pconf.get("allow_unverified_kinds", []):
                checks.append({"method": "none-available", "result": "unverified",
                               "note": "vendor publishes no checksum or signature for this file"})
            else:
                problems.append(f"{x['key']}: no vendor checksum or signature check passed")
        manifest_assets.append({
            "key": x["key"], "name": x["name"], "platform": x["platform"], "arch": x["arch"],
            "kind": x["kind"], "version": x["version"], "upstream_url": x["url"],
            "upstream_final_url": info["final_url"], "upstream_filename": x["upstream_filename"],
            "size": info["size"], "sha256": info["sha256"], "sha512": info["sha512"],
            "fetched_at": now_iso(), "fingerprint_key": x["fingerprint_key"],
            "upstream_fingerprint": x.get("fingerprint"), "verification": checks,
            **{k: x[k] for k in ("upstream_tag", "appinstaller_version", "sparkle_build",
                                 "api_endpoint", "berry_build", "bundle", "tern_target", "tern_kind") if k in x},
        })
    for g in gpg_cache.values():
        g.close()
    if problems:
        for pr in problems:
            log(f"FAIL {pname}: {pr}")
        raise MirrorError(f"{pname}: verification failed; nothing published")

    upstream_revision = None
    build_label = None
    revs = {}
    for x in entry["assets"]:
        if x.get("bundle"):
            revs.setdefault(x["bundle"]["build"], set()).add(x["bundle"]["revision"])
    if revs:
        if any(len(v) != 1 for v in revs.values()):
            raise MirrorError(f"{pname}: one build maps to several source revisions: {revs}")
        newest = max(revs)
        upstream_revision, build_label = next(iter(revs[newest])), str(newest)
    if tern_man is not None:
        upstream_revision, build_label = tern_man["source_commit"], entry["version"]
    source_unavailable = None
    if tern_man is not None:
        src = _tern_source(pconf, entry, tern_man, out_dir)
        manifest_assets.append(src)
        if pconf.get("web_client"):
            manifest_assets.extend(build_tern_web_client(
                pconf, entry["version"], tern_man, os.path.join(out_dir, src["name"]), out_dir))
    elif pconf.get("source"):
        if pconf["source"].get("mode") == "commit":
            if not upstream_revision:
                raise MirrorError(f"{pname}: no source revision found in the bundles")
            try:
                src = build_source_archive_commit(pconf["source"], upstream_revision, build_label, out_dir)
            except MirrorError as e:
                if not (pconf["source"].get("when_unavailable") and source_repo_missing(pconf["source"])):
                    raise
                log(f"{pname}: source repo {pconf['source']['github_repo']} is not readable ({e}); "
                    "publishing without a source archive")
                src = None
                source_unavailable = source_unavailable_record(pconf["source"], "upstream source repo not found")
        else:
            src = build_source_archive(pconf["source"], entry.get("upstream_tag"), entry.get("version"), out_dir)
        if src:
            manifest_assets.append(src)

    run_url = None
    if os.environ.get("GITHUB_RUN_ID"):
        run_url = (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
                   f"{os.environ.get('GITHUB_REPOSITORY')}/actions/runs/{os.environ['GITHUB_RUN_ID']}")
    manifest = {
        "schema": 1, "product": pname, "display_name": entry["display_name"],
        "tag": entry["tag"], "upstream_version": entry["version"],
        "upstream_tag": entry.get("upstream_tag"), "license": pconf.get("license"),
        **({"upstream_revision": upstream_revision, "upstream_build_label": build_label} if upstream_revision else {}),
        "created_at": now_iso(), "workflow_run": run_url, "previous_tag": entry.get("previous_tag"),
        "changed_keys": entry.get("changed_keys"), "pins": pins, "assets": manifest_assets,
        **({"source_unavailable": source_unavailable} if source_unavailable else {}),
    }
    files = sorted(os.listdir(out_dir))
    with open(os.path.join(out_dir, "SHA256SUMS"), "w", encoding="utf-8") as f:
        for fn in files:
            h = hashlib.sha256()
            with open(os.path.join(out_dir, fn), "rb") as g:
                for b in iter(lambda: g.read(1 << 20), b""):
                    h.update(b)
            f.write(f"{h.hexdigest()}  {fn}\n")
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    notes = [f"Mirror of **{entry['display_name']}** {entry['version']}, fetched from the vendor's own "
             f"download hosts on {manifest['created_at']}.", "",
             f"License: {pconf.get('license')}", "",
             "| file | platform | version | sha256 | checks |", "|---|---|---|---|---|"]
    for m in manifest_assets:
        ok = ", ".join(c["method"] for c in m["verification"] if c["result"] == "pass")
        notes.append(f"| `{m['name']}` | {m['platform']}-{m['arch']} | {m['version'] or ''} | "
                     f"`{m['sha256'][:16]}…` | {ok or 'none available'} |")
    if source_unavailable:
        su = source_unavailable
        line = (f"No source archive: the upstream repo `{su['github_repo']}` could not be read when this "
                "release was made.")
        if su.get("last_public_source_release"):
            line += (f" The last public source mirrored here is in `{su['last_public_source_release']}`"
                     + (f" (commit `{su['last_public_commit'][:12]}`)" if su.get("last_public_commit") else "")
                     + "; it is not proven to match this build.")
        notes += ["", line]
    notes += ["", "Full hashes are in `SHA256SUMS`; sources, hashes and signature results in `manifest.json`."]
    notes.append(f"{VERSION_MARKER}{entry['version']} -->")
    if run_url:
        notes.append(f"Built by {run_url}")
    notes_path = os.path.join(a.work, f"{entry['tag']}-notes.md")
    with open(notes_path, "w", encoding="utf-8") as f:
        f.write("\n".join(notes) + "\n")
    if a.dry_run:
        log(f"dry run: would publish {entry['tag']} with {len(files) + 2} files from {out_dir}")
        return 0
    repo = plan["repo"]
    tag = entry["tag"]
    title = f"{entry['display_name']} {entry['version']} ({plan['date']})"
    gh(["release", "create", tag, "-R", repo, "--draft", "--title", title, "--notes-file", notes_path,
        "--target", os.environ.get("GITHUB_SHA", "main")])
    try:
        for fn in files + ["SHA256SUMS", "manifest.json"]:
            gh(["release", "upload", tag, "-R", repo, os.path.join(out_dir, fn)])
        gh(["release", "edit", tag, "-R", repo, "--draft=false", "--latest=false"])
    except MirrorError:
        gh(["release", "delete", tag, "-R", repo, "--yes", "--cleanup-tag"], check=False)
        raise
    log(f"published {tag}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=os.path.join(HERE, "config.json"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--repo", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--products", default="")
    p.add_argument("--force", action="store_true")
    p = sub.add_parser("verify-platform")
    p.add_argument("--plan", required=True)
    p.add_argument("--platform", required=True, choices=["darwin", "win32"])
    p.add_argument("--work", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("publish")
    p.add_argument("--plan", required=True)
    p.add_argument("--product", required=True)
    p.add_argument("--verified", nargs="*")
    p.add_argument("--work", required=True)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--accept-signer-change", action="store_true")
    a = ap.parse_args(argv)
    try:
        return {"plan": cmd_plan, "verify-platform": cmd_verify_platform, "publish": cmd_publish}[a.cmd](a)
    except (MirrorError, urllib.error.URLError, OSError, ValueError) as e:
        log(f"ERROR: {type(e).__name__}: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
