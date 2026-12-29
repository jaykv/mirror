"""Offline tests: python3 -I tests/test_mirror.py  (needs gpg and openssl on PATH)."""

import base64
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mirror"))
import ed25519_verify  # noqa: E402
import mirror  # noqa: E402

mirror.load_config(os.path.join(ROOT, "mirror", "config.json"))


class Ed25519(unittest.TestCase):
    def test_openssl_roundtrip(self):
        d = tempfile.mkdtemp()
        try:
            k, pub, msg, sig = (os.path.join(d, x) for x in ("k.pem", "pub.der", "msg", "sig"))
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", k], check=True,
                           capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", k, "-pubout", "-outform", "DER", "-out", pub],
                           check=True)
            with open(msg, "wb") as f:
                f.write(os.urandom(3_000_000))
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", k, "-rawin", "-in", msg,
                            "-out", sig], check=True)
            pk = open(pub, "rb").read()[-32:]
            s = open(sig, "rb").read()
            self.assertTrue(ed25519_verify.verify_file(pk, s, msg))
            bad = bytearray(s)
            bad[40] ^= 1
            self.assertFalse(ed25519_verify.verify_file(pk, bytes(bad), msg))
            with open(msg, "ab") as f:
                f.write(b"!")
            self.assertFalse(ed25519_verify.verify_file(pk, s, msg))
        finally:
            shutil.rmtree(d)


class Urls(unittest.TestCase):
    def test_allowlist(self):
        mirror.check_url("https://downloads.claude.ai/releases/x.dmg")
        for bad in ("http://downloads.claude.ai/x", "https://evil.example/x",
                    "https://user:pw@downloads.claude.ai/x", "https://downloads.claude.ai:8443/x",
                    "https://downloads.claude.ai.evil.example/x"):
            with self.assertRaises(mirror.MirrorError):
                mirror.check_url(bad)

    def test_redirect_offlist_rejected(self):
        h = mirror._Redirects()
        with self.assertRaises(mirror.MirrorError):
            h.redirect_request(None, None, 302, "", {}, "https://evil.example/payload.dmg")

    def test_safe_name(self):
        self.assertEqual(mirror.safe_name("ChatGPT%20(Beta)-x.zip"), "ChatGPT-Beta-x.zip")
        with self.assertRaises(mirror.MirrorError):
            mirror.safe_name("..")


class DebVersion(unittest.TestCase):
    def test_cmp(self):
        c = mirror.deb_version_cmp
        self.assertEqual(c("1.0", "1.0"), 0)
        self.assertEqual(c("1.10", "1.9"), 1)
        self.assertEqual(c("1.0~rc1", "1.0"), -1)
        self.assertEqual(c("1:0.1", "2.0"), 1)
        self.assertEqual(c("19.28495.1-1", "19.28495.0-9"), 1)


def _fake_net(table):
    def get_bytes(url, limit=mirror.MAX_TEXT_BYTES):
        mirror.check_url(url)
        if url not in table:
            raise mirror.MirrorError(f"404 {url}")
        return table[url]

    def head(url):
        return {"final_url": url, "etag": '"e1"', "last_modified": "x", "content_length": "10",
                "content_md5": None}
    return get_bytes, head


class Apt(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        os.chmod(self.home, 0o700)
        g = ["gpg", "--homedir", self.home, "--batch"]
        subprocess.run(g + ["--passphrase", "", "--quick-gen-key", "test <t@example.invalid>",
                            "ed25519", "sign", "never"], check=True, capture_output=True)
        out = subprocess.run(g + ["--with-colons", "--list-keys"], capture_output=True, text=True).stdout
        self.fpr = [l.split(":")[9] for l in out.splitlines() if l.startswith("fpr:")][0]
        self.key = subprocess.run(g + ["--armor", "--export"], capture_output=True).stdout
        self.g = g

    def tearDown(self):
        shutil.rmtree(self.home)

    def _repo(self, tamper=False):
        base = "https://downloads.claude.ai/claude-desktop/apt/stable"
        pk = {}
        for arch in ("amd64", "arm64"):
            pk[arch] = (f"Package: claude-desktop\nVersion: 1.0.0\nArchitecture: {arch}\n"
                        f"Filename: pool/main/c/claude-desktop/claude-desktop_1.0.0_{arch}.deb\n"
                        f"Size: 10\nSHA256: {'a' * 64}\n\n"
                        f"Package: claude-desktop\nVersion: 1.2.0\nArchitecture: {arch}\n"
                        f"Filename: pool/main/c/claude-desktop/claude-desktop_1.2.0_{arch}.deb\n"
                        f"Size: 20\nSHA256: {'b' * 64}\n").encode()
        rel = "Origin: test\nSuite: stable\nSHA256:\n" + "".join(
            f" {hashlib.sha256(v).hexdigest()} {len(v)} main/binary-{a}/Packages\n" for a, v in pk.items())
        signed = subprocess.run(self.g + ["--clearsign", "--output", "-"], input=rel.encode(),
                                capture_output=True, check=True).stdout
        if tamper:
            signed = signed.replace(b"Origin: test", b"Origin: evil")
        t = {"https://downloads.claude.ai/claude-desktop/key.asc": self.key,
             f"{base}/dists/stable/InRelease": signed}
        for a, v in pk.items():
            t[f"{base}/dists/stable/main/binary-{a}/Packages"] = v
        return t

    def _conf(self):
        c = dict(mirror.CONFIG["products"]["claude-desktop"]["apt"])
        c["key_fingerprint"] = self.fpr
        return c

    def test_good_repo_picks_newest(self):
        gb, hd = _fake_net(self._repo())
        with mock.patch.object(mirror, "get_bytes", gb), mock.patch.object(mirror, "head", hd):
            out = mirror.resolve_apt(self._conf())
        self.assertEqual([a["version"] for a in out], ["1.2.0", "1.2.0"])
        self.assertEqual(out[0]["expect"]["sha256"], "b" * 64)
        self.assertEqual(out[0]["expect"]["size"], 20)

    def test_tampered_inrelease_fails(self):
        gb, hd = _fake_net(self._repo(tamper=True))
        with mock.patch.object(mirror, "get_bytes", gb), self.assertRaises(mirror.MirrorError):
            mirror.resolve_apt(self._conf())

    def test_wrong_pinned_key_fails(self):
        gb, hd = _fake_net(self._repo())
        c = self._conf()
        c["key_fingerprint"] = "31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE"
        with mock.patch.object(mirror, "get_bytes", gb), self.assertRaises(mirror.MirrorError):
            mirror.resolve_apt(c)


class Hermes(unittest.TestCase):
    def test_index(self):
        base = "https://hermes-assets.nousresearch.com/releases"
        html = (b'<a href="https://hermes-assets.nousresearch.com/releases/tag/rc.1-v1.0.6/'
                b'HermesBundled-1.0.6-mac-arm64.dmg">mac</a>'
                b'<a href="https://hermes-assets.nousresearch.com/releases/tag/rc.1-v1.0.6/'
                b'HermesBundled-1.0.6-win-x64.msixbundle">win</a>'
                b'<a href="https://evil.example/releases/tag/x/HermesBundled-6.6.6-mac-arm64.dmg">bad</a>'
                b'<a href="https://github.com/NousResearch/hermes-agent/releases/tag/v1.0.6">gh</a>')
        yml = (b"version: 1.0.6\nfiles:\n  - url: ../../tag/rc.1-v1.0.6/HermesBundled-1.0.6-mac-arm64.zip\n"
               b"    sha512: " + base64.b64encode(b"z" * 64) + b"\n    size: 5\n")
        t = {f"{base}/stable/index.html": html, f"{base}/darwin/stable/stable-mac.yml": yml,
             f"{base}/win32/stable/stable.appinstaller":
             b'<AppInstaller xmlns="x" Version="1.0.6.0" Uri="y"></AppInstaller>'}
        gb, hd = _fake_net(t)
        with mock.patch.object(mirror, "get_bytes", gb), mock.patch.object(mirror, "head", hd):
            r = mirror.resolve_hermes(mirror.CONFIG["products"]["hermes"])
        keys = sorted(a["key"] for a in r["assets"])
        self.assertEqual(keys, ["darwin-arm64-dmg", "darwin-arm64-zip", "win32-x64-msixbundle"])
        z = [a for a in r["assets"] if a["kind"] == "zip"][0]
        self.assertEqual(z["expect"]["size"], 5)
        self.assertEqual(r["upstream_tag"], "rc.1-v1.0.6")
        w = [a for a in r["assets"] if a["platform"] == "win32"][0]
        self.assertEqual(w["appinstaller_version"], "1.0.6.0")


class Codex(unittest.TestCase):
    def test_appcast(self):
        p = mirror.CONFIG["products"]["codex-desktop"]
        xml = b"""<?xml version="1.0"?><rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle"><channel>
<item><title>a</title><sparkle:version>100</sparkle:version><sparkle:shortVersionString>26.1.1</sparkle:shortVersionString>
<sparkle:hardwareRequirements>arm64</sparkle:hardwareRequirements>
<enclosure url="https://persistent.oaistatic.com/codex-app-prod/ChatGPT-darwin-arm64-26.1.1.zip" length="11" sparkle:edSignature="c2ln"/></item>
<item><title>b</title><sparkle:version>200</sparkle:version><sparkle:shortVersionString>26.2.2</sparkle:shortVersionString>
<enclosure url="https://persistent.oaistatic.com/codex-app-prod/ChatGPT-darwin-arm64-26.2.2.zip" length="22" sparkle:edSignature="c2ln"/></item>
</channel></rss>"""
        gb, hd = _fake_net({p["appcast_url"]: xml})
        with mock.patch.object(mirror, "get_bytes", gb), mock.patch.object(mirror, "head", hd):
            r = mirror.resolve_codex(p)
        self.assertEqual(r["version"], "26.2.2")
        z = r["assets"][0]
        self.assertEqual(z["expect"]["size"], 22)
        self.assertEqual(len([a for a in r["assets"] if a["latest_url"]]), len(p["latest_files"]))
        self.assertEqual(len({a["name"] for a in r["assets"]}), len(r["assets"]))


class Berry(unittest.TestCase):
    P = None

    def setUp(self):
        self.P = mirror.CONFIG["products"]["berry"]

    def _net(self, builds, digest="ab" * 32, host="pkg.strawberry.ai"):
        def gbf(url, limit=mirror.MAX_TEXT_BYTES):
            mirror.check_url(url)
            t = url.split("target=", 1)[1]
            return (digest + "\n").encode(), mirror.check_url(
                f"https://{host}/v1/packages/cli/{builds[t]}/{t}/files/berry.tar.gz.sha256")
        return gbf

    def test_resolve_same_build(self):
        b = {t: "10642" for t in self.P["targets"]}
        with mock.patch.object(mirror, "get_bytes_final", self._net(b)):
            r = mirror.resolve_berry(self.P)
        self.assertEqual(r["version"], "10642")
        x = [a for a in r["assets"] if a["key"] == "linux-x64-tar.gz"][0]
        self.assertEqual(x["url"], "https://pkg.strawberry.ai/v1/packages/cli/10642/linux-x64/files/berry.tar.gz")
        self.assertEqual(x["name"], "berry-10642-linux-x64.tar.gz")
        self.assertEqual(x["expect"]["sha256"], "ab" * 32)
        self.assertFalse(x["platform_verify"])
        self.assertEqual(x["fingerprint_key"], {"url": x["url"]})

    def test_resolve_mixed_builds(self):
        b = {"linux-x64": "11", "darwin-arm64": "9", "win32-x64": "11"}
        with mock.patch.object(mirror, "get_bytes_final", self._net(b)):
            r = mirror.resolve_berry(self.P)
        self.assertEqual(r["version"], "darwin-arm64 9, linux-x64 11, win32-x64 11")

    def test_resolve_rejects_bad_redirect_or_digest(self):
        b = {t: "1" for t in self.P["targets"]}
        with mock.patch.object(mirror, "get_bytes_final", self._net(b, digest="nothex")), \
                self.assertRaises(mirror.MirrorError):
            mirror.resolve_berry(self.P)

        def other_path(url, limit=0):
            return b"ab" * 32, "https://pkg.strawberry.ai/v1/packages/evil/1/linux-x64/files/berry.tar.gz.sha256"
        with mock.patch.object(mirror, "get_bytes_final", other_path), self.assertRaises(mirror.MirrorError):
            mirror.resolve_berry(self.P)

    def _bundle(self, d, files):
        import io
        import json as _j
        import tarfile
        path = os.path.join(d, "b.tar.gz")
        with tarfile.open(path, "w:gz") as tf:
            for name, obj in files:
                data = _j.dumps(obj).encode() if not isinstance(obj, bytes) else obj
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
        return path

    def test_inspect_bundle(self):
        d = tempfile.mkdtemp()
        try:
            rev = "c" * 40
            path = self._bundle(d, [("./node", b"x" * 10), ("./build.json", {"revision": rev, "build": 10642}),
                                    ("./repository.json", {"origin": "https://pkg.strawberry.ai",
                                                           "root": {"signed": {"version": 1}}})])
            r = mirror.inspect_berry_bundle(path)
            self.assertEqual((r["revision"], r["build"]), (rev, 10642))
            self.assertEqual(r["repository_origin"], "https://pkg.strawberry.ai")
            self.assertEqual(len(r["tuf_root_sha256"]), 64)
            bad = self._bundle(d, [("./build.json", {"revision": "x", "build": 1}),
                                   ("./repository.json", {"origin": "o", "root": {}})])
            with self.assertRaises(mirror.MirrorError):
                mirror.inspect_berry_bundle(bad)
            missing = self._bundle(d, [("./build.json", {"revision": rev, "build": 1})])
            with self.assertRaises(mirror.MirrorError):
                mirror.inspect_berry_bundle(missing)
        finally:
            shutil.rmtree(d)


class TagNames(unittest.TestCase):
    def test_next_tag(self):
        rels = [{"tag_name": "hermes-261217"}, {"tag_name": "hermes-261217-2"}]
        self.assertEqual(mirror.next_tag("hermes", rels, "261217"), "hermes-261217-3")
        self.assertEqual(mirror.next_tag("claude-desktop", rels, "261217"), "claude-desktop-261217")
        self.assertTrue(mirror.tag_re("hermes").match("hermes-261217-2"))
        self.assertFalse(mirror.tag_re("hermes").match("hermes-evil-261217"))


class VersionGate(unittest.TestCase):
    def test_captured_versions(self):
        rels = [
            {"tag_name": "hermes-261217", "draft": False, "body": "x\n<!-- mirror-upstream-version: 1.0.7 -->\n"},
            {"tag_name": "hermes-261218", "draft": True, "body": "<!-- mirror-upstream-version: 9.9.9 -->"},
            {"tag_name": "other-261217", "draft": False, "body": "<!-- mirror-upstream-version: 2.0.0 -->"},
        ]
        got = mirror.captured_versions("hermes", rels, {"upstream_version": "1.0.6"})
        self.assertEqual(got, {"1.0.6", "1.0.7"})

    def test_source_tag_mapping(self):
        import json as _j
        import re
        cfg = _j.load(open(os.path.join(os.path.dirname(__file__), "..", "mirror", "config.json")))
        pat = cfg["products"]["hermes"]["source"]["tag_pattern"]
        self.assertEqual(re.fullmatch(pat, "rc.1-v1.0.6").group(1), "v1.0.6")
        self.assertEqual(re.fullmatch(pat, "v2.3.4").group(1), "v2.3.4")
        self.assertIsNone(re.fullmatch(pat, "v1.0.6;rm -rf"))


class Tern(unittest.TestCase):
    """Signed build manifests, checked as Tern's installers check them."""

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        k = os.path.join(cls.d, "k.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", k], check=True, capture_output=True)
        cls.key = k
        cls.pem = subprocess.run(["openssl", "pkey", "-in", k, "-pubout"], check=True,
                                 capture_output=True, text=True).stdout
        cls.P = dict(mirror.CONFIG["products"]["tern"], release_keys=[cls.pem],
                     release_key_spki_sha256=[mirror._spki_sha256(cls.pem)],
                     targets=["linux-x86_64", "windows-x86_64", "macos-arm64"])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d)

    def _sign(self, data, key=None):
        msg = os.path.join(self.d, "msg")
        with open(msg, "wb") as f:
            f.write(mirror.TERN_CONTEXT + data)
        return subprocess.run(["openssl", "dgst", "-sha256", "-sign", key or self.key, msg],
                              check=True, capture_output=True).stdout

    FILES = [("linux", "x86_64", "archive", "Tern-1.0.1-linux-x86_64.tar.gz"),
             ("linux", "x86_64", "symbols", "Tern-1.0.1-linux-x86_64-symbols.tar.gz"),
             ("windows", "x86_64", "archive", "Tern-1.0.1-windows-x86_64.zip"),
             ("windows", "x86_64", "installer", "Tern-1.0.1-windows-x86_64-setup.exe"),
             ("macos", "arm64", "archive", "Tern-1.0.1-macos-arm64.zip"),
             ("macos", "arm64", "installer", "Tern-1.0.1-macos-arm64.dmg"),
             ("web", "wasm32", "web", "stencil_tern_web.js"),
             ("web", "wasm32", "web", "stencil_tern_web_bg.wasm"),
             ("web", "wasm32", "web", "tern-build-manifest.txt")]

    def _manifest(self, extra=b"", files=None):
        lines = [b"product tern", b"version 1.0.1", b"channel stable", b"source stencil-hq/tern@" + b"a" * 40]
        for i, (pl, ar, kind, name) in enumerate(files if files is not None else self.FILES):
            if kind in ("archive", "installer", "symbols") or (
                kind == "web" and name != "tern-build-manifest.txt"
            ):
                lines.append(f"file {i:064x} {1000 + i} {pl}-{ar} {name}".encode())
        lines.append(b"tree " + b"b" * 64 + b" linux-x86_64")
        return b"\n".join(lines) + b"\n" + extra

    def _net(self, manifest, sig, version="1.0.1"):
        files = [{"name": n, "kind": k, "platform": pl, "arch": ar, "url": f"/api/products/tern/files/{n}"}
                 for pl, ar, k, n in self.FILES]

        def gj(url):
            mirror.check_url(url)
            return {"build": {"id": "20261220-x", "version": version, "commit": "a" * 40, "files": files},
                    "file": {"name": "Tern-1.0.1-linux-x86_64.tar.gz"}, "download": "https://build.stencil.so/x"}

        def gb(url, limit=mirror.MAX_TEXT_BYTES):
            mirror.check_url(url)
            data = sig if url.endswith(".sig") else manifest
            self.assertTrue(url.startswith("https://build.stencil.so/web/tern/1.0.1/tern-build-manifest.txt"))
            return data
        return mock.patch.multiple(mirror, get_json=gj, get_bytes=gb)

    def test_resolve(self):
        m = self._manifest()
        with self._net(m, self._sign(m)):
            r = mirror.resolve_tern(self.P)
        self.assertEqual(r["version"], "1.0.1")
        self.assertEqual(r["upstream_tag"], "v1.0.1")
        self.assertEqual(r["tern_manifest"]["source_commit"], "a" * 40)
        names = sorted(x["name"] for x in r["assets"])
        self.assertEqual(names, ["Tern-1.0.1-linux-x86_64.tar.gz", "Tern-1.0.1-macos-arm64.dmg",
                                 "Tern-1.0.1-macos-arm64.zip", "Tern-1.0.1-windows-x86_64-setup.exe",
                                 "Tern-1.0.1-windows-x86_64.zip"])
        by = {x["key"]: x for x in r["assets"]}
        self.assertEqual(by["linux-x86_64-tar.gz"]["expect"]["sha256"], f"{0:064x}")
        self.assertEqual(by["linux-x86_64-tar.gz"]["expect"]["size"], 1000)
        self.assertEqual(by["macos-arm64-dmg"]["platform"], "darwin")
        self.assertTrue(by["macos-arm64-dmg"]["platform_verify"])
        self.assertTrue(by["windows-x86_64-exe"]["platform_verify"])
        self.assertFalse(by["windows-x86_64-zip"]["platform_verify"])
        self.assertFalse(by["linux-x86_64-tar.gz"]["platform_verify"])

    def test_bad_signature_or_unpinned_key(self):
        m = self._manifest()
        other = os.path.join(self.d, "other.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", other], check=True, capture_output=True)
        with self._net(m, self._sign(m, other)), self.assertRaises(mirror.MirrorError):
            mirror.resolve_tern(self.P)
        with self._net(m + b"file " + b"c" * 64 + b" 5 linux-x86_64 x\n", self._sign(m)), \
                self.assertRaises(mirror.MirrorError):
            mirror.resolve_tern(self.P)
        unpinned = dict(self.P, release_key_spki_sha256=["0" * 64])
        with self._net(m, self._sign(m)), self.assertRaises(mirror.MirrorError):
            mirror.resolve_tern(unpinned)

    def test_file_missing_from_manifest(self):
        m = self._manifest(files=[f for f in self.FILES if not f[3].endswith(".dmg")])
        with self._net(m, self._sign(m)), self.assertRaises(mirror.MirrorError):
            mirror.resolve_tern(self.P)
        m_no_wasm = self._manifest(files=[f for f in self.FILES if f[3] != "stencil_tern_web_bg.wasm"])
        with self._net(m_no_wasm, self._sign(m_no_wasm)), self.assertRaises(mirror.MirrorError):
            mirror.resolve_tern(self.P)

    def test_build_web_client_bundle_and_checksums(self):
        import io
        import tarfile

        js_bytes = b"export default async function init(){}\n"
        wasm_bytes = b"\x00asm\x01\x00\x00\x00"
        js_sha = hashlib.sha256(js_bytes).hexdigest()
        wasm_sha = hashlib.sha256(wasm_bytes).hexdigest()
        raw_man = (
            f"product tern\nversion 1.0.1\nchannel stable\nsource stencil-hq/tern@{'a' * 40}\n"
            f"file {js_sha} {len(js_bytes)} web-wasm32 stencil_tern_web.js\n"
            f"file {wasm_sha} {len(wasm_bytes)} web-wasm32 stencil_tern_web_bg.wasm\n"
        ).encode()
        raw_sig = self._sign(raw_man)
        man = mirror.parse_tern_manifest(raw_man)
        man.update({
            "raw": raw_man, "raw_sig": raw_sig,
            "url": "https://build.stencil.so/web/tern/1.0.1/tern-build-manifest.txt",
            "key_spki_sha256": self.P["release_key_spki_sha256"][0],
        })

        work = tempfile.mkdtemp()
        try:
            src_tar = os.path.join(work, "tern-v1.0.1-source.tar.gz")
            shell_payloads = {
                "app/tern-web/index.html": b"<!doctype html><title>Tern</title>\n",
                "app/tern-web/manifest.webmanifest": b'{"name":"Tern"}\n',
                "app/tern-web/bootstrap.js": b"export function bootstrap(){}\n",
                "app/tern-web/bootstrap.json": b"{}\n",
                "app/tern/assets/icon/web/favicon.svg": b"<svg/>\n",
                "app/tern/assets/icon/web/icon-192.png": b"\x89PNG\r\n\x1a\n",
            }
            with tarfile.open(src_tar, "w:gz") as tf:
                for rel, data in shell_payloads.items():
                    ti = tarfile.TarInfo(f"tern-v1.0.1/{rel}")
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))

            web_files = {
                "https://build.stencil.so/web/tern/1.0.1/stencil_tern_web.js": js_bytes,
                "https://build.stencil.so/web/tern/1.0.1/stencil_tern_web_bg.wasm": wasm_bytes,
            }

            def fake_download(url, dest, expect_size=None):
                mirror.check_url(url)
                data = web_files[url]
                if expect_size is not None and len(data) != expect_size:
                    raise mirror.MirrorError("size mismatch")
                with open(dest, "wb") as f:
                    f.write(data)
                return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                        "sha512": hashlib.sha512(data).hexdigest(), "final_url": url}

            out_dir = os.path.join(work, "out")
            os.makedirs(out_dir)
            with mock.patch.object(mirror, "download", fake_download):
                added = mirror.build_tern_web_client(self.P, "1.0.1", man, src_tar, out_dir)
            self.assertEqual([a["name"] for a in added], ["tern-web-1.0.1.tar.gz", "SHA256SUMS.txt"])
            tar_path = os.path.join(out_dir, "tern-web-1.0.1.tar.gz")
            sums_path = os.path.join(out_dir, "SHA256SUMS.txt")
            with tarfile.open(tar_path, "r:gz") as tf:
                members = {m.name: tf.extractfile(m).read() for m in tf.getmembers() if m.isfile()}
            self.assertEqual(members["tern-web-1.0.1/tern-build-manifest.txt"], raw_man)
            self.assertEqual(members["tern-web-1.0.1/tern-build-manifest.txt.sig"], raw_sig)
            self.assertEqual(members["tern-web-1.0.1/pkg/stencil_tern_web.js"], js_bytes)
            self.assertEqual(members["tern-web-1.0.1/pkg/stencil_tern_web_bg.wasm"], wasm_bytes)
            self.assertEqual(members["tern-web-1.0.1/index.html"], shell_payloads["app/tern-web/index.html"])
            self.assertEqual(members["tern-web-1.0.1/favicon.svg"], shell_payloads["app/tern/assets/icon/web/favicon.svg"])
            # Check SHA256SUMS.txt covers tarball + every extracted file
            with tarfile.open(tar_path, "r:gz") as tf:
                tf.extractall(out_dir, filter="data")
            with open(sums_path, encoding="utf-8") as sf:
                lines = sf.read().splitlines()
            for line in lines:
                want_sha, rel = line.split("  ", 1)
                with open(os.path.join(out_dir, rel), "rb") as ef:
                    got_sha = hashlib.sha256(ef.read()).hexdigest()
                self.assertEqual(got_sha, want_sha, f"mismatch for {rel}")
            # Tampered wasm fails closed
            web_files["https://build.stencil.so/web/tern/1.0.1/stencil_tern_web_bg.wasm"] = b"\x00asm\x01\x00\x00\x01"
            with mock.patch.object(mirror, "download", fake_download), self.assertRaises(mirror.MirrorError):
                mirror.build_tern_web_client(self.P, "1.0.1", man, src_tar, out_dir)
        finally:
            shutil.rmtree(work)

    def test_parse_rejects(self):
        good = self._manifest()
        mirror.parse_tern_manifest(good)
        for bad in (good[:-1], good + b"product tern\n", good.replace(b"channel stable", b"channel x"),
                    good + b"file " + b"0" * 64 + b" 1000 linux-x86_64 Tern-1.0.1-linux-x86_64.tar.gz\n",
                    good.replace(b"source stencil-hq/tern@", b"source stencil-hq/tern#"),
                    good + b"later  key\n", good + "\u00e9\n".encode()):
            with self.assertRaises(mirror.MirrorError):
                mirror.parse_tern_manifest(bad)
        self.assertEqual(mirror.parse_tern_manifest(good + b"later key\n")["version"], "1.0.1")

    def test_source_tag_pattern(self):
        import re
        src = mirror.CONFIG["products"]["tern"]["source"]
        self.assertEqual(src["tag_template"].format(*re.fullmatch(src["tag_pattern"], "v1.0.1").groups()), "v1.0.1")
        self.assertEqual(src["tag_template"].format(*re.fullmatch(src["tag_pattern"], "1.0.1").groups()), "v1.0.1")
        self.assertIsNone(re.fullmatch(src["tag_pattern"], "v1.0.1;x"))

    def test_asset_url_refreshes_tern_links(self):
        entry = {"version": "1.0.1"}
        x = {"name": "Tern-1.0.1-macos-arm64.dmg", "url": "https://build.stencil.so/old"}
        mirror.tern_current_urls.__defaults__[0].clear()
        with self._net(b"", b""):
            self.assertEqual(mirror.asset_url(self.P, entry, x),
                             "https://build.stencil.so/api/products/tern/files/Tern-1.0.1-macos-arm64.dmg")
        self.assertEqual(mirror.asset_url(mirror.CONFIG["products"]["hermes"], entry, x), x["url"])


class MissingSource(unittest.TestCase):
    def _gh(self, code, text):
        return mock.patch.object(mirror, "gh", return_value=subprocess.CompletedProcess(
            ["gh"], code, stdout="", stderr=text))

    def test_404_means_missing(self):
        src = mirror.CONFIG["products"]["berry"]["source"]
        with self._gh(1, "gh: Not Found (HTTP 404)"):
            self.assertTrue(mirror.source_repo_missing(src))
        with self._gh(1, "gh: Server Error (HTTP 502)"):
            self.assertFalse(mirror.source_repo_missing(src))
        with self._gh(0, ""):
            self.assertFalse(mirror.source_repo_missing(src))
        self.assertFalse(mirror.source_repo_missing({"github_repo": "bad name"}))

    def test_record_points_to_last_public_source(self):
        src = mirror.CONFIG["products"]["berry"]["source"]
        r = mirror.source_unavailable_record(src, "gone")
        self.assertEqual(r["last_public_source_release"], "berry-261223")
        self.assertEqual(len(r["last_public_commit"]), 40)


if __name__ == "__main__":
    unittest.main(verbosity=2)
