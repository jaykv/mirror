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


if __name__ == "__main__":
    unittest.main(verbosity=2)
