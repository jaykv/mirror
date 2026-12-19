#!/usr/bin/env python3
"""Offline self-tests for zeroshot_deps.py (no network)."""

import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "mirror")
sys.path.insert(0, SRC)
import zeroshot_deps as Z  # noqa: E402

Z.load_config(os.path.join(SRC, "zeroshot", "config.json"))


def write(root, rel, data):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)
    return p


def native_archive(path, members):
    with tarfile.open(path, "w:gz") as t:
        for n, data in members.items():
            ti = tarfile.TarInfo(n)
            ti.size, ti.mode = len(data), 0o755
            t.addfile(ti, io.BytesIO(data))


class Sums(unittest.TestCase):
    def test_parse(self):
        h = "a" * 64
        self.assertEqual(Z.parse_sums(f"{h}  zeroshot-v1.2.3-x86_64-apple-darwin.tar.gz\n{h} *x.md\n"),
                         {"zeroshot-v1.2.3-x86_64-apple-darwin.tar.gz": h, "x.md": h})

    def test_refuses_paths_and_duplicates(self):
        h = "b" * 64
        for bad in (f"{h}  ../etc/passwd", f"{h}  a/b", f"{h}  x\n{h}  x", "zz  x"):
            with self.assertRaises(Z.BundleError):
                Z.parse_sums(bad)


class Coverage(unittest.TestCase):
    def test_marker(self):
        rels = [{"tag_name": "zeroshot-261219", "body": "x\n<!-- zeroshot-version: 18.3.3 -->\n"},
                {"tag_name": "zeroshot-261218-2", "body": "<!-- zeroshot-version: 18.3.2 -->"},
                {"tag_name": "zeroshot-261217", "draft": True, "body": "<!-- zeroshot-version: 18.3.1 -->"},
                {"tag_name": "hermes-261219", "body": "<!-- zeroshot-version: 9.9.9 -->"}]
        self.assertEqual(Z.covered_versions(rels), {"18.3.3", "18.3.2"})

    def test_names(self):
        self.assertEqual(Z.archive_name("18.3.3", "x86_64-pc-windows-msvc"), "zeroshot-v18.3.3-x86_64-pc-windows-msvc.tar.gz")
        self.assertEqual(Z.wheel_name("18.3.3", "win_amd64"),
                         "the_open_engine_zeroshot-18.3.3.post1-py3-none-win_amd64.whl")
        self.assertEqual(set(Z.cfg()["python"]["wheels"].values()), set(Z.cfg()["archive_targets"]))


class Binaries(unittest.TestCase):
    def test_wheel_matches_archive(self):
        with tempfile.TemporaryDirectory() as d:
            a = os.path.join(d, "a.tar.gz")
            native_archive(a, {"zeroshot": b"zs", "restic": b"rs"})
            w = os.path.join(d, "w.whl")
            with zipfile.ZipFile(w, "w") as z:
                z.writestr("pkg-1.data/purelib/zeroshot/_bin/zeroshot", b"zs")
                z.writestr("pkg-1.data/purelib/zeroshot/_bin/restic", b"rs")
                z.writestr("pkg-1.data/purelib/zeroshot/__init__.py", b"")
            self.assertEqual(Z.archive_members(a), Z.wheel_binaries(w))
            with zipfile.ZipFile(w, "a") as z:
                z.writestr("pkg-1.data/purelib/zeroshot/_bin/extra", b"x")
            self.assertNotEqual(Z.archive_members(a), Z.wheel_binaries(w))

    def test_archive_refuses_extra_entries(self):
        with tempfile.TemporaryDirectory() as d:
            a = os.path.join(d, "a.tar.gz")
            native_archive(a, {"zeroshot": b"1", "restic": b"2", "evil": b"3"})
            with self.assertRaises(Z.BundleError):
                Z.archive_members(a)
            native_archive(a, {"zeroshot.exe": b"1", "restic.exe": b"2"})
            self.assertEqual(sorted(Z.archive_members(a)), ["restic.exe", "zeroshot.exe"])


CARGO_LOCK = """version = 4

[[package]]
name = "zeroshot"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.228"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "%s"

[[package]]
name = "opcore"
version = "0.3.9"
source = "git+https://github.com/the-open-engine/opcore?rev=%s#%s"
""" % ("c" * 64, "d" * 40, "d" * 40)


class Cargo(unittest.TestCase):
    def test_packages(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(d, "Cargo.lock", CARGO_LOCK)
            pk = Z.cargo_packages(p)
            self.assertEqual([x["name"] for x in pk], ["serde", "opcore"])
            self.assertEqual(pk[1]["commit"], "d" * 40)

    def test_refuses_unpinned_git_and_other_registries(self):
        with tempfile.TemporaryDirectory() as d:
            for bad in (CARGO_LOCK.replace("rev=" + "d" * 40, "branch=main"),
                        CARGO_LOCK.replace("registry+https://github.com/rust-lang/crates.io-index", "registry+https://example.com/index"),
                        CARGO_LOCK.replace('checksum = "' + "c" * 64 + '"', "")):
                with self.assertRaises(Z.BundleError):
                    Z.cargo_packages(write(d, "Cargo.lock", bad))

    def test_toolchain(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "rust-toolchain.toml", '[toolchain]\nchannel = "1.97.0"\n')
            self.assertEqual(Z.rust_channel(d), "1.97.0")


class NpmCache(unittest.TestCase):
    def test_cacache_path(self):
        data = b"hello"
        integ = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
        hx = hashlib.sha512(data).hexdigest()
        self.assertEqual(Z.cacache_path("/c", integ), f"/c/_cacache/content-v2/sha512/{hx[:2]}/{hx[2:4]}/{hx[4:]}")

    def test_npm_verify_parses_package_lock(self):
        lock = {"lockfileVersion": 3, "packages": {
            "": {"name": "x"},
            "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
                               "integrity": "sha512-" + "A" * 86 + "=="},
            "node_modules/b/node_modules/@s/c": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/@s/c/-/c-2.0.0.tgz",
                                                 "integrity": "sha512-" + "B" * 86 + "=="},
            "node_modules/alias": {"name": "real", "version": "3.0.0", "resolved": "https://registry.npmjs.org/real/-/real-3.0.0.tgz",
                                   "integrity": "sha512-" + "C" * 86 + "=="},
            "node_modules/ws": {"link": True, "resolved": "packages/ws"}}}
        with tempfile.TemporaryDirectory() as d:
            ok = write(d, "ok.json", json.dumps(lock))
            lock["packages"]["node_modules/evil"] = {"version": "1.0.0", "resolved": "https://evil.example/e.tgz",
                                                     "integrity": "sha512-" + "D" * 86 + "=="}
            bad = write(d, "bad.json", json.dumps(lock))
            js = ("import('%s').then(m => { const fs = require('fs');"
                  " console.log(JSON.stringify(m.parseNpmLock(fs.readFileSync(process.argv[1], 'utf8')).map(p => p.name)));"
                  " try { m.parseNpmLock(fs.readFileSync(process.argv[2], 'utf8')); console.log('accepted'); }"
                  " catch (e) { console.log('refused'); } })") % Z.VERIFY
            p = subprocess.run(["node", "-e", js, ok, bad], capture_output=True, text=True, cwd=d)
            self.assertEqual(p.returncode, 0, p.stderr)
            names, verdict = p.stdout.strip().splitlines()
            self.assertEqual(json.loads(names), ["a", "@s/c", "real"])
            self.assertEqual(verdict, "refused")


class InstallScript(unittest.TestCase):
    """install-offline.sh on a tiny fake bundle: checks, native unpack, cargo config, env.sh."""

    def make(self, d):
        b = os.path.join(d, Z.NAME)
        write(b, "cargo-vendor/serde-1.0.0/lib.rs", "x")
        write(b, "npm-cache/_cacache/index-v5/aa", "y")
        write(b, "cargo-config.toml", '# Written by zeroshot-deps install-offline.sh\n[source.vendored-sources]\ndirectory = "@VENDOR_DIR@"\n')
        with open(os.path.join(SRC, "zeroshot", "install-offline.sh")) as f:
            write(b, "install-offline.sh", f.read())
        write(b, "VERSION", "1.2.3\n")
        proj = os.path.join(d, "proj")
        write(proj, "Cargo.lock", "lock")
        write(proj, "ui/package-lock.json", "{}")
        sha = lambda p: Z.sha256_file(p)
        write(b, "LOCKFILES", f"{sha(os.path.join(proj, 'Cargo.lock'))}  Cargo.lock\n"
                              f"{sha(os.path.join(proj, 'ui/package-lock.json'))}  ui/package-lock.json\n")
        assets = os.path.join(d, "assets")
        os.makedirs(assets)
        import platform
        tgt = {"x86_64": "x86_64-unknown-linux-musl", "aarch64": "aarch64-unknown-linux-musl"}.get(platform.machine())
        arc = os.path.join(assets, f"zeroshot-v1.2.3-{tgt}.tar.gz")
        native_archive(arc, {"zeroshot": b"#!/bin/sh\necho zeroshot 1.2.3\n", "restic": b"#!/bin/sh\n"})
        write(b, "ASSETS.sha256", f"{sha(arc)}  {os.path.basename(arc)}\n")
        Z.tree_sums(b, ["cargo-vendor", "npm-cache"], os.path.join(b, "CACHE.sha256"))
        with open(os.path.join(b, "FILES.sha256"), "w") as f:
            for fn in ("install-offline.sh", "cargo-config.toml", "LOCKFILES", "VERSION", "ASSETS.sha256", "CACHE.sha256"):
                f.write(f"{sha(os.path.join(b, fn))}  {fn}\n")
        return b, proj, assets

    def run_script(self, b, *args):
        return subprocess.run(["bash", os.path.join(b, "install-offline.sh")] + list(args), capture_output=True, text=True)

    def test_install(self):
        with tempfile.TemporaryDirectory() as d:
            b, proj, assets = self.make(d)
            p = self.run_script(b, "--assets", assets, proj)
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
            with open(os.path.join(proj, ".cargo", "config.toml")) as f:
                self.assertIn(f'directory = "{b}/cargo-vendor"', f.read())
            env = Z.read_env_sh(os.path.join(b, "env.sh"))
            self.assertEqual(env["npm_config_cache"], os.path.join(b, "npm-cache"))
            out = subprocess.run([os.path.join(b, "bin", "zeroshot")], capture_output=True, text=True).stdout
            self.assertEqual(out.strip(), "zeroshot 1.2.3")
            # A second run overwrites its own cargo config.
            self.assertEqual(self.run_script(b, "--assets", assets, proj).returncode, 0)

    def test_refuses_other_lockfile_and_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            b, proj, assets = self.make(d)
            write(proj, "Cargo.lock", "changed")
            p = self.run_script(b, "--assets", assets, proj)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("not the zeroshot 1.2.3 one", p.stderr)
            self.assertEqual(self.run_script(b, "--assets", assets, "--allow-other-lockfile", proj).returncode, 0)
            write(b, "cargo-vendor/serde-1.0.0/lib.rs", "tampered")
            self.assertNotEqual(self.run_script(b, "--assets", assets).returncode, 0)

    def test_refuses_foreign_cargo_config(self):
        with tempfile.TemporaryDirectory() as d:
            b, proj, assets = self.make(d)
            write(proj, ".cargo/config.toml", "[build]\njobs = 1\n")
            p = self.run_script(b, "--assets", assets, proj)
            self.assertNotEqual(p.returncode, 0)


class Notes(unittest.TestCase):
    def test_notes(self):
        plan = {"upstream": "https://github.com/the-open-engine/zeroshot",
                "release": {"tag": "v1.2.3", "version": "1.2.3", "commit": "e" * 40}}
        for included in (True, False):
            manifest = {"image": {"included": included}, "cargo": {"crates": 3}, "npm": {"tarballs": 4},
                        "rust_toolchain": "1.97.0"}
            notes = Z.release_notes(plan, manifest, "zeroshot-deps-261219.tar.gz", None)
            self.assertIn("<!-- zeroshot-version: 1.2.3 -->", notes)
            self.assertEqual(Z.covered_versions([{"tag_name": "zeroshot-261219", "body": notes}]), {"1.2.3"})
            self.assertIn("personal offline use", notes)
            self.assertEqual("zeroshot-target-1.2.3-linux-amd64.oci.tar" in notes, included)


if __name__ == "__main__":
    unittest.main(verbosity=2)
