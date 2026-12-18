#!/usr/bin/env python3
"""Offline self-tests for pikit_deps.py and npm_verify.mjs (no network)."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "mirror")
sys.path.insert(0, SRC)
import pikit_deps as P  # noqa: E402

P.load_config(os.path.join(SRC, "pikit", "config.json"))

LOCK_OK = """lockfileVersion: '9.0'

settings:
  autoInstallPeers: true

importers:

  .:
    dependencies:
      tslib:
        specifier: 2.8.1
        version: 2.8.1

packages:

  '@scope/pkg@1.0.0-rc.1':
    resolution: {integrity: sha512-AAAA}
    engines: {node: '>=18'}

  tslib@2.8.1:
    resolution: {integrity: sha512-oJFu94HQb+KVduSUQL7wnpmqnfmLsOA/nAh6b6EH0wCEoK0/mPeXU6c3wKDV83MkOuHPRHtSXKKU99IBazS/2w==}

snapshots:

  tslib@2.8.1: {}
"""


def parse_with_node(text):
    d = tempfile.mkdtemp()
    try:
        lf = os.path.join(d, "pnpm-lock.yaml")
        with open(lf, "w") as f:
            f.write(text)
        mod = os.path.join(SRC, "pikit", "npm_verify.mjs")
        js = (f"import {{ parseLockfile }} from {json.dumps('file://' + mod)};"
              f"import {{ readFileSync }} from 'node:fs';"
              f"console.log(JSON.stringify(parseLockfile(readFileSync({json.dumps(lf)}, 'utf8'))));")
        p = subprocess.run(["node", "--input-type=module", "-e", js], capture_output=True, text=True, cwd=d)
        return p.returncode, p.stdout, p.stderr
    finally:
        shutil.rmtree(d)


@unittest.skipUnless(shutil.which("node"), "node not installed")
class LockfileParser(unittest.TestCase):
    def test_parses_registry_entries(self):
        rc, out, err = parse_with_node(LOCK_OK)
        self.assertEqual(rc, 0, err)
        got = json.loads(out)
        self.assertEqual([(x["name"], x["version"]) for x in got], [("@scope/pkg", "1.0.0-rc.1"), ("tslib", "2.8.1")])

    def test_refuses_tarball_resolution(self):
        bad = LOCK_OK.replace("{integrity: sha512-AAAA}", "{tarball: https://evil.example/x.tgz}")
        rc, _, err = parse_with_node(bad)
        self.assertNotEqual(rc, 0)
        self.assertIn("not a plain registry integrity", err)

    def test_refuses_git_and_missing_integrity(self):
        bad = LOCK_OK.replace("    resolution: {integrity: sha512-AAAA}\n", "")
        rc, _, err = parse_with_node(bad)
        self.assertNotEqual(rc, 0)
        self.assertIn("no integrity", err)
        bad = LOCK_OK.replace("'@scope/pkg@1.0.0-rc.1'", "pkg@github.com+a/b/abc")
        rc, _, _ = parse_with_node(bad)
        self.assertNotEqual(rc, 0)

    def test_refuses_sha1(self):
        bad = LOCK_OK.replace("sha512-AAAA", "sha1-AAAA")
        rc, _, _ = parse_with_node(bad)
        self.assertNotEqual(rc, 0)

    def test_refuses_other_lockfile_versions(self):
        rc, _, err = parse_with_node(LOCK_OK.replace("'9.0'", "'6.0'"))
        self.assertNotEqual(rc, 0)
        self.assertIn("unsupported lockfile version", err)


class Releases(unittest.TestCase):
    def test_covered_lockfiles_reads_only_own_published_tags(self):
        rs = [
            {"tag_name": "pi-kit-261217", "draft": False, "body": "x\n<!-- pi-kit-lockfiles: aa,bb -->\n"},
            {"tag_name": "pi-kit-261218", "draft": True, "body": "<!-- pi-kit-lockfiles: cc -->"},
            {"tag_name": "hermes-261217", "draft": False, "body": "<!-- pi-kit-lockfiles: dd -->"},
        ]
        self.assertEqual(P.covered_lockfiles(rs), {"aa", "bb"})

    def test_next_tag(self):
        rs = [{"tag_name": "pi-kit-261218"}, {"tag_name": "pi-kit-261218-2"}]
        self.assertEqual(P.next_tag(rs, "261218"), "pi-kit-261218-3")
        self.assertEqual(P.next_tag([], "261219"), "pi-kit-261219")

    def test_release_tag_pattern_picks_semver_only(self):
        rx = re.compile(P.CONFIG["track"]["release_tag_pattern"])
        tags = ["v1.0.9", "v1.0.10", "v2.0.0-rc.1", "nightly", "v1.0.8"]
        best = sorted((t for t in tags if P.semver_key(t, rx)), key=lambda t: P.semver_key(t, rx))[-1]
        self.assertEqual(best, "v1.0.10")

    def test_pnpm_version_must_agree(self):
        self.assertEqual(P.pnpm_version([{"package_manager": "pnpm@11.28.11"}]), "11.28.11")
        self.assertEqual(P.pnpm_version([{"package_manager": "pnpm@11.28.11+sha512.abc"}]), "11.28.11")
        with self.assertRaises(P.BundleError):
            P.pnpm_version([{"package_manager": "pnpm@11.28.11"}, {"package_manager": "pnpm@11.29.0"}])
        with self.assertRaises(P.BundleError):
            P.pnpm_version([{"package_manager": "yarn@4.0.0"}])


class Urls(unittest.TestCase):
    def test_allowlist(self):
        P.check_url("https://nodejs.org/dist/v24.0.0/SHASUMS256.txt")
        for bad in ("http://nodejs.org/x", "https://evil.example/x", "https://u:p@github.com/x", "https://github.com:8443/x"):
            with self.assertRaises(P.BundleError):
                P.check_url(bad)


class Keys(unittest.TestCase):
    def test_pinned_keys_file(self):
        with open(os.path.join(SRC, "pikit", "npm-registry-keys.json")) as f:
            keys = json.load(f)["keys"]
        ids = {k["keyid"] for k in keys}
        self.assertIn("SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U", ids)
        for k in keys:
            self.assertEqual(k["keytype"], "ecdsa-sha2-nistp256")


if __name__ == "__main__":
    unittest.main(verbosity=1)
