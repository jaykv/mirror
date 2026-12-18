#!/usr/bin/env python3
"""Offline self-tests for openbot_deps.py and the bun.lock reader in npm_verify.mjs (no network)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "mirror")
sys.path.insert(0, SRC)
import openbot_deps as O  # noqa: E402

O.load_config(os.path.join(SRC, "openbot", "config.json"))

TS = "sha512-oJFu94HQb+KVduSUQL7wnpmqnfmLsOA/nAh6b6EH0wCEoK0/mPeXU6c3wKDV83MkOuHPRHtSXKKU99IBazS/2w=="

BUNLOCK_OK = """{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "root",
      "devDependencies": {
        "ts": "npm:typescript@^7.0.2",
      },
    },
    "app": {
      "name": "app",
      "dependencies": { "tslib": "2.8.1", },
    },
  },
  "packages": {
    "app": ["app@workspace:app"],
    "tslib": ["tslib@2.8.1", "", {}, "%s"],
    "ts": ["typescript@7.0.2", "", { "bin": { "tsc": "bin/tsc" } }, "sha512-AAAA"],
    "@x/y-linux-x64-musl": ["@x/y-linux-x64-musl@1.0.0-rc.1", "", { "os": "linux", "cpu": "x64", "libc": "musl" }, "sha512-BBBB"],
    "weird": ["weird@1.0.0", "", { "description": "has, a comma ]" }, "sha512-CCCC"],
  }
}
""" % TS


def parse_with_node(text):
    d = tempfile.mkdtemp()
    lf = os.path.join(d, "bun.lock")
    with open(lf, "w") as f:
        f.write(text)
    mod = os.path.join(SRC, "pikit", "npm_verify.mjs")
    js = (f"import {{ parseBunLock }} from {json.dumps('file://' + mod)};"
          f"import {{ readFileSync }} from 'node:fs';"
          f"console.log(JSON.stringify(parseBunLock(readFileSync({json.dumps(lf)}, 'utf8'))));")
    p = subprocess.run(["node", "--input-type=module", "-e", js], capture_output=True, text=True, cwd=d)
    return p.returncode, p.stdout, p.stderr


class BunLockNode(unittest.TestCase):
    def test_parses_registry_entries_and_aliases(self):
        rc, out, err = parse_with_node(BUNLOCK_OK)
        self.assertEqual(rc, 0, err)
        got = {(p["key"], p["name"], p["version"]) for p in json.loads(out)}
        self.assertIn(("ts", "typescript", "7.0.2"), got)
        self.assertIn(("tslib", "tslib", "2.8.1"), got)
        self.assertIn(("@x/y-linux-x64-musl", "@x/y-linux-x64-musl", "1.0.0-rc.1"), got)
        self.assertIn(("weird", "weird", "1.0.0"), got)
        self.assertEqual(len(got), 4)  # the workspace entry is skipped

    def _refused(self, entry):
        text = BUNLOCK_OK.replace('"app": ["app@workspace:app"],', f'"app": ["app@workspace:app"], {entry},')
        rc, _, err = parse_with_node(text)
        self.assertNotEqual(rc, 0, f"accepted {entry}")
        return err

    def test_refuses_other_registry(self):
        self._refused('"evil": ["evil@1.0.0", "https://npm.example.com/", {}, "sha512-AAAA"]')

    def test_refuses_git_and_tarball_and_missing_integrity(self):
        self._refused('"g": ["g@github:a/b#abc", {}, "a-b-abc"]')
        self._refused('"t": ["t@https://example.com/t.tgz", {}]')
        self._refused('"n": ["n@1.0.0", "", {}]')
        self._refused('"s": ["s@1.0.0", "", {}, "sha1-AAAA"]')


class BunLockPython(unittest.TestCase):
    def test_strip_and_read(self):
        lock = json.loads(O.strip_trailing_commas(BUNLOCK_OK))
        self.assertEqual(O.workspace_dirs(lock), ["app"])
        pk = O.lock_packages(lock)
        self.assertEqual(set(pk), {"tslib@2.8.1", "typescript@7.0.2", "@x/y-linux-x64-musl@1.0.0-rc.1", "weird@1.0.0"})
        self.assertTrue(O.platform_only(pk["@x/y-linux-x64-musl@1.0.0-rc.1"]))
        self.assertFalse(O.platform_only(pk["tslib@2.8.1"]))
        self.assertEqual(lock["packages"]["weird"][2]["description"], "has, a comma ]")

    def test_workspace_paths_must_stay_inside(self):
        for bad in ("../x", "/etc", "a/../../b", "a\\b"):
            with self.assertRaises(O.BundleError):
                O.workspace_dirs({"workspaces": {"": {}, bad: {}}})

    def test_bun_version(self):
        self.assertEqual(O.bun_version([{"package_manager": "bun@1.4.5"}, {"package_manager": "bun@1.4.5"}]), "1.4.5")
        for bad in ([{"package_manager": "pnpm@11.0.0"}], [{"package_manager": None}],
                    [{"package_manager": "bun@1.4.5"}, {"package_manager": "bun@1.4.6"}]):
            with self.assertRaises(O.BundleError):
                O.bun_version(bad)


class Cache(unittest.TestCase):
    def test_entries_links_and_sums(self):
        d = tempfile.mkdtemp()
        c = os.path.join(d, "cache")
        os.makedirs(os.path.join(c, "tslib@2.8.1@@@1"))
        os.makedirs(os.path.join(c, "@x", "y@1.0.0@@@1"))
        os.makedirs(os.path.join(c, "tslib"))
        os.symlink(os.path.join(c, "tslib@2.8.1@@@1"), os.path.join(c, "tslib", "2.8.1@@@1"))
        with open(os.path.join(c, "tslib@2.8.1@@@1", "package.json"), "w") as f:
            f.write("{}")
        self.assertEqual(O.cache_entries(c), {"tslib@2.8.1", "@x/y@1.0.0"})
        self.assertEqual(O.drop_links(c), 1)
        self.assertFalse(os.path.exists(os.path.join(c, "tslib")))
        n = O.write_cache_sums(c, os.path.join(d, "CACHE.sha256"))
        self.assertEqual(n, 1)
        with open(os.path.join(d, "CACHE.sha256")) as f:
            self.assertTrue(f.read().strip().endswith("  cache/tslib@2.8.1@@@1/package.json"))


class Releases(unittest.TestCase):
    def test_covered_and_next_tag(self):
        rel = [
            {"tag_name": "openbot-261218", "draft": False, "body": "x\n<!-- openbot-lockfiles: aa,bb -->\n"},
            {"tag_name": "openbot-261219", "draft": True, "body": "<!-- openbot-lockfiles: cc -->"},
            {"tag_name": "pi-kit-261218", "draft": False, "body": "<!-- openbot-lockfiles: dd -->"},
        ]
        self.assertEqual(O.covered_lockfiles(rel), {"aa", "bb"})
        self.assertEqual(O.common.next_tag(rel, "261218"), "openbot-261218-2")
        self.assertEqual(O.common.next_tag(rel, "261220"), "openbot-261220")


if __name__ == "__main__":
    unittest.main(verbosity=1)
