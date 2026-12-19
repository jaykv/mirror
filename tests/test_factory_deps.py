#!/usr/bin/env python3
"""Offline self-tests for factory_deps.py (no network)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "mirror")
sys.path.insert(0, SRC)
import factory_deps as F  # noqa: E402

F.load_config(os.path.join(SRC, "factory", "config.json"))

GITLEAKS = """#!/usr/bin/env bash
VERSION="8.30.1"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    asset="gitleaks_${VERSION}_linux_x64.tar.gz"
    sha256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
    ;;
  Darwin-arm64)
    asset="gitleaks_${VERSION}_darwin_arm64.tar.gz"
    sha256="b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5"
    ;;
esac
"""


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)


class GoMod(unittest.TestCase):
    def test_requirement(self):
        self.assertEqual(F.go_requirement("module x\n\ngo 1.27.4\n"), "1.27.4")
        self.assertEqual(F.go_requirement("module x\ngo 1.24\n"), "1.24.0")
        self.assertEqual(F.go_requirement("module x\ngo 1.24.0\ntoolchain go1.26.2\n"), "1.26.2")
        with self.assertRaises(F.BundleError):
            F.go_requirement("module x\n")

    def test_toolchain_is_highest(self):
        refs = [{"go_modules": {"a": {"go": "1.24.0"}, "b": {"go": "1.27.4"}}},
                {"go_modules": {"a": {"go": "1.27.10"}}}]
        self.assertEqual(F.go_toolchain_version(refs), "1.27.10")
        self.assertIsNone(F.go_toolchain_version([{"go_modules": {}}]))

    def test_local_replace_tree(self):
        d = tempfile.mkdtemp()
        write(d, "spikes/cel/suite/go.mod",
              "module s\ngo 1.27.4\nreplace agentrail.dev/cel-wasm => ../../../go/cel-wasm\n")
        write(d, "go/cel-wasm/go.mod", "module agentrail.dev/cel-wasm\ngo 1.27.4\n")
        self.assertEqual(F.local_go_tree(d, "spikes/cel/suite"), ["spikes/cel/suite", "go/cel-wasm"])
        write(d, "bad/go.mod", "module b\ngo 1.27.4\nreplace x => ../../outside\n")
        with self.assertRaises(F.BundleError):
            F.local_go_tree(d, "bad")
        with self.assertRaises(F.BundleError):
            F.local_go_tree(d, "../etc")

    def test_json_stream(self):
        text = '{"Path": "a", "Version": "v1"}\n{\n "Path": "b"\n}\n'
        self.assertEqual([x["Path"] for x in F.go_json_stream(text)], ["a", "b"])


class Gitleaks(unittest.TestCase):
    def test_parse(self):
        g = F.parse_gitleaks_script(GITLEAKS)
        self.assertEqual(g["version"], "8.30.1")
        self.assertEqual(sorted(g["assets"]), ["gitleaks_8.30.1_darwin_arm64.tar.gz", "gitleaks_8.30.1_linux_x64.tar.gz"])

    def test_refuses_odd_names(self):
        with self.assertRaises(F.BundleError):
            F.parse_gitleaks_script(GITLEAKS.replace("gitleaks_${VERSION}_linux_x64.tar.gz", "../../x.tar.gz"))
        with self.assertRaises(F.BundleError):
            F.parse_gitleaks_script("VERSION=8\n")


class Inputs(unittest.TestCase):
    def tree(self):
        d = tempfile.mkdtemp()
        write(d, "package.json", json.dumps({"packageManager": "bun@1.4.5"}))
        write(d, "bun.lock", "{}")
        write(d, "go/factory-net/go.mod", "module m\ngo 1.27.4\n")
        write(d, "go/factory-net/go.sum", "x h1:y\n")
        write(d, "scripts/ci/install-gitleaks.sh", GITLEAKS)
        return d

    def test_hash_follows_each_input(self):
        d = self.tree()
        a = F.ref_inputs(d)
        self.assertEqual(list(a["go_modules"]), ["go/factory-net"])
        self.assertEqual(a["gitleaks"]["version"], "8.30.1")
        write(d, "go/factory-net/go.sum", "x h1:z\n")
        b = F.ref_inputs(d)
        self.assertEqual(a["lockfile_sha256"], b["lockfile_sha256"])
        self.assertNotEqual(a["inputs_sha256"], b["inputs_sha256"])
        write(d, "scripts/ci/install-gitleaks.sh", GITLEAKS.replace("8.30.1", "8.30.2"))
        self.assertNotEqual(b["inputs_sha256"], F.ref_inputs(d)["inputs_sha256"])

    def test_missing_parts_are_optional(self):
        d = self.tree()
        os.unlink(os.path.join(d, "scripts/ci/install-gitleaks.sh"))
        os.unlink(os.path.join(d, "go/factory-net/go.sum"))
        r = F.ref_inputs(d)
        self.assertIsNone(r["gitleaks"])
        self.assertIsNone(r["go_modules"]["go/factory-net"]["go_sum_sha256"])


class Releases(unittest.TestCase):
    def test_covered_and_next_tag(self):
        rel = [
            {"tag_name": "software-factory-261219", "draft": False,
             "body": "x\n<!-- software-factory-inputs: aa,bb -->\n"},
            {"tag_name": "software-factory-261220", "draft": True, "body": "<!-- software-factory-inputs: cc -->"},
            {"tag_name": "openbot-261219", "draft": False, "body": "<!-- software-factory-inputs: dd -->"},
        ]
        self.assertEqual(F.covered_inputs(rel), {"aa", "bb"})
        self.assertEqual(F.common.next_tag(rel, "261219"), "software-factory-261219-2")


class Notes(unittest.TestCase):
    def test_marker_and_wording(self):
        plan = {"upstream": F.cfg()["upstream"], "inputs": ["aa", "bb"],
                "refs": [{"label": "main", "commit": "c" * 40, "lockfile_sha256": "d" * 64,
                          "go_modules": {"go/x": {}}}]}
        manifest = {"bun": {"version": "1.4.5", "assets": [{"target": "linux-x64"}]},
                    "go": {"toolchain": "1.27.4", "modules": [1, 2], "toolchains": [{"target": "linux-amd64"}]},
                    "gitleaks": [{"version": "8.30.1", "file": "gitleaks_8.30.1_linux_x64.tar.gz"}],
                    "registry_check": {"packages_checked": 3}}
        n = F.release_notes(plan, manifest, "software-factory-deps-261219.tar.gz", None)
        self.assertIn("<!-- software-factory-inputs: aa,bb -->", n)
        self.assertEqual(F.covered_inputs([{"tag_name": "software-factory-261219", "body": n}]), {"aa", "bb"})
        self.assertIn("personal offline use", n)


class EnvSh(unittest.TestCase):
    def test_reads_exports(self):
        d = tempfile.mkdtemp()
        write(d, "env.sh", "# c\nexport PATH='/b/bin':\"$PATH\"\nexport GOPROXY='file:///b/go/download'\n"
                           "export GOSUMDB='off'\nexport X=$(rm -rf /)\n")
        self.assertEqual(F.read_env_sh(os.path.join(d, "env.sh")),
                         {"GOPROXY": "file:///b/go/download", "GOSUMDB": "off"})


class Script(unittest.TestCase):
    def test_install_script_parses(self):
        p = subprocess.run(["bash", "-n", os.path.join(SRC, "factory", "install-offline.sh")],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=1)
