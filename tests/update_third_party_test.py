#!/usr/bin/env python3
"""Offline tests for tools/update-third-party.py."""
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("updater", ROOT / "tools/update-third-party.py")
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


def copy_tree(destination):
    for relative in ("third_party", "README.md"):
        source, target = ROOT / relative, destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if source.is_dir():
            shutil.copytree(source, target)
        else:
            shutil.copyfile(source, target)


class UpdaterTest(unittest.TestCase):
    def test_select_latest(self):
        tags = ["v0.8.9", "v0.10.0", "v0.9.1-rc1", "nightly", "v0.9.2"]
        self.assertEqual(updater.select_latest(tags, "v{version}"), "0.10.0")
        tags = ["lib-1.10.7", "lib-1.10.10", "lib-1.11.0", "lib-1.1.9"]
        self.assertEqual(updater.select_latest(tags, "lib-{version}", "1.10"), "1.10.10")
        self.assertIsNone(updater.select_latest(["other"], "v{version}"))

    def test_validate_paths(self):
        updater.validate_paths({"third_party/upstream.json", "README.md"})
        for path in (".github/workflows/appimage.yml", "tools/update-third-party.py", "CMakeLists.txt",
                     "third_party/../tools/x", "/etc/passwd"):
            with self.assertRaises(RuntimeError, msg=path):
                updater.validate_paths({path})
        with self.assertRaises(RuntimeError):
            updater.validate_paths(set())
        patch = ("diff --git a/README.md b/README.md\n"
                 "diff --git a/third_party/a b/third_party/a\nrename from x\nrename to tools/y\n")
        self.assertEqual(updater.changed_paths(patch), {"README.md", "third_party/a", "x", "tools/y"})

    def test_missing_reference_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "file").write_text("tool v1.0\n")
            component = {"references": [{"file": "file", "text": "tool v{version}"}]}
            updater.replace_references(root, component, "1.0", "1.1", "a", "b")
            self.assertEqual((root / "file").read_text(), "tool v1.1\n")
            with self.assertRaises(RuntimeError):
                updater.replace_references(root, component, "1.0", "1.2", "a", "b")

    def test_asset_apply_round_trip(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            root = temporary / "repo"
            copy_tree(root)
            manifest = json.loads((root / "third_party/upstream.json").read_text())
            old = manifest["sharun"]["version"]
            new = ".".join(old.split(".")[:-1] + [str(int(old.split(".")[-1]) + 1)])
            asset = temporary / "sharun"
            asset.write_bytes(b"new sharun")
            digest = hashlib.sha256(b"new sharun").hexdigest()
            body = temporary / "body.md"
            new_hash, notes = updater.apply_update(root, "sharun", new, asset, body)
            self.assertEqual((new_hash, notes), (digest, []))
            manifest = json.loads((root / "third_party/upstream.json").read_text())
            self.assertEqual((manifest["sharun"]["version"], manifest["sharun"]["sha256"]), (new, digest))
            self.assertIn(f"sharun v{new}", (root / "README.md").read_text())
            self.assertIn(f"compare/v{old}...v{new}", body.read_text())
            with self.assertRaises(RuntimeError):
                updater.apply_update(root, "sharun", new, asset)
            for watched in ("dnspeep", "nethogs"):
                with self.assertRaises(RuntimeError):
                    updater.apply_update(root, watched, "99.0")


if __name__ == "__main__":
    sys.exit(unittest.main())
