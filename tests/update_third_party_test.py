#!/usr/bin/env python3
"""Offline tests for tools/update-third-party.py."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("updater", ROOT / "tools/update-third-party.py")
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


def copy_tree(destination):
    for relative in ("third_party", "CMakeLists.txt", "README.md", "src/mainwindow.cpp"):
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
        tags = ["libpcap-1.10.7", "libpcap-1.10.10", "libpcap-1.11.0", "libpcap-1.1.9"]
        self.assertEqual(updater.select_latest(tags, "libpcap-{version}", "1.10"), "1.10.10")
        self.assertIsNone(updater.select_latest(["other"], "v{version}"))

    def test_validate_paths(self):
        updater.validate_paths({"third_party/nethogs/process.cpp", "CMakeLists.txt"})
        for path in (".github/workflows/appimage.yml", "tools/update-third-party.py",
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

    def test_unsafe_archive_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "bad.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                info = tarfile.TarInfo("../evil")
                info.size = 1
                tar.addfile(info, io.BytesIO(b"x"))
            with self.assertRaises(RuntimeError):
                updater.safe_extract(archive, Path(temporary) / "out")

    @unittest.skipUnless(shutil.which("patch"), "patch is not installed")
    def test_vendored_apply_round_trip(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            root = temporary / "repo"
            copy_tree(root)
            vendored = root / "third_party/nethogs"
            original = {p.name: p.read_bytes() for p in vendored.iterdir() if p.is_file()}

            # Recreate pristine upstream sources by reversing the local patches.
            upstream = temporary / "nethogs-0.9.1"
            source = upstream / "src"
            source.mkdir(parents=True)
            for name, data in original.items():
                if name != "README.NetactView":
                    (upstream / name if name == "COPYING" else source / name).write_bytes(data)
            for patch in sorted((vendored / "patches").glob("*.patch"), reverse=True):
                subprocess.run(["patch", "-p1", "-R", "--batch", "--no-backup-if-mismatch", "-s",
                                "-d", str(source), "-i", str(patch)], check=True)
            (source / "MakeLib.mk").write_text("OBJ_NAMES = libnethogs.o process.o brandnew.o\n")
            archive = temporary / "upstream.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(upstream, arcname=upstream.name)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()

            body = temporary / "body.md"
            new_hash, notes = updater.apply_update(root, "nethogs", "0.9.1", archive, body)
            self.assertEqual(new_hash, digest)
            for name, data in original.items():
                if name != "README.NetactView":
                    self.assertEqual((vendored / name).read_bytes(), data, name)
            self.assertTrue(any("brandnew" in note for note in notes))
            manifest = json.loads((root / "third_party/upstream.json").read_text())
            self.assertEqual(manifest["nethogs"]["version"], "0.9.1")
            self.assertEqual(manifest["nethogs"]["sha256"], digest)
            self.assertIn("NetHogs 0.9.1", (root / "CMakeLists.txt").read_text())
            self.assertIn('VERSION="0.9.1"', (root / "CMakeLists.txt").read_text())
            self.assertIn(digest, (vendored / "README.NetactView").read_text())
            self.assertIn("compare/v0.9.0...v0.9.1", body.read_text())
            with self.assertRaises(RuntimeError):
                updater.apply_update(root, "nethogs", "0.9.1", archive)
            with self.assertRaises(RuntimeError):
                updater.apply_update(root, "dnspeep", "1.0")


if __name__ == "__main__":
    sys.exit(unittest.main())
