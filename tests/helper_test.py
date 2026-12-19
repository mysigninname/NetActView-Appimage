# SPDX-License-Identifier: GPL-2.0-or-later
import json
import os
import socket
import subprocess
import sys
import unittest

HELPER = sys.argv.pop()


class HelperTest(unittest.TestCase):
    def test_refuses_unprivileged_or_non_pkexec_start(self):
        env = os.environ.copy()
        env.pop("PKEXEC_UID", None)
        result = subprocess.run([HELPER], input="", text=True, capture_output=True,
                                env=env, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pkexec", result.stderr)

    @unittest.skipUnless(os.geteuid() == 0, "argument test requires an isolated root test environment")
    def test_refuses_unexpected_arguments(self):
        env = os.environ.copy()
        env["PKEXEC_UID"] = "1000"
        result = subprocess.run([HELPER, "--unexpected"], text=True, capture_output=True,
                                env=env, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid arguments", result.stderr)

    @unittest.skipUnless(os.geteuid() == 0, "snapshot test requires an isolated root test environment")
    def test_snapshot_and_protocol(self):
        env = os.environ.copy()
        env["PKEXEC_UID"] = "1000"
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            inode = os.readlink(f"/proc/self/fd/{listener.fileno()}")[8:-1]
            result = subprocess.run([HELPER], input="snapshot\nquit\n", text=True,
                                    capture_output=True, env=env, timeout=20, check=True)
            lines = result.stdout.splitlines()
            self.assertEqual(json.loads(lines[0]), {"ready": True})
            snapshot = json.loads(lines[1])
            self.assertFalse(snapshot["truncated"])
            self.assertTrue(any(entry["inode"] == inode and entry["pid"] == str(os.getpid())
                                for entry in snapshot["processes"]))
        invalid = subprocess.run([HELPER], input="anything-else\n", text=True,
                                 capture_output=True, env=env, timeout=10)
        self.assertNotEqual(invalid.returncode, 0)
        self.assertIn("Invalid request", invalid.stderr)


if __name__ == "__main__":
    unittest.main()
