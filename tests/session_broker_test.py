# SPDX-License-Identifier: GPL-2.0-or-later
import base64
import json
import os
import select
import subprocess
import sys
import time
import unittest

HELPER = sys.argv.pop()
LIVE = os.geteuid() == 0 and os.environ.get("NETACTVIEW_TEST_SESSION") == "1"


class SessionBrokerTest(unittest.TestCase):
    def test_allowlisted_helper_protocol_and_shutdown(self):
        env = {"PKEXEC_UID": "65534"}
        process = subprocess.Popen([HELPER, "--session"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=env)
        pending = bytearray()

        def read_record(deadline):
            while b"\n" not in pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                    self.fail("session broker timed out")
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    error = (os.read(process.stderr.fileno(), 4096)
                             if select.select([process.stderr], [], [], 0)[0] else b"")
                    self.fail(f"session broker closed stdout: {error.decode(errors='replace')}")
                pending.extend(chunk)
            line, _, rest = pending.partition(b"\n")
            pending[:] = rest
            return json.loads(line)

        try:
            self.assertEqual(read_record(time.monotonic() + 10), {"event": "ready"})
            process.stdin.write(b"install\n")
            process.stdin.flush()
            self.assertEqual(read_record(time.monotonic() + 10), {"event": "installed"})
            process.stdin.write(b"start\t1\tunknown\n")
            process.stdin.flush()
            denied = read_record(time.monotonic() + 5)
            self.assertEqual(denied["event"], "error")
            self.assertEqual(denied["id"], 1)

            # Use the exact GUI argument shapes with deliberately unavailable targets.
            for channel, request, diagnostic in (
                (3, "dns\t--capture\tnav-test-none", b"Cannot find interface"),
                (4, "dns\t--capture\tnav-test-none\t--with-attribution", b"Cannot find interface"),
                (5, f"investigate\t--investigate\t{os.getpid()}\t0", b"not owned"),
            ):
                process.stdin.write(f"start\t{channel}\t{request}\n".encode())
                process.stdin.flush()
                deadline = time.monotonic() + 5
                self.assertEqual(read_record(deadline), {"id": channel, "event": "started"})
                errors = bytearray()
                while True:
                    record = read_record(deadline)
                    self.assertEqual(record["id"], channel)
                    if record.get("event") == "exit":
                        self.assertNotEqual(record["code"], 0)
                        break
                    self.assertEqual(record["stream"], "stderr")
                    errors.extend(base64.b64decode(record["data"], validate=True))
                self.assertIn(diagnostic, errors)
                process.stdin.write(f"close\t{channel}\n".encode())

            process.stdin.write(b"start\t2\tconnections\n")
            process.stdin.flush()
            started = False
            received = bytearray()
            snapshot_sent = False
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                record = read_record(deadline)
                if record.get("event") == "started" and record.get("id") == 2:
                    started = True
                if record.get("id") == 2 and record.get("stream") == "stdout":
                    received.extend(base64.b64decode(record["data"]))
                    while b"\n" in received:
                        line, _, received = received.partition(b"\n")
                        payload = json.loads(line)
                        if payload.get("ready") is True and not snapshot_sent:
                            process.stdin.write(b"write\t2\t" + base64.b64encode(b"snapshot\n") + b"\n")
                            process.stdin.flush()
                            snapshot_sent = True
                        if "processes" in payload:
                            self.assertTrue(started)
                            self.assertTrue(snapshot_sent)
                            self.assertIsInstance(payload["processes"], list)
                            return
            self.fail(f"snapshot was not returned; started={started}, bytes={len(received)}")
        finally:
            shutdown_clean = True
            if process.poll() is None:
                try:
                    process.stdin.write(b"stop\n")
                    process.stdin.flush()
                except BrokenPipeError:
                    shutdown_clean = False
                process.stdin.close()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    shutdown_clean = False
            else:
                process.stdin.close()
            process.stdout.close()
            process.stderr.close()
            self.assertTrue(shutdown_clean, "session broker did not stop cleanly")
            self.assertEqual(process.returncode, 0)


if __name__ == "__main__":
    if not LIVE:
        print("SKIP: requires an explicitly enabled isolated root environment")
        sys.exit(77)
    unittest.main()
