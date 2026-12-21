# SPDX-License-Identifier: GPL-2.0-or-later
import json
import os
import pwd
import select
import socket
import struct
import subprocess
import sys
import time
import unittest

HELPER = sys.argv.pop()
LIVE = os.environ.get("NETACTVIEW_TEST_CAPTURE") == "1" and os.geteuid() == 0


class CaptureTest(unittest.TestCase):
    def test_requires_pkexec(self):
        env = os.environ.copy()
        env.pop("PKEXEC_UID", None)
        result = subprocess.run([HELPER, "--capture", "lo"], env=env, text=True,
                                capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pkexec", result.stderr)

    @unittest.skipUnless(LIVE, "argument checks require an explicitly enabled isolated root environment")
    def test_rejects_invalid_interface_and_invoking_user(self):
        env = os.environ.copy()
        env["PKEXEC_UID"] = str(pwd.getpwnam("nobody").pw_uid)
        for interface in ("any", "interface-name-that-is-too-long", "missing0"):
            result = subprocess.run([HELPER, "--capture", interface], env=env, text=True,
                                    capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
        for uid in ("0", "not-a-uid", "4294967295"):
            env["PKEXEC_UID"] = uid
            result = subprocess.run([HELPER, "--capture", "lo"], env=env, text=True,
                                    capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
        env["PKEXEC_UID"] = str(pwd.getpwnam("nobody").pw_uid)
        result = subprocess.run([HELPER, "--capture", "lo"], env=env, input="", text=True,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pipes", result.stderr)

    @unittest.skipUnless(LIVE, "live capture requires an explicitly enabled isolated root environment")
    def test_loopback_udp_tcp_and_privilege_drop(self):
        account = pwd.getpwnam("nobody")
        env = os.environ.copy()
        env["PKEXEC_UID"] = str(account.pw_uid)
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp_server, \
             socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as tcp_server:
            udp_server.bind(("::1", 53))
            tcp_server.bind(("::1", 53))
            tcp_server.listen(1)
            udp_server.settimeout(3)
            tcp_server.settimeout(3)
            process = subprocess.Popen([HELPER, "--capture", "lo"], env=env,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE)
            buffer = b""

            def read_record(timeout):
                nonlocal buffer
                deadline = time.monotonic() + timeout
                while b"\n" not in buffer:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                        return None
                    chunk = os.read(process.stdout.fileno(), 65536)
                    if not chunk:
                        self.fail("capture stopped: " + process.stderr.read().decode())
                    buffer += chunk
                line, buffer = buffer.split(b"\n", 1)
                return json.loads(line)

            try:
                self.assertEqual(read_record(5), {"ready": True})
                with open(f"/proc/{process.pid}/status", encoding="ascii") as status_file:
                    status = dict(line.rstrip().split(":", 1) for line in status_file if ":" in line)
                self.assertEqual([int(v) for v in status["Uid"].split()],
                                 [account.pw_uid] * 4)
                self.assertEqual(int(status["CapEff"].strip(), 16), 0)
                self.assertEqual(int(status["CapPrm"].strip(), 16), 0)
                self.assertEqual(int(status["CapInh"].strip(), 16), 0)
                self.assertEqual(int(status["CapAmb"].strip(), 16), 0)
                self.assertEqual(status["Groups"].strip(), "")
                self.assertEqual(status["NoNewPrivs"].strip(), "1")

                query = bytes.fromhex("123401000001000000000000") + b"\x07example\x03com\x00\x00\x01\x00\x01"
                answer = bytearray(query)
                answer[2:4] = b"\x81\x80"
                answer[7] = 1
                answer += bytes.fromhex("c00c00010001000000010004c0000203")

                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
                    client.sendto(query, ("::1", 53))
                    request, peer = udp_server.recvfrom(1024)
                    self.assertEqual(request, query)
                    udp_server.sendto(answer, peer)
                    record = read_record(5)
                    self.assertEqual(record["transport"], "UDP")
                    self.assertEqual(record["name"], "example.com")
                    self.assertEqual(record["result"], "A: 192.0.2.3")
                    client.sendto(b"\0", ("::1", 53))

                with socket.create_connection(("::1", 53), timeout=3) as client:
                    with tcp_server.accept()[0] as server:
                        framed_query = struct.pack("!H", len(query)) + query
                        client.sendall(framed_query[:8])
                        client.sendall(framed_query[8:])
                        server.sendall(struct.pack("!H", len(answer)) + answer)
                        record = read_record(5)
                        self.assertEqual(record["transport"], "TCP")
                        self.assertEqual(record["result"], "A: 192.0.2.3")

                # An inbound packet spoofing a local source is not local traffic.
                udp = struct.pack("!HHHH", 40000, 53, len(query) + 8, 0) + query
                ip = (struct.pack("!IHBB", 6 << 28, len(udp), 17, 64) +
                      socket.inet_pton(socket.AF_INET6, "::1") +
                      socket.inet_pton(socket.AF_INET6, "2001:db8::1") + udp)
                with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x86dd)) as sender, \
                     socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x86dd)) as observer:
                    sender.bind(("lo", 0))
                    observer.bind(("lo", 0))
                    observer.settimeout(3)
                    sender.send(b"\0" * 12 + b"\x86\xdd" + ip)
                    self.assertEqual(observer.recv(65536), ip)
                record = read_record(7)
                self.assertIn("warning", record)
                self.assertGreaterEqual(record["count"], 1)
                self.assertIsNone(read_record(1), "loopback packets must not create duplicate events")
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                    self.fail("capture did not stop when its controller disconnected")
                self.assertEqual(process.returncode, 0, process.stderr.read().decode())
                process.stdout.close()
                process.stderr.close()


if __name__ == "__main__":
    unittest.main()
