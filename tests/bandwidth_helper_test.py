# SPDX-License-Identifier: GPL-2.0-or-later
import json
import os
import pwd
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest

HELPER = sys.argv.pop()
LIVE = os.environ.get("NETACTVIEW_TEST_BANDWIDTH") == "1" and os.geteuid() == 0
# CAP_BPF only: needed to read the kernel counters.
EXPECTED_CAPABILITIES = 1 << 39


def nobody_env():
    env = {"PATH": "/usr/bin:/bin", "PKEXEC_UID": str(pwd.getpwnam("nobody").pw_uid)}
    return env


class BandwidthHelperTest(unittest.TestCase):
    def test_requires_pkexec(self):
        env = os.environ.copy()
        env.pop("PKEXEC_UID", None)
        result = subprocess.run([HELPER, "--monitor", "lo"], env=env, text=True,
                                capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pkexec", result.stderr)
        self.assertEqual(result.stdout, "")

    @unittest.skipUnless(LIVE, "argument checks require an explicitly enabled isolated root environment")
    def test_rejects_invalid_arguments_and_users(self):
        env = nobody_env()
        for arguments in (["--monitor", "any"], ["--monitor", "missing0"], ["--monitor", "a/b"],
                          ["--monitor", "interface-name-too-long"], ["--monitor"], ["--monitor-all", "x"],
                          ["--monitor", "lo", "--udp"], ["--monitor-all", "--monitor-all"],
                          ["--capture", "lo"], []):
            result = subprocess.run([HELPER, *arguments], env=env, text=True, stdin=subprocess.PIPE,
                                    capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0, arguments)
            self.assertEqual(result.stdout, "", arguments)
        for uid in ("0", "not-a-uid", "4294967295", "-1"):
            env["PKEXEC_UID"] = uid
            result = subprocess.run([HELPER, "--monitor", "lo"], env=env, text=True, stdin=subprocess.PIPE,
                                    capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0, uid)
            self.assertEqual(result.stdout, "")
        result = subprocess.run([HELPER, "--monitor", "lo"], env=nobody_env(), input="", text=True,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pipes", result.stderr)

    @unittest.skipUnless(LIVE, "live monitoring requires an explicitly enabled isolated root environment")
    def test_attributes_loopback_traffic_with_reduced_privileges(self):
        process = subprocess.Popen([HELPER, "--monitor", "lo"], env=nobody_env(),
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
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
                    self.fail("monitor stopped: " + process.stderr.read().decode())
                buffer += chunk
            line, buffer = buffer.split(b"\n", 1)
            return json.loads(line)

        stop = threading.Event()

        def traffic():
            with socket.socket() as server:
                server.bind(("127.0.0.1", 0))
                server.listen(1)
                with socket.create_connection(server.getsockname()) as client:
                    peer, _ = server.accept()
                    with peer, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_server, \
                         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_client:
                        udp_server.bind(("127.0.0.1", 0))
                        while not stop.is_set():
                            client.sendall(b"x" * 32768)
                            peer.recv(65536)
                            udp_client.sendto(b"y" * 1024, udp_server.getsockname())
                            udp_server.recv(2048)
                            time.sleep(0.05)

        worker = threading.Thread(target=traffic)
        try:
            self.assertEqual(read_record(5), {"ready": True})
            with open(f"/proc/{process.pid}/status", encoding="ascii") as status_file:
                status = dict(line.rstrip("\n").split(":\t", 1) for line in status_file if ":\t" in line)
            nobody = pwd.getpwnam("nobody")
            self.assertEqual(status["Uid"].split(), [str(nobody.pw_uid)] * 4)
            self.assertEqual(status["Gid"].split(), [str(nobody.pw_gid)] * 4)
            self.assertEqual(int(status["CapEff"], 16), EXPECTED_CAPABILITIES)
            self.assertEqual(int(status["CapPrm"], 16), EXPECTED_CAPABILITIES)
            self.assertEqual(int(status["CapBnd"], 16), EXPECTED_CAPABILITIES)
            self.assertEqual(int(status["CapInh"], 16), 0)
            self.assertEqual(int(status["CapAmb"], 16), 0)
            self.assertEqual(status["NoNewPrivs"].strip(), "1")
            worker.start()
            found = None
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                record = read_record(deadline - time.monotonic())
                if record is None:
                    break
                self.assertIn(record["event"], ("set", "remove", "remote"))
                # Loopback traffic is counted at both ends: the client's sent and the peer's received.
                if (record["event"] == "set" and record["pid"] == os.getpid() and record["sent"] > 0
                        and record["received"] > 0):
                    found = record
                    break
            self.assertIsNotNone(found, "traffic from the root-owned test process was not attributed")
            self.assertEqual(found["uid"], 0)
            self.assertEqual(found["device"], "lo")
            self.assertIn("python", found["name"])
            remote = None
            deadline = time.monotonic() + 10
            while remote is None and time.monotonic() < deadline:
                record = read_record(deadline - time.monotonic())
                if record is None:
                    break
                if record["event"] == "remote" and record["id"] == found["id"]:
                    self.assertEqual(set(record), {"event", "id", "address", "sent", "received",
                                                   "sentRate", "receivedRate"})
                    remote = record
            self.assertIsNotNone(remote, "no per-address traffic was reported")
            self.assertEqual(remote["address"], "127.0.0.1")
            self.assertGreater(remote["sent"], 0)
            self.assertGreater(remote["sentRate"], 0)
            self.assertGreater(remote["receivedRate"], 0)

            # A program that exits within a fraction of a second is still named.
            child = subprocess.run([sys.executable, "-c",
                                    "import os, socket\n"
                                    "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                                    "s.sendto(b'z' * 3000, ('127.0.0.1', 9))\n"
                                    "print(os.getpid())"], capture_output=True, text=True, timeout=5)
            child_pid = int(child.stdout)
            short = None
            deadline = time.monotonic() + 10
            while short is None and time.monotonic() < deadline:
                record = read_record(deadline - time.monotonic())
                if record is None:
                    break
                if record["event"] == "set" and record["pid"] == child_pid:
                    short = record
            self.assertIsNotNone(short, "traffic of a short-lived process was not attributed")
            self.assertIn("python", short["name"])
            self.assertGreaterEqual(short["sent"], 3000)

            if shutil.which("ping"):
                ping = subprocess.Popen(
                    ["ping", "-n", "-4", "-c", "3", "-s", "56", "-i", "0.1", "127.0.0.1"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                _, ping_error = ping.communicate(timeout=10)
                self.assertEqual(ping.returncode, 0, ping_error)
                ping_record = None
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    record = read_record(deadline - time.monotonic())
                    if record is None:
                        break
                    if record["event"] == "set" and record["pid"] == ping.pid:
                        ping_record = record
                        break
                self.assertIsNotNone(ping_record, "ICMP echo traffic was not attributed to ping")
                self.assertIn("ping", ping_record["name"].lower())
                self.assertGreaterEqual(ping_record["sent"], 3 * 84)
                self.assertGreaterEqual(ping_record["received"], 3 * 84)
        finally:
            stop.set()
            if worker.is_alive():
                worker.join(5)
            process.stdin.close()
            try:
                code = process.wait(5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                self.fail("monitor did not stop when its controller pipe closed")
            process.stdout.close()
            process.stderr.close()
        self.assertEqual(code, 0)


    @unittest.skipUnless(LIVE, "live monitoring requires an explicitly enabled isolated root environment")
    def test_attributes_connections_without_socket_use(self):
        # A connection opened before monitoring that only carries kernel keepalive probes.
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        client = socket.create_connection(server.getsockname())
        peer, _ = server.accept()
        for end in (client, peer):
            end.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            end.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 1)
            end.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 1)
        process = subprocess.Popen([HELPER, "--monitor", "lo"], env=nobody_env(),
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        # A program that closes a connection, after which the kernel resets it on its behalf.
        closer = None
        records = {}
        try:
            stream = process.stdout
            self.assertEqual(json.loads(stream.readline()), {"ready": True})
            closer = subprocess.Popen([sys.executable, "-c",
                                       "import socket, sys, time\n"
                                       "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(1)\n"
                                       "print(s.getsockname()[1], flush=True)\n"
                                       "c, _ = s.accept(); c.sendall(b'hello'); c.close()\n"
                                       "time.sleep(30)"], stdout=subprocess.PIPE, text=True)
            port = int(closer.stdout.readline())
            with socket.create_connection(("127.0.0.1", port)) as late:
                late.recv(5)
                time.sleep(0.3)
                late.sendall(b"after close")  # answered by a reset from the kernel
                time.sleep(0.3)
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if not select.select([stream], [], [], deadline - time.monotonic())[0]:
                    break
                record = json.loads(stream.readline())
                if record["event"] == "set":
                    records[record["pid"]] = record
        finally:
            if closer:
                closer.kill()
                closer.wait()
                closer.stdout.close()
            process.stdin.close()
            process.wait(5)
            process.stdout.close()
            process.stderr.close()
            for end in (client, peer, server):
                end.close()
        self.assertIn(os.getpid(), records, "keepalive traffic of a connection opened before start")
        self.assertGreater(records[os.getpid()]["sent"], 0)
        self.assertIn(closer.pid, records, "traffic of the closing program")
        self.assertNotIn(0, records, "traffic was left without a process")


if __name__ == "__main__":
    unittest.main()
