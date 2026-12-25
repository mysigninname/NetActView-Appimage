# SPDX-License-Identifier: GPL-2.0-or-later
import json
import errno
import os
import pwd
import select
import shutil
import socket
import subprocess
import sys
import time
import unittest

HELPER = sys.argv.pop()
LIVE = os.environ.get("NETACTVIEW_TEST_ACTIVITY") == "1" and os.geteuid() == 0


class ActivityHelperTest(unittest.TestCase):
    def test_requires_pkexec(self):
        env = os.environ.copy()
        env.pop("PKEXEC_UID", None)
        for mode in ("--monitor", "--monitor-security"):
            result = subprocess.run([HELPER, mode], env=env, capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"pkexec", result.stderr)
            self.assertEqual(result.stdout, b"")

    @unittest.skipUnless(LIVE, "requires an explicitly enabled privileged tracing environment")
    def test_investigation_captures_selected_process_connect_stack(self):
        account = pwd.getpwnam("nobody")
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen()
        target_code = f"""
import socket, threading, time
def connect_from_worker():
    print(threading.get_native_id(), flush=True)
    while True:
        with socket.socket() as client:
            client.connect(('127.0.0.1', {server.getsockname()[1]}))
        time.sleep(0.25)
threading.Thread(target=connect_from_worker).start()
"""
        target = subprocess.Popen(
            ["python3", "-c", target_code],
            preexec_fn=lambda: (os.setgroups([]), os.setgid(account.pw_gid), os.setuid(account.pw_uid)),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        helper = None
        try:
            self.assertTrue(select.select([target.stdout], [], [], 5)[0])
            worker = int(target.stdout.readline())
            self.assertNotEqual(worker, target.pid)
            start_time = ""
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    with open(f"/proc/{target.pid}/stat", encoding="ascii") as stat_file:
                        fields = stat_file.read().rsplit(")", 1)[1].split()
                    start_time = fields[19]
                    break
                except (FileNotFoundError, IndexError):
                    time.sleep(0.01)
            self.assertTrue(start_time, "target process did not start")
            env = {"PKEXEC_UID": str(account.pw_uid)}
            helper = subprocess.Popen([HELPER, "--investigate", str(target.pid), start_time], env=env,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      bufsize=0)
            self.assertTrue(select.select([helper.stdout], [], [], 5)[0], "investigator did not start")
            ready = json.loads(helper.stdout.readline())
            self.assertEqual(ready["event"], "ready")
            deadline = time.monotonic() + 5
            received = ""
            while time.monotonic() < deadline:
                if not select.select([helper.stdout], [], [], deadline - time.monotonic())[0]:
                    break
                line = helper.stdout.readline()
                if not line:
                    break
                record = json.loads(line)
                if record.get("event") == "trace":
                    received += record["text"]
                if "connect(" in received and " > " in received:
                    break
            self.assertIn("connect(", received)
            self.assertIn(f"htons({server.getsockname()[1]})", received)
            self.assertIn(" > ", received)
        finally:
            if helper:
                helper.stdin.close()
                try:
                    helper.wait(5)
                except subprocess.TimeoutExpired:
                    helper.kill()
                    helper.wait()
                helper.stdout.close()
                helper.stderr.close()
            target.terminate()
            target.wait(5)
            target.stdout.close()
            server.close()

    @unittest.skipUnless(LIVE, "requires an explicitly enabled isolated root environment")
    def test_outbound_events_arrive_before_tcp_close(self):
        env = {"PKEXEC_UID": str(pwd.getpwnam("nobody").pw_uid)}
        process = subprocess.Popen([HELPER, "--monitor-security"], env=env, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            self.assertTrue(select.select([process.stdout], [], [], 5)[0], "security monitor did not start")
            ready = json.loads(process.stdout.readline())
            self.assertEqual(ready, {"event": "ready"})
            server = socket.socket(socket.AF_INET)
            client = socket.socket(socket.AF_INET)
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                server.bind(("127.0.0.1", 0))
                server.listen(1)
                client.connect(server.getsockname())
                peer, _ = server.accept()
                try:
                    udp.sendto(b"test", ("127.0.0.1", server.getsockname()[1]))
                    deadline = time.monotonic() + 5
                    buffer = b""
                    rows = []
                    while time.monotonic() < deadline and len(rows) < 2:
                        if not select.select([process.stdout], [], [], deadline - time.monotonic())[0]:
                            break
                        chunk = os.read(process.stdout.fileno(), 65536)
                        if not chunk:
                            self.fail("security monitor stopped")
                        buffer += chunk
                        while b"\n" in buffer:
                            line, buffer = buffer.split(b"\n", 1)
                            record = json.loads(line)
                            if record.get("event") == "outbound" and record.get("pid") == os.getpid():
                                rows.append(record)
                    for protocol in ("TCP", "UDP"):
                        self.assertTrue(any(row["protocol"] == protocol and
                                            row["remote"] == "127.0.0.1" and
                                            row["remotePort"] == server.getsockname()[1]
                                            for row in rows), rows)
                finally:
                    peer.close()
            finally:
                udp.close()
                client.close()
                server.close()
        finally:
            process.stdin.close()
            try:
                code = process.wait(5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                self.fail("security monitor did not stop")
            process.stdout.close()
            process.stderr.close()
        self.assertEqual(code, 0)

    @unittest.skipUnless(LIVE, "requires an explicitly enabled isolated root environment")
    def test_rejects_invalid_invocations(self):
        env = {"PKEXEC_UID": str(pwd.getpwnam("nobody").pw_uid)}
        for arguments in ([], ["--monitor", "extra"], ["--install"], ["--monitor-all"]):
            result = subprocess.run([HELPER, *arguments], env=env, stdin=subprocess.PIPE,
                                    capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
        for uid in ("0", "-1", "invalid", "4294967295"):
            result = subprocess.run([HELPER, "--monitor"], env={"PKEXEC_UID": uid},
                                    stdin=subprocess.PIPE, capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
        result = subprocess.run([HELPER, "--monitor"], env=env, input=b"",
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"pipes", result.stderr)

    @unittest.skipUnless(LIVE, "requires an explicitly enabled isolated root environment")
    def test_live_short_lived_activity(self):
        env = {"PKEXEC_UID": str(pwd.getpwnam("nobody").pw_uid)}
        process = subprocess.Popen([HELPER, "--monitor"], env=env, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        buffer = b""
        records = []

        def drain(seconds):
            nonlocal buffer
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                if not select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
                    break
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    self.fail("activity helper stopped: " + process.stderr.read().decode())
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    records.append(json.loads(line))

        def connection(family, address):
            server = socket.socket(family)
            server.bind((address, 0))
            server.listen(1)
            client = socket.socket(family)
            client.connect(server.getsockname())
            peer, _ = server.accept()
            return server, client, peer

        try:
            drain(0.5)
            self.assertIn({"event": "ready"}, records)
            with open(f"/proc/{process.pid}/status", encoding="ascii") as status_file:
                status = dict(line.rstrip("\n").split(":\t", 1) for line in status_file if ":\t" in line)
            nobody = pwd.getpwnam("nobody")
            self.assertEqual(status["Uid"].split(), [str(nobody.pw_uid)] * 4)
            self.assertEqual(int(status["CapEff"], 16), 1 << 39)
            self.assertEqual(status["NoNewPrivs"].strip(), "1")

            long_server, long_client, long_peer = connection(socket.AF_INET, "127.0.0.1")
            long_port = long_client.getsockname()[1]
            server, client, peer = connection(socket.AF_INET, "127.0.0.1")
            short_port = client.getsockname()[1]
            client.close()
            peer.close()
            server.close()
            unused = socket.socket(socket.AF_INET)
            unused.bind(("127.0.0.1", 0))
            refused_port = unused.getsockname()[1]
            unused.close()
            refused = socket.socket(socket.AF_INET)
            try:
                refused.connect(("127.0.0.1", refused_port))
                self.fail("connection to an unused port unexpectedly succeeded")
            except ConnectionRefusedError:
                pass
            finally:
                refused.close()
            udp_server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_server.bind(("127.0.0.1", 0))
            udp_server.settimeout(2)
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.sendto(b"test", udp_server.getsockname())
            udp_port = udp.getsockname()[1]
            udp_server_port = udp_server.getsockname()[1]
            udp_server.recvfrom(1024)
            udp.close()
            udp_server.close()
            failed_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            failed_udp.bind(("127.0.0.1", 0))
            failed_udp_port = failed_udp.getsockname()[1]
            with self.assertRaises(OSError):
                failed_udp.send(b"no destination")
            failed_udp.close()
            self.assertTrue(shutil.which("ping"), "ping is required for the live ICMP test")
            ping = subprocess.Popen(["ping", "-n", "-4", "-c", "1", "-W", "1", "127.0.0.1"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            _, ping_error = ping.communicate(timeout=5)
            self.assertEqual(ping.returncode, 0, ping_error)

            ipv6 = socket.has_ipv6
            if ipv6:
                try:
                    server6, client6, peer6 = connection(socket.AF_INET6, "::1")
                except OSError as error:
                    if error.errno not in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL,
                                           errno.ENETUNREACH, errno.EPROTONOSUPPORT):
                        raise
                    ipv6 = False
                else:
                    port6 = client6.getsockname()[1]
                    client6.close()
                    peer6.close()
                    server6.close()
                    udp6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                    udp6.sendto(b"test", ("::1", 9))
                    udp6.close()
                    ping6 = subprocess.Popen(["ping", "-n", "-6", "-c", "1", "-W", "1", "::1"],
                                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                    _, ping6_error = ping6.communicate(timeout=5)
                    self.assertEqual(ping6.returncode, 0, ping6_error)

            time.sleep(5.2)
            long_client.close()
            long_peer.close()
            long_server.close()
            drain(2)
            activity = [record for record in records if record["event"] == "activity"]
            self.assertTrue(any(row["protocol"] == "TCP" and row["pid"] == os.getpid()
                                and row["localPort"] == short_port and row["local"] == "127.0.0.1"
                                and row["remote"] == "127.0.0.1"
                                and 0 <= row["durationNs"] <= 5_000_000_000 for row in activity))
            self.assertFalse(any(row["protocol"] == "TCP" and row["localPort"] == long_port for row in activity))
            self.assertTrue(any(row["protocol"] == "TCP" and row["pid"] == os.getpid()
                                and row["remotePort"] == refused_port and row["direction"] == "attempt"
                                for row in activity))
            self.assertTrue(any(row["protocol"] == "UDP" and row["pid"] == os.getpid()
                                and row["remote"] == "127.0.0.1" and row["remotePort"] == udp_server_port
                                and row["direction"] == "sent" for row in activity))
            self.assertTrue(any(row["protocol"] == "UDP" and row["pid"] == os.getpid()
                                and row["remote"] == "127.0.0.1" and row["remotePort"] == udp_port
                                and row["direction"] == "received" for row in activity))
            self.assertFalse(any(row["protocol"] == "UDP" and row["localPort"] == failed_udp_port
                                 for row in activity))
            self.assertTrue(any(row["protocol"] == "ICMP" and row["pid"] == ping.pid
                                and row["process"] == "ping" and row["direction"] == "sent"
                                and row["remote"] == "127.0.0.1" for row in activity))
            if ipv6:
                self.assertTrue(any(row["protocol"] == "TCP" and row["localPort"] == port6
                                    and row["local"] == "::1" and row["remote"] == "::1" for row in activity))
                self.assertTrue(any(row["protocol"] == "UDP" and row["remote"] == "::1"
                                    and row["remotePort"] == 9 for row in activity))
                self.assertTrue(any(row["protocol"] == "ICMPv6" and row["pid"] == ping6.pid
                                    and row["direction"] == "sent" and row["remote"] == "::1"
                                    for row in activity))
            self.assertFalse([row for row in records if row["event"] in ("loss", "warning")], records)
        finally:
            process.stdin.close()
            try:
                code = process.wait(5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                self.fail("monitor did not stop when the controller disconnected")
            process.stdout.close()
            process.stderr.close()
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
