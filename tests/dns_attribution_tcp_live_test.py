#!/usr/bin/env python3
import json
import os
import pwd
import select
import socket
import struct
import subprocess
import sys
import time


def run_family(family, address):
    account = next(entry for entry in pwd.getpwall() if entry.pw_uid > 0)
    query = bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001")
    answer = bytearray(query)
    answer[2:4] = b"\x81\x80"
    answer[7] = 1
    answer += bytes.fromhex("c00c00010001000000010004c0000203")

    with socket.socket(family, socket.SOCK_STREAM) as listener:
        listener.bind((address, 53))
        listener.listen(1)
        listener.settimeout(3)
        with socket.create_connection((address, 53), timeout=3) as client, listener.accept()[0] as server:
            server.settimeout(3)
            client_port = client.getsockname()[1]
            process = subprocess.Popen(
                [sys.argv[1], "--capture", "lo", "--with-attribution"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env={**os.environ, "PKEXEC_UID": str(account.pw_uid)},
            )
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
                        raise RuntimeError("Capture helper stopped unexpectedly.")
                    buffer += chunk
                line, buffer = buffer.split(b"\n", 1)
                return json.loads(line)

            try:
                ready = read_record(10)
                if not ready or not ready.get("attributionReady"):
                    raise RuntimeError(f"Attribution failed to start: {ready!r}")
                with socket.socket(family, socket.SOCK_DGRAM) as udp:
                    udp.sendto(query, (address, 53))
                    udp_port = udp.getsockname()[1]
                client.sendall(struct.pack("!H", len(query)) + query)
                request = b""
                while len(request) < len(query) + 2:
                    chunk = server.recv(len(query) + 2 - len(request))
                    if not chunk:
                        raise RuntimeError("TCP client closed before sending the query.")
                    request += chunk
                server.sendall(struct.pack("!H", len(answer)) + answer)
                udp_event = snapshot = sent = result = None
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and not all((udp_event, snapshot, sent, result)):
                    record = read_record(max(0, deadline - time.monotonic()))
                    if record is None:
                        break
                    if "attributionError" in record or "warning" in record:
                        raise RuntimeError(f"Attribution warning: {record!r}")
                    if record.get("attribution") and record.get("transport") == "UDP" and \
                            record.get("clientPort") == udp_port:
                        udp_event = record
                    elif record.get("attribution") and record.get("transport") == "TCP" and \
                            record.get("clientPort") == client_port:
                        if record.get("snapshot"):
                            snapshot = record
                        else:
                            sent = record
                    elif record.get("transport") == "TCP" and record.get("clientPort") == client_port:
                        result = record
                if not all((udp_event, snapshot, sent, result)):
                    raise RuntimeError(f"Missing DNS events: {udp_event=}, {snapshot=}, {sent=}, {result=}")
                for event in (snapshot, sent):
                    if (event["pid"] != udp_event["pid"] or event["process"] != udp_event["process"] or
                            event["client"] != address or event["server"] != address or event["serverPort"] != 53):
                        raise RuntimeError(f"Incorrect TCP attribution: {event!r}")
                if result.get("name") != "example.com" or result.get("result") != "A: 192.0.2.3":
                    raise RuntimeError(f"Incorrect TCP capture: {result!r}")
                print(f"{address}: TCP startup snapshot, send attribution, and existing-connection capture passed")
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                    raise RuntimeError("Capture helper did not stop.")
                detail = process.stderr.read().decode(errors="replace").strip()
                process.stdout.close()
                process.stderr.close()
                if process.returncode:
                    raise RuntimeError(f"Capture helper failed: {detail}")

def main():
    if os.environ.get("NETACTVIEW_TEST_BPF") != "1":
        print("Set NETACTVIEW_TEST_BPF=1 to enable the privileged live eBPF test.")
        return 77
    if os.geteuid() != 0:
        raise RuntimeError("The live eBPF test must run as root.")
    if os.environ.get("NETACTVIEW_TEST_IPV6_ONLY") == "1":
        print("IPv4 live test skipped: NETACTVIEW_TEST_IPV6_ONLY=1.")
    else:
        run_family(socket.AF_INET, "127.0.0.1")
    run_family(socket.AF_INET6, "::1")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(error, file=sys.stderr)
        raise SystemExit(1)
