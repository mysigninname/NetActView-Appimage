#!/usr/bin/env python3
import json
import os
import pwd
import select
import socket
import subprocess
import sys
import threading
import time


def main():
    if os.environ.get("NETACTVIEW_TEST_BPF") != "1":
        print("Set NETACTVIEW_TEST_BPF=1 to enable the privileged live eBPF test.")
        return 77
    if os.geteuid() != 0:
        print("The live eBPF test must run as root.", file=sys.stderr)
        return 1
    account = next((entry for entry in pwd.getpwall() if entry.pw_uid > 0), None)
    if account is None:
        print("No non-root account is available for the helper privilege-drop test.", file=sys.stderr)
        return 1

    helper = sys.argv[1]
    process = subprocess.Popen(
        [helper, "--capture", "lo", "--with-attribution"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**os.environ, "PKEXEC_UID": str(account.pw_uid)},
        bufsize=1,
    )
    try:
        ready, _, _ = select.select([process.stdout], [], [], 10)
        if not ready:
            raise RuntimeError("The helper did not report readiness within 10 seconds.")
        response = json.loads(process.stdout.readline())
        if response.get("ready") is not True or response.get("attributionReady") is not True:
            raise RuntimeError(f"Unexpected helper startup response: {response!r}")
        with open(f"/proc/{process.pid}/status", encoding="ascii") as status_file:
            status = dict(line.rstrip().split(":", 1) for line in status_file if ":" in line)
        if [int(value) for value in status["Uid"].split()] != [account.pw_uid] * 4:
            raise RuntimeError(f"Capture helper did not drop user privileges: {status['Uid']!r}")
        if any(int(status[key].strip(), 16) for key in ("CapEff", "CapPrm", "CapInh")):
            raise RuntimeError("Capture helper retained Linux capabilities.")

        allowed_cpus = sorted(os.sched_getaffinity(0))
        os.sched_setaffinity(0, {allowed_cpus[-1]})
        query = bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001")
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as dns_socket:
            dns_socket.bind(("::1", 0))
            dns_socket.sendto(query, ("::1", 53))
            first_port = dns_socket.getsockname()[1]

        def read_attribution(timeout):
            deadline = time.monotonic() + timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                    return None
                candidate = json.loads(process.stdout.readline())
                if candidate.get("attribution") is True:
                    return candidate

        event = read_attribution(3)
        if event is None:
            raise RuntimeError("No process-attribution event was received for the DNS query.")
        with open("/proc/self/comm", encoding="ascii") as comm_file:
            expected_process = comm_file.read().strip()
        expected = {
            "attribution": True,
            "process": expected_process,
            "transport": "UDP",
            "client": "::1",
            "clientPort": first_port,
            "server": "::1",
            "serverPort": 53,
            "id": 0x1234,
            "name": "example.com",
            "type": 1,
            "class": 1,
        }
        for field, value in expected.items():
            if event.get(field) != value:
                raise RuntimeError(f"Unexpected attribution field {field}: {event!r}")
        if not str(event.get("pid", "")).isdecimal():
            raise RuntimeError(f"The helper did not return a numeric PID: {event!r}")
        print(json.dumps(event, sort_keys=True))

        failures = []
        threaded_ports = []

        def send_threaded_query():
            try:
                with open("/proc/thread-self/comm", "w", encoding="ascii") as comm_file:
                    comm_file.write("dns-worker")
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as dns_socket:
                    dns_socket.bind(("::1", 0))
                    dns_socket.sendto(query, ("::1", 53))
                    threaded_ports.append(dns_socket.getsockname()[1])
            except OSError as error:
                failures.append(error)

        thread = threading.Thread(target=send_threaded_query)
        thread.start()
        thread.join(timeout=3)
        if thread.is_alive() or failures:
            raise RuntimeError(f"Threaded sender failed: {failures!r}")
        threaded_event = read_attribution(3)
        if threaded_event is None:
            raise RuntimeError("No process-attribution event was received from the sender thread.")
        if (threaded_event.get("transport") != "UDP" or threaded_event.get("id") != 0x1234 or
                threaded_event.get("pid") != event["pid"] or threaded_event.get("process") != expected_process or
                threaded_event.get("server") != "::1" or
                threaded_event.get("client") != "::1" or
                threaded_event.get("clientPort") != threaded_ports[0]):
            raise RuntimeError(f"Unexpected threaded attribution: {threaded_event!r}")
        print(json.dumps(threaded_event, sort_keys=True))
    except Exception as error:
        process.stdin.close()
        process.wait(timeout=5)
        detail = process.stderr.read().strip()
        if detail:
            raise RuntimeError(f"{error}\nHelper output: {detail}") from error
        raise
    finally:
        if process.poll() is None:
            process.stdin.close()
            process.wait(timeout=5)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(error, file=sys.stderr)
        raise SystemExit(1)
