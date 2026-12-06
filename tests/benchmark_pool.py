#!/usr/bin/env python3
"""Run one miner against a fixed, offline VerusHash 2.3 Stratum job."""

import argparse
import json
import os
import re
import signal
import socket
import subprocess
import time
import urllib.request

from stratum import fixture, listener, receive, send


def read_api(port):
    for path in ("/status", "/summary", "/api", "/", "/api/status", "/api/summary"):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=0.5) as response:
                return json.load(response)
        except (OSError, ValueError):
            continue
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--vaim", action="store_true")
    parser.add_argument("--threads", type=int, default=16)
    parser.add_argument("--seconds", type=int, default=12)
    parser.add_argument("--kernel", default="auto")
    parser.add_argument("--no-affinity", action="store_true")
    parser.add_argument("--log", required=True)
    args = parser.parse_args()
    with listener() as pool, listener() as reserve, open(args.log, "w+") as log:
        port = reserve.getsockname()[1]
        reserve.close()
        endpoint = f"stratum+tcp://127.0.0.1:{pool.getsockname()[1]}"
        user = "offline-bench.ryzen-test"
        if args.vaim:
            command = [args.binary, "-c", endpoint, "-u", user, "-p", "x", "--cpu", str(args.threads),
                       "--vh23", "--no-color"]
        else:
            command = [args.binary, "-o", endpoint, "-u", "offline-bench", "--worker", "ryzen-test",
                       "-t", str(args.threads), "--kernel", args.kernel]
            if args.no_affinity:
                command.append("--no-affinity")
        command += ["--api-port", str(port)]
        proc = subprocess.Popen(["/usr/bin/time", "-f", "resources rss_kib=%M user_s=%U sys_s=%S", *command],
                                stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        shares = 0
        measurements = []
        try:
            with pool.accept()[0] as sock, sock.makefile("rb") as stream:
                sock.settimeout(4)
                sub = receive(stream, "mining.subscribe")
                send(sock, id=sub["id"], result=["bench-session", "20a1b2c3"])
                auth = receive(stream, "mining.authorize")
                assert auth["params"] == [user, "x"], auth
                send(sock, id=auth["id"], result=True)
                send(sock, method="mining.set_target", params=["0000000f" + "ff" * 28], id=None)
                send(sock, method="mining.notify", params=fixture("benchmark"), id=None)
                end = time.monotonic() + args.seconds
                next_sample = time.monotonic() + 5.25
                sock.setblocking(False)
                buf = b""
                while time.monotonic() < end:
                    try:
                        part = sock.recv(16384)
                        if not part:
                            raise RuntimeError("benchmark connection closed")
                        buf += part
                    except BlockingIOError:
                        pass
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        request = json.loads(line)
                        shares += request.get("method") == "mining.submit"
                        send(sock, id=request["id"], result=True)
                    if time.monotonic() >= next_sample:
                        sample = read_api(port)
                        if sample is not None:
                            measurements.append(sample)
                        next_sample += 5
                    time.sleep(0.02)
                # Wait for the child while the mock connection still exists.
                os.killpg(proc.pid, signal.SIGINT)
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGTERM)
        finally:
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        log.seek(0)
        output = log.read()
        rates = [float(x) for x in re.findall(r"total ([0-9.]+) MH/s avg", output)]
        worker_match = re.search(r"Cpu workers=(\d+)", output) if args.vaim else None
        worker_count = int(worker_match.group(1)) if worker_match else (
            measurements[0]["threads"] if measurements else None
        )
        if worker_count != args.threads:
            raise RuntimeError(f"requested {args.threads} workers, observed {worker_count}")
        resources = re.findall(r"resources rss_kib=(\d+) user_s=([0-9.]+) sys_s=([0-9.]+)", output)
        print(json.dumps({"vaim": args.vaim, "threads": worker_count, "seconds": args.seconds,
                          "shares_mock": shares, "vaim_reported_mhs": rates,
                          "resources": resources[-1] if resources else None,
                          "status": measurements}, separators=(",", ":")))


if __name__ == "__main__":
    main()
