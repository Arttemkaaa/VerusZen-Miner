#!/usr/bin/env python3
"""Loopback Verus Stratum integration test with a portable hash oracle."""

import json
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request


def listener():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    server.settimeout(10)
    return server


def send(sock, **message):
    sock.sendall(json.dumps(message).encode() + b"\n")


def receive(stream, method):
    line = stream.readline()
    assert line, f"connection closed waiting for {method}"
    message = json.loads(line)
    assert message["method"] == method, message
    return message


def fixture(job="mock", clean=True, pbaas=True):
    solution = bytearray((17 * i + 3) % 256 for i in range(125))
    solution[:8] = bytes.fromhex("0900000000010400" if pbaas else "0900000000000400")
    return [job, "04000100", "23" * 32, "54" * 32, "67" * 32,
            "c72a3769", "ffff001d", clean, solution.hex()]


def check_share(binary, message, job, prefix, target):
    user, job_id, ntime, suffix, solution = message["params"]
    assert user == "loopback-wallet.codex-test", message
    assert job_id == job[0] and ntime == job[5]
    assert len(suffix) == 64 - len(prefix)
    assert len(solution) == 2694 and solution.startswith("fd4005" + job[8])
    raw = bytearray.fromhex("".join(job[1:5]) + ntime + job[6] + prefix + suffix + solution)
    if raw[148]:
        raw[4:100] = bytes(96)
        raw[104:140] = bytes(36)
        raw[151:215] = bytes(64)
    digest = subprocess.check_output([binary, "--hash-hex", raw.hex()], text=True)
    assert int.from_bytes(bytes.fromhex(digest.strip()), "little") <= int(target, 16), digest


def main(binary):
    with listener() as failover, listener() as pool, listener() as http_reservation:
        http_port = http_reservation.getsockname()[1]
        http_reservation.close()
        command = [binary, "-t", "2", "--wallet", "loopback-wallet", "--worker", "codex-test",
                   "--api-port", str(http_port), "--share-timeout", "12", "--thread-stats", "--debug"]
        for server in (failover, pool):
            command += ["--pool", f"127.0.0.1:{server.getsockname()[1]}"]
        with tempfile.TemporaryFile(mode="w+") as log, subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=log, text=True
        ) as miner:
            try:
                with failover.accept()[0]:
                    pass
                with pool.accept()[0] as sock, sock.makefile("rb") as stream:
                    sock.settimeout(8)
                    sub = receive(stream, "mining.subscribe")
                    prefix = "20007655"
                    send(sock, id=sub["id"], result=["mock-session", prefix])
                    auth = receive(stream, "mining.authorize")
                    assert auth["params"] == ["loopback-wallet.codex-test", "x"], auth
                    target = "0000" + "ff" * 30
                    job = fixture()
                    send(sock, method="mining.set_target", params=[target], id=None)
                    send(sock, method="mining.notify", params=job, id=None)
                    send(sock, id=str(auth["id"]), result=True)

                    first = receive(stream, "mining.submit")
                    second = receive(stream, "mining.submit")
                    assert first["id"] != second["id"] and first["params"] != second["params"]
                    check_share(binary, first, job, prefix, target)
                    check_share(binary, second, job, prefix, target)
                    send(sock, id=str(second["id"]), result=True)
                    send(sock, method="mining.notify", params=job, id=None)
                    third = receive(stream, "mining.submit")
                    assert third["params"] not in (first["params"], second["params"])
                    send(sock, id=third["id"], result=False, error=[22, "duplicate share", None])

                    # Change both extranonce layout and PoW canonicalization.
                    prefix2 = "1234567890abcdef"
                    job2 = fixture("next", pbaas=False)
                    send(sock, method="mining.set_extranonce", params=[prefix2, 24], id=None)
                    send(sock, method="mining.set_difficulty", params=[8], id=None)
                    send(sock, method="mining.notify", params=job2, id=None)
                    seen = {tuple(first["params"]), tuple(second["params"]), tuple(third["params"])}
                    began = time.monotonic()
                    checked_new = False
                    while time.monotonic() - began < 5.2 or not checked_new:
                        item = receive(stream, "mining.submit")
                        fields = tuple(item["params"])
                        assert fields not in seen, item
                        seen.add(fields)
                        if fields[1] == "next" and not checked_new:
                            check_share(binary, item, job2, prefix2, target)
                            checked_new = True
                            send(sock, id=item["id"], result=False, error={"code": 21, "message": "job not found"})
                        else:
                            send(sock, id=item["id"], result=True)
                    send(sock, id=first["id"], result=True)
                    with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/status", timeout=3) as response:
                        status = json.load(response)
                    assert status["algorithm"] == "VerusHash 2.3" and status["connections"] == 2
                    assert len(status["thread_hashes"]) == 2
                    assert status["shares"]["duplicate"] == 1 and status["shares"]["stale"] == 1
                    time.sleep(0.1)
                    miner.send_signal(signal.SIGINT)
                    stdout, _ = miner.communicate(timeout=5)
                    log.seek(0)
                    stderr = log.read()
                    assert miner.returncode == 0, stderr
                    result = json.loads(stdout)
                    assert result["shares"]["accepted"] > 2, result
                    assert f"Share accepted id={first['id']} " in stderr, stderr
                    assert "timed out" not in stderr, stderr
            except BaseException:
                miner.kill()
                miner.communicate()
                log.seek(0)
                print(log.read(), file=sys.stderr)
                raise


if __name__ == "__main__":
    main(sys.argv[1])
