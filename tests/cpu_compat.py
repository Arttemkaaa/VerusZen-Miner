#!/usr/bin/env python3
"""Execute full self-test and normal runtime dispatch on emulated CPU models."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def run(prefix, binary, *flags):
    result = subprocess.run([*prefix, str(binary), *flags], capture_output=True, text=True, timeout=100)
    if result.returncode != 0:
        raise RuntimeError(f"{prefix} {flags}: exit {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("binaries", type=Path, nargs="+")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    profiles = [
        ("baseline", "qemu64,-avx,-xsave,-aes,-pclmulqdq", "portable"),
        ("zen2", "EPYC-Rome-v1", "aes-avx"),
        ("zen3", "EPYC-Milan-v1", "aes-avx"),
        ("zen4", "EPYC-Genoa-v1", "aes-avx"),
        ("zen2-no-avx", "EPYC-Rome-v1,-avx,-avx2,-xsave", "aes"),
        ("native-zen5", None, "interleave2"),
    ]
    for binary in args.binaries:
        binary = binary.resolve()
        with binary.open("rb") as executable:
            digest = hashlib.file_digest(executable, "sha256").hexdigest()
        for name, cpu, expected in profiles:
            prefix = [str(args.qemu.resolve()), "-cpu", cpu] if cpu else []
            result = run(prefix, binary, "--self-test")
            assert "self-test passed" in result.stdout, result.stdout
            benchmark = run(prefix, binary, "--benchmark", "--threads", "1", "--seconds", "1", "--no-affinity")
            status = json.loads(benchmark.stdout)
            runtime = status["cpu"]
            assert runtime["kernel"] == expected, (name, runtime)
            assert status["total_hashes"] > 0, (name, status)
            rejected = None
            if not runtime["features"]["avx512f"] or not runtime["features"]["vaes"]:
                unsupported = subprocess.run([*prefix, str(binary), "--benchmark", "--kernel", "vaes-vpcl512"],
                                             capture_output=True, text=True, timeout=100)
                assert unsupported.returncode == 1 and "requested kernel unavailable" in unsupported.stderr, unsupported
                rejected = unsupported.returncode
            record = {"profile": name, "qemu_cpu": cpu, "binary_sha256": digest, "cpu": runtime,
                      "self_test": result.stdout.strip(), "emulator_warnings": result.stderr.splitlines(),
                      "unsupported_kernel_exit": rejected}
            out = args.out / f"{binary.parent.name}-{name}.json"
            out.write_text(json.dumps(record, indent=2) + "\n")
            print(f"{binary.parent.name} {name}: {runtime['kernel']} PASS", flush=True)


if __name__ == "__main__":
    main()
