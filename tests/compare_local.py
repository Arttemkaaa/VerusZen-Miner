#!/usr/bin/env python3
"""Run a block-randomized local VerusHash 2.3 comparison with VAIM."""

import argparse
import hashlib
from pathlib import Path
import json
import random
import statistics
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vaim", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--threads", required=True, type=int)
    parser.add_argument("--cpus", help="taskset CPU list, identical for every process")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--seconds", type=int, default=8)
    parser.add_argument("--candidate", action="append", required=True, metavar="LABEL=ELF,KERNEL")
    args = parser.parse_args()
    if args.rounds < 3 or args.seconds < 7:
        parser.error("use at least three rounds of seven seconds")

    candidates = [("VAIM", args.vaim.resolve(), None)]
    for item in args.candidate:
        label, spec = item.split("=", 1)
        binary, kernel = spec.rsplit(",", 1)
        if not label or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in label):
            parser.error(f"invalid candidate label {label}")
        candidates.append((label, Path(binary).resolve(), kernel))
    if len({name for name, _, _ in candidates}) != len(candidates):
        parser.error("duplicate candidate labels")
    args.out.mkdir(parents=True, exist_ok=True)
    setup = ["taskset", "-c", args.cpus] if args.cpus else []
    rng = random.Random(203)
    samples = {name: [] for name, _, _ in candidates}
    checksums = {}
    for name, binary, _ in candidates:
        with binary.open("rb") as executable:
            checksums[name] = hashlib.file_digest(executable, "sha256").hexdigest()
    bench = Path(__file__).with_name("benchmark_pool.py")

    for number in range(1, args.rounds + 1):
        order = list(candidates)
        rng.shuffle(order)
        for name, binary, kernel in order:
            stem = args.out / f"{number}-{name}"
            command = setup + [sys.executable, str(bench), str(binary), "--threads", str(args.threads),
                               "--seconds", str(args.seconds), "--log", str(stem.with_suffix(".log"))]
            if kernel is None:
                command.append("--vaim")
            else:
                command.extend(["--kernel", kernel, "--no-affinity"])
            result = json.loads(subprocess.check_output(command, text=True, timeout=args.seconds + 20))
            rate = result["vaim_reported_mhs"][0] if kernel is None else result["status"][0]["hashrate"]["total_hs"] / 1e6
            if rate <= 0:
                raise RuntimeError(f"zero hash rate for {name}")
            samples[name].append(rate)
            result.update(binary_sha256=checksums[name], kernel=kernel)
            stem.with_suffix(".json").write_text(json.dumps(result, indent=2) + "\n")
            print(f"{number} {name}: {rate:.3f} MH/s", flush=True)

    table = {}
    for name, rates in samples.items():
        ratios = [rate / vaim - 1.0 for rate, vaim in zip(rates, samples["VAIM"], strict=True)]
        table[name] = {"mhs": rates, "median_mhs": statistics.median(rates),
                       "vs_vaim_pct": [100 * ratio for ratio in ratios],
                       "median_paired_pct": 100 * statistics.median(ratios)}
    report = {"threads": args.threads, "cpus": args.cpus, "seconds": args.seconds, "results": table}
    (args.out / "summary.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
