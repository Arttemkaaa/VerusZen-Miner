#!/usr/bin/env python3
"""Check emitted x86 instructions against the executable's dispatch boundaries."""

import collections
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from iced_x86 import CpuidFeature, Decoder, Mnemonic


FEATURE_NAMES = {getattr(CpuidFeature, name): name for name in dir(CpuidFeature)
                 if name.isupper() and isinstance(getattr(CpuidFeature, name), int)}
BASELINE = frozenset({"INTEL8086", "INTEL186", "INTEL286", "INTEL386", "INTEL486",
                      "X64", "CMOV", "CPUID", "SSE", "SSE2", "MULTIBYTENOP", "PAUSE"})
NATIVE = frozenset({"AES", "PCLMULQDQ", "SSSE3", "SSE4_1"})
NATIVE_SYMBOL = re.compile(r"^(?:haraka|aesenc|load_constants\b|test_haraka\b|"
                           r"__verusclmul|verusclhash(?:\b|_)|vz_vex_)")
PARALLEL_SYMBOL = re.compile(r"(?:^| )vz::(?:\(anonymous namespace\)::)?(?:parallel_\w+|"
                             r"step<|scalar<|wide2<|wide_aes\(|pack\(|initialize\(|finish\(|"
                             r"reduce\(|vaes(?:256|512)_final\()")
WIDE_AES_SYMBOL = re.compile(r"::(?:wide_aes\(|vaes(?:256|512)_final\(|wide2<true>|parallel_vaes(?:256|512)\()")
WIDE_MUL_SYMBOL = re.compile(r"::(?:wide2<|parallel_(?:vpcl256|vaes256|vaes512)\()")
ZMM_SYMBOL = re.compile(r"::(?:parallel_vaes512\(|vaes512_final\(|pack\()")
XCR_SYMBOL = re.compile(r"^vz::(?:(?:cpu_features|supported|automatic_kernel|init_hash)\(|"
                        r"\(anonymous namespace\)::execute\()")


def instruction_stream(binary):
    symbol = "<none>"
    raw = subprocess.check_output(["objdump", "-dwC", str(binary)], text=True)
    for line in raw.splitlines():
        match = re.fullmatch(r"[0-9a-f]+ <(.*)>:", line.strip())
        if match:
            symbol = match[1]
            continue
        fields = line.split("\t", 2)
        if len(fields) < 3 or not re.fullmatch(r"\s*[0-9a-f]+:", fields[0]):
            continue
        code = bytes.fromhex(fields[1])
        if code:
            address = int(fields[0].strip()[:-1], 16)
            instruction = Decoder(64, code, ip=address).decode()
            if instruction.is_invalid or len(instruction) != len(code):
                raise ValueError(f"Unable to decode {address:#x} in {symbol}")
            yield symbol, instruction


def allowed(symbol, instruction, feature):
    if feature in BASELINE:
        return True
    if feature == "CET_IBT":
        return instruction.mnemonic in (Mnemonic.ENDBR64, Mnemonic.ENDBR32)
    if feature == "XSAVE":
        # XGETBV itself is the OS-state probe. This exception does not cover
        # XSAVE state writes or a probe in code that bypasses feature detection.
        return instruction.mnemonic == Mnemonic.XGETBV and XCR_SYMBOL.search(symbol)
    legacy = NATIVE_SYMBOL.search(symbol) and "_port" not in symbol
    parallel = PARALLEL_SYMBOL.search(symbol)
    if feature in NATIVE:
        return legacy or parallel
    if feature == "AVX":
        # ThinLTO names one VEX CLHash specialization after the shared loop.
        return parallel or symbol.startswith(("vz_vex_", "verusclhash_sv2_2_loop("))
    if feature == "AVX2":
        return parallel
    if feature == "AVX512F":
        return ZMM_SYMBOL.search(symbol)
    if feature == "VAES":
        return WIDE_AES_SYMBOL.search(symbol)
    if feature == "VPCLMULQDQ":
        return WIDE_MUL_SYMBOL.search(symbol)
    return False


def main(binary):
    counts = collections.Counter()
    use = collections.defaultdict(set)
    violations = []
    instruction_count = 0
    for symbol, instruction in instruction_stream(binary):
        instruction_count += 1
        for flag in instruction.cpuid_features():
            feature = FEATURE_NAMES[flag]
            counts[feature] += 1
            if feature in BASELINE:
                continue
            use[feature].add(symbol)
            if not allowed(symbol, instruction, feature):
                violations.append({"address": hex(instruction.ip), "symbol": symbol,
                                   "feature": feature, "instruction": str(instruction)})
    if instruction_count < 100 or not use.get("AVX512F") or not use.get("XSAVE"):
        raise ValueError("Missing expected kernel or CPUID probe from the executable")
    with binary.open("rb") as executable:
        digest = hashlib.file_digest(executable, "sha256").hexdigest()
    print(json.dumps({"binary": binary.name, "sha256": digest, "instructions": instruction_count,
                      "feature_counts": counts, "restricted_symbol_use": {k: sorted(v) for k, v in use.items()},
                      "violations": violations}, indent=2, sort_keys=True))
    return int(bool(violations))


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))
