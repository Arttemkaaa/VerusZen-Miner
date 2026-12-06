#!/usr/bin/env python3
"""Compare the portable reference transforms with a VerusCoin v1.3.0 checkout."""

import pathlib
import sys


def body(source, signature):
    start = source.index("{", source.index(signature))
    nesting = 1
    for end in range(start + 1, len(source)):
        nesting += (source[end] == "{") - (source[end] == "}")
        if nesting == 0:
            return "\n".join(line.rstrip() for line in source[start:end + 1].splitlines())
    raise ValueError(f"could not find the end of {signature}")


def main(checkout):
    official = pathlib.Path(checkout) / "src/crypto"
    local = pathlib.Path(__file__).resolve().parents[1] / "vendor/crypto"
    functions = {
        "verus_clhash_portable.cpp": (
            "void clmul64(", "static inline __m128i verusclhash_sv2_2_loop_port(",
            "__m128i __verusclmulwithoutreduction64alignedrepeat_sv2_3_port(",
            "uint64_t verusclhash_sv2_3_port("),
        "haraka_portable.c": ("void haraka512_port(", "void haraka512_port_keyed(", "void haraka256_port("),
        "haraka.c": ("void haraka512(", "void haraka512_keyed(", "void haraka256("),
        "verus_hash.cpp": ("CVerusHashV2 &CVerusHashV2::Write(",),
    }
    for filename, signatures in functions.items():
        expected = (official / filename).read_text()
        actual = (local / filename).read_text()
        for signature in signatures:
            if body(expected, signature) != body(actual, signature):
                raise SystemExit(f"{filename}: reference differs in {signature}")
    print(f"Matched {sum(map(len, functions.values()))} functions against VerusCoin v1.3.0")


if __name__ == "__main__":
    main(sys.argv[1])
