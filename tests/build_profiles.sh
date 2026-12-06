#!/usr/bin/env bash
# Build compiler comparisons in separate directories. Run from the source root.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."

build() {
    local dir=$1 cc=$2 cxx=$3 tune=$4 lto=$5 flags=${6:-}
    CC="$cc" CXX="$cxx" cmake -S . -B "$dir" -DCMAKE_BUILD_TYPE=Release \
        -DVERUSZEN_TUNE="$tune" -DVERUSZEN_LTO="$lto" \
        -DCMAKE_C_FLAGS="$flags" -DCMAKE_CXX_FLAGS="$flags" &&
    cmake --build "$dir" --parallel "${JOBS:-8}" && "$dir/veruszen" --self-test
}

case ${1:-plain} in
    plain)
        shift || true
        build "$@"
        ;;
    gcc-pgo)
        dir=${2:-build-02-gcc-pgo}
        tune=${3:-znver4}
        build "$dir" gcc g++ "$tune" ON -fprofile-generate
        "$dir/veruszen" --benchmark -t 1 --kernel interleave2 --seconds 4 > /dev/null
        build "$dir" gcc g++ "$tune" ON '-fprofile-use -fprofile-correction'
        ;;
    clang-pgo)
        dir=${2:-build-02-clang-pgo}
        tune=${3:-znver4}
        mkdir -p "$dir"
        profile_dir=$(mktemp -d "$PWD/$dir/train.XXXXXX")
        export LLVM_PROFILE_FILE="$profile_dir/%m-%p.profraw"
        build "$dir" clang-18 clang++-18 "$tune" ON -fprofile-instr-generate
        "$dir/veruszen" --benchmark -t 1 --kernel interleave2 --seconds 4 > /dev/null
        llvm-profdata-18 merge -o "$profile_dir/merged.profdata" "$profile_dir"/*.profraw
        build "$dir" clang-18 clang++-18 "$tune" ON "-fprofile-instr-use=$profile_dir/merged.profdata"
        ;;
    *) echo 'Expected plain, gcc-pgo, or clang-pgo' >&2; exit 2 ;;
esac
