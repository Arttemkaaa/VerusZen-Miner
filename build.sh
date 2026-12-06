#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
build_dir=${BUILD_DIR:-build}
cmake -S . -B "$build_dir" -DCMAKE_BUILD_TYPE=Release \
  -DVERUSZEN_TUNE="${VERUSZEN_TUNE:-generic}" -DVERUSZEN_LTO="${VERUSZEN_LTO:-ON}" \
  -DVERUSZEN_ISOLATE_ISA="${VERUSZEN_ISOLATE_ISA:-ON}" \
  -DVERUSZEN_CL_PRECOMPUTE="${VERUSZEN_CL_PRECOMPUTE:-ON}"
cmake --build "$build_dir" --parallel "${JOBS:-$(nproc)}"
ctest --test-dir "$build_dir" --output-on-failure
