#!/usr/bin/env bash
# Runs a workload against layouts and writes one result file per run.
#
#   run.sh WORKLOAD_DIR OUT_DIR [REPEATS] [LAYOUT...]
#
# WORKLOAD_DIR holds workload.json (made by `storage-bench hagezi` or `storage-bench gen`).
# Stores are created under $BENCH_SCRATCH (default: <repository>/target/bench/stores) and deleted
# after each run. The binary must be built first (build.sh).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
bin="${BENCH_BIN:-${CARGO_TARGET_DIR:-$root/target}/release/storage-bench}"
workload="$1"
out="$2"
repeats="${3:-1}"
shift 3 || shift $#
layouts=("$@")
if [[ "${#layouts[@]}" -eq 0 ]]; then
    layouts=(sql-current sql-compact sql-gen snapshots segments segments-z core)
fi
scratch="${BENCH_SCRATCH:-$root/target/bench/stores}"
mkdir -p "$out" "$scratch"
name="$(basename "$workload")"
run_layout() (
    local layout="$1" repeat="$2" store
    store="$(mktemp -d -- "$scratch/$name-$layout.XXXXXXXX")"
    trap 'rm -rf -- "$store"' EXIT
    "$bin" run --layout "$layout" --workload "$workload" --dir "$store" --out "$out/$layout-$repeat.json"
)
for n in $(seq 1 "$repeats"); do
    for layout in "${layouts[@]}"; do
        run_layout "$layout" "$n"
    done
done
