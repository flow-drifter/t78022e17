#!/usr/bin/env bash
# Runs a command while half of the CPUs it may use are kept busy, so that timing problems an idle
# machine hides show up:
#
#   scripts/with-cpu-load.sh <command> [args]
#
# On a shared machine, confine the command and the load to a few CPUs, about a CI runner's worth:
#
#   taskset -c 0-3 scripts/with-cpu-load.sh cargo nextest run ... --stress-count 30
set -euo pipefail
cpus="$(nproc)" # honours taskset
spinners=()
cleanup() {
    kill "${spinners[@]}" 2>/dev/null || true
}
trap cleanup EXIT
for _ in $(seq 1 "$((cpus > 1 ? cpus / 2 : 1))"); do
    (while :; do :; done) &
    spinners+=("$!")
done
"$@"
