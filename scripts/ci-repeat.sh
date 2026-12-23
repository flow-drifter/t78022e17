#!/usr/bin/env bash
# Runs a test command CI_REPEATS times (default 1), writing one JUnit report per run:
#
#   scripts/ci-repeat.sh <report name> <command> [args]
#
# `{junit}` in an argument becomes the report's path, junit-results/<report name>-<run>.xml in the
# repository, and `{run}` becomes the run's number. Repeats run under CPU load. Every run happens even after a failure, so the report can
# tell a flaky test from a broken one; the script fails if any run did.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
name="$1"
shift
repeats="${CI_REPEATS:-1}"
load=()
if [[ "$repeats" -gt 1 ]]; then
    load=("$root/scripts/with-cpu-load.sh")
fi
mkdir -p "$root/junit-results"
status=0
for run in $(seq 1 "$repeats"); do
    command=("${@//\{junit\}/$root/junit-results/$name-$run.xml}")
    ${load[@]+"${load[@]}"} "${command[@]//\{run\}/$run}" || status=1
done
exit "$status"
