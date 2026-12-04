#!/usr/bin/env bash
# Writes results/<workload>.md from the result files: the comparison tables of every workload
# that has results, with its interruption tests. Fails if the layouts' results disagree.
set -euo pipefail
shopt -s nullglob
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
bin="${BENCH_BIN:-${CARGO_TARGET_DIR:-$root/target}/release/storage-bench}"
res="$here/results"
for dir in "$res"/hagezi "$res"/scale-* "$res"/large-feed*; do
    [[ -d "$dir" ]] || continue
    name="$(basename "$dir")"
    files=("$dir"/*.json)
    [[ "${#files[@]}" -gt 0 ]] || continue
    for c in "$res"/crash/"$name"-*.json; do
        [[ -f "$c" ]] && files+=("$c")
    done
    "$bin" compare "${files[@]}" > "$res/$name.md"
    echo "$res/$name.md"
done
if [[ -d "$res/chunk-500k" ]]; then
    # The chunk-size runs next to the same layouts' default runs on the same workload.
    "$bin" compare "$res"/chunk-500k/*.json > "$res/chunk-500k.md"
    echo "$res/chunk-500k.md"
fi
python3 "$here/summary.py" "$res" > "$res/summary.md"
echo "$res/summary.md"
