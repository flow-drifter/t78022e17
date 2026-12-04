#!/usr/bin/env bash
# Produces everything under results/: every layout on every workload, the interruption tests,
# the chunk-size sensitivity runs, the one-large-feed runs and the registry runs, one at a time.
# Hours of machine time; the SQL layouts at 50 and 150 feeds are most of it.
#
#   matrix.sh [PART...]     parts: workloads hagezi scale-10 scale-50 scale-150 crash chunk
#                           large-feed registry (default: all of them, in that order)
#
# Workloads and stores live under $BENCH_WORK (default: <repository>/target/bench), outside git.
# The binary must be built first (build.sh).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
bin="${BENCH_BIN:-${CARGO_TARGET_DIR:-$root/target}/release/storage-bench}"
work="${BENCH_WORK:-$root/target/bench}"
w="$work/workloads"
res="$here/results"
cache="${PICKET_BENCH_CACHE:-$HOME/.cache/picket-storage-bench}"
export BENCH_SCRATCH="$work/stores"
fast=(sql-compact sql-gen snapshots segments segments-z)
all=(sql-current "${fast[@]}")

parts=("$@")
if [[ "${#parts[@]}" -eq 0 ]]; then
    parts=(workloads hagezi scale-10 scale-50 scale-150 crash chunk large-feed registry)
fi

first_build_only() { # WORKLOAD LAYOUT: the import and the first build, nothing after
    local out="$res/first-build-only/$1" store="$BENCH_SCRATCH/$1-$2"
    mkdir -p "$out" "$BENCH_SCRATCH"
    "$bin" run --layout "$2" --workload "$w/$1" --dir "$store" --out "$out/$2-1.json" --stop-after settle
    rm -rf "$store"
}

crash() { # WORKLOAD LAYOUT...
    local name="$1"
    shift
    mkdir -p "$res/crash" "$BENCH_SCRATCH"
    for layout in "$@"; do
        local store="$BENCH_SCRATCH/crash-$name-$layout"
        "$bin" crash --layout "$layout" --workload "$w/$name" --dir "$store" --out "$res/crash/$name-$layout.json"
        rm -rf "$store"
    done
}

for part in "${parts[@]}"; do
    echo "== $part ($(date -u +%H:%M:%S), load $(cut -d' ' -f1-3 /proc/loadavg))"
    case "$part" in
    workloads)
        "$here/fetch-hagezi.sh" "$cache"
        [[ -f "$w/hagezi/workload.json" ]] || "$bin" hagezi --cache "$cache" --out "$w/hagezi"
        for n in 10 50 150; do
            [[ -f "$w/scale-$n/workload.json" ]] || "$bin" gen --feeds "$n" --out "$w/scale-$n"
        done
        ;;
    hagezi)
        "$here/run.sh" "$w/hagezi" "$res/hagezi" 3 "${all[@]}"
        ;;
    scale-10)
        "$here/run.sh" "$w/scale-10" "$res/scale-10" 3 "${fast[@]}"
        "$here/run.sh" "$w/scale-10" "$res/scale-10" 2 sql-current
        ;;
    scale-50)
        "$here/run.sh" "$w/scale-50" "$res/scale-50" 2 "${fast[@]}"
        "$here/run.sh" "$w/scale-50" "$res/scale-50" 1 sql-current
        ;;
    scale-150)
        "$here/run.sh" "$w/scale-150" "$res/scale-150" 1 "${fast[@]}"
        # The current schema runs the import and the first build only here: its whole run would
        # write about 400 GiB (163 GiB at 50 feeds) for a trend three smaller workloads show.
        first_build_only scale-150 sql-current
        ;;
    crash)
        crash hagezi "${all[@]}"
        crash scale-10 "${fast[@]}"
        ;;
    chunk)
        # The SQL layouts' rows per transaction: core's 50,000 against ten times that.
        mkdir -p "$res/chunk-500k"
        for layout in sql-compact sql-gen; do
            store="$BENCH_SCRATCH/chunk-$layout"
            BENCH_SQL_CHUNK=500000 "$bin" run --layout "$layout" --workload "$w/scale-10" --dir "$store" \
                --out "$res/chunk-500k/$layout-1.json"
            rm -rf "$store"
        done
        ;;
    large-feed)
        # One feed of 10 000 000 lines among five, on the chosen layout: is memory bounded at
        # five times the matrix's largest feed, and what do the sort runs cost. The second run
        # writes them compressed.
        [[ -f "$w/large-feed/workload.json" ]] || "$bin" gen --feeds 5 --largest 10000000 --out "$w/large-feed"
        "$here/run.sh" "$w/large-feed" "$res/large-feed" 1 segments-z
        BENCH_SORT_PACK=1 "$here/run.sh" "$w/large-feed" "$res/large-feed-packed" 1 segments-z
        ;;
    registry)
        # The chosen layout as in the matrix, then with core's registry of open segments
        # modelled (versions, segment lists and key filters in memory), back to back.
        for name in scale-50 scale-150; do
            mkdir -p "$res/registry/$name"
            for kind in control registry; do
                store="$BENCH_SCRATCH/registry-$name-$kind"
                flag=0
                [[ "$kind" = registry ]] && flag=1
                BENCH_REGISTRY=$flag "$bin" run --layout segments-z --workload "$w/$name" --dir "$store" \
                    --out "$res/registry/$name/segments-z-$kind-1.json"
                rm -rf "$store"
            done
        done
        ;;
    *)
        echo "unknown part $part" >&2
        exit 2
        ;;
    esac
done
echo "== done ($(date -u +%H:%M:%S))"
