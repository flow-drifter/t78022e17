#!/usr/bin/env bash
# Builds picket-core and picket-test-edge (release) at each given commit in a scratch directory,
# runs the workload harness against each build, alternating the builds run by run in ABBA order
# (the order reverses every round, so neither build always runs first or on a machine that has
# drifted further), and writes one results directory per build plus a comparison of each build
# against the first.
#
#   tools/workload/baseline.sh [options] COMMIT [COMMIT...]
#
# Options:
#   --profile P     standard (default), quick, fanout or tls
#   --repeat N      runs per build (default 3; compare calls nothing below 3)
#   --out DIR       results root (default tools/workload/results)
#   --scratch DIR   where sources, targets and binaries go (default: a new temp directory,
#                   deleted at the end unless --keep)
#   --bins DIR      reuse binaries from DIR/<short-commit>/picket-{core,test-edge} when present
#   --harness BIN   reuse a prebuilt picket-workload binary instead of building the harness
#   --harness-rev R immutable harness revision passed to picket-workload (default: HEAD full SHA)
#   --compare-base C commit to use as the comparison baseline (default: first COMMIT argument)
#   --settle-s S    fixed post-drain settled window in seconds (default 0: disabled)
#   --keep          keep the scratch directory
#
# Each build gets its own exported tree (git archive) and its own target directory, removed as
# soon as its binaries are copied out. Honour the machine's build limits through the usual
# environment (CARGO_BUILD_JOBS, RUSTFLAGS); the script doesn't set them. Run it on a quiet
# machine: summary.md flags phases where other processes used CPU.
set -euo pipefail

profile=standard
repeat=3
out=""
scratch=""
bins=""
harness_bin=""
harness_rev=""
compare_base=""
settle_s=""
keep=0
commits=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) profile="$2"; shift 2 ;;
    --repeat) repeat="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --scratch) scratch="$2"; shift 2 ;;
    --bins) bins="$2"; shift 2 ;;
    --harness) harness_bin="$2"; shift 2 ;;
    --harness-rev) harness_rev="$2"; shift 2 ;;
    --compare-base) compare_base="$2"; shift 2 ;;
    --settle-s) settle_s="$2"; shift 2 ;;
    --keep) keep=1; shift ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) commits+=("$1"); shift ;;
  esac
done
[[ ${#commits[@]} -gt 0 ]] || { echo "usage: $0 [options] COMMIT [COMMIT...]" >&2; exit 2; }

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tool="$repo/tools/workload"
out=${out:-$tool/results}
own_scratch=0
if [[ -z "$scratch" ]]; then
  scratch=$(mktemp -d)
  own_scratch=1
fi

# Each long-running child runs in its own session/process group via `setsid` so TERM/INT cleans
# up the child and ALL descendants without ever signaling the caller's process group.
active_child_pgid=""
launching_child=0
cancel_requested=0
cancel_sig=15
terminate_child_pgid() {
  local pgid="$1"
  local grace_tenths="${2:-100}"
  if [[ -z "$pgid" || "$pgid" -le 1 || "$pgid" -eq "$$" ]]; then
    return 0
  fi
  kill -TERM -- "-$pgid" 2>/dev/null || kill -TERM "$pgid" 2>/dev/null || true
  local i=0
  while kill -0 -- "-$pgid" 2>/dev/null && (( i < grace_tenths )); do
    sleep 0.1
    i=$((i + 1))
  done
  if kill -0 -- "-$pgid" 2>/dev/null; then
    kill -KILL -- "-$pgid" 2>/dev/null || kill -KILL "$pgid" 2>/dev/null || true
  fi
  wait "$pgid" 2>/dev/null || true
}
cleanup_baseline() {
  if [[ -n "$active_child_pgid" ]]; then
    terminate_child_pgid "$active_child_pgid" 20
    active_child_pgid=""
  fi
  if [[ $own_scratch -eq 1 && $keep -eq 0 && -n "$scratch" ]]; then
    rm -rf "$scratch"
  fi
}
on_signal_baseline() {
  local sig="$1"
  cancel_requested=1
  cancel_sig="$sig"
  if (( launching_child )); then
    return 0
  fi
  if [[ -n "$active_child_pgid" ]]; then
    terminate_child_pgid "$active_child_pgid" 100
    active_child_pgid=""
  fi
  exit $((128 + sig))
}
trap 'on_signal_baseline 15' TERM
trap 'on_signal_baseline 2' INT
trap 'cleanup_baseline' EXIT

run_child() {
  if (( cancel_requested )); then
    exit $((128 + cancel_sig))
  fi
  launching_child=1
  setsid "$@" &
  active_child_pgid=$!
  launching_child=0
  if (( cancel_requested )); then
    terminate_child_pgid "$active_child_pgid" 100
    active_child_pgid=""
    exit $((128 + cancel_sig))
  fi
  local rc=0
  wait "$active_child_pgid" || rc=$?
  # Ensure no stranded descendant outlives the child leader in its isolated group.
  if [[ -n "$active_child_pgid" ]] && kill -0 -- "-$active_child_pgid" 2>/dev/null; then
    terminate_child_pgid "$active_child_pgid" 20
  fi
  active_child_pgid=""
  return "$rc"
}

mkdir -p "$scratch/bins" "$out"
rustc_v=$(rustc --version)
if [[ -z "$harness_rev" ]]; then
  harness_rev=$(git -C "$repo" rev-parse HEAD)
fi

labels=()
declare -A seen_prefix_sha=()
for c in "${commits[@]}"; do
  sha=$(git -C "$repo" rev-parse --verify "$c^{commit}")
  short=${sha:0:7}
  if [[ -n "${seen_prefix_sha[$short]:-}" && "${seen_prefix_sha[$short]}" != "$sha" ]]; then
    echo "error: distinct commits ${seen_prefix_sha[$short]} and $sha share prefix $short" >&2
    exit 2
  fi
  seen_prefix_sha["$short"]="$sha"
  labels+=("$short")
  dest="$scratch/bins/$short"
  if [[ -n "$bins" && -x "$bins/$short/picket-core" && -x "$bins/$short/picket-test-edge" ]]; then
    mkdir -p "$dest"
    cp "$bins/$short/picket-core" "$bins/$short/picket-test-edge" "$dest/"
    echo "== $short: reusing prebuilt binaries"
    continue
  fi
  echo "== $short: exporting and building (release)"
  src="$scratch/src-$short"
  rm -rf "$src" && mkdir -p "$src"
  git -C "$repo" archive "$sha" | tar -x -C "$src"
  run_child env -C "$src" CARGO_TARGET_DIR="$scratch/target-$short" \
    cargo build --release --locked -p picket-core -p picket-edge --features picket-edge/testkit
  mkdir -p "$dest"
  cp "$scratch/target-$short/release/picket-core" "$scratch/target-$short/release/picket-test-edge" "$dest/"
  rm -rf "$src" "$scratch/target-$short"
  echo "$sha" > "$dest/COMMIT"
done

if [[ -n "$harness_bin" && -x "$harness_bin" ]]; then
  harness="$harness_bin"
  echo "== reusing prebuilt harness binary"
else
  echo "== building the harness"
  run_child env -C "$tool" CARGO_TARGET_DIR="$scratch/target-harness" \
    cargo build --release --locked
  harness="$scratch/target-harness/release/picket-workload"
fi

order=("${!commits[@]}")
for ((i = 1; i <= repeat; i++)); do
  # ABBA: odd rounds in the given order, even rounds reversed.
  if (( i % 2 == 0 )); then
    round=()
    for ((k = ${#order[@]} - 1; k >= 0; k--)); do round+=("${order[$k]}"); done
  else
    round=("${order[@]}")
  fi
  for idx in "${round[@]}"; do
    short=${labels[$idx]}
    sha=$(git -C "$repo" rev-parse --verify "${commits[$idx]}^{commit}")
    echo "== run $i/$repeat: $short (load average $(cut -d' ' -f1-3 /proc/loadavg))"
    settle_args=()
    if [[ -n "$settle_s" ]]; then
      settle_args=(--settle-s "$settle_s")
    fi
    run_child "$harness" run \
      --core-bin "$scratch/bins/$short/picket-core" \
      --edge-bin "$scratch/bins/$short/picket-test-edge" \
      --out "$out/$short" --label "$short" --commit "$sha" \
      --build "cargo build --release --locked --features picket-edge/testkit; $rustc_v; RUSTFLAGS=${RUSTFLAGS:-}" \
      --harness-rev "$harness_rev" \
      --profile "$profile" --repeat 1 --repeat-start "$i" \
      --work-dir "$scratch/work" \
      "${settle_args[@]}"
  done
done

base=${labels[0]}
if [[ -n "$compare_base" ]]; then
  base_sha_cmp=$(git -C "$repo" rev-parse --verify "$compare_base^{commit}")
  base=${base_sha_cmp:0:7}
fi
for short in "${labels[@]}"; do
  [[ "$short" == "$base" ]] && continue
  run_child "$harness" compare "$out/$base" "$out/$short" --out "$out/compare-$base-$short.md" > /dev/null
  echo "== wrote compare-$base-$short.md"
done
