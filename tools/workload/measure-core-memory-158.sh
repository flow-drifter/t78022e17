#!/usr/bin/env bash
# Measurement driver for issue #158: captures post-restart core VmHWM, fixed-window post-drain
# settled RSS, /proc/<pid>/smaps per-mapping breakdown, ELF section sizes, artifact hashes, and
# an isolated heaptrack allocation profile on one machine.
#
# Usage:
#   tools/workload/measure-core-memory-158.sh OUT_DIR [SCRATCH_PARENT_DIR]
#
# OUT_DIR must either not exist or be empty (prior outputs are never overwritten).
# All scratch builds, private raw diagnostics, and short edge runtime dirs live in exclusively
# owned mode-0700 mktemp directories cleaned on EXIT; caller-supplied parent directories are never
# deleted. SIGTERM/SIGINT immediately cleans owned isolated child process groups (builds,
# harness, descendants, and Python finalizer/publisher) without ever signaling the caller's group.
#
# Environment knobs:
#   BASE_COMMIT       earlier in-repo commit for same-machine ABBA comparison (default: e56249f)
#   TARGET_COMMIT     target commit to measure (default: origin/main)
#   STANDARD_REPEATS  ABBA repeats per build for standard profile (default: 5, must be >= 1)
#   FANOUT_REPEATS    ABBA repeats per build for fanout profile (default: 3, must be >= 0)
#   SETTLE_S          post-drain fixed settled window in seconds (default: 30, must be > 0)
#   RUN_HEAPTRACK     1 to run an isolated heaptrack pass on TARGET_COMMIT's restarted core (default: 1)
set -euo pipefail

[[ $# -ge 1 && $# -le 2 ]] || { echo "usage: $0 OUT_DIR [SCRATCH_PARENT_DIR]" >&2; exit 2; }

raw_out="$1"
if [[ -e "$raw_out" ]]; then
  if [[ ! -d "$raw_out" ]]; then
    echo "error: OUT_DIR exists and is not a directory" >&2
    exit 2
  fi
  if [[ -n "$(ls -A "$raw_out")" ]]; then
    echo "error: OUT_DIR is non-empty; pass a fresh directory to avoid overwriting prior outputs" >&2
    exit 2
  fi
fi
mkdir -p "$raw_out"
chmod 700 "$raw_out"
out_dir=$(cd "$raw_out" && pwd)

scratch_parent="${2:-${TMPDIR:-/tmp}}"
mkdir -p "$scratch_parent"
scratch_parent=$(cd "$scratch_parent" && pwd)
run_scratch=$(mktemp -d "$scratch_parent/core-mem-158.XXXXXX")
# Short exclusively owned runtime parent for edge admin sockets (must keep sun_path < 107 bytes).
rt_scratch=$(mktemp -d /tmp/p158.XXXXXX)
chmod 700 "$run_scratch" "$rt_scratch"
diag_dir="$run_scratch/diag"
mkdir -p "$diag_dir"
chmod 700 "$diag_dir"

# Each spawned stage runs in its own session/process group via `setsid` so TERM/INT cleans up
# the entire owned subtree without ever signaling the caller's process group.
active_child_pgid=""
launching_child=0
cancel_requested=0
cancel_sig=15
terminate_child_pgid() {
  local pgid="$1"
  local grace_tenths="${2:-150}"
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
cleanup_all() {
  if [[ -n "$active_child_pgid" ]]; then
    terminate_child_pgid "$active_child_pgid" 20
    active_child_pgid=""
  fi
  rm -rf "$run_scratch" "$rt_scratch"
}
on_signal() {
  local sig="$1"
  cancel_requested=1
  cancel_sig="$sig"
  if (( launching_child )); then
    return 0
  fi
  if [[ -n "$active_child_pgid" ]]; then
    terminate_child_pgid "$active_child_pgid" 150
    active_child_pgid=""
  fi
  exit $((128 + sig))
}
trap 'on_signal 15' TERM
trap 'on_signal 2' INT
trap 'cleanup_all' EXIT

run_logged() {
  local log_file="$1"; shift
  if (( cancel_requested )); then
    exit $((128 + cancel_sig))
  fi
  launching_child=1
  setsid "$@" >"$log_file" 2>&1 &
  active_child_pgid=$!
  launching_child=0
  if (( cancel_requested )); then
    terminate_child_pgid "$active_child_pgid" 150
    active_child_pgid=""
    exit $((128 + cancel_sig))
  fi
  local rc=0
  wait "$active_child_pgid" || rc=$?
  if [[ -n "$active_child_pgid" ]] && kill -0 -- "-$active_child_pgid" 2>/dev/null; then
    terminate_child_pgid "$active_child_pgid" 20
  fi
  active_child_pgid=""
  return "$rc"
}

run_isolated() {
  if (( cancel_requested )); then
    exit $((128 + cancel_sig))
  fi
  launching_child=1
  setsid "$@" &
  active_child_pgid=$!
  launching_child=0
  if (( cancel_requested )); then
    terminate_child_pgid "$active_child_pgid" 150
    active_child_pgid=""
    exit $((128 + cancel_sig))
  fi
  local rc=0
  wait "$active_child_pgid" || rc=$?
  if [[ -n "$active_child_pgid" ]] && kill -0 -- "-$active_child_pgid" 2>/dev/null; then
    terminate_child_pgid "$active_child_pgid" 20
  fi
  active_child_pgid=""
  return "$rc"
}

discover_preload_lib() {
  if [[ -n "${HEAPTRACK_PRELOAD_LIB:-}" && -r "${HEAPTRACK_PRELOAD_LIB}" ]]; then
    echo "${HEAPTRACK_PRELOAD_LIB}"
    return 0
  fi
  local ht_bin
  ht_bin=$(command -v heaptrack 2>/dev/null || true)
  if [[ -n "$ht_bin" && -r "$ht_bin" ]]; then
    local ht_dir rel cand
    ht_dir=$(cd "$(dirname "$ht_bin")" && pwd)
    rel=$(awk -F= '/LIB_REL_PATH=/{gsub(/["'\'']/,"",$2); print $2; exit}' "$ht_bin" 2>/dev/null || true)
    if [[ -n "$rel" && -r "$ht_dir/$rel/libheaptrack_preload.so" ]]; then
      echo "$ht_dir/$rel/libheaptrack_preload.so"
      return 0
    fi
  fi
  for cand in \
    /usr/lib/heaptrack/libheaptrack_preload.so \
    /usr/lib/x86_64-linux-gnu/heaptrack/libheaptrack_preload.so \
    /usr/lib/aarch64-linux-gnu/heaptrack/libheaptrack_preload.so \
    /usr/lib64/heaptrack/libheaptrack_preload.so; do
    if [[ -r "$cand" ]]; then
      echo "$cand"
      return 0
    fi
  done
  local found
  found=$(find /usr/lib /usr/lib64 -maxdepth 4 -type f -name 'libheaptrack_preload.so' 2>/dev/null | head -n 1 || true)
  if [[ -n "$found" && -r "$found" ]]; then
    echo "$found"
    return 0
  fi
  return 1
}

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tool="$repo/tools/workload"

base_ref="${BASE_COMMIT:-e56249f}"
target_ref="${TARGET_COMMIT:-origin/main}"
std_repeats="${STANDARD_REPEATS:-5}"
fanout_repeats="${FANOUT_REPEATS:-3}"
settle_s="${SETTLE_S:-30}"
run_heaptrack="${RUN_HEAPTRACK:-1}"

if ! [[ "$std_repeats" =~ ^[0-9]+$ ]]; then
  echo "error: STANDARD_REPEATS must be an integer >= 1" >&2
  exit 2
fi
std_repeats=$((10#$std_repeats))
if (( std_repeats < 1 )); then
  echo "error: STANDARD_REPEATS must be an integer >= 1" >&2
  exit 2
fi
if ! [[ "$fanout_repeats" =~ ^[0-9]+$ ]]; then
  echo "error: FANOUT_REPEATS must be a non-negative integer" >&2
  exit 2
fi
fanout_repeats=$((10#$fanout_repeats))
if ! [[ "$run_heaptrack" == "0" || "$run_heaptrack" == "1" ]]; then
  echo "error: RUN_HEAPTRACK must be 0 or 1" >&2
  exit 2
fi
if ! python3 -B - "$settle_s" <<'PYCHK'
import math, sys
try:
    v = float(sys.argv[1])
except Exception:
    sys.exit(1)
# Harness samples every 250 ms; worst-case phase alignment drops up to 0.5 s across both endpoints,
# so SETTLE_S >= 2.5 guarantees observed span >= 0.8 * SETTLE_S and meets minimum sample counts.
sys.exit(0 if math.isfinite(v) and v >= 2.5 else 1)
PYCHK
then
  echo "error: SETTLE_S must be a finite number >= 2.5 (for 250 ms sampling phase margin and summarizer validation)" >&2
  exit 2
fi

base_sha=$(git -C "$repo" rev-parse --verify "${base_ref}^{commit}")
target_sha=$(git -C "$repo" rev-parse --verify "${target_ref}^{commit}")
harness_sha=$(git -C "$repo" rev-parse --verify HEAD^{commit})
base_short=${base_sha:0:7}
target_short=${target_sha:0:7}
if [[ "$target_sha" != "$base_sha" && "$target_short" == "$base_short" ]]; then
  echo "error: distinct base and target commits share the same 7-character prefix ($base_short)" >&2
  exit 2
fi

commits=("$base_sha")
run_commits=("$target_sha")
if [[ "$target_sha" != "$base_sha" ]]; then
  commits+=("$target_sha")
  run_commits+=("$base_sha")
fi

# Record strict allowlisted machine, cgroup, and immutable SHA context (no private paths).
{
  echo "utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "base_ref=$base_ref"
  echo "base_sha=$base_sha"
  echo "target_ref=$target_ref"
  echo "target_sha=$target_sha"
  echo "harness_sha=$harness_sha"
  echo "arch=$(uname -m)"
  echo "kernel=$(uname -r)"
  echo "cpus=$(nproc)"
  echo "cpu_model=$(awk -F: '/^model name/{gsub(/^[ \t]+/,"",$2); print $2; exit}' /proc/cpuinfo)"
  echo "mem_total_kib=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)"
  echo "cgroup_cpu_max=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null || echo -)"
  echo "cgroup_memory_max=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo -)"
  echo "loadavg_start=$(cat /proc/loadavg)"
  echo "rustc=$(rustc --version)"
  echo "settle_s=$settle_s"
  echo "standard_repeats=$std_repeats"
  echo "fanout_repeats=$fanout_repeats"
  echo "run_heaptrack=$run_heaptrack"
} > "$out_dir/machine.txt"

# Build release product binaries once per immutable commit inside exclusively owned run_scratch.
# Raw build logs stay privately in diag_dir so routine logs never expose private scratch paths.
bins_dir="$run_scratch/bins"
mkdir -p "$bins_dir"
for sha in "${commits[@]}"; do
  short=${sha:0:7}
  dest="$bins_dir/$short"
  mkdir -p "$dest"
  src="$run_scratch/src-$short"
  mkdir -p "$src"
  echo "== building release binaries for $short ($sha)"
  git -C "$repo" archive "$sha" | tar -x -C "$src"
  if ! run_logged "$diag_dir/build-$short.log" \
    env CARGO_TARGET_DIR="$run_scratch/target-$short" \
      bash -c 'cd "$1" && shift && exec "$@"' _ "$src" \
        cargo build --manifest-path "$src/Cargo.toml" --release --locked -p picket-core -p picket-edge; then
    echo "error: release build failed for $short" >&2
    exit 1
  fi
  cp "$run_scratch/target-$short/release/picket-core" "$run_scratch/target-$short/release/picket-edge" "$dest/"
  rm -rf "$src" "$run_scratch/target-$short"
  echo "$sha" > "$dest/COMMIT"
done

# Build the workload harness ONCE and reuse across standard, fanout, and heaptrack runs.
echo "== building picket-workload harness once ($harness_sha)"
if ! run_logged "$diag_dir/build-harness.log" \
  env CARGO_TARGET_DIR="$run_scratch/target-harness" \
    bash -c 'cd "$1" && shift && exec "$@"' _ "$tool" \
      cargo build --manifest-path "$tool/Cargo.toml" --release --locked; then
  echo "error: harness build failed" >&2
  exit 1
fi
harness_bin="$bins_dir/picket-workload"
cp "$run_scratch/target-harness/release/picket-workload" "$harness_bin"
rm -rf "$run_scratch/target-harness"

# Record cryptographic SHA-256 artifact hashes with sanitized relative names.
{
  (cd "$bins_dir" && sha256sum "picket-workload")
  for sha in "${commits[@]}"; do
    short=${sha:0:7}
    (cd "$bins_dir" && sha256sum "$short/picket-core" "$short/picket-edge")
  done
} > "$out_dir/artifact-hashes.txt"

# Record ELF sizes with sanitized relative labels.
size_bins=()
for sha in "${commits[@]}"; do
  size_bins+=("${sha:0:7}/picket-core")
done
(cd "$bins_dir" && size "${size_bins[@]}") > "$out_dir/elf-sizes.txt"

# Standard profile ABBA campaign (target/base/base/target order, base->target comparison).
echo "== running standard profile ($std_repeats ABBA repeats, settle_s=$settle_s, order=${run_commits[*]})"
if ! run_logged "$diag_dir/standard.log" \
  env TMPDIR="$rt_scratch" "$tool/baseline.sh" \
    --profile standard \
    --repeat "$std_repeats" \
    --settle-s "$settle_s" \
    --bins "$bins_dir" \
    --harness "$harness_bin" \
    --harness-rev "$harness_sha" \
    --compare-base "$base_sha" \
    --out "$out_dir/standard" \
    --scratch "$run_scratch/scratch-standard" \
    "${run_commits[@]}"; then
  echo "error: standard profile campaign failed" >&2
  exit 1
fi

# Fanout profile ABBA campaign (no restart, target/base/base/target order, base->target comparison).
if (( fanout_repeats > 0 )); then
  echo "== running fanout profile ($fanout_repeats ABBA repeats, settle_s=$settle_s, order=${run_commits[*]})"
  if ! run_logged "$diag_dir/fanout.log" \
    env TMPDIR="$rt_scratch" "$tool/baseline.sh" \
      --profile fanout \
      --repeat "$fanout_repeats" \
      --settle-s "$settle_s" \
      --bins "$bins_dir" \
      --harness "$harness_bin" \
      --harness-rev "$harness_sha" \
      --compare-base "$base_sha" \
      --out "$out_dir/fanout" \
      --scratch "$run_scratch/scratch-fanout" \
      "${run_commits[@]}"; then
    echo "error: fanout profile campaign failed" >&2
    exit 1
  fi
fi

# Isolated heaptrack allocation profile on TARGET_COMMIT's restarted core process (run #2 only).
# Supervises libheaptrack_preload.so + raw compressor concurrently over a non-blocking O_RDWR
# guarded FIFO so early compressor failure (e.g. exit 73) can never deadlock preload's FIFO open
# or be masked behind core's exit status.
if [[ "$run_heaptrack" == "1" ]]; then
  ht_dir="$out_dir/heaptrack"
  mkdir -p "$ht_dir"
  ht_work="$run_scratch/heaptrack"
  mkdir -p "$ht_work"
  chmod 700 "$ht_work"
  ht_workload_ok=0
  target_core_sha=$(awk -v k="$target_short/picket-core" '$2==k{print $1}' "$out_dir/artifact-hashes.txt")
  target_edge_sha=$(awk -v k="$target_short/picket-edge" '$2==k{print $1}' "$out_dir/artifact-hashes.txt")
  preload_lib=$(discover_preload_lib || true)
  raw_comp_choice=""
  if command -v zstd >/dev/null 2>&1; then
    raw_comp_choice="zstd"
  elif command -v gzip >/dev/null 2>&1; then
    raw_comp_choice="gzip"
  fi

  if [[ -n "$preload_lib" && -n "$raw_comp_choice" ]] && command -v heaptrack_print >/dev/null 2>&1; then
    echo "== running isolated heaptrack allocation profile on $target_short (restarted core only)"

    cat > "$ht_work/core-heaptrack-wrapper.sh" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail
real_core="${REAL_CORE_BIN:?}"
prof_dir="${HEAPTRACK_OUT_DIR:?}"
campaign_root="${HEAPTRACK_CAMPAIGN_ROOT:?}"
preload_lib="${HEAPTRACK_PRELOAD_LIB:?}"
raw_comp_choice="${HEAPTRACK_RAW_COMP_CHOICE:?}"
helper_py="${HEAPTRACK_HELPER_PY:?}"
counter_file="$prof_dir/run-count"
if [[ "${1:-}" == "run" && "${2:-}" == "--data-dir" && "$#" -eq 3 ]]; then
  n=0
  if [[ -f "$counter_file" ]]; then
    n=$(cat "$counter_file")
  fi
  n=$((n + 1))
  echo "$n" > "$counter_file"
  # Profile only run #2 (the restarted core process after step 5 restart).
  if [[ "$n" -eq 2 ]]; then
    echo "$$" > "$prof_dir/restarted-wrapper-pid"
    exec python3 -B "$helper_py" supervise-heaptrack \
      --campaign-root "$campaign_root" \
      --prof-dir "$prof_dir" \
      --preload-lib "$preload_lib" \
      --compressor "$raw_comp_choice" \
      --data-dir "$3"
  fi
fi
exec "$real_core" "$@"
WRAPPER
    chmod +x "$ht_work/core-heaptrack-wrapper.sh"

    ht_rc=0
    run_logged "$diag_dir/heaptrack-workload.log" \
      env TMPDIR="$rt_scratch" \
        REAL_CORE_BIN="$bins_dir/$target_short/picket-core" \
        HEAPTRACK_OUT_DIR="$ht_work" \
        HEAPTRACK_CAMPAIGN_ROOT="$run_scratch" \
        HEAPTRACK_PRELOAD_LIB="$preload_lib" \
        HEAPTRACK_RAW_COMP_CHOICE="$raw_comp_choice" \
        HEAPTRACK_HELPER_PY="$tool/summarize-core-memory-158.py" \
        "$harness_bin" run \
          --core-bin "$ht_work/core-heaptrack-wrapper.sh" \
          --edge-bin "$bins_dir/$target_short/picket-edge" \
          --out "$ht_work/workload" \
          --label "${target_short}-heaptrack" \
          --commit "$target_sha" \
          --harness-rev "$harness_sha" \
          --profile standard \
          --repeat 1 \
          --settle-s "$settle_s" \
          --work-dir "$ht_work/run-work" || ht_rc=$?
    if (( ht_rc >= 128 )); then
      exit "$ht_rc"
    fi
    if (( ht_rc == 0 )); then
      ht_workload_ok=1
    fi
  fi

  fin_rc=0
  run_isolated python3 -B "$tool/summarize-core-memory-158.py" finalize-heaptrack \
    --ht-work "$ht_work" \
    --ht-dir "$ht_dir" \
    --target-sha "$target_sha" \
    --harness-sha "$harness_sha" \
    --core-bin "$bins_dir/$target_short/picket-core" \
    --core-sha256 "$target_core_sha" \
    --edge-sha256 "$target_edge_sha" \
    --settle-s "$settle_s" \
    --scratch-root "$run_scratch" \
    --repo-root "$repo" \
    --workload-ok "$ht_workload_ok" || fin_rc=$?
  # Never mask signal interruption (128+); normal failure (1) is recorded in status.json and
  # rejected by summarize below.
  if (( fin_rc >= 128 )); then
    exit "$fin_rc"
  fi
fi

echo "loadavg_end=$(cat /proc/loadavg)" >> "$out_dir/machine.txt"

# Strictly validate completeness, schema-selected environment/limits, artifact hashes, per-repeat
# provenance binding, restarted PID/exe/clock, confirmed drain, graceful shutdown, settled window,
# smaps, heaptrack pipeline/allocations/executable/massif alignment, and privacy; emit ONLY
# schema-approved public artifacts atomically when all checks succeed.
run_isolated python3 -B "$tool/summarize-core-memory-158.py" summarize \
  --out-dir "$out_dir" \
  --publish-dir "$out_dir/publish" \
  --base-sha "$base_sha" \
  --target-sha "$target_sha" \
  --harness-sha "$harness_sha" \
  --standard-repeats "$std_repeats" \
  --fanout-repeats "$fanout_repeats" \
  --settle-s "$settle_s" \
  --heaptrack-requested "$run_heaptrack"
