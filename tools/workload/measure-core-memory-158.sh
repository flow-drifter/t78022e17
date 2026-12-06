#!/usr/bin/env bash
# Measurement driver for issue #158: captures post-restart core VmHWM, fixed-window post-drain
# settled RSS, /proc/<pid>/smaps per-mapping breakdown, ELF section sizes, and an isolated
# heaptrack allocation profile on one machine.
#
# Usage:
#   tools/workload/measure-core-memory-158.sh OUT_DIR [SCRATCH_PARENT_DIR]
#
# OUT_DIR must either not exist or be empty (prior outputs are never overwritten).
# All scratch builds, private raw diagnostics, and short edge runtime dirs live in exclusively
# owned mode-0700 mktemp directories cleaned on EXIT; caller-supplied parent directories are never
# deleted.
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
trap 'rm -rf "$run_scratch" "$rt_scratch"' EXIT

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tool="$repo/tools/workload"

base_ref="${BASE_COMMIT:-e56249f}"
target_ref="${TARGET_COMMIT:-origin/main}"
std_repeats="${STANDARD_REPEATS:-5}"
fanout_repeats="${FANOUT_REPEATS:-3}"
settle_s="${SETTLE_S:-30}"
run_heaptrack="${RUN_HEAPTRACK:-1}"

if ! [[ "$std_repeats" =~ ^[0-9]+$ ]] || (( std_repeats < 1 )); then
  echo "error: STANDARD_REPEATS must be an integer >= 1" >&2
  exit 2
fi
if ! [[ "$fanout_repeats" =~ ^[0-9]+$ ]]; then
  echo "error: FANOUT_REPEATS must be a non-negative integer" >&2
  exit 2
fi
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
sys.exit(0 if math.isfinite(v) and v > 0.0 else 1)
PYCHK
then
  echo "error: SETTLE_S must be a finite number > 0" >&2
  exit 2
fi

base_sha=$(git -C "$repo" rev-parse --verify "${base_ref}^{commit}")
target_sha=$(git -C "$repo" rev-parse --verify "${target_ref}^{commit}")
harness_sha=$(git -C "$repo" rev-parse --verify HEAD^{commit})
base_short=${base_sha:0:7}
target_short=${target_sha:0:7}

commits=("$base_sha")
if [[ "$target_sha" != "$base_sha" ]]; then
  commits+=("$target_sha")
fi

# Record machine, cgroup, and immutable SHA context (no private host/workspace paths).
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
  if ! (
    cd "$src"
    CARGO_TARGET_DIR="$run_scratch/target-$short" \
      cargo build --release --locked -p picket-core -p picket-edge
  ) >"$diag_dir/build-$short.log" 2>&1; then
    echo "error: release build failed for $short" >&2
    exit 1
  fi
  cp "$run_scratch/target-$short/release/picket-core" "$run_scratch/target-$short/release/picket-edge" "$dest/"
  rm -rf "$src" "$run_scratch/target-$short"
  echo "$sha" > "$dest/COMMIT"
done

# Build the workload harness ONCE and reuse across standard, fanout, and heaptrack runs.
echo "== building picket-workload harness once ($harness_sha)"
if ! (
  cd "$tool"
  CARGO_TARGET_DIR="$run_scratch/target-harness" cargo build --release --locked
) >"$diag_dir/build-harness.log" 2>&1; then
  echo "error: harness build failed" >&2
  exit 1
fi
harness_bin="$bins_dir/picket-workload"
cp "$run_scratch/target-harness/release/picket-workload" "$harness_bin"
rm -rf "$run_scratch/target-harness"

# Record ELF sizes with sanitized relative labels.
size_bins=()
for sha in "${commits[@]}"; do
  size_bins+=("${sha:0:7}/picket-core")
done
(cd "$bins_dir" && size "${size_bins[@]}") > "$out_dir/elf-sizes.txt"

# Standard profile ABBA campaign with fixed settled window + smaps (reusing single harness build).
echo "== running standard profile ($std_repeats ABBA repeats, settle_s=$settle_s)"
if ! TMPDIR="$rt_scratch" "$tool/baseline.sh" \
  --profile standard \
  --repeat "$std_repeats" \
  --settle-s "$settle_s" \
  --bins "$bins_dir" \
  --harness "$harness_bin" \
  --out "$out_dir/standard" \
  --scratch "$run_scratch/scratch-standard" \
  "${commits[@]}" >"$diag_dir/standard.log" 2>&1; then
  echo "error: standard profile campaign failed" >&2
  exit 1
fi

# Fanout profile ABBA campaign (no restart) for cross-check (reusing single harness build).
if (( fanout_repeats > 0 )); then
  echo "== running fanout profile ($fanout_repeats ABBA repeats, settle_s=$settle_s)"
  if ! TMPDIR="$rt_scratch" "$tool/baseline.sh" \
    --profile fanout \
    --repeat "$fanout_repeats" \
    --settle-s "$settle_s" \
    --bins "$bins_dir" \
    --harness "$harness_bin" \
    --out "$out_dir/fanout" \
    --scratch "$run_scratch/scratch-fanout" \
    "${commits[@]}" >"$diag_dir/fanout.log" 2>&1; then
    echo "error: fanout profile campaign failed" >&2
    exit 1
  fi
fi

# Isolated heaptrack allocation profile on TARGET_COMMIT's restarted core process (run #2 only).
# Uses `heaptrack --raw` during execution and runs archive integrity verification,
# `heaptrack_interpret`, compression, and `heaptrack_print` explicitly afterwards so Ubuntu's
# heaptrack wrapper cannot mask interpreter or compressor failures behind core's exit status.
ht_dir="$out_dir/heaptrack"
mkdir -p "$ht_dir"
if [[ "$run_heaptrack" == "1" ]]; then
  ht_work="$run_scratch/heaptrack"
  mkdir -p "$ht_work"
  chmod 700 "$ht_work"
  ht_workload_ok=0

  if command -v heaptrack >/dev/null 2>&1 && command -v heaptrack_print >/dev/null 2>&1; then
    echo "== running isolated heaptrack allocation profile on $target_short (restarted core only)"

    cat > "$ht_work/core-heaptrack-wrapper.sh" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail
real_core="${REAL_CORE_BIN:?}"
prof_dir="${HEAPTRACK_OUT_DIR:?}"
counter_file="$prof_dir/run-count"
if [[ "${1:-}" == "run" ]]; then
  n=0
  if [[ -f "$counter_file" ]]; then
    n=$(cat "$counter_file")
  fi
  n=$((n + 1))
  echo "$n" > "$counter_file"
  # Profile only run #2 (the restarted core process after step 5 restart) using --raw so
  # interpretation and compression exit codes are collected and verified explicitly afterwards.
  if [[ "$n" -eq 2 ]]; then
    echo "$$" > "$prof_dir/restarted-wrapper-pid"
    exec heaptrack --raw -o "$prof_dir/picket-core-run-2" "$real_core" "$@" > "$prof_dir/heaptrack-raw.stdout"
  fi
fi
exec "$real_core" "$@"
WRAPPER
    chmod +x "$ht_work/core-heaptrack-wrapper.sh"

    if TMPDIR="$rt_scratch" \
      REAL_CORE_BIN="$bins_dir/$target_short/picket-core" \
      HEAPTRACK_OUT_DIR="$ht_work" \
      "$harness_bin" run \
        --core-bin "$ht_work/core-heaptrack-wrapper.sh" \
        --edge-bin "$bins_dir/$target_short/picket-edge" \
        --out "$ht_work/workload" \
        --label "${target_short}-heaptrack" \
        --commit "$target_sha" \
        --harness-rev "${harness_sha:0:7}" \
        --profile standard \
        --repeat 1 \
        --settle-s "$settle_s" \
        --work-dir "$ht_work/run-work" >"$diag_dir/heaptrack-workload.log" 2>&1; then
      ht_workload_ok=1
    fi
  fi

  python3 -B "$tool/summarize-core-memory-158.py" finalize-heaptrack \
    --ht-work "$ht_work" \
    --ht-dir "$ht_dir" \
    --target-sha "$target_sha" \
    --settle-s "$settle_s" \
    --scratch-root "$run_scratch" \
    --repo-root "$repo" \
    --workload-ok "$ht_workload_ok" || true
else
  cat > "$ht_dir/status.json" <<EOF
{
  "requested": false,
  "collected": false,
  "verified_restarted_run": false,
  "pipeline_verified": false,
  "target_sha": "$target_sha",
  "profile": "standard",
  "settle_s": $settle_s,
  "reason": "not requested"
}
EOF
fi

echo "loadavg_end=$(cat /proc/loadavg)" >> "$out_dir/machine.txt"

# Strictly validate completeness, identity, restarted PID/exe/clock, confirmed drain, graceful
# shutdown, settled window, smaps, heaptrack pipeline/massif alignment, and privacy; atomically
# publish ONLY if all checks succeed.
python3 -B "$tool/summarize-core-memory-158.py" summarize \
  --out-dir "$out_dir" \
  --publish-dir "$out_dir/publish" \
  --base-sha "$base_sha" \
  --target-sha "$target_sha" \
  --harness-sha "$harness_sha" \
  --standard-repeats "$std_repeats" \
  --fanout-repeats "$fanout_repeats" \
  --settle-s "$settle_s" \
  --heaptrack-requested "$run_heaptrack"
