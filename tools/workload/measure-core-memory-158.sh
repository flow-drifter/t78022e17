#!/usr/bin/env bash
# Measurement driver for issue #158: captures post-restart core VmHWM, fixed-window post-drain
# settled RSS, /proc/<pid>/smaps per-mapping breakdown, ELF section sizes, and an isolated
# heaptrack allocation profile on one machine.
#
# Usage:
#   tools/workload/measure-core-memory-158.sh OUT_DIR [SCRATCH_PARENT_DIR]
#
# OUT_DIR must either not exist or be empty (prior outputs are never overwritten).
# All scratch builds and short edge runtime dirs live in exclusively owned mktemp directories
# cleaned on EXIT; caller-supplied parent directories are never deleted.
#
# Environment knobs:
#   BASE_COMMIT       earlier in-repo commit for same-machine ABBA comparison (default: e56249f)
#   TARGET_COMMIT     target commit to measure (default: origin/main)
#   STANDARD_REPEATS  ABBA repeats per build for standard profile (default: 5)
#   FANOUT_REPEATS    ABBA repeats per build for fanout profile (default: 3)
#   SETTLE_S          post-drain fixed settled window in seconds (default: 30)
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
trap 'rm -rf "$run_scratch" "$rt_scratch"' EXIT

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tool="$repo/tools/workload"

base_ref="${BASE_COMMIT:-e56249f}"
target_ref="${TARGET_COMMIT:-origin/main}"
std_repeats="${STANDARD_REPEATS:-5}"
fanout_repeats="${FANOUT_REPEATS:-3}"
settle_s="${SETTLE_S:-30}"
run_heaptrack="${RUN_HEAPTRACK:-1}"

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
  (
    cd "$src"
    CARGO_TARGET_DIR="$run_scratch/target-$short" \
      cargo build --release --locked -p picket-core -p picket-edge
  )
  cp "$run_scratch/target-$short/release/picket-core" "$run_scratch/target-$short/release/picket-edge" "$dest/"
  rm -rf "$src" "$run_scratch/target-$short"
  echo "$sha" > "$dest/COMMIT"
done

# Build the workload harness ONCE and reuse across standard, fanout, and heaptrack runs.
echo "== building picket-workload harness once ($harness_sha)"
(cd "$tool" && CARGO_TARGET_DIR="$run_scratch/target-harness" cargo build --release --locked)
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
if (( std_repeats > 0 )); then
  echo "== running standard profile ($std_repeats ABBA repeats, settle_s=$settle_s)"
  TMPDIR="$rt_scratch" "$tool/baseline.sh" \
    --profile standard \
    --repeat "$std_repeats" \
    --settle-s "$settle_s" \
    --bins "$bins_dir" \
    --harness "$harness_bin" \
    --out "$out_dir/standard" \
    --scratch "$run_scratch/scratch-standard" \
    "${commits[@]}"
fi

# Fanout profile ABBA campaign (no restart) for cross-check (reusing single harness build).
if (( fanout_repeats > 0 )); then
  echo "== running fanout profile ($fanout_repeats ABBA repeats, settle_s=$settle_s)"
  TMPDIR="$rt_scratch" "$tool/baseline.sh" \
    --profile fanout \
    --repeat "$fanout_repeats" \
    --settle-s "$settle_s" \
    --bins "$bins_dir" \
    --harness "$harness_bin" \
    --out "$out_dir/fanout" \
    --scratch "$run_scratch/scratch-fanout" \
    "${commits[@]}"
fi

# Isolated heaptrack allocation profile on TARGET_COMMIT's restarted core process (run #2 only).
ht_dir="$out_dir/heaptrack"
mkdir -p "$ht_dir"
if [[ "$run_heaptrack" == "1" ]]; then
  ht_work="$run_scratch/heaptrack"
  mkdir -p "$ht_work"
  ht_collected=false
  ht_verified_restart=false
  ht_reason="not started"
  ht_meta_json="{}"

  if ! command -v heaptrack >/dev/null 2>&1 || ! command -v heaptrack_print >/dev/null 2>&1; then
    ht_reason="heaptrack or heaptrack_print not installed"
  else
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
  # Profile only run #2 (the restarted core process after step 5 restart).
  if [[ "$n" -eq 2 ]]; then
    echo "$$" > "$prof_dir/restarted-wrapper-pid"
    exec heaptrack -o "$prof_dir/picket-core-run-2" "$real_core" "$@"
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
        --work-dir "$ht_work/run-work"; then
      run_count=$(cat "$ht_work/run-count" 2>/dev/null || echo 0)
      wrapper_pid=$(cat "$ht_work/restarted-wrapper-pid" 2>/dev/null || echo 0)
      ht_run_json="$ht_work/workload/run-1.json"
      prof_file=$(ls -1 "$ht_work"/picket-core-run-2.* 2>/dev/null | head -n 1 || true)
      pid_ok=0
      if [[ -f "$ht_run_json" && "$wrapper_pid" -gt 0 ]]; then
        if ht_meta_json=$(python3 - "$ht_run_json" "$wrapper_pid" "$settle_s" <<'PYCHK'
import json, sys
d = json.load(open(sys.argv[1]))
wrapper_pid = int(sys.argv[2])
settle_s = float(sys.argv[3])
sc = d.get("settled_core") or {}
run_errs = d.get("errors") or []
# Under Ubuntu heaptrack, wrapper_pid is the heaptrack launcher and picket-core is its child:
# verify resolved executable is picket-core, PID matches expected restarted child (not initial,
# not launcher unless exec'd directly), drain settled with confirmed metrics, and zero run errors.
pid = sc.get("pid")
launcher_pid = sc.get("launcher_pid")
pid_linked = (launcher_pid == wrapper_pid and pid != wrapper_pid) or (launcher_pid is None and pid == wrapper_pid)
ok = (
    len(run_errs) == 0
    and sc.get("restarted") is True
    and sc.get("core_exe_name") == "picket-core"
    and sc.get("pid_matches_expected") is True
    and pid_linked
    and sc.get("pids_seen") == 1
    and sc.get("drain_deadline_hit") is False
    and sc.get("drain_quiet_met") is True
    and sc.get("drain_heartbeat_seen") is True
    and int(sc.get("drain_quiet_samples", 0)) >= 2
    and int(sc.get("drain_log_resets", 0)) == 0
    and sc.get("shutdown_graceful") is True
    and sc.get("shutdown_forced") is False
    and float(sc.get("duration_s", 0.0)) >= settle_s * 0.8
    and int(sc.get("samples", 0)) >= max(2, int(settle_s * 2))
)
meta = {
    "core_exe_name": sc.get("core_exe_name"),
    "core_pid": pid,
    "launcher_pid": launcher_pid,
    "window_start_since_core_start_s": sc.get("window_start_since_core_start_s"),
    "window_end_since_core_start_s": sc.get("window_end_since_core_start_s"),
    "drain_quiet_samples": sc.get("drain_quiet_samples"),
    "drain_scrape_failures": sc.get("drain_scrape_failures"),
    "drain_log_resets": sc.get("drain_log_resets"),
    "shutdown_graceful": sc.get("shutdown_graceful"),
    "shutdown_forced": sc.get("shutdown_forced"),
    "shutdown_exit_code": sc.get("shutdown_exit_code"),
}
print(json.dumps(meta))
sys.exit(0 if ok else 1)
PYCHK
        ); then
          pid_ok=1
        fi
      fi
      if [[ "$run_count" -eq 2 && "$pid_ok" -eq 1 && -n "$prof_file" && -s "$prof_file" ]]; then
        ht_verified_restart=true
        if heaptrack_print \
          --print-peaks=1 \
          --print-leaks=1 \
          --print-temporary=1 \
          --peak-limit=25 \
          --print-massif "$ht_work/massif-raw.txt" \
          "$prof_file" \
          > "$ht_work/summary-raw.txt" \
          2> "$ht_work/heaptrack-print.stderr"; then
          if python3 "$tool/summarize-core-memory-158.py" sanitize-heaptrack \
              --in "$ht_work/summary-raw.txt" \
              --out "$ht_dir/restarted-core-summary.txt" \
              --kind summary \
              --scratch-root "$run_scratch" \
              --repo-root "$repo" && \
            python3 "$tool/summarize-core-memory-158.py" sanitize-heaptrack \
              --in "$ht_work/massif-raw.txt" \
              --out "$ht_dir/restarted-core-massif.txt" \
              --kind massif \
              --scratch-root "$run_scratch" \
              --repo-root "$repo"; then
            ht_collected=true
            ht_reason="ok"
          else
            rm -f "$ht_dir/restarted-core-summary.txt" "$ht_dir/restarted-core-massif.txt"
            ht_reason="sanitization or marker verification failed on heaptrack outputs"
          fi
        else
          ht_reason="heaptrack_print exited non-zero"
        fi
      else
        ht_reason="restarted core profile verification failed (run_count=$run_count, pid_ok=$pid_ok)"
      fi
    else
      ht_reason="heaptrack workload run failed"
    fi
  fi

  python3 - "$ht_dir/status.json" "$ht_collected" "$ht_verified_restart" "$target_sha" "$settle_s" "$ht_reason" "$ht_meta_json" <<'PYST'
import json, sys
out_path, collected, verified, sha, settle_s, reason, meta_raw = sys.argv[1:8]
doc = {
    "requested": True,
    "collected": collected == "true",
    "verified_restarted_run": verified == "true",
    "target_sha": sha,
    "profile": "standard",
    "settle_s": float(settle_s),
    "reason": reason,
}
try:
    meta = json.loads(meta_raw)
    if isinstance(meta, dict):
        doc.update(meta)
except Exception:
    pass
with open(out_path, "w") as f:
    json.dump(doc, f, indent=2)
    f.write("\n")
PYST
else
  cat > "$ht_dir/status.json" <<EOF
{
  "requested": false,
  "collected": false,
  "verified_restarted_run": false,
  "target_sha": "$target_sha",
  "profile": "standard",
  "settle_s": $settle_s,
  "reason": "not requested"
}
EOF
fi

echo "loadavg_end=$(cat /proc/loadavg)" >> "$out_dir/machine.txt"

# Strictly validate completeness, restarted PID/exe, confirmed drain, settled window, smaps,
# heaptrack alignment, and privacy; atomically publish ONLY if all checks succeed.
python3 "$tool/summarize-core-memory-158.py" summarize \
  --out-dir "$out_dir" \
  --publish-dir "$out_dir/publish" \
  --base-sha "$base_sha" \
  --target-sha "$target_sha" \
  --harness-sha "$harness_sha" \
  --standard-repeats "$std_repeats" \
  --fanout-repeats "$fanout_repeats" \
  --settle-s "$settle_s" \
  --heaptrack-requested "$run_heaptrack"
