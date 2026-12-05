#!/usr/bin/env bash
# Standalone ARM64 gateway runner for #29 / Plan 153 §7 measurements.
# Expects cross-compiled aarch64 binaries and verified feeds already staged in <work_dir>.
set -euo pipefail

work_dir=$(cd "${1:?staged work directory}" && pwd)
out_dir=$(mkdir -p "${2:?output directory}" && cd "$2" && pwd)
block_dev=${3:-nvme0n1}

export PLAN153_FEEDS="$work_dir/feeds"
export PLAN153_PSL="$work_dir/public_suffix_list.dat"
export PLAN153_EDGE_BIN="$work_dir/bin/picket-edge"
export PLAN153_SSD_DIR="$work_dir/edge_ssd"
export PLAN153_REPEATS="${PLAN153_REPEATS:-5}"
export PLAN153_SKIP_COMPANIONS=1

mkdir -p "$PLAN153_SSD_DIR" "$work_dir/probe_ssd" "$work_dir/compaction_ssd"

{
  echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "uname=$(uname -a)"
  lscpu 2>/dev/null || true
  free -m || true
  df -h "$work_dir" || true
  echo "cpu0_governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo unknown)"
  echo "cpu0_freq_khz=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null || echo unknown)"
  lsblk -o NAME,SIZE,TYPE,MODEL,MOUNTPOINT 2>/dev/null || true
  nvme smart-log "/dev/$block_dev" 2>/dev/null || true
} | tee "$out_dir/machine_arm.txt"

echo "=== [ARM] Step 1: Item 3 Cold probe CPU & OS cold-cache NVMe reads ==="
"$work_dir/bin/plan153_bundle_measure" arm-cold-probe \
  "$work_dir/feeds/keys_scale1.txt" \
  "$work_dir/feeds/keys_old.txt" \
  "$work_dir/probe_ssd" \
  --inpage-rounds 15 --cold-rounds 8 \
  > "$out_dir/arm_cold_probe.json"
rm -rf "$work_dir/probe_ssd"

echo "=== [ARM] Step 2: Item 2 Physical NVMe SSD writes & compaction churn ==="
"$work_dir/bin/plan153_bundle_measure" compaction-ssd \
  "$work_dir/hagezi_nov_history.json" \
  "$work_dir/feeds" \
  "$work_dir/compaction_ssd" \
  --block-dev "$block_dev" \
  --write-ssd 1 \
  > "$out_dir/arm_compaction_ssd.json"
rm -rf "$work_dir/compaction_ssd"

echo "=== [ARM] Step 3: Item 4 & 5 ARM cross-checks (IP deltas & rich rules) ==="
"$work_dir/bin/plan153_bundle_measure" ip-deltas \
  "$work_dir/feeds/ip" --rounds 15 \
  > "$out_dir/arm_ip_deltas.json"
"$work_dir/bin/plan153_bundle_measure" rich-rules \
  "$work_dir/feeds/adguard_filter.txt" \
  "$PLAN153_PSL" \
  "$work_dir/feeds/old.txt" \
  --rounds 15 \
  > "$out_dir/arm_rich_and_overrides.json"

echo "=== [ARM] Step 4: Item 5b ARM rich activation CPU ==="
"$work_dir/bin/plan153_edge_live" rich_activation_cpu --exact --nocapture --test-threads=1 \
  | tee "$out_dir/arm_rich_activation_cpu.log"

echo "=== [ARM] Step 5: Item 6 ARM/NVMe overrides, batches, and revert time ==="
"$work_dir/bin/plan153_edge_live" overrides_batches_and_revert --exact --nocapture --test-threads=1 \
  | tee "$out_dir/arm_overrides_revert.log"

echo "=== [ARM] Step 6: Item 1 ARM/NVMe live update window ==="
"$work_dir/bin/plan153_edge_live" live_window --exact --nocapture --test-threads=1 \
  | tee "$out_dir/arm_live_window.log"

echo "=== [ARM] Step 7: Item 7 ARM/NVMe status.activations counts ==="
"$work_dir/bin/plan153_edge_live" activations_counts_campaign --exact --nocapture --test-threads=1 \
  | tee "$out_dir/arm_activations_counts.log"

rm -rf "$PLAN153_SSD_DIR"
echo "=== ARM campaign complete! ==="
ls -lh "$out_dir"
