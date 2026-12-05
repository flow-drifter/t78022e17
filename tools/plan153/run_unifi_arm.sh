#!/usr/bin/env bash
# Standalone ARM64 gateway runner for #29 / Plan 153 §7 measurements.
# Expects cross-compiled aarch64 binaries and verified feeds already staged in <work_dir>, and
# PLAN153_EDGE_SHA256_VERIFIED: the SHA-256 of the production picket-edge as the build host
# verified it free of testkit (run_campaign.sh's checks). A staged binary that doesn't match is
# refused, so the run never labels or executes an unverified one.
#
# Not yet fit to settle item 3: it predates run_campaign.sh's fixes. It skips the companion variants
# and the in-process checks (heap_verify, revert_verify), names its outputs apart from what
# summarise.py reads, and the cold rounds it runs still take CPU from 10 ms ticks. See section7.md,
# "What would settle the rest".
set -euo pipefail

work_dir=$(cd "${1:?staged work directory}" && pwd)
# A run's results stand alone, apart from every other run's, the hosted campaign's included
# (summarise.py reads only directories holding a machine.txt): the output directory must not
# exist yet, and the run claims it with a plain mkdir, which only one run can win.
out_arg=${2:?output directory, which must not exist yet}
mkdir -p "$(dirname "$out_arg")"
mkdir "$out_arg" || { echo "ERROR: $out_arg exists; give each run a directory of its own" >&2; exit 1; }
out_dir=$(cd "$out_arg" && pwd)
block_dev=${3:-nvme0n1}

export PLAN153_FEEDS="$work_dir/feeds"
export PLAN153_PSL="$work_dir/public_suffix_list.dat"
# This run's own scratch, removed on exit, so it deletes nothing it didn't create.
scratch=$(mktemp -d "$work_dir/run.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
export PLAN153_SSD_DIR="$scratch/edge_ssd"
export PLAN153_REPEATS="${PLAN153_REPEATS:-3}"
export PLAN153_SKIP_COMPANIONS=1

verified=${PLAN153_EDGE_SHA256_VERIFIED:?the SHA-256 of the picket-edge the build host verified}
# The run's own copy is the one checked and the one launched: the staged file can change after
# the check, this one can't.
export PLAN153_EDGE_BIN="$scratch/picket-edge-prod"
cp "$work_dir/bin/picket-edge-prod" "$PLAN153_EDGE_BIN"
chmod 700 "$PLAN153_EDGE_BIN"
EDGE_PROD_SHA256=$(sha256sum "$PLAN153_EDGE_BIN" | awk '{print $1}')
if [[ $EDGE_PROD_SHA256 != "$verified" ]]; then
  echo "ERROR: the staged picket-edge ($EDGE_PROD_SHA256) isn't the verified build ($verified)" >&2
  exit 1
fi
# A second check on that copy where the gateway has nm (see run_campaign.sh).
if command -v nm >/dev/null; then
  nm -C "$PLAN153_EDGE_BIN" > "$scratch/edge.syms"
  grep -q "picket_edge" "$scratch/edge.syms" || {
    echo "ERROR: no picket_edge symbol in the staged binary's table" >&2
    exit 1
  }
  if grep -Eq 'testkit|PublicationObserver' "$scratch/edge.syms"; then
    echo "ERROR: a testkit symbol is in the staged binary" >&2
    exit 1
  fi
fi
export PLAN153_EDGE_SHA256="$EDGE_PROD_SHA256"
export PLAN153_EDGE_FEATURES="default_none_verified_no_testkit_by_sha256"

mkdir -p "$PLAN153_SSD_DIR" "$scratch/probe_ssd" "$scratch/compaction_ssd"

# Collect sanitized machine & storage metadata (no hostnames, no volume UUIDs).
mount_src=$(findmnt -n -o SOURCE --target "$work_dir" 2>/dev/null || df -P "$work_dir" | awk 'NR==2{print $1}')
mount_fstype=$(findmnt -n -o FSTYPE --target "$work_dir" 2>/dev/null || awk -v src="$mount_src" '$1==src{print $3; exit}' /proc/mounts)
nvme_model=$(tr -s ' ' < "/sys/block/$block_dev/device/model" 2>/dev/null | sed 's/^ //;s/ $//' || echo unknown)
nvme_size_gib=$(awk '{printf "%.1f", $1 * 512 / 1073741824}' "/sys/block/$block_dev/size" 2>/dev/null || echo unknown)
nvme_logical_bs=$(cat "/sys/block/$block_dev/queue/logical_block_size" 2>/dev/null || echo unknown)

{
  echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "product_sha=${PLAN153_PRODUCT_SHA:-unknown}"
  echo "uname=$(uname -s -r -m -o)"
  echo "edge_prod_sha256=$EDGE_PROD_SHA256"
  echo "edge_prod_features=$PLAN153_EDGE_FEATURES"
  echo "storage_block_dev=/dev/$block_dev"
  echo "storage_mount_source=$mount_src"
  echo "storage_mount_fstype=$mount_fstype"
  echo "storage_nvme_model=$nvme_model"
  echo "storage_nvme_size_gib=$nvme_size_gib"
  echo "storage_logical_block_size=$nvme_logical_bs"
  echo "cpu0_governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo unknown)"
  echo "cpu0_freq_khz=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null || echo unknown)"
  lscpu 2>/dev/null || true
  free -m || true
  nvme smart-log "/dev/$block_dev" 2>/dev/null || true
} | tee "$out_dir/machine_arm.txt"

echo "=== [ARM] Step 1: Item 3 Cold probe CPU & OS cold-cache NVMe reads ==="
"$work_dir/bin/plan153_bundle_measure" arm-cold-probe \
  "$work_dir/feeds/keys_scale1.txt" \
  "$work_dir/feeds/keys_old.txt" \
  "$scratch/probe_ssd" \
  --inpage-rounds 15 --cold-rounds 8 \
  > "$out_dir/arm_cold_probe.json"
rm -rf "$scratch/probe_ssd"

echo "=== [ARM] Step 2: Item 2 Physical NVMe SSD writes & compaction churn ==="
"$work_dir/bin/plan153_bundle_measure" compaction-ssd \
  "$work_dir/hagezi_nov_history.json" \
  "$work_dir/feeds" \
  "$scratch/compaction_ssd" \
  --block-dev "$block_dev" \
  --write-ssd 1 \
  > "$out_dir/arm_compaction_ssd.json"
rm -rf "$scratch/compaction_ssd"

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

echo "=== ARM campaign complete! ==="
ls -lh "$out_dir"
