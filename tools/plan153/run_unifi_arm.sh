#!/usr/bin/env bash
# Standalone ARM64 gateway runner for #29 / Plan 153 §7 measurements.
# Expects cross-compiled aarch64 binaries and verified feeds already staged in <work_dir>, and the
# SHA-256 of each binary as the build host produced it: PLAN153_EDGE_SHA256_VERIFIED for the
# production picket-edge it verified free of testkit (run_campaign.sh's checks), and
# PLAN153_BUNDLE_MEASURE_SHA256, PLAN153_EDGE_LIVE_SHA256 and PLAN153_EDGE_HEAP_SHA256 for the
# three harnesses. Each is copied into the run's own scratch, checked there and run from there; a
# copy that doesn't match is refused, so the run never executes, or labels, bytes the build host
# didn't produce.
#
# Runs the full campaign (including companion variants and the in-process heap_verify and
# revert_verify checks), semantically validates every artifact and the full stage via
# verify_campaign.py (shipped beside this script, or a private SHA-256-verified copy when
# PLAN153_VALIDATOR_SHA256 is supplied), writes the exact file names summarise.py reads into a
# per-run staging directory, and publishes them atomically into <out_dir> with machine.txt last.
set -euo pipefail

work_dir=$(cd "${1:?staged work directory}" && pwd)
out_arg=${2:?output directory, which must not exist yet}
block_dev=${3:-nvme0n1}
# Validate runner architecture, repeat count, and physical block device before claiming the lock or out_dir.
arch=$(uname -m)
if [[ $arch != aarch64 ]]; then
  echo "ERROR: run_unifi_arm.sh requires aarch64" >&2
  exit 1
fi
export PLAN153_REPEATS="${PLAN153_REPEATS:-5}"
[[ $PLAN153_REPEATS =~ ^[1-9][0-9]*$ ]] || {
  echo "ERROR: PLAN153_REPEATS must be a positive integer" >&2
  exit 1
}
if [[ ! $block_dev =~ ^(nvme[0-9]+n[0-9]+|mmcblk[0-9]+|sd[a-z]+|hd[a-z]+)$ ]]; then
  echo "ERROR: invalid block device name (expected a physical whole disk such as nvme0n1, mmcblk0, or sda)" >&2
  exit 1
fi
# Production runs always require all five real system evidence roots together and refuse any
# fixture environment overrides. Offline runner tests must opt in explicitly via
# PLAN153_OFFLINE_FIXTURE_MODE=1 and provide all five non-system fixture roots.
offline_fixture_mode="${PLAN153_OFFLINE_FIXTURE_MODE:-0}"
if [[ $offline_fixture_mode != 0 && $offline_fixture_mode != 1 ]]; then
  echo "ERROR: PLAN153_OFFLINE_FIXTURE_MODE must be 0 or 1" >&2
  exit 1
fi
if [[ $offline_fixture_mode == 1 ]]; then
  for var in PLAN153_SYS_BLOCK_DIR PLAN153_DEV_DIR PLAN153_SYS_FS_BTRFS_DIR PLAN153_MOUNTINFO_PATH PLAN153_SYS_DEV_BLOCK_DIR; do
    if [[ -z ${!var:-} ]]; then
      echo "ERROR: PLAN153_OFFLINE_FIXTURE_MODE=1 requires all five fixture evidence roots" >&2
      exit 1
    fi
  done
  sys_block=$(realpath -m -s -- "$PLAN153_SYS_BLOCK_DIR")
  dev_root=$(realpath -m -s -- "$PLAN153_DEV_DIR")
  sys_fs_btrfs=$(realpath -m -s -- "$PLAN153_SYS_FS_BTRFS_DIR")
  mountinfo_path=$(realpath -m -s -- "$PLAN153_MOUNTINFO_PATH")
  sys_dev_block=$(realpath -m -s -- "$PLAN153_SYS_DEV_BLOCK_DIR")
  btrfs_fs_info_path=""
  if [[ -n ${PLAN153_BTRFS_FS_INFO:-} ]]; then
    btrfs_fs_info_path=$(realpath -m -s -- "$PLAN153_BTRFS_FS_INFO")
  fi
else
  for var in PLAN153_SYS_BLOCK_DIR PLAN153_DEV_DIR PLAN153_SYS_FS_BTRFS_DIR PLAN153_MOUNTINFO_PATH PLAN153_SYS_DEV_BLOCK_DIR PLAN153_TARGET_ST_DEV PLAN153_TARGET_MOUNT_ID PLAN153_BTRFS_FS_INFO; do
    if [[ -n ${!var:-} ]]; then
      echo "ERROR: storage fixture overrides are forbidden in live runs (set PLAN153_OFFLINE_FIXTURE_MODE=1 for offline fixtures only)" >&2
      exit 1
    fi
  done
  sys_block="/sys/block"
  dev_root="/dev"
  sys_fs_btrfs="/sys/fs/btrfs"
  mountinfo_path="/proc/self/mountinfo"
  sys_dev_block="/sys/dev/block"
fi
if [[ ! -r "$sys_block/$block_dev/stat" ]]; then
  echo "ERROR: physical block device counter unreadable for /dev/$block_dev" >&2
  exit 1
fi
# One run at a time in a work directory: its cargo targets, feeds and their temporary files are
# shared by whatever runs there, so a second run waits for none of it and fails at once, before
# it claims anything.
exec 9>"$work_dir/.plan153.lock"
flock -n 9 || { echo "ERROR: another run holds $work_dir" >&2; exit 1; }
command -v fincore >/dev/null || { echo "ERROR: util-linux fincore is required on PATH for arm-cold-probe" >&2; exit 1; }
command -v python3 >/dev/null || { echo "ERROR: python3 is required on PATH to validate campaign artifacts" >&2; exit 1; }
validator_tmp=""
scratch=""
cleanup() {
  local rc=$?
  if [[ -n $scratch ]]; then
    rm -rf "$scratch"
  fi
  if [[ -n $validator_tmp ]]; then
    rm -f "$validator_tmp"
  fi
  return "$rc"
}
trap cleanup EXIT

script_dir=$(cd "$(dirname "$0")" && pwd)
if [[ -f "$script_dir/verify_campaign.py" ]]; then
  validator="$script_dir/verify_campaign.py"
elif [[ -f "$work_dir/verify_campaign.py" ]]; then
  expected_validator_sha="${PLAN153_VALIDATOR_SHA256:-}"
  if [[ ! $expected_validator_sha =~ ^[0-9a-f]{64}$ ]]; then
    echo "ERROR: staged verify_campaign.py in $work_dir requires 64-hex PLAN153_VALIDATOR_SHA256 (or ship verify_campaign.py beside run_unifi_arm.sh)" >&2
    exit 1
  fi
  validator_tmp=$(mktemp)
  validator_tmp=$(realpath -- "$validator_tmp")
  chmod 600 "$validator_tmp"
  cp -- "$work_dir/verify_campaign.py" "$validator_tmp"
  chmod 600 "$validator_tmp"
  got_validator_sha=$(sha256sum "$validator_tmp" | awk '{print $1}')
  if [[ $got_validator_sha != "$expected_validator_sha" ]]; then
    echo "ERROR: staged verify_campaign.py does not match PLAN153_VALIDATOR_SHA256" >&2
    exit 1
  fi
  validator="$validator_tmp"
else
  echo "ERROR: missing verify_campaign.py beside run_unifi_arm.sh" >&2
  exit 1
fi
[[ -d "$work_dir/feeds" ]] || { echo "ERROR: missing staged feeds directory $work_dir/feeds" >&2; exit 1; }
[[ -f "$work_dir/public_suffix_list.dat" ]] || { echo "ERROR: missing $work_dir/public_suffix_list.dat" >&2; exit 1; }
[[ -f "$work_dir/hagezi_nov_history.json" ]] || { echo "ERROR: missing $work_dir/hagezi_nov_history.json" >&2; exit 1; }

# Verify BEFORE claiming out_arg (and again before final publication) that work_dir resides on a
# supported block filesystem with complete physical-write evidence backed solely by the single
# physical whole disk /dev/$block_dev (ext2/3/4 with superblock-verified internal or no journal,
# or healthy same-disk Btrfs with full `/sys/fs/btrfs/<fsid>/devices` + `devinfo/*/missing==0`
# evidence). Sanitized canonical kernel device names and provenance kinds are emitted (never raw
# volume UUIDs or alias identifiers).
run_check_storage() {
  local mount_src mount_fstype mount_uuid mount_opts
  local -a check_storage_args
  mount_src=$(findmnt -n -o SOURCE --target "$work_dir" 2>/dev/null || df -P "$work_dir" | awk 'NR==2{print $1}')
  mount_fstype=$(findmnt -n -o FSTYPE --target "$work_dir" 2>/dev/null || awk -v src="$mount_src" '$1==src{print $3; exit}' /proc/mounts)
  mount_uuid=$(findmnt -n -o UUID --target "$work_dir" 2>/dev/null || true)
  mount_opts=$(findmnt -n -o OPTIONS --target "$work_dir" 2>/dev/null || awk -v src="$mount_src" '$1==src{print $4; exit}' /proc/mounts)
  [[ -n $mount_opts ]] || { echo "ERROR: cannot determine storage mount options" >&2; return 1; }
  check_storage_args=(
    "$mount_src"
    "$mount_fstype"
    "$block_dev"
    --sys-block "$sys_block"
    --dev-root "$dev_root"
    --sys-fs-btrfs "$sys_fs_btrfs"
    --target-path "$work_dir"
    --mountinfo "$mountinfo_path"
    --sys-dev-block "$sys_dev_block"
    --mount-options "$mount_opts"
  )
  if [[ -n $mount_uuid ]]; then
    check_storage_args+=(--fs-uuid "$mount_uuid")
  fi
  if [[ $offline_fixture_mode == 1 ]]; then
    check_storage_args+=(--allow-fixture-roots)
    if [[ -n ${PLAN153_TARGET_ST_DEV:-} ]]; then
      check_storage_args+=(--target-st-dev "$PLAN153_TARGET_ST_DEV")
    fi
    if [[ -n ${PLAN153_TARGET_MOUNT_ID:-} ]]; then
      check_storage_args+=(--target-mount-id "$PLAN153_TARGET_MOUNT_ID")
    fi
    if [[ -n ${btrfs_fs_info_path:-} ]]; then
      check_storage_args+=(--btrfs-fs-info "$btrfs_fs_info_path")
    fi
  fi
  (
    cd "$work_dir"
    python3 "$validator" check-storage "${check_storage_args[@]}"
  )
}
storage_meta=$(run_check_storage)
nvme_logical_bs=$(printf '%s\n' "$storage_meta" | awk -F= '$1=="storage_logical_block_size"{print $2; exit}')

# A run's results stand alone: the output directory must not exist yet, and the run claims it
# with a plain mkdir, which only one run can win. It stays empty until the run ends (below).
mkdir -p "$(dirname "$out_arg")"
mkdir "$out_arg" || { echo "ERROR: $out_arg exists; give each run a directory of its own" >&2; exit 1; }
out_dir=$(cd "$out_arg" && pwd)

export PLAN153_FEEDS="$work_dir/feeds"
export PLAN153_PSL="$work_dir/public_suffix_list.dat"
# This run's own scratch, removed on exit, so it deletes nothing it didn't create.
scratch=$(mktemp -d "$work_dir/run.XXXXXX")
# Results are written here and published to the output directory only once every step is done.
stage="$scratch/out"
mkdir "$stage"
export PLAN153_SSD_DIR="$scratch/edge_ssd"
export PLAN153_SKIP_COMPANIONS=0

# Copies `name` from staging into the run's scratch and checks it against `digest`: the copy is
# the one run, since the staged file can change after the check and this one can't.
private_copy() {
  local name=$1 digest=$2 got
  cp "$work_dir/bin/$name" "$scratch/$name"
  chmod 700 "$scratch/$name"
  got=$(sha256sum "$scratch/$name" | awk '{print $1}')
  if [[ $got != "$digest" ]]; then
    echo "ERROR: the staged $name does not match the build host's digest" >&2
    exit 1
  fi
}
private_copy picket-edge-prod "${PLAN153_EDGE_SHA256_VERIFIED:?the SHA-256 of the picket-edge the build host verified}"
private_copy plan153_bundle_measure "${PLAN153_BUNDLE_MEASURE_SHA256:?the SHA-256 of plan153_bundle_measure}"
private_copy plan153_edge_live "${PLAN153_EDGE_LIVE_SHA256:?the SHA-256 of plan153_edge_live}"
private_copy plan153_edge_heap "${PLAN153_EDGE_HEAP_SHA256:?the SHA-256 of plan153_edge_heap}"
export PLAN153_EDGE_BIN="$scratch/picket-edge-prod"
EDGE_PROD_SHA256=$PLAN153_EDGE_SHA256_VERIFIED
# A second check on that copy where the gateway has nm (see run_campaign.sh).
if command -v nm >/dev/null; then
  nm -C "$PLAN153_EDGE_BIN" > "$scratch/edge.syms"
  grep -q "picket_edge" "$scratch/edge.syms" || {
    echo "ERROR: no picket_edge symbol in the staged binary's table" >&2
    exit 1
  }
  if grep -Eq 'testkit|PublicationObserver|plan153_peak_alloc|plan153_proc_cpu' "$scratch/edge.syms"; then
    echo "ERROR: a testkit or harness helper symbol is in the staged binary" >&2
    exit 1
  fi
fi
export PLAN153_EDGE_SHA256="$EDGE_PROD_SHA256"
export PLAN153_EDGE_FEATURES="default_none_verified_no_testkit_by_sha256"

mkdir -p "$PLAN153_SSD_DIR" "$scratch/probe_ssd" "$scratch/compaction_ssd"

# Collect strictly allowlisted, sanitized machine & storage metadata (no hostnames, no device
# models/serials, no PCI addresses, no volume UUIDs, no raw smart-log dump).
raw_sectors=$(cat "$sys_block/$block_dev/size" 2>/dev/null || true)
raw_sectors=${raw_sectors//[[:space:]]/}
if [[ $raw_sectors =~ ^[0-9]+$ ]]; then
  storage_size_gib=$(awk -v s="$raw_sectors" 'BEGIN{printf "%.1f", s * 512 / 1073741824}')
else
  storage_size_gib="unknown"
fi
raw_product_sha=${PLAN153_PRODUCT_SHA:-unknown}
if [[ $raw_product_sha =~ ^[0-9a-f]{7,64}$ ]]; then
  sanitized_product_sha=$raw_product_sha
else
  sanitized_product_sha="unknown"
fi
raw_gov=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || true)
raw_gov=${raw_gov//[[:space:]]/}
if [[ $raw_gov =~ ^[a-zA-Z0-9_-]+$ ]]; then
  sanitized_gov=$raw_gov
else
  sanitized_gov="unknown"
fi
raw_freq=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null || true)
raw_freq=${raw_freq//[[:space:]]/}
if [[ $raw_freq =~ ^[0-9]+$ ]]; then
  sanitized_freq=$raw_freq
else
  sanitized_freq="unknown"
fi

{
  echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "product_sha=$sanitized_product_sha"
  echo "uname=$(uname -s -r -m -o)"
  echo "edge_prod_sha256=$EDGE_PROD_SHA256"
  echo "edge_prod_features=$PLAN153_EDGE_FEATURES"
  echo "storage_block_dev=/dev/$block_dev"
  printf '%s\n' "$storage_meta"
  echo "storage_size_gib=$storage_size_gib"
  echo "cpu0_governor=$sanitized_gov"
  echo "cpu0_freq_khz=$sanitized_freq"
  lscpu 2>/dev/null | awk '{ sub(/^[[:space:]]+/, "") } /^(Architecture|Vendor ID|Model name|CPU\(s\)):[[:space:]]*[^[:space:]]/ { print }' || true
  free -m 2>/dev/null | awk '/^[[:space:]]*total[[:space:]]+used[[:space:]]+free[[:space:]]+shared[[:space:]]+(buff\/cache[[:space:]]+available|buffers[[:space:]]+cached)[[:space:]]*$/ || /^(Mem|Swap):[[:space:]]+[0-9]+([[:space:]]+[0-9]+)*[[:space:]]*$/ { print }' || true
} > "$stage/machine.txt"
(
  cd "$stage"
  python3 "$validator" machine "$stage/machine.txt" \
    --schema current \
    --runner unifi-arm64 \
    --block-dev "$block_dev" \
    --edge-sha256 "$EDGE_PROD_SHA256"
)

# Runs one libtest test by exact name and semantically validates that libtest actually ran and
# passed that exact test (rejecting libtest's exit-0 `running 0 tests`) and produced its complete,
# well-formed `--schema current` artifact/schema matrix for aarch64 before proceeding.
run_exact_test() {
  local bin=$1 test_name=$2 log_path=$3 artifact_kind=$4
  "$bin" "$test_name" --exact --nocapture --test-threads=1 | tee "$log_path"
  (
    cd "$stage"
    python3 "$validator" artifact "$artifact_kind" "$log_path" \
      --schema current \
      --arch aarch64 \
      --edge-sha256 "$EDGE_PROD_SHA256" \
      --repeats "$PLAN153_REPEATS"
  )
}

verify_json_output() {
  local artifact_kind=$1 json_path=$2
  shift 2
  (
    cd "$stage"
    python3 "$validator" artifact "$artifact_kind" "$json_path" \
      --schema current \
      --arch aarch64 \
      "$@"
  )
}

echo "=== [ARM] Step 1: Item 3 Cold probe CPU & OS cold-cache NVMe reads ==="
"$scratch/plan153_bundle_measure" arm-cold-probe \
  "$work_dir/feeds/keys_scale1.txt" \
  "$work_dir/feeds/keys_old.txt" \
  "$scratch/probe_ssd" \
  --inpage-rounds 15 --cold-rounds 8 \
  > "$stage/arm_cold_probe.json"
verify_json_output arm_cold_probe "$stage/arm_cold_probe.json" --inpage-rounds 15 --cold-rounds 8
rm -rf "$scratch/probe_ssd"

echo "=== [ARM] Step 2: Item 2 Physical NVMe SSD writes & compaction churn ==="
"$scratch/plan153_bundle_measure" compaction-ssd \
  "$work_dir/hagezi_nov_history.json" \
  "$work_dir/feeds" \
  "$scratch/compaction_ssd" \
  --block-dev "$block_dev" \
  --write-ssd 1 \
  > "$stage/compaction_ssd_x86.json"
verify_json_output compaction_ssd "$stage/compaction_ssd_x86.json" \
  --block-dev "$block_dev" \
  --logical-block-size "$nvme_logical_bs"
rm -rf "$scratch/compaction_ssd"

echo "=== [ARM] Step 3: Item 4 & 5 ARM cross-checks (IP deltas & rich rules) ==="
"$scratch/plan153_bundle_measure" ip-deltas \
  "$work_dir/feeds/ip" --rounds 15 \
  > "$stage/ip_deltas.json"
verify_json_output ip_deltas "$stage/ip_deltas.json" --rounds 15
"$scratch/plan153_bundle_measure" rich-rules \
  "$work_dir/feeds/adguard_filter.txt" \
  "$PLAN153_PSL" \
  "$work_dir/feeds/old.txt" \
  --rounds 15 \
  > "$stage/rich_and_overrides.json"
verify_json_output rich_and_overrides "$stage/rich_and_overrides.json" --rounds 15

echo "=== [ARM] Step 4: Item 5b ARM rich activation CPU ==="
run_exact_test "$scratch/plan153_edge_live" rich_activation_cpu "$stage/rich_activation_cpu.log" rich_activation_cpu

echo "=== [ARM] Step 5a: Item 1b & 6b In-process exact ObjectPlan, layer & per-batch peaks ==="
run_exact_test "$scratch/plan153_edge_heap" verify_layers_batches_and_reserve "$stage/heap_verify.log" heap_verify

echo "=== [ARM] Step 5b: Item 6c In-process exact revert publications & 0 old-object fetches ==="
run_exact_test "$scratch/plan153_edge_heap" verify_revert_publications "$stage/revert_verify.log" revert_verify

echo "=== [ARM] Step 6: Item 1 ARM/NVMe live update window (including companion variants) ==="
run_exact_test "$scratch/plan153_edge_live" live_window "$stage/live_window.log" live_window

echo "=== [ARM] Step 7: Item 6 ARM/NVMe overrides, batches, and revert time ==="
run_exact_test "$scratch/plan153_edge_live" overrides_batches_and_revert "$stage/overrides_revert.log" overrides_revert

echo "=== [ARM] Step 8: Item 7 ARM/NVMe status.activations counts ==="
run_exact_test "$scratch/plan153_edge_live" activations_counts_campaign "$stage/activations_counts.log" activations_counts

# Re-verify storage topology after all measurements complete and before the final stage gate so
# any mid-run device or mount topology change fails closed before publication.
post_storage_meta=$(run_check_storage)
if [[ $post_storage_meta != "$storage_meta" ]]; then
  echo "ERROR: storage topology changed between preflight and publication" >&2
  exit 1
fi

# Final end-to-end strict publication gate check of the entire staged directory before publishing.
(
  cd "$stage"
  python3 "$validator" stage "$stage" \
    --schema current \
    --runner unifi-arm64 \
    --block-dev "$block_dev" \
    --edge-sha256 "$EDGE_PROD_SHA256" \
    --repeats "$PLAN153_REPEATS" \
    --rounds 15 \
    --inpage-rounds 15 \
    --cold-rounds 8
)

# Published whole, machine.txt last: summarise.py admits a run by it, so it never reads a run
# whose files are still being written or that stopped part way.
# machine.txt is copied in under a temporary name and renamed there: a rename within one directory
# is atomic, a move from another filesystem isn't.
for f in "$stage"/*; do
  base=$(basename "$f")
  [[ $base == machine.txt ]] && continue
  mv "$f" "$out_dir/$base"
done
if [[ $offline_fixture_mode == 1 ]]; then
  printf 'offline_fixture_mode=1\n' > "$out_dir/offline_fixture_mode.marker"
fi
cp "$stage/machine.txt" "$out_dir/.machine.txt.part"
mv "$out_dir/.machine.txt.part" "$out_dir/machine.txt"
echo "=== ARM campaign complete! Files in $out_dir ==="
ls -lh "$out_dir"
