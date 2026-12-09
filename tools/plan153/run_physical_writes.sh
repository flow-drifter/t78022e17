#!/usr/bin/env bash
# #118: block-device writes, journal included, of every file the edge writes for one bundle over
# the pinned HaGeZi history, for each configuration in `configs` below.
#
# Each run gets a fresh ext4 image on its own loop device (inode tables and journal initialised by
# mkfs, so no background initialisation writes land in the window), and the device's own
# sectors-written counter is read before the run and after the filesystem is unmounted, so journal
# commits and checkpoints are counted. Needs root for losetup and mount (passwordless sudo, as on
# GitHub-hosted runners).
#
# Usage: run_physical_writes.sh <out_dir (must not exist)> <work_dir>
# Env:   PW_REPEATS (default 2), PW_JOBS (parallel runs, default nproc), PW_REVISIONS (all if unset)
set -euo pipefail

out_arg=${1:?output directory, which must not exist yet}
work_dir=$(mkdir -p "${2:?scratch directory}" && cd "$2" && pwd)
repeats=${PW_REPEATS:-2}
jobs=${PW_JOBS:-$(nproc)}
[[ $repeats =~ ^[1-9][0-9]*$ && $jobs =~ ^[1-9][0-9]*$ ]] || {
  echo "ERROR: PW_REPEATS and PW_JOBS must be positive integers" >&2
  exit 1
}
[[ -z ${PW_REVISIONS:-} || $PW_REVISIONS =~ ^[1-9][0-9]*$ ]] || {
  echo "ERROR: PW_REVISIONS must be a positive integer" >&2
  exit 1
}
sudo -n true || { echo "ERROR: needs passwordless sudo for losetup and mount" >&2; exit 1; }
mkdir -p "$(dirname "$out_arg")"
mkdir "$out_arg" || { echo "ERROR: $out_arg exists; give each run a directory of its own" >&2; exit 1; }
out_dir=$(cd "$out_arg" && pwd)
repo=$(git rev-parse --show-toplevel)
scripts="$repo/tools/plan153"
manifest="$scripts/hagezi_history.json"

echo "=== Fetch and verify the pinned HaGeZi history ==="
python3 -I "$scripts/fetch_history.py" "$manifest" "$work_dir/hagezi_history"

echo "=== Build the harness in a disposable checkout ==="
scratch=$(mktemp -d "$work_dir/run.XXXXXX")
checkout="$scratch/checkout"
stage="$scratch/out"
mkdir "$stage"
git worktree add --detach "$checkout" HEAD
cleanup() {
  # Unmount and detach anything a failed run left behind, then remove the scratch.
  for m in "$scratch"/mnt-*; do
    [[ -d $m ]] && mountpoint -q "$m" && sudo umount "$m"
  done
  for img in "$scratch"/img-*; do
    [[ -f $img ]] || continue
    sudo losetup -j "$img" | cut -d: -f1 | while read -r l; do sudo losetup -d "$l"; done
  done
  git -C "$repo" worktree remove --force "$checkout"
  rm -rf "$scratch"
}
trap cleanup EXIT
cp "$scripts/bundle_measure.rs" "$checkout/crates/picket-bundle/examples/plan153_bundle_measure.rs"
(
  cd "$checkout"
  CARGO_TARGET_DIR="$work_dir/target" \
    cargo build --release --locked -p picket-bundle --features delta-bench --example plan153_bundle_measure
)
bin="$work_dir/target/release/examples/plan153_bundle_measure"

# Fails the run when origin/main can't be compared, rather than recording no difference.
product_diff=$(git -C "$repo" diff --name-only origin/main HEAD -- . ':!tools/plan153' ':!.github')
{
  echo "harness_commit=$(git -C "$repo" rev-parse HEAD)"
  echo "product_diff_from_main=$(grep -c . <<< "$product_diff" || true)"
  echo "kernel=$(uname -srvm)"
  echo "nproc=$(nproc)"
  echo "mkfs=$(mkfs.ext4 -V 2>&1 | head -1)"
  echo "mkfs_options=-E lazy_itable_init=0,lazy_journal_init=0"
  echo "mount_options=defaults (data=ordered, commit=5)"
  echo "revisions=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["commits"]))' "$manifest")"
  echo "repeats=$repeats"
  echo "--- lscpu"
  lscpu
  echo "--- free -m"
  free -m
} > "$stage/machine.txt"

# name|flags. The comparisons #118 asks for: front-coded against legacy pages (cold tier), exact
# against slot-only overlays at 4 MiB a bundle, and fixed partitions against production's
# split/merge directory (1M keys a shard) in both tiers, at the UniFi (16 MiB) and Debian (4 MiB)
# overlay budgets.
configs=(
  "cold-split-16-exact-front|--tier cold --layout split --budget-mib 16 --overlay exact --codec front"
  "cold-split-16-exact-legacy|--tier cold --layout split --budget-mib 16 --overlay exact --codec legacy"
  "cold-split-4-exact-front|--tier cold --layout split --budget-mib 4 --overlay exact --codec front"
  "cold-split-4-exact-legacy|--tier cold --layout split --budget-mib 4 --overlay exact --codec legacy"
  "cold-split-4-slot-front|--tier cold --layout split --budget-mib 4 --overlay slot --codec front"
  "cold-fixed16-16-exact-front|--tier cold --layout fixed16 --budget-mib 16 --overlay exact --codec front"
  "cold-fixed16-4-exact-front|--tier cold --layout fixed16 --budget-mib 4 --overlay exact --codec front"
  "cold-fixed64-16-exact-front|--tier cold --layout fixed64 --budget-mib 16 --overlay exact --codec front"
  "cold-fixed64-4-exact-front|--tier cold --layout fixed64 --budget-mib 4 --overlay exact --codec front"
  "hot-split-16-exact|--tier hot --layout split --budget-mib 16 --overlay exact"
  "hot-split-4-exact|--tier hot --layout split --budget-mib 4 --overlay exact"
  "hot-split-4-slot|--tier hot --layout split --budget-mib 4 --overlay slot"
  "hot-fixed16-16-exact|--tier hot --layout fixed16 --budget-mib 16 --overlay exact"
  "hot-fixed16-4-exact|--tier hot --layout fixed16 --budget-mib 4 --overlay exact"
  "hot-fixed64-16-exact|--tier hot --layout fixed64 --budget-mib 16 --overlay exact"
  "hot-fixed64-4-exact|--tier hot --layout fixed64 --budget-mib 4 --overlay exact"
  "idle|"
)

sectors_written() {
  local dev=$1
  awk '{print $7}' "/sys/block/$dev/stat"
}

# One run: a fresh image, mounted; the harness (or, for `idle`, 30 s of nothing); unmounted.
run_one() {
  local name=$1 flags=$2 rep=$3
  local tag="$name-r$rep" img="$scratch/img-$name-r$rep" mnt="$scratch/mnt-$name-r$rep"
  truncate -s 4G "$img"
  mkfs.ext4 -q -F -E lazy_itable_init=0,lazy_journal_init=0 "$img"
  local loop dev
  loop=$(sudo losetup --find --show "$img")
  dev=${loop#/dev/}
  mkdir "$mnt"
  sudo mount -t ext4 "$loop" "$mnt"
  sudo install -d -o "$(id -u)" -g "$(id -g)" "$mnt/edge"
  sync -f "$mnt"
  local before after
  before=$(sectors_written "$dev")
  if [[ $name == idle ]]; then
    sleep 30
    echo '{"measurement": "physical_writes", "config": {"tier": "idle"}}' > "$stage/$tag.raw.json"
  else
    local revs=()
    [[ -n ${PW_REVISIONS:-} ]] && revs=(--revisions "$PW_REVISIONS")
    # shellcheck disable=SC2086 # flags are word lists from the table above
    "$bin" physical-writes "$manifest" "$work_dir/hagezi_history" "$mnt/edge" $flags \
      --block-dev "$dev" "${revs[@]}" > "$stage/$tag.raw.json"
  fi
  sudo umount "$mnt"
  after=$(sectors_written "$dev")
  sudo losetup -d "$loop"
  rm -f "$img"
  rmdir "$mnt"
  python3 -I - "$stage/$tag.raw.json" "$stage/$tag.json" "$name" "$rep" "$(( (after - before) * 512 ))" <<'PY'
import json, os, sys
raw, dst, name, rep, total = sys.argv[1:]
d = json.load(open(raw))
d["name"], d["repeat"] = name, int(rep)
d["dev_write_bytes_total"] = int(total)
json.dump(d, open(dst, "w"), indent=2)
os.remove(raw)
PY
  echo "done $tag: $(( (after - before) * 512 )) B"
}

echo "=== ${#configs[@]} configurations x $repeats repeats, $jobs at a time ==="
pids=()
for rep in $(seq 1 "$repeats"); do
  for c in "${configs[@]}"; do
    # Poll rather than `wait -n`, so every run's status is still there for the `wait` below.
    while (( $(jobs -rp | wc -l) >= jobs )); do
      sleep 1
    done
    run_one "${c%%|*}" "${c#*|}" "$rep" &
    pids+=($!)
  done
done
failed=0
for p in "${pids[@]}"; do
  wait "$p" || failed=1
done
(( failed == 0 )) || { echo "ERROR: a run failed" >&2; exit 1; }

python3 -I "$scripts/summarise_physical_writes.py" "$stage" > "$stage/summary.md"
cp -a "$stage/." "$out_dir/"
echo "Results in $out_dir"
