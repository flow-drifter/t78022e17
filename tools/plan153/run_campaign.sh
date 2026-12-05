#!/usr/bin/env bash
# Reproducible runner for the #29 / Plan 153 §7 x86_64 standardized measurement campaign.
# Builds in a disposable git worktree so product sources and Cargo.lock are never modified.
set -euo pipefail

out_dir=$(mkdir -p "${1:?output directory}" && cd "$1" && pwd)
work_dir=$(mkdir -p "${2:?scratch directory}" && cd "$2" && pwd)
repo=$(git rev-parse --show-toplevel)
scripts="$repo/tools/plan153"

echo "=== Machine metadata ==="
{
  echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "product_sha=$(git rev-parse HEAD)"
  echo "uname=$(uname -a)"
  echo "rustc=$(rustc --version)"
  grep -m1 -E 'model name|Model' /proc/cpuinfo || true
  echo "nproc=$(nproc)"
  echo "cgroup_cpu_max=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null || echo none)"
  echo "cgroup_memory_max=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo none)"
  free -m || true
} | tee "$out_dir/machine.txt"

echo "=== Step 1: Fetch and verify pinned feeds ==="
"$scripts/fetch_feeds.sh" "$work_dir/feeds"

echo "=== Step 2: Build release binaries in disposable checkout ==="
checkout=$(mktemp -d "$work_dir/checkout.XXXXXX")
git worktree add --detach "$checkout" HEAD
trap 'git -C "$repo" worktree remove --force "$checkout"' EXIT

cp "$scripts/bundle_measure.rs" "$checkout/crates/picket-bundle/examples/plan153_bundle_measure.rs"
cp "$scripts/edge_live_measure.rs" "$checkout/apps/picket-edge/tests/plan153_edge_live.rs"
cp "$scripts/edge_heap_measure.rs" "$checkout/apps/picket-edge/tests/plan153_edge_heap.rs"

export CARGO_TARGET_DIR="$work_dir/target"
(
  cd "$checkout"
  # Build production uninstrumented picket-edge binary cleanly first.
  cargo build --release --locked -p picket-edge --bin picket-edge
  cargo build --release --locked -p picket-bundle --features delta-bench --example plan153_bundle_measure
  cargo test --release --locked --no-run --message-format=json -p picket-edge \
    --test plan153_edge_live --test plan153_edge_heap > "$work_dir/test_bins.jsonl"
)

BUNDLE_BIN="$CARGO_TARGET_DIR/release/examples/plan153_bundle_measure"
EDGE_BIN="$CARGO_TARGET_DIR/release/picket-edge"
LIVE_BIN=$(python3 -c '
import json, sys
for line in open(sys.argv[1]):
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("target", {}).get("name") == "plan153_edge_live" and m.get("executable"):
        print(m["executable"])
        break
' "$work_dir/test_bins.jsonl")
HEAP_BIN=$(python3 -c '
import json, sys
for line in open(sys.argv[1]):
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("target", {}).get("name") == "plan153_edge_heap" and m.get("executable"):
        print(m["executable"])
        break
' "$work_dir/test_bins.jsonl")
test -x "$BUNDLE_BIN" && test -x "$EDGE_BIN" && test -x "$LIVE_BIN" && test -x "$HEAP_BIN"

export PLAN153_FEEDS="$work_dir/feeds"
export PLAN153_PSL="$repo/apps/picket-core/data/public_suffix_list.dat"
export PLAN153_EDGE_BIN="$EDGE_BIN"
export PLAN153_REPEATS="${PLAN153_REPEATS:-5}"

echo "=== Step 3: Item 4 (IP range deltas, 15 rounds) ==="
"$BUNDLE_BIN" ip-deltas "$work_dir/feeds/ip" --rounds 15 > "$out_dir/ip_deltas.json"

echo "=== Step 4: Item 5 & 6a (Rich rules & overrides.bin, 15 rounds) ==="
"$BUNDLE_BIN" rich-rules "$work_dir/feeds/adguard_filter.txt" "$PLAN153_PSL" "$work_dir/feeds/old.txt" --rounds 15 > "$out_dir/rich_and_overrides.json"

echo "=== Step 5: Item 2 (69-rev HaGeZi compaction & disk writes) ==="
"$BUNDLE_BIN" compaction-ssd "$scripts/hagezi_nov_history.json" "$work_dir/feeds" "$work_dir/ssd_x86" --write-ssd 1 > "$out_dir/compaction_ssd_x86.json"
rm -rf "$work_dir/ssd_x86"

echo "=== Step 6: Item 5b (Rich-rule parse CPU % of activation CPU, 5 repeats) ==="
"$LIVE_BIN" rich_activation_cpu --exact --nocapture --test-threads=1 | tee "$out_dir/rich_activation_cpu.log"

echo "=== Step 7: Item 1b & 6b (Exact ObjectPlan, layer verification, StatsAlloc live heap) ==="
"$HEAP_BIN" verify_layers_batches_and_reserve --exact --nocapture --test-threads=1 | tee "$out_dir/heap_verify.log"

echo "=== Step 8: Item 1 (Live update window: 5 paired variants x 5 repeats) ==="
"$LIVE_BIN" live_window --exact --nocapture --test-threads=1 | tee "$out_dir/live_window.log"

echo "=== Step 9: Item 6 (Overrides, batches, and revert from store x 5 repeats) ==="
"$LIVE_BIN" overrides_batches_and_revert --exact --nocapture --test-threads=1 | tee "$out_dir/overrides_revert.log"

echo "=== Step 10: Item 7 (status.activations counts: routine vs injected fault boots) ==="
"$LIVE_BIN" activations_counts_campaign --exact --nocapture --test-threads=1 | tee "$out_dir/activations_counts.log"

echo "=== Campaign complete! Files in $out_dir ==="
ls -lh "$out_dir"
