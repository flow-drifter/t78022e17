#!/usr/bin/env bash
# Reproducible runner for the #29 / Plan 153 §7 x86_64 standardized measurement campaign.
# Builds in a disposable git worktree so product sources and Cargo.lock are never modified.
# Production `picket-edge` is built in an isolated `target-prod` directory and verified free of
# `testkit` features/symbols before any test harnesses are compiled in `target-tests`.
set -euo pipefail

out_arg=${1:?output directory, which must not exist yet}
work_dir=$(mkdir -p "${2:?scratch directory}" && cd "$2" && pwd)
# Validate host architecture and repeat count up front before claiming the work lock or output dir.
arch=$(uname -m)
case "$arch" in
  x86_64) runner_kind="hosted-x86" ;;
  aarch64) runner_kind="hosted-arm64" ;;
  *) echo "ERROR: unsupported runner architecture (expected x86_64 or aarch64)" >&2; exit 1 ;;
esac
export PLAN153_REPEATS="${PLAN153_REPEATS:-5}"
[[ $PLAN153_REPEATS =~ ^[1-9][0-9]*$ ]] || {
  echo "ERROR: PLAN153_REPEATS must be a positive integer" >&2
  exit 1
}
# One run at a time in a work directory: its cargo targets, feeds and their temporary files are
# shared by whatever runs there, so a second run waits for none of it and fails at once, before
# it claims anything.
exec 9>"$work_dir/.plan153.lock"
flock -n 9 || { echo "ERROR: another run holds $work_dir" >&2; exit 1; }
# A run's results stand alone: the output directory must not exist yet, and the run claims it
# with a plain mkdir, which only one run can win. It stays empty until the run ends (below).
mkdir -p "$(dirname "$out_arg")"
mkdir "$out_arg" || { echo "ERROR: $out_arg exists; give each run a directory of its own" >&2; exit 1; }
out_dir=$(cd "$out_arg" && pwd)
repo=$(git rev-parse --show-toplevel)
scripts="$repo/tools/plan153"

echo "=== Step 1: Fetch and verify pinned feeds ==="
"$scripts/fetch_feeds.sh" "$work_dir/feeds"

echo "=== Step 2: Build release binaries in disposable checkout (isolated target-prod vs target-tests) ==="
checkout=$(mktemp -d "$work_dir/checkout.XXXXXX")
# This run's own scratch: the verified binary and every SSD and probe directory. Removed on exit,
# so the run deletes nothing it didn't create, and runs sharing a work directory stay apart.
scratch=$(mktemp -d "$work_dir/run.XXXXXX")
# Results are written here and published to the output directory only once every step is done.
stage="$scratch/out"
mkdir "$stage"
git worktree add --detach "$checkout" HEAD
trap 'git -C "$repo" worktree remove --force "$checkout"; rm -rf "$scratch"' EXIT

cp "$scripts/bundle_measure.rs" "$checkout/crates/picket-bundle/examples/plan153_bundle_measure.rs"
cp "$scripts/edge_live_measure.rs" "$checkout/apps/picket-edge/tests/plan153_edge_live.rs"
cp "$scripts/edge_heap_measure.rs" "$checkout/apps/picket-edge/tests/plan153_edge_heap.rs"

(
  cd "$checkout"
  # 2a. Build production uninstrumented picket-edge binary in a completely isolated target dir
  # so dev-dependency `testkit` features can NEVER contaminate it.
  CARGO_TARGET_DIR="$work_dir/target-prod" \
    cargo build --release --locked --message-format=json -p picket-edge --bin picket-edge \
    > "$scratch/prod_build.jsonl"
)

# Cargo includes the target triple in output paths when one is configured.
built_executable() {
  local records=$1 name=$2 kind=$3
  python3 - "$records" "$name" "$kind" <<'PYTHON'
import json, sys

records, name, kind = sys.argv[1:]
paths = set()
with open(records) as stream:
    for line in stream:
        msg = json.loads(line)
        target = msg.get("target", {})
        if (msg.get("reason") == "compiler-artifact" and target.get("name") == name
                and kind in target.get("kind", []) and msg.get("executable")):
            paths.add(msg["executable"])
if len(paths) != 1:
    raise SystemExit(f"ERROR: expected one executable for {kind} {name}")
print(paths.pop())
PYTHON
}

python3 -c '
import json, sys
picket_features = {}
for line in open(sys.argv[1]):
    m = json.loads(line)
    if m.get("reason") != "compiler-artifact":
        continue
    pkg = m.get("package_id", "")
    feats = m.get("features", [])
    t = m.get("target", {})
    if "testkit" in feats:
        raise SystemExit(f"ERROR: testkit feature leaked into prod build: {pkg} {feats}")
    if t.get("name") == "picket-edge" and "bin" in t.get("kind", []) and m.get("executable"):
        picket_features["picket-edge-bin"] = feats
    elif t.get("name", "").startswith("picket"):
        picket_features[t["name"]] = feats
print("Verified prod features (zero testkit):", json.dumps(picket_features, sort_keys=True))
' "$scratch/prod_build.jsonl" | tee "$scratch/prod_features.txt"

EDGE_BIN="$scratch/picket-edge-prod"
edge_artifact=$(built_executable "$scratch/prod_build.jsonl" picket-edge bin)
cp -- "$edge_artifact" "$EDGE_BIN"
chmod 755 "$EDGE_BIN"

# A second check on the binary itself, behind the feature check above. It reads the symbol table
# into a file first: piped into `grep -q` under `pipefail`, an early match kills `nm` with SIGPIPE
# and the pipeline's failure reads as "not found", so a leak would pass. It also proves the table
# was readable (a known symbol is there) before trusting the absence of a testkit one.
command -v nm >/dev/null || { echo "ERROR: nm is needed to check the production binary" >&2; exit 1; }
nm -C "$EDGE_BIN" > "$scratch/edge.syms"
grep -q "picket_edge" "$scratch/edge.syms" || {
  echo "ERROR: no picket_edge symbol in $EDGE_BIN's table; can't vouch for it" >&2
  exit 1
}
if grep -Eq 'testkit|PublicationObserver|plan153_peak_alloc|plan153_proc_cpu' "$scratch/edge.syms"; then
  echo "ERROR: a testkit or harness helper symbol is in $EDGE_BIN" >&2
  exit 1
fi

EDGE_PROD_SHA256=$(sha256sum "$EDGE_BIN" | awk '{print $1}')
echo "Verified clean production picket-edge sha256=$EDGE_PROD_SHA256"

(
  cd "$checkout"
  # 2b. Build standalone bundle bench and test harnesses in a SEPARATE target dir.
  CARGO_TARGET_DIR="$work_dir/target-tests" \
    cargo build --release --locked --message-format=json -p picket-bundle --features delta-bench --example plan153_bundle_measure > "$scratch/bundle_build.jsonl"
  CARGO_TARGET_DIR="$work_dir/target-tests" \
    cargo test --release --locked --no-run --message-format=json -p picket-edge \
      --test plan153_edge_live --test plan153_edge_heap > "$scratch/test_bins.jsonl"
)

BUNDLE_BIN=$(built_executable "$scratch/bundle_build.jsonl" plan153_bundle_measure example)
LIVE_BIN=$(built_executable "$scratch/test_bins.jsonl" plan153_edge_live test)
HEAP_BIN=$(built_executable "$scratch/test_bins.jsonl" plan153_edge_heap test)
for bin in "$BUNDLE_BIN" "$EDGE_BIN" "$LIVE_BIN" "$HEAP_BIN"; do
  [[ -x "$bin" ]] || { echo "ERROR: no executable at '$bin'" >&2; exit 1; }
done

echo "=== Machine metadata (nodename-free) ==="
{
  echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "product_sha=$(git rev-parse HEAD)"
  echo "uname=$(uname -s -r -m -o)"
  echo "rustc=$(rustc --version)"
  echo "edge_prod_sha256=$EDGE_PROD_SHA256"
  echo "edge_prod_features=$(cat "$scratch/prod_features.txt")"
  grep -m1 -E '^(model name|Model)[[:space:]]*:' /proc/cpuinfo | awk '/:[[:space:]]*[^[:space:]]/ { print }' || true
  # aarch64's /proc/cpuinfo names no model; lscpu reads it from the vendor and part ids.
  lscpu 2>/dev/null | awk '{ sub(/^[[:space:]]+/, "") } /^(Architecture|Vendor ID|Model name|CPU\(s\)):[[:space:]]*[^[:space:]]/ { print }' || true
  echo "nproc=$(nproc)"
  raw_cpu_max=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null || true)
  echo "cgroup_cpu_max=${raw_cpu_max:-none}"
  raw_mem_max=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || true)
  echo "cgroup_memory_max=${raw_mem_max:-none}"
  free -m 2>/dev/null | awk '/^[[:space:]]*total[[:space:]]+used[[:space:]]+free[[:space:]]+shared[[:space:]]+(buff\/cache[[:space:]]+available|buffers[[:space:]]+cached)[[:space:]]*$/ || /^(Mem|Swap):[[:space:]]+[0-9]+([[:space:]]+[0-9]+)*[[:space:]]*$/ { print }' || true
} > "$stage/machine.txt"
(
  cd "$stage"
  python3 "$scripts/verify_campaign.py" machine "$stage/machine.txt" \
    --schema current \
    --runner "$runner_kind" \
    --edge-sha256 "$EDGE_PROD_SHA256"
)

export PLAN153_FEEDS="$work_dir/feeds"
export PLAN153_PSL="$repo/apps/picket-core/data/public_suffix_list.dat"
export PLAN153_EDGE_BIN="$EDGE_BIN"
export PLAN153_EDGE_SHA256="$EDGE_PROD_SHA256"
export PLAN153_EDGE_FEATURES="default_none_verified_no_testkit"
# Always run the full 9-variant live matrix (never drop the 4 companion variants if caller set it).
export PLAN153_SKIP_COMPANIONS=0
# The live-edge harnesses' storage, in this run's scratch: never a directory the caller's
# environment names, which the harness would write into and then delete.
export PLAN153_SSD_DIR="$scratch/edge_ssd"

# Runs one libtest test by exact name and semantically validates that libtest actually ran and
# passed that exact test (rejecting libtest's exit-0 `running 0 tests`) and produced its complete,
# well-formed `--schema current` artifact/schema matrix for this runner architecture before proceeding.
run_exact_test() {
  local bin=$1 test_name=$2 log_path=$3 artifact_kind=$4
  "$bin" "$test_name" --exact --nocapture --test-threads=1 | tee "$log_path"
  (
    cd "$stage"
    python3 "$scripts/verify_campaign.py" artifact "$artifact_kind" "$log_path" \
      --schema current \
      --arch "$arch" \
      --edge-sha256 "$EDGE_PROD_SHA256" \
      --repeats "$PLAN153_REPEATS"
  )
}

verify_json_output() {
  local artifact_kind=$1 json_path=$2
  shift 2
  (
    cd "$stage"
    python3 "$scripts/verify_campaign.py" artifact "$artifact_kind" "$json_path" \
      --schema current \
      --arch "$arch" \
      "$@"
  )
}

echo "=== Step 3: Item 4 (IP range deltas, 15 rounds) ==="
"$BUNDLE_BIN" ip-deltas "$work_dir/feeds/ip" --rounds 15 > "$stage/ip_deltas.json"
verify_json_output ip_deltas "$stage/ip_deltas.json" --rounds 15

echo "=== Step 4: Item 5 & 6a (Rich rules & overrides.bin, 15 rounds) ==="
"$BUNDLE_BIN" rich-rules "$work_dir/feeds/adguard_filter.txt" "$PLAN153_PSL" "$work_dir/feeds/old.txt" --rounds 15 > "$stage/rich_and_overrides.json"
verify_json_output rich_and_overrides "$stage/rich_and_overrides.json" --rounds 15

echo "=== Step 5: Item 2 (69-rev HaGeZi compaction & disk writes, production distinct-key carry-forward) ==="
"$BUNDLE_BIN" compaction-ssd "$scripts/hagezi_nov_history.json" "$work_dir/feeds" "$scratch/ssd_x86" --write-ssd 1 > "$stage/compaction_ssd_x86.json"
verify_json_output compaction_ssd "$stage/compaction_ssd_x86.json"
rm -rf "$scratch/ssd_x86"

echo "=== Step 6: Item 5b (Rich-rule parse CPU % of activation CPU, 5 repeats) ==="
run_exact_test "$LIVE_BIN" rich_activation_cpu "$stage/rich_activation_cpu.log" rich_activation_cpu

echo "=== Step 7a: Item 1b & 6b (Exact ObjectPlan, layer verification, per-batch boundary heap/RSS) ==="
run_exact_test "$HEAP_BIN" verify_layers_batches_and_reserve "$stage/heap_verify.log" heap_verify

echo "=== Step 7b: Item 6c (In-process exact revert publications & unconditional 0 old-object fetches) ==="
run_exact_test "$HEAP_BIN" verify_revert_publications "$stage/revert_verify.log" revert_verify

echo "=== Step 8: Item 1 (Live update window: paired variants & matched controls x 5 repeats) ==="
run_exact_test "$LIVE_BIN" live_window "$stage/live_window.log" live_window

echo "=== Step 9: Item 6 (Overrides, per-batch peaks, tight + 384 MiB revert from store x 5 repeats) ==="
run_exact_test "$LIVE_BIN" overrides_batches_and_revert "$stage/overrides_revert.log" overrides_revert

echo "=== Step 10: Item 7 (status.activations counts: routine vs injected fault boots) ==="
run_exact_test "$LIVE_BIN" activations_counts_campaign "$stage/activations_counts.log" activations_counts

# Item 3 is an ARM measurement: on aarch64 the cold probe runs too, on the same pinned keys.
if [[ $arch == aarch64 ]]; then
  echo "=== Step 11: Item 3 (cold probe, legacy against front-coded pages) ==="
  "$BUNDLE_BIN" arm-cold-probe \
    "$work_dir/feeds/keys_scale1.txt" "$work_dir/feeds/keys_old.txt" "$scratch/probe" \
    --inpage-rounds 15 --cold-rounds 8 > "$stage/arm_cold_probe.json"
  verify_json_output arm_cold_probe "$stage/arm_cold_probe.json" --inpage-rounds 15 --cold-rounds 8
  rm -rf "$scratch/probe"
fi

# Final end-to-end strict publication gate check of the entire staged directory before publishing.
(
  cd "$stage"
  python3 "$scripts/verify_campaign.py" stage "$stage" \
    --schema current \
    --runner "$runner_kind" \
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
find "$stage" -maxdepth 1 -type f ! -name machine.txt -exec mv -t "$out_dir" {} +
cp "$stage/machine.txt" "$out_dir/.machine.txt.part"
mv "$out_dir/.machine.txt.part" "$out_dir/machine.txt"
echo "=== Campaign complete! Files in $out_dir ==="
ls -lh "$out_dir"
