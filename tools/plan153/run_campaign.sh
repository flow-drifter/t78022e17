#!/usr/bin/env bash
# Reproducible runner for the #29 / Plan 153 §7 x86_64 standardized measurement campaign.
# Builds in a disposable git worktree so product sources and Cargo.lock are never modified.
# Production `picket-edge` is built in an isolated `target-prod` directory and verified free of
# `testkit` features/symbols before any test harnesses are compiled in `target-tests`.
set -euo pipefail

out_arg=${1:?output directory, which must not exist yet}
work_dir=$(mkdir -p "${2:?scratch directory}" && cd "$2" && pwd)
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

python3 -c '
import json, sys
found_bin = False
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
        found_bin = True
        picket_features["picket-edge-bin"] = feats
    elif t.get("name", "").startswith("picket"):
        picket_features[t["name"]] = feats
if not found_bin:
    raise SystemExit("ERROR: picket-edge binary artifact not found in prod_build.jsonl")
print("Verified prod features (zero testkit):", json.dumps(picket_features, sort_keys=True))
' "$scratch/prod_build.jsonl" | tee "$scratch/prod_features.txt"

EDGE_BIN="$scratch/picket-edge-prod"
cp "$work_dir/target-prod/release/picket-edge" "$EDGE_BIN"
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
    cargo build --release --locked -p picket-bundle --features delta-bench --example plan153_bundle_measure
  CARGO_TARGET_DIR="$work_dir/target-tests" \
    cargo test --release --locked --no-run --message-format=json -p picket-edge \
      --test plan153_edge_live --test plan153_edge_heap > "$scratch/test_bins.jsonl"
)

BUNDLE_BIN="$work_dir/target-tests/release/examples/plan153_bundle_measure"
LIVE_BIN=$(python3 -c '
import json, sys
for line in open(sys.argv[1]):
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("target", {}).get("name") == "plan153_edge_live" and m.get("executable"):
        print(m["executable"])
        break
' "$scratch/test_bins.jsonl")
HEAP_BIN=$(python3 -c '
import json, sys
for line in open(sys.argv[1]):
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("target", {}).get("name") == "plan153_edge_heap" and m.get("executable"):
        print(m["executable"])
        break
' "$scratch/test_bins.jsonl")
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
  grep -m1 -E 'model name|Model' /proc/cpuinfo || true
  # aarch64's /proc/cpuinfo names no model; lscpu reads it from the vendor and part ids.
  lscpu 2>/dev/null | grep -E '^(Model name|Vendor ID|Architecture):' || true
  echo "nproc=$(nproc)"
  echo "cgroup_cpu_max=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null || echo none)"
  echo "cgroup_memory_max=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo none)"
  free -m || true
} | tee "$stage/machine.txt"

export PLAN153_FEEDS="$work_dir/feeds"
export PLAN153_PSL="$repo/apps/picket-core/data/public_suffix_list.dat"
export PLAN153_EDGE_BIN="$EDGE_BIN"
export PLAN153_EDGE_SHA256="$EDGE_PROD_SHA256"
export PLAN153_EDGE_FEATURES="default_none_verified_no_testkit"
export PLAN153_REPEATS="${PLAN153_REPEATS:-5}"
# The live-edge harnesses' storage, in this run's scratch: never a directory the caller's
# environment names, which the harness would write into and then delete.
export PLAN153_SSD_DIR="$scratch/edge_ssd"

# Runs one libtest test by exact name and verifies that libtest actually ran and passed that exact
# test (libtest exits 0 on `running 0 tests` when a filter matches nothing) and emitted every
# required tagged JSON line before results can ever be published.
run_exact_test() {
  local bin=$1 test_name=$2 log_path=$3
  shift 3
  "$bin" "$test_name" --exact --nocapture --test-threads=1 | tee "$log_path"
  if ! grep -Fxq "running 1 test" "$log_path"; then
    echo "ERROR: $test_name did not run exactly 1 test (filter may have matched 0 tests); see $log_path" >&2
    exit 1
  fi
  if ! grep -Eq "^test ${test_name} \.\.\. " "$log_path"; then
    echo "ERROR: $test_name did not report 'test ${test_name} ... '; see $log_path" >&2
    exit 1
  fi
  if ! grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored;' "$log_path"; then
    echo "ERROR: $test_name did not finish with 1 passed / 0 failed / 0 ignored; see $log_path" >&2
    exit 1
  fi
  local tag
  for tag in "$@"; do
    if ! grep -Fq "${tag} {" "$log_path"; then
      echo "ERROR: $test_name did not emit expected '${tag} {' output; see $log_path" >&2
      exit 1
    fi
  done
}

verify_json_output() {
  local json_path=$1 expected_measurement=$2
  if [[ ! -s "$json_path" ]]; then
    echo "ERROR: missing or empty JSON output $json_path" >&2
    exit 1
  fi
  if ! grep -Eq "\"measurement\"[[:space:]]*:[[:space:]]*\"${expected_measurement}\"" "$json_path"; then
    echo "ERROR: $json_path does not contain expected measurement '${expected_measurement}'" >&2
    exit 1
  fi
}

echo "=== Step 3: Item 4 (IP range deltas, 15 rounds) ==="
"$BUNDLE_BIN" ip-deltas "$work_dir/feeds/ip" --rounds 15 > "$stage/ip_deltas.json"
verify_json_output "$stage/ip_deltas.json" ip_range_deltas

echo "=== Step 4: Item 5 & 6a (Rich rules & overrides.bin, 15 rounds) ==="
"$BUNDLE_BIN" rich-rules "$work_dir/feeds/adguard_filter.txt" "$PLAN153_PSL" "$work_dir/feeds/old.txt" --rounds 15 > "$stage/rich_and_overrides.json"
verify_json_output "$stage/rich_and_overrides.json" rich_rules_and_overrides

echo "=== Step 5: Item 2 (69-rev HaGeZi compaction & disk writes, production distinct-key carry-forward) ==="
"$BUNDLE_BIN" compaction-ssd "$scripts/hagezi_nov_history.json" "$work_dir/feeds" "$scratch/ssd_x86" --write-ssd 1 > "$stage/compaction_ssd_x86.json"
verify_json_output "$stage/compaction_ssd_x86.json" compaction_and_ssd_writes
rm -rf "$scratch/ssd_x86"

echo "=== Step 6: Item 5b (Rich-rule parse CPU % of activation CPU, 5 repeats) ==="
run_exact_test "$LIVE_BIN" rich_activation_cpu "$stage/rich_activation_cpu.log" RICH_ACTIVATION_SUMMARY

echo "=== Step 7a: Item 1b & 6b (Exact ObjectPlan, layer verification, per-batch boundary heap/RSS) ==="
run_exact_test "$HEAP_BIN" verify_layers_batches_and_reserve "$stage/heap_verify.log" HEAP_VERIFY_SUMMARY

echo "=== Step 7b: Item 6c (In-process exact revert publications & unconditional 0 old-object fetches) ==="
run_exact_test "$HEAP_BIN" verify_revert_publications "$stage/revert_verify.log" REVERT_VERIFY_SUMMARY

echo "=== Step 8: Item 1 (Live update window: paired variants & matched controls x 5 repeats) ==="
run_exact_test "$LIVE_BIN" live_window "$stage/live_window.log" LIVE_ROW LIVE_SUMMARY

echo "=== Step 9: Item 6 (Overrides, per-batch peaks, tight + 384 MiB revert from store x 5 repeats) ==="
run_exact_test "$LIVE_BIN" overrides_batches_and_revert "$stage/overrides_revert.log" OVERRIDES_REVERT_SUMMARY

echo "=== Step 10: Item 7 (status.activations counts: routine vs injected fault boots) ==="
run_exact_test "$LIVE_BIN" activations_counts_campaign "$stage/activations_counts.log" ACTIVATIONS_COUNTS_SUMMARY

# Item 3 is an ARM measurement: on aarch64 the cold probe runs too, on the same pinned keys.
if [[ $(uname -m) == aarch64 ]]; then
  echo "=== Step 11: Item 3 (cold probe, legacy against front-coded pages) ==="
  "$BUNDLE_BIN" arm-cold-probe \
    "$work_dir/feeds/keys_scale1.txt" "$work_dir/feeds/keys_old.txt" "$scratch/probe" \
    --inpage-rounds 15 --cold-rounds 8 > "$stage/arm_cold_probe.json"
  verify_json_output "$stage/arm_cold_probe.json" arm_cold_probe
  rm -rf "$scratch/probe"
fi

# Published whole, machine.txt last: summarise.py admits a run by it, so it never reads a run
# whose files are still being written or that stopped part way.
# machine.txt is copied in under a temporary name and renamed there: a rename within one directory
# is atomic, a move from another filesystem isn't.
find "$stage" -maxdepth 1 -type f ! -name machine.txt -exec mv -t "$out_dir" {} +
cp "$stage/machine.txt" "$out_dir/.machine.txt.part"
mv "$out_dir/.machine.txt.part" "$out_dir/machine.txt"
echo "=== Campaign complete! Files in $out_dir ==="
ls -lh "$out_dir"
