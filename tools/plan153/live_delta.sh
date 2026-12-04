#!/usr/bin/env bash
# Run the update window against the baseline or either gate decoder in an isolated checkout.
# Supply the old.txt and new.txt verified by tools/plan153/run.sh in the feed directory.
set -euo pipefail
case_name=${1:?choose baseline, json or front}
feeds=$(realpath "${2:?pinned feed directory}")
workspace=$(realpath "${3:?scratch directory}")
repo=$(git rev-parse --show-toplevel)
scripts="$repo/tools/plan153"
case "$case_name" in
    baseline) revision=d309166 ;;
    json|front) revision=46ee5e7f40b89c02d0e83dfcb6d623f29e6a7197 ;;
    *) exit 2 ;;
esac
checkout=$(mktemp -d "$workspace/live-$case_name.XXXXXX")
git worktree add --detach "$checkout" "$revision"
trap 'git -C "$repo" worktree remove --force "$checkout"' EXIT
cp "$scripts/live_delta.rs" "$checkout/apps/picket-edge/tests/live_delta.rs"
cd "$checkout"
features=()
if [[ "$case_name" == front ]]; then
    git apply "$scripts/live-candidate.patch"
    features=(--features picket-bundle/delta-bench)
fi
export CARGO_TARGET_DIR="$workspace/target-live-$case_name"
export FOLLOWUP_FEEDS="$feeds" FOLLOWUP_FORMAT="$case_name"
export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_PROFILE_RELEASE_DEBUG=0
cargo test --release --locked "${features[@]}" -p picket-edge --test live_delta -- --nocapture
