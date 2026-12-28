#!/usr/bin/env bash
# Deletes the large caches of main that a newer one has replaced. A key ends in hashes of the toolchain
# and the lockfiles, so each dependency update saves a second copy of all of them, and the repository's
# 10 GB then no longer hold what is in use: GitHub deletes others, whose builds start cold.
#
#   scripts/prune-caches.sh        needs GH_TOKEN with actions: write, and GH_REPO
#
# Only the caches named here: others share a prefix without replacing each other.
set -euo pipefail

jobs='rust|rust-checks|rust-provider|ui-live-core|edge-arm64|edge-aarch64|workload|packages|packages-edge|packages-arm64'
gh cache list --ref refs/heads/main --limit 1000 --json id,key,createdAt |
    jq -r --arg jobs "$jobs" '
        map(. + {kind: (.key
            | capture("^(?<kind>v0-rust-(?:\($jobs))-(?:[0-9a-f]{40,}-[a-z0-9-]+-)?Linux-(?:x64|arm64))-[0-9a-f]{8}-[0-9a-f]{8}$|^(?<fuzz>fuzz-deps-v2-Linux-X64)-[0-9a-f]{64}-(?:all|partial.*)$")?
            | .kind // .fuzz)})
        | map(select(.kind)) | group_by(.kind)[]
        | sort_by(.createdAt) | .[:-1][] | "\(.id) \(.key)"' |
    while read -r id key; do
        echo "replaced: $key"
        # Another run may have deleted it.
        gh cache delete "$id" || true
    done
