#!/usr/bin/env bash
# Builds the harness with the repository's agent build settings (target directory in the
# checkout, two jobs, lld). Arguments go to cargo (default: build --release).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export RUSTFLAGS="${RUSTFLAGS:--C link-arg=-fuse-ld=lld}"
cd "$here"
if [[ "$#" -eq 0 ]]; then
    set -- build --release
fi
exec cargo "$@"
