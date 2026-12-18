#!/bin/sh
# CI check: cargo deny over the workspace with every feature (RustSec advisories, licenses, bans,
# sources) using deny.toml, and when called with no arguments also checks licenses and sources
# across all secondary Rust workspaces (fuzz/*, tools/workload, fixtures/provider-workspace).
#
# Usage: scripts/check-deny.sh [advisories|bans|licenses|sources ...]
# Needs cargo-deny (install the pinned version with scripts/install-ci-tool.sh cargo-deny).
# The advisory check fetches the RustSec database into $CARGO_HOME/advisory-dbs.
set -eu

cd "$(dirname "$0")/.."

if ! cargo deny --version >/dev/null 2>&1; then
    echo "check-deny: cargo-deny is missing; install the pinned version with scripts/install-ci-tool.sh cargo-deny" >&2
    exit 1
fi
if [ ! -f deny.toml ]; then
    echo "check-deny: deny.toml is missing" >&2
    exit 1
fi

if [ $# -gt 0 ]; then
    exec cargo deny --all-features --locked check "$@"
fi

cargo deny --all-features --locked check

for lockfile in $(git ls-files '*/Cargo.lock'); do
    manifest="${lockfile%.lock}.toml"
    case "$manifest" in
        fuzz/*) config=fuzz/deny.toml ;;
        *) config=deny.toml ;;
    esac
    echo "check-deny: $manifest (licenses, sources)"
    cargo deny --manifest-path "$manifest" --config "$config" --all-features --locked check licenses sources
done
