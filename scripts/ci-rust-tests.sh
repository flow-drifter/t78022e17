#!/bin/sh
# Selects the Rust test packages for CI and local runs. This is the only list of the edge side of
# the workspace: ci.yml and coverage.yml call this script for both architectures.
#
#   scripts/ci-rust-tests.sh [archive] [nextest args]       the workspace without the edge packages
#   scripts/ci-rust-tests.sh edge [archive] [nextest args]  only the edge packages
#
# The edge packages run their tests natively on arm64, where the edge ships; the x86_64 jobs run
# the rest. The lookup modules are linked into the edge, so they belong to the edge side.
set -eu
set -f
edge_packages='picket-edge picket-edge-helper picket-edge-update picket-wire picket-rules picket-bundle
picket-lookup picket-lookup-dns picket-lookup-http-json picket-api picket-helper-api'
side=rest
if [ "${1:-}" = edge ]; then
    side=edge
    shift
fi
command=run
if [ "${1:-}" = archive ]; then
    command=archive
    shift
fi
# The selection goes before the caller's arguments, which may end with `-- <test binary args>`.
if [ "$side" = edge ]; then
    for package in $edge_packages; do
        set -- --package "$package" "$@"
    done
    exec cargo nextest "$command" --profile ci --cargo-profile ci --locked "$@"
fi
for package in $edge_packages; do
    set -- --exclude "$package" "$@"
done
exec cargo nextest "$command" --profile ci --cargo-profile ci --locked --workspace "$@"
