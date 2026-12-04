#!/bin/sh
# The edge packages run their tests on arm64. Local runs and CI archives select the same x86_64 packages.
set -eu
set -f
command=run
if [ "${1:-}" = archive ]; then
    command=archive
    shift
fi
for package in $EDGE_PACKAGES; do
    set -- "$@" --exclude "$package"
done
exec cargo nextest "$command" --profile ci --cargo-profile ci --locked --workspace "$@"
