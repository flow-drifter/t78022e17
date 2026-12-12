#!/bin/sh
# CI check: look up every locked dependency in the OSV database (https://osv.dev), which holds
# RustSec, Go and GitHub advisories and the OpenSSF reports of malicious packages. Exceptions are
# in osv-scanner.toml.
#
# Usage: scripts/check-osv.sh [BASE]
# With a commit BASE it checks only the lockfiles that differ from it, so a PR doesn't fail on an
# advisory for a lockfile it leaves alone. With no argument it checks the whole repository. Needs
# osv-scanner (scripts/install-ci-tool.sh osv-scanner).
set -eu

cd "$(dirname "$0")/.."

if [ $# -eq 0 ]; then
    set -- --recursive .
else
    # The files osv-scanner reads for the ecosystems in ci.yml's `deps` filter.
    changed=$(git diff --name-only --diff-filter=d "$1" -- \
        '*Cargo.lock' '*package-lock.json' '*go.mod' '*requirements*.txt' '*uv.lock' \
        '*poetry.lock' '*pdm.lock' '*Pipfile.lock' '*pylock*.toml')
    if [ -z "$changed" ]; then
        echo "check-osv: no lockfile changed"
        exit 0
    fi
    set --
    while IFS= read -r file; do
        set -- "$@" --lockfile "$file"
    done <<EOF
$changed
EOF
fi

# No call analysis: it would build the Go module where Go is installed, and drop the advisories it
# thinks the code doesn't reach.
exec osv-scanner scan source --config osv-scanner.toml --no-call-analysis=all "$@"
