#!/bin/bash
# Retry transient artifact-service failures, a hung download included, without reusing partially
# extracted files.
#
#   scripts/download-packages.sh [artifact [directory]]   default: packages, into target/packages
set -euo pipefail
name=${1:-packages}
dest=${2:-target/packages}
: "${RUN_ID:?RUN_ID must identify the package assembly run}"
mkdir -p target "$(dirname "$dest")"
staging=$(mktemp -d target/packages-download.XXXXXX)
trap 'rm -rf "$staging"' EXIT
for attempt in 1 2 3; do
    mkdir "$staging/packages"
    # The slowest normal download took 22 s.
    if timeout --kill-after=10s 3m gh run download "$RUN_ID" --name "$name" --dir "$staging/packages"; then
        # Refuse to mix this run's packages with an existing destination.
        if [[ -e $dest ]]; then
            echo "$dest already exists" >&2
            exit 1
        fi
        mv "$staging/packages" "$dest"
        exit 0
    fi
    rm -rf "$staging/packages"
    if [[ "$attempt" -lt 3 ]]; then
        delay=$((attempt * 10))
        echo "Package artifact download attempt $attempt failed; retrying in ${delay}s" >&2
        sleep "$delay"
    fi
done
echo 'Package artifact download failed after 3 attempts' >&2
exit 1
