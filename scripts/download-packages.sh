#!/bin/bash
# Retry transient artifact-service failures, a hung download included, without reusing partially
# extracted files.
set -euo pipefail
: "${RUN_ID:?RUN_ID must identify the package assembly run}"
mkdir -p target
staging=$(mktemp -d target/packages-download.XXXXXX)
trap 'rm -rf "$staging"' EXIT
for attempt in 1 2 3; do
    mkdir "$staging/packages"
    # The slowest normal download took 22 s.
    if timeout --kill-after=10s 3m gh run download "$RUN_ID" --name packages --dir "$staging/packages"; then
        # Refuse to mix this run's packages with an existing destination.
        if [[ -e target/packages ]]; then
            echo 'target/packages already exists' >&2
            exit 1
        fi
        mv "$staging/packages" target/packages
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
