#!/bin/bash
# npm ci with a limit of 2 minutes (it usually takes under 15 s) and a second try, which finds the
# finished packages in npm's cache. npm's own fetch-timeout ends a silent request, not a slow one.
set -euo pipefail
for try in 1 2; do
    if timeout --kill-after=10s 2m npm ci --ignore-scripts --prefer-offline --no-audit --no-fund; then
        exit
    fi
    echo "npm ci attempt $try of 2 failed or took over 2 minutes" >&2
done
exit 1
