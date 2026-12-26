#!/bin/bash
# Fails on files, exports and types nothing uses in the npm project it runs in (`ui` or
# `browser-extension`, as `npm run unused`), by that project's knip.jsonc. Its dependencies must be
# installed; Knip itself is pinned in tools/dependency-health.
set -euo pipefail
scripts=$(cd "$(dirname "$0")" && pwd)
knip=$scripts/../tools/dependency-health
(cd "$knip" && "$scripts/npm-ci.sh" >&2)
exec "$knip/node_modules/.bin/knip" --include files,exports,types --include-entry-exports \
    --treat-config-hints-as-errors
