#!/usr/bin/env bash
# Regenerates ui/src/api/openapi.json and ui/src/api/schema.d.ts from picket-core's code.
#
# `picket-core openapi` prints the UI API's OpenAPI document straight from the route list the
# router serves (apps/picket-core/src/web/openapi.rs): no instance, data directory, network or
# password. Keys are sorted and the text ends in a newline, so the copy diffs cleanly; core's
# unit test `the_uis_document_is_the_codes` fails while the committed copy differs from the
# code's, and CI's UI job fails while schema.d.ts differs from what this script generates.
#
# Usage: ui/scripts/update-openapi.sh [path/to/picket-core]
#   Without an argument it runs `cargo run -p picket-core -- openapi` (a debug build into the
#   workspace's target directory, or CARGO_TARGET_DIR).
set -euo pipefail

ui_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo_dir="$(cd "$ui_dir/.." && pwd)"
out_json="$ui_dir/src/api/openapi.json"

core_bin="${1:-}"
if [[ -n "$core_bin" ]]; then
  "$core_bin" openapi >"$out_json.tmp"
else
  (cd "$repo_dir" && cargo run --quiet --locked -p picket-core --bin picket-core -- openapi) >"$out_json.tmp"
fi
[[ -s "$out_json.tmp" ]] || { echo "picket-core openapi printed nothing" >&2; rm -f "$out_json.tmp"; exit 1; }
mv "$out_json.tmp" "$out_json"

cd "$ui_dir"
npm run --silent gen:api
echo "updated $out_json and src/api/schema.d.ts"
