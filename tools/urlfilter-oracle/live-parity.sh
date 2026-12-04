#!/bin/sh
# A live AdGuard parity run (decision 0013, crates/picket-rules/PARITY.md §8): builds the oracle,
# checks the current top-list snapshot against its manifest, and runs every oracle comparison with
# PICKET_PARITY_LIVE=1, so the run fails instead of passing when a comparison can't execute (no
# oracle, an oracle that isn't the recorded baseline, a missing or altered list).
#
#   tools/urlfilter-oracle/live-parity.sh      # from the repository root; Go and cargo on PATH
#
# The oracle is built with the baseline's Go release (GOTOOLCHAIN; the go command fetches it when
# the one on PATH differs): a live run refuses an oracle that reports another Go.
#
# It fetches nothing: run fetch-top-lists.sh first (or `fetch-top-lists.sh reproduce` on a recorded
# MANIFEST.tsv to measure the same bytes again). The reports land in the build's target directory
# (urlfilter-parity-report.txt, top-lists-report.txt under target/tmp).
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

go_release=$(sed -n 's/^go \(go1\.[0-9.]*\)$/\1/p' "$root/fixtures/rules/parity-baseline.txt")
[ -n "$go_release" ] || { echo "fixtures/rules/parity-baseline.txt names no Go release" >&2; exit 1; }
(cd "$root/tools/urlfilter-oracle" && GOTOOLCHAIN="$go_release" go build -o "$work/urlfilter-oracle" .)
"$work/urlfilter-oracle" -version
sh "$root/tools/urlfilter-oracle/fetch-top-lists.sh" verify

cd "$root"
PICKET_PARITY_LIVE=1 PICKET_URLFILTER_ORACLE="$work/urlfilter-oracle" \
	cargo test --release --locked -p picket-rules \
	--test parity_baseline --test urlfilter_parity --test response_parity \
	--test goregex_parity --test top_lists -- --nocapture
echo "live parity run complete"
