#!/bin/sh
# A live AdGuard parity run (decision 0013, crates/picket-rules/PARITY.md §8): builds the oracle,
# checks the current top-list snapshot against its manifest, and runs every oracle comparison with
# PICKET_PARITY_LIVE=1, so the run fails instead of passing when a comparison can't execute (no
# oracle, an oracle that isn't the recorded baseline, a missing or altered list).
#
#   tools/urlfilter-oracle/live-parity.sh        # from the repository root; Go and cargo on PATH
#   tools/urlfilter-oracle/live-parity.sh build  # only build the oracle and the tests
#
# The oracle is built with the baseline's Go release (GOTOOLCHAIN; the go command fetches it when
# the one on PATH differs): a live run refuses an oracle that reports another Go.
#
# It fetches nothing: run fetch-top-lists.sh first (or `fetch-top-lists.sh reproduce` on a recorded
# MANIFEST.tsv to measure the same bytes again). It resolves `current` (or a snapshot directory given
# as PICKET_TOP_LISTS_DIR) once, so a fetch during the run can't change what is compared. The reports
# land in the build's target directory (urlfilter-parity-report.txt, top-lists-report.txt under
# target/tmp).
# .github/workflows/live-parity.yml runs it daily on a fresh snapshot.
set -eu
unset CDPATH

case "${1:-run}" in
run | build) ;;
*) echo "usage: $0 [build]" >&2; exit 2 ;;
esac

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

go_release=$(sed -n 's/^go \(go1\.[0-9.]*\)$/\1/p' "$root/fixtures/rules/parity-baseline.txt")
[ -n "$go_release" ] || { echo "fixtures/rules/parity-baseline.txt names no Go release" >&2; exit 1; }
(cd "$root/tools/urlfilter-oracle" && GOTOOLCHAIN="$go_release" go build -o "$work/urlfilter-oracle" .)
"$work/urlfilter-oracle" -version

parity_tests() {
	cd "$root"
	cargo test --release --locked -p picket-rules \
		--test parity_baseline --test urlfilter_parity --test response_parity \
		--test goregex_parity --test top_lists "$@"
}

if [ "${1:-run}" = build ]; then
	parity_tests --no-run
	exit 0
fi
lists="${PICKET_TOP_LISTS_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/picket/top-lists}"
[ ! -L "$lists/current" ] || lists="$lists/current"
snapshot=$(cd -P -- "$lists" && pwd) || { echo "no top-list snapshot at $lists: run fetch-top-lists.sh" >&2; exit 1; }
sh "$root/tools/urlfilter-oracle/fetch-top-lists.sh" verify "$snapshot"
export PICKET_PARITY_LIVE=1 PICKET_URLFILTER_ORACLE="$work/urlfilter-oracle" PICKET_TOP_LISTS_DIR="$snapshot"
parity_tests -- --nocapture
echo "live parity run complete"
