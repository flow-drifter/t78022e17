#!/bin/sh
# The edge's activation parity gates at their long seed counts (#153 §3.11; decision records 0160
# and 0180, "The gate"): PICKET_PARITY_LIVE=1 runs 48 seeds of each object gate variant, and the
# within-bundle gates' long runs, where the test suite runs 8. The nextest profile `live` gives
# them the time. Extra arguments go to nextest.
#
#   scripts/activation-gates-live.sh      # from the repository root; cargo-nextest on PATH
set -eu

cd "$(dirname "$0")/.."
PICKET_PARITY_LIVE=1 exec cargo nextest run --locked --profile live -p picket-edge \
	--features picket-edge/testkit --test activation \
	-E 'test(/^object_transitions_|^block_transitions_match_the_reference_at_every_publication$|^exception_transitions_never_block_what_both_revisions_allow$/)' \
	"$@"
