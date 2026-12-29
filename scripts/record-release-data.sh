#!/bin/sh
# Records what the release in this checkout leaves behind, for the upgrade tests of later ones
# (fixtures/releases/README.md).
#
#   scripts/record-release-data.sh [OUT [--quick]]   default: fixtures/releases/<version>
#
# It builds with cargo's `ci` profile, and needs uv and unprivileged user namespaces. A pull request that changes
# this script or tools/schemathesis runs it with --quick (ci.yml, `recording`).
set -eu
cd "$(dirname "$0")/.."
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
out=${1:-fixtures/releases/$version}
[ $# -eq 0 ] || shift
mkdir -p "$out"
out=$(cd "$out" && pwd)
cargo build --profile ci --locked -p picket-core --bin picket-core
cargo build --profile ci --locked -p picket-edge --features testkit --bin picket-test-edge
bin=$(cargo metadata --format-version 1 --no-deps --locked | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')/ci
PICKET_CORE_BIN=$bin/picket-core PICKET_TEST_EDGE_BIN=$bin/picket-test-edge \
	uv run --locked --no-build --project tools/schemathesis tools/schemathesis/release_data.py "$out" "$@"
PICKET_RELEASE_DATA=$out cargo test --profile ci --locked -p picket-edge --test integration -- \
	--exact update::offline::record_release_data --ignored

# The files are public. Nothing of the machine that made them belongs there.
look=$(mktemp -d)
trap 'rm -rf "$look"' EXIT
for archive in core edge; do tar -xzf "$out/$archive.tar.gz" -C "$look"; done
if grep -rlawF -e "$(uname -n)" -e "$HOME" "$look" "$out"/*.json; then
	echo "these files name this machine or its user's folder" >&2
	exit 1
fi
ls -l "$out"
