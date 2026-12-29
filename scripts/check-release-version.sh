#!/bin/sh
# Fails a pull request while main's version has a release tag: main becomes the next version first.
# Until then it has no recorded data of that release (fixtures/releases), so nothing would notice a
# change that breaks upgrades from it. The pull request that sets the next version passes.
set -eu
cd "$(dirname "$0")/.."
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
[ -n "$version" ] || { echo "no version in Cargo.toml" >&2; exit 1; }
tags=$(git ls-remote --tags origin "refs/tags/v$version")
if [ -n "$tags" ]; then
	echo "v$version is released. Merge the pull request that sets the next version, then rebase" >&2
	exit 1
fi
echo "v$version isn't released yet"
