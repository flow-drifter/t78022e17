#!/bin/sh
# Builds what the upgrade test needs of an earlier release from its tag, with the tag's own scripts: Core's
# package for this machine, without edges, and this architecture's edge installer.
#
#   scripts/previous-release.sh VERSION OUT   nothing is built if OUT holds both already
#
# Its programs trust the public key that the tag has. The test adds its own (check-packages.sh upgrade-from).
set -eu
cd "$(dirname "$0")/.."
version=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
arch=$(uname -m)
deb=$out/picket-core-$version.deb
edge=$out/picket-edge-$version-$arch.tar.gz
if [ -f "$deb" ] && [ -f "$edge" ]; then
	echo "$version is in $out" >&2
	exit
fi
git fetch --quiet --depth=1 origin "refs/tags/v$version:refs/tags/v$version"
work=$(mktemp -d)
trap 'rm -rf "$work"; git worktree prune' EXIT
git worktree add --quiet --detach "$work/source" "refs/tags/v$version"
(
	cd "$work/source"
	export CARGO_TARGET_DIR="$work/target" PICKET_RELEASE_PUB_FILE="$work/source/packaging/release.pub"
	unset PICKET_RELEASE_PUB
	rustup show active-toolchain >/dev/null 2>&1 || rustup toolchain install --no-self-update
	GITHUB_PATH=$work/path
	export GITHUB_PATH
	for tool in zig node cargo-zigbuild cargo-auditable cargo-deb; do scripts/install-ci-tool.sh "$tool"; done
	while read -r dir; do PATH=$dir:$PATH; done < "$GITHUB_PATH"
	scripts/build-release.sh core "$work/out"
	scripts/build-release.sh edge "$arch" "$work/out"
)
mv "$work"/out/deb/picket-core_*.deb "$deb"
mv "$work/out/edge/picket-edge-$version-$arch.tar.gz" "$edge"
