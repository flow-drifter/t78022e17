#!/bin/sh
# Builds a released version completely on one x86-64 or arm64 Linux machine, signs it, and keeps it.
#
#   scripts/local-release.sh [vX.Y.Z]      default: the newest release tag
#
# The result is $PICKET_RELEASES/<version>: Core's package for this machine's architecture, the gateway
# installers for both, their signatures and the public key. An existing one is left as it is.
#
#   PICKET_RELEASES       default: ~/picket-releases, which only its owner can read
#   PICKET_RELEASE_TRAIN  1: Core and this architecture's edge with profiles (scripts/build-release.sh)
#
# The first run makes a signing key, $PICKET_RELEASES/key: back it up. The programs trust it and the key of
# GitHub's builds, so a gateway takes updates of either. Without the key, a gateway takes no further local build
# until its new public line is in `release_keys` of /data/picket/etc/edge.json.
#
# It builds the tag's own source in a folder of its own, downloads the pinned tools that are missing
# (scripts/install-ci-tool.sh), and needs what that can't install: git, curl, rustup, minisign and the
# packages named below.
set -eu

die() {
	echo "local-release: $*" >&2
	exit 1
}
root=$(cd "$(dirname "$0")/.." && pwd)
store=${PICKET_RELEASES:-$HOME/picket-releases}
export PATH="$HOME/.cargo/bin:$PATH"

case "$(uname -m)" in
x86_64) other=aarch64-linux-gnu package=binutils-aarch64-linux-gnu ;;
aarch64) other=x86_64-linux-gnu package=binutils-x86-64-linux-gnu ;;
*) die "needs an x86-64 or arm64 machine" ;;
esac
missing=""
for c in git curl rustup minisign flex bison make pkg-config bzip2 xz dpkg-deb patch python3 objcopy \
	flock "$other-strip" "$other-objcopy" "$other-objdump"; do
	command -v "$c" >/dev/null || missing="$missing $c"
done
[ -z "$missing" ] || die "missing:$missing. On Debian and Ubuntu: apt-get install git curl rustup minisign flex bison \
make pkg-config bzip2 xz-utils dpkg-dev patch python3 util-linux binutils $package"

git -C "$root" fetch --quiet --tags origin
tag=${1:-$(git -C "$root" tag --list 'v*' --sort=-v:refname | head -n 1)}
[ -n "$tag" ] || die "there is no release yet"
git -C "$root" rev-parse --quiet --verify "refs/tags/$tag^{commit}" >/dev/null || die "no release $tag"
version=${tag#v}
[ ! -e "$store/$version" ] || die "$store/$version is there already"
umask 077
mkdir -p "$store/key"
if [ ! -f "$store/key/release.key" ]; then
	minisign -G -W -p "$store/key/release.pub" -s "$store/key/release.key" >/dev/null
	echo "made a signing key in $store/key: back it up" >&2
fi

# The build's folder stays after a failure, so that the next try goes on from there. The builds' own files
# mustn't get the private mode above.
umask 022
work=$store/build-$version
if [ ! -d "$work/source" ]; then
	git -C "$root" worktree prune
	git -C "$root" worktree add --quiet --detach "$work/source" "refs/tags/$tag"
fi
cd "$work/source"
[ "$(git rev-parse HEAD)" = "$(git rev-parse "refs/tags/$tag^{commit}")" ] || die "$work/source isn't $tag"
[ "$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)" = "$version" ] ||
	die "$tag says it is another version"

GITHUB_PATH=$work/path
: > "$GITHUB_PATH"
export GITHUB_PATH
rustup show active-toolchain >/dev/null 2>&1 || rustup toolchain install --no-self-update
for tool in zig node cargo-zigbuild cargo-auditable cargo-deb; do scripts/install-ci-tool.sh "$tool"; done
while read -r dir; do PATH=$dir:$PATH; done < "$GITHUB_PATH"

PICKET_RELEASE_PUB=$(tail -n 1 "$store/key/release.pub")
if [ -f packaging/release.pub ]; then
	PICKET_RELEASE_PUB="$PICKET_RELEASE_PUB $(tail -n 1 packaging/release.pub)"
else
	echo "$tag has no key of GitHub's builds: a gateway with this build takes updates of local builds only" >&2
fi
export PICKET_RELEASE_PUB
unset PICKET_RELEASE_PUB_FILE
out=$work/out
tab=$(printf '\t')
sign() {
	scripts/build-release.sh files "$out" > "$work/files"
	while IFS=$tab read -r comment file; do
		minisign -S -s "$store/key/release.key" -m "$file" -x "$file.minisig" -t "$comment" >/dev/null
	done < "$work/files"
}
rm -f "$out/SHA256SUMS"
for arch in x86_64 aarch64; do
	train=""
	[ "$arch" != "$(uname -m)" ] || train=${PICKET_RELEASE_TRAIN:-}
	PICKET_RELEASE_TRAIN=$train scripts/build-release.sh edge "$arch" "$out"
done
scripts/build-release.sh core "$out"
sign
scripts/build-release.sh finish "$out"
sign
# Checks every signature and that all parts belong together, and moves the set into the store as a whole.
cargo run --quiet --locked -p picket-edge --example archive_release -- --deb "$out"/deb/picket-core_*.deb \
	--edge "$out/edge" --public-key "$store/key/release.pub" --store "$store"
cd "$store"
git -C "$root" worktree remove --force "$work/source"
rm -rf "$work"
echo "release $version is in $store/$version"
