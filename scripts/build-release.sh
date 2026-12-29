#!/bin/sh
# Builds a release: Core's package with the signed edges of both architectures and the guard in it, and the
# standalone edge installers. It never sees the secret key.
#
#   scripts/build-release.sh edge ARCH OUT   the edge for x86_64 or aarch64, and with aarch64 the guard: the
#                                            installer, and the folder with the manifest to sign
#   scripts/build-release.sh core OUT        the console, the browser extension and Core's package, for this
#                                            machine's architecture, without edges
#   scripts/build-release.sh files OUT       lists what has to be signed next, and with which trusted comment:
#                                            the edges and the guard, or Core's package once `finish` ran
#   scripts/build-release.sh finish OUT      puts the signed edges and guard into Core's package, and writes
#                                            SHA256SUMS
#
# The steps can run on different machines with the same commit: put their OUT folders together before `finish`.
# scripts/local-release.sh does everything on one x86-64 or arm64 machine, signatures included.
#
#   PICKET_RELEASE_PUB, PICKET_RELEASE_PUB_FILE  the public keys that the programs trust, one of which signs
#   PICKET_RELEASE_TRAIN=1    optimises the edge and Core with profiles made on the spot, about half an hour more
#                             each. Only for this machine's architecture, and with its system library
#   PICKET_CONSUMER_MANIFEST  another workspace that builds picket-core and picket-edge
#
# Without training, zig links against the glibc of the gateway and of Debian 13, whatever this machine has.
# It needs zig, cargo-zigbuild, cargo-auditable, cargo-deb and Node (scripts/install-ci-tool.sh), and flex,
# bison, make, pkg-config, bzip2, xz and dpkg-deb.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
say() { printf '%s\n' "$*" >&2; }
die() {
	say "build-release: $*"
	exit 1
}
check() { # name, then the command
	what=$1
	shift
	say "== $what"
	"$@" || die "$what"
}
# shellcheck source=scripts/release-lib.sh
. "$root/scripts/release-lib.sh"

step=${1:-}
case "$step" in
edge) [ $# -eq 3 ] || die "usage: edge ARCH OUT" && arch=$2 && shift ;;
core | files | finish) [ $# -eq 2 ] || die "usage: $step OUT" ;;
*) die "usage: build-release.sh edge ARCH OUT | core OUT | files OUT | finish OUT" ;;
esac
mkdir -p "$2"
out=$(cd "$2" && pwd)
cd "$root"
host_arch=$(uname -m)
arch=${arch:-$host_arch}
case "$host_arch" in x86_64 | aarch64) ;; *) die "can't build on $host_arch" ;; esac
case "$arch" in x86_64 | aarch64) ;; *) die "no edge for $arch" ;; esac
v=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
epoch=$(git log -1 --format=%ct)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
train=${PICKET_RELEASE_TRAIN:-}
consumer=${PICKET_CONSUMER_MANIFEST:-}
# Without a key in them, an edge would take no update.
export PICKET_REQUIRE_RELEASE_KEYS=1

start_build() {
	[ -z "$(git status --porcelain)" ] || die "uncommitted changes: a release is built from a commit"
	if [ "$train" = 1 ]; then
		[ "$arch" = "$host_arch" ] || die "training needs a machine of the architecture: build this edge on $arch"
		[ -z "$consumer" ] || die "training is for this workspace's programs: unset PICKET_CONSUMER_MANIFEST"
		tdir=$CARGO_TARGET_DIR/release
	else
		rustup target add "$arch-unknown-linux-gnu" >&2 || return 1
		tdir=$CARGO_TARGET_DIR/$arch-unknown-linux-gnu/release
		if [ "$arch" != "$host_arch" ]; then
			strip_tool=$arch-linux-gnu-strip
			objcopy_tool=$arch-linux-gnu-objcopy
		fi
	fi
	built=$out/build-$1.tsv
	{
		printf 'commit\t%s\nversion\t%s\n' "$(git rev-parse HEAD)" "$v"
		printf 'trained\t%s\n' "$([ "$train" = 1 ] && echo yes || echo no)"
		printf 'rustc\t%s\n' "$(rustc -V)"
	} > "$built"
}

# zig leaves out the build ID by default, which ties a program to its debug symbols.
zig_build() {
	RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C link-arg=-Wl,--build-id=sha1" \
		cargo auditable zigbuild --release --locked --target "$arch-unknown-linux-gnu.2.41" "$@"
}

edge() {
	start_build "edge-$arch"
	for d in edge edge-dbgsym unifi-guard unifi-guard-dbgsym; do mkdir -p "$out/$d"; done
	rm -rf "$out/edge/picket-edge-$v-$arch" "$out/edge/picket-edge-$v-$arch".tar.gz*
	# One cargo call for each program: together, each would get the features of the others' libraries.
	if [ "$train" = 1 ]; then
		check "Core, to train the edge beside it" cargo_release_build -p picket-core
		check "the edge, with a profile" build_edge_pgo
		check "the edge's helper" cargo_release_build -p picket-edge-helper
		check "the edge's updater" cargo_release_build -p picket-edge-update
	else
		if [ -n "$consumer" ]; then
			check "the edge, from another workspace" zig_build --manifest-path "$consumer" --bin picket-edge
		else
			check "the edge" zig_build -p picket-edge --bin picket-edge
		fi
		check "the edge's helper" zig_build -p picket-edge-helper
		check "the edge's updater" zig_build -p picket-edge-update
	fi
	check "ELF, glibc and libraries of the edge's programs" check_edge_elf "$tdir" "$arch"
	check "Suricata" build_suricata "$arch"
	check "the installer" edge_release "$v" "$out/edge"
	check "its debug symbols" edge_symbols "$v"
	check "the installer has the build's code, stripped" edge_symbols_match "$v"
	check "the edge's manifest" create_release_manifest "$v" "$out/edge/picket-edge-$v-$arch"
	if [ "$arch" = aarch64 ]; then
		rm -rf "$out/edge/picket-unifi-guard-$v-aarch64"
		package_unifi_guard "$v"
		check "the guard's manifest" prepare_guard_release "$v" "$out/edge"
	fi
}

core() {
	start_build core
	mkdir -p "$out/deb" "$out/extension"
	rm -f "$out/deb/"*
	check "the console" sh -c 'cd ui && ../scripts/npm-ci.sh && npm run build'
	check "the browser extension" sh -c "cd browser-extension && ../scripts/npm-ci.sh && PICKET_VERSION='$v' npm run package"
	cp browser-extension/dist/*.zip browser-extension/dist/*.xpi browser-extension/dist/*.sha256 "$out/extension/"
	if [ "$train" = 1 ]; then
		check "a test edge, to train Core beside it" build_test_edge
		check "Core, with a profile" build_core_pgo
	elif [ -n "$consumer" ]; then
		check "Core, from another workspace" zig_build --manifest-path "$consumer" --bin picket-core
	else
		check "Core" zig_build -p picket-core
	fi
	glibc_max=2.41 check "ELF, glibc and libraries of Core" check_elf_binaries "$tdir" "$arch" picket-core
	set --
	[ "$train" = 1 ] || set -- --target "$arch-unknown-linux-gnu"
	check "Core's package" cargo deb -p picket-core --no-build --locked "$@" -o "$out/deb/"
}

deb() {
	set -- "$out"/deb/picket-core_*.deb
	[ $# -eq 1 ] && [ -f "$1" ] || die "expected one picket-core .deb in $out/deb"
	printf '%s' "$1"
}

# One line for each file to sign: the trusted comment, a tab, the file.
files() {
	if [ -f "$out/SHA256SUMS" ]; then
		printf 'picket-core %s\t%s\n' "$v" "$(deb)"
		return
	fi
	for a in x86_64 aarch64; do
		n=$out/edge/picket-edge-$v-$a
		[ -f "$n/manifest.json" ] && [ -f "$n.tar.gz" ] || die "no edge for $a in $out"
		printf 'picket-edge-manifest %s %s\t%s\n' "$v" "$a" "$n/manifest.json"
		printf 'picket-edge %s %s\t%s\n' "$v" "$a" "$n.tar.gz"
	done
	n=$out/edge/picket-unifi-guard-$v-aarch64/manifest.json
	[ -f "$n" ] || die "no guard in $out"
	printf 'picket-unifi-guard-manifest %s aarch64\t%s\n' "$v" "$n"
}

finish() {
	for part in edge-x86_64 edge-aarch64 core; do
		[ -f "$out/build-$part.tsv" ] || die "$part wasn't built in $out"
		grep -qx "commit	$(git rev-parse HEAD)" "$out/build-$part.tsv" || die "$part was built from another commit"
	done
	package=$(deb)
	if [ -n "${PICKET_RELEASE_PUB_FILE:-}" ]; then
		PICKET_RELEASE_PUB="${PICKET_RELEASE_PUB:-} $(grep -v '^untrusted comment:' "$PICKET_RELEASE_PUB_FILE")"
	fi
	# shellcheck disable=SC2086 # one word for each key
	check "the signed edges and guard in Core's package" scripts/bundle-edge-releases.sh "$v" "$package" "$out/edge" $PICKET_RELEASE_PUB
	(cd "$out" && find deb edge/*.tar.gz edge/*.minisig extension unifi-guard -type f | LC_ALL=C sort | xargs sha256sum) > "$out/SHA256SUMS"
	say "release $v is in $out: sign $(basename "$package")"
}

"$step"
