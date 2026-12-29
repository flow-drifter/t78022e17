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
#   PICKET_MANIFEST_VERSION   the browser extension's `version` in its manifest (browser-extension/README.md)
#   PICKET_CONSUMER_MANIFEST  another workspace that builds picket-core and picket-edge
#
# Without training, zig links against the glibc of the gateway and of Debian 13, whatever this machine has.
# It needs zig, cargo-zigbuild, cargo-auditable, cargo-deb and Node (scripts/install-ci-tool.sh), and flex,
# bison, make, pkg-config, bzip2, xz and dpkg-deb.
set -eu
# Core's service reads the edges in its package.
umask 022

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
# As the build reads them (build-support/release_keys.rs), sorted, one word for each.
keys=$({
	printf '%s\n' "${PICKET_RELEASE_PUB:-}"
	[ -z "${PICKET_RELEASE_PUB_FILE:-}" ] || cat "$PICKET_RELEASE_PUB_FILE"
} | grep -v '^untrusted comment:' | tr ',\t ' '\n' | grep . | LC_ALL=C sort -u | tr '\n' ' ')
keys=${keys% }

start_build() {
	[ -z "$(git status --porcelain)" ] || die "uncommitted changes: a release is built from a commit"
	[ -n "$keys" ] || die "no public key: set PICKET_RELEASE_PUB or PICKET_RELEASE_PUB_FILE"
	# What was finished before isn't any more.
	rm -f "$out/SHA256SUMS"
	if [ "$train" = 1 ]; then
		[ "$arch" = "$host_arch" ] || die "training needs a machine of the architecture: build this edge on $arch"
		[ -z "$consumer" ] || die "training is for this workspace's programs: unset PICKET_CONSUMER_MANIFEST"
		tdir=$CARGO_TARGET_DIR/release
	else
		add_rust_target "$arch-unknown-linux-gnu" >&2 || return 1
		tdir=$CARGO_TARGET_DIR/$arch-unknown-linux-gnu/release
		if [ "$arch" != "$host_arch" ]; then
			strip_tool=$arch-linux-gnu-strip
			objcopy_tool=$arch-linux-gnu-objcopy
		fi
	fi
	# Written once everything is there: a build that stopped halfway leaves older parts and nothing to say so.
	record=$out/build-$1.tsv
	rm -f "$record"
}

end_build() {
	{
		printf 'commit\t%s\nversion\t%s\n' "$(git rev-parse HEAD)" "$v"
		printf 'trained\t%s\n' "$([ "$train" = 1 ] && echo yes || echo no)"
		printf 'rustc\t%s\n' "$(rustc -V)"
		printf 'keys\t%s\n' "$keys"
	} > "$record"
}

# zig leaves out the build ID by default, which ties a program to its debug symbols.
zig_build() {
	RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C link-arg=-Wl,--build-id=sha1" \
		cargo auditable zigbuild --release --locked --target "$arch-unknown-linux-gnu.2.41" "$@"
}

edge() {
	start_build "edge-$arch"
	for d in edge edge-dbgsym unifi-guard unifi-guard-dbgsym; do mkdir -p "$out/$d"; done
	rm -rf "$out"/edge/picket-edge-*-"$arch" "$out"/edge/picket-edge-*-"$arch".tar.gz*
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
		rm -rf "$out"/edge/picket-unifi-guard-* "$out"/unifi-guard/*
		package_unifi_guard "$v"
		check "the guard's manifest" prepare_guard_release "$v" "$out/edge"
	fi
	end_build
}

core() {
	start_build core
	mkdir -p "$out/deb" "$out/extension"
	rm -f "$out/deb/"* "$out/extension/"*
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
	check "Core's package" core_deb "$v" "$out/deb/" "$@"
	end_build
}

deb() {
	set -- "$out"/deb/picket-core_*.deb
	only_deb=$1
	[ $# -eq 1 ] && [ -f "$only_deb" ] || die "expected one picket-core .deb in $out/deb"
	printf '%s' "$only_deb"
}

# Before anything is signed, and again before the package is put together.
parts_belong_together() {
	for part in edge-x86_64 edge-aarch64 core; do
		[ -f "$out/build-$part.tsv" ] || die "$part wasn't built in $out"
		grep -qx "commit	$(git rev-parse HEAD)" "$out/build-$part.tsv" || die "$part was built from another commit"
		grep -qxF "keys	$keys" "$out/build-$part.tsv" || die "$part trusts other keys than these: $keys"
	done
}

# One line for each file to sign: the trusted comment, a tab, the file.
files() {
	parts_belong_together
	if [ -f "$out/SHA256SUMS" ]; then
		package=$(deb) || exit 1
		printf 'picket-core %s\t%s\n' "$v" "$package"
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

signed_by_any() { # installer, architecture
	installer=$1
	installer_arch=$2
	for key in $keys; do
		! verify_edge_signature "$installer" "$v" "$installer_arch" "$key" 2>/dev/null || return 0
	done
	return 1
}

finish() {
	work_sums=$out/.SHA256SUMS
	parts_belong_together
	package=$(deb) || exit 1
	for a in x86_64 aarch64; do
		check "the signature of the $a installer" signed_by_any "$out/edge/picket-edge-$v-$a.tar.gz" "$a"
	done
	# shellcheck disable=SC2086 # one word for each key
	check "the signed edges and guard in Core's package" scripts/bundle-edge-releases.sh "$v" "$package" "$out/edge" $keys
	(cd "$out" && find deb edge extension unifi-guard -type f ! -path 'edge/*/*' | LC_ALL=C sort | xargs sha256sum) > "$work_sums"
	mv "$work_sums" "$out/SHA256SUMS"
	say "release $v is in $out: sign $(basename "$package")"
}

"$step"
