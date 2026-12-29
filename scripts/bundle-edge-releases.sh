#!/bin/sh
# Finish a cargo-deb build with both signed releases. Run before checksumming
# the package, with the public keys that core was built to trust.
set -eu
version=$1
deb=$2
releases=$3
shift 3 # the public keys
# shellcheck source=scripts/release-lib.sh
. "$(dirname "$0")/release-lib.sh"
test "$(dpkg-deb -f "$deb" Package)" = picket-core
# Without the package's revision. `picket-release verify` below refuses a malformed version.
deb_version=$(dpkg-deb -f "$deb" Version)
if [ -z "$version" ] || [ "${deb_version%-*}" != "$(debian_version "$version")" ]; then
	echo "core and edge versions differ: the package has $deb_version" >&2
	exit 1
fi

work=$(mktemp -d "$(dirname "$deb")/.bundle-XXXXXXXX")
trap 'rm -rf "$work"' EXIT
tree="$work/root"
dpkg-deb --raw-extract "$deb" "$tree"
destination="$tree/usr/share/picket-core/edge/$version"
for arch in x86_64 aarch64; do
	name="picket-edge-$version-$arch"
	install -d -m 0755 "$destination/$name"
	for file in manifest.json manifest.json.minisig picket-edge picket-edge-helper picket-edge-update suricata; do
		install -m 0644 "$releases/$name/$file" "$destination/$name/"
	done
	cargo run --quiet --locked -p picket-release -- verify "$version" "$arch" "$destination/$name" "$@"
done
install -m 0644 "$releases/picket-edge-$version-x86_64/suricata-licenses.txt" "$tree/usr/share/picket-core/"
guard_name="picket-unifi-guard-$version-aarch64"
install -d -m 0755 "$destination/$guard_name"
for file in manifest.json manifest.json.minisig picket-unifi-guard; do
	install -m 0644 "$releases/$guard_name/$file" "$destination/$guard_name/"
done
cargo run --quiet --locked -p picket-release -- verify-guard "$version" aarch64 "$destination/$guard_name" "$@"
(
	cd "$tree"
	find . -path ./DEBIAN -prune -o -type f -printf '%P\0' |
		LC_ALL=C sort -z | xargs -0 md5sum > DEBIAN/md5sums
	size=$(du --exclude=DEBIAN -ks . | cut -f1)
	sed -i "s/^Installed-Size:.*/Installed-Size: $size/" DEBIAN/control
)
dpkg-deb --build --root-owner-group -Zxz -z3 "$tree" "$work/complete.deb"
mv "$work/complete.deb" "$deb"
