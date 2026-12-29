#!/usr/bin/env bash
# Builds the static Suricata that reads names on the gateway (packaging/suricata/README.md).
#
#   scripts/build-suricata.sh x86_64|aarch64 OUT   writes OUT/suricata, stripped, and
#                                                  OUT/suricata-licenses.txt
#   scripts/build-suricata.sh source OUT           writes OUT/suricata-<version>-source.tar, all it
#                                                  is built from
#
# It needs make, pkg-config, flex, bison, bzip2, xz, rustup and zig (scripts/ci-versions.env), whose
# compiler and musl make both architectures on either machine. Downloads are kept in SURICATA_CACHE
# (default target/suricata) and checked before each use. An OUT built from the same files is kept.
set -euo pipefail

what=${1:?usage: build-suricata.sh x86_64|aarch64|source OUT}
mkdir -p "${2:?no output directory}"
out=$(cd "$2" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
packaging="$root/packaging/suricata"
cache=${SURICATA_CACHE:-$root/target/suricata}
jobs=${SURICATA_JOBS:-8}
mkdir -p "$cache"
cache=$(cd "$cache" && pwd)

# The archives, Suricata's first.
sources=()
while read -r sum url; do
	[[ -n $sum && $sum != '#'* ]] || continue
	file="$cache/${url##*/}"
	if ! echo "$sum  $file" | sha256sum --check --status 2>/dev/null; then
		# A name of its own: a build for the other architecture may download the same file now.
		part=$(mktemp "$file.XXXXXX")
		trap 'rm -f "$part"' EXIT
		curl --proto '=https' --proto-redir '=https' -fsSL --retry 4 --connect-timeout 20 --max-time 300 \
			-o "$part" "$url"
		echo "$sum  $part" | sha256sum --check --quiet -
		chmod 0644 "$part"
		mv "$part" "$file"
		trap - EXIT
	fi
	sources+=("$file")
done <"$packaging/sources.txt"
version=$(basename "${sources[0]}" .tar.gz)
version=${version#suricata-}

if [[ $what = source ]]; then
	tar -cf "$out/suricata-$version-source.tar" --owner=0 --group=0 --sort=name \
		--transform="s,^,suricata-$version-source/," \
		-C "$cache" "${sources[@]##*/}" \
		-C "$root" packaging/suricata scripts/build-suricata.sh scripts/ci-versions.env rust-toolchain.toml
	exit
fi
case $what in x86_64 | aarch64) ;; *) echo "unknown architecture $what" >&2 && exit 1 ;; esac

inputs=$(cd "$root" && sha256sum packaging/suricata/sources.txt packaging/suricata/gateway.patch \
	scripts/build-suricata.sh scripts/ci-versions.env rust-toolchain.toml)
if [[ -x $out/suricata && "$(cat "$out/inputs" 2>/dev/null)" = "$inputs" ]]; then exit; fi

target=$what-linux-musl
triplet=$what-unknown-linux-musl
work=$(mktemp -d "$cache/build-$what.XXXXXX")
trap 'rm -rf "$work"' EXIT
prefix=$work/prefix
mkdir -p "$work/bin" "$prefix"
for f in "${sources[@]}"; do tar -xf "$f" -C "$work"; done
patch -d "$work/suricata-$version" -p1 <"$packaging/gateway.patch"

# Autoconf and cargo want one program for each tool. zig doesn't know Rust's name of the target, which
# a crate's build adds, nor archives given as linker options, as Suricata does. -rdynamic is for
# plugins, and half as large again.
cat >"$work/bin/target-cc" <<EOF
#!/usr/bin/env bash
args=()
for a; do
	case \$a in
	--target=* | -rdynamic) ;;
	-Wl,*.a) args+=("\${a#-Wl,}") ;;
	*) args+=("\$a") ;;
	esac
done
exec zig cc -target $target "\${args[@]}"
EOF
for tool in ar ranlib; do printf '#!/bin/sh\nexec zig %s "$@"\n' "$tool" >"$work/bin/target-$tool"; done
chmod +x "$work/bin/"*
export ZIG_GLOBAL_CACHE_DIR="$cache/zig" CC="$work/bin/target-cc" AR="$work/bin/target-ar" RANLIB="$work/bin/target-ranlib"
export CFLAGS="-O2 -g0 -ffunction-sections -fdata-sections -fstack-protector-strong -fPIC"
export CPPFLAGS="-I$prefix/include" LDFLAGS="-L$prefix/lib -static -Wl,--gc-sections -Wl,-z,relro,-z,now"
export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig" PKG_CONFIG_PATH=
host=(--host="$triplet" --build="$(uname -m)-pc-linux-gnu")

library() { # its folder, then its options for configure
	local dir=$1
	shift
	(cd "$work/$dir"-[0-9]* && ./configure "$@" --prefix="$prefix" &&
		{ [[ ! -f src/build-info.h ]] || sed -i -E 's#[^ ="]*/bin/#bin/#g'" ; s#$work/##g" src/build-info.h; } && make -j"$jobs" && make install) \
		>"$work/$dir.log" 2>&1 || { tail -n 40 "$work/$dir.log" >&2 && return 1; }
}
library zlib --static
for lib in pcre2 jansson yaml libmnl libnfnetlink; do library "$lib" "${host[@]}" --disable-shared --enable-static; done
library libnetfilter_log "${host[@]}" --disable-shared --enable-static --without-ipulog
library libpcap "${host[@]}" --disable-shared --disable-dbus --disable-rdma --disable-usb --disable-bluetooth --without-libnl
# A static program with a run path can crash at its start.
# shellcheck disable=SC2016 # pcap-config's own variable
sed -i -E 's/-Wl,-rpath,[^ "]*//g; s/\$V_RPATH_OPT[^ "]*//g' "$prefix/bin/pcap-config" "$prefix/lib/pkgconfig/libpcap.pc"

export CARGO_PROFILE_RELEASE_OPT_LEVEL=s CARGO_PROFILE_RELEASE_LTO=true CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
	CARGO_PROFILE_RELEASE_DEBUG=false CARGO_BUILD_JOBS="$jobs" CARGO_NET_OFFLINE=true
RUSTUP_TOOLCHAIN=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$root/rust-toolchain.toml")
linker=CARGO_TARGET_$(echo "$triplet" | tr 'a-z-' 'A-Z_')_LINKER
export RUSTFLAGS="--remap-path-prefix=$work/=" # no path of this machine in the program
# For its tools, which are built but not used.
# One at a time on this machine, as in release-lib.sh: two rustups at once leave a component half installed.
exec 9>"${RUSTUP_HOME:-$HOME/.rustup}/picket-targets.lock"
flock 9
rustup target add --toolchain "$RUSTUP_TOOLCHAIN" "$triplet"
exec 9>&-
export RUSTUP_TOOLCHAIN "$linker=rust-lld"
# configure can't run a test program, and would replace malloc() and realloc(). Rust's library
# needs an unwinder, libnetfilter_log needs libmnl.
library suricata "${host[@]}" ac_cv_func_malloc_0_nonnull=yes ac_cv_func_realloc_0_nonnull=yes \
	LIBS="-lmnl -lunwind" LDFLAGS="$LDFLAGS -pie -s" --sysconfdir=/etc --localstatedir=/run/picket-names \
	--disable-shared --enable-static --disable-gccmarch-native --enable-nflog --disable-nfqueue \
	--disable-af-packet --disable-af-xdp --disable-dpdk --disable-ebpf --disable-ebpf-build \
	--disable-pfring --disable-netmap --disable-hiredis --disable-geoip --disable-libmagic \
	--disable-hwloc --disable-python --disable-suricata-update --disable-ja3 --disable-ja4 \
	--disable-rustdoc --disable-unix-socket --disable-libcap-ng --without-libhs-includes --without-libhs-libraries
install -m 755 "$prefix/bin/suricata" "$out/suricata"
if readelf -dW "$out/suricata" | grep -E 'NEEDED|RPATH|RUNPATH'; then
	echo "suricata isn't static" >&2
	exit 1
fi
if grep -qF -e "$work" -e "$HOME" "$out/suricata"; then
	echo "suricata names the folder it was built in" >&2
	exit 1
fi

# What it is made of has to be passed on with its licences. musl and libunwind come with zig.
zig_lib=$(dirname "$(readlink -f "$(command -v zig)")")/lib
{
	echo "Suricata $version, changed by packaging/suricata/gateway.patch and linked with the libraries below."
	echo "It is under the GNU General Public License, version 2 only. Its complete source is"
	echo "suricata-$version-source.tar, published with the same packages (packaging/suricata/README.md)."
	cd "$work" && find ./*/ -type f \( -iname 'copying*' -o -iname 'licen[cs]e*' -o -iname 'copyright*' \) \
		! -name '*.rs' ! -name '*.c' ! -name '*.h' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum |
		awk '!seen[$1]++ { print substr($0, 67) }' | while read -r file; do
		printf '\n\n===== %s =====\n\n' "${file#./}"
		cat "$file"
	done
	for file in "$zig_lib/libc/musl/COPYRIGHT" "$zig_lib/libunwind/LICENSE.TXT" \
		"$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html"; do
		printf '\n\n===== %s =====\n\n' "$(basename "$(dirname "$file")")"
		cat "$file"
	done
} >"$out/suricata-licenses.txt"
echo "$inputs" >"$out/inputs"
