#!/usr/bin/env bash
# Temporary: builds one program with one set of build settings, for the comparison in this branch.
#   build.sh core|edge SETTING[+SETTING...] OUTDIR
# Settings: base fat1 thin1 pgo bolt v2 v3 nolse a73 noovf sqlite memstatus crc zlibrs jemalloc mimalloc
#   relr stmt64 readcache segcache wal4000 lru
set -euo pipefail
prog=$1 spec=$2 out=$(mkdir -p "$3" && realpath "$3")
root=$(git rev-parse --show-toplevel)
cd "$root"
host=$(uname -m)
# CROSS=aarch64 on an x86 machine: the edge is cross-compiled and trained under emulation.
arch=${CROSS:-$host}
triple=$arch-unknown-linux-gnu
strip="strip"
if [[ $arch != "$host" ]]; then
	strip=$arch-linux-gnu-strip
	export "CARGO_TARGET_${arch^^}_UNKNOWN_LINUX_GNU_LINKER=$arch-linux-gnu-gcc"
fi
work=$root/target/bench
mkdir -p "$work"
export CARGO_TARGET_DIR=$work/target CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0
flags="" cfg=() pgo=0 bolt=0
if [[ $prog = core ]]; then pkg=picket-core bin=picket-core feat=()
else pkg=picket-edge bin=picket-test-edge feat=(--features testkit); fi

allocator() { # crate, path of its type
	cargo add -q -p "$pkg" "$1"
	local main=apps/$pkg/src/main.rs
	[[ $prog = core ]] || main=apps/$pkg/src/test_edge.rs
	printf '\n#[global_allocator]\nstatic ALLOCATOR: %s = %s;\n' "$2" "$2" >> "$main"
}

sub() { # file, old text, new text: exactly one place
	python3 -c 'import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, (path, old, text.count(old))
open(path, "w").write(text.replace(old, new))' "$@"
}

IFS=+ read -ra parts <<< "$spec"
for s in "${parts[@]}"; do
	case "$s" in
	base) ;;
	fat1) export CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 ;;
	thin1) export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 ;;
	pgo) pgo=1 ;;
	bolt) bolt=1; flags+=" -Clink-arg=-Wl,--emit-relocs" ;;
	v2) flags+=" -Ctarget-cpu=x86-64-v2"; export CFLAGS="${CFLAGS:-} -march=x86-64-v2" ;;
	v3) flags+=" -Ctarget-cpu=x86-64-v3"; export CFLAGS="${CFLAGS:-} -march=x86-64-v3" ;;
	nolse) flags+=" -Ctarget-feature=-outline-atomics" ;;
	a73) flags+=" -Ctarget-cpu=cortex-a73 -Ctarget-feature=-outline-atomics" ;;
	noovf) cfg+=(--config 'profile.release.package."*".overflow-checks=false') ;;
	sqlite) export LIBSQLITE3_FLAGS="-USQLITE_ENABLE_API_ARMOR -USQLITE_ENABLE_FTS3 -USQLITE_ENABLE_FTS3_PARENTHESIS -USQLITE_ENABLE_FTS5 -USQLITE_ENABLE_RTREE -USQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_OMIT_SHARED_CACHE -DSQLITE_LIKE_DOESNT_MATCH_BLOBS -DSQLITE_MAX_EXPR_DEPTH=0 -DSQLITE_USE_ALLOCA" ;;
	memstatus) export LIBSQLITE3_FLAGS="-DSQLITE_DEFAULT_MEMSTATUS=0" ;;
	crc) sub Cargo.toml '"rust_backend"' '"rust_backend", "runtime_detection"' ;;
	zlibrs) sub Cargo.toml '"rust_backend"' '"zlib-rs", "runtime_detection"' ;;
	stmt64) sub apps/picket-core/src/db/mod.rs 'conn.busy_timeout(opts.busy_timeout)?;' 'conn.busy_timeout(opts.busy_timeout)?; conn.set_prepared_statement_cache_capacity(64);' ;;
	readcache) sub apps/picket-core/src/db/mod.rs 'reader_cache_kib: 4 * 1024' 'reader_cache_kib: 2 * 1024'
		sub apps/picket-core/src/db/mod.rs 'reader_cache_kib: 8 * 1024' 'reader_cache_kib: 4 * 1024' ;;
	segcache) sub apps/picket-core/src/store/segment.rs 'BLOCK_CACHE_BYTES: usize = 32 << 20' 'BLOCK_CACHE_BYTES: usize = 16 << 20' ;;
	wal4000) sub apps/picket-core/src/logs/partition.rs 'PRAGMA synchronous = FULL; PRAGMA cache_size = -4096;' 'PRAGMA synchronous = FULL; PRAGMA cache_size = -4096; PRAGMA wal_autocheckpoint = 4000;' ;;
	lru) git apply tools/build-bench/lru.patch ;;
	jemalloc) allocator tikv-jemallocator tikv_jemallocator::Jemalloc ;;
	mimalloc) allocator mimalloc mimalloc::MiMalloc ;;
	relr) flags+=" -Clink-arg=-Wl,-z,pack-relative-relocs" ;;
	*) echo "unknown setting $s" >&2; exit 2 ;;
	esac
done
locked=(--locked)
git diff --quiet || locked=()

build() { # further flags
	RUSTFLAGS="$flags $1" cargo build --release "${locked[@]}" "${cfg[@]}" --target "$triple" -p "$pkg" --bin "$bin" "${feat[@]}"
}
built=$CARGO_TARGET_DIR/$triple/release/$bin
start=$SECONDS

if [[ $pgo = 1 ]]; then
	profdata=$(rustc --print sysroot)/lib/rustlib/$host-unknown-linux-gnu/bin/llvm-profdata
	mkdir -p "$work/raw" "$work/train"
	build -Cprofile-generate
	cp "$built" "$work/train/$bin"
	if [[ $arch != "$host" ]]; then
		mv "$work/train/$bin" "$work/train/$bin.$arch"
		printf '#!/bin/sh\nexec qemu-%s-static -L /usr/%s-linux-gnu "%s" "$@"\n' "$arch" "$arch" "$work/train/$bin.$arch" > "$work/train/$bin"
		chmod +x "$work/train/$bin"
		"$work/train/$bin" --version
	fi
	# Trained on other names and queries (seed 7) than the runs that are compared (seed 1).
	if [[ $prog = core ]]; then core=$work/train/$bin edge=$root/peer/picket-test-edge
	else core=$root/peer/picket-core edge=$work/train/$bin; fi
	for load in ${TRAIN:-standard tls}; do
		LLVM_PROFILE_FILE=$work/raw/%p-%m.profraw "$root/peer/picket-workload" run --core-bin "$core" --edge-bin "$edge" \
			--profile "$load" --repeat 1 --seed 7 --label train --out "$work/train-$load"
	done
	# The other program isn't instrumented, so every raw profile is this one's.
	"$profdata" merge -o "$work/$prog.profdata" "$work"/raw/*.profraw
	"$profdata" show --topn=40 "$work/$prog.profdata" > "$out/profile-top.txt"
	build "-Cprofile-use=$work/$prog.profdata" 2>&1 | tee "$work/use.log"
	grep -c 'warning:.*\(hash mismatch\|no profile\)' "$work/use.log" > "$out/profile-warnings.txt" || true
else
	build ""
fi

if [[ $bolt = 1 ]]; then
	b=$(command -v llvm-bolt || find /usr/lib -path "*/bin/llvm-bolt" | sort | tail -1)
	cp "$built" "$work/pre-bolt"
	"$b" "$work/pre-bolt" -instrument -instrumentation-file="$work/bolt.fdata" -instrumentation-file-append-pid -o "$work/train/$bin"
	if [[ $prog = core ]]; then core=$work/train/$bin edge=$root/peer/picket-test-edge
	else core=$root/peer/picket-core edge=$work/train/$bin; fi
	"$root/peer/picket-workload" run --core-bin "$core" --edge-bin "$edge" --profile standard --repeat 1 --seed 7 \
		--label bolt --out "$work/train-bolt"
	# GNU strip moves sections of a file BOLT has rewritten out of their segments; it crashes at start.
	strip=$(rustc --print sysroot)/lib/rustlib/$host-unknown-linux-gnu/bin/llvm-strip
	[[ -x $strip ]] || strip=$(find /usr/lib -path "*/bin/llvm-strip" | sort | tail -1)
	"$strip" --version | head -2
	"$(dirname "$b")/merge-fdata" "$work"/bolt.fdata* > "$work/bolt.merged"
	"$b" "$work/pre-bolt" -o "$built" -data="$work/bolt.merged" -reorder-blocks=ext-tsp -reorder-functions=cdsort \
		-split-functions -split-all-cold -split-eh -dyno-stats -icf=1 2>&1 | tee "$out/bolt.txt"
fi

cp "$built" "$out/$bin.unstripped"
"$strip" --strip-all -o "$out/$bin" "$out/$bin.unstripped"
[[ $spec = base ]] || rm "$out/$bin.unstripped"
{
	printf 'program\t%s\nsettings\t%s\narch\t%s\nseconds\t%s\nbytes\t%s\n' "$prog" "$spec" "$arch" "$((SECONDS - start))" "$(stat -c %s "$out/$bin")"
	size -A "$out/$bin" | awk '$1 ~ /^\.(text|rodata|data|data\.rel\.ro|rel[a-z]*\.dyn|eh_frame|gcc_except_table)$/ {print $1 "\t" $2}'
} | tee "$out/info.tsv"
[[ $arch != "$host" ]] || "$out/$bin" --version
