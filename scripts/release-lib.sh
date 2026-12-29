# shellcheck shell=sh disable=SC2154 # what the caller sets
# How Picket's programs are built and packed for a release: shared by scripts/build-release.sh and the package
# tests (scripts/check-packages.sh), which read it with `.`.
#
# The caller sets: root (the checkout), out (the output folder), host_arch, arch (the edge's), CARGO_TARGET_DIR,
# tdir (where the edge's programs are), epoch (for reproducible archives), and defines say and check.
# strip_tool and objcopy_tool replace the host's.

# A build's version as Debian writes it, without the package's revision: `~` sorts below the release.
debian_version() { # version
	semver=$1
	printf '%s' "$semver" | sed 's/-/~/'
}

# Core's package from the programs built before. cargo-deb on its own writes the `~` only where a pre-release
# has a number.
core_deb() { # version, output folder, further cargo-deb arguments
	deb_version=$(debian_version "$1")-1
	deb_out=$2
	shift 2
	cargo deb -p picket-core --no-build --locked --deb-version "$deb_version" -o "$deb_out" "$@"
}

# Embed `.dep-v0` dependency SBOM metadata in shipped release binaries when cargo-auditable is
# installed (CI installs the pinned binary via scripts/install-ci-tool.sh cargo-auditable).
cargo_release_build() {
	if command -v cargo-auditable >/dev/null 2>&1; then
		cargo auditable build --release --locked "$@"
	else
		cargo build --release --locked "$@"
	fi
}

# picket-edge and picket-test-edge in target/release. Core must be built first:
# PICKET_PACKAGES_PGO=1 runs the test edge beside it.
build_edge() { # further cargo arguments
	if [ "${PICKET_PACKAGES_PGO:-}" = 1 ]; then
		build_edge_pgo "$@"
	else
		cargo_release_build -p picket-edge "$@" && build_test_edge "$@"
	fi
}

# The edge on a simulated UniFi LAN, and the UniFi controller the stages' edges read.
build_test_edge() { # further cargo arguments
	cargo build --release --locked -p picket-edge --features testkit --bin picket-test-edge "$@"
}

# The edge optimised with a profile. Its `testkit` feature stays on in the final build, as a profile fits
# only the same features: only picket-test-edge runs its code.
build_edge_pgo() { # further cargo arguments
	build_pgo picket-edge "picket-edge picket-test-edge" train_edge --features testkit "$@"
}

# Core optimised with a profile. The test edge must be in target/release already: Core is trained beside it.
build_core_pgo() { # further cargo arguments
	build_pgo picket-core picket-core train_core "$@"
}

# Builds a package's programs with counters, runs the training, and builds them again with what the counters
# recorded, into $tdir. The profile is made afresh each time: functions are matched by symbol name, and those
# change with any dependency's version or build setting. They also depend on the machine that builds, so each
# architecture's edge is built and trained on that architecture.
build_pgo() ( # package, its programs, training, further cargo arguments
	package=$1
	programs=$2
	training=$3
	shift 3
	triple=$arch-unknown-linux-gnu
	llvm=$(rustc --print sysroot)/lib/rustlib/$host_arch-unknown-linux-gnu/bin
	[ -x "$llvm/llvm-profdata" ] || {
		say "no llvm-profdata in the toolchain: run rustup component add llvm-tools"
		return 1
	}
	# Absolute, because the load generator is built from its own directory.
	pgo=$(mktemp -d "$(realpath "$CARGO_TARGET_DIR")/pgo.XXXXXX") || return 1
	trap 'rm -rf "$pgo"' EXIT
	mkdir "$pgo/raw" || return 1
	pgo_bin=$pgo/$triple/release
	(cd "$root/tools/workload" && CARGO_TARGET_DIR=$pgo/workload cargo build --release --locked) || return 1
	pgo_cargo -Cprofile-generate "$@" || return 1
	export LLVM_PROFILE_FILE="$pgo/raw/%p.profraw"
	"$training" >&2 || return 1
	unset LLVM_PROFILE_FILE
	"$llvm/llvm-profdata" merge -o "$pgo/profdata" "$pgo"/raw/*.profraw || return 1
	pgo_cargo "-Cprofile-use=$pgo/profdata" "$@" || return 1
	"$llvm/llvm-profdata" show --all-functions "$pgo/profdata" > "$pgo/profile.txt" || return 1
	"$llvm/llvm-nm" "$pgo_bin/$package" > "$pgo/symbols.txt" || return 1
	profile_matches "$pgo/profile.txt" "$pgo/symbols.txt" "$(echo "$package" | tr - _)" || return 1
	for program in $programs; do mv "$pgo_bin/$program" "$tdir/" || return 1; done
)

# With --target, cargo gives RUSTFLAGS to the package's own crates and not to build scripts.
pgo_cargo() { # rustc flag, further cargo arguments
	pgo_flag=$1
	shift
	CARGO_TARGET_DIR=$pgo RUSTFLAGS="${RUSTFLAGS:-} $pgo_flag" \
		cargo_release_build --target "$triple" -p "$package" "$@"
}

train() { # core, test edge, load, further arguments of picket-workload
	train_core_bin=$1
	train_edge_bin=$2
	train_load=$3
	shift 3
	"$pgo/workload/release/picket-workload" run --core-bin "$train_core_bin" --edge-bin "$train_edge_bin" \
		--profile "$train_load" --repeat 1 --label train --out "$pgo/train-$train_load" "$@" || return 1
	# The harness goes on without the encrypted DNS, or after it had to kill core, whose profile is lost then.
	python3 -I - "$pgo/train-$train_load/run-1.json" <<-'EOF'
		import json, sys
		errors = json.load(open(sys.argv[1])).get("errors", [])
		lost = [e for e in errors if e.startswith(("tls:", "restart:", "shutdown:"))]
		sys.exit("the training wasn't complete: " + "; ".join(lost) if lost else 0)
	EOF
}

train_edge() {
	for load in standard tls; do
		train "$CARGO_TARGET_DIR/release/picket-core" "$pgo_bin/picket-test-edge" "$load" || return 1
	done
}

train_core() {
	train "$pgo_bin/picket-core" "$tdir/picket-test-edge" tls || return 1
	train "$pgo_bin/picket-core" "$tdir/picket-test-edge" standard --keep-work || return 1
	# What the load doesn't do: lists of every format, the console's pages and a backup.
	trained_data=$pgo/train-standard/work/run-1/core
	mkdir "$pgo/lists" && (cd "$pgo/lists" && "$root/scripts/training-lists.py") || return 1
	for list in "$pgo"/lists/*; do
		"$pgo_bin/picket-core" check-feed --format "${list##*/}" "$list" > /dev/null || return 1
	done
	ask_console "$pgo_bin/picket-core" "$trained_data" || return 1
	"$pgo_bin/picket-core" backup --data-dir "$trained_data" --output "$pgo/backup.tar.zst"
}

# Runs core on a data directory and asks what the console's pages ask, 40 times.
ask_console() ( # core, data directory
	core=$1
	data=$2
	log=$pgo/console.log
	# Whatever the caller sets, the line with the port has to be in the log.
	NO_COLOR=1 PICKET_CORE_LOG=info "$core" run --any-port --data-dir "$data" > "$log" 2>&1 &
	core_pid=$!
	trap 'kill "$core_pid" 2>/dev/null || :' EXIT
	port=""
	tries=0
	while [ -z "$port" ]; do
		if [ "$tries" -ge 300 ] || ! kill -0 "$core_pid" 2>/dev/null; then
			say "core didn't start:"
			cat "$log"
			return 1
		fi
		tries=$((tries + 1))
		sleep 0.2
		port=$(sed -n 's/.*picket-core started .*[^a-z]admin: [^ ]*:\([0-9][0-9]*\),.*/\1/p' "$log")
	done
	api=https://127.0.0.1:$port/api/ui/v1
	export PICKET_CORE_TLS="$data/lanca"
	sed -n '1s/^\([^ ]*\).*/{"user": "admin", "password": "\1"}/p' "$data/initial-password" |
		"$root/scripts/core-curl.sh" -sSf --max-time 20 -c "$pgo/cookies" -H 'X-Picket-UI: 1' \
			-H 'Content-Type: application/json' --data-binary @- -o /dev/null "$api/session" || return 1
	set --
	for page in alerts bundle-status 'devices?limit=50' 'diagnostics/core?limit=100' edges feed-status feeds \
		'logs?limit=100' 'logs?limit=100&decision=block' 'logs?limit=100&qname=ads&match=substring' logs/totals \
		'query-summary?window=24h&profile=default' 'top?window=24h&kind=blocked' openapi.json settings; do
		set -- "$@" -o /dev/null "$api/$page"
	done
	round=0
	while [ "$round" -lt 40 ]; do
		"$root/scripts/core-curl.sh" -sSf --fail-early --max-time 60 -b "$pgo/cookies" "$@" || return 1
		round=$((round + 1))
	done
	# It writes the profile at a normal end.
	trap - EXIT
	if ! kill "$core_pid" || ! wait "$core_pid"; then
		say "core didn't end normally: its profile may be missing"
		return 1
	fi
)

# The profile was recorded under load (the busiest function ran over a million times) and is of this
# build: a package's symbols carry a hash of its version, dependencies and settings. The profile
# has the library's functions, not those of the binary's own crate, which only starts it.
profile_matches() { # llvm-profdata show --all-functions, nm, crate
	profile=$1
	symbols=$2
	crate=$3
	runs=$(sed -n 's/^Maximum function count: //p' "$profile")
	[ "${runs:-0}" -gt 1000000 ] || {
		say "the profile has no load in it (maximum function count: ${runs:-none})"
		return 1
	}
	crates=$(grep -oE "Cs[0-9A-Za-z]*_${#crate}$crate" "$symbols" | sed 's/.*Cs/Cs/' | sort -u)
	[ -n "$crates" ] || {
		say "no $crate symbols in the program"
		return 1
	}
	for c in $crates; do
		if grep -qF "$c" "$profile"; then return 0; fi
	done
	say "the profile is of another build: it has no function of $(echo "$crates" | tr "\n" " ")"
	return 1
}

# Keep the stripped files for signed updates and archive the same bytes for standalone installs.
# edge_symbols keeps the debug symbols. Stripping retains the file and line of a panic and the
# synthetic next version's .picket_version section.
edge_release() { # version, dir
	name="picket-edge-$1-$arch"
	stagedir=$2
	mkdir -m 0755 "$stagedir/$name" || return 1
	for b in picket-edge picket-edge-helper picket-edge-update; do
		"${strip_tool:-strip}" --strip-all -o "$stagedir/$name/$b" "$tdir/$b" || return 1
		chmod 0755 "$stagedir/$name/$b" || return 1
	done
	# Built by scripts/build-suricata.sh, with the licences it must be passed on with.
	install -m 0755 "$suricata_dir/$arch/suricata" "$stagedir/$name/" || return 1
	install -m 0644 "$suricata_dir/$arch/suricata-licenses.txt" "$stagedir/$name/" || return 1
	tar_gz "$stagedir" "$name" "$stagedir"
}

build_suricata() { # arch
	suricata_dir=$CARGO_TARGET_DIR/suricata/out
	suricata_arch=$1
	"$root/scripts/build-suricata.sh" "$suricata_arch" "$suricata_dir/$suricata_arch"
}

# The debug symbols of the edge release of <version>, one <binary>.debug each, for gdb and addr2line.
edge_symbols() ( # version
	name="picket-edge-$1-$arch-dbgsym"
	stagedir=$(mktemp -d) || return 1
	trap 'rm -rf "$stagedir"' EXIT
	mkdir -m 0755 "$stagedir/$name"
	for b in picket-edge picket-edge-helper picket-edge-update; do
		"${objcopy_tool:-objcopy}" --only-keep-debug "$tdir/$b" "$stagedir/$name/$b.debug" || return 1
		chmod 0644 "$stagedir/$name/$b.debug"
	done
	tar_gz "$stagedir" "$name" "$out/edge-dbgsym"
)

UNIFI_GUARD_UNITS="picket-unifi-guard.service picket-unifi-guard-files.service picket-unifi-guard-check.service picket-unifi-guard-check.timer picket-unifi-guard-watch.service"
UNIFI_GUARD_FILES_DROPIN="unifi-core.service.d/picket-unifi-guard-files.conf"

build_unifi_guard() {
	command -v cargo-zigbuild >/dev/null 2>&1 || {
		say "building picket-unifi-guard (aarch64, glibc 2.31) needs cargo-zigbuild (scripts/install-ci-tool.sh cargo-zigbuild)"
		return 1
	}
	command -v "${CARGO_ZIGBUILD_ZIG_PATH:-zig}" >/dev/null 2>&1 || {
		say "building picket-unifi-guard (aarch64, glibc 2.31) needs zig"
		return 1
	}
	# guard_features: the package tests' own.
	set --
	[ -z "${guard_features:-}" ] || set -- --features "$guard_features"
	# Zig's lld omits .note.gnu.build-id unless explicitly requested; both debug-symbol checks
	# match stripped binaries to their .debug files by GNU build ID.
	RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C link-arg=-Wl,--build-id=sha1" \
		cargo zigbuild --release --locked --target aarch64-unknown-linux-gnu.2.31 -p picket-unifi-guard "$@"
}

unifi_guard_target_dir() {
	printf '%s' "$CARGO_TARGET_DIR/aarch64-unknown-linux-gnu/release"
}

# Standalone UniFi OS gateway egress guard tarball (aarch64 only; decoupled from picket-edge's
# signed release manifest). Ships the stripped binary, example config, README and systemd units.
unifi_guard_release() ( # version, output_dir
	guard_version=$1
	output_dir=$2
	name="picket-unifi-guard-$guard_version-aarch64"
	stagedir=$(mktemp -d) || return 1
	trap 'rm -rf "$stagedir"' EXIT
	mkdir -m 0755 "$stagedir/$name" "$stagedir/$name/systemd" "$stagedir/$name/systemd/unifi-core.service.d" || return 1
	"${strip_tool:-strip}" --strip-all -o "$stagedir/$name/picket-unifi-guard" "$tdir/picket-unifi-guard" || return 1
	chmod 0755 "$stagedir/$name/picket-unifi-guard" || return 1
	install -m 0644 "$root/apps/picket-unifi-guard/egress.example.json" "$stagedir/$name/egress.example.json" || return 1
	install -m 0644 "$root/apps/picket-unifi-guard/egress.ap.example.json" "$stagedir/$name/egress.ap.example.json" || return 1
	install -m 0644 "$root/apps/picket-unifi-guard/README.md" "$stagedir/$name/README.md" || return 1
	for u in $UNIFI_GUARD_UNITS; do
		install -m 0644 "$root/apps/picket-unifi-guard/systemd/$u" "$stagedir/$name/systemd/$u" || return 1
	done
	install -m 0644 "$root/apps/picket-unifi-guard/systemd/$UNIFI_GUARD_FILES_DROPIN" "$stagedir/$name/systemd/$UNIFI_GUARD_FILES_DROPIN" || return 1
	tar_gz "$stagedir" "$name" "$output_dir" || return 1
	(cd "$output_dir" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
)

# Debug symbols for picket-unifi-guard (aarch64), matching edge_symbols.
unifi_guard_symbols() ( # version
	guard_version=$1
	name="picket-unifi-guard-$guard_version-aarch64-dbgsym"
	stagedir=$(mktemp -d) || return 1
	trap 'rm -rf "$stagedir"' EXIT
	mkdir -m 0755 "$stagedir/$name" || return 1
	"${objcopy_tool:-objcopy}" --only-keep-debug "$tdir/picket-unifi-guard" "$stagedir/$name/picket-unifi-guard.debug" || return 1
	chmod 0644 "$stagedir/$name/picket-unifi-guard.debug" || return 1
	tar_gz "$stagedir" "$name" "$out/unifi-guard-dbgsym" || return 1
	(cd "$out/unifi-guard-dbgsym" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
)

unifi_guard_symbols_match() ( # version
	guard_version=$1
	unpacked=$(mktemp -d) || return 1
	trap 'rm -rf "$unpacked"' EXIT
	n="picket-unifi-guard-$guard_version-aarch64"
	(cd "$out/unifi-guard" && sha256sum --check --strict --quiet "$n.tar.gz.sha256") || return 1
	(cd "$out/unifi-guard-dbgsym" && sha256sum --check --strict --quiet "$n-dbgsym.tar.gz.sha256") || return 1
	tar -xzf "$out/unifi-guard/$n.tar.gz" -C "$unpacked" || return 1
	tar -xzf "$out/unifi-guard-dbgsym/$n-dbgsym.tar.gz" -C "$unpacked" || return 1
	p="$unpacked/$n/picket-unifi-guard"
	d="$unpacked/$n-dbgsym/picket-unifi-guard.debug"
	id=$(build_id "$p")
	if has_debug_info "$p"; then
		say "picket-unifi-guard is not stripped"
		return 1
	elif ! same_code "$p" "$tdir/picket-unifi-guard" "$unpacked"; then
		say "picket-unifi-guard is not the build's code"
		return 1
	elif [ -z "$id" ] || ! has_debug_info "$d" || [ "$(build_id "$d")" != "$id" ]; then
		say "picket-unifi-guard.debug is not picket-unifi-guard's debug symbols"
		return 1
	fi
	for f in egress.example.json egress.ap.example.json README.md; do
		[ -f "$unpacked/$n/$f" ] || { say "picket-unifi-guard archive missing $f"; return 1; }
	done
	for u in $UNIFI_GUARD_UNITS "$UNIFI_GUARD_FILES_DROPIN"; do
		[ -f "$unpacked/$n/systemd/$u" ] || { say "picket-unifi-guard archive missing systemd/$u"; return 1; }
	done
)

unifi_guard_dbgsym_matches() ( # packaged binary, version
	packaged_bin=$1
	guard_version=$2
	id=$(build_id "$packaged_bin")
	[ -n "$id" ] || return 1
	n="picket-unifi-guard-$guard_version-aarch64-dbgsym"
	archive="$out/unifi-guard-dbgsym/$n.tar.gz"
	[ -f "$archive" ] || return 1
	unpacked=$(mktemp -d) || return 1
	trap 'rm -rf "$unpacked"' EXIT
	tar -xzf "$archive" -C "$unpacked" || return 1
	d="$unpacked/$n/picket-unifi-guard.debug"
	has_debug_info "$d" && [ "$(build_id "$d")" = "$id" ]
)

verify_unifi_guard_contents() ( # version
	guard_v=$1
	work=$(mktemp -d) || return 1
	trap 'rm -rf "$work"' EXIT
	guard_archive="$out/unifi-guard/picket-unifi-guard-$guard_v-aarch64.tar.gz"
	guard_dir="$work/unifi-guard/picket-unifi-guard-$guard_v-aarch64"
	mkdir "$work/unifi-guard" "$work/guard-units"
	check "picket-unifi-guard archives match their .sha256" sh -c "
		(cd '$out/unifi-guard' && sha256sum --check --strict --quiet ./*.sha256) &&
		(cd '$out/unifi-guard-dbgsym' && sha256sum --check --strict --quiet ./*.sha256)"
	check "picket-unifi-guard archive unpacks cleanly" tar -xzf "$guard_archive" -C "$work/unifi-guard"
	check "picket-unifi-guard (aarch64): ELF, glibc <= 2.31, NEEDED allowlist" \
		check_guard_elf "$guard_dir"
	check "picket-unifi-guard binary is stripped and mode 0755" sh -c "
		[ \"\$(stat -c '%a' '$guard_dir/picket-unifi-guard')\" = 755 ] &&
		! readelf -S --wide '$guard_dir/picket-unifi-guard' | grep -Eq '\.debug_(info|line) '"
	check "picket-unifi-guard debug symbols match by build ID" \
		unifi_guard_dbgsym_matches "$guard_dir/picket-unifi-guard" "$guard_v"
	check "picket-unifi-guard egress.example.json is valid JSON" \
		python3 -c 'import json, sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$guard_dir/egress.example.json"
	check "picket-unifi-guard egress.ap.example.json is valid JSON" \
		python3 -c 'import json, sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$guard_dir/egress.ap.example.json"
	for n in $UNIFI_GUARD_UNITS; do
		[ -f "$guard_dir/systemd/$n" ] || die "$n isn't in $guard_archive"
		sed "s#/data/picket-unifi-guard/picket-unifi-guard#$guard_dir/picket-unifi-guard#g" \
			"$guard_dir/systemd/$n" > "$work/guard-units/$n"
	done
	[ -f "$guard_dir/systemd/$UNIFI_GUARD_FILES_DROPIN" ] || die "$UNIFI_GUARD_FILES_DROPIN isn't in $guard_archive"
	mkdir -p "$work/guard-units/unifi-core.service.d"
	printf '[Unit]\nDescription=UniFi Core stub\n[Service]\nExecStart=%s\n' \
		"$guard_dir/picket-unifi-guard" > "$work/guard-units/unifi-core.service"
	sed "s#/data/picket-unifi-guard/picket-unifi-guard#$guard_dir/picket-unifi-guard#g" \
		"$guard_dir/systemd/$UNIFI_GUARD_FILES_DROPIN" > "$work/guard-units/$UNIFI_GUARD_FILES_DROPIN"
	check "picket-unifi-guard units pass systemd-analyze verify" verify_units \
		"$work/guard-units/picket-unifi-guard.service" \
		"$work/guard-units/picket-unifi-guard-files.service" \
		"$work/guard-units/picket-unifi-guard-check.service" \
		"$work/guard-units/picket-unifi-guard-check.timer" \
		"$work/guard-units/picket-unifi-guard-watch.service" \
		"$work/guard-units/unifi-core.service"
)

run_with_guard_env() ( # dir, strip_tool, objcopy_tool, fn, args...
	tdir=$1
	strip_tool=$2
	objcopy_tool=$3
	shift 3
	"$@"
)

package_unifi_guard() { # version
	guard_v=$1
	guard_dir=$(unifi_guard_target_dir)
	if [ "$host_arch" = aarch64 ]; then
		guard_strip="strip"
		guard_objcopy="objcopy"
	else
		guard_strip="aarch64-linux-gnu-strip"
		guard_objcopy="aarch64-linux-gnu-objcopy"
	fi
	check "picket-unifi-guard built (aarch64, release)" build_unifi_guard
	check "picket-unifi-guard (aarch64): ELF, glibc <= 2.31, NEEDED allowlist" \
		check_guard_elf "$guard_dir"
	check "picket-unifi-guard tarball (picket-unifi-guard-$guard_v-aarch64.tar.gz)" \
		run_with_guard_env "$guard_dir" "$guard_strip" "$guard_objcopy" unifi_guard_release "$guard_v" "$out/unifi-guard"
	check "picket-unifi-guard debug symbols (picket-unifi-guard-$guard_v-aarch64-dbgsym.tar.gz)" \
		run_with_guard_env "$guard_dir" "$guard_strip" "$guard_objcopy" unifi_guard_symbols "$guard_v"
	check "picket-unifi-guard is stripped; its code, assets and debug symbols match" \
		run_with_guard_env "$guard_dir" "$guard_strip" "$guard_objcopy" unifi_guard_symbols_match "$guard_v"
}

# Reproducible archive of the named directory.
tar_gz() (
	source_dir=$1
	archive_name=$2
	output_dir=$3
	tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" -C "$source_dir" -cf - "$archive_name" |
		gzip -n -9 > "$output_dir/$archive_name.tar.gz"
)

edge_symbols_match() ( # version
	unpacked=$(mktemp -d)
	trap 'rm -rf "$unpacked"' EXIT
	n="picket-edge-$1-$arch"
	tar -xzf "$out/edge/$n.tar.gz" -C "$unpacked" || return 1
	tar -xzf "$out/edge-dbgsym/$n-dbgsym.tar.gz" -C "$unpacked" || return 1
	for b in picket-edge picket-edge-helper picket-edge-update; do
		p="$unpacked/$n/$b"
		d="$unpacked/$n-dbgsym/$b.debug"
		id=$(build_id "$p")
		if has_debug_info "$p"; then
			say "$b is not stripped"
			return 1
		elif ! same_code "$p" "$tdir/$b" "$unpacked"; then
			say "$b is not the build's code"
			return 1
		elif [ -z "$id" ] || [ "$(build_id "$d")" != "$id" ]; then
			say "$b.debug is not $b's debug symbols"
			return 1
		fi
	done
)

create_release_manifest() (
	release_version=$1
	release_dir=$2
	cargo run --locked --quiet -p picket-release -- create "$release_version" "$arch" "$release_dir"
)

create_guard_manifest() (
	release_version=$1
	release_dir=$2
	cargo run --locked --quiet -p picket-release -- create-guard "$release_version" aarch64 "$release_dir"
)

prepare_guard_release() (
	release_version=$1
	output_dir=$2
	guard_dir=${GUARD_TARGET_DIR:-$(unifi_guard_target_dir)}
	release_dir="$output_dir/picket-unifi-guard-$release_version-aarch64"
	mkdir -p "$release_dir" || return 1
	chmod 0755 "$release_dir" || return 1
	if [ -n "${strip_tool:-}" ]; then
		gstrip=$strip_tool
	elif [ "$host_arch" = aarch64 ]; then
		gstrip="strip"
	else
		gstrip="aarch64-linux-gnu-strip"
	fi
	"$gstrip" --strip-all -o "$release_dir/picket-unifi-guard" "$guard_dir/picket-unifi-guard" || return 1
	chmod 0755 "$release_dir/picket-unifi-guard" || return 1
	create_guard_manifest "$release_version" "$release_dir"
)

# The same code: equal .text and .rodata (strip only removes symbols and debug sections).
same_code() { # packaged, built, scratch directory
	packaged=$1
	built=$2
	scratch=$3
	for sec in .text .rodata; do
		"${objcopy_tool:-objcopy}" -O binary --only-section="$sec" "$packaged" "$scratch/a$sec" &&
			"${objcopy_tool:-objcopy}" -O binary --only-section="$sec" "$built" "$scratch/b$sec" &&
			[ -s "$scratch/a$sec" ] && cmp -s "$scratch/a$sec" "$scratch/b$sec" || return 1
	done
}

build_id() { # ELF file
	elf=$1
	readelf -n "$elf" | sed -n 's/.*Build ID: *\([0-9a-f]*\).*/\1/p' | head -n 1
}

has_debug_info() { # ELF file
	elf=$1
	readelf -S --wide "$elf" | grep -Eq '\.debug_(info|line) '
}

# Checks built binaries match the expected ELF arch, glibc floor (<= 2.41) and NEEDED allowlist
# (same checks as scripts/check-edge-aarch64.sh).
check_elf_binaries() { # dir, expected_arch, binary...
	elf_dir=$1
	elf_arch=$2
	shift 2
	[ "$#" -gt 0 ] || die "check_elf_binaries: at least one binary name is required"
	elf_glibc_max=${glibc_max:-2.41}
	case "$elf_arch" in
	aarch64)
		elf_machine="b7 00"
		needed_allowed="libc.so.6 libm.so.6 libgcc_s.so.1 ld-linux-aarch64.so.1"
		;;
	x86_64)
		elf_machine="3e 00"
		needed_allowed="libc.so.6 libm.so.6 libgcc_s.so.1 ld-linux-x86-64.so.2"
		;;
	*) die "check_elf_binaries: unsupported arch $elf_arch" ;;
	esac
	if [ -n "${extra_needed:-}" ]; then
		needed_allowed="$needed_allowed $extra_needed"
	fi
	objdump_bin=""
	for cand in "$elf_arch-linux-gnu-objdump" objdump llvm-objdump; do
		if command -v "$cand" >/dev/null 2>&1; then
			objdump_bin=$cand
			break
		fi
	done
	[ -n "$objdump_bin" ] || { say "no objdump on PATH"; return 1; }
	for b in "$@"; do
		p="$elf_dir/$b"
		[ -f "$p" ] || { say "$b missing at $p"; return 1; }
		hdr=$(od -An -tx1 -N20 "$p" | tr -s ' \n' ' ' | sed 's/^ //; s/ $//')
		case "$hdr" in
		"7f 45 4c 46 02 01 "*" $elf_machine") ;;
		*) say "$b: not a 64-bit little-endian $elf_arch ELF (header: $hdr)"; return 1 ;;
		esac
		if ! t_out=$("$objdump_bin" -T "$p"); then
			say "$b: $objdump_bin -T failed"
			return 1
		fi
		glibc=$(printf '%s\n' "$t_out" | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' | sed 's/^GLIBC_//' | sort -u -V | tail -n 1)
		if [ -z "$glibc" ]; then
			say "$b: no GLIBC symbol versions found"
			return 1
		fi
		if [ "$(printf '%s\n%s\n' "$glibc" "$elf_glibc_max" | sort -V | tail -n 1)" != "$elf_glibc_max" ]; then
			say "$b: needs GLIBC_$glibc, above $elf_glibc_max"
			return 1
		fi
		if ! p_out=$("$objdump_bin" -p "$p"); then
			say "$b: $objdump_bin -p failed"
			return 1
		fi
		needed=$(printf '%s\n' "$p_out" | sed -n 's/^ *NEEDED *//p')
		if [ -z "$needed" ]; then
			say "$b: no NEEDED entries found by $objdump_bin -p"
			return 1
		fi
		for lib in $needed; do
			case " $needed_allowed " in
			*" $lib "*) ;;
			*) say "$b: unexpected NEEDED library $lib (allowed: $needed_allowed)"; return 1 ;;
			esac
		done
	done
}

check_edge_elf() { # dir, expected_arch
	edge_elf_dir=$1
	edge_elf_arch=$2
	check_elf_binaries "$edge_elf_dir" "$edge_elf_arch" picket-edge picket-edge-helper picket-edge-update
}

# picket-unifi-guard also runs on older UniFi OS APs (Debian 11, glibc 2.31), where libpthread
# and libdl were still separate shared libraries before glibc 2.34 merged them into libc.so.6.
check_guard_elf() { # dir
	guard_elf_dir=$1
	glibc_max=2.31 extra_needed="libpthread.so.0 libdl.so.2" \
		check_elf_binaries "$guard_elf_dir" aarch64 picket-unifi-guard
}

verify_edge_signature() { # tarball, version, arch, pubkey
	command -v minisign >/dev/null || { say "minisign not installed"; return 1; }
	sig_file=$1
	sig_comment="picket-edge $2 $3"
	sig_key=$4
	sig_pub=$(mktemp)
	sig_out=$(mktemp)
	printf 'untrusted comment: picket release key\n%s\n' "$sig_key" > "$sig_pub"
	if minisign -V -p "$sig_pub" -m "$sig_file" -x "$sig_file.minisig" > "$sig_out" 2>&1 &&
		grep -Fqx "Trusted comment: $sig_comment" "$sig_out"; then
		rm -f "$sig_pub" "$sig_out"
		return 0
	fi
	cat "$sig_out" >&2
	rm -f "$sig_pub" "$sig_out"
	return 1
}

# One rustup at a time on this machine: two at once leave a component half installed.
add_rust_target() { # target
	rust_target=$1
	(
		flock 9
		rustup target add "$rust_target"
	) 9> "${RUSTUP_HOME:-$HOME/.rustup}/picket-targets.lock"
}
