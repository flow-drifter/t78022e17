#!/bin/sh
# Checks Picket's assembled packages (#166): artifacts built together from one commit, their
# contents, and their install and update lifecycle on a real systemd host. The component tests stay
# as they are; this covers what only the assembled artifacts and installed services can show.
#
#   scripts/check-packages.sh assemble        A: build every artifact from HEAD, with a manifest
#   scripts/check-packages.sh assemble-edge   A (edge): build and sign the host-arch edge release
#                                             (with ELF/glibc/NEEDED checks) plus UI and core .deb
#   scripts/check-packages.sh contents        B: the .deb's contents; the built core serves the real UI
#   scripts/check-packages.sh core-lifecycle  C: install, init, restart, reinstall, remove, purge (root)
#   scripts/check-packages.sh core-reboot     C reboot: real reboot in a booted Debian 13 (trixie)
#                                             systemd-nspawn container on the host's kernel:
#                                             RequiresMountsFor, picket-edge-accounts, boot ordering, serving,
#                                             edge DNS filtering, and host diagnostic checks (root)
#   scripts/check-packages.sh core-container  C container: build and run the Core Docker image from
#                                             the .deb and verify clean-install browser extensions
#   scripts/check-packages.sh edge-install    D: the edge release on a host set up as a UniFi gateway (root)
#   scripts/check-packages.sh edge-update     E1: signed updates, refusal, rollback, interruption (root)
#   scripts/check-packages.sh edge-uninstall  D: the uninstall after edge-install and edge-update: the
#                                             host is as it was before the install (root)
#   scripts/check-packages.sh core-offline    E2: an enrolled edge filtering; core updated while the
#                                             edge is offline; the operator's edge update (root)
#   scripts/check-packages.sh core-rollback   E2: core rolled back while the edge runs the newer
#                                             release (root, after core-offline)
#   scripts/check-packages.sh pending         the stages left to later work, listed as not run
#
# Environment:
#   PICKET_CONSUMER_MANIFEST    optional pinned consumer producing picket-core and picket-edge
#   PICKET_DOWNLOAD_IDS, PICKET_LOOKUP_IDS  expected module IDs, space separated
#   PICKET_PACKAGES_OUT          artifacts, results and evidence (default: target/packages)
#   PICKET_PACKAGES_ARCH         target edge arch (default: host arch, x86_64 or aarch64; must match host)
#   PICKET_PACKAGES_ALLOW_DIRTY  1: assemble from a tree with uncommitted changes (the manifest says so)
#   PICKET_PACKAGES_PAIR         1: assemble also signs the edge releases with a release key made for
#                                the run, compiled into every binary, and stamps a copy as the
#                                next patch version (next/): the adjacent pair E2 needs. Needs
#                                minisign; not with PICKET_CONSUMER_MANIFEST, nor with a release
#                                key or PICKET_REQUIRE_RELEASE_KEYS set. Its builds are test builds
#                                (BUILD-INFO.tsv: release_key_kind test-run-only), never releases
#   PICKET_PACKAGES_PGO          1: assemble and assemble-edge optimise picket-edge and picket-core with
#                                profiles made on the spot (docs/benchmarks/edge-build-settings.md and
#                                core-build-settings.md): up to an hour more on CI's runners. An arm64
#                                edge built on x86_64 runs under QEMU. Needs the toolchain's llvm-tools, and
#                                qemu-user-static for the latter; not with PICKET_CONSUMER_MANIFEST. A
#                                build with PICKET_REQUIRE_RELEASE_KEYS needs it
#   PICKET_PACKAGES_FAST_E1      1: use the short readiness wait in package-CI binaries for E1
#   PICKET_PACKAGES_EDGE_DNS     1: in edge-install, also enroll to a local core and check readiness
#                                plus known allowed and blocked DNS answers
#   PICKET_PACKAGES_REQUIRE_SIGNATURE  1: in edge-install, require a signed edge tarball and release_key
#   PICKET_PACKAGES_DISPOSABLE   1: allow the root stages outside GitHub Actions. They install
#                                packages, create system accounts and units, and leave them behind:
#                                run them only on a machine you will throw away.
#
# Each stage writes $OUT/results/<stage>.tsv (check, pass/fail/pending) and, with
# GITHUB_STEP_SUMMARY set, a table. A failed root stage keeps its evidence (journal, unit status,
# file modes, the updater's result) in $OUT/evidence/<stage>/.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out=${PICKET_PACKAGES_OUT:-$root/target/packages}
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
stage=${1:-}

say() { printf '%s\n' "$*" >&2; }
die() {
	say "check-packages ($stage): $*"
	[ -z "${GITHUB_ACTIONS:-}" ] || printf '::error title=check-packages %s::%s\n' "$stage" "$*"
	record "${current_check:-$stage}" fail
	exit 1
}

as_root() {
	if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi
}
# The same, inside the `sh -c` strings of checks.
if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO=sudo; fi

# Results: one line per check.
record() {
	[ -n "$stage" ] || return 0
	mkdir -p "$out/results"
	printf '%s\t%s\n' "$1" "$2" >> "$out/results/$stage.tsv"
}
check() { # name, then the command
	current_check=$1
	shift
	say "== $current_check"
	"$@" || die "$current_check"
	record "$current_check" pass
	current_check=""
}
summary_note=""
write_summary() {
	[ -n "$stage" ] && [ -f "$out/results/$stage.tsv" ] || return 0
	{
		printf '\n### Packages: %s\n\n' "$stage"
		[ -z "$summary_note" ] || printf '%s\n\n' "$summary_note"
		printf '| Check | Result |\n|---|---|\n'
		awk -F'\t' '{ printf "| %s | %s |\n", $1, $2 }' "$out/results/$stage.tsv"
	} >> "$summary"
}

case "$(uname -m)" in
x86_64 | amd64) host_arch=x86_64 ;;
aarch64 | arm64) host_arch=aarch64 ;;
*) die "unsupported host architecture: $(uname -m)" ;;
esac

case "${PICKET_PACKAGES_ARCH:-$host_arch}" in
x86_64 | amd64) arch=x86_64 ;;
aarch64 | arm64) arch=aarch64 ;;
*) die "unsupported architecture: ${PICKET_PACKAGES_ARCH:-$host_arch}" ;;
esac
[ "$arch" = "$host_arch" ] || die "PICKET_PACKAGES_ARCH=$arch does not match native host architecture $host_arch"

version() {
	sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$root/Cargo.toml"
}

sha() { sha256sum "$1" | cut -d' ' -f1; }

# The version BUILD-INFO.tsv in $out records.
build_version() { sed -n 's/^version\t//p' "$out/BUILD-INFO.tsv"; }

# The check every stage runs on the artifacts it built.
check_manifest() { check "artifacts match the manifest" verify_manifest; }

# The artifacts a stage reads must be the ones assemble recorded.
verify_manifest() {
	[ -f "$out/MANIFEST.sha256" ] || die "no $out/MANIFEST.sha256: run the assemble stage first"
	(cd "$out" && sha256sum --check --strict --quiet MANIFEST.sha256)
}

require_disposable() {
	if [ "${GITHUB_ACTIONS:-}" = true ] || [ "${PICKET_PACKAGES_DISPOSABLE:-}" = 1 ]; then
		:
	else
		die "this stage installs packages, accounts and units as root; run it in CI or set PICKET_PACKAGES_DISPOSABLE=1 on a disposable machine"
	fi
	[ "$(ps -p 1 -o comm= 2>/dev/null)" = systemd ] || die "needs a host booted with systemd (PID 1 is $(ps -p 1 -o comm=))"
}

# Evidence for a failed root stage. Call it first in the stage's EXIT trap: it takes the stage's
# exit status from $?, which any command run before it in the trap would replace.
evidence_units=""
evidence_paths=""
# shellcheck disable=SC2329 # run by the EXIT trap
collect_evidence() {
	status=$?
	write_summary
	[ "$status" -ne 0 ] || return 0
	[ -n "$evidence_units$evidence_paths" ] || return 0
	ev="$out/evidence/$stage"
	mkdir -p "$ev"
	for u in $evidence_units; do
		as_root systemctl status --no-pager --full "$u" > "$ev/status-$u.txt" 2>&1 || true
		as_root journalctl --no-pager -b -u "$u" > "$ev/journal-$u.txt" 2>&1 || true
	done
	for p in $evidence_paths; do
		as_root ls -laR "$p" > "$ev/ls-$(echo "$p" | tr / _).txt" 2>&1 || true
	done
	as_root cat /data/picket/bin/update-result.json > "$ev/update-result.json" 2>/dev/null || true
	as_root chown -R "$(id -u):$(id -g)" "$ev" 2>/dev/null || true
	say "evidence in $ev"
}

# --- A: assemble ---------------------------------------------------------------------------------

reject_out_dir() {
	say "check-packages ($stage): $*"
	[ -z "${GITHUB_ACTIONS:-}" ] || printf '::error title=check-packages %s::%s\n' "$stage" "$*"
	exit 1
}

check_safe_out_dir() {
	case "$out" in
	*'
'*) reject_out_dir "PICKET_PACKAGES_OUT must not contain a newline" ;;
	/*) ;;
	*) reject_out_dir "PICKET_PACKAGES_OUT must be an absolute path" ;;
	esac
	norm_out=$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$out")
	norm_root=$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$root")
	norm_home=$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "${HOME:-/}")
	[ "$norm_out" != / ] && [ "$norm_out" != "$norm_home" ] && [ "$norm_out" != "$norm_root" ] ||
		reject_out_dir "refusing to empty $out ($norm_out)"
	case "$norm_root/" in
	"$norm_out"/*) reject_out_dir "refusing to empty $out ($norm_out), which contains $root" ;;
	*) ;;
	esac
	case "$norm_home/" in
	"$norm_out"/*) reject_out_dir "refusing to empty $out ($norm_out), which contains $norm_home" ;;
	*) ;;
	esac
	# Inside the checkout, allow only subdirectories under target/ so .git or source trees cannot be deleted.
	case "$norm_out" in
	"$norm_root"/target/*) ;;
	"$norm_root"/*) reject_out_dir "refusing to empty $out ($norm_out) inside checkout outside $norm_root/target/" ;;
	*) ;;
	esac
	out=$norm_out
}

assemble() {
	cd "$root"
	dirty=no
	if [ -n "$(git status --porcelain)" ]; then
		[ "${PICKET_PACKAGES_ALLOW_DIRTY:-}" = 1 ] || die "uncommitted changes: commit them, or set PICKET_PACKAGES_ALLOW_DIRTY=1"
		dirty=yes
	fi
	v=$(version)
	check_safe_out_dir
	pair=${PICKET_PACKAGES_PAIR:-}
	[ "${PICKET_PACKAGES_PGO:-}" != 1 ] || [ -z "${PICKET_CONSUMER_MANIFEST:-}" ] ||
		die "PICKET_PACKAGES_PGO builds this workspace's edge and Core: unset PICKET_CONSUMER_MANIFEST"
	if [ "$pair" = 1 ]; then
		[ -z "${PICKET_CONSUMER_MANIFEST:-}" ] || die "PICKET_PACKAGES_PAIR builds this workspace's core and edge: unset PICKET_CONSUMER_MANIFEST"
		# Its binaries trust only a key made for the run, whose secret half is then destroyed:
		# never a release build. Refuse rather than replace a release key or a release job's
		# requirement for one.
		[ "$(release_key_kind)" = none ] || die "PICKET_PACKAGES_PAIR builds test binaries that trust only a key made for the run: unset PICKET_RELEASE_PUB and PICKET_RELEASE_PUB_FILE"
		! release_build || die "PICKET_PACKAGES_PAIR builds test binaries, not a release: unset PICKET_REQUIRE_RELEASE_KEYS"
		command -v minisign >/dev/null || die "PICKET_PACKAGES_PAIR needs minisign (apt-get install minisign)"
	fi
	if release_build && [ -z "${PICKET_CONSUMER_MANIFEST:-}" ] && [ "${PICKET_PACKAGES_PGO:-}" != 1 ]; then
		die "a release needs the edge and Core optimised with profiles: set PICKET_PACKAGES_PGO=1"
	fi
	rm -rf "$out"
	mkdir -p "$out/deb" "$out/edge" "$out/edge-dbgsym" "$out/unifi-guard" "$out/unifi-guard-dbgsym" "$out/extension" "$out/ui"
	export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
	tdir=$CARGO_TARGET_DIR/release
	epoch=$(git log -1 --format=%ct)
	if [ "$pair" = 1 ]; then
		# A release key for this run only: core offers an edge only a release it verifies with a
		# key compiled into it (core.md §5), and the edge's updater takes the same compiled-in key.
		# The secret half never leaves this stage.
		keydir=$(mktemp -d)
		trap 'rm -rf "$keydir"; write_summary' EXIT
		minisign -G -W -p "$keydir/release.pub" -s "$keydir/release.key" > /dev/null
		PICKET_RELEASE_PUB=$(sed -n 2p "$keydir/release.pub")
		export PICKET_RELEASE_PUB
		unset PICKET_RELEASE_PUB_FILE
		mkdir -p "$out/next/deb" "$out/next/edge"
	fi
	check "UI built (ui/dist)" sh -c 'cd ui && ../scripts/npm-ci.sh && npm run build'
	check "browser extension packaged" package_browser_extension "$v"
	# Core after the UI, so the release binary embeds this ui/dist.
	if [ -n "${PICKET_CONSUMER_MANIFEST:-}" ]; then
		check "composed core and edge built with embedded UI" cargo_release_build \
			--manifest-path "$PICKET_CONSUMER_MANIFEST" --bin picket-core --bin picket-edge
		check "test edge built (release)" build_test_edge
		check "edge helper and updater built" cargo_release_build -p picket-edge-helper -p picket-edge-update
	else
		# Separate invocations keep Cargo feature unification from compiling core's features into
		# the edge binaries or picket-edge's `envelope`/unicode features into picket-edge-helper.
		if [ "$pair" = 1 ]; then
			check "core built (release, UI embedded)" cargo_release_build -p picket-core --features picket-api/package-ci
			check "edge and test edge built (release)" build_edge --features picket-api/package-ci
			# Unqualified `package-ci`: picket-edge-helper lists itself in [dev-dependencies],
			# so `picket-edge-helper/package-ci` would only apply to the dev-dependency.
			check "edge helper built (release)" cargo_release_build -p picket-edge-helper --features package-ci
			check "edge updater built (release)" cargo_release_build -p picket-edge-update --features picket-edge-update/package-ci
		else
			check "core built (release, UI embedded)" cargo_release_build -p picket-core
			check "edge and test edge built (release)" build_edge
			check "edge helper built (release)" cargo_release_build -p picket-edge-helper
			check "edge updater built (release)" cargo_release_build -p picket-edge-update
		fi
	fi
	if [ "${PICKET_PACKAGES_PGO:-}" = 1 ]; then
		if [ "$pair" = 1 ]; then set -- --features picket-api/package-ci; else set --; fi
		check "core built again with a profile" build_core_pgo "$@"
	fi
	if [ "$pair" = 1 ]; then edge_arches="x86_64 aarch64"; else edge_arches=$arch; fi
	# shellcheck disable=SC2086 # the list of architectures
	check "Suricata built for the gateway's reader of names" build_suricata $edge_arches
	check "core .deb built" cargo deb -p picket-core --no-build --locked -o "$out/deb/"
	edge_release "$v" "$out/edge"
	install -D -m 0755 "$tdir/picket-test-edge" "$out/test/picket-test-edge"
	record "edge release tarball (picket-edge-$v-$arch.tar.gz)" pass
	edge_symbols "$v"
	check "edge release is stripped; its code and debug symbols are the build's" edge_symbols_match "$v"
	package_unifi_guard "$v"
	if [ "$pair" = 1 ]; then
		vn=$(next_version "$v")
		check "test copies stamped and packaged as $vn" stamp_next "$vn"
		check "edge release $v signed with the run's key" sign_release "$v" "$out/edge"
		check "edge release $vn signed with the run's key" sign_release "$vn" "$out/next/edge"
		check "guard release $v (aarch64) signed with the run's key" sign_guard_release "$v" "$out/edge"
		check "guard release $vn (aarch64) stamped, signed with the run's key and not $v's binary" \
			sign_next_guard_release "$v" "$vn"
		check "build and sign the other architecture for both versions" cross_releases "$v" "$vn"
		check "bundle both signed releases in core $v" bundle_releases "$v" "$(deb_file)" "$out/edge"
		check "bundle both signed releases in core $vn" bundle_releases "$vn" "$(next_deb)" "$out/next/edge"
		rm -rf "$keydir"
	else
		check "edge manifest ready for signing" create_release_manifest "$v" "$out/edge/picket-edge-$v-$arch"
		check "guard manifest ready for signing" prepare_guard_release "$v" "$out/edge"
	fi
	cp browser-extension/dist/*.zip browser-extension/dist/*.xpi browser-extension/dist/*.sha256 "$out/extension/"
	cp -R ui/dist "$out/ui/dist"
	{
		printf 'commit\t%s\n' "$(git rev-parse HEAD)"
		printf 'uncommitted_changes\t%s\n' "$dirty"
		printf 'version\t%s\n' "$v"
		if [ "$pair" = 1 ]; then
			printf 'next_version\t%s\n' "$vn"
			# Test builds: the binaries trust only this key, whose secret half is gone.
			printf 'release_key_kind\ttest-run-only\n'
			printf 'release_key\t%s\n' "$PICKET_RELEASE_PUB"
		else
			printf 'release_key_kind\t%s\n' "$(release_key_kind)"
		fi
		printf 'core_pgo\t%s\n' "$([ "${PICKET_PACKAGES_PGO:-}" = 1 ] && echo yes || echo no)"
		for a in $edge_arches; do
			printf 'edge_pgo_%s\t%s\n' "$a" "$(edge_pgo "$a" && echo yes || echo no)"
		done
		printf 'rustc\t%s\n' "$(rustc -V)"
		printf 'cargo_deb\t%s\n' "$(cargo deb --version 2>/dev/null | head -n 1)"
		printf 'node\t%s\n' "$(node -v)"
		printf 'built_at\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	} > "$out/BUILD-INFO.tsv"
	dirs="deb edge edge-dbgsym test unifi-guard unifi-guard-dbgsym extension ui"
	[ "$pair" != 1 ] || dirs="$dirs next"
	# shellcheck disable=SC2086 # the directory list
	(cd "$out" && find $dirs -type f | LC_ALL=C sort | xargs sha256sum) > "$out/MANIFEST.sha256"
	record "manifest of SHA-256s (MANIFEST.sha256)" pass
	say "artifacts of $(git rev-parse --short HEAD) in $out"
}

package_browser_extension() { # version
	pbe_version=$1
	(
		cd "$root/browser-extension" &&
			../scripts/npm-ci.sh &&
			PICKET_VERSION="$pbe_version" npm run package
	)
}

# The release keys the binaries are built to trust, read as the build reads them
# (build-support/release_keys.rs, where a blank value counts as unset): `none`, or
# `from-build-environment` (PICKET_RELEASE_PUB or PICKET_RELEASE_PUB_FILE). Pair mode's are
# `test-run-only`.
release_key_kind() {
	if [ -n "$(printf '%s%s' "${PICKET_RELEASE_PUB:-}" "${PICKET_RELEASE_PUB_FILE:-}" | tr -d ' \t\n')" ]; then
		echo from-build-environment
	else
		echo none
	fi
}

# Whether this is a release build: PICKET_REQUIRE_RELEASE_KEYS, read as the build reads it.
release_build() {
	case "$(printf '%s' "${PICKET_REQUIRE_RELEASE_KEYS:-}" | tr -d ' \t\n' | tr '[:upper:]' '[:lower:]')" in
	'' | 0 | false) return 1 ;;
	*) return 0 ;;
	esac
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
	if edge_pgo "$arch"; then
		build_edge_pgo "$@"
	else
		cargo_release_build -p picket-edge "$@" && build_test_edge "$@"
	fi
}

# The edge on a simulated UniFi LAN, and the UniFi controller the stages' edges read.
build_test_edge() { # further cargo arguments
	cargo build --release --locked -p picket-edge --features testkit --bin picket-test-edge "$@"
}

# Whether the edge for <arch> is optimised with a profile. Gateways are arm64, so that edge always is, on
# either machine; an x86_64 edge built on arm64 isn't.
edge_pgo() { # arch
	pgo_arch=$1
	[ "${PICKET_PACKAGES_PGO:-}" = 1 ] && { [ "$pgo_arch" = "$host_arch" ] || [ "$pgo_arch" = aarch64 ]; }
}

# The edge optimised with a profile. Its `testkit` feature stays on in the final build, as a profile fits
# only the same features: only picket-test-edge runs its code.
build_edge_pgo() { # further cargo arguments
	build_pgo picket-edge "picket-edge picket-test-edge" train_edge --features testkit "$@"
}

# Core optimised with a profile. Core and the test edge must be built already: the edge is trained beside
# Core, and Core beside the edge.
build_core_pgo() { # further cargo arguments
	build_pgo picket-core picket-core train_core "$@"
}

# Builds a package's programs with counters, runs the training, and builds them again with what the counters
# recorded, into $tdir. The profile is made afresh each time: functions are matched by symbol name, and those
# change with any dependency's version or build setting. They also depend on the machine that builds, so an
# edge for the other architecture needs a profile from here, made under QEMU.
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
	trained=$pgo_bin/picket-test-edge
	if [ "$arch" != "$host_arch" ]; then
		trained=$pgo/picket-test-edge
		printf '#!/bin/sh\nexec qemu-%s-static -L /usr/%s-linux-gnu "%s" "$@"\n' \
			"$arch" "$arch" "$pgo_bin/picket-test-edge" > "$trained" && chmod +x "$trained" || return 1
	fi
	for load in standard tls; do
		train "$CARGO_TARGET_DIR/release/picket-core" "$trained" "$load" || return 1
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

build_suricata() { # architectures
	suricata_dir=$CARGO_TARGET_DIR/suricata/out
	for a in "$@"; do
		"$root/scripts/build-suricata.sh" "$a" "$suricata_dir/$a" || return 1
	done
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
	# The CI pair's guard reads the version stamped into its next copy (sign_next_guard_release).
	set --
	[ "${pair:-}" != 1 ] || set -- --features package-ci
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

# Sign the standalone installer and the exact stripped files for online updates.
# Verify the latter with the same code the privileged updater can use.
sign_release() (
	release_version=$1
	output_dir=$2
	release_dir="$output_dir/picket-edge-$release_version-$arch"
	minisign -S -s "$keydir/release.key" -m "$release_dir.tar.gz" -x "$release_dir.tar.gz.minisig" \
		-t "picket-edge $release_version $arch" > /dev/null || return 1
	create_release_manifest "$release_version" "$release_dir" || return 1
	manifest="$release_dir/manifest.json"
	minisign -S -s "$keydir/release.key" -m "$manifest" -x "$manifest.minisig" \
		-t "picket-edge-manifest $release_version $arch" > /dev/null || return 1
	cargo run --locked --quiet -p picket-release -- verify "$release_version" "$arch" "$release_dir" "$PICKET_RELEASE_PUB"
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

# Sign the stripped aarch64 picket-unifi-guard binary for Core-driven AP deployment.
sign_guard_release() (
	release_version=$1
	output_dir=$2
	prepare_guard_release "$release_version" "$output_dir" || return 1
	release_dir="$output_dir/picket-unifi-guard-$release_version-aarch64"
	manifest="$release_dir/manifest.json"
	minisign -S -s "$keydir/release.key" -m "$manifest" -x "$manifest.minisig" \
		-t "picket-unifi-guard-manifest $release_version aarch64" > /dev/null || return 1
	cargo run --locked --quiet -p picket-release -- verify-guard "$release_version" aarch64 "$release_dir" "$PICKET_RELEASE_PUB"
)

# The next guard release of the CI pair: a copy of the guard stamped with the next version, as
# stamp_next does for the edge, so an AP updated to it reports that version. The guard is aarch64:
# a runner of another architecture checks the stamped section instead of running it.
sign_next_guard_release() ( # version, next version
	release_version=$1
	next=$2
	staging=$(mktemp -d) || return 1
	trap 'rm -rf "$staging"' EXIT
	if [ "$host_arch" = aarch64 ]; then gobjcopy=objcopy; else gobjcopy=aarch64-linux-gnu-objcopy; fi
	printf '%s' "$next" > "$staging/version" || return 1
	"$gobjcopy" --add-section ".picket_version=$staging/version" \
		--set-section-flags .picket_version=readonly,contents \
		"$(unifi_guard_target_dir)/picket-unifi-guard" "$staging/picket-unifi-guard" || return 1
	GUARD_TARGET_DIR=$staging sign_guard_release "$next" "$out/next/edge" || return 1
	current="$out/edge/picket-unifi-guard-$release_version-aarch64/picket-unifi-guard"
	packaged="$out/next/edge/picket-unifi-guard-$next-aarch64/picket-unifi-guard"
	if cmp -s "$current" "$packaged"; then
		say "the guard releases $release_version and $next are the same binary"
		return 1
	fi
	"$gobjcopy" --dump-section ".picket_version=$staging/stamped" "$packaged" "$staging/scratch" || return 1
	if ! cmp -s "$staging/stamped" "$staging/version"; then
		say "the guard release $next isn't stamped with $next: '$(cat "$staging/stamped")'"
		return 1
	fi
	[ "$host_arch" = aarch64 ] || return 0
	got=$("$packaged" --version) || return 1
	[ "$got" = "picket-unifi-guard $next" ] || {
		say "picket-unifi-guard --version printed '$got', expected 'picket-unifi-guard $next'"
		return 1
	}
)

# Both architectures in a test package must trust its single ephemeral signing key.
# Compile the peer targets with that key while it is still local to this runner.
cross_releases() (
	release_version=$1
	next=${2:-}
	case "$host_arch" in
	x86_64) peer_arch=aarch64; triple=aarch64-linux-gnu; export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc ;;
	aarch64) peer_arch=x86_64; triple=x86_64-linux-gnu; export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc ;;
	*) return 1 ;;
	esac
	target=$peer_arch-unknown-linux-gnu
	peer_dir=$CARGO_TARGET_DIR/$target/release
	strip_tool=$triple-strip
	for bin in picket-edge picket-edge-helper picket-edge-update; do
		if [ "$bin" = picket-edge-update ] || [ "$bin" = picket-edge-helper ]; then feature="package-ci"; else feature="picket-api/package-ci"; fi
		if [ "$bin" = picket-edge ] && edge_pgo "$peer_arch"; then
			mkdir -p "$peer_dir" || return 1
			arch="$peer_arch" tdir="$peer_dir" build_edge_pgo --features "$feature" || return 1
			continue
		fi
		cargo_release_build --target "$target" -p "$bin" --features "$feature" || return 1
	done
	check_edge_elf "$peer_dir" "$peer_arch" || return 1
	arch="$peer_arch" tdir="$peer_dir" edge_release "$release_version" "$out/edge" || return 1
	arch="$peer_arch" sign_release "$release_version" "$out/edge" || return 1
	[ -n "$next" ] || return 0
	cross_stage=$(mktemp -d) || return 1
	trap 'rm -rf "$cross_stage"' EXIT
	printf '%s' "$next" > "$cross_stage/version" || return 1
	for bin in picket-edge picket-edge-helper picket-edge-update; do
		"$triple-objcopy" --add-section ".picket_version=$cross_stage/version" \
			--set-section-flags .picket_version=readonly,contents "$peer_dir/$bin" "$cross_stage/$bin" || return 1
	done
	arch="$peer_arch" tdir="$cross_stage" edge_release "$next" "$out/next/edge" || return 1
	arch="$peer_arch" sign_release "$next" "$out/next/edge"
)

bundle_releases() (
	release_version=$1
	package=$2
	artifacts=$3
	"$root/scripts/bundle-edge-releases.sh" "$release_version" "$package" "$artifacts" "$PICKET_RELEASE_PUB"
)

# Reuse the four executables. The synthetic core package uses independent Cargo-deb staging.
stamp_next() (
	set -eu
	staging=$(mktemp -d)
	trap 'rm -rf "$staging"' EXIT
	mkdir "$staging/release"
	started=$(date +%s%N)
	python3 "$root/scripts/stamp-package-version.py" "$1" "$tdir" "$staging/release" || return 1
	stamped=$(date +%s%N)
	for b in picket-core picket-edge picket-edge-helper picket-edge-update; do
		got=$("$staging/release/$b" --version) || return 1
		[ "$got" = "$b $1" ] || {
			say "$b --version printed '$got', expected '$b $1'"
			return 1
		}
	done
	deb_start=$(date +%s%N)
	# Reuses the already-packaged extension archives in browser-extension/dist/ (version $v)
	# so browser-extension/dist/ stays untouched for assemble's copy to $out/extension/.
	CARGO_TARGET_DIR="$staging" cargo deb -p picket-core --no-build --locked \
		--deb-version "$1-1" --strip --no-dbgsym --no-separate-debug-symbols --no-compress-debug-symbols -o "$out/next/deb/" || return 1
	deb_done=$(date +%s%N)
	tdir="$staging/release"
	edge_release "$1" "$out/next/edge" || return 1
	printf 'Stamp only: %s ms; next .deb: %s ms; next edge tarball: %s ms; total: %s ms\n' \
		"$(( (stamped - started) / 1000000 ))" "$(( (deb_done - deb_start) / 1000000 ))" \
		"$(( ($(date +%s%N) - deb_done) / 1000000 ))" "$(( ($(date +%s%N) - started) / 1000000 ))"
)

# --- B: contents ---------------------------------------------------------------------------------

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

dbgsym_matches() { # packaged binary
	id=$(build_id "$1")
	[ -n "$id" ] || return 1
	set -- "$out"/deb/picket-core-dbgsym_*.ddeb
	[ -f "$1" ] || return 1
	rest=${id#??}
	dpkg-deb -c "$1" | grep -q "\./usr/lib/debug/\.build-id/$(printf '%s' "$id" | cut -c1-2)/$rest\.debug\$"
}

deb_file() {
	set -- "$out"/deb/picket-core_*.deb
	[ -f "$1" ] || die "no picket-core .deb in $out/deb"
	[ $# -eq 1 ] || die "more than one .deb in $out/deb"
	printf '%s' "$1"
}

# A mode and owner in `dpkg-deb -c` output: "<mode> root/root (or 0/0) ... ./<path>".
has_entry() { # listing, mode, path
	grep -Eq "^$2 (root/root|0/0) .* \./$3\$" "$1"
}

# Verify that a picket-core .deb packages only the exact Brave .zip and unsigned Firefox .xpi
# archives (matching build outputs and docs/decisions/0012-unsigned-firefox-extension.md) under
# /usr/share/picket-core/browser-extension/ as 0644 root:root, with no .sha256 sidecars or extras.
verify_deb_browser_extensions() { # deb, version, ext_dir
	vdb_deb=$1
	vdb_version=$2
	vdb_ext_dir=$3
	python3 -I - "$vdb_deb" "$vdb_version" "$vdb_ext_dir" <<'EOF'
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import zipfile

deb_path, version, ext_dir_str = sys.argv[1:4]
ext_dir = pathlib.Path(ext_dir_str)
m_ver = re.match(r"^(\d{1,9}(?:\.\d{1,9}){0,3})", version)
if not m_ver:
    raise SystemExit(f"invalid release version for browser extension manifest: {version}")
manifest_ver = m_ver.group(1)

expected_files = (
    f"picket-browser-extension-{version}-brave.zip",
    f"picket-browser-extension-{version}-firefox.xpi",
)
expected_bytes = {}
for fname in expected_files:
    archive = ext_dir / fname
    sidecar = ext_dir / f"{fname}.sha256"
    if not archive.is_file():
        raise SystemExit(f"missing extension archive in build output: {archive}")
    if not sidecar.is_file():
        raise SystemExit(f"missing extension sha256 sidecar: {sidecar}")
    data = archive.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    expected_sidecar = f"{digest}  {fname}\n"
    actual_sidecar = sidecar.read_text(encoding="utf-8")
    if actual_sidecar != expected_sidecar:
        raise SystemExit(f"{sidecar}: expected {expected_sidecar!r}, got {actual_sidecar!r}")
    expected_bytes[fname] = data

listing = subprocess.check_output(["dpkg-deb", "-c", deb_path], text=True)
prefix = "./usr/share/picket-core/browser-extension/"
found = {}
for line in listing.splitlines():
    parts = line.split()
    if len(parts) < 6:
        continue
    mode, owner, path = parts[0], parts[1], parts[-1]
    if not path.startswith(prefix) or path == prefix:
        continue
    rel = path[len(prefix) :]
    if mode.startswith("d"):
        raise SystemExit(f"unexpected subdirectory in .deb browser-extension dir: {path}")
    if mode != "-rw-r--r--":
        raise SystemExit(f"{path}: mode {mode}, expected -rw-r--r--")
    if owner not in ("root/root", "0/0"):
        raise SystemExit(f"{path}: owner {owner}, expected root/root")
    found[rel] = line

if sorted(found.keys()) != sorted(expected_files):
    raise SystemExit(
        f"unexpected browser-extension entries in {deb_path}: {sorted(found.keys())!r}, "
        f"expected {sorted(expected_files)!r}"
    )

with tempfile.TemporaryDirectory() as tmp:
    subprocess.check_call(["dpkg-deb", "-x", deb_path, tmp])
    pkg_dir = pathlib.Path(tmp) / "usr/share/picket-core/browser-extension"
    for fname in expected_files:
        packaged = pkg_dir / fname
        if not packaged.is_file() or packaged.is_symlink():
            raise SystemExit(f"packaged extension is not a regular file: {packaged}")
        pkg_bytes = packaged.read_bytes()
        if pkg_bytes != expected_bytes[fname]:
            raise SystemExit(f"packaged {fname} bytes differ from {ext_dir / fname}")
        with zipfile.ZipFile(packaged) as zf:
            bad = zf.testzip()
            if bad is not None:
                raise SystemExit(f"{fname}: corrupt zip entry {bad}")
            names = zf.namelist()
            if "manifest.json" not in names:
                raise SystemExit(f"{fname}: missing manifest.json")
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            if manifest.get("manifest_version") != 3:
                raise SystemExit(f"{fname}: manifest_version={manifest.get('manifest_version')!r}")
            if manifest.get("version") != manifest_ver:
                raise SystemExit(
                    f"{fname}: manifest version={manifest.get('version')!r}, expected {manifest_ver!r}"
                )
            if fname.endswith("-firefox.xpi"):
                # Decision 0012: Firefox XPI is unsigned (no META-INF/), stable gecko ID, no update_url.
                sig_entries = [n for n in names if n.startswith("META-INF/")]
                if sig_entries:
                    raise SystemExit(f"{fname}: expected unsigned XPI without META-INF/, found {sig_entries!r}")
                if manifest.get("background", {}).get("scripts") != ["background.js"]:
                    raise SystemExit(f"{fname}: unexpected background={manifest.get('background')!r}")
                gecko = manifest.get("browser_specific_settings", {}).get("gecko", {})
                if gecko.get("id") != "picket-browser-extension@picket.home.arpa":
                    raise SystemExit(f"{fname}: unexpected gecko.id={gecko.get('id')!r}")
                if gecko.get("strict_min_version") != "128.0":
                    raise SystemExit(f"{fname}: unexpected gecko.strict_min_version={gecko.get('strict_min_version')!r}")
                if "update_url" in gecko:
                    raise SystemExit(f"{fname}: unexpected gecko.update_url={gecko.get('update_url')!r}")
            else:
                if manifest.get("background", {}).get("service_worker") != "background.js":
                    raise SystemExit(f"{fname}: unexpected background={manifest.get('background')!r}")
                if not manifest.get("key"):
                    raise SystemExit(f"{fname}: missing Chromium manifest key")
EOF
}

verify_installed_browser_extension_files_py() {
	cat <<'EOF'
import os
import pathlib
import stat
import sys

install_dir = pathlib.Path(sys.argv[1])
version = sys.argv[2]
ext_dir = pathlib.Path(sys.argv[3])
expected = [
    f"picket-browser-extension-{version}-brave.zip",
    f"picket-browser-extension-{version}-firefox.xpi",
]
if not install_dir.is_dir():
    raise SystemExit(f"missing browser extension directory: {install_dir}")
actual = sorted(os.listdir(install_dir))
if actual != expected:
    raise SystemExit(f"{install_dir}: found {actual!r}, expected {expected!r}")
for fname in expected:
    p = install_dir / fname
    st = os.lstat(p)
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"{p}: not a regular file")
    mode = stat.S_IMODE(st.st_mode)
    if mode != 0o644:
        raise SystemExit(f"{p}: mode {oct(mode)}, expected 0o644")
    if (st.st_uid, st.st_gid) != (0, 0):
        raise SystemExit(f"{p}: owner {st.st_uid}:{st.st_gid}, expected 0:0")
    ref = ext_dir / fname
    if p.read_bytes() != ref.read_bytes():
        raise SystemExit(f"{p}: content differs from {ref}")
EOF
}

verify_installed_browser_extension_files() { # dir, version, ext_dir
	vib_dir=$1
	vib_version=$2
	vib_ext_dir=$3
	verify_installed_browser_extension_files_py | python3 -I - "$vib_dir" "$vib_version" "$vib_ext_dir"
}

verify_served_browser_extensions_py() {
	cat <<'EOF'
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

curl_cmd, admin_base, downloads_base, cookies, ext_dir_str, version = sys.argv[1:7]
ext_dir = pathlib.Path(ext_dir_str)

specs = [
    ("brave", f"picket-browser-extension-{version}-brave.zip", "application/zip"),
    ("firefox", f"picket-browser-extension-{version}-firefox.xpi", "application/x-xpinstall"),
]
expected_items = []
expected_files = {}
for browser, fname, content_type in specs:
    path = ext_dir / fname
    sidecar = ext_dir / f"{fname}.sha256"
    if not path.is_file():
        raise SystemExit(f"missing build output: {path}")
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if sidecar.is_file():
        want_sidecar = f"{digest}  {fname}\n"
        got_sidecar = sidecar.read_text(encoding="utf-8")
        if got_sidecar != want_sidecar:
            raise SystemExit(f"{sidecar}: expected {want_sidecar!r}, got {got_sidecar!r}")
    expected_items.append(
        {
            "browser": browser,
            "version": version,
            "file": fname,
            "path": f"/browser-extension/{fname}",
            "size": len(data),
            "sha256": digest,
        }
    )
    expected_files[fname] = (data, digest, content_type)


def fetch(url, cookie_file=None):
    with tempfile.TemporaryDirectory() as tmp:
        hdr_path = pathlib.Path(tmp) / "headers"
        body_path = pathlib.Path(tmp) / "body"
        cmd = [curl_cmd, "-sS", "--max-time", "20", "-D", str(hdr_path), "-o", str(body_path), "-w", "%{http_code}"]
        if cookie_file is not None:
            cmd.extend(["-b", cookie_file])
        cmd.append(url)
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise SystemExit(f"request to {url} failed (exit {res.returncode}): {res.stderr.strip()}")
        status = int(res.stdout.strip())
        raw_hdrs = hdr_path.read_text(encoding="latin-1")
        blocks = [b for b in raw_hdrs.replace("\r\n", "\n").split("\n\n") if b.strip()]
        headers = {}
        if blocks:
            for line in blocks[-1].splitlines()[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
        return status, headers, body_path.read_bytes()


st, _, _ = fetch(f"{admin_base}/api/ui/v1/browser-extension")
if st != 401:
    raise SystemExit(f"unauthenticated GET /api/ui/v1/browser-extension returned {st}, expected 401")

st, _, body = fetch(f"{admin_base}/api/ui/v1/browser-extension", cookie_file=cookies)
if st != 200:
    raise SystemExit(f"authenticated GET /api/ui/v1/browser-extension returned {st}, expected 200")
listed = json.loads(body.decode("utf-8"))
if listed != {"items": expected_items}:
    raise SystemExit(f"unexpected /api/ui/v1/browser-extension payload:\n  got:      {listed!r}\n  expected: {{'items': {expected_items!r}}}")

for item in expected_items:
    fname = item["file"]
    want_bytes, want_sha, want_ct = expected_files[fname]
    url = f"{downloads_base}{item['path']}"
    st, hdrs, dl_bytes = fetch(url)
    if st != 200:
        raise SystemExit(f"GET {url} returned {st}, expected 200")
    got_ct = hdrs.get("content-type", "")
    if not got_ct.lower().startswith(want_ct):
        raise SystemExit(f"GET {url}: Content-Type={got_ct!r}, expected prefix {want_ct!r}")
    if hdrs.get("content-length") != str(len(want_bytes)):
        raise SystemExit(f"GET {url}: Content-Length={hdrs.get('content-length')!r}, expected {len(want_bytes)}")
    if f'filename="{fname}"' not in hdrs.get("content-disposition", ""):
        raise SystemExit(f"GET {url}: unexpected Content-Disposition={hdrs.get('content-disposition')!r}")
    if len(dl_bytes) != len(want_bytes):
        raise SystemExit(f"GET {url}: downloaded {len(dl_bytes)} bytes, expected {len(want_bytes)}")
    got_sha = hashlib.sha256(dl_bytes).hexdigest()
    if got_sha != want_sha:
        raise SystemExit(f"GET {url}: sha256={got_sha}, expected {want_sha}")
    if dl_bytes != want_bytes:
        raise SystemExit(f"GET {url}: downloaded bytes differ from {ext_dir / fname}")

    st_admin, _, _ = fetch(f"{admin_base}{item['path']}", cookie_file=cookies)
    if st_admin != 404:
        raise SystemExit(f"admin port GET {item['path']} returned {st_admin}, expected 404")

for bad_path in (
    f"/browser-extension/{expected_items[1]['file']}.sha256",
    "/browser-extension/missing.xpi",
):
    st_bad, _, _ = fetch(f"{downloads_base}{bad_path}")
    if st_bad != 404:
        raise SystemExit(f"downloads port GET {bad_path} returned {st_bad}, expected 404")
EOF
}

verify_served_browser_extensions() { # admin_base, downloads_base, cookies, ext_dir, version [, curl_cmd]
	vbe_admin=$1
	vbe_downloads=$2
	vbe_cookies=$3
	vbe_ext_dir=$4
	vbe_version=$5
	vbe_curl=${6:-$root/scripts/core-curl.sh}
	core_tls || return 1
	verify_served_browser_extensions_py |
		PICKET_CORE_TLS="$work/core-tls" python3 -I - "$vbe_curl" "$vbe_admin" "$vbe_downloads" "$vbe_cookies" "$vbe_ext_dir" "$vbe_version"
}

contents() {
	check_manifest
	deb=$(deb_file)
	v=$(build_version)
	work=$(mktemp -d)
	trap 'rm -rf "$work"; [ -z "${core_pid:-}" ] || kill "$core_pid" 2>/dev/null || true; write_summary' EXIT
	dpkg-deb -I "$deb" > "$work/info"
	dpkg-deb -c "$deb" > "$work/list"
	check "control: picket-core $v, amd64, depends on adduser" sh -c "
		grep -q '^ Package: picket-core\$' '$work/info' &&
		grep -q '^ Version: $v' '$work/info' &&
		grep -q '^ Architecture: amd64\$' '$work/info' &&
		grep -q '^ Depends:.*adduser' '$work/info'"
	# The glibc floor of the supported Debian (13, glibc 2.41): a .deb built on a newer distro
	# would ask for a libc6 Debian 13 doesn't have.
	check "libc6 dependency within Debian 13's glibc 2.41" sh -c "
		need=\$(sed -n 's/.*libc6 (>= \([0-9.]*\)).*/\1/p' '$work/info')
		[ -n \"\$need\" ] && dpkg --compare-versions \"\$need\" le 2.41"
	check "binary: /usr/bin/picket-core, root 0755" has_entry "$work/list" '-rwxr-xr-x' 'usr/bin/picket-core'
	check "data: README and firmware.json, root 0644" sh -c "
		grep -Eq '^-rw-r--r-- (root/root|0/0) .* \./usr/share/picket-core/README.md\$' '$work/list' &&
		grep -Eq '^-rw-r--r-- (root/root|0/0) .* \./usr/share/picket-core/firmware.json\$' '$work/list'"
	check "units: picket-core.service and picket-core-init.service" sh -c "
		grep -Eq '^-rw-r--r-- (root/root|0/0) .* \./(usr/)?lib/systemd/system/picket-core.service\$' '$work/list' &&
		grep -Eq '^-rw-r--r-- (root/root|0/0) .* \./(usr/)?lib/systemd/system/picket-core-init.service\$' '$work/list'"
	check "nothing outside /usr and /lib/systemd" sh -c "awk '{ print \$NF }' '$work/list' | grep -Ev '^\./(\$|usr/|lib/\$|lib/systemd/)' | { ! grep .; }"
	mkdir "$work/root" "$work/control"
	dpkg-deb -x "$deb" "$work/root"
	dpkg-deb -e "$deb" "$work/control"
	tdir=${CARGO_TARGET_DIR:-$root/target}/release
	# The .deb ships the binary stripped and its debug symbols in the -dbgsym .ddeb (cargo-deb's
	# dbgsym): stripping leaves the code alone, so the code sections must be the build's.
	check "the packaged binary is the assembled one (same code)" same_code "$work/root/usr/bin/picket-core" "$tdir/picket-core" "$work"
	check "the packaged binary is stripped" sh -c "! readelf -S --wide '$work/root/usr/bin/picket-core' | grep -Eq '\.debug_(info|line) '"
	check "its debug symbols are in the -dbgsym .ddeb, by build ID" dbgsym_matches "$work/root/usr/bin/picket-core"
	check "postinst creates the account and the data directory; enables the units" sh -c "
		grep -q 'adduser --system' '$work/control/postinst' &&
		grep -q 'install -d -o picket-core -g picket-core -m 0750 /var/lib/picket-core' '$work/control/postinst' &&
		grep -q 'picket-core-init.service' '$work/control/postinst' &&
		grep -q 'picket-core.service' '$work/control/postinst'"
	check "postrm never deletes the data directory" sh -c "! grep -q 'rm .*/var/lib/picket-core' '$work/control/postrm'"
	# Verified against this host's systemd, with ExecStart pointing at the extracted binary.
	mkdir "$work/units"
	for n in picket-core.service picket-core-init.service; do
		u=$(find "$work/root" -name "$n" | head -n 1)
		[ -n "$u" ] || die "$n isn't in the .deb"
		sed "s#/usr/bin/picket-core#$work/root/usr/bin/picket-core#g" "$u" > "$work/units/$n"
	done
	check "units pass systemd-analyze verify" verify_units "$work/units/picket-core.service" "$work/units/picket-core-init.service"
	check "picket-core.service may bind ports below 1024, and has no other capability" sh -c "
		grep -qx 'AmbientCapabilities=CAP_NET_BIND_SERVICE' '$work/units/picket-core.service' &&
		grep -qx 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE' '$work/units/picket-core.service'"
	verify_unifi_guard_contents "$v"
	if [ -d "$work/root/usr/share/picket-core/edge/$v" ]; then
		check "core .deb bundles signed picket-unifi-guard release for $v" sh -c "
			d='$work/root/usr/share/picket-core/edge/$v/picket-unifi-guard-$v-aarch64'
			[ -f \"\$d/picket-unifi-guard\" ] &&
			[ -f \"\$d/manifest.json\" ] &&
			[ -f \"\$d/manifest.json.minisig\" ]"
	fi
	check "core .deb bundles unsigned Firefox .xpi and Brave .zip matching build outputs" \
		verify_deb_browser_extensions "$deb" "$v" "$out/extension"

	# The release binary must serve this UI, not the placeholder (which also answers 200).
	data="$work/data"
	core_data=$data
	ports=$(free_core_ports) || die "select Core ports"
	read -r web_port download_port edge_port <<EOF
$ports
EOF
	check "core init on an empty data directory" quiet_init "$work/root/usr/bin/picket-core" init --data-dir "$data" \
		--web-port "$web_port" --downloads-port "$download_port" --edge-port "$edge_port"
	"$work/root/usr/bin/picket-core" run --data-dir "$data" > "$work/core.log" 2>&1 &
	core_pid=$!
	base="https://127.0.0.1:$web_port"
	check "core answers on its web port" wait_http "$base/" 60
	# The UI's files are public; the API needs a session (decision 0009).
	check "the API refuses a request without a session" test "$(core_status "$base/api/ui/v1/session")" = 401
	check "sign in as admin (POST /api/ui/v1/session)" sign_in "$base" "$data/initial-password"
	check "packaged download modules" check_modules download-modules "${PICKET_DOWNLOAD_IDS:-alphamountain_threat_1000 emerging_threats github http misp}"
	check "packaged lookup modules" check_modules lookup-modules "${PICKET_LOOKUP_IDS:-dns http_json}"
	ui="$out/ui/dist"
	check "GET / is ui/dist/index.html" same_body "$base/" "$ui/index.html"
	asset=$(cd "$ui" && find assets -type f -name '*.js' | LC_ALL=C sort | head -n 1)
	[ -n "$asset" ] || die "no hashed script in ui/dist/assets"
	check "GET /$asset is the built asset" same_body "$base/$asset" "$ui/$asset"
	check "a missing asset is 404, not HTML" test "$(core_status "$base/assets/missing-0000.js")" = 404
	check "the UI API document is served to the session" api_document "$base"
	downloads="https://127.0.0.1:$download_port"
	check "downloads serve the LAN CA" same_body "$downloads/lanca/ca.pem" "$data/lanca/ca.crt"
	check "downloads reject the administration API" test "$(core_status "$downloads/api/ui/v1/session")" = 404
	check "administration does not serve downloads" test "$(core_status "$base/lanca/ca.pem")" = 404
	kill "$core_pid"
	wait "$core_pid" 2>/dev/null || true
	core_pid=""
}

check_modules() { # API path, expected IDs
	modules_path=$1
	modules_ids=$2
	core_curl -sSf -b "$work/cookies" "$base/api/ui/v1/$modules_path" -o "$work/modules.json" || return 1
	python3 -c 'import json, sys; ids=sorted(m["id"] for m in json.load(open(sys.argv[1]))); print(ids); sys.exit(ids != sorted(sys.argv[2].split()))' "$work/modules.json" "$modules_ids"
}

# Clean means no complaint at all, not just exit 0 (verify exits 0 on some warnings).
verify_units() {
	SYSTEMD_LOG_LEVEL=warning systemd-analyze verify --man=no "$@" > "$work/verify" 2>&1
	s=$?
	cat "$work/verify" >&2
	[ "$s" -eq 0 ] && [ ! -s "$work/verify" ]
}

# Keep all three sockets open during selection so Core gets distinct ports.
free_core_ports() {
	python3 - <<'PYTHON'
import socket
sockets = [socket.socket() for _ in range(3)]
for sock in sockets:
    sock.bind(("127.0.0.1", 0))
print(*(sock.getsockname()[1] for sock in sockets))
PYTHON
}

wait_http() { # url, seconds
	wait_url=$1
	wait_secs=$2
	i=0
	while [ "$i" -lt "$wait_secs" ]; do
		if core_curl -s -o /dev/null --max-time 5 "$wait_url" 2>/dev/null; then return 0; fi
		i=$((i + 1))
		sleep 1
	done
	# The last try says why.
	core_curl -sS -o /dev/null --max-time 5 "$wait_url"
}

same_body() { # url, file
	body_url=$1
	body_file=$2
	core_curl -sSf --max-time 20 "$body_url" -o "$work/body" && cmp -s "$work/body" "$body_file"
}

api_document() { # base URL
	doc_base=$1
	core_curl -sSf -b "$work/cookies" "$doc_base/api/ui/v1/openapi.json" -o "$work/openapi.json" &&
		grep -q '"openapi"' "$work/openapi.json"
}

# Core's certificate (#55). Core's web certificate carries its names and no address,
# loopback, where the checks reach it, included. core_curl (scripts/core-curl.sh) and the API calls of
# package-transitions.py (e2_at) trust only core's LAN CA root, check the certificate against a
# name it carries, and accept no certificate but core's own. The files are read from core's data
# directory ($core_data) before every call: never from the network, and current after core
# re-issues its certificate.
core_data=/var/lib/picket-core
core_tls() {
	mkdir -p "$work/core-tls"
	for f in ca.crt web.crt; do
		if [ -r "$core_data/lanca/$f" ]; then
			cat "$core_data/lanca/$f"
		elif [ -e "$core_data/lanca/$f" ] || [ ! -x "$core_data/lanca" ]; then
			as_root cat "$core_data/lanca/$f"
		else
			say "no $core_data/lanca/$f yet"
			return 1
		fi > "$work/core-tls/$f.tmp" || return 1
		mv "$work/core-tls/$f.tmp" "$work/core-tls/$f" || return 1
	done
}
core_curl() { core_tls && PICKET_CORE_TLS=$work/core-tls "$root/scripts/core-curl.sh" "$@"; }
# The HTTP status core answers a request with (curl arguments).
core_status() { core_curl -sS -o /dev/null -w '%{http_code}' "$@"; }

# package-transitions.py with core's address, session cookie, LAN CA root, certificate name and
# certificate. The certificate is a copy (core's files are root's): a long call (wait-applied)
# keeps the one it started with, and fails if core re-issues it meanwhile.
e2_at() { # core base URL, package-transitions.py arguments
	e2_base=$1
	shift
	core_tls || return 1
	e2_tls_name=$(PICKET_CORE_TLS=$work/core-tls "$root/scripts/core-curl.sh" --tls-name) || return 1
	PICKET_E2_BASE=$e2_base PICKET_E2_COOKIES=$work/cookies PICKET_E2_CA=$work/core-tls/ca.crt \
		PICKET_E2_TLS_NAME=$e2_tls_name PICKET_E2_CERT=$work/core-tls/web.crt \
		python3 -I "$root/scripts/package-transitions.py" "$@"
}

# Reads the first line of a file directly when the current user can read it (e.g.
# the non-root contents stage), and uses as_root for root-owned lifecycle files.
read_first_line() { # path
	first_line_path=$1
	if [ -f "$first_line_path" ] && [ -r "$first_line_path" ]; then
		head -n 1 "$first_line_path"
	else
		as_root head -n 1 "$first_line_path"
	fi
}

# Signs in as admin with the first password (decision 0009: POST /api/ui/v1/session with
# X-Picket-UI: 1), keeping the session cookie in $work/cookies, and checks the session answers.
sign_in() { # base URL, password file
	sign_in_base=$1
	sign_in_password=$2
	umask 077
	sign_in_rc=0
	read_first_line "$sign_in_password" | python3 -c '
import json, sys
pw = sys.stdin.read().strip()
if not pw:
    sys.exit(1)
print(json.dumps({"user": "admin", "password": pw}))
' > "$work/sign-in.json" || sign_in_rc=$?
	umask 022
	if [ "$sign_in_rc" -ne 0 ]; then
		rm -f "$work/sign-in.json"
		return "$sign_in_rc"
	fi
	if ! core_curl -sSf --max-time 20 -c "$work/cookies" -H 'X-Picket-UI: 1' -H 'Content-Type: application/json' \
		--data-binary @"$work/sign-in.json" -o /dev/null "$sign_in_base/api/ui/v1/session"; then
		rm -f "$work/sign-in.json"
		return 1
	fi
	rm -f "$work/sign-in.json"
	grep -q 'picket-session' "$work/cookies" &&
		[ "$(core_status -b "$work/cookies" "$sign_in_base/api/ui/v1/session")" = 200 ]
}

# --- C: core lifecycle ---------------------------------------------------------------------------

core_active() { as_root systemctl is-active --quiet picket-core.service; }

wait_core() { # seconds
	i=0
	while [ "$i" -lt "$1" ]; do
		if core_active && core_curl -fs -o /dev/null --max-time 5 "https://127.0.0.1:8443/healthz" 2>/dev/null; then return 0; fi
		i=$((i + 1))
		sleep 1
	done
	# The last try says why.
	core_active && core_curl -fsS -o /dev/null --max-time 5 "https://127.0.0.1:8443/healthz"
}

mode_owner() { # path -> "<octal mode> <user>:<group>"
	as_root stat -c '%a %U:%G' "$1"
}

apt_deb() { # apt-get arguments
	as_root env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -y "$@"
}

core_lifecycle() {
	require_disposable
	check_manifest
	deb=$(deb_file)
	v=$(build_version)
	work=$(mktemp -d)
	evidence_units="picket-core.service picket-core-init.service"
	evidence_paths="/var/lib/picket-core"
	trap 'collect_evidence; rm -rf "$work"' EXIT
	check "picket-core isn't installed yet" sh -c "! dpkg -s picket-core >/dev/null 2>&1 && ! getent passwd picket-core >/dev/null"
	check "install the .deb" apt_deb install "$deb"
	check "account picket-core: system, nologin, home /var/lib/picket-core" sh -c "
		getent passwd picket-core | awk -F: '\$3 < 1000 && \$6 == \"/var/lib/picket-core\" && \$7 == \"/usr/sbin/nologin\" { ok = 1 } END { exit !ok }'"
	check "data directory 0750 picket-core:picket-core" test "$(mode_owner /var/lib/picket-core)" = "750 picket-core:picket-core"
	check "init ran once and core is active" wait_core 90
	check "the running core has the unit's allocator settings, and glibc may read them" \
		allocator_settings picket-core.service 4 1048576
	check "instance marker present" as_root test -f /var/lib/picket-core/.picket-core-instance
	check "initial password 0600 picket-core" test "$(mode_owner /var/lib/picket-core/initial-password)" = "600 picket-core:picket-core"
	check "the password never reached the journal" sh -c "
		pw=\$($SUDO cat /var/lib/picket-core/initial-password | head -n 1)
		[ -n \"\$pw\" ] && ! $SUDO journalctl --no-pager -b -u picket-core-init.service -u picket-core.service | grep -qF \"\$pw\""
	check "both units enabled for boot" sh -c "systemctl is-enabled --quiet picket-core.service && systemctl is-enabled --quiet picket-core-init.service"
	check "sign in with the first password" sign_in https://127.0.0.1:8443 /var/lib/picket-core/initial-password
	check "the installed core serves the assembled UI" same_body https://127.0.0.1:8443/ "$out/ui/dist/index.html"
	check "clean install placed browser extension builds under /usr/share/picket-core/browser-extension" \
		verify_installed_browser_extension_files /usr/share/picket-core/browser-extension "$v" "$out/extension"
	check "clean install lists and serves both browser extension builds" \
		verify_served_browser_extensions https://127.0.0.1:8443 https://127.0.0.1:8444 "$work/cookies" "$out/extension" "$v"

	identity=$(as_root /usr/bin/picket-core identity --data-dir /var/lib/picket-core)
	check "core identity readable" test -n "$identity"
	pw_sum=$(as_root sha256sum /var/lib/picket-core/initial-password | cut -d' ' -f1)
	# Not a reboot: a CI runner can't reboot and keep the job. Both units are restarted in boot
	# order here; a real reboot is checked separately by core-reboot.
	as_root systemctl restart picket-core-init.service picket-core.service
	check "restart (not a reboot): init's condition skipped it" test "$(systemctl show -P ConditionResult picket-core-init.service)" = no
	check "restart: core answers" wait_core 60
	check "restart: initial password unchanged" test "$(as_root sha256sum /var/lib/picket-core/initial-password | cut -d' ' -f1)" = "$pw_sum"

	as_root systemctl stop picket-core.service
	check "stopped: root takes an offline backup" as_root /usr/bin/picket-core backup --data-dir /var/lib/picket-core --output "$work/offline.tar.zst"
	check "stopped: what root created belongs to picket-core" sh -c "[ -z \"\$($SUDO find /var/lib/picket-core ! -user picket-core -o ! -group picket-core)\" ]"
	as_root systemctl start picket-core.service
	check "start after root's backup: core answers" wait_core 60

	check "reinstall the same .deb over itself" apt_deb install --reinstall "$deb"
	check "reinstall: core answers" wait_core 60
	check "reinstall: same identity" test "$(as_root /usr/bin/picket-core identity --data-dir /var/lib/picket-core 2>/dev/null || true)" = "$identity"

	check "remove" apt_deb remove picket-core
	check "remove: binary gone, data kept" sh -c "[ ! -e /usr/bin/picket-core ] && $SUDO test -f /var/lib/picket-core/.picket-core-instance"
	check "remove: browser extension builds removed with package" sh -c "
		[ ! -e '/usr/share/picket-core/browser-extension/picket-browser-extension-$v-brave.zip' ] &&
		[ ! -e '/usr/share/picket-core/browser-extension/picket-browser-extension-$v-firefox.xpi' ]"
	check "purge" apt_deb purge picket-core
	check "purge: data directory kept (postrm)" as_root test -f /var/lib/picket-core/.picket-core-instance
	check "install again over the kept data" apt_deb install "$deb"
	check "reinstall over kept data: core answers without a new init" wait_core 90
	check "reinstall over kept data: same identity and password" sh -c "
		[ \"\$($SUDO /usr/bin/picket-core identity --data-dir /var/lib/picket-core)\" = '$identity' ] &&
		[ \"\$($SUDO sha256sum /var/lib/picket-core/initial-password | cut -d' ' -f1)\" = '$pw_sum' ]"
	check "reinstall over kept data: browser extension builds restored" \
		verify_installed_browser_extension_files /usr/share/picket-core/browser-extension "$v" "$out/extension"
	check "reinstall over kept data: sign in with initial password" sign_in https://127.0.0.1:8443 /var/lib/picket-core/initial-password
	check "reinstall over kept data: lists and serves both browser extension builds" \
		verify_served_browser_extensions https://127.0.0.1:8443 https://127.0.0.1:8444 "$work/cookies" "$out/extension" "$v"

	# init on a directory its user can't write to yet, in place of a disk that fails for a while.
	new_data_dir root
	as_root systemctl start picket-core.service
	check "init fails: core finds no instance" wait_unit picket-core.service ExecMainStatus 78
	check "init fails: it is tried again" wait_unit picket-core-init.service NRestarts '[1-9][0-9]*'
	as_root systemctl stop picket-core.service
	check "stopping core ends init's tries" wait_unit picket-core-init.service ActiveState 'inactive|failed'
	as_root systemctl start picket-core.service
	as_root chown picket-core:picket-core /var/lib/picket-core
	check "init works again: it starts core" wait_core 60
	# A directory that holds something else.
	new_data_dir picket-core
	as_root touch /var/lib/picket-core/something-else
	as_root systemctl start picket-core.service
	check "init refuses: core finds no instance" wait_unit picket-core.service ExecMainStatus 78
	check "init refuses: exit 78" wait_unit picket-core-init.service ExecMainStatus 78
	sleep 7
	check "init refuses: neither is started again" sh -c "
		systemctl is-failed --quiet picket-core.service && systemctl is-failed --quiet picket-core-init.service &&
		[ \"\$(systemctl show -P NRestarts picket-core-init.service)\" = 0 ]"
}

# Stops core and puts an empty data directory of this owner in place of the one there.
new_data_dir() { # owner
	data_owner=$1
	as_root systemctl stop picket-core.service picket-core-init.service
	as_root systemctl reset-failed picket-core.service picket-core-init.service 2>/dev/null || true
	as_root rm -rf /var/lib/picket-core
	as_root install -d -o "$data_owner" -g "$data_owner" -m 0755 /var/lib/picket-core
}

wait_unit() { # unit, property, the value it takes within 30 s (an extended regular expression)
	waited_unit=$1
	waited_property=$2
	waited_value=$3
	i=0
	while [ "$i" -lt 30 ]; do
		if systemctl show -P "$waited_property" "$waited_unit" | grep -Eqx "$waited_value"; then return 0; fi
		i=$((i + 1))
		sleep 1
	done
	systemctl show "$waited_unit" >&2
	return 1
}

# --- D: edge install -----------------------------------------------------------------------------

edge_tarball() {
	v=$(build_version)
	printf '%s' "$out/edge/picket-edge-$v-$arch.tar.gz"
}

# The units install writes.
EDGE_UNITS="picket-edge-accounts.service picket-edge-helper.service picket-edge.service picket-edge-update.service picket-edge-update.path picket-edge-timesync.path picket-edge-timesync.service picket-edge-names.path picket-edge-names.service"

edge_preflight() {
	for id in 880 881; do
		if getent passwd "$id" >/dev/null || getent group "$id" >/dev/null; then
			say "UID/GID $id is taken: $(getent passwd "$id") $(getent group "$id")"
			return 1
		fi
	done
	for name in picket picket-helper; do
		if getent passwd "$name" >/dev/null || getent group "$name" >/dev/null; then
			say "the account or group $name exists already"
			return 1
		fi
	done
	[ ! -e /data/picket/bin/current ]
}

# The helper's sets and matches (as scripts/helper-kernel-tests.sh loads them), best effort: a
# module built into the kernel, or one already loaded, needs nothing.
helper_modules() {
	as_root modprobe -a ip_set ip_set_hash_ip ip_set_hash_net ip_set_hash_netnet xt_set nf_conntrack 2>/dev/null || true
}

# The release unpacked as root into a new directory under /tmp, as install requires: it copies
# the binaries only from a directory that root owns and nobody else can change, up to `/`
# (sticky /tmp passes). The directory is recorded in $rel_root for the stage's cleanup.
# install refuses a host without UniFi OS's configuration directory, so the disposable host gets
# one.
unpack_release() {
	as_root install -d -m 0755 /data /data/udapi-config /data/udapi-config/ubios-udapi-server
	rel_root=$(as_root mktemp -d)
	as_root chmod 755 "$rel_root"
	as_root tar --no-same-owner -xzf "$(edge_tarball)" -C "$rel_root"
	printf '%s' "$rel_root/picket-edge-$(build_version)-$arch"
}

edge_install() {
	require_disposable
	check_manifest
	work=$(mktemp -d)
	evidence_units="$EDGE_UNITS"
	[ "${PICKET_PACKAGES_EDGE_DNS:-}" != 1 ] || evidence_units="$evidence_units picket-e2-upstream.service picket-e2-controller.service"
	evidence_paths="/data/picket /etc/systemd/system"
	edge_core_pid=""
	trap 'collect_evidence; [ -z "$edge_core_pid" ] || { kill "$edge_core_pid" 2>/dev/null || true; wait "$edge_core_pid" 2>/dev/null || true; };
		[ "${PICKET_PACKAGES_EDGE_DNS:-}" != 1 ] || as_root systemctl stop picket-e2-upstream.service 2>/dev/null || true;
		[ ! -f "$work/core.log" ] || [ ! -d "$out/evidence/$stage" ] || cp "$work/core.log" "$out/evidence/$stage/local-core.log" 2>/dev/null || true;
		rm -rf "$work"; [ -z "${rel_root:-}" ] || as_root rm -rf "$rel_root"' EXIT
	check "UIDs/GIDs 880 and 881 free, no edge installed" edge_preflight
	helper_modules
	v=$(build_version)
	rel_key_kind=$(sed -n 's/^release_key_kind\t//p' "$out/BUILD-INFO.tsv")
	rel_key=$(sed -n 's/^release_key\t//p' "$out/BUILD-INFO.tsv")
	if [ "${PICKET_PACKAGES_REQUIRE_SIGNATURE:-}" = 1 ] || [ "$rel_key_kind" = test-run-only ] || [ -z "$rel_key_kind" ] || [ -f "$(edge_tarball).minisig" ] || [ -n "$rel_key" ]; then
		[ -n "$rel_key" ] || die "missing release_key in $out/BUILD-INFO.tsv (signed release verification required)"
		check "edge release signature verifies ($v, $arch)" verify_edge_signature "$(edge_tarball)" "$v" "$arch" "$rel_key"
	fi
	unpack_release >"$work/rel"
	rel=$(cat "$work/rel")
	host_state > "$out/host-before.txt" || die "can't record the host's state"
	# setup and key may run before the first install, which makes the account their files belong to.
	check "the edge's key is made before the first install" as_root "$rel/picket-edge" key
	check "install" as_root "$rel/picket-edge-update" install
	check "binaries installed as root:picket 0755 and current points to $v" installed_release "$v"
	for b in picket-edge picket-edge-helper picket-edge-update suricata; do
		check "$b matches the installation archive" as_root cmp -s "/data/picket/bin/$v/$b" "$rel/$b"
	done
	check "accounts picket 880 and picket-helper 881" sh -c "
		getent passwd picket | grep -q '^picket:x:880:880:' && getent passwd picket-helper | grep -q '^picket-helper:x:881:881:'"
	check "directories: /data/picket/var 0750 picket, /data/picket/helper 0700 picket-helper, /data/picket/etc 0750 root:picket" sh -c "
		[ \"\$(stat -c '%a %U:%G' /data/picket/var)\" = '750 picket:picket' ] &&
		[ \"\$($SUDO stat -c '%a %U:%G' /data/picket/helper)\" = '700 picket-helper:picket-helper' ] &&
		[ \"\$(stat -c '%a %U:%G' /data/picket/etc)\" = '750 root:picket' ]"
	check "the key made before the install belongs to picket" sh -c "[ -z \"\$($SUDO find /data/picket/var ! -user picket -o ! -group picket)\" ]"
	check "units on disk are what \`units\` prints" units_match
	# shellcheck disable=SC2086 # the unit list
	check "units pass systemd-analyze verify" sh -c "cd /etc/systemd/system && $SUDO systemd-analyze verify --man=no $EDGE_UNITS > '$work/verify' 2>&1; s=\$?; cat '$work/verify' >&2; [ \$s -eq 0 ] && [ ! -s '$work/verify' ]"
	check "helper, edge and update path active" wait_active 60 picket-edge-helper.service picket-edge.service picket-edge-update.path
	check "the running edge has the unit's allocator settings, and glibc may read them" \
		allocator_settings picket-edge.service 4 262144
	check "clock sync request path active" wait_active 10 picket-edge-timesync.path
	check "a clock sync request runs one restart check, and one made within 15 s is dropped" timesync_request
	check "the reader of connection names: its sandbox, a name, faults, off" as_root python3 -I "$root/scripts/package-names-reader.py"
	edge_pid=$(systemctl show -P MainPID picket-edge.service)
	stamp_before=$(edge_stamp)
	check "a second install succeeds" as_root "$rel/picket-edge-update" install
	check "second install: no restart" test "$(systemctl show -P MainPID picket-edge.service)" = "$edge_pid"
	check "second install: binaries and units untouched" test "$(edge_stamp)" = "$stamp_before"
	if [ "${PICKET_PACKAGES_EDGE_DNS:-}" = 1 ]; then
		edge_install_dns
	fi
}

# What installing the edge changes on a host: files, units, accounts, firewall and ipsets. Counters
# are left out, and so is /run/xtables.lock, which iptables may not have made yet.
host_state() {
	as_root sh -c '
		set -e
		find /data /etc/systemd/system -printf "%p %y %m %U:%G %l\n" | sort
		sha256sum /etc/passwd /etc/group /etc/shadow /etc/gshadow
		for family in iptables ip6tables; do
			for table in filter nat mangle; do
				echo "$family $table"
				$family-save -t $table | sed -e "/^#/d" -e "s/ \\[[0-9]*:[0-9]*\\]//"
			done
		done
		echo "ipsets: $(ipset list -n | sort | tr "\n" " ")"
		echo "units: $(systemctl list-units --all --no-legend --plain "picket-edge*")"
		for d in /run/picket /run/picket-helper; do [ ! -e "$d" ] || echo "$d"; done'
}

# The request picket-edge makes (as picket) when a default route comes up with the clock
# unsynchronised starts the root oneshot, which removes it, restarts systemd-timesyncd only if its
# flag is absent, and stays active for 15 s. A second request in that time is dropped.
timesync_request() (
	unit=picket-edge-timesync.service
	request=/run/picket/timesync-restart
	state() { systemctl is-active "$unit" || true; }
	busy() { s=$(state); [ "$s" = activating ] || [ "$s" = deactivating ]; }
	# /run/picket is picket's 0770: only root sees inside.
	present() { as_root test -e "$request"; }
	settle() { # seconds
		limit=$1
		i=0
		while busy && [ "$i" -lt "$limit" ]; do i=$((i + 1)); sleep 1; done
		! busy
	}
	# The edge may have asked at its start (an unsynchronised runner): let that run end.
	settle 30 || return 1
	cursor=$(as_root journalctl -n 0 --show-cursor | sed -n 's/^-- cursor: //p')
	as_root runuser -u picket -- touch "$request" || return 1
	i=0
	while { [ "$(state)" != activating ] || present; } && [ "$i" -lt 10 ]; do i=$((i + 1)); sleep 1; done
	if [ "$(state)" != activating ] || present; then say "the request didn't start $unit"; return 1; fi
	as_root runuser -u picket -- touch "$request" || return 1
	settle 30 || return 1
	[ "$(state)" = inactive ] || { say "$unit ended $(state)"; return 1; }
	systemctl is-active --quiet picket-edge-timesync.path || { say "the path unit stopped"; return 1; }
	! present || { say "the request made within 15 s wasn't dropped"; return 1; }
	as_root journalctl --sync || return 1
	runs=$(as_root journalctl --no-pager -u "$unit" --after-cursor="$cursor" -o cat |
		grep -c -e 'restarting systemd-timesyncd' -e 'leaving systemd-timesyncd alone' || true)
	[ "$runs" = 1 ] || { say "$unit checked the clock $runs times, not once"; return 1; }
)

# The running edge's environment holds the unit's MALLOC_* settings. glibc ignores them without a word
# in a process started in secure mode (AT_SECURE, 23 in the auxiliary vector), which a service given
# capabilities could be, so that has to be off.
allocator_settings() { # unit, arenas, threshold
	alloc_unit=$1
	alloc_arenas=$2
	alloc_threshold=$3
	as_root python3 -I - "$(systemctl show -P MainPID "$alloc_unit")" "$alloc_arenas" "$alloc_threshold" <<-'EOF'
		import struct, sys
		pid, arenas, threshold = sys.argv[1:]
		proc = "/proc/" + pid
		have = open(proc + "/environ", "rb").read().split(b"\0")
		want = (f"MALLOC_ARENA_MAX={arenas}", f"MALLOC_MMAP_THRESHOLD_={threshold}")
		missing = [v for v in want if v.encode() not in have]
		secure = dict(struct.iter_unpack("@LL", open(proc + "/auxv", "rb").read()))[23]
		print("missing:", missing, "AT_SECURE:", secure)
		sys.exit(1 if missing or secure else 0)
	EOF
}

# Check both the initial installation and a streamed update, including the directory.
installed_release() (
	expected_version=$1
	version_dir=/data/picket/bin/$expected_version
	[ "$(readlink /data/picket/bin/current)" = "$expected_version" ] || return 1
	for path in "$version_dir" "$version_dir/picket-edge" "$version_dir/picket-edge-helper" "$version_dir/picket-edge-update" "$version_dir/suricata"; do
		[ "$(as_root stat -c '%a %U:%G' "$path")" = '755 root:picket' ] || return 1
	done
)

# Identity of what install manages: inode and mtime of the binaries and units.
edge_stamp() {
	# shellcheck disable=SC2086 # the unit list
	(cd /etc/systemd/system && stat -c '%n %i %Y' $EDGE_UNITS) 2>/dev/null
	as_root stat -L -c '%n %i %Y' /data/picket/bin/current/picket-edge \
		/data/picket/bin/current/picket-edge-helper /data/picket/bin/current/picket-edge-update \
		/data/picket/bin/current/suricata
}

units_match() {
	as_root /data/picket/bin/current/picket-edge-update units > "$work/units.json"
	python3 - "$work/units.json" <<-'EOF'
		import json, sys
		units = json.load(open(sys.argv[1]))["units"]
		bad = [n for n, text in units.items() if open("/etc/systemd/system/" + n).read() != text]
		print("differ:", bad) if bad else None
		sys.exit(1 if bad or not units else 0)
	EOF
}

# True only when every named unit is active (`systemctl is-active` with multiple
# units exits 0 if any one of them is active).
all_active() { # units...
	[ "$#" -gt 0 ] || return 1
	for active_unit in "$@"; do
		systemctl is-active --quiet "$active_unit" || return 1
	done
}

edge_current_link=/data/picket/bin/current
current_and_active() { # version, units...
	expect_ver=$1
	shift
	[ "$(readlink "$edge_current_link")" = "$expect_ver" ] && all_active "$@"
}

wait_active() { # seconds, units...
	wait_secs=$1
	shift
	[ "$#" -gt 0 ] || return 1
	wait_i=0
	while [ "$wait_i" -lt "$wait_secs" ]; do
		if all_active "$@"; then return 0; fi
		wait_i=$((wait_i + 1))
		sleep 1
	done
	for active_unit in "$@"; do
		printf '%s: %s\n' "$active_unit" "$(systemctl is-active "$active_unit" || true)" >&2
	done
	return 1
}

# --- E1: edge update -----------------------------------------------------------------------------

next_version() { # X.Y.Z -> X.Y.(Z+1)
	echo "$1" | awk -F. '{ printf "%d.%d.%d", $1, $2, $3 + 1 }'
}

# Sign the original binaries under a different version to exercise readiness rollback.
offer() (
	ver=$1
	request=$2
	kind=$3
	files="$out/edge/picket-edge-$v-$arch"
	manifest="$work/manifest.json"
	python3 -I - "$files/manifest.json" "$ver" > "$manifest" <<-'EOF'
		import json, sys
		data = json.load(open(sys.argv[1]))
		data["version"] = sys.argv[2]
		print(json.dumps(data, separators=(",", ":")))
	EOF
	minisign -S -s "$work/test.key" -m "$manifest" -x "$manifest.minisig" \
		-t "picket-edge-manifest $ver $arch" > /dev/null
	if [ "$kind" = bad ]; then printf ' ' >> "$manifest"; fi
	digest=$(b3sum --no-names "$manifest")
	python3 -I - "$manifest" "$digest" "$ver" "$request" > "$work/pending.json" <<-'EOF'
		import json, secrets, sys
		path, digest, version, request = sys.argv[1:]
		print(json.dumps(dict(transfer_id=secrets.randbits(64), version=version, request_id=request, blake3=digest,
		    manifest=open(path).read(), minisig=open(path + ".minisig").read())))
	EOF
	as_root install -d -o picket -g picket -m 0750 /data/picket/var/releases
	as_root install -o picket -g picket -m 0640 "$work/pending.json" /data/picket/var/releases/.pending.json.tmp
	as_root mv /data/picket/var/releases/.pending.json.tmp /data/picket/var/releases/pending.json
	if [ "$kind" = good ]; then
		as_root python3 -I "$root/scripts/package-edge-stream.py" "$files" "$work/pending.json"
	fi
)

# E1 needs the oneshot to finish: it writes the result before removing
# pending.json and the rollback snapshot. E2 checks DNS at result time.
can_use_update_result() {
	[ "$stage" != edge-update ] ||
		[ "$(systemctl is-active picket-edge-update.service || true)" = inactive ]
}

wait_result() ( # request id, seconds -> the result JSON on stdout
	request_id=$1
	wait_secs=$2
	i=0
	while [ "$i" -lt "$wait_secs" ]; do
		r=$(as_root cat /data/picket/bin/update-result.json 2>/dev/null || true)
		if [ -n "$r" ] && [ "$(field "$r" request_id 2>/dev/null || true)" = "$request_id" ] &&
			can_use_update_result; then
			printf '%s' "$r"
			return 0
		fi
		i=$((i + 2))
		sleep 2
	done
	say "update for $request_id did not finish within $wait_secs s"
	return 1
)

field() { # json, key
	printf '%s' "$1" | python3 -c "import json, sys; print(json.load(sys.stdin).get('$2', ''))"
}

expect_result() { # request id, seconds, outcome, stage
	res=$(wait_result "$1" "$2") || return 1
	say "result: $res"
	[ "$(field "$res" outcome)" = "$3" ] && [ "$(field "$res" stage)" = "$4" ]
}

back_on_previous() {
	[ "$(readlink /data/picket/bin/current)" = "$v" ] &&
		wait_active 60 picket-edge-helper.service picket-edge.service &&
		! as_root test -e /data/picket/var/releases/pending.json &&
		! as_root test -e /data/picket/bin/.units-prev
}

fast_e1_readiness() {
	e1_dropin=/run/systemd/system/picket-edge-update.service.d/60-package-ci.conf
	as_root install -d -m 0755 "$(dirname "$e1_dropin")" || return 1
	printf '[Service]\nEnvironment=PICKET_PACKAGE_CI_FAST_READINESS=1\n' | as_root tee "$e1_dropin" >/dev/null || return 1
	as_root systemctl daemon-reload
}

# Has a start of the candidate meet the rollback: the second one, after the first was killed. It
# finds its release through bin/current, as the unit does, and runs it once the updater has pointed
# the link back. The helper's restart comes between the link's change and the edge's restart; 8 s
# leave the candidate time to run. Each stop of the edge records the state.json it left.
meet_the_rollback() { # the candidate's version
	lost=$1
	lost_dropins=yes
	as_root rm -f /run/picket-e1-stops
	as_root install -d -m 0755 /run/systemd/system/picket-edge.service.d /run/systemd/system/picket-edge-helper.service.d || return 1
	as_root tee /run/systemd/system/picket-edge.service.d/60-package-ci.conf >/dev/null <<-EOF || return 1
		[Service]
		TimeoutStartSec=infinity
		ExecStart=
		ExecStart=/bin/sh -c 'r=\$\$(readlink -f /data/picket/bin/current); if [ "\$\$r" = /data/picket/bin/$lost ] && [ "\$\$(wc -l < /run/picket-e1-stops)" -ge 2 ]; then while [ "\$\$(readlink -f /data/picket/bin/current)" = "\$\$r" ]; do sleep 0.2; done; fi; exec "\$\$r/picket-edge" run --config /data/picket/etc/edge.json --data-dir /data/picket/var'
		ExecStopPost=+/bin/sh -c 'echo "\$\$(sha256sum < /data/picket/var/state.json | cut -c1-64) \$\$SERVICE_RESULT" >> /run/picket-e1-stops'
	EOF
	printf '[Service]\nExecStartPre=/bin/sleep 8\n' |
		as_root tee /run/systemd/system/picket-edge-helper.service.d/60-package-ci.conf >/dev/null || return 1
	as_root systemctl daemon-reload
}

kill_the_candidate() { # its version, once it runs
	lost=$1
	kill_i=0
	while [ "$kill_i" -lt 120 ]; do
		kill_pid=$(systemctl show -P MainPID picket-edge.service)
		if [ "$(systemctl is-active picket-edge.service || true)" = active ] &&
			[ "$(as_root readlink "/proc/$kill_pid/exe" || true)" = "/data/picket/bin/$lost/picket-edge" ]; then
			as_root systemctl kill --signal=SIGKILL picket-edge.service
			return
		fi
		kill_i=$((kill_i + 1))
		sleep 0.5
	done
	return 1
}

forget_the_rollback() {
	as_root rm -f /run/systemd/system/picket-edge.service.d/60-package-ci.conf \
		/run/systemd/system/picket-edge-helper.service.d/60-package-ci.conf /run/picket-e1-stops &&
		as_root systemctl daemon-reload
}

# The stops are the previous release's, the killed candidate's and that of the candidate that lost,
# which failed by itself: state.json stayed as the previous release left it.
candidate_wrote_nothing() {
	as_root cat /run/picket-e1-stops > "$work/stops" || return 1
	cat "$work/stops" >&2
	awk 'NR == 1 { left = $1 } NR <= 3 && $1 != left { bad = 1 } NR == 3 { result = $2 } END { exit bad || result != "exit-code" }' "$work/stops"
}

said_after() { # cursor, unit, text
	said_cursor=$1
	said_unit=$2
	said_text=$3
	as_root journalctl --sync || return 1
	as_root journalctl -u "$said_unit" --after-cursor="$said_cursor" --no-pager -o cat | grep -Fq "$said_text"
}

kill_interrupted_updater() {
	pid=$(systemctl show -P MainPID picket-edge-update.service)
	[ -n "$pid" ] && [ "$pid" != 0 ] || {
		say "picket-edge-update.service was not running at kill (MainPID=${pid:-empty})"
		return 1
	}
	as_root test -d /data/picket/bin/.units-prev || {
		say "snapshot /data/picket/bin/.units-prev missing before kill"
		return 1
	}
	as_root systemctl kill --signal=SIGKILL picket-edge-update.service
}

check_interrupted_recovery() { # cursor, version
	as_root journalctl --sync || return 1
	as_root journalctl -u picket-edge-update.service --after-cursor="$1" --no-pager -o cat |
		grep -Fq "recovering from an interrupted update to $2"
}

edge_update() {
	require_disposable
	check_manifest
	[ -e /data/picket/bin/current ] || die "no installed edge: run the edge-install stage first"
	command -v minisign >/dev/null || die "needs minisign (apt-get install minisign)"
	work=$(mktemp -d)
	evidence_units="$EDGE_UNITS"
	evidence_paths="/data/picket"
	trap 'collect_evidence; rm -rf "$work"; [ -z "${rel_root:-}" ] || as_root rm -rf "$rel_root";
		if [ -n "${e1_dropin:-}" ]; then
			as_root rm -f "$e1_dropin"
			as_root systemctl daemon-reload
		fi
		[ -z "${lost_dropins:-}" ] || forget_the_rollback' EXIT
	v=$(build_version)
	unpack_release >"$work/rel"
	rel=$(cat "$work/rel")
	vn=$(next_version "$v")

	# A test key made for this run only, trusted through edge.json (root:picket 0640, which the
	# edge can't write, so the updater takes its release_keys).
	minisign -G -W -p "$work/test.pub" -s "$work/test.key" > /dev/null
	key=$(sed -n 2p "$work/test.pub")
	printf '{"release_keys": ["%s"]}\n' "$key" > "$work/edge.json"
	as_root install -o root -g picket -m 0640 "$work/edge.json" /data/picket/etc/edge.json
	check "install again with edge.json" as_root "$rel/picket-edge-update" install
	edge_pid=$(systemctl show -P MainPID picket-edge.service)

	offer "$vn" e1-bad-signature bad
	check "bad signature: refused at verify" expect_result e1-bad-signature 120 failed verify
	check "bad signature: nothing changed" sh -c "
		[ \"\$(readlink /data/picket/bin/current)\" = '$v' ] && [ \"\$(systemctl show -P MainPID picket-edge.service)\" = '$edge_pid' ]"

	if [ "${PICKET_PACKAGES_FAST_E1:-}" = 1 ]; then
		check "use the package-CI readiness deadline for the deliberate failures" fast_e1_readiness
	fi
	offer "$vn" e1-readiness good
	check "readiness never comes: failed at readiness" expect_result e1-readiness 300 failed readiness
	if [ "${PICKET_PACKAGES_FAST_E1:-}" = 1 ]; then
		check "the updater used the 20-second deadline" sh -c "
			$SUDO journalctl -u picket-edge-update.service -b --no-pager -o cat |
			grep -F \"didn't report ready within 20 s\" >/dev/null"
	fi
	check "readiness failure: rolled back to $v, services active" back_on_previous

	lost_cursor=$(as_root journalctl -b -n 0 --show-cursor | sed -n 's/^-- cursor: //p')
	[ -n "$lost_cursor" ] || die "could not read journal cursor before the lost candidate"
	check "lost candidate: its start will meet the rollback" meet_the_rollback "$vn"
	offer "$vn" e1-lost good
	check "lost candidate: killed once it runs" kill_the_candidate "$vn"
	check "lost candidate: failed at readiness" expect_result e1-lost 400 failed readiness
	check "lost candidate: rolled back to $v, services active" back_on_previous
	check "lost candidate: it stopped by itself" said_after "$lost_cursor" picket-edge.service "$vn is no longer the current release"
	check "lost candidate: it wrote no state" candidate_wrote_nothing
	check "lost candidate: ordinary starts again" forget_the_rollback

	interrupted_cursor=$(as_root journalctl -b -n 0 --show-cursor | sed -n 's/^-- cursor: //p')
	[ -n "$interrupted_cursor" ] || die "could not read journal cursor before interrupted update"
	offer "$vn" e1-interrupted good
	# Kill the run once it has switched bin/current, i.e. while it waits for readiness.
	check "interrupted: the run reaches the switch" sh -c "
		i=0; while [ \$i -lt 120 ]; do [ \"\$(readlink /data/picket/bin/current)\" = '$vn' ] && exit 0; i=\$((i + 1)); sleep 1; done; exit 1"
	check "interrupted: killed active updater holding the snapshot" kill_interrupted_updater
	# The sender has exited. Keep the verified files but require a fresh policy handoff.
	check "interrupted update defers without fresh policy approval" expect_result e1-interrupted 400 failed stage
	check "interrupted update keeps the staged binaries" as_root test -f /data/picket/bin/.incoming/picket-edge
	check "interrupted: a later run recovered from the snapshot" check_interrupted_recovery "$interrupted_cursor" "$vn"
	check "interrupted: recovered to $v, services active" back_on_previous

	# SSD absent: ssd_dir set, its parent not a mount point. Install warns and leaves it alone;
	# the edge keeps running on the data disk.
	printf '{"release_keys": ["%s"], "ssd_dir": "/mnt/picket-ssd/picket"}\n' "$key" > "$work/edge.json"
	as_root install -o root -g picket -m 0640 "$work/edge.json" /data/picket/etc/edge.json
	check "SSD absent: install succeeds and says so" sh -c "
		$SUDO '$rel/picket-edge-update' install > '$work/install-ssd.log' 2>&1 || exit 1
		cat '$work/install-ssd.log' >&2; grep -q 'SSD:' '$work/install-ssd.log'"
	check "SSD absent: no marker written, edge active" sh -c "
		[ ! -e /mnt/picket-ssd/picket/.picket-ssd ] && systemctl is-active --quiet picket-edge.service"
}

# --- D: edge uninstall ---------------------------------------------------------------------------

uninstall_stops() { # reason, then the command
	reason=$1
	shift
	if "$@" > "$work/refused" 2>&1; then say "it went on"; return 1; fi
	cat "$work/refused" >&2
	grep -Fq "$reason" "$work/refused"
}

as_before_install() {
	host_state > "$work/host-after.txt" && diff "$out/host-before.txt" "$work/host-after.txt" >&2
}

# After edge-install and edge-update, which leave an ssd_dir on no drive and, with
# PICKET_PACKAGES_EDGE_DNS, a stored UniFi controller that still runs.
edge_uninstall() {
	require_disposable
	check_manifest
	[ -s "$out/host-before.txt" ] || die "no $out/host-before.txt: run the edge-install stage first"
	work=$(mktemp -d)
	evidence_units="$EDGE_UNITS"
	evidence_paths="/data /etc/systemd/system"
	controller=picket-e2-controller.service
	trap 'collect_evidence; as_root systemctl stop "$controller" 2>/dev/null || true; rm -rf "$work"; [ -z "${rel_root:-}" ] || as_root rm -rf "$rel_root"' EXIT
	bin=/data/picket/bin/current
	check "uninstall stops at an SSD that isn't mounted" uninstall_stops "isn't mounted" as_root "$bin/picket-edge-update" uninstall --yes
	check "and leaves the edge running" all_active picket-edge.service picket-edge-helper.service
	check "the SSD is given up" as_root "$bin/picket-edge" setup --ssd-dir none
	check "a preview succeeds" as_root "$bin/picket-edge-update" uninstall
	check "and leaves the edge running" all_active picket-edge.service picket-edge-helper.service
	if systemctl is-active --quiet "$controller"; then
		as_root systemctl kill --signal=SIGSTOP "$controller"
		check "a controller that doesn't answer stops it" uninstall_stops "were kept" as_root "$bin/picket-edge-update" uninstall --yes
		as_root systemctl kill --signal=SIGCONT "$controller"
		check "the edge is stopped, its data and the helper stay" sh -c "
			! systemctl is-active --quiet picket-edge.service && systemctl is-active --quiet picket-edge-helper.service &&
			$SUDO test -s /data/picket/var/state.json"
		check "clients' DNS skips the redirects meanwhile" sh -c "$SUDO iptables-save -t nat | grep -q -- '-A PREROUTING -j PICKET-DNSBYPASS'"
	fi
	check "uninstall" as_root "$bin/picket-edge-update" uninstall --yes
	check "the host is as it was before the install" as_before_install
	check "iptables' lock file is root's alone again" test "$(stat -c '%a %U:%G' /run/xtables.lock)" = "600 root:root"
	unpack_release > "$work/rel"
	check "a second uninstall, from the unpacked release, succeeds" as_root "$(cat "$work/rel")/picket-edge-update" uninstall --yes
	check "and changes nothing" as_before_install
}

# --- E2: core offline, core rollback --------------------------------------------------------------
#
# An enrolled edge with a policy (#166 comment, #184), on a LAN with one client in a network
# namespace, whose network a UniFi controller (picket-test-edge's) lists: an upstream group with a local resolver
# that answers every name under e2.picket.example.org, so a known allowed name has a fixed answer, and a
# known blocked name in the manual block feed. The answers to both are checked before and after
# each transition. core-offline: core $v and edge $v; the edge loses core, core is stopped and
# updated to $vn; core shows what it last knew; the edge reconnects and keeps its release until
# the operator's update, whose success is the moment readiness must mean filtering. core-rollback:
# core goes back to $v while the edge runs $vn; core offers $v and leaves the newer edge alone.

E2_EDGE=e2-edge
E2_GATEWAY=10.77.0.1
E2_CLIENT=10.77.0.2
# The port every edge answers plain DNS on.
E2_LISTEN=$E2_GATEWAY:5335
E2_CONTROLLER=/run/picket-e2-controller.json
E2_UPSTREAM_PORT=15399
E2_UPSTREAM_LOG=/run/picket-e2-upstream.log
CORE_BASE=https://127.0.0.1:8443

e2() { e2_at "$CORE_BASE" "$@"; }

require_pair() {
	vn=$(sed -n 's/^next_version\t//p' "$out/BUILD-INFO.tsv")
	[ -n "$vn" ] || die "no adjacent release in $out: assemble with PICKET_PACKAGES_PAIR=1"
	v=$(build_version)
}

next_deb() {
	set -- "$out"/next/deb/picket-core_*.deb
	[ -f "$1" ] || die "no next picket-core .deb in $out/next/deb"
	printf '%s' "$1"
}

# Read the actual installation after startup. A bad signature on either architecture
# withdraws both, so this also exercises the keys compiled into core.
registered_releases() {
	expected_version=$1
	as_root python3 -I - "$expected_version" <<-'EOF'
		import json, sqlite3, sys
		with open("/var/lib/picket-core/.picket-core-instance", encoding="utf-8") as marker:
		    if json.load(marker)["confirmed_release"] != sys.argv[1]:
		        sys.exit("core answered before confirming the installed release")
		db = sqlite3.connect("file:/var/lib/picket-core/core.db?mode=ro", uri=True)
		rows = db.execute("SELECT arch FROM edge_releases WHERE version=? ORDER BY arch", (sys.argv[1],))
		if rows.fetchall() != [("aarch64",), ("x86_64",)]:
		    sys.exit("core did not register both packaged releases")
	EOF
}

# Core prints the initial password on stdout. The checks read it from the file.
quiet_init() { "$@" >/dev/null; }

# The local resolver, as a transient unit, so both stages and the edge reach the same one.
e2_upstream() {
	systemctl is-active --quiet picket-e2-upstream.service && return 0
	as_root systemd-run --unit=picket-e2-upstream --collect "$(command -v python3)" -I "$root/scripts/package-transitions.py" \
		upstream "$E2_UPSTREAM_PORT" "$E2_UPSTREAM_LOG" > /dev/null &&
		wait_active 30 picket-e2-upstream.service
}

# The LAN and its controller, whose settings for core go to $E2_CONTROLLER. A transient unit too.
e2_lan() {
	as_root python3 -I "$root/scripts/package-transitions.py" lan "$E2_GATEWAY/24" "$E2_CLIENT/24" &&
		as_root install -m 0755 "$out/test/picket-test-edge" /usr/local/bin/picket-test-edge &&
		as_root systemd-run --unit=picket-e2-controller --collect --property="StandardOutput=file:$E2_CONTROLLER" \
			/usr/local/bin/picket-test-edge controller "$E2_GATEWAY/24" > /dev/null || return 1
	wait_i=0
	while [ "$wait_i" -lt 30 ]; do
		if [ -s "$E2_CONTROLLER" ]; then return 0; fi
		wait_i=$((wait_i + 1))
		sleep 1
	done
	return 1
}

# The known allowed and blocked names, asked at the edge's listener (<when> names the moment).
e2_answers() { # when (DNS only: no core API call, so no core certificate)
	answers_when=$1
	check "$answers_when: a known allowed name is answered" as_root python3 -I "$root/scripts/package-transitions.py" expect "$E2_LISTEN" allowed.e2.picket.example.org allowed
	check "$answers_when: a known blocked name is blocked" as_root python3 -I "$root/scripts/package-transitions.py" expect "$E2_LISTEN" blocked.e2.picket.example.org blocked
}

never_forwarded_blocked() {
	as_root test -r "$E2_UPSTREAM_LOG" || { say "upstream log $E2_UPSTREAM_LOG is missing or unreadable"; return 1; }
	as_root grep -Fqx 'allowed.e2.picket.example.org' "$E2_UPSTREAM_LOG" || { say "upstream log $E2_UPSTREAM_LOG did not record allowed.e2.picket.example.org"; return 1; }
	rc=0
	as_root grep -Fqx 'blocked.e2.picket.example.org' "$E2_UPSTREAM_LOG" || rc=$?
	[ "$rc" -eq 1 ]
}

# The gateway's reader of connection names, all of it: a connection from the LAN to a public address
# goes through the helper's rule, the kernel's copy, Suricata and the edge. One that the firewall drops
# doesn't.
E2_SERVER=93.184.216.34
E2_DROPPED=93.184.216.35
name_rules() { # the number of mangle tables that have the rule
	(as_root iptables-save -t mangle && as_root ip6tables-save -t mangle) | grep -c -- '-A POSTROUTING .*-j PICKET-NAMES' || true
}
e2_forwarding() {
	as_root sysctl -q -w net.ipv4.ip_forward=1 net.netfilter.nf_conntrack_acct=1 &&
		as_root ip -n picket-lan route replace default via "$E2_GATEWAY" &&
		# Nothing leaves this host: a dummy link takes what is sent to both addresses and drops it.
		as_root ip link add picket-wan type dummy &&
		as_root ip link set picket-wan up &&
		as_root ip route add "$E2_SERVER/32" dev picket-wan &&
		as_root ip route add "$E2_DROPPED/32" dev picket-wan &&
		as_root iptables -I FORWARD -d "$E2_SERVER" -j ACCEPT &&
		as_root iptables -I FORWARD -d "$E2_DROPPED" -j DROP
}
e2_reach() { # address
	reach_address=$1
	as_root python3 -I "$root/scripts/package-transitions.py" reach "$E2_CLIENT" "$reach_address" blocked.e2.picket.example.org
}
names_off_soon() {
	off_i=0
	until names_off; do
		off_i=$((off_i + 1))
		[ "$off_i" -lt 30 ] || return 1
		sleep 1
	done
}
names_off() {
	[ "$(name_rules)" = 0 ] && ! pgrep -f '^/data/picket/bin/current/suricata ' >/dev/null &&
		! as_root test -e /run/picket/names.sock && [ "$(systemctl is-active picket-edge-names.path)" = active ]
}

# The edge can't reach core's edge port: new connections and the open session are reset.
cut_rule() { # -I|-D, port
	as_root iptables "$1" OUTPUT -p tcp -d 127.0.0.1 --dport "$2" -j REJECT --reject-with tcp-reset
}
cut_core() { cut_rule -I "$1"; }
restore_core() { while cut_rule -D "$1" 2>/dev/null; do :; done; }

# The updater restarts the helper after the binaries and policy handoff are
# durable, immediately before restarting the edge. Cut access at that boundary.
offline_restart_rule() {
	offline_port=$1
	offline_dropin=/run/systemd/system/picket-edge-helper.service.d/60-package-ci-offline.conf
	as_root install -d -m 0755 "$(dirname "$offline_dropin")" || return 1
	printf '[Service]\nExecStartPre=+%s -I OUTPUT -p tcp -d 127.0.0.1 --dport %s -j REJECT --reject-with tcp-reset\n' \
		"$(command -v iptables)" "$offline_port" | as_root tee "$offline_dropin" >/dev/null || return 1
	as_root systemctl daemon-reload
}

clear_offline_restart() {
	if [ -n "${offline_dropin:-}" ]; then
		as_root rm -f "$offline_dropin" || return 1
		as_root systemctl daemon-reload || return 1
		offline_dropin=""
	fi
}

core_offline() {
	require_disposable
	check_manifest
	require_pair
	work=$(mktemp -d)
	evidence_units="picket-core.service $EDGE_UNITS picket-e2-upstream.service picket-e2-controller.service"
	evidence_paths="/var/lib/picket-core /usr/share/picket-core /data/picket"
	edge_port=""
	# collect_evidence first: it reads the stage's exit status from $?, which any command before
	# it would replace.
	trap 'collect_evidence; clear_offline_restart; [ -z "$edge_port" ] || restore_core "$edge_port"; rm -rf "$work"; [ -z "${rel_root:-}" ] || as_root rm -rf "$rel_root"' EXIT
	check "no core installed yet" sh -c "! dpkg -s picket-core >/dev/null 2>&1"
	check "UIDs/GIDs 880 and 881 free, no edge installed" edge_preflight
	check "a local resolver for e2.picket.example.org on 127.0.0.1:$E2_UPSTREAM_PORT" e2_upstream
	check "a LAN with one client, and a UniFi controller that lists it" e2_lan

	check "install core $v" apt_deb install "$(deb_file)"
	check "core $v answers" wait_core 90
	check "core $v registered both packaged architectures" registered_releases "$v"
	check "sign in" sign_in "$CORE_BASE" /var/lib/picket-core/initial-password
	edge_port=$(e2 edge-port) || die "core's edge port"
	core_key=$(as_root /usr/bin/picket-core identity --data-dir /var/lib/picket-core) || die "core's identity"

	# The edge release of this version, installed as D does, pointed at this core (edge.md §2).
	helper_modules
	unpack_release > "$work/rel"
	rel=$(cat "$work/rel")
	check "install edge $v" as_root "$rel/picket-edge-update" install
	printf '{"core_url": "https://127.0.0.1:%s", "core_key": "%s"}\n' "$edge_port" "$core_key" > "$work/edge.json"
	as_root install -o root -g picket -m 0640 "$work/edge.json" /data/picket/etc/edge.json
	as_root systemctl restart picket-edge.service
	e2 enroll "$E2_EDGE" > "$work/edge-id" || die "the edge's key never showed up as pending"
	record "the edge's key is pending at core; approved as $E2_EDGE" pass
	edge=$(cat "$work/edge-id")
	check "policy: local resolver group, blocked.e2.picket.example.org in manual block, automatic updates off" \
		e2 policy "$edge" "$E2_UPSTREAM_PORT" "$E2_CONTROLLER"
	check "the edge runs core's config and bundles" e2 wait-applied "$edge" 300
	# Core reports the rollout applied before the edge has necessarily bound a DNS listener;
	# ready_version is written only once one is bound.
	check "readiness: state.json reports ready_version $v" wait_edge_ready /data/picket/var/state.json "$v" 60
	e2_answers "core $v, edge $v"
	check "core $v, edge $v: the same release" e2 versions "$edge" "$v" "$v" same none
	check "names of connections: off, there is no rule, process or socket" names_off
	check "the LAN's client has a way out" e2_forwarding
	check "names of connections: switched on, the reader works" e2 read-names "$edge" on
	check "names of connections: its rule is there for IPv4 and IPv6" test "$(name_rules)" = 2
	check "a client tries a blocked name at an address the firewall drops" e2_reach "$E2_DROPPED"
	check "a client connects to a blocked name by address" e2_reach "$E2_SERVER"
	check "names of connections: the edge has judged the second as blocked, and never saw the first" \
		e2 wait-recent "$edge" 1

	# The edge loses core, which is then stopped and updated.
	cut_core "$edge_port"
	check "the edge cut off: core shows it offline" e2 wait-online "$edge" no 180
	e2_answers "edge offline"
	as_root systemctl stop picket-core.service
	e2_answers "edge offline, core stopped"
	check "core updated to $vn while the edge is offline" apt_deb install "$(next_deb)"
	check "core $vn answers" wait_core 90
	check "core $vn registered both packaged architectures" registered_releases "$vn"
	check "sign in to core $vn" sign_in "$CORE_BASE" /var/lib/picket-core/initial-password
	check "edge offline: core $vn shows the edge's last reported release $v, update to $vn" \
		e2 versions "$edge" "$vn" "$v" edge_older update
	e2_answers "edge offline, core $vn"

	# Back: the edge keeps its release and policy until the operator's update.
	restore_core "$edge_port"
	check "reconnected: the edge is online on $v" e2 wait-running "$edge" "$v" 180
	check "reconnected: the edge runs core $vn's config" e2 wait-applied "$edge" 300
	check "reconnected: the edge still runs $v; core offers $vn for the operator to update" sh -c "
		[ \"\$(readlink /data/picket/bin/current)\" = '$v' ] && ! $SUDO test -e /data/picket/var/releases/pending.json"
	check "reconnected: release state edge_older, next update" e2 versions "$edge" "$vn" "$v" edge_older update
	e2_answers "reconnected, before the update"

	check "cut access to core on the helper restart" offline_restart_rule "$edge_port"
	req=$(e2 update "$edge") || die "the operator's update request"
	check "the operator's update to $vn: success" expect_result "$req" 400 ok ""
	# At the moment the updater reports success, not after the edge settles.
	check "edge is still cut off from core at success" cut_rule -C "$edge_port"
	e2_answers "at the update's success with core unreachable"
	check "remove the restart rule" clear_offline_restart
	restore_core "$edge_port"
	check "updated: bin/current -> $vn, services active" \
		current_and_active "$vn" picket-edge-helper.service picket-edge.service
	check "streamed release installed as root:picket 0755" installed_release "$vn"
	check "updated: the edge reports $vn" e2 wait-running "$edge" "$vn" 180
	check "updated: release state same" e2 versions "$edge" "$vn" "$vn" same none
	e2_answers "core $vn, edge $vn"
	check "updated: the reader works again" e2 read-names "$edge" on
	check "updated: a client connects to a blocked name by address" e2_reach "$E2_SERVER"
	check "updated: the edge has judged it as blocked" e2 wait-recent "$edge" 1
	check "names of connections: switched off" e2 read-names "$edge" off
	check "names of connections: off, nothing is left" names_off_soon
	check "the local resolver was never asked the blocked name" never_forwarded_blocked
}

core_rollback() {
	require_disposable
	check_manifest
	require_pair
	work=$(mktemp -d)
	evidence_units="picket-core.service $EDGE_UNITS picket-e2-upstream.service picket-e2-controller.service"
	evidence_paths="/var/lib/picket-core /usr/share/picket-core /data/picket"
	trap 'collect_evidence; rm -rf "$work"' EXIT
	check "after core-offline: core $vn installed, edge on $vn" sh -c "
		[ \"\$(dpkg-query -W -f '\${source:Upstream-Version}' picket-core 2>/dev/null)\" = '$vn' ] && [ \"\$(readlink /data/picket/bin/current)\" = '$vn' ]"
	check "the local resolver is running" e2_upstream
	check "core $vn answers" wait_core 90
	check "core $vn registered both packaged architectures" registered_releases "$vn"
	check "sign in" sign_in "$CORE_BASE" /var/lib/picket-core/initial-password
	edge=$(e2 edge-id "$E2_EDGE") || die "no edge $E2_EDGE: run core-offline first"
	check "before: the edge online on $vn" e2 wait-running "$edge" "$vn" 120
	check "before: release state same" e2 versions "$edge" "$vn" "$vn" same none
	e2_answers "core $vn, edge $vn"
	edge_pid=$(systemctl show -P MainPID picket-edge.service)
	result_before=$(as_root sha256sum /data/picket/bin/update-result.json | cut -d' ' -f1)

	check "core rolled back to $v (the edge runs $vn)" apt_deb install --allow-downgrades "$(deb_file)"
	check "core $v answers" wait_core 90
	check "core $v restored both packaged architectures" registered_releases "$v"
	check "sign in to core $v" sign_in "$CORE_BASE" /var/lib/picket-core/initial-password
	check "rolled back: the edge reconnects on $vn" e2 wait-running "$edge" "$vn" 180
	check "rolled back: the edge runs core $v's config" e2 wait-applied "$edge" 300
	check "rolled back: core $v offers $v; the edge's $vn is newer, a downgrade only on request" \
		e2 versions "$edge" "$v" "$vn" edge_newer downgrade
	check "rolled back: an ordinary update is refused as a downgrade" e2 update-refused "$edge"
	check "rolled back: the edge was neither reinstalled nor restarted" sh -c "
		[ \"\$(readlink /data/picket/bin/current)\" = '$vn' ] &&
		[ \"\$(systemctl show -P MainPID picket-edge.service)\" = '$edge_pid' ] &&
		[ \"\$($SUDO sha256sum /data/picket/bin/update-result.json | cut -d' ' -f1)\" = '$result_before' ] &&
		! $SUDO test -e /data/picket/var/releases/pending.json"
	e2_answers "core $v, edge $vn"
	check "the local resolver was never asked the blocked name" never_forwarded_blocked
}

# --- Shared release & readiness helpers -----------------------------------------------------------

# Verifies <tarball>.minisig against <pubkey> and checks the trusted comment names <version> <arch>.
verify_edge_signature() { # tarball, version, arch, pubkey
	command -v minisign >/dev/null || { say "minisign not installed"; return 1; }
	sig_pub=$(mktemp)
	sig_out=$(mktemp)
	printf 'untrusted comment: picket release key\n%s\n' "$4" > "$sig_pub"
	if minisign -V -p "$sig_pub" -m "$1" -x "$1.minisig" > "$sig_out" 2>&1 &&
		grep -Fqx "Trusted comment: picket-edge $2 $3" "$sig_out"; then
		rm -f "$sig_pub" "$sig_out"
		return 0
	fi
	cat "$sig_out" >&2
	rm -f "$sig_pub" "$sig_out"
	return 1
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

# Waits until <state.json> reports ready_version == <version>.
wait_edge_ready() { # state_json_path, version, seconds
	i=0
	while [ "$i" -lt "$3" ]; do
		got=$(as_root python3 -c '
import json, sys
try:
    print(json.load(open(sys.argv[1])).get("ready_version") or "")
except Exception:
    pass
' "$1" 2>/dev/null || true)
		if [ "$got" = "$2" ]; then
			return 0
		fi
		i=$((i + 1))
		sleep 1
	done
	say "ready_version in $1 did not become $2 within $3 s (last: ${got:-none})"
	return 1
}

# Called from edge_install when PICKET_PACKAGES_EDGE_DNS=1: starts an ephemeral local core and stub
# upstream resolver, enrolls the installed edge, pushes the test policy, checks state.json readiness
# plus known allowed and blocked answers, then cleans up so edge-update can run afterwards.
edge_install_dns() {
	if [ -x "$out/core/picket-core" ]; then
		core_bin="$out/core/picket-core"
	else
		deb=$(deb_file)
		mkdir -p "$work/core-root"
		dpkg-deb -x "$deb" "$work/core-root"
		core_bin="$work/core-root/usr/bin/picket-core"
	fi
	as_root rm -f "$E2_UPSTREAM_LOG"
	check "a local resolver for e2.picket.example.org on 127.0.0.1:$E2_UPSTREAM_PORT" e2_upstream
	check "a LAN with one client, and a UniFi controller that lists it" e2_lan
	ports=$(free_core_ports) || die "select Core ports"
	read -r core_web_port core_download_port core_edge_port <<EOF
$ports
EOF
	check "local core init for edge DNS check" quiet_init "$core_bin" init --data-dir "$work/core-data" \
		--web-port "$core_web_port" --downloads-port "$core_download_port" --edge-port "$core_edge_port"
	"$core_bin" run --data-dir "$work/core-data" > "$work/core.log" 2>&1 &
	edge_core_pid=$!
	core_data="$work/core-data"
	local_core_base="https://127.0.0.1:$core_web_port"
	check "local core answers on its web port" wait_http "$local_core_base/" 60
	check "sign in to local core" sign_in "$local_core_base" "$work/core-data/initial-password"
	core_key=$("$core_bin" identity --data-dir "$work/core-data") || die "local core identity"

	printf '{"core_url": "https://127.0.0.1:%s", "core_key": "%s"}\n' "$core_edge_port" "$core_key" > "$work/edge-dns.json"
	as_root install -o root -g picket -m 0640 "$work/edge-dns.json" /data/picket/etc/edge.json
	as_root systemctl restart picket-edge.service
	edge=$(e2_at "$local_core_base" enroll "$E2_EDGE") ||
		die "the edge's key never showed up as pending"
	record "edge enrolled at local core" pass
	check "policy: local resolver, blocked.e2.picket.example.org blocked" \
		e2_at "$local_core_base" policy "$edge" "$E2_UPSTREAM_PORT" "$E2_CONTROLLER"
	check "edge runs core's config and bundles" \
		e2_at "$local_core_base" wait-applied "$edge" 300
	check "readiness: state.json reports ready_version $v" wait_edge_ready /data/picket/var/state.json "$v" 60
	check "known allowed name is answered" as_root python3 -I "$root/scripts/package-transitions.py" expect "$E2_LISTEN" allowed.e2.picket.example.org allowed
	check "known blocked name is blocked" as_root python3 -I "$root/scripts/package-transitions.py" expect "$E2_LISTEN" blocked.e2.picket.example.org blocked
	check "blocked name was never forwarded upstream" never_forwarded_blocked

	kill "$edge_core_pid" 2>/dev/null || true
	wait "$edge_core_pid" 2>/dev/null || true
	edge_core_pid=""
	# The controller stays for edge-uninstall.
	as_root systemctl stop picket-e2-upstream.service 2>/dev/null || true
	as_root rm -f "$E2_UPSTREAM_LOG" /data/picket/etc/edge.json
}

# --- A (edge / arm64): assemble-edge --------------------------------------------------------------
#
# Builds and signs the host-architecture edge release tarball with a throwaway run-only key (never
# a release build), verifies the ELF arch, glibc floor and NEEDED allowlist, and builds the UI and
# picket-core .deb in a separate cargo invocation (without unifying core's features into the edge
# binaries) so edge-install DNS checks and core-reboot run against the workflow-built packages.

assemble_edge() {
	cd "$root"
	dirty=no
	if [ -n "$(git status --porcelain)" ]; then
		[ "${PICKET_PACKAGES_ALLOW_DIRTY:-}" = 1 ] || die "uncommitted changes: commit them, or set PICKET_PACKAGES_ALLOW_DIRTY=1"
		dirty=yes
	fi
	v=$(version)
	check_safe_out_dir
	[ "$(release_key_kind)" = none ] || die "assemble-edge builds test binaries that trust only a key made for the run: unset PICKET_RELEASE_PUB and PICKET_RELEASE_PUB_FILE"
	! release_build || die "assemble-edge builds test binaries, not a release: unset PICKET_REQUIRE_RELEASE_KEYS"
	command -v minisign >/dev/null || die "assemble-edge needs minisign (apt-get install minisign)"
	rm -rf "$out"
	mkdir -p "$out/deb" "$out/edge" "$out/edge-dbgsym" "$out/unifi-guard" "$out/unifi-guard-dbgsym" "$out/extension" "$out/ui"
	export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
	tdir=$CARGO_TARGET_DIR/release
	epoch=$(git log -1 --format=%ct)
	keydir=$(mktemp -d)
	trap 'rm -rf "$keydir"; write_summary' EXIT
	minisign -G -W -p "$keydir/release.pub" -s "$keydir/release.key" > /dev/null
	PICKET_RELEASE_PUB=$(sed -n 2p "$keydir/release.pub")
	export PICKET_RELEASE_PUB
	unset PICKET_RELEASE_PUB_FILE
	check "UI built (ui/dist)" sh -c 'cd ui && ../scripts/npm-ci.sh && npm run build'
	check "browser extension packaged" package_browser_extension "$v"
	# One cargo invocation per binary so feature unification never compiles core's features into
	# the edge binaries or picket-edge's `envelope`/unicode features into picket-edge-helper. Core
	# (with embedded UI) and its .deb are for the DNS and reboot checks.
	check "picket-core built ($arch, release, UI embedded)" cargo_release_build -p picket-core
	check "edge and test edge built ($arch, release)" build_edge
	[ "${PICKET_PACKAGES_PGO:-}" != 1 ] || check "core built again with a profile" build_core_pgo
	check "core .deb built ($arch)" cargo deb -p picket-core --no-build --locked -o "$out/deb/"
	check "edge helper built ($arch, release)" cargo_release_build -p picket-edge-helper
	check "edge updater built ($arch, release)" cargo_release_build -p picket-edge-update --features picket-edge-update/package-ci
	check "edge binaries ($arch): ELF, glibc <= 2.41, NEEDED allowlist" check_edge_elf "$tdir" "$arch"
	edge_arches="x86_64 aarch64"
	# shellcheck disable=SC2086 # the list of architectures
	check "Suricata built for the gateway's reader of names" build_suricata $edge_arches
	edge_release "$v" "$out/edge"
	install -D -m 0755 "$tdir/picket-test-edge" "$out/test/picket-test-edge"
	record "edge release tarball (picket-edge-$v-$arch.tar.gz)" pass
	edge_symbols "$v"
	check "edge release is stripped; its code and debug symbols are the build's" edge_symbols_match "$v"
	package_unifi_guard "$v"
	verify_unifi_guard_contents "$v"
	check "edge release $v ($arch) signed with the run's key" sign_release "$v" "$out/edge"
	check "guard release $v (aarch64) signed with the run's key" sign_guard_release "$v" "$out/edge"
	check "build and sign the other architecture" cross_releases "$v"
	check "bundle both signed releases in core $v" bundle_releases "$v" "$(deb_file)" "$out/edge"
	cp browser-extension/dist/*.zip browser-extension/dist/*.xpi browser-extension/dist/*.sha256 "$out/extension/"
	check "core .deb ($arch) bundles unsigned Firefox .xpi and Brave .zip matching build outputs" \
		verify_deb_browser_extensions "$(deb_file)" "$v" "$out/extension"
	check "edge release $v ($arch) signature verifies" verify_edge_signature "$out/edge/picket-edge-$v-$arch.tar.gz" "$v" "$arch" "$PICKET_RELEASE_PUB"
	rm -rf "$keydir"
	cp -R ui/dist "$out/ui/dist"
	{
		printf 'commit\t%s\n' "$(git rev-parse HEAD)"
		printf 'uncommitted_changes\t%s\n' "$dirty"
		printf 'version\t%s\n' "$v"
		printf 'arch\t%s\n' "$arch"
		printf 'release_key_kind\ttest-run-only\n'
		printf 'release_key\t%s\n' "$PICKET_RELEASE_PUB"
		printf 'core_pgo\t%s\n' "$([ "${PICKET_PACKAGES_PGO:-}" = 1 ] && echo yes || echo no)"
		for a in $edge_arches; do
			printf 'edge_pgo_%s\t%s\n' "$a" "$(edge_pgo "$a" && echo yes || echo no)"
		done
		printf 'rustc\t%s\n' "$(rustc -V)"
		printf 'cargo_deb\t%s\n' "$(cargo deb --version 2>/dev/null | head -n 1)"
		printf 'node\t%s\n' "$(node -v)"
		printf 'built_at\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	} > "$out/BUILD-INFO.tsv"
	(cd "$out" && find deb edge edge-dbgsym test unifi-guard unifi-guard-dbgsym extension ui -type f | LC_ALL=C sort | xargs sha256sum) > "$out/MANIFEST.sha256"
	record "manifest of SHA-256s (MANIFEST.sha256)" pass
	say "edge and core artifacts ($arch) of $(git rev-parse --short HEAD) in $out"
}

# --- C reboot: real reboot in a booted Debian 13 (trixie) systemd-nspawn container ----------------
#
# Boots a minimal Debian 13 (trixie) userspace from https://deb.debian.org/debian via
# systemd-nspawn --boot on the host's kernel (on CI, Ubuntu's kernel — keep the shared host kernel
# in mind when interpreting DNS and netfilter results). Stage B's static glibc floor check
# (`libc6 <= 2.41`) and this runtime check answer different questions: B verifies binary symbol
# ceilings at package time, while core-reboot exercises real Debian 13 userspace (`adduser`,
# systemd 257, `systemd-sysusers`, `RequiresMountsFor`) across a reboot.
#
# Installs and initializes picket-core and an enrolled picket-edge on Boot 1, powers off cleanly,
# moves /var/lib/picket-core and /data/picket/var onto a separate ext4 filesystem mounted only by
# static .mount units (triggered solely by RequiresMountsFor= after a deliberate 2-second delay),
# removes picket and picket-helper from /etc/{passwd,shadow,group,gshadow}, and performs Boot 2.
# Verifies host-to-guest diagnostic paths (`systemctl -M`, `systemd-run -M`, `journalctl --directory`),
# boot ordering, RequiresMountsFor, picket-edge-accounts recreation, permissions, core API/UI serving,
# and edge DNS filtering after the real reboot.

guest_run() {
	as_root systemd-run -M "$machine" --wait --pipe --collect --quiet "$@"
}

# core-curl.sh in the guest reads core's LAN CA root and web certificate from
# /var/lib/picket-core/lanca itself (#55); /root/picket-check/e2 runs package-transitions.py with
# them.
guest_curl=/root/picket-check/core-curl.sh

guest_wait_core() { # seconds
	i=0
	while [ "$i" -lt "$1" ]; do
		if as_root systemctl -M "$machine" is-active --quiet picket-core.service &&
			guest_run "$guest_curl" -s -o /dev/null --max-time 5 https://127.0.0.1:8443/ 2>/dev/null; then
			return 0
		fi
		i=$((i + 1))
		sleep 1
	done
	# The last try says why.
	as_root systemctl -M "$machine" is-active --quiet picket-core.service &&
		guest_run "$guest_curl" -sS -o /dev/null --max-time 5 https://127.0.0.1:8443/
}

guest_sign_in() {
	# shellcheck disable=SC2016 # expanded inside the guest shell
	guest_run /bin/sh -c '
		set -eu
		umask 077
		head -n 1 /var/lib/picket-core/initial-password |
			python3 -c "import json, sys; print(json.dumps({\"user\": \"admin\", \"password\": sys.stdin.read().strip()}))" > /run/picket-sign-in.json
		/root/picket-check/core-curl.sh -sSf --max-time 20 -c /run/picket-cookies -H "X-Picket-UI: 1" -H "Content-Type: application/json" \
			--data-binary @/run/picket-sign-in.json -o /dev/null https://127.0.0.1:8443/api/ui/v1/session
		rm -f /run/picket-sign-in.json
		umask 022
		grep -q "picket-session" /run/picket-cookies &&
			[ "$(/root/picket-check/core-curl.sh -sS -b /run/picket-cookies -o /dev/null -w "%{http_code}" https://127.0.0.1:8443/api/ui/v1/session)" = 200 ]
	'
}

guest_wait_edge_ready() { # version, seconds
	i=0
	while [ "$i" -lt "$2" ]; do
		got=$(guest_run python3 -c '
import json
try:
    print(json.load(open("/data/picket/var/state.json")).get("ready_version") or "")
except Exception:
    pass
' 2>/dev/null || true)
		if [ "$got" = "$1" ]; then
			return 0
		fi
		i=$((i + 1))
		sleep 1
	done
	say "guest ready_version did not become $1 within $2 s (last: ${got:-none})"
	return 1
}

boot_reboot_guest() { # boot_number
	console_log="$work/console-boot$1.log"
	as_root systemctl reset-failed "$guest_unit.service" 2>/dev/null || true
	as_root systemd-run --unit="$guest_unit" \
		--property=Delegate=yes --property=TasksMax=infinity --property=KillMode=mixed \
		--property=StandardInput=null \
		--property="StandardOutput=file:$console_log" --property="StandardError=file:$console_log" \
		systemd-nspawn --boot --directory="$rootfs" --machine="$machine" \
		--private-network --capability=CAP_NET_ADMIN,CAP_NET_RAW \
		--bind="$state_mnt:/srv/picket-state" --console=pipe --keep-unit > /dev/null
	i=0
	while [ "$i" -lt 90 ]; do
		st=$(as_root systemctl -M "$machine" is-system-running 2>/dev/null || true)
		case "$st" in
		running | degraded)
			say "guest boot $1 reached state: $st (${i}s)"
			return 0
			;;
		*) ;;
		esac
		if ! as_root systemctl is-active --quiet "$guest_unit.service"; then
			say "guest boot $1 unit exited early; console log:"
			cat "$console_log" >&2 || true
			return 1
		fi
		i=$((i + 1))
		sleep 1
	done
	say "guest boot $1 timed out waiting for systemd"
	return 1
}

poweroff_reboot_guest() {
	# Ask the host to signal guest init. The guest can stop its own D-Bus
	# before systemctl -M receives the poweroff reply.
	as_root machinectl poweroff "$machine" || return 1
	i=0
	while [ "$i" -lt 60 ]; do
		if ! as_root systemctl is-active --quiet "$guest_unit.service"; then
			break
		fi
		i=$((i + 1))
		sleep 1
	done
	if as_root systemctl is-active --quiet "$guest_unit.service"; then
		say "guest did not power off within 60 s"
		return 1
	fi
	unit_result=$(as_root systemctl show -P Result "$guest_unit.service" 2>/dev/null || true)
	if [ "$unit_result" != success ]; then
		say "guest exited with Result=${unit_result:-unknown} instead of success"
		return 1
	fi
	i=0
	while [ "$i" -lt 30 ]; do
		if ! as_root machinectl show "$machine" >/dev/null 2>&1; then
			break
		fi
		i=$((i + 1))
		sleep 1
	done
	if as_root machinectl show "$machine" >/dev/null 2>&1; then
		say "guest machine $machine remained registered after poweroff"
		return 1
	fi
	as_root systemctl reset-failed "$guest_unit.service" 2>/dev/null || true
}

# shellcheck disable=SC2329 # run by the EXIT trap
collect_reboot_evidence() {
	status=${1:-$?}
	write_summary || true
	[ "$status" -ne 0 ] || return 0
	ev="$out/evidence/$stage"
	mkdir -p "$ev" || {
		say "warning: could not create evidence directory $ev"
		return 1
	}
	for f in "$work/mmdebstrap.log" "$work/console-boot1.log" "$work/console-boot2.log"; do
		[ ! -f "$f" ] || cp "$f" "$ev/$(basename "$f")" 2>/dev/null || true
	done
	as_root systemctl status --no-pager --full "$guest_unit.service" > "$ev/host-guest-unit.txt" 2>&1 || true
	if [ -d "$rootfs/var/log/journal" ]; then
		as_root journalctl --directory="$rootfs/var/log/journal" --list-boots --no-pager > "$ev/journal-boots.txt" 2>&1 || true
		as_root journalctl --directory="$rootfs/var/log/journal" --no-pager -b 0 > "$ev/journal-boot-current.txt" 2>&1 || true
		as_root journalctl --directory="$rootfs/var/log/journal" --no-pager -b -1 > "$ev/journal-boot-prev.txt" 2>&1 || true
	fi
	if as_root machinectl show "$machine" >/dev/null 2>&1; then
		as_root systemctl -M "$machine" --failed --no-pager > "$ev/guest-failed.txt" 2>&1 || true
		for u in "$core_mount_unit" "$edge_mount_unit" picket-core-init.service picket-core.service \
			picket-edge-accounts.service picket-edge-helper.service picket-edge.service \
			picket-edge-update.path picket-edge-update.service picket-edge-timesync.path picket-edge-timesync.service picket-edge-names.path picket-edge-names.service test-mount-delay.service test-e2-upstream.service test-e2-lan.service test-e2-controller.service; do
			safe=$(printf '%s' "$u" | tr '\\/' '__')
			as_root systemctl -M "$machine" status --no-pager --full "$u" > "$ev/status-$safe.txt" 2>&1 || true
			as_root systemctl -M "$machine" show "$u" > "$ev/show-$safe.txt" 2>&1 || true
		done
		guest_run findmnt > "$ev/guest-findmnt.txt" 2>&1 || true
		# shellcheck disable=SC2016 # expanded inside the guest shell
		guest_run /bin/sh -c 'for p in /var/lib/picket-core /data/picket /etc/systemd/system; do echo "=== $p ==="; ls -laR "$p" 2>&1 || true; done' > "$ev/guest-files.txt" 2>&1 || true
		guest_run /bin/sh -c 'grep -E "^picket" /etc/passwd /etc/group 2>&1 || true' > "$ev/guest-accounts.txt" 2>&1 || true
	else
		as_root ls -laR "$state_mnt" "$rootfs/var/lib/picket-core" "$rootfs/data/picket" > "$ev/rootfs-files.txt" 2>&1 || true
	fi
	as_root chown -R "$(id -u):$(id -g)" "$ev" 2>/dev/null || true
	say "evidence in $ev"
}

# shellcheck disable=SC2329 # run by the EXIT trap
cleanup_reboot_guest() {
	as_root systemctl stop "$guest_unit.service" 2>/dev/null || true
	as_root machinectl terminate "$machine" 2>/dev/null || true
	as_root systemctl reset-failed "$guest_unit.service" 2>/dev/null || true
	if [ -n "${state_mnt:-}" ] && mountpoint -q "$state_mnt" 2>/dev/null && ! as_root umount "$state_mnt" 2>/dev/null; then
		say "warning: $state_mnt is still mounted; keeping $work for inspection"
	else
		as_root rm -rf --one-file-system "$work" 2>/dev/null || true
	fi
}

prepare_reboot_rootfs() {
	bs_start=$(date +%s)
	reboot_bootstrap_attempts=0
	bs_ok=0
	for delay in 0 5 15; do
		if [ "$delay" -gt 0 ]; then
			say "Debian 13 (trixie) bootstrap attempt $reboot_bootstrap_attempts failed; retrying in ${delay}s"
			sleep "$delay"
		fi
		reboot_bootstrap_attempts=$((reboot_bootstrap_attempts + 1))
		as_root rm -rf --one-file-system "$rootfs" || return 1
		# Noble's debian-archive-keyring (2023.4ubuntu1) predates trixie's own keys; verification
		# passes because Debian also signs trixie with the bookworm key. When that stops, mmdebstrap
		# fails to verify the Release file and the bootstrap fails closed: install a newer keyring.
		# It takes 13 to 76 s; the limit is for a mirror that sends slowly.
		if as_root env DEBIAN_FRONTEND=noninteractive setsid -w timeout --kill-after=30s 5m mmdebstrap --variant=minbase --components=main \
			--keyring=/usr/share/keyrings/debian-archive-keyring.gpg \
			--include=apt,systemd,systemd-sysv,dbus,adduser,ca-certificates,curl,openssl,python3,iproute2,iptables,ipset,util-linux,mount \
			trixie "$rootfs" https://deb.debian.org/debian < /dev/null > "$work/mmdebstrap.log" 2>&1; then
			bs_ok=1
			break
		fi
		tail -n 30 "$work/mmdebstrap.log" >&2 || true
	done
	reboot_bootstrap_secs=$(( $(date +%s) - bs_start ))
	[ "$bs_ok" -eq 1 ] || return 1
	as_root install -d -m 0755 "$rootfs/var/log/journal" "$rootfs/etc/systemd/journald.conf.d" \
		"$rootfs/etc/systemd/system/multi-user.target.wants" "$rootfs/srv/picket-state" || return 1
	as_root install -d -m 0700 "$rootfs/root" || return 1
	as_root install -d -m 0755 "$rootfs/root/picket-check" "$rootfs/root/picket-check/edge-rel" || return 1
	printf '[Journal]\nStorage=persistent\n' | as_root tee "$rootfs/etc/systemd/journald.conf.d/10-persistent.conf" >/dev/null || return 1
	as_root install -m 0644 "$deb" "$rootfs/root/picket-check/picket-core.deb" || return 1
	as_root tar --no-same-owner -xzf "$(edge_tarball)" -C "$rootfs/root/picket-check/edge-rel" || return 1
	as_root chmod -R go-w "$rootfs/root/picket-check/edge-rel" || return 1
	as_root install -m 0755 "$out/test/picket-test-edge" "$rootfs/root/picket-check/picket-test-edge" || return 1
	# install refuses a host without UniFi OS's configuration directory.
	as_root install -d -m 0755 "$rootfs/data" "$rootfs/data/udapi-config" "$rootfs/data/udapi-config/ubios-udapi-server" || return 1
	# The container can't ask the kernel whether the clock is synchronised, and an edge that doesn't
	# know refuses DNS.
	printf 'd /run/systemd/timesync\nf /run/systemd/timesync/synchronized\n' |
		as_root tee "$rootfs/etc/tmpfiles.d/test-clock.conf" >/dev/null || return 1
	as_root cp -R "$out/ui/dist" "$rootfs/root/picket-check/ui-dist" || return 1
	as_root cp -R "$out/extension" "$rootfs/root/picket-check/extension" || return 1
	verify_installed_browser_extension_files_py | as_root tee "$rootfs/root/picket-check/verify-installed-browser-extensions.py" >/dev/null || return 1
	verify_served_browser_extensions_py | as_root tee "$rootfs/root/picket-check/verify-browser-extensions.py" >/dev/null || return 1
	as_root chmod 0755 "$rootfs/root/picket-check/verify-installed-browser-extensions.py" "$rootfs/root/picket-check/verify-browser-extensions.py" || return 1
	as_root install -m 0755 "$root/scripts/package-transitions.py" "$rootfs/root/picket-check/package-transitions.py" || return 1
	as_root install -m 0755 "$root/scripts/core-curl.sh" "$rootfs/root/picket-check/core-curl.sh" || return 1
	# package-transitions.py with the guest core's address, session, LAN CA root, certificate name and
	# certificate. As root it reads core's own files on every connection, so a certificate core
	# re-issues during a long call (still from its root, for the same name) is accepted: only core
	# writes those files.
	as_root tee "$rootfs/root/picket-check/e2" >/dev/null <<EOF || return 1
#!/bin/sh
set -eu
PICKET_E2_TLS_NAME=\$(/root/picket-check/core-curl.sh --tls-name)
export PICKET_E2_BASE=$CORE_BASE PICKET_E2_COOKIES=/run/picket-cookies
export PICKET_E2_CA=/var/lib/picket-core/lanca/ca.crt PICKET_E2_CERT=/var/lib/picket-core/lanca/web.crt PICKET_E2_TLS_NAME
exec python3 -I /root/picket-check/package-transitions.py "\$@"
EOF
	as_root chmod 0755 "$rootfs/root/picket-check/e2" || return 1
	# Persistent stub upstream resolver unit (named without the picket- prefix so the updater never retires it).
	as_root tee "$rootfs/etc/systemd/system/test-e2-upstream.service" >/dev/null <<EOF || return 1
[Unit]
Description=Test stub DNS upstream for package reboot check
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 -I /root/picket-check/package-transitions.py upstream $E2_UPSTREAM_PORT $E2_UPSTREAM_LOG

[Install]
WantedBy=multi-user.target
EOF
	# The LAN with its one client, made again on each boot.
	as_root tee "$rootfs/etc/systemd/system/test-e2-lan.service" >/dev/null <<EOF || return 1
[Unit]
Description=Test LAN for package reboot check
Before=picket-edge.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 -I /root/picket-check/package-transitions.py lan $E2_GATEWAY/24 $E2_CLIENT/24

[Install]
WantedBy=multi-user.target
EOF
	for u in test-e2-upstream.service test-e2-lan.service; do
		as_root ln -sf "/etc/systemd/system/$u" "$rootfs/etc/systemd/system/multi-user.target.wants/$u" || return 1
	done
}

prepare_reboot_second_boot() {
	# Move initialized core and edge state onto the separate ext4 filesystem, preserving numeric
	# ownership and modes, and leave empty root-owned mountpoints in the container rootfs.
	# Explicit error checks: `check` invokes this inside an OR-list where `set -e` is inactive.
	as_root cp -a "$rootfs/var/lib/picket-core" "$state_mnt/core" || return 1
	as_root cp -a "$rootfs/data/picket/var" "$state_mnt/edge" || return 1
	as_root rm -rf "$rootfs/var/lib/picket-core" "$rootfs/data/picket/var" || return 1
	as_root install -d -m 0755 "$rootfs/var/lib/picket-core" "$rootfs/data/picket/var" || return 1

	# Deliberate 2-second mount delay (DefaultDependencies=no avoids any ordering cycle with
	# local-fs.target / sysinit.target).
	as_root tee "$rootfs/etc/systemd/system/test-mount-delay.service" >/dev/null <<'EOF' || return 1
[Unit]
Description=Delay separate state mounts to prove RequiresMountsFor ordering
DefaultDependencies=no
After=local-fs-pre.target

[Service]
Type=oneshot
ExecStart=/bin/sleep 2
EOF

	# Static .mount units (no [Install], not wanted by local-fs.target): only RequiresMountsFor=
	# in the picket units can pull them in during boot.
	as_root tee "$rootfs/etc/systemd/system/$core_mount_unit" >/dev/null <<'EOF' || return 1
[Unit]
Description=Separate ext4 state mount for picket-core
After=test-mount-delay.service
Wants=test-mount-delay.service

[Mount]
What=/srv/picket-state/core
Where=/var/lib/picket-core
Type=none
Options=bind
EOF

	as_root tee "$rootfs/etc/systemd/system/$edge_mount_unit" >/dev/null <<'EOF' || return 1
[Unit]
Description=Separate ext4 state mount for picket-edge
After=test-mount-delay.service
Wants=test-mount-delay.service

[Mount]
What=/srv/picket-state/edge
Where=/data/picket/var
Type=none
Options=bind
EOF

	# Remove picket and picket-helper from /etc/{passwd,shadow,group,gshadow} so Boot 2 proves
	# picket-edge-accounts.service recreates them from /data/picket/etc/sysusers.conf before the edge units start.
	as_root python3 -I - "$rootfs" <<-'EOF'
		import os, sys
		rootfs = sys.argv[1]
		drop = {"picket", "picket-helper"}
		for fname in ("passwd", "shadow", "group", "gshadow"):
		    p = os.path.join(rootfs, "etc", fname)
		    if not os.path.exists(p):
		        continue
		    st = os.stat(p)
		    with open(p, "r", encoding="utf-8") as f:
		        lines = [ln for ln in f if ln.split(":", 1)[0] not in drop]
		    tmp = p + ".tmp"
		    with open(tmp, "w", encoding="utf-8") as f:
		        f.writelines(lines)
		    os.chown(tmp, st.st_uid, st.st_gid)
		    os.chmod(tmp, st.st_mode & 0o7777)
		    os.replace(tmp, p)
	EOF
}

verify_reboot_mounts_and_order() { # mode: mounts | order
	as_root python3 -I - "$1" "$machine" "$core_mount_unit" "$edge_mount_unit" <<-'EOF'
		import shlex, subprocess, sys

		mode, machine, core_mount, edge_mount = sys.argv[1:5]

		def show(unit):
		    out = subprocess.check_output(
		        ["systemctl", "-M", machine, "show", unit], text=True
		    )
		    props = {}
		    for line in out.splitlines():
		        if "=" in line:
		            k, v = line.split("=", 1)
		            props[k] = v
		    return props

		def words(val):
		    try:
		        return shlex.split(val)
		    except ValueError:
		        return val.split()

		def ts(props, key):
		    val = int(props.get(key, "0") or "0")
		    assert val > 0, f"{props.get('Id')}: {key} was {val}, expected > 0"
		    return val

		cm = show(core_mount)
		em = show(edge_mount)
		c_init = show("picket-core-init.service")
		core = show("picket-core.service")
		acct = show("picket-edge-accounts.service")
		helper = show("picket-edge-helper.service")
		edge = show("picket-edge.service")
		upath = show("picket-edge-update.path")

		if mode == "mounts":
		    for m, name in ((cm, core_mount), (em, edge_mount)):
		        assert m.get("ActiveState") == "active", f"{name} ActiveState={m.get('ActiveState')}"
		        assert m.get("SubState") == "mounted", f"{name} SubState={m.get('SubState')}"
		        assert m.get("UnitFileState") == "static", f"{name} UnitFileState={m.get('UnitFileState')}"
		        assert "local-fs.target" not in words(m.get("WantedBy", "")), f"{name} WantedBy={m.get('WantedBy')}"
		    for u, mname, path in (
		        (c_init, core_mount, "/var/lib/picket-core"),
		        (core, core_mount, "/var/lib/picket-core"),
		        (acct, edge_mount, "/data/picket/var"),
		        (helper, edge_mount, "/data/picket/var"),
		        (edge, edge_mount, "/data/picket/var"),
		        (upath, edge_mount, "/data/picket/var"),
		    ):
		        uid = u.get("Id")
		        assert path in words(u.get("RequiresMountsFor", "")), f"{uid}: RequiresMountsFor={u.get('RequiresMountsFor')}"
		        assert mname in words(u.get("Requires", "")), f"{uid}: {mname} not in Requires={u.get('Requires')}"
		        assert mname in words(u.get("After", "")), f"{uid}: {mname} not in After={u.get('After')}"
		    # Confirm separate ext4 filesystem inside guest (distinct st_dev from /).
		    guest_mount_check = "\n".join([
		        "import os, subprocess",
		        "root_dev = os.stat('/').st_dev",
		        "for p in ('/var/lib/picket-core', '/data/picket/var'):",
		        "    assert os.stat(p).st_dev != root_dev, f'{p} shares device with /'",
		        "    fs = subprocess.check_output(['findmnt', '-n', '-o', 'FSTYPE', p], text=True).strip()",
		        "    assert fs == 'ext4', f'{p} fstype={fs}'",
		    ])
		    subprocess.check_call([
		        "systemd-run", "-M", machine, "--wait", "--pipe", "--collect", "--quiet",
		        "python3", "-c", guest_mount_check,
		    ])
		    # Timestamps: mounts finished before the units that depend on them.
		    cm_done = ts(cm, "ActiveEnterTimestampMonotonic")
		    em_done = ts(em, "ActiveEnterTimestampMonotonic")
		    c_init_cond = ts(c_init, "ConditionTimestampMonotonic")
		    core_start = ts(core, "ExecMainStartTimestampMonotonic")
		    acct_start = ts(acct, "ExecMainStartTimestampMonotonic")
		    helper_start = ts(helper, "ExecMainStartTimestampMonotonic")
		    edge_start = ts(edge, "ExecMainStartTimestampMonotonic")
		    assert cm_done <= c_init_cond, f"core mount ({cm_done}) after core-init condition ({c_init_cond})"
		    assert cm_done <= core_start, f"core mount ({cm_done}) after core start ({core_start})"
		    assert em_done <= acct_start, f"edge mount ({em_done}) after picket-edge-accounts ({acct_start})"
		    assert em_done <= helper_start, f"edge mount ({em_done}) after helper ({helper_start})"
		    assert em_done <= edge_start, f"edge mount ({em_done}) after edge ({edge_start})"
		elif mode == "order":
		    # picket-core-init skipped on second boot; picket-core active after it.
		    assert c_init.get("ConditionResult") == "no", f"core-init ConditionResult={c_init.get('ConditionResult')}"
		    assert c_init.get("ExecMainPID") == "0", f"core-init ExecMainPID={c_init.get('ExecMainPID')}"
		    assert c_init.get("Result") == "success", f"core-init Result={c_init.get('Result')}"
		    assert core.get("ActiveState") == "active" and core.get("SubState") == "running", \
		        f"core state={core.get('ActiveState')}/{core.get('SubState')}"
		    c_init_cond = ts(c_init, "ConditionTimestampMonotonic")
		    core_start = ts(core, "ExecMainStartTimestampMonotonic")
		    assert c_init_cond <= core_start, f"core-init ({c_init_cond}) after core ({core_start})"
		    # picket-edge-accounts ran and finished before helper and edge; helper ready before edge.
		    assert acct.get("ActiveState") == "active" and acct.get("SubState") == "exited", \
		        f"picket-edge-accounts state={acct.get('ActiveState')}/{acct.get('SubState')}"
		    assert acct.get("Result") == "success", f"picket-edge-accounts Result={acct.get('Result')}"
		    assert helper.get("ActiveState") == "active" and helper.get("SubState") == "running", \
		        f"helper state={helper.get('ActiveState')}/{helper.get('SubState')}"
		    assert edge.get("ActiveState") == "active" and edge.get("SubState") == "running", \
		        f"edge state={edge.get('ActiveState')}/{edge.get('SubState')}"
		    assert upath.get("ActiveState") == "active", f"update.path state={upath.get('ActiveState')}"
		    acct_done = ts(acct, "ActiveEnterTimestampMonotonic")
		    helper_start = ts(helper, "ExecMainStartTimestampMonotonic")
		    helper_done = ts(helper, "ActiveEnterTimestampMonotonic")
		    edge_start = ts(edge, "ExecMainStartTimestampMonotonic")
		    assert acct_done <= helper_start, f"picket-edge-accounts ({acct_done}) after helper start ({helper_start})"
		    assert acct_done <= edge_start, f"picket-edge-accounts ({acct_done}) after edge start ({edge_start})"
		    assert helper_done <= edge_start, f"helper ready ({helper_done}) after edge start ({edge_start})"
		else:
		    raise SystemExit(f"unknown mode: {mode}")
	EOF
}

verify_reboot_host_control() {
	unit_id=$(as_root systemctl -M "$machine" show -P Id picket-core.service) || return 1
	[ "$unit_id" = picket-core.service ] || { say "systemctl -M returned Id=${unit_id:-empty}"; return 1; }
	# shellcheck disable=SC2016 # expanded inside the guest shell
	guest_os=$(guest_run /bin/sh -c 'id=$(sed -n "s/^ID=//p" /etc/os-release | tr -d "\""); cn=$(sed -n "s/^VERSION_CODENAME=//p" /etc/os-release | tr -d "\""); printf "%s:%s\n" "$id" "$cn"') || return 1
	[ "$guest_os" = "debian:trixie" ] || { say "expected guest OS debian:trixie, got ${guest_os:-empty}"; return 1; }
}

verify_reboot_journal_read() {
	marker="picket-reboot-journal-marker-$boot2_id"
	guest_run /bin/sh -c "printf '%s\n' '$marker' | systemd-cat -t picket-reboot-probe && journalctl --flush && journalctl --sync" || return 1
	as_root journalctl --directory="$rootfs/var/log/journal" --no-pager -b 0 -t picket-reboot-probe | grep -Fq "$marker" || {
		say "host journalctl --directory did not return guest marker $marker"
		return 1
	}
	boots=$(as_root journalctl --directory="$rootfs/var/log/journal" --list-boots --no-pager | grep -Ec '^[[:space:]]*-?[0-9]+[[:space:]]+[0-9a-f]{32}')
	[ "$boots" -ge 2 ] || { say "expected >= 2 boots in persistent journal, found $boots"; return 1; }
}

core_reboot() {
	require_disposable
	check_manifest
	command -v systemd-nspawn >/dev/null || die "core-reboot needs systemd-nspawn (apt-get install systemd-container)"
	command -v mmdebstrap >/dev/null || die "core-reboot needs mmdebstrap (apt-get install mmdebstrap)"
	command -v mkfs.ext4 >/dev/null || die "core-reboot needs mkfs.ext4 (apt-get install e2fsprogs)"
	[ -r /usr/share/keyrings/debian-archive-keyring.gpg ] || die "core-reboot needs debian-archive-keyring (apt-get install debian-archive-keyring)"
	deb=$(deb_file)
	v=$(build_version)
	work=$(mktemp -d /tmp/picket-reboot.XXXXXX)
	chmod 0700 "$work"
	rootfs="$work/rootfs"
	state_img="$work/state.img"
	state_mnt="$work/state-mnt"
	machine="picket-reboot-$$"
	guest_unit="picket-reboot-$$"
	core_mount_unit=$(systemd-escape --path --suffix=mount /var/lib/picket-core)
	edge_mount_unit=$(systemd-escape --path --suffix=mount /data/picket/var)
	summary_note="Guest: Debian 13 (\`trixie\`, \`$arch\`) userspace booted via \`systemd-nspawn --boot\` on the host's Ubuntu kernel (\`$(uname -r)\`); keep the shared host kernel in mind when reading DNS and netfilter results. Stage B's static glibc floor check (\`libc6 <= 2.41\`) and this runtime check answer different questions: Stage B checks the .deb's declared dependency floor (\`Depends: libc6 (>= X)\` against 2.41) at package time, while \`core-reboot\` exercises real Debian 13 userspace (\`adduser\`, systemd 257, \`systemd-sysusers\`, \`RequiresMountsFor\`) across a reboot."
	# collect_reboot_evidence first: capture the stage's exit status before cleanup, and run cleanup even if evidence collection fails.
	trap 'rc=$?; collect_reboot_evidence "$rc" || true; cleanup_reboot_guest' EXIT

	helper_modules
	as_root systemctl start systemd-machined.service
	current_check="bootstrap Debian 13 (trixie) rootfs"
	say "== $current_check"
	prepare_reboot_rootfs || die "$current_check"
	record "bootstrap Debian 13 (trixie) rootfs (${reboot_bootstrap_secs}s, attempt ${reboot_bootstrap_attempts}/3)" pass
	current_check=""
	summary_note="$summary_note Bootstrap: ${reboot_bootstrap_secs}s (attempt ${reboot_bootstrap_attempts}/3)."
	(
		umask 077
		truncate -s 256M "$state_img"
	)
	chmod 0600 "$state_img"
	mkfs.ext4 -q "$state_img"
	mkdir -p "$state_mnt"
	check "mount separate ext4 filesystem for persistent state" as_root mount -o loop "$state_img" "$state_mnt"

	# --- Boot 1: fresh install, initialization, edge enrollment & policy ---
	check "boot 1: container booted with systemd" boot_reboot_guest 1
	boot1_id=$(guest_run cat /proc/sys/kernel/random/boot_id)
	check "boot 1: install picket-core .deb" guest_run env DEBIAN_FRONTEND=noninteractive apt-get install -y /root/picket-check/picket-core.deb
	check "boot 1: core initialized and active" guest_wait_core 90
	# shellcheck disable=SC2016 # expanded inside the guest shell
	check "boot 1: init ran and created instance marker and password" guest_run /bin/sh -c '
		[ "$(systemctl show -P ConditionResult picket-core-init.service)" = yes ] &&
		test -f /var/lib/picket-core/.picket-core-instance &&
		[ "$(stat -c "%a %U:%G" /var/lib/picket-core/initial-password)" = "600 picket-core:picket-core" ]'
	identity=$(guest_run /usr/bin/picket-core identity --data-dir /var/lib/picket-core)
	pw_sum=$(guest_run /bin/sh -c 'sha256sum /var/lib/picket-core/initial-password | cut -d" " -f1')
	check "boot 1: sign in to core" guest_sign_in
	check "boot 1: clean install placed browser extension builds under /usr/share/picket-core/browser-extension" \
		guest_run python3 -I /root/picket-check/verify-installed-browser-extensions.py \
			/usr/share/picket-core/browser-extension "$v" /root/picket-check/extension
	check "boot 1: core lists and serves both browser extension builds" \
		guest_run python3 -I /root/picket-check/verify-browser-extensions.py \
			"$guest_curl" https://127.0.0.1:8443 https://127.0.0.1:8444 /run/picket-cookies /root/picket-check/extension "$v"
	edge_port=$(guest_run /root/picket-check/e2 edge-port) || die "guest core edge port"
	check "boot 1: install edge release" \
		guest_run "/root/picket-check/edge-rel/picket-edge-$v-$arch/picket-edge-update" install
	guest_run /bin/sh -c "
		printf '{\"core_url\": \"https://127.0.0.1:%s\", \"core_key\": \"%s\"}\n' '$edge_port' '$identity' > /run/edge.json
		install -o root -g picket -m 0640 /run/edge.json /data/picket/etc/edge.json
		rm -f /run/edge.json
		systemctl restart picket-edge.service"
	edge_id=$(guest_run /root/picket-check/e2 enroll "$E2_EDGE") || die "guest edge enrollment"
	record "boot 1: edge enrolled at core" pass
	check "boot 1: policy applied and edge ready" guest_run /bin/sh -c "
		set -eu
		systemd-run --unit=test-e2-controller --property=StandardOutput=file:$E2_CONTROLLER \\
			/root/picket-check/picket-test-edge controller $E2_GATEWAY/24
		i=0; until [ -s $E2_CONTROLLER ]; do i=\$((i + 1)); [ \$i -lt 30 ]; sleep 1; done
		/root/picket-check/e2 policy '$edge_id' '$E2_UPSTREAM_PORT' '$E2_CONTROLLER'
		/root/picket-check/e2 wait-applied '$edge_id' 300"
	check "boot 1: edge reports ready_version $v" guest_wait_edge_ready "$v" 60
	check "boot 1: allowed and blocked DNS queries answered before reboot" guest_run /bin/sh -c "
		set -eu
		python3 -I /root/picket-check/package-transitions.py expect '$E2_LISTEN' allowed.e2.picket.example.org allowed
		python3 -I /root/picket-check/package-transitions.py expect '$E2_LISTEN' blocked.e2.picket.example.org blocked"
	check "boot 1: clean poweroff" poweroff_reboot_guest

	# --- Between boots: move state to separate ext4 mounts and wipe edge accounts from /etc ---
	check "prepare separate state mounts and remove edge accounts from /etc" prepare_reboot_second_boot

	# --- Boot 2: real reboot ---
	check "boot 2: container rebooted with systemd" boot_reboot_guest 2
	boot2_id=$(guest_run cat /proc/sys/kernel/random/boot_id)
	check "boot 2: distinct boot ID from boot 1" test -n "$boot1_id" -a -n "$boot2_id" -a "$boot1_id" != "$boot2_id"
	check "boot 2: host drives Debian 13 (trixie) guest via systemctl -M and systemd-run -M" verify_reboot_host_control
	check "boot 2: core active and answering" guest_wait_core 90
	check "boot 2: RequiresMountsFor mounted separate ext4 state directories before services" verify_reboot_mounts_and_order mounts
	check "boot 2: boot ordering (picket-edge-accounts before helper and edge; core-init skipped; core active)" verify_reboot_mounts_and_order order
	check "boot 2: accounts and permissions intact (picket-core, recreated picket 880 and picket-helper 881)" guest_run /bin/sh -c "
		set -eu
		getent passwd picket-core | awk -F: '\$3 < 1000 && \$6 == \"/var/lib/picket-core\" && \$7 == \"/usr/sbin/nologin\" { ok = 1 } END { exit !ok }'
		getent passwd picket | grep -q '^picket:x:880:880:'
		getent passwd picket-helper | grep -q '^picket-helper:x:881:881:'
		[ \"\$(stat -c '%a %U:%G' /var/lib/picket-core)\" = '750 picket-core:picket-core' ]
		[ \"\$(stat -c '%a %U:%G' /var/lib/picket-core/initial-password)\" = '600 picket-core:picket-core' ]
		[ \"\$(stat -c '%a %U:%G' /data/picket/var)\" = '750 picket:picket' ]
		[ \"\$(stat -c '%a %U:%G' /data/picket/helper)\" = '700 picket-helper:picket-helper' ]
		[ \"\$(stat -c '%a %U:%G' /data/picket/etc)\" = '750 root:picket' ]
		[ \"\$(stat -c '%a %U:%G' /data/picket/etc/edge.json)\" = '640 root:picket' ]
		[ \"\$(stat -c '%a %U:%G' /data/picket/bin/$v)\" = '755 root:picket' ]
		for b in picket-edge picket-edge-helper picket-edge-update suricata; do
			[ \"\$(stat -c '%a %U:%G' /data/picket/bin/$v/\$b)\" = '755 root:picket' ]
		done
		[ \"\$(readlink /data/picket/bin/current)\" = '$v' ]"
	check "boot 2: core identity and initial password unchanged across reboot" guest_run /bin/sh -c "
		[ \"\$(/usr/bin/picket-core identity --data-dir /var/lib/picket-core)\" = '$identity' ] &&
		[ \"\$(sha256sum /var/lib/picket-core/initial-password | cut -d' ' -f1)\" = '$pw_sum' ]"
	# shellcheck disable=SC2016 # expanded inside the guest shell
	check "boot 2: API refuses unauthenticated request" guest_run /bin/sh -c '
		[ "$(/root/picket-check/core-curl.sh -sS -o /dev/null -w "%{http_code}" https://127.0.0.1:8443/api/ui/v1/session)" = 401 ]'
	check "boot 2: sign in with initial password" guest_sign_in
	asset=$(cd "$out/ui/dist" && find assets -type f -name '*.js' | LC_ALL=C sort | head -n 1)
	[ -n "$asset" ] || die "no hashed script in $out/ui/dist/assets"
	check "boot 2: core serves assembled UI and API after reboot" guest_run /bin/sh -c "
		set -eu
		$guest_curl -sSf --max-time 20 https://127.0.0.1:8443/ | cmp -s - /root/picket-check/ui-dist/index.html
		$guest_curl -sSf --max-time 20 'https://127.0.0.1:8443/$asset' | cmp -s - '/root/picket-check/ui-dist/$asset'
		[ \"\$($guest_curl -sS -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/assets/missing-0000.js)\" = 404 ]
		$guest_curl -sSf -b /run/picket-cookies https://127.0.0.1:8443/api/ui/v1/openapi.json | grep -q '\"openapi\"'"
	check "boot 2: core lists and serves both browser extension builds after reboot" \
		guest_run python3 -I /root/picket-check/verify-browser-extensions.py \
			"$guest_curl" https://127.0.0.1:8443 https://127.0.0.1:8444 /run/picket-cookies /root/picket-check/extension "$v"
	check "boot 2: edge reports ready_version $v after reboot" guest_wait_edge_ready "$v" 60
	check "boot 2: edge answers known allowed and blocked queries after reboot" guest_run /bin/sh -c "
		set -eu
		python3 -I /root/picket-check/package-transitions.py expect '$E2_LISTEN' allowed.e2.picket.example.org allowed
		python3 -I /root/picket-check/package-transitions.py expect '$E2_LISTEN' blocked.e2.picket.example.org blocked"
	check "boot 2: blocked name was never forwarded upstream" guest_run /bin/sh -c "
		test -r '$E2_UPSTREAM_LOG' &&
		grep -Fqx 'allowed.e2.picket.example.org' '$E2_UPSTREAM_LOG' &&
		{ rc=0; grep -Fqx 'blocked.e2.picket.example.org' '$E2_UPSTREAM_LOG' || rc=\$?; [ \"\$rc\" -eq 1 ]; }"
	check "boot 2: host journalctl --directory reads a known guest log entry and both boots" verify_reboot_journal_read
	check "boot 2: clean poweroff" poweroff_reboot_guest
}

# --- C container: Core Docker image clean install and browser extensions -------------------------

wait_container_core() { # container_name, url, seconds
	wc_name=$1
	wc_url=$2
	wc_secs=$3
	i=0
	while [ "$i" -lt "$wc_secs" ]; do
		running=$(docker inspect -f '{{.State.Running}}' "$wc_name" 2>/dev/null || echo false)
		if [ "$running" != true ]; then
			say "container $wc_name exited before becoming healthy"
			docker logs "$wc_name" >&2 || true
			return 1
		fi
		if core_curl -fs -o /dev/null --max-time 5 "$wc_url" 2>/dev/null; then
			return 0
		fi
		i=$((i + 1))
		sleep 1
	done
	core_curl -fsS -o /dev/null --max-time 5 "$wc_url"
}

verify_container_browser_extension_files() { # image, version
	vcbe_image=$1
	vcbe_version=$2
	# shellcheck disable=SC2016 # expanded inside the container shell
	docker run --rm --entrypoint /bin/sh "$vcbe_image" -c '
		set -eu
		v=$1
		d=/usr/share/picket-core/browser-extension
		[ -d "$d" ]
		got=$(find "$d" -mindepth 1 -maxdepth 1 -printf "%f\n" | LC_ALL=C sort)
		exp=$(printf "%s\n%s" "picket-browser-extension-$v-brave.zip" "picket-browser-extension-$v-firefox.xpi")
		[ "$got" = "$exp" ]
		for f in "picket-browser-extension-$v-brave.zip" "picket-browser-extension-$v-firefox.xpi"; do
			[ -f "$d/$f" ] && [ ! -L "$d/$f" ]
			[ "$(stat -c "%a %u:%g" "$d/$f")" = "644 0:0" ]
		done
	' sh "$vcbe_version"
}

# shellcheck disable=SC2329 # run by the EXIT trap
collect_container_evidence() {
	status=${1:-$?}
	write_summary || true
	[ "$status" -ne 0 ] || return 0
	ev="$out/evidence/$stage"
	mkdir -p "$ev" || return 0
	if [ -n "${container_name:-}" ]; then
		docker logs "$container_name" > "$ev/docker-logs.txt" 2>&1 || true
		docker inspect "$container_name" > "$ev/docker-inspect.json" 2>&1 || true
	fi
	say "evidence in $ev"
}

# shellcheck disable=SC2329 # run by the EXIT trap
cleanup_core_container() {
	[ -z "${container_name:-}" ] || docker rm -f "$container_name" >/dev/null 2>&1 || true
	[ -z "${container_image:-}" ] || docker image rm -f "$container_image" >/dev/null 2>&1 || true
	[ -z "${work:-}" ] || as_root rm -rf "$work" 2>/dev/null || rm -rf "$work" 2>/dev/null || true
}

core_container() {
	check_manifest
	command -v docker >/dev/null || die "core-container needs docker"
	deb=$(deb_file)
	v=$(build_version)
	work=$(mktemp -d)
	chmod 0755 "$work"
	container_image="picket-core-check-$arch:$$"
	container_name="picket-core-check-$arch-$$"
	trap 'rc=$?; collect_container_evidence "$rc" || true; cleanup_core_container' EXIT

	mkdir -p "$work/context"
	cp "$root/packaging/docker/Dockerfile" "$root/packaging/docker/picket-core-container" "$work/context/"
	cp "$deb" "$work/context/picket-core.deb"
	# Takes under 30 s, most of it downloads.
	check "build Core Docker image from assembled .deb ($arch)" \
		timeout --kill-after=30s 5m docker build --tag "$container_image" "$work/context"
	check "Core Docker image contains only packaged browser extension builds (0644 root:root)" \
		verify_container_browser_extension_files "$container_image" "$v"

	data="$work/data"
	core_data="$data"
	as_root install -d -o 7443 -g 7443 -m 0750 "$data"
	ports=$(free_core_ports) || die "select Core ports"
	read -r web_port download_port edge_port <<EOF
$ports
EOF
	check "init Core in container on empty data directory" quiet_init \
		docker run --rm --network host -v "$data:/var/lib/picket-core" "$container_image" \
			init --data-dir /var/lib/picket-core \
			--web-port "$web_port" --downloads-port "$download_port" --edge-port "$edge_port"
	check "start hardened Core container" \
		docker run -d --name "$container_name" --network host -v "$data:/var/lib/picket-core" \
			--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
			"$container_image"
	base="https://127.0.0.1:$web_port"
	downloads="https://127.0.0.1:$download_port"
	check "container Core answers on /healthz" wait_container_core "$container_name" "$base/healthz" 60
	check "sign in to container Core" sign_in "$base" "$data/initial-password"
	check "container Core serves the assembled UI" same_body "$base/" "$out/ui/dist/index.html"
	check "container Core lists and serves both browser extension builds" \
		verify_served_browser_extensions "$base" "$downloads" "$work/cookies" "$out/extension" "$v"
	check "container Core stops cleanly" stop_container_core "$container_name"

	(umask 077 && openssl rand -hex 16 > "$work/new-password") || die "make a password"
	check "passwd in a container reads the new password from a pipe" container_passwd "$work/new-password"
	check "start Core again" docker start "$container_name"
	check "container Core answers after the password change" wait_container_core "$container_name" "$base/healthz" 60
	check "sign in with the new password" sign_in "$base" "$work/new-password"
	check "container Core stops cleanly again" stop_container_core "$container_name"
}

# `docker stop` succeeds even when it has to kill the container.
stop_container_core() { # container name
	scc_name=$1
	docker stop "$scc_name" && [ "$(docker inspect -f '{{.State.ExitCode}}' "$scc_name")" = 0 ]
}

container_passwd() { # password file
	cp_password=$1
	docker run --rm -i -v "$data:/var/lib/picket-core" "$container_image" passwd < "$cp_password"
}

# --- Pending stages -------------------------------------------------------------------------------

PENDING_STAGES=''

pending() {
	[ -n "$PENDING_STAGES" ] || return 0
	printf '%s\n' "$PENDING_STAGES" | while IFS= read -r line; do
		[ -n "$line" ] || continue
		record "$line" "pending (not run)"
		say "PENDING: $line"
	done
}

# Every stage writes its summary on exit, a failed first check (the manifest, a missing
# prerequisite) included; a stage's own trap later adds its cleanup and evidence to it.
trap write_summary EXIT
case "$stage" in
assemble) assemble ;;
assemble-edge) assemble_edge ;;
contents) contents ;;
core-lifecycle) core_lifecycle ;;
core-reboot) core_reboot ;;
core-container) core_container ;;
edge-install) edge_install ;;
edge-update) edge_update ;;
edge-uninstall) edge_uninstall ;;
core-offline) core_offline ;;
core-rollback) core_rollback ;;
pending) pending ;;
*)
	sed -n '2,/^set -eu$/{/^set -eu$/!p}' "$0" >&2
	exit 2
	;;
esac
