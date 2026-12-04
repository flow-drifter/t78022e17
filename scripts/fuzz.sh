#!/bin/sh
# Builds and runs the cargo-fuzz targets in fuzz/*/ with the pinned stable toolchain (#159,
# docs/decisions/0011-fuzz-execution.md). No nightly and no cargo-fuzz: the targets are
# libfuzzer-sys binaries built with the flags cargo-fuzz passes, minus the sanitizer.
#
#   scripts/fuzz.sh workspaces                 the fuzz workspaces (not the canary)
#   scripts/fuzz.sh prune-cache                remove local crate artifacts before caching
#   scripts/fuzz.sh targets <ws>               a workspace's targets ([[bin]] names)
#   scripts/fuzz.sh affected <changed-files>   workspaces a change reaches (file: one path per
#                                              line; "-" or a missing file: all)
#   scripts/fuzz.sh build <ws>...              instrumented builds; binaries in $FUZZ_OUT/bin/<ws>/
#   scripts/fuzz.sh check <ws>...              each target: its committed corpus (and a restored
#                                              one) replayed, then a short deterministic run
#   scripts/fuzz.sh campaign <ws> <seconds>    each target fuzzed for its share of <seconds>; the
#                                              corpus is kept under $FUZZ_CORPUS/<ws>/<target>/
#   scripts/fuzz.sh canary                     the planted crash (fuzz/canary) must be found
#   scripts/fuzz.sh lockcheck                  warns where a fuzz lockfile differs from the root's
#   scripts/fuzz.sh report <results.tsv>...    a Markdown table; fails if a run wasn't ok or a
#                                              target of a reported workspace never ran
#
# Environment: FUZZ_OUT (default target/fuzz-out), FUZZ_CORPUS (default $FUZZ_OUT/corpus),
# CARGO_TARGET_DIR (default target/fuzz), FUZZ_CHECK_RUNS (mutations per target in `check`,
# default 5000), FUZZ_TIMEOUT (seconds per input, default 10), FUZZ_RSS_MB (default 2048),
# FUZZ_MAX_LEN (default 8192).
#
# Every run appends a row to $FUZZ_OUT/results.tsv: workspace, target, mode, outcome (ok, crash,
# timeout, oom, error, uninstrumented, not-built, build-failed), executions, coverage, corpus inputs,
# seconds. A failing input is kept in $FUZZ_OUT/artifacts/<ws>/<target>/ with REPRODUCE.txt.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
triple=x86_64-unknown-linux-gnu
out=${FUZZ_OUT:-target/fuzz-out}
corpus_root=${FUZZ_CORPUS:-$out/corpus}
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target/fuzz}"
check_runs=${FUZZ_CHECK_RUNS:-5000}
timeout=${FUZZ_TIMEOUT:-10}
rss=${FUZZ_RSS_MB:-2048}
max_len=${FUZZ_MAX_LEN:-8192}
results="$out/results.tsv"

# cargo-fuzz's flags (coverage level 4, 8-bit counters, PC table, compare tracing, stack depth,
# `--cfg fuzzing`, dead code kept, debug assertions) plus overflow checks and line tables. With
# an explicit --target they apply to the targets only, not to build scripts or proc macros.
fuzz_rustflags="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares -Cllvm-args=-sanitizer-coverage-stack-depth \
--cfg fuzzing -Clink-dead-code -Cdebug-assertions -Coverflow-checks -Cdebuginfo=1"

die() { echo "fuzz.sh: $*" >&2; exit 2; }

workspaces() {
    for m in fuzz/*/Cargo.toml; do
        ws=${m#fuzz/}
        ws=${ws%/Cargo.toml}
        [ "$ws" = canary ] || echo "$ws"
    done
}

targets() {
    [ -f "fuzz/$1/Cargo.toml" ] || die "no workspace fuzz/$1"
    awk '/^\[\[bin\]\]/ { bin = 1; next } /^\[/ { bin = 0 } bin && /^name *=/ { gsub(/.*= *"|".*/, ""); print }' "fuzz/$1/Cargo.toml"
}

# The repository paths of a workspace's path dependencies (itself included), one per line.
# Fails (rather than printing nothing) when cargo metadata or jq does.
path_deps() {
    meta=$(cargo metadata --format-version 1 --locked --filter-platform "$triple" \
        --manifest-path "fuzz/$1/Cargo.toml") || return 1
    printf '%s' "$meta" | jq -r --arg root "$root/" '.packages[] | select(.source == null) | .manifest_path
        | ltrimstr($root) | sub("/Cargo.toml$"; "")'
}

# Clean the repository's own packages without deleting compiled registry dependencies.
# Each manifest can only name packages in its own graph, even though the target is shared.
prune_cache() (
    for manifest in fuzz/*/Cargo.toml; do
        meta=$(cargo metadata --format-version 1 --locked --filter-platform "$triple" \
            --manifest-path "$manifest") || return 1
        packages=$(printf '%s' "$meta" | jq -r '[.packages[] | select(.source == null) | .name] | unique[]') || return 1
        set --
        for package in $packages; do
            set -- "$@" --package "$package"
        done
        [ "$#" -gt 0 ] || die "no local packages in $manifest"
        cargo clean --locked --release --target "$triple" --manifest-path "$manifest" "$@" || return 1
    done
)

affected() {
    list=${1:--}
    if [ "$list" = - ] || [ ! -f "$list" ]; then
        workspaces
        return
    fi
    # These reach every workspace: the toolchain, the root manifest (workspace dependencies the
    # path crates inherit), what build scripts include (packaging/, build-support/), this script
    # and the workflows that run it.
    if grep -qxE 'rust-toolchain\.toml|Cargo\.toml|scripts/fuzz\.sh|\.github/workflows/(ci|fuzz)\.yml' "$list" ||
        grep -E '^(packaging|build-support)/' "$list" | grep -qv '^packaging/docker/'; then
        workspaces
        return
    fi
    for ws in $(workspaces); do
        deps=$(path_deps "$ws") || die "cargo metadata failed for fuzz/$ws: can't tell what the change reaches"
        for dir in $deps; do
            if grep -q "^$dir/" "$list"; then
                echo "$ws"
                break
            fi
        done
    done
}

build_workspace() (
    ws=$1
    set -- --manifest-path "fuzz/$ws/Cargo.toml" --release --locked --target "$triple" --bins
    if [ "${FUZZ_INCREMENTAL_CORE:-0}" = 1 ] && [ "$ws" = core ]; then
        # Keep the release CGU count while allowing rustc to reuse Core's code generation.
        unset CARGO_INCREMENTAL
        if [ "${CI:-}" = true ]; then
            # Cargo 1.100 forces incremental off in CI, overriding the per-package profile.
            # Let Cargo use the profile and keep CI=true for rustc and build scripts.
            unset CI
            set -- --config 'env.CI="true"' "$@"
        fi
        set -- --config 'profile.release.package.picket-core.incremental=true' \
            --config 'profile.release.package.picket-core.codegen-units=16' "$@"
    fi
    RUSTFLAGS="$fuzz_rustflags ${FUZZ_EXTRA_RUSTFLAGS:-}" cargo build "$@"
)

build() {
    status=0
    for ws in "$@"; do
        echo "::group::build fuzz/$ws"
        if build_workspace "$ws"; then
            mkdir -p "$out/bin/$ws"
            # Workspaces share target names (dns_config…), so each copies its own out at once.
            for t in $(targets "$ws"); do
                src="$CARGO_TARGET_DIR/$triple/release/$t"
                dst="$out/bin/$ws/$t"
                # A dedicated runner builds just this workspace, then exercises its binaries.
                if [ "${FUZZ_SINGLE_WORKSPACE:-}" = "$ws" ] && [ "$#" -eq 1 ]; then
                    ln -f "$src" "$dst" || cp "$src" "$dst"
                else
                    cp "$src" "$dst"
                fi
            done
        else
            status=1
            for t in $(targets "$ws"); do row "$ws" "$t" build build-failed 0 0 0 0; done
        fi
        echo "::endgroup::"
    done
    return "$status"
}

row() {
    mkdir -p "$out"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >> "$results"
}

# Runs one target with libFuzzer `args`; records its row. Returns non-zero when it wasn't ok.
run_target() {
    ws=$1 t=$2 mode=$3
    shift 3
    bin="$out/bin/$ws/$t"
    art="$out/artifacts/$ws/$t"
    log="$out/logs/$ws/$t.$mode.log"
    mkdir -p "$art" "$(dirname "$log")"
    if [ ! -x "$bin" ]; then
        row "$ws" "$t" "$mode" not-built 0 0 0 0
        echo "fuzz/$ws $t ($mode): not built (scripts/fuzz.sh build $ws)" >&2
        return 1
    fi
    start=$(date +%s)
    rc=0
    "$bin" -artifact_prefix="$art/" -timeout="$timeout" -rss_limit_mb="$rss" -max_len="$max_len" \
        -print_final_stats=1 "$@" > "$log" 2>&1 || rc=$?
    seconds=$(( $(date +%s) - start ))
    stats=$(grep -E '^#[0-9]+[[:space:]]+(INITED|DONE|NEW|pulse|REDUCE|RELOAD)' "$log" | tail -n 1 || true)
    execs=$(printf '%s' "$stats" | sed -n 's/^#\([0-9]*\).*/\1/p')
    cov=$(printf '%s' "$stats" | sed -n 's/.* cov: \([0-9]*\).*/\1/p')
    inputs=$(sed -n 's/^INFO: *\([0-9]*\) files found in .*/\1/p' "$log" | awk '{ n += $1 } END { print n + 0 }')
    counters=$(sed -n 's/.*(\([0-9]*\) inline 8-bit counters).*/\1/p' "$log" | head -n 1)
    if [ "${counters:-0}" -eq 0 ] || ! grep -q 'PC tables' "$log"; then
        # The coverage flags didn't take: the run would be blind (flag drift in a new rustc).
        outcome=uninstrumented
    elif [ "$rc" -eq 0 ]; then
        outcome=ok
    elif ls "$art"/crash-* > /dev/null 2>&1; then
        outcome=crash
    elif ls "$art"/timeout-* > /dev/null 2>&1; then
        outcome=timeout
    elif ls "$art"/oom-* > /dev/null 2>&1; then
        outcome=oom
    else
        outcome=error
    fi
    row "$ws" "$t" "$mode" "$outcome" "${execs:-0}" "${cov:-0}" "$inputs" "$seconds"
    echo "fuzz/$ws $t ($mode): $outcome, ${execs:-0} runs, cov ${cov:-0}, $inputs inputs, ${seconds}s"
    if [ "$outcome" != ok ]; then
        cp "$log" "$art/"
        reproduce "$ws" "$t" "$art"
        tail -n 40 "$log" >&2
        return 1
    fi
}

# What a failing input needs to be reproduced, next to it.
reproduce() {
    {
        echo "workspace: fuzz/$1   target: $2"
        echo "commit: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
        rustc -Vv
        echo
        echo "Reproduce (from the repository root, at that commit):"
        echo "  scripts/fuzz.sh build $1"
        echo "  $out/bin/$1/$2 -runs=1 <the crash-, timeout- or oom- file here>"
        echo "Then commit the input to fuzz/$1/corpus/$2/ under its libFuzzer name (crash-<sha1>…),"
        echo "fix the bug, and add a unit test in the crate it found the bug in (decision 0011)."
    } > "$3/REPRODUCE.txt"
    cp "fuzz/$1/Cargo.lock" "$3/Cargo.lock"
}

check() {
    status=0
    for ws in "$@"; do
        for t in $(targets "$ws"); do
            work=$(mktemp -d)
            set -- "$work"
            [ -d "fuzz/$ws/corpus/$t" ] && set -- "$@" "fuzz/$ws/corpus/$t"
            [ -d "$corpus_root/$ws/$t" ] && set -- "$@" "$corpus_root/$ws/$t"
            # The corpora replay first (INITED; libFuzzer counts those runs too), then
            # $check_runs mutations from seed 1, within 60 s.
            inputs=$(find "$@" -type f | wc -l)
            run_target "$ws" "$t" check -seed=1 -runs="$((check_runs + inputs))" -max_total_time=60 "$@" || status=1
            rm -rf "$work"
        done
    done
    return "$status"
}

campaign() {
    ws=$1 budget=$2
    n=$(targets "$ws" | wc -l)
    per=$(( budget / n ))
    [ "$per" -ge 30 ] || per=30
    status=0
    for t in $(targets "$ws"); do
        dir="$corpus_root/$ws/$t"
        mkdir -p "$dir"
        set -- "$dir"
        [ -d "fuzz/$ws/corpus/$t" ] && set -- "$@" "fuzz/$ws/corpus/$t"
        run_target "$ws" "$t" campaign -max_total_time="$per" "$@" || status=1
        # Minimised, so the kept corpus grows with coverage, not with time.
        merged=$(mktemp -d)
        if "$out/bin/$ws/$t" -merge=1 -timeout="$timeout" -rss_limit_mb="$rss" -max_len="$max_len" \
            "$merged" "$dir" > "$out/logs/$ws/$t.merge.log" 2>&1; then
            rm -rf "$dir"
            mv "$merged" "$dir"
        else
            rm -rf "$merged"
        fi
    done
    return "$status"
}

canary() {
    rm -rf "$out/bin/canary" "$out/artifacts/canary"
    build canary
    art="$out/artifacts/canary/planted"
    mkdir -p "$art"
    work=$(mktemp -d)
    rc=0
    "$out/bin/canary/planted" -artifact_prefix="$art/" -seed=1 -max_total_time=120 "$work" \
        > "$out/canary.log" 2>&1 || rc=$?
    rm -rf "$work"
    counters=$(sed -n 's/.*(\([0-9]*\) inline 8-bit counters).*/\1/p' "$out/canary.log" | head -n 1)
    if [ "$rc" -ne 0 ] && ls "$art"/crash-* > /dev/null 2>&1 && [ "${counters:-0}" -gt 0 ]; then
        echo "canary: the planted crash was found ($(grep -c . "$out/canary.log") log lines)"
        rm -rf "$art"
        return 0
    fi
    cat "$out/canary.log" >&2
    echo "canary: the planted crash was NOT found in 120 s: the coverage flags no longer guide libFuzzer" >&2
    return 1
}

# Registry packages pinned at one version in both the root lockfile and a fuzz lockfile, at
# different versions: the fuzz build then tests other dependency code than ships.
lockcheck() {
    pins() { awk '/^name = /{ gsub(/"/, "", $3); n = $3 } /^version = /{ gsub(/"/, "", $3); v = $3 } /^source = "registry/{ print n, v }' "$1" | sort -u; }
    single() { awk '{ c[$1]++; v[$1] = $2 } END { for (n in c) if (c[n] == 1) print n, v[n] }' | sort; }
    rootpins=$(mktemp)
    pins Cargo.lock | single > "$rootpins"
    found=0
    for lock in fuzz/*/Cargo.lock; do
        pins "$lock" | single | join "$rootpins" - | awk '$2 != $3' | while read -r name want got; do
            echo "::warning file=$lock,title=Fuzz lockfile differs::$name is $got here, $want in Cargo.lock"
        done
        n=$(pins "$lock" | single | join "$rootpins" - | awk '$2 != $3' | wc -l)
        found=$((found + n))
    done
    rm -f "$rootpins"
    echo "lockcheck: $found package versions differ between fuzz lockfiles and Cargo.lock"
}

report() {
    status=0
    echo '| Workspace | Target | Mode | Outcome | Runs | Coverage | Corpus inputs | Seconds |'
    echo '|---|---|---|---|---:|---:|---:|---:|'
    sort "$@" | while IFS="$(printf '\t')" read -r ws t mode outcome execs cov inputs seconds; do
        echo "| $ws | $t | $mode | $outcome | $execs | $cov | $inputs | $seconds |"
    done
    if awk -F '\t' '$4 != "ok" { bad = 1 } END { exit !bad }' "$@"; then
        echo
        echo "Not ok: $(awk -F '\t' '$4 != "ok" { printf "%s/%s (%s) ", $1, $2, $4 }' "$@")"
        status=1
    fi
    # Every target of each workspace that reported (with FUZZ_REQUIRE_ALL=1, of every workspace)
    # must have a row.
    if [ "${FUZZ_REQUIRE_ALL:-0}" = 1 ]; then
        reported=$(workspaces)
    else
        reported=$(cut -f 1 "$@" | sort -u)
    fi
    for ws in $reported; do
        for t in $(targets "$ws"); do
            if ! awk -F '\t' -v w="$ws" -v t="$t" '$1 == w && $2 == t { found = 1 } END { exit !found }' "$@"; then
                echo
                echo "Never ran: fuzz/$ws $t"
                status=1
            fi
        done
    done
    return "$status"
}

cmd=${1:-}
[ $# -eq 0 ] || shift
case "$cmd" in
    workspaces) workspaces ;;
    prune-cache) prune_cache ;;
    targets) targets "${1:?workspace}" ;;
    affected) affected "${1:--}" ;;
    build) build "$@" ;;
    check) check "$@" ;;
    campaign) campaign "${1:?workspace}" "${2:?seconds}" ;;
    canary) canary ;;
    lockcheck) lockcheck ;;
    report) report "$@" ;;
    *) sed -n '2,/^set -eu/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
