#!/bin/sh
# Live HTTP smoke test: exercise tools/workload's Core client against a built picket-core binary.
set -eu

repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)

if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    case "$CARGO_TARGET_DIR" in
        /*) target_dir="$CARGO_TARGET_DIR" ;;
        *) target_dir="$(pwd)/$CARGO_TARGET_DIR" ;;
    esac
else
    target_dir="$repo_root/target"
fi

if [ -n "${PICKET_CORE_BIN:-}" ]; then
    if [ ! -f "$PICKET_CORE_BIN" ] || [ ! -x "$PICKET_CORE_BIN" ]; then
        echo "check-workload-smoke: PICKET_CORE_BIN is not an executable file: $PICKET_CORE_BIN" >&2
        exit 1
    fi
    case "$PICKET_CORE_BIN" in
        /*) core_bin="$PICKET_CORE_BIN" ;;
        *) core_bin="$(pwd)/$PICKET_CORE_BIN" ;;
    esac
elif [ "${PICKET_CORE_BUILT:-false}" = true ] && [ -f "$target_dir/ci/picket-core" ] && [ -x "$target_dir/ci/picket-core" ]; then
    core_bin="$target_dir/ci/picket-core"
    echo "check-workload-smoke: reusing $core_bin" >&2
else
    echo "check-workload-smoke: building picket-core (profile ci)" >&2
    CARGO_TARGET_DIR="$target_dir" \
        cargo build --manifest-path "$repo_root/Cargo.toml" --profile ci --locked -p picket-core --bin picket-core
    core_bin="$target_dir/ci/picket-core"
fi

if [ ! -f "$core_bin" ] || [ ! -x "$core_bin" ]; then
    echo "check-workload-smoke: picket-core binary is missing or not executable: $core_bin" >&2
    exit 1
fi

export CARGO_TARGET_DIR="$target_dir"
export PICKET_CORE_BIN="$core_bin"
if [ -n "${PICKET_WORKLOAD_TEST_BIN:-}" ]; then
    # libtest exits successfully even if an exact filter matches nothing.
    test_name=api::tests::core_http_smoke
    "$PICKET_WORKLOAD_TEST_BIN" --ignored --exact "$test_name" --list | grep -Fx "$test_name: test" >/dev/null
    exec "$PICKET_WORKLOAD_TEST_BIN" --ignored --exact "$test_name" --nocapture
fi
exec cargo test --manifest-path "$repo_root/tools/workload/Cargo.toml" \
    --profile ci --locked --bin picket-workload -- --ignored --exact api::tests::core_http_smoke --nocapture
