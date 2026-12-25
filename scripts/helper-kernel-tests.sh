#!/bin/sh
# Runs picket-edge-helper's real-kernel test (apps/picket-edge-helper/tests/kernel.rs) once per
# iptables backend and checks that each run completed (#199). For a disposable Linux host, such
# as CI's runner or a VM: it loads netfilter modules, lifts Ubuntu's user-namespace restriction
# and switches the iptables alternatives (the previous ones are put back on exit).
#
#   scripts/helper-kernel-tests.sh [legacy] [nft]        # default: both
#
# Root steps go through sudo unless already root; cargo runs as the invoking user.
#   CARGO_PROFILE                 cargo profile to build the test with (default: dev)
#   HELPER_KERNEL_TEST_BIN        already-built kernel test executable (optional)
#   HELPER_KERNEL_EVIDENCE_DIR    where each backend's evidence goes (default: target/helper-kernel)
# With GITHUB_STEP_SUMMARY set, a table of the runs is appended to it.
#
# A run counts only when the test wrote its evidence (written after the run completed) naming
# the backend asked for. A missing prerequisite fails the run; nothing here skips.
#
# It changes the host (modules, a sysctl, the alternatives, /run/xtables.lock's owner) and puts
# the sysctl, the alternatives and the lock back on exit. Outside GitHub Actions it runs only with
# HELPER_KERNEL_DISPOSABLE=1.
set -eu

if [ "${GITHUB_ACTIONS:-}" != true ] && [ "${HELPER_KERNEL_DISPOSABLE:-}" != 1 ]; then
    echo "helper-kernel-tests.sh changes host settings as root; run it in CI or set HELPER_KERNEL_DISPOSABLE=1 on a disposable machine" >&2
    exit 2
fi

backends=${*:-legacy nft}
profile=${CARGO_PROFILE:-dev}
evidence_dir=${HELPER_KERNEL_EVIDENCE_DIR:-target/helper-kernel}
summary=${GITHUB_STEP_SUMMARY:-/dev/null}

# What the test's sets, matches and targets need (ipset types: hash:ip, hash:net, hash:net,net;
# UniFi layouts: comment, conntrack, limit, set, udp, NFLOG, REJECT). Loaded here because a
# module never loads from inside the test's user namespace.
common_modules="x_tables nf_conntrack xt_conntrack xt_comment xt_limit xt_tcpudp xt_set xt_NFLOG
xt_multiport xt_connbytes xt_addrtype nfnetlink_log ebt_mark nft_compat nf_reject_ipv4 nf_reject_ipv6 ip_set ip_set_hash_ip ip_set_hash_net ip_set_hash_netnet veth"
legacy_modules="ip_tables iptable_filter iptable_mangle ip6_tables ip6table_filter ip6table_mangle ipt_REJECT ip6t_REJECT"
nft_modules="nf_tables nft_reject nft_reject_inet"

as_root() {
    if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi
}

run_kernel_test() {
    if [ -n "${HELPER_KERNEL_TEST_BIN:-}" ]; then
        "$HELPER_KERNEL_TEST_BIN" --exact kernel --nocapture
    else
        cargo test --profile "$profile" --locked -p picket-edge-helper --test kernel -- --exact kernel --nocapture
    fi
}

# A module is present when it loads or is built into the running kernel.
load_modules() {
    builtin="/lib/modules/$(uname -r)/modules.builtin"
    for m in "$@"; do
        if as_root modprobe -q "$m" 2>/dev/null; then
            continue
        fi
        if [ -f "$builtin" ] && grep -q "/$m\.ko" "$builtin"; then
            continue
        fi
        echo "::warning title=Helper kernel tests::module $m neither loads nor is listed as built in" >&2
        unconfirmed="$unconfirmed $m"
    done
}

# The alternatives, the user-namespace sysctl and the xtables lock are put back as they were.
alternatives=""
userns_was=""
lock_was=""
# shellcheck disable=SC2329 # run by the EXIT trap
restore_host() {
    for pair in $alternatives; do
        as_root update-alternatives --quiet --set "${pair%%=*}" "${pair#*=}" || true
    done
    [ -z "$userns_was" ] || as_root sysctl -q -w "kernel.apparmor_restrict_unprivileged_userns=$userns_was" || true
    case "$lock_was" in
        "") ;;
        absent) as_root rm -f /run/xtables.lock || true ;;
        *) as_root chown "${lock_was% *}" /run/xtables.lock && as_root chmod "${lock_was#* }" /run/xtables.lock || true ;;
    esac
}
trap restore_host EXIT

# iptables-legacy takes /run/xtables.lock (root's, 0600, or created in root's /run) even inside the
# test's user namespace, where the runner is root only by mapping: it couldn't open it. The lock is
# lent to the invoking user for the run (the helper clears the environment, so XTABLES_LOCKFILE
# can't point elsewhere).
lend_xtables_lock() {
    [ "$(id -u)" -ne 0 ] || return 0
    [ -n "$lock_was" ] || {
        if [ -e /run/xtables.lock ]; then
            lock_was=$(stat -c '%u:%g %a' /run/xtables.lock)
        else
            lock_was=absent
        fi
    }
    as_root touch /run/xtables.lock
    as_root chown "$(id -u):$(id -g)" /run/xtables.lock
    as_root chmod 0600 /run/xtables.lock
}

use_backend() {
    want=$1
    for name in iptables ip6tables; do
        target=/usr/sbin/$name-$want
        current=$(readlink "/etc/alternatives/$name" 2>/dev/null || true)
        if [ "$current" = "$target" ]; then
            continue
        fi
        command -v update-alternatives >/dev/null || {
            echo "can't switch $name to $want: no update-alternatives (and $name is ${current:-not an alternative})" >&2
            return 1
        }
        [ -x "$target" ] || { echo "$target is missing: install iptables with both backends" >&2; return 1; }
        case " $alternatives " in *" $name="*) ;; *) [ -z "$current" ] || alternatives="$alternatives $name=$current" ;; esac
        as_root update-alternatives --quiet --set "$name" "$target"
    done
}

command -v unshare >/dev/null || { echo "unshare is missing: install util-linux" >&2; exit 1; }
command -v nsenter >/dev/null || { echo "nsenter is missing: install util-linux" >&2; exit 1; }
command -v ip >/dev/null || { echo "ip is missing: install iproute2" >&2; exit 1; }
restrict=/proc/sys/kernel/apparmor_restrict_unprivileged_userns
if [ "$(id -u)" -ne 0 ] && [ -f "$restrict" ] && [ "$(cat "$restrict")" != 0 ]; then
    # Ubuntu 24.04 refuses `unshare -r` to unprivileged users by default.
    userns_was=$(cat "$restrict")
    as_root sysctl -q -w kernel.apparmor_restrict_unprivileged_userns=0
fi

mkdir -p "$evidence_dir"
# Absolute: cargo runs the test from the crate's directory.
evidence_dir=$(cd "$evidence_dir" && pwd)
{
    echo '| Backend | Result | iptables | Kernel |'
    echo '|---|---|---|---|'
} >> "$summary"

status=0
for backend in $backends; do
    unconfirmed=""
    case "$backend" in
        legacy) modules="$common_modules $legacy_modules" ;;
        nft) modules="$common_modules $nft_modules" ;;
        *) echo "unknown backend $backend: use legacy or nft" >&2; exit 2 ;;
    esac
    # shellcheck disable=SC2086 # one word per module
    load_modules $modules
    evidence="$evidence_dir/$backend.json"
    rm -f "$evidence"
    echo "::group::helper kernel test, $backend"
    result=failed
    if [ "$backend" = legacy ]; then lend_xtables_lock; fi
    if use_backend "$backend" \
        && PICKET_HELPER_KERNEL_TESTS=1 PICKET_HELPER_KERNEL_BACKEND="$backend" \
            PICKET_HELPER_KERNEL_EVIDENCE="$evidence" \
            run_kernel_test; then
        if [ -f "$evidence" ] && grep -q '"completed":true' "$evidence" \
            && grep -q "\"backend\":\"$backend\"" "$evidence"; then
            result=completed
        else
            echo "the test passed but left no evidence of a completed $backend run" >&2
        fi
    fi
    echo "::endgroup::"
    if [ "$result" = completed ]; then
        iptables=$(sed -n 's/.*"iptables":"\([^"]*\)".*/\1/p' "$evidence")
        kernel=$(sed -n 's/.*"kernel":"\([^"]*\)".*/\1/p' "$evidence")
        echo "| $backend | completed | $iptables | $kernel |" >> "$summary"
        echo "helper kernel test, $backend: completed ($iptables, kernel $kernel)"
    else
        status=1
        note="failed"
        [ -z "$unconfirmed" ] || note="failed; modules not confirmed:$unconfirmed"
        echo "| $backend | $note | | $(uname -r) |" >> "$summary"
        echo "helper kernel test, $backend: $note" >&2
    fi
done
exit "$status"
