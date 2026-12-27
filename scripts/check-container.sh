#!/bin/sh
# Exercise the image's package install, runtime user, and entrypoint independently of a Rust build,
# and check its Debian packages for vulnerabilities (scripts/check-image.sh, which needs osv-scanner).
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
image="picket-container-smoke:$$"
trap 'rm -rf "$work"; docker image rm "$image" >/dev/null 2>&1 || true' EXIT
cp -R packaging/docker "$work/context"
mkdir -p "$work/probe/DEBIAN" "$work/probe/usr/bin"
cat > "$work/probe/DEBIAN/control" <<'EOF'
Package: picket-core
Version: 0.0.1
Architecture: all
Depends: adduser
Maintainer: Picket <picket@localhost>
Description: Entrypoint probe for the container smoke test
EOF
cat > "$work/probe/usr/bin/picket-core" <<'EOF'
#!/bin/sh
set -eu
case "$1" in
    run)
        [ "$#" -eq 3 ] && [ "$2" = --data-dir ] && [ "$3" = /var/lib/picket-core ] || exit 1
        [ "$(id -u):$(id -g)" = 7443:7443 ] || exit 1
        touch "$3/container-smoke"
        ;;
    retry-upgrade|recover) ;;
    passwd)
        read -r line
        case "$line" in
            new-password) ;;
            # Survives, and exits 1, if the entrypoint left SIGINT ignored.
            interrupt) kill -INT "$$"; exit 1 ;;
            *) echo "passwd read '$line'" >&2; exit 1 ;;
        esac
        ;;
    *) exit 1 ;;
esac
exit "${PROBE_STATUS:-0}"
EOF
chmod 755 "$work/probe/usr/bin/picket-core"
dpkg-deb --build --root-owner-group "$work/probe" "$work/context/picket-core.deb"
# Takes under 30 s, most of it downloads.
timeout --kill-after=30s 5m docker build --tag "$image" "$work/context"
check_exit() {
    child_status=$1
    expected=$2
    shift 2
    actual=0
    docker run --rm --read-only -e "PROBE_STATUS=$child_status" "$image" "$@" || actual=$?
    if [ "$actual" -ne "$expected" ]; then
        echo "Expected ${1:-default} to return $expected for core exit $child_status, got $actual" >&2
        exit 1
    fi
}

# Only service startup translates EX_CONFIG to stop automatic restarts.
check_exit 0 0
check_exit 78 0
check_exit 42 42 run --data-dir /var/lib/picket-core
check_exit 78 78 retry-upgrade
check_exit 78 78 recover
check_exit 42 42 recover

# An offline command reads the container's input, and Ctrl-C stops it. check-packages.sh
# core-container changes a real core's password this way and signs in with it.
check_passwd() {
    input=$1
    expected=$2
    actual=0
    printf '%s\n' "$input" | docker run --rm -i --read-only "$image" passwd || actual=$?
    if [ "$actual" -ne "$expected" ]; then
        echo "Expected passwd to return $expected for the input '$input', got $actual" >&2
        exit 1
    fi
}
check_passwd new-password 0
check_passwd interrupt 130
scripts/check-image.sh "$image"
