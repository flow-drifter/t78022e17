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
    exit-code) exit "$2" ;;
    *) exit 1 ;;
esac
EOF
chmod 755 "$work/probe/usr/bin/picket-core"
dpkg-deb --build --root-owner-group "$work/probe" "$work/context/picket-core.deb"
docker build --tag "$image" "$work/context"
docker run --rm --read-only "$image"
# The entrypoint maps core's EX_CONFIG (78) to success and propagates other failures.
docker run --rm "$image" exit-code 78
status=0
docker run --rm "$image" exit-code 42 || status=$?
[ "$status" -eq 42 ]
scripts/check-image.sh "$image"
