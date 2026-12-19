#!/bin/sh
# The runner image behind a proxy (#324, compose.proxy-test.yml): `check` through an HTTP CONNECT
# proxy and a SOCKS5 proxy reports each route and gets the list; without a proxy it fails (the
# runner's network has no other way out). Then `collect` keeps its database on the /data volume
# as the image's non-root user.
#
# Usage: proxy-test.sh <image>
set -eu
image=${1:?usage: proxy-test.sh <image>}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
compose() {
    IMAGE=$image WORK=$work docker compose -f "$here/compose.proxy-test.yml" "$@"
}
cleanup() {
    compose logs --no-color lists connect-proxy socks-proxy || true
    compose down --volumes --remove-orphans || true
    rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/www" "$work/tls" "$work/cfg"
printf 'one.example\ntwo.example\n' > "$work/www/list.txt"

# A test CA and the list server's certificate for lists.test.
tls=$work/tls
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=proxy-test-ca \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign \
    -keyout "$tls/ca.key" -out "$tls/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=lists.test \
    -keyout "$tls/server.key" -out "$tls/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:lists.test\nextendedKeyUsage=serverAuth\n' > "$tls/ext"
openssl x509 -req -in "$tls/server.csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial \
    -days 1 -extfile "$tls/ext" -out "$tls/server.pem" 2>/dev/null
chmod -R a+rX "$work"

compose up --detach --wait lists connect-proxy socks-proxy

# Docker picks the subnets, so a proxy's address on `inside` is known only once it is up. The
# runner's config needs it as a number: Picket takes no host name for a proxy. The network is
# named after the project, which COMPOSE_PROJECT_NAME can change, so read it from the container.
inside_address() {
    service=$1
    docker inspect -f '{{(index .NetworkSettings.Networks (printf "%s_inside" (index .Config.Labels "com.docker.compose.project"))).IPAddress}}' \
        "$(compose ps -q "$service")"
}
connect=$(inside_address connect-proxy):3128
socks=$(inside_address socks-proxy):1080

# One config per route: the `http` module, the test CA as the provider's trust store.
python3 - "$work" "$connect" "$socks" <<'PY'
import json, pathlib, sys
work = pathlib.Path(sys.argv[1])
ca = (work / "tls/ca.pem").read_text()
proxies = {
    "http": {"id": "http", "name": "HTTP CONNECT", "protocol": "http", "address": sys.argv[2]},
    "socks5": {"id": "socks5", "name": "SOCKS5", "protocol": "socks5", "address": sys.argv[3]},
    "direct": None,
}
for name, proxy in proxies.items():
    cfg = {
        "config": {"url": "https://lists.test:8443/list.txt"},
        "files": [{"file": "response", "format": "plain"}],
        "trust_store": "test",
        "trust_stores": [{"id": "test", "name": "Test CA", "pem": ca, "mozilla_roots": False}],
    }
    if proxy:
        cfg["proxy"] = proxy
    (work / "cfg" / f"{name}.json").write_text(json.dumps(cfg))
PY
chmod a+r "$work"/cfg/*

for route in "http $connect (proxy http)" "socks5 $socks (proxy socks5)"; do
    kind=${route%% *}
    out=$(compose run --rm runner check --module http --config "/cfg/$kind.json")
    printf '%s\n' "$out"
    printf '%s\n' "$out" | grep -qxF "route: $route"
    printf '%s\n' "$out" | grep -qxF 'file response: changed'
done

if out=$(compose run --rm runner check --module http --config /cfg/direct.json 2>&1); then
    printf '%s\n' "$out"
    echo 'a check without a proxy reached the list server' >&2
    exit 1
fi
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -qxF 'route: direct'

# The database on the /data volume, written as the image's user.
[ "$(docker image inspect -f '{{.Config.User}}' "$image")" = 7444:7444 ]
[ "$(compose run --rm --entrypoint id runner -u)" != 0 ]
compose run --rm runner collect --module http --config /cfg/http.json --db /data/list.sqlite
compose run --rm runner export --db /data/list.sqlite --file response | grep -qxF two.example
echo 'proxy test passed'
