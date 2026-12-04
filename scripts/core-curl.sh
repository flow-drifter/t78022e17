#!/bin/sh
# curl to the core the package checks run on loopback, with core's certificate verified (#55).
#
#   core-curl CURL_ARGUMENTS...   each https://127.0.0.1:PORT URL goes to that port, verified
#   core-curl --tls-name          the name core's certificate is checked against
#
# PICKET_CORE_TLS names a directory holding core's LAN CA root (ca.crt) and its web certificate
# (web.crt), as core's data directory does (lanca/; the default is the package's,
# /var/lib/picket-core/lanca). Both come from the files core wrote, never from the network.
#
# Core's web certificate carries its LAN names and addresses (web::web_cert_sans) and never
# loopback, which the root's name constraints don't allow. So curl still connects to
# 127.0.0.1:PORT and sends Host: 127.0.0.1:PORT, as before, but checks the certificate against a
# name it does carry: its first DNS name, else its first IPv4 address, else its first IPv6 address.
# Core issues no edge a certificate for its own names and addresses (lanca::edge_leaf_conflict),
# so only core's web certificate passes. package-transitions.py does the same with
# PICKET_E2_CA and PICKET_E2_TLS_NAME.
set -eu

dir=${PICKET_CORE_TLS:-/var/lib/picket-core/lanca}

die() {
	printf 'core-curl: %s\n' "$*" >&2
	exit 2
}

# The subjectAltName entries, one per line: "DNS:name" or "IP Address:addr".
sans() {
	openssl x509 -in "$dir/web.crt" -noout -ext subjectAltName | sed '1d' | tr ',' '\n' | sed 's/^[[:space:]]*//'
}

tls_name() {
	all=$(sans) || die "can't read the subjectAltName of $dir/web.crt"
	name=$(printf '%s\n' "$all" | sed -n 's/^DNS:\([^*].*\)$/\1/p' | head -n 1)
	[ -n "$name" ] || name=$(printf '%s\n' "$all" | sed -n 's/^IP Address:\([0-9.]*\)$/\1/p' | head -n 1)
	[ -n "$name" ] || name=$(printf '%s\n' "$all" | sed -n 's/^IP Address:\([0-9A-Fa-f:]*:[0-9A-Fa-f:]*\)$/\1/p' | head -n 1)
	[ -n "$name" ] || die "$dir/web.crt carries no DNS name or IP address"
	printf '%s\n' "$name"
}

[ -r "$dir/ca.crt" ] || die "can't read core's LAN CA root $dir/ca.crt"
name=$(tls_name)
if [ "${1:-}" = --tls-name ]; then
	printf '%s\n' "$name"
	exit 0
fi
case $name in
*:*) url_host="[$name]" ;;
*) url_host=$name ;;
esac

port=""
for a; do
	shift
	case $a in
	--insecure | -k* | -[!-]*k*) die "refusing $a: core's certificate is verified" ;;
	https://127.0.0.1:*)
		rest=${a#https://127.0.0.1:}
		p=${rest%%[/?#]*}
		case $p in '' | *[!0-9]*) die "no port in $a" ;; esac
		[ -z "$port" ] || [ "$port" = "$p" ] || die "one core port per call, got $port and $p"
		port=$p
		a="https://$url_host:$p${rest#"$p"}"
		;;
	https://* | http://*) die "only https://127.0.0.1:PORT URLs, got $a" ;;
	esac
	set -- "$@" "$a"
done
[ -n "$port" ] || die "no https://127.0.0.1:PORT URL"

# -q first: no ~/.curlrc (which could say insecure).
exec curl -q --cacert "$dir/ca.crt" --connect-to "$url_host:$port:127.0.0.1:$port" -H "Host: 127.0.0.1:$port" "$@"
