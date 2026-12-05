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
# 127.0.0.1:PORT and sends Host: 127.0.0.1:PORT, as before, but verifies the certificate against
# that root alone, checks it against a name it does carry (its first DNS name, else its first IPv4
# address, else its first IPv6 address), and pins its public key to web.crt's: with no web.names,
# core's name is the synthesized core.<zone>, which an edge's listener certificate from the same
# root may also carry. package-transitions.py does the same with PICKET_E2_CA,
# PICKET_E2_TLS_NAME and PICKET_E2_CERT.
set -eu

dir=${PICKET_CORE_TLS:-/var/lib/picket-core/lanca}

die() {
	printf 'core-curl: %s\n' "$*" >&2
	exit 2
}

tls_name() {
	ext=$(openssl x509 -in "$dir/web.crt" -noout -ext subjectAltName) || die "can't read the subjectAltName of $dir/web.crt"
	# One entry per line: "DNS:name" or "IP Address:addr".
	all=$(printf '%s\n' "$ext" | sed '1d' | tr ',' '\n' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
	name=$(printf '%s\n' "$all" | sed -n 's/^DNS:\([^*].*\)$/\1/p' | head -n 1)
	[ -n "$name" ] || name=$(printf '%s\n' "$all" | sed -n 's/^IP Address:\([0-9.]*\)$/\1/p' | head -n 1)
	[ -n "$name" ] || name=$(printf '%s\n' "$all" | sed -n 's/^IP Address:\([0-9A-Fa-f:]*:[0-9A-Fa-f:]*\)$/\1/p' | head -n 1)
	[ -n "$name" ] || die "$dir/web.crt carries no DNS name or IP address"
	printf '%s\n' "$name"
}

[ -r "$dir/ca.crt" ] || die "can't read core's LAN CA root $dir/ca.crt"
[ -r "$dir/web.crt" ] || die "can't read core's web certificate $dir/web.crt"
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
		case $p in
		'' | *[!0-9]*) die "no port in $a" ;;
		*) ;;
		esac
		[ -z "$port" ] || [ "$port" = "$p" ] || die "one core port per call, got $port and $p"
		port=$p
		a="https://$url_host:$p${rest#"$p"}"
		;;
	https://* | http://*) die "only https://127.0.0.1:PORT URLs, got $a" ;;
	*) ;;
	esac
	set -- "$@" "$a"
done
[ -n "$port" ] || die "no https://127.0.0.1:PORT URL"

# The SHA-256 of web.crt's public key, for --pinnedpubkey.
spki=$(openssl x509 -in "$dir/web.crt" -noout -pubkey) || die "can't read the public key of $dir/web.crt"
pin=$(printf '%s\n' "$spki" | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)
[ -n "$pin" ] || die "can't hash the public key of $dir/web.crt"

# -q first: no ~/.curlrc (which could say insecure). --capath "$dir": it holds no <hash>.0 files,
# so the system's CA directory isn't trusted besides the root. --connect-to with an empty host
# matches the URL's host in any form (curl writes IPv6 addresses compressed), and --noproxy keeps
# a proxy from the environment out.
exec curl -q --noproxy '*' --cacert "$dir/ca.crt" --capath "$dir" --pinnedpubkey "sha256//$pin" \
	--connect-to ":$port:127.0.0.1:$port" -H "Host: 127.0.0.1:$port" "$@"
