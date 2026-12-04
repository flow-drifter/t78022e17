#!/bin/sh
# Fetches the top lists the AdGuard parity test runs on (crates/picket-rules/tests/top_lists.rs,
# PARITY.md §4): the AdGuard DNS filter, EasyList, HaGeZi Pro and Threat Intelligence Feeds (adblock
# syntax) and FireHOL level 1, as one complete snapshot in a cache directory, never in the
# repository (decision 0013).
#
#   fetch-top-lists.sh                     fetch a new snapshot and make it current
#   fetch-top-lists.sh verify [SNAPSHOT]   check a snapshot's files against its MANIFEST.tsv
#                                          (default: the current one)
#   fetch-top-lists.sh reproduce MANIFEST  fetch the files a MANIFEST.tsv names again and check
#                                          that the bytes are the same
#
# Layout, under $PICKET_TOP_LISTS_DIR (default ~/.cache/picket/top-lists):
#
#   snapshots/<id>/    the five lists and MANIFEST.tsv
#   current            a symlink to the snapshot the test reads
#
# A snapshot is staged first and published only when every list arrived, so a failed fetch leaves
# the previous snapshot current. MANIFEST.tsv records, per list: name, bytes, SHA-256, the URL the
# bytes came from and the upstream revision. GitHub-hosted lists are fetched from the commit the
# branch pointed at ("git <sha>"), so `reproduce` gets the same bytes back; for the others the
# revision is the list's own "! Version:" or "! Last modified:" header ("-" without one), and `reproduce`
# reports when upstream has moved on. The snapshot id is the first 16 hex digits of the SHA-256 of
# the manifest's "<sha256>  <name>" lines, so it names the bytes, not the time.
set -eu

dir="${PICKET_TOP_LISTS_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/picket/top-lists}"
keep=3

# name, then the URL; "github:<owner>/<repo>/<branch>/<path>" is fetched from a pinned commit.
LISTS='adguard-dns.txt https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt
easylist.txt https://easylist.to/easylist/easylist.txt
hagezi-pro.txt github:hagezi/dns-blocklists/main/adblock/pro.txt
hagezi-tif.txt github:hagezi/dns-blocklists/main/adblock/tif.txt
firehol-level1.netset github:firehol/blocklist-ipsets/master/firehol_level1.netset'

die() {
	echo "fetch-top-lists: $*" >&2
	exit 1
}

get() { # url out
	curl -fsSL --proto '=https' --retry 2 --max-time 300 --max-filesize 104857600 -o "$2" "$1"
}

sha() {
	sha256sum "$1" | cut -d' ' -f1
}

# The snapshot id of a manifest (see the header).
manifest_id() {
	grep -v '^#' "$1" | awk -F'\t' '{ printf "%s  %s\n", $3, $1 }' | sha256sum | cut -c1-16
}

# Resolves "github:owner/repo/branch/path" to a raw URL at the branch's current commit.
pin() { # spec -> "url<TAB>revision"
	rest="${1#github:}"
	owner="${rest%%/*}"
	rest="${rest#*/}"
	repo="${rest%%/*}"
	rest="${rest#*/}"
	branch="${rest%%/*}"
	path="${rest#*/}"
	commit=$(git ls-remote "https://github.com/$owner/$repo" "refs/heads/$branch" | cut -f1) ||
		die "could not resolve $owner/$repo@$branch to a commit"
	printf '%s' "$commit" | grep -Eq '^[0-9a-f]{40}$' || die "unexpected commit id for $owner/$repo: $commit"
	printf 'https://raw.githubusercontent.com/%s/%s/%s/%s\tgit %s\n' "$owner" "$repo" "$commit" "$path" "$commit"
}

header_version() { # file
	v=$(head -n 40 "$1" | sed -n 's/^! *Version: *//p' | head -n 1 | tr -d '\r\t')
	m=$(head -n 40 "$1" | sed -n 's/^! *Last modified: *//p' | head -n 1 | tr -d '\r\t')
	if [ -n "$v" ]; then
		printf 'version %s' "$v"
	elif [ -n "$m" ]; then
		printf 'modified %s' "$m"
	else
		printf -- '-'
	fi
}

publish() { # staging-dir
	id=$(manifest_id "$1/MANIFEST.tsv")
	sed -i "1s/.*/# picket top-lists snapshot $id/" "$1/MANIFEST.tsv"
	if [ -d "$dir/snapshots/$id" ]; then
		rm -rf "$1"
		echo "same bytes as snapshot $id"
	else
		mv "$1" "$dir/snapshots/$id"
	fi
	ln -sfn "snapshots/$id" "$dir/current.new"
	mv -T "$dir/current.new" "$dir/current"
	# Keep the newest snapshots; the current one always stays.
	# shellcheck disable=SC2012 # snapshot names are hex ids
	ls -1t "$dir/snapshots" | tail -n "+$((keep + 1))" | while read -r old; do
		[ "$old" = "$id" ] || rm -rf "${dir:?}/snapshots/$old"
	done
	echo "snapshot $id is current: $dir/snapshots/$id"
}

stage() {
	mkdir -p "$dir/snapshots"
	staging=$(mktemp -d "$dir/snapshots/.staging.XXXXXX")
	trap 'rm -rf "$staging"' EXIT
}

fetch_all() {
	stage
	{
		echo '# picket top-lists snapshot (id set on publish)'
		echo "# fetched $(date -u +%Y-%m-%dT%H:%M:%SZ)"
		printf '# name\tbytes\tsha256\turl\trevision\n'
	} > "$staging/MANIFEST.tsv"
	while read -r name src; do
		case "$src" in
		github:*)
			pinned=$(pin "$src")
			url="${pinned%%	*}"
			rev="${pinned#*	}"
			get "$url" "$staging/$name"
			;;
		*)
			url="$src"
			get "$url" "$staging/$name"
			rev=$(header_version "$staging/$name")
			;;
		esac
		[ -s "$staging/$name" ] || die "$name is empty"
		printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$(wc -c < "$staging/$name" | tr -d ' ')" \
			"$(sha "$staging/$name")" "$url" "$rev" >> "$staging/MANIFEST.tsv"
		printf '%s\t%s lines\t%s\n' "$name" "$(wc -l < "$staging/$name" | tr -d ' ')" "$rev"
	done <<-EOF
		$LISTS
	EOF
	[ "$(grep -vc '^#' "$staging/MANIFEST.tsv")" -eq "$(echo "$LISTS" | wc -l)" ] || die "a list is missing"
	publish "$staging"
	trap - EXIT
}

verify() { # snapshot-dir
	m="$1/MANIFEST.tsv"
	[ -f "$m" ] || die "no MANIFEST.tsv in $1"
	bad=0
	while IFS="$(printf '\t')" read -r name bytes sum _url _rev; do
		case "$name" in '#'*) continue ;; esac
		safe_name "$name"
		if [ ! -f "$1/$name" ]; then
			echo "$name: missing"
			bad=1
		elif [ "$(sha "$1/$name")" != "$sum" ] || [ "$(wc -c < "$1/$name" | tr -d ' ')" != "$bytes" ]; then
			echo "$name: differs from the manifest"
			bad=1
		else
			echo "$name: ok"
		fi
	done < "$m"
	id=$(manifest_id "$m")
	head -n 1 "$m" | grep -q " $id\$" || {
		echo "the manifest's id isn't $id"
		bad=1
	}
	[ "$bad" -eq 0 ] || die "snapshot $1 doesn't match its manifest"
	echo "snapshot $id verified"
}

# A manifest's list name must be a plain file name: a manifest from elsewhere can't write or read
# outside the snapshot (no "/", no leading "." and so no "..").
safe_name() { # name
	case "$1" in
	"" | .* | */* | *[!A-Za-z0-9._-]*) die "bad list name in the manifest: $1" ;;
	esac
}

reproduce() { # manifest
	[ -f "$1" ] || die "no manifest $1"
	stage
	head -n 2 "$1" > "$staging/MANIFEST.tsv"
	printf '# name\tbytes\tsha256\turl\trevision\n' >> "$staging/MANIFEST.tsv"
	moved=0
	while IFS="$(printf '\t')" read -r name bytes sum url rev; do
		case "$name" in '#'*) continue ;; esac
		safe_name "$name"
		case "$url" in https://*) ;; *) die "$name: not an https URL: $url" ;; esac
		get "$url" "$staging/$name"
		if [ "$(sha "$staging/$name")" = "$sum" ]; then
			echo "$name: same bytes ($rev)"
		else
			echo "$name: upstream changed since the manifest ($rev, $url)"
			moved=1
		fi
		printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$bytes" "$sum" "$url" "$rev" >> "$staging/MANIFEST.tsv"
	done < "$1"
	[ "$moved" -eq 0 ] || die "not reproducible: a list changed upstream (the previous snapshot stays current)"
	publish "$staging"
	trap - EXIT
}

case "${1:-fetch}" in
fetch) fetch_all ;;
verify) verify "${2:-$dir/current}" ;;
reproduce)
	[ $# -eq 2 ] || die "usage: $0 reproduce MANIFEST.tsv"
	reproduce "$2"
	;;
*) die "usage: $0 [fetch | verify [SNAPSHOT] | reproduce MANIFEST.tsv]" ;;
esac
