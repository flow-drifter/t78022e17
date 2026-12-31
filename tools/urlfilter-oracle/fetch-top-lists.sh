#!/bin/sh
# Fetches the top lists the AdGuard parity test runs on (crates/picket-rules/tests/top_lists.rs and
# crates/picket-rules/PARITY.md §4): the AdGuard DNS filter, EasyList, HaGeZi Pro and Threat
# Intelligence Feeds (adblock syntax) and FireHOL level 1, as one complete snapshot in a cache
# directory, never in the repository (decision 0013).
#
#   fetch-top-lists.sh                     fetch a new snapshot and make it current
#   fetch-top-lists.sh verify [SNAPSHOT]   check a snapshot's files against its MANIFEST.tsv
#                                          (default: the current one)
#   fetch-top-lists.sh reproduce MANIFEST  fetch the files a MANIFEST.tsv names again, check that
#                                          the bytes are the same and make that snapshot current
#
# Layout, under $PICKET_TOP_LISTS_DIR (default ~/.cache/picket/top-lists):
#
#   snapshots/<id>/    the five lists and MANIFEST.tsv
#   current            a symlink to the newest snapshot
#
# A snapshot is immutable: it is built and verified in a work directory of its own, moved into place
# once complete, and never changed, repaired or deleted by this script afterwards. So a failed fetch
# leaves the previous snapshot current, and a run that resolved `current` once keeps reading the
# same bytes. Old snapshots stay until you delete their directories.
#
# MANIFEST.tsv records, per list: name, bytes, SHA-256, the URL the bytes came from and the upstream
# revision. Lists on GitHub and GitLab are fetched from the commit the branch pointed at ("git <sha>"),
# so `reproduce` gets the same bytes back while the host keeps that commit. HaGeZi's GitHub account has
# answered 404 since 2026-12-31, so its lists come from the author's GitLab mirror, which replaces its
# history with every update: its commits were gone within three weeks. For the others the
# revision is the list's own "! Version:" or "! Last modified:" header ("-" without one), and
# `reproduce` reports when upstream has moved on.
# The snapshot id is the first 16 hex digits of the SHA-256 of the manifest's "<sha256>  <name>"
# lines, so it names the bytes, not the time.
set -eu
unset CDPATH
LC_ALL=C
export LC_ALL

dir="${PICKET_TOP_LISTS_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/picket/top-lists}"
tab=$(printf '\t')

# name, then the URL; "github:<owner>/<repo>/<branch>/<path>", or the same with "gitlab:", is fetched
# from a pinned commit.
LISTS='adguard-dns.txt https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt
easylist.txt https://easylist.to/easylist/easylist.txt
hagezi-pro.txt gitlab:hagezi/mirror/main/dns-blocklists/adblock/pro.txt
hagezi-tif.txt gitlab:hagezi/mirror/main/dns-blocklists/adblock/tif.txt
firehol-level1.netset github:firehol/blocklist-ipsets/master/firehol_level1.netset'

die() {
	echo "fetch-top-lists: $*" >&2
	exit 1
}

get() { # url out
	from="$1"
	to="$2"
	# -q must come first, so a curlrc can't add another URL or redirect the output.
	curl -q --globoff -fsSL --proto '=https' --retry 2 --max-time 300 --max-filesize 104857600 -o "$to" "$from" ||
		die "could not fetch $from"
}

sha() { # file
	file="$1"
	sha256sum < "$file" | cut -d' ' -f1
}

size() { # file
	file="$1"
	wc -c < "$file" | tr -d ' '
}

# The snapshot id of manifest rows (see the header).
rows_id() { # file
	file="$1"
	awk -F'\t' '!/^#/ { printf "%s  %s\n", $3, $1 }' < "$file" | sha256sum | cut -c1-16
}

# Resolves "github:owner/repo/branch/path" or "gitlab:..." to a raw URL at the branch's current commit.
pin() { # spec -> "url<TAB>revision"
	host="${1%%:*}"
	rest="${1#*:}"
	owner="${rest%%/*}"
	rest="${rest#*/}"
	repo="${rest%%/*}"
	rest="${rest#*/}"
	branch="${rest%%/*}"
	path="${rest#*/}"
	ref=$(git ls-remote "https://$host.com/$owner/$repo.git" "refs/heads/$branch") ||
		die "could not resolve $owner/$repo@$branch to a commit"
	commit="${ref%%"$tab"*}"
	printf '%s\n' "$commit" | grep -Eqx '[0-9a-f]{40}' || die "unexpected commit id for $owner/$repo: $commit"
	case "$host" in
	github) raw="https://raw.githubusercontent.com/$owner/$repo/$commit" ;;
	*) raw="https://gitlab.com/$owner/$repo/-/raw/$commit" ;;
	esac
	printf '%s/%s\tgit %s\n' "$raw" "$path" "$commit"
}

# The list's own version, as printable ASCII: it goes into a tab-separated manifest.
header_version() { # file
	file="$1"
	v=$(head -n 40 "$file" | sed -n 's/^! *Version: *//p' | head -n 1 | tr -cd ' -~')
	m=$(head -n 40 "$file" | sed -n 's/^! *Last modified: *//p' | head -n 1 | tr -cd ' -~')
	if [ -n "$v" ]; then
		printf 'version %s' "$v"
	elif [ -n "$m" ]; then
		printf 'modified %s' "$m"
	else
		printf -- '-'
	fi
}

# Checks a manifest before any file it names is read or fetched: well-formed rows, each list of
# $LISTS exactly once and nothing else (so no name leaves the snapshot directory), https URLs, and
# the id of its rows in the first line, all in printable ASCII. Sets $id.
check_manifest() { # manifest
	manifest="$1"
	[ -f "$manifest" ] || die "no manifest $manifest"
	names=$(printf '%s\n' "$LISTS" | cut -d' ' -f1 | tr '\n' ' ')
	why=$(awk -F'\t' -v names="$names" '
		function bad(msg) { print msg; failed = 1; exit }
		BEGIN { n = split(names, list, " "); for (i = 1; i <= n; i++) want[list[i]] = 1 }
		/[^\t -~]/ { bad("line " NR " isn\047t printable ASCII") }
		/^#/ { next }
		NF != 5 { bad("line " NR " has " NF " columns, not 5") }
		!($1 in want) { bad("unexpected or repeated list name " $1) }
		{ delete want[$1] }
		$2 !~ /^(0|[1-9][0-9]*)$/ { bad("bad byte count for " $1 ": " $2) }
		length($3) != 64 || $3 ~ /[^0-9a-f]/ { bad("bad sha256 for " $1 ": " $3) }
		$4 !~ /^https:\/\/[!-~]+$/ { bad("not an https URL for " $1 ": " $4) }
		$5 == "" { bad("no revision for " $1) }
		END { if (!failed) for (name in want) print name " is missing" }
	' < "$manifest") || die "could not read $manifest"
	[ -z "$why" ] || die "bad manifest $manifest: $why"
	id=$(rows_id "$manifest")
	[ "$(head -n 1 "$manifest")" = "# picket top-lists snapshot $id" ] || die "bad manifest $manifest: its id isn't $id"
}

verify() { # snapshot-dir; sets $id
	named="$1"
	# Resolved once: `current` can move to another snapshot meanwhile.
	snapshot=$(cd -P -- "$named" && pwd) || die "no snapshot directory $named"
	check_manifest "$snapshot/MANIFEST.tsv"
	bad=0
	while IFS="$tab" read -r name bytes sum _url _rev || [ -n "$name" ]; do
		case "$name" in '#'*) continue ;; *) ;; esac
		if [ ! -f "$snapshot/$name" ]; then
			echo "$name: missing"
			bad=1
		elif [ "$(sha "$snapshot/$name")" != "$sum" ] || [ "$(size "$snapshot/$name")" != "$bytes" ]; then
			echo "$name: differs from the manifest"
			bad=1
		else
			echo "$name: ok"
		fi
	done < "$snapshot/MANIFEST.tsv" || bad=1
	[ "$bad" -eq 0 ] || die "snapshot $snapshot doesn't match its manifest"
	echo "snapshot $id verified"
}

# Sets $staging, a new directory to build a snapshot in, on the cache's file system.
stage() {
	mkdir -p "$dir/snapshots"
	work=$(mktemp -d "$dir/.work.XXXXXX")
	trap 'rm -rf "$work"' EXIT
	trap 'exit 1' HUP INT TERM
	staging="$work/snapshot"
	mkdir "$staging"
}

# Verifies the staged snapshot, moves it to snapshots/<id> and points `current` at it. The id names
# the bytes, so an existing snapshots/<id> is the same snapshot: it is checked and kept as it is.
publish() {
	verify "$staging"
	new="$id"
	target="$dir/snapshots/$new"
	if [ -e "$target" ]; then
		(verify "$target" && [ "$id" = "$new" ]) > /dev/null ||
			die "$target exists but is damaged: delete it and run this again"
	else
		mv -T "$staging" "$target"
	fi
	ln -s "snapshots/$new" "$work/current"
	mv -T "$work/current" "$dir/current"
	echo "snapshot $new is current: $target"
}

fetch_all() {
	stage
	rows="$work/rows"
	while read -r name src; do
		case "$src" in
		github:* | gitlab:*)
			pinned=$(pin "$src")
			url="${pinned%%"$tab"*}"
			rev="${pinned#*"$tab"}"
			get "$url" "$staging/$name"
			;;
		*)
			url="$src"
			get "$url" "$staging/$name"
			rev=$(header_version "$staging/$name")
			;;
		esac
		[ -s "$staging/$name" ] || die "$name is empty"
		printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$(size "$staging/$name")" "$(sha "$staging/$name")" \
			"$url" "$rev" >> "$rows"
		printf '%s\t%s lines\t%s\n' "$name" "$(wc -l < "$staging/$name" | tr -d ' ')" "$rev"
	done <<-EOF
		$LISTS
	EOF
	{
		echo "# picket top-lists snapshot $(rows_id "$rows")"
		echo "# fetched $(date -u +%Y-%m-%dT%H:%M:%SZ)"
		printf '# name\tbytes\tsha256\turl\trevision\n'
		cat "$rows"
	} > "$staging/MANIFEST.tsv"
	publish
}

reproduce() { # manifest
	input="$1"
	[ -f "$input" ] || die "no manifest $input"
	stage
	cat < "$input" > "$staging/MANIFEST.tsv"
	check_manifest "$staging/MANIFEST.tsv"
	moved=0
	while IFS="$tab" read -r name _bytes sum url rev || [ -n "$name" ]; do
		case "$name" in '#'*) continue ;; *) ;; esac
		get "$url" "$staging/$name"
		if [ "$(sha "$staging/$name")" = "$sum" ]; then
			echo "$name: same bytes ($rev)"
		else
			echo "$name: upstream changed since the manifest ($rev, $url)"
			moved=1
		fi
	done < "$staging/MANIFEST.tsv"
	[ "$moved" -eq 0 ] || die "not reproducible: a list changed upstream (the previous snapshot stays current)"
	publish
}

usage="usage: $0 [fetch | verify [SNAPSHOT] | reproduce MANIFEST.tsv]"
case "${1:-fetch}" in
fetch) [ $# -le 1 ] || die "$usage"; fetch_all ;;
verify) [ $# -le 2 ] || die "$usage"; verify "${2:-$dir/current}" ;;
reproduce) [ $# -eq 2 ] || die "$usage"; reproduce "$2" ;;
*) die "$usage" ;;
esac
