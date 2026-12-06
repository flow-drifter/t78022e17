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
# the previous snapshot current. MANIFEST.tsv is UTF-8 and records, per list: name, bytes, SHA-256,
# the URL the bytes came from and the upstream revision. GitHub-hosted lists are fetched from the
# commit the branch pointed at ("git <sha>"), so `reproduce` gets the same bytes back; for the
# others the revision is the list's own "! Version:" or "! Last modified:" header ("-" without
# one), and `reproduce` reports when upstream has moved on. The snapshot id is the first 16 hex
# digits of the SHA-256 of the manifest's "<sha256>  <name>" lines, so it names the bytes, not the
# time.
set -eu
unset CDPATH
LC_ALL=C
export LC_ALL

dir="${PICKET_TOP_LISTS_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/picket/top-lists}"
keep=3
MANIFEST_NAME='MANIFEST.tsv'
tab=$(printf '\t')
cr=$(printf '\r')
nl='
'

# name, then the URL; "github:<owner>/<repo>/<branch>/<path>" is fetched from a pinned commit.
LISTS='adguard-dns.txt https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt
easylist.txt https://easylist.to/easylist/easylist.txt
hagezi-pro.txt github:hagezi/dns-blocklists/main/adblock/pro.txt
hagezi-tif.txt github:hagezi/dns-blocklists/main/adblock/tif.txt
firehol-level1.netset github:firehol/blocklist-ipsets/master/firehol_level1.netset'

err() { printf 'fetch-top-lists: %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }
get() { curl -fsSL --proto '=https' --retry 2 --max-time 300 --max-filesize 104857600 -o "$2" "$1"; }
sha() { out=$(sha256sum < "$1") || return 1; printf '%s\n' "${out%% *}"; }
file_bytes() { out=$(wc -c < "$1") || return 1; printf '%s\n' "$(printf '%s' "$out" | tr -d ' \t')"; }

is_valid_utf8() { iconv -f UTF-8 -t UTF-16LE >/dev/null 2>&1; }

check_regular_file() { # path label
	[ ! -L "$1" ] || { err "$2 must be a regular file, not a symlink: $1"; return 1; }
	[ -f "$1" ] || { err "$2 is missing or not a regular file: $1"; return 1; }
	[ -r "$1" ] || { err "$2 is unreadable: $1"; return 1; }
}

# Plain filename only, and never the manifest filename itself.
safe_name() {
	case "$1" in "" | "$MANIFEST_NAME" | .* | */* | *[!A-Za-z0-9._-]*) return 1 ;; *) return 0 ;; esac
}

is_expected_name() {
	while IFS= read -r entry || [ -n "$entry" ]; do
		[ -n "$entry" ] && [ "${entry%% *}" = "$1" ] && return 0
	done <<-EOF
		$LISTS
	EOF
	return 1
}

is_canonical_uint() { case "$1" in 0) return 0 ;; "" | 0* | *[!0-9]*) return 1 ;; *) return 0 ;; esac; }
is_hex_len() { [ "${#1}" -eq "$2" ] || return 1; case "$1" in *[!0-9a-f]*) return 1 ;; *) return 0 ;; esac; }

split_manifest_row() { # line -> sets row_name, row_bytes, row_sum, row_url, row_rev
	rest="$1"
	case "$rest" in *"$tab"*) row_name=${rest%%"$tab"*}; rest=${rest#*"$tab"} ;; *) return 1 ;; esac
	case "$rest" in *"$tab"*) row_bytes=${rest%%"$tab"*}; rest=${rest#*"$tab"} ;; *) return 1 ;; esac
	case "$rest" in *"$tab"*) row_sum=${rest%%"$tab"*}; rest=${rest#*"$tab"} ;; *) return 1 ;; esac
	case "$rest" in *"$tab"*) row_url=${rest%%"$tab"*}; rest=${rest#*"$tab"} ;; *) return 1 ;; esac
	case "$rest" in *"$tab"*) return 1 ;; esac
	row_rev="$rest"
}

# Validates a regular UTF-8 MANIFEST.tsv without opening or downloading any list file.
# Sets validated_manifest_id, validated_rows, and validated_comments on success.
validate_manifest() { # manifest require-https [expected-id]
	manifest="$1"; require_https="$2"; want_id="${3:-}"
	validated_manifest_id=""; validated_rows=""; validated_comments=""

	check_regular_file "$manifest" "manifest" || return 1
	raw_bytes=$(file_bytes "$manifest") || { err "cannot read manifest $manifest"; return 1; }
	clean_bytes=$(tr -d '\000' < "$manifest" | wc -c | tr -d ' \t') || { err "cannot read manifest $manifest"; return 1; }
	[ "$raw_bytes" = "$clean_bytes" ] || { err "NUL byte in manifest: $manifest"; return 1; }
	is_valid_utf8 < "$manifest" || { err "manifest is not valid UTF-8: $manifest"; return 1; }

	col_header=$(printf '# name\tbytes\tsha256\turl\trevision')
	line_no=0; header=""; seen=" "; id_input=""
	while IFS= read -r line || [ -n "$line" ]; do
		line_no=$((line_no + 1))
		case "$line" in *"$cr"*) err "carriage return in manifest: $manifest"; return 1 ;; esac
		if [ "$line_no" -eq 1 ]; then
			header="$line"
			case "$header" in '# picket top-lists snapshot '*) continue ;; *) err "bad manifest header in $manifest: $header"; return 1 ;; esac
		fi
		case "$line" in
		"$col_header") continue ;;
		'#'*) validated_comments="${validated_comments}${line}${nl}"; continue ;;
		"") err "blank line in manifest: $manifest"; return 1 ;;
		esac
		split_manifest_row "$line" || { err "bad manifest row in $manifest: $line"; return 1; }
		safe_name "$row_name" || { err "bad list name in the manifest: $row_name"; return 1; }
		is_expected_name "$row_name" || { err "unexpected list name in the manifest: $row_name"; return 1; }
		case "$seen" in *" $row_name "*) err "duplicate list name in the manifest: $row_name"; return 1 ;; esac
		seen="${seen}${row_name} "
		is_canonical_uint "$row_bytes" || { err "bad byte count for $row_name in the manifest: $row_bytes"; return 1; }
		is_hex_len "$row_sum" 64 || { err "bad sha256 for $row_name in the manifest: $row_sum"; return 1; }
		case "$row_url" in "" | *[[:space:]]* | *[[:cntrl:]]*) err "bad URL for $row_name in the manifest: $row_url"; return 1 ;; esac
		if [ "$require_https" -eq 1 ]; then
			case "$row_url" in https://?*) ;; *) err "$row_name: not an https URL: $row_url"; return 1 ;; esac
		fi
		[ -n "$row_rev" ] || { err "missing revision for $row_name in the manifest"; return 1; }
		id_input="${id_input}${row_sum}  ${row_name}${nl}"
		validated_rows="${validated_rows}${line}${nl}"
	done < "$manifest"

	[ "$line_no" -gt 0 ] || { err "empty manifest: $manifest"; return 1; }
	missing=""
	while IFS= read -r entry || [ -n "$entry" ]; do
		[ -n "$entry" ] || continue
		expected="${entry%% *}"
		case "$seen" in *" $expected "*) ;; *) missing="${missing:+$missing, }$expected" ;; esac
	done <<-EOF
		$LISTS
	EOF
	[ -z "$missing" ] || { err "incomplete manifest $manifest: missing $missing"; return 1; }
	id=$(printf '%s' "$id_input" | sha256sum | cut -c1-16)
	[ "$header" = "# picket top-lists snapshot $id" ] || { err "the manifest's id isn't $id"; return 1; }
	[ -z "$want_id" ] || [ "$id" = "$want_id" ] || { err "snapshot id mismatch: expected $want_id, got $id"; return 1; }
	validated_manifest_id="$id"
}

pin() { # github:owner/repo/branch/path -> "url<TAB>revision"
	rest="${1#github:}"
	owner="${rest%%/*}"; rest="${rest#*/}"
	repo="${rest%%/*}"; rest="${rest#*/}"
	branch="${rest%%/*}"; path="${rest#*/}"
	commit=$(git ls-remote "https://github.com/$owner/$repo" "refs/heads/$branch" | cut -f1) ||
		die "could not resolve $owner/$repo@$branch to a commit"
	is_hex_len "$commit" 40 || die "unexpected commit id for $owner/$repo: $commit"
	printf 'https://raw.githubusercontent.com/%s/%s/%s/%s\tgit %s\n' "$owner" "$repo" "$commit" "$path" "$commit"
}

header_version() { # file
	v=$(head -n 40 "$1" | sed -n 's/^! *Version: *//p' | head -n 1 | tr -d '\000\r\t')
	m=$(head -n 40 "$1" | sed -n 's/^! *Last modified: *//p' | head -n 1 | tr -d '\000\r\t')
	if [ -n "$v" ] && printf '%s' "$v" | is_valid_utf8; then
		printf 'version %s' "$v"
	elif [ -n "$m" ] && printf '%s' "$m" | is_valid_utf8; then
		printf 'modified %s' "$m"
	else
		printf -- '-'
	fi
}

# Pins the snapshot directory once so symlink updates cannot switch snapshots mid-verification,
# reads MANIFEST.tsv once, and verifies every regular list file against it.
verify_dir() { # snapshot-dir [expected-id]
	want_id="${2:-}"
	snap_dir=$(cd -P -- "$1" 2>/dev/null && pwd -P) || { err "snapshot directory not found: $1"; return 1; }
	validate_manifest "$snap_dir/$MANIFEST_NAME" 0 "$want_id" || return 1
	id="$validated_manifest_id"; rows="$validated_rows"; bad=0
	while IFS= read -r line || [ -n "$line" ]; do
		[ -n "$line" ] || continue
		split_manifest_row "$line" || return 1
		target="$snap_dir/$row_name"
		if [ -L "$target" ]; then
			echo "$row_name: symlink not allowed"; bad=1
		elif [ ! -f "$target" ]; then
			echo "$row_name: missing"; bad=1
		elif [ ! -r "$target" ]; then
			echo "$row_name: unreadable"; bad=1
		else
			actual_sum=$(sha "$target") || actual_sum=""
			actual_bytes=$(file_bytes "$target") || actual_bytes=""
			if [ "$actual_sum" != "$row_sum" ] || [ "$actual_bytes" != "$row_bytes" ]; then
				echo "$row_name: differs from the manifest"; bad=1
			else
				echo "$row_name: ok"
			fi
		fi
	done <<-EOF
		$rows
	EOF
	[ "$bad" -eq 0 ] || { err "snapshot $snap_dir doesn't match its manifest"; return 1; }
	echo "snapshot $id verified"
}

switch_current() { # cache-dir rel-target
	tmp_link="$1/.current.new.$$"
	ln -sfn -- "$2" "$tmp_link"
	mv -T -- "$tmp_link" "$1/current"
}

# Recovers an interrupted repair where `current` dangles at `snapshots/<id>` while `.hold.<id>.*`
# or `.replacing.*/old` remains. Caller must hold the exclusive publish lock.
recover_dangling_current_locked() { # cache-dir
	cache_root="$1"
	[ -L "$cache_root/current" ] && [ ! -e "$cache_root/current" ] || return 0
	cur_target=$(readlink -- "$cache_root/current" 2>/dev/null || true)
	case "$cur_target" in snapshots/*) target_id="${cur_target#snapshots/}" ;; *) return 0 ;; esac
	is_hex_len "$target_id" 16 || return 0
	dest_path="$cache_root/snapshots/$target_id"
	[ ! -e "$dest_path" ] && [ ! -L "$dest_path" ] || return 0

	for cand in "$cache_root/snapshots/.hold.$target_id".*; do
		[ -d "$cand" ] && [ ! -L "$cand" ] || continue
		if ( verify_dir "$cand" "$target_id" ) >/dev/null 2>&1; then
			mv -- "$cand" "$dest_path" && return 0
		fi
	done
	for cand in "$cache_root/snapshots/.replacing.$target_id".* "$cache_root/snapshots/.replacing".*; do
		[ -d "$cand" ] && [ -e "$cand/old" ] || continue
		case "$cand" in
		"$cache_root/snapshots/.replacing.$target_id".*) ;;
		*)
			[ -d "$cand/old" ] && [ ! -L "$cand/old/$MANIFEST_NAME" ] && [ -f "$cand/old/$MANIFEST_NAME" ] || continue
			IFS= read -r first_line < "$cand/old/$MANIFEST_NAME" || true
			[ "$first_line" = "# picket top-lists snapshot $target_id" ] || continue
			;;
		esac
		mv -- "$cand/old" "$dest_path" && { rm -rf -- "$cand"; return 0; }
	done
}

is_real_dir() { [ ! -L "$1" ] && [ -d "$1" ] && [ -r "$1" ]; }

recover_dangling_current() { # cache-dir
	is_real_dir "$1/snapshots" && [ -L "$1/current" ] && [ ! -e "$1/current" ] || return 0
	exec 9<"$1/snapshots"
	flock -x 9
	recover_dangling_current_locked "$1"
	exec 9>&-
}

make_hold_copy() { # src-dir hold-dir
	ln -- "$1/$MANIFEST_NAME" "$2/$MANIFEST_NAME" 2>/dev/null || cp -p -- "$1/$MANIFEST_NAME" "$2/$MANIFEST_NAME"
	while IFS= read -r entry || [ -n "$entry" ]; do
		[ -n "$entry" ] || continue
		name="${entry%% *}"
		ln -- "$1/$name" "$2/$name" 2>/dev/null || cp -p -- "$1/$name" "$2/$name"
	done <<-EOF
		$LISTS
	EOF
}

# Restores directory permissions only (never regular or hard-linked files) before removing a tree.
remove_tree() { # path
	if [ -d "$1" ] && [ ! -L "$1" ]; then
		find "$1" -type d -exec chmod u+rwx -- {} ';' 2>/dev/null || true
	fi
	rm -rf -- "$1"
}

# Serializes destination verification, interruption-safe installation/repair, `current` selection,
# stale swap cleanup, and pruning under an exclusive lock on the persistent `snapshots` directory.
publish() { # staging-dir [expected-id]
	staging_dir="$1"; want_id="${2:-}"
	mkdir -p "$dir/snapshots"
	[ ! -L "$dir/snapshots" ] || die "$dir/snapshots must be a directory, not a symlink"
	exec 9<"$dir/snapshots"
	flock -x 9
	recover_dangling_current_locked "$dir"

	verify_dir "$staging_dir" "$want_id" >/dev/null || { exec 9>&-; die "staged snapshot failed verification"; }
	id="$validated_manifest_id"
	dest="$dir/snapshots/$id"

	if [ -d "$dest" ] && [ ! -L "$dest" ] && ( verify_dir "$dest" "$id" ) >/dev/null 2>&1; then
		touch -- "$dest"
		rm -rf -- "$staging_dir"
		staging=""
		echo "same bytes as snapshot $id"
	elif [ -e "$dest" ] || [ -L "$dest" ]; then
		cur_target=""; [ -L "$dir/current" ] && cur_target=$(readlink -- "$dir/current" 2>/dev/null || true)
		cur_resolved=$(cd -P -- "$dir/current" 2>/dev/null && pwd -P || true)
		dest_resolved=$(cd -P -- "$dest" 2>/dev/null && pwd -P || true)
		if [ "$cur_target" = "snapshots/$id" ] || { [ -n "$cur_resolved" ] && [ "$cur_resolved" = "$dest_resolved" ]; }; then
			hold_dir=$(mktemp -d "$dir/snapshots/.hold.$id.XXXXXX")
			make_hold_copy "$staging_dir" "$hold_dir"
			switch_current "$dir" "snapshots/$(basename -- "$hold_dir")"
		fi
		replace_dir=$(mktemp -d "$dir/snapshots/.replacing.$id.XXXXXX")
		[ -d "$dest" ] && [ ! -L "$dest" ] && chmod u+rwx -- "$dest" 2>/dev/null || true
		if ! mv -- "$dest" "$replace_dir/old"; then
			rm -rf -- "$replace_dir"; exec 9>&-; die "could not replace damaged snapshot $id"
		fi
		if mv -- "$staging_dir" "$dest"; then
			staging=""; echo "replaced damaged snapshot $id"
		else
			mv -- "$replace_dir/old" "$dest" 2>/dev/null || true
			rm -rf -- "$replace_dir"; exec 9>&-; die "could not publish snapshot $id"
		fi
	else
		mv -- "$staging_dir" "$dest"
		staging=""
	fi

	switch_current "$dir" "snapshots/$id"
	for stale in "$dir/snapshots/.hold".* "$dir/snapshots/.replacing".* "$dir/.current.new".*; do
		[ -e "$stale" ] || [ -L "$stale" ] || continue
		remove_tree "$stale"
	done
	# Keep the newest snapshots; the current one always stays.
	# shellcheck disable=SC2012 # snapshot names are hex ids
	ls -1t "$dir/snapshots" | tail -n "+$((keep + 1))" | while IFS= read -r old; do
		[ "$old" = "$id" ] || rm -rf -- "${dir:?}/snapshots/$old"
	done
	exec 9>&-
	echo "snapshot $id is current: $dir/snapshots/$id"
}

stage() {
	mkdir -p "$dir/snapshots"
	staging=$(mktemp -d "$dir/snapshots/.staging.XXXXXX")
	trap '[ -n "${staging:-}" ] && rm -rf -- "$staging"' EXIT
}

fetch_all() {
	stage
	fetched=$(date -u +%Y-%m-%dT%H:%M:%SZ)
	rows=""; id_input=""
	while read -r name src || [ -n "${name:-}" ]; do
		[ -n "$name" ] || continue
		case "$src" in
		github:*)
			pinned=$(pin "$src"); url="${pinned%%	*}"; rev="${pinned#*	}"
			get "$url" "$staging/$name"
			;;
		*)
			url="$src"; get "$url" "$staging/$name"
			rev=$(header_version "$staging/$name")
			;;
		esac
		[ -s "$staging/$name" ] || die "$name is empty"
		bytes=$(file_bytes "$staging/$name")
		sum=$(sha "$staging/$name")
		rows="${rows}${name}${tab}${bytes}${tab}${sum}${tab}${url}${tab}${rev}${nl}"
		id_input="${id_input}${sum}  ${name}${nl}"
		printf '%s\t%s lines\t%s\n' "$name" "$(wc -l < "$staging/$name" | tr -d ' ')" "$rev"
	done <<-EOF
		$LISTS
	EOF
	id=$(printf '%s' "$id_input" | sha256sum | cut -c1-16)
	{
		printf '# picket top-lists snapshot %s\n' "$id"
		printf '# fetched %s\n' "$fetched"
		printf '# name\tbytes\tsha256\turl\trevision\n'
		printf '%s' "$rows"
	} > "$staging/$MANIFEST_NAME"
	publish "$staging" "$id"
	trap - EXIT
}

# Resolves a managed cache's persistent `snapshots` directory for any managed path spelling
# (cache root, `current`, `snapshots/<id>`, relative `.` / `current` / `../<id>`, trailing `/`
# or `/.`) without resolving a `current` symlink before acquiring the lock. Returns empty for
# standalone or flat legacy directories.
find_snapshots_lock_dir() { # dir-path
	p="$1"
	while [ "$p" != "/" ]; do
		case "$p" in
		*/) p="${p%/}"; [ -n "$p" ] || p="/" ;;
		*/.) p="${p%/.}"; [ -n "$p" ] || p="/" ;;
		*) break ;;
		esac
	done
	case "$p" in
	"" | "." | ".." | "/" | */..)
		abs=$(cd -P -- "${p:-.}" 2>/dev/null && pwd -P) || return 0
		if is_real_dir "$abs/snapshots"; then
			printf '%s\n' "$abs/snapshots"
		elif [ "$(basename -- "$abs")" = "snapshots" ] && is_real_dir "$abs"; then
			printf '%s\n' "$abs"
		else
			parent=$(dirname -- "$abs")
			if [ "$(basename -- "$parent")" = "snapshots" ] && is_real_dir "$parent"; then
				printf '%s\n' "$parent"
			fi
		fi
		;;
	*)
		leaf=$(basename -- "$p")
		parent_abs=$(cd -P -- "$(dirname -- "$p")" 2>/dev/null && pwd -P) || return 0
		if [ "$leaf" = "current" ]; then
			if is_real_dir "$parent_abs/snapshots"; then
				printf '%s\n' "$parent_abs/snapshots"
			fi
		elif [ "$(basename -- "$parent_abs")" = "snapshots" ] && is_real_dir "$parent_abs"; then
			printf '%s\n' "$parent_abs"
		elif [ "$leaf" = "snapshots" ] && is_real_dir "$parent_abs/snapshots"; then
			printf '%s\n' "$parent_abs/snapshots"
		else
			cand="$parent_abs/$leaf"
			[ "$parent_abs" = "/" ] && cand="/$leaf"
			if [ -d "$cand" ] && cand_abs=$(cd -P -- "$cand" 2>/dev/null && pwd -P); then
				if is_real_dir "$cand_abs/snapshots"; then
					printf '%s\n' "$cand_abs/snapshots"
				elif [ "$(basename -- "$cand_abs")" = "snapshots" ] && is_real_dir "$cand_abs"; then
					printf '%s\n' "$cand_abs"
				else
					cand_parent=$(dirname -- "$cand_abs")
					if [ "$(basename -- "$cand_parent")" = "snapshots" ] && is_real_dir "$cand_parent"; then
						printf '%s\n' "$cand_parent"
					fi
				fi
			fi
		fi
		;;
	esac
}

verify() { # snapshot-dir
	lock_dir=$(find_snapshots_lock_dir "$1")
	if [ -n "$lock_dir" ]; then
		exec 8<"$lock_dir"; flock -s 8
		status=0; verify_dir "$1" || status=$?
		exec 8>&-; exit "$status"
	fi
	verify_dir "$1" || exit 1
}

reproduce() { # manifest
	if [ ! -e "$1" ]; then
		recover_lock=$(find_snapshots_lock_dir "$(dirname -- "$1")")
		if [ -n "$recover_lock" ]; then
			recover_dangling_current "$(dirname -- "$recover_lock")"
		fi
		recover_dangling_current "$dir"
	fi
	# Acquire shared lock on persistent `snapshots/` before resolving `current` so concurrent
	# publication cannot remove a `.hold` dir or prune the snapshot while the manifest is read;
	# release it before downloading and publishing to avoid upgrade deadlocks.
	lock_dir=$(find_snapshots_lock_dir "$(dirname -- "$1")")
	if [ -n "$lock_dir" ]; then
		exec 8<"$lock_dir"
		flock -s 8
	fi
	if man_dir=$(cd -P -- "$(dirname -- "$1")" 2>/dev/null && pwd -P); then
		manifest_in="$man_dir/$(basename -- "$1")"
	else
		manifest_in="$1"
	fi
	status=0
	validate_manifest "$manifest_in" 1 || status=$?
	if [ -n "$lock_dir" ]; then
		exec 8>&-
	fi
	[ "$status" -eq 0 ] || exit "$status"
	expected_id="$validated_manifest_id"
	manifest_rows="$validated_rows"
	manifest_comments="$validated_comments"
	stage
	{
		printf '# picket top-lists snapshot %s\n' "$expected_id"
		printf '%s' "$manifest_comments"
		printf '# name\tbytes\tsha256\turl\trevision\n'
	} > "$staging/$MANIFEST_NAME"
	moved=0
	while IFS= read -r line || [ -n "$line" ]; do
		[ -n "$line" ] || continue
		split_manifest_row "$line" || die "bad manifest row in $1: $line"
		get "$row_url" "$staging/$row_name"
		actual_sum=$(sha "$staging/$row_name")
		actual_bytes=$(file_bytes "$staging/$row_name")
		if [ "$actual_sum" = "$row_sum" ] && [ "$actual_bytes" = "$row_bytes" ]; then
			echo "$row_name: same bytes ($row_rev)"
		elif [ "$actual_sum" = "$row_sum" ]; then
			echo "$row_name: size differs from the manifest (expected $row_bytes, got $actual_bytes)"; moved=1
		else
			echo "$row_name: upstream changed since the manifest ($row_rev, $row_url)"; moved=1
		fi
		printf '%s\t%s\t%s\t%s\t%s\n' "$row_name" "$actual_bytes" "$actual_sum" "$row_url" "$row_rev" >> "$staging/$MANIFEST_NAME"
	done <<-EOF
		$manifest_rows
	EOF
	[ "$moved" -eq 0 ] || die "not reproducible: a list changed upstream or did not match the manifest (the previous snapshot stays current)"
	publish "$staging" "$expected_id"
	trap - EXIT
}

case "${1:-fetch}" in
fetch) [ $# -le 1 ] || die "usage: $0 [fetch | verify [SNAPSHOT] | reproduce MANIFEST.tsv]"; fetch_all ;;
verify) [ $# -le 2 ] || die "usage: $0 verify [SNAPSHOT]"; verify "${2:-$dir/current}" ;;
reproduce) [ $# -eq 2 ] || die "usage: $0 reproduce MANIFEST.tsv"; reproduce "$2" ;;
*) die "usage: $0 [fetch | verify [SNAPSHOT] | reproduce MANIFEST.tsv]" ;;
esac
