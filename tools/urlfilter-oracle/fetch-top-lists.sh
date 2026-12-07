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
# A snapshot is staged and verified before selection. If retention fails after selection, the
# command exits unsuccessfully and reports the selected ID. MANIFEST.tsv is UTF-8 and records
# each list's name, size in bytes, SHA-256, source URL and upstream revision. GitHub-hosted lists are fetched from the
# commit the branch pointed at ("git <sha>"), so `reproduce` gets the same bytes back; for the
# others the revision is the list's own "! Version:" or "! Last modified:" header ("-" without
# one), and `reproduce` reports when upstream has moved on. The snapshot id is the first 16 hex
# digits of the SHA-256 of the manifest's "<sha256>  <name>" lines, so it names the bytes, not the
# time.
#
# Concurrency & handle binding: cooperative readers (`verify`, `reproduce`, and Rust `top_lists.rs`)
# take a shared `flock` on `snapshots/` while publishers serialize on an exclusive `flock` on the
# same directory, pinning the original cache root (FD 7) and `snapshots/` (FD 9) from staging
# through publish and cleanup. Whole-cache renames stay coherent against the pinned root/lock
# handles; detaching or replacing `snapshots/` under the root fails closed (subject to POSIX having
# no multi-inode transaction spanning `./snapshots` and the final `./current` rename).
set -eu
unset CDPATH
LC_ALL=C
export LC_ALL

dir="${PICKET_TOP_LISTS_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/picket/top-lists}"
keep=3
MANIFEST_NAME='MANIFEST.tsv'
SNAPSHOTS_DIR='snapshots'
CURRENT_LINK='current'
STAT_ID_FMT='%d:%i'
KIND_DEBRIS='debris'
KIND_REPLACING='replacing'
KIND_UNCERTAIN='uncertain'
PRUNING_MARKER_NAME='.picket-pruning'
PRUNING_MARKER_LINE='# picket top-lists pruning'
FIND_DIR_FMT='dir%.0s\n'
FIND_BAD_FMT='bad%.0s\n'
FIND_ENT_FMT='ent\t%s\n'
FIND_CNTRL_GLOB='*[[:cntrl:]]*'
MAX_MANAGED_LOCK_DEPTH=4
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
emit_pair() { ep_a="$1"; ep_b="$2"; printf '%s\t%s\n' "$ep_a" "$ep_b"; }

get() {
	get_url="$1"; get_out="$2"
	# -q must come first so a curlrc cannot add another URL or redirect the output.
	curl -q --globoff -fsSL --proto '=https' --retry 2 --max-time 300 --max-filesize 104857600 -o "$get_out" "$get_url"
}

file_bytes() {
	fb_file="$1"
	fb_out=$(wc -c < "$fb_file" 2>/dev/null) || return 1
	fb_clean=$(printf '%s' "$fb_out" | tr -d ' \t\n') || return 1
	is_canonical_uint "$fb_clean" || return 1
	printf '%s\n' "$fb_clean"
}

# Streams a file once with O(1) memory to compute both its SHA-256 digest and exact byte count,
# propagating open/read/tee/sha256sum/wc failures cleanly without relying on pipefail.
# Sets stream_sha and stream_bytes on success.
stream_sha_and_bytes() { # path
	sab_file="$1"
	stream_sha=""; stream_bytes=""
	sab_out=$(
		exec 2>/dev/null 6<"$sab_file" || exit 1
		sab_dir=$(mktemp -d "$scratch_dir/fetch-top-lists-stream.XXXXXX") || exit 1
		if ! mkfifo "$sab_dir/sum.fifo" "$sab_dir/len.fifo"; then
			rm -rf -- "$sab_dir"
			exit 1
		fi
		sha256sum < "$sab_dir/sum.fifo" > "$sab_dir/sum.out" 2>/dev/null &
		sab_sha_pid=$!
		wc -c < "$sab_dir/len.fifo" > "$sab_dir/len.out" 2>/dev/null &
		sab_wc_pid=$!

		sab_tee_rc=0
		tee "$sab_dir/sum.fifo" <&6 > "$sab_dir/len.fifo" 2>/dev/null || sab_tee_rc=$?
		exec 6<&-
		if [ "$sab_tee_rc" -ne 0 ]; then
			kill "$sab_sha_pid" "$sab_wc_pid" 2>/dev/null || true
		fi
		sab_sha_rc=0; wait "$sab_sha_pid" || sab_sha_rc=$?
		sab_wc_rc=0; wait "$sab_wc_pid" || sab_wc_rc=$?

		if [ "$sab_tee_rc" -ne 0 ] || [ "$sab_sha_rc" -ne 0 ] || [ "$sab_wc_rc" -ne 0 ]; then
			rm -rf -- "$sab_dir"
			exit 1
		fi
		sab_sha_raw=$(cat "$sab_dir/sum.out") || { rm -rf -- "$sab_dir"; exit 1; }
		sab_len_raw=$(cat "$sab_dir/len.out") || { rm -rf -- "$sab_dir"; exit 1; }
		rm -rf -- "$sab_dir"
		printf '%s %s\n' "${sab_sha_raw%% *}" "$(printf '%s' "$sab_len_raw" | tr -d ' \t\n')"
	) || return 1
	stream_sha="${sab_out%% *}"
	stream_bytes="${sab_out#* }"
	is_hex_len "$stream_sha" 64 && is_canonical_uint "$stream_bytes"
}

is_valid_utf8() { iconv -f UTF-8 -t UTF-16LE >/dev/null 2>&1; }

# Returns 0 on valid UTF-8, 1 on confirmed invalid UTF-8, or 2 on iconv operational failure.
check_valid_utf8() { # captured manifest
	cvu_file="$1"
	# GNU iconv uses status 1 for both malformed input and read errors. Only its
	# encoding diagnostics in the C locale establish that the manifest is invalid.
	cvu_rc=0
	cvu_error=$(iconv -f UTF-8 -t UTF-16LE 2>&1 >/dev/null < "$cvu_file") || cvu_rc=$?
	[ "$cvu_rc" -eq 0 ] && return 0
	[ "$cvu_rc" -eq 1 ] || return 2
	case "$cvu_error" in
	"iconv: incomplete character or shift sequence at end of buffer") return 1 ;;
	"iconv: illegal input sequence at position "*)
		if is_canonical_uint "${cvu_error#"iconv: illegal input sequence at position "}"; then return 1; fi ;;
	*) ;;
	esac
	return 2
}

# Classifies `parent/child` into:
#   0 = proven to be a real non-symlink entry of `want-type` ("dir" or "file")
#   1 = proven absent or proven to be a different file type (e.g. symlink, fifo, wrong type)
#   2 = inconclusive (lookup/stat/permission/enumeration/tool error)
# Never treats an unsearchable/unreadable parent (`EACCES`) or failed `stat` as proven absence.
inspect_child_entry() { # parent child want-type
	ice_parent="$1"; ice_child="$2"; ice_want="$3"
	if [ "$ice_parent" = "/" ]; then
		ice_path="/$ice_child"
	else
		ice_path="$ice_parent/$ice_child"
	fi
	ice_rc=0
	ice_type=$(LC_ALL=C stat -c '%F' -- "$ice_path" 2>/dev/null) || ice_rc=$?
	if [ "$ice_rc" -eq 0 ]; then
		case "$ice_want:$ice_type" in
		"dir:directory") return 0 ;;
		"file:regular file" | "file:regular empty file") return 0 ;;
		"dir:regular file" | "dir:regular empty file" | \
		"file:directory" | \
		*":symbolic link" | *":fifo" | *":socket" | \
		*":block special file" | *":character special file")
			return 1
			;;
		*) return 2 ;;
		esac
	fi
	if ! list_safe_dir_entries "$ice_parent" '*'; then
		return 2
	fi
	if has_line "${nl}${listed_entries}" "$ice_child"; then
		return 2
	fi
	[ -r "$ice_parent" ] && [ -x "$ice_parent" ] || return 2
	[ ! -e "$ice_path" ] && [ ! -L "$ice_path" ] || return 2
	return 1
}

# 3-way wrapper around `inspect_child_entry` for an arbitrary path `path`.
inspect_path_entry() { # path want-type
	ipe_raw="$1"; ipe_want="$2"
	strip_path_suffixes_to "$ipe_raw"
	ipe_p="$stripped_path"
	case "$ipe_p" in
	"" | "." | ".." | "/" | */..)
		ipe_rc=0
		ipe_type=$(LC_ALL=C stat -c '%F' -- "${ipe_p:-.}" 2>/dev/null) || ipe_rc=$?
		if [ "$ipe_rc" -eq 0 ]; then
			case "$ipe_want:$ipe_type" in
			"dir:directory") return 0 ;;
			"file:regular file" | "file:regular empty file") return 0 ;;
			"dir:regular file" | "dir:regular empty file" | \
			"file:directory" | \
			*":symbolic link" | *":fifo" | *":socket" | \
			*":block special file" | *":character special file")
				return 1
				;;
			*) return 2 ;;
			esac
		fi
		return 2
		;;
	*/*)
		ipe_parent="${ipe_p%/*}"
		[ -n "$ipe_parent" ] || ipe_parent="/"
		ipe_leaf="${ipe_p##*/}"
		inspect_child_entry "$ipe_parent" "$ipe_leaf" "$ipe_want"
		;;
	*)
		inspect_child_entry "." "$ipe_p" "$ipe_want"
		;;
	esac
}

# Returns 0 if `path` is a readable regular non-symlink file, 1 if proven structurally invalid
# (symlink, absent in a readable/searchable parent, or non-regular), or 2 if lookup/stat/read
# failed or the regular file is unreadable (inconclusive).
check_regular_file() { # path label [display-path]
	crf_path="$1"; crf_label="$2"; crf_display="${3:-$1}"
	crf_rc=0
	inspect_path_entry "$crf_path" file || crf_rc=$?
	if [ "$crf_rc" -eq 2 ]; then
		err "$crf_label could not be inspected: $crf_display"
		return 2
	elif [ "$crf_rc" -ne 0 ]; then
		if [ -L "$crf_path" ]; then
			err "$crf_label must be a regular file, not a symlink: $crf_display"
		else
			err "$crf_label is missing or not a regular file: $crf_display"
		fi
		return 1
	fi
	[ -r "$crf_path" ] || { err "$crf_label is unreadable: $crf_display"; return 2; }
}

# Plain filename only, and never the manifest filename itself.
safe_name() {
	sn_name="$1"
	case "$sn_name" in "" | "$MANIFEST_NAME" | .* | */* | *[!A-Za-z0-9._-]*) return 1 ;; *) return 0 ;; esac
}

is_expected_name() {
	ien_name="$1"
	while IFS= read -r ien_entry || [ -n "$ien_entry" ]; do
		[ -n "$ien_entry" ] && [ "${ien_entry%% *}" = "$ien_name" ] && return 0
	done <<-EOF
		$LISTS
	EOF
	return 1
}

is_canonical_uint() {
	icu_val="$1"
	case "$icu_val" in 0) return 0 ;; "" | 0* | *[!0-9]*) return 1 ;; *) return 0 ;; esac
}

is_hex_len() {
	ihl_val="$1"; ihl_len="$2"
	[ "${#ihl_val}" -eq "$ihl_len" ] || return 1
	case "$ihl_val" in *[!0-9a-f]*) return 1 ;; *) return 0 ;; esac
}

snapshot_id() {
	sid_input="$1"
	sid_output=$(printf '%s' "$sid_input" | sha256sum) || return 1
	sid_sum="${sid_output%% *}"
	is_hex_len "$sid_sum" 64 || return 1
	printf '%.16s\n' "$sid_sum"
}

split_manifest_row() { # line -> sets row_name, row_bytes, row_sum, row_url, row_rev
	smr_rest="$1"
	case "$smr_rest" in *"$tab"*) row_name=${smr_rest%%"$tab"*}; smr_rest=${smr_rest#*"$tab"} ;; *) return 1 ;; esac
	case "$smr_rest" in *"$tab"*) row_bytes=${smr_rest%%"$tab"*}; smr_rest=${smr_rest#*"$tab"} ;; *) return 1 ;; esac
	case "$smr_rest" in *"$tab"*) row_sum=${smr_rest%%"$tab"*}; smr_rest=${smr_rest#*"$tab"} ;; *) return 1 ;; esac
	case "$smr_rest" in *"$tab"*) row_url=${smr_rest%%"$tab"*}; smr_rest=${smr_rest#*"$tab"} ;; *) return 1 ;; esac
	case "$smr_rest" in *"$tab"*) return 1 ;; *) ;; esac
	row_rev="$smr_rest"
}

# Validates an immutable captured manifest copy. Returns 0 when valid, 1 on confirmed
# structural/content invalidity, or 2 on operational/tool failure (inconclusive).
validate_manifest_snapshot() { # captured-file display-path require-https [expected-id]
	vms_copy="$1"; vms_display="$2"; vms_require_https="$3"; vms_want_id="${4:-}"
	validated_manifest_id=""; validated_rows=""
	vms_raw_bytes=$(file_bytes "$vms_copy") || { err "cannot read manifest $vms_display"; return 2; }
	vms_nonul=$(mktemp_manifest) || return 2
	if ! tr -d '\000' < "$vms_copy" > "$vms_nonul" 2>/dev/null; then
		rm -f -- "$vms_nonul"
		err "cannot read manifest $vms_display"
		return 2
	fi
	vms_clean_bytes=$(file_bytes "$vms_nonul") || {
		rm -f -- "$vms_nonul"
		err "cannot read manifest $vms_display"
		return 2
	}
	rm -f -- "$vms_nonul"
	[ "$vms_raw_bytes" = "$vms_clean_bytes" ] || { err "NUL byte in manifest: $vms_display"; return 1; }
	vms_utf8_rc=0
	check_valid_utf8 "$vms_copy" || vms_utf8_rc=$?
	if [ "$vms_utf8_rc" -eq 1 ]; then
		err "manifest is not valid UTF-8: $vms_display"
		return 1
	elif [ "$vms_utf8_rc" -ne 0 ]; then
		err "cannot validate UTF-8 for manifest: $vms_display"
		return 2
	fi

	[ -r "$vms_copy" ] || { err "cannot read manifest $vms_display"; return 2; }
	vms_line_no=0; vms_header=""; vms_seen=" "; vms_id_input=""; vms_read_bytes=0
	while :; do
		vms_got_nl=1
		if ! IFS= read -r vms_line; then
			vms_got_nl=0
			[ -n "$vms_line" ] || break
		fi
		vms_read_bytes=$((vms_read_bytes + ${#vms_line} + vms_got_nl))
		if [ "$vms_got_nl" -eq 0 ] && [ "$vms_read_bytes" -ne "$vms_raw_bytes" ]; then
			err "cannot read manifest $vms_display"
			return 2
		fi
		vms_line_no=$((vms_line_no + 1))
		case "$vms_line" in *"$cr"*) err "carriage return in manifest: $vms_display"; return 1 ;; *) ;; esac
		if [ "$vms_line_no" -eq 1 ]; then
			vms_header="$vms_line"
			case "$vms_header" in '# picket top-lists snapshot '*) continue ;; *) err "bad manifest header in $vms_display: $vms_header"; return 1 ;; esac
		fi
		case "$vms_line" in
		'#'*) continue ;;
		"") err "blank line in manifest: $vms_display"; return 1 ;;
		*) ;;
		esac
		split_manifest_row "$vms_line" || { err "bad manifest row in $vms_display: $vms_line"; return 1; }
		safe_name "$row_name" || { err "bad list name in the manifest: $row_name"; return 1; }
		is_expected_name "$row_name" || { err "unexpected list name in the manifest: $row_name"; return 1; }
		case "$vms_seen" in *" $row_name "*) err "duplicate list name in the manifest: $row_name"; return 1 ;; *) ;; esac
		vms_seen="${vms_seen}${row_name} "
		is_canonical_uint "$row_bytes" || { err "bad byte count for $row_name in the manifest: $row_bytes"; return 1; }
		is_hex_len "$row_sum" 64 || { err "bad sha256 for $row_name in the manifest: $row_sum"; return 1; }
		case "$row_url" in "" | *[[:space:]]* | *[[:cntrl:]]*) err "bad URL for $row_name in the manifest: $row_url"; return 1 ;; *) ;; esac
		if [ "$vms_require_https" -eq 1 ]; then
			case "$row_url" in https://?*) ;; *) err "$row_name: not an https URL: $row_url"; return 1 ;; esac
		fi
		[ -n "$row_rev" ] || { err "missing revision for $row_name in the manifest"; return 1; }
		vms_id_input="${vms_id_input}${row_sum}  ${row_name}${nl}"
		validated_rows="${validated_rows}${vms_line}${nl}"
	done < "$vms_copy"

	[ "$vms_read_bytes" -eq "$vms_raw_bytes" ] || { err "cannot read manifest $vms_display"; return 2; }
	[ "$vms_line_no" -gt 0 ] || { err "empty manifest: $vms_display"; return 1; }
	vms_missing=""
	while IFS= read -r vms_entry || [ -n "$vms_entry" ]; do
		[ -n "$vms_entry" ] || continue
		vms_expected="${vms_entry%% *}"
		case "$vms_seen" in *" $vms_expected "*) ;; *) vms_missing="${vms_missing:+$vms_missing, }$vms_expected" ;; esac
	done <<-EOF
		$LISTS
	EOF
	[ -z "$vms_missing" ] || { err "incomplete manifest $vms_display: missing $vms_missing"; return 1; }
	vms_id=$(snapshot_id "$vms_id_input") || { err "could not compute snapshot id for $vms_display"; return 2; }
	[ "$vms_header" = "# picket top-lists snapshot $vms_id" ] || { err "the manifest's id isn't $vms_id"; return 1; }
	[ -z "$vms_want_id" ] || [ "$vms_id" = "$vms_want_id" ] || { err "snapshot id mismatch: expected $vms_want_id, got $vms_id"; return 1; }
	validated_manifest_id="$vms_id"
}

# Captures a regular UTF-8 MANIFEST.tsv once into `out-copy` and validates that immutable
# snapshot without opening or downloading any list file. Sets validated_manifest_id and
# validated_rows on success. Returns 0 (valid), 1 (confirmed invalid), or 2 (inconclusive).
capture_and_validate_manifest() { # manifest require-https expected-id out-copy [display-path]
	cvm_manifest="$1"; cvm_require_https="$2"; cvm_want_id="$3"; cvm_copy="$4"; cvm_display="${5:-$1}"
	validated_manifest_id=""; validated_rows=""

	cvm_rf_rc=0
	check_regular_file "$cvm_manifest" "manifest" "$cvm_display" || cvm_rf_rc=$?
	[ "$cvm_rf_rc" -eq 0 ] || return "$cvm_rf_rc"
	if ! cat < "$cvm_manifest" > "$cvm_copy" 2>/dev/null; then
		err "cannot read manifest $cvm_display"
		return 2
	fi
	validate_manifest_snapshot "$cvm_copy" "$cvm_display" "$cvm_require_https" "$cvm_want_id"
}

mktemp_manifest() {
	mktemp "$scratch_dir/fetch-top-lists-manifest.XXXXXX" || {
		err "cannot create temp file for manifest"
		return 2
	}
}

validate_manifest() { # manifest require-https [expected-id] [display-path]
	vm_manifest="$1"; vm_require_https="$2"; vm_want_id="${3:-}"; vm_display="${4:-$1}"
	vm_copy=$(mktemp_manifest) || return 2
	vm_rc=0
	capture_and_validate_manifest "$vm_manifest" "$vm_require_https" "$vm_want_id" "$vm_copy" "$vm_display" || vm_rc=$?
	rm -f -- "$vm_copy"
	return "$vm_rc"
}

pin() { # github:owner/repo/branch/path -> "url<TAB>revision"
	pin_src="$1"
	pin_rest="${pin_src#github:}"
	pin_owner="${pin_rest%%/*}"; pin_rest="${pin_rest#*/}"
	pin_repo="${pin_rest%%/*}"; pin_rest="${pin_rest#*/}"
	pin_branch="${pin_rest%%/*}"; pin_path="${pin_rest#*/}"
	pin_line=$(git ls-remote "https://github.com/$pin_owner/$pin_repo" "refs/heads/$pin_branch") ||
		die "could not resolve $pin_owner/$pin_repo@$pin_branch to a commit"
	case "$pin_line" in *"$nl"*) die "multiple refs for $pin_owner/$pin_repo@$pin_branch" ;; esac
	pin_commit=${pin_line%%"$tab"*}
	is_hex_len "$pin_commit" 40 || die "unexpected commit id for $pin_owner/$pin_repo: $pin_commit"
	printf 'https://raw.githubusercontent.com/%s/%s/%s/%s\tgit %s\n' "$pin_owner" "$pin_repo" "$pin_commit" "$pin_path" "$pin_commit"
}

header_version() { # file
	hv_file="$1"
	hv_v=$(head -n 40 "$hv_file" | sed -n 's/^! *Version: *//p' | head -n 1 | tr -d '\000\r\t')
	hv_m=$(head -n 40 "$hv_file" | sed -n 's/^! *Last modified: *//p' | head -n 1 | tr -d '\000\r\t')
	if [ -n "$hv_v" ] && printf '%s' "$hv_v" | is_valid_utf8; then
		printf 'version %s' "$hv_v"
	elif [ -n "$hv_m" ] && printf '%s' "$hv_m" | is_valid_utf8; then
		printf 'modified %s' "$hv_m"
	else
		printf -- '-'
	fi
}

# Pins the snapshot directory once via `cd -P` in a subshell, captures MANIFEST.tsv once, and
# streams each regular list file once from `.` to verify both its SHA-256 digest and byte count.
# Returns 0 on verified snapshot, 1 on confirmed structural/content invalidity, or 2 on
# operational/read/tool failure (inconclusive).
verify_dir() { # snapshot-dir [expected-id] [display-dir] [expected-dev:ino]
	vd_arg="$1"; vd_want_id="${2:-}"; vd_display="${3:-$1}"; vd_want_dev_ino="${4:-}"
	(
		vd_dir_rc=0
		inspect_path_entry "$vd_arg" dir || vd_dir_rc=$?
		if [ "$vd_dir_rc" -eq 1 ]; then
			err "snapshot directory not found: $vd_display"
			exit 1
		elif [ "$vd_dir_rc" -ne 0 ]; then
			err "cannot inspect snapshot directory: $vd_display"
			exit 2
		fi
		cd -P -- "$vd_arg" 2>/dev/null || { err "cannot enter snapshot directory: $vd_display"; exit 2; }
		if [ -n "$vd_want_dev_ino" ] && [ "$(stat_id . || true)" != "$vd_want_dev_ino" ]; then
			err "snapshot directory changed before verification: $vd_display"
			exit 2
		fi
		vd_vm_rc=0
		validate_manifest "./$MANIFEST_NAME" 0 "$vd_want_id" "$vd_display/$MANIFEST_NAME" || vd_vm_rc=$?
		[ "$vd_vm_rc" -eq 0 ] || exit "$vd_vm_rc"
		vd_id="$validated_manifest_id"; vd_rows="$validated_rows"
		vd_invalid=0; vd_inconclusive=0
		while IFS= read -r vd_line || [ -n "$vd_line" ]; do
			[ -n "$vd_line" ] || continue
			split_manifest_row "$vd_line" || exit 1
			vd_target="./$row_name"
			vd_f_rc=0
			inspect_child_entry "." "$row_name" file || vd_f_rc=$?
			if [ "$vd_f_rc" -eq 2 ]; then
				echo "$row_name: could not inspect"; vd_inconclusive=1
			elif [ "$vd_f_rc" -ne 0 ]; then
				if [ -L "$vd_target" ]; then
					echo "$row_name: symlink not allowed"
				else
					echo "$row_name: missing"
				fi
				vd_invalid=1
			elif [ ! -r "$vd_target" ]; then
				echo "$row_name: unreadable"; vd_inconclusive=1
			elif ! stream_sha_and_bytes "$vd_target"; then
				echo "$row_name: failed to read"; vd_inconclusive=1
			elif [ "$stream_sha" != "$row_sum" ] || [ "$stream_bytes" != "$row_bytes" ]; then
				echo "$row_name: differs from the manifest"; vd_invalid=1
			else
				echo "$row_name: ok"
			fi
		done <<-EOF
			$vd_rows
		EOF
		if [ "$vd_invalid" -ne 0 ]; then
			err "snapshot $vd_display doesn't match its manifest"
			exit 1
		elif [ "$vd_inconclusive" -ne 0 ]; then
			err "could not verify snapshot $vd_display"
			exit 2
		fi
		echo "snapshot $vd_id verified"
	)
}

is_real_dir() {
	ird_path="$1"
	[ ! -L "$ird_path" ] && [ -d "$ird_path" ]
}

check_not_symlink_dir() { # path [display-path]
	cns_path="$1"; cns_display="${2:-$1}"
	[ ! -L "$cns_path" ] || { err "$cns_display must be a directory, not a symlink"; return 1; }
}

is_dev_ino() { # value
	idi_val="$1"
	case "$idi_val" in
	"" | *[!0-9:]* | *:*:*) return 1 ;;
	[0-9]*:[0-9]*) return 0 ;;
	*) return 1 ;;
	esac
}

stat_id() { # path
	si_path="$1"
	si_id=$(stat -c "$STAT_ID_FMT" -- "$si_path" 2>/dev/null || true)
	is_dev_ino "$si_id" || return 1
	printf '%s\n' "$si_id"
}

open_dir_on_fd() { # fd
	odf_fd="$1"
	case "$odf_fd" in
	3) exec 3<. ;;
	4) exec 4<. ;;
	5) exec 5<. ;;
	8) exec 8<. ;;
	*) return 1 ;;
	esac
}

close_lock_fd() { # fd
	clf_fd="$1"
	case "$clf_fd" in
	3) exec 3>&- ;;
	4) exec 4>&- ;;
	5) exec 5>&- ;;
	8) exec 8>&- ;;
	*) return 0 ;;
	esac
}

# Reads the filesystem identity (dev:ino) of an open directory descriptor (3, 4, 5, 7, 8, or 9).
# Uses `-L` so `stat` implementations that inspect `/dev/stdin` dereference to the target
# directory, and requires `%F == directory` plus canonical `dev:ino` so a symlink identity
# fails closed rather than spoofing a directory check.
fd_stat_id() { # fd [display-path]
	fsi_fd="$1"; fsi_display="${2:-}"
	fsi_fmt="%F:$STAT_ID_FMT"
	case "$fsi_fd" in
	3) fsi_raw=$(stat -L -c "$fsi_fmt" - <&3 2>/dev/null || true) ;;
	4) fsi_raw=$(stat -L -c "$fsi_fmt" - <&4 2>/dev/null || true) ;;
	5) fsi_raw=$(stat -L -c "$fsi_fmt" - <&5 2>/dev/null || true) ;;
	7) fsi_raw=$(stat -L -c "$fsi_fmt" - <&7 2>/dev/null || true) ;;
	8) fsi_raw=$(stat -L -c "$fsi_fmt" - <&8 2>/dev/null || true) ;;
	9) fsi_raw=$(stat -L -c "$fsi_fmt" - <&9 2>/dev/null || true) ;;
	*) fsi_raw="" ;;
	esac
	fsi_id=""
	case "$fsi_raw" in
	directory:*) fsi_id="${fsi_raw#directory:}" ;;
	*) ;;
	esac
	if ! is_dev_ino "$fsi_id"; then
		[ -n "$fsi_display" ] && err "could not inspect $fsi_display"
		return 1
	fi
	printf '%s\n' "$fsi_id"
}

reset_cand_lock_chain() {
	cand_lock_count=0
	cand_lock_1=""; cand_lock_2=""; cand_lock_3=""; cand_lock_4=""
}

reset_enclosing_lock_vars() {
	enclosing_fd3_dir=""; enclosing_fd3_id=""
	enclosing_fd4_dir=""; enclosing_fd4_id=""
	enclosing_fd5_dir=""; enclosing_fd5_id=""
	enclosing_lock_count=0
	enclosing_last_dir=""
}

release_enclosing_locks() {
	if [ -n "${enclosing_fd5_dir:-}" ]; then exec 5>&-; fi
	if [ -n "${enclosing_fd4_dir:-}" ]; then exec 4>&-; fi
	if [ -n "${enclosing_fd3_dir:-}" ]; then exec 3>&-; fi
	reset_enclosing_lock_vars
}

release_reader_locks() {
	if [ -n "${locked_snapshots_dir:-}" ]; then
		exec 8>&-
		locked_snapshots_dir=""
	fi
	release_enclosing_locks
}

enclosing_locks_coherent() {
	if [ -n "${enclosing_fd3_dir:-}" ] && [ "$(fd_stat_id 3 || true)" != "$enclosing_fd3_id" ]; then return 1; fi
	if [ -n "${enclosing_fd4_dir:-}" ] && [ "$(fd_stat_id 4 || true)" != "$enclosing_fd4_id" ]; then return 1; fi
	if [ -n "${enclosing_fd5_dir:-}" ] && [ "$(fd_stat_id 5 || true)" != "$enclosing_fd5_id" ]; then return 1; fi
	return 0
}

enclosing_locks_match_live() {
	if [ -n "${enclosing_fd3_dir:-}" ]; then
		is_real_dir "$enclosing_fd3_dir" || return 1
		[ "$(fd_stat_id 3 || true)" = "$enclosing_fd3_id" ] &&
			[ "$(stat_id "$enclosing_fd3_dir" || true)" = "$enclosing_fd3_id" ] || return 1
	fi
	if [ -n "${enclosing_fd4_dir:-}" ]; then
		is_real_dir "$enclosing_fd4_dir" || return 1
		[ "$(fd_stat_id 4 || true)" = "$enclosing_fd4_id" ] &&
			[ "$(stat_id "$enclosing_fd4_dir" || true)" = "$enclosing_fd4_id" ] || return 1
	fi
	if [ -n "${enclosing_fd5_dir:-}" ]; then
		is_real_dir "$enclosing_fd5_dir" || return 1
		[ "$(fd_stat_id 5 || true)" = "$enclosing_fd5_id" ] &&
			[ "$(stat_id "$enclosing_fd5_dir" || true)" = "$enclosing_fd5_id" ] || return 1
	fi
	return 0
}

enclosing_locks_match_cand_chain() {
	[ "$enclosing_lock_count" -eq "$cand_lock_count" ] || return 1
	if [ "$enclosing_lock_count" -ge 1 ] && [ "$enclosing_fd3_dir" != "$cand_lock_1" ]; then return 1; fi
	if [ "$enclosing_lock_count" -ge 2 ] && [ "$enclosing_fd4_dir" != "$cand_lock_2" ]; then return 1; fi
	if [ "$enclosing_lock_count" -ge 3 ] && [ "$enclosing_fd5_dir" != "$cand_lock_3" ]; then return 1; fi
	return 0
}

reset_cand_lock_chain
reset_enclosing_lock_vars

# Path helpers preserving embedded and trailing newlines (using an `x` sentinel around
# command substitutions so POSIX `$()` never strips trailing newlines from directory names).
canon_dir_to() { # path -> sets canon_dir
	cdt_path="$1"
	canon_dir=""
	cdt_raw=$(cd -P -- "$cdt_path" 2>/dev/null && pwd -P && printf 'x') || return 1
	canon_dir="${cdt_raw%"${nl}x"}"
}

dirname_to() { # path -> sets path_dir
	dt_path="$1"
	dt_raw=$(dirname -- "$dt_path" && printf 'x') || return 1
	path_dir="${dt_raw%"${nl}x"}"
}

basename_to() { # path -> sets path_base
	bt_path="$1"
	bt_raw=$(basename -- "$bt_path" && printf 'x') || return 1
	path_base="${bt_raw%"${nl}x"}"
}

readlink_to() { # symlink -> sets link_target
	link_target=""
	rlt_raw=$(readlink -- "$1" 2>/dev/null && printf 'x') || return 1
	link_target="${rlt_raw%"${nl}x"}"
}

absolutize_path_to() { # path -> sets abs_path
	apt_path="$1"
	case "$apt_path" in
	/*) abs_path="$apt_path" ;;
	*)
		canon_dir_to . || return 1
		if [ "$canon_dir" = "/" ]; then
			abs_path="/$apt_path"
		else
			abs_path="$canon_dir/$apt_path"
		fi
		;;
	esac
}

strip_path_suffixes_to() { # path -> sets stripped_path
	sps_p="$1"
	while [ "$sps_p" != "/" ]; do
		case "$sps_p" in
		*/) sps_p="${sps_p%/}"; [ -n "$sps_p" ] || sps_p="/" ;;
		*/.) sps_p="${sps_p%/.}"; [ -n "$sps_p" ] || sps_p="/" ;;
		*) break ;;
		esac
	done
	stripped_path="$sps_p"
}

# Verifies every segment of a non-empty relative path under `.` is a real non-symlink directory.
verify_real_rel_dir() { # rel-path
	vrrd_rem="$1"
	vrrd_cur="."
	while [ -n "$vrrd_rem" ]; do
		case "$vrrd_rem" in
		*/*) vrrd_seg="${vrrd_rem%%/*}"; vrrd_rem="${vrrd_rem#*/}" ;;
		*) vrrd_seg="$vrrd_rem"; vrrd_rem="" ;;
		esac
		case "$vrrd_seg" in "" | "." | "..") return 1 ;; *) ;; esac
		vrrd_cur="$vrrd_cur/$vrrd_seg"
		[ ! -L "$vrrd_cur" ] && [ -d "$vrrd_cur" ] || return 1
	done
	[ "$vrrd_cur" != "." ]
}

# Returns 0 iff `../snapshots` from CWD (which is FD 8) is a real directory matching FD 8's inode.
parent_snapshots_matches_fd() { # fd
	psm_fd="$1"
	psm_fd_id=$(fd_stat_id "$psm_fd") || return 1
	[ ! -L "../$SNAPSHOTS_DIR" ] || return 1
	psm_parent_id=$(stat_id "../$SNAPSHOTS_DIR") || return 1
	[ "$psm_parent_id" = "$psm_fd_id" ]
}

# Pins CWD (`.`) to `root-dir` on FD 7 and opens its real readable child `./snapshots` on FD 9,
# acquiring enclosing managed `snapshots/` shared locks on FDs 3..5 first (strict outer-to-inner
# order) when `root-dir` is nested inside an enclosing managed cache. Sets `stage_root_id` and
# `stage_snaps_id`.
pin_root_and_snapshots_fds() { # root-dir display-snaps
	prs_root="$1"; prs_display="$2"
	stage_root_id=""; stage_snaps_id=""
	absolutize_path_to "$prs_root" || { err "could not access $prs_root"; return 1; }
	prs_root_abs="$abs_path"
	canon_dir_to "$prs_root_abs" || { err "could not access $prs_root"; return 1; }
	prs_root_canon="$canon_dir"
	collect_enclosing_managed_snapshots "$prs_root_canon" $((MAX_MANAGED_LOCK_DEPTH - 1)) || return 1
	if ! enclosing_locks_match_cand_chain ||
		{ [ "$cand_lock_count" -gt 0 ] && ! enclosing_locks_match_live; }; then
		release_enclosing_locks
		if [ "$cand_lock_count" -gt 0 ]; then
			acquire_enclosing_cand_chain || return 1
		fi
	fi
	if [ -n "${enclosing_last_dir:-}" ]; then
		enclosing_locks_match_live || { err "enclosing snapshots directory changed while opening $prs_root"; release_enclosing_locks; return 1; }
		case "$prs_root_canon" in
		"$enclosing_last_dir"/*)
			prs_rel="${prs_root_canon#"$enclosing_last_dir"/}"
			prs_pre_id=$(stat_id "$prs_root_canon") || { err "could not inspect $prs_root"; release_enclosing_locks; return 1; }
			verify_real_rel_dir "$prs_rel" || { err "cache root changed while opening: $prs_root"; release_enclosing_locks; return 1; }
			cd -P -- "./$prs_rel" 2>/dev/null || { err "could not access $prs_root"; release_enclosing_locks; return 1; }
			if [ "$(stat_id . || true)" != "$prs_pre_id" ]; then
				err "cache root changed while opening: $prs_root"
				release_enclosing_locks
				return 1
			fi
			;;
		*)
			err "cache root changed while opening: $prs_root"
			release_enclosing_locks
			return 1
			;;
		esac
	else
		cd -P -- "$prs_root_abs" 2>/dev/null || { err "could not access $prs_root"; return 1; }
	fi
	exec 7<.
	prs_root_id=$(fd_stat_id 7 "$prs_root") || { exec 7>&-; release_enclosing_locks; return 1; }
	if [ "$(stat_id . || true)" != "$prs_root_id" ]; then
		exec 7>&-
		release_enclosing_locks
		err "cache root changed while opening: $prs_root"
		return 1
	fi
	check_lock_dir_pre "./$SNAPSHOTS_DIR" 0 "$prs_display" || { exec 7>&-; release_enclosing_locks; return 1; }
	exec 9<"./$SNAPSHOTS_DIR"
	prs_snaps_id=$(fd_stat_id 9 "$prs_display") || { exec 9>&-; exec 7>&-; release_enclosing_locks; return 1; }
	if [ "$prs_snaps_id" != "$lock_pre_id" ]; then
		exec 9>&-; exec 7>&-
		release_enclosing_locks
		err "$prs_display changed while opening"
		return 1
	fi
	stage_root_id="$prs_root_id"
	stage_snaps_id="$prs_snaps_id"
	return 0
}

err_snapshots_detached() { # display-snaps
	esd_display="$1"
	err "snapshots directory detached from original cache root: $esd_display"
}

# Verifies fail-closed that CWD (`.`) is still the pinned original cache root (FD 7),
# `./snapshots` inside that root is a real non-symlink directory, its dev:ino still matches
# the exclusively locked FD 9 (`stage_snaps_id`), and any enclosing lock FDs remain coherent.
# Never resolves `..` from FD 9.
check_root_snapshots_coherent() { # display-snaps
	crsc_display="$1"
	crsc_dot_id=$(stat_id . || true)
	crsc_fd7_id=$(fd_stat_id 7 || true)
	crsc_fd9_id=$(fd_stat_id 9 || true)
	crsc_child_id=""
	if [ ! -L "./$SNAPSHOTS_DIR" ] && [ -d "./$SNAPSHOTS_DIR" ]; then
		crsc_child_id=$(stat_id "./$SNAPSHOTS_DIR" || true)
	fi
	if [ -n "${stage_root_id:-}" ] && [ -n "${stage_snaps_id:-}" ] &&
		[ "$crsc_dot_id" = "$stage_root_id" ] &&
		[ "$crsc_fd7_id" = "$stage_root_id" ] &&
		[ "$crsc_fd9_id" = "$stage_snaps_id" ] &&
		[ "$crsc_child_id" = "$stage_snaps_id" ] &&
		enclosing_locks_coherent; then
		return 0
	fi
	err_snapshots_detached "$crsc_display"
	return 1
}

# Changes CWD (`.`) of the current subshell from pinned root FD 7 into the exact `snapshots/`
# directory inode locked on FD 9, verifying root coherence and post-`cd` dev:ino parity without
# `/proc/self/fd`. Once entered, every relative `./<name>` path resolves directly against FD 9's
# inode and can never follow a concurrent rename/replacement of `./snapshots`.
enter_locked_snapshots_fd9() { # display-snaps
	els_display="$1"
	check_root_snapshots_coherent "$els_display" || return 1
	if [ -L "./$SNAPSHOTS_DIR" ] || ! cd -P -- "./$SNAPSHOTS_DIR" 2>/dev/null; then
		err_snapshots_detached "$els_display"
		return 1
	fi
	els_dot_id=$(stat_id . || true)
	els_fd9_id=$(fd_stat_id 9 || true)
	if [ -z "${stage_snaps_id:-}" ] || [ "$els_dot_id" != "$stage_snaps_id" ] || [ "$els_fd9_id" != "$stage_snaps_id" ]; then
		err_snapshots_detached "$els_display"
		return 1
	fi
	return 0
}

# Enters the invocation's private staging directory inside locked/pinned FD 9, verifying root
# coherence, FD 9 dev:ino, non-symlink staging path, and exact staging directory dev:ino.
# Once entered in a subshell, all downloads, hashing, and manifest writes resolve against `.`
# and remain pinned to the original staging inode even if `./snapshots` is replaced concurrently.
enter_staging_dir_pinned() { # display-snaps
	esdp_display="$1"
	enter_locked_snapshots_fd9 "$esdp_display" || return 1
	if [ -z "${staging_name:-}" ] || [ -z "${staging_dir_id:-}" ] ||
		[ -L "./$staging_name" ] || ! cd -P -- "./$staging_name" 2>/dev/null; then
		err "staged snapshot disappeared before download: $esdp_display/${staging_name:-}"
		return 1
	fi
	if [ "$(stat_id . || true)" != "$staging_dir_id" ]; then
		err "staged snapshot changed before download: $esdp_display/$staging_name"
		return 1
	fi
	return 0
}

# Renames `src` to exact target `dst` via `mv -T` (never nesting inside an existing directory)
# and verifies the exact destination dev:ino against `src`'s pre-rename dev:ino (`rename_src_id`).
# When `allow-replace` is 0 (default), refuses if `dst` already exists before moving.
# Returns 0 on clean move, 1 if the rename committed to `dst` despite non-zero `mv` status,
# or 2 if `dst` did not receive `src`.
rename_exact_checked() { # src dst [allow-replace] [quiet]
	rec_src="$1"; rec_dst="$2"; rec_allow_replace="${3:-0}"; rec_quiet="${4:-0}"
	rename_src_id=$(stat_id "$rec_src" || true)
	if [ -z "$rename_src_id" ]; then
		return 2
	fi
	if [ "$rec_allow_replace" -eq 0 ] && { [ -e "$rec_dst" ] || [ -L "$rec_dst" ]; }; then
		return 2
	fi
	if [ "$rec_quiet" -eq 1 ]; then
		if mv -T -- "$rec_src" "$rec_dst" 2>/dev/null; then
			return 0
		fi
	elif mv -T -- "$rec_src" "$rec_dst"; then
		return 0
	fi
	rec_dst_id=$(stat_id "$rec_dst" || true)
	if [ "$rec_dst_id" = "$rename_src_id" ]; then
		return 1
	fi
	return 2
}

# Formats `stage_snaps_id` (`dev:ino`) into a filename-safe tag `dev_ino` so each exclusively
# locked `snapshots/` inode uses its own root-level `.current.new.<dev>_<ino>` slot. Publishers
# on the same FD 9 inode are serialized by `flock -x 9` (preventing orphan accumulation), while
# concurrent publishers after directory replacement use disjoint slots and never unlink each other.
snaps_id_tag() { # dev:ino
	printf '%s_%s\n' "${1%%:*}" "${1#*:}"
}

clear_current_tmp_vars() {
	current_tmp_link=""
	current_tmp_link_id=""
}

# Acquires exclusive locks on the pinned cache root (FD 7) and pinned `snapshots/` directory
# (FD 9) in strict outer-to-inner canonical-depth order (`enclosing FDs 3..5 -> FD 7 -> FD 9`)
# so competing publishers sharing the actual cache root are strictly serialized even across
# `snapshots/` replacements where FD 9 refers to different inodes, without deadlocking readers
# or nested caches.
acquire_publish_locks() { # display-snaps
	apl_display="$1"
	if ! flock -x 7; then
		err "could not lock cache root for $apl_display"
		return 1
	fi
	if ! flock -x 9; then
		err "could not lock $apl_display"
		return 1
	fi
	return 0
}

# Restores `./current` to `prev-target` (or unlinks only `expected-id` if none existed) only
# when `./current` still holds our exact symlink inode `expected-id`. Used when an external
# uncooperative actor replaces `./snapshots` in the window between pre-`mv` coherence and `mv -T`.
# Cooperative publishers serialize on `flock -x 7`; against a simultaneous non-locking writer
# mutating `./current` directly, POSIX offers no atomic compare-and-swap `rename(2)` or
# `unlink(2)` conditioned on the destination symlink's inode, so the pre-operation inode checks
# avoid overwriting an already-observed newer `./current` rather than making rollback atomic
# against uncooperative `./current` writers.
rollback_detached_current_switch() { # expected-inode prev-kind prev-target tmp-link new-target
	rdcs_new_id="$1"; rdcs_prev_kind="$2"; rdcs_prev_target="$3"; rdcs_tmp="$4"
	rdcs_new_target="$5"
	[ "$(stat_id "./$CURRENT_LINK" || true)" = "$rdcs_new_id" ] || return 0
	case "$rdcs_prev_kind" in
	absent)
		remove_owned_symlink "./$CURRENT_LINK" "$rdcs_new_id"
		return 0
		;;
	link)
		# Avoid downgrading a verified repair target back to an absent or damaged `.hold.*`
		# in the replacement `snapshots/` directory, and bind the keep decision to the exact
		# verified directory inode after `verify_dir` finishes.
		case "$rdcs_prev_target" in
		"$SNAPSHOTS_DIR"/.hold.*)
			rdcs_named_id=${rdcs_new_target#"$SNAPSHOTS_DIR"/}
			rdcs_hold_rest=${rdcs_prev_target#"$SNAPSHOTS_DIR"/.hold.}
			rdcs_hold_id=${rdcs_hold_rest%%.*}
			rdcs_hold_valid=0
			case "$rdcs_hold_rest" in
			*/*) ;;
			*.*)
				if is_hex_len "$rdcs_hold_id" 16 && [ ! -L "./$SNAPSHOTS_DIR" ]; then
					rdcs_h_snaps_id=$(stat_id "./$SNAPSHOTS_DIR" || true)
					rdcs_h_dir_id=$(stat_id "./$rdcs_prev_target" || true)
					if [ -n "$rdcs_h_snaps_id" ] && [ -n "$rdcs_h_dir_id" ] &&
						( verify_dir "./$rdcs_prev_target" "$rdcs_hold_id" "" "$rdcs_h_dir_id" ) >/dev/null 2>&1 &&
						[ ! -L "./$SNAPSHOTS_DIR" ] &&
						[ "$(stat_id "./$SNAPSHOTS_DIR" || true)" = "$rdcs_h_snaps_id" ] &&
						[ "$(stat_id "./$rdcs_prev_target" || true)" = "$rdcs_h_dir_id" ]; then
						rdcs_hold_valid=1
					fi
				fi
				;;
			*) ;;
			esac
			if [ "$rdcs_hold_valid" -eq 0 ] && [ "$rdcs_new_target" = "$SNAPSHOTS_DIR/$rdcs_named_id" ] &&
				is_hex_len "$rdcs_named_id" 16 && [ ! -L "./$SNAPSHOTS_DIR" ]; then
				rdcs_snaps_id=$(stat_id "./$SNAPSHOTS_DIR" || true)
				rdcs_target_id=$(stat_id "./$rdcs_new_target" || true)
				if [ -n "$rdcs_snaps_id" ] && [ -n "$rdcs_target_id" ] &&
					( verify_dir "./$rdcs_new_target" "$rdcs_named_id" "" "$rdcs_target_id" ) >/dev/null 2>&1 &&
					[ ! -L "./$SNAPSHOTS_DIR" ] &&
					[ "$(stat_id "./$SNAPSHOTS_DIR" || true)" = "$rdcs_snaps_id" ] &&
					[ "$(stat_id "./$rdcs_new_target" || true)" = "$rdcs_target_id" ] &&
					[ "$(stat_id "./$CURRENT_LINK" || true)" = "$rdcs_new_id" ] &&
					[ "$(stat -L -c "$STAT_ID_FMT" -- "./$CURRENT_LINK" 2>/dev/null || true)" = "$rdcs_target_id" ]; then
					return 1
				elif [ -n "$rdcs_snaps_id" ] && [ -z "$rdcs_target_id" ] && [ "$rdcs_hold_id" = "$rdcs_named_id" ]; then
					# When the previous `.hold.<id>.*` is missing/unverified and the canonical
					# `snapshots/<id>` target is absent, keep the canonical dangling link (still
					# failing closed on detachment) so a later invocation can recover `<id>` from
					# a verified backup in the replacement `snapshots/` directory.
					rdcs_miss_rc=0
					inspect_child_entry "./$SNAPSHOTS_DIR" "$rdcs_named_id" dir || rdcs_miss_rc=$?
					if [ "$rdcs_miss_rc" -eq 1 ] && [ ! -e "./$rdcs_new_target" ] && [ ! -L "./$rdcs_new_target" ] &&
						[ ! -L "./$SNAPSHOTS_DIR" ] &&
						[ "$(stat_id "./$SNAPSHOTS_DIR" || true)" = "$rdcs_snaps_id" ] &&
						[ "$(stat_id "./$CURRENT_LINK" || true)" = "$rdcs_new_id" ]; then
						return 1
					fi
				fi
			fi
			;;
		*) ;;
		esac
		[ "$(stat_id "./$CURRENT_LINK" || true)" = "$rdcs_new_id" ] || return 0
		if [ -L "$rdcs_tmp" ]; then
			rm -f -- "$rdcs_tmp" || return 1
		elif [ -e "$rdcs_tmp" ]; then
			return 1
		fi
		ln -s -- "$rdcs_prev_target" "$rdcs_tmp" || return 1
		rdcs_rb_id=$(stat_id "$rdcs_tmp" || true)
		if [ -z "$rdcs_rb_id" ] || [ "$(stat_id "./$CURRENT_LINK" || true)" != "$rdcs_new_id" ]; then
			remove_owned_symlink "$rdcs_tmp" "$rdcs_rb_id"
			return 0
		fi
		rdcs_mv_rc=0
		rename_exact_checked "$rdcs_tmp" "./$CURRENT_LINK" 1 || rdcs_mv_rc=$?
		if [ "$rdcs_mv_rc" -eq 0 ] || [ "$rdcs_mv_rc" -eq 1 ]; then
			return 0
		fi
		remove_owned_symlink "$rdcs_tmp" "$rdcs_rb_id"
		return 1
		;;
	*) return 1 ;;
	esac
}

# Atomically updates `./current` inside the pinned original cache root (CWD = FD 7, holding
# exclusive FD 7 + FD 9 locks). Cooperative competing publishers sharing FD 7 are strictly
# serialized by `flock -x 7`, so a replaced publisher fails closed before touching `./current`.
# Because POSIX provides neither a cross-entry atomic rename coupling `./snapshots` and `./current`
# nor a compare-and-swap `rename(2)`/`unlink(2)` conditioned on `./current`'s inode against
# simultaneous non-locking actors, we verify root-to-snapshots coherence both before and
# immediately after `mv -T`: if an external rename detached `./snapshots` in that window, we
# avoid overwriting any already-observed newer `./current` and otherwise roll back our exact
# symlink inode to the prior selection before failing closed. Sets `current_switch_committed=1`
# iff `./current` remains at our exact symlink inode.
switch_current_coherent() { # rel-target display-snaps
	scc_rel="$1"; scc_display="$2"
	current_switch_committed=0
	check_root_snapshots_coherent "$scc_display" || return 1
	scc_prev_kind="other"; scc_prev_target=""
	if [ -L "./$CURRENT_LINK" ]; then
		readlink_to "./$CURRENT_LINK" || return 1
		scc_prev_kind="link"
		scc_prev_target="$link_target"
	elif [ ! -e "./$CURRENT_LINK" ]; then
		scc_prev_kind="absent"
	fi
	scc_tag=$(snaps_id_tag "$stage_snaps_id")
	scc_tmp_link="./.current.new.$scc_tag"
	if [ -L "$scc_tmp_link" ]; then
		rm -f -- "$scc_tmp_link" || return 1
	elif [ -e "$scc_tmp_link" ]; then
		err "refusing to overwrite non-symlink $scc_tmp_link"
		return 1
	fi
	ln -s -- "$scc_rel" "$scc_tmp_link" || return 1
	current_tmp_link="$scc_tmp_link"
	current_tmp_link_id=$(stat_id "$scc_tmp_link" || true)
	if [ -z "$current_tmp_link_id" ] || ! check_root_snapshots_coherent "$scc_display"; then
		remove_owned_symlink "$current_tmp_link" "$current_tmp_link_id"
		clear_current_tmp_vars
		return 1
	fi
	scc_new_id="$current_tmp_link_id"
	scc_mv_rc=0
	rename_exact_checked "$scc_tmp_link" "./$CURRENT_LINK" 1 || scc_mv_rc=$?
	if [ "$scc_mv_rc" -eq 2 ]; then
		remove_owned_symlink "$current_tmp_link" "$current_tmp_link_id"
		clear_current_tmp_vars
		return 1
	fi
	clear_current_tmp_vars
	if ! check_root_snapshots_coherent "$scc_display"; then
		if rollback_detached_current_switch "$scc_new_id" "$scc_prev_kind" "$scc_prev_target" "$scc_tmp_link" "$scc_rel"; then
			current_switch_committed=0
		elif [ "$(stat_id "./$CURRENT_LINK" || true)" = "$scc_new_id" ]; then
			current_switch_committed=1
		fi
		return 1
	fi
	current_switch_committed=1
	if [ "$scc_mv_rc" -eq 0 ]; then
		return 0
	fi
	err "could not confirm atomic update of ./$CURRENT_LINK"
	return 1
}

# Restores directory permissions only (never regular or hard-linked files) before removing a tree.
remove_tree() { # path
	rt_path="$1"
	if [ -d "$rt_path" ] && [ ! -L "$rt_path" ]; then
		find -P "$rt_path" -type d -exec chmod u+rwx -- {} ';' 2>/dev/null || true
	fi
	rm -rf -- "$rt_path"
}

clear_pruning_dir_vars() {
	pruning_dir_name=""
	pruning_dir_id=""
}

discard_pruning_dir() {
	remove_staging_via_fd9 "${pruning_dir_name:-}" "${pruning_dir_id:-}" "${stage_snaps_id:-}"
	clear_pruning_dir_vars
}

# Finalizes an empty protocol-owned `.pruning.XXXXXX` directory containing only its marker.
# If `rmdir` fails after unlinking `.picket-pruning`, restores the marker so a subsequent retry
# retains recoverable proof of ownership while caller-created unmarked directories stay untouched.
remove_empty_pruning_dir() { # pruning-dir
	repd_dir="$1"
	if ! list_safe_dir_entries "$repd_dir" '*' || [ "$listed_entries" != "${PRUNING_MARKER_NAME}${nl}" ]; then
		return 1
	fi
	[ -w "$repd_dir" ] || chmod u+rwx -- "$repd_dir" 2>/dev/null || true
	rm -f -- "$repd_dir/$PRUNING_MARKER_NAME" || return 1
	if rmdir -- "$repd_dir"; then
		return 0
	fi
	printf '%s\n' "$PRUNING_MARKER_LINE" > "$repd_dir/$PRUNING_MARKER_NAME" 2>/dev/null || true
	return 1
}

# Finishes removing a verified owned `.pruning.XXXXXX` directory: removes any detached child
# tree first (keeping `.picket-pruning` intact if child removal fails or is interrupted), then
# finalizes the empty container while preserving ownership proof if `rmdir` fails.
finish_pruning_dir() { # pruning-dir
	fpd_dir="$1"
	if ! list_safe_dir_entries "$fpd_dir" '*'; then
		err "could not list $fpd_dir"
		return 1
	fi
	while IFS= read -r fpd_item || [ -n "$fpd_item" ]; do
		[ -n "$fpd_item" ] || continue
		[ "$fpd_item" != "$PRUNING_MARKER_NAME" ] || continue
		remove_tree "$fpd_dir/$fpd_item" || return 1
	done <<-EOF
		$listed_entries
	EOF
	remove_empty_pruning_dir "$fpd_dir"
}

# Atomically detaches a doomed managed directory under `snaps` into a protocol-owned
# `.pruning.XXXXXX/<name>` container before unlinking any child inside it, so partial deletion
# failures or SIGKILL can never promote the directory's live/backup mtime or leave a damaged
# snapshot competing for a retention slot. Non-directory entries (e.g., symlinks) are unlinked
# directly.
detach_and_remove_snapshot_dir() { # snaps-dir basename
	dars_snaps="$1"; dars_name="$2"
	dars_path="$dars_snaps/$dars_name"
	if ! is_real_dir "$dars_path"; then
		rm -f -- "$dars_path" || return 1
		return 0
	fi
	dars_dir=$(mktemp -d "$dars_snaps/.pruning.XXXXXX") || return 1
	pruning_dir_name="${dars_dir#"$dars_snaps"/}"
	pruning_dir_id=$(stat_id "$dars_dir" || true)
	if ! printf '%s\n' "$PRUNING_MARKER_LINE" > "$dars_dir/$PRUNING_MARKER_NAME" 2>/dev/null; then
		discard_pruning_dir
		err "could not initialize pruning directory $dars_dir"
		return 1
	fi
	if [ ! -w "$dars_path" ]; then
		chmod u+rwx -- "$dars_path" 2>/dev/null || true
	fi
	# From this point the marker owns recovery, even if mv renames and then reports failure.
	clear_pruning_dir_vars
	dars_mv_rc=0
	rename_exact_checked "$dars_path" "$dars_dir/$dars_name" 0 1 || dars_mv_rc=$?
	if [ "$dars_mv_rc" -ne 0 ]; then
		if [ "$dars_mv_rc" -eq 2 ]; then
			remove_empty_pruning_dir "$dars_dir" || true
		fi
		err "could not detach $dars_path for pruning"
		return 1
	fi
	finish_pruning_dir "$dars_dir"
}

clear_recovery_staging_vars() {
	recovery_staging_name=""
	recovery_staging_id=""
	recovery_staging_snaps_id=""
}

discard_recovery_staging() {
	remove_staging_via_fd9 "${recovery_staging_name:-}" "${recovery_staging_id:-}" "${recovery_staging_snaps_id:-}"
	clear_recovery_staging_vars
}

# Captures and validates `src-rel/MANIFEST.tsv` ONCE outside the cache (`$scratch_dir`) against
# `expected-id` and `require-https` BEFORE creating any `.staging.recover.*` directory or writing
# any files in the cache. Only after validation succeeds does it copy those exact validated
# manifest bytes plus regular list files into a private `.staging.recover.XXXXXX` directory
# anchored to FD 9, verify the complete copy, optionally copy its validated manifest to
# `out-manifest`, check root FD 7 coherence, and move it to `./<expected-id>` anchored to FD 9.
# Caller holds pinned root FD 7 (CWD `.`) and exclusively locked FD 7 + `./snapshots` FD 9.
promote_verified_backup_locked() { # src-rel expected-id [out-manifest] [display-snaps] [mtime-ref-rel] [require-https]
	pvb_src_rel="$1"; pvb_want_id="$2"; pvb_out_manifest="${3:-}"; pvb_display="${4:-$SNAPSHOTS_DIR}"; pvb_mtime_ref_rel="${5:-}"; pvb_require_https="${6:-0}"
	check_root_snapshots_coherent "$pvb_display" || return 2
	pvb_stage_rc=0
	pvb_staged=$(
		clear_staging_vars
		clear_recovery_staging_vars
		clear_pruning_dir_vars
		clear_current_tmp_vars
		captured_manifest=""
		captured_manifest_id=""
		pvb_manifest_copy=""
		pvb_mk=""
		trap 'rm -f -- "${pvb_manifest_copy:-}"; [ -n "${pvb_mk:-}" ] && rm -rf -- "$pvb_mk"' EXIT
		enter_locked_snapshots_fd9 "$pvb_display" || exit 2
		pvb_src="./$pvb_src_rel"
		pvb_manifest_copy=$(mktemp_manifest) || exit 2
		pvb_cap_rc=0
		capture_and_validate_manifest "$pvb_src/$MANIFEST_NAME" "$pvb_require_https" "$pvb_want_id" "$pvb_manifest_copy" "$pvb_display/$pvb_src_rel/$MANIFEST_NAME" 2>/dev/null || pvb_cap_rc=$?
		if [ "$pvb_cap_rc" -ne 0 ]; then
			exit 1
		fi
		pvb_mk=$(mktemp -d "./.staging.recover.XXXXXX") || exit 1
		pvb_mk_name="${pvb_mk#./}"
		if ! cat < "$pvb_manifest_copy" > "$pvb_mk/$MANIFEST_NAME" 2>/dev/null; then
			exit 1
		fi
		rm -f -- "$pvb_manifest_copy"
		pvb_manifest_copy=""
		while IFS= read -r pvb_entry || [ -n "$pvb_entry" ]; do
			[ -n "$pvb_entry" ] || continue
			pvb_name="${pvb_entry%% *}"
			if ! check_regular_file "$pvb_src/$pvb_name" "$pvb_name" 2>/dev/null ||
				! cat < "$pvb_src/$pvb_name" > "$pvb_mk/$pvb_name" 2>/dev/null; then
				exit 1
			fi
		done <<-EOF
			$LISTS
		EOF
		if ! ( verify_dir "$pvb_mk" "$pvb_want_id" ) >/dev/null 2>&1; then
			exit 1
		fi
		if [ -n "$pvb_out_manifest" ] && ! cat < "$pvb_mk/$MANIFEST_NAME" > "$pvb_out_manifest" 2>/dev/null; then
			exit 1
		fi
		if [ -n "$pvb_mtime_ref_rel" ] && ! touch -m -r "./$pvb_mtime_ref_rel" -- "$pvb_mk" 2>/dev/null; then
			err "could not preserve backup mtime from $pvb_mtime_ref_rel"
			exit 2
		fi
		pvb_mk_id=$(stat_id "$pvb_mk" || true)
		if [ -z "$pvb_mk_id" ]; then
			exit 1
		fi
		trap - EXIT
		emit_pair "$pvb_mk_name" "$pvb_mk_id"
	) || pvb_stage_rc=$?
	[ "$pvb_stage_rc" -eq 0 ] || return "$pvb_stage_rc"
	recovery_staging_name="${pvb_staged%%"$tab"*}"
	recovery_staging_id="${pvb_staged#*"$tab"}"
	recovery_staging_snaps_id="${stage_snaps_id:-}"
	trap cleanup_work EXIT
	if ! check_root_snapshots_coherent "$pvb_display"; then
		discard_recovery_staging
		return 2
	fi
	pvb_mv_rc=0
	(
		enter_locked_snapshots_fd9 "$pvb_display" || exit 2
		[ "$(stat_id "./$recovery_staging_name" || true)" = "$recovery_staging_id" ] || exit 1
		pvb_r_rc=0
		rename_exact_checked "./$recovery_staging_name" "./$pvb_want_id" 0 || pvb_r_rc=$?
		if [ "$pvb_r_rc" -eq 0 ]; then
			exit 0
		elif [ "$pvb_r_rc" -eq 1 ]; then
			err "could not confirm recovery promotion for snapshot $pvb_want_id"
			exit 2
		elif [ -e "./$pvb_want_id" ] || [ -L "./$pvb_want_id" ]; then
			exit 2
		fi
		exit 1
	) || pvb_mv_rc=$?
	if [ "$pvb_mv_rc" -eq 0 ]; then
		clear_recovery_staging_vars
		return 0
	fi
	discard_recovery_staging
	return "$pvb_mv_rc"
}

# Reclaims interrupted owned `.staging.recover.*` directories inside CWD `.` (anchored to FD 9).
reclaim_interrupted_recovery_staging_locked() { # [display-snaps]
	rirs_display="${1:-$SNAPSHOTS_DIR}"
	if ! list_safe_dir_entries "." '.staging.recover.*'; then
		err "could not list $rirs_display"
		return 1
	fi
	while IFS= read -r rirs_name || [ -n "$rirs_name" ]; do
		[ -n "$rirs_name" ] || continue
		[ -d "./$rirs_name" ] && [ ! -L "./$rirs_name" ] || continue
		if is_owned_recovery_staging_dir "." "$rirs_name"; then
			detach_and_remove_snapshot_dir "." "$rirs_name" || return 1
		fi
	done <<-EOF
		$listed_entries
	EOF
}

# Recovers an interrupted repair where `./current` dangles at `snapshots/<id>` while a verified
# `.hold.<id>.*` or verified `.replacing.*/old` backup remains. When `required-id` is non-empty,
# enforces that `./current` targets `required-id` before performing any mutation. Caller holds
# pinned root FD 7 (CWD `.`) and exclusively locked `./snapshots` FD 9.
recover_dangling_current_locked() { # [out-manifest] [required-id] [display-snaps] [require-https]
	rdcl_out_manifest="${1:-}"; rdcl_required_id="${2:-}"; rdcl_display="${3:-$SNAPSHOTS_DIR}"; rdcl_require_https="${4:-0}"
	recovered_snapshot_id=""
	check_root_snapshots_coherent "$rdcl_display" || return 1
	[ -L "./$CURRENT_LINK" ] && [ ! -e "./$CURRENT_LINK" ] || return 0
	readlink_to "./$CURRENT_LINK" || return 1
	case "$link_target" in "$SNAPSHOTS_DIR"/*) rdcl_target_id="${link_target#"$SNAPSHOTS_DIR"/}" ;; *) return 0 ;; esac
	is_hex_len "$rdcl_target_id" 16 || return 0
	[ -z "$rdcl_required_id" ] || [ "$rdcl_target_id" = "$rdcl_required_id" ] || return 0

	rdcl_cand_list=$(
		enter_locked_snapshots_fd9 "$rdcl_display" || exit 1
		if [ -e "./$rdcl_target_id" ] || [ -L "./$rdcl_target_id" ]; then
			exit 0
		fi
		if ! list_safe_dir_entries "." ".hold.$rdcl_target_id.*"; then
			err "could not list $rdcl_display"
			exit 1
		fi
		while IFS= read -r rdcl_h || [ -n "$rdcl_h" ]; do
			[ -n "$rdcl_h" ] || continue
			[ -d "./$rdcl_h" ] && [ ! -L "./$rdcl_h" ] || continue
			printf 'hold\t%s\n' "$rdcl_h"
		done <<-EOF
			$listed_entries
		EOF
		if ! list_safe_dir_entries "." '.replacing.*'; then
			err "could not list $rdcl_display"
			exit 1
		fi
		rdcl_rep_exact=""; rdcl_rep_other=""
		while IFS= read -r rdcl_r || [ -n "$rdcl_r" ]; do
			[ -n "$rdcl_r" ] || continue
			[ -d "./$rdcl_r" ] && [ ! -L "./$rdcl_r" ] && [ -d "./$rdcl_r/old" ] && [ ! -L "./$rdcl_r/old" ] || continue
			case "$rdcl_r" in
			".replacing.$rdcl_target_id."*) rdcl_rep_exact="${rdcl_rep_exact}${rdcl_r}${nl}" ;;
			*) rdcl_rep_other="${rdcl_rep_other}${rdcl_r}${nl}" ;;
			esac
		done <<-EOF
			$listed_entries
		EOF
		while IFS= read -r rdcl_r || [ -n "$rdcl_r" ]; do
			[ -n "$rdcl_r" ] || continue
			printf 'replacing\t%s\n' "$rdcl_r"
		done <<-EOF
			${rdcl_rep_exact}${rdcl_rep_other}
		EOF
	) || return 1

	while IFS= read -r rdcl_rec || [ -n "$rdcl_rec" ]; do
		[ -n "$rdcl_rec" ] || continue
		rdcl_kind="${rdcl_rec%%"$tab"*}"
		rdcl_name="${rdcl_rec#*"$tab"}"
		if [ "$rdcl_kind" = "hold" ]; then
			rdcl_src_rel="$rdcl_name"
		else
			rdcl_src_rel="$rdcl_name/old"
		fi
		rdcl_pvb_rc=0
		promote_verified_backup_locked "$rdcl_src_rel" "$rdcl_target_id" "$rdcl_out_manifest" "$rdcl_display" "$rdcl_name" "$rdcl_require_https" || rdcl_pvb_rc=$?
		if [ "$rdcl_pvb_rc" -eq 0 ]; then
			check_root_snapshots_coherent "$rdcl_display" || return 1
			err "recovered dangling snapshot $rdcl_target_id from backup $rdcl_name in $rdcl_display"
			(
				clear_staging_vars
				clear_recovery_staging_vars
				clear_pruning_dir_vars
				clear_current_tmp_vars
				captured_manifest=""
				captured_manifest_id=""
				enter_locked_snapshots_fd9 "$rdcl_display" || exit 1
				trap cleanup_work EXIT
				detach_and_remove_snapshot_dir "." "$rdcl_name" || exit 1
				reclaim_interrupted_recovery_staging_locked "$rdcl_display" || exit 1
				trap - EXIT
			) || {
				err "recovered snapshot $rdcl_target_id before backup cleanup failed; the next publish will remove leftover backup $rdcl_name"
				return 1
			}
			check_root_snapshots_coherent "$rdcl_display" || return 1
			recovered_snapshot_id="$rdcl_target_id"
			return 0
		fi
		check_root_snapshots_coherent "$rdcl_display" || return 1
		if [ "$rdcl_pvb_rc" -eq 2 ]; then
			return 1
		fi
	done <<-EOF
		$rdcl_cand_list
	EOF
	check_root_snapshots_coherent "$rdcl_display"
}

recover_dangling_current() { # cache-dir [out-manifest] [required-id] [require-https]
	rdc_root="$1"; rdc_out_manifest="${2:-}"; rdc_required_id="${3:-}"; rdc_require_https="${4:-0}"
	recovered_snapshot_id=""
	is_real_dir "$rdc_root/$SNAPSHOTS_DIR" && [ -L "$rdc_root/$CURRENT_LINK" ] && [ ! -e "$rdc_root/$CURRENT_LINK" ] || return 0
	rdc_res=$(
		clear_staging_vars
		clear_recovery_staging_vars
		clear_pruning_dir_vars
		clear_current_tmp_vars
		reset_cand_lock_chain
		reset_enclosing_lock_vars
		captured_manifest=""
		captured_manifest_id=""
		absolutize_path_to "$rdc_root" || exit 1
		rdc_root_abs="$abs_path"
		rdc_display="$rdc_root_abs/$SNAPSHOTS_DIR"
		pin_root_and_snapshots_fds "$rdc_root_abs" "$rdc_display" || exit 1
		if ! acquire_publish_locks "$rdc_display"; then
			exec 9>&-; exec 7>&-; release_enclosing_locks
			exit 1
		fi
		recover_dangling_current_locked "$rdc_out_manifest" "$rdc_required_id" "$rdc_display" "$rdc_require_https"
		rdc_rc=$?
		exec 9>&-
		exec 7>&-
		release_enclosing_locks
		[ "$rdc_rc" -eq 0 ] || exit "$rdc_rc"
		printf '%s\n' "$recovered_snapshot_id"
	) || return 1
	recovered_snapshot_id="$rdc_res"
}

# Returns 0 iff `manifest-arg` names either `<cache-root>/current/MANIFEST.tsv` or
# `<cache-root>/snapshots/<dangling-target-id>/MANIFEST.tsv` for a dangling `current` symlink.
targets_dangling_current_manifest() { # manifest-arg cache-root
	tdcm_arg="$1"; tdcm_root="$2"
	basename_to "$tdcm_arg" || return 1
	[ "$path_base" = "$MANIFEST_NAME" ] || return 1
	[ -L "$tdcm_root/$CURRENT_LINK" ] && [ ! -e "$tdcm_root/$CURRENT_LINK" ] || return 1
	readlink_to "$tdcm_root/$CURRENT_LINK" || return 1
	case "$link_target" in "$SNAPSHOTS_DIR"/*) tdcm_id="${link_target#"$SNAPSHOTS_DIR"/}" ;; *) return 1 ;; esac
	is_hex_len "$tdcm_id" 16 || return 1
	dirname_to "$tdcm_arg" || return 1
	strip_path_suffixes_to "$path_dir"
	tdcm_dir="$stripped_path"
	basename_to "$tdcm_dir" || return 1
	tdcm_leaf="$path_base"
	dirname_to "$tdcm_dir" || return 1
	canon_dir_to "$path_dir" || return 1
	tdcm_parent="$canon_dir"
	canon_dir_to "$tdcm_root" || return 1
	tdcm_root_abs="$canon_dir"
	if [ "$tdcm_leaf" = "$CURRENT_LINK" ] && [ "$tdcm_parent" = "$tdcm_root_abs" ]; then
		requested_dangling_id="$tdcm_id"
		return 0
	fi
	if [ "$tdcm_leaf" = "$tdcm_id" ] && [ "$tdcm_parent" = "$tdcm_root_abs/$SNAPSHOTS_DIR" ]; then
		requested_dangling_id="$tdcm_id"
		return 0
	fi
	return 1
}

explicit_missing_snapshot_id() { # manifest-arg snapshots-lock-dir
	ems_arg="$1"; ems_snaps="$2"
	basename_to "$ems_arg" || return 1
	[ "$path_base" = "$MANIFEST_NAME" ] || return 1
	dirname_to "$ems_arg" || return 1
	strip_path_suffixes_to "$path_dir"
	ems_dir="$stripped_path"
	basename_to "$ems_dir" || return 1
	ems_leaf="$path_base"
	is_hex_len "$ems_leaf" 16 || return 1
	dirname_to "$ems_dir" || return 1
	canon_dir_to "$path_dir" || return 1
	ems_parent="$canon_dir"
	if [ "$ems_parent" = "$ems_snaps" ]; then
		requested_dangling_id="$ems_leaf"
		return 0
	fi
	return 1
}

verify_list_files_against_rows() { # snapshot-dir validated-rows
	vlf_dir="$1"; vlf_rows="$2"
	(
		vlf_dir_rc=0
		inspect_path_entry "$vlf_dir" dir || vlf_dir_rc=$?
		[ "$vlf_dir_rc" -eq 0 ] || exit 1
		cd -P -- "$vlf_dir" 2>/dev/null || exit 1
		while IFS= read -r vlf_line || [ -n "$vlf_line" ]; do
			[ -n "$vlf_line" ] || continue
			split_manifest_row "$vlf_line" || exit 1
			vlf_f_rc=0
			inspect_child_entry "." "$row_name" file || vlf_f_rc=$?
			[ "$vlf_f_rc" -eq 0 ] || exit 1
			[ -r "./$row_name" ] || exit 1
			stream_sha_and_bytes "./$row_name" || exit 1
			[ "$stream_sha" = "$row_sum" ] && [ "$stream_bytes" = "$row_bytes" ] || exit 1
		done <<-EOF
			$vlf_rows
		EOF
	)
}

capture_recovery_backup_manifest_for_id() { # target-id snapshots-dir out-copy display-arg [allow-manifest-only]
	fbi_target_id="$1"; fbi_snaps_dir="$2"; fbi_out="$3"; fbi_display="$4"; fbi_allow_manifest_only="${5:-1}"
	backup_manifest_used_unverified=0
	if is_hex_len "$fbi_target_id" 16 && [ ! -e "$fbi_snaps_dir/$fbi_target_id" ] && [ ! -L "$fbi_snaps_dir/$fbi_target_id" ]; then
		if ! list_safe_dir_entries "$fbi_snaps_dir" ".hold.$fbi_target_id.*"; then
			err "could not list $fbi_snaps_dir"
			return 1
		fi
		fbi_hold_entries="$listed_entries"
		if ! list_safe_dir_entries "$fbi_snaps_dir" '.replacing.*'; then
			err "could not list $fbi_snaps_dir"
			return 1
		fi
		fbi_rep_exact=""; fbi_rep_other=""
		while IFS= read -r fbi_name || [ -n "$fbi_name" ]; do
			[ -n "$fbi_name" ] || continue
			case "$fbi_name" in
			".replacing.$fbi_target_id."*) fbi_rep_exact="${fbi_rep_exact}${fbi_name}${nl}" ;;
			*) fbi_rep_other="${fbi_rep_other}${fbi_name}${nl}" ;;
			esac
		done <<-EOF
			$listed_entries
		EOF
		fbi_rep_entries="${fbi_rep_exact}${fbi_rep_other}"

		# Capture each candidate MANIFEST.tsv once (avoiding re-read TOCTOU), prefer any backup
		# whose list files verify cleanly against that exact captured manifest, and keep the
		# first valid manifest-only capture as a fallback only when `allow-manifest-only` is 1.
		fbi_try_copy=$(mktemp_manifest) || return 1
		fbi_verified_found=0
		fbi_fallback_saved=0
		while IFS= read -r fbi_name || [ -n "$fbi_name" ]; do
			[ -n "$fbi_name" ] || continue
			fbi_cand="$fbi_snaps_dir/$fbi_name"
			[ -d "$fbi_cand" ] && [ ! -L "$fbi_cand" ] || continue
			if capture_and_validate_manifest "$fbi_cand/$MANIFEST_NAME" 1 "$fbi_target_id" "$fbi_try_copy" "$fbi_display" 2>/dev/null; then
				if verify_list_files_against_rows "$fbi_cand" "$validated_rows"; then
					if cat < "$fbi_try_copy" > "$fbi_out" 2>/dev/null; then
						fbi_verified_found=1
						break
					fi
				elif [ "$fbi_allow_manifest_only" -eq 1 ] && [ "$fbi_fallback_saved" -eq 0 ]; then
					if cat < "$fbi_try_copy" > "$fbi_out" 2>/dev/null; then
						fbi_fallback_saved=1
					fi
				fi
			fi
		done <<-EOF
			$fbi_hold_entries
		EOF
		if [ "$fbi_verified_found" -eq 0 ]; then
			while IFS= read -r fbi_name || [ -n "$fbi_name" ]; do
				[ -n "$fbi_name" ] || continue
				fbi_cand="$fbi_snaps_dir/$fbi_name"
				[ -d "$fbi_cand" ] && [ ! -L "$fbi_cand" ] && [ -d "$fbi_cand/old" ] && [ ! -L "$fbi_cand/old" ] || continue
				if capture_and_validate_manifest "$fbi_cand/old/$MANIFEST_NAME" 1 "$fbi_target_id" "$fbi_try_copy" "$fbi_display" 2>/dev/null; then
					if verify_list_files_against_rows "$fbi_cand/old" "$validated_rows"; then
						if cat < "$fbi_try_copy" > "$fbi_out" 2>/dev/null; then
							fbi_verified_found=1
							break
						fi
					elif [ "$fbi_allow_manifest_only" -eq 1 ] && [ "$fbi_fallback_saved" -eq 0 ]; then
						if cat < "$fbi_try_copy" > "$fbi_out" 2>/dev/null; then
							fbi_fallback_saved=1
						fi
					fi
				fi
			done <<-EOF
				$fbi_rep_entries
			EOF
		fi
		rm -f -- "$fbi_try_copy"
		if [ "$fbi_verified_found" -eq 1 ]; then
			backup_manifest_used_unverified=0
			return 0
		elif [ "$fbi_fallback_saved" -eq 1 ]; then
			backup_manifest_used_unverified=1
			return 0
		fi
	fi
	err "manifest is missing or not a regular file: $fbi_display"
	return 1
}

# Resolves a missing snapshot manifest against `.` / `..` (anchored to FD 8) without reopening the
# cache pathname, validating both the recorded cache root inode and the FD 8 `snapshots/` inode,
# then captures and validates a matching HTTPS MANIFEST.tsv into `out-copy`.
capture_recovery_backup_manifest_anchored() { # missing-kind arg-base out-copy display-arg [allow-manifest-only]
	crma_kind="$1"; crma_base="$2"; crma_out="$3"; crma_display="$4"; crma_allow_manifest_only="${5:-1}"
	crma_target_id=""
	if [ "$crma_base" = "$MANIFEST_NAME" ]; then
		case "$crma_kind" in
		"$CURRENT_LINK")
			if [ -n "${locked_snapshots_parent_id:-}" ] &&
				[ "$(stat_id ".." || true)" = "$locked_snapshots_parent_id" ] &&
				parent_snapshots_matches_fd 8 &&
				[ -L "../$CURRENT_LINK" ] && [ ! -e "../$CURRENT_LINK" ]; then
				readlink_to "../$CURRENT_LINK" || return 1
				[ "$(stat_id ".." || true)" = "$locked_snapshots_parent_id" ] || return 1
				parent_snapshots_matches_fd 8 || return 1
				case "$link_target" in "$SNAPSHOTS_DIR"/*) crma_target_id="${link_target#"$SNAPSHOTS_DIR"/}" ;; *) ;; esac
			fi
			;;
		id:*)
			crma_cand="${crma_kind#id:}"
			if [ ! -e "./$crma_cand" ] && [ ! -L "./$crma_cand" ]; then
				crma_target_id="$crma_cand"
			fi
			;;
		*) ;;
		esac
	fi
	capture_recovery_backup_manifest_for_id "$crma_target_id" "." "$crma_out" "$crma_display" "$crma_allow_manifest_only"
}

make_hold_copy() { # src-dir hold-dir
	mhc_src="$1"; mhc_hold="$2"
	ln -- "$mhc_src/$MANIFEST_NAME" "$mhc_hold/$MANIFEST_NAME" 2>/dev/null || cp -p -- "$mhc_src/$MANIFEST_NAME" "$mhc_hold/$MANIFEST_NAME" || return 1
	while IFS= read -r mhc_entry || [ -n "$mhc_entry" ]; do
		[ -n "$mhc_entry" ] || continue
		mhc_name="${mhc_entry%% *}"
		ln -- "$mhc_src/$mhc_name" "$mhc_hold/$mhc_name" 2>/dev/null || cp -p -- "$mhc_src/$mhc_name" "$mhc_hold/$mhc_name" || return 1
	done <<-EOF
		$LISTS
	EOF
}

# Rejects empty names and any name containing newlines, tabs, carriage returns, or other
# control bytes so arbitrary caller/nested entries can never collide with managed names or
# record delimiters.
is_safe_managed_name() { # basename
	ismn_name="$1"
	case "$ismn_name" in
	"" | *"$nl"* | *"$tab"* | *"$cr"* | *[[:cntrl:]]*) return 1 ;;
	*) return 0 ;;
	esac
}

is_detachable_snapshot_name() { # basename
	idsn_name="$1"
	is_safe_managed_name "$idsn_name" || return 1
	case "$idsn_name" in
	.staging.recover.* | .hold.* | .replacing.*) return 0 ;;
	*) is_hex_len "$idsn_name" 16 ;;
	esac
}

is_prune_candidate_name() { # basename
	ipcn_name="$1"
	is_safe_managed_name "$ipcn_name" || return 1
	case "$ipcn_name" in
	.pruning.*) return 0 ;;
	*) is_detachable_snapshot_name "$ipcn_name" ;;
	esac
}

# Enumerates intact direct children of `dir` whose basenames contain no control bytes
# (newlines, tabs, carriage returns) and match `name-glob`. Requires `find -P` to verify `dir`
# is a real directory and complete `opendir`/`readdir` with exit status 0 so denied `readdir`
# never silently appears as an empty directory. Sets `listed_entries` (newline-separated basenames).
list_safe_dir_entries() { # dir name-glob
	lsde_dir="$1"; lsde_glob="$2"
	listed_entries=""
	[ -x "$lsde_dir" ] || return 1
	lsde_rc=0
	lsde_found=$(find -P "$lsde_dir" -maxdepth 1 \
		'(' -path "$lsde_dir" -type d -exec printf "$FIND_DIR_FMT" {} + ')' -o \
		'(' ! -path "$lsde_dir" \
			! -name "*${nl}*" ! -name "*${tab}*" ! -name "*${cr}*" ! -name "$FIND_CNTRL_GLOB" \
			-name "$lsde_glob" \
			-exec printf "$FIND_ENT_FMT" {} + ')' 2>/dev/null) || lsde_rc=$?
	[ "$lsde_rc" -eq 0 ] || return 1
	lsde_saw_dir=0
	lsde_prefix="$lsde_dir/"
	[ "$lsde_dir" = "/" ] && lsde_prefix="/"
	while IFS= read -r lsde_line || [ -n "$lsde_line" ]; do
		[ -n "$lsde_line" ] || continue
		if [ "$lsde_line" = "dir" ]; then
			lsde_saw_dir=1
			continue
		fi
		case "$lsde_line" in
		"ent${tab}"*)
			lsde_path="${lsde_line#*"$tab"}"
			lsde_name="${lsde_path#"$lsde_prefix"}"
			is_safe_managed_name "$lsde_name" || continue
			listed_entries="${listed_entries}${lsde_name}${nl}"
			;;
		*) return 1 ;;
		esac
	done <<-EOF
		$lsde_found
	EOF
	[ "$lsde_saw_dir" -eq 1 ]
}

# Reads `path`'s mtime as a UTC nanosecond ISO timestamp (`YYYY-MM-DD HH:MM:SS.NNNNNNNNN`)
# into `utc_mtime`. Fails closed if `stat` fails or emits a control-byte/empty timestamp.
stat_utc_mtime() { # path -> sets utc_mtime
	sum_path="$1"
	utc_mtime=$(TZ=UTC0 stat -c '%y' -- "$sum_path" 2>/dev/null) || utc_mtime=""
	case "$utc_mtime" in
	*" "*" "*) utc_mtime="${utc_mtime% *}" ;;
	*) ;;
	esac
	if ! is_safe_managed_name "$utc_mtime"; then
		err "could not inspect $sum_path"
		return 1
	fi
	case "$utc_mtime" in
	*.*) ;;
	*) utc_mtime="${utc_mtime}.000000000" ;;
	esac
	return 0
}

# Copies `src-path`'s exact nanosecond mtime onto `dst-path` iff `src-path` is strictly newer.
# Fails closed without modifying or removing `src-path` on any inspection or `touch` error so a
# cleaned-up duplicate never drops the survivor's persisted logical rank.
persist_newer_mtime() { # src-path dst-path
	pnm_src="$1"; pnm_dst="$2"
	stat_utc_mtime "$pnm_src" || return 1
	pnm_src_mt="$utc_mtime"
	stat_utc_mtime "$pnm_dst" || return 1
	pnm_dst_mt="$utc_mtime"
	pnm_newer=$(awk 'BEGIN { print (("" ARGV[1]) > ("" ARGV[2])) }' "$pnm_src_mt" "$pnm_dst_mt") || pnm_newer=""
	case "$pnm_newer" in
	0) return 0 ;;
	1) ;;
	*) err "could not compare snapshot mtimes"; return 1 ;;
	esac
	if ! touch -m -r "$pnm_src" -- "$pnm_dst" 2>/dev/null; then
		err "could not preserve snapshot mtime on $pnm_dst"
		return 1
	fi
}

# Enumerates and classifies intact direct prune-candidate entries under `snaps-dir` once under
# lock, then orders them canonically by `(mtime DESC, snapshot_id ASC, kind_rank ASC, name ASC)`.
# Breaking mtime ties by snapshot ID (with unknown-ID `uncertain` entries sorting first at any
# tied timestamp) keeps retention rank invariant across survivor layouts and recovery promotions.
# Sets `psl_classified` (`kind<TAB>id<TAB>name` lines).
classify_and_order_snapshot_entries() { # snaps-dir [display-snaps]
	cose_snaps="$1"; cose_display="${2:-$1}"
	psl_classified=""
	cose_rows=""
	if ! list_safe_dir_entries "$cose_snaps" '*'; then
		err "could not list $cose_display"
		return 1
	fi
	while IFS= read -r cose_name || [ -n "$cose_name" ]; do
		[ -n "$cose_name" ] || continue
		is_prune_candidate_name "$cose_name" || continue
		stat_utc_mtime "$cose_snaps/$cose_name" || return 1
		cose_mtime="$utc_mtime"
		classify_snapshot_entry "$cose_snaps" "$cose_name"
		[ -n "$entry_kind" ] || continue
		case "$entry_kind" in
		"$KIND_UNCERTAIN") cose_rank=0 ;;
		live) cose_rank=1 ;;
		hold) cose_rank=2 ;;
		"$KIND_REPLACING") cose_rank=3 ;;
		*) cose_rank=4 ;;
		esac
		cose_rows="${cose_rows}${cose_mtime}${tab}${entry_id}${tab}${cose_rank}${tab}${cose_name}${tab}${entry_kind}${nl}"
	done <<-EOF
		$listed_entries
	EOF
	[ -n "$cose_rows" ] || return 0
	cose_sorted=$(printf '%s' "$cose_rows" | sort -t "$tab" -k1,1r -k2,2 -k3,3 -k4,4) || {
		err "could not sort snapshot entries in $cose_display"
		return 1
	}
	while IFS= read -r cose_line || [ -n "$cose_line" ]; do
		[ -n "$cose_line" ] || continue
		cose_rest="${cose_line#*"$tab"}"
		cose_id="${cose_rest%%"$tab"*}"; cose_rest="${cose_rest#*"$tab"}"
		cose_rest="${cose_rest#*"$tab"}"
		cose_name="${cose_rest%%"$tab"*}"; cose_kind="${cose_rest#*"$tab"}"
		psl_classified="${psl_classified}${cose_kind}${tab}${cose_id}${tab}${cose_name}${nl}"
	done <<-EOF
		$cose_sorted
	EOF
	return 0
}

# Returns 0 iff `name` inside `snaps` is a protocol-created `.staging.recover.XXXXXX` scratch
# directory containing only regular non-symlink snapshot files (or empty from an immediate crash),
# 1 if proved non-owned, or 2 on operational/permission/enumeration errors. Uses `find -P` so a
# denied `readdir` (including mode changes after readability checks) never masquerades as empty.
is_owned_recovery_staging_dir() { # snaps-dir basename
	iors_snaps="$1"; iors_name="$2"
	is_safe_managed_name "$iors_name" || return 1
	case "$iors_name" in
	.staging.recover.[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9]) ;;
	*) return 1 ;;
	esac
	[ "$iors_name" != "${recovery_staging_name:-}" ] || return 1
	iors_dir="$iors_snaps/$iors_name"
	is_real_dir "$iors_dir" || return 1
	[ -r "$iors_dir" ] && [ -x "$iors_dir" ] || return 2
	iors_rc=0
	# Batched -exec propagates a failed reporter through find’s exit status.
	iors_out=$(find -P "$iors_dir" -maxdepth 1 \
		'(' -path "$iors_dir" -type d -exec printf "$FIND_DIR_FMT" {} + ')' -o \
		'(' ! -path "$iors_dir" -type f \
			! -name "*${nl}*" ! -name "*${tab}*" ! -name "*${cr}*" ! -name "$FIND_CNTRL_GLOB" \
			-exec printf 'file\t%s\n' {} + ')' -o \
		-exec printf "$FIND_BAD_FMT" {} + 2>/dev/null) || iors_rc=$?
	[ "$iors_rc" -eq 0 ] || return 2
	iors_saw_dir=0
	while IFS= read -r iors_line || [ -n "$iors_line" ]; do
		[ -n "$iors_line" ] || continue
		if [ "$iors_line" = "dir" ]; then
			iors_saw_dir=1
			continue
		fi
		case "$iors_line" in
		"file${tab}"*)
			iors_path="${iors_line#*"$tab"}"
			iors_item="${iors_path#"$iors_dir"/}"
			if [ "$iors_item" != "$MANIFEST_NAME" ] && ! is_expected_name "$iors_item"; then
				return 1
			fi
			[ -f "$iors_path" ] && [ ! -L "$iors_path" ] || return 2
			;;
		*) return 1 ;;
		esac
	done <<-EOF
		$iors_out
	EOF
	[ "$iors_saw_dir" -eq 1 ] && [ -x "$iors_dir" ] || return 2
	return 0
}

# Returns 0 iff `name` inside `snaps` is a protocol-created `.pruning.XXXXXX` container carrying
# the exact regular `.picket-pruning` marker file and at most one real detachable snapshot/recovery
# directory child; 1 if proved non-owned (including empty unmarked directories or arbitrary caller
# entries); or 2 on operational/permission/enumeration errors.
is_owned_pruning_dir() { # snaps-dir basename
	ipd_snaps="$1"; ipd_name="$2"
	is_safe_managed_name "$ipd_name" || return 1
	case "$ipd_name" in
	.pruning.[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9]) ;;
	*) return 1 ;;
	esac
	[ "$ipd_name" != "${pruning_dir_name:-}" ] || return 1
	ipd_dir="$ipd_snaps/$ipd_name"
	is_real_dir "$ipd_dir" || return 1
	[ -r "$ipd_dir" ] && [ -x "$ipd_dir" ] || return 2
	ipd_rc=0
	ipd_out=$(find -P "$ipd_dir" -maxdepth 1 \
		'(' -path "$ipd_dir" -type d -exec printf "$FIND_DIR_FMT" {} + ')' -o \
		'(' ! -path "$ipd_dir" \
			! -name "*${nl}*" ! -name "*${tab}*" ! -name "*${cr}*" ! -name "$FIND_CNTRL_GLOB" \
			-exec printf "$FIND_ENT_FMT" {} + ')' -o \
		-exec printf "$FIND_BAD_FMT" {} + 2>/dev/null) || ipd_rc=$?
	[ "$ipd_rc" -eq 0 ] || return 2
	ipd_saw_dir=0; ipd_saw_marker=0; ipd_child_count=0
	ipd_want_bytes=$(( ${#PRUNING_MARKER_LINE} + 1 ))
	while IFS= read -r ipd_line || [ -n "$ipd_line" ]; do
		[ -n "$ipd_line" ] || continue
		if [ "$ipd_line" = "dir" ]; then
			ipd_saw_dir=1
			continue
		fi
		case "$ipd_line" in
		"ent${tab}"*)
			ipd_path="${ipd_line#*"$tab"}"
			ipd_item="${ipd_path#"$ipd_dir"/}"
			if [ "$ipd_item" = "$PRUNING_MARKER_NAME" ]; then
				[ -f "$ipd_path" ] && [ ! -L "$ipd_path" ] || return 1
				[ -r "$ipd_path" ] || return 2
				ipd_bytes=$(file_bytes "$ipd_path") || return 2
				[ "$ipd_bytes" = "$ipd_want_bytes" ] || return 1
				ipd_marker=$(cat -- "$ipd_path" 2>/dev/null && printf 'x') || return 2
				[ "$ipd_marker" = "${PRUNING_MARKER_LINE}${nl}x" ] || return 1
				ipd_saw_marker=1
			else
				[ "$ipd_child_count" -eq 0 ] || return 1
				is_detachable_snapshot_name "$ipd_item" || return 1
				is_real_dir "$ipd_path" || return 1
				ipd_child_count=1
			fi
			;;
		*) return 1 ;;
		esac
	done <<-EOF
		$ipd_out
	EOF
	[ "$ipd_saw_dir" -eq 1 ] && [ -x "$ipd_dir" ] || return 2
	[ "$ipd_saw_marker" -eq 1 ] || return 1
	return 0
}

# Classifies an entry directly inside `snapshots/` into `entry_id` (16 hex) and `entry_kind`
# ("live", "hold", "replacing", "debris", "uncertain", or "" for ignored entries like live fetch
# `.staging.*`). Operational/read/tool errors on real `.replacing.*` directories produce
# "uncertain" so pruning never mistakes transient failures for proved debris.
classify_snapshot_entry() { # snapshots-dir basename
	cse_snaps="$1"; cse_name="$2"
	entry_id=""; entry_kind=""
	is_safe_managed_name "$cse_name" || return 0
	case "$cse_name" in
	.pruning.*)
		if is_owned_pruning_dir "$cse_snaps" "$cse_name"; then
			entry_kind="$KIND_DEBRIS"
		fi
		;;
	.staging.recover.*)
		if is_owned_recovery_staging_dir "$cse_snaps" "$cse_name"; then
			entry_kind="$KIND_DEBRIS"
		fi
		;;
	.staging.*) return 0 ;;
	.hold.*)
		cse_h_rc=0
		inspect_child_entry "$cse_snaps" "$cse_name" dir || cse_h_rc=$?
		if [ "$cse_h_rc" -eq 2 ]; then
			entry_kind="$KIND_UNCERTAIN"
			return 0
		elif [ "$cse_h_rc" -ne 0 ]; then
			entry_kind="$KIND_DEBRIS"
			return 0
		fi
		cse_rest="${cse_name#.hold.}"
		cse_cand_id="${cse_rest%%.*}"
		if is_hex_len "$cse_cand_id" 16; then
			entry_id="$cse_cand_id"; entry_kind="hold"
		else
			entry_kind="$KIND_DEBRIS"
		fi
		;;
	.replacing.*)
		# Classify every real `.replacing.*/old` by its actual verified manifest identity so
		# pruning and recovery agree even if the directory name carries a different snapshot ID.
		# Only proven non-directories, proven absent `old`/`MANIFEST.tsv`, or proven invalid
		# manifests become `KIND_DEBRIS`; lookup/stat/permission/tool failures stay `KIND_UNCERTAIN`.
		cse_r_rc=0
		inspect_child_entry "$cse_snaps" "$cse_name" dir || cse_r_rc=$?
		if [ "$cse_r_rc" -eq 2 ]; then
			entry_kind="$KIND_UNCERTAIN"
			return 0
		elif [ "$cse_r_rc" -ne 0 ]; then
			entry_kind="$KIND_DEBRIS"
			return 0
		fi
		if [ ! -r "$cse_snaps/$cse_name" ] || [ ! -x "$cse_snaps/$cse_name" ]; then
			entry_kind="$KIND_UNCERTAIN"
			return 0
		fi
		cse_old_rc=0
		inspect_child_entry "$cse_snaps/$cse_name" "old" dir || cse_old_rc=$?
		if [ "$cse_old_rc" -eq 2 ]; then
			entry_kind="$KIND_UNCERTAIN"
			return 0
		elif [ "$cse_old_rc" -ne 0 ]; then
			entry_kind="$KIND_DEBRIS"
			return 0
		fi
		if [ ! -r "$cse_snaps/$cse_name/old" ] || [ ! -x "$cse_snaps/$cse_name/old" ]; then
			entry_kind="$KIND_UNCERTAIN"
			return 0
		fi
		cse_vm_rc=0
		validate_manifest "$cse_snaps/$cse_name/old/$MANIFEST_NAME" 0 >/dev/null 2>&1 || cse_vm_rc=$?
		if [ "$cse_vm_rc" -eq 0 ]; then
			entry_id="$validated_manifest_id"; entry_kind="$KIND_REPLACING"
		elif [ "$cse_vm_rc" -eq 2 ]; then
			entry_kind="$KIND_UNCERTAIN"
		else
			entry_kind="$KIND_DEBRIS"
		fi
		;;
	*)
		if is_hex_len "$cse_name" 16; then
			entry_id="$cse_name"; entry_kind="live"
		fi
		;;
	esac
	return 0
}

has_word() {
	hw_set="$1"; hw_word="$2"
	case "$hw_set" in *" $hw_word "*) return 0 ;; *) return 1 ;; esac
}

has_line() {
	hl_set="$1"; hl_line="$2"
	case "$hl_set" in *"${nl}${hl_line}${nl}"*) return 0 ;; *) return 1 ;; esac
}

is_live_verified_snapshot_cached() { # snaps-dir id
	ilvc_snaps="$1"; ilvc_id="$2"
	if has_word "$psl_live_verified_ids" "$ilvc_id"; then
		return 0
	fi
	if has_word "$psl_live_checked_ids" "$ilvc_id"; then
		return 1
	fi
	psl_live_checked_ids="${psl_live_checked_ids}${ilvc_id} "
	if [ -d "$ilvc_snaps/$ilvc_id" ] && [ ! -L "$ilvc_snaps/$ilvc_id" ] &&
		( verify_dir "$ilvc_snaps/$ilvc_id" "$ilvc_id" ) >/dev/null 2>&1; then
		psl_live_verified_ids="${psl_live_verified_ids}${ilvc_id} "
		return 0
	fi
	return 1
}

lookup_id_entry() { # table id -> sets found_entry
	lie_table="$1"; lie_id="$2"
	found_entry=""
	while IFS= read -r lie_row || [ -n "$lie_row" ]; do
		[ -n "$lie_row" ] || continue
		if [ "${lie_row%%"$tab"*}" = "$lie_id" ]; then
			found_entry="${lie_row#*"$tab"}"
			return 0
		fi
	done <<-EOF
		$lie_table
	EOF
	return 1
}

prune_recovery_entry() { # snaps-dir entry-kind entry-id entry-name
	pre_snaps="$1"; pre_kind="$2"; pre_id="$3"; pre_name="$4"
	pre_path="$pre_snaps/$pre_name"
	case "$pre_kind" in
	debris)
		case "$pre_name" in
		.pruning.*) finish_pruning_dir "$pre_path" || return 1 ;;
		*) detach_and_remove_snapshot_dir "$pre_snaps" "$pre_name" || return 1 ;;
		esac
		psl_removed_names="${psl_removed_names}${pre_name}${nl}"
		;;
	uncertain) ;;
	hold)
		if is_live_verified_snapshot_cached "$pre_snaps" "$pre_id"; then
			if has_line "$psl_rank_preserved_names" "$pre_name"; then
				persist_newer_mtime "$pre_path" "$pre_snaps/$pre_id" || return 1
			fi
			detach_and_remove_snapshot_dir "$pre_snaps" "$pre_name" || return 1
			psl_removed_names="${psl_removed_names}${pre_name}${nl}"
		elif has_word "$psl_kept_holds" "$pre_id"; then
			detach_and_remove_snapshot_dir "$pre_snaps" "$pre_name" || return 1
			psl_removed_names="${psl_removed_names}${pre_name}${nl}"
		else
			pre_hd_rc=0
			inspect_child_entry "$pre_snaps" "$pre_name" dir || pre_hd_rc=$?
			if [ "$pre_hd_rc" -eq 0 ]; then
				pre_hold_rc=0
				( verify_dir "$pre_path" "$pre_id" ) >/dev/null 2>&1 || pre_hold_rc=$?
				if [ "$pre_hold_rc" -eq 0 ]; then
					psl_kept_holds="${psl_kept_holds}${pre_id} "
				elif [ "$pre_hold_rc" -eq 1 ]; then
					detach_and_remove_snapshot_dir "$pre_snaps" "$pre_name" || return 1
					psl_removed_names="${psl_removed_names}${pre_name}${nl}"
				else
					psl_uncertain_names="${psl_uncertain_names}${pre_name}${nl}"
				fi
			elif [ "$pre_hd_rc" -eq 2 ]; then
				psl_uncertain_names="${psl_uncertain_names}${pre_name}${nl}"
			else
				detach_and_remove_snapshot_dir "$pre_snaps" "$pre_name" || return 1
				psl_removed_names="${psl_removed_names}${pre_name}${nl}"
			fi
		fi
		;;
	replacing)
		if is_live_verified_snapshot_cached "$pre_snaps" "$pre_id"; then
			if has_line "$psl_rank_preserved_names" "$pre_name"; then
				persist_newer_mtime "$pre_path" "$pre_snaps/$pre_id" || return 1
			fi
			detach_and_remove_snapshot_dir "$pre_snaps" "$pre_name" || return 1
			psl_removed_names="${psl_removed_names}${pre_name}${nl}"
		elif has_word "$psl_full_backup_ids" "$pre_id"; then
			if ! has_line "$psl_full_backup_names" "$pre_name"; then
				if has_line "$psl_rank_preserved_names" "$pre_name"; then
					if ! lookup_id_entry "$psl_full_backup_by_id" "$pre_id"; then
						err "could not locate surviving backup for $pre_id"
						return 1
					fi
					persist_newer_mtime "$pre_path" "$pre_snaps/$found_entry" || return 1
				fi
				detach_and_remove_snapshot_dir "$pre_snaps" "$pre_name" || return 1
				psl_removed_names="${psl_removed_names}${pre_name}${nl}"
			fi
		elif has_line "$psl_uncertain_names" "$pre_name"; then
			# Verification was operationally inconclusive in pass 1; preserve this
			# potentially complete backup rather than downgrading or deleting it.
			:
		elif has_word "$psl_kept_backups" "$pre_id"; then
			detach_and_remove_snapshot_dir "$pre_snaps" "$pre_name" || return 1
			psl_removed_names="${psl_removed_names}${pre_name}${nl}"
		else
			pre_old_rc=0
			inspect_child_entry "$pre_path" "old" dir || pre_old_rc=$?
			if [ "$pre_old_rc" -eq 0 ]; then
				pre_vm_rc=0
				( validate_manifest "$pre_path/old/$MANIFEST_NAME" 1 "$pre_id" ) >/dev/null 2>&1 || pre_vm_rc=$?
				if [ "$pre_vm_rc" -eq 0 ]; then
					psl_kept_backups="${psl_kept_backups}${pre_id} "
				elif [ "$pre_vm_rc" -eq 1 ]; then
					detach_and_remove_snapshot_dir "$pre_snaps" "$pre_name" || return 1
					psl_removed_names="${psl_removed_names}${pre_name}${nl}"
				else
					psl_uncertain_names="${psl_uncertain_names}${pre_name}${nl}"
				fi
			elif [ "$pre_old_rc" -eq 2 ]; then
				psl_uncertain_names="${psl_uncertain_names}${pre_name}${nl}"
			else
				detach_and_remove_snapshot_dir "$pre_snaps" "$pre_name" || return 1
				psl_removed_names="${psl_removed_names}${pre_name}${nl}"
			fi
		fi
		;;
	*) ;;
	esac
}

# Executes all snapshot-directory enumeration, classification, mtime inspection/persistence,
# recovery debris cleanup, `.pruning.*` detachment, and `keep` retention inside one subshell
# whose CWD (`.`) is kernel-pinned to the exact `snapshots/` inode locked on FD 9.
prune_snapshots_fd9_anchored() ( # current-id display-snaps
	psl_current_id="$1"; psl_display="$2"
	clear_staging_vars
	clear_recovery_staging_vars
	clear_pruning_dir_vars
	clear_current_tmp_vars
	captured_manifest=""
	captured_manifest_id=""
	enter_locked_snapshots_fd9 "$psl_display" || exit 1
	trap cleanup_work EXIT

	psl_snaps="."
	psl_kept_holds=" "; psl_kept_backups=" "
	psl_full_backup_ids=" "; psl_full_backup_names="$nl"; psl_full_backup_by_id=""
	psl_uncertain_names="$nl"; psl_removed_names="$nl"
	psl_rank_preserved_names="$nl"
	psl_live_verified_ids=" $psl_current_id "
	psl_live_checked_ids=" $psl_current_id "
	psl_seen_ranked_ids=" $psl_current_id "
	classify_and_order_snapshot_entries "$psl_snaps" "$psl_display" || exit 1
	while IFS= read -r psl_rec || [ -n "$psl_rec" ]; do
		[ -n "$psl_rec" ] || continue
		psl_e_kind="${psl_rec%%"$tab"*}"; psl_rest="${psl_rec#*"$tab"}"
		psl_e_id="${psl_rest%%"$tab"*}"; psl_name="${psl_rest#*"$tab"}"
		if [ "$psl_e_kind" = "$KIND_UNCERTAIN" ]; then
			psl_uncertain_names="${psl_uncertain_names}${psl_name}${nl}"
			continue
		fi
		if [ "$psl_e_kind" = "live" ]; then
			psl_seen_ranked_ids="${psl_seen_ranked_ids}${psl_e_id} "
			continue
		fi
		if [ "$psl_e_kind" = "hold" ]; then
			if ! has_word "$psl_seen_ranked_ids" "$psl_e_id" &&
				is_live_verified_snapshot_cached "$psl_snaps" "$psl_e_id"; then
				psl_hd_rc=0
				inspect_child_entry "$psl_snaps" "$psl_name" dir || psl_hd_rc=$?
				if [ "$psl_hd_rc" -eq 0 ]; then
					psl_vd_rc=0
					( verify_dir "$psl_snaps/$psl_name" "$psl_e_id" ) >/dev/null 2>&1 || psl_vd_rc=$?
					if [ "$psl_vd_rc" -eq 0 ] || [ "$psl_vd_rc" -eq 2 ]; then
						psl_rank_preserved_names="${psl_rank_preserved_names}${psl_name}${nl}"
						psl_seen_ranked_ids="${psl_seen_ranked_ids}${psl_e_id} "
						if [ "$psl_vd_rc" -eq 2 ]; then
							psl_uncertain_names="${psl_uncertain_names}${psl_name}${nl}"
						fi
					fi
				elif [ "$psl_hd_rc" -eq 2 ]; then
					psl_rank_preserved_names="${psl_rank_preserved_names}${psl_name}${nl}"
					psl_seen_ranked_ids="${psl_seen_ranked_ids}${psl_e_id} "
					psl_uncertain_names="${psl_uncertain_names}${psl_name}${nl}"
				fi
			fi
			continue
		fi
		[ "$psl_e_kind" = "$KIND_REPLACING" ] || continue
		psl_is_live=0
		if is_live_verified_snapshot_cached "$psl_snaps" "$psl_e_id"; then
			psl_is_live=1
		fi
		if [ "$psl_is_live" -eq 1 ]; then
			if has_word "$psl_seen_ranked_ids" "$psl_e_id"; then
				continue
			fi
		elif has_word "$psl_full_backup_ids" "$psl_e_id"; then
			continue
		fi
		psl_old_rc=0
		inspect_child_entry "$psl_snaps/$psl_name" "old" dir || psl_old_rc=$?
		if [ "$psl_old_rc" -eq 0 ]; then
			psl_vd_rc=0
			( verify_dir "$psl_snaps/$psl_name/old" "$psl_e_id" ) >/dev/null 2>&1 || psl_vd_rc=$?
			if [ "$psl_vd_rc" -eq 0 ]; then
				if ! has_word "$psl_seen_ranked_ids" "$psl_e_id"; then
					psl_rank_preserved_names="${psl_rank_preserved_names}${psl_name}${nl}"
					psl_seen_ranked_ids="${psl_seen_ranked_ids}${psl_e_id} "
				fi
				if [ "$psl_is_live" -eq 0 ]; then
					psl_full_backup_ids="${psl_full_backup_ids}${psl_e_id} "
					psl_full_backup_names="${psl_full_backup_names}${psl_name}${nl}"
					psl_full_backup_by_id="${psl_full_backup_by_id}${psl_e_id}${tab}${psl_name}${nl}"
				fi
			elif [ "$psl_vd_rc" -eq 2 ]; then
				psl_uncertain_names="${psl_uncertain_names}${psl_name}${nl}"
				if ! has_word "$psl_seen_ranked_ids" "$psl_e_id"; then
					psl_rank_preserved_names="${psl_rank_preserved_names}${psl_name}${nl}"
					psl_seen_ranked_ids="${psl_seen_ranked_ids}${psl_e_id} "
				fi
			fi
		elif [ "$psl_old_rc" -eq 2 ]; then
			psl_uncertain_names="${psl_uncertain_names}${psl_name}${nl}"
			if ! has_word "$psl_seen_ranked_ids" "$psl_e_id"; then
				psl_rank_preserved_names="${psl_rank_preserved_names}${psl_name}${nl}"
				psl_seen_ranked_ids="${psl_seen_ranked_ids}${psl_e_id} "
			fi
		fi
	done <<-EOF
		$psl_classified
	EOF

	while IFS= read -r psl_rec || [ -n "$psl_rec" ]; do
		[ -n "$psl_rec" ] || continue
		psl_kind="${psl_rec%%"$tab"*}"; psl_rest="${psl_rec#*"$tab"}"
		psl_id="${psl_rest%%"$tab"*}"; psl_name="${psl_rest#*"$tab"}"
		prune_recovery_entry "$psl_snaps" "$psl_kind" "$psl_id" "$psl_name" || exit 1
	done <<-EOF
		$psl_classified
	EOF

	psl_kept_ids=" $psl_current_id "; psl_kept_count=1
	psl_uncertain_slot=0
	while IFS= read -r psl_rec || [ -n "$psl_rec" ]; do
		[ -n "$psl_rec" ] || continue
		psl_kind="${psl_rec%%"$tab"*}"; psl_rest="${psl_rec#*"$tab"}"
		psl_id="${psl_rest%%"$tab"*}"; psl_name="${psl_rest#*"$tab"}"
		# A verified sibling (live or full backup) can replace a newer complete or
		# unreadable backup/hold for the same ID. Keep that ID's logical rank.
		if has_line "$psl_removed_names" "$psl_name" && ! has_line "$psl_rank_preserved_names" "$psl_name"; then
			continue
		fi
		if [ "$psl_kind" = "$KIND_UNCERTAIN" ]; then
			[ "$psl_kept_count" -lt "$keep" ] && psl_uncertain_slot=1
			continue
		fi
		[ -n "$psl_id" ] || continue
		if has_word "$psl_kept_ids" "$psl_id"; then
			continue
		elif [ "$psl_kept_count" -lt "$keep" ]; then
			psl_kept_ids="${psl_kept_ids}${psl_id} "
			psl_kept_count=$((psl_kept_count + 1))
		elif has_line "$psl_removed_names" "$psl_name"; then
			continue
		elif has_line "$psl_uncertain_names" "$psl_name" || [ "$psl_uncertain_slot" -eq 1 ]; then
			continue
		else
			detach_and_remove_snapshot_dir "$psl_snaps" "$psl_name" || exit 1
		fi
	done <<-EOF
		$psl_classified
	EOF
	trap - EXIT
)

# Bounds retained recovery debris, reclaims interrupted recovery/pruning scratch, and applies
# `keep` retention to distinct snapshot IDs (always retaining `current-id`). Cleans only this
# FD 9 inode's own root-level `./.current.new.<dev>_<ino>` symlink on pinned root FD 7 (never
# sweeping concurrent replacement publishers' temp links) and anchors all `snapshots/` operations
# to locked FD 9, verifying root-to-snapshots coherence before and after.
# Caller holds pinned root FD 7 (CWD `.`) and exclusively locked `./snapshots` FD 9.
prune_snapshots_locked() { # current-id display-snaps
	psl_top_id="$1"; psl_top_display="$2"
	check_root_snapshots_coherent "$psl_top_display" || return 1

	psl_cur_tmp="./.current.new.$(snaps_id_tag "$stage_snaps_id")"
	if [ -L "$psl_cur_tmp" ]; then
		rm -f -- "$psl_cur_tmp" || return 1
	fi

	prune_snapshots_fd9_anchored "$psl_top_id" "$psl_top_display" || return 1
	check_root_snapshots_coherent "$psl_top_display"
}

clear_staging_vars() {
	staging=""
	staging_name=""
	staging_dir_id=""
}

clear_pinned_stage_vars() {
	stage_root_id=""
	stage_snaps_id=""
	stage_snaps_display=""
}

# Serializes destination verification, interruption-safe installation/repair, `current` selection,
# bounded recovery cleanup, and distinct-id pruning under the pinned original cache root (CWD =
# FD 7) and already-open `snapshots/` lock handle (FD 9) opened by `stage()`. Never creates a
# replacement cache at `$dir` and verifies staged snapshot bytes before any recovery mutation.
publish() { # staging-dir [expected-id] [required-id]
	pub_staging="$1"; pub_want_id="${2:-}"; pub_required_id="${3:-}"
	pub_snaps_display="${stage_snaps_display:-$dir/$SNAPSHOTS_DIR}"
	pub_staging_name=$(basename -- "$pub_staging")
	if [ -z "${stage_root_id:-}" ] || [ -z "${stage_snaps_id:-}" ]; then
		die "publish called without pinned staging parent"
	fi
	acquire_publish_locks "$pub_snaps_display" || exit 1
	check_root_snapshots_coherent "$pub_snaps_display" || exit 1
	# Verify staged snapshot inside locked FD 9 BEFORE any recovery or cache mutation.
	pub_ver_out=$(
		enter_locked_snapshots_fd9 "$pub_snaps_display" || exit 1
		if [ ! -d "./$pub_staging_name" ] || [ -L "./$pub_staging_name" ]; then
			die "staged snapshot disappeared before publish: $pub_staging"
		fi
		if [ -n "${staging_dir_id:-}" ]; then
			pub_cur_st_id=$(stat_id "./$pub_staging_name" || true)
			if [ "$pub_cur_st_id" != "$staging_dir_id" ]; then
				die "staged snapshot changed before publish: $pub_staging"
			fi
		fi
		if ! verify_dir "./$pub_staging_name" "$pub_want_id" "$pub_staging"; then
			die "staged snapshot failed verification"
		fi
	) || exit 1
	pub_id="${pub_ver_out##*snapshot }"
	pub_id="${pub_id%% verified*}"
	is_hex_len "$pub_id" 16 || die "could not determine staged snapshot id"

	check_root_snapshots_coherent "$pub_snaps_display" || exit 1
	recover_dangling_current_locked "" "$pub_required_id" "$pub_snaps_display" || exit 1

	pub_install_res=$(
		enter_locked_snapshots_fd9 "$pub_snaps_display" || exit 1
		if [ -d "./$pub_id" ] && [ ! -L "./$pub_id" ]; then
			pub_vd_rc=0
			( verify_dir "./$pub_id" "$pub_id" ) >/dev/null 2>&1 || pub_vd_rc=$?
			if [ "$pub_vd_rc" -eq 0 ]; then
				touch -- "./$pub_id" || exit 1
				rm -rf -- "./$pub_staging_name" || exit 1
				printf 'same\n'
			elif [ "$pub_vd_rc" -eq 1 ]; then
				pub_d_id=$(stat -L -c "$STAT_ID_FMT" -- "./$pub_id" 2>/dev/null || true)
				printf 'damaged\t%s\n' "$pub_d_id"
			else
				die "could not verify existing snapshot $pub_id; preserving existing directory"
			fi
		elif [ -e "./$pub_id" ] || [ -L "./$pub_id" ]; then
			pub_d_id=$(stat -L -c "$STAT_ID_FMT" -- "./$pub_id" 2>/dev/null || true)
			printf 'damaged\t%s\n' "$pub_d_id"
		else
			pub_inst_rc=0
			rename_exact_checked "./$pub_staging_name" "./$pub_id" 0 || pub_inst_rc=$?
			if [ "$pub_inst_rc" -eq 0 ]; then
				printf 'installed\n'
			else
				die "could not publish snapshot $pub_id"
			fi
		fi
	) || exit 1

	case "$pub_install_res" in
	same)
		clear_staging_vars
		echo "same bytes as snapshot $pub_id"
		check_root_snapshots_coherent "$pub_snaps_display" || exit 1
		;;
	installed)
		clear_staging_vars
		check_root_snapshots_coherent "$pub_snaps_display" || exit 1
		;;
	"damaged${tab}"*)
		pub_dest_id="${pub_install_res#*"$tab"}"
		pub_cur_target=""
		if [ -L "./$CURRENT_LINK" ]; then
			readlink_to "./$CURRENT_LINK" || exit 1
			pub_cur_target="$link_target"
		fi
		pub_cur_id=$(stat -L -c "$STAT_ID_FMT" -- "./$CURRENT_LINK" 2>/dev/null || true)
		if [ "$pub_cur_target" = "$SNAPSHOTS_DIR/$pub_id" ] || { [ -n "$pub_cur_id" ] && [ "$pub_cur_id" = "$pub_dest_id" ]; }; then
			pub_hold_res=$(
				enter_locked_snapshots_fd9 "$pub_snaps_display" || exit 1
				pub_hd=$(mktemp -d "./.hold.$pub_id.XXXXXX") || exit 1
				if ! make_hold_copy "./$pub_staging_name" "$pub_hd"; then
					remove_tree "$pub_hd"
					exit 1
				fi
				pub_hd_id=$(stat_id "$pub_hd" || true)
				emit_pair "${pub_hd#./}" "$pub_hd_id"
			) || exit 1
			pub_hold_name="${pub_hold_res%%"$tab"*}"
			pub_hold_id="${pub_hold_res#*"$tab"}"
			if ! switch_current_coherent "$SNAPSHOTS_DIR/$pub_hold_name" "$pub_snaps_display"; then
				if [ "$current_switch_committed" -eq 0 ] &&
					readlink_to "./$CURRENT_LINK" && [ "$link_target" != "$SNAPSHOTS_DIR/$pub_hold_name" ]; then
					remove_staging_via_fd9 "$pub_hold_name" "$pub_hold_id" "$stage_snaps_id"
				fi
				exit 1
			fi
		fi
		(
			enter_locked_snapshots_fd9 "$pub_snaps_display" || exit 1
			pub_replace_dir=$(mktemp -d "./.replacing.$pub_id.XXXXXX") || exit 1
			[ -d "./$pub_id" ] && [ ! -L "./$pub_id" ] && chmod u+rwx -- "./$pub_id" 2>/dev/null || true
			pub_bk_rc=0
			rename_exact_checked "./$pub_id" "$pub_replace_dir/old" 0 || pub_bk_rc=$?
			if [ "$pub_bk_rc" -eq 1 ]; then
				die "could not confirm moving damaged snapshot $pub_id; backup retained at $pub_snaps_display/${pub_replace_dir#./}/old"
			elif [ "$pub_bk_rc" -ne 0 ]; then
				rmdir -- "$pub_replace_dir" 2>/dev/null || true
				die "could not replace damaged snapshot $pub_id"
			fi
			pub_sw_rc=0
			rename_exact_checked "./$pub_staging_name" "./$pub_id" 0 || pub_sw_rc=$?
			if [ "$pub_sw_rc" -eq 0 ]; then
				exit 0
			elif [ "$pub_sw_rc" -eq 1 ]; then
				die "could not confirm publish of snapshot $pub_id; backup retained at $pub_snaps_display/${pub_replace_dir#./}/old"
			fi
			pub_rb_rc=0
			rename_exact_checked "$pub_replace_dir/old" "./$pub_id" 0 1 || pub_rb_rc=$?
			if [ "$pub_rb_rc" -eq 0 ] || [ "$pub_rb_rc" -eq 1 ]; then
				rmdir -- "$pub_replace_dir" 2>/dev/null || true
				die "could not publish snapshot $pub_id (restored previous snapshot)"
			else
				die "could not publish snapshot $pub_id and rollback failed; backup retained at $pub_snaps_display/${pub_replace_dir#./}/old"
			fi
		) || exit 1
		clear_staging_vars
		echo "replaced damaged snapshot $pub_id"
		check_root_snapshots_coherent "$pub_snaps_display" || exit 1
		;;
	*) die "unexpected install state for snapshot $pub_id" ;;
	esac

	switch_current_coherent "$SNAPSHOTS_DIR/$pub_id" "$pub_snaps_display" || exit 1
	prune_snapshots_locked "$pub_id" "$pub_snaps_display" ||
		die "selected snapshot $pub_id before retention failed; retry to finish retention"
	exec 9>&-
	exec 7>&-
	release_enclosing_locks
	stage_root_id=""
	stage_snaps_id=""
	stage_snaps_display=""
	echo "snapshot $pub_id is current: $pub_snaps_display/$pub_id"
}

# The exit trap owns only paths allocated by this invocation and verified by dev:ino.
stage_root_id=
stage_snaps_id=
stage_snaps_display=
staging=
staging_name=
staging_dir_id=
recovery_staging_name=
recovery_staging_id=
recovery_staging_snaps_id=
pruning_dir_name=
pruning_dir_id=
current_tmp_link=
current_tmp_link_id=
captured_manifest=
captured_manifest_id=

remove_owned_dir() { # path expected-id
	rod_path="$1"; rod_id="$2"
	[ -n "$rod_path" ] && [ -n "$rod_id" ] || return 0
	[ -d "$rod_path" ] && [ ! -L "$rod_path" ] || return 0
	rod_cur_id=$(stat_id "$rod_path") || return 0
	[ "$rod_cur_id" = "$rod_id" ] || return 0
	rm -rf -- "$rod_path"
}

remove_owned_file() { # path expected-id
	rof_path="$1"; rof_id="$2"
	[ -n "$rof_path" ] && [ -n "$rof_id" ] || return 0
	[ -f "$rof_path" ] && [ ! -L "$rof_path" ] || return 0
	rof_cur_id=$(stat_id "$rof_path") || return 0
	[ "$rof_cur_id" = "$rof_id" ] || return 0
	rm -f -- "$rof_path"
}

remove_owned_symlink() { # path expected-id
	ros_path="$1"; ros_id="$2"
	[ -n "$ros_path" ] && [ -n "$ros_id" ] || return 0
	[ -L "$ros_path" ] || return 0
	ros_cur_id=$(stat_id "$ros_path" || true)
	[ "$ros_cur_id" = "$ros_id" ] || return 0
	rm -f -- "$ros_path"
}

# Removes an invocation-owned staging directory inside the pinned `snapshots/` handle without
# touching unrelated directories. Uses CWD `./snapshots` when still coherent (pure POSIX), and
# falls back to `/proc/self/fd/9` when `snapshots/` was detached on Linux.
remove_staging_via_fd9() ( # name expected-id snaps-id
	rsf_name="$1"; rsf_id="$2"; rsf_snaps_id="$3"
	[ -n "$rsf_name" ] && [ -n "$rsf_id" ] && [ -n "$rsf_snaps_id" ] || exit 0
	if [ "$(stat_id . || true)" = "$rsf_snaps_id" ]; then
		:
	elif ! { [ ! -L "./$SNAPSHOTS_DIR" ] && cd -P -- "./$SNAPSHOTS_DIR" 2>/dev/null &&
		[ "$(stat_id . || true)" = "$rsf_snaps_id" ]; }; then
		[ "$(fd_stat_id 9 || true)" = "$rsf_snaps_id" ] || exit 0
		cd -P -- "/proc/self/fd/9" 2>/dev/null || exit 0
		[ "$(stat_id . || true)" = "$rsf_snaps_id" ] || exit 0
	fi
	remove_owned_dir "./$rsf_name" "$rsf_id"
)

cleanup_work() {
	if [ -n "${staging_name:-}" ] && [ -n "${stage_snaps_id:-}" ]; then
		remove_staging_via_fd9 "$staging_name" "$staging_dir_id" "$stage_snaps_id"
	elif [ -n "${staging:-}" ]; then
		remove_owned_dir "$staging" "$staging_dir_id"
	fi
	discard_recovery_staging
	discard_pruning_dir
	if [ -n "${current_tmp_link:-}" ] && [ -n "${current_tmp_link_id:-}" ]; then
		if [ "$(stat_id . || true)" = "${stage_root_id:-}" ]; then
			remove_owned_symlink "$current_tmp_link" "$current_tmp_link_id"
		fi
		clear_current_tmp_vars
	fi
	if [ -n "${captured_manifest:-}" ]; then
		remove_owned_file "$captured_manifest" "$captured_manifest_id"
	fi
}

stage() {
	absolutize_path_to "$dir" || exit 1
	st_dir_abs="$abs_path"
	st_snaps_display="$st_dir_abs/$SNAPSHOTS_DIR"
	find_enclosing_locks_for_root "$st_dir_abs" || exit 1
	if [ "$cand_lock_count" -gt 0 ]; then
		acquire_enclosing_cand_chain || exit 1
	fi
	check_not_symlink_dir "$st_snaps_display" || { release_enclosing_locks; exit 1; }
	mkdir -p "$st_snaps_display" || { release_enclosing_locks; exit 1; }
	check_not_symlink_dir "$st_snaps_display" || { release_enclosing_locks; exit 1; }
	pin_root_and_snapshots_fds "$st_dir_abs" "$st_snaps_display" || { release_enclosing_locks; exit 1; }
	st_res=$(
		enter_locked_snapshots_fd9 "$st_snaps_display" || exit 1
		st_mk=$(mktemp -d "./.staging.XXXXXX") || exit 1
		st_mk_name="${st_mk#./}"
		st_mk_id=$(stat_id "$st_mk" || true)
		if [ -z "$st_mk_id" ]; then
			rm -rf -- "$st_mk"
			exit 1
		fi
		emit_pair "$st_mk_name" "$st_mk_id"
	) || { exec 9>&-; exec 7>&-; release_enclosing_locks; exit 1; }
	staging_name="${st_res%%"$tab"*}"
	staging_dir_id="${st_res#*"$tab"}"
	staging="./$SNAPSHOTS_DIR/$staging_name"
	stage_snaps_display="$st_snaps_display"
	if [ -z "$staging_dir_id" ] || ! check_root_snapshots_coherent "$st_snaps_display"; then
		remove_staging_via_fd9 "$staging_name" "$staging_dir_id" "$stage_snaps_id"
		clear_staging_vars
		stage_snaps_display=""
		exec 9>&-; exec 7>&-; release_enclosing_locks
		exit 1
	fi
	trap cleanup_work EXIT
}

fetch_all() {
	stage
	fa_out=$(
		enter_staging_dir_pinned "$stage_snaps_display" || exit 1
		fa_fetched=$(date -u +%Y-%m-%dT%H:%M:%SZ)
		fa_rows=""; fa_id_input=""
		while read -r fa_name fa_src || [ -n "${fa_name:-}" ]; do
			[ -n "$fa_name" ] || continue
			case "$fa_src" in
			github:*)
				fa_pinned=$(pin "$fa_src") || exit 1
				fa_url="${fa_pinned%%	*}"; fa_rev="${fa_pinned#*	}"
				get "$fa_url" "./$fa_name" || exit 1
				;;
			*)
				fa_url="$fa_src"; get "$fa_url" "./$fa_name" || exit 1
				fa_rev=$(header_version "./$fa_name")
				;;
			esac
			[ -s "./$fa_name" ] || die "$fa_name is empty"
			stream_sha_and_bytes "./$fa_name" || die "could not hash $fa_name"
			fa_bytes="$stream_bytes"
			fa_sum="$stream_sha"
			fa_rows="${fa_rows}${fa_name}${tab}${fa_bytes}${tab}${fa_sum}${tab}${fa_url}${tab}${fa_rev}${nl}"
			fa_id_input="${fa_id_input}${fa_sum}  ${fa_name}${nl}"
			printf '%s\t%s lines\t%s\n' "$fa_name" "$(wc -l < "./$fa_name" | tr -d ' ')" "$fa_rev"
		done <<-EOF
			$LISTS
		EOF
		fa_id=$(snapshot_id "$fa_id_input") || die "could not compute snapshot id for fetched lists"
		{
			printf '# picket top-lists snapshot %s\n' "$fa_id"
			printf '# fetched %s\n' "$fa_fetched"
			printf '# name\tbytes\tsha256\turl\trevision\n'
			printf '%s' "$fa_rows"
		} > "./$MANIFEST_NAME"
		printf 'id:%s\n' "$fa_id"
	) || exit 1
	fa_id="${fa_out##*"${nl}id:"}"
	if [ "$fa_id" = "$fa_out" ]; then
		fa_id="${fa_out#id:}"
	else
		printf '%s\n' "${fa_out%"${nl}id:"*}"
	fi
	publish "$staging" "$fa_id"
	trap - EXIT
}

is_managed_snapshot_entry_name() { # basename
	imsen_name="$1"
	is_safe_managed_name "$imsen_name" || return 1
	case "$imsen_name" in
	.hold.* | .replacing.* | .staging.* | .pruning.*) return 0 ;;
	*) is_hex_len "$imsen_name" 16 ;;
	esac
}

parent_has_current() { # snaps-dir
	phc_dir="$1"
	phc_parent="${phc_dir%/*}"
	[ -n "$phc_parent" ] || phc_parent="/"
	if [ "$phc_parent" = "/" ]; then
		phc_cur="/$CURRENT_LINK"
	else
		phc_cur="$phc_parent/$CURRENT_LINK"
	fi
	[ -L "$phc_cur" ] || [ -e "$phc_cur" ]
}

err_nested_depth() { # [path]
	end_path="${1:-}"
	if [ -n "$end_path" ]; then
		err "nested snapshots lock depth exceeds limit ($MAX_MANAGED_LOCK_DEPTH): $end_path"
	else
		err "nested snapshots lock depth exceeds limit ($MAX_MANAGED_LOCK_DEPTH)"
	fi
}

# Prepends `dir` to delimiter-free fixed slots `cand_lock_1..4` (used during upward ancestor
# walk to produce strict outer-to-inner order safely even for paths with embedded/trailing
# newlines). Fails closed if adding would exceed `max-depth`.
prepend_cand_lock() { # dir max-depth [display-path]
	pcl_dir="$1"; pcl_max="$2"; pcl_display="${3:-$1}"
	if [ "$cand_lock_count" -ge "$pcl_max" ]; then
		err_nested_depth "$pcl_display"
		return 1
	fi
	cand_lock_4="$cand_lock_3"
	cand_lock_3="$cand_lock_2"
	cand_lock_2="$cand_lock_1"
	cand_lock_1="$pcl_dir"
	cand_lock_count=$((cand_lock_count + 1))
	return 0
}

# Appends `dir` to `cand_lock_1..4` if not already present. Fails closed if > `max-depth`.
append_cand_lock() { # dir max-depth
	acl_dir="$1"; acl_max="$2"
	if [ "$cand_lock_count" -ge 1 ] && [ "$cand_lock_1" = "$acl_dir" ]; then return 0; fi
	if [ "$cand_lock_count" -ge 2 ] && [ "$cand_lock_2" = "$acl_dir" ]; then return 0; fi
	if [ "$cand_lock_count" -ge 3 ] && [ "$cand_lock_3" = "$acl_dir" ]; then return 0; fi
	if [ "$cand_lock_count" -ge 4 ] && [ "$cand_lock_4" = "$acl_dir" ]; then return 0; fi
	if [ "$cand_lock_count" -ge "$acl_max" ]; then
		err_nested_depth "$acl_dir"
		return 1
	fi
	cand_lock_count=$((cand_lock_count + 1))
	case "$cand_lock_count" in
	1) cand_lock_1="$acl_dir" ;;
	2) cand_lock_2="$acl_dir" ;;
	3) cand_lock_3="$acl_dir" ;;
	4) cand_lock_4="$acl_dir" ;;
	*) return 1 ;;
	esac
	return 0
}

get_cand_lock_slot() { # idx -> sets cand_lock_slot
	gcls_idx="$1"
	case "$gcls_idx" in
	1) cand_lock_slot="$cand_lock_1" ;;
	2) cand_lock_slot="$cand_lock_2" ;;
	3) cand_lock_slot="$cand_lock_3" ;;
	4) cand_lock_slot="$cand_lock_4" ;;
	*) cand_lock_slot="" ;;
	esac
}

# Walks `canonical-abs-dir` upward and populates `cand_lock_1..N` (`cand_lock_count`) with
# enclosing managed `snapshots` ancestors in strict outer-to-inner order without any string
# delimiter. A strict ancestor `S` named `snapshots` is a managed enclosing container when its
# immediate child along `canonical-abs-dir` is a managed snapshot/recovery entry name
# (`16-hex`, `.hold.*`, `.replacing.*`, `.staging.*`) or when its parent directory has a
# `current` entry. Fails closed if more than `max-depth` apply.
collect_enclosing_managed_snapshots() { # canonical-abs-dir [max-depth]
	cems_abs="$1"; cems_max="${2:-$MAX_MANAGED_LOCK_DEPTH}"
	reset_cand_lock_chain
	cems_cur="$cems_abs"
	while [ -n "$cems_cur" ] && [ "$cems_cur" != "/" ]; do
		cems_child="${cems_cur##*/}"
		cems_parent="${cems_cur%/*}"
		[ -n "$cems_parent" ] || cems_parent="/"
		if [ "${cems_parent##*/}" = "$SNAPSHOTS_DIR" ] && is_real_dir "$cems_parent" &&
			{ is_managed_snapshot_entry_name "$cems_child" || parent_has_current "$cems_parent"; }; then
			prepend_cand_lock "$cems_parent" "$cems_max" "$cems_abs" || return 1
		fi
		[ "$cems_parent" != "/" ] || break
		cems_cur="$cems_parent"
	done
	return 0
}

lock_chain_for_canonical() { # canonical-abs-dir -> sets cand_lock_*
	lcfc_abs="$1"
	collect_enclosing_managed_snapshots "$lcfc_abs" "$MAX_MANAGED_LOCK_DEPTH" || return 1
	if is_real_dir "$lcfc_abs/$SNAPSHOTS_DIR"; then
		append_cand_lock "$lcfc_abs/$SNAPSHOTS_DIR" "$MAX_MANAGED_LOCK_DEPTH" || return 1
	elif [ "${lcfc_abs##*/}" = "$SNAPSHOTS_DIR" ] && is_real_dir "$lcfc_abs"; then
		append_cand_lock "$lcfc_abs" "$MAX_MANAGED_LOCK_DEPTH" || return 1
	fi
	return 0
}

# Resolves the ordered outer-to-inner chain of managed `snapshots` directories protecting
# `dir-path` into delimiter-free fixed slots `cand_lock_1..4` (`cand_lock_count`) without
# resolving a `current` symlink before locking. Leaves `cand_lock_count=0` for standalone,
# flat legacy, or unrelated directories named `snapshots`.
find_snapshots_lock_chain() { # dir-path -> sets cand_lock_*
	fsd_arg="$1"
	reset_cand_lock_chain
	strip_path_suffixes_to "$fsd_arg"
	fsd_p="$stripped_path"
	case "$fsd_p" in
	"" | "." | ".." | "/" | */..)
		canon_dir_to "${fsd_p:-.}" || return 0
		lock_chain_for_canonical "$canon_dir"
		return $?
		;;
	*)
		basename_to "$fsd_p" || return 0
		fsd_leaf="$path_base"
		dirname_to "$fsd_p" || return 0
		canon_dir_to "$path_dir" || return 0
		fsd_parent_abs="$canon_dir"
		if [ "$fsd_leaf" = "$CURRENT_LINK" ]; then
			collect_enclosing_managed_snapshots "$fsd_parent_abs" "$MAX_MANAGED_LOCK_DEPTH" || return 1
			if is_real_dir "$fsd_parent_abs/$SNAPSHOTS_DIR"; then
				append_cand_lock "$fsd_parent_abs/$SNAPSHOTS_DIR" "$MAX_MANAGED_LOCK_DEPTH"
				return $?
			elif [ "${fsd_parent_abs##*/}" = "$SNAPSHOTS_DIR" ] && is_real_dir "$fsd_parent_abs"; then
				append_cand_lock "$fsd_parent_abs" "$MAX_MANAGED_LOCK_DEPTH"
				return $?
			fi
			return 0
		else
			fsd_cand="$fsd_parent_abs/$fsd_leaf"
			[ "$fsd_parent_abs" = "/" ] && fsd_cand="/$fsd_leaf"
			if [ -d "$fsd_cand" ] && canon_dir_to "$fsd_cand"; then
				fsd_cand_abs="$canon_dir"
				lock_chain_for_canonical "$fsd_cand_abs" || return 1
				if [ "$cand_lock_count" -gt 0 ] || is_real_dir "$fsd_cand"; then
					return 0
				fi
			fi
			collect_enclosing_managed_snapshots "$fsd_parent_abs" "$MAX_MANAGED_LOCK_DEPTH" || return 1
			if [ "${fsd_parent_abs##*/}" = "$SNAPSHOTS_DIR" ] && is_real_dir "$fsd_parent_abs"; then
				append_cand_lock "$fsd_parent_abs" "$MAX_MANAGED_LOCK_DEPTH"
				return $?
			fi
			return 0
		fi
		;;
	esac
}

find_snapshots_lock_dir_to() { # dir-path -> sets found_lock_dir
	fsld_arg="$1"
	found_lock_dir=""
	find_snapshots_lock_chain "$fsld_arg" || return 1
	if [ "$cand_lock_count" -gt 0 ]; then
		get_cand_lock_slot "$cand_lock_count"
		found_lock_dir="$cand_lock_slot"
	fi
	return 0
}

find_enclosing_locks_for_root() { # abs-root-dir -> sets cand_lock_*
	felr_cur="$1"
	reset_cand_lock_chain
	felr_suffix=""
	while [ -n "$felr_cur" ] && [ "$felr_cur" != "/" ] && [ ! -d "$felr_cur" ]; do
		felr_seg="${felr_cur##*/}"
		felr_suffix="${felr_seg}${felr_suffix:+/$felr_suffix}"
		felr_cur="${felr_cur%/*}"
		[ -n "$felr_cur" ] || felr_cur="/"
	done
	canon_dir_to "${felr_cur:-/}" || return 0
	felr_base="$canon_dir"
	if [ -n "$felr_suffix" ]; then
		if [ "$felr_base" = "/" ]; then
			felr_virtual="/$felr_suffix"
		else
			felr_virtual="$felr_base/$felr_suffix"
		fi
	else
		felr_virtual="$felr_base"
	fi
	collect_enclosing_managed_snapshots "$felr_virtual" $((MAX_MANAGED_LOCK_DEPTH - 1))
}

resolve_required_lock_chain() { # resolved-dir orig-arg -> sets cand_lock_*
	rrl_resolved="$1"; rrl_orig="$2"
	if [ -n "$rrl_resolved" ]; then
		find_snapshots_lock_chain "$rrl_resolved" || return 1
		[ "$cand_lock_count" -gt 0 ] && return 0
	fi
	find_snapshots_lock_chain "$rrl_orig"
}

# Validates `lock-dir` is a readable non-symlink directory and sets `lock_pre_id` to its dev:ino.
# Returns 0 on success, 1 if `allow-missing=1` and the path vanished, or 2 on hard error.
check_lock_dir_pre() { # lock-dir allow-missing [display-path]
	cldp_dir="$1"; cldp_allow_missing="$2"; cldp_display="${3:-$1}"
	lock_pre_id=""
	check_not_symlink_dir "$cldp_dir" "$cldp_display" || return 2
	if [ "$cldp_allow_missing" -eq 1 ] && [ ! -e "$cldp_dir" ]; then
		return 1
	fi
	is_real_dir "$cldp_dir" && [ -r "$cldp_dir" ] || { err "$cldp_display is not a readable directory"; return 2; }
	lock_pre_id=$(stat_id "$cldp_dir") || {
		if [ "$cldp_allow_missing" -eq 1 ]; then
			return 1
		fi
		err "could not inspect $cldp_display"
		return 2
	}
	return 0
}

# Acquires a shared lock on `lock-dir` on `fd` (3, 4, 5, or 8), verifying dev:ino across `cd`
# and open without `/proc/self/fd`. When `prev-dir` is non-empty, CWD `.` is already pinned to
# `prev-dir` and we walk descriptor-relatively via `verify_real_rel_dir` + `cd -P -- "./$rel"`.
# Sets `acquired_lock_id` on success. Returns 0 (ok), 1 (transient retry), or 2 (hard error).
acquire_one_shared_lock_fd() { # fd lock-dir allow-missing [prev-dir]
	aosl_fd="$1"; aosl_dir="$2"; aosl_allow_missing="$3"; aosl_prev="${4:-}"
	acquired_lock_id=""
	aosl_pre_rc=0
	check_lock_dir_pre "$aosl_dir" "$aosl_allow_missing" || aosl_pre_rc=$?
	[ "$aosl_pre_rc" -eq 0 ] || return "$aosl_pre_rc"
	if [ -n "$aosl_prev" ]; then
		case "$aosl_dir" in
		"$aosl_prev"/*)
			aosl_rel="${aosl_dir#"$aosl_prev"/}"
			verify_real_rel_dir "$aosl_rel" || return 1
			cd -P -- "./$aosl_rel" 2>/dev/null || return 1
			;;
		*) return 1 ;;
		esac
	else
		cd -P -- "$aosl_dir" 2>/dev/null || return 1
	fi
	aosl_dot_id=$(stat_id .) || return 1
	if [ "$aosl_dot_id" != "$lock_pre_id" ]; then
		return 1
	fi
	open_dir_on_fd "$aosl_fd" || return 2
	aosl_fd_id=$(fd_stat_id "$aosl_fd" "$aosl_dir") || { close_lock_fd "$aosl_fd"; return 2; }
	if [ "$aosl_fd_id" != "$lock_pre_id" ]; then
		close_lock_fd "$aosl_fd"
		return 1
	fi
	if ! flock -s "$aosl_fd"; then
		close_lock_fd "$aosl_fd"
		err "could not lock $aosl_dir"
		return 2
	fi
	acquired_lock_id="$aosl_fd_id"
	return 0
}

record_enclosing_slot() { # fd dir id
	res_fd="$1"; res_dir="$2"; res_id="$3"
	case "$res_fd" in
	3) enclosing_fd3_dir="$res_dir"; enclosing_fd3_id="$res_id" ;;
	4) enclosing_fd4_dir="$res_dir"; enclosing_fd4_id="$res_id" ;;
	5) enclosing_fd5_dir="$res_dir"; enclosing_fd5_id="$res_id" ;;
	*) return 1 ;;
	esac
	enclosing_lock_count=$((enclosing_lock_count + 1))
	enclosing_last_dir="$res_dir"
}

# Acquires enclosing shared locks (FDs 3..5) from `cand_lock_1..N` in strict outer-to-inner
# order for a nested writer. Leaves CWD `.` bound to `enclosing_last_dir`.
acquire_enclosing_cand_chain() {
	if [ "$cand_lock_count" -ge "$MAX_MANAGED_LOCK_DEPTH" ]; then
		err_nested_depth
		return 1
	fi
	aelc_round=0
	while [ "$aelc_round" -lt 4 ]; do
		release_enclosing_locks
		aelc_idx=1
		aelc_prev=""
		aelc_rc=0
		while [ "$aelc_idx" -le "$cand_lock_count" ]; do
			aelc_fd=$((2 + aelc_idx))
			get_cand_lock_slot "$aelc_idx"
			aelc_dir="$cand_lock_slot"
			aelc_step_rc=0
			acquire_one_shared_lock_fd "$aelc_fd" "$aelc_dir" 0 "$aelc_prev" || aelc_step_rc=$?
			if [ "$aelc_step_rc" -ne 0 ]; then
				aelc_rc="$aelc_step_rc"
				break
			fi
			record_enclosing_slot "$aelc_fd" "$aelc_dir" "$acquired_lock_id"
			aelc_prev="$aelc_dir"
			aelc_idx=$((aelc_idx + 1))
		done
		if [ "$aelc_rc" -eq 0 ] && enclosing_locks_match_live; then
			return 0
		fi
		release_enclosing_locks
		[ "$aelc_rc" -ne 2 ] || return 1
		aelc_round=$((aelc_round + 1))
	done
	err "enclosing snapshot lock did not converge"
	return 1
}

# Acquires an outer-to-inner shared lock chain from `cand_lock_1..N` (enclosing FDs 3..5 +
# innermost FD 8), leaving CWD `.` bound to FD 8 without `/proc/self/fd`.
# Returns 0 (ok), 1 (transient retry), or 2 (hard error).
acquire_shared_lock_cand_chain() {
	if [ "$cand_lock_count" -gt "$MAX_MANAGED_LOCK_DEPTH" ]; then
		err_nested_depth
		return 2
	fi
	release_reader_locks
	aslc_idx=1
	aslc_prev=""
	while [ "$aslc_idx" -le "$cand_lock_count" ]; do
		if [ "$aslc_idx" -lt "$cand_lock_count" ]; then
			aslc_fd=$((2 + aslc_idx))
		else
			aslc_fd=8
		fi
		get_cand_lock_slot "$aslc_idx"
		aslc_dir="$cand_lock_slot"
		aslc_rc=0
		acquire_one_shared_lock_fd "$aslc_fd" "$aslc_dir" 1 "$aslc_prev" || aslc_rc=$?
		if [ "$aslc_rc" -ne 0 ]; then
			release_reader_locks
			return "$aslc_rc"
		fi
		if [ "$aslc_fd" -eq 8 ]; then
			locked_snapshots_dir="$aslc_dir"
		else
			record_enclosing_slot "$aslc_fd" "$aslc_dir" "$acquired_lock_id"
		fi
		aslc_prev="$aslc_dir"
		aslc_idx=$((aslc_idx + 1))
	done
	return 0
}

# Returns 0 iff all held shared locks (enclosing FDs 3..5 and innermost FD 8 with CWD `.`)
# match `cand_lock_1..N` by exact path and live filesystem identity (dev:ino).
held_locks_match_cand_chain() {
	[ -n "$locked_snapshots_dir" ] || return 1
	[ "$cand_lock_count" -gt 0 ] || return 1
	[ $((enclosing_lock_count + 1)) -eq "$cand_lock_count" ] || return 1
	if [ "$enclosing_lock_count" -ge 1 ] && [ "$enclosing_fd3_dir" != "$cand_lock_1" ]; then return 1; fi
	if [ "$enclosing_lock_count" -ge 2 ] && [ "$enclosing_fd4_dir" != "$cand_lock_2" ]; then return 1; fi
	if [ "$enclosing_lock_count" -ge 3 ] && [ "$enclosing_fd5_dir" != "$cand_lock_3" ]; then return 1; fi
	get_cand_lock_slot "$cand_lock_count"
	[ "$locked_snapshots_dir" = "$cand_lock_slot" ] || return 1
	enclosing_locks_match_live || return 1
	is_real_dir "$locked_snapshots_dir" || return 1
	hlmc_fd_id=$(fd_stat_id 8) || return 1
	hlmc_dot_id=$(stat_id .) || return 1
	hlmc_path_id=$(stat_id "$locked_snapshots_dir") || return 1
	[ "$hlmc_fd_id" = "$hlmc_dot_id" ] && [ "$hlmc_fd_id" = "$hlmc_path_id" ] || return 1
	hlmc_parent_dir="${locked_snapshots_dir%/*}"
	[ -n "$hlmc_parent_dir" ] || hlmc_parent_dir="/"
	hlmc_parent_id=$(stat_id "$hlmc_parent_dir") || return 1
	hlmc_dotdot_id=$(stat_id "..") || return 1
	[ "$hlmc_parent_id" = "$hlmc_dotdot_id" ] || return 1
	locked_snapshots_parent_id="$hlmc_parent_id"
}

resolve_target_for_lock() { # dir-arg -> sets locked_resolved_dir, locked_resolved_id
	rtl_arg="$1"
	locked_resolved_dir=""
	locked_resolved_id=""
	rtl_info=$(
		cd -P -- "$rtl_arg" 2>/dev/null || exit 1
		rtl_id=$(stat_id .) || exit 1
		rtl_pwd=$(pwd -P && printf 'x') || exit 1
		printf '%s\n%s' "$rtl_id" "$rtl_pwd"
	) || return 0
	locked_resolved_id="${rtl_info%%"$nl"*}"
	rtl_dir_x="${rtl_info#*"$nl"}"
	locked_resolved_dir="${rtl_dir_x%"${nl}x"}"
}

compute_missing_kind_for_fd8() { # dir-arg -> sets locked_missing_kind
	cmk_arg="$1"
	locked_missing_kind=""
	strip_path_suffixes_to "$cmk_arg"
	cmk_p="$stripped_path"
	case "$cmk_p" in
	"" | "." | ".." | "/" | */..) return 0 ;;
	*) ;;
	esac
	basename_to "$cmk_p" || return 0
	cmk_leaf="$path_base"
	dirname_to "$cmk_p" || return 0
	canon_dir_to "$path_dir" || return 0
	cmk_parent="$canon_dir"
	if [ -n "$cmk_parent" ] && [ "$cmk_leaf" = "$CURRENT_LINK" ] && [ "$cmk_parent/$SNAPSHOTS_DIR" = "$locked_snapshots_dir" ]; then
		locked_missing_kind="$CURRENT_LINK"
	elif [ -n "$cmk_parent" ] && [ "$cmk_parent" = "$locked_snapshots_dir" ] && is_hex_len "$cmk_leaf" 16; then
		locked_missing_kind="id:$cmk_leaf"
	fi
}

# Maps `locked_resolved_dir` to `locked_target_rel` relative to CWD `.` (= locked FD 8) without
# `/proc/self/fd`, including direct and nested real directories inside `snapshots/` (even reached
# through `current`), cache root `..`, and real sibling `../current`. Returns 0 on match, 1 on
# transient inode/layout mismatch (retry), or 2 if the managed target cannot be bound to FD 8.
anchor_target_on_fd8() { # orig-abs-arg
	ato_arg="$1"
	locked_target_rel=""
	locked_missing_kind=""
	anchor_bind_err=""
	if [ -z "$locked_resolved_dir" ]; then
		compute_missing_kind_for_fd8 "$ato_arg"
		return 0
	fi
	case "$locked_resolved_dir" in
	"$locked_snapshots_dir")
		locked_target_rel="."
		[ "$(stat_id . || true)" = "$locked_resolved_id" ] || return 1
		return 0
		;;
	"$locked_snapshots_dir"/*)
		ato_rest="${locked_resolved_dir#"$locked_snapshots_dir"/}"
		verify_real_rel_dir "$ato_rest" || return 1
		locked_target_rel="./$ato_rest"
		[ "$(stat_id "$locked_target_rel" || true)" = "$locked_resolved_id" ] || return 1
		return 0
		;;
	*)
		if [ "${locked_snapshots_dir%/*}" = "$locked_resolved_dir" ] ||
			{ [ "$locked_resolved_dir" = "/" ] && [ "$locked_snapshots_dir" = "/$SNAPSHOTS_DIR" ]; }; then
			parent_snapshots_matches_fd 8 || return 1
			locked_target_rel=".."
			[ "$(stat_id ".." || true)" = "$locked_resolved_id" ] || return 1
			return 0
		elif [ "${locked_resolved_dir##*/}" = "$CURRENT_LINK" ] &&
			[ "${locked_resolved_dir%/"$CURRENT_LINK"}/$SNAPSHOTS_DIR" = "$locked_snapshots_dir" ]; then
			parent_snapshots_matches_fd 8 || return 1
			locked_target_rel="../$CURRENT_LINK"
			[ ! -L "$locked_target_rel" ] && [ -d "$locked_target_rel" ] || return 1
			[ "$(stat_id "$locked_target_rel" || true)" = "$locked_resolved_id" ] || return 1
			return 0
		fi
		anchor_bind_err="cannot bind managed snapshot target $locked_resolved_dir to lock directory $locked_snapshots_dir"
		return 2
		;;
	esac
}

# Acquires the outer-to-inner shared lock chain on the persistent `snapshots/` directories that
# protect `dir-arg` (if managed), leaving CWD `.` bound to innermost FD 8 without `/proc/self/fd`.
# Retries until all lock identities and handle-bound targets converge, or fails closed.
lock_and_resolve_dir() { # dir-arg
	lrd_arg="$1"
	absolutize_path_to "$lrd_arg" || return 1
	lrd_abs_arg="$abs_path"
	locked_snapshots_dir=""
	locked_snapshots_parent_id=""
	locked_resolved_dir=""
	locked_resolved_id=""
	locked_target_rel=""
	locked_missing_kind=""
	reset_cand_lock_chain
	reset_enclosing_lock_vars
	find_snapshots_lock_chain "$lrd_abs_arg" || return 1
	if [ "$cand_lock_count" -gt 0 ]; then
		lrd_rc=0
		acquire_shared_lock_cand_chain || lrd_rc=$?
		[ "$lrd_rc" -le 1 ] || return 1
	fi
	resolve_target_for_lock "$lrd_abs_arg"

	lrd_round=0
	while [ "$lrd_round" -lt 4 ]; do
		resolve_required_lock_chain "$locked_resolved_dir" "$lrd_abs_arg" || {
			release_reader_locks
			return 1
		}
		if [ "$cand_lock_count" -eq 0 ]; then
			release_reader_locks
			return 0
		fi
		if held_locks_match_cand_chain; then
			lrd_anc_rc=0
			anchor_target_on_fd8 "$lrd_abs_arg" || lrd_anc_rc=$?
			if [ "$lrd_anc_rc" -eq 0 ]; then
				return 0
			elif [ "$lrd_anc_rc" -eq 2 ]; then
				release_reader_locks
				err "$anchor_bind_err"
				return 1
			fi
		fi
		lrd_rc=0
		acquire_shared_lock_cand_chain || lrd_rc=$?
		[ "$lrd_rc" -le 1 ] || return 1
		resolve_target_for_lock "$lrd_abs_arg"
		lrd_round=$((lrd_round + 1))
	done

	resolve_required_lock_chain "$locked_resolved_dir" "$lrd_abs_arg" || {
		release_reader_locks
		return 1
	}
	if [ "$cand_lock_count" -gt 0 ]; then
		if held_locks_match_cand_chain; then
			lrd_anc_rc=0
			anchor_target_on_fd8 "$lrd_abs_arg" || lrd_anc_rc=$?
			[ "$lrd_anc_rc" -eq 0 ] && return 0
			release_reader_locks
			if [ "$lrd_anc_rc" -eq 2 ]; then
				err "$anchor_bind_err"
			else
				err "snapshot lock did not converge for $lrd_arg"
			fi
			return 1
		fi
		release_reader_locks
		err "snapshot lock did not converge for $lrd_arg"
		return 1
	fi
	release_reader_locks
	return 0
}

verify() { # snapshot-dir
	ver_arg="$1"
	lock_and_resolve_dir "$ver_arg" || exit 1
	if [ -z "$locked_resolved_dir" ]; then
		release_reader_locks
		err "snapshot directory not found: $ver_arg"
		exit 1
	fi
	ver_status=0
	if [ -n "$locked_snapshots_dir" ]; then
		# CWD `.` is already bound to locked FD 8 (pure POSIX, no `/proc/self/fd`).
		verify_dir "$locked_target_rel" "" "$locked_resolved_dir" "$locked_resolved_id" || ver_status=$?
		release_reader_locks
	else
		verify_dir "$locked_resolved_dir" || ver_status=$?
	fi
	exit "$ver_status"
}

reproduce() { # manifest
	rep_arg="$1"
	basename_to "$rep_arg" || exit 1
	rep_arg_base="$path_base"
	dirname_to "$rep_arg" || exit 1
	rep_dir_arg="$path_dir"
	absolutize_path_to "$rep_dir_arg" || exit 1
	rep_dir_abs="$abs_path"
	rep_promoted_id=""
	rep_recovered_id=""
	rep_required_id=""
	rep_required_out_root_id=""
	rep_recover_lock=""
	rep_out_root_abs=""
	rep_out_root_id=""
	if [ -d "$dir" ] && canon_dir_to "$dir"; then
		rep_out_root_abs="$canon_dir"
		rep_out_root_id=$(stat_id "$rep_out_root_abs" || true)
	fi
	if [ ! -e "$rep_arg" ]; then
		find_snapshots_lock_dir_to "$rep_dir_arg" || exit 1
		rep_recover_lock="$found_lock_dir"
		if [ -n "$rep_recover_lock" ]; then
			dirname_to "$rep_recover_lock" || exit 1
			rep_recover_root="$path_dir"
			rep_same_cache=0
			if [ -n "$rep_out_root_id" ] && [ -n "$rep_out_root_abs" ] && canon_dir_to "$rep_recover_root"; then
				rep_recover_root_id=$(stat_id "$canon_dir" || true)
				if [ "$canon_dir" = "$rep_out_root_abs" ] && [ -n "$rep_recover_root_id" ] &&
					[ "$rep_recover_root_id" = "$rep_out_root_id" ]; then
					rep_same_cache=1
				fi
			fi
			if targets_dangling_current_manifest "$rep_arg" "$rep_recover_root"; then
				rep_required_id="$requested_dangling_id"
				if [ "$rep_same_cache" -eq 1 ]; then
					captured_manifest=$(mktemp_manifest) || exit 1
					captured_manifest_id=$(stat_id "$captured_manifest" || true)
					trap cleanup_work EXIT
					recover_dangling_current "$rep_recover_root" "$captured_manifest" "$rep_required_id" 1 || exit 1
					if [ -n "$recovered_snapshot_id" ]; then
						rep_recovered_id="$recovered_snapshot_id"
					fi
					if [ "$recovered_snapshot_id" = "$rep_required_id" ]; then
						rep_promoted_id="$recovered_snapshot_id"
					else
						remove_owned_file "$captured_manifest" "$captured_manifest_id"
						captured_manifest=""
						captured_manifest_id=""
					fi
				fi
			elif explicit_missing_snapshot_id "$rep_arg" "$rep_recover_lock"; then
				rep_required_id="$requested_dangling_id"
				if [ "$rep_same_cache" -eq 1 ]; then
					recover_dangling_current "$rep_recover_root" "" "$rep_required_id" 1 || exit 1
					if [ -n "$recovered_snapshot_id" ]; then
						rep_recovered_id="$recovered_snapshot_id"
					fi
				fi
			fi
		fi
	fi

	if [ -n "$rep_promoted_id" ]; then
		validate_manifest_snapshot "$captured_manifest" "$rep_arg" 1 "$rep_promoted_id" || exit 1
	else
		# Acquire shared lock chain on persistent `snapshots/` (binding CWD `.` to FD 8 without
		# `/proc/self/fd`) and capture the immutable manifest inside one subshell.
		rep_lookup_dir="$rep_dir_abs"
		if [ -n "$rep_required_id" ] && [ -n "$rep_recover_lock" ] && is_real_dir "$rep_recover_lock"; then
			rep_lookup_dir="$rep_recover_lock/$rep_required_id"
		fi
		rep_captured_path=$(
			clear_staging_vars
			clear_recovery_staging_vars
			clear_pruning_dir_vars
			clear_current_tmp_vars
			reset_cand_lock_chain
			reset_enclosing_lock_vars
			clear_pinned_stage_vars
			captured_manifest=""
			captured_manifest_id=""
			lock_and_resolve_dir "$rep_lookup_dir" || exit 1
			if [ -z "$locked_resolved_dir" ] && [ -z "$locked_snapshots_dir" ]; then
				die "manifest directory not found: $rep_dir_arg"
			fi
			rep_sub_manifest=$(mktemp_manifest) || {
				release_reader_locks
				exit 1
			}
			rep_status=0
			rep_pin_root_id=""
			backup_manifest_used_unverified=0
			if [ -n "$locked_snapshots_dir" ]; then
				rep_allow_manifest_only=0
				if [ -n "$rep_out_root_id" ] && [ -n "$rep_out_root_abs" ] &&
					[ -n "${locked_snapshots_parent_id:-}" ] &&
					[ "$rep_out_root_id" = "$locked_snapshots_parent_id" ] &&
					[ "$(stat_id ".." || true)" = "$locked_snapshots_parent_id" ] &&
					[ "$(stat_id "$rep_out_root_abs" || true)" = "$rep_out_root_id" ]; then
					rep_allow_manifest_only=1
				fi
				if [ -n "$rep_required_id" ]; then
					if [ -d "./$rep_required_id" ] && [ ! -L "./$rep_required_id" ]; then
						capture_and_validate_manifest "./$rep_required_id/$MANIFEST_NAME" 1 "$rep_required_id" "$rep_sub_manifest" "$rep_arg" || rep_status=$?
					else
						capture_recovery_backup_manifest_for_id "$rep_required_id" "." "$rep_sub_manifest" "$rep_arg" "$rep_allow_manifest_only" || rep_status=$?
					fi
				elif [ -n "$locked_resolved_dir" ]; then
					rep_want_id=""
					case "$locked_target_rel" in
					./*/*) ;;
					./*)
						classify_snapshot_entry "." "${locked_target_rel#./}"
						rep_want_id="$entry_id"
						;;
					*) ;;
					esac
					(
						cd -P -- "$locked_target_rel" 2>/dev/null || { err "manifest directory not found: $rep_dir_arg"; exit 1; }
						if [ -n "$locked_resolved_id" ] && [ "$(stat_id . || true)" != "$locked_resolved_id" ]; then
							err "manifest directory changed before reading: $rep_dir_arg"
							exit 1
						fi
						capture_and_validate_manifest "./$rep_arg_base" 1 "$rep_want_id" "$rep_sub_manifest" "$rep_arg"
					) || rep_status=$?
				else
					capture_recovery_backup_manifest_anchored "$locked_missing_kind" "$rep_arg_base" "$rep_sub_manifest" "$rep_arg" "$rep_allow_manifest_only" || rep_status=$?
				fi
				if [ "$rep_status" -eq 0 ] && [ "$backup_manifest_used_unverified" -eq 1 ]; then
					if [ "$rep_allow_manifest_only" -ne 1 ] ||
						[ "$(stat_id ".." || true)" != "$locked_snapshots_parent_id" ] ||
						[ "$(stat_id "$rep_out_root_abs" || true)" != "$rep_out_root_id" ]; then
						err "output cache root changed during manifest-only backup capture: $dir"
						rep_status=1
					else
						rep_pin_root_id="$locked_snapshots_parent_id"
					fi
				fi
				release_reader_locks
			else
				capture_and_validate_manifest "$locked_resolved_dir/$rep_arg_base" 1 "$rep_required_id" "$rep_sub_manifest" "$rep_arg" || rep_status=$?
			fi
			if [ "$rep_status" -ne 0 ]; then
				rm -f -- "$rep_sub_manifest"
				exit "$rep_status"
			fi
			printf '%s\t%sx' "$rep_pin_root_id" "$rep_sub_manifest"
		) || exit 1
		rep_required_out_root_id="${rep_captured_path%%"$tab"*}"
		rep_captured_rest="${rep_captured_path#*"$tab"}"
		captured_manifest="${rep_captured_rest%x}"
		captured_manifest_id=$(stat_id "$captured_manifest" || true)
		trap cleanup_work EXIT
		validate_manifest_snapshot "$captured_manifest" "$rep_arg" 1 "$rep_required_id" || exit 1
	fi
	rep_expected_id="$validated_manifest_id"
	rep_manifest_rows="$validated_rows"
	stage
	if [ -n "$rep_required_out_root_id" ] && [ "${stage_root_id:-}" != "$rep_required_out_root_id" ]; then
		die "output cache root changed after manifest-only backup capture: $dir"
	fi
	(
		enter_staging_dir_pinned "$stage_snaps_display" || exit 1
		rep_moved=0
		while IFS= read -r rep_line || [ -n "$rep_line" ]; do
			[ -n "$rep_line" ] || continue
			split_manifest_row "$rep_line" || die "bad manifest row in $rep_arg: $rep_line"
			if ! get "$row_url" "./$row_name"; then
				if [ -n "$rep_recovered_id" ]; then
					err "download failed for $row_name after recovering dangling snapshot $rep_recovered_id"
				fi
				exit 1
			fi
			stream_sha_and_bytes "./$row_name" || die "could not hash $row_name"
			rep_actual_sum="$stream_sha"
			rep_actual_bytes="$stream_bytes"
			if [ "$rep_actual_sum" = "$row_sum" ] && [ "$rep_actual_bytes" = "$row_bytes" ]; then
				echo "$row_name: same bytes ($row_rev)"
			elif [ "$rep_actual_sum" = "$row_sum" ]; then
				echo "$row_name: size differs from the manifest (expected $row_bytes, got $rep_actual_bytes)"; rep_moved=1
			else
				echo "$row_name: upstream changed since the manifest ($row_rev, $row_url)"; rep_moved=1
			fi
		done <<-EOF
			$rep_manifest_rows
		EOF
		if [ "$rep_moved" -ne 0 ]; then
			if [ -n "$rep_recovered_id" ]; then
				die "not reproducible: a list changed upstream or did not match the manifest (recovered dangling snapshot $rep_recovered_id before download; no new snapshot was selected)"
			fi
			die "not reproducible: a list changed upstream or did not match the manifest (the previous snapshot stays current)"
		fi
		cat < "$captured_manifest" > "./$MANIFEST_NAME"
	) || exit 1
	remove_owned_file "$captured_manifest" "$captured_manifest_id"
	captured_manifest=""
	captured_manifest_id=""
	publish "$staging" "$rep_expected_id" "$rep_required_id"
	trap - EXIT
}

absolutize_path_to "${TMPDIR:-/tmp}" || die "cannot resolve the temporary directory"
scratch_dir="$abs_path"
case "${1:-fetch}" in
fetch) [ $# -le 1 ] || die "usage: $0 [fetch | verify [SNAPSHOT] | reproduce MANIFEST.tsv]"; fetch_all ;;
verify) [ $# -le 2 ] || die "usage: $0 verify [SNAPSHOT]"; verify "${2:-$dir/current}" ;;
reproduce) [ $# -eq 2 ] || die "usage: $0 reproduce MANIFEST.tsv"; reproduce "$2" ;;
*) die "usage: $0 [fetch | verify [SNAPSHOT] | reproduce MANIFEST.tsv]" ;;
esac
