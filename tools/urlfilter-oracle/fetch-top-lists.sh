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
SNAPSHOTS_DIR='snapshots'
CURRENT_LINK='current'
STAT_ID_FMT='%d:%i'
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

get() {
	get_url="$1"; get_out="$2"
	curl -fsSL --proto '=https' --retry 2 --max-time 300 --max-filesize 104857600 -o "$get_out" "$get_url"
}

file_bytes() {
	fb_file="$1"
	fb_out=$(wc -c < "$fb_file") || return 1
	printf '%s\n' "$(printf '%s' "$fb_out" | tr -d ' \t')"
}

# Streams a file once with O(1) memory to compute both its SHA-256 digest and exact byte count,
# propagating open/read/tee/sha256sum/wc failures cleanly without relying on pipefail.
# Sets stream_sha and stream_bytes on success.
stream_sha_and_bytes() { # path
	sab_file="$1"
	stream_sha=""; stream_bytes=""
	sab_out=$(
		exec 2>/dev/null 6<"$sab_file" || exit 1
		sab_dir=$(mktemp -d "${TMPDIR:-/tmp}/fetch-top-lists-stream.XXXXXX") || exit 1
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

check_regular_file() { # path label
	crf_path="$1"; crf_label="$2"
	[ ! -L "$crf_path" ] || { err "$crf_label must be a regular file, not a symlink: $crf_path"; return 1; }
	[ -f "$crf_path" ] || { err "$crf_label is missing or not a regular file: $crf_path"; return 1; }
	[ -r "$crf_path" ] || { err "$crf_label is unreadable: $crf_path"; return 1; }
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
	sid_output=$(printf '%s' "$1" | sha256sum) || return 1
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

validate_manifest_snapshot() { # captured-file display-path require-https [expected-id]
	vms_copy="$1"; vms_display="$2"; vms_require_https="$3"; vms_want_id="${4:-}"
	validated_manifest_id=""; validated_rows=""
	vms_raw_bytes=$(file_bytes "$vms_copy") || { err "cannot read manifest $vms_display"; return 1; }
	vms_clean_bytes=$(tr -d '\000' < "$vms_copy" | wc -c | tr -d ' \t') || { err "cannot read manifest $vms_display"; return 1; }
	[ "$vms_raw_bytes" = "$vms_clean_bytes" ] || { err "NUL byte in manifest: $vms_display"; return 1; }
	is_valid_utf8 < "$vms_copy" || { err "manifest is not valid UTF-8: $vms_display"; return 1; }

	vms_line_no=0; vms_header=""; vms_seen=" "; vms_id_input=""
	while IFS= read -r vms_line || [ -n "$vms_line" ]; do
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
	vms_id=$(snapshot_id "$vms_id_input") || { err "could not compute snapshot id for $vms_display"; return 1; }
	[ "$vms_header" = "# picket top-lists snapshot $vms_id" ] || { err "the manifest's id isn't $vms_id"; return 1; }
	[ -z "$vms_want_id" ] || [ "$vms_id" = "$vms_want_id" ] || { err "snapshot id mismatch: expected $vms_want_id, got $vms_id"; return 1; }
	validated_manifest_id="$vms_id"
}

# Captures a regular UTF-8 MANIFEST.tsv once into `out-copy` and validates that immutable
# snapshot without opening or downloading any list file. Sets validated_manifest_id and
# validated_rows on success.
capture_and_validate_manifest() { # manifest require-https expected-id out-copy
	cvm_manifest="$1"; cvm_require_https="$2"; cvm_want_id="$3"; cvm_copy="$4"
	validated_manifest_id=""; validated_rows=""

	check_regular_file "$cvm_manifest" "manifest" || return 1
	if ! cat < "$cvm_manifest" > "$cvm_copy" 2>/dev/null; then
		err "cannot read manifest $cvm_manifest"
		return 1
	fi
	validate_manifest_snapshot "$cvm_copy" "$cvm_manifest" "$cvm_require_https" "$cvm_want_id"
}

mktemp_manifest() {
	mktemp "${TMPDIR:-/tmp}/fetch-top-lists-manifest.XXXXXX" || {
		err "cannot create temp file for manifest"
		return 1
	}
}

validate_manifest() { # manifest require-https [expected-id]
	vm_manifest="$1"; vm_require_https="$2"; vm_want_id="${3:-}"
	vm_copy=$(mktemp_manifest) || return 1
	vm_rc=0
	capture_and_validate_manifest "$vm_manifest" "$vm_require_https" "$vm_want_id" "$vm_copy" || vm_rc=$?
	rm -f -- "$vm_copy"
	return "$vm_rc"
}

pin() { # github:owner/repo/branch/path -> "url<TAB>revision"
	pin_src="$1"
	pin_rest="${pin_src#github:}"
	pin_owner="${pin_rest%%/*}"; pin_rest="${pin_rest#*/}"
	pin_repo="${pin_rest%%/*}"; pin_rest="${pin_rest#*/}"
	pin_branch="${pin_rest%%/*}"; pin_path="${pin_rest#*/}"
	pin_commit=$(git ls-remote "https://github.com/$pin_owner/$pin_repo" "refs/heads/$pin_branch" | cut -f1) ||
		die "could not resolve $pin_owner/$pin_repo@$pin_branch to a commit"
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

# Pins the snapshot directory once, captures MANIFEST.tsv once, and streams each regular list
# file once to verify both its SHA-256 digest and byte count.
verify_dir() { # snapshot-dir [expected-id]
	vd_arg="$1"; vd_want_id="${2:-}"
	vd_snap_dir=$(cd -P -- "$vd_arg" 2>/dev/null && pwd -P) || { err "snapshot directory not found: $vd_arg"; return 1; }
	validate_manifest "$vd_snap_dir/$MANIFEST_NAME" 0 "$vd_want_id" || return 1
	vd_id="$validated_manifest_id"; vd_rows="$validated_rows"; vd_bad=0
	while IFS= read -r vd_line || [ -n "$vd_line" ]; do
		[ -n "$vd_line" ] || continue
		split_manifest_row "$vd_line" || return 1
		vd_target="$vd_snap_dir/$row_name"
		if [ -L "$vd_target" ]; then
			echo "$row_name: symlink not allowed"; vd_bad=1
		elif [ ! -f "$vd_target" ]; then
			echo "$row_name: missing"; vd_bad=1
		elif [ ! -r "$vd_target" ]; then
			echo "$row_name: unreadable"; vd_bad=1
		elif ! stream_sha_and_bytes "$vd_target"; then
			echo "$row_name: failed to read"; vd_bad=1
		elif [ "$stream_sha" != "$row_sum" ] || [ "$stream_bytes" != "$row_bytes" ]; then
			echo "$row_name: differs from the manifest"; vd_bad=1
		else
			echo "$row_name: ok"
		fi
	done <<-EOF
		$vd_rows
	EOF
	[ "$vd_bad" -eq 0 ] || { err "snapshot $vd_snap_dir doesn't match its manifest"; return 1; }
	echo "snapshot $vd_id verified"
}

switch_current() { # cache-dir rel-target
	sc_root="$1"; sc_rel="$2"
	sc_tmp_link="$sc_root/.current.new.$$"
	ln -sfn -- "$sc_rel" "$sc_tmp_link"
	mv -T -- "$sc_tmp_link" "$sc_root/current"
}

is_real_dir() {
	ird_path="$1"
	[ ! -L "$ird_path" ] && [ -d "$ird_path" ]
}

# Restores directory permissions only (never regular or hard-linked files) before removing a tree.
remove_tree() { # path
	rt_path="$1"
	if [ -d "$rt_path" ] && [ ! -L "$rt_path" ]; then
		find "$rt_path" -type d -exec chmod u+rwx -- {} ';' 2>/dev/null || true
	fi
	rm -rf -- "$rt_path"
}

# Copies regular manifest and list files from `src-dir` into an invocation-owned private directory
# inside `snapshots/`, verifies that immutable copy against `expected-id`, optionally copies its
# exact verified manifest to `out-manifest`, and moves the verified directory to `dest`. Never
# promotes a tree that changed during or after verification. Caller holds the exclusive lock.
promote_verified_backup_locked() { # src-dir dest-dir expected-id snapshots-dir [out-manifest]
	pvb_src="$1"; pvb_dest="$2"; pvb_want_id="$3"; pvb_snaps="$4"; pvb_out_manifest="${5:-}"
	recovery_staging=$(mktemp -d "$pvb_snaps/.staging.recover.XXXXXX") || return 1
	trap cleanup_work EXIT
	if ! check_regular_file "$pvb_src/$MANIFEST_NAME" "manifest" 2>/dev/null ||
		! cat < "$pvb_src/$MANIFEST_NAME" > "$recovery_staging/$MANIFEST_NAME" 2>/dev/null; then
		rm -rf -- "$recovery_staging"; recovery_staging=""
		return 1
	fi
	while IFS= read -r pvb_entry || [ -n "$pvb_entry" ]; do
		[ -n "$pvb_entry" ] || continue
		pvb_name="${pvb_entry%% *}"
		if ! check_regular_file "$pvb_src/$pvb_name" "$pvb_name" 2>/dev/null ||
			! cat < "$pvb_src/$pvb_name" > "$recovery_staging/$pvb_name" 2>/dev/null; then
			rm -rf -- "$recovery_staging"; recovery_staging=""
			return 1
		fi
	done <<-EOF
		$LISTS
	EOF
	if ! ( verify_dir "$recovery_staging" "$pvb_want_id" ) >/dev/null 2>&1; then
		rm -rf -- "$recovery_staging"; recovery_staging=""
		return 1
	fi
	if [ -n "$pvb_out_manifest" ] && ! cat < "$recovery_staging/$MANIFEST_NAME" > "$pvb_out_manifest" 2>/dev/null; then
		rm -rf -- "$recovery_staging"; recovery_staging=""
		return 1
	fi
	if mv -- "$recovery_staging" "$pvb_dest"; then
		recovery_staging=""
		return 0
	fi
	rm -rf -- "$recovery_staging"; recovery_staging=""
	return 1
}

# Recovers an interrupted repair where `current` dangles at `snapshots/<id>` while a verified
# `.hold.<id>.*` or verified `.replacing.*/old` backup remains. Unverified/damaged backups are
# left in place rather than promoted to `current`. Sets `recovered_snapshot_id` when promoted and
# writes the verified manifest bytes to optional `out-manifest`. Caller holds the exclusive lock.
recover_dangling_current_locked() { # cache-dir [out-manifest]
	rdcl_root="$1"; rdcl_out_manifest="${2:-}"
	recovered_snapshot_id=""
	[ -L "$rdcl_root/current" ] && [ ! -e "$rdcl_root/current" ] || return 0
	rdcl_cur_target=$(readlink -- "$rdcl_root/current" 2>/dev/null || true)
	case "$rdcl_cur_target" in "$SNAPSHOTS_DIR"/*) rdcl_target_id="${rdcl_cur_target#"$SNAPSHOTS_DIR"/}" ;; *) return 0 ;; esac
	is_hex_len "$rdcl_target_id" 16 || return 0
	rdcl_snaps="$rdcl_root/$SNAPSHOTS_DIR"
	rdcl_dest="$rdcl_snaps/$rdcl_target_id"
	[ ! -e "$rdcl_dest" ] && [ ! -L "$rdcl_dest" ] || return 0

	for rdcl_cand in "$rdcl_snaps/.hold.$rdcl_target_id".*; do
		[ -d "$rdcl_cand" ] && [ ! -L "$rdcl_cand" ] || continue
		if promote_verified_backup_locked "$rdcl_cand" "$rdcl_dest" "$rdcl_target_id" "$rdcl_snaps" "$rdcl_out_manifest"; then
			remove_tree "$rdcl_cand"
			recovered_snapshot_id="$rdcl_target_id"
			return 0
		fi
	done
	for rdcl_cand in "$rdcl_snaps/.replacing.$rdcl_target_id".* "$rdcl_snaps/.replacing".*; do
		[ -d "$rdcl_cand" ] && [ ! -L "$rdcl_cand" ] && [ -d "$rdcl_cand/old" ] && [ ! -L "$rdcl_cand/old" ] || continue
		if promote_verified_backup_locked "$rdcl_cand/old" "$rdcl_dest" "$rdcl_target_id" "$rdcl_snaps" "$rdcl_out_manifest"; then
			remove_tree "$rdcl_cand"
			recovered_snapshot_id="$rdcl_target_id"
			return 0
		fi
	done
	return 0
}

recover_dangling_current() { # cache-dir [out-manifest]
	rdc_root="$1"; rdc_out_manifest="${2:-}"
	recovered_snapshot_id=""
	is_real_dir "$rdc_root/$SNAPSHOTS_DIR" && [ -L "$rdc_root/current" ] && [ ! -e "$rdc_root/current" ] || return 0
	exec 9<"$rdc_root/$SNAPSHOTS_DIR"
	flock -x 9 || { exec 9>&-; err "could not lock $rdc_root/$SNAPSHOTS_DIR"; return 1; }
	recover_dangling_current_locked "$rdc_root" "$rdc_out_manifest"
	exec 9>&-
}

# Returns 0 iff `manifest-arg` names either `<cache-root>/current/MANIFEST.tsv` or
# `<cache-root>/snapshots/<dangling-target-id>/MANIFEST.tsv` for a dangling `current` symlink.
targets_dangling_current_manifest() { # manifest-arg cache-root
	tdcm_arg="$1"; tdcm_root="$2"
	[ "$(basename -- "$tdcm_arg")" = "$MANIFEST_NAME" ] || return 1
	[ -L "$tdcm_root/current" ] && [ ! -e "$tdcm_root/current" ] || return 1
	tdcm_link=$(readlink -- "$tdcm_root/current" 2>/dev/null || true)
	case "$tdcm_link" in "$SNAPSHOTS_DIR"/*) tdcm_id="${tdcm_link#"$SNAPSHOTS_DIR"/}" ;; *) return 1 ;; esac
	is_hex_len "$tdcm_id" 16 || return 1
	tdcm_dir=$(dirname -- "$tdcm_arg")
	while [ "$tdcm_dir" != "/" ]; do
		case "$tdcm_dir" in
		*/) tdcm_dir="${tdcm_dir%/}"; [ -n "$tdcm_dir" ] || tdcm_dir="/" ;;
		*/.) tdcm_dir="${tdcm_dir%/.}"; [ -n "$tdcm_dir" ] || tdcm_dir="/" ;;
		*) break ;;
		esac
	done
	tdcm_leaf=$(basename -- "$tdcm_dir")
	tdcm_parent=$(cd -P -- "$(dirname -- "$tdcm_dir")" 2>/dev/null && pwd -P) || return 1
	tdcm_root_abs=$(cd -P -- "$tdcm_root" 2>/dev/null && pwd -P) || return 1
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

capture_recovery_backup_manifest_for_id() { # target-id snapshots-dir out-copy display-arg
	fbi_target_id="$1"; fbi_snaps_dir="$2"; fbi_out="$3"; fbi_display="$4"
	if is_hex_len "$fbi_target_id" 16 && [ ! -e "$fbi_snaps_dir/$fbi_target_id" ] && [ ! -L "$fbi_snaps_dir/$fbi_target_id" ]; then
		for fbi_cand in "$fbi_snaps_dir/.hold.$fbi_target_id".*; do
			[ -d "$fbi_cand" ] && [ ! -L "$fbi_cand" ] || continue
			if capture_and_validate_manifest "$fbi_cand/$MANIFEST_NAME" 1 "$fbi_target_id" "$fbi_out" 2>/dev/null; then
				return 0
			fi
		done
		for fbi_cand in "$fbi_snaps_dir/.replacing.$fbi_target_id".* "$fbi_snaps_dir/.replacing".*; do
			[ -d "$fbi_cand" ] && [ ! -L "$fbi_cand" ] && [ -d "$fbi_cand/old" ] && [ ! -L "$fbi_cand/old" ] || continue
			if capture_and_validate_manifest "$fbi_cand/old/$MANIFEST_NAME" 1 "$fbi_target_id" "$fbi_out" 2>/dev/null; then
				return 0
			fi
		done
	fi
	err "manifest is missing or not a regular file: $fbi_display"
	return 1
}

# When `reproduce` is pointed at a missing snapshot manifest (through a dangling `current` symlink
# or a missing `snapshots/<id>`) whose recovery material sits in `.hold.<id>.*` or `.replacing.*/old`,
# captures and validates a matching HTTPS MANIFEST.tsv directly into `out-copy` bound to the
# requested snapshot id without reopening any candidate path or exposing damaged directories.
# Caller must hold a lock on `snapshots/`.
capture_recovery_backup_manifest() { # manifest-arg snapshots-dir out-copy
	fbm_arg="$1"; fbm_snaps_dir="$2"; fbm_out="$3"
	fbm_target_id=""
	if [ "$(basename -- "$fbm_arg")" = "$MANIFEST_NAME" ]; then
		fbm_dir=$(dirname -- "$fbm_arg")
		while [ "$fbm_dir" != "/" ]; do
			case "$fbm_dir" in
			*/) fbm_dir="${fbm_dir%/}"; [ -n "$fbm_dir" ] || fbm_dir="/" ;;
			*/.) fbm_dir="${fbm_dir%/.}"; [ -n "$fbm_dir" ] || fbm_dir="/" ;;
			*) break ;;
			esac
		done
		fbm_leaf=$(basename -- "$fbm_dir")
		fbm_parent=$(cd -P -- "$(dirname -- "$fbm_dir")" 2>/dev/null && pwd -P || true)
		if [ -n "$fbm_parent" ] && [ "$fbm_leaf" = "$CURRENT_LINK" ] && [ "$fbm_parent/$SNAPSHOTS_DIR" = "$fbm_snaps_dir" ]; then
			if [ -L "$fbm_parent/current" ] && [ ! -e "$fbm_parent/current" ]; then
				fbm_link=$(readlink -- "$fbm_parent/current" 2>/dev/null || true)
				case "$fbm_link" in "$SNAPSHOTS_DIR"/*) fbm_target_id="${fbm_link#"$SNAPSHOTS_DIR"/}" ;; *) ;; esac
			fi
		elif [ -n "$fbm_parent" ] && [ "$fbm_parent" = "$fbm_snaps_dir" ] && [ ! -e "$fbm_parent/$fbm_leaf" ] && [ ! -L "$fbm_parent/$fbm_leaf" ]; then
			fbm_target_id="$fbm_leaf"
		fi
	fi
	capture_recovery_backup_manifest_for_id "$fbm_target_id" "$fbm_snaps_dir" "$fbm_out" "$fbm_arg"
}

make_hold_copy() { # src-dir hold-dir
	mhc_src="$1"; mhc_hold="$2"
	ln -- "$mhc_src/$MANIFEST_NAME" "$mhc_hold/$MANIFEST_NAME" 2>/dev/null || cp -p -- "$mhc_src/$MANIFEST_NAME" "$mhc_hold/$MANIFEST_NAME"
	while IFS= read -r mhc_entry || [ -n "$mhc_entry" ]; do
		[ -n "$mhc_entry" ] || continue
		mhc_name="${mhc_entry%% *}"
		ln -- "$mhc_src/$mhc_name" "$mhc_hold/$mhc_name" 2>/dev/null || cp -p -- "$mhc_src/$mhc_name" "$mhc_hold/$mhc_name"
	done <<-EOF
		$LISTS
	EOF
}

# Classifies an entry directly inside `snapshots/` into `entry_id` (16 hex) and `entry_kind`
# ("live", "hold", "replacing", "debris", or "" for ignored entries like in-flight `.staging.*`).
classify_snapshot_entry() { # snapshots-dir basename
	cse_snaps="$1"; cse_name="$2"
	entry_id=""; entry_kind=""
	case "$cse_name" in
	.staging.*) return 0 ;;
	.hold.*)
		cse_rest="${cse_name#.hold.}"
		cse_cand_id="${cse_rest%%.*}"
		if is_hex_len "$cse_cand_id" 16; then
			entry_id="$cse_cand_id"; entry_kind="hold"
		else
			entry_kind="debris"
		fi
		;;
	.replacing.*)
		cse_rest="${cse_name#.replacing.}"
		cse_cand_id="${cse_rest%%.*}"
		if is_hex_len "$cse_cand_id" 16; then
			entry_id="$cse_cand_id"; entry_kind="replacing"
		elif [ -d "$cse_snaps/$cse_name/old" ] && [ ! -L "$cse_snaps/$cse_name/old" ] &&
			validate_manifest "$cse_snaps/$cse_name/old/$MANIFEST_NAME" 0 >/dev/null 2>&1; then
			entry_id="$validated_manifest_id"; entry_kind="replacing"
		else
			entry_kind="debris"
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

is_live_verified_snapshot() { # snaps-dir id current-id
	ilv_snaps="$1"; ilv_id="$2"; ilv_cur="$3"
	[ "$ilv_id" = "$ilv_cur" ] && return 0
	[ -d "$ilv_snaps/$ilv_id" ] && [ ! -L "$ilv_snaps/$ilv_id" ] &&
		( verify_dir "$ilv_snaps/$ilv_id" "$ilv_id" ) >/dev/null 2>&1
}

prune_recovery_entry() { # snaps-dir entry-name current-id
	pre_snaps="$1"; pre_name="$2"; pre_current_id="$3"
	classify_snapshot_entry "$pre_snaps" "$pre_name"
	pre_path="$pre_snaps/$pre_name"
	case "$entry_kind" in
	debris) remove_tree "$pre_path" ;;
	hold)
		if is_live_verified_snapshot "$pre_snaps" "$entry_id" "$pre_current_id" ||
			has_word "$psl_kept_holds" "$entry_id"; then
			remove_tree "$pre_path"
		elif [ -d "$pre_path" ] && [ ! -L "$pre_path" ] &&
			( verify_dir "$pre_path" "$entry_id" ) >/dev/null 2>&1; then
			psl_kept_holds="${psl_kept_holds}${entry_id} "
		else
			remove_tree "$pre_path"
		fi
		;;
	replacing)
		if is_live_verified_snapshot "$pre_snaps" "$entry_id" "$pre_current_id" ||
			has_word "$psl_kept_backups" "$entry_id"; then
			remove_tree "$pre_path"
		elif [ -d "$pre_path/old" ] && [ ! -L "$pre_path/old" ] && {
			( verify_dir "$pre_path/old" "$entry_id" ) >/dev/null 2>&1 ||
			( validate_manifest "$pre_path/old/$MANIFEST_NAME" 1 "$entry_id" ) >/dev/null 2>&1
		}; then
			psl_kept_backups="${psl_kept_backups}${entry_id} "
		else
			remove_tree "$pre_path"
		fi
		;;
	*) ;;
	esac
}

# Bounds retained recovery debris (at most one newest valid hold and one newest usable backup per
# non-verified snapshot id; none once that id is live and verified) and applies `keep` retention
# to distinct snapshot IDs (always retaining the newly published current id). Caller holds flock -x.
prune_snapshots_locked() { # cache-dir current-id
	psl_root="$1"; psl_current_id="$2"
	psl_snaps="$psl_root/$SNAPSHOTS_DIR"

	for psl_tmp in "$psl_root/.current.new".*; do
		[ -e "$psl_tmp" ] || [ -L "$psl_tmp" ] || continue
		remove_tree "$psl_tmp"
	done

	psl_kept_holds=" "; psl_kept_backups=" "
	# shellcheck disable=SC2012 # snapshot/recovery names are ASCII ids without newlines
	psl_entries=$(ls -1At "$psl_snaps")
	while IFS= read -r psl_name || [ -n "$psl_name" ]; do
		[ -n "$psl_name" ] || continue
		prune_recovery_entry "$psl_snaps" "$psl_name" "$psl_current_id"
	done <<-EOF
		$psl_entries
	EOF

	psl_kept_ids=" $psl_current_id "; psl_kept_count=1
	# shellcheck disable=SC2012 # snapshot/recovery names are ASCII ids without newlines
	psl_entries=$(ls -1At "$psl_snaps")
	while IFS= read -r psl_name || [ -n "$psl_name" ]; do
		[ -n "$psl_name" ] || continue
		classify_snapshot_entry "$psl_snaps" "$psl_name"
		[ -n "$entry_id" ] || continue
		if has_word "$psl_kept_ids" "$entry_id"; then
			continue
		elif [ "$psl_kept_count" -lt "$keep" ]; then
			psl_kept_ids="${psl_kept_ids}${entry_id} "
			psl_kept_count=$((psl_kept_count + 1))
		else
			remove_tree "$psl_snaps/$psl_name"
		fi
	done <<-EOF
		$psl_entries
	EOF
}

# Serializes destination verification, interruption-safe installation/repair, `current` selection,
# bounded recovery cleanup, and distinct-id pruning under an exclusive lock on `snapshots/`.
publish() { # staging-dir [expected-id]
	pub_staging="$1"; pub_want_id="${2:-}"
	mkdir -p "$dir/$SNAPSHOTS_DIR"
	[ ! -L "$dir/$SNAPSHOTS_DIR" ] || die "$dir/$SNAPSHOTS_DIR must be a directory, not a symlink"
	exec 9<"$dir/$SNAPSHOTS_DIR"
	flock -x 9 || { exec 9>&-; die "could not lock $dir/$SNAPSHOTS_DIR"; }
	recover_dangling_current_locked "$dir"

	verify_dir "$pub_staging" "$pub_want_id" >/dev/null || { exec 9>&-; die "staged snapshot failed verification"; }
	pub_id="$validated_manifest_id"
	pub_dest="$dir/$SNAPSHOTS_DIR/$pub_id"

	if [ -d "$pub_dest" ] && [ ! -L "$pub_dest" ] && ( verify_dir "$pub_dest" "$pub_id" ) >/dev/null 2>&1; then
		touch -- "$pub_dest"
		rm -rf -- "$pub_staging"
		staging=""
		echo "same bytes as snapshot $pub_id"
	elif [ -e "$pub_dest" ] || [ -L "$pub_dest" ]; then
		pub_cur_target=""; [ -L "$dir/current" ] && pub_cur_target=$(readlink -- "$dir/current" 2>/dev/null || true)
		pub_cur_resolved=$(cd -P -- "$dir/current" 2>/dev/null && pwd -P || true)
		pub_dest_resolved=$(cd -P -- "$pub_dest" 2>/dev/null && pwd -P || true)
		if [ "$pub_cur_target" = "$SNAPSHOTS_DIR/$pub_id" ] || { [ -n "$pub_cur_resolved" ] && [ "$pub_cur_resolved" = "$pub_dest_resolved" ]; }; then
			pub_hold_dir=$(mktemp -d "$dir/$SNAPSHOTS_DIR/.hold.$pub_id.XXXXXX")
			make_hold_copy "$pub_staging" "$pub_hold_dir"
			switch_current "$dir" "$SNAPSHOTS_DIR/$(basename -- "$pub_hold_dir")"
		fi
		pub_replace_dir=$(mktemp -d "$dir/$SNAPSHOTS_DIR/.replacing.$pub_id.XXXXXX")
		[ -d "$pub_dest" ] && [ ! -L "$pub_dest" ] && chmod u+rwx -- "$pub_dest" 2>/dev/null || true
		if ! mv -- "$pub_dest" "$pub_replace_dir/old"; then
			remove_tree "$pub_replace_dir"; exec 9>&-; die "could not replace damaged snapshot $pub_id"
		fi
		if mv -- "$pub_staging" "$pub_dest"; then
			staging=""; echo "replaced damaged snapshot $pub_id"
		elif mv -- "$pub_replace_dir/old" "$pub_dest" 2>/dev/null; then
			remove_tree "$pub_replace_dir"; exec 9>&-; die "could not publish snapshot $pub_id (restored previous snapshot)"
		else
			exec 9>&-; die "could not publish snapshot $pub_id and rollback failed; backup retained at $pub_replace_dir/old"
		fi
	else
		mv -- "$pub_staging" "$pub_dest"
		staging=""
	fi

	switch_current "$dir" "$SNAPSHOTS_DIR/$pub_id"
	prune_snapshots_locked "$dir" "$pub_id"
	exec 9>&-
	echo "snapshot $pub_id is current: $dir/$SNAPSHOTS_DIR/$pub_id"
}

# The exit trap owns only paths allocated by this invocation.
staging=
recovery_staging=
captured_manifest=

cleanup_work() {
	if [ -n "${staging:-}" ]; then
		rm -rf -- "$staging"
	fi
	if [ -n "${recovery_staging:-}" ]; then
		rm -rf -- "$recovery_staging"
	fi
	if [ -n "${captured_manifest:-}" ]; then
		rm -f -- "$captured_manifest"
	fi
}

stage() {
	mkdir -p "$dir/$SNAPSHOTS_DIR"
	staging=$(mktemp -d "$dir/$SNAPSHOTS_DIR/.staging.XXXXXX")
	trap cleanup_work EXIT
}

fetch_all() {
	stage
	fa_fetched=$(date -u +%Y-%m-%dT%H:%M:%SZ)
	fa_rows=""; fa_id_input=""
	while read -r fa_name fa_src || [ -n "${fa_name:-}" ]; do
		[ -n "$fa_name" ] || continue
		case "$fa_src" in
		github:*)
			fa_pinned=$(pin "$fa_src"); fa_url="${fa_pinned%%	*}"; fa_rev="${fa_pinned#*	}"
			get "$fa_url" "$staging/$fa_name"
			;;
		*)
			fa_url="$fa_src"; get "$fa_url" "$staging/$fa_name"
			fa_rev=$(header_version "$staging/$fa_name")
			;;
		esac
		[ -s "$staging/$fa_name" ] || die "$fa_name is empty"
		stream_sha_and_bytes "$staging/$fa_name" || die "could not hash $fa_name"
		fa_bytes="$stream_bytes"
		fa_sum="$stream_sha"
		fa_rows="${fa_rows}${fa_name}${tab}${fa_bytes}${tab}${fa_sum}${tab}${fa_url}${tab}${fa_rev}${nl}"
		fa_id_input="${fa_id_input}${fa_sum}  ${fa_name}${nl}"
		printf '%s\t%s lines\t%s\n' "$fa_name" "$(wc -l < "$staging/$fa_name" | tr -d ' ')" "$fa_rev"
	done <<-EOF
		$LISTS
	EOF
	fa_id=$(snapshot_id "$fa_id_input") || die "could not compute snapshot id for fetched lists"
	{
		printf '# picket top-lists snapshot %s\n' "$fa_id"
		printf '# fetched %s\n' "$fa_fetched"
		printf '# name\tbytes\tsha256\turl\trevision\n'
		printf '%s' "$fa_rows"
	} > "$staging/$MANIFEST_NAME"
	publish "$staging" "$fa_id"
	trap - EXIT
}

snapshots_lock_dir_for_canonical() { # canonical-abs-dir
	sldc_abs="$1"
	if is_real_dir "$sldc_abs/$SNAPSHOTS_DIR"; then
		printf '%s\n' "$sldc_abs/$SNAPSHOTS_DIR"
	elif [ "$(basename -- "$sldc_abs")" = "$SNAPSHOTS_DIR" ] && is_real_dir "$sldc_abs"; then
		printf '%s\n' "$sldc_abs"
	else
		sldc_parent=$(dirname -- "$sldc_abs")
		if [ "$(basename -- "$sldc_parent")" = "$SNAPSHOTS_DIR" ] && is_real_dir "$sldc_parent"; then
			printf '%s\n' "$sldc_parent"
		fi
	fi
	return 0
}

# Resolves a managed cache's persistent `snapshots` directory for any managed path spelling
# (cache root, including a cache root named `snapshots`, `current`, `snapshots/<id>`, relative
# `.` / `current` / `../<id>`, trailing `/` or `/.`) without resolving a `current` symlink before
# acquiring the lock. Returns empty for standalone or flat legacy directories.
find_snapshots_lock_dir() { # dir-path
	fsd_p="$1"
	while [ "$fsd_p" != "/" ]; do
		case "$fsd_p" in
		*/) fsd_p="${fsd_p%/}"; [ -n "$fsd_p" ] || fsd_p="/" ;;
		*/.) fsd_p="${fsd_p%/.}"; [ -n "$fsd_p" ] || fsd_p="/" ;;
		*) break ;;
		esac
	done
	case "$fsd_p" in
	"" | "." | ".." | "/" | */..)
		fsd_abs=$(cd -P -- "${fsd_p:-.}" 2>/dev/null && pwd -P) || return 0
		snapshots_lock_dir_for_canonical "$fsd_abs"
		;;
	*)
		fsd_leaf=$(basename -- "$fsd_p")
		fsd_parent_abs=$(cd -P -- "$(dirname -- "$fsd_p")" 2>/dev/null && pwd -P) || return 0
		if [ "$fsd_leaf" = "$CURRENT_LINK" ]; then
			if is_real_dir "$fsd_parent_abs/$SNAPSHOTS_DIR"; then
				printf '%s\n' "$fsd_parent_abs/$SNAPSHOTS_DIR"
			fi
		else
			fsd_cand="$fsd_parent_abs/$fsd_leaf"
			[ "$fsd_parent_abs" = "/" ] && fsd_cand="/$fsd_leaf"
			if [ -d "$fsd_cand" ] && fsd_cand_abs=$(cd -P -- "$fsd_cand" 2>/dev/null && pwd -P); then
				fsd_found=$(snapshots_lock_dir_for_canonical "$fsd_cand_abs")
				if [ -n "$fsd_found" ]; then
					printf '%s\n' "$fsd_found"
					return 0
				fi
			fi
			if [ "$(basename -- "$fsd_parent_abs")" = "$SNAPSHOTS_DIR" ] && is_real_dir "$fsd_parent_abs"; then
				printf '%s\n' "$fsd_parent_abs"
			fi
		fi
		;;
	esac
	return 0
}

resolve_required_lock_dir() { # resolved-dir orig-arg
	rrl_resolved="$1"; rrl_orig="$2"
	if [ -n "$rrl_resolved" ]; then
		rrl_dir=$(find_snapshots_lock_dir "$rrl_resolved")
		if [ -n "$rrl_dir" ]; then
			printf '%s\n' "$rrl_dir"
			return 0
		fi
	fi
	find_snapshots_lock_dir "$rrl_orig"
}

# Opens and locks a real `snapshots/` directory on FD 8, verifying its filesystem identity
# (dev:ino) across open. Returns 0 on success, 1 on transient disappearance/inode swap (retry),
# or 2 on hard acquisition error (symlink, unreadable, or flock failure).
acquire_shared_lock_fd8() { # lock-dir
	asl_dir="$1"
	[ ! -L "$asl_dir" ] || { err "$asl_dir must be a directory, not a symlink"; return 2; }
	[ -e "$asl_dir" ] || return 1
	is_real_dir "$asl_dir" && [ -r "$asl_dir" ] || { err "$asl_dir is not a readable directory"; return 2; }
	asl_pre_id=$(stat -c "$STAT_ID_FMT" -- "$asl_dir" 2>/dev/null) || return 1
	exec 8<"$asl_dir"
	asl_fd_id=$(stat -c "$STAT_ID_FMT" - <&8 2>/dev/null) || { exec 8>&-; err "could not inspect $asl_dir"; return 2; }
	if [ "$asl_fd_id" != "$asl_pre_id" ]; then
		exec 8>&-
		return 1
	fi
	if ! flock -s 8; then
		exec 8>&-
		err "could not lock $asl_dir"
		return 2
	fi
	locked_snapshots_dir="$asl_dir"
	return 0
}

# Returns 0 iff FD 8 is open and its filesystem identity (dev:ino) matches the live real
# directory at `needed-dir`, detecting cache renames/recreations at the same pathname.
held_lock_matches_dir() { # needed-dir
	hlm_dir="$1"
	[ -n "$locked_snapshots_dir" ] && [ "$hlm_dir" = "$locked_snapshots_dir" ] || return 1
	is_real_dir "$hlm_dir" || return 1
	hlm_fd_id=$(stat -c "$STAT_ID_FMT" - <&8 2>/dev/null) || return 1
	hlm_path_id=$(stat -c "$STAT_ID_FMT" -- "$hlm_dir" 2>/dev/null) || return 1
	[ -n "$hlm_fd_id" ] && [ "$hlm_fd_id" = "$hlm_path_id" ]
}

# Acquires a shared lock on the persistent `snapshots/` directory that actually protects
# `dir-arg` (if managed) and resolves `dir-arg` under that lock, retrying until the held FD 8's
# filesystem identity converges to the resolved snapshot's required lock. Leaves FD 8 open iff
# `locked_snapshots_dir` is non-empty. Sets `locked_snapshots_dir` and `locked_resolved_dir`.
lock_and_resolve_dir() { # dir-arg
	lrd_arg="$1"
	locked_snapshots_dir=""
	locked_resolved_dir=""
	lrd_lock=$(find_snapshots_lock_dir "$lrd_arg")
	if [ -n "$lrd_lock" ]; then
		lrd_rc=0
		acquire_shared_lock_fd8 "$lrd_lock" || lrd_rc=$?
		[ "$lrd_rc" -le 1 ] || return 1
	fi
	locked_resolved_dir=$(cd -P -- "$lrd_arg" 2>/dev/null && pwd -P || true)

	lrd_round=0
	while [ "$lrd_round" -lt 4 ]; do
		lrd_needed=$(resolve_required_lock_dir "$locked_resolved_dir" "$lrd_arg")
		if [ -z "$lrd_needed" ]; then
			if [ -n "$locked_snapshots_dir" ]; then
				exec 8>&-
				locked_snapshots_dir=""
			fi
			return 0
		fi
		if held_lock_matches_dir "$lrd_needed"; then
			return 0
		fi
		if [ -n "$locked_snapshots_dir" ]; then
			exec 8>&-
			locked_snapshots_dir=""
		fi
		lrd_rc=0
		acquire_shared_lock_fd8 "$lrd_needed" || lrd_rc=$?
		[ "$lrd_rc" -le 1 ] || return 1
		locked_resolved_dir=$(cd -P -- "$lrd_arg" 2>/dev/null && pwd -P || true)
		lrd_round=$((lrd_round + 1))
	done

	lrd_needed=$(resolve_required_lock_dir "$locked_resolved_dir" "$lrd_arg")
	if [ -n "$lrd_needed" ] && ! held_lock_matches_dir "$lrd_needed"; then
		if [ -n "$locked_snapshots_dir" ]; then
			exec 8>&-
			locked_snapshots_dir=""
		fi
		err "snapshot lock did not converge for $lrd_arg"
		return 1
	fi
	return 0
}

verify() { # snapshot-dir
	ver_arg="$1"
	lock_and_resolve_dir "$ver_arg" || exit 1
	if [ -z "$locked_resolved_dir" ]; then
		if [ -n "$locked_snapshots_dir" ]; then
			exec 8>&-
		fi
		err "snapshot directory not found: $ver_arg"
		exit 1
	fi
	ver_status=0
	verify_dir "$locked_resolved_dir" || ver_status=$?
	if [ -n "$locked_snapshots_dir" ]; then
		exec 8>&-
	fi
	exit "$ver_status"
}

reproduce() { # manifest
	rep_arg="$1"
	rep_dir_arg=$(dirname -- "$rep_arg")
	rep_promoted_id=""
	rep_required_id=""
	if [ ! -e "$rep_arg" ]; then
		rep_recover_lock=$(find_snapshots_lock_dir "$rep_dir_arg")
		if [ -n "$rep_recover_lock" ]; then
			rep_recover_root=$(dirname -- "$rep_recover_lock")
			if targets_dangling_current_manifest "$rep_arg" "$rep_recover_root"; then
				rep_required_id="$requested_dangling_id"
				captured_manifest=$(mktemp_manifest) || exit 1
				trap cleanup_work EXIT
				recover_dangling_current "$rep_recover_root" "$captured_manifest" || exit 1
				if [ "$recovered_snapshot_id" = "$rep_required_id" ]; then
					rep_promoted_id="$recovered_snapshot_id"
				else
					rm -f -- "$captured_manifest"
					captured_manifest=""
				fi
			else
				recover_dangling_current "$rep_recover_root" || exit 1
			fi
		fi
		if [ -z "$rep_promoted_id" ]; then
			recover_dangling_current "$dir" || exit 1
		fi
	fi

	if [ -n "$rep_promoted_id" ]; then
		validate_manifest_snapshot "$captured_manifest" "$rep_arg" 1 "$rep_promoted_id" || exit 1
	else
		# Acquire shared lock on persistent `snapshots/` before resolving `current` and converge
		# until FD 8 protects the resolved snapshot; release before downloading/publishing.
		lock_and_resolve_dir "$rep_dir_arg" || exit 1
		if [ -z "$locked_resolved_dir" ] && [ -z "$locked_snapshots_dir" ]; then
			die "manifest directory not found: $rep_dir_arg"
		fi
		captured_manifest=$(mktemp_manifest) || {
			if [ -n "$locked_snapshots_dir" ]; then
				exec 8>&-
			fi
			exit 1
		}
		trap cleanup_work EXIT
		rep_status=0
		if [ -n "$rep_required_id" ]; then
			if [ -z "$locked_snapshots_dir" ]; then
				err "manifest is missing or not a regular file: $rep_arg"
				rep_status=1
			elif [ -d "$locked_snapshots_dir/$rep_required_id" ] && [ ! -L "$locked_snapshots_dir/$rep_required_id" ]; then
				capture_and_validate_manifest "$locked_snapshots_dir/$rep_required_id/$MANIFEST_NAME" 1 "$rep_required_id" "$captured_manifest" || rep_status=$?
			else
				capture_recovery_backup_manifest_for_id "$rep_required_id" "$locked_snapshots_dir" "$captured_manifest" "$rep_arg" || rep_status=$?
			fi
		elif [ -n "$locked_resolved_dir" ]; then
			rep_want_id=""
			if [ -n "$locked_snapshots_dir" ] && [ "$(dirname -- "$locked_resolved_dir")" = "$locked_snapshots_dir" ]; then
				classify_snapshot_entry "$locked_snapshots_dir" "$(basename -- "$locked_resolved_dir")"
				rep_want_id="$entry_id"
			fi
			capture_and_validate_manifest "$locked_resolved_dir/$(basename -- "$rep_arg")" 1 "$rep_want_id" "$captured_manifest" || rep_status=$?
		else
			capture_recovery_backup_manifest "$rep_arg" "$locked_snapshots_dir" "$captured_manifest" || rep_status=$?
		fi
		if [ -n "$locked_snapshots_dir" ]; then
			exec 8>&-
		fi
		[ "$rep_status" -eq 0 ] || exit "$rep_status"
	fi
	rep_expected_id="$validated_manifest_id"
	rep_manifest_rows="$validated_rows"
	stage
	rep_moved=0
	while IFS= read -r rep_line || [ -n "$rep_line" ]; do
		[ -n "$rep_line" ] || continue
		split_manifest_row "$rep_line" || die "bad manifest row in $rep_arg: $rep_line"
		get "$row_url" "$staging/$row_name"
		stream_sha_and_bytes "$staging/$row_name" || die "could not hash $row_name"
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
	[ "$rep_moved" -eq 0 ] || die "not reproducible: a list changed upstream or did not match the manifest (the previous snapshot stays current)"
	cat < "$captured_manifest" > "$staging/$MANIFEST_NAME"
	rm -f -- "$captured_manifest"
	captured_manifest=""
	publish "$staging" "$rep_expected_id"
	trap - EXIT
}

case "${1:-fetch}" in
fetch) [ $# -le 1 ] || die "usage: $0 [fetch | verify [SNAPSHOT] | reproduce MANIFEST.tsv]"; fetch_all ;;
verify) [ $# -le 2 ] || die "usage: $0 verify [SNAPSHOT]"; verify "${2:-$dir/current}" ;;
reproduce) [ $# -eq 2 ] || die "usage: $0 reproduce MANIFEST.tsv"; reproduce "$2" ;;
*) die "usage: $0 [fetch | verify [SNAPSHOT] | reproduce MANIFEST.tsv]" ;;
esac
