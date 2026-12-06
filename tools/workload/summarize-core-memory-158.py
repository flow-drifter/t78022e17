#!/usr/bin/env python3
"""Validator, heaptrack pipeline finalizer, massif aligner, and atomic publisher for #158.

Validates completeness, commit/profile/environment identity, confirmed drain outcome,
restarted-core executable/PID/verified child clock, graceful shutdown, usable fixed settled
window, /proc/<pid>/smaps integrity, explicit heaptrack recording/interpretation/compression/print
pipeline status and settled-window Massif coverage, and privacy cleanliness across every
allowlisted publishable file.

Stages outputs into an exclusively owned private sibling directory (mode 0700) and
atomically renames it into place ONLY when all validation and privacy checks succeed.
All errors emit field or rule identifiers only, never raw private values or host paths.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

# Named structural rules so diagnostics never print matched private text and source contains no
# private metadata, usernames, model names, or internal identifiers.
FORBIDDEN_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("home-unix-path", re.compile(r"/home/[^/\s\"']+", re.IGNORECASE)),
    ("home-macos-path", re.compile(r"/Users/[^/\s\"']+", re.IGNORECASE)),
    ("root-home-path", re.compile(r"/root/[^\s\"']+", re.IGNORECASE)),
    ("var-tmp-path", re.compile(r"/var/tmp/[^\s\"']*", re.IGNORECASE)),
    ("campaign-tmp-path", re.compile(r"/tmp/(?:core-mem-158|p158|pwl-)[^\s\"']*", re.IGNORECASE)),
    ("worktree-path", re.compile(r"worktrees?", re.IGNORECASE)),
    ("runner-work-path", re.compile(r"runner/work/", re.IGNORECASE)),
    ("dot-cache-path", re.compile(r"/\.cache/[^\s\"']+", re.IGNORECASE)),
    (
        "hidden-attribution-comment",
        re.compile(
            r"<!--\s*[a-z0-9_-]*(?:attribution|tracking|metadata|session|thread|conversation)[a-z0-9_-]*\b",
            re.IGNORECASE,
        ),
    ),
    (
        "attribution-trailer",
        re.compile(
            r"""(?:^|[\r\n"']|\\n)\s*(?:co-authored-by|authored-by|signed-off-by|generated-by|assisted-by|x-[a-z0-9-]+-id)\s*:""",
            re.IGNORECASE,
        ),
    ),
    (
        "conversation-uri",
        re.compile(r"\b(?:conversation|thread|session|sidecar)://[^\s\"'<>]+", re.IGNORECASE),
    ),
    (
        "conversation-url",
        re.compile(
            r"https?://[^\s\"'<>]+/(?:chat|chats|conversation|conversations|thread|threads|session|sessions|project|projects)/[a-z0-9_-]{6,}",
            re.IGNORECASE,
        ),
    ),
    (
        "private-session-id",
        re.compile(
            r"""["']?\b(?:conversation|thread|session|project|workspace|environment)(?:[_-]?id)\b["']?\s*[:=]\s*["']?[a-z0-9_-]{8,}""",
            re.IGNORECASE,
        ),
    ),
]

SUMMARY_MARKERS = ("peak heap memory consumption", "PEAK MEMORY CONSUMERS", "total runtime")
PRINT_STDERR_ERROR_RE = re.compile(
    r"corrupt|truncat|unexpected\s+eof|premature\s+end|failed\s+to\s+(?:parse|read|open)|cannot\s+open",
    re.IGNORECASE,
)


def _reject_nonfinite(_token: str) -> Any:
    raise ValueError("non-finite JSON number")


def load_json_strict(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_nonfinite)


def strict_float(
    obj: dict[str, Any],
    key: str,
    ctx: str,
    errors: list[str],
    *,
    non_negative: bool = False,
) -> float | None:
    val = obj.get(key)
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        errors.append(f"{ctx}: invalid numeric field {key}")
        return None
    f = float(val)
    if not math.isfinite(f) or (non_negative and f < 0.0):
        errors.append(f"{ctx}: invalid numeric field {key}")
        return None
    return f


def strict_int(
    obj: dict[str, Any],
    key: str,
    ctx: str,
    errors: list[str],
    *,
    non_negative: bool = False,
) -> int | None:
    val = obj.get(key)
    if isinstance(val, bool) or not isinstance(val, int):
        errors.append(f"{ctx}: invalid integer field {key}")
        return None
    if non_negative and val < 0:
        errors.append(f"{ctx}: invalid integer field {key}")
        return None
    return val


def med_range(vals: list[float]) -> dict[str, Any] | None:
    if not vals:
        return None
    return {
        "median": round(statistics.median(vals), 3),
        "min": round(min(vals), 3),
        "max": round(max(vals), 3),
        "values": [round(v, 3) for v in vals],
    }


def fmt_mr(m: dict[str, Any] | None) -> str:
    if not m:
        return "-"
    return f"{m['median']:.2f} [{m['min']:.2f}–{m['max']:.2f}]"


def check_privacy_text(text: str, label: str) -> list[str]:
    """Return safe (file, rule) error messages without ever logging matched content."""
    hits: list[str] = []
    for rule_name, pat in FORBIDDEN_RULES:
        if pat.search(text):
            hits.append(f"{label}: privacy rule {rule_name} triggered")
    return hits


def sanitize_text(text: str, scratch_root: str | None, repo_root: str | None) -> str:
    out = text
    for prefix, token in ((scratch_root, "<scratch>"), (repo_root, "<repo>")):
        if prefix:
            norm = prefix.rstrip("/")
            if norm:
                out = out.replace(norm, token)
    out = re.sub(r"/home/[^/\s:\"']+", "<home>", out)
    out = re.sub(r"/Users/[^/\s:\"']+", "<home>", out)
    out = re.sub(r"/root(?=/|\b)", "<root>", out)
    out = re.sub(r"/var/tmp/[^\s:\"']+", "<var-tmp>", out)
    out = re.sub(r"/tmp/[^\s:\"']+", "<tmp>", out)
    out = re.sub(r"(<scratch>|<tmp>)/bins/[0-9a-f]+/picket-core", "<core-bin>", out)
    return out


def massif_number(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise ValueError("invalid Massif number")
    return number


def parse_massif_timeline(text: str, win_start_s: float | None, win_end_s: float | None) -> dict[str, Any]:
    """Parse Massif snapshots and relate them to the settled window relative to core start."""
    time_unit = None
    snapshots: list[dict[str, float]] = []
    cur: dict[str, float] | None = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("time_unit:"):
            time_unit = s.split(":", 1)[1].strip()
        elif s.startswith("snapshot="):
            if cur is not None and "time" in cur and "mem_heap_B" in cur:
                snapshots.append(cur)
            cur = {"snapshot": massif_number(s.split("=", 1)[1])}
        elif cur is not None and "=" in s:
            k, v = s.split("=", 1)
            if k in ("time", "mem_heap_B", "mem_heap_extra_B", "mem_stacks_B"):
                cur[k] = massif_number(v)
    if cur is not None and "time" in cur and "mem_heap_B" in cur:
        snapshots.append(cur)

    scale_to_s = {"ms": 1e-3, "s": 1.0, "us": 1e-6}.get(time_unit)
    peak_mib = max((x["mem_heap_B"] / 1_048_576.0 for x in snapshots), default=0.0)
    end_mib = snapshots[-1]["mem_heap_B"] / 1_048_576.0 if snapshots else 0.0
    valid_win = (
        not isinstance(win_start_s, bool)
        and not isinstance(win_end_s, bool)
        and isinstance(win_start_s, (int, float))
        and isinstance(win_end_s, (int, float))
        and math.isfinite(win_start_s)
        and math.isfinite(win_end_s)
        and 0.0 <= win_start_s < win_end_s
    )
    result: dict[str, Any] = {
        "time_unit": time_unit,
        "time_unit_supported": scale_to_s is not None,
        "snapshots": len(snapshots),
        "trace_start_s": None,
        "trace_end_s": None,
        "peak_heap_mib": round(peak_mib, 3),
        "end_heap_mib": round(end_mib, 3),
        "window_start_s": win_start_s,
        "window_end_s": win_end_s,
        "covers_window_start": False,
        "covers_window_end": False,
        "in_window_snapshots": 0,
        "in_window_heap_mib": None,
        "bracketing_heap_mib": None,
    }
    if scale_to_s is not None and snapshots:
        timed = [(x["time"] * scale_to_s, x["mem_heap_B"] / 1_048_576.0) for x in snapshots]
        trace_start = min(t_s for t_s, _ in timed)
        trace_end = max(t_s for t_s, _ in timed)
        result["trace_start_s"] = round(trace_start, 3)
        result["trace_end_s"] = round(trace_end, 3)
        if valid_win:
            assert win_start_s is not None and win_end_s is not None
            result["covers_window_start"] = trace_start <= win_start_s
            result["covers_window_end"] = trace_end >= win_end_s
            in_win = [mib for t_s, mib in timed if win_start_s <= t_s <= win_end_s]
            result["in_window_snapshots"] = len(in_win)
            result["in_window_heap_mib"] = med_range(in_win)
            before = [mib for t_s, mib in timed if t_s <= win_start_s]
            after = [mib for t_s, mib in timed if t_s >= win_end_s]
            if before or after:
                result["bracketing_heap_mib"] = {
                    "last_before_start_mib": round(before[-1], 3) if before else None,
                    "first_after_end_mib": round(after[0], 3) if after else None,
                }
    return result


def sanitize_heaptrack_file(
    raw_path: Path,
    out_path: Path,
    kind: str,
    scratch_root: str | None,
    repo_root: str | None,
) -> tuple[int, list[str]]:
    if not raw_path.is_file():
        return 1, ["raw heaptrack input file missing"]
    raw = raw_path.read_text(encoding="utf-8", errors="replace")
    cleaned = sanitize_text(raw, scratch_root, repo_root)
    if not cleaned.strip():
        return 1, [f"sanitized heaptrack {kind} is empty"]
    if kind == "summary":
        if not any(m in cleaned for m in SUMMARY_MARKERS):
            return 1, ["heaptrack summary lacks expected allocation markers"]
    elif kind == "massif":
        if "snapshot=" not in cleaned or "mem_heap_B=" not in cleaned:
            return 1, ["heaptrack massif lacks expected snapshot markers"]
    leaks = check_privacy_text(cleaned, f"heaptrack:{kind}")
    if leaks:
        return 2, leaks
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(cleaned, encoding="utf-8")
    return 0, []


def cmd_sanitize_heaptrack(args: argparse.Namespace) -> int:
    rc, errs = sanitize_heaptrack_file(
        Path(args.input),
        Path(args.output),
        args.kind,
        args.scratch_root,
        args.repo_root,
    )
    for err in errs:
        print(f"error: {err}", file=sys.stderr)
    return rc


def discover_heaptrack_interpret(explicit: str | None) -> str | None:
    for cand in (explicit, os.environ.get("HEAPTRACK_INTERPRET_BIN"), shutil.which("heaptrack_interpret")):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    ht_bin = shutil.which("heaptrack")
    if ht_bin:
        try:
            script = Path(ht_bin).read_text(encoding="utf-8", errors="replace")
            m = re.search(r'LIBEXEC_DIR\s*=\s*["\']?([^"\'\s]+)', script)
            if m:
                cand_path = Path(m.group(1)) / "heaptrack_interpret"
                if cand_path.is_file() and os.access(cand_path, os.X_OK):
                    return str(cand_path)
        except OSError:
            pass
    for root in (Path("/usr/lib"), Path("/usr/libexec")):
        if not root.is_dir():
            continue
        for match in root.glob("**/heaptrack_interpret"):
            if match.is_file() and os.access(match, os.X_OK):
                return str(match)
    return None


def _interpreted_trace_looks_valid(path: Path) -> bool:
    """Verify interpreted heaptrack text is non-empty and contains version + event records."""
    try:
        if not path.is_file() or path.stat().st_size == 0:
            return False
        has_version = False
        has_event = False
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh):
                if line.startswith("v "):
                    has_version = True
                elif line.startswith(("+ ", "- ", "c ", "t ", "a ")):
                    has_event = True
                if has_version and has_event:
                    return True
                if idx > 50000:
                    break
        return has_version and has_event
    except OSError:
        return False


def _write_ht_status(ht_dir: Path, doc: dict[str, Any]) -> None:
    ht_dir.mkdir(parents=True, exist_ok=True)
    (ht_dir / "status.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def cmd_finalize_heaptrack(args: argparse.Namespace) -> int:
    """Verify restarted workload run, raw archive, explicit interpret+compress pipeline, and print."""
    ht_work = Path(args.ht_work)
    ht_dir = Path(args.ht_dir)
    settle_s = float(args.settle_s)
    doc: dict[str, Any] = {
        "requested": True,
        "collected": False,
        "verified_restarted_run": False,
        "pipeline_verified": False,
        "raw_archive_verified": False,
        "raw_decompress_exit_code": None,
        "interpret_exit_code": None,
        "compress_exit_code": None,
        "archive_verified": False,
        "print_exit_code": None,
        "target_sha": args.target_sha,
        "profile": "standard",
        "settle_s": settle_s,
        "reason": "not started",
    }

    if not math.isfinite(settle_s) or settle_s <= 0.0:
        doc["reason"] = "invalid settle_s"
        _write_ht_status(ht_dir, doc)
        return 1

    if args.workload_ok != 1:
        doc["reason"] = "heaptrack workload run failed or tools missing"
        _write_ht_status(ht_dir, doc)
        return 1

    run_count_path = ht_work / "run-count"
    wrapper_pid_path = ht_work / "restarted-wrapper-pid"
    run_json_path = ht_work / "workload" / "run-1.json"

    try:
        run_count = int(run_count_path.read_text(encoding="utf-8").strip())
        wrapper_pid = int(wrapper_pid_path.read_text(encoding="utf-8").strip())
    except Exception:
        doc["reason"] = "missing or invalid heaptrack wrapper metadata"
        _write_ht_status(ht_dir, doc)
        return 1

    if run_count != 2 or wrapper_pid <= 0 or not run_json_path.is_file():
        doc["reason"] = "restarted core profile run count or run-1.json check failed"
        _write_ht_status(ht_dir, doc)
        return 1

    try:
        run_doc = load_json_strict(run_json_path)
    except Exception:
        doc["reason"] = "invalid heaptrack workload run-1.json"
        _write_ht_status(ht_dir, doc)
        return 1

    if not isinstance(run_doc, dict):
        doc["reason"] = "invalid heaptrack workload run-1.json structure"
        _write_ht_status(ht_dir, doc)
        return 1

    sc = run_doc.get("settled_core")
    run_errs = run_doc.get("errors")
    if not isinstance(sc, dict) or not isinstance(run_errs, list):
        doc["reason"] = "missing settled_core or errors in heaptrack run"
        _write_ht_status(ht_dir, doc)
        return 1

    chk_errors: list[str] = []
    pid = strict_int(sc, "pid", "heaptrack", chk_errors, non_negative=True)
    launcher_pid_raw = sc.get("launcher_pid")
    launcher_pid = (
        launcher_pid_raw
        if launcher_pid_raw is None or (isinstance(launcher_pid_raw, int) and not isinstance(launcher_pid_raw, bool))
        else None
    )
    pids_seen = strict_int(sc, "pids_seen", "heaptrack", chk_errors, non_negative=True)
    quiet_samples = strict_int(sc, "drain_quiet_samples", "heaptrack", chk_errors, non_negative=True)
    scrape_failures = strict_int(sc, "drain_scrape_failures", "heaptrack", chk_errors, non_negative=True)
    log_resets = strict_int(sc, "drain_log_resets", "heaptrack", chk_errors, non_negative=True)
    dur = strict_float(sc, "duration_s", "heaptrack", chk_errors, non_negative=True)
    nsamp = strict_int(sc, "samples", "heaptrack", chk_errors, non_negative=True)
    ws = strict_float(sc, "window_start_since_core_start_s", "heaptrack", chk_errors, non_negative=True)
    we = strict_float(sc, "window_end_since_core_start_s", "heaptrack", chk_errors, non_negative=True)

    doc.update(
        {
            "core_exe_name": sc.get("core_exe_name"),
            "core_pid": pid,
            "launcher_pid": launcher_pid,
            "core_start_clock_verified": sc.get("core_start_clock_verified") is True,
            "window_start_since_core_start_s": ws,
            "window_end_since_core_start_s": we,
            "drain_quiet_samples": quiet_samples,
            "drain_scrape_failures": scrape_failures,
            "drain_log_resets": log_resets,
            "shutdown_graceful": sc.get("shutdown_graceful") is True,
            "shutdown_forced": sc.get("shutdown_forced") is True,
            "shutdown_exit_code": sc.get("shutdown_exit_code"),
        }
    )

    pid_linked = (launcher_pid == wrapper_pid and pid != wrapper_pid) or (
        launcher_pid is None and pid == wrapper_pid
    )
    run_ok = (
        not chk_errors
        and len(run_errs) == 0
        and sc.get("restarted") is True
        and sc.get("core_exe_name") == "picket-core"
        and sc.get("pid_matches_expected") is True
        and pid_linked
        and pids_seen == 1
        and sc.get("core_start_clock_verified") is True
        and ws is not None
        and we is not None
        and 0.0 <= ws < we
        and sc.get("drain_deadline_hit") is False
        and sc.get("drain_quiet_met") is True
        and sc.get("drain_heartbeat_seen") is True
        and quiet_samples is not None
        and quiet_samples >= 2
        and log_resets == 0
        and sc.get("shutdown_graceful") is True
        and sc.get("shutdown_forced") is False
        and dur is not None
        and dur >= settle_s * 0.8
        and nsamp is not None
        and nsamp >= max(2, int(settle_s * 2))
    )
    if not run_ok:
        doc["reason"] = "restarted core process/drain/clock/shutdown verification failed"
        _write_ht_status(ht_dir, doc)
        return 1

    doc["verified_restarted_run"] = True

    raw_candidates = sorted(
        p for p in ht_work.glob("picket-core-run-2.raw*") if p.is_file() and p.stat().st_size > 0
    )
    if len(raw_candidates) != 1:
        doc["reason"] = "missing or ambiguous raw heaptrack trace file"
        _write_ht_status(ht_dir, doc)
        return 1
    raw_file = raw_candidates[0]

    # Step 1: Verify raw archive integrity and decompress explicitly.
    raw_uncompressed = ht_work / "raw-uncompressed.txt"
    if raw_file.name.endswith(".raw.zst"):
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            doc["reason"] = "zstd unavailable to verify raw heaptrack archive"
            _write_ht_status(ht_dir, doc)
            return 1
        with (ht_work / "raw-verify.stderr").open("wb") as errf:
            vrc = subprocess.run([zstd_bin, "-t", str(raw_file)], stdout=subprocess.DEVNULL, stderr=errf).returncode
        doc["raw_archive_verified"] = vrc == 0
        if vrc != 0:
            doc["reason"] = "raw zstd heaptrack archive integrity check failed"
            _write_ht_status(ht_dir, doc)
            return 1
        with raw_uncompressed.open("wb") as outf, (ht_work / "raw-decompress.stderr").open("wb") as errf:
            drc = subprocess.run([zstd_bin, "-dc", str(raw_file)], stdout=outf, stderr=errf).returncode
    elif raw_file.name.endswith(".raw.gz"):
        gzip_bin = shutil.which("gzip")
        if not gzip_bin:
            doc["reason"] = "gzip unavailable to verify raw heaptrack archive"
            _write_ht_status(ht_dir, doc)
            return 1
        with (ht_work / "raw-verify.stderr").open("wb") as errf:
            vrc = subprocess.run([gzip_bin, "-t", str(raw_file)], stdout=subprocess.DEVNULL, stderr=errf).returncode
        doc["raw_archive_verified"] = vrc == 0
        if vrc != 0:
            doc["reason"] = "raw gzip heaptrack archive integrity check failed"
            _write_ht_status(ht_dir, doc)
            return 1
        with raw_uncompressed.open("wb") as outf, (ht_work / "raw-decompress.stderr").open("wb") as errf:
            drc = subprocess.run([gzip_bin, "-dc", str(raw_file)], stdout=outf, stderr=errf).returncode
    elif raw_file.name.endswith(".raw"):
        doc["raw_archive_verified"] = True
        shutil.copyfile(raw_file, raw_uncompressed)
        drc = 0
    else:
        doc["reason"] = "unsupported raw heaptrack archive format"
        _write_ht_status(ht_dir, doc)
        return 1

    doc["raw_decompress_exit_code"] = drc
    if drc != 0 or not raw_uncompressed.is_file() or raw_uncompressed.stat().st_size == 0:
        doc["reason"] = "raw heaptrack decompression failed or produced empty trace"
        _write_ht_status(ht_dir, doc)
        return 1

    # Step 2: Run heaptrack_interpret explicitly and capture its real exit status.
    interpret_bin = discover_heaptrack_interpret(args.interpret_bin)
    if not interpret_bin:
        doc["reason"] = "heaptrack_interpret binary not found"
        _write_ht_status(ht_dir, doc)
        return 1
    interpreted_txt = ht_work / "interpreted.txt"
    with (
        raw_uncompressed.open("rb") as inf,
        interpreted_txt.open("wb") as outf,
        (ht_work / "heaptrack-interpret.stderr").open("wb") as errf,
    ):
        irc = subprocess.run([interpret_bin], stdin=inf, stdout=outf, stderr=errf).returncode
    doc["interpret_exit_code"] = irc
    if irc != 0 or not _interpreted_trace_looks_valid(interpreted_txt):
        doc["reason"] = "heaptrack_interpret failed or produced incomplete trace"
        _write_ht_status(ht_dir, doc)
        return 1

    # Step 3: Compress interpreted trace explicitly and verify final archive integrity.
    compressor_choice = args.compressor
    if compressor_choice == "auto":
        compressor_choice = "zstd" if shutil.which("zstd") else "gzip"
    comp_bin = shutil.which(compressor_choice)
    if not comp_bin:
        doc["reason"] = "compressor binary not found for interpreted trace"
        _write_ht_status(ht_dir, doc)
        return 1
    ext = "zst" if Path(comp_bin).name.startswith("zstd") else "gz"
    final_prof = ht_work / f"picket-core-run-2.{ext}"
    with (
        interpreted_txt.open("rb") as inf,
        final_prof.open("wb") as outf,
        (ht_work / "compress.stderr").open("wb") as errf,
    ):
        crc = subprocess.run([comp_bin, "-c"], stdin=inf, stdout=outf, stderr=errf).returncode
    doc["compress_exit_code"] = crc
    if crc != 0 or not final_prof.is_file() or final_prof.stat().st_size == 0:
        doc["reason"] = "heaptrack archive compression failed"
        _write_ht_status(ht_dir, doc)
        return 1

    with (ht_work / "archive-verify.stderr").open("wb") as errf:
        avrc = subprocess.run([comp_bin, "-t", str(final_prof)], stdout=subprocess.DEVNULL, stderr=errf).returncode
    doc["archive_verified"] = avrc == 0
    if avrc != 0:
        doc["reason"] = "compressed heaptrack archive integrity check failed"
        _write_ht_status(ht_dir, doc)
        return 1

    # Step 4: Run heaptrack_print explicitly and check exit status + stderr parse errors.
    print_bin = args.print_bin or shutil.which("heaptrack_print")
    if not print_bin or not os.path.isfile(print_bin) or not os.access(print_bin, os.X_OK):
        doc["reason"] = "heaptrack_print binary not found"
        _write_ht_status(ht_dir, doc)
        return 1
    summary_raw = ht_work / "summary-raw.txt"
    massif_raw = ht_work / "massif-raw.txt"
    print_stderr_path = ht_work / "heaptrack-print.stderr"
    with summary_raw.open("wb") as outf, print_stderr_path.open("wb") as errf:
        prc = subprocess.run(
            [
                print_bin,
                "--print-peaks=1",
                "--print-leaks=1",
                "--print-temporary=1",
                "--peak-limit=25",
                "--print-massif",
                str(massif_raw),
                str(final_prof),
            ],
            stdout=outf,
            stderr=errf,
        ).returncode
    doc["print_exit_code"] = prc
    print_stderr = print_stderr_path.read_text(encoding="utf-8", errors="replace")
    if prc != 0 or PRINT_STDERR_ERROR_RE.search(print_stderr):
        doc["reason"] = "heaptrack_print failed or reported archive corruption"
        _write_ht_status(ht_dir, doc)
        return 1

    # Step 5: Sanitize and privacy-check both summary and massif outputs.
    out_sum = ht_dir / "restarted-core-summary.txt"
    out_mas = ht_dir / "restarted-core-massif.txt"
    rc_s, _ = sanitize_heaptrack_file(summary_raw, out_sum, "summary", args.scratch_root, args.repo_root)
    rc_m, _ = sanitize_heaptrack_file(massif_raw, out_mas, "massif", args.scratch_root, args.repo_root)
    if rc_s != 0 or rc_m != 0:
        for p in (out_sum, out_mas):
            if p.exists():
                p.unlink()
        doc["reason"] = "sanitization or marker/privacy check failed on heaptrack outputs"
        _write_ht_status(ht_dir, doc)
        return 1

    doc["pipeline_verified"] = True
    doc["collected"] = True
    doc["reason"] = "ok"
    _write_ht_status(ht_dir, doc)
    return 0


SMAPS_CATEGORIES = {
    "heap", "stack", "other", "anon_rw", "data_files",
    "binary_text", "binary_data", "binary_rodata",
    "shared_lib_text", "shared_lib_data", "shared_lib_rodata",
}


def validate_smaps(sm: dict[str, Any] | None, ctx: str, errors: list[str]) -> bool:
    if not isinstance(sm, dict):
        errors.append(f"{ctx}: missing /proc/<pid>/smaps breakdown")
        return False
    total = sm.get("total")
    if not isinstance(total, dict):
        errors.append(f"{ctx}: invalid smaps total")
        return False
    total_rss = strict_int(total, "rss_kib", f"{ctx}.smaps.total", errors, non_negative=True)
    if total_rss is None or total_rss <= 0:
        errors.append(f"{ctx}: invalid smaps total.rss_kib")
        return False
    cats = sm.get("categories")
    if not isinstance(cats, dict) or not cats:
        errors.append(f"{ctx}: smaps has no categories")
        return False
    cat_sum = 0
    for cname, ct in cats.items():
        if cname not in SMAPS_CATEGORIES:
            errors.append(f"{ctx}: unknown smaps category")
            return False
        if not isinstance(ct, dict):
            errors.append(f"{ctx}: invalid smaps category {cname}")
            return False
        crss = strict_int(ct, "rss_kib", f"{ctx}.smaps.{cname}", errors, non_negative=True)
        canon = strict_int(ct, "anonymous_kib", f"{ctx}.smaps.{cname}", errors, non_negative=True)
        if crss is None or canon is None:
            return False
        cat_sum += crss
    if cat_sum != total_rss:
        errors.append(f"{ctx}: smaps category RSS sum mismatch")
        return False
    return True


def validate_machine_txt(
    machine_path: Path,
    args: argparse.Namespace,
    settle_s: float,
    errors: list[str],
) -> None:
    text = machine_path.read_text(encoding="utf-8", errors="replace")
    kv: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    required_keys = (
        "utc",
        "base_sha",
        "target_sha",
        "harness_sha",
        "arch",
        "kernel",
        "cpus",
        "mem_total_kib",
        "rustc",
        "settle_s",
        "standard_repeats",
        "fanout_repeats",
        "run_heaptrack",
        "loadavg_start",
        "loadavg_end",
    )
    for k in required_keys:
        if not kv.get(k):
            errors.append(f"machine.txt: missing or empty field {k}")
    if kv.get("base_sha") and kv["base_sha"] != args.base_sha:
        errors.append("machine.txt: base_sha mismatch")
    if kv.get("target_sha") and kv["target_sha"] != args.target_sha:
        errors.append("machine.txt: target_sha mismatch")
    if kv.get("harness_sha") and kv["harness_sha"] != args.harness_sha:
        errors.append("machine.txt: harness_sha mismatch")
    for k, expected in (
        ("standard_repeats", int(args.standard_repeats)),
        ("fanout_repeats", int(args.fanout_repeats)),
        ("run_heaptrack", int(args.heaptrack_requested)),
    ):
        if kv.get(k):
            try:
                if int(kv[k]) != expected:
                    errors.append(f"machine.txt: field {k} mismatch")
            except ValueError:
                errors.append(f"machine.txt: invalid integer field {k}")
    if kv.get("settle_s"):
        try:
            mv = float(kv["settle_s"])
            if not math.isfinite(mv) or abs(mv - settle_s) > 1e-6:
                errors.append("machine.txt: field settle_s mismatch")
        except ValueError:
            errors.append("machine.txt: invalid numeric field settle_s")


def validate_elf_sizes_txt(elf_path: Path, shorts: list[str], errors: list[str]) -> None:
    text = elf_path.read_text(encoding="utf-8", errors="replace")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        errors.append("elf-sizes.txt: empty file")
        return
    header_tokens = lines[0].split()
    if len(header_tokens) < 6 or header_tokens[:5] != ["text", "data", "bss", "dec", "hex"]:
        errors.append("elf-sizes.txt: missing expected size header")
        return
    found: set[str] = set()
    for ln in lines[1:]:
        parts = ln.split()
        if len(parts) < 6:
            errors.append("elf-sizes.txt: malformed row")
            continue
        try:
            text_sz = int(parts[0])
            data_sz = int(parts[1])
            bss_sz = int(parts[2])
            dec_sz = int(parts[3])
            int(parts[4], 16)
        except ValueError:
            errors.append("elf-sizes.txt: invalid numeric column")
            continue
        if text_sz <= 0 or data_sz < 0 or bss_sz < 0 or dec_sz <= 0:
            errors.append("elf-sizes.txt: non-positive ELF size")
            continue
        found.add(parts[5])
    for short in shorts:
        expected_label = f"{short}/picket-core"
        if expected_label not in found:
            errors.append(f"elf-sizes.txt: missing binary row for {short}")


def validate_commit_summary_files(
    out_dir: Path,
    profile: str,
    short: str,
    full_sha: str,
    harness_sha: str,
    expected_n: int,
    expect_restart: bool,
    errors: list[str],
    whitelisted: list[Path],
) -> None:
    sjson_rel = Path(profile) / short / "summary.json"
    smd_rel = Path(profile) / short / "summary.md"
    ctx = f"{profile}/{short}"

    if not (out_dir / sjson_rel).is_file():
        errors.append(f"{ctx}: missing summary.json")
    else:
        whitelisted.append(sjson_rel)
        try:
            sj = load_json_strict(out_dir / sjson_rel)
        except Exception:
            errors.append(f"{ctx}/summary.json: invalid JSON")
            sj = None
        if isinstance(sj, dict):
            runs_n = strict_int(sj, "runs", f"{ctx}/summary.json", errors, non_negative=True)
            if runs_n is not None and runs_n != expected_n:
                errors.append(f"{ctx}/summary.json: runs count mismatch")
            meta = sj.get("meta")
            if not isinstance(meta, dict):
                errors.append(f"{ctx}/summary.json: missing meta object")
            else:
                if meta.get("commit") != full_sha:
                    errors.append(f"{ctx}/summary.json: commit SHA mismatch")
                if meta.get("label") != short:
                    errors.append(f"{ctx}/summary.json: label mismatch")
                hrev = meta.get("harness_rev")
                if not isinstance(hrev, str) or len(hrev) < 7 or not harness_sha.startswith(hrev):
                    errors.append(f"{ctx}/summary.json: harness_rev mismatch")
                prof_meta = meta.get("profile")
                if not isinstance(prof_meta, dict):
                    errors.append(f"{ctx}/summary.json: missing meta.profile")
                else:
                    if prof_meta.get("name") != profile:
                        errors.append(f"{ctx}/summary.json: profile name mismatch")
                    if prof_meta.get("restart") is not expect_restart:
                        errors.append(f"{ctx}/summary.json: profile restart flag mismatch")
            mets = sj.get("metrics")
            if not isinstance(mets, dict) or not mets:
                errors.append(f"{ctx}/summary.json: missing metrics map")
            else:
                for req_metric in ("run.core.hwm", "settle.core.rss_median"):
                    if req_metric not in mets:
                        errors.append(f"{ctx}/summary.json: missing metric {req_metric}")
        elif sj is not None:
            errors.append(f"{ctx}/summary.json: root must be a JSON object")

    if not (out_dir / smd_rel).is_file():
        errors.append(f"{ctx}: missing summary.md")
    else:
        whitelisted.append(smd_rel)
        smd_text = (out_dir / smd_rel).read_text(encoding="utf-8", errors="replace").strip()
        if not smd_text or "# Workload baseline:" not in smd_text or short not in smd_text:
            errors.append(f"{ctx}/summary.md: missing expected baseline header or commit label")


def _write_private_diag(out_dir: Path, report_text: str, summary_text: str) -> None:
    diag_dir = out_dir / ".private-diag"
    diag_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(diag_dir, 0o700)
    for name, content in (("report.md", report_text), ("settled-summary.json", summary_text)):
        p = diag_dir / name
        p.write_text(content, encoding="utf-8")
        os.chmod(p, 0o600)


def cmd_summarize(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    publish_dir = Path(args.publish_dir)
    if publish_dir.exists():
        print("error: publish_dir already exists; refusing to overwrite", file=sys.stderr)
        return 2

    errors: list[str] = []
    privacy_errors: list[str] = []
    whitelisted: list[Path] = []

    base_short = args.base_sha[:7]
    target_short = args.target_sha[:7]
    commit_pairs = (
        [(base_short, args.base_sha)]
        if base_short == target_short
        else [(base_short, args.base_sha), (target_short, args.target_sha)]
    )
    shorts = [s for s, _ in commit_pairs]

    settle_s = float(args.settle_s)
    if not math.isfinite(settle_s) or settle_s <= 0.0:
        errors.append("settle_s must be finite and > 0")
        settle_s = 0.0
    if int(args.standard_repeats) < 1:
        errors.append("standard_repeats must be >= 1")
    if int(args.fanout_repeats) < 0:
        errors.append("fanout_repeats must be >= 0")

    min_duration_s = settle_s * 0.8 if settle_s > 0 else 0.0
    min_samples = max(2, int(settle_s * 2)) if settle_s > 0 else 0

    machine_path = out_dir / "machine.txt"
    elf_path = out_dir / "elf-sizes.txt"
    if not machine_path.is_file():
        errors.append("missing machine.txt")
    else:
        whitelisted.append(Path("machine.txt"))
        validate_machine_txt(machine_path, args, settle_s, errors)
    if not elf_path.is_file():
        errors.append("missing elf-sizes.txt")
    else:
        whitelisted.append(Path("elf-sizes.txt"))
        validate_elf_sizes_txt(elf_path, shorts, errors)

    summary: dict[str, Any] = {
        "base_sha": args.base_sha,
        "target_sha": args.target_sha,
        "harness_sha": args.harness_sha,
        "settle_s": settle_s,
        "profiles": {},
        "heaptrack": None,
        "complete": False,
        "validation_errors": [],
    }

    expected_profiles = [
        ("standard", int(args.standard_repeats), True),
        ("fanout", int(args.fanout_repeats), False),
    ]

    for profile, expected_n, expect_restart in expected_profiles:
        if expected_n <= 0:
            continue
        pdir = out_dir / profile
        if not pdir.is_dir():
            errors.append(f"{profile}: missing profile directory")
            continue
        summary["profiles"][profile] = {}
        if len(shorts) == 2:
            cmp_rel = Path(profile) / f"compare-{base_short}-{target_short}.md"
            cmp_path = out_dir / cmp_rel
            if cmp_path.is_file():
                whitelisted.append(cmp_rel)
                cmp_text = cmp_path.read_text(encoding="utf-8", errors="replace").strip()
                if not cmp_text or base_short not in cmp_text or target_short not in cmp_text:
                    errors.append(f"{profile}: comparison file lacks expected commit labels")
            else:
                errors.append(f"{profile}: missing comparison file {cmp_rel}")

        for short, full_sha in commit_pairs:
            cdir = pdir / short
            if not cdir.is_dir():
                errors.append(f"{profile}/{short}: missing commit results directory")
                continue
            validate_commit_summary_files(
                out_dir,
                profile,
                short,
                full_sha,
                args.harness_sha,
                expected_n,
                expect_restart,
                errors,
                whitelisted,
            )

            expected_run_files = {f"run-{r}.json" for r in range(1, expected_n + 1)}
            actual_run_files = {p.name for p in cdir.glob("run-*.json") if p.is_file()}
            extra_run_files = sorted(actual_run_files - expected_run_files)
            if extra_run_files:
                errors.append(f"{profile}/{short}: unexpected extra repeat files present")

            hwm: list[float] = []
            rss_med: list[float] = []
            rss_min: list[float] = []
            rss_max: list[float] = []
            rss_start: list[float] = []
            rss_end: list[float] = []
            anon_med: list[float] = []
            file_med: list[float] = []
            settle_dur: list[float] = []
            settle_samples: list[float] = []
            cat_rss: dict[str, list[float]] = {}
            cat_anon: dict[str, list[float]] = {}
            top_sample: list[dict[str, Any]] = []
            contended: list[str] = []
            conditions: list[str] = []
            interval_ms = 0

            for rep in range(1, expected_n + 1):
                rel = Path(profile) / short / f"run-{rep}.json"
                rp = out_dir / rel
                ctx = f"{profile}/{short}/run-{rep}"
                if not rp.is_file():
                    errors.append(f"{ctx}: missing repeat file")
                    continue
                whitelisted.append(rel)
                try:
                    d = load_json_strict(rp)
                except Exception:
                    errors.append(f"{ctx}: invalid JSON")
                    continue
                if not isinstance(d, dict):
                    errors.append(f"{ctx}: invalid JSON root")
                    continue
                if d.get("repeat") != rep:
                    errors.append(f"{ctx}: repeat field mismatch")
                run_errs = d.get("errors")
                if not isinstance(run_errs, list):
                    errors.append(f"{ctx}: invalid errors field")
                elif run_errs:
                    errors.append(f"{ctx}: run recorded {len(run_errs)} error(s)")

                raw_phases = d.get("phases")
                if not isinstance(raw_phases, list):
                    errors.append(f"{ctx}: missing phases list")
                    raw_phases = []
                phases = {
                    ph["name"]: ph for ph in raw_phases if isinstance(ph, dict) and isinstance(ph.get("name"), str)
                }
                run_core = phases.get("run", {}).get("resources", {}).get("procs", {}).get("core")
                if not isinstance(run_core, dict):
                    errors.append(f"{ctx}: missing run.core.hwm")
                else:
                    hv = strict_float(run_core, "hwm_mib", ctx, errors, non_negative=True)
                    if hv is not None:
                        hwm.append(hv)

                for ph in raw_phases:
                    if isinstance(ph, dict) and ph.get("contended") and ph.get("name") != "run":
                        res_obj = ph.get("resources") if isinstance(ph.get("resources"), dict) else {}
                        fcpu = res_obj.get("foreign_cpu_mean")
                        if isinstance(fcpu, (int, float)) and not isinstance(fcpu, bool) and math.isfinite(fcpu):
                            contended.append(f"run-{rep}/{ph.get('name')} ({fcpu:.2f} cores)")
                        else:
                            errors.append(f"{ctx}: invalid numeric field foreign_cpu_mean")

                sc = d.get("settled_core")
                if not isinstance(sc, dict):
                    errors.append(f"{ctx}: missing settled_core")
                    continue

                if isinstance(sc.get("condition"), str):
                    conditions.append(sc["condition"])
                else:
                    errors.append(f"{ctx}: invalid condition field")

                iv = strict_int(sc, "sample_interval_ms", ctx, errors, non_negative=True)
                if iv is not None:
                    interval_ms = iv
                if sc.get("drain_deadline_hit") is not False:
                    errors.append(f"{ctx}: drain hit deadline before settling")
                if sc.get("drain_quiet_met") is not True:
                    errors.append(f"{ctx}: drain_quiet_met is not true")
                if sc.get("drain_heartbeat_seen") is not True:
                    errors.append(f"{ctx}: drain_heartbeat_seen is not true")
                qs = strict_int(sc, "drain_quiet_samples", ctx, errors, non_negative=True)
                if qs is not None and qs < 2:
                    errors.append(f"{ctx}: insufficient confirmed quiet drain samples")
                lr = strict_int(sc, "drain_log_resets", ctx, errors, non_negative=True)
                if lr is not None and lr != 0:
                    errors.append(f"{ctx}: log counter reset observed during drain")
                if sc.get("shutdown_graceful") is not True:
                    errors.append(f"{ctx}: core shutdown was not graceful")
                if sc.get("shutdown_forced") is not False:
                    errors.append(f"{ctx}: core shutdown required forced termination")

                if sc.get("core_exe_name") != "picket-core":
                    errors.append(f"{ctx}: settled core_exe_name is not picket-core")
                if sc.get("restarted") is not expect_restart:
                    errors.append(f"{ctx}: settled_core.restarted mismatch")
                if sc.get("pids_seen") != 1:
                    errors.append(f"{ctx}: settled window must contain exactly one PID")
                if sc.get("pid_matches_expected") is not True:
                    errors.append(f"{ctx}: settled PID verification failed")
                if expect_restart and sc.get("pid") == sc.get("initial_core_pid"):
                    errors.append(f"{ctx}: settled PID equals pre-restart core PID")
                if sc.get("core_start_clock_verified") is not True:
                    errors.append(f"{ctx}: profiled child start clock not verified")
                ws_run = strict_float(sc, "window_start_since_core_start_s", ctx, errors, non_negative=True)
                we_run = strict_float(sc, "window_end_since_core_start_s", ctx, errors, non_negative=True)
                if ws_run is not None and we_run is not None and not (ws_run < we_run):
                    errors.append(f"{ctx}: invalid settled window bounds")

                dur = strict_float(sc, "duration_s", ctx, errors, non_negative=True)
                nsamp = strict_int(sc, "samples", ctx, errors, non_negative=True)
                if dur is not None and dur < min_duration_s:
                    errors.append(f"{ctx}: settled window too short ({dur:.2f}s < {min_duration_s:.2f}s)")
                if nsamp is not None and nsamp < min_samples:
                    errors.append(f"{ctx}: too few settled samples ({nsamp} < {min_samples})")

                r_med = strict_float(sc, "rss_median_mib", ctx, errors, non_negative=True)
                r_min = strict_float(sc, "rss_min_mib", ctx, errors, non_negative=True)
                r_max = strict_float(sc, "rss_max_mib", ctx, errors, non_negative=True)
                r_start = strict_float(sc, "rss_start_mib", ctx, errors, non_negative=True)
                r_end = strict_float(sc, "rss_end_mib", ctx, errors, non_negative=True)
                a_med = strict_float(sc, "rss_anon_median_mib", ctx, errors, non_negative=True)
                f_med = strict_float(sc, "rss_file_median_mib", ctx, errors, non_negative=True)

                if None not in (dur, nsamp, r_med, r_min, r_max, r_start, r_end, a_med, f_med):
                    assert dur is not None and nsamp is not None
                    assert r_med is not None and r_min is not None and r_max is not None
                    assert r_start is not None and r_end is not None and a_med is not None and f_med is not None
                    settle_dur.append(dur)
                    settle_samples.append(float(nsamp))
                    rss_med.append(r_med)
                    rss_min.append(r_min)
                    rss_max.append(r_max)
                    rss_start.append(r_start)
                    rss_end.append(r_end)
                    anon_med.append(a_med)
                    file_med.append(f_med)

                sm = sc.get("smaps")
                if validate_smaps(sm, ctx, errors):
                    assert isinstance(sm, dict)
                    for cname, ct in sm["categories"].items():
                        cat_rss.setdefault(cname, []).append(ct["rss_kib"] / 1024.0)
                        cat_anon.setdefault(cname, []).append(ct["anonymous_kib"] / 1024.0)
                    if not top_sample and isinstance(sm.get("top_mappings"), list):
                        top_sample = sm["top_mappings"][:12]

            if len(rss_med) != expected_n:
                errors.append(f"{profile}/{short}: incomplete valid settled repeat count ({len(rss_med)}/{expected_n})")

            summary["profiles"][profile][short] = {
                "expected_runs": expected_n,
                "valid_settled_runs": len(rss_med),
                "conditions": sorted(set(conditions)),
                "sample_interval_ms": interval_ms,
                "duration_s": med_range(settle_dur),
                "samples": med_range(settle_samples),
                "run_core_hwm_mib": med_range(hwm),
                "settle_rss_median_mib": med_range(rss_med),
                "settle_rss_min_mib": med_range(rss_min),
                "settle_rss_max_mib": med_range(rss_max),
                "settle_rss_start_mib": med_range(rss_start),
                "settle_rss_end_mib": med_range(rss_end),
                "settle_anon_median_mib": med_range(anon_med),
                "settle_file_median_mib": med_range(file_med),
                "smaps_rss_mib": {k: med_range(v) for k, v in sorted(cat_rss.items())},
                "smaps_anon_mib": {k: med_range(v) for k, v in sorted(cat_anon.items())},
                "contended": contended,
                "sample_top_mappings": top_sample,
            }

    # Validate heaptrack attribution status, explicit pipeline status, summary markers, and massif alignment.
    ht_requested = args.heaptrack_requested == 1
    ht_status_rel = Path("heaptrack/status.json")
    ht_status_path = out_dir / ht_status_rel
    ht_info: dict[str, Any] = {
        "requested": ht_requested,
        "collected": False,
        "verified_restarted_run": False,
        "pipeline_verified": False,
        "summary_present": False,
        "massif_present": False,
        "massif_alignment": None,
        "reason": "not requested" if not ht_requested else "missing heaptrack/status.json",
    }
    if ht_status_path.is_file():
        whitelisted.append(ht_status_rel)
        try:
            loaded = load_json_strict(ht_status_path)
            if isinstance(loaded, dict):
                ht_info.update(loaded)
            else:
                errors.append("heaptrack/status.json: root must be a JSON object")
        except Exception:
            errors.append("heaptrack/status.json: invalid JSON")
    elif ht_requested:
        errors.append("heaptrack: requested but heaptrack/status.json is missing")

    ht_sum_rel = Path("heaptrack/restarted-core-summary.txt")
    ht_mas_rel = Path("heaptrack/restarted-core-massif.txt")
    ht_info["summary_present"] = (out_dir / ht_sum_rel).is_file()
    ht_info["massif_present"] = (out_dir / ht_mas_rel).is_file()
    ht_summary_valid = False
    if ht_info["summary_present"]:
        whitelisted.append(ht_sum_rel)
        sum_text = (out_dir / ht_sum_rel).read_text(encoding="utf-8", errors="replace")
        ht_summary_valid = bool(sum_text.strip()) and any(m in sum_text for m in SUMMARY_MARKERS)
    if ht_info["massif_present"]:
        whitelisted.append(ht_mas_rel)
        try:
            massif_text = (out_dir / ht_mas_rel).read_text(encoding="utf-8", errors="replace")
            ht_info["massif_alignment"] = parse_massif_timeline(
                massif_text,
                ht_info.get("window_start_since_core_start_s"),
                ht_info.get("window_end_since_core_start_s"),
            )
        except (OSError, ValueError, TypeError, OverflowError):
            errors.append(f"{ht_mas_rel}: invalid Massif timeline")

    if ht_requested:
        if ht_info.get("target_sha") != args.target_sha:
            errors.append("heaptrack/status.json: target_sha mismatch")
        if ht_info.get("profile") != "standard":
            errors.append("heaptrack/status.json: profile must be standard")
        ht_settle = strict_float(ht_info, "settle_s", "heaptrack/status.json", errors, non_negative=True)
        if ht_settle is not None and abs(ht_settle - settle_s) > 1e-6:
            errors.append("heaptrack/status.json: settle_s mismatch")
        if not ht_info.get("collected"):
            errors.append("heaptrack/status.json: profile not collected")
        if not ht_info.get("verified_restarted_run"):
            errors.append("heaptrack: restarted core process run was not verified")
        if ht_info.get("core_exe_name") != "picket-core":
            errors.append("heaptrack: verified core_exe_name is not picket-core")
        if ht_info.get("core_start_clock_verified") is not True:
            errors.append("heaptrack: profiled child start clock not verified")
        if ht_info.get("shutdown_graceful") is not True:
            errors.append("heaptrack: profiled core shutdown was not graceful")
        if ht_info.get("shutdown_forced") is not False:
            errors.append("heaptrack: profiled core shutdown required forced termination")
        ht_lr = strict_int(ht_info, "drain_log_resets", "heaptrack/status.json", errors, non_negative=True)
        if ht_lr is not None and ht_lr != 0:
            errors.append("heaptrack: log counter reset observed during profiled drain")
        if ht_info.get("pipeline_verified") is not True:
            errors.append("heaptrack: recording/interpretation/compression pipeline not verified")
        if ht_info.get("raw_archive_verified") is not True:
            errors.append("heaptrack: raw archive integrity not verified")
        for rc_key in (
            "raw_decompress_exit_code",
            "interpret_exit_code",
            "compress_exit_code",
            "print_exit_code",
        ):
            rc_val = strict_int(ht_info, rc_key, "heaptrack/status.json", errors, non_negative=True)
            if rc_val is not None and rc_val != 0:
                errors.append(f"heaptrack: stage {rc_key} non-zero")
        if ht_info.get("archive_verified") is not True:
            errors.append("heaptrack: compressed archive integrity not verified")

        ws = strict_float(ht_info, "window_start_since_core_start_s", "heaptrack/status.json", errors, non_negative=True)
        we = strict_float(ht_info, "window_end_since_core_start_s", "heaptrack/status.json", errors, non_negative=True)
        if ws is not None and we is not None and not (ws < we):
            errors.append("heaptrack: invalid settled window bounds relative to core start")
        if not ht_info["summary_present"]:
            errors.append("heaptrack: missing sanitized restarted-core-summary.txt")
        elif not ht_summary_valid:
            errors.append("heaptrack: restarted-core-summary.txt lacks expected readable summary markers")
        if not ht_info["massif_present"]:
            errors.append("heaptrack: missing sanitized restarted-core-massif.txt")
        else:
            ma = ht_info.get("massif_alignment")
            if isinstance(ma, dict):
                if ma.get("snapshots", 0) == 0:
                    errors.append("heaptrack: massif timeline has zero snapshots")
                if ma.get("time_unit_supported") is not True:
                    errors.append("heaptrack: massif timeline uses unsupported non-time unit")
                if ma.get("in_window_snapshots", 0) < 1:
                    errors.append("heaptrack: massif timeline has no snapshots inside settled window")
                if ma.get("covers_window_start") is not True:
                    errors.append("heaptrack: massif timeline begins after settled window start")
                if ma.get("covers_window_end") is not True:
                    errors.append("heaptrack: massif timeline ends before settled window end")

    summary["heaptrack"] = ht_info

    lines = ["# Post-restart Core Memory Measurement (#158)\n"]
    lines.append(
        f"- **Base commit**: `{args.base_sha}`\n"
        f"- **Target commit**: `{args.target_sha}`\n"
        f"- **Harness commit**: `{args.harness_sha}`\n"
    )
    if machine_path.is_file():
        lines.append("## Environment\n\n```text\n" + machine_path.read_text(encoding="utf-8").strip() + "\n```\n")
    if elf_path.is_file():
        lines.append("## ELF sizes (`picket-core`)\n\n```text\n" + elf_path.read_text(encoding="utf-8").strip() + "\n```\n")

    for profile, entry_map in summary["profiles"].items():
        lines.append(f"## Profile: `{profile}`\n")
        for short, entry in entry_map.items():
            lines.append(
                f"### Commit `{short}` ({entry['valid_settled_runs']}/{entry['expected_runs']} valid settled runs)\n"
            )
            conds = "; ".join(entry["conditions"]) if entry["conditions"] else "none"
            lines.append(
                f"- Settle condition(s): {conds} (interval {entry['sample_interval_ms']} ms, "
                f"duration {fmt_mr(entry['duration_s'])} s, samples {fmt_mr(entry['samples'])})"
            )
            lines.append(
                f"- Contended phases: {', '.join(entry['contended']) if entry['contended'] else 'none'}\n"
            )
            lines.append("| metric | median [min–max] (MiB) |")
            lines.append("|---|---:|")
            phase = "post-restart" if profile == "standard" else "no-restart control"
            lines.append(f"| `run.core.hwm` ({phase} `VmHWM`) | {fmt_mr(entry['run_core_hwm_mib'])} |")
            lines.append(f"| `settle.core.rss_median` | {fmt_mr(entry['settle_rss_median_mib'])} |")
            lines.append(
                f"| `settle.core.rss_start` → `rss_end` | "
                f"{fmt_mr(entry['settle_rss_start_mib'])} → {fmt_mr(entry['settle_rss_end_mib'])} |"
            )
            lines.append(f"| `settle.core.rss_anon_median` | {fmt_mr(entry['settle_anon_median_mib'])} |")
            lines.append(f"| `settle.core.rss_file_median` | {fmt_mr(entry['settle_file_median_mib'])} |\n")
            if entry["smaps_rss_mib"]:
                lines.append(
                    "| `/proc/<pid>/smaps` category | RSS median [min–max] (MiB) | "
                    "Anonymous median [min–max] (MiB) |"
                )
                lines.append("|---|---:|---:|")
                for cname in sorted(entry["smaps_rss_mib"].keys()):
                    lines.append(
                        f"| `{cname}` | {fmt_mr(entry['smaps_rss_mib'][cname])} | "
                        f"{fmt_mr(entry['smaps_anon_mib'][cname])} |"
                    )
                lines.append("")

    lines.append("## Heaptrack allocation attribution\n")
    if (
        ht_info.get("collected")
        and ht_info.get("verified_restarted_run")
        and ht_info.get("pipeline_verified")
        and ht_info["summary_present"]
    ):
        lines.append(
            f"- **Status**: collected and verified for restarted `{ht_info.get('core_exe_name')}` "
            f"(settled window {ht_info.get('window_start_since_core_start_s')}–"
            f"{ht_info.get('window_end_since_core_start_s')} s since core start)."
        )
        ma = ht_info.get("massif_alignment")
        if isinstance(ma, dict):
            lines.append(
                f"- **Massif trace**: {ma['snapshots']} snapshots (unit `{ma['time_unit']}`, "
                f"span {ma['trace_start_s']}–{ma['trace_end_s']} s, "
                f"covers_window_start={ma['covers_window_start']}, "
                f"covers_window_end={ma['covers_window_end']}), "
                f"peak heap {ma['peak_heap_mib']:.2f} MiB, end heap {ma['end_heap_mib']:.2f} MiB, "
                f"in-settled-window snapshots: {ma['in_window_snapshots']} "
                f"({fmt_mr(ma['in_window_heap_mib'])} MiB).\n"
            )
    else:
        lines.append(
            f"- **Status**: NOT COLLECTED / NOT USABLE AS EVIDENCE "
            f"(requested={ht_info['requested']}, collected={ht_info.get('collected')}, "
            f"verified_restarted_run={ht_info.get('verified_restarted_run')}, "
            f"pipeline_verified={ht_info.get('pipeline_verified')}, "
            f"reason={ht_info.get('reason')}).\n"
        )

    # Stage allowlisted files into a private (0700) sibling directory and atomically rename ONLY
    # after every validation and privacy check succeeds.
    publish_dir.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(tempfile.mkdtemp(prefix=".publish-staging-", dir=str(publish_dir.parent)))
    os.chmod(staging_dir, 0o700)
    published = False

    def _abort_handler(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"interrupted by signal {signum}")

    prev_int = signal.signal(signal.SIGINT, _abort_handler)
    prev_term = signal.signal(signal.SIGTERM, _abort_handler)

    try:
        for rel in whitelisted:
            src = out_dir / rel
            dst = staging_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            text = dst.read_text(encoding="utf-8", errors="replace")
            privacy_errors.extend(check_privacy_text(text, str(rel)))

        if args.fail_before_publish:
            raise RuntimeError("simulated interruption before atomic publish")

        all_errors = errors + privacy_errors
        if all_errors:
            lines.insert(1, "> **INCOMPLETE / VALIDATION FAILED**: Do not treat this run as complete evidence.\n")
            lines.append("## Validation errors\n")
            for err in all_errors:
                lines.append(f"- {err}")
            lines.append("")

        summary["validation_errors"] = all_errors
        summary["complete"] = len(all_errors) == 0

        report_text = "\n".join(lines) + "\n"
        summary_text = json.dumps(summary, indent=2) + "\n"

        gen_privacy = check_privacy_text(report_text, "report.md") + check_privacy_text(
            summary_text, "settled-summary.json"
        )
        if gen_privacy:
            privacy_errors.extend(gen_privacy)
            all_errors = errors + privacy_errors
            summary["validation_errors"] = all_errors
            summary["complete"] = False
            summary_text = json.dumps(summary, indent=2) + "\n"

        if privacy_errors:
            _write_private_diag(out_dir, report_text, summary_text)
            print("error: privacy validation failed; refusing to publish", file=sys.stderr)
            for e in privacy_errors:
                print(f"  - {e}", file=sys.stderr)
            return 2

        if errors:
            _write_private_diag(out_dir, report_text, summary_text)
            print(f"validation failed with {len(errors)} error(s); refusing to publish", file=sys.stderr)
            for e in errors:
                print(f"  - {e}", file=sys.stderr)
            return 1

        (out_dir / "report.md").write_text(report_text, encoding="utf-8")
        (out_dir / "settled-summary.json").write_text(summary_text, encoding="utf-8")
        (staging_dir / "report.md").write_text(report_text, encoding="utf-8")
        (staging_dir / "settled-summary.json").write_text(summary_text, encoding="utf-8")
        os.chmod(staging_dir, 0o755)
        os.replace(staging_dir, publish_dir)
        published = True
        print(f"validation OK: atomically published {len(whitelisted) + 2} clean files to {publish_dir.name}")
        return 0
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
        if not published and staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate, sanitize, and publish #158 memory results")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ht = sub.add_parser("sanitize-heaptrack")
    p_ht.add_argument("--in", dest="input", required=True)
    p_ht.add_argument("--out", dest="output", required=True)
    p_ht.add_argument("--kind", choices=("summary", "massif"), required=True)
    p_ht.add_argument("--scratch-root", default=None)
    p_ht.add_argument("--repo-root", default=None)

    p_fin = sub.add_parser("finalize-heaptrack")
    p_fin.add_argument("--ht-work", required=True)
    p_fin.add_argument("--ht-dir", required=True)
    p_fin.add_argument("--target-sha", required=True)
    p_fin.add_argument("--settle-s", type=float, required=True)
    p_fin.add_argument("--scratch-root", default=None)
    p_fin.add_argument("--repo-root", default=None)
    p_fin.add_argument("--workload-ok", type=int, choices=(0, 1), required=True)
    p_fin.add_argument("--interpret-bin", default=None)
    p_fin.add_argument("--print-bin", default=None)
    p_fin.add_argument("--compressor", choices=("auto", "zstd", "gzip"), default="auto")

    p_sum = sub.add_parser("summarize")
    p_sum.add_argument("--out-dir", required=True)
    p_sum.add_argument("--publish-dir", required=True)
    p_sum.add_argument("--base-sha", required=True)
    p_sum.add_argument("--target-sha", required=True)
    p_sum.add_argument("--harness-sha", required=True)
    p_sum.add_argument("--standard-repeats", type=int, required=True)
    p_sum.add_argument("--fanout-repeats", type=int, required=True)
    p_sum.add_argument("--settle-s", type=float, required=True)
    p_sum.add_argument("--heaptrack-requested", type=int, choices=(0, 1), required=True)
    p_sum.add_argument("--fail-before-publish", action="store_true", help=argparse.SUPPRESS)

    args = parser.parse_args()
    if args.cmd == "sanitize-heaptrack":
        return cmd_sanitize_heaptrack(args)
    if args.cmd == "finalize-heaptrack":
        return cmd_finalize_heaptrack(args)
    return cmd_summarize(args)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        raise SystemExit(130)
    except Exception as exc:
        # Never emit uncaught tracebacks that could echo raw private input strings or host paths.
        print(f"error: internal failure ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1)
