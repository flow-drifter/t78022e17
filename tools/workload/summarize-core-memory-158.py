#!/usr/bin/env python3
"""Validator, heaptrack FIFO supervisor & pipeline finalizer, massif aligner, and schema-only publisher for #158.

Validates completeness, schema-selected environment/cgroup limits, artifact hashes, per-repeat
provenance binding (binaries, harness, ordered inputs, seed, profile), finite non-null required
metrics, confirmed drain outcome, restarted-core executable/PID/verified child clock, graceful
shutdown, usable fixed settled window, /proc/<pid>/smaps integrity, explicit heaptrack raw
recorder/compressor/interpreter/re-compressor/print outcomes (lowercase `x` binary identity and
SHA-256 digest, clean diagnostics, genuine allocations, settled-window Massif coverage, and full
binding to the standard ABBA campaign), and privacy cleanliness.

Emits ONLY schema-approved, recomputed public artifacts (JSON, Markdown, machine/ELF/hash tables,
sanitized heaptrack outputs) into a private sibling staging dir (mode 0700) and atomically renames
it into place ONLY when all validation and privacy checks succeed. No raw upstream files or
unrecognized fields are ever copied into published outputs or failure diagnostics.
"""

from __future__ import annotations

import argparse
import hashlib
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
import time
from pathlib import Path
from typing import Any

# Named structural rules so diagnostics never print matched private text and source contains no
# private metadata, usernames, model names, or internal identifiers.
# Any URI/URL scheme is forbidden in published artifacts rather than relying on a narrow URL denylist.
FORBIDDEN_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("home-unix-path", re.compile(r"/home/[^/\s\"']+", re.IGNORECASE)),
    ("home-macos-path", re.compile(r"/Users/[^/\s\"']+", re.IGNORECASE)),
    ("root-home-path", re.compile(r"/root/[^\s\"']+", re.IGNORECASE)),
    ("var-tmp-path", re.compile(r"/var/tmp/[^\s\"']*", re.IGNORECASE)),
    ("campaign-tmp-path", re.compile(r"/tmp/(?:core-mem-158|p158|pwl-)[^\s\"']*", re.IGNORECASE)),
    ("worktree-path", re.compile(r"worktrees?", re.IGNORECASE)),
    ("runner-work-path", re.compile(r"runner/work/", re.IGNORECASE)),
    ("dot-cache-path", re.compile(r"/\.cache/[^\s\"']+", re.IGNORECASE)),
    ("any-uri", re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s\"'<>]+", re.IGNORECASE)),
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
        "private-session-id",
        re.compile(
            r"""["']?\b(?:conversation|thread|session|project|workspace|environment)(?:[_-]?id)\b["']?\s*[:=]\s*["']?[a-z0-9_-]{8,}""",
            re.IGNORECASE,
        ),
    ),
]

SMAPS_CATEGORIES = {
    "heap",
    "stack",
    "other",
    "anon_rw",
    "data_files",
    "binary_text",
    "binary_data",
    "binary_rodata",
    "shared_lib_text",
    "shared_lib_data",
    "shared_lib_rodata",
}

ALLOWED_PHASES = {
    "control",
    "import",
    "warmup",
    "steady",
    "tls",
    "churn",
    "restart",
    "saturate",
    "drain",
    "settle",
    "run",
}

MACHINE_ALLOWED_KEYS = (
    "utc",
    "base_ref",
    "base_sha",
    "target_ref",
    "target_sha",
    "harness_sha",
    "arch",
    "kernel",
    "cpus",
    "cpu_model",
    "mem_total_kib",
    "cgroup_cpu_max",
    "cgroup_memory_max",
    "loadavg_start",
    "loadavg_end",
    "rustc",
    "settle_s",
    "standard_repeats",
    "fanout_repeats",
    "run_heaptrack",
)
MACHINE_ALLOWED_SET = set(MACHINE_ALLOWED_KEYS)

HT_STATUS_ALLOWED_KEYS = (
    "requested",
    "collected",
    "verified_restarted_run",
    "pipeline_verified",
    "raw_core_exit_code",
    "raw_compressor_exit_code",
    "raw_compressor_stderr_clean",
    "raw_archive_verified",
    "raw_decompress_exit_code",
    "raw_exe_basename",
    "raw_exe_sha256",
    "interpret_exit_code",
    "interpret_stderr_clean",
    "trace_executable",
    "trace_positive_alloc_infos",
    "trace_alloc_events",
    "trace_clock_events",
    "compress_exit_code",
    "archive_verified",
    "print_exit_code",
    "print_stderr_clean",
    "target_sha",
    "core_sha256",
    "edge_sha256",
    "harness",
    "harness_rev",
    "generator",
    "seed",
    "inputs",
    "mix",
    "profile",
    "profile_params",
    "machine",
    "settle_s",
    "sample_interval_ms",
    "core_exe_name",
    "core_pid",
    "launcher_pid",
    "core_start_clock_verified",
    "window_start_since_core_start_s",
    "window_end_since_core_start_s",
    "drain_quiet_samples",
    "drain_scrape_failures",
    "drain_log_resets",
    "shutdown_graceful",
    "shutdown_forced",
    "shutdown_exit_code",
    "reason",
)

HT_FAILURE_ALLOWED_KEYS = (
    "requested",
    "collected",
    "verified_restarted_run",
    "pipeline_verified",
    "raw_core_exit_code",
    "raw_compressor_exit_code",
    "raw_compressor_stderr_clean",
    "raw_archive_verified",
    "raw_decompress_exit_code",
    "interpret_exit_code",
    "interpret_stderr_clean",
    "compress_exit_code",
    "archive_verified",
    "print_exit_code",
    "print_stderr_clean",
    "profile",
    "settle_s",
    "reason",
)

HT_FAILURE_REASONS = {
    "invalid settle_s",
    "profiled core binary SHA-256 mismatch",
    "heaptrack workload run failed or tools missing",
    "raw recorder core or compressor exited non-zero or logged errors",
    "raw compressor did not finish at recorder EOF",
    "restarted core profile run count or run-1.json check failed",
    "invalid heaptrack workload run-1.json",
    "invalid heaptrack workload run-1.json structure",
    "heaptrack run repeat index mismatch",
    "heaptrack run commit SHA mismatch",
    "heaptrack run harness_rev mismatch",
    "heaptrack run edge binary SHA-256 mismatch",
    "heaptrack run profile mismatch",
    "heaptrack run invalid provenance metadata",
    "heaptrack run missing provenance meta",
    "missing settled_core or errors in heaptrack run",
    "restarted core process/drain/clock/shutdown verification failed",
    "missing or ambiguous raw heaptrack trace file",
    "zstd unavailable to verify raw heaptrack archive",
    "raw zstd heaptrack archive integrity check failed",
    "gzip unavailable to verify raw heaptrack archive",
    "raw gzip heaptrack archive integrity check failed",
    "unsupported raw heaptrack archive format",
    "raw heaptrack decompression failed or produced empty trace",
    "malformed raw heaptrack x record",
    "malformed raw heaptrack x length",
    "raw heaptrack x length mismatch",
    "unreadable raw uncompressed trace",
    "raw heaptrack trace missing lowercase x executable record",
    "raw lowercase x executable is not picket-core",
    "raw lowercase x executable path does not match target core binary",
    "raw lowercase x executable path cannot be resolved",
    "raw lowercase x executable missing on disk for digest check",
    "raw lowercase x executable SHA-256 does not match target core binary",
    "heaptrack_interpret binary not found",
    "heaptrack_interpret exited non-zero or logged parse/diagnostic errors",
    "unreadable interpreted trace",
    "interpreted trace is missing or empty",
    "malformed heaptrack version header",
    "malformed heaptrack allocation info record",
    "malformed heaptrack allocation info hex fields",
    "malformed heaptrack allocation event",
    "malformed heaptrack allocation event index",
    "malformed heaptrack clock record",
    "interpreted trace lacks valid version record",
    "interpreted trace X command does not match expected target",
    "interpreted trace recorded zero genuine allocations",
    "interpreted trace lacks clock timestamp records",
    "compressor binary not found for interpreted trace",
    "heaptrack archive compression failed",
    "compressed heaptrack archive integrity check failed",
    "heaptrack_print binary not found",
    "heaptrack_print failed or reported archive diagnostics",
    "sanitization or typed parse check failed on heaptrack outputs",
    "invalid Massif timeline after heaptrack_print",
    "massif timeline failed executable, non-zero heap, or settled-window coverage checks",
    "heaptrack finalization failed",
}

PROFILE_BIND_KEYS = (
    "name",
    "hot_rules",
    "cold_rules",
    "allow_rules",
    "popular_names",
    "churn_changes",
    "churn_rules",
    "clients",
    "rate_qps",
    "warmup_s",
    "steady_s",
    "restart",
    "saturate_s",
    "saturate_concurrency",
    "upstream_ttl",
    "drain_quiet_s",
    "drain_max_s",
    "edges",
    "control_s",
    "tls_s",
    "tls_clients",
    "tls_rate_qps",
    "tls_reconnect_every",
)

MIN_CPUS = 2
MIN_MEM_MIB = 4096
MIN_MEM_KIB = MIN_MEM_MIB * 1024
MIN_CGROUP_CPU_CORES = 2.0
MIN_CGROUP_MEM_BYTES = MIN_MEM_MIB * 1024 * 1024

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_PREFIX_RE = re.compile(r"^[0-9a-f]{7,40}$")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._/@:+-]+$")
SAFE_TEXT_RE = re.compile(r"^[A-Za-z0-9 ._/@:+(),\[\]-]+$")
SAFE_DIAG_RE = re.compile(r"^[A-Za-z0-9 ._/:<>()+,\[\]-]+$")
LOADAVG_RE = re.compile(r"^\d+(?:\.\d+)?\s+\d+(?:\.\d+)?\s+\d+(?:\.\d+)?(?:\s+\d+/\d+\s+\d+)?$")
STDERR_DIAG_ERROR_RE = re.compile(
    r"error|fail|corrupt|truncat|unexpected|premature|cannot|could\s+not|invalid|unknown|parse|abort|fatal|warning\s*:|broken\s+pipe|no\s+space",
    re.IGNORECASE,
)
# Ubuntu heaptrack 1.5 heaptrack_interpret emits only these 4 stats lines to stderr on clean runs.
INTERP_STDERR_ALLOWED_RE = re.compile(
    r"^(?:heaptrack stats:|(?:leaked |temporary )?allocations:\s+\d+)$"
)
INTERP_ALLOCS_RE = re.compile(r"^allocations:\s+(\d+)$")
SUMMARY_RUNTIME_RE = re.compile(r"total\s+runtime\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*s", re.IGNORECASE)
SUMMARY_CALLS_RE = re.compile(r"calls\s+to\s+allocation\s+functions\s*:\s*([0-9]+)", re.IGNORECASE)
SUMMARY_TEMP_RE = re.compile(r"temporary\s+memory\s+allocations\s*:\s*([0-9]+)", re.IGNORECASE)
SUMMARY_PEAK_RE = re.compile(
    r"peak\s+heap\s+memory\s+consumption\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGTP]?i?B|[KMGTP])",
    re.IGNORECASE,
)
SUMMARY_PEAK_RSS_RE = re.compile(
    r"peak\s+RSS[^:]*:\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGTP]?i?B|[KMGTP])",
    re.IGNORECASE,
)
SUMMARY_LEAKED_RE = re.compile(
    r"total\s+memory\s+leaked\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGTP]?i?B|[KMGTP])",
    re.IGNORECASE,
)
CANONICAL_SIZE_UNITS = {
    "b": "B",
    "k": "K",
    "m": "M",
    "g": "G",
    "t": "T",
    "p": "P",
    "kb": "KB",
    "mb": "MB",
    "gb": "GB",
    "tb": "TB",
    "pb": "PB",
    "kib": "KiB",
    "mib": "MiB",
    "gib": "GiB",
    "tib": "TiB",
    "pib": "PiB",
}
SAFE_MAPPING_NAME_RE = re.compile(
    r"^(?:<core-bin>|<work>/[A-Za-z0-9._/-]+|<file>/[A-Za-z0-9._-]+|/(?:usr|lib|lib64|etc|dev)/[A-Za-z0-9._/@:+-]+|\[[A-Za-z0-9:_-]+\]|anon_inode:[A-Za-z0-9:._-]+)(?: \(deleted\))?$"
)
SAFE_PERMS_RE = re.compile(r"^[r-][w-][x-][ps]$")
MASSIF_LINE_RE = re.compile(
    r"^(?:#-+|desc:\s+.*|cmd:\s+.*|time_unit:\s+[A-Za-z]+|snapshot=\d+|time=[0-9.eE+-]+|mem_(?:heap|heap_extra|stacks)_B=\d+|heap_tree=(?:empty|detailed|peak)|\s*n\d+:\s+\d+\s+.*)$"
)


def _reject_nonfinite(_token: str) -> Any:
    raise ValueError("non-finite JSON number")


def load_json_strict(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_nonfinite)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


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


def med_range(vals: list[float], *, decimals: int = 3) -> dict[str, Any] | None:
    if not vals:
        return None
    med = statistics.median(vals)
    lo = min(vals)
    hi = max(vals)
    if med > 0.0:
        spread: float | None = round((hi - lo) / med * 100.0, 2)
    elif hi == 0.0 and lo == 0.0:
        spread = 0.0
    else:
        spread = None
    return {
        "median": round(med, decimals),
        "min": round(lo, decimals),
        "max": round(hi, decimals),
        "spread_pct": spread,
        "values": [round(v, decimals) for v in vals],
    }


def fmt_mr(m: dict[str, Any] | None, *, decimals: int = 2) -> str:
    if not m:
        return "missing"
    return f"{m['median']:.{decimals}f} [{m['min']:.{decimals}f}–{m['max']:.{decimals}f}]"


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
    out = re.sub(r"(?:<scratch>|(?:/var)?/tmp(?:/[^\s:\"']*)?)/bins/[0-9a-f]+/picket-core", "<core-bin>", out)
    out = re.sub(r"(?:<scratch>|(?:/var)?/tmp(?:/[^\s:\"']*)?)/picket-core\b", "<core-bin>", out)
    out = re.sub(r"/home/[^/\s:\"']+", "<home>", out)
    out = re.sub(r"/Users/[^/\s:\"']+", "<home>", out)
    out = re.sub(r"/root(?=/|\b)", "<root>", out)
    out = re.sub(r"/var/tmp/[^\s:\"']+", "<var-tmp>", out)
    out = re.sub(r"/tmp/[^\s:\"']+", "<tmp>", out)
    return out


def stderr_is_clean(path: Path) -> bool:
    if not path.is_file():
        return True
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return True
    return STDERR_DIAG_ERROR_RE.search(text) is None


def check_interpret_stderr(path: Path) -> tuple[bool, int | None]:
    """Allowlist-validate heaptrack_interpret stderr; returns (clean, reported_allocations)."""
    if not path.is_file():
        return True, None
    reported_allocs: int | None = None
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if not INTERP_STDERR_ALLOWED_RE.match(line):
            return False, reported_allocs
        m = INTERP_ALLOCS_RE.match(line)
        if m:
            reported_allocs = int(m.group(1))
    if reported_allocs is not None and reported_allocs < 1:
        return False, reported_allocs
    return True, reported_allocs


def cmd_supervise_heaptrack(args: argparse.Namespace) -> int:
    """Concurrently supervise libheaptrack_preload.so target and raw compressor over a FIFO.

    Uses a non-blocking O_RDWR supervisor guard descriptor on the FIFO so:
    - If the compressor fails early (e.g. exit 73 before preload opens the FIFO), preload never
      hangs in open(O_WRONLY); the supervisor detects compressor exit immediately, closes the guard
      fd, terminates/reaps the target within a bounded grace window, records BOTH exit codes, and
      exits non-zero.
    - On healthy runs, once the target exits (e.g. on SIGTERM), the supervisor closes the guard fd
      so the compressor receives clean EOF after draining every byte, waits (bounded), reaps it,
      and records BOTH exit codes.
    """
    prof_dir = Path(args.prof_dir)
    prof_dir.mkdir(parents=True, exist_ok=True)
    fifo_path = prof_dir / "heaptrack.fifo"
    if fifo_path.exists():
        fifo_path.unlink()
    os.mkfifo(fifo_path, 0o600)

    comp_name = Path(args.raw_comp_bin).name
    raw_ext = "zst" if comp_name.startswith("zstd") else "gz"
    raw_out_path = prof_dir / f"picket-core-run-2.raw.{raw_ext}"
    comp_err_path = prof_dir / "raw-compressor.stderr"
    core_rc_path = prof_dir / "raw-core.rc"
    comp_rc_path = prof_dir / "raw-compressor.rc"
    eof_status = prof_dir / "raw-eof.ok"
    eof_status.write_text("0\n", encoding="ascii")

    core_args = list(args.core_args)
    if core_args and core_args[0] == "--":
        core_args = core_args[1:]

    dummy_rdwr: int | None = None
    comp_rd: int | None = None
    comp_proc: subprocess.Popen[bytes] | None = None
    core_proc: subprocess.Popen[bytes] | None = None
    core_rc: int | None = None
    comp_rc: int | None = None
    flushed = False
    sig_received = False

    def _forward_term(_signum: int, _frame: Any) -> None:
        nonlocal sig_received
        sig_received = True
        if core_proc is not None and core_proc.poll() is None:
            try:
                core_proc.terminate()
            except ProcessLookupError:
                pass

    prev_term = signal.signal(signal.SIGTERM, _forward_term)
    prev_int = signal.signal(signal.SIGINT, _forward_term)

    def _close_dummy() -> None:
        nonlocal dummy_rdwr
        if dummy_rdwr is not None:
            try:
                os.close(dummy_rdwr)
            except OSError:
                pass
            dummy_rdwr = None

    def _terminate_and_reap(proc: subprocess.Popen[bytes], grace_s: float = 5.0) -> int:
        rc = proc.poll()
        if rc is not None:
            return rc
        try:
            proc.terminate()
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + grace_s
        while time.monotonic() < deadline:
            rc = proc.poll()
            if rc is not None:
                return rc
            time.sleep(0.02)
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        return proc.wait()

    try:
        # Hold O_RDWR open so neither compressor open(O_RDONLY) nor preload open(O_WRONLY) blocks.
        dummy_rdwr = os.open(str(fifo_path), os.O_RDWR | os.O_NONBLOCK)
        comp_rd = os.open(str(fifo_path), os.O_RDONLY | os.O_NONBLOCK)
        os.set_blocking(comp_rd, True)

        with raw_out_path.open("wb") as outf, comp_err_path.open("wb") as errf:
            comp_proc = subprocess.Popen(
                [args.raw_comp_bin, "-c"],
                stdin=comp_rd,
                stdout=outf,
                stderr=errf,
                close_fds=True,
            )
        os.close(comp_rd)
        comp_rd = None

        # Brief check: if compressor already died immediately (e.g. exit 73 on startup), abort now.
        time.sleep(0.02)
        early_comp = comp_proc.poll()
        if early_comp is not None:
            comp_rc = early_comp
            core_rc = 125
            _close_dummy()
        else:
            env = dict(os.environ)
            existing_preload = env.get("LD_PRELOAD", "")
            env["LD_PRELOAD"] = (
                f"{args.preload_lib}:{existing_preload}" if existing_preload else args.preload_lib
            )
            env["DUMP_HEAPTRACK_OUTPUT"] = str(fifo_path)
            core_proc = subprocess.Popen(
                [args.real_core, *core_args],
                env=env,
                close_fds=True,
            )

            # Supervise BOTH core and compressor concurrently until one finishes.
            while True:
                c_rc = core_proc.poll()
                p_rc = comp_proc.poll()
                if p_rc is not None:
                    # Compressor exited early (e.g. exit 73): unblock/stop core within bounded time.
                    comp_rc = p_rc
                    _close_dummy()
                    core_rc = _terminate_and_reap(core_proc, grace_s=5.0)
                    break
                if c_rc is not None:
                    # Target exited: close supervisor write-end so compressor receives clean EOF.
                    core_rc = c_rc
                    _close_dummy()
                    deadline = time.monotonic() + float(args.comp_flush_timeout_s)
                    while time.monotonic() < deadline:
                        p_rc = comp_proc.poll()
                        if p_rc is not None:
                            comp_rc = p_rc
                            flushed = p_rc == 0
                            break
                        time.sleep(0.02)
                    if comp_rc is None:
                        comp_rc = _terminate_and_reap(comp_proc, grace_s=3.0)
                    break
                if sig_received and core_proc.poll() is None:
                    try:
                        core_proc.terminate()
                    except ProcessLookupError:
                        pass
                time.sleep(0.02)
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)
        if comp_rd is not None:
            try:
                os.close(comp_rd)
            except OSError:
                pass
        _close_dummy()
        if core_proc is not None and core_proc.poll() is None:
            core_rc = _terminate_and_reap(core_proc, grace_s=3.0)
        if comp_proc is not None and comp_proc.poll() is None:
            comp_rc = _terminate_and_reap(comp_proc, grace_s=3.0)
        try:
            if fifo_path.exists():
                fifo_path.unlink()
        except OSError:
            pass
        if core_rc is not None:
            core_rc_path.write_text(f"{core_rc}\n", encoding="utf-8")
        if comp_rc is not None:
            comp_rc_path.write_text(f"{comp_rc}\n", encoding="utf-8")

    if comp_rc is not None and comp_rc != 0:
        return comp_rc if comp_rc > 0 else 128 + abs(comp_rc)
    if core_rc is not None and core_rc != 0:
        return core_rc if core_rc > 0 else 128 + abs(core_rc)
    if not flushed:
        return 1
    eof_status.write_text("1\n", encoding="ascii")
    return 0


def _parse_size_match(match: re.Match[str] | None, *, require_positive: bool = False) -> tuple[float, str] | None:
    if not match:
        return None
    try:
        val = float(match.group(1))
    except ValueError:
        return None
    unit = CANONICAL_SIZE_UNITS.get(match.group(2).lower())
    if unit is None or not math.isfinite(val):
        return None
    if require_positive and val <= 0.0:
        return None
    if val < 0.0:
        return None
    return val, unit


def parse_heaptrack_summary_typed(text: str) -> tuple[dict[str, Any] | None, str | None]:
    """Parse strictly typed numeric metrics from heaptrack_print summary (never copying raw paths/lines)."""
    if not text.strip():
        return None, "heaptrack summary is empty"
    m_rt = SUMMARY_RUNTIME_RE.search(text)
    if not m_rt:
        return None, "heaptrack summary missing total runtime"
    try:
        rt_s = float(m_rt.group(1))
    except ValueError:
        return None, "heaptrack summary has invalid runtime"
    if not math.isfinite(rt_s) or rt_s <= 0.0:
        return None, "heaptrack summary has non-positive runtime"

    m_calls = SUMMARY_CALLS_RE.search(text)
    if not m_calls:
        return None, "heaptrack summary missing allocation call count"
    try:
        calls = int(m_calls.group(1))
    except ValueError:
        return None, "heaptrack summary has invalid allocation call count"
    if calls <= 0:
        return None, "heaptrack summary recorded zero allocation calls"

    peak = _parse_size_match(SUMMARY_PEAK_RE.search(text), require_positive=True)
    if peak is None:
        return None, "heaptrack summary missing or zero peak heap memory consumption"

    temp_allocs: int | None = None
    m_temp = SUMMARY_TEMP_RE.search(text)
    if m_temp:
        try:
            tv = int(m_temp.group(1))
            if tv >= 0:
                temp_allocs = tv
        except ValueError:
            pass

    peak_rss = _parse_size_match(SUMMARY_PEAK_RSS_RE.search(text))
    leaked = _parse_size_match(SUMMARY_LEAKED_RE.search(text))

    return (
        {
            "total_runtime_s": round(rt_s, 3),
            "allocation_calls": calls,
            "temporary_allocations": temp_allocs,
            "peak_heap_value": round(peak[0], 2),
            "peak_heap_unit": peak[1],
            "peak_rss_value": round(peak_rss[0], 2) if peak_rss else None,
            "peak_rss_unit": peak_rss[1] if peak_rss else None,
            "leaked_value": round(leaked[0], 2) if leaked else None,
            "leaked_unit": leaked[1] if leaked else None,
        },
        None,
    )


def render_canonical_heaptrack_summary(parsed: dict[str, Any]) -> str:
    """Render canonical heaptrack summary strictly from typed numeric fields (no raw source paths)."""
    lines = [
        "Debuggee command was: <core-bin>",
        f"total runtime: {parsed['total_runtime_s']:.2f}s.",
        f"calls to allocation functions: {parsed['allocation_calls']}",
    ]
    if parsed.get("temporary_allocations") is not None:
        lines.append(f"temporary memory allocations: {parsed['temporary_allocations']}")
    lines.append(
        f"peak heap memory consumption: {parsed['peak_heap_value']:.2f}{parsed['peak_heap_unit']}"
    )
    if parsed.get("peak_rss_value") is not None and parsed.get("peak_rss_unit"):
        lines.append(
            f"peak RSS (including heaptrack overhead): {parsed['peak_rss_value']:.2f}{parsed['peak_rss_unit']}"
        )
    if parsed.get("leaked_value") is not None and parsed.get("leaked_unit"):
        lines.append(f"total memory leaked: {parsed['leaked_value']:.2f}{parsed['leaked_unit']}")
    return "\n".join(lines) + "\n"


def validate_heaptrack_summary_text(text: str) -> tuple[bool, str | None]:
    """Verify heaptrack_print summary text has positive runtime, positive alloc calls, and positive peak heap."""
    parsed, reason = parse_heaptrack_summary_typed(text)
    return parsed is not None, reason


def extract_raw_exe_identity(raw_uncompressed: Path) -> tuple[str | None, str | None]:
    """Extract lowercase `x <hex_len> <real_exe_path>` from raw heaptrack 1.5 trace.

    In Ubuntu heaptrack 1.5, lowercase `x` encodes `/proc/self/exe` (actual binary), whereas
    uppercase `X` encodes `argv` (which can be spoofed via exec -a).
    """
    try:
        with raw_uncompressed.open("r", encoding="utf-8", errors="replace") as fh:
            for idx, raw_line in enumerate(fh):
                line = raw_line.rstrip("\r\n")
                if line.startswith("x "):
                    rest = line[2:]
                    if " " not in rest:
                        return None, "malformed raw heaptrack x record"
                    len_hex, exe_path = rest.split(" ", 1)
                    try:
                        expected_len = int(len_hex, 16)
                    except ValueError:
                        return None, "malformed raw heaptrack x length"
                    if len(exe_path.encode("utf-8")) != expected_len or not exe_path:
                        return None, "raw heaptrack x length mismatch"
                    return exe_path, None
                if idx > 200:
                    break
    except OSError:
        return None, "unreadable raw uncompressed trace"
    return None, "raw heaptrack trace missing lowercase x executable record"


def validate_interpreted_trace(path: Path, expected_exe: str = "picket-core") -> dict[str, Any]:
    """Validate interpreted heaptrack 1.5 text trace structure, argv executable, and genuine allocations."""
    info: dict[str, Any] = {
        "valid": False,
        "executable": None,
        "positive_alloc_infos": 0,
        "alloc_events": 0,
        "clock_events": 0,
        "reason": "unreadable interpreted trace",
    }
    if not path.is_file() or path.stat().st_size == 0:
        info["reason"] = "interpreted trace is missing or empty"
        return info

    has_version = False
    exe_basename: str | None = None
    positive_alloc_infos = 0
    alloc_events = 0
    clock_events = 0
    valid_alloc_indices: set[int] = set()
    next_alloc_idx = 0

    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                if line.startswith("v "):
                    parts = line.split()
                    if len(parts) >= 2:
                        try:
                            int(parts[1], 16)
                            has_version = True
                        except ValueError:
                            info["reason"] = "malformed heaptrack version header"
                            return info
                elif line.startswith("X "):
                    cmd_rest = line[2:].strip()
                    if cmd_rest:
                        first_tok = cmd_rest.split()[0]
                        exe_basename = Path(first_tok).name
                elif line.startswith("a "):
                    parts = line.split()
                    if len(parts) < 3:
                        info["reason"] = "malformed heaptrack allocation info record"
                        return info
                    try:
                        size_b = int(parts[1], 16)
                        int(parts[2], 16)
                    except ValueError:
                        info["reason"] = "malformed heaptrack allocation info hex fields"
                        return info
                    if size_b > 0:
                        positive_alloc_infos += 1
                        valid_alloc_indices.add(next_alloc_idx)
                    next_alloc_idx += 1
                elif line.startswith("+ "):
                    parts = line.split()
                    if len(parts) < 2:
                        info["reason"] = "malformed heaptrack allocation event"
                        return info
                    try:
                        idx = int(parts[1], 16)
                    except ValueError:
                        info["reason"] = "malformed heaptrack allocation event index"
                        return info
                    if idx in valid_alloc_indices:
                        alloc_events += 1
                elif line.startswith("c "):
                    parts = line.split()
                    if len(parts) >= 2:
                        try:
                            int(parts[1], 16)
                            clock_events += 1
                        except ValueError:
                            info["reason"] = "malformed heaptrack clock record"
                            return info
    except OSError:
        return info

    info["executable"] = exe_basename
    info["positive_alloc_infos"] = positive_alloc_infos
    info["alloc_events"] = alloc_events
    info["clock_events"] = clock_events

    if not has_version:
        info["reason"] = "interpreted trace lacks valid version record"
    elif exe_basename != expected_exe:
        info["reason"] = "interpreted trace X command does not match expected target"
    elif positive_alloc_infos < 1 or alloc_events < 1:
        info["reason"] = "interpreted trace recorded zero genuine allocations"
    elif clock_events < 1:
        info["reason"] = "interpreted trace lacks clock timestamp records"
    else:
        info["valid"] = True
        info["reason"] = "ok"
    return info


def massif_number(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise ValueError("invalid Massif number")
    return number


def massif_int(value: str) -> int:
    if not value.isdigit():
        raise ValueError("invalid Massif integer")
    return int(value)


def parse_massif_snapshots_typed(text: str) -> tuple[str | None, str | None, list[dict[str, Any]]]:
    """Parse strictly typed Massif headers and snapshots, discarding raw stack/source lines."""
    time_unit: str | None = None
    cmd_exe: str | None = None
    snapshots: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        s = raw_line.strip()
        if not s:
            continue
        if not MASSIF_LINE_RE.match(raw_line):
            raise ValueError("unrecognized Massif line")
        if s.startswith("cmd:"):
            cmd_rest = s.split(":", 1)[1].strip()
            if cmd_rest:
                first_tok = cmd_rest.split()[0]
                cmd_exe = first_tok if first_tok == "<core-bin>" else Path(first_tok).name
        elif s.startswith("time_unit:"):
            time_unit = s.split(":", 1)[1].strip()
        elif s.startswith("snapshot="):
            if cur is not None and "time" in cur and "mem_heap_B" in cur:
                snapshots.append(cur)
            cur = {
                "snapshot": massif_int(s.split("=", 1)[1]),
                "mem_heap_extra_B": 0,
                "mem_stacks_B": 0,
            }
        elif cur is not None and "=" in s:
            k, v = s.split("=", 1)
            if k == "time":
                cur[k] = massif_number(v)
            elif k in ("mem_heap_B", "mem_heap_extra_B", "mem_stacks_B"):
                cur[k] = massif_int(v)
    if cur is not None and "time" in cur and "mem_heap_B" in cur:
        snapshots.append(cur)

    prev_snap: int | None = None
    prev_time: float | None = None
    for snap in snapshots:
        si = snap["snapshot"]
        st = snap["time"]
        if prev_snap is not None and si <= prev_snap:
            raise ValueError("non-increasing Massif snapshot index")
        if prev_time is not None and st + 1e-12 < prev_time:
            raise ValueError("decreasing Massif snapshot timestamp")
        prev_snap = si
        prev_time = st

    return cmd_exe, time_unit, snapshots


def render_canonical_massif(time_unit: str, snapshots: list[dict[str, Any]]) -> str:
    """Render Massif output strictly from typed numeric snapshots (zero raw source paths/symbols)."""
    if time_unit not in ("s", "ms", "us"):
        raise ValueError("unsupported Massif time_unit")
    lines = [
        "desc: heaptrack",
        "cmd: <core-bin>",
        f"time_unit: {time_unit}",
    ]
    for snap in snapshots:
        lines.extend(
            [
                "#-----------",
                f"snapshot={int(snap['snapshot'])}",
                f"time={snap['time']:.6g}",
                f"mem_heap_B={int(snap['mem_heap_B'])}",
                f"mem_heap_extra_B={int(snap.get('mem_heap_extra_B', 0))}",
                f"mem_stacks_B={int(snap.get('mem_stacks_B', 0))}",
                "heap_tree=empty",
            ]
        )
    return "\n".join(lines) + "\n"


def parse_massif_timeline(text: str, win_start_s: float | None, win_end_s: float | None) -> dict[str, Any]:
    """Parse Massif snapshots, command header, line schema, and settled-window coverage."""
    cmd_exe, time_unit, snapshots = parse_massif_snapshots_typed(text)
    scale_to_s = {"ms": 1e-3, "s": 1.0, "us": 1e-6}.get(time_unit or "")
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
        "cmd_matches_core": cmd_exe in ("picket-core", "<core-bin>"),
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
    _scratch_root: str | None,
    _repo_root: str | None,
) -> tuple[int, list[str]]:
    if not raw_path.is_file():
        return 1, ["raw heaptrack input file missing"]
    raw = raw_path.read_text(encoding="utf-8", errors="replace")
    if not raw.strip():
        return 1, [f"raw heaptrack {kind} is empty"]
    if kind == "summary":
        parsed, reason = parse_heaptrack_summary_typed(raw)
        if parsed is None:
            return 1, [reason or "invalid heaptrack summary"]
        canonical = render_canonical_heaptrack_summary(parsed)
    elif kind == "massif":
        try:
            cmd_exe, time_unit, snapshots = parse_massif_snapshots_typed(raw)
        except ValueError as exc:
            return 1, [f"invalid heaptrack massif ({exc})"]
        if cmd_exe not in ("picket-core", "<core-bin>"):
            return 1, ["heaptrack massif cmd header does not match picket-core"]
        if time_unit not in ("s", "ms", "us") or not snapshots:
            return 1, ["heaptrack massif lacks supported time_unit or snapshots"]
        canonical = render_canonical_massif(time_unit, snapshots)
    else:
        return 1, ["unsupported heaptrack file kind"]
    leaks = check_privacy_text(canonical, f"heaptrack:{kind}")
    if leaks:
        return 2, leaks
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(canonical, encoding="utf-8")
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
            m2 = re.search(r'LIBEXEC_REL_PATH\s*=\s*["\']?([^"\'\s]+)', script)
            if m2:
                cand_path = Path(ht_bin).resolve().parent / m2.group(1) / "heaptrack_interpret"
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


def _validate_mix_obj(mix: Any, ctx: str, errors: list[str]) -> dict[str, Any] | None:
    """Validate query mix as strictly typed numeric weights / qtype pairs (no arbitrary strings)."""
    if not isinstance(mix, dict) or not mix:
        errors.append(f"{ctx}: missing or invalid mix object")
        return None
    out: dict[str, Any] = {}
    for k, v in sorted(mix.items()):
        if not isinstance(k, str) or not SAFE_TOKEN_RE.match(k):
            errors.append(f"{ctx}: invalid mix key")
            return None
        if not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(float(v)) and float(v) >= 0.0:
            out[k] = v
        elif k == "qtypes" and isinstance(v, list) and v:
            pairs: list[list[Any]] = []
            for item in v:
                if (
                    isinstance(item, list)
                    and len(item) == 2
                    and isinstance(item[0], int)
                    and not isinstance(item[0], bool)
                    and item[0] >= 0
                    and not isinstance(item[1], bool)
                    and isinstance(item[1], (int, float))
                    and math.isfinite(float(item[1]))
                    and float(item[1]) >= 0.0
                ):
                    pairs.append([item[0], float(item[1])])
                else:
                    errors.append(f"{ctx}: invalid mix.qtypes entry")
                    return None
            out[k] = pairs
        else:
            errors.append(f"{ctx}: invalid mix value")
            return None
    return out


def _select_profile_params(prof: Any) -> dict[str, Any] | None:
    if not isinstance(prof, dict):
        return None
    out: dict[str, Any] = {}
    for k in PROFILE_BIND_KEYS:
        if k not in prof:
            continue
        v = prof[k]
        if k == "name":
            if not isinstance(v, str) or v not in ("standard", "fanout", "quick", "tls"):
                return None
            out[k] = v
        elif k == "restart":
            if not isinstance(v, bool):
                return None
            out[k] = v
        else:
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)) or float(v) < 0.0:
                return None
            out[k] = v
    return out


def _select_machine_summary(mobj: Any) -> dict[str, Any] | None:
    if not isinstance(mobj, dict):
        return None
    arch = mobj.get("arch")
    kernel = mobj.get("kernel")
    cpus = mobj.get("cpus")
    mem_mib = mobj.get("mem_total_mib")
    if arch is not None and (not isinstance(arch, str) or not SAFE_TOKEN_RE.match(arch)):
        return None
    if kernel is not None and (not isinstance(kernel, str) or not SAFE_TOKEN_RE.match(kernel)):
        return None
    if cpus is not None and (isinstance(cpus, bool) or not isinstance(cpus, int) or cpus < 0):
        return None
    if mem_mib is not None and (isinstance(mem_mib, bool) or not isinstance(mem_mib, int) or mem_mib < 0):
        return None
    cg_cpu = _norm_cgroup(mobj.get("cgroup_cpu_max"))
    cg_mem = _norm_cgroup(mobj.get("cgroup_memory_max"))
    if cg_cpu is not None and not SAFE_TEXT_RE.match(cg_cpu):
        return None
    if cg_mem is not None and not SAFE_TOKEN_RE.match(cg_mem):
        return None
    return {
        "arch": arch,
        "kernel": kernel,
        "cpus": cpus,
        "mem_total_mib": mem_mib,
        "cgroup_cpu_max": cg_cpu,
        "cgroup_memory_max": cg_mem,
    }


def _write_ht_status(ht_dir: Path, doc: dict[str, Any]) -> None:
    ht_dir.mkdir(parents=True, exist_ok=True)
    filtered = {k: doc[k] for k in HT_STATUS_ALLOWED_KEYS if k in doc}
    (ht_dir / "status.json").write_text(json.dumps(filtered, indent=2) + "\n", encoding="utf-8")


def _write_ht_failure(ht_dir: Path, doc: dict[str, Any], reason: str) -> None:
    """Write strictly whitelisted failure status (only booleans, numeric rcs, and allowlisted reason)."""
    ht_dir.mkdir(parents=True, exist_ok=True)
    for stale in (ht_dir / "restarted-core-summary.txt", ht_dir / "restarted-core-massif.txt"):
        if stale.exists():
            stale.unlink()
    safe_reason = reason if reason in HT_FAILURE_REASONS else "heaptrack finalization failed"
    settle_val = doc.get("settle_s")
    safe_settle = (
        float(settle_val)
        if not isinstance(settle_val, bool)
        and isinstance(settle_val, (int, float))
        and math.isfinite(float(settle_val))
        and float(settle_val) > 0.0
        else None
    )
    out: dict[str, Any] = {
        "requested": True,
        "collected": False,
        "verified_restarted_run": bool(doc.get("verified_restarted_run") is True),
        "pipeline_verified": False,
        "profile": "standard",
        "settle_s": safe_settle,
        "reason": safe_reason,
    }
    for rc_k in (
        "raw_core_exit_code",
        "raw_compressor_exit_code",
        "raw_decompress_exit_code",
        "interpret_exit_code",
        "compress_exit_code",
        "print_exit_code",
    ):
        v = doc.get(rc_k)
        out[rc_k] = v if isinstance(v, int) and not isinstance(v, bool) else None
    for b_k in (
        "raw_compressor_stderr_clean",
        "raw_archive_verified",
        "interpret_stderr_clean",
        "archive_verified",
        "print_stderr_clean",
    ):
        out[b_k] = bool(doc.get(b_k) is True)
    filtered = {k: out[k] for k in HT_FAILURE_ALLOWED_KEYS if k in out}
    (ht_dir / "status.json").write_text(json.dumps(filtered, indent=2) + "\n", encoding="utf-8")


def _read_rc_file(path: Path) -> int | None:
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except Exception:
        return None


def cmd_finalize_heaptrack(args: argparse.Namespace) -> int:
    """Verify raw recorder/compressor, lowercase `x` exe digest, interpret+compress, and print."""
    ht_work = Path(args.ht_work)
    ht_dir = Path(args.ht_dir)
    settle_s = float(args.settle_s)
    doc: dict[str, Any] = {
        "requested": True,
        "collected": False,
        "verified_restarted_run": False,
        "pipeline_verified": False,
        "raw_core_exit_code": None,
        "raw_compressor_exit_code": None,
        "raw_compressor_stderr_clean": False,
        "raw_archive_verified": False,
        "raw_decompress_exit_code": None,
        "raw_exe_basename": None,
        "raw_exe_sha256": None,
        "interpret_exit_code": None,
        "interpret_stderr_clean": False,
        "trace_executable": None,
        "trace_positive_alloc_infos": 0,
        "trace_alloc_events": 0,
        "trace_clock_events": 0,
        "compress_exit_code": None,
        "archive_verified": False,
        "print_exit_code": None,
        "print_stderr_clean": False,
        "target_sha": args.target_sha,
        "core_sha256": args.core_sha256,
        "edge_sha256": args.edge_sha256,
        "profile": "standard",
        "settle_s": settle_s,
        "reason": "not started",
    }

    if not math.isfinite(settle_s) or settle_s <= 0.0:
        _write_ht_failure(ht_dir, doc, "invalid settle_s")
        return 1

    raw_core_rc = _read_rc_file(ht_work / "raw-core.rc")
    raw_comp_rc = _read_rc_file(ht_work / "raw-compressor.rc")
    raw_comp_stderr_clean = stderr_is_clean(ht_work / "raw-compressor.stderr")
    doc["raw_core_exit_code"] = raw_core_rc
    doc["raw_compressor_exit_code"] = raw_comp_rc
    doc["raw_compressor_stderr_clean"] = raw_comp_stderr_clean

    if args.core_bin and args.core_sha256:
        core_bin_path = Path(args.core_bin)
        if not core_bin_path.is_file() or sha256_file(core_bin_path) != args.core_sha256:
            _write_ht_failure(ht_dir, doc, "profiled core binary SHA-256 mismatch")
            return 1

    if args.workload_ok != 1:
        _write_ht_failure(ht_dir, doc, "heaptrack workload run failed or tools missing")
        return 1

    if raw_core_rc != 0 or raw_comp_rc != 0 or not raw_comp_stderr_clean:
        _write_ht_failure(ht_dir, doc, "raw recorder core or compressor exited non-zero or logged errors")
        return 1

    if _read_rc_file(ht_work / "raw-eof.ok") != 1:
        _write_ht_failure(ht_dir, doc, "raw compressor did not finish at recorder EOF")
        return 1

    run_count = _read_rc_file(ht_work / "run-count")
    wrapper_pid = _read_rc_file(ht_work / "restarted-wrapper-pid")
    wl_dir = ht_work / "workload"
    run_json_path = wl_dir / "run-1.json"
    extra_runs = (
        [p for p in wl_dir.glob("run-*.json") if p.is_file() and p.name != "run-1.json"]
        if wl_dir.is_dir()
        else []
    )
    if (
        run_count != 2
        or wrapper_pid is None
        or wrapper_pid <= 0
        or not run_json_path.is_file()
        or bool(extra_runs)
    ):
        _write_ht_failure(ht_dir, doc, "restarted core profile run count or run-1.json check failed")
        return 1

    try:
        run_doc = load_json_strict(run_json_path)
    except Exception:
        _write_ht_failure(ht_dir, doc, "invalid heaptrack workload run-1.json")
        return 1

    if not isinstance(run_doc, dict):
        _write_ht_failure(ht_dir, doc, "invalid heaptrack workload run-1.json structure")
        return 1

    rep_val = run_doc.get("repeat")
    if isinstance(rep_val, bool) or not isinstance(rep_val, int) or rep_val != 1:
        _write_ht_failure(ht_dir, doc, "heaptrack run repeat index mismatch")
        return 1

    run_meta = run_doc.get("meta")
    meta_errs: list[str] = []
    if isinstance(run_meta, dict):
        if run_meta.get("commit") != args.target_sha:
            _write_ht_failure(ht_dir, doc, "heaptrack run commit SHA mismatch")
            return 1
        hrev = run_meta.get("harness_rev")
        if not isinstance(hrev, str) or not HEX_PREFIX_RE.match(hrev):
            _write_ht_failure(ht_dir, doc, "heaptrack run harness_rev mismatch")
            return 1
        if args.harness_sha and not args.harness_sha.startswith(hrev):
            _write_ht_failure(ht_dir, doc, "heaptrack run harness_rev mismatch")
            return 1
        if args.edge_sha256:
            edge_obj = run_meta.get("edge")
            if not isinstance(edge_obj, dict) or edge_obj.get("sha256") != args.edge_sha256:
                _write_ht_failure(ht_dir, doc, "heaptrack run edge binary SHA-256 mismatch")
                return 1
        prof_obj = run_meta.get("profile")
        sel_prof = _select_profile_params(prof_obj)
        if not isinstance(prof_obj, dict) or sel_prof is None or prof_obj.get("name") != "standard" or prof_obj.get("restart") is not True:
            _write_ht_failure(ht_dir, doc, "heaptrack run profile mismatch")
            return 1
        harness_name = run_meta.get("harness")
        gen_name = run_meta.get("generator")
        ht_seed = strict_int(run_meta, "seed", "heaptrack.meta", meta_errs, non_negative=True)
        ht_inputs = _validate_inputs_list(run_meta.get("inputs"), "heaptrack.meta", meta_errs)
        ht_mix = _validate_mix_obj(run_meta.get("mix"), "heaptrack.meta", meta_errs)
        sel_mach = _select_machine_summary(run_meta.get("machine"))
        if (
            meta_errs
            or ht_seed is None
            or ht_inputs is None
            or ht_mix is None
            or sel_mach is None
            or not isinstance(harness_name, str)
            or not SAFE_TOKEN_RE.match(harness_name)
            or not isinstance(gen_name, str)
            or not SAFE_TOKEN_RE.match(gen_name)
        ):
            _write_ht_failure(ht_dir, doc, "heaptrack run invalid provenance metadata")
            return 1
        doc.update(
            {
                "harness": harness_name,
                "harness_rev": hrev,
                "generator": gen_name,
                "seed": ht_seed,
                "inputs": [
                    {"feed": f, "format": fmt, "rules": r, "bytes": b, "sha256": s}
                    for f, fmt, r, b, s in ht_inputs
                ],
                "mix": ht_mix,
                "profile_params": sel_prof,
                "machine": sel_mach,
            }
        )
    else:
        _write_ht_failure(ht_dir, doc, "heaptrack run missing provenance meta")
        return 1

    sc = run_doc.get("settled_core")
    run_errs = run_doc.get("errors")
    if not isinstance(sc, dict) or not isinstance(run_errs, list):
        _write_ht_failure(ht_dir, doc, "missing settled_core or errors in heaptrack run")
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
    iv_ms = strict_int(sc, "sample_interval_ms", "heaptrack", chk_errors, non_negative=True)
    ws = strict_float(sc, "window_start_since_core_start_s", "heaptrack", chk_errors, non_negative=True)
    we = strict_float(sc, "window_end_since_core_start_s", "heaptrack", chk_errors, non_negative=True)
    sd_rc = strict_int(sc, "shutdown_exit_code", "heaptrack", chk_errors, non_negative=True)

    pid_linked = (launcher_pid == wrapper_pid and pid != wrapper_pid) or (
        launcher_pid is None and pid == wrapper_pid
    )
    min_dur_s = settle_s * 0.8
    clock_span_ok = (
        ws is not None
        and we is not None
        and dur is not None
        and 0.0 <= ws < we
        and (we - ws) >= min_dur_s
        and abs((we - ws) - dur) <= max(0.5, 0.1 * dur)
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
        and clock_span_ok
        and iv_ms is not None
        and 1 <= iv_ms <= 60_000
        and sc.get("drain_deadline_hit") is False
        and sc.get("drain_quiet_met") is True
        and sc.get("drain_heartbeat_seen") is True
        and quiet_samples is not None
        and quiet_samples >= 2
        and log_resets == 0
        and sc.get("shutdown_graceful") is True
        and sc.get("shutdown_forced") is False
        and sd_rc == 0
        and dur is not None
        and dur >= min_dur_s
        and nsamp is not None
        and nsamp >= max(2, int(settle_s * 2))
    )
    if not run_ok:
        _write_ht_failure(ht_dir, doc, "restarted core process/drain/clock/shutdown verification failed")
        return 1

    doc.update(
        {
            "core_exe_name": "picket-core",
            "core_pid": pid,
            "launcher_pid": launcher_pid,
            "core_start_clock_verified": True,
            "sample_interval_ms": iv_ms,
            "window_start_since_core_start_s": round(ws, 3) if ws is not None else None,
            "window_end_since_core_start_s": round(we, 3) if we is not None else None,
            "drain_quiet_samples": quiet_samples,
            "drain_scrape_failures": scrape_failures,
            "drain_log_resets": log_resets,
            "shutdown_graceful": True,
            "shutdown_forced": False,
            "shutdown_exit_code": 0,
            "verified_restarted_run": True,
        }
    )

    raw_candidates = sorted(
        p for p in ht_work.glob("picket-core-run-2.raw*") if p.is_file() and p.stat().st_size > 0
    )
    if len(raw_candidates) != 1:
        _write_ht_failure(ht_dir, doc, "missing or ambiguous raw heaptrack trace file")
        return 1
    raw_file = raw_candidates[0]

    # Step 1: Verify raw archive integrity and decompress explicitly.
    raw_uncompressed = ht_work / "raw-uncompressed.txt"
    raw_verify_err = ht_work / "raw-verify.stderr"
    raw_decomp_err = ht_work / "raw-decompress.stderr"
    if raw_file.name.endswith(".raw.zst"):
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            _write_ht_failure(ht_dir, doc, "zstd unavailable to verify raw heaptrack archive")
            return 1
        with raw_verify_err.open("wb") as errf:
            vrc = subprocess.run([zstd_bin, "-t", str(raw_file)], stdout=subprocess.DEVNULL, stderr=errf).returncode
        doc["raw_archive_verified"] = vrc == 0 and stderr_is_clean(raw_verify_err)
        if not doc["raw_archive_verified"]:
            _write_ht_failure(ht_dir, doc, "raw zstd heaptrack archive integrity check failed")
            return 1
        with raw_uncompressed.open("wb") as outf, raw_decomp_err.open("wb") as errf:
            drc = subprocess.run([zstd_bin, "-dc", str(raw_file)], stdout=outf, stderr=errf).returncode
    elif raw_file.name.endswith(".raw.gz"):
        gzip_bin = shutil.which("gzip")
        if not gzip_bin:
            _write_ht_failure(ht_dir, doc, "gzip unavailable to verify raw heaptrack archive")
            return 1
        with raw_verify_err.open("wb") as errf:
            vrc = subprocess.run([gzip_bin, "-t", str(raw_file)], stdout=subprocess.DEVNULL, stderr=errf).returncode
        doc["raw_archive_verified"] = vrc == 0 and stderr_is_clean(raw_verify_err)
        if not doc["raw_archive_verified"]:
            _write_ht_failure(ht_dir, doc, "raw gzip heaptrack archive integrity check failed")
            return 1
        with raw_uncompressed.open("wb") as outf, raw_decomp_err.open("wb") as errf:
            drc = subprocess.run([gzip_bin, "-dc", str(raw_file)], stdout=outf, stderr=errf).returncode
    elif raw_file.name.endswith(".raw"):
        doc["raw_archive_verified"] = True
        shutil.copyfile(raw_file, raw_uncompressed)
        drc = 0
    else:
        _write_ht_failure(ht_dir, doc, "unsupported raw heaptrack archive format")
        return 1

    doc["raw_decompress_exit_code"] = drc
    if (
        drc != 0
        or not stderr_is_clean(raw_decomp_err)
        or not raw_uncompressed.is_file()
        or raw_uncompressed.stat().st_size == 0
    ):
        _write_ht_failure(ht_dir, doc, "raw heaptrack decompression failed or produced empty trace")
        return 1

    # Validate lowercase `x <hex_len> <real_exe_path>` (actual /proc/self/exe, not spoofable argv `X`).
    raw_exe_path, raw_exe_err = extract_raw_exe_identity(raw_uncompressed)
    if raw_exe_err or not raw_exe_path:
        _write_ht_failure(ht_dir, doc, raw_exe_err or "raw heaptrack trace missing lowercase x executable record")
        return 1
    raw_exe_p = Path(raw_exe_path)
    if raw_exe_p.name != "picket-core":
        _write_ht_failure(ht_dir, doc, "raw lowercase x executable is not picket-core")
        return 1
    if args.core_bin:
        try:
            if raw_exe_p.resolve() != Path(args.core_bin).resolve():
                _write_ht_failure(ht_dir, doc, "raw lowercase x executable path does not match target core binary")
                return 1
        except OSError:
            _write_ht_failure(ht_dir, doc, "raw lowercase x executable path cannot be resolved")
            return 1
    if not raw_exe_p.is_file():
        _write_ht_failure(ht_dir, doc, "raw lowercase x executable missing on disk for digest check")
        return 1
    actual_exe_sha = sha256_file(raw_exe_p)
    if args.core_sha256 and actual_exe_sha != args.core_sha256:
        _write_ht_failure(ht_dir, doc, "raw lowercase x executable SHA-256 does not match target core binary")
        return 1
    doc["raw_exe_basename"] = "picket-core"
    doc["raw_exe_sha256"] = actual_exe_sha

    # Step 2: Run heaptrack_interpret explicitly; allowlist-check stderr AND trace structure.
    interpret_bin = discover_heaptrack_interpret(args.interpret_bin)
    if not interpret_bin:
        _write_ht_failure(ht_dir, doc, "heaptrack_interpret binary not found")
        return 1
    interpreted_txt = ht_work / "interpreted.txt"
    interp_err = ht_work / "heaptrack-interpret.stderr"
    with raw_uncompressed.open("rb") as inf, interpreted_txt.open("wb") as outf, interp_err.open("wb") as errf:
        irc = subprocess.run([interpret_bin], stdin=inf, stdout=outf, stderr=errf).returncode
    doc["interpret_exit_code"] = irc
    interp_clean, _ = check_interpret_stderr(interp_err)
    doc["interpret_stderr_clean"] = interp_clean
    if irc != 0 or not interp_clean:
        _write_ht_failure(ht_dir, doc, "heaptrack_interpret exited non-zero or logged parse/diagnostic errors")
        return 1

    trace_chk = validate_interpreted_trace(interpreted_txt, "picket-core")
    if not trace_chk["valid"]:
        _write_ht_failure(ht_dir, doc, trace_chk["reason"])
        return 1
    doc["trace_executable"] = "picket-core"
    doc["trace_positive_alloc_infos"] = trace_chk["positive_alloc_infos"]
    doc["trace_alloc_events"] = trace_chk["alloc_events"]
    doc["trace_clock_events"] = trace_chk["clock_events"]

    # Step 3: Compress interpreted trace explicitly and verify final archive integrity.
    compressor_choice = args.compressor
    if compressor_choice == "auto":
        compressor_choice = "zstd" if shutil.which("zstd") else "gzip"
    comp_bin = shutil.which(compressor_choice)
    if not comp_bin:
        _write_ht_failure(ht_dir, doc, "compressor binary not found for interpreted trace")
        return 1
    ext = "zst" if Path(comp_bin).name.startswith("zstd") else "gz"
    final_prof = ht_work / f"picket-core-run-2.{ext}"
    comp_err = ht_work / "compress.stderr"
    with interpreted_txt.open("rb") as inf, final_prof.open("wb") as outf, comp_err.open("wb") as errf:
        crc = subprocess.run([comp_bin, "-c"], stdin=inf, stdout=outf, stderr=errf).returncode
    doc["compress_exit_code"] = crc
    if crc != 0 or not stderr_is_clean(comp_err) or not final_prof.is_file() or final_prof.stat().st_size == 0:
        _write_ht_failure(ht_dir, doc, "heaptrack archive compression failed")
        return 1

    arch_verify_err = ht_work / "archive-verify.stderr"
    with arch_verify_err.open("wb") as errf:
        avrc = subprocess.run([comp_bin, "-t", str(final_prof)], stdout=subprocess.DEVNULL, stderr=errf).returncode
    doc["archive_verified"] = avrc == 0 and stderr_is_clean(arch_verify_err)
    if not doc["archive_verified"]:
        _write_ht_failure(ht_dir, doc, "compressed heaptrack archive integrity check failed")
        return 1

    # Step 4: Run heaptrack_print explicitly and check exit status + stderr diagnostics.
    print_bin = args.print_bin or shutil.which("heaptrack_print")
    if not print_bin or not os.path.isfile(print_bin) or not os.access(print_bin, os.X_OK):
        _write_ht_failure(ht_dir, doc, "heaptrack_print binary not found")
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
    doc["print_stderr_clean"] = stderr_is_clean(print_stderr_path)
    if prc != 0 or not doc["print_stderr_clean"]:
        _write_ht_failure(ht_dir, doc, "heaptrack_print failed or reported archive diagnostics")
        return 1

    # Step 5: Generate canonical typed summary and Massif outputs (zero raw paths or markers).
    out_sum = ht_dir / "restarted-core-summary.txt"
    out_mas = ht_dir / "restarted-core-massif.txt"
    rc_s, _ = sanitize_heaptrack_file(summary_raw, out_sum, "summary", args.scratch_root, args.repo_root)
    rc_m, _ = sanitize_heaptrack_file(massif_raw, out_mas, "massif", args.scratch_root, args.repo_root)
    if rc_s != 0 or rc_m != 0:
        _write_ht_failure(ht_dir, doc, "sanitization or typed parse check failed on heaptrack outputs")
        return 1

    try:
        ma = parse_massif_timeline(out_mas.read_text(encoding="utf-8", errors="replace"), ws, we)
    except Exception:
        _write_ht_failure(ht_dir, doc, "invalid Massif timeline after heaptrack_print")
        return 1

    in_win_mr = ma.get("in_window_heap_mib")
    if (
        ma.get("cmd_matches_core") is not True
        or ma.get("time_unit_supported") is not True
        or ma.get("snapshots", 0) < 1
        or ma.get("peak_heap_mib", 0.0) <= 0.0
        or ma.get("covers_window_start") is not True
        or ma.get("covers_window_end") is not True
        or ma.get("in_window_snapshots", 0) < 1
        or not isinstance(in_win_mr, dict)
        or in_win_mr.get("max", 0.0) <= 0.0
    ):
        _write_ht_failure(ht_dir, doc, "massif timeline failed executable, non-zero heap, or settled-window coverage checks")
        return 1

    doc["pipeline_verified"] = True
    doc["collected"] = True
    doc["reason"] = "ok"
    _write_ht_status(ht_dir, doc)
    return 0


def validate_and_select_smaps(sm: dict[str, Any] | None, ctx: str, errors: list[str]) -> dict[str, Any] | None:
    if not isinstance(sm, dict):
        errors.append(f"{ctx}: missing /proc/<pid>/smaps breakdown")
        return None
    total = sm.get("total")
    if not isinstance(total, dict):
        errors.append(f"{ctx}: invalid smaps total")
        return None
    total_rss = strict_int(total, "rss_kib", f"{ctx}.smaps.total", errors, non_negative=True)
    if total_rss is None or total_rss <= 0:
        errors.append(f"{ctx}: invalid smaps total.rss_kib")
        return None
    total_anon = strict_int(total, "anonymous_kib", f"{ctx}.smaps.total", errors, non_negative=True)
    total_size = strict_int(total, "size_kib", f"{ctx}.smaps.total", errors, non_negative=True)
    total_pss = strict_int(total, "pss_kib", f"{ctx}.smaps.total", errors, non_negative=True)
    total_pd = strict_int(total, "private_dirty_kib", f"{ctx}.smaps.total", errors, non_negative=True)
    total_map = strict_int(total, "mappings", f"{ctx}.smaps.total", errors, non_negative=True)
    if None in (total_anon, total_size, total_pss, total_pd, total_map):
        return None
    cats = sm.get("categories")
    if not isinstance(cats, dict) or not cats:
        errors.append(f"{ctx}: smaps has no categories")
        return None
    clean_cats: dict[str, dict[str, int]] = {}
    cat_sum = 0
    for cname, ct in sorted(cats.items()):
        if cname not in SMAPS_CATEGORIES:
            errors.append(f"{ctx}: unknown smaps category")
            return None
        if not isinstance(ct, dict):
            errors.append(f"{ctx}: invalid smaps category {cname}")
            return None
        crss = strict_int(ct, "rss_kib", f"{ctx}.smaps.{cname}", errors, non_negative=True)
        canon = strict_int(ct, "anonymous_kib", f"{ctx}.smaps.{cname}", errors, non_negative=True)
        csize = strict_int(ct, "size_kib", f"{ctx}.smaps.{cname}", errors, non_negative=True)
        cpss = strict_int(ct, "pss_kib", f"{ctx}.smaps.{cname}", errors, non_negative=True)
        cpd = strict_int(ct, "private_dirty_kib", f"{ctx}.smaps.{cname}", errors, non_negative=True)
        cmap = strict_int(ct, "mappings", f"{ctx}.smaps.{cname}", errors, non_negative=True)
        if None in (crss, canon, csize, cpss, cpd, cmap):
            return None
        assert crss is not None and canon is not None and csize is not None and cpss is not None and cpd is not None and cmap is not None
        cat_sum += crss
        clean_cats[cname] = {
            "mappings": cmap,
            "size_kib": csize,
            "rss_kib": crss,
            "pss_kib": cpss,
            "private_dirty_kib": cpd,
            "anonymous_kib": canon,
        }
    if cat_sum != total_rss:
        errors.append(f"{ctx}: smaps category RSS sum mismatch")
        return None

    clean_top: list[dict[str, Any]] = []
    raw_top = sm.get("top_mappings", [])
    if not isinstance(raw_top, list):
        errors.append(f"{ctx}: invalid smaps top_mappings")
        return None
    for idx, m in enumerate(raw_top[:12]):
        if not isinstance(m, dict):
            errors.append(f"{ctx}: invalid smaps top_mapping at {idx}")
            return None
        mcat = m.get("category")
        mperms = m.get("perms")
        mname = m.get("name")
        if mcat not in SMAPS_CATEGORIES:
            errors.append(f"{ctx}: unknown smaps top_mapping category")
            return None
        if not isinstance(mperms, str) or not SAFE_PERMS_RE.match(mperms):
            errors.append(f"{ctx}: invalid smaps top_mapping perms")
            return None
        if not isinstance(mname, str) or not SAFE_MAPPING_NAME_RE.match(mname):
            errors.append(f"{ctx}: invalid or unsanitized smaps top_mapping name")
            return None
        msz = strict_int(m, "size_kib", f"{ctx}.smaps.top[{idx}]", errors, non_negative=True)
        mrss = strict_int(m, "rss_kib", f"{ctx}.smaps.top[{idx}]", errors, non_negative=True)
        mpss = strict_int(m, "pss_kib", f"{ctx}.smaps.top[{idx}]", errors, non_negative=True)
        mpd = strict_int(m, "private_dirty_kib", f"{ctx}.smaps.top[{idx}]", errors, non_negative=True)
        manon = strict_int(m, "anonymous_kib", f"{ctx}.smaps.top[{idx}]", errors, non_negative=True)
        if None in (msz, mrss, mpss, mpd, manon):
            return None
        clean_top.append(
            {
                "category": mcat,
                "perms": mperms,
                "name": mname,
                "size_kib": msz,
                "rss_kib": mrss,
                "pss_kib": mpss,
                "private_dirty_kib": mpd,
                "anonymous_kib": manon,
            }
        )
    return {
        "total": {
            "mappings": total_map,
            "size_kib": total_size,
            "rss_kib": total_rss,
            "pss_kib": total_pss,
            "private_dirty_kib": total_pd,
            "anonymous_kib": total_anon,
        },
        "categories": clean_cats,
        "top_mappings": clean_top,
    }


def _validate_cgroup_cpu(val: str | None, ctx: str, errors: list[str]) -> None:
    if val is None or val == "-":
        return
    parts = val.split()
    if len(parts) != 2:
        errors.append(f"{ctx}: invalid cgroup_cpu_max format")
        return
    quota_s, period_s = parts
    try:
        period = int(period_s)
    except ValueError:
        errors.append(f"{ctx}: invalid cgroup_cpu_max period")
        return
    if period <= 0:
        errors.append(f"{ctx}: non-positive cgroup_cpu_max period")
        return
    if quota_s == "max":
        return
    try:
        quota = int(quota_s)
    except ValueError:
        errors.append(f"{ctx}: invalid cgroup_cpu_max quota")
        return
    if quota <= 0 or (quota / period) < MIN_CGROUP_CPU_CORES:
        errors.append(f"{ctx}: cgroup_cpu_max below minimum required cores")


def _validate_cgroup_mem(val: str | None, ctx: str, errors: list[str]) -> None:
    if val is None or val in ("-", "max"):
        return
    try:
        limit_bytes = int(val)
    except ValueError:
        errors.append(f"{ctx}: invalid cgroup_memory_max format")
        return
    if limit_bytes < MIN_CGROUP_MEM_BYTES:
        errors.append(f"{ctx}: cgroup_memory_max below minimum required memory")


def validate_and_select_machine(
    machine_path: Path,
    args: argparse.Namespace,
    settle_s: float,
    errors: list[str],
) -> tuple[dict[str, str], str]:
    """Schema-validate machine.txt, gate CPU/RAM/cgroup limits, and return clean allowlisted text."""
    text = machine_path.read_text(encoding="utf-8", errors="replace")
    kv: dict[str, str] = {}
    for raw_ln in text.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if "=" not in ln:
            errors.append("machine.txt: malformed non-key-value line")
            continue
        k, v = ln.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k not in MACHINE_ALLOWED_SET:
            errors.append("machine.txt: unknown non-schema field present")
            continue
        if k in kv:
            errors.append(f"machine.txt: duplicate field {k}")
            continue
        kv[k] = v

    for k in MACHINE_ALLOWED_KEYS:
        if not kv.get(k):
            errors.append(f"machine.txt: missing or empty field {k}")

    if kv.get("utc") and not UTC_RE.match(kv["utc"]):
        errors.append("machine.txt: invalid utc timestamp")
    for sha_k, expected_sha in (
        ("base_sha", args.base_sha),
        ("target_sha", args.target_sha),
        ("harness_sha", args.harness_sha),
    ):
        if kv.get(sha_k):
            if not HEX40_RE.match(kv[sha_k]) or kv[sha_k] != expected_sha:
                errors.append(f"machine.txt: {sha_k} mismatch")
    for tok_k in ("base_ref", "target_ref", "arch", "kernel"):
        if kv.get(tok_k) and not SAFE_TOKEN_RE.match(kv[tok_k]):
            errors.append(f"machine.txt: invalid characters in field {tok_k}")
    for txt_k in ("cpu_model", "rustc"):
        if kv.get(txt_k) and not SAFE_TEXT_RE.match(kv[txt_k]):
            errors.append(f"machine.txt: invalid characters in field {txt_k}")
    for la_k in ("loadavg_start", "loadavg_end"):
        if kv.get(la_k) and not LOADAVG_RE.match(kv[la_k]):
            errors.append(f"machine.txt: invalid format in field {la_k}")

    if kv.get("cpus"):
        try:
            cpus = int(kv["cpus"])
            if cpus < MIN_CPUS:
                errors.append("machine.txt: cpus below minimum required count")
        except ValueError:
            errors.append("machine.txt: invalid integer field cpus")
    if kv.get("mem_total_kib"):
        try:
            mem_kib = int(kv["mem_total_kib"])
            if mem_kib < MIN_MEM_KIB:
                errors.append("machine.txt: mem_total_kib below minimum required RAM")
        except ValueError:
            errors.append("machine.txt: invalid integer field mem_total_kib")

    if kv.get("cgroup_cpu_max"):
        _validate_cgroup_cpu(kv["cgroup_cpu_max"], "machine.txt", errors)
    if kv.get("cgroup_memory_max"):
        _validate_cgroup_mem(kv["cgroup_memory_max"], "machine.txt", errors)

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

    clean_lines = [f"{k}={kv[k]}" for k in MACHINE_ALLOWED_KEYS if k in kv]
    return kv, "\n".join(clean_lines) + "\n"


def validate_and_select_elf_sizes(elf_path: Path, shorts: list[str], errors: list[str]) -> str:
    text = elf_path.read_text(encoding="utf-8", errors="replace")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        errors.append("elf-sizes.txt: empty file")
        return ""
    header_tokens = lines[0].split()
    if len(header_tokens) < 6 or header_tokens[:6] != ["text", "data", "bss", "dec", "hex", "filename"]:
        errors.append("elf-sizes.txt: missing expected size header")
        return ""
    expected_labels = {f"{s}/picket-core" for s in shorts}
    rows: dict[str, tuple[int, int, int, int, str]] = {}
    for ln in lines[1:]:
        parts = ln.split()
        if len(parts) != 6:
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
        label = parts[5]
        if label not in expected_labels:
            errors.append("elf-sizes.txt: unexpected binary row")
            continue
        if label in rows:
            errors.append("elf-sizes.txt: duplicate binary row")
            continue
        rows[label] = (text_sz, data_sz, bss_sz, dec_sz, parts[4].lower())
    for short in shorts:
        if f"{short}/picket-core" not in rows:
            errors.append(f"elf-sizes.txt: missing binary row for {short}")
    out_lines = ["   text    data     bss     dec     hex filename"]
    for short in shorts:
        lbl = f"{short}/picket-core"
        if lbl in rows:
            t, d, b, dec, hx = rows[lbl]
            out_lines.append(f"{t:7d} {d:7d} {b:7d} {dec:7d} {hx:>7s} {lbl}")
    return "\n".join(out_lines) + "\n"


def validate_and_select_artifact_hashes(
    hashes_path: Path, shorts: list[str], errors: list[str]
) -> tuple[dict[str, str], str]:
    expected_keys = ["picket-workload"]
    for s in shorts:
        expected_keys.extend([f"{s}/picket-core", f"{s}/picket-edge"])
    expected_set = set(expected_keys)
    found: dict[str, str] = {}
    for raw_ln in hashes_path.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        parts = ln.split()
        if len(parts) != 2:
            errors.append("artifact-hashes.txt: malformed row")
            continue
        digest, name = parts[0].lower(), parts[1]
        if not HEX64_RE.match(digest):
            errors.append("artifact-hashes.txt: invalid sha256 digest")
            continue
        if name not in expected_set:
            errors.append("artifact-hashes.txt: unexpected artifact entry")
            continue
        if name in found:
            errors.append("artifact-hashes.txt: duplicate artifact entry")
            continue
        found[name] = digest
    for k in expected_keys:
        if k not in found:
            errors.append(f"artifact-hashes.txt: missing hash for {k}")
    clean = "\n".join(f"{found[k]}  {k}" for k in expected_keys if k in found) + "\n"
    return found, clean


def _norm_cgroup(v: Any) -> str | None:
    if v is None or v == "-":
        return None
    return str(v).strip() or None


def _validate_inputs_list(inputs: Any, ctx: str, errors: list[str]) -> list[tuple[str, str, int, int, str]] | None:
    if not isinstance(inputs, list) or not inputs:
        errors.append(f"{ctx}: missing or empty inputs list")
        return None
    norm: list[tuple[str, str, int, int, str]] = []
    for idx, item in enumerate(inputs):
        if not isinstance(item, dict):
            errors.append(f"{ctx}: invalid input entry at index {idx}")
            return None
        feed = item.get("feed")
        fmt = item.get("format")
        sha = item.get("sha256")
        rules = strict_int(item, "rules", f"{ctx}.inputs[{idx}]", errors, non_negative=True)
        nbytes = strict_int(item, "bytes", f"{ctx}.inputs[{idx}]", errors, non_negative=True)
        if not isinstance(feed, str) or not SAFE_TOKEN_RE.match(feed) or not isinstance(fmt, str) or not SAFE_TOKEN_RE.match(fmt):
            errors.append(f"{ctx}: invalid input feed/format at index {idx}")
            return None
        if not isinstance(sha, str) or not HEX64_RE.match(sha):
            errors.append(f"{ctx}: invalid input sha256 at index {idx}")
            return None
        if rules is None or rules <= 0 or nbytes is None or nbytes <= 0:
            errors.append(f"{ctx}: non-positive input size at index {idx}")
            return None
        norm.append((feed, fmt, rules, nbytes, sha))
    return norm


def _validate_machine_obj(
    mobj: Any, machine_kv: dict[str, str], ctx: str, errors: list[str]
) -> None:
    if not isinstance(mobj, dict):
        errors.append(f"{ctx}: missing machine object")
        return
    cpus = strict_int(mobj, "cpus", f"{ctx}.machine", errors, non_negative=True)
    mem_mib = strict_int(mobj, "mem_total_mib", f"{ctx}.machine", errors, non_negative=True)
    if cpus is not None and cpus < MIN_CPUS:
        errors.append(f"{ctx}: machine.cpus below minimum required count")
    if mem_mib is not None and mem_mib < MIN_MEM_MIB:
        errors.append(f"{ctx}: machine.mem_total_mib below minimum required RAM")
    _validate_cgroup_cpu(_norm_cgroup(mobj.get("cgroup_cpu_max")), f"{ctx}.machine", errors)
    _validate_cgroup_mem(_norm_cgroup(mobj.get("cgroup_memory_max")), f"{ctx}.machine", errors)
    if machine_kv:
        if mobj.get("arch") != machine_kv.get("arch"):
            errors.append(f"{ctx}: machine.arch mismatch with machine.txt")
        if mobj.get("kernel") != machine_kv.get("kernel"):
            errors.append(f"{ctx}: machine.kernel mismatch with machine.txt")
        if cpus is not None and machine_kv.get("cpus") and str(cpus) != machine_kv["cpus"]:
            errors.append(f"{ctx}: machine.cpus mismatch with machine.txt")
        if mem_mib is not None and machine_kv.get("mem_total_kib"):
            try:
                if mem_mib != int(machine_kv["mem_total_kib"]) // 1024:
                    errors.append(f"{ctx}: machine.mem_total_mib mismatch with machine.txt")
            except ValueError:
                pass
        if _norm_cgroup(mobj.get("cgroup_cpu_max")) != _norm_cgroup(machine_kv.get("cgroup_cpu_max")):
            errors.append(f"{ctx}: machine.cgroup_cpu_max mismatch with machine.txt")
        if _norm_cgroup(mobj.get("cgroup_memory_max")) != _norm_cgroup(machine_kv.get("cgroup_memory_max")):
            errors.append(f"{ctx}: machine.cgroup_memory_max mismatch with machine.txt")


def _validate_binary_obj(
    bobj: Any, expected_sha: str | None, ctx: str, name: str, errors: list[str]
) -> dict[str, Any] | None:
    if not isinstance(bobj, dict):
        errors.append(f"{ctx}: missing binary metadata {name}")
        return None
    sha = bobj.get("sha256")
    nbytes = strict_int(bobj, "bytes", f"{ctx}.{name}", errors, non_negative=True)
    ver = bobj.get("version", "")
    if not isinstance(ver, str) or (ver and not SAFE_TEXT_RE.match(ver)):
        errors.append(f"{ctx}: invalid {name}.version")
        return None
    if not isinstance(sha, str) or not HEX64_RE.match(sha):
        errors.append(f"{ctx}: invalid {name}.sha256")
        return None
    if nbytes is None or nbytes <= 0:
        errors.append(f"{ctx}: non-positive {name}.bytes")
        return None
    if expected_sha is not None and sha != expected_sha:
        errors.append(f"{ctx}: {name}.sha256 mismatch with artifact-hashes.txt")
        return None
    return {"path": f"picket-{name}", "sha256": sha, "version": ver, "bytes": nbytes}


REQUIRED_SUMMARY_METRICS = (
    ("run.core.hwm", "MiB"),
    ("settle.core.hwm", "MiB"),
    ("settle.core.rss_median", "MiB"),
    ("settle.core.rss_anon_median", "MiB"),
    ("settle.core.rss_file_median", "MiB"),
)


def validate_commit_summary_files(
    out_dir: Path,
    profile: str,
    short: str,
    full_sha: str,
    harness_sha: str,
    expected_n: int,
    expect_restart: bool,
    machine_kv: dict[str, str],
    artifact_hashes: dict[str, str],
    errors: list[str],
    privacy_errors: list[str],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Validate upstream summary.json and summary.md (without copying raw upstream content)."""
    sjson_rel = Path(profile) / short / "summary.json"
    smd_rel = Path(profile) / short / "summary.md"
    ctx = f"{profile}/{short}"
    parsed_summary: dict[str, Any] | None = None
    clean_meta: dict[str, Any] | None = None

    if not (out_dir / sjson_rel).is_file():
        errors.append(f"{ctx}: missing summary.json")
    else:
        raw_sj_text = (out_dir / sjson_rel).read_text(encoding="utf-8", errors="replace")
        privacy_errors.extend(check_privacy_text(raw_sj_text, str(sjson_rel)))
        try:
            sj = json.loads(raw_sj_text, parse_constant=_reject_nonfinite)
        except Exception:
            errors.append(f"{ctx}/summary.json: invalid JSON")
            sj = None
        else:
            if not isinstance(sj, dict):
                errors.append(f"{ctx}/summary.json: root must be a JSON object")
        if isinstance(sj, dict):
            parsed_summary = sj
            runs_n = strict_int(sj, "runs", f"{ctx}/summary.json", errors, non_negative=True)
            if runs_n is not None and runs_n != expected_n:
                errors.append(f"{ctx}/summary.json: runs count mismatch")
            meta = sj.get("meta")
            if not isinstance(meta, dict):
                errors.append(f"{ctx}/summary.json: missing meta object")
            else:
                if not isinstance(meta.get("harness"), str) or not SAFE_TOKEN_RE.match(meta["harness"]):
                    errors.append(f"{ctx}/summary.json: invalid meta.harness")
                if not isinstance(meta.get("generator"), str) or not SAFE_TOKEN_RE.match(meta["generator"]):
                    errors.append(f"{ctx}/summary.json: invalid meta.generator")
                if meta.get("commit") != full_sha:
                    errors.append(f"{ctx}/summary.json: commit SHA mismatch")
                if meta.get("label") != short:
                    errors.append(f"{ctx}/summary.json: label mismatch")
                hrev = meta.get("harness_rev")
                if not isinstance(hrev, str) or not HEX_PREFIX_RE.match(hrev) or not harness_sha.startswith(hrev):
                    errors.append(f"{ctx}/summary.json: harness_rev mismatch")
                seed_v = strict_int(meta, "seed", f"{ctx}/summary.json.meta", errors, non_negative=True)
                in_list = _validate_inputs_list(meta.get("inputs"), f"{ctx}/summary.json.meta", errors)
                mix_v = _validate_mix_obj(meta.get("mix"), f"{ctx}/summary.json.meta", errors)
                core_b = _validate_binary_obj(
                    meta.get("core"), artifact_hashes.get(f"{short}/picket-core"), f"{ctx}/summary.json.meta", "core", errors
                )
                edge_b = _validate_binary_obj(
                    meta.get("edge"), artifact_hashes.get(f"{short}/picket-edge"), f"{ctx}/summary.json.meta", "edge", errors
                )
                _validate_machine_obj(meta.get("machine"), machine_kv, f"{ctx}/summary.json.meta", errors)
                prof_meta = meta.get("profile")
                sel_prof = _select_profile_params(prof_meta)
                sel_mach = _select_machine_summary(meta.get("machine"))
                if not isinstance(prof_meta, dict) or sel_prof is None:
                    errors.append(f"{ctx}/summary.json: missing or invalid meta.profile")
                else:
                    if prof_meta.get("name") != profile:
                        errors.append(f"{ctx}/summary.json: profile name mismatch")
                    if prof_meta.get("restart") is not expect_restart:
                        errors.append(f"{ctx}/summary.json: profile restart flag mismatch")
                if None not in (seed_v, in_list, mix_v, core_b, edge_b, sel_prof, sel_mach):
                    assert in_list is not None
                    clean_meta = {
                        "harness": meta.get("harness"),
                        "harness_rev": hrev,
                        "generator": meta.get("generator"),
                        "label": short,
                        "commit": full_sha,
                        "core": core_b,
                        "edge": edge_b,
                        "profile": sel_prof,
                        "seed": seed_v,
                        "mix": mix_v,
                        "inputs": [
                            {"feed": f, "format": fmt, "rules": r, "bytes": b, "sha256": s}
                            for f, fmt, r, b, s in in_list
                        ],
                        "machine": sel_mach,
                    }
            mets = sj.get("metrics")
            if not isinstance(mets, dict) or not mets:
                errors.append(f"{ctx}/summary.json: missing metrics map")
            else:
                for req_metric, req_unit in REQUIRED_SUMMARY_METRICS:
                    mval = mets.get(req_metric)
                    if not isinstance(mval, dict):
                        errors.append(f"{ctx}/summary.json: missing or invalid metric {req_metric}")
                        continue
                    if mval.get("unit") != req_unit:
                        errors.append(f"{ctx}/summary.json: canonical unit mismatch for {req_metric}")
                    m_med = strict_float(mval, "median", f"{ctx}/summary.json.{req_metric}", errors, non_negative=True)
                    m_min = strict_float(mval, "min", f"{ctx}/summary.json.{req_metric}", errors, non_negative=True)
                    m_max = strict_float(mval, "max", f"{ctx}/summary.json.{req_metric}", errors, non_negative=True)
                    if None not in (m_med, m_min, m_max):
                        assert m_med is not None and m_min is not None and m_max is not None
                        if not (m_min <= m_med + 1e-6 and m_med <= m_max + 1e-6):
                            errors.append(f"{ctx}/summary.json: unordered min/median/max for {req_metric}")
                    if mval.get("spread_pct") is not None:
                        strict_float(mval, "spread_pct", f"{ctx}/summary.json.{req_metric}", errors, non_negative=True)
                    vals = mval.get("values")
                    if (
                        not isinstance(vals, list)
                        or len(vals) != expected_n
                        or any(
                            isinstance(x, bool)
                            or not isinstance(x, (int, float))
                            or not math.isfinite(float(x))
                            or float(x) < 0.0
                            for x in vals
                        )
                    ):
                        errors.append(f"{ctx}/summary.json: invalid values array for {req_metric}")

    if not (out_dir / smd_rel).is_file():
        errors.append(f"{ctx}: missing summary.md")
    else:
        smd_text = (out_dir / smd_rel).read_text(encoding="utf-8", errors="replace")
        privacy_errors.extend(check_privacy_text(smd_text, str(smd_rel)))
        if not smd_text.strip() or "# Workload baseline:" not in smd_text or short not in smd_text:
            errors.append(f"{ctx}/summary.md: missing expected baseline header or commit label")

    return parsed_summary, clean_meta


def _validate_repeat_meta_binding(
    run_doc: dict[str, Any],
    summary_meta: dict[str, Any] | None,
    machine_kv: dict[str, str],
    artifact_hashes: dict[str, str],
    short: str,
    full_sha: str,
    harness_sha: str,
    profile: str,
    expect_restart: bool,
    ctx: str,
    errors: list[str],
) -> None:
    rm = run_doc.get("meta")
    if not isinstance(rm, dict):
        errors.append(f"{ctx}: missing per-repeat provenance meta")
        return
    if rm.get("commit") != full_sha or rm.get("label") != short:
        errors.append(f"{ctx}: repeat commit/label provenance mismatch")
    hrev = rm.get("harness_rev")
    if not isinstance(hrev, str) or not HEX_PREFIX_RE.match(hrev) or not harness_sha.startswith(hrev):
        errors.append(f"{ctx}: repeat harness_rev provenance mismatch")
    _validate_binary_obj(rm.get("core"), artifact_hashes.get(f"{short}/picket-core"), f"{ctx}.meta", "core", errors)
    _validate_binary_obj(rm.get("edge"), artifact_hashes.get(f"{short}/picket-edge"), f"{ctx}.meta", "edge", errors)
    r_inputs = _validate_inputs_list(rm.get("inputs"), f"{ctx}.meta", errors)
    _validate_mix_obj(rm.get("mix"), f"{ctx}.meta", errors)
    r_seed = strict_int(rm, "seed", f"{ctx}.meta", errors, non_negative=True)
    _validate_machine_obj(rm.get("machine"), machine_kv, f"{ctx}.meta", errors)
    r_prof = rm.get("profile")
    if not isinstance(r_prof, dict) or r_prof.get("name") != profile or r_prof.get("restart") is not expect_restart:
        errors.append(f"{ctx}: repeat profile provenance mismatch")

    if isinstance(summary_meta, dict):
        for k in ("harness", "harness_rev", "generator", "label", "commit", "profile", "mix"):
            if rm.get(k) != summary_meta.get(k):
                errors.append(f"{ctx}: repeat meta.{k} does not match summary.json")
        if r_seed is not None and rm.get("seed") != summary_meta.get("seed"):
            errors.append(f"{ctx}: repeat meta.seed does not match summary.json")
        if r_inputs is not None and rm.get("inputs") != summary_meta.get("inputs"):
            errors.append(f"{ctx}: repeat ordered inputs do not match summary.json")
        if rm.get("core") != summary_meta.get("core") or rm.get("edge") != summary_meta.get("edge"):
            errors.append(f"{ctx}: repeat binary metadata does not match summary.json")


def _check_summary_aggregate_matches(
    summary_doc: dict[str, Any] | None,
    recomputed: dict[str, list[float]],
    ctx: str,
    errors: list[str],
) -> None:
    if not isinstance(summary_doc, dict) or not isinstance(summary_doc.get("metrics"), dict):
        return
    mets = summary_doc["metrics"]
    for key, vals in recomputed.items():
        if not vals:
            continue
        mval = mets.get(key)
        if not isinstance(mval, dict):
            continue
        raw_vals = mval.get("values")
        if isinstance(raw_vals, list) and len(raw_vals) == len(vals):
            for idx, (got_v, exp_v) in enumerate(zip(raw_vals, vals)):
                if (
                    isinstance(got_v, bool)
                    or not isinstance(got_v, (int, float))
                    or not math.isfinite(float(got_v))
                    or abs(float(got_v) - exp_v) > 0.01
                ):
                    errors.append(f"{ctx}: summary.json {key}.values[{idx}] disagrees with repeat order/value")
                    break
        exp_med = statistics.median(vals)
        exp_min = min(vals)
        exp_max = max(vals)
        for field, exp in (("median", exp_med), ("min", exp_min), ("max", exp_max)):
            got = mval.get(field)
            if isinstance(got, (int, float)) and not isinstance(got, bool) and math.isfinite(float(got)):
                if abs(float(got) - exp) > 0.01:
                    errors.append(f"{ctx}: summary.json {key}.{field} disagrees with repeat values")
        if exp_med > 0.0:
            exp_spread = (exp_max - exp_min) / exp_med * 100.0
            got_sp = mval.get("spread_pct")
            if isinstance(got_sp, (int, float)) and not isinstance(got_sp, bool) and math.isfinite(float(got_sp)):
                if abs(float(got_sp) - exp_spread) > 0.05:
                    errors.append(f"{ctx}: summary.json {key}.spread_pct disagrees with repeat values")


def _fmt_metric_num(val: float, unit: str) -> str:
    if unit == "samples":
        return f"{val:.1f}"
    return f"{val:.2f}"


def _render_canonical_summary_md(
    profile: str,
    short: str,
    full_sha: str,
    recomputed_summary: dict[str, Any],
) -> str:
    phase = "post-restart" if profile == "standard" else "no-restart control"
    lines = [
        f"# Workload baseline: {short}\n",
        f"- profile: `{profile}` ({phase}), commit `{full_sha}`, runs: {recomputed_summary['runs']}",
        f"- contended phases: {', '.join(recomputed_summary['contended']) if recomputed_summary['contended'] else 'none'}\n",
        "| metric | unit | median | min | max | spread % |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for mname, mobj in recomputed_summary["metrics"].items():
        unit = mobj["unit"]
        sp = mobj.get("spread_pct")
        sp_s = f"{sp:.2f}" if isinstance(sp, (int, float)) and not isinstance(sp, bool) else "n/a"
        lines.append(
            f"| `{mname}` | {unit} | {_fmt_metric_num(mobj['median'], unit)} | "
            f"{_fmt_metric_num(mobj['min'], unit)} | {_fmt_metric_num(mobj['max'], unit)} | {sp_s} |"
        )
    return "\n".join(lines) + "\n"


def _render_canonical_compare_md(
    profile: str,
    base_short: str,
    target_short: str,
    base_summary: dict[str, Any],
    target_summary: dict[str, Any],
    base_raw_medians: dict[str, float],
    target_raw_medians: dict[str, float],
) -> str:
    phase = "post-restart" if profile == "standard" else "no-restart control"
    lines = [
        f"# Comparison (`{profile}`, {phase}): `{base_short}` vs `{target_short}`\n",
        "| metric | unit | base median [min–max] | target median [min–max] | delta | change % |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for mname in base_summary["metrics"]:
        if mname not in target_summary["metrics"]:
            continue
        bm = base_summary["metrics"][mname]
        tm = target_summary["metrics"][mname]
        unit = bm["unit"]
        b_raw = base_raw_medians.get(mname, float(bm["median"]))
        t_raw = target_raw_medians.get(mname, float(tm["median"]))
        delta = t_raw - b_raw
        if b_raw > 0.0:
            pct_s = f"{(delta / b_raw * 100.0):+.2f}%"
        elif t_raw == 0.0:
            pct_s = "+0.00%"
        else:
            pct_s = "n/a (from 0)"
        delta_s = f"{delta:+.1f}" if unit == "samples" else f"{delta:+.2f}"
        lines.append(
            f"| `{mname}` | {unit} | {_fmt_metric_num(bm['median'], unit)} "
            f"[{_fmt_metric_num(bm['min'], unit)}–{_fmt_metric_num(bm['max'], unit)}] | "
            f"{_fmt_metric_num(tm['median'], unit)} "
            f"[{_fmt_metric_num(tm['min'], unit)}–{_fmt_metric_num(tm['max'], unit)}] | "
            f"{delta_s} | {pct_s} |"
        )
    return "\n".join(lines) + "\n"


def _sanitize_diag_list(entries: list[str], fallback: str) -> list[str]:
    clean: list[str] = []
    for entry in entries:
        if (
            isinstance(entry, str)
            and SAFE_DIAG_RE.match(entry)
            and not check_privacy_text(entry, "diag")
        ):
            clean.append(entry)
        else:
            clean.append(fallback)
    return clean


def _write_private_diag(out_dir: Path, errors: list[str], privacy_errors: list[str]) -> None:
    """Write strictly sanitized field/rule-only failure diagnostics into mode-0700 .private-diag."""
    diag_dir = out_dir / ".private-diag"
    diag_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(diag_dir, 0o700)
    doc = {
        "complete": False,
        "validation_errors": _sanitize_diag_list(errors, "validation rule failed"),
        "privacy_errors": _sanitize_diag_list(privacy_errors, "privacy rule triggered"),
    }
    p = diag_dir / "failure-summary.json"
    p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    os.chmod(p, 0o600)


def cmd_summarize(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    publish_dir = Path(args.publish_dir)
    if publish_dir.exists():
        print("error: publish_dir already exists; refusing to overwrite", file=sys.stderr)
        return 2

    errors: list[str] = []
    privacy_errors: list[str] = []
    # Every published file is generated/re-emitted from validated schema-approved data.
    publish_files: dict[Path, str] = {}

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
    hashes_path = out_dir / "artifact-hashes.txt"
    machine_kv: dict[str, str] = {}
    clean_machine_text = ""
    clean_elf_text = ""
    artifact_hashes: dict[str, str] = {}

    if not machine_path.is_file():
        errors.append("missing machine.txt")
    else:
        privacy_errors.extend(check_privacy_text(machine_path.read_text(encoding="utf-8", errors="replace"), "machine.txt"))
        machine_kv, clean_machine_text = validate_and_select_machine(machine_path, args, settle_s, errors)
        publish_files[Path("machine.txt")] = clean_machine_text
    if not elf_path.is_file():
        errors.append("missing elf-sizes.txt")
    else:
        privacy_errors.extend(check_privacy_text(elf_path.read_text(encoding="utf-8", errors="replace"), "elf-sizes.txt"))
        clean_elf_text = validate_and_select_elf_sizes(elf_path, shorts, errors)
        publish_files[Path("elf-sizes.txt")] = clean_elf_text
    if not hashes_path.is_file():
        errors.append("missing artifact-hashes.txt")
    else:
        privacy_errors.extend(
            check_privacy_text(hashes_path.read_text(encoding="utf-8", errors="replace"), "artifact-hashes.txt")
        )
        artifact_hashes, clean_hashes_text = validate_and_select_artifact_hashes(hashes_path, shorts, errors)
        publish_files[Path("artifact-hashes.txt")] = clean_hashes_text

    summary: dict[str, Any] = {
        "base_sha": args.base_sha,
        "target_sha": args.target_sha,
        "harness_sha": args.harness_sha,
        "settle_s": settle_s,
        "artifact_hashes": artifact_hashes,
        "profiles": {},
        "heaptrack": None,
        "complete": False,
        "validation_errors": [],
    }

    expected_profiles = [
        ("standard", int(args.standard_repeats), True),
        ("fanout", int(args.fanout_repeats), False),
    ]
    standard_target_meta: dict[str, Any] | None = None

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
                cmp_text = cmp_path.read_text(encoding="utf-8", errors="replace")
                privacy_errors.extend(check_privacy_text(cmp_text, str(cmp_rel)))
                if not cmp_text.strip() or base_short not in cmp_text or target_short not in cmp_text:
                    errors.append(f"{profile}: comparison file lacks expected commit labels")
            else:
                errors.append(f"{profile}: missing comparison file {cmp_rel}")

        profile_baseline_binding: dict[str, Any] | None = None
        recomputed_commit_summaries: dict[str, dict[str, Any]] = {}
        raw_commit_medians: dict[str, dict[str, float]] = {}
        repeat_smaps_by_short: dict[str, list[dict[str, Any]]] = {}

        for short, full_sha in commit_pairs:
            cdir = pdir / short
            if not cdir.is_dir():
                errors.append(f"{profile}/{short}: missing commit results directory")
                continue
            parsed_summary, clean_meta = validate_commit_summary_files(
                out_dir,
                profile,
                short,
                full_sha,
                args.harness_sha,
                expected_n,
                expect_restart,
                machine_kv,
                artifact_hashes,
                errors,
                privacy_errors,
            )
            summary_meta = parsed_summary.get("meta") if isinstance(parsed_summary, dict) else None
            if isinstance(summary_meta, dict):
                if profile == "standard" and short == target_short:
                    standard_target_meta = summary_meta
                cur_binding = {
                    "harness": summary_meta.get("harness"),
                    "harness_rev": summary_meta.get("harness_rev"),
                    "generator": summary_meta.get("generator"),
                    "seed": summary_meta.get("seed"),
                    "profile": summary_meta.get("profile"),
                    "inputs": summary_meta.get("inputs"),
                    "mix": summary_meta.get("mix"),
                }
                if profile_baseline_binding is None:
                    profile_baseline_binding = cur_binding
                elif cur_binding != profile_baseline_binding:
                    errors.append(f"{profile}/{short}: harness/inputs/seed/profile differs across commits")

            expected_run_files = {f"run-{r}.json" for r in range(1, expected_n + 1)}
            actual_run_files = {p.name for p in cdir.glob("run-*.json") if p.is_file()}
            if actual_run_files - expected_run_files:
                errors.append(f"{profile}/{short}: unexpected extra repeat files present")

            hwm: list[float] = []
            settle_hwm: list[float] = []
            rss_med: list[float] = []
            rss_min: list[float] = []
            rss_max: list[float] = []
            rss_start: list[float] = []
            rss_end: list[float] = []
            anon_med: list[float] = []
            file_med: list[float] = []
            settle_dur: list[float] = []
            settle_samples: list[float] = []
            repeat_smaps: list[dict[str, Any]] = []
            top_sample: list[dict[str, Any]] = []
            contended: list[str] = []
            interval_ms: int | None = None

            for rep in range(1, expected_n + 1):
                rel = Path(profile) / short / f"run-{rep}.json"
                rp = out_dir / rel
                ctx = f"{profile}/{short}/run-{rep}"
                if not rp.is_file():
                    errors.append(f"{ctx}: missing repeat file")
                    continue
                raw_rp_text = rp.read_text(encoding="utf-8", errors="replace")
                privacy_errors.extend(check_privacy_text(raw_rp_text, str(rel)))
                try:
                    d = json.loads(raw_rp_text, parse_constant=_reject_nonfinite)
                except Exception:
                    errors.append(f"{ctx}: invalid JSON")
                    continue
                if not isinstance(d, dict):
                    errors.append(f"{ctx}: invalid JSON root")
                    continue
                rep_field = d.get("repeat")
                if isinstance(rep_field, bool) or rep_field != rep:
                    errors.append(f"{ctx}: repeat field mismatch")
                run_errs = d.get("errors")
                if not isinstance(run_errs, list):
                    errors.append(f"{ctx}: invalid errors field")
                elif run_errs:
                    errors.append(f"{ctx}: run recorded {len(run_errs)} error(s)")

                _validate_repeat_meta_binding(
                    d,
                    summary_meta if isinstance(summary_meta, dict) else None,
                    machine_kv,
                    artifact_hashes,
                    short,
                    full_sha,
                    args.harness_sha,
                    profile,
                    expect_restart,
                    ctx,
                    errors,
                )

                raw_phases = d.get("phases")
                if not isinstance(raw_phases, list):
                    errors.append(f"{ctx}: missing phases list")
                    raw_phases = []
                phases = {
                    ph["name"]: ph for ph in raw_phases if isinstance(ph, dict) and isinstance(ph.get("name"), str)
                }
                run_core = phases.get("run", {}).get("resources", {}).get("procs", {}).get("core")
                hv: float | None = None
                if not isinstance(run_core, dict):
                    errors.append(f"{ctx}: missing run.core.hwm")
                else:
                    hv = strict_float(run_core, "hwm_mib", ctx, errors, non_negative=True)
                    if hv is not None:
                        hwm.append(hv)

                rep_contended: list[dict[str, Any]] = []
                for ph in raw_phases:
                    if isinstance(ph, dict) and ph.get("contended") and ph.get("name") != "run":
                        pname = ph.get("name")
                        if pname not in ALLOWED_PHASES:
                            errors.append(f"{ctx}: unknown phase name in contended list")
                            continue
                        res_obj = ph.get("resources") if isinstance(ph.get("resources"), dict) else {}
                        fcpu = res_obj.get("foreign_cpu_mean")
                        if isinstance(fcpu, (int, float)) and not isinstance(fcpu, bool) and math.isfinite(fcpu):
                            contended.append(f"run-{rep}/{pname} ({fcpu:.2f} cores)")
                            rep_contended.append({"phase": pname, "foreign_cpu_mean": round(float(fcpu), 3)})
                        else:
                            errors.append(f"{ctx}: invalid numeric field foreign_cpu_mean")

                sc = d.get("settled_core")
                if not isinstance(sc, dict):
                    errors.append(f"{ctx}: missing settled_core")
                    continue

                if not isinstance(sc.get("condition"), str) or not sc["condition"].strip():
                    errors.append(f"{ctx}: invalid condition field")

                iv = strict_int(sc, "sample_interval_ms", ctx, errors, non_negative=True)
                if iv is not None:
                    if iv < 1 or iv > 60_000:
                        errors.append(f"{ctx}: sample_interval_ms must be between 1 and 60000")
                        iv = None
                    elif interval_ms is None:
                        interval_ms = iv
                    elif interval_ms != iv:
                        errors.append(f"{ctx}: inconsistent sample_interval_ms across repeats")
                if sc.get("drain_deadline_hit") is not False:
                    errors.append(f"{ctx}: drain hit deadline before settling")
                if sc.get("drain_quiet_met") is not True:
                    errors.append(f"{ctx}: drain_quiet_met is not true")
                if sc.get("drain_heartbeat_seen") is not True:
                    errors.append(f"{ctx}: drain_heartbeat_seen is not true")
                qs = strict_int(sc, "drain_quiet_samples", ctx, errors, non_negative=True)
                if qs is not None and qs < 2:
                    errors.append(f"{ctx}: insufficient confirmed quiet drain samples")
                sf = strict_int(sc, "drain_scrape_failures", ctx, errors, non_negative=True)
                lr = strict_int(sc, "drain_log_resets", ctx, errors, non_negative=True)
                if lr is not None and lr != 0:
                    errors.append(f"{ctx}: log counter reset observed during drain")
                if sc.get("shutdown_graceful") is not True:
                    errors.append(f"{ctx}: core shutdown was not graceful")
                if sc.get("shutdown_forced") is not False:
                    errors.append(f"{ctx}: core shutdown required forced termination")
                sd_rc = strict_int(sc, "shutdown_exit_code", ctx, errors, non_negative=True)
                if sd_rc is not None and sd_rc != 0:
                    errors.append(f"{ctx}: core shutdown exit code is not 0")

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
                dur = strict_float(sc, "duration_s", ctx, errors, non_negative=True)
                nsamp = strict_int(sc, "samples", ctx, errors, non_negative=True)
                if dur is not None and dur < min_duration_s:
                    errors.append(f"{ctx}: settled window too short ({dur:.2f}s < {min_duration_s:.2f}s)")
                if ws_run is not None and we_run is not None:
                    clock_span = we_run - ws_run
                    if not (ws_run < we_run) or clock_span < min_duration_s:
                        errors.append(f"{ctx}: invalid or too-short settled window clock span")
                    elif dur is not None and abs(clock_span - dur) > max(0.5, 0.1 * dur):
                        errors.append(f"{ctx}: settled window clock span disagrees with duration_s")
                if nsamp is not None and nsamp < min_samples:
                    errors.append(f"{ctx}: too few settled samples ({nsamp} < {min_samples})")

                h_start = strict_float(sc, "hwm_start_mib", ctx, errors, non_negative=True)
                h_end = strict_float(sc, "hwm_end_mib", ctx, errors, non_negative=True)
                r_med = strict_float(sc, "rss_median_mib", ctx, errors, non_negative=True)
                r_min = strict_float(sc, "rss_min_mib", ctx, errors, non_negative=True)
                r_max = strict_float(sc, "rss_max_mib", ctx, errors, non_negative=True)
                r_start = strict_float(sc, "rss_start_mib", ctx, errors, non_negative=True)
                r_end = strict_float(sc, "rss_end_mib", ctx, errors, non_negative=True)
                a_med = strict_float(sc, "rss_anon_median_mib", ctx, errors, non_negative=True)
                a_min = strict_float(sc, "rss_anon_min_mib", ctx, errors, non_negative=True)
                a_max = strict_float(sc, "rss_anon_max_mib", ctx, errors, non_negative=True)
                a_end = strict_float(sc, "rss_anon_end_mib", ctx, errors, non_negative=True)
                f_med = strict_float(sc, "rss_file_median_mib", ctx, errors, non_negative=True)
                f_min = strict_float(sc, "rss_file_min_mib", ctx, errors, non_negative=True)
                f_max = strict_float(sc, "rss_file_max_mib", ctx, errors, non_negative=True)
                f_end = strict_float(sc, "rss_file_end_mib", ctx, errors, non_negative=True)
                sh_med = strict_float(sc, "rss_shmem_median_mib", ctx, errors, non_negative=True)

                order_ok = True
                if None not in (h_start, h_end):
                    assert h_start is not None and h_end is not None
                    if h_start > h_end + 1e-6:
                        errors.append(f"{ctx}: hwm_start_mib exceeds hwm_end_mib")
                        order_ok = False
                if None not in (r_min, r_med, r_max, r_start, r_end):
                    assert r_min is not None and r_med is not None and r_max is not None
                    assert r_start is not None and r_end is not None
                    if not (
                        r_min <= r_med + 1e-6
                        and r_med <= r_max + 1e-6
                        and r_min <= r_start + 1e-6
                        and r_start <= r_max + 1e-6
                        and r_min <= r_end + 1e-6
                        and r_end <= r_max + 1e-6
                    ):
                        errors.append(f"{ctx}: unordered settled RSS min/median/max/start/end")
                        order_ok = False
                if None not in (a_min, a_med, a_max, a_end):
                    assert a_min is not None and a_med is not None and a_max is not None and a_end is not None
                    if not (
                        a_min <= a_med + 1e-6
                        and a_med <= a_max + 1e-6
                        and a_min <= a_end + 1e-6
                        and a_end <= a_max + 1e-6
                    ):
                        errors.append(f"{ctx}: unordered settled RSS anon min/median/max/end")
                        order_ok = False
                if None not in (f_min, f_med, f_max, f_end):
                    assert f_min is not None and f_med is not None and f_max is not None and f_end is not None
                    if not (
                        f_min <= f_med + 1e-6
                        and f_med <= f_max + 1e-6
                        and f_min <= f_end + 1e-6
                        and f_end <= f_max + 1e-6
                    ):
                        errors.append(f"{ctx}: unordered settled RSS file min/median/max/end")
                        order_ok = False
                if None not in (r_max, h_end):
                    assert r_max is not None and h_end is not None
                    if r_max > h_end + 0.05:
                        errors.append(f"{ctx}: settled rss_max_mib exceeds hwm_end_mib")
                        order_ok = False
                if None not in (h_end, hv):
                    assert h_end is not None and hv is not None
                    if h_end > hv + 0.05:
                        errors.append(f"{ctx}: settled hwm_end_mib exceeds run.core.hwm")
                        order_ok = False

                clean_smaps = validate_and_select_smaps(sc.get("smaps"), ctx, errors)
                if clean_smaps is not None:
                    repeat_smaps.append(clean_smaps)
                    if not top_sample:
                        top_sample = clean_smaps["top_mappings"]

                if order_ok and sd_rc == 0 and None not in (
                    hv,
                    iv,
                    qs,
                    sf,
                    lr,
                    ws_run,
                    we_run,
                    dur,
                    nsamp,
                    h_start,
                    h_end,
                    r_med,
                    r_min,
                    r_max,
                    r_start,
                    r_end,
                    a_med,
                    a_min,
                    a_max,
                    a_end,
                    f_med,
                    f_min,
                    f_max,
                    f_end,
                    sh_med,
                    clean_smaps,
                ):
                    assert dur is not None and nsamp is not None and h_end is not None
                    assert r_med is not None and r_min is not None and r_max is not None
                    assert r_start is not None and r_end is not None and a_med is not None and f_med is not None
                    settle_dur.append(dur)
                    settle_samples.append(float(nsamp))
                    settle_hwm.append(h_end)
                    rss_med.append(r_med)
                    rss_min.append(r_min)
                    rss_max.append(r_max)
                    rss_start.append(r_start)
                    rss_end.append(r_end)
                    anon_med.append(a_med)
                    file_med.append(f_med)

                    # Emit ONLY schema-approved public per-repeat JSON (never raw upstream JSON).
                    public_repeat = {
                        "repeat": rep,
                        "profile": profile,
                        "commit": full_sha,
                        "label": short,
                        "core_sha256": artifact_hashes.get(f"{short}/picket-core"),
                        "edge_sha256": artifact_hashes.get(f"{short}/picket-edge"),
                        "run_core_hwm_mib": round(hv, 3),
                        "contended_phases": rep_contended,
                        "settled_core": {
                            "condition": "drained (quiet confirmed and post-load edge heartbeat received)",
                            "drain_quiet_met": True,
                            "drain_heartbeat_seen": True,
                            "drain_deadline_hit": False,
                            "drain_quiet_samples": qs,
                            "drain_scrape_failures": sf,
                            "drain_log_resets": lr,
                            "restarted": expect_restart,
                            "shutdown_graceful": True,
                            "shutdown_forced": False,
                            "shutdown_exit_code": sd_rc,
                            "core_exe_name": "picket-core",
                            "pids_seen": 1,
                            "pid_matches_expected": True,
                            "core_start_clock_verified": True,
                            "sample_interval_ms": iv,
                            "target_duration_s": settle_s,
                            "duration_s": round(dur, 3),
                            "window_start_since_core_start_s": round(ws_run, 3),
                            "window_end_since_core_start_s": round(we_run, 3),
                            "samples": nsamp,
                            "hwm_start_mib": round(h_start, 3),
                            "hwm_end_mib": round(h_end, 3),
                            "rss_median_mib": round(r_med, 3),
                            "rss_min_mib": round(r_min, 3),
                            "rss_max_mib": round(r_max, 3),
                            "rss_start_mib": round(r_start, 3),
                            "rss_end_mib": round(r_end, 3),
                            "rss_anon_median_mib": round(a_med, 3),
                            "rss_anon_min_mib": round(a_min, 3),
                            "rss_anon_max_mib": round(a_max, 3),
                            "rss_anon_end_mib": round(a_end, 3),
                            "rss_file_median_mib": round(f_med, 3),
                            "rss_file_min_mib": round(f_min, 3),
                            "rss_file_max_mib": round(f_max, 3),
                            "rss_file_end_mib": round(f_end, 3),
                            "rss_shmem_median_mib": round(sh_med, 3),
                            "smaps": clean_smaps,
                        },
                    }
                    publish_files[rel] = json.dumps(public_repeat, indent=2) + "\n"

            repeat_smaps_by_short[short] = repeat_smaps

            if len(rss_med) != expected_n or len(hwm) != expected_n:
                errors.append(
                    f"{profile}/{short}: incomplete valid settled repeat count ({len(rss_med)}/{expected_n})"
                )
            else:
                _check_summary_aggregate_matches(
                    parsed_summary,
                    {
                        "run.core.hwm": hwm,
                        "settle.core.hwm": settle_hwm,
                        "settle.core.rss_median": rss_med,
                        "settle.core.rss_anon_median": anon_med,
                        "settle.core.rss_file_median": file_med,
                    },
                    f"{profile}/{short}",
                    errors,
                )

                # Recompute canonical public summary.json and summary.md from validated raw repeats.
                recomputed_metrics: dict[str, dict[str, Any]] = {}
                commit_raw_med: dict[str, float] = {}
                for mname, munit, mvals, dec in (
                    ("run.core.hwm", "MiB", hwm, 3),
                    ("settle.core.hwm", "MiB", settle_hwm, 3),
                    ("settle.core.rss_median", "MiB", rss_med, 3),
                    ("settle.core.rss_min", "MiB", rss_min, 3),
                    ("settle.core.rss_max", "MiB", rss_max, 3),
                    ("settle.core.rss_start", "MiB", rss_start, 3),
                    ("settle.core.rss_end", "MiB", rss_end, 3),
                    ("settle.core.rss_anon_median", "MiB", anon_med, 3),
                    ("settle.core.rss_file_median", "MiB", file_med, 3),
                    ("settle.core.duration", "s", settle_dur, 3),
                    ("settle.core.samples", "samples", settle_samples, 1),
                ):
                    mr = med_range(mvals, decimals=dec)
                    assert mr is not None
                    recomputed_metrics[mname] = {"unit": munit, **mr}
                    commit_raw_med[mname] = statistics.median(mvals)
                raw_commit_medians[short] = commit_raw_med
                recomputed_summary = {
                    "meta": clean_meta,
                    "runs": expected_n,
                    "contended": contended,
                    "metrics": recomputed_metrics,
                }
                recomputed_commit_summaries[short] = recomputed_summary
                publish_files[Path(profile) / short / "summary.json"] = (
                    json.dumps(recomputed_summary, indent=2) + "\n"
                )
                publish_files[Path(profile) / short / "summary.md"] = _render_canonical_summary_md(
                    profile, short, full_sha, recomputed_summary
                )

            summary["profiles"][profile][short] = {
                "expected_runs": expected_n,
                "valid_settled_runs": len(rss_med),
                "condition": "drained (quiet confirmed and post-load edge heartbeat received)",
                "sample_interval_ms": interval_ms,
                "duration_s": med_range(settle_dur),
                "samples": med_range(settle_samples, decimals=1),
                "run_core_hwm_mib": med_range(hwm),
                "settle_core_hwm_mib": med_range(settle_hwm),
                "settle_rss_median_mib": med_range(rss_med),
                "settle_rss_min_mib": med_range(rss_min),
                "settle_rss_max_mib": med_range(rss_max),
                "settle_rss_start_mib": med_range(rss_start),
                "settle_rss_end_mib": med_range(rss_end),
                "settle_anon_median_mib": med_range(anon_med),
                "settle_file_median_mib": med_range(file_med),
                "smaps_evidence": "present" if len(repeat_smaps) == expected_n else "missing",
                "smaps_rss_mib": None,
                "smaps_anon_mib": None,
                "contended": contended,
                "sample_top_mappings": top_sample if len(repeat_smaps) == expected_n else None,
            }

        # Include all observed mapping categories across all repeats of the profile, keeping
        # missing smaps evidence (None) strictly distinct from known zero-KiB categories (0.0).
        profile_smaps_cats = sorted(
            {
                cname
                for sm_list in repeat_smaps_by_short.values()
                for sm in sm_list
                for cname in sm["categories"].keys()
            }
        )
        for short, _ in commit_pairs:
            if short not in summary["profiles"][profile]:
                continue
            sm_list = repeat_smaps_by_short.get(short, [])
            if len(sm_list) == expected_n:
                summary["profiles"][profile][short]["smaps_rss_mib"] = {
                    cname: med_range(
                        [
                            sm["categories"][cname]["rss_kib"] / 1024.0 if cname in sm["categories"] else 0.0
                            for sm in sm_list
                        ]
                    )
                    for cname in profile_smaps_cats
                }
                summary["profiles"][profile][short]["smaps_anon_mib"] = {
                    cname: med_range(
                        [
                            sm["categories"][cname]["anonymous_kib"] / 1024.0 if cname in sm["categories"] else 0.0
                            for sm in sm_list
                        ]
                    )
                    for cname in profile_smaps_cats
                }

        if len(shorts) == 2 and base_short in recomputed_commit_summaries and target_short in recomputed_commit_summaries:
            publish_files[Path(profile) / f"compare-{base_short}-{target_short}.md"] = (
                _render_canonical_compare_md(
                    profile,
                    base_short,
                    target_short,
                    recomputed_commit_summaries[base_short],
                    recomputed_commit_summaries[target_short],
                    raw_commit_medians[base_short],
                    raw_commit_medians[target_short],
                )
            )

    # Validate heaptrack attribution ONLY when requested; omit all heaptrack files when disabled.
    ht_requested = args.heaptrack_requested == 1
    ht_status_rel = Path("heaptrack/status.json")
    ht_sum_rel = Path("heaptrack/restarted-core-summary.txt")
    ht_mas_rel = Path("heaptrack/restarted-core-massif.txt")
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

    if ht_requested:
        ht_status_path = out_dir / ht_status_rel
        selected_ht: dict[str, Any] | None = None
        if ht_status_path.is_file():
            raw_ht_st = ht_status_path.read_text(encoding="utf-8", errors="replace")
            privacy_errors.extend(check_privacy_text(raw_ht_st, str(ht_status_rel)))
            try:
                loaded = json.loads(raw_ht_st, parse_constant=_reject_nonfinite)
                if isinstance(loaded, dict):
                    unknown_ht = set(loaded.keys()) - set(HT_STATUS_ALLOWED_KEYS)
                    if unknown_ht:
                        errors.append("heaptrack/status.json: unknown non-schema field present")
                    selected_ht = {k: loaded[k] for k in HT_STATUS_ALLOWED_KEYS if k in loaded}
                    ht_info.update(selected_ht)
                else:
                    errors.append("heaptrack/status.json: root must be a JSON object")
            except Exception:
                errors.append("heaptrack/status.json: invalid JSON")
        else:
            errors.append("heaptrack: requested but heaptrack/status.json is missing")

        ht_info["summary_present"] = (out_dir / ht_sum_rel).is_file()
        ht_info["massif_present"] = (out_dir / ht_mas_rel).is_file()
        ht_summary_ok = False
        ht_summary_reason: str | None = None
        if ht_info["summary_present"]:
            sum_text = (out_dir / ht_sum_rel).read_text(encoding="utf-8", errors="replace")
            privacy_errors.extend(check_privacy_text(sum_text, str(ht_sum_rel)))
            parsed_ht_sum, ht_summary_reason = parse_heaptrack_summary_typed(sum_text)
            if parsed_ht_sum is not None:
                ht_summary_ok = True
                publish_files[ht_sum_rel] = render_canonical_heaptrack_summary(parsed_ht_sum)
        if ht_info["massif_present"]:
            massif_text = (out_dir / ht_mas_rel).read_text(encoding="utf-8", errors="replace")
            privacy_errors.extend(check_privacy_text(massif_text, str(ht_mas_rel)))
            try:
                cmd_exe, m_unit, m_snaps = parse_massif_snapshots_typed(massif_text)
                ht_info["massif_alignment"] = parse_massif_timeline(
                    massif_text,
                    ht_info.get("window_start_since_core_start_s"),
                    ht_info.get("window_end_since_core_start_s"),
                )
                if cmd_exe in ("picket-core", "<core-bin>") and m_unit in ("s", "ms", "us") and m_snaps:
                    publish_files[ht_mas_rel] = render_canonical_massif(m_unit, m_snaps)
            except (OSError, ValueError, TypeError, OverflowError):
                errors.append(f"{ht_mas_rel}: invalid Massif timeline")

        if ht_info.get("target_sha") != args.target_sha:
            errors.append("heaptrack/status.json: target_sha mismatch")
        if ht_info.get("profile") != "standard":
            errors.append("heaptrack/status.json: profile must be standard")
        exp_core_sha = artifact_hashes.get(f"{target_short}/picket-core")
        exp_edge_sha = artifact_hashes.get(f"{target_short}/picket-edge")
        if exp_core_sha and ht_info.get("core_sha256") != exp_core_sha:
            errors.append("heaptrack/status.json: core_sha256 mismatch with artifact-hashes.txt")
        if exp_core_sha and ht_info.get("raw_exe_sha256") != exp_core_sha:
            errors.append("heaptrack/status.json: raw lowercase x binary digest mismatch")
        if ht_info.get("raw_exe_basename") != "picket-core":
            errors.append("heaptrack/status.json: raw lowercase x executable is not picket-core")
        if exp_edge_sha and ht_info.get("edge_sha256") != exp_edge_sha:
            errors.append("heaptrack/status.json: edge_sha256 mismatch with artifact-hashes.txt")

        ht_hrev = ht_info.get("harness_rev")
        if not isinstance(ht_hrev, str) or not HEX_PREFIX_RE.match(ht_hrev) or not args.harness_sha.startswith(ht_hrev):
            errors.append("heaptrack/status.json: invalid harness_rev")
        if not isinstance(ht_info.get("harness"), str) or not SAFE_TOKEN_RE.match(ht_info["harness"]):
            errors.append("heaptrack/status.json: invalid harness")
        if not isinstance(ht_info.get("generator"), str) or not SAFE_TOKEN_RE.match(ht_info["generator"]):
            errors.append("heaptrack/status.json: invalid generator")
        _validate_mix_obj(ht_info.get("mix"), "heaptrack/status.json", errors)
        _validate_inputs_list(ht_info.get("inputs"), "heaptrack/status.json", errors)
        if _select_profile_params(ht_info.get("profile_params")) != ht_info.get("profile_params"):
            errors.append("heaptrack/status.json: invalid profile_params")
        if _select_machine_summary(ht_info.get("machine")) != ht_info.get("machine"):
            errors.append("heaptrack/status.json: invalid machine summary")

        # Require standard target campaign metadata; never skip provenance binding when meta is null/missing.
        if not isinstance(standard_target_meta, dict):
            errors.append("heaptrack: missing standard target campaign metadata for provenance binding")
        else:
            if ht_info.get("harness") != standard_target_meta.get("harness"):
                errors.append("heaptrack/status.json: harness mismatch with standard campaign")
            if ht_info.get("harness_rev") != standard_target_meta.get("harness_rev"):
                errors.append("heaptrack/status.json: harness_rev mismatch with standard campaign")
            if ht_info.get("generator") != standard_target_meta.get("generator"):
                errors.append("heaptrack/status.json: generator mismatch with standard campaign")
            if ht_info.get("seed") != standard_target_meta.get("seed"):
                errors.append("heaptrack/status.json: seed mismatch with standard campaign")
            if ht_info.get("inputs") != standard_target_meta.get("inputs"):
                errors.append("heaptrack/status.json: ordered inputs mismatch with standard campaign")
            if ht_info.get("mix") != standard_target_meta.get("mix"):
                errors.append("heaptrack/status.json: query mix mismatch with standard campaign")
            if ht_info.get("profile_params") != _select_profile_params(standard_target_meta.get("profile")):
                errors.append("heaptrack/status.json: profile params mismatch with standard campaign")
            if ht_info.get("machine") != _select_machine_summary(standard_target_meta.get("machine")):
                errors.append("heaptrack/status.json: runner machine mismatch with standard campaign")

        ht_settle = strict_float(ht_info, "settle_s", "heaptrack/status.json", errors, non_negative=True)
        if ht_settle is not None and abs(ht_settle - settle_s) > 1e-6:
            errors.append("heaptrack/status.json: settle_s mismatch")
        ht_iv = strict_int(ht_info, "sample_interval_ms", "heaptrack/status.json", errors, non_negative=True)
        if ht_iv is not None and (ht_iv < 1 or ht_iv > 60_000):
            errors.append("heaptrack/status.json: sample_interval_ms must be between 1 and 60000")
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
        ht_sd_rc = strict_int(ht_info, "shutdown_exit_code", "heaptrack/status.json", errors, non_negative=True)
        if ht_sd_rc is not None and ht_sd_rc != 0:
            errors.append("heaptrack: profiled core shutdown exit code is not 0")
        ht_lr = strict_int(ht_info, "drain_log_resets", "heaptrack/status.json", errors, non_negative=True)
        if ht_lr is not None and ht_lr != 0:
            errors.append("heaptrack: log counter reset observed during profiled drain")
        if ht_info.get("pipeline_verified") is not True:
            errors.append("heaptrack: recording/interpretation/compression pipeline not verified")
        for flag_k in (
            "raw_compressor_stderr_clean",
            "raw_archive_verified",
            "interpret_stderr_clean",
            "archive_verified",
            "print_stderr_clean",
        ):
            if ht_info.get(flag_k) is not True:
                errors.append(f"heaptrack: {flag_k} is not true")
        for rc_key in (
            "raw_core_exit_code",
            "raw_compressor_exit_code",
            "raw_decompress_exit_code",
            "interpret_exit_code",
            "compress_exit_code",
            "print_exit_code",
        ):
            rc_val = strict_int(ht_info, rc_key, "heaptrack/status.json", errors, non_negative=True)
            if rc_val is not None and rc_val != 0:
                errors.append(f"heaptrack: stage {rc_key} non-zero")
        if ht_info.get("trace_executable") != "picket-core":
            errors.append("heaptrack: trace_executable is not picket-core")
        for cnt_k in ("trace_positive_alloc_infos", "trace_alloc_events", "trace_clock_events"):
            cnt_v = strict_int(ht_info, cnt_k, "heaptrack/status.json", errors, non_negative=True)
            if cnt_v is not None and cnt_v < 1:
                errors.append(f"heaptrack: {cnt_k} must be >= 1")

        ws = strict_float(ht_info, "window_start_since_core_start_s", "heaptrack/status.json", errors, non_negative=True)
        we = strict_float(ht_info, "window_end_since_core_start_s", "heaptrack/status.json", errors, non_negative=True)
        if ws is not None and we is not None and (not (ws < we) or (we - ws) < min_duration_s):
            errors.append("heaptrack: invalid or too-short settled window bounds relative to core start")
        if not ht_info["summary_present"]:
            errors.append("heaptrack: missing sanitized restarted-core-summary.txt")
        elif not ht_summary_ok:
            errors.append(f"heaptrack: {ht_summary_reason or 'invalid summary'}")
        if not ht_info["massif_present"]:
            errors.append("heaptrack: missing sanitized restarted-core-massif.txt")
        else:
            ma = ht_info.get("massif_alignment")
            if isinstance(ma, dict):
                if ma.get("cmd_matches_core") is not True:
                    errors.append("heaptrack: massif cmd header does not match picket-core")
                if ma.get("snapshots", 0) == 0:
                    errors.append("heaptrack: massif timeline has zero snapshots")
                if ma.get("time_unit_supported") is not True:
                    errors.append("heaptrack: massif timeline uses unsupported non-time unit")
                if ma.get("peak_heap_mib", 0.0) <= 0.0:
                    errors.append("heaptrack: massif timeline recorded zero peak heap")
                if ma.get("in_window_snapshots", 0) < 1:
                    errors.append("heaptrack: massif timeline has no snapshots inside settled window")
                in_win_mr = ma.get("in_window_heap_mib")
                if not isinstance(in_win_mr, dict) or in_win_mr.get("max", 0.0) <= 0.0:
                    errors.append("heaptrack: massif timeline recorded zero in-window heap")
                if ma.get("covers_window_start") is not True:
                    errors.append("heaptrack: massif timeline begins after settled window start")
                if ma.get("covers_window_end") is not True:
                    errors.append("heaptrack: massif timeline ends before settled window end")

        if selected_ht is not None and not errors:
            publish_files[ht_status_rel] = json.dumps(selected_ht, indent=2) + "\n"

    summary["heaptrack"] = ht_info

    # Render report.md strictly from schema-approved data (never raw upstream content).
    lines = ["# Post-restart Core Memory Measurement (#158)\n"]
    lines.append(
        f"- **Base commit**: `{args.base_sha}`\n"
        f"- **Target commit**: `{args.target_sha}`\n"
        f"- **Harness commit**: `{args.harness_sha}`\n"
    )
    if clean_machine_text.strip():
        lines.append("## Environment\n\n```text\n" + clean_machine_text.strip() + "\n```\n")
    if clean_elf_text.strip():
        lines.append("## ELF sizes (`picket-core`)\n\n```text\n" + clean_elf_text.strip() + "\n```\n")

    for profile, entry_map in summary["profiles"].items():
        lines.append(f"## Profile: `{profile}`\n")
        for short, entry in entry_map.items():
            lines.append(
                f"### Commit `{short}` ({entry['valid_settled_runs']}/{entry['expected_runs']} valid settled runs)\n"
            )
            iv_label = f"{entry['sample_interval_ms']} ms" if entry["sample_interval_ms"] is not None else "missing"
            lines.append(
                f"- Settle condition: {entry['condition']} (interval {iv_label}, "
                f"duration {fmt_mr(entry['duration_s'])} s, samples {fmt_mr(entry['samples'], decimals=1)})"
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
            if entry["smaps_evidence"] == "present" and isinstance(entry["smaps_rss_mib"], dict):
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
            else:
                lines.append("- `/proc/<pid>/smaps` breakdown: missing\n")

    lines.append("## Heaptrack allocation attribution\n")
    if not ht_requested:
        lines.append("- **Status**: not requested.\n")
    elif (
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
            f"pipeline_verified={ht_info.get('pipeline_verified')}).\n"
        )

    # Stage ONLY schema-generated files into a private (0700) sibling directory and atomically
    # rename ONLY after every validation and privacy check succeeds.
    publish_dir.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(tempfile.mkdtemp(prefix=".publish-staging-", dir=str(publish_dir.parent)))
    os.chmod(staging_dir, 0o700)
    published = False

    def _abort_handler(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"interrupted by signal {signum}")

    prev_int = signal.signal(signal.SIGINT, _abort_handler)
    prev_term = signal.signal(signal.SIGTERM, _abort_handler)

    try:
        for rel, content in sorted(publish_files.items()):
            dst = staging_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(content, encoding="utf-8")
            privacy_errors.extend(check_privacy_text(content, str(rel)))

        if args.fail_before_publish:
            raise RuntimeError("simulated interruption before atomic publish")

        all_errors = errors + privacy_errors
        summary["validation_errors"] = all_errors
        summary["complete"] = len(all_errors) == 0

        report_text = "\n".join(lines) + "\n"
        summary_text = json.dumps(summary, indent=2) + "\n"

        gen_privacy = check_privacy_text(report_text, "report.md") + check_privacy_text(
            summary_text, "settled-summary.json"
        )
        if gen_privacy:
            privacy_errors.extend(gen_privacy)

        if privacy_errors:
            _write_private_diag(out_dir, errors, privacy_errors)
            print("error: privacy validation failed; refusing to publish", file=sys.stderr)
            for e in privacy_errors:
                print(f"  - {e}", file=sys.stderr)
            return 2

        if errors:
            _write_private_diag(out_dir, errors, privacy_errors)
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
        print(f"validation OK: atomically published {len(publish_files) + 2} clean files to {publish_dir.name}")
        return 0
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
        if not published and staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate, sanitize, and publish #158 memory results")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sup = sub.add_parser("supervise-heaptrack")
    p_sup.add_argument("--prof-dir", required=True)
    p_sup.add_argument("--preload-lib", required=True)
    p_sup.add_argument("--raw-comp-bin", required=True)
    p_sup.add_argument("--real-core", required=True)
    p_sup.add_argument("--comp-flush-timeout-s", type=float, default=60.0)
    p_sup.add_argument("core_args", nargs=argparse.REMAINDER)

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
    p_fin.add_argument("--harness-sha", default=None)
    p_fin.add_argument("--core-bin", default=None)
    p_fin.add_argument("--core-sha256", default=None)
    p_fin.add_argument("--edge-sha256", default=None)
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
    if args.cmd == "supervise-heaptrack":
        return cmd_supervise_heaptrack(args)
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
