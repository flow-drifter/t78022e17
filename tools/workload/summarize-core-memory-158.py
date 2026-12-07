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
import selectors
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, NamedTuple

# Named structural rules so diagnostics never print matched private text and source contains no
# private metadata, usernames, model names, or internal identifiers.
# Any URI/URL scheme is forbidden in published artifacts rather than relying on a narrow URL denylist.
_VAR_TMP_PREFIX = f"{os.sep}var{os.sep}tmp{os.sep}"
_TMP_PREFIX = f"{os.sep}tmp{os.sep}"

CORE_BIN_TOKEN = "<core-bin>"
CORE_EXE_NAME = "picket-core"
MACHINE_TXT = "machine.txt"
ELF_SIZES_TXT = "elf-sizes.txt"
ARTIFACT_HASHES_TXT = "artifact-hashes.txt"
HT_STATUS_REL = "heaptrack/status.json"
HT_META_CTX = "heaptrack.meta"
REPORT_MD = "report.md"
SETTLED_SUMMARY_JSON = "settled-summary.json"
NO_RESTART_CONTROL = "no-restart control"
METRIC_RUN_HWM = "run.core.hwm"
METRIC_SETTLE_HWM = "settle.core.hwm"
METRIC_SETTLE_RSS_MED = "settle.core.rss_median"
METRIC_SETTLE_ANON_MED = "settle.core.rss_anon_median"
METRIC_SETTLE_FILE_MED = "settle.core.rss_file_median"
ERR_RAW_STREAM_META = "raw producer byte stream metadata missing or invalid"
ERR_HT_HARNESS_REV = "heaptrack run harness_rev mismatch"
ERR_RAW_EXE_MISSING = "raw heaptrack trace missing lowercase x executable record"
ERR_HT_RUN_COUNT = "restarted core profile run count or run-1.json check failed"
ERR_HT_CORE_VERIFY = "restarted core process/drain/clock/shutdown verification failed"
ERR_HT_RAW_DECOMP = "raw heaptrack decompression failed or produced empty trace"
ERR_HT_ARCHIVE_COMP = "heaptrack archive compression failed"
HT_SUMMARY_FILE = "restarted-core-summary.txt"
HT_MASSIF_FILE = "restarted-core-massif.txt"
POST_RESTART_LABEL = "post-restart"

FORBIDDEN_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("home-unix-path", re.compile(r"/home/[^/\s\"']+", re.IGNORECASE)),
    ("home-macos-path", re.compile(r"/Users/[^/\s\"']+", re.IGNORECASE)),
    ("root-home-path", re.compile(r"/root/[^\s\"']+", re.IGNORECASE)),
    ("var-tmp-path", re.compile(re.escape(_VAR_TMP_PREFIX) + r"[^\s\"']*", re.IGNORECASE)),
    ("campaign-tmp-path", re.compile(re.escape(_TMP_PREFIX) + r"(?:core-mem-158|p158|pwl-)[^\s\"']*", re.IGNORECASE)),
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
            r"""["']?\b(?:conversation|thread|session|project|workspace|environment)[_-]?id\b["']?\s*[:=]\s*["']?[a-z0-9_-]{8,}""",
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
    "raw_stream_bytes",
    "raw_stream_sha256",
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
    "target_duration_s",
    "duration_s",
    "samples",
    "sample_interval_ms",
    "core_exe_name",
    "initial_core_pid",
    "expected_pid",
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
    "summary_sha256",
    "massif_sha256",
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
    ERR_RAW_STREAM_META,
    "raw archive decompressed stream does not match recorded producer bytes/digest",
    ERR_HT_RUN_COUNT,
    "invalid heaptrack workload run-1.json",
    "invalid heaptrack workload run-1.json structure",
    "heaptrack run repeat index mismatch",
    "heaptrack run commit SHA mismatch",
    ERR_HT_HARNESS_REV,
    "heaptrack run edge binary SHA-256 mismatch",
    "heaptrack run profile mismatch",
    "heaptrack run invalid provenance metadata",
    "heaptrack run missing provenance meta",
    "missing settled_core or errors in heaptrack run",
    ERR_HT_CORE_VERIFY,
    "missing or ambiguous raw heaptrack trace file",
    "zstd unavailable to verify raw heaptrack archive",
    "raw zstd heaptrack archive integrity check failed",
    "gzip unavailable to verify raw heaptrack archive",
    "raw gzip heaptrack archive integrity check failed",
    "unsupported raw heaptrack archive format",
    ERR_HT_RAW_DECOMP,
    "malformed raw heaptrack x record",
    "malformed raw heaptrack x length",
    "raw heaptrack x length mismatch",
    "unreadable raw uncompressed trace",
    ERR_RAW_EXE_MISSING,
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
    ERR_HT_ARCHIVE_COMP,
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
STDERR_DIAG_KEYWORDS = (
    "error",
    "fail",
    "corrupt",
    "truncate",
    "truncation",
    "unexpected",
    "premature",
    "cannot",
    "could not",
    "invalid",
    "unknown",
    "parse",
    "abort",
    "fatal",
    "warning:",
    "broken pipe",
    "no space",
)
# Ubuntu heaptrack 1.5 heaptrack_interpret emits only these 4 stats lines to stderr on clean runs.
INTERP_STDERR_ALLOWED_RE = re.compile(
    r"^(?:heaptrack stats:|(?:leaked |temporary )?allocations:\s+\d+)$"
)
INTERP_ALLOCS_RE = re.compile(r"^allocations:\s+(\d+)$")
SUMMARY_RUNTIME_RE = re.compile(r"total\s+runtime\s*:\s*(\d+(?:\.\d+)?)\s*s", re.IGNORECASE)
SUMMARY_CALLS_RE = re.compile(r"calls\s+to\s+allocation\s+functions\s*:\s*(\d+)", re.IGNORECASE)
SUMMARY_TEMP_RE = re.compile(r"temporary\s+memory\s+allocations\s*:\s*(\d+)", re.IGNORECASE)
SUMMARY_PEAK_RE = re.compile(
    r"peak\s+heap\s+memory\s+consumption\s*:\s*(\d+(?:\.\d+)?)\s*([a-z]{1,3})",
    re.IGNORECASE,
)
SUMMARY_PEAK_RSS_RE = re.compile(
    r"peak\s+RSS[^:]*:\s*(\d+(?:\.\d+)?)\s*([a-z]{1,3})",
    re.IGNORECASE,
)
SUMMARY_LEAKED_RE = re.compile(
    r"total\s+memory\s+leaked\s*:\s*(\d+(?:\.\d+)?)\s*([a-z]{1,3})",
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
UNIT_MULT_BYTES = {
    "B": 1,
    "K": 1000,
    "KB": 1000,
    "KiB": 1024,
    "M": 1000**2,
    "MB": 1000**2,
    "MiB": 1024**2,
    "G": 1000**3,
    "GB": 1000**3,
    "GiB": 1024**3,
    "T": 1000**4,
    "TB": 1000**4,
    "TiB": 1024**4,
    "P": 1000**5,
    "PB": 1000**5,
    "PiB": 1024**5,
}
MIN_NOISE_PCT = 5.0
MIN_COMPARE_RUNS = 3
SITE_ID_RE = re.compile(r"^site-[0-9a-f]{12}$")
SUMMARY_CANON_SITE_RE = re.compile(
    r"^-\s+(peak_memory|most_calls|temporary|leaks)\s+(site-[0-9a-f]{12})\s+bytes=(\d+|missing)\s+calls=(\d+|missing)\s+depth=(\d+)$"
)
SUMMARY_SECTION_HEADERS = {
    "MOST CALLS TO ALLOCATION FUNCTIONS",
    "PEAK MEMORY CONSUMERS",
    "MOST TEMPORARY ALLOCATIONS",
    "MEMORY LEAKS",
    "LARGEST MEMORY LEAKS",
    "OPAQUE ALLOCATION SITES",
}
SUMMARY_SITE_HEADER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "peak_memory",
        re.compile(r"^(\d+(?:\.\d+)?)\s*([a-z]{1,3}) peak memory consumed over (\d+) calls? from\b", re.IGNORECASE),
    ),
    (
        "most_calls",
        re.compile(
            r"^(\d+) calls? to allocation functions? with (\d+(?:\.\d+)?)\s*([a-z]{1,3}) peak consumption from\b",
            re.IGNORECASE,
        ),
    ),
    (
        "leaks",
        re.compile(r"^(\d+(?:\.\d+)?)\s*([a-z]{1,3}) leaked over (\d+) calls? from\b", re.IGNORECASE),
    ),
    (
        "temporary",
        re.compile(r"^(\d+) temporary allocations? of \d+ allocations? in total\b", re.IGNORECASE),
    ),
]
SAFE_PERMS_RE = re.compile(r"^[r-][w-][x-][ps]$")
_MAPPING_WORK_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
_MAPPING_FILE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_MAPPING_BRACKET_RE = re.compile(r"^\[[A-Za-z0-9:_-]+\]$")
_MAPPING_ANON_RE = re.compile(r"^anon_inode:[A-Za-z0-9:._-]+$")
_MASSIF_TIME_RE = re.compile(r"^time=[0-9.eE+-]+$")
_MASSIF_MEM_RE = re.compile(r"^mem_(?:heap|heap_extra|stacks)_B=\d+$")
_MASSIF_NODE_LINE_RE = re.compile(r"^[ \t]*n\d+:[ \t]+\d+[ \t]+\S")
_SAFE_SYS_PREFIXES = ("/usr/", "/lib/", "/lib64/", "/etc/", "/dev/")
HEAPTRACK_INTERPRET_CANDIDATES = (
    Path(os.sep, "usr", "lib", "heaptrack", "libexec", "heaptrack_interpret"),
    Path(os.sep, "usr", "libexec", "heaptrack", "heaptrack_interpret"),
    Path(os.sep, "usr", "local", "lib", "heaptrack", "libexec", "heaptrack_interpret"),
    Path(os.sep, "usr", "local", "libexec", "heaptrack", "heaptrack_interpret"),
    Path(os.sep, "usr", "lib64", "heaptrack", "libexec", "heaptrack_interpret"),
)


def _is_valid_loadavg(val: str) -> bool:
    parts = val.split()
    if len(parts) not in (3, 5):
        return False
    for tok in parts[:3]:
        try:
            v = float(tok)
        except ValueError:
            return False
        if not math.isfinite(v) or v < 0.0:
            return False
    if len(parts) == 3:
        return True
    proc_parts = parts[3].split("/")
    return len(proc_parts) == 2 and proc_parts[0].isdigit() and proc_parts[1].isdigit() and parts[4].isdigit()


def _is_safe_mapping_name(name: str) -> bool:
    base = name[:-10] if name.endswith(" (deleted)") else name
    if base == CORE_BIN_TOKEN:
        return True
    if base.startswith("<work>/"):
        return bool(_MAPPING_WORK_RE.match(base[7:]))
    if base.startswith("<file>/"):
        return bool(_MAPPING_FILE_RE.match(base[7:]))
    if base.startswith(_SAFE_SYS_PREFIXES):
        return bool(SAFE_TOKEN_RE.match(base))
    return bool(_MAPPING_BRACKET_RE.match(base) or _MAPPING_ANON_RE.match(base))


def _is_valid_massif_line(raw_line: str) -> bool:
    s = raw_line.strip()
    if s.startswith("#-") and set(s[1:]) == {"-"}:
        return True
    if s.startswith(("desc: ", "cmd: ")):
        return True
    if s.startswith("time_unit: ") and s[11:].isalpha():
        return True
    if s.startswith("snapshot=") and s[9:].isdigit():
        return True
    if s in ("heap_tree=empty", "heap_tree=detailed", "heap_tree=peak"):
        return True
    return bool(_MASSIF_TIME_RE.match(s) or _MASSIF_MEM_RE.match(s) or _MASSIF_NODE_LINE_RE.match(raw_line))


def _resolve_system_path(raw: str) -> Path | None:
    usr_base = Path(os.sep, "usr").resolve()
    usr_target = (usr_base / raw).resolve()
    if usr_target.is_relative_to(usr_base):
        return usr_target
    bin_base = Path(os.sep, "bin").resolve()
    bin_target = (bin_base / raw).resolve()
    if bin_target.is_relative_to(bin_base):
        return bin_target
    lib_base = Path(os.sep, "lib").resolve()
    lib_target = (lib_base / raw).resolve()
    if lib_target.is_relative_to(lib_base):
        return lib_target
    opt_base = Path(os.sep, "opt").resolve()
    opt_target = (opt_base / raw).resolve()
    if opt_target.is_relative_to(opt_base):
        return opt_target
    return None


def _resolve_tmp_parent_path(raw: str) -> Path | None:
    tmp_base = Path(tempfile.gettempdir()).resolve()
    tmp_parent = tmp_base.parent
    if tmp_parent == Path(os.sep):
        return None
    target = (tmp_parent / raw).resolve()
    if target.is_relative_to(tmp_parent):
        return target
    return None


def _resolve_safe_path(raw: str, *, allow_system: bool = False, allow_tmp_parent: bool = False) -> Path:
    if not raw or "\x00" in raw:
        raise ValueError("invalid path argument")
    cwd_base = Path.cwd().resolve()
    cwd_target = (cwd_base / raw).resolve()
    if cwd_target.is_relative_to(cwd_base):
        return cwd_target
    repo_base = Path(__file__).resolve().parents[2]
    repo_target = (repo_base / raw).resolve()
    if repo_target.is_relative_to(repo_base):
        return repo_target
    home_base = Path.home().resolve()
    home_target = (home_base / raw).resolve()
    if home_target.is_relative_to(home_base):
        return home_target
    tmp_base = Path(tempfile.gettempdir()).resolve()
    tmp_target = (tmp_base / raw).resolve()
    if tmp_target.is_relative_to(tmp_base):
        return tmp_target
    var_tmp_base = Path(os.sep, "var", "tmp").resolve()
    var_tmp_target = (var_tmp_base / raw).resolve()
    if var_tmp_target.is_relative_to(var_tmp_base):
        return var_tmp_target
    if allow_tmp_parent:
        parent_target = _resolve_tmp_parent_path(raw)
        if parent_target is not None:
            return parent_target
    if allow_system:
        sys_target = _resolve_system_path(raw)
        if sys_target is not None:
            return sys_target
    raise ValueError("refusing path outside allowed directories")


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
    elif math.isclose(hi, 0.0, abs_tol=1e-12) and math.isclose(lo, 0.0, abs_tol=1e-12):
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
    tmp_pat = r"(?:<scratch>|(?:" + re.escape(os.sep + "var") + r")?" + re.escape(os.sep + "tmp") + r"(?:/[^\s:\"']*)?)"
    out = re.sub(tmp_pat + r"/bins/[0-9a-f]+/picket-core", CORE_BIN_TOKEN, out)
    out = re.sub(tmp_pat + r"/picket-core\b", CORE_BIN_TOKEN, out)
    out = re.sub(r"/home/[^/\s:\"']+", "<home>", out)
    out = re.sub(r"/Users/[^/\s:\"']+", "<home>", out)
    out = re.sub(r"/root(?=/|\b)", "<root>", out)
    out = re.sub(re.escape(_VAR_TMP_PREFIX) + r"[^\s:\"']+", "<var-tmp>", out)
    out = re.sub(re.escape(_TMP_PREFIX) + r"[^\s:\"']+", "<tmp>", out)
    return out


def _has_diag_keyword(text: str) -> bool:
    norm = " ".join(text.lower().split())
    return any(k in norm for k in STDERR_DIAG_KEYWORDS)


def stderr_is_clean(path: Path) -> bool:
    if not path.is_file():
        return True
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return True
    return not _has_diag_keyword(text)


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


def _safe_close_fd(fd: int | None) -> None:
    if fd is None:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _resolve_compressor_choice(choice: str) -> str | None:
    if choice == "zstd":
        return shutil.which("zstd")
    if choice == "gzip":
        return shutil.which("gzip")
    return shutil.which("zstd") or shutil.which("gzip")


class _HeaptrackSupervisor:
    """Bounded streaming tee supervising a preloaded target and its raw stream compressor."""

    def __init__(
        self,
        prof_dir: Path,
        preload_lib: str,
        raw_comp_bin: str,
        core_cmd: list[str],
        comp_flush_timeout_s: float,
    ) -> None:
        self.prof_dir = prof_dir
        self.preload_lib = preload_lib
        self.raw_comp_bin = raw_comp_bin
        self.core_cmd = core_cmd
        self.comp_flush_timeout_s = comp_flush_timeout_s
        self.fifo_path = prof_dir / "heaptrack.fifo"
        comp_name = Path(raw_comp_bin).name
        raw_ext = "zst" if comp_name.startswith("zstd") else "gz"
        self.raw_out_path = prof_dir / f"picket-core-run-2.raw.{raw_ext}"
        self.comp_err_path = prof_dir / "raw-compressor.stderr"
        self.core_rc_path = prof_dir / "raw-core.rc"
        self.comp_rc_path = prof_dir / "raw-compressor.rc"
        self.eof_status = prof_dir / "raw-eof.ok"
        self.stream_meta_path = prof_dir / "raw-stream.json"

        self.fifo_rd: int | None = None
        self.guard_wr: int | None = None
        self.comp_proc: subprocess.Popen[bytes] | None = None
        self.comp_in_fd: int | None = None
        self.core_proc: subprocess.Popen[bytes] | None = None
        self.core_rc: int | None = None
        self.comp_rc: int | None = None
        self.flushed = False
        self.sig_received = False
        self.sig_num = 0

        self.hasher = hashlib.sha256()
        self.raw_bytes = 0
        self.producer_eof = False
        self.pipe_broken = False
        self.pending = bytearray()
        self.max_pending = 262_144

    def _forward_term(self, signum: int, _frame: Any) -> None:
        self.sig_received = True
        if self.sig_num == 0:
            self.sig_num = signum
        if self.core_proc is not None and self.core_proc.poll() is None:
            try:
                self.core_proc.terminate()
            except ProcessLookupError:
                pass

    def _close_guard(self) -> None:
        _safe_close_fd(self.guard_wr)
        self.guard_wr = None

    def _close_fifo_rd(self) -> None:
        _safe_close_fd(self.fifo_rd)
        self.fifo_rd = None

    def _close_comp_in(self) -> None:
        self.comp_in_fd = None
        if self.comp_proc is not None and self.comp_proc.stdin is not None:
            try:
                self.comp_proc.stdin.close()
            except OSError:
                pass

    def _read_fifo_chunk(self) -> None:
        if self.fifo_rd is None:
            return
        try:
            chunk = os.read(self.fifo_rd, 65536)
        except BlockingIOError:
            return
        except OSError:
            self.producer_eof = True
            return
        if chunk == b"":
            self.producer_eof = True
            return
        self.hasher.update(chunk)
        self.raw_bytes += len(chunk)
        self.pending.extend(chunk)

    def _write_comp_chunk(self) -> None:
        if self.comp_in_fd is None or not self.pending:
            return
        try:
            n = os.write(self.comp_in_fd, memoryview(self.pending)[:65536])
            if n > 0:
                del self.pending[:n]
        except BlockingIOError:
            pass
        except OSError:
            self.pipe_broken = True
            self._close_comp_in()

    def _pump_once(self, timeout_s: float) -> None:
        sel = selectors.DefaultSelector()
        try:
            reg_any = False
            if self.fifo_rd is not None and not self.producer_eof and len(self.pending) < self.max_pending:
                sel.register(self.fifo_rd, selectors.EVENT_READ, "fifo")
                reg_any = True
            if self.comp_in_fd is not None and self.pending:
                sel.register(self.comp_in_fd, selectors.EVENT_WRITE, "comp")
                reg_any = True
            if not reg_any:
                time.sleep(timeout_s)
                return
            events = sel.select(timeout=timeout_s)
        finally:
            sel.close()

        for key, _mask in events:
            if key.data == "fifo":
                self._read_fifo_chunk()
            elif key.data == "comp":
                self._write_comp_chunk()

    def _drain_after_core_exit(self) -> None:
        assert self.comp_proc is not None
        self._close_guard()
        deadline = time.monotonic() + float(self.comp_flush_timeout_s)
        while time.monotonic() < deadline:
            self._pump_once(0.02)
            if self.producer_eof and not self.pending and self.comp_in_fd is not None:
                self._close_comp_in()
            p_rc = self.comp_proc.poll()
            if p_rc is not None:
                self.comp_rc = p_rc
                self.flushed = (
                    p_rc == 0
                    and self.producer_eof
                    and not self.pending
                    and not self.pipe_broken
                    and self.comp_in_fd is None
                )
                return
        self._close_comp_in()
        self.comp_rc = _terminate_and_reap(self.comp_proc, grace_s=3.0)

    def _handle_signal_cancel(self, cancel_deadline: float | None) -> tuple[float | None, bool]:
        assert self.core_proc is not None and self.comp_proc is not None
        if not self.sig_received:
            return cancel_deadline, False
        if cancel_deadline is None:
            try:
                self.core_proc.terminate()
            except ProcessLookupError:
                pass
            return time.monotonic() + 5.0, False
        if time.monotonic() >= cancel_deadline:
            self._close_guard()
            self.core_rc = _terminate_and_reap(self.core_proc, grace_s=1.0)
            self.comp_rc = _terminate_and_reap(self.comp_proc, grace_s=2.0)
            return cancel_deadline, True
        return cancel_deadline, False

    def _supervise_loop(self) -> None:
        assert self.comp_proc is not None and self.core_proc is not None
        cancel_deadline: float | None = None
        while True:
            p_rc = self.comp_proc.poll()
            if p_rc is not None:
                self.comp_rc = p_rc
                self._close_comp_in()
                self._close_guard()
                self.core_rc = _terminate_and_reap(self.core_proc, grace_s=5.0)
                return
            c_rc = self.core_proc.poll()
            if c_rc is not None:
                self.core_rc = c_rc
                self._drain_after_core_exit()
                return
            cancel_deadline, timed_out = self._handle_signal_cancel(cancel_deadline)
            if timed_out:
                return
            self._pump_once(0.02)
            if self.pipe_broken:
                self._close_guard()
                self.core_rc = _terminate_and_reap(self.core_proc, grace_s=5.0)
                self.comp_rc = _terminate_and_reap(self.comp_proc, grace_s=3.0)
                return

    def _start_processes(self) -> None:
        self.fifo_rd = os.open(str(self.fifo_path), os.O_RDONLY | os.O_NONBLOCK)
        self.guard_wr = os.open(str(self.fifo_path), os.O_WRONLY | os.O_NONBLOCK)
        with self.raw_out_path.open("wb") as outf, self.comp_err_path.open("wb") as errf:
            self.comp_proc = subprocess.Popen(
                [self.raw_comp_bin, "-c"],
                stdin=subprocess.PIPE,
                stdout=outf,
                stderr=errf,
                bufsize=0,
                close_fds=True,
            )
        assert self.comp_proc.stdin is not None
        self.comp_in_fd = self.comp_proc.stdin.fileno()
        os.set_blocking(self.comp_in_fd, False)
        time.sleep(0.02)
        early_comp = self.comp_proc.poll()
        if early_comp is not None:
            self.comp_rc = early_comp
            self.core_rc = 125
            self._close_comp_in()
            self._close_guard()
            return
        env = dict(os.environ)
        existing_preload = env.get("LD_PRELOAD", "")
        env["LD_PRELOAD"] = f"{self.preload_lib}:{existing_preload}" if existing_preload else self.preload_lib
        env["DUMP_HEAPTRACK_OUTPUT"] = str(self.fifo_path)
        self.core_proc = subprocess.Popen(self.core_cmd, env=env, close_fds=True)
        self._supervise_loop()

    def _cleanup_and_record(self) -> None:
        self._close_comp_in()
        self._close_guard()
        self._close_fifo_rd()
        if self.core_proc is not None and self.core_proc.poll() is None:
            self.core_rc = _terminate_and_reap(self.core_proc, grace_s=3.0)
        if self.comp_proc is not None and self.comp_proc.poll() is None:
            self.comp_rc = _terminate_and_reap(self.comp_proc, grace_s=3.0)
        try:
            if self.fifo_path.exists():
                self.fifo_path.unlink()
        except OSError:
            pass
        if self.core_rc is not None:
            self.core_rc_path.write_text(f"{self.core_rc}\n", encoding="utf-8")
        if self.comp_rc is not None:
            self.comp_rc_path.write_text(f"{self.comp_rc}\n", encoding="utf-8")
        self.stream_meta_path.write_text(
            json.dumps(
                {
                    "raw_bytes": self.raw_bytes,
                    "raw_sha256": self.hasher.hexdigest(),
                    "producer_eof": self.producer_eof,
                    "pipe_broken": self.pipe_broken,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    def run(self) -> int:
        self.prof_dir.mkdir(parents=True, exist_ok=True)
        if self.fifo_path.exists():
            self.fifo_path.unlink()
        os.mkfifo(self.fifo_path, 0o600)
        self.eof_status.write_text("0\n", encoding="ascii")

        prev_term = signal.signal(signal.SIGTERM, self._forward_term)
        prev_int = signal.signal(signal.SIGINT, self._forward_term)
        try:
            self._start_processes()
        finally:
            signal.signal(signal.SIGTERM, prev_term)
            signal.signal(signal.SIGINT, prev_int)
            self._cleanup_and_record()

        if self.sig_received:
            return 128 + (self.sig_num or 15)
        if self.comp_rc is not None and self.comp_rc != 0:
            return self.comp_rc if self.comp_rc > 0 else 128 + abs(self.comp_rc)
        if self.core_rc is not None and self.core_rc != 0:
            return self.core_rc if self.core_rc > 0 else 128 + abs(self.core_rc)
        if not self.flushed:
            return 1
        self.eof_status.write_text("1\n", encoding="ascii")
        return 0


def supervise_heaptrack(
    prof_dir: Path,
    preload_lib: str,
    raw_comp_bin: str,
    core_cmd: list[str],
    comp_flush_timeout_s: float = 30.0,
) -> int:
    """Supervise a preloaded target and raw compressor via a bounded streaming tee."""
    return _HeaptrackSupervisor(prof_dir, preload_lib, raw_comp_bin, core_cmd, comp_flush_timeout_s).run()


def _resolve_under_campaign(
    raw: str,
    campaign_root: Path | None,
    *,
    fallback_safe: bool = False,
    allow_system: bool = False,
    allow_tmp_parent: bool = False,
) -> Path:
    if not raw or "\x00" in raw:
        raise ValueError("invalid path argument")
    if campaign_root is not None:
        cand = (Path.cwd().resolve() / raw).resolve()
        if cand.is_relative_to(campaign_root):
            return cand
        if not fallback_safe:
            raise ValueError("refusing path outside campaign root")
    return _resolve_safe_path(raw, allow_system=allow_system, allow_tmp_parent=allow_tmp_parent)


def cmd_supervise_heaptrack(args: argparse.Namespace) -> int:
    """CLI entrypoint for supervising restarted picket-core with an allowlisted compressor."""
    campaign_root: Path | None = None
    if getattr(args, "campaign_root", None):
        campaign_root = _resolve_safe_path(args.campaign_root, allow_tmp_parent=True)
        if not campaign_root.is_dir():
            print("error: campaign root must be an existing directory", file=sys.stderr)
            return 2
    prof_dir = _resolve_under_campaign(args.prof_dir, campaign_root)
    preload_lib = str(_resolve_safe_path(args.preload_lib, allow_system=True)) if args.preload_lib else ""
    comp_bin = _resolve_compressor_choice(args.compressor)
    if not comp_bin:
        print("error: compressor binary not found", file=sys.stderr)
        return 127
    core_bin_env = os.environ.get("REAL_CORE_BIN", "")
    if not core_bin_env:
        print("error: REAL_CORE_BIN environment variable is required", file=sys.stderr)
        return 2
    core_bin = _resolve_under_campaign(core_bin_env, campaign_root, fallback_safe=True)
    if core_bin.name != CORE_EXE_NAME or not core_bin.is_file() or not os.access(core_bin, os.X_OK):
        print("error: REAL_CORE_BIN must point to an executable picket-core binary", file=sys.stderr)
        return 2
    data_dir = _resolve_under_campaign(args.data_dir, campaign_root, fallback_safe=True)
    core_cmd = [str(core_bin), "run", "--data-dir", str(data_dir)]
    return supervise_heaptrack(prof_dir, preload_lib, comp_bin, core_cmd, float(args.comp_flush_timeout_s))


def _opaque_site_id(signature: str) -> str:
    return "site-" + hashlib.sha256(signature.encode("utf-8", errors="replace")).hexdigest()[:12]


def _parse_size_to_bytes(val_s: str, unit_s: str, *, require_positive: bool = False) -> tuple[int, float, str] | None:
    try:
        val = float(val_s)
    except ValueError:
        return None
    unit = CANONICAL_SIZE_UNITS.get(unit_s.lower())
    if unit is None or not math.isfinite(val) or val < 0.0:
        return None
    size_bytes = int(round(val * UNIT_MULT_BYTES[unit]))
    if require_positive and (val <= 0.0 or size_bytes <= 0):
        return None
    return size_bytes, val, unit


def _parse_size_match(match: re.Match[str] | None, *, require_positive: bool = False) -> tuple[int, float, str] | None:
    if not match:
        return None
    return _parse_size_to_bytes(match.group(1), match.group(2), require_positive=require_positive)


def _extract_site_header_match(section: str, mh: re.Match[str]) -> tuple[str, int | None, int | None] | None:
    if section in ("peak_memory", "leaks"):
        sz = _parse_size_to_bytes(mh.group(1), mh.group(2))
        c = int(mh.group(3))
        return (section, sz[0], c) if sz is not None and c >= 0 else None
    if section == "most_calls":
        c = int(mh.group(1))
        sz = _parse_size_to_bytes(mh.group(2), mh.group(3))
        return (section, sz[0], c) if sz is not None and c >= 0 else None
    c = int(mh.group(1))
    return (section, None, c) if c >= 0 else None


def _match_summary_site_header(line: str) -> tuple[str, int | None, int | None] | None:
    for section, rx in SUMMARY_SITE_HEADER_PATTERNS:
        mh = rx.match(line)
        if mh:
            return _extract_site_header_match(section, mh)
    return None


def _is_summary_site_boundary(nxt: str) -> bool:
    if not nxt or nxt in SUMMARY_SECTION_HEADERS:
        return True
    if any(rx.match(nxt) for _, rx in SUMMARY_SITE_HEADER_PATTERNS):
        return True
    return bool(SUMMARY_RUNTIME_RE.search(nxt) or SUMMARY_CALLS_RE.search(nxt) or SUMMARY_PEAK_RE.search(nxt))


def _collect_site_frames(lines: list[str], start: int) -> tuple[list[str], int]:
    frames: list[str] = []
    j = start
    while j < len(lines):
        nxt = lines[j].strip()
        if _is_summary_site_boundary(nxt):
            break
        frames.append(nxt)
        j += 1
    return frames, j


def _extract_summary_sites(text: str) -> list[dict[str, Any]]:
    """Extract stable opaque allocation-site IDs + typed numeric stats (no raw paths/symbols)."""
    sites: list[dict[str, Any]] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        mc = SUMMARY_CANON_SITE_RE.match(s)
        if mc:
            sites.append(
                {
                    "section": mc.group(1),
                    "site_id": mc.group(2),
                    "bytes": None if mc.group(3) == "missing" else int(mc.group(3)),
                    "calls": None if mc.group(4) == "missing" else int(mc.group(4)),
                    "depth": int(mc.group(5)),
                }
            )
            i += 1
            continue
        matched_hdr = _match_summary_site_header(s)
        if matched_hdr is None:
            i += 1
            continue
        section, sz_b, call_n = matched_hdr
        frames, i = _collect_site_frames(lines, i + 1)
        if frames:
            sig = f"{section}\n" + "\n".join(frames)
            sites.append(
                {
                    "section": section,
                    "site_id": _opaque_site_id(sig),
                    "bytes": sz_b,
                    "calls": call_n,
                    "depth": len(frames),
                }
            )
    return sites[:40]


def _parse_positive_runtime(text: str) -> tuple[float | None, str | None]:
    m_rt = SUMMARY_RUNTIME_RE.search(text)
    if not m_rt:
        return None, "heaptrack summary missing total runtime"
    try:
        rt_s = float(m_rt.group(1))
    except ValueError:
        return None, "heaptrack summary has invalid runtime"
    if not math.isfinite(rt_s) or rt_s <= 0.0:
        return None, "heaptrack summary has non-positive runtime"
    return rt_s, None


def _parse_positive_calls(text: str) -> tuple[int | None, str | None]:
    m_calls = SUMMARY_CALLS_RE.search(text)
    if not m_calls:
        return None, "heaptrack summary missing allocation call count"
    try:
        calls = int(m_calls.group(1))
    except ValueError:
        return None, "heaptrack summary has invalid allocation call count"
    if calls <= 0:
        return None, "heaptrack summary recorded zero allocation calls"
    return calls, None


def _parse_optional_temp_allocs(text: str) -> int | None:
    m_temp = SUMMARY_TEMP_RE.search(text)
    if not m_temp:
        return None
    try:
        tv = int(m_temp.group(1))
    except ValueError:
        return None
    return tv if tv >= 0 else None


def parse_heaptrack_summary_typed(text: str) -> tuple[dict[str, Any] | None, str | None]:
    """Parse strictly typed numeric metrics + opaque site attribution from heaptrack_print summary."""
    if not text.strip():
        return None, "heaptrack summary is empty"
    rt_s, err = _parse_positive_runtime(text)
    if rt_s is None:
        return None, err
    calls, err = _parse_positive_calls(text)
    if calls is None:
        return None, err
    peak = _parse_size_match(SUMMARY_PEAK_RE.search(text), require_positive=True)
    if peak is None:
        return None, "heaptrack summary missing or zero peak heap memory consumption"
    peak_rss = _parse_size_match(SUMMARY_PEAK_RSS_RE.search(text))
    leaked = _parse_size_match(SUMMARY_LEAKED_RE.search(text))
    return (
        {
            "total_runtime_s": round(rt_s, 3),
            "allocation_calls": calls,
            "temporary_allocations": _parse_optional_temp_allocs(text),
            "peak_heap_bytes": peak[0],
            "peak_heap_value": round(peak[1], 2),
            "peak_heap_unit": peak[2],
            "peak_rss_bytes": peak_rss[0] if peak_rss else None,
            "peak_rss_value": round(peak_rss[1], 2) if peak_rss else None,
            "peak_rss_unit": peak_rss[2] if peak_rss else None,
            "leaked_bytes": leaked[0] if leaked else None,
            "leaked_value": round(leaked[1], 2) if leaked else None,
            "leaked_unit": leaked[2] if leaked else None,
            "attribution_sites": _extract_summary_sites(text),
        },
        None,
    )


def render_canonical_heaptrack_summary(parsed: dict[str, Any]) -> str:
    """Render canonical heaptrack summary from typed numeric fields + opaque site IDs (no raw paths)."""
    lines = [
        f"Debuggee command was: {CORE_BIN_TOKEN}",
        f"total runtime: {parsed['total_runtime_s']:.2f}s.",
        f"calls to allocation functions: {parsed['allocation_calls']}",
    ]
    if parsed.get("temporary_allocations") is not None:
        lines.append(f"temporary memory allocations: {parsed['temporary_allocations']}")
    lines.append(f"peak heap memory consumption: {parsed['peak_heap_value']:.2f}{parsed['peak_heap_unit']}")
    if parsed.get("peak_rss_bytes") is not None and parsed.get("peak_rss_unit"):
        lines.append(
            f"peak RSS (including heaptrack overhead): {parsed['peak_rss_value']:.2f}{parsed['peak_rss_unit']}"
        )
    if parsed.get("leaked_bytes") is not None and parsed.get("leaked_unit"):
        lines.append(f"total memory leaked: {parsed['leaked_value']:.2f}{parsed['leaked_unit']}")
    sites = parsed.get("attribution_sites") or []
    if sites:
        lines.append("OPAQUE ALLOCATION SITES")
        for st in sites:
            b_s = "missing" if st.get("bytes") is None else str(int(st["bytes"]))
            c_s = "missing" if st.get("calls") is None else str(int(st["calls"]))
            lines.append(f"- {st['section']} {st['site_id']} bytes={b_s} calls={c_s} depth={int(st['depth'])}")
    return "\n".join(lines) + "\n"


def validate_heaptrack_summary_text(text: str) -> tuple[bool, str | None]:
    """Verify heaptrack_print summary text has positive runtime, positive alloc calls, and positive peak heap."""
    parsed, reason = parse_heaptrack_summary_typed(text)
    return parsed is not None, reason


def _parse_raw_x_line(line: str) -> tuple[str | None, str | None]:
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


def extract_raw_exe_identity(raw_uncompressed: Path) -> tuple[str | None, str | None]:
    """Extract lowercase `x <hex_len> <real_exe_path>` from raw heaptrack 1.5 trace."""
    try:
        with raw_uncompressed.open("r", encoding="utf-8", errors="replace") as fh:
            for idx, raw_line in enumerate(fh):
                line = raw_line.rstrip("\r\n")
                if line.startswith("x "):
                    return _parse_raw_x_line(line)
                if idx > 200:
                    break
    except OSError:
        return None, "unreadable raw uncompressed trace"
    return None, ERR_RAW_EXE_MISSING


def _parse_trace_version(line: str, state: dict[str, Any]) -> str | None:
    parts = line.split()
    if len(parts) < 2:
        return None
    try:
        int(parts[1], 16)
    except ValueError:
        return "malformed heaptrack version header"
    state["has_version"] = True
    return None


def _parse_trace_alloc_info(line: str, state: dict[str, Any]) -> str | None:
    parts = line.split()
    if len(parts) < 3:
        return "malformed heaptrack allocation info record"
    try:
        size_b = int(parts[1], 16)
        int(parts[2], 16)
    except ValueError:
        return "malformed heaptrack allocation info hex fields"
    if size_b > 0:
        state["positive_alloc_infos"] += 1
        state["valid_alloc_indices"].add(state["next_alloc_idx"])
    state["next_alloc_idx"] += 1
    return None


def _parse_trace_alloc_event(line: str, state: dict[str, Any]) -> str | None:
    parts = line.split()
    if len(parts) < 2:
        return "malformed heaptrack allocation event"
    try:
        idx = int(parts[1], 16)
    except ValueError:
        return "malformed heaptrack allocation event index"
    if idx in state["valid_alloc_indices"]:
        state["alloc_events"] += 1
    return None


def _parse_trace_clock(line: str, state: dict[str, Any]) -> str | None:
    parts = line.split()
    if len(parts) < 2:
        return None
    try:
        int(parts[1], 16)
    except ValueError:
        return "malformed heaptrack clock record"
    state["clock_events"] += 1
    return None


def _process_interpreted_line(line: str, state: dict[str, Any]) -> str | None:
    if line.startswith("v "):
        return _parse_trace_version(line, state)
    if line.startswith("X "):
        cmd_rest = line[2:].strip()
        if cmd_rest:
            state["exe_basename"] = Path(cmd_rest.split()[0]).name
        return None
    if line.startswith("a "):
        return _parse_trace_alloc_info(line, state)
    if line.startswith("+ "):
        return _parse_trace_alloc_event(line, state)
    if line.startswith("c "):
        return _parse_trace_clock(line, state)
    return None


def validate_interpreted_trace(path: Path, expected_exe: str = CORE_EXE_NAME) -> dict[str, Any]:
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
    state: dict[str, Any] = {
        "has_version": False,
        "exe_basename": None,
        "positive_alloc_infos": 0,
        "alloc_events": 0,
        "clock_events": 0,
        "valid_alloc_indices": set(),
        "next_alloc_idx": 0,
    }
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                err = _process_interpreted_line(line, state)
                if err:
                    info["reason"] = err
                    return info
    except OSError:
        return info

    info["executable"] = state["exe_basename"]
    info["positive_alloc_infos"] = state["positive_alloc_infos"]
    info["alloc_events"] = state["alloc_events"]
    info["clock_events"] = state["clock_events"]
    if not state["has_version"]:
        info["reason"] = "interpreted trace lacks valid version record"
    elif state["exe_basename"] != expected_exe:
        info["reason"] = "interpreted trace X command does not match expected target"
    elif state["positive_alloc_infos"] < 1 or state["alloc_events"] < 1:
        info["reason"] = "interpreted trace recorded zero genuine allocations"
    elif state["clock_events"] < 1:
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


def _parse_massif_node_line(raw_line: str) -> tuple[int, int, str] | None:
    stripped = raw_line.lstrip(" \t")
    indent = len(raw_line) - len(stripped)
    if not stripped.startswith("n"):
        return None
    head, sep, rest = stripped.partition(":")
    if not sep or not head[1:].isdigit() or not rest or rest[0] not in " \t":
        return None
    after_colon = rest.lstrip(" \t")
    num_end = 0
    while num_end < len(after_colon) and after_colon[num_end].isdigit():
        num_end += 1
    if num_end == 0 or num_end >= len(after_colon) or after_colon[num_end] not in " \t":
        return None
    desc = after_colon[num_end:].lstrip(" \t").strip()
    if not desc:
        return None
    return indent, int(after_colon[:num_end]), desc


def _finalize_massif_snap(cur: dict[str, Any]) -> dict[str, Any]:
    for req_k in ("snapshot", "time", "mem_heap_B", "mem_heap_extra_B", "mem_stacks_B"):
        if req_k not in cur:
            raise ValueError(f"missing Massif snapshot field {req_k}")
    agg: dict[str, int] = {}
    for sid, nb in cur.get("_raw_sites", []):
        if nb > 0:
            agg[sid] = agg.get(sid, 0) + nb
    top_sites = sorted(agg.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
    return {
        "snapshot": cur["snapshot"],
        "time": cur["time"],
        "mem_heap_B": cur["mem_heap_B"],
        "mem_heap_extra_B": cur["mem_heap_extra_B"],
        "mem_stacks_B": cur["mem_stacks_B"],
        "sites": [{"site_id": sid, "bytes": nb} for sid, nb in top_sites],
    }


def _record_massif_node(raw_line: str, cur: dict[str, Any]) -> None:
    parsed = _parse_massif_node_line(raw_line)
    if parsed is None:
        return
    indent, node_bytes, desc = parsed
    if (
        indent == 1
        and node_bytes > 0
        and "(heap allocation functions)" not in desc
        and "below massif's threshold" not in desc.lower()
    ):
        sid = desc if SITE_ID_RE.match(desc) else _opaque_site_id(f"massif\n{desc}")
        cur["_raw_sites"].append((sid, node_bytes))


def _apply_massif_kv(s: str, cur: dict[str, Any]) -> None:
    k, v = s.split("=", 1)
    if k == "time":
        cur[k] = massif_number(v)
    elif k in ("mem_heap_B", "mem_heap_extra_B", "mem_stacks_B"):
        cur[k] = massif_int(v)


def _verify_massif_monotonic(snapshots: list[dict[str, Any]]) -> None:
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


def _parse_massif_cmd_header(s: str) -> str | None:
    cmd_rest = s.split(":", 1)[1].strip()
    if not cmd_rest:
        return None
    first_tok = cmd_rest.split()[0]
    return first_tok if first_tok == CORE_BIN_TOKEN else Path(first_tok).name


MASSIF_KV_KEYS = ("snapshot", "time", "mem_heap_B", "mem_heap_extra_B", "mem_stacks_B", "heap_tree")


def _process_massif_body_line(raw_line: str, s: str, cur: dict[str, Any] | None) -> None:
    if cur is None:
        return
    if "=" in s and s.split("=", 1)[0] in MASSIF_KV_KEYS:
        _apply_massif_kv(s, cur)
    else:
        _record_massif_node(raw_line, cur)


def parse_massif_snapshots_typed(text: str) -> tuple[str | None, str | None, list[dict[str, Any]]]:
    """Parse strictly typed Massif snapshots + opaque allocation-site attributions (no raw paths)."""
    time_unit: str | None = None
    cmd_exe: str | None = None
    snapshots: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        s = raw_line.strip()
        if not s:
            continue
        if not _is_valid_massif_line(raw_line):
            raise ValueError("unrecognized Massif line")
        if s.startswith("cmd:"):
            cmd_exe = _parse_massif_cmd_header(s) or cmd_exe
        elif s.startswith("time_unit:"):
            time_unit = s.split(":", 1)[1].strip()
        elif s.startswith("snapshot="):
            if cur is not None:
                snapshots.append(_finalize_massif_snap(cur))
            cur = {"snapshot": massif_int(s.split("=", 1)[1]), "_raw_sites": []}
        else:
            _process_massif_body_line(raw_line, s, cur)
    if cur is not None:
        snapshots.append(_finalize_massif_snap(cur))
    _verify_massif_monotonic(snapshots)
    return cmd_exe, time_unit, snapshots


def render_canonical_massif(time_unit: str, snapshots: list[dict[str, Any]]) -> str:
    """Render Massif strictly from typed numeric snapshots + opaque site IDs (zero raw paths)."""
    if time_unit not in ("s", "ms", "us"):
        raise ValueError("unsupported Massif time_unit")
    lines = ["desc: heaptrack", f"cmd: {CORE_BIN_TOKEN}", f"time_unit: {time_unit}"]
    for snap in snapshots:
        sites = snap.get("sites") or []
        lines.extend(
            [
                "#-----------",
                f"snapshot={int(snap['snapshot'])}",
                f"time={repr(float(snap['time']))}",
                f"mem_heap_B={int(snap['mem_heap_B'])}",
                f"mem_heap_extra_B={int(snap['mem_heap_extra_B'])}",
                f"mem_stacks_B={int(snap['mem_stacks_B'])}",
            ]
        )
        if sites:
            lines.append("heap_tree=detailed")
            lines.append(f"n{len(sites)}: {int(snap['mem_heap_B'])} (heap allocation functions)")
            lines.extend(f" n0: {int(st['bytes'])} {st['site_id']}" for st in sites)
        else:
            lines.append("heap_tree=empty")
    return "\n".join(lines) + "\n"


def _is_valid_window(win_start_s: float | None, win_end_s: float | None) -> bool:
    if isinstance(win_start_s, bool) or isinstance(win_end_s, bool):
        return False
    if not isinstance(win_start_s, (int, float)) or not isinstance(win_end_s, (int, float)):
        return False
    return math.isfinite(win_start_s) and math.isfinite(win_end_s) and 0.0 <= win_start_s < win_end_s


def _top_in_window_sites(in_win_snaps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    site_max: dict[str, int] = {}
    for x in in_win_snaps:
        for st in x.get("sites", []):
            sid = st["site_id"]
            site_max[sid] = max(site_max.get(sid, 0), int(st["bytes"]))
    return [{"site_id": sid, "max_bytes": nb} for sid, nb in sorted(site_max.items(), key=lambda kv: (-kv[1], kv[0]))[:8]]


def _massif_bracketing(
    timed_snaps: list[tuple[float, dict[str, Any]]], win_start_s: float, win_end_s: float
) -> dict[str, float | None] | None:
    before = [x["mem_heap_B"] / 1_048_576.0 for t_s, x in timed_snaps if t_s <= win_start_s]
    after = [x["mem_heap_B"] / 1_048_576.0 for t_s, x in timed_snaps if t_s >= win_end_s]
    if not before and not after:
        return None
    return {
        "last_before_start_mib": round(before[-1], 3) if before else None,
        "first_after_end_mib": round(after[0], 3) if after else None,
    }


def _populate_massif_window(
    result: dict[str, Any],
    timed_snaps: list[tuple[float, dict[str, Any]]],
    win_start_s: float,
    win_end_s: float,
) -> None:
    result["covers_window_start"] = min(t_s for t_s, _ in timed_snaps) <= win_start_s
    result["covers_window_end"] = max(t_s for t_s, _ in timed_snaps) >= win_end_s
    in_win_snaps = [x for t_s, x in timed_snaps if win_start_s <= t_s <= win_end_s]
    in_win = [x["mem_heap_B"] / 1_048_576.0 for x in in_win_snaps]
    result["in_window_snapshots"] = len(in_win)
    result["in_window_heap_mib"] = med_range(in_win)
    if in_win_snaps:
        result["in_window_delta_bytes"] = int(in_win_snaps[-1]["mem_heap_B"]) - int(in_win_snaps[0]["mem_heap_B"])
        result["in_window_top_sites"] = _top_in_window_sites(in_win_snaps)
    result["bracketing_heap_mib"] = _massif_bracketing(timed_snaps, win_start_s, win_end_s)


def _init_massif_timeline_result(
    cmd_exe: str | None,
    time_unit: str | None,
    scale_to_s: float | None,
    snapshots: list[dict[str, Any]],
    win_start_s: float | None,
    win_end_s: float | None,
) -> dict[str, Any]:
    peak_bytes = max((int(x["mem_heap_B"]) for x in snapshots), default=0)
    end_bytes = int(snapshots[-1]["mem_heap_B"]) if snapshots else 0
    return {
        "cmd_matches_core": cmd_exe in (CORE_EXE_NAME, CORE_BIN_TOKEN),
        "time_unit": time_unit,
        "time_unit_supported": scale_to_s is not None,
        "snapshots": len(snapshots),
        "trace_start_s": None,
        "trace_end_s": None,
        "peak_heap_bytes": peak_bytes if snapshots else None,
        "end_heap_bytes": end_bytes if snapshots else None,
        "peak_heap_mib": round(peak_bytes / 1_048_576.0, 3) if snapshots else None,
        "end_heap_mib": round(end_bytes / 1_048_576.0, 3) if snapshots else None,
        "window_start_s": win_start_s,
        "window_end_s": win_end_s,
        "covers_window_start": False,
        "covers_window_end": False,
        "in_window_snapshots": 0,
        "in_window_heap_mib": None,
        "in_window_delta_bytes": None,
        "in_window_top_sites": [],
        "bracketing_heap_mib": None,
    }


def parse_massif_timeline(text: str, win_start_s: float | None, win_end_s: float | None) -> dict[str, Any]:
    """Parse Massif snapshots, command header, opaque site attributions, deltas, and settled-window coverage."""
    cmd_exe, time_unit, snapshots = parse_massif_snapshots_typed(text)
    scale_to_s = {"ms": 1e-3, "s": 1.0, "us": 1e-6}.get(time_unit or "")
    result = _init_massif_timeline_result(cmd_exe, time_unit, scale_to_s, snapshots, win_start_s, win_end_s)
    if scale_to_s is not None and snapshots:
        timed_snaps = [(x["time"] * scale_to_s, x) for x in snapshots]
        result["trace_start_s"] = round(min(t_s for t_s, _ in timed_snaps), 3)
        result["trace_end_s"] = round(max(t_s for t_s, _ in timed_snaps), 3)
        if _is_valid_window(win_start_s, win_end_s):
            assert win_start_s is not None and win_end_s is not None
            _populate_massif_window(result, timed_snaps, win_start_s, win_end_s)
    return result


def _canonicalize_heaptrack_content(raw: str, kind: str) -> tuple[str | None, str | None]:
    if kind == "summary":
        parsed, reason = parse_heaptrack_summary_typed(raw)
        if parsed is None:
            return None, reason or "invalid heaptrack summary"
        return render_canonical_heaptrack_summary(parsed), None
    if kind == "massif":
        try:
            cmd_exe, time_unit, snapshots = parse_massif_snapshots_typed(raw)
        except ValueError as exc:
            return None, f"invalid heaptrack massif ({exc})"
        if cmd_exe not in (CORE_EXE_NAME, CORE_BIN_TOKEN):
            return None, "heaptrack massif cmd header does not match picket-core"
        if time_unit not in ("s", "ms", "us") or not snapshots:
            return None, "heaptrack massif lacks supported time_unit or snapshots"
        return render_canonical_massif(time_unit, snapshots), None
    return None, "unsupported heaptrack file kind"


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
    canonical, err = _canonicalize_heaptrack_content(raw, kind)
    if canonical is None:
        return 1, [err or "invalid heaptrack file"]
    leaks = check_privacy_text(canonical, f"heaptrack:{kind}")
    if leaks:
        return 2, leaks
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(canonical, encoding="utf-8")
    return 0, []


def cmd_sanitize_heaptrack(args: argparse.Namespace) -> int:
    rc, errs = sanitize_heaptrack_file(
        _resolve_safe_path(args.input),
        _resolve_safe_path(args.output),
        args.kind,
        args.scratch_root,
        args.repo_root,
    )
    for err in errs:
        print(f"error: {err}", file=sys.stderr)
    return rc


def discover_heaptrack_interpret() -> str | None:
    """Locate heaptrack_interpret strictly via PATH or static standard system libexec paths."""
    found = shutil.which("heaptrack_interpret")
    if found and os.path.isfile(found) and os.access(found, os.X_OK):
        return found
    for cand in HEAPTRACK_INTERPRET_CANDIDATES:
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _is_nonneg_number(v: Any) -> bool:
    return not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(float(v)) and float(v) >= 0.0


def _validate_mix_qtypes(v: Any, ctx: str, errors: list[str]) -> list[list[Any]] | None:
    if not isinstance(v, list) or not v:
        errors.append(f"{ctx}: invalid mix value")
        return None
    pairs: list[list[Any]] = []
    for item in v:
        if (
            isinstance(item, list)
            and len(item) == 2
            and isinstance(item[0], int)
            and not isinstance(item[0], bool)
            and item[0] >= 0
            and _is_nonneg_number(item[1])
        ):
            pairs.append([item[0], float(item[1])])
        else:
            errors.append(f"{ctx}: invalid mix.qtypes entry")
            return None
    return pairs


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
        if _is_nonneg_number(v):
            out[k] = v
        elif k == "qtypes":
            pairs = _validate_mix_qtypes(v, ctx, errors)
            if pairs is None:
                return None
            out[k] = pairs
        else:
            errors.append(f"{ctx}: invalid mix value")
            return None
    return out


def _validate_profile_param(k: str, v: Any) -> bool:
    if k == "name":
        return isinstance(v, str) and v in ("standard", "fanout", "quick", "tls")
    if k == "restart":
        return isinstance(v, bool)
    return _is_nonneg_number(v)


def _select_profile_params(prof: Any) -> dict[str, Any] | None:
    if not isinstance(prof, dict):
        return None
    out: dict[str, Any] = {}
    for k in PROFILE_BIND_KEYS:
        if k not in prof:
            continue
        v = prof[k]
        if not _validate_profile_param(k, v):
            return None
        out[k] = v
    return out


def _opt_token(v: Any) -> bool:
    return v is None or (isinstance(v, str) and bool(SAFE_TOKEN_RE.match(v)))


def _opt_nonneg_int(v: Any) -> bool:
    return v is None or (isinstance(v, int) and not isinstance(v, bool) and v >= 0)


def _valid_opt_cpu_model(cpu_model: Any) -> bool:
    if cpu_model is None:
        return True
    if not isinstance(cpu_model, str) or not cpu_model.strip() or not SAFE_TEXT_RE.match(cpu_model):
        return False
    return not check_privacy_text(cpu_model, "machine.cpu_model")


def _select_machine_summary(mobj: Any) -> dict[str, Any] | None:
    if not isinstance(mobj, dict):
        return None
    arch, kernel, cpu_model = mobj.get("arch"), mobj.get("kernel"), mobj.get("cpu_model")
    cpus, mem_mib = mobj.get("cpus"), mobj.get("mem_total_mib")
    cg_cpu = _norm_cgroup(mobj.get("cgroup_cpu_max"))
    cg_mem = _norm_cgroup(mobj.get("cgroup_memory_max"))
    if not (_opt_token(arch) and _opt_token(kernel) and _valid_opt_cpu_model(cpu_model)):
        return None
    if not (_opt_nonneg_int(cpus) and _opt_nonneg_int(mem_mib)):
        return None
    if (cg_cpu is not None and not SAFE_TEXT_RE.match(cg_cpu)) or (cg_mem is not None and not SAFE_TOKEN_RE.match(cg_mem)):
        return None
    return {
        "arch": arch,
        "kernel": kernel,
        "cpu_model": cpu_model if cpu_model is not None else "",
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
    for stale in (ht_dir / HT_SUMMARY_FILE, ht_dir / HT_MASSIF_FILE):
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


def _ht_load_raw_stream_meta(ht_work: Path) -> tuple[int, str] | None:
    stream_meta_path = ht_work / "raw-stream.json"
    if not stream_meta_path.is_file():
        return None
    try:
        stream_meta = load_json_strict(stream_meta_path)
    except Exception:
        return None
    if not isinstance(stream_meta, dict):
        return None
    raw_bytes = stream_meta.get("raw_bytes")
    raw_sha = stream_meta.get("raw_sha256")
    valid = (
        not isinstance(raw_bytes, bool)
        and isinstance(raw_bytes, int)
        and raw_bytes > 0
        and isinstance(raw_sha, str)
        and bool(HEX64_RE.match(raw_sha))
        and stream_meta.get("producer_eof") is True
        and stream_meta.get("pipe_broken") is False
    )
    return (raw_bytes, raw_sha) if valid else None


def _ht_load_profiled_run(ht_work: Path) -> tuple[dict[str, Any] | None, int | None, str | None]:
    run_count = _read_rc_file(ht_work / "run-count")
    wrapper_pid = _read_rc_file(ht_work / "restarted-wrapper-pid")
    wl_dir = ht_work / "workload"
    run_json_path = wl_dir / "run-1.json"
    extra_runs = (
        [p for p in wl_dir.glob("run-*.json") if p.is_file() and p.name != "run-1.json"] if wl_dir.is_dir() else []
    )
    if run_count != 2 or wrapper_pid is None or wrapper_pid <= 0 or not run_json_path.is_file() or bool(extra_runs):
        return None, None, ERR_HT_RUN_COUNT
    try:
        run_doc = load_json_strict(run_json_path)
    except Exception:
        return None, None, "invalid heaptrack workload run-1.json"
    if not isinstance(run_doc, dict):
        return None, None, "invalid heaptrack workload run-1.json structure"
    rep_val = run_doc.get("repeat")
    if isinstance(rep_val, bool) or not isinstance(rep_val, int) or rep_val != 1:
        return None, None, "heaptrack run repeat index mismatch"
    return run_doc, wrapper_pid, None


def _ht_validate_run_meta(run_doc: dict[str, Any], args: argparse.Namespace, doc: dict[str, Any]) -> str | None:
    run_meta = run_doc.get("meta")
    if not isinstance(run_meta, dict):
        return "heaptrack run missing provenance meta"
    if run_meta.get("commit") != args.target_sha:
        return "heaptrack run commit SHA mismatch"
    hrev = run_meta.get("harness_rev")
    if not isinstance(hrev, str) or not HEX_PREFIX_RE.match(hrev):
        return ERR_HT_HARNESS_REV
    if args.harness_sha and not args.harness_sha.startswith(hrev):
        return ERR_HT_HARNESS_REV
    if args.edge_sha256:
        edge_obj = run_meta.get("edge")
        if not isinstance(edge_obj, dict) or edge_obj.get("sha256") != args.edge_sha256:
            return "heaptrack run edge binary SHA-256 mismatch"
    prof_obj = run_meta.get("profile")
    sel_prof = _select_profile_params(prof_obj)
    if not isinstance(prof_obj, dict) or sel_prof is None or prof_obj.get("name") != "standard" or prof_obj.get("restart") is not True:
        return "heaptrack run profile mismatch"
    return _ht_bind_run_meta_fields(run_meta, hrev, sel_prof, doc)


def _ht_bind_run_meta_fields(
    run_meta: dict[str, Any], hrev: str, sel_prof: dict[str, Any], doc: dict[str, Any]
) -> str | None:
    meta_errs: list[str] = []
    harness_name = run_meta.get("harness")
    gen_name = run_meta.get("generator")
    ht_seed = strict_int(run_meta, "seed", HT_META_CTX, meta_errs, non_negative=True)
    ht_inputs = _validate_inputs_list(run_meta.get("inputs"), HT_META_CTX, meta_errs)
    ht_mix = _validate_mix_obj(run_meta.get("mix"), HT_META_CTX, meta_errs)
    sel_mach = _select_machine_summary(run_meta.get("machine"))
    valid = (
        not meta_errs
        and None not in (ht_seed, ht_inputs, ht_mix, sel_mach)
        and isinstance(harness_name, str)
        and bool(SAFE_TOKEN_RE.match(harness_name))
        and isinstance(gen_name, str)
        and bool(SAFE_TOKEN_RE.match(gen_name))
    )
    if not valid:
        return "heaptrack run invalid provenance metadata"
    assert ht_inputs is not None
    doc.update(
        {
            "harness": harness_name,
            "harness_rev": hrev,
            "generator": gen_name,
            "seed": ht_seed,
            "inputs": [{"feed": f, "format": fmt, "rules": r, "bytes": b, "sha256": s} for f, fmt, r, b, s in ht_inputs],
            "mix": ht_mix,
            "profile_params": sel_prof,
            "machine": sel_mach,
        }
    )
    return None


def _parse_opt_pos_int(raw: Any, errs: list[str], label: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
        return raw
    errs.append(f"invalid {label}")
    return None


def _ht_window_and_samples_ok(
    settle_s: float,
    target_dur: float | None,
    dur: float | None,
    ws: float | None,
    we: float | None,
    iv_ms: int | None,
    nsamp: int | None,
) -> bool:
    if None in (target_dur, dur, ws, we, iv_ms, nsamp):
        return False
    assert target_dur is not None and dur is not None and ws is not None and we is not None and iv_ms is not None and nsamp is not None
    min_dur_s = settle_s * 0.8
    max_dur_s = settle_s * 1.35 + 1.0
    iv_s = iv_ms / 1000.0
    span_ok = (
        abs(target_dur - settle_s) <= 1e-6
        and 0.0 <= ws < we
        and min_dur_s <= dur <= max_dur_s
        and min_dur_s <= (we - ws) <= max_dur_s
        and abs((we - ws) - dur) <= max(0.5, 0.1 * dur)
    )
    if not span_ok or not (10 <= iv_ms <= 2_000) or iv_s > dur:
        return False
    min_plausible = max(2, int(math.floor(dur / iv_s * 0.5)))
    max_plausible = int(math.ceil(dur / iv_s * 1.5)) + 5
    return min_plausible <= nsamp <= max_plausible


def _ht_pid_linked(
    pid: int | None, initial_pid: int | None, expected_pid: int | None, launcher_pid: int | None, wrapper_pid: int
) -> bool:
    if None in (pid, initial_pid, expected_pid):
        return False
    assert pid is not None and initial_pid is not None and expected_pid is not None
    if pid <= 0 or initial_pid <= 0 or expected_pid != pid or pid == initial_pid:
        return False
    return (launcher_pid == wrapper_pid and pid != wrapper_pid) or (launcher_pid is None and pid == wrapper_pid)


def _ht_validate_settled_core(
    run_doc: dict[str, Any], wrapper_pid: int, settle_s: float, doc: dict[str, Any]
) -> tuple[float | None, float | None, str | None]:
    sc = run_doc.get("settled_core")
    run_errs = run_doc.get("errors")
    if not isinstance(sc, dict) or not isinstance(run_errs, list):
        return None, None, "missing settled_core or errors in heaptrack run"
    chk_errors: list[str] = []
    pid = strict_int(sc, "pid", "heaptrack", chk_errors, non_negative=True)
    initial_pid = strict_int(sc, "initial_core_pid", "heaptrack", chk_errors, non_negative=True)
    expected_pid = strict_int(sc, "expected_pid", "heaptrack", chk_errors, non_negative=True)
    launcher_pid = _parse_opt_pos_int(sc.get("launcher_pid"), chk_errors, "launcher_pid")
    pids_seen = strict_int(sc, "pids_seen", "heaptrack", chk_errors, non_negative=True)
    quiet_samples = strict_int(sc, "drain_quiet_samples", "heaptrack", chk_errors, non_negative=True)
    scrape_failures = strict_int(sc, "drain_scrape_failures", "heaptrack", chk_errors, non_negative=True)
    log_resets = strict_int(sc, "drain_log_resets", "heaptrack", chk_errors, non_negative=True)
    target_dur = strict_float(sc, "target_duration_s", "heaptrack", chk_errors, non_negative=True)
    dur = strict_float(sc, "duration_s", "heaptrack", chk_errors, non_negative=True)
    nsamp = strict_int(sc, "samples", "heaptrack", chk_errors, non_negative=True)
    iv_ms = strict_int(sc, "sample_interval_ms", "heaptrack", chk_errors, non_negative=True)
    ws = strict_float(sc, "window_start_since_core_start_s", "heaptrack", chk_errors, non_negative=True)
    we = strict_float(sc, "window_end_since_core_start_s", "heaptrack", chk_errors, non_negative=True)
    sd_rc = strict_int(sc, "shutdown_exit_code", "heaptrack", chk_errors, non_negative=True)

    flags_ok = (
        sc.get("restarted") is True
        and sc.get("core_exe_name") == CORE_EXE_NAME
        and sc.get("pid_matches_expected") is True
        and sc.get("core_start_clock_verified") is True
        and sc.get("drain_deadline_hit") is False
        and sc.get("drain_quiet_met") is True
        and sc.get("drain_heartbeat_seen") is True
        and sc.get("shutdown_graceful") is True
        and sc.get("shutdown_forced") is False
    )
    run_ok = (
        not chk_errors
        and not run_errs
        and flags_ok
        and _ht_pid_linked(pid, initial_pid, expected_pid, launcher_pid, wrapper_pid)
        and pids_seen == 1
        and _ht_window_and_samples_ok(settle_s, target_dur, dur, ws, we, iv_ms, nsamp)
        and quiet_samples is not None
        and quiet_samples >= 2
        and log_resets == 0
        and sd_rc == 0
    )
    if not run_ok:
        return None, None, ERR_HT_CORE_VERIFY
    assert target_dur is not None and dur is not None and ws is not None and we is not None
    doc.update(
        {
            "core_exe_name": CORE_EXE_NAME,
            "initial_core_pid": initial_pid,
            "expected_pid": expected_pid,
            "core_pid": pid,
            "launcher_pid": launcher_pid,
            "core_start_clock_verified": True,
            "target_duration_s": target_dur,
            "duration_s": round(dur, 3),
            "samples": nsamp,
            "sample_interval_ms": iv_ms,
            "window_start_since_core_start_s": ws,
            "window_end_since_core_start_s": we,
            "drain_quiet_samples": quiet_samples,
            "drain_scrape_failures": scrape_failures,
            "drain_log_resets": log_resets,
            "shutdown_graceful": True,
            "shutdown_forced": False,
            "shutdown_exit_code": 0,
            "verified_restarted_run": True,
        }
    )
    return ws, we, None


def _ht_decompress_with_tool(
    tool_name: str, raw_file: Path, raw_uncompressed: Path, raw_verify_err: Path, raw_decomp_err: Path, doc: dict[str, Any]
) -> str | None:
    tool_bin = shutil.which(tool_name)
    if not tool_bin:
        return f"{tool_name} unavailable to verify raw heaptrack archive"
    with raw_verify_err.open("wb") as errf:
        vrc = subprocess.run([tool_bin, "-t", "--", str(raw_file)], stdout=subprocess.DEVNULL, stderr=errf).returncode
    doc["raw_archive_verified"] = vrc == 0 and stderr_is_clean(raw_verify_err)
    if not doc["raw_archive_verified"]:
        return f"raw {tool_name} heaptrack archive integrity check failed"
    with raw_uncompressed.open("wb") as outf, raw_decomp_err.open("wb") as errf:
        drc = subprocess.run([tool_bin, "-dc", "--", str(raw_file)], stdout=outf, stderr=errf).returncode
    doc["raw_decompress_exit_code"] = drc
    return None


def _ht_verify_and_decompress_raw(
    ht_work: Path, raw_stream_bytes: int, raw_stream_sha256: str, doc: dict[str, Any]
) -> tuple[Path | None, str | None]:
    raw_candidates = sorted(p for p in ht_work.glob("picket-core-run-2.raw*") if p.is_file() and p.stat().st_size > 0)
    if len(raw_candidates) != 1:
        return None, "missing or ambiguous raw heaptrack trace file"
    raw_file = raw_candidates[0]
    raw_uncompressed = ht_work / "raw-uncompressed.txt"
    raw_verify_err = ht_work / "raw-verify.stderr"
    raw_decomp_err = ht_work / "raw-decompress.stderr"
    if raw_file.name.endswith(".raw.zst"):
        err = _ht_decompress_with_tool("zstd", raw_file, raw_uncompressed, raw_verify_err, raw_decomp_err, doc)
    elif raw_file.name.endswith(".raw.gz"):
        err = _ht_decompress_with_tool("gzip", raw_file, raw_uncompressed, raw_verify_err, raw_decomp_err, doc)
    elif raw_file.name.endswith(".raw"):
        doc["raw_archive_verified"] = True
        shutil.copyfile(raw_file, raw_uncompressed)
        doc["raw_decompress_exit_code"] = 0
        err = None
    else:
        return None, "unsupported raw heaptrack archive format"
    if err:
        return None, err
    if (
        doc.get("raw_decompress_exit_code") != 0
        or not stderr_is_clean(raw_decomp_err)
        or not raw_uncompressed.is_file()
        or raw_uncompressed.stat().st_size == 0
    ):
        return None, ERR_HT_RAW_DECOMP
    decomp_bytes = raw_uncompressed.stat().st_size
    decomp_sha256 = sha256_file(raw_uncompressed)
    if decomp_bytes != raw_stream_bytes or decomp_sha256 != raw_stream_sha256:
        return None, "raw archive decompressed stream does not match recorded producer bytes/digest"
    doc["raw_stream_bytes"] = decomp_bytes
    doc["raw_stream_sha256"] = decomp_sha256
    return raw_uncompressed, None


def _ht_verify_raw_exe(
    raw_uncompressed: Path,
    core_bin: Path | None,
    core_sha256: str | None,
    scratch_root: Path | None,
    doc: dict[str, Any],
) -> str | None:
    raw_exe_path, raw_exe_err = extract_raw_exe_identity(raw_uncompressed)
    if raw_exe_err or not raw_exe_path:
        return raw_exe_err or ERR_RAW_EXE_MISSING
    try:
        raw_exe_p = _resolve_under_campaign(
            raw_exe_path, scratch_root, fallback_safe=True, allow_system=True, allow_tmp_parent=True
        )
    except (OSError, ValueError):
        return "raw lowercase x executable path cannot be resolved"
    if raw_exe_p.name != CORE_EXE_NAME:
        return "raw lowercase x executable is not picket-core"
    if core_bin is not None and raw_exe_p != core_bin:
        return "raw lowercase x executable path does not match target core binary"
    if not raw_exe_p.is_file():
        return "raw lowercase x executable missing on disk for digest check"
    actual_exe_sha = sha256_file(raw_exe_p)
    if core_sha256 and actual_exe_sha != core_sha256:
        return "raw lowercase x executable SHA-256 does not match target core binary"
    doc["raw_exe_basename"] = CORE_EXE_NAME
    doc["raw_exe_sha256"] = actual_exe_sha
    return None


def _ht_interpret_and_compress(
    ht_work: Path, raw_uncompressed: Path, compressor_choice: str, doc: dict[str, Any]
) -> tuple[Path | None, str | None]:
    interpret_bin = discover_heaptrack_interpret()
    if not interpret_bin:
        return None, "heaptrack_interpret binary not found"
    interpreted_txt = ht_work / "interpreted.txt"
    interp_err = ht_work / "heaptrack-interpret.stderr"
    with raw_uncompressed.open("rb") as inf, interpreted_txt.open("wb") as outf, interp_err.open("wb") as errf:
        irc = subprocess.run([interpret_bin], stdin=inf, stdout=outf, stderr=errf).returncode
    doc["interpret_exit_code"] = irc
    interp_clean, _ = check_interpret_stderr(interp_err)
    doc["interpret_stderr_clean"] = interp_clean
    if irc != 0 or not interp_clean:
        return None, "heaptrack_interpret exited non-zero or logged parse/diagnostic errors"
    trace_chk = validate_interpreted_trace(interpreted_txt, CORE_EXE_NAME)
    if not trace_chk["valid"]:
        return None, trace_chk["reason"]
    doc["trace_executable"] = CORE_EXE_NAME
    doc["trace_positive_alloc_infos"] = trace_chk["positive_alloc_infos"]
    doc["trace_alloc_events"] = trace_chk["alloc_events"]
    doc["trace_clock_events"] = trace_chk["clock_events"]
    return _ht_compress_interpreted(ht_work, interpreted_txt, compressor_choice, doc)


def _ht_compress_interpreted(
    ht_work: Path, interpreted_txt: Path, compressor_choice: str, doc: dict[str, Any]
) -> tuple[Path | None, str | None]:
    comp_bin = _resolve_compressor_choice(compressor_choice)
    if not comp_bin:
        return None, "compressor binary not found for interpreted trace"
    ext = "zst" if Path(comp_bin).name.startswith("zstd") else "gz"
    final_prof = ht_work / f"picket-core-run-2.{ext}"
    comp_err = ht_work / "compress.stderr"
    with interpreted_txt.open("rb") as inf, final_prof.open("wb") as outf, comp_err.open("wb") as errf:
        crc = subprocess.run([comp_bin, "-c"], stdin=inf, stdout=outf, stderr=errf).returncode
    doc["compress_exit_code"] = crc
    if crc != 0 or not stderr_is_clean(comp_err) or not final_prof.is_file() or final_prof.stat().st_size == 0:
        return None, ERR_HT_ARCHIVE_COMP
    arch_verify_err = ht_work / "archive-verify.stderr"
    with arch_verify_err.open("wb") as errf:
        avrc = subprocess.run([comp_bin, "-t", "--", str(final_prof)], stdout=subprocess.DEVNULL, stderr=errf).returncode
    doc["archive_verified"] = avrc == 0 and stderr_is_clean(arch_verify_err)
    if not doc["archive_verified"]:
        return None, "compressed heaptrack archive integrity check failed"
    return final_prof, None


def _ht_print_and_sanitize(
    ht_work: Path,
    ht_dir: Path,
    final_prof: Path,
    ws: float,
    we: float,
    args: argparse.Namespace,
    doc: dict[str, Any],
) -> str | None:
    print_bin = shutil.which("heaptrack_print")
    if not print_bin or not os.path.isfile(print_bin) or not os.access(print_bin, os.X_OK):
        return "heaptrack_print binary not found"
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
                f"--print-massif={massif_raw}",
                f"--file={final_prof}",
            ],
            stdout=outf,
            stderr=errf,
        ).returncode
    doc["print_exit_code"] = prc
    doc["print_stderr_clean"] = stderr_is_clean(print_stderr_path)
    if prc != 0 or not doc["print_stderr_clean"]:
        return "heaptrack_print failed or reported archive diagnostics"
    out_sum = ht_dir / HT_SUMMARY_FILE
    out_mas = ht_dir / HT_MASSIF_FILE
    rc_s, _ = sanitize_heaptrack_file(summary_raw, out_sum, "summary", args.scratch_root, args.repo_root)
    rc_m, _ = sanitize_heaptrack_file(massif_raw, out_mas, "massif", args.scratch_root, args.repo_root)
    if rc_s != 0 or rc_m != 0:
        return "sanitization or typed parse check failed on heaptrack outputs"
    return _ht_verify_massif_and_bind_hashes(out_sum, out_mas, ws, we, doc)


def _ht_verify_massif_and_bind_hashes(
    out_sum: Path, out_mas: Path, ws: float, we: float, doc: dict[str, Any]
) -> str | None:
    try:
        ma = parse_massif_timeline(out_mas.read_text(encoding="utf-8", errors="replace"), ws, we)
    except Exception:
        return "invalid Massif timeline after heaptrack_print"
    in_win_mr = ma.get("in_window_heap_mib")
    ok = (
        ma.get("cmd_matches_core") is True
        and ma.get("time_unit_supported") is True
        and ma.get("snapshots", 0) >= 1
        and (ma.get("peak_heap_bytes") or 0) > 0
        and ma.get("covers_window_start") is True
        and ma.get("covers_window_end") is True
        and ma.get("in_window_snapshots", 0) >= 1
        and isinstance(in_win_mr, dict)
        and in_win_mr.get("max", 0.0) > 0.0
    )
    if not ok:
        return "massif timeline failed executable, non-zero heap, or settled-window coverage checks"
    doc["summary_sha256"] = sha256_file(out_sum)
    doc["massif_sha256"] = sha256_file(out_mas)
    return None


def _ht_check_prereqs(
    ht_work: Path, core_bin: Path | None, args: argparse.Namespace, settle_s: float, doc: dict[str, Any]
) -> str | None:
    if not math.isfinite(settle_s) or settle_s <= 0.0:
        return "invalid settle_s"
    raw_core_rc = _read_rc_file(ht_work / "raw-core.rc")
    raw_comp_rc = _read_rc_file(ht_work / "raw-compressor.rc")
    raw_comp_stderr_clean = stderr_is_clean(ht_work / "raw-compressor.stderr")
    doc["raw_core_exit_code"] = raw_core_rc
    doc["raw_compressor_exit_code"] = raw_comp_rc
    doc["raw_compressor_stderr_clean"] = raw_comp_stderr_clean
    if core_bin is not None and args.core_sha256:
        if not core_bin.is_file() or sha256_file(core_bin) != args.core_sha256:
            return "profiled core binary SHA-256 mismatch"
    if args.workload_ok != 1:
        return "heaptrack workload run failed or tools missing"
    if raw_core_rc != 0 or raw_comp_rc != 0 or not raw_comp_stderr_clean:
        return "raw recorder core or compressor exited non-zero or logged errors"
    if _read_rc_file(ht_work / "raw-eof.ok") != 1:
        return "raw compressor did not finish at recorder EOF"
    return None


def _ht_run_finalize_pipeline(
    ht_work: Path, ht_dir: Path, core_bin: Path | None, args: argparse.Namespace, settle_s: float, doc: dict[str, Any]
) -> str | None:
    err = _ht_check_prereqs(ht_work, core_bin, args, settle_s, doc)
    if err:
        return err
    stream_pair = _ht_load_raw_stream_meta(ht_work)
    if stream_pair is None:
        return ERR_RAW_STREAM_META
    run_doc, wrapper_pid, err = _ht_load_profiled_run(ht_work)
    if err or run_doc is None or wrapper_pid is None:
        return err or ERR_HT_RUN_COUNT
    err = _ht_validate_run_meta(run_doc, args, doc)
    if err:
        return err
    ws, we, err = _ht_validate_settled_core(run_doc, wrapper_pid, settle_s, doc)
    if err or ws is None or we is None:
        return err or ERR_HT_CORE_VERIFY
    return _ht_run_trace_stages(ht_work, ht_dir, core_bin, stream_pair, ws, we, args, doc)


def _ht_run_trace_stages(
    ht_work: Path,
    ht_dir: Path,
    core_bin: Path | None,
    stream_pair: tuple[int, str],
    ws: float,
    we: float,
    args: argparse.Namespace,
    doc: dict[str, Any],
) -> str | None:
    raw_uncompressed, err = _ht_verify_and_decompress_raw(ht_work, stream_pair[0], stream_pair[1], doc)
    if err or raw_uncompressed is None:
        return err or ERR_HT_RAW_DECOMP
    scratch_root = _resolve_safe_path(args.scratch_root, allow_tmp_parent=True) if args.scratch_root else None
    err = _ht_verify_raw_exe(raw_uncompressed, core_bin, args.core_sha256, scratch_root, doc)
    if err:
        return err
    final_prof, err = _ht_interpret_and_compress(ht_work, raw_uncompressed, args.compressor, doc)
    if err or final_prof is None:
        return err or ERR_HT_ARCHIVE_COMP
    return _ht_print_and_sanitize(ht_work, ht_dir, final_prof, ws, we, args, doc)


def cmd_finalize_heaptrack(args: argparse.Namespace) -> int:
    """Verify raw recorder/compressor, lowercase `x` exe digest, interpret+compress, and print."""
    scratch_root = _resolve_safe_path(args.scratch_root, allow_tmp_parent=True) if args.scratch_root else None
    ht_work = _resolve_under_campaign(args.ht_work, scratch_root, fallback_safe=True, allow_tmp_parent=True)
    ht_dir = _resolve_safe_path(args.ht_dir, allow_tmp_parent=True)
    core_bin = (
        _resolve_under_campaign(
            args.core_bin, scratch_root, fallback_safe=True, allow_system=True, allow_tmp_parent=True
        )
        if args.core_bin
        else None
    )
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
    err = _ht_run_finalize_pipeline(ht_work, ht_dir, core_bin, args, settle_s, doc)
    if err:
        _write_ht_failure(ht_dir, doc, err)
        return 1
    doc["pipeline_verified"] = True
    doc["collected"] = True
    doc["reason"] = "ok"
    _write_ht_status(ht_dir, doc)
    return 0


def _parse_smaps_kib_entry(
    obj: dict[str, Any], ctx: str, errors: list[str], *, include_mappings: bool, require_positive_rss: bool = False
) -> dict[str, int] | None:
    rss = strict_int(obj, "rss_kib", ctx, errors, non_negative=True)
    if require_positive_rss and (rss is None or rss <= 0):
        errors.append(f"{ctx}: invalid smaps total.rss_kib")
        return None
    anon = strict_int(obj, "anonymous_kib", ctx, errors, non_negative=True)
    size = strict_int(obj, "size_kib", ctx, errors, non_negative=True)
    pss = strict_int(obj, "pss_kib", ctx, errors, non_negative=True)
    pd = strict_int(obj, "private_dirty_kib", ctx, errors, non_negative=True)
    maps = strict_int(obj, "mappings", ctx, errors, non_negative=True) if include_mappings else 0
    if None in (rss, anon, size, pss, pd, maps):
        return None
    assert rss is not None and anon is not None and size is not None and pss is not None and pd is not None and maps is not None
    if rss > size or pss > rss or anon > rss or pd > rss:
        errors.append(f"{ctx}: KiB component invariant violated")
        return None
    out = {"size_kib": size, "rss_kib": rss, "pss_kib": pss, "private_dirty_kib": pd, "anonymous_kib": anon}
    if include_mappings:
        out["mappings"] = maps
    return out


def _validate_smaps_categories(
    cats: Any, total_clean: dict[str, int], ctx: str, errors: list[str]
) -> dict[str, dict[str, int]] | None:
    if not isinstance(cats, dict) or not cats:
        errors.append(f"{ctx}: smaps has no categories")
        return None
    clean_cats: dict[str, dict[str, int]] = {}
    sums = dict.fromkeys(("mappings", "size_kib", "rss_kib", "pss_kib", "private_dirty_kib", "anonymous_kib"), 0)
    for cname, ct in sorted(cats.items()):
        if cname not in SMAPS_CATEGORIES:
            errors.append(f"{ctx}: unknown smaps category")
            return None
        if not isinstance(ct, dict):
            errors.append(f"{ctx}: invalid smaps category {cname}")
            return None
        entry = _parse_smaps_kib_entry(ct, f"{ctx}.smaps.{cname}", errors, include_mappings=True)
        if entry is None:
            return None
        for k in sums:
            sums[k] += entry[k]
        clean_cats[cname] = entry
    if any(sums[k] != total_clean[k] for k in sums):
        errors.append(f"{ctx}: smaps category KiB sums disagree with total")
        return None
    return clean_cats


SMAPS_TOP_KIB_FIELDS = ("size_kib", "rss_kib", "pss_kib", "private_dirty_kib", "anonymous_kib")


def _check_smaps_top_within_categories(
    clean_top: list[dict[str, Any]],
    clean_cats: dict[str, dict[str, int]],
    ctx: str,
    errors: list[str],
) -> bool:
    per_cat: dict[str, dict[str, int]] = {}
    for entry in clean_top:
        cname = entry["category"]
        if cname not in clean_cats:
            errors.append(f"{ctx}: smaps top_mapping category {cname} missing from categories")
            return False
        acc = per_cat.setdefault(cname, {"mappings": 0, **dict.fromkeys(SMAPS_TOP_KIB_FIELDS, 0)})
        acc["mappings"] += 1
        for fk in SMAPS_TOP_KIB_FIELDS:
            acc[fk] += entry[fk]
    for cname, acc in per_cat.items():
        cat_tot = clean_cats[cname]
        if acc["mappings"] > cat_tot["mappings"] or any(acc[fk] > cat_tot[fk] for fk in SMAPS_TOP_KIB_FIELDS):
            errors.append(f"{ctx}: smaps top_mappings exceed category totals for {cname}")
            return False
    return True


def _validate_smaps_top_mappings(
    raw_top: Any,
    clean_cats: dict[str, dict[str, int]],
    ctx: str,
    errors: list[str],
) -> list[dict[str, Any]] | None:
    if not isinstance(raw_top, list):
        errors.append(f"{ctx}: invalid smaps top_mappings")
        return None
    clean_top: list[dict[str, Any]] = []
    for idx, m in enumerate(raw_top[:12]):
        if not isinstance(m, dict):
            errors.append(f"{ctx}: invalid smaps top_mapping at {idx}")
            return None
        mcat, mperms, mname = m.get("category"), m.get("perms"), m.get("name")
        if mcat not in SMAPS_CATEGORIES:
            errors.append(f"{ctx}: unknown smaps top_mapping category")
            return None
        if not isinstance(mperms, str) or not SAFE_PERMS_RE.match(mperms):
            errors.append(f"{ctx}: invalid smaps top_mapping perms")
            return None
        if not isinstance(mname, str) or not _is_safe_mapping_name(mname):
            errors.append(f"{ctx}: invalid or unsanitized smaps top_mapping name")
            return None
        kib = _parse_smaps_kib_entry(m, f"{ctx}.smaps.top[{idx}]", errors, include_mappings=False)
        if kib is None:
            return None
        clean_top.append({"category": mcat, "perms": mperms, "name": mname, **kib})
    if not _check_smaps_top_within_categories(clean_top, clean_cats, ctx, errors):
        return None
    return clean_top


def validate_and_select_smaps(sm: dict[str, Any] | None, ctx: str, errors: list[str]) -> dict[str, Any] | None:
    if not isinstance(sm, dict):
        errors.append(f"{ctx}: missing /proc/<pid>/smaps breakdown")
        return None
    total = sm.get("total")
    if not isinstance(total, dict):
        errors.append(f"{ctx}: invalid smaps total")
        return None
    total_clean = _parse_smaps_kib_entry(
        total, f"{ctx}.smaps.total", errors, include_mappings=True, require_positive_rss=True
    )
    if total_clean is None:
        return None
    clean_cats = _validate_smaps_categories(sm.get("categories"), total_clean, ctx, errors)
    if clean_cats is None:
        return None
    clean_top = _validate_smaps_top_mappings(sm.get("top_mappings", []), clean_cats, ctx, errors)
    if clean_top is None:
        return None
    return {"total": total_clean, "categories": clean_cats, "top_mappings": clean_top}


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


def _parse_machine_kv(text: str, errors: list[str]) -> dict[str, str]:
    kv: dict[str, str] = {}
    for raw_ln in text.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if "=" not in ln:
            errors.append(f"{MACHINE_TXT}: malformed non-key-value line")
            continue
        k, v = ln.split("=", 1)
        k, v = k.strip(), v.strip()
        if k not in MACHINE_ALLOWED_SET:
            errors.append(f"{MACHINE_TXT}: unknown non-schema field present")
        elif k in kv:
            errors.append(f"{MACHINE_TXT}: duplicate field {k}")
        else:
            kv[k] = v
    return kv


def _check_machine_pattern_fields(
    kv: dict[str, str], keys: tuple[str, ...], pred: Any, err_fmt: str, errors: list[str]
) -> None:
    for k in keys:
        if kv.get(k) and not pred(kv[k]):
            errors.append(err_fmt.format(k))


def _validate_machine_strings(kv: dict[str, str], args: argparse.Namespace, errors: list[str]) -> None:
    if kv.get("utc") and not UTC_RE.match(kv["utc"]):
        errors.append(f"{MACHINE_TXT}: invalid utc timestamp")
    for sha_k, expected_sha in (
        ("base_sha", args.base_sha),
        ("target_sha", args.target_sha),
        ("harness_sha", args.harness_sha),
    ):
        if kv.get(sha_k) and (not HEX40_RE.match(kv[sha_k]) or kv[sha_k] != expected_sha):
            errors.append(f"{MACHINE_TXT}: {sha_k} mismatch")
    _check_machine_pattern_fields(
        kv, ("base_ref", "target_ref", "arch", "kernel"), SAFE_TOKEN_RE.match, f"{MACHINE_TXT}: invalid characters in field {{}}", errors
    )
    _check_machine_pattern_fields(
        kv, ("cpu_model", "rustc"), SAFE_TEXT_RE.match, f"{MACHINE_TXT}: invalid characters in field {{}}", errors
    )
    _check_machine_pattern_fields(
        kv, ("loadavg_start", "loadavg_end"), _is_valid_loadavg, f"{MACHINE_TXT}: invalid format in field {{}}", errors
    )


def _check_machine_int_min(kv: dict[str, str], key: str, minimum: int, label: str, errors: list[str]) -> None:
    if not kv.get(key):
        return
    try:
        val = int(kv[key])
    except ValueError:
        errors.append(f"{MACHINE_TXT}: invalid integer field {key}")
        return
    if val < minimum:
        errors.append(f"{MACHINE_TXT}: {key} below minimum required {label}")


def _check_machine_int_eq(kv: dict[str, str], key: str, expected: int, errors: list[str]) -> None:
    if not kv.get(key):
        return
    try:
        if int(kv[key]) != expected:
            errors.append(f"{MACHINE_TXT}: field {key} mismatch")
    except ValueError:
        errors.append(f"{MACHINE_TXT}: invalid integer field {key}")


def _validate_machine_numeric(kv: dict[str, str], args: argparse.Namespace, settle_s: float, errors: list[str]) -> None:
    _check_machine_int_min(kv, "cpus", MIN_CPUS, "count", errors)
    _check_machine_int_min(kv, "mem_total_kib", MIN_MEM_KIB, "RAM", errors)
    if kv.get("cgroup_cpu_max"):
        _validate_cgroup_cpu(kv["cgroup_cpu_max"], MACHINE_TXT, errors)
    if kv.get("cgroup_memory_max"):
        _validate_cgroup_mem(kv["cgroup_memory_max"], MACHINE_TXT, errors)
    for k, expected in (
        ("standard_repeats", int(args.standard_repeats)),
        ("fanout_repeats", int(args.fanout_repeats)),
        ("run_heaptrack", int(args.heaptrack_requested)),
    ):
        _check_machine_int_eq(kv, k, expected, errors)
    if kv.get("settle_s"):
        try:
            mv = float(kv["settle_s"])
            if not math.isfinite(mv) or abs(mv - settle_s) > 1e-6:
                errors.append(f"{MACHINE_TXT}: field settle_s mismatch")
        except ValueError:
            errors.append(f"{MACHINE_TXT}: invalid numeric field settle_s")


def validate_and_select_machine(
    machine_path: Path,
    args: argparse.Namespace,
    settle_s: float,
    errors: list[str],
) -> tuple[dict[str, str], str]:
    """Schema-validate machine.txt, gate CPU/RAM/cgroup limits, and return clean allowlisted text."""
    kv = _parse_machine_kv(machine_path.read_text(encoding="utf-8", errors="replace"), errors)
    for k in MACHINE_ALLOWED_KEYS:
        if not kv.get(k):
            errors.append(f"{MACHINE_TXT}: missing or empty field {k}")
    _validate_machine_strings(kv, args, errors)
    _validate_machine_numeric(kv, args, settle_s, errors)
    clean_lines = [f"{k}={kv[k]}" for k in MACHINE_ALLOWED_KEYS if k in kv]
    return kv, "\n".join(clean_lines) + "\n"


def _parse_elf_row(
    ln: str, expected_labels: set[str], rows: dict[str, tuple[int, int, int, int, str]], errors: list[str]
) -> None:
    parts = ln.split()
    if len(parts) != 6:
        errors.append(f"{ELF_SIZES_TXT}: malformed row")
        return
    try:
        text_sz, data_sz, bss_sz, dec_sz = int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3])
        int(parts[4], 16)
    except ValueError:
        errors.append(f"{ELF_SIZES_TXT}: invalid numeric column")
        return
    if text_sz <= 0 or data_sz < 0 or bss_sz < 0 or dec_sz <= 0:
        errors.append(f"{ELF_SIZES_TXT}: non-positive ELF size")
        return
    label = parts[5]
    if label not in expected_labels:
        errors.append(f"{ELF_SIZES_TXT}: unexpected binary row")
    elif label in rows:
        errors.append(f"{ELF_SIZES_TXT}: duplicate binary row")
    else:
        rows[label] = (text_sz, data_sz, bss_sz, dec_sz, parts[4].lower())


def validate_and_select_elf_sizes(elf_path: Path, shorts: list[str], errors: list[str]) -> str:
    text = elf_path.read_text(encoding="utf-8", errors="replace")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        errors.append(f"{ELF_SIZES_TXT}: empty file")
        return ""
    header_tokens = lines[0].split()
    if len(header_tokens) < 6 or header_tokens[:6] != ["text", "data", "bss", "dec", "hex", "filename"]:
        errors.append(f"{ELF_SIZES_TXT}: missing expected size header")
        return ""
    expected_labels = {f"{s}/{CORE_EXE_NAME}" for s in shorts}
    rows: dict[str, tuple[int, int, int, int, str]] = {}
    for ln in lines[1:]:
        _parse_elf_row(ln, expected_labels, rows, errors)
    out_lines = ["   text    data     bss     dec     hex filename"]
    for short in shorts:
        lbl = f"{short}/{CORE_EXE_NAME}"
        if lbl not in rows:
            errors.append(f"{ELF_SIZES_TXT}: missing binary row for {short}")
        else:
            t, d, b, dec, hx = rows[lbl]
            out_lines.append(f"{t:7d} {d:7d} {b:7d} {dec:7d} {hx:>7s} {lbl}")
    return "\n".join(out_lines) + "\n"


def _parse_artifact_hash_line(
    ln: str, expected_set: set[str], found: dict[str, str], errors: list[str]
) -> None:
    parts = ln.split()
    if len(parts) != 2:
        errors.append(f"{ARTIFACT_HASHES_TXT}: malformed row")
        return
    digest, name = parts[0].lower(), parts[1]
    if not HEX64_RE.match(digest):
        errors.append(f"{ARTIFACT_HASHES_TXT}: invalid sha256 digest")
    elif name not in expected_set:
        errors.append(f"{ARTIFACT_HASHES_TXT}: unexpected artifact entry")
    elif name in found:
        errors.append(f"{ARTIFACT_HASHES_TXT}: duplicate artifact entry")
    else:
        found[name] = digest


def validate_and_select_artifact_hashes(
    hashes_path: Path, shorts: list[str], errors: list[str]
) -> tuple[dict[str, str], str]:
    expected_keys = ["picket-workload"]
    for s in shorts:
        expected_keys.extend([f"{s}/{CORE_EXE_NAME}", f"{s}/picket-edge"])
    expected_set = set(expected_keys)
    found: dict[str, str] = {}
    for raw_ln in hashes_path.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = raw_ln.strip()
        if ln:
            _parse_artifact_hash_line(ln, expected_set, found, errors)
    for k in expected_keys:
        if k not in found:
            errors.append(f"{ARTIFACT_HASHES_TXT}: missing hash for {k}")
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
        feed, fmt, sha = item.get("feed"), item.get("format"), item.get("sha256")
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


def _check_machine_mem_kv(mem_mib: int | None, machine_kv: dict[str, str], ctx: str, errors: list[str]) -> None:
    if mem_mib is None or not machine_kv.get("mem_total_kib"):
        return
    try:
        if mem_mib != int(machine_kv["mem_total_kib"]) // 1024:
            errors.append(f"{ctx}: machine.mem_total_mib mismatch with {MACHINE_TXT}")
    except ValueError:
        pass


def _check_machine_against_kv(
    mobj: dict[str, Any], cpus: int | None, mem_mib: int | None, machine_kv: dict[str, str], ctx: str, errors: list[str]
) -> None:
    for field in ("arch", "kernel"):
        if mobj.get(field) != machine_kv.get(field):
            errors.append(f"{ctx}: machine.{field} mismatch with {MACHINE_TXT}")
    cmod = mobj.get("cpu_model")
    if not isinstance(cmod, str) or not cmod.strip() or not SAFE_TEXT_RE.match(cmod):
        errors.append(f"{ctx}: missing or invalid machine.cpu_model")
    elif machine_kv.get("cpu_model") and cmod != machine_kv["cpu_model"]:
        errors.append(f"{ctx}: machine.cpu_model mismatch with {MACHINE_TXT}")
    if cpus is not None and machine_kv.get("cpus") and str(cpus) != machine_kv["cpus"]:
        errors.append(f"{ctx}: machine.cpus mismatch with {MACHINE_TXT}")
    _check_machine_mem_kv(mem_mib, machine_kv, ctx, errors)
    for cg_k in ("cgroup_cpu_max", "cgroup_memory_max"):
        if _norm_cgroup(mobj.get(cg_k)) != _norm_cgroup(machine_kv.get(cg_k)):
            errors.append(f"{ctx}: machine.{cg_k} mismatch with {MACHINE_TXT}")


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
        _check_machine_against_kv(mobj, cpus, mem_mib, machine_kv, ctx, errors)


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
        errors.append(f"{ctx}: {name}.sha256 mismatch with {ARTIFACT_HASHES_TXT}")
        return None
    return {"path": f"picket-{name}", "sha256": sha, "version": ver, "bytes": nbytes}


REQUIRED_SUMMARY_METRICS = (
    (METRIC_RUN_HWM, "MiB"),
    (METRIC_SETTLE_HWM, "MiB"),
    (METRIC_SETTLE_RSS_MED, "MiB"),
    (METRIC_SETTLE_ANON_MED, "MiB"),
    (METRIC_SETTLE_FILE_MED, "MiB"),
)


def _validate_summary_meta_header(
    meta: dict[str, Any], ctx: str, short: str, full_sha: str, harness_sha: str, errors: list[str]
) -> str | None:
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
        return None
    return hrev


def _validate_summary_meta(
    meta: Any,
    ctx: str,
    profile: str,
    short: str,
    full_sha: str,
    harness_sha: str,
    expect_restart: bool,
    machine_kv: dict[str, str],
    artifact_hashes: dict[str, str],
    errors: list[str],
) -> dict[str, Any] | None:
    if not isinstance(meta, dict):
        errors.append(f"{ctx}/summary.json: missing meta object")
        return None
    hrev = _validate_summary_meta_header(meta, ctx, short, full_sha, harness_sha, errors)
    mctx = f"{ctx}/summary.json.meta"
    seed_v = strict_int(meta, "seed", mctx, errors, non_negative=True)
    in_list = _validate_inputs_list(meta.get("inputs"), mctx, errors)
    mix_v = _validate_mix_obj(meta.get("mix"), mctx, errors)
    core_b = _validate_binary_obj(meta.get("core"), artifact_hashes.get(f"{short}/{CORE_EXE_NAME}"), mctx, "core", errors)
    edge_b = _validate_binary_obj(meta.get("edge"), artifact_hashes.get(f"{short}/picket-edge"), mctx, "edge", errors)
    _validate_machine_obj(meta.get("machine"), machine_kv, mctx, errors)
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
    if None in (seed_v, in_list, mix_v, core_b, edge_b, sel_prof, sel_mach):
        return None
    assert in_list is not None
    return {
        "harness": meta.get("harness"),
        "harness_rev": hrev,
        "generator": meta.get("generator"),
        "label": short,
        "commit": full_sha,
        "build": "cargo build --release --locked",
        "core": core_b,
        "edge": edge_b,
        "profile": sel_prof,
        "seed": seed_v,
        "mix": mix_v,
        "inputs": [{"feed": f, "format": fmt, "rules": r, "bytes": b, "sha256": s} for f, fmt, r, b, s in in_list],
        "machine": sel_mach,
    }


def _validate_summary_metric_entry(
    mval: Any, req_metric: str, req_unit: str, expected_n: int, ctx: str, errors: list[str]
) -> None:
    if not isinstance(mval, dict):
        errors.append(f"{ctx}/summary.json: missing or invalid metric {req_metric}")
        return
    if mval.get("unit") != req_unit:
        errors.append(f"{ctx}/summary.json: canonical unit mismatch for {req_metric}")
    mctx = f"{ctx}/summary.json.{req_metric}"
    m_med = strict_float(mval, "median", mctx, errors, non_negative=True)
    m_min = strict_float(mval, "min", mctx, errors, non_negative=True)
    m_max = strict_float(mval, "max", mctx, errors, non_negative=True)
    if None not in (m_med, m_min, m_max):
        assert m_med is not None and m_min is not None and m_max is not None
        if not (m_min <= m_med + 1e-6 and m_med <= m_max + 1e-6):
            errors.append(f"{ctx}/summary.json: unordered min/median/max for {req_metric}")
    if mval.get("spread_pct") is not None:
        strict_float(mval, "spread_pct", mctx, errors, non_negative=True)
    vals = mval.get("values")
    if not isinstance(vals, list) or len(vals) != expected_n or any(not _is_nonneg_number(x) for x in vals):
        errors.append(f"{ctx}/summary.json: invalid values array for {req_metric}")


def _validate_summary_metrics_map(mets: Any, expected_n: int, ctx: str, errors: list[str]) -> None:
    if not isinstance(mets, dict) or not mets:
        errors.append(f"{ctx}/summary.json: missing metrics map")
        return
    for req_metric, req_unit in REQUIRED_SUMMARY_METRICS:
        _validate_summary_metric_entry(mets.get(req_metric), req_metric, req_unit, expected_n, ctx, errors)


def _load_summary_json_file(
    out_dir: Path, sjson_rel: Path, ctx: str, errors: list[str], privacy_errors: list[str]
) -> dict[str, Any] | None:
    if not (out_dir / sjson_rel).is_file():
        errors.append(f"{ctx}: missing summary.json")
        return None
    raw_sj_text = (out_dir / sjson_rel).read_text(encoding="utf-8", errors="replace")
    privacy_errors.extend(check_privacy_text(raw_sj_text, str(sjson_rel)))
    try:
        sj = json.loads(raw_sj_text, parse_constant=_reject_nonfinite)
    except Exception:
        errors.append(f"{ctx}/summary.json: invalid JSON")
        return None
    if not isinstance(sj, dict):
        errors.append(f"{ctx}/summary.json: root must be a JSON object")
        return None
    return sj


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
    parsed_summary = _load_summary_json_file(out_dir, sjson_rel, ctx, errors, privacy_errors)
    clean_meta: dict[str, Any] | None = None
    if parsed_summary is not None:
        runs_n = strict_int(parsed_summary, "runs", f"{ctx}/summary.json", errors, non_negative=True)
        if runs_n is not None and runs_n != expected_n:
            errors.append(f"{ctx}/summary.json: runs count mismatch")
        clean_meta = _validate_summary_meta(
            parsed_summary.get("meta"), ctx, profile, short, full_sha, harness_sha, expect_restart, machine_kv, artifact_hashes, errors
        )
        _validate_summary_metrics_map(parsed_summary.get("metrics"), expected_n, ctx, errors)
    if not (out_dir / smd_rel).is_file():
        errors.append(f"{ctx}: missing summary.md")
    else:
        smd_text = (out_dir / smd_rel).read_text(encoding="utf-8", errors="replace")
        privacy_errors.extend(check_privacy_text(smd_text, str(smd_rel)))
        if not smd_text.strip() or "# Workload baseline:" not in smd_text or short not in smd_text:
            errors.append(f"{ctx}/summary.md: missing expected baseline header or commit label")
    return parsed_summary, clean_meta


def _compare_repeat_meta_with_summary(
    rm: dict[str, Any], summary_meta: dict[str, Any], r_seed: int | None, r_inputs: Any, ctx: str, errors: list[str]
) -> None:
    for k in ("harness", "harness_rev", "generator", "label", "commit", "profile", "mix"):
        if rm.get(k) != summary_meta.get(k):
            errors.append(f"{ctx}: repeat meta.{k} does not match summary.json")
    if r_seed is not None and rm.get("seed") != summary_meta.get("seed"):
        errors.append(f"{ctx}: repeat meta.seed does not match summary.json")
    if r_inputs is not None and rm.get("inputs") != summary_meta.get("inputs"):
        errors.append(f"{ctx}: repeat ordered inputs do not match summary.json")
    if rm.get("core") != summary_meta.get("core") or rm.get("edge") != summary_meta.get("edge"):
        errors.append(f"{ctx}: repeat binary metadata does not match summary.json")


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
    _validate_binary_obj(rm.get("core"), artifact_hashes.get(f"{short}/{CORE_EXE_NAME}"), f"{ctx}.meta", "core", errors)
    _validate_binary_obj(rm.get("edge"), artifact_hashes.get(f"{short}/picket-edge"), f"{ctx}.meta", "edge", errors)
    r_inputs = _validate_inputs_list(rm.get("inputs"), f"{ctx}.meta", errors)
    _validate_mix_obj(rm.get("mix"), f"{ctx}.meta", errors)
    r_seed = strict_int(rm, "seed", f"{ctx}.meta", errors, non_negative=True)
    _validate_machine_obj(rm.get("machine"), machine_kv, f"{ctx}.meta", errors)
    r_prof = rm.get("profile")
    if not isinstance(r_prof, dict) or r_prof.get("name") != profile or r_prof.get("restart") is not expect_restart:
        errors.append(f"{ctx}: repeat profile provenance mismatch")
    if isinstance(summary_meta, dict):
        _compare_repeat_meta_with_summary(rm, summary_meta, r_seed, r_inputs, ctx, errors)


def _check_metric_values_match(mval: dict[str, Any], vals: list[float], key: str, ctx: str, errors: list[str]) -> None:
    raw_vals = mval.get("values")
    if not isinstance(raw_vals, list) or len(raw_vals) != len(vals):
        return
    for idx, (got_v, exp_v) in enumerate(zip(raw_vals, vals)):
        if not _is_nonneg_number(got_v) or abs(float(got_v) - exp_v) > 0.01:
            errors.append(f"{ctx}: summary.json {key}.values[{idx}] disagrees with repeat order/value")
            return


def _check_single_metric_aggregate(
    mval: dict[str, Any], vals: list[float], key: str, ctx: str, errors: list[str]
) -> None:
    _check_metric_values_match(mval, vals, key, ctx, errors)
    exp_med, exp_min, exp_max = statistics.median(vals), min(vals), max(vals)
    for field, exp in (("median", exp_med), ("min", exp_min), ("max", exp_max)):
        got = mval.get(field)
        if _is_nonneg_number(got) and abs(float(got) - exp) > 0.01:
            errors.append(f"{ctx}: summary.json {key}.{field} disagrees with repeat values")
    if exp_med > 0.0:
        exp_spread = (exp_max - exp_min) / exp_med * 100.0
        got_sp = mval.get("spread_pct")
        if _is_nonneg_number(got_sp) and abs(float(got_sp) - exp_spread) > 0.05:
            errors.append(f"{ctx}: summary.json {key}.spread_pct disagrees with repeat values")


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
        mval = mets.get(key)
        if vals and isinstance(mval, dict):
            _check_single_metric_aggregate(mval, vals, key, ctx, errors)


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
    phase = POST_RESTART_LABEL if profile == "standard" else NO_RESTART_CONTROL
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


def _compare_verdict(
    bm: dict[str, Any],
    tm: dict[str, Any],
) -> tuple[str, float, float, float]:
    """Match Rust report::verdict directly on published median/min/max/spread_pct fields."""
    better = bm.get("better", "lower")
    b_med, t_med = float(bm["median"]), float(tm["median"])
    b_min, b_max = float(bm["min"]), float(bm["max"])
    t_min, t_max = float(tm["min"]), float(tm["max"])
    b_sp, t_sp = float(bm["spread_pct"]), float(tm["spread_pct"])
    b_n = len(bm.get("values") or [])
    t_n = len(tm.get("values") or [])
    delta = t_med - b_med
    zero_base = abs(b_med) <= 1e-12
    if not zero_base:
        delta_pct = delta / abs(b_med) * 100.0
    elif abs(t_med) <= 1e-12:
        delta_pct = 0.0
    else:
        delta_pct = math.copysign(math.inf, t_med)
    band = max(MIN_NOISE_PCT, b_sp, t_sp)

    if better == "info":
        return "info", delta, delta_pct, band
    if b_n < MIN_COMPARE_RUNS or t_n < MIN_COMPARE_RUNS:
        return "too few runs", delta, delta_pct, band
    overlap = (t_min <= b_max) and (b_min <= t_max)
    if overlap or (not zero_base and abs(delta_pct) <= band) or abs(delta_pct) <= 1e-12:
        return "within noise", delta, delta_pct, band
    worse = (delta_pct > 0.0) if better == "lower" else (delta_pct < 0.0)
    return ("**regression**" if worse else "improvement"), delta, delta_pct, band


def _render_canonical_compare_md(
    profile: str,
    base_short: str,
    target_short: str,
    base_summary: dict[str, Any],
    target_summary: dict[str, Any],
) -> str:
    phase = POST_RESTART_LABEL if profile == "standard" else NO_RESTART_CONTROL
    lines = [
        f"# {base_short} → {target_short} (`{profile}`, {phase})\n",
        f"Base: `{base_short}` ({base_summary['runs']} runs); target: `{target_short}` ({target_summary['runs']} runs).\n",
        "| metric | unit | base median [min–max] | target median [min–max] | delta | change % | band | verdict |",
        "|---|---|---:|---:|---:|---:|---:|---|",
    ]
    for mname in base_summary["metrics"]:
        if mname not in target_summary["metrics"]:
            continue
        bm = base_summary["metrics"][mname]
        tm = target_summary["metrics"][mname]
        unit = bm["unit"]
        verdict, delta, delta_pct, band = _compare_verdict(bm, tm)
        pct_s = f"{delta_pct:+.2f}%" if math.isfinite(delta_pct) else "n/a (from 0)"
        delta_s = f"{delta:+.1f}" if unit == "samples" else f"{delta:+.2f}"
        lines.append(
            f"| `{mname}` | {unit} | {_fmt_metric_num(bm['median'], unit)} "
            f"[{_fmt_metric_num(bm['min'], unit)}–{_fmt_metric_num(bm['max'], unit)}] | "
            f"{_fmt_metric_num(tm['median'], unit)} "
            f"[{_fmt_metric_num(tm['min'], unit)}–{_fmt_metric_num(tm['max'], unit)}] | "
            f"{delta_s} | {pct_s} | ±{band:.1f}% | {verdict} |"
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


def _sum_load_top_files(
    out_dir: Path,
    args: argparse.Namespace,
    shorts: list[str],
    settle_s: float,
    publish_files: dict[Path, str],
    errors: list[str],
    privacy_errors: list[str],
) -> tuple[dict[str, str], str, str, dict[str, str]]:
    machine_kv: dict[str, str] = {}
    clean_machine_text = ""
    clean_elf_text = ""
    artifact_hashes: dict[str, str] = {}

    machine_path = out_dir / MACHINE_TXT
    if not machine_path.is_file():
        errors.append(f"missing {MACHINE_TXT}")
    else:
        privacy_errors.extend(check_privacy_text(machine_path.read_text(encoding="utf-8", errors="replace"), MACHINE_TXT))
        machine_kv, clean_machine_text = validate_and_select_machine(machine_path, args, settle_s, errors)
        publish_files[Path(MACHINE_TXT)] = clean_machine_text

    elf_path = out_dir / ELF_SIZES_TXT
    if not elf_path.is_file():
        errors.append(f"missing {ELF_SIZES_TXT}")
    else:
        privacy_errors.extend(check_privacy_text(elf_path.read_text(encoding="utf-8", errors="replace"), ELF_SIZES_TXT))
        clean_elf_text = validate_and_select_elf_sizes(elf_path, shorts, errors)
        publish_files[Path(ELF_SIZES_TXT)] = clean_elf_text

    hashes_path = out_dir / ARTIFACT_HASHES_TXT
    if not hashes_path.is_file():
        errors.append(f"missing {ARTIFACT_HASHES_TXT}")
    else:
        privacy_errors.extend(
            check_privacy_text(hashes_path.read_text(encoding="utf-8", errors="replace"), ARTIFACT_HASHES_TXT)
        )
        artifact_hashes, clean_hashes_text = validate_and_select_artifact_hashes(hashes_path, shorts, errors)
        publish_files[Path(ARTIFACT_HASHES_TXT)] = clean_hashes_text

    return machine_kv, clean_machine_text, clean_elf_text, artifact_hashes


def _sum_record_contended_phase(
    ph: Any, rep: int, ctx: str, errors: list[str], contended: list[str], rep_contended: list[dict[str, Any]]
) -> None:
    if not (isinstance(ph, dict) and ph.get("contended") and ph.get("name") != "run"):
        return
    pname = ph.get("name")
    if pname not in ALLOWED_PHASES:
        errors.append(f"{ctx}: unknown phase name in contended list")
        return
    res_obj = ph.get("resources") if isinstance(ph.get("resources"), dict) else {}
    fcpu = res_obj.get("foreign_cpu_mean")
    if isinstance(fcpu, (int, float)) and not isinstance(fcpu, bool) and math.isfinite(fcpu):
        contended.append(f"run-{rep}/{pname} ({fcpu:.2f} cores)")
        rep_contended.append({"phase": pname, "foreign_cpu_mean": round(float(fcpu), 3)})
    else:
        errors.append(f"{ctx}: invalid numeric field foreign_cpu_mean")


def _sum_extract_phases(
    d: dict[str, Any], rep: int, ctx: str, errors: list[str], contended: list[str]
) -> tuple[float | None, list[dict[str, Any]]]:
    raw_phases = d.get("phases")
    if not isinstance(raw_phases, list):
        errors.append(f"{ctx}: missing phases list")
        return None, []
    phases = {ph["name"]: ph for ph in raw_phases if isinstance(ph, dict) and isinstance(ph.get("name"), str)}
    run_core = phases.get("run", {}).get("resources", {}).get("procs", {}).get("core")
    hv: float | None = None
    if not isinstance(run_core, dict):
        errors.append(f"{ctx}: missing {METRIC_RUN_HWM}")
    else:
        hv = strict_float(run_core, "hwm_mib", ctx, errors, non_negative=True)
    rep_contended: list[dict[str, Any]] = []
    for ph in raw_phases:
        _sum_record_contended_phase(ph, rep, ctx, errors, contended, rep_contended)
    return hv, rep_contended


def _sum_check_drain_and_shutdown(
    sc: dict[str, Any], ctx: str, errors: list[str]
) -> tuple[int | None, int | None, int | None, int | None]:
    if not isinstance(sc.get("condition"), str) or not sc["condition"].strip():
        errors.append(f"{ctx}: invalid condition field")
    for k, expected, msg in (
        ("drain_deadline_hit", False, "drain hit deadline before settling"),
        ("drain_quiet_met", True, "drain_quiet_met is not true"),
        ("drain_heartbeat_seen", True, "drain_heartbeat_seen is not true"),
        ("shutdown_graceful", True, "core shutdown was not graceful"),
        ("shutdown_forced", False, "core shutdown required forced termination"),
    ):
        if sc.get(k) is not expected:
            errors.append(f"{ctx}: {msg}")
    qs = strict_int(sc, "drain_quiet_samples", ctx, errors, non_negative=True)
    if qs is not None and qs < 2:
        errors.append(f"{ctx}: insufficient confirmed quiet drain samples")
    sf = strict_int(sc, "drain_scrape_failures", ctx, errors, non_negative=True)
    lr = strict_int(sc, "drain_log_resets", ctx, errors, non_negative=True)
    if lr is not None and lr != 0:
        errors.append(f"{ctx}: log counter reset observed during drain")
    sd_rc = strict_int(sc, "shutdown_exit_code", ctx, errors, non_negative=True)
    if sd_rc is not None and sd_rc != 0:
        errors.append(f"{ctx}: core shutdown exit code is not 0")
    return qs, sf, lr, sd_rc


def _sum_check_pid_values(
    run_pid: int | None, run_init_pid: int | None, run_exp_pid: int | None, expect_restart: bool, ctx: str, errors: list[str]
) -> None:
    if run_pid is not None and run_pid <= 0:
        errors.append(f"{ctx}: non-positive settled PID")
    if run_init_pid is not None and run_init_pid <= 0:
        errors.append(f"{ctx}: non-positive initial_core_pid")
    if run_pid is not None and run_exp_pid is not None and run_pid != run_exp_pid:
        errors.append(f"{ctx}: settled PID does not match expected_pid")
    if run_pid is None or run_init_pid is None:
        return
    if expect_restart and run_pid == run_init_pid:
        errors.append(f"{ctx}: settled PID equals pre-restart core PID")
    if not expect_restart and run_pid != run_init_pid:
        errors.append(f"{ctx}: {NO_RESTART_CONTROL} settled PID differs from initial core PID")


def _sum_check_pid_and_identity(sc: dict[str, Any], expect_restart: bool, ctx: str, errors: list[str]) -> None:
    if sc.get("core_exe_name") != CORE_EXE_NAME:
        errors.append(f"{ctx}: settled core_exe_name is not {CORE_EXE_NAME}")
    if sc.get("restarted") is not expect_restart:
        errors.append(f"{ctx}: settled_core.restarted mismatch")
    if sc.get("pids_seen") != 1:
        errors.append(f"{ctx}: settled window must contain exactly one PID")
    if sc.get("pid_matches_expected") is not True:
        errors.append(f"{ctx}: settled PID verification failed")
    if sc.get("core_start_clock_verified") is not True:
        errors.append(f"{ctx}: profiled child start clock not verified")
    run_pid = strict_int(sc, "pid", ctx, errors, non_negative=True)
    run_init_pid = strict_int(sc, "initial_core_pid", ctx, errors, non_negative=True)
    run_exp_pid = strict_int(sc, "expected_pid", ctx, errors, non_negative=True)
    _sum_check_pid_values(run_pid, run_init_pid, run_exp_pid, expect_restart, ctx, errors)


def _sum_check_window_bounds(
    sc: dict[str, Any],
    settle_s: float,
    min_duration_s: float,
    min_samples: int,
    iv: int | None,
    ctx: str,
    errors: list[str],
) -> tuple[float | None, float | None, float | None, int | None]:
    ws_run = strict_float(sc, "window_start_since_core_start_s", ctx, errors, non_negative=True)
    we_run = strict_float(sc, "window_end_since_core_start_s", ctx, errors, non_negative=True)
    target_dur_run = strict_float(sc, "target_duration_s", ctx, errors, non_negative=True)
    dur = strict_float(sc, "duration_s", ctx, errors, non_negative=True)
    nsamp = strict_int(sc, "samples", ctx, errors, non_negative=True)
    max_duration_s = settle_s * 1.35 + 1.0 if settle_s > 0 else 0.0
    if target_dur_run is not None and abs(target_dur_run - settle_s) > 1e-6:
        errors.append(f"{ctx}: target_duration_s does not match configured settle_s")
    if dur is not None:
        if dur < min_duration_s:
            errors.append(f"{ctx}: settled window too short ({dur:.2f}s < {min_duration_s:.2f}s)")
        elif dur > max_duration_s:
            errors.append(f"{ctx}: settled window exceeds configured upper bound")
    if ws_run is not None and we_run is not None:
        clock_span = we_run - ws_run
        if ws_run >= we_run or clock_span < min_duration_s:
            errors.append(f"{ctx}: invalid or too-short settled window clock span")
        elif clock_span > max_duration_s:
            errors.append(f"{ctx}: settled window clock span exceeds configured upper bound")
        elif dur is not None and abs(clock_span - dur) > max(0.5, 0.1 * dur):
            errors.append(f"{ctx}: settled window clock span disagrees with duration_s")
    _sum_check_sample_count(nsamp, iv, dur, min_samples, ctx, errors)
    return ws_run, we_run, dur, nsamp


def _sum_check_sample_count(
    nsamp: int | None, iv: int | None, dur: float | None, min_samples: int, ctx: str, errors: list[str]
) -> None:
    if nsamp is None:
        return
    if iv is not None and dur is not None and dur > 0.0:
        iv_s = iv / 1000.0
        min_plausible = max(2, int(math.floor(dur / iv_s * 0.5)))
        max_plausible = int(math.ceil(dur / iv_s * 1.5)) + 5
        if iv_s > dur or nsamp < min_plausible:
            errors.append(f"{ctx}: too few settled samples for window and interval")
        elif nsamp > max_plausible:
            errors.append(f"{ctx}: implausibly high settled sample count for window and interval")
    elif nsamp < min_samples:
        errors.append(f"{ctx}: too few settled samples ({nsamp} < {min_samples})")


def _in_range(val: float, lo: float, hi: float) -> bool:
    return lo <= val + 1e-6 and val <= hi + 1e-6


def _sum_extract_and_check_rss(
    sc: dict[str, Any], hv: float | None, ctx: str, errors: list[str]
) -> tuple[dict[str, float | None], bool]:
    keys = (
        "hwm_start_mib", "hwm_end_mib",
        "rss_median_mib", "rss_min_mib", "rss_max_mib", "rss_start_mib", "rss_end_mib",
        "rss_anon_median_mib", "rss_anon_min_mib", "rss_anon_max_mib", "rss_anon_end_mib",
        "rss_file_median_mib", "rss_file_min_mib", "rss_file_max_mib", "rss_file_end_mib",
        "rss_shmem_median_mib",
    )
    v = {k: strict_float(sc, k, ctx, errors, non_negative=True) for k in keys}
    order_ok = True
    if v["hwm_start_mib"] is not None and v["hwm_end_mib"] is not None and v["hwm_start_mib"] > v["hwm_end_mib"] + 1e-6:
        errors.append(f"{ctx}: hwm_start_mib exceeds hwm_end_mib")
        order_ok = False
    order_ok &= _check_rss_series_order(
        v["rss_min_mib"], v["rss_max_mib"], [v["rss_median_mib"], v["rss_start_mib"], v["rss_end_mib"]],
        f"{ctx}: unordered settled RSS min/median/max/start/end", errors,
    )
    order_ok &= _check_rss_series_order(
        v["rss_anon_min_mib"], v["rss_anon_max_mib"], [v["rss_anon_median_mib"], v["rss_anon_end_mib"]],
        f"{ctx}: unordered settled RSS anon min/median/max/end", errors,
    )
    order_ok &= _check_rss_series_order(
        v["rss_file_min_mib"], v["rss_file_max_mib"], [v["rss_file_median_mib"], v["rss_file_end_mib"]],
        f"{ctx}: unordered settled RSS file min/median/max/end", errors,
    )
    if v["rss_max_mib"] is not None and v["hwm_end_mib"] is not None and v["rss_max_mib"] > v["hwm_end_mib"] + 0.05:
        errors.append(f"{ctx}: settled rss_max_mib exceeds hwm_end_mib")
        order_ok = False
    if v["hwm_end_mib"] is not None and hv is not None and v["hwm_end_mib"] > hv + 0.05:
        errors.append(f"{ctx}: settled hwm_end_mib exceeds {METRIC_RUN_HWM}")
        order_ok = False
    return v, order_ok


def _check_rss_series_order(
    lo: float | None, hi: float | None, mids: list[float | None], msg: str, errors: list[str]
) -> bool:
    if lo is None or hi is None or any(m is None for m in mids):
        return True
    if all(_in_range(m, lo, hi) for m in mids if m is not None):
        return True
    errors.append(msg)
    return False


def _sum_crosscheck_smaps(
    clean_smaps: dict[str, Any], rss_v: dict[str, float | None], ctx: str, errors: list[str]
) -> bool:
    r_end, a_end, f_end = rss_v["rss_end_mib"], rss_v["rss_anon_end_mib"], rss_v["rss_file_end_mib"]
    if None in (r_end, a_end, f_end):
        return True
    assert r_end is not None and a_end is not None and f_end is not None
    ok = True
    smaps_rss = clean_smaps["total"]["rss_kib"] / 1024.0
    smaps_anon = clean_smaps["total"]["anonymous_kib"] / 1024.0
    smaps_non_anon = (clean_smaps["total"]["rss_kib"] - clean_smaps["total"]["anonymous_kib"]) / 1024.0
    sampled_non_anon = max(0.0, r_end - a_end)
    if a_end + f_end > r_end + 2.0:
        errors.append(f"{ctx}: settled end anon + file exceeds rss_end_mib")
        ok = False
    for got, exp, msg in (
        (smaps_rss, r_end, "smaps total RSS disagrees with end-of-window rss_end_mib"),
        (smaps_anon, a_end, "smaps anonymous RSS disagrees with end-of-window rss_anon_end_mib"),
        (smaps_non_anon, sampled_non_anon, "smaps non-anon RSS disagrees with end-of-window sampled component"),
    ):
        if abs(got - exp) > max(4.0, 0.15 * max(got, exp)):
            errors.append(f"{ctx}: {msg}")
            ok = False
    return ok


class _SumRunCtx(NamedTuple):
    out_dir: Path
    args: argparse.Namespace
    settle_s: float
    min_duration_s: float
    min_samples: int
    machine_kv: dict[str, str]
    artifact_hashes: dict[str, str]
    summary: dict[str, Any]
    publish_files: dict[Path, str]
    errors: list[str]
    privacy_errors: list[str]


class _SumProfileSpec(NamedTuple):
    profile: str
    expected_n: int
    expect_restart: bool
    commit_pairs: list[tuple[str, str]]


class _SumCommitSpec(NamedTuple):
    pdir: Path
    profile: str
    short: str
    full_sha: str
    expected_n: int
    expect_restart: bool
    state: dict[str, Any]


class _SumRepeatMetrics(NamedTuple):
    hv: float
    rep_contended: list[dict[str, Any]]
    iv: int
    qs: int
    sf: int
    lr: int
    sd_rc: int
    ws_run: float
    we_run: float
    dur: float
    nsamp: int
    rss_v: dict[str, float | None]
    clean_smaps: dict[str, Any]


def _sum_build_public_repeat(
    ctx: _SumRunCtx,
    cspec: _SumCommitSpec,
    rep: int,
    metrics: _SumRepeatMetrics,
) -> dict[str, Any]:
    return {
        "repeat": rep,
        "profile": cspec.profile,
        "commit": cspec.full_sha,
        "label": cspec.short,
        "core_sha256": ctx.artifact_hashes.get(f"{cspec.short}/{CORE_EXE_NAME}"),
        "edge_sha256": ctx.artifact_hashes.get(f"{cspec.short}/picket-edge"),
        "run_core_hwm_mib": round(metrics.hv, 3),
        "contended_phases": metrics.rep_contended,
        "settled_core": {
            "condition": "drained (quiet confirmed and post-load edge heartbeat received)",
            "drain_quiet_met": True,
            "drain_heartbeat_seen": True,
            "drain_deadline_hit": False,
            "drain_quiet_samples": metrics.qs,
            "drain_scrape_failures": metrics.sf,
            "drain_log_resets": metrics.lr,
            "restarted": cspec.expect_restart,
            "shutdown_graceful": True,
            "shutdown_forced": False,
            "shutdown_exit_code": metrics.sd_rc,
            "core_exe_name": CORE_EXE_NAME,
            "pids_seen": 1,
            "pid_matches_expected": True,
            "core_start_clock_verified": True,
            "sample_interval_ms": metrics.iv,
            "target_duration_s": ctx.settle_s,
            "duration_s": round(metrics.dur, 3),
            "window_start_since_core_start_s": round(metrics.ws_run, 3),
            "window_end_since_core_start_s": round(metrics.we_run, 3),
            "samples": metrics.nsamp,
            **{k: round(float(metrics.rss_v[k]), 3) for k in metrics.rss_v if metrics.rss_v[k] is not None},
            "smaps": metrics.clean_smaps,
        },
    }


def _sum_process_repeat(
    ctx: _SumRunCtx,
    cspec: _SumCommitSpec,
    rep: int,
    summary_meta: dict[str, Any] | None,
    acc: dict[str, Any],
) -> None:
    rel = Path(cspec.profile) / cspec.short / f"run-{rep}.json"
    rp = ctx.out_dir / rel
    rctx = f"{cspec.profile}/{cspec.short}/run-{rep}"
    if not rp.is_file():
        ctx.errors.append(f"{rctx}: missing repeat file")
        return
    raw_rp_text = rp.read_text(encoding="utf-8", errors="replace")
    ctx.privacy_errors.extend(check_privacy_text(raw_rp_text, str(rel)))
    try:
        d = json.loads(raw_rp_text, parse_constant=_reject_nonfinite)
    except Exception:
        ctx.errors.append(f"{rctx}: invalid JSON")
        return
    if not isinstance(d, dict):
        ctx.errors.append(f"{rctx}: invalid JSON root")
        return
    _sum_check_repeat_envelope(d, rep, rctx, ctx.errors)
    _validate_repeat_meta_binding(
        d,
        summary_meta,
        ctx.machine_kv,
        ctx.artifact_hashes,
        cspec.short,
        cspec.full_sha,
        ctx.args.harness_sha,
        cspec.profile,
        cspec.expect_restart,
        rctx,
        ctx.errors,
    )
    hv, rep_contended = _sum_extract_phases(d, rep, rctx, ctx.errors, acc["contended"])
    if hv is not None:
        acc["hwm"].append(hv)
    sc = d.get("settled_core")
    if not isinstance(sc, dict):
        ctx.errors.append(f"{rctx}: missing settled_core")
        return
    iv = _sum_check_interval(sc, acc, rctx, ctx.errors)
    qs, sf, lr, sd_rc = _sum_check_drain_and_shutdown(sc, rctx, ctx.errors)
    _sum_check_pid_and_identity(sc, cspec.expect_restart, rctx, ctx.errors)
    ws_run, we_run, dur, nsamp = _sum_check_window_bounds(
        sc, ctx.settle_s, ctx.min_duration_s, ctx.min_samples, iv, rctx, ctx.errors
    )
    rss_v, order_ok = _sum_extract_and_check_rss(sc, hv, rctx, ctx.errors)
    clean_smaps = validate_and_select_smaps(sc.get("smaps"), rctx, ctx.errors)
    if clean_smaps is not None:
        order_ok &= _sum_crosscheck_smaps(clean_smaps, rss_v, rctx, ctx.errors)
        acc["repeat_smaps"].append(clean_smaps)
        if not acc["top_sample"]:
            acc["top_sample"] = clean_smaps["top_mappings"]
    if (
        order_ok
        and sd_rc == 0
        and None not in (hv, iv, qs, sf, lr, ws_run, we_run, dur, nsamp, clean_smaps)
        and all(val is not None for val in rss_v.values())
    ):
        assert hv is not None and iv is not None and qs is not None and sf is not None and lr is not None
        assert ws_run is not None and we_run is not None and dur is not None and nsamp is not None and clean_smaps is not None
        _sum_record_valid_repeat(acc, dur, nsamp, rss_v)
        metrics = _SumRepeatMetrics(
            hv=hv,
            rep_contended=rep_contended,
            iv=iv,
            qs=qs,
            sf=sf,
            lr=lr,
            sd_rc=sd_rc,
            ws_run=ws_run,
            we_run=we_run,
            dur=dur,
            nsamp=nsamp,
            rss_v=rss_v,
            clean_smaps=clean_smaps,
        )
        pub_rep = _sum_build_public_repeat(ctx, cspec, rep, metrics)
        ctx.publish_files[rel] = json.dumps(pub_rep, indent=2) + "\n"


def _sum_check_repeat_envelope(d: dict[str, Any], rep: int, ctx: str, errors: list[str]) -> None:
    rep_field = d.get("repeat")
    if isinstance(rep_field, bool) or rep_field != rep:
        errors.append(f"{ctx}: repeat field mismatch")
    run_errs = d.get("errors")
    if not isinstance(run_errs, list):
        errors.append(f"{ctx}: invalid errors field")
    elif run_errs:
        errors.append(f"{ctx}: run recorded {len(run_errs)} error(s)")


def _sum_check_interval(sc: dict[str, Any], acc: dict[str, Any], ctx: str, errors: list[str]) -> int | None:
    iv = strict_int(sc, "sample_interval_ms", ctx, errors, non_negative=True)
    if iv is None:
        return None
    if iv < 10 or iv > 2_000:
        errors.append(f"{ctx}: sample_interval_ms must be between 10 and 2000")
        return None
    if acc["interval_ms"] is None:
        acc["interval_ms"] = iv
    elif acc["interval_ms"] != iv:
        errors.append(f"{ctx}: inconsistent sample_interval_ms across repeats")
    return iv


def _sum_record_valid_repeat(acc: dict[str, Any], dur: float, nsamp: int, rss_v: dict[str, float | None]) -> None:
    acc["settle_dur"].append(dur)
    acc["settle_samples"].append(float(nsamp))
    acc["settle_hwm"].append(float(rss_v["hwm_end_mib"]))
    acc["rss_med"].append(float(rss_v["rss_median_mib"]))
    acc["rss_min"].append(float(rss_v["rss_min_mib"]))
    acc["rss_max"].append(float(rss_v["rss_max_mib"]))
    acc["rss_start"].append(float(rss_v["rss_start_mib"]))
    acc["rss_end"].append(float(rss_v["rss_end_mib"]))
    acc["anon_med"].append(float(rss_v["rss_anon_median_mib"]))
    acc["file_med"].append(float(rss_v["rss_file_median_mib"]))


def _sum_build_recomputed_summary(
    clean_meta: dict[str, Any] | None, expected_n: int, acc: dict[str, Any]
) -> dict[str, Any]:
    recomputed_metrics: dict[str, dict[str, Any]] = {}
    metric_specs = (
        (METRIC_RUN_HWM, "lower", "MiB", acc["hwm"], 3),
        (METRIC_SETTLE_HWM, "lower", "MiB", acc["settle_hwm"], 3),
        (METRIC_SETTLE_RSS_MED, "lower", "MiB", acc["rss_med"], 3),
        ("settle.core.rss_min", "info", "MiB", acc["rss_min"], 3),
        ("settle.core.rss_max", "info", "MiB", acc["rss_max"], 3),
        ("settle.core.rss_start", "lower", "MiB", acc["rss_start"], 3),
        ("settle.core.rss_end", "lower", "MiB", acc["rss_end"], 3),
        (METRIC_SETTLE_ANON_MED, "lower", "MiB", acc["anon_med"], 3),
        (METRIC_SETTLE_FILE_MED, "lower", "MiB", acc["file_med"], 3),
        ("settle.core.duration", "info", "s", acc["settle_dur"], 3),
        ("settle.core.samples", "info", "samples", acc["settle_samples"], 1),
    )
    for mname, mbetter, munit, mvals, dec in metric_specs:
        mr = med_range(mvals, decimals=dec)
        assert mr is not None
        rust_sp = float(mr["spread_pct"]) if mr["spread_pct"] is not None else 0.0
        recomputed_metrics[mname] = {
            "better": mbetter,
            "unit": munit,
            "median": mr["median"],
            "min": mr["min"],
            "max": mr["max"],
            "spread_pct": rust_sp,
            "values": mr["values"],
        }
    return {"meta": clean_meta, "runs": expected_n, "contended": acc["contended"], "metrics": recomputed_metrics}


def _sum_process_commit(ctx: _SumRunCtx, cspec: _SumCommitSpec) -> None:
    cdir = cspec.pdir / cspec.short
    if not cdir.is_dir():
        ctx.errors.append(f"{cspec.profile}/{cspec.short}: missing commit results directory")
        return
    parsed_summary, clean_meta = validate_commit_summary_files(
        ctx.out_dir,
        cspec.profile,
        cspec.short,
        cspec.full_sha,
        ctx.args.harness_sha,
        cspec.expected_n,
        cspec.expect_restart,
        ctx.machine_kv,
        ctx.artifact_hashes,
        ctx.errors,
        ctx.privacy_errors,
    )
    summary_meta = parsed_summary.get("meta") if isinstance(parsed_summary, dict) else None
    _sum_check_commit_binding(
        summary_meta, cspec.profile, cspec.short, ctx.args.target_sha[:7], cspec.state, ctx.errors
    )
    expected_run_files = {f"run-{r}.json" for r in range(1, cspec.expected_n + 1)}
    actual_run_files = {p.name for p in cdir.glob("run-*.json") if p.is_file()}
    if actual_run_files - expected_run_files:
        ctx.errors.append(f"{cspec.profile}/{cspec.short}: unexpected extra repeat files present")

    acc: dict[str, Any] = {
        "hwm": [], "settle_hwm": [], "rss_med": [], "rss_min": [], "rss_max": [],
        "rss_start": [], "rss_end": [], "anon_med": [], "file_med": [],
        "settle_dur": [], "settle_samples": [], "repeat_smaps": [], "top_sample": [],
        "contended": [], "interval_ms": None,
    }
    meta_dict = summary_meta if isinstance(summary_meta, dict) else None
    for rep in range(1, cspec.expected_n + 1):
        _sum_process_repeat(ctx, cspec, rep, meta_dict, acc)
    cspec.state["repeat_smaps_by_short"][cspec.short] = acc["repeat_smaps"]
    if len(acc["rss_med"]) != cspec.expected_n or len(acc["hwm"]) != cspec.expected_n:
        ctx.errors.append(
            f"{cspec.profile}/{cspec.short}: incomplete valid settled repeat count ({len(acc['rss_med'])}/{cspec.expected_n})"
        )
    else:
        _check_summary_aggregate_matches(
            parsed_summary,
            {
                METRIC_RUN_HWM: acc["hwm"],
                METRIC_SETTLE_HWM: acc["settle_hwm"],
                METRIC_SETTLE_RSS_MED: acc["rss_med"],
                METRIC_SETTLE_ANON_MED: acc["anon_med"],
                METRIC_SETTLE_FILE_MED: acc["file_med"],
            },
            f"{cspec.profile}/{cspec.short}",
            ctx.errors,
        )
        recomputed_summary = _sum_build_recomputed_summary(clean_meta, cspec.expected_n, acc)
        cspec.state["recomputed_commit_summaries"][cspec.short] = recomputed_summary
        ctx.publish_files[Path(cspec.profile) / cspec.short / "summary.json"] = json.dumps(recomputed_summary, indent=2) + "\n"
        ctx.publish_files[Path(cspec.profile) / cspec.short / "summary.md"] = _render_canonical_summary_md(
            cspec.profile, cspec.short, cspec.full_sha, recomputed_summary
        )
    cspec.state["profile_entries"][cspec.short] = _sum_build_profile_entry(cspec.expected_n, acc)


def _sum_check_commit_binding(
    summary_meta: Any, profile: str, short: str, target_short: str, state: dict[str, Any], errors: list[str]
) -> None:
    if not isinstance(summary_meta, dict):
        return
    if profile == "standard" and short == target_short:
        state["standard_target_meta"] = summary_meta
    cur_binding = {k: summary_meta.get(k) for k in ("harness", "harness_rev", "generator", "seed", "profile", "inputs", "mix")}
    if state["profile_baseline_binding"] is None:
        state["profile_baseline_binding"] = cur_binding
    elif cur_binding != state["profile_baseline_binding"]:
        errors.append(f"{profile}/{short}: harness/inputs/seed/profile differs across commits")


def _sum_build_profile_entry(expected_n: int, acc: dict[str, Any]) -> dict[str, Any]:
    smaps_ok = len(acc["repeat_smaps"]) == expected_n
    return {
        "expected_runs": expected_n,
        "valid_settled_runs": len(acc["rss_med"]),
        "condition": "drained (quiet confirmed and post-load edge heartbeat received)",
        "sample_interval_ms": acc["interval_ms"],
        "duration_s": med_range(acc["settle_dur"]),
        "samples": med_range(acc["settle_samples"], decimals=1),
        "run_core_hwm_mib": med_range(acc["hwm"]),
        "settle_core_hwm_mib": med_range(acc["settle_hwm"]),
        "settle_rss_median_mib": med_range(acc["rss_med"]),
        "settle_rss_min_mib": med_range(acc["rss_min"]),
        "settle_rss_max_mib": med_range(acc["rss_max"]),
        "settle_rss_start_mib": med_range(acc["rss_start"]),
        "settle_rss_end_mib": med_range(acc["rss_end"]),
        "settle_anon_median_mib": med_range(acc["anon_med"]),
        "settle_file_median_mib": med_range(acc["file_med"]),
        "smaps_evidence": "present" if smaps_ok else "missing",
        "smaps_rss_mib": None,
        "smaps_anon_mib": None,
        "contended": acc["contended"],
        "sample_top_mappings": acc["top_sample"] if smaps_ok else None,
    }


def _smaps_cat_series(sm_list: list[dict[str, Any]], cname: str, field: str) -> dict[str, Any] | None:
    return med_range([sm["categories"][cname][field] / 1024.0 if cname in sm["categories"] else 0.0 for sm in sm_list])


def _sum_populate_profile_smaps(
    profile_entries: dict[str, Any], repeat_smaps_by_short: dict[str, list[dict[str, Any]]], expected_n: int
) -> None:
    cats = sorted(
        {cname for sm_list in repeat_smaps_by_short.values() for sm in sm_list for cname in sm["categories"]}
    )
    for short, entry in profile_entries.items():
        sm_list = repeat_smaps_by_short.get(short, [])
        if len(sm_list) != expected_n:
            continue
        entry["smaps_rss_mib"] = {cname: _smaps_cat_series(sm_list, cname, "rss_kib") for cname in cats}
        entry["smaps_anon_mib"] = {cname: _smaps_cat_series(sm_list, cname, "anonymous_kib") for cname in cats}


def _sum_process_profile(ctx: _SumRunCtx, spec: _SumProfileSpec) -> dict[str, Any] | None:
    pdir = ctx.out_dir / spec.profile
    if not pdir.is_dir():
        ctx.errors.append(f"{spec.profile}: missing profile directory")
        return None
    base_short, target_short = ctx.args.base_sha[:7], ctx.args.target_sha[:7]
    if len(spec.commit_pairs) == 2:
        cmp_rel = Path(spec.profile) / f"compare-{base_short}-{target_short}.md"
        cmp_path = ctx.out_dir / cmp_rel
        if not cmp_path.is_file():
            ctx.errors.append(f"{spec.profile}: missing comparison file {cmp_rel}")
        else:
            cmp_text = cmp_path.read_text(encoding="utf-8", errors="replace")
            ctx.privacy_errors.extend(check_privacy_text(cmp_text, str(cmp_rel)))
            if not cmp_text.strip() or base_short not in cmp_text or target_short not in cmp_text:
                ctx.errors.append(f"{spec.profile}: comparison file lacks expected commit labels")
    state: dict[str, Any] = {
        "profile_baseline_binding": None,
        "recomputed_commit_summaries": {},
        "repeat_smaps_by_short": {},
        "profile_entries": {},
        "standard_target_meta": None,
    }
    for short, full_sha in spec.commit_pairs:
        cspec = _SumCommitSpec(
            pdir=pdir,
            profile=spec.profile,
            short=short,
            full_sha=full_sha,
            expected_n=spec.expected_n,
            expect_restart=spec.expect_restart,
            state=state,
        )
        _sum_process_commit(ctx, cspec)
    _sum_populate_profile_smaps(state["profile_entries"], state["repeat_smaps_by_short"], spec.expected_n)
    ctx.summary["profiles"][spec.profile] = state["profile_entries"]
    rcs = state["recomputed_commit_summaries"]
    if len(spec.commit_pairs) == 2 and base_short in rcs and target_short in rcs:
        ctx.publish_files[Path(spec.profile) / f"compare-{base_short}-{target_short}.md"] = _render_canonical_compare_md(
            spec.profile, base_short, target_short, rcs[base_short], rcs[target_short]
        )
    return state["standard_target_meta"]


def _sum_load_ht_status_json(
    ht_status_path: Path, errors: list[str], privacy_errors: list[str]
) -> dict[str, Any] | None:
    if not ht_status_path.is_file():
        errors.append(f"heaptrack: requested but {HT_STATUS_REL} is missing")
        return None
    raw_ht_st = ht_status_path.read_text(encoding="utf-8", errors="replace")
    privacy_errors.extend(check_privacy_text(raw_ht_st, HT_STATUS_REL))
    try:
        raw_loaded = json.loads(raw_ht_st, parse_constant=_reject_nonfinite)
    except Exception:
        errors.append(f"{HT_STATUS_REL}: invalid JSON")
        return None
    if not isinstance(raw_loaded, dict):
        errors.append(f"{HT_STATUS_REL}: root must be a JSON object")
        return None
    if set(raw_loaded.keys()) - set(HT_STATUS_ALLOWED_KEYS):
        errors.append(f"{HT_STATUS_REL}: unknown non-schema field present")
    return raw_loaded


def _sum_check_ht_booleans_and_constants(loaded: dict[str, Any], target_sha: str, errors: list[str]) -> None:
    for k, exp, msg in (
        ("requested", True, f"{HT_STATUS_REL}: requested is not true"),
        ("collected", True, f"{HT_STATUS_REL}: profile not collected"),
        ("verified_restarted_run", True, "heaptrack: restarted core process run was not verified"),
        ("pipeline_verified", True, "heaptrack: recording/interpretation/compression pipeline not verified"),
        ("reason", "ok", f"{HT_STATUS_REL}: reason must be ok"),
        ("target_sha", target_sha, f"{HT_STATUS_REL}: target_sha mismatch"),
        ("profile", "standard", f"{HT_STATUS_REL}: profile must be standard"),
        ("core_exe_name", CORE_EXE_NAME, f"heaptrack: verified core_exe_name is not {CORE_EXE_NAME}"),
        ("raw_exe_basename", CORE_EXE_NAME, f"{HT_STATUS_REL}: raw lowercase x executable is not {CORE_EXE_NAME}"),
        ("trace_executable", CORE_EXE_NAME, f"heaptrack: trace_executable is not {CORE_EXE_NAME}"),
        ("core_start_clock_verified", True, "heaptrack: profiled child start clock not verified"),
        ("shutdown_graceful", True, "heaptrack: profiled core shutdown was not graceful"),
        ("shutdown_forced", False, "heaptrack: profiled core shutdown required forced termination"),
    ):
        val = loaded.get(k)
        if (val is not exp) if isinstance(exp, bool) else (val != exp):
            errors.append(msg)
    for flag_k in (
        "raw_compressor_stderr_clean",
        "raw_archive_verified",
        "interpret_stderr_clean",
        "archive_verified",
        "print_stderr_clean",
    ):
        if loaded.get(flag_k) is not True:
            errors.append(f"heaptrack: {flag_k} is not true")
    for rc_key in (
        "raw_core_exit_code",
        "raw_compressor_exit_code",
        "raw_decompress_exit_code",
        "interpret_exit_code",
        "compress_exit_code",
        "print_exit_code",
    ):
        rc_val = strict_int(loaded, rc_key, HT_STATUS_REL, errors, non_negative=True)
        if rc_val is not None and rc_val != 0:
            errors.append(f"heaptrack: stage {rc_key} non-zero")


def _sum_check_ht_digests(
    loaded: dict[str, Any], target_short: str, artifact_hashes: dict[str, str], errors: list[str]
) -> dict[str, Any]:
    exp_core = artifact_hashes.get(f"{target_short}/{CORE_EXE_NAME}")
    exp_edge = artifact_hashes.get(f"{target_short}/picket-edge")
    ht_core_sha = loaded.get("core_sha256")
    ht_raw_exe_sha = loaded.get("raw_exe_sha256")
    ht_edge_sha = loaded.get("edge_sha256")
    ht_stream_sha = loaded.get("raw_stream_sha256")
    if not isinstance(ht_core_sha, str) or not HEX64_RE.match(ht_core_sha) or (exp_core and ht_core_sha != exp_core):
        errors.append(f"{HT_STATUS_REL}: core_sha256 mismatch with {ARTIFACT_HASHES_TXT}")
    if not isinstance(ht_raw_exe_sha, str) or not HEX64_RE.match(ht_raw_exe_sha) or (exp_core and ht_raw_exe_sha != exp_core):
        errors.append(f"{HT_STATUS_REL}: raw lowercase x binary digest mismatch")
    if not isinstance(ht_edge_sha, str) or not HEX64_RE.match(ht_edge_sha) or (exp_edge and ht_edge_sha != exp_edge):
        errors.append(f"{HT_STATUS_REL}: edge_sha256 mismatch with {ARTIFACT_HASHES_TXT}")
    if not isinstance(ht_stream_sha, str) or not HEX64_RE.match(ht_stream_sha):
        errors.append(f"{HT_STATUS_REL}: invalid raw_stream_sha256")
    ht_stream_bytes = strict_int(loaded, "raw_stream_bytes", HT_STATUS_REL, errors, non_negative=True)
    if ht_stream_bytes is not None and ht_stream_bytes <= 0:
        errors.append(f"{HT_STATUS_REL}: non-positive raw_stream_bytes")
    return {
        "core_sha256": ht_core_sha,
        "raw_exe_sha256": ht_raw_exe_sha,
        "edge_sha256": ht_edge_sha,
        "raw_stream_sha256": ht_stream_sha,
        "raw_stream_bytes": ht_stream_bytes,
    }


def _sum_check_ht_provenance(
    loaded: dict[str, Any], harness_sha: str, standard_target_meta: dict[str, Any] | None, errors: list[str]
) -> dict[str, Any]:
    ht_hrev, ht_harness, ht_gen = loaded.get("harness_rev"), loaded.get("harness"), loaded.get("generator")
    if not isinstance(ht_hrev, str) or not HEX_PREFIX_RE.match(ht_hrev) or not harness_sha.startswith(ht_hrev):
        errors.append(f"{HT_STATUS_REL}: invalid harness_rev")
    if not isinstance(ht_harness, str) or not SAFE_TOKEN_RE.match(ht_harness):
        errors.append(f"{HT_STATUS_REL}: invalid harness")
    if not isinstance(ht_gen, str) or not SAFE_TOKEN_RE.match(ht_gen):
        errors.append(f"{HT_STATUS_REL}: invalid generator")
    ht_seed = strict_int(loaded, "seed", HT_STATUS_REL, errors, non_negative=True)
    ht_inputs_norm = _validate_inputs_list(loaded.get("inputs"), HT_STATUS_REL, errors)
    ht_inputs_clean = (
        [{"feed": f, "format": fmt, "rules": r, "bytes": b, "sha256": s} for f, fmt, r, b, s in ht_inputs_norm]
        if ht_inputs_norm is not None
        else None
    )
    ht_mix_clean = _validate_mix_obj(loaded.get("mix"), HT_STATUS_REL, errors)
    ht_prof_clean = _select_profile_params(loaded.get("profile_params"))
    if ht_prof_clean is None or ht_prof_clean != loaded.get("profile_params"):
        errors.append(f"{HT_STATUS_REL}: invalid profile_params")
    ht_mach_clean = _select_machine_summary(loaded.get("machine"))
    if ht_mach_clean is None or ht_mach_clean != loaded.get("machine"):
        errors.append(f"{HT_STATUS_REL}: invalid machine summary")
    prov = {
        "harness": ht_harness,
        "harness_rev": ht_hrev,
        "generator": ht_gen,
        "seed": ht_seed,
        "inputs": ht_inputs_clean,
        "mix": ht_mix_clean,
        "profile_params": ht_prof_clean,
        "machine": ht_mach_clean,
    }
    _sum_bind_ht_to_standard(prov, standard_target_meta, errors)
    return prov


def _sum_bind_ht_to_standard(
    prov: dict[str, Any], standard_target_meta: dict[str, Any] | None, errors: list[str]
) -> None:
    if not isinstance(standard_target_meta, dict):
        errors.append("heaptrack: missing standard target campaign metadata for provenance binding")
        return
    checks = (
        ("harness", standard_target_meta.get("harness"), "harness"),
        ("harness_rev", standard_target_meta.get("harness_rev"), "harness_rev"),
        ("generator", standard_target_meta.get("generator"), "generator"),
        ("seed", standard_target_meta.get("seed"), "seed"),
        ("inputs", standard_target_meta.get("inputs"), "ordered inputs"),
        ("mix", standard_target_meta.get("mix"), "query mix"),
        ("profile_params", _select_profile_params(standard_target_meta.get("profile")), "profile params"),
        ("machine", _select_machine_summary(standard_target_meta.get("machine")), "runner machine"),
    )
    for k, expected, label in checks:
        if prov[k] != expected:
            errors.append(f"{HT_STATUS_REL}: {label} mismatch with standard campaign")


def _sum_check_ht_pid_links(
    ht_core_pid: int | None, ht_init_pid: int | None, ht_exp_pid: int | None, errors: list[str]
) -> None:
    if ht_core_pid is not None and ht_core_pid <= 0:
        errors.append(f"{HT_STATUS_REL}: non-positive core_pid")
    if ht_init_pid is not None and ht_init_pid <= 0:
        errors.append(f"{HT_STATUS_REL}: non-positive initial_core_pid")
    if ht_core_pid is not None and ht_init_pid is not None and ht_core_pid == ht_init_pid:
        errors.append(f"{HT_STATUS_REL}: core_pid equals initial_core_pid")
    if ht_core_pid is not None and ht_exp_pid is not None and ht_core_pid != ht_exp_pid:
        errors.append(f"{HT_STATUS_REL}: core_pid does not match expected_pid")


def _sum_check_ht_pids_and_drain(loaded: dict[str, Any], errors: list[str]) -> dict[str, Any]:
    ht_init_pid = strict_int(loaded, "initial_core_pid", HT_STATUS_REL, errors, non_negative=True)
    ht_exp_pid = strict_int(loaded, "expected_pid", HT_STATUS_REL, errors, non_negative=True)
    ht_core_pid = strict_int(loaded, "core_pid", HT_STATUS_REL, errors, non_negative=True)
    ht_launcher_pid = _parse_opt_pos_int(loaded.get("launcher_pid"), errors, f"{HT_STATUS_REL}: launcher_pid")
    _sum_check_ht_pid_links(ht_core_pid, ht_init_pid, ht_exp_pid, errors)
    ht_dqs = strict_int(loaded, "drain_quiet_samples", HT_STATUS_REL, errors, non_negative=True)
    if ht_dqs is not None and ht_dqs < 2:
        errors.append(f"{HT_STATUS_REL}: insufficient drain_quiet_samples")
    ht_dsf = strict_int(loaded, "drain_scrape_failures", HT_STATUS_REL, errors, non_negative=True)
    ht_lr = strict_int(loaded, "drain_log_resets", HT_STATUS_REL, errors, non_negative=True)
    if ht_lr is not None and ht_lr != 0:
        errors.append("heaptrack: log counter reset observed during profiled drain")
    ht_sd_rc = strict_int(loaded, "shutdown_exit_code", HT_STATUS_REL, errors, non_negative=True)
    if ht_sd_rc is not None and ht_sd_rc != 0:
        errors.append("heaptrack: profiled core shutdown exit code is not 0")
    counts = {
        k: strict_int(loaded, k, HT_STATUS_REL, errors, non_negative=True)
        for k in ("trace_positive_alloc_infos", "trace_alloc_events", "trace_clock_events")
    }
    for cnt_k, cnt_v in counts.items():
        if cnt_v is not None and cnt_v < 1:
            errors.append(f"heaptrack: {cnt_k} must be >= 1")
    return {
        "initial_core_pid": ht_init_pid,
        "expected_pid": ht_exp_pid,
        "core_pid": ht_core_pid,
        "launcher_pid": ht_launcher_pid,
        "drain_quiet_samples": ht_dqs,
        "drain_scrape_failures": ht_dsf,
        **counts,
    }


def _sum_check_ht_clock_and_samples(
    ws: float | None,
    we: float | None,
    ht_dur: float | None,
    ht_samples: int | None,
    ht_iv: int | None,
    min_duration_s: float,
    max_dur_ht: float,
    errors: list[str],
) -> None:
    if ws is not None and we is not None:
        ht_span = we - ws
        if ws >= we or not (min_duration_s <= ht_span <= max_dur_ht):
            errors.append("heaptrack: invalid or out-of-bounds settled window clock span")
        elif ht_dur is not None and abs(ht_span - ht_dur) > max(0.5, 0.1 * ht_dur):
            errors.append("heaptrack: settled window clock span disagrees with duration_s")
    if ht_samples is None or ht_iv is None or ht_dur is None or ht_dur <= 0.0 or not (10 <= ht_iv <= 2_000):
        return
    iv_s_ht = ht_iv / 1000.0
    if iv_s_ht > ht_dur or ht_samples < max(2, int(math.floor(ht_dur / iv_s_ht * 0.5))):
        errors.append("heaptrack: too few settled samples for window and interval")
    elif ht_samples > int(math.ceil(ht_dur / iv_s_ht * 1.5)) + 5:
        errors.append("heaptrack: implausibly high settled sample count for window and interval")


def _sum_check_ht_window(
    loaded: dict[str, Any], settle_s: float, min_duration_s: float, errors: list[str]
) -> dict[str, Any]:
    ht_settle = strict_float(loaded, "settle_s", HT_STATUS_REL, errors, non_negative=True)
    if ht_settle is not None and abs(ht_settle - settle_s) > 1e-6:
        errors.append(f"{HT_STATUS_REL}: settle_s mismatch")
    ht_target_dur = strict_float(loaded, "target_duration_s", HT_STATUS_REL, errors, non_negative=True)
    if ht_target_dur is not None and abs(ht_target_dur - settle_s) > 1e-6:
        errors.append(f"{HT_STATUS_REL}: target_duration_s mismatch")
    ht_dur = strict_float(loaded, "duration_s", HT_STATUS_REL, errors, non_negative=True)
    ht_samples = strict_int(loaded, "samples", HT_STATUS_REL, errors, non_negative=True)
    ht_iv = strict_int(loaded, "sample_interval_ms", HT_STATUS_REL, errors, non_negative=True)
    if ht_iv is not None and not (10 <= ht_iv <= 2_000):
        errors.append(f"{HT_STATUS_REL}: sample_interval_ms must be between 10 and 2000")
    ws = strict_float(loaded, "window_start_since_core_start_s", HT_STATUS_REL, errors, non_negative=True)
    we = strict_float(loaded, "window_end_since_core_start_s", HT_STATUS_REL, errors, non_negative=True)
    max_dur_ht = settle_s * 1.35 + 1.0 if settle_s > 0 else 0.0
    if ht_dur is not None and not (min_duration_s <= ht_dur <= max_dur_ht):
        errors.append("heaptrack: duration_s outside configured settle_s bounds")
    _sum_check_ht_clock_and_samples(ws, we, ht_dur, ht_samples, ht_iv, min_duration_s, max_dur_ht, errors)
    return {
        "settle_s": ht_settle,
        "target_duration_s": ht_target_dur,
        "duration_s": ht_dur,
        "samples": ht_samples,
        "sample_interval_ms": ht_iv,
        "ws": ws,
        "we": we,
    }


def _sum_validate_ht_outputs(
    out_dir: Path,
    loaded: dict[str, Any],
    ws: float | None,
    we: float | None,
    ht_sum_rel: Path,
    ht_mas_rel: Path,
    publish_files: dict[Path, str],
    errors: list[str],
    privacy_errors: list[str],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None, str | None]:
    sum_path, mas_path = out_dir / ht_sum_rel, out_dir / ht_mas_rel
    parsed_ht_sum: dict[str, Any] | None = None
    actual_sum_sha: str | None = None
    if not sum_path.is_file():
        errors.append("heaptrack: missing sanitized restarted-core-summary.txt")
    else:
        sum_bytes = sum_path.read_bytes()
        actual_sum_sha = hashlib.sha256(sum_bytes).hexdigest()
        sum_text = sum_bytes.decode("utf-8", errors="replace")
        privacy_errors.extend(check_privacy_text(sum_text, str(ht_sum_rel)))
        parsed_ht_sum, reason = parse_heaptrack_summary_typed(sum_text)
        if parsed_ht_sum is None:
            errors.append(f"heaptrack: {reason or 'invalid summary'}")
        else:
            publish_files[ht_sum_rel] = render_canonical_heaptrack_summary(parsed_ht_sum)

    ma_parsed: dict[str, Any] | None = None
    actual_mas_sha: str | None = None
    if not mas_path.is_file():
        errors.append("heaptrack: missing sanitized restarted-core-massif.txt")
    else:
        mas_bytes = mas_path.read_bytes()
        actual_mas_sha = hashlib.sha256(mas_bytes).hexdigest()
        massif_text = mas_bytes.decode("utf-8", errors="replace")
        privacy_errors.extend(check_privacy_text(massif_text, str(ht_mas_rel)))
        try:
            cmd_exe, m_unit, m_snaps = parse_massif_snapshots_typed(massif_text)
            ma_parsed = parse_massif_timeline(massif_text, ws, we)
            if cmd_exe in (CORE_EXE_NAME, CORE_BIN_TOKEN) and m_unit in ("s", "ms", "us") and m_snaps:
                publish_files[ht_mas_rel] = render_canonical_massif(m_unit, m_snaps)
        except (OSError, ValueError, TypeError, OverflowError):
            errors.append(f"{ht_mas_rel}: invalid Massif timeline")
        if isinstance(ma_parsed, dict):
            _sum_check_massif_parsed(ma_parsed, errors)

    _sum_check_ht_output_hashes(loaded, actual_sum_sha, actual_mas_sha, errors)
    return parsed_ht_sum, ma_parsed, actual_sum_sha, actual_mas_sha


def _sum_check_ht_output_hashes(
    loaded: dict[str, Any], actual_sum_sha: str | None, actual_mas_sha: str | None, errors: list[str]
) -> None:
    for key, actual, label in (
        ("summary_sha256", actual_sum_sha, HT_SUMMARY_FILE),
        ("massif_sha256", actual_mas_sha, HT_MASSIF_FILE),
    ):
        rec = loaded.get(key)
        if rec is None:
            errors.append(f"{HT_STATUS_REL}: missing {key} binding for {label}")
        elif not isinstance(rec, str) or not HEX64_RE.match(rec) or (actual is not None and rec != actual):
            errors.append(f"{HT_STATUS_REL}: {key} mismatch for {label}")


def _sum_check_massif_parsed(ma_parsed: dict[str, Any], errors: list[str]) -> None:
    if ma_parsed.get("cmd_matches_core") is not True:
        errors.append(f"heaptrack: massif cmd header does not match {CORE_EXE_NAME}")
    if ma_parsed.get("snapshots", 0) == 0:
        errors.append("heaptrack: massif timeline has zero snapshots")
    if ma_parsed.get("time_unit_supported") is not True:
        errors.append("heaptrack: massif timeline uses unsupported non-time unit")
    if (ma_parsed.get("peak_heap_bytes") or 0) <= 0:
        errors.append("heaptrack: massif timeline recorded zero peak heap")
    if ma_parsed.get("in_window_snapshots", 0) < 1:
        errors.append("heaptrack: massif timeline has no snapshots inside settled window")
    in_win_mr = ma_parsed.get("in_window_heap_mib")
    if not isinstance(in_win_mr, dict) or in_win_mr.get("max", 0.0) <= 0.0:
        errors.append("heaptrack: massif timeline recorded zero in-window heap")
    if ma_parsed.get("covers_window_start") is not True:
        errors.append("heaptrack: massif timeline begins after settled window start")
    if ma_parsed.get("covers_window_end") is not True:
        errors.append("heaptrack: massif timeline ends before settled window end")


def _sum_validate_heaptrack(
    out_dir: Path,
    args: argparse.Namespace,
    settle_s: float,
    min_duration_s: float,
    artifact_hashes: dict[str, str],
    standard_target_meta: dict[str, Any] | None,
    publish_files: dict[Path, str],
    errors: list[str],
    privacy_errors: list[str],
) -> dict[str, Any]:
    ht_requested = args.heaptrack_requested == 1
    ht_status_rel = Path(HT_STATUS_REL)
    ht_sum_rel = Path("heaptrack") / HT_SUMMARY_FILE
    ht_mas_rel = Path("heaptrack") / HT_MASSIF_FILE
    ht_info: dict[str, Any] = {
        "requested": ht_requested,
        "collected": False,
        "verified_restarted_run": False,
        "pipeline_verified": False,
        "summary_present": False,
        "massif_present": False,
        "summary_metrics": None,
        "massif_alignment": None,
        "reason": "not requested" if not ht_requested else f"missing {HT_STATUS_REL}",
    }
    if not ht_requested:
        return ht_info
    loaded = _sum_load_ht_status_json(out_dir / ht_status_rel, errors, privacy_errors)
    ht_info["summary_present"] = (out_dir / ht_sum_rel).is_file()
    ht_info["massif_present"] = (out_dir / ht_mas_rel).is_file()
    if loaded is None:
        return ht_info

    ht_errs_before = len(errors)
    _sum_check_ht_booleans_and_constants(loaded, args.target_sha, errors)
    digests = _sum_check_ht_digests(loaded, args.target_sha[:7], artifact_hashes, errors)
    prov = _sum_check_ht_provenance(loaded, args.harness_sha, standard_target_meta, errors)
    pids = _sum_check_ht_pids_and_drain(loaded, errors)
    win = _sum_check_ht_window(loaded, settle_s, min_duration_s, errors)
    parsed_ht_sum, ma_parsed, sum_sha, mas_sha = _sum_validate_ht_outputs(
        out_dir, loaded, win["ws"], win["we"], ht_sum_rel, ht_mas_rel, publish_files, errors, privacy_errors
    )
    if len(errors) != ht_errs_before:
        ht_info["reason"] = "heaptrack validation failed"
        return ht_info
    canonical_ht_status = {
        "requested": True,
        "collected": True,
        "verified_restarted_run": True,
        "pipeline_verified": True,
        "raw_core_exit_code": 0,
        "raw_compressor_exit_code": 0,
        "raw_compressor_stderr_clean": True,
        "raw_archive_verified": True,
        "raw_decompress_exit_code": 0,
        "raw_stream_bytes": digests["raw_stream_bytes"],
        "raw_stream_sha256": digests["raw_stream_sha256"],
        "raw_exe_basename": CORE_EXE_NAME,
        "raw_exe_sha256": digests["raw_exe_sha256"],
        "interpret_exit_code": 0,
        "interpret_stderr_clean": True,
        "trace_executable": CORE_EXE_NAME,
        "trace_positive_alloc_infos": pids["trace_positive_alloc_infos"],
        "trace_alloc_events": pids["trace_alloc_events"],
        "trace_clock_events": pids["trace_clock_events"],
        "compress_exit_code": 0,
        "archive_verified": True,
        "print_exit_code": 0,
        "print_stderr_clean": True,
        "target_sha": args.target_sha,
        "core_sha256": digests["core_sha256"],
        "edge_sha256": digests["edge_sha256"],
        **prov,
        "profile": "standard",
        "settle_s": win["settle_s"],
        "target_duration_s": win["target_duration_s"],
        "duration_s": round(float(win["duration_s"]), 3),
        "samples": win["samples"],
        "sample_interval_ms": win["sample_interval_ms"],
        "core_exe_name": CORE_EXE_NAME,
        "initial_core_pid": pids["initial_core_pid"],
        "expected_pid": pids["expected_pid"],
        "core_pid": pids["core_pid"],
        "launcher_pid": pids["launcher_pid"],
        "core_start_clock_verified": True,
        "window_start_since_core_start_s": win["ws"],
        "window_end_since_core_start_s": win["we"],
        "drain_quiet_samples": pids["drain_quiet_samples"],
        "drain_scrape_failures": pids["drain_scrape_failures"],
        "drain_log_resets": 0,
        "shutdown_graceful": True,
        "shutdown_forced": False,
        "shutdown_exit_code": 0,
        "summary_sha256": sum_sha,
        "massif_sha256": mas_sha,
        "reason": "ok",
    }
    publish_files[ht_status_rel] = json.dumps(canonical_ht_status, indent=2) + "\n"
    return {
        **canonical_ht_status,
        "summary_present": True,
        "massif_present": True,
        "summary_metrics": parsed_ht_sum,
        "massif_alignment": ma_parsed,
    }


def _sum_render_profile_report(lines: list[str], profile: str, entry_map: dict[str, Any]) -> None:
    lines.append(f"## Profile: `{profile}`\n")
    phase = POST_RESTART_LABEL if profile == "standard" else NO_RESTART_CONTROL
    for short, entry in entry_map.items():
        iv_label = f"{entry['sample_interval_ms']} ms" if entry["sample_interval_ms"] is not None else "missing"
        lines.extend(
            [
                f"### Commit `{short}` ({entry['valid_settled_runs']}/{entry['expected_runs']} valid settled runs)\n",
                f"- Settle condition: {entry['condition']} (interval {iv_label}, "
                f"duration {fmt_mr(entry['duration_s'])} s, samples {fmt_mr(entry['samples'], decimals=1)})",
                f"- Contended phases: {', '.join(entry['contended']) if entry['contended'] else 'none'}\n",
                "| metric | median [min–max] (MiB) |",
                "|---|---:|",
                f"| `{METRIC_RUN_HWM}` ({phase} `VmHWM`) | {fmt_mr(entry['run_core_hwm_mib'])} |",
                f"| `{METRIC_SETTLE_RSS_MED}` | {fmt_mr(entry['settle_rss_median_mib'])} |",
                f"| `settle.core.rss_start` → `rss_end` | {fmt_mr(entry['settle_rss_start_mib'])} → {fmt_mr(entry['settle_rss_end_mib'])} |",
                f"| `{METRIC_SETTLE_ANON_MED}` | {fmt_mr(entry['settle_anon_median_mib'])} |",
                f"| `{METRIC_SETTLE_FILE_MED}` | {fmt_mr(entry['settle_file_median_mib'])} |\n",
            ]
        )
        if entry["smaps_evidence"] == "present" and isinstance(entry["smaps_rss_mib"], dict):
            lines.extend(
                [
                    "| `/proc/<pid>/smaps` category | RSS median [min–max] (MiB) | Anonymous median [min–max] (MiB) |",
                    "|---|---:|---:|",
                ]
            )
            lines.extend(
                f"| `{cname}` | {fmt_mr(entry['smaps_rss_mib'][cname])} | {fmt_mr(entry['smaps_anon_mib'][cname])} |"
                for cname in sorted(entry["smaps_rss_mib"])
            )
            lines.append("")
        else:
            lines.append("- `/proc/<pid>/smaps` breakdown: missing\n")


def _sum_render_heaptrack_report(lines: list[str], ht_requested: bool, ht_info: dict[str, Any]) -> None:
    lines.append("## Heaptrack allocation attribution\n")
    if not ht_requested:
        lines.append("- **Status**: not requested.\n")
        return
    if not (
        ht_info.get("collected")
        and ht_info.get("verified_restarted_run")
        and ht_info.get("pipeline_verified")
        and ht_info["summary_present"]
    ):
        lines.append(
            f"- **Status**: NOT COLLECTED / NOT USABLE AS EVIDENCE "
            f"(requested={ht_info['requested']}, collected={ht_info.get('collected')}, "
            f"verified_restarted_run={ht_info.get('verified_restarted_run')}, "
            f"pipeline_verified={ht_info.get('pipeline_verified')}).\n"
        )
        return
    ws_disp = ht_info.get("window_start_since_core_start_s")
    we_disp = ht_info.get("window_end_since_core_start_s")
    ws_s = f"{ws_disp:.3f}" if isinstance(ws_disp, (int, float)) else str(ws_disp)
    we_s = f"{we_disp:.3f}" if isinstance(we_disp, (int, float)) else str(we_disp)
    lines.append(
        f"- **Status**: collected and verified for restarted `{ht_info.get('core_exe_name')}` "
        f"(settled window {ws_s}–{we_s} s since core start)."
    )
    ma = ht_info.get("massif_alignment")
    if not isinstance(ma, dict):
        return
    pk_s = f"{ma['peak_heap_mib']:.2f} MiB" if ma.get("peak_heap_mib") is not None else "missing"
    end_s = f"{ma['end_heap_mib']:.2f} MiB" if ma.get("end_heap_mib") is not None else "missing"
    delta_b = ma.get("in_window_delta_bytes")
    delta_s = f"{delta_b:+d} B" if isinstance(delta_b, int) else "missing"
    lines.append(
        f"- **Massif trace**: {ma['snapshots']} snapshots (unit `{ma['time_unit']}`, "
        f"span {ma['trace_start_s']}–{ma['trace_end_s']} s, "
        f"covers_window_start={ma['covers_window_start']}, covers_window_end={ma['covers_window_end']}), "
        f"peak heap {pk_s}, end heap {end_s}, in-settled-window snapshots: {ma['in_window_snapshots']} "
        f"({fmt_mr(ma['in_window_heap_mib'])} MiB, delta {delta_s})."
    )
    top_sites = ma.get("in_window_top_sites") or []
    if top_sites:
        site_str = ", ".join(f"`{st['site_id']}` ({st['max_bytes']} B)" for st in top_sites[:5])
        lines.append(f"- **Top opaque in-window allocation sites**: {site_str}.\n")
    else:
        lines.append("")


def _sum_render_report(
    args: argparse.Namespace,
    clean_machine_text: str,
    clean_elf_text: str,
    summary: dict[str, Any],
    ht_requested: bool,
    ht_info: dict[str, Any],
) -> str:
    lines = [
        "# Post-restart Core Memory Measurement (#158)\n",
        f"- **Base commit**: `{args.base_sha}`\n- **Target commit**: `{args.target_sha}`\n- **Harness commit**: `{args.harness_sha}`\n",
    ]
    if clean_machine_text.strip():
        lines.append("## Environment\n\n```text\n" + clean_machine_text.strip() + "\n```\n")
    if clean_elf_text.strip():
        lines.append(f"## ELF sizes (`{CORE_EXE_NAME}`)\n\n```text\n" + clean_elf_text.strip() + "\n```\n")
    for profile, entry_map in summary["profiles"].items():
        _sum_render_profile_report(lines, profile, entry_map)
    _sum_render_heaptrack_report(lines, ht_requested, ht_info)
    return "\n".join(lines) + "\n"


def _sum_stage_and_publish(
    out_dir: Path,
    publish_dir: Path,
    publish_files: dict[Path, str],
    summary: dict[str, Any],
    report_text: str,
    fail_before_publish: bool,
    errors: list[str],
    privacy_errors: list[str],
) -> int:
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
        if fail_before_publish:
            raise RuntimeError("simulated interruption before atomic publish")
        summary["validation_errors"] = errors + privacy_errors
        summary["complete"] = len(summary["validation_errors"]) == 0
        summary_text = json.dumps(summary, indent=2) + "\n"
        privacy_errors.extend(
            check_privacy_text(report_text, REPORT_MD) + check_privacy_text(summary_text, SETTLED_SUMMARY_JSON)
        )
        rc = _sum_report_failure_if_any(out_dir, errors, privacy_errors)
        if rc != 0:
            return rc
        (out_dir / REPORT_MD).write_text(report_text, encoding="utf-8")
        (out_dir / SETTLED_SUMMARY_JSON).write_text(summary_text, encoding="utf-8")
        (staging_dir / REPORT_MD).write_text(report_text, encoding="utf-8")
        (staging_dir / SETTLED_SUMMARY_JSON).write_text(summary_text, encoding="utf-8")
        os.replace(staging_dir, publish_dir)
        published = True
        print(f"validation OK: atomically published {len(publish_files) + 2} clean files to {publish_dir.name}")
        return 0
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
        if not published and staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)


def _sum_report_failure_if_any(out_dir: Path, errors: list[str], privacy_errors: list[str]) -> int:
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
    return 0


def cmd_summarize(args: argparse.Namespace) -> int:
    out_dir = _resolve_safe_path(args.out_dir)
    publish_dir = _resolve_safe_path(args.publish_dir)
    if publish_dir.exists():
        print("error: publish_dir already exists; refusing to overwrite", file=sys.stderr)
        return 2

    errors: list[str] = []
    privacy_errors: list[str] = []
    publish_files: dict[Path, str] = {}

    base_short, target_short = args.base_sha[:7], args.target_sha[:7]
    if args.base_sha != args.target_sha and base_short == target_short:
        errors.append("base_sha and target_sha share the same 7-character prefix")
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

    machine_kv, clean_machine_text, clean_elf_text, artifact_hashes = _sum_load_top_files(
        out_dir, args, shorts, settle_s, publish_files, errors, privacy_errors
    )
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

    run_ctx = _SumRunCtx(
        out_dir=out_dir,
        args=args,
        settle_s=settle_s,
        min_duration_s=min_duration_s,
        min_samples=min_samples,
        machine_kv=machine_kv,
        artifact_hashes=artifact_hashes,
        summary=summary,
        publish_files=publish_files,
        errors=errors,
        privacy_errors=privacy_errors,
    )
    standard_target_meta: dict[str, Any] | None = None
    for profile, expected_n, expect_restart in (
        ("standard", int(args.standard_repeats), True),
        ("fanout", int(args.fanout_repeats), False),
    ):
        if expected_n <= 0:
            continue
        meta_found = _sum_process_profile(
            run_ctx,
            _SumProfileSpec(
                profile=profile,
                expected_n=expected_n,
                expect_restart=expect_restart,
                commit_pairs=commit_pairs,
            ),
        )
        if meta_found is not None:
            standard_target_meta = meta_found

    ht_info = _sum_validate_heaptrack(
        out_dir, args, settle_s, min_duration_s, artifact_hashes, standard_target_meta, publish_files, errors, privacy_errors
    )
    summary["heaptrack"] = ht_info
    report_text = _sum_render_report(
        args, clean_machine_text, clean_elf_text, summary, args.heaptrack_requested == 1, ht_info
    )
    return _sum_stage_and_publish(
        out_dir, publish_dir, publish_files, summary, report_text, args.fail_before_publish, errors, privacy_errors
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate, sanitize, and publish #158 memory results")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sup = sub.add_parser("supervise-heaptrack")
    p_sup.add_argument("--campaign-root", default=None)
    p_sup.add_argument("--prof-dir", required=True)
    p_sup.add_argument("--preload-lib", required=True)
    p_sup.add_argument("--compressor", choices=("auto", "zstd", "gzip"), default="auto")
    p_sup.add_argument("--data-dir", required=True)
    p_sup.add_argument("--comp-flush-timeout-s", type=float, default=60.0)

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
