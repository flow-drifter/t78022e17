#!/usr/bin/env python3
"""Summarize storage-bench `run` and `prod-build` JSON reports."""

import json
import sys
import tempfile
from pathlib import Path

MIB = 1024.0 * 1024.0


def fmt_stats(st: dict) -> str:
    if not isinstance(st, dict):
        return ""
    blks = st.get("block_reads", 0)
    infl = st.get("block_inflates", 0)
    hits = st.get("seek_cache_hits", 0)
    misses = st.get("seek_cache_misses", 0)
    kv_get = st.get("kv_get_calls", 0)
    wdb = st.get("workdb_queries", 0)
    parts = []
    if blks or infl:
        parts.append(f"blks={blks:,} infl={infl:,}")
    if hits or misses:
        pct = 100.0 * hits / max(hits + misses, 1)
        parts.append(f"seek={pct:.1f}%({hits:,}/{hits + misses:,})")
    if kv_get:
        parts.append(f"kv_get={kv_get:,}")
    if wdb:
        parts.append(f"workdb={wdb:,}")
    return " ".join(parts)


def load_report(raw: str) -> tuple[str, dict]:
    if raw == "-":
        return "<stdin>", json.load(sys.stdin)
    any_allowed = False
    cwd_base = Path.cwd().resolve()
    cwd_target = (cwd_base / raw).resolve()
    if cwd_target.is_relative_to(cwd_base):
        any_allowed = True
        if cwd_target.is_file():
            return cwd_target.name, json.loads(cwd_target.read_text(encoding="utf-8"))
    script_base = Path(__file__).resolve().parent
    script_target = (script_base / raw).resolve()
    if script_target.is_relative_to(script_base):
        any_allowed = True
        if script_target.is_file():
            return script_target.name, json.loads(script_target.read_text(encoding="utf-8"))
    tmp_base = Path(tempfile.gettempdir()).resolve()
    tmp_target = (tmp_base / raw).resolve()
    if tmp_target.is_relative_to(tmp_base):
        any_allowed = True
        if tmp_target.is_file():
            return tmp_target.name, json.loads(tmp_target.read_text(encoding="utf-8"))
    if any_allowed:
        raise FileNotFoundError(raw)
    raise ValueError(
        f"refusing path outside working, script, or temp directory: {raw}"
    )


def summarize(raw: str) -> None:
    label, data = load_report(raw)
    kind = data.get("kind") or data.get("layout", "?")
    workload = data.get("workload", "?")
    status = data.get("status", "completed")
    print(f"=== {label} ({kind} on {workload}, status={status}) ===")
    if data.get("timed_out_phase"):
        print(f"  timed_out_phase: {data['timed_out_phase']}")
    if data.get("omitted_phases"):
        print(f"  omitted_phases:  {', '.join(data['omitted_phases'])}")
    parity = data.get("full_parity")
    if isinstance(parity, dict):
        check = parity.get("check", "incremental_vs_full")
        print(f"  full_parity ({parity.get('bundle')}, {check}): matches={parity.get('matches')}")
    print(
        f"  {'phase':<14} {'status':<10} {'secs':>7} {'wr_MiB':>8} {'rss_MiB':>8} {'disk_MiB':>9}  counters"
    )
    for ph in data.get("phases", []):
        name = ph.get("name", "?")
        pst = ph.get("status", "completed")
        secs = ph.get("elapsed_ms", 0) / 1000.0
        wr = ph.get("written_bytes", 0) / MIB
        rss = ph.get("peak_rss_bytes", 0) / MIB
        disk = ph.get("disk_after_total", 0) / MIB
        detail = ph.get("detail") or {}
        st_str = fmt_stats(detail.get("store_stats"))
        print(f"  {name:<14} {pst:<10} {secs:7.2f} {wr:8.1f} {rss:8.1f} {disk:9.1f}  {st_str}")
        for b in detail.get("per_bundle") or []:
            bname = b.get("bundle", "?")
            bsecs = b.get("elapsed_ms", 0) / 1000.0
            subs = b.get("subphases_ms") or {}
            top = sorted(((v, k) for k, v in subs.items() if v > 0), reverse=True)[:5]
            sub_str = " ".join(f"{k}={v / 1000.0:.2f}s" for v, k in top)
            bst = fmt_stats(b.get("store_stats"))
            extra = " | ".join(x for x in (sub_str, bst) if x)
            print(f"    - {bname:<12} {bsecs:7.2f}s  {extra}")
    print()


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: summarize-run.py REPORT.json [REPORT2.json ...]", file=sys.stderr)
        return 2
    for arg in argv:
        summarize(arg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
