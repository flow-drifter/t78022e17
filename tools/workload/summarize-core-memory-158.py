#!/usr/bin/env python3
"""Validator, heaptrack sanitizer, massif aligner, and atomic publisher for #158.

Validates completeness, confirmed drain outcome, restarted-core executable/PID, usable
fixed settled window, /proc/<pid>/smaps integrity, heaptrack attribution status and
settled-window trace alignment, and privacy cleanliness across every allowlisted
publishable file.

Stages outputs into an exclusively owned private sibling directory (mode 0700) and
atomically renames it into place ONLY when all validation and privacy checks succeed.
Privacy errors log only the safe filename and rule identifier, never matched text.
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
            r"^(?:co-authored-by|authored-by|signed-off-by|generated-by|assisted-by|x-[a-z0-9-]+-id)\s*:",
            re.IGNORECASE | re.MULTILINE,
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
            r"\b(?:conversation_id|thread_id|session_id|project_id|workspace_id)\s*[:=]\s*[\"']?[0-9a-f-]{8,}",
            re.IGNORECASE,
        ),
    ),
]


def _reject_nonfinite(_token: str) -> Any:
    raise ValueError("non-finite JSON number")


def load_json_strict(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_nonfinite)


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
        isinstance(win_start_s, (int, float))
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


def cmd_sanitize_heaptrack(args: argparse.Namespace) -> int:
    raw_path = Path(args.input)
    out_path = Path(args.output)
    if not raw_path.is_file():
        print("error: raw heaptrack input file missing", file=sys.stderr)
        return 1
    raw = raw_path.read_text(encoding="utf-8", errors="replace")
    cleaned = sanitize_text(raw, args.scratch_root, args.repo_root)
    if not cleaned.strip():
        print(f"error: sanitized heaptrack {args.kind} is empty", file=sys.stderr)
        return 1
    if args.kind == "summary":
        markers = ("peak heap memory consumption", "PEAK MEMORY CONSUMERS", "total runtime")
        if not any(m in cleaned for m in markers):
            print("error: heaptrack summary lacks expected allocation markers", file=sys.stderr)
            return 1
    elif args.kind == "massif":
        if "snapshot=" not in cleaned or "mem_heap_B=" not in cleaned:
            print("error: heaptrack massif lacks expected snapshot markers", file=sys.stderr)
            return 1
    leaks = check_privacy_text(cleaned, f"heaptrack:{args.kind}")
    if leaks:
        for hit in leaks:
            print(f"error: {hit}", file=sys.stderr)
        return 2
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(cleaned, encoding="utf-8")
    return 0


def validate_smaps(sm: dict[str, Any] | None, ctx: str, errors: list[str]) -> bool:
    if not isinstance(sm, dict):
        errors.append(f"{ctx}: missing /proc/<pid>/smaps breakdown")
        return False
    total = sm.get("total", {})
    total_rss = total.get("rss_kib", 0)
    if not isinstance(total_rss, int) or total_rss <= 0:
        errors.append(f"{ctx}: invalid smaps total.rss_kib")
        return False
    cats = sm.get("categories", {})
    if not isinstance(cats, dict) or not cats:
        errors.append(f"{ctx}: smaps has no categories")
        return False
    cat_sum = sum(int(v.get("rss_kib", 0)) for v in cats.values() if isinstance(v, dict))
    if cat_sum != total_rss:
        errors.append(f"{ctx}: smaps category RSS sum ({cat_sum}) != total ({total_rss})")
        return False
    return True


def cmd_summarize(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    publish_dir = Path(args.publish_dir)
    if publish_dir.exists():
        print("error: publish_dir already exists; refusing to overwrite", file=sys.stderr)
        return 2

    base_short = args.base_sha[:7]
    target_short = args.target_sha[:7]
    shorts = [base_short] if base_short == target_short else [base_short, target_short]
    settle_s = float(args.settle_s)
    min_duration_s = settle_s * 0.8 if settle_s > 0 else 0.0
    min_samples = max(2, int(settle_s * 2)) if settle_s > 0 else 0

    errors: list[str] = []
    privacy_errors: list[str] = []
    whitelisted: list[Path] = []

    machine_path = out_dir / "machine.txt"
    elf_path = out_dir / "elf-sizes.txt"
    if not machine_path.is_file():
        errors.append("missing machine.txt")
    else:
        whitelisted.append(Path("machine.txt"))
    if not elf_path.is_file():
        errors.append("missing elf-sizes.txt")
    else:
        whitelisted.append(Path("elf-sizes.txt"))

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
            if (out_dir / cmp_rel).is_file():
                whitelisted.append(cmp_rel)
            else:
                errors.append(f"{profile}: missing comparison file {cmp_rel}")

        for short in shorts:
            cdir = pdir / short
            if not cdir.is_dir():
                errors.append(f"{profile}/{short}: missing commit results directory")
                continue
            for meta_file in ("summary.json", "summary.md"):
                rel = Path(profile) / short / meta_file
                if (out_dir / rel).is_file():
                    whitelisted.append(rel)
                else:
                    errors.append(f"{profile}/{short}: missing {meta_file}")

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
                if d.get("repeat") != rep:
                    errors.append(f"{ctx}: repeat field mismatch")
                run_errs = d.get("errors") or []
                if run_errs:
                    errors.append(f"{ctx}: run recorded {len(run_errs)} error(s)")

                phases = {ph["name"]: ph for ph in d.get("phases", [])}
                run_core = phases.get("run", {}).get("resources", {}).get("procs", {}).get("core")
                if not run_core or "hwm_mib" not in run_core:
                    errors.append(f"{ctx}: missing run.core.hwm")
                else:
                    hwm.append(float(run_core["hwm_mib"]))

                for ph in d.get("phases", []):
                    if ph.get("contended") and ph.get("name") != "run":
                        contended.append(
                            f"run-{rep}/{ph['name']} ({ph['resources']['foreign_cpu_mean']:.2f} cores)"
                        )

                sc = d.get("settled_core")
                if not isinstance(sc, dict):
                    errors.append(f"{ctx}: missing settled_core")
                    continue

                conditions.append(str(sc.get("condition", "")))
                interval_ms = int(sc.get("sample_interval_ms", 0))
                if sc.get("drain_deadline_hit") is not False:
                    errors.append(f"{ctx}: drain hit deadline before settling")
                if sc.get("drain_quiet_met") is not True:
                    errors.append(f"{ctx}: drain_quiet_met is not true")
                if sc.get("drain_heartbeat_seen") is not True:
                    errors.append(f"{ctx}: drain_heartbeat_seen is not true")
                if int(sc.get("drain_quiet_samples", 0)) < 2:
                    errors.append(f"{ctx}: insufficient confirmed quiet drain samples")
                if int(sc.get("drain_log_resets", 0)) != 0:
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

                dur = float(sc.get("duration_s", 0.0))
                nsamp = int(sc.get("samples", 0))
                if dur < min_duration_s:
                    errors.append(f"{ctx}: settled window too short ({dur:.2f}s < {min_duration_s:.2f}s)")
                if nsamp < min_samples:
                    errors.append(f"{ctx}: too few settled samples ({nsamp} < {min_samples})")

                settle_dur.append(dur)
                settle_samples.append(float(nsamp))
                rss_med.append(float(sc["rss_median_mib"]))
                rss_min.append(float(sc["rss_min_mib"]))
                rss_max.append(float(sc["rss_max_mib"]))
                rss_start.append(float(sc["rss_start_mib"]))
                rss_end.append(float(sc["rss_end_mib"]))
                anon_med.append(float(sc["rss_anon_median_mib"]))
                file_med.append(float(sc["rss_file_median_mib"]))

                sm = sc.get("smaps")
                if validate_smaps(sm, ctx, errors):
                    for cname, ct in sm["categories"].items():
                        cat_rss.setdefault(cname, []).append(ct["rss_kib"] / 1024.0)
                        cat_anon.setdefault(cname, []).append(ct["anonymous_kib"] / 1024.0)
                    if not top_sample:
                        top_sample = sm.get("top_mappings", [])[:12]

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

    # Validate heaptrack attribution status and relate settled window to massif trace.
    ht_requested = args.heaptrack_requested == 1
    ht_status_rel = Path("heaptrack/status.json")
    ht_status_path = out_dir / ht_status_rel
    ht_info: dict[str, Any] = {
        "requested": ht_requested,
        "collected": False,
        "verified_restarted_run": False,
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
        except Exception:
            errors.append("heaptrack/status.json: invalid JSON")
    elif ht_requested:
        errors.append("heaptrack: requested but heaptrack/status.json is missing")

    ht_sum_rel = Path("heaptrack/restarted-core-summary.txt")
    ht_mas_rel = Path("heaptrack/restarted-core-massif.txt")
    ht_info["summary_present"] = (out_dir / ht_sum_rel).is_file()
    ht_info["massif_present"] = (out_dir / ht_mas_rel).is_file()
    if ht_info["summary_present"]:
        whitelisted.append(ht_sum_rel)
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
        if not ht_info.get("collected"):
            errors.append("heaptrack/status.json: profile not collected")
        if not ht_info.get("verified_restarted_run"):
            errors.append("heaptrack: restarted core process run was not verified")
        if ht_info.get("core_exe_name") != "picket-core":
            errors.append("heaptrack: verified core_exe_name is not picket-core")
        if ht_info.get("shutdown_graceful") is not True:
            errors.append("heaptrack: profiled core shutdown was not graceful")
        if ht_info.get("shutdown_forced") is not False:
            errors.append("heaptrack: profiled core shutdown required forced termination")
        if int(ht_info.get("drain_log_resets", 0)) != 0:
            errors.append("heaptrack: log counter reset observed during profiled drain")
        ws = ht_info.get("window_start_since_core_start_s")
        we = ht_info.get("window_end_since_core_start_s")
        if not (
            isinstance(ws, (int, float))
            and isinstance(we, (int, float))
            and math.isfinite(ws)
            and math.isfinite(we)
            and 0.0 <= ws < we
        ):
            errors.append("heaptrack: invalid settled window bounds relative to core start")
        if not ht_info["summary_present"]:
            errors.append("heaptrack: missing sanitized restarted-core-summary.txt")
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
            lines.append(f"| `run.core.hwm` (post-restart `VmHWM`) | {fmt_mr(entry['run_core_hwm_mib'])} |")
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
    if ht_info.get("collected") and ht_info.get("verified_restarted_run") and ht_info["summary_present"]:
        lines.append(
            f"- **Status**: collected and verified for restarted `{ht_info.get('core_exe_name')}` "
            f"(settled window {ht_info.get('window_start_since_core_start_s')}–"
            f"{ht_info.get('window_end_since_core_start_s')} s since core start)."
        )
        ma = ht_info.get("massif_alignment")
        if isinstance(ma, dict):
            lines.append(
                f"- **Massif trace**: {ma['snapshots']} snapshots (unit `{ma['time_unit']}`, "
                f"span {ma['trace_start_s']}–{ma['trace_end_s']} s, covers_window_end={ma['covers_window_end']}), "
                f"peak heap {ma['peak_heap_mib']:.2f} MiB, end heap {ma['end_heap_mib']:.2f} MiB, "
                f"in-settled-window snapshots: {ma['in_window_snapshots']} "
                f"({fmt_mr(ma['in_window_heap_mib'])} MiB).\n"
            )
    else:
        lines.append(
            f"- **Status**: NOT COLLECTED / NOT USABLE AS EVIDENCE "
            f"(requested={ht_info['requested']}, collected={ht_info.get('collected')}, "
            f"verified_restarted_run={ht_info.get('verified_restarted_run')}, "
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

        # Always keep local diagnostic copies in out_dir (not publish_dir).
        (out_dir / "report.md").write_text(report_text, encoding="utf-8")
        (out_dir / "settled-summary.json").write_text(summary_text, encoding="utf-8")

        if privacy_errors:
            print("error: privacy validation failed; refusing to publish", file=sys.stderr)
            for e in privacy_errors:
                print(f"  - {e}", file=sys.stderr)
            return 2

        if errors:
            print(f"validation failed with {len(errors)} error(s); refusing to publish", file=sys.stderr)
            for e in errors:
                print(f"  - {e}", file=sys.stderr)
            return 1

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
    return cmd_summarize(args)


if __name__ == "__main__":
    raise SystemExit(main())
