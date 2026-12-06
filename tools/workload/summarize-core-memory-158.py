#!/usr/bin/env python3
"""Validator, heaptrack sanitizer, and publisher for issue #158 memory measurements.

Validates completeness, drain outcome, restarted-core PID, usable fixed settled window,
/proc/<pid>/smaps integrity, heaptrack attribution status, and privacy cleanliness across
every whitelisted publishable artifact. Exits non-zero on any incomplete or invalid run.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import statistics
import sys
from pathlib import Path
from typing import Any

FORBIDDEN_PATTERNS = [
    re.compile(r"/home/[^/\s\"']+", re.IGNORECASE),
    re.compile(r"/Users/[^/\s\"']+", re.IGNORECASE),
    re.compile(r"/var/tmp/[^\s\"']*", re.IGNORECASE),
    re.compile(r"/tmp/core-mem-158[^\s\"']*", re.IGNORECASE),
    re.compile(r"worktrees?", re.IGNORECASE),
    re.compile(r"runner/work/", re.IGNORECASE),
    re.compile(r"co-authored-by:", re.IGNORECASE),
]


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
    hits: list[str] = []
    for pat in FORBIDDEN_PATTERNS:
        m = pat.search(text)
        if m:
            hits.append(f"{label}: forbidden pattern {pat.pattern!r} matched {m.group(0)!r}")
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
    # Strip raw command line path if heaptrack printed the wrapper or core binary path.
    out = re.sub(r"(<scratch>|<tmp>)/bins/[0-9a-f]+/picket-core", "<core-bin>", out)
    return out


def cmd_sanitize_heaptrack(args: argparse.Namespace) -> int:
    raw_path = Path(args.input)
    out_path = Path(args.output)
    if not raw_path.is_file():
        print(f"error: raw heaptrack file missing: {raw_path}", file=sys.stderr)
        return 1
    raw = raw_path.read_text(encoding="utf-8", errors="replace")
    cleaned = sanitize_text(raw, args.scratch_root, args.repo_root)
    if not cleaned.strip():
        print(f"error: sanitized heaptrack {args.kind} is empty", file=sys.stderr)
        return 1
    if args.kind == "summary":
        markers = ("peak heap memory consumption", "PEAK MEMORY CONSUMERS", "total runtime")
        if not any(m in cleaned for m in markers):
            print("error: heaptrack summary lacks expected allocation summary markers", file=sys.stderr)
            return 1
    elif args.kind == "massif":
        if "snapshot=" not in cleaned or "mem_heap_B=" not in cleaned:
            print("error: heaptrack massif output lacks expected snapshot markers", file=sys.stderr)
            return 1
    leaks = check_privacy_text(cleaned, f"heaptrack:{args.kind}")
    if leaks:
        for hit in leaks:
            print(f"error: {hit}", file=sys.stderr)
        return 1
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
        errors.append(f"{ctx}: invalid smaps total.rss_kib ({total_rss!r})")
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
    base_short = args.base_sha[:7]
    target_short = args.target_sha[:7]
    shorts = [base_short] if base_short == target_short else [base_short, target_short]
    settle_s = float(args.settle_s)
    min_duration_s = settle_s * 0.8 if settle_s > 0 else 0.0
    min_samples = max(2, int(settle_s * 2)) if settle_s > 0 else 0

    errors: list[str] = []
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
                    d = json.loads(rp.read_text(encoding="utf-8"))
                except Exception as exc:
                    errors.append(f"{ctx}: invalid JSON ({exc})")
                    continue
                if d.get("repeat") != rep:
                    errors.append(f"{ctx}: repeat field mismatch ({d.get('repeat')!r} != {rep})")
                run_errs = d.get("errors") or []
                if run_errs:
                    errors.append(f"{ctx}: run recorded errors: {run_errs}")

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
                    errors.append(f"{ctx}: drain hit deadline before settling ({sc.get('condition')})")
                if sc.get("drain_quiet_met") is not True:
                    errors.append(f"{ctx}: drain_quiet_met is not true")
                if sc.get("drain_heartbeat_seen") is not True:
                    errors.append(f"{ctx}: drain_heartbeat_seen is not true")

                if sc.get("restarted") is not expect_restart:
                    errors.append(
                        f"{ctx}: settled_core.restarted={sc.get('restarted')!r}, expected {expect_restart}"
                    )
                if sc.get("pids_seen") != 1:
                    errors.append(f"{ctx}: settled window observed {sc.get('pids_seen')!r} PIDs (expected 1)")
                if sc.get("pid_matches_expected") is not True:
                    errors.append(
                        f"{ctx}: settled PID verification failed "
                        f"(pid={sc.get('pid')}, expected={sc.get('expected_pid')}, "
                        f"initial={sc.get('initial_core_pid')}, restarted={sc.get('restarted')})"
                    )
                if expect_restart and sc.get("pid") == sc.get("initial_core_pid"):
                    errors.append(f"{ctx}: settled PID equals pre-restart core PID ({sc.get('pid')})")

                dur = float(sc.get("duration_s", 0.0))
                nsamp = int(sc.get("samples", 0))
                if dur < min_duration_s:
                    errors.append(
                        f"{ctx}: settled window too short ({dur:.2f}s < {min_duration_s:.2f}s)"
                    )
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

    # Validate heaptrack attribution status without ever treating an uncollected profile as evidence.
    ht_requested = args.heaptrack_requested == 1
    ht_status_rel = Path("heaptrack/status.json")
    ht_status_path = out_dir / ht_status_rel
    ht_info: dict[str, Any] = {
        "requested": ht_requested,
        "collected": False,
        "verified_restarted_run": False,
        "summary_present": False,
        "massif_present": False,
        "reason": "not requested" if not ht_requested else "missing heaptrack/status.json",
    }
    if ht_status_path.is_file():
        whitelisted.append(ht_status_rel)
        try:
            loaded = json.loads(ht_status_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                ht_info.update(loaded)
        except Exception as exc:
            errors.append(f"heaptrack/status.json: invalid JSON ({exc})")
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

    if ht_requested:
        if not ht_info.get("collected"):
            errors.append(f"heaptrack: profile not collected ({ht_info.get('reason')})")
        if not ht_info.get("verified_restarted_run"):
            errors.append("heaptrack: restarted core process run was not verified")
        if not ht_info["summary_present"]:
            errors.append("heaptrack: missing sanitized restarted-core-summary.txt")

    summary["heaptrack"] = ht_info

    # Build report.md.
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
            "- **Status**: collected and verified for restarted core process "
            f"(see `heaptrack/restarted-core-summary.txt`"
            + (" and `heaptrack/restarted-core-massif.txt`" if ht_info["massif_present"] else "")
            + ").\n"
        )
    else:
        lines.append(
            f"- **Status**: NOT COLLECTED / NOT USABLE AS EVIDENCE "
            f"(requested={ht_info['requested']}, collected={ht_info.get('collected')}, "
            f"verified_restarted_run={ht_info.get('verified_restarted_run')}, "
            f"reason={ht_info.get('reason')}).\n"
        )

    # Stage whitelisted publishable files and privacy-audit every single one.
    if publish_dir.exists():
        shutil.rmtree(publish_dir)
    publish_dir.mkdir(parents=True, exist_ok=True)
    for rel in whitelisted:
        src = out_dir / rel
        dst = publish_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        text = dst.read_text(encoding="utf-8", errors="replace")
        errors.extend(check_privacy_text(text, str(rel)))

    if errors:
        lines.insert(1, "> **INCOMPLETE / VALIDATION FAILED**: Do not treat this run as complete evidence.\n")
        lines.append("## Validation errors\n")
        for err in errors:
            lines.append(f"- {err}")
        lines.append("")

    summary["validation_errors"] = errors
    summary["complete"] = len(errors) == 0

    report_text = "\n".join(lines) + "\n"
    summary_text = json.dumps(summary, indent=2) + "\n"

    # Privacy-audit the generated summary and report themselves.
    gen_leaks = check_privacy_text(report_text, "report.md") + check_privacy_text(
        summary_text, "settled-summary.json"
    )
    if gen_leaks:
        errors.extend(gen_leaks)
        summary["validation_errors"] = errors
        summary["complete"] = False
        summary_text = json.dumps(summary, indent=2) + "\n"

    (out_dir / "report.md").write_text(report_text, encoding="utf-8")
    (out_dir / "settled-summary.json").write_text(summary_text, encoding="utf-8")
    (publish_dir / "report.md").write_text(report_text, encoding="utf-8")
    (publish_dir / "settled-summary.json").write_text(summary_text, encoding="utf-8")

    if gen_leaks or any("forbidden pattern" in e for e in errors):
        # Never leave a publishable directory containing privacy violations.
        shutil.rmtree(publish_dir)
        print("error: privacy violation detected in publishable outputs; publish dir removed", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 2

    if errors:
        print(f"validation failed with {len(errors)} error(s):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"validation OK: staged {len(whitelisted) + 2} clean files in {publish_dir}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate, sanitize, and summarize #158 memory results")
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

    args = parser.parse_args()
    if args.cmd == "sanitize-heaptrack":
        return cmd_sanitize_heaptrack(args)
    return cmd_summarize(args)


if __name__ == "__main__":
    raise SystemExit(main())
