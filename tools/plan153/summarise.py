#!/usr/bin/env python3
"""Every figure section7.md quotes, computed from the raw campaign output under results/.

    python3 tools/plan153/summarise.py --write

It reads every run directory under results/ beside it, in name order; naming runs on the command
line (`2026-12-05-x86`) limits it to those. It reads nothing outside results/. With --write it
replaces results/summary.md, and only once the whole summary is rendered, so a bad input leaves
the old one as it was; without, it prints the summary.

The write-up's tables are this script's output, so a figure there that disagrees with a file
here is a bug in one of the two, not a transcription. Times are median [min-max]; counts are as
the run wrote them. Standard library only.
"""

import contextlib
import io
import json
import os
import secrets
import statistics
import sys
from pathlib import Path


RESERVE = "reserve B"
COLD_PROBE_CPU_SERIES = (
    "codec1_hit_cpu_us_per_probe_by_round",
    "codec2_hit_cpu_us_per_probe_by_round",
    "codec1_miss_cpu_us_per_probe_by_round",
    "codec2_miss_cpu_us_per_probe_by_round",
)
OFFLINE_FIXTURE_MARKER = "offline_fixture_mode.marker"


def opt_fmt(value, fmt):
    """Format `value` with `fmt`, or '-' when absent (None)."""
    return "-" if value is None else fmt.format(value)


def mr(values, fmt="{:.0f}"):
    """median [min-max] of `values`."""
    v = [x for x in values if x is not None]
    if not v:
        return "-"
    f = fmt.format
    return f"{f(statistics.median(v))} [{f(min(v))}-{f(max(v))}]"


def tagged(path, tag):
    """The JSON object a log line `TAG {...}` carries (the summaries span one line)."""
    text = path.read_text()
    start = text.index(tag + " {") + len(tag) + 1
    obj, _ = json.JSONDecoder().raw_decode(text[start:])
    return obj


def rows(path, tag):
    """Every JSON object a log carries after `TAG `, one per line."""
    out = []
    for line in path.read_text().splitlines():
        if tag + " " in line:
            obj, _ = json.JSONDecoder().raw_decode(line.split(tag + " ", 1)[1])
            out.append(obj)
    return out


def table(head, body):
    print("| " + " | ".join(head) + " |")
    print("|" + "|".join("---" for _ in head) + "|")
    for r in body:
        print("| " + " | ".join(str(c) for c in r) + " |")
    print()


def _control_cpu_rate(by, variant):
    # CPU a millisecond while serving the offered load alone (the control's window).
    rates = [
        r["window_sched_cpu_ms"] / r["update_ms"]
        for r in by[variant]
        if r["window_sched_cpu_ms"] is not None
    ]
    return statistics.median(rates) if rates else None


def _legacy_rss_short_col(rep, legacy_rss):
    if not legacy_rss or not all("rss_verdict_note" not in r for r in rep):
        return "-"
    verdicts = [
        r["reserve_covers_activation_rss_excess"]
        for r in rep
        if r.get("reserve_covers_activation_rss_excess") is not None
    ]
    return f"{verdicts.count(False)} of {len(verdicts)}" if verdicts else "-"


def item1(d, *, legacy_rss=False):
    live = rows(d / "live_window.log", "LIVE_ROW")
    by = {}
    for r in live:
        by.setdefault(r["variant"], []).append(r)
    # The control each update variant is matched with: the same budget, no update. Each has the
    # same companions as its update, except `base_layered_tight`, whose companions are smaller and
    # which no control matches (compare `activation start RSS`).
    control = {
        "delta_fast_384": "no_update_384",
        "delta_layered_tight": "no_update_tight",
        "base_layered_tight": "no_update_tight",
        "delta_layered_128_companions": "no_update_128_companions",
        "delta_layered_384_companions": "no_update_384_companions",
    }

    print("#### Item 1 - the live window, by variant\n")
    body = []
    for v, rs in by.items():
        net = "-"
        ctrl = _control_cpu_rate(by, control[v]) if v in control else None
        if ctrl is not None:
            net = mr([r["window_sched_cpu_ms"] - ctrl * r["update_ms"] for r in rs
                      if r["window_sched_cpu_ms"] is not None], "{:.1f}")
        body.append([
            f"`{v}`",
            len(rs),
            mr([r["activation_start_rss_kib"] for r in rs]),
            mr([r["peak_rss_kib"] for r in rs]),
            mr([r["delta_rss_kib"] for r in rs]),
            mr([r["update_ms"] for r in rs]),
            mr([r["window_samples"] for r in rs]),
            mr([r["window_p99_us"] for r in rs]),
            mr([r["all_dns_p99_us"] for r in rs]),
            mr([r["sender_lag_p99_us"] for r in rs]),
            mr([r["window_sched_cpu_ms"] for r in rs], "{:.1f}"),
            net,
            mr([r["edge_write_bytes"] for r in rs]),
            sum(1 for r in rs if r["contended_gt_025_cores"]),
        ])
    table(["variant", "n", "activation start RSS KiB", "peak RSS KiB", "RSS over window start KiB", "window ms", "window samples",
           "window p99 us", "whole-run p99 us", "sender lag p99 us", "window CPU ms (sched)",
           "net activation CPU ms", "edge write B", "contended reps"], body)
    print("The window p99 is the sample at rank ceil(0.99 n): the slowest one when n < 100.\n")

    print("#### Item 1 - BATCH_RESERVE against RSS, live window\n")
    body = []
    for v, rs in by.items():
        rep = [r for r in rs if r.get("excess_rss_vs_activation_plan_peak_bytes") is not None]
        if not rep:
            continue
        body.append([
            f"`{v}`", _legacy_rss_short_col(rep, legacy_rss),
            mr([r["batch_reserve_bytes"] for r in rep]),
            mr([r["excess_rss_vs_activation_plan_peak_bytes"] for r in rep]),
        ])
    table(["variant", "reps short of it", RESERVE, "RSS over the plan's peak B"], body)

    heap = tagged(d / "heap_verify.log", "HEAP_VERIFY_SUMMARY")
    print("#### Item 1 - BATCH_RESERVE in process (heap_verify)\n")
    table(["case", RESERVE, "RSS over plan peak B", "covers RSS", "live heap over plan peak B",
           "covers live heap", "batches"], [
        [f"`{c['case']}`", c["batch_reserve_bytes"], c["excess_rss_vs_activation_plan_peak_bytes"],
         opt_fmt(c["reserve_covers_activation_rss_excess"], "{}")
         if legacy_rss and "activation_rss_verdict_note" not in c else "-",
         c["excess_live_heap_vs_activation_plan_peak_bytes"],
         opt_fmt(c["reserve_covers_activation_live_heap_excess"], "{}"), c["batches_count"]]
        for c in heap["cases"]
    ])


def item2(d):
    c = json.loads((d / "compaction_ssd_x86.json").read_text())
    h = c["history"]
    print(f"#### Item 2 - compaction over {h['revisions']} revisions, {h['span_days']:.1f} days\n")
    # The overlay budget is the total the bundles share: 4 MiB over 4 bundles is 1 MiB each.
    table(["mode", "overlay MiB, shared", "bundles", "compactions", "hot rebuilds", "cold rebuilds",
           "split/merge rebuilds", "peak overlay B", "end overlay B"], [
        [s["mode"], s["overlay_budget_mib"], s["bundle_copies"], s["budget_compaction_events"],
         s["budget_rebuilds_hot"], s["budget_rebuilds_cold"],
         s["split_merge_rebuilds_hot"] + s["split_merge_rebuilds_cold"], s["peak_overlay_bytes"],
         s["end_overlay_bytes"]]
        for s in c["simulations"]
    ])
    print("#### Item 2 - writes under churn (one run each)\n")
    table(["run", "codec", "base logical B", "delta logical B", "logical B", "write_bytes", "files",
           "ms"], [
        [r["tag"], r["mode"], r["base_logical_bytes"], r["delta_logical_bytes"],
         r["write_window"]["logical_bytes"], r["write_window"]["proc_io_raw_write_bytes"],
         r["write_window"]["files_written"], f"{r['write_window']['elapsed_ms']:.0f}"]
        for r in c["ssd_writes"]["compacted_churn_runs"]
    ])
    runs = {(r["tag"], r["mode"]): r["write_window"] for r in c["ssd_writes"]["compacted_churn_runs"]}
    whole = runs[("whole_base_by_default_1bundle", "exact_codec2")]
    print("Ratios, logical B / write_bytes:\n")
    for tag in ("16mib_1bundle_unifi_default", "1mib_1bundle", "4mib_4bundle"):
        c2, c1 = runs[(tag, "exact_codec2")], runs[(tag, "legacy_codec1")]
        # The whole-base run is one bundle, so it compares only with the other one-bundle runs.
        vs_whole = (f"whole base every revision over codec 2 "
                    f"{whole['logical_bytes'] / c2['logical_bytes']:.1f}x / "
                    f"{whole['proc_io_raw_write_bytes'] / c2['proc_io_raw_write_bytes']:.1f}x; "
                    if tag.endswith("1bundle") or "_1bundle_" in tag else "")
        print(f"- `{tag}`: {vs_whole}codec 2 over legacy {c2['logical_bytes'] / c1['logical_bytes']:.3f}x / "
              f"{c2['proc_io_raw_write_bytes'] / c1['proc_io_raw_write_bytes']:.3f}x")
    print()
    ir = c["ssd_writes"]["identical_replacement_scale1"]
    print("#### Item 2 - a cold base replaced by an identical one\n")
    body = []
    for codec in ("c1", "c2"):
        runs = [r for r in ir["runs"] if f"_{codec}_" in r["label"]]
        body.append([codec, len(runs), mr([r["logical_bytes"] for r in runs]),
                     mr([r["proc_io_raw_write_bytes"] for r in runs]),
                     mr([r["files_written"] for r in runs]), mr([r["elapsed_ms"] for r in runs], "{:.1f}")])
    table(["codec", "reps", "logical B", "write_bytes", "files", "ms"], body)


def item3(d):
    p = d / "arm_cold_probe.json"
    if not p.exists():
        return
    c = json.loads(p.read_text())
    print("#### Item 3 - cold probe\n")
    body = []
    for lay in c["layouts"]:
        w, o = lay["inpage_decode"], lay["os_cold_probe"]
        body.append([
            f"`{lay['layout']}`", lay["keys"], lay["codec1_pages_bytes"], lay["codec2_pages_bytes"],
            lay["codec1_record_pages"], lay["codec2_record_pages"],
            mr(w["codec1_hit_ns_per_probe"]["samples"]), mr(w["codec2_hit_ns_per_probe"]["samples"]),
            mr(w["codec1_miss_ns_per_probe"]["samples"]), mr(w["codec2_miss_ns_per_probe"]["samples"]),
            mr(o["codec1_hit_wall_us_per_probe_by_round"]["samples"], "{:.1f}"),
            mr(o["codec2_hit_wall_us_per_probe_by_round"]["samples"], "{:.1f}"),
            mr(o["codec1_miss_wall_us_per_probe_by_round"]["samples"], "{:.1f}"),
            mr(o["codec2_miss_wall_us_per_probe_by_round"]["samples"], "{:.1f}"),
            f"{o['rounds']} x {o['hits_per_round']}/{o['misses_per_round']}",
            f"{lay['miss_filtered_by_bf8_no_disk_read']}/{lay['miss_queries_inpage']}",
        ])
    table(["layout", "keys", "legacy pages B", "front-coded pages B", "legacy pages", "front-coded pages",
           "warm hit ns, legacy", "warm hit ns, front-coded", "warm miss ns, legacy",
           "warm miss ns, front-coded", "cold hit us, legacy", "cold hit us, front-coded",
           "cold miss us, legacy", "cold miss us, front-coded", "rounds x hits/misses",
           "misses the filter kept off disk"], body)
    for lay in c["layouts"]:
        o = lay["os_cold_probe"]
        for k in sorted(o):
            if k.endswith("_all_probes") and isinstance(o[k], dict):
                a = o[k]
                print(f"- `{lay['layout']}` {k}: p50 {a.get('p50_us')} us, p99 {a.get('p99_us')} us, n {a.get('n')}")
    # The cold rounds' CPU came from /proc/self/stat ticks; count the medians that read zero.
    cpu = [statistics.median(lay["os_cold_probe"][k]["samples"]) for lay in c["layouts"]
           for k in COLD_PROBE_CPU_SERIES]
    clock = c.get("cpu_clock", "tick-based")
    print(f"- cold-round CPU medians ({clock}) that read zero: {sum(1 for x in cpu if x == 0)} of {len(cpu)}")
    print()


def item4(d):
    c = json.loads((d / "ip_deltas.json").read_text())
    print(f"#### Item 4 - IP range deltas ({c['rounds']} rounds)\n")
    body = []
    for case in c["cases"]:
        x = {r["encoding"]: r for r in case["decoders"]}
        j, b, u = x["json_production_listed"], x["binary_production_listed"], x["json_unlisted"]
        body.append([
            f"`{case['case']}`", case["total_ops"], case["shards"],
            f"{case['json_wire_bytes']} / {case['binary_wire_bytes']} ({case['wire_ratio_bin_vs_json']:.2f}x)",
            f"{u['peak_live_bytes']} / {j['peak_live_bytes']} / {b['peak_live_bytes']}",
            f"{j['allocations']} / {b['allocations']}",
            mr(j["decode_ms"]["samples"], "{:.3f}"), mr(b["decode_ms"]["samples"], "{:.3f}"),
            f"{j['decode_ms']['median'] / b['decode_ms']['median']:.1f}x",
        ])
    table(["case", "ops", "shards", "wire B, JSON / binary", "peak live B, unlisted / JSON / binary",
           "allocations, JSON / binary", "decode ms, JSON", "decode ms, binary", "speed-up"], body)


def item5(d):
    c = json.loads((d / RICH).read_text())
    print(f"#### Item 5 - rich rules ({c['rounds']} rounds)\n")
    table(["fixture", "rich rules", "rich.json B", "charged B", "charged / json", "parse wall ms",
           "peak live alloc B", "allocations"], [
        [f"`{r['fixture']}`", r["compiled_rich_rules"], r["rich_json_bytes"], r["charged_bytes"],
         f"{r['charged_to_json_ratio']:.2f}x", mr(r["parse_wall_ms"]["samples"], "{:.2f}"),
         r["peak_live_alloc_bytes"], r["total_allocations"]]
        for r in c["rich_rules"]
    ])
    found = tagged(d / "rich_activation_cpu.log", "RICH_ACTIVATION_SUMMARY")["results"]
    # The share's numerator parses and drops the segment, timed in a loop apart from the
    # activation; its denominator is a standalone activation of that bundle alone.
    print("#### Item 5 - parse CPU as a share of an activation's\n")
    table(["fixture", "update", "rich rules", "rich.json B", "charged B", "charged / json",
           "parse + drop sched CPU ms", "parse + drop wall ms", "activation sched CPU ms",
           "parse % of activation sched CPU", "parse % of activation wall"], [
        [f"`{r['fixture']}`", r["update_kind"], r["rich_rules"], r["rich_json_bytes"],
         r["rich_charged_bytes"], f"{r['charged_to_json_ratio']:.2f}x",
         opt_fmt(r.get("standalone_parse_sched_cpu_ms_median"), "{:.3f}"),
         opt_fmt(r["standalone_parse_wall_ms_median"], "{:.3f}"),
         opt_fmt(r.get("activation_sched_cpu_ms_median"), "{:.2f}"),
         opt_fmt(r.get("parse_pct_of_activation_sched_cpu"), "{:.3f}"),
         opt_fmt(r["parse_pct_of_activation_wall"], "{:.3f}")]
        for r in found
    ])


def item6(d):
    c = json.loads((d / RICH).read_text())
    print("#### Item 6 - overrides.bin and the layer\n")
    table(["bundle", "compiled keys", "overrides.bin B", "layer RAM B", "override keys",
           "pattern cost B"], [
        [f"`{o['bundle']}`", o["compiled_keys"], o["overrides"]["blob_bytes"],
         o["overrides"]["loaded_memory_usage"], o["overrides"]["override_keys"],
         o["overrides"]["pattern_cost"]]
        for o in c["overrides"]
    ])
    s = tagged(d / "overrides_revert.log", "OVERRIDES_REVERT_SUMMARY")
    print("#### Item 6 - batches and the revert\n")
    table(["case", "mode", "budget MiB", "plan start B", RESERVE, "batches", "max batch peak B",
           "max batch peak over plan start B", "max revert peak B", "layer RAM B", "reverting ms",
           "attempt + revert wall ms", "store cache"], [
        [f"`{c['case']}`", c["mode"], c["budget_mib"], c["plan_start_bytes"], c["plan_reserve_bytes"],
         c["batches_count"], c["max_planned_batch_peak_bytes"],
         c["max_planned_batch_peak_bytes"] - c["plan_start_bytes"], c["max_planned_revert_peak_bytes"],
         c["layer_ram_bytes"], mr(c["status_reverting_ms"]), mr(c["attempt_plus_revert_wall_ms"]),
         c["store_cache_state"]]
        for c in s["cases"]
    ])
    rv = tagged(d / "revert_verify.log", "REVERT_VERIFY_SUMMARY")
    print("#### Item 6 - the revert, verified in process\n")
    # Its own run, padded separately: its plan can differ from the table above's.
    table(["case", "mode", "plan start B", "planned batches", "batches published",
           "revert batches published", "old blobs fetched", "reverting ms"], [
        [f"`{c['case']}`", c["mode"], c["plan_start_bytes"], planned(c["planned_batches"]),
         c["forward_batches_published"], c["revert_batches_published"],
         c["unconditional_old_object_fetches"], c["reverting_ms"]]
        for c in rv["cases"]
    ])


def planned(p):
    """A plan's batch count, whether the log wrote the count or the batches."""
    return len(p) if isinstance(p, list) else p


def item7(d):
    s = tagged(d / "activations_counts.log", "ACTIVATIONS_COUNTS_SUMMARY")
    print("#### Item 7 - status.activations\n")
    for boot in ("routine_boot", "injected_fault_boot"):
        print(f"- `{boot}`: {json.dumps(s[boot]['activations'], sort_keys=True)}")
    print()


RESULTS = Path(__file__).resolve().parent / "results"
MACHINE = "machine.txt"
RICH = "rich_and_overrides.json"
# The files a complete hosted run writes; an aarch64 run writes the cold probe's too.
REQUIRED = (
    MACHINE, "live_window.log", "heap_verify.log", "compaction_ssd_x86.json",
    "ip_deltas.json", RICH, "rich_activation_cpu.log",
    "overrides_revert.log", "revert_verify.log", "activations_counts.log",
)


def missing(d):
    """The files a complete run would have written that `d` lacks."""
    need = list(REQUIRED)
    if "aarch64" in (d / MACHINE).read_text():
        need.append("arm_cold_probe.json")
    return [f for f in need if not (d / f).exists()]


def main():
    args = sys.argv[1:]
    write = "--write" in args
    wanted = {a for a in args if a != "--write"}
    text = io.StringIO()
    with contextlib.redirect_stdout(text):
        render(wanted)
    if not write:
        sys.stdout.write(text.getvalue())
        return
    # A temporary file of this invocation's own: a random name beside the report, created
    # exclusively with the usual permissions, renamed over it, and removed on failure only if this
    # invocation created it.
    tmp = RESULTS / f"summary.md.{secrets.token_hex(8)}.part"
    created = False
    try:
        with open(tmp, "x") as f:
            created = True
            f.write(text.getvalue())
        os.replace(tmp, RESULTS / "summary.md")
    except BaseException:
        if created:
            tmp.unlink(missing_ok=True)
        raise


GATEWAY = "a probe-only gateway run, which this doesn't summarise"
OFFLINE_FIXTURE = "an offline fixture test run, which this doesn't summarise"


def incomplete(d):
    """Why `d` isn't a complete campaign run, or None when it is. A complete run's directory
    (from run_campaign.sh or run_unifi_arm.sh) holds machine.txt once it's complete (published
    last); an archived probe-only gateway run (2026-12-06-unifi) holds machine_arm.txt instead.
    Offline fixture test runs carry `offline_fixture_mode.marker` and are never summarised."""
    if (d / OFFLINE_FIXTURE_MARKER).exists():
        return OFFLINE_FIXTURE
    if (d / MACHINE).exists():
        lacks = missing(d)
        return f"incomplete, no {', '.join(lacks)}" if lacks else None
    if (d / "machine_arm.txt").exists():
        return GATEWAY
    return f"no {MACHINE}: the run is still going or stopped part way"


def select(wanted):
    """The complete hosted runs to summarise: those named in `wanted`, or every one. A named run
    that isn't one is an error, since leaving it out would print a summary without the evidence
    asked for; otherwise an incomplete run is named on stderr and left out, and a gateway run
    left out quietly."""
    dirs = sorted(p for p in RESULTS.iterdir() if p.is_dir() and (not wanted or p.name in wanted))
    absent = wanted - {p.name for p in dirs}
    if absent:
        sys.exit(f"no run directory under {RESULTS.name}/ named: {', '.join(sorted(absent))}")
    runs = []
    for d in dirs:
        why = incomplete(d)
        if why is None:
            runs.append(d)
        elif d.name in wanted:
            sys.exit(f"{d.name}: {why}")
        elif why != GATEWAY:
            print(f"skipping {d.name}: {why}", file=sys.stderr)
    return runs


def render(wanted):
    runs = select(wanted)
    print("<!-- Generated by tools/plan153/summarise.py from the files beside it; "
          "do not edit by hand. -->\n")
    print("# The campaign's figures, from the raw output\n")
    for d in runs:
        print(f"## {d.name}\n")
        print("```\n" + (d / MACHINE).read_text().strip() + "\n```\n")
        # Only the original published tables retain their historical sampled RSS verdicts.
        item1(d, legacy_rss=d.name in {"2026-12-05-x86", "2026-12-05-arm64"})
        for f in (item2, item3, item4, item5, item6, item7):
            f(d)


if __name__ == "__main__":
    main()
