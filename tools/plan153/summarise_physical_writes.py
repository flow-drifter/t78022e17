"""Summarise run_physical_writes.sh results (#118) as Markdown.

Usage: summarise_physical_writes.py <results_dir>

Reads every `<config>-r<repeat>.json` the runner wrote. Device bytes are the loop device's
sectors written from before the run until its filesystem was unmounted, so journal commits and
checkpoints are in them. "After the first revision" leaves out the first download of the bundle,
which every configuration pays once.
"""

import glob
import json
import os
import statistics
import sys

MB = 1e6


def load(results_dir):
    runs = {}
    for path in sorted(glob.glob(os.path.join(results_dir, "*-r*.json"))):
        d = json.load(open(path))
        if d.get("measurement") != "physical_writes":
            continue
        runs.setdefault(d["name"], []).append(d)
    return runs


def med(values):
    return statistics.median(values) if values else None


def fmt_range(values, scale=MB, digits=1):
    values = [v for v in values if v is not None]
    if not values:
        return "-"
    m = med(values) / scale
    if len(values) == 1 or min(values) == max(values):
        return f"{m:,.{digits}f}"
    return f"{m:,.{digits}f} [{min(values) / scale:,.{digits}f}–{max(values) / scale:,.{digits}f}]"


def steady(d):
    first = d.get("dev_write_bytes_first_revision")
    return None if first is None else d["dev_write_bytes_total"] - first


def rebuilds(part):
    r = {k: v for k, v in part["rebuilds"].items() if k != "first"}
    return ", ".join(f"{k} {v}" for k, v in sorted(r.items())) or "0"


def header(runs, idle):
    h = next(iter(runs.values()))[0]["history"]
    out = [
        "# #118 physical writes, journal included\n",
        f"{h['revisions']} HaGeZi Ultimate revisions over {h['span_days']:.1f} days "
        f"(`{h['first_sha'][:8]}`..`{h['last_sha'][:8]}`), one bundle, a fresh ext4 image a run. "
        "MB are 10^6 bytes; device figures are median [min–max] over the repeats.\n",
    ]
    if idle:
        idle_kb = fmt_range([d["dev_write_bytes_total"] for d in idle], 1e3)
        out.append(f"Idle control (mount, 30 s, unmount): {idle_kb} kB.\n")
    return out


def every_configuration(runs):
    out = [
        "## Every configuration\n",
        "| configuration | logical MB | files written | files deleted | head MB | device MB | "
        "device MB, first revision | device MB after it | device / logical | budget compactions | "
        "cold rebuilds | hot rebuilds | peak overlay MB |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|---:|",
    ]
    for name, ds in runs.items():
        d0 = ds[0]
        ratio = med([d["dev_write_bytes_total"] / d["logical_total_bytes"] for d in ds])
        out.append(
            f"| {name} | {d0['logical_total_bytes'] / MB:,.1f} | {d0['files_written']:,} | "
            f"{d0['files_deleted']:,} | {d0['logical'].get('head', {}).get('bytes', 0) / MB:,.1f} | "
            f"{fmt_range([d['dev_write_bytes_total'] for d in ds])} | "
            f"{fmt_range([d['dev_write_bytes_first_revision'] for d in ds])} | "
            f"{fmt_range([steady(d) for d in ds])} | {ratio:.2f} | {d0['budget_events']} | "
            f"{rebuilds(d0['cold'])} | {rebuilds(d0['hot'])} | {d0['peak_overlay_bytes'] / MB:,.1f} |"
        )
    out.append("")
    return out


def dev_after(runs, name):
    return med([steady(d) for d in runs[name]]) if name in runs else None


def compare(runs, title, rows, base_label, other_label):
    out = [
        f"## {title}\n",
        "Device MB after the first revision.\n",
        f"| | {base_label} | {other_label} | ratio |",
        "|---|---:|---:|---:|",
    ]
    for label, a, b in rows:
        x, y = dev_after(runs, a), dev_after(runs, b)
        if x is not None and y is not None:
            out.append(f"| {label} | {x / MB:,.1f} | {y / MB:,.1f} | {y / x:.2f}× |")
    out.append("")
    return out


def fixed_cell(runs, base, name):
    v = dev_after(runs, name)
    return "-" if v is None or not base else f"{v / MB:,.1f} ({v / base:.2f}×)"


def fixed_partitions(runs):
    out = [
        "## Fixed partitions against split/merge (1M keys a shard)\n",
        "Device MB after the first revision; the ratio is to split/merge.\n",
        "| tier, budget | split/merge | 16 fixed | 64 fixed |",
        "|---|---:|---:|---:|",
    ]
    for tier, suffix in [("cold", "-exact-front"), ("hot", "-exact")]:
        for budget in (16, 4):
            base = dev_after(runs, f"{tier}-split-{budget}{suffix}")
            if base is None:
                continue
            cells = [fixed_cell(runs, base, f"{tier}-fixed{n}-{budget}{suffix}") for n in (16, 64)]
            out.append(f"| {tier}, {budget} MiB | {base / MB:,.1f} | {cells[0]} | {cells[1]} |")
    out.append("")
    return out


def main():
    runs = load(sys.argv[1])
    idle = runs.pop("idle", [])
    out = header(runs, idle) + every_configuration(runs)
    out += compare(
        runs,
        "Front-coded against legacy pages (cold tier)",
        [
            ("16 MiB", "cold-split-16-exact-front", "cold-split-16-exact-legacy"),
            ("4 MiB", "cold-split-4-exact-front", "cold-split-4-exact-legacy"),
        ],
        "front-coded",
        "legacy",
    )
    out += compare(
        runs,
        "Exact against slot-only overlays at 4 MiB a bundle",
        [
            ("cold tier", "cold-split-4-exact-front", "cold-split-4-slot-front"),
            ("hot tier", "hot-split-4-exact", "hot-split-4-slot"),
        ],
        "exact",
        "slot-only",
    )
    out += fixed_partitions(runs)
    print("\n".join(out))


if __name__ == "__main__":
    main()
