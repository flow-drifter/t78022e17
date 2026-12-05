#!/usr/bin/env python3
"""The cross-workload summary tables of the decision record, from the result files.

    summary.py RESULTS_DIR > RESULTS_DIR/summary.md

One row per layout, one column per workload; every cell is the median of the workload's repeats
(the per-workload files written by `storage-bench compare` show the ranges).

A run stopped after the first build (`storage-bench run --stop-after settle`) lives under
RESULTS_DIR/first-build-only/<workload>/ and fills its layout's cell of that workload where no
complete run exists: marked †, only in the tables its phases can answer, and only after its
entries and first-build heads were checked against a complete run of the workload.
"""

import json
import statistics
import sys
from pathlib import Path

LAYOUTS = ["sql-current", "sql-compact", "sql-gen", "snapshots", "segments", "segments-z", "core"]
WORKLOADS = ["hagezi", "scale-10", "scale-50", "scale-150"]
STORE = ["db", "wal", "feed_files", "bundle_files"]
MIB = 1024 * 1024


def load(res):
    out = {}
    for w in WORKLOADS:
        for l in LAYOUTS:
            runs = [json.loads(p.read_text()) for p in sorted((res / w).glob(f"{l}-[0-9]*.json"))]
            if runs:
                out[(w, l)] = runs
    # Runs stopped after the first build, where there is no complete run.
    for w in WORKLOADS:
        full = next((out[(w, l)][0] for l in LAYOUTS if (w, l) in out), None)
        for l in LAYOUTS:
            if (w, l) in out:
                continue
            runs = [
                json.loads(p.read_text())
                for p in sorted((res / "first-build-only" / w).glob(f"{l}-[0-9]*.json"))
            ]
            if not runs:
                continue
            if full is None:
                sys.exit(f"{w}: a first-build-only run of {l} and no complete run to check it against")
            for r in runs:
                check_partial(r, full)
            out[(w, l)] = runs
    return out


def is_partial(run):
    return "feeds_final" not in run["extra"]


def check_partial(part, full):
    """The run stopped after the first build did the same work as a complete run up to there."""

    def digests(r):
        return {
            k: [v["open"], v["entries"], v["content"], v["raw"]]
            for k, v in r["extra"]["feeds_after_import"].items()
        }

    def first_builds(r):
        return [
            [b["bundle"], b["out"]["head_id"], b["out"]["keys"], b["out"]["changed"]]
            for b in r["builds"]
            if b["phase"] == "build-fresh"
        ]

    def ingests(r, n=None):
        items = r["ingests"][:n] if n is not None else r["ingests"]
        return [{k: v for k, v in i.items() if k != "elapsed_ms"} for i in items]

    what = f"{part['layout']} on {part['workload']} (first build only) against {full['layout']}"
    if digests(part) != digests(full):
        sys.exit(f"{what}: entry digests after the import differ")
    if ingests(part) != ingests(full, len(part["ingests"])):
        sys.exit(f"{what}: per-run counts of the import differ")
    if first_builds(part) != first_builds(full):
        sys.exit(f"{what}: first-build head ids or key counts differ")
    for bundle, heads in part["heads"].items():
        if heads != full["heads"][bundle][: len(heads)]:
            sys.exit(f"{what}: heads of {bundle} differ")


def phase(run, name):
    return next((p for p in run["phases"] if p["name"] == name), None)


def med(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def fmt(v, digits=1):
    if v is None:
        return "–"
    if digits == 0:
        return f"{v:,.0f}".replace(",", " ")
    return f"{v:,.{digits}f}".replace(",", " ")


def table(title, note, data, cell):
    workloads = [w for w in WORKLOADS if any((w, l) in data for l in LAYOUTS)]
    print(f"### {title}\n")
    if note:
        print(f"{note}\n")
    print("| layout | " + " | ".join(f"`{w}`" for w in workloads) + " |")
    print("|---|" + "---|" * len(workloads))
    for l in LAYOUTS:
        if not any((w, l) in data for w in workloads):
            continue
        cells = []
        for w in workloads:
            runs = data.get((w, l))
            text = cell(runs) if runs else "–"
            if set(text) <= set("– /"):
                text = "–"
            if runs and is_partial(runs[0]) and "–" not in text:
                text += " †"
            cells.append(text)
        print(f"| `{l}` | " + " | ".join(cells) + " |")
    print()


def comp(p, field, parts):
    return sum(p[field].get(k, 0) for k in parts)


def main():
    res = Path(sys.argv[1])
    data = load(res)
    if not data:
        sys.exit("no results")

    print("# Summary across workloads\n")
    print("Medians of each workload's repeats. Runs per cell:\n")
    workloads = [w for w in WORKLOADS if any((w, l) in data for l in LAYOUTS)]
    print("| layout | " + " | ".join(f"`{w}`" for w in workloads) + " |")
    print("|---|" + "---|" * len(workloads))
    partial = [(w, l) for (w, l), runs in data.items() if is_partial(runs[0])]
    for l in LAYOUTS:
        if not any((w, l) in data for w in workloads):
            continue
        counts = [str(len(data.get((w, l), []))) + (" †" if (w, l) in partial else "") for w in workloads]
        print(f"| `{l}` | " + " | ".join(counts) + " |")
    print()
    if partial:
        names = ", ".join(f"`{l}` on `{w}`" for w, l in partial)
        print(
            f"† {names}: the import and the first build only (`first-build-only/`). Cells marked † cover those "
            "phases; cells that need a later phase are empty. The run's entry digests after the import, its "
            "per-run counts and the head ids and key counts of its first builds are the same as the complete "
            "runs' of the workload.\n"
        )
    print("| workload | feeds | entries after the import | sources (MiB) |")
    print("|---|---|---|---|")
    for w in workloads:
        r = next(data[(w, l)][0] for l in LAYOUTS if (w, l) in data)
        imp = phase(r, "import")["detail"]
        print(f"| `{w}` | {imp['feeds']} | {fmt(imp['added'], 0)} | {fmt(r['source_bytes'] / MIB)} |")
    print()

    def store_cell(runs):
        v = med(comp(phase(r, "settle"), "disk_after", STORE) / MIB for r in runs)
        x = v / (runs[0]["source_bytes"] / MIB)
        return f"{fmt(v)} ({x:.2f}×)"

    table(
        "Store after the import and first build (MiB, and × the sources)",
        "The layout's own data: database and log, or segment and key-set files. Kept sources, "
        "published artifacts and leftover scratch are separate (next table).",
        data,
        store_cell,
    )

    def rest_cell(runs):
        p = [phase(r, "settle") for r in runs]
        s = med(comp(x, "disk_after", ["sources"]) / MIB for x in p)
        sc = med(comp(x, "disk_after", ["scratch"]) / MIB for x in p)
        a = med(comp(x, "disk_after", ["artifacts"]) / MIB for x in p)
        return f"{fmt(s)} / {fmt(sc)} / {fmt(a)}"

    table(
        "Kept sources / scratch left behind / published artifacts at the same point (MiB)",
        "The prototype layouts keep the newest applied download per feed (gzip in `segments-z`). The `core` row "
        "measures retained gzip files. Core keeps the head and newest downloads, held runs, and up to two earlier "
        "downloads per feed that fall within 72 hours or are recorded by a retained bundle version.",
        data,
        rest_cell,
    )

    def bytes_per_entry(runs):
        r = runs[0]
        entries = phase(r, "import")["detail"]["added"]
        p = phase(r, "import")
        feed = comp(p, "disk_after", ["db", "wal", "feed_files"])
        return fmt(feed / entries, 0)

    table(
        "Bytes per entry after the import, before any build",
        "Database and log, or segment files, over the entries imported.",
        data,
        bytes_per_entry,
    )

    def peak_cell(runs):
        if is_partial(runs[0]):
            return "–"
        return fmt(med(max(p["disk_peak_total"] for p in r["phases"]) / MIB for r in runs), 0)

    table(
        "Largest disk use at any moment of the run (MiB)",
        "Everything under the store directory, published artifacts and scratch included.",
        data,
        peak_cell,
    )

    def written_cell(runs):
        if is_partial(runs[0]):
            return "–"
        return fmt(med(sum(p["written_bytes"] for p in r["phases"]) / MIB for r in runs), 0)

    table(
        "Bytes written to storage over the whole run (MiB)",
        "The SQL layouts' figures are upper bounds: `sql-compact` and `sql-gen` insert rows in file order, "
        "50 000 per commit (`chunk-500k.md` has the same run with 500 000), and the replica of the current "
        "schema follows core's step sizes under a bounded log.",
        data,
        written_cell,
    )

    def end_cell(runs):
        if is_partial(runs[0]):
            return "–"
        p = [phase(r, "maintain") for r in runs]
        store = med(comp(x, "disk_after", STORE) / MIB for x in p)
        total = med(x["disk_after_total"] / MIB for x in p)
        return f"{fmt(store)} / {fmt(total)}"

    table(
        "At the end of the run: store / everything (MiB)",
        "After three revisions, six builds, retention to two versions and maintenance. Everything adds the kept "
        "sources, the published artifacts of the retained versions and whatever scratch is left.",
        data,
        end_cell,
    )

    def headroom(prefixes):
        def cell(runs):
            if is_partial(runs[0]):
                return "–"
            vals = []
            for r in runs:
                worst = 0
                for before, p in zip(r["phases"], r["phases"][1:]):
                    if p["name"].startswith(prefixes):
                        worst = max(worst, p["disk_peak_total"] - before["disk_after_total"])
                vals.append(worst / MIB)
            return fmt(med(vals), 0)

        return cell

    table(
        "Extra disk while the three updates run (MiB)",
        "The largest sampled total during an update phase, over the total before that phase: every feed of the "
        "workload is updated in turn, so this is the transient of the largest feed plus what the phase added.",
        data,
        headroom(("update-",)),
    )
    table(
        "Extra disk while the full rebuild runs (MiB)",
        "",
        data,
        headroom(("build-full",)),
    )

    def of(names, field, div, digits=1, how=sum):
        def cell(runs):
            vals = []
            for r in runs:
                ps = [p for p in r["phases"] if any(p["name"] == n or (n.endswith("-") and p["name"].startswith(n)) for n in names)]
                if ps:
                    vals.append(how(p[field] for p in ps) / div)
            return fmt(med(vals), digits)

        return cell

    for title, names in [
        ("Import", ["import"]),
        ("First build", ["build-fresh"]),
        ("Small update: ingest of revision 1", ["update-1"]),
        ("Incremental build after it", ["build-1"]),
        ("Large churn: ingest of revision 2", ["update-2"]),
        ("Incremental build after the large churn", ["build-2"]),
        ("Full rebuild of the first bundle", ["build-full"]),
    ]:
        def both(runs, names=names):
            if not any(phase(r, names[0]) for r in runs):
                return "–"
            return f"{of(names, 'elapsed_ms', 1000)(runs)} s / {of(names, 'written_bytes', MIB, 0)(runs)} MiB"

        table(f"{title}: elapsed / written", "", data, both)

    def total_time(runs):
        if is_partial(runs[0]):
            return "–"
        return fmt(med(r["extra"]["total_ms"] / 1000 for r in runs), 0)

    table("Whole run, queries included (s)", "", data, total_time)

    def total_range(runs):
        if is_partial(runs[0]):
            return "–"
        t = [r["extra"]["total_ms"] / 1000 for r in runs]
        if len(t) < 2:
            return "one run"
        return f"{fmt(min(t), 0)}–{fmt(max(t), 0)}"

    table(
        "Noise: the whole run's fastest and slowest repeat (s)",
        "The machine was shared with other builds; the spread of the repeats is the error bar of every time in "
        "this file.",
        data,
        total_range,
    )

    def rss(runs):
        def of_kind(r, prefixes):
            return max(p["peak_rss_bytes"] for p in r["phases"] if p["name"].startswith(prefixes)) / MIB

        feeds = med(of_kind(r, ("import", "update-")) for r in runs)
        builds = med(of_kind(r, ("build-",)) for r in runs)
        return f"{fmt(feeds, 0)} / {fmt(builds, 0)}"

    table(
        "Peak resident memory: feed runs / builds (MiB)",
        "The process's high-water mark, reset before every phase. The builds include the special-rule compile "
        "and the shard writer of `picket-bundle`, which are the same code in every layout: at 150 feeds that "
        "compile, of 345 000 address rules held in memory, is what every layout's builds peak at. A feed run's "
        "figure includes heap the allocator kept from the build before it.",
        data,
        rss,
    )

    def txn(runs):
        t = med(max(p["txn"]["max_us"] for p in r["phases"]) / 1000 for r in runs)
        p99 = med(max(p["probe"]["p99_us"] for p in r["phases"]) / 1000 for r in runs)
        worst = med(max(p["probe"]["max_us"] for p in r["phases"]) / 1000 for r in runs)
        return f"{fmt(t, 0)} / {fmt(p99, 0)} / {fmt(worst, 0)}"

    table(
        "Longest write transaction / second writer's p99 / its worst commit (ms), largest of any phase",
        "On the layout's durable database: `core.db` for the SQL layouts, the control store for the file layouts. "
        "These are the matrix runs; side runs of `segments-z` that shared the machine with other runs of the "
        "benchmark saw worst commits of 1.0 to 2.5 s on the control store, for a reason not established.",
        data,
        txn,
    )

    def lat(key, stat="p50_us", digits=2):
        def cell(runs):
            if is_partial(runs[0]):
                return "–"
            return fmt(med(r["extra"]["latency"][key][stat] / 1000 for r in runs), digits)

        return cell

    def explain(runs):
        return f"{lat('explain_name_head_again')(runs)} / {lat('explain_name_head_again', 'p99_us')(runs)}"

    table(
        "Explain a name at the newest version: median / p99 (ms)",
        "All reads are warm (the files had just been written) and run over at most four segments per feed: "
        "three revisions, no merge.",
        data,
        explain,
    )

    def explain_hist(runs):
        return f"{lat('explain_name_history_again')(runs)} / {lat('explain_name_history_again', 'p99_us')(runs)}"

    table("Explain a name at the first version: median / p99 (ms)", "", data, explain_hist)

    def explain_ip(runs):
        return f"{lat('explain_ip_head_again')(runs)} / {lat('explain_ip_head_again', 'p99_us')(runs)}"

    table(
        "Explain an address: median / p99 (ms)",
        "`hagezi` has no address rules: its figure is one query for an address in no feed. The other workloads "
        "ask 14, 66 and 82 queries.",
        data,
        explain_ip,
    )
    table(
        "Browse a page of 100 entries: median / slowest (ms)",
        "Thirty pages: ten each of the largest, a middle and the smallest feed.",
        data,
        lambda runs: f"{lat('browse_page')(runs)} / {lat('browse_page', 'max_us')(runs)}",
    )
    table(
        "Search: slowest of nine (ms)",
        "Three terms in three feeds; the slowest is a term the largest feed does not contain.",
        data,
        lat("search", "max_us", 0),
    )
    table("Export the largest feed (ms)", "", data, lat("export", "max_us", 0))

    crash = sorted((res / "crash").glob("*.json")) if (res / "crash").is_dir() else []
    if crash:
        print("### Interruption\n")
        print(
            "Per layout and workload, over the four abort points: was unfinished work invisible to a reader "
            "before recovery, was the last published state restored, and the longest recovery. The abort is "
            "`abort()`: the page cache survives it, so the order of sync and rename is not tested, and no abort "
            "point lies in a fold, a merge, retention or a deletion.\n"
        )
        print("| layout | workload | unfinished work invisible | restored | longest recovery (ms) |")
        print("|---|---|---|---|---|")
        rows = []
        for p in crash:
            c = json.loads(p.read_text())
            pts = [x for x in c["crash_points"] if "aborted" in x]
            inv = sum(1 for x in pts if x["reads_before_recovery_same"])
            ok = sum(1 for x in pts if x["state_restored"] and x["aborted"])
            rows.append((LAYOUTS.index(c["layout"]), WORKLOADS.index(c["workload"]), c, pts, inv, ok))
        for _, _, c, pts, inv, ok in sorted(rows, key=lambda r: (r[1], r[0])):
            ms = max(x["recover_ms"] for x in pts)
            print(f"| `{c['layout']}` | `{c['workload']}` | {inv} of {len(pts)} | {ok} of {len(pts)} | {ms} |")
        print()

    registry(res, data)
    large(res)


def registry(res, data):
    """`segments-z` as in the matrix and with core's registry modelled, run back to back."""
    pairs = []
    for w in WORKLOADS:
        files = [res / "registry" / w / f"segments-z-{kind}-1.json" for kind in ("control", "registry")]
        if not all(f.is_file() for f in files):
            continue
        control, modelled = (json.loads(f.read_text()) for f in files)
        ref = data.get((w, "segments-z"), [control])[0]
        for r in (control, modelled):
            same = (
                r["heads"] == ref["heads"]
                and r["extra"]["queries"]["answers_blake3"] == ref["extra"]["queries"]["answers_blake3"]
                and r["extra"]["feeds_after_retention"] == ref["extra"]["feeds_after_retention"]
            )
            if not same:
                sys.exit(f"registry runs on {w}: heads, entries or query answers differ from the matrix's")
        pairs.append((w, control, modelled))
    if not pairs:
        return
    print("### Reads with core's registry modelled\n")
    print(
        "`segments-z` twice, back to back: as in the matrix, where every explanation asks the control store for "
        "the version and for each member feed's segment list and reads one filter block per segment from its "
        "file; and with `BENCH_REGISTRY=1`, where versions, opened segment lists and key filters are held in "
        "memory, as core's registry of open segments holds them. Both give the heads, entries and query answers "
        "of the matrix's runs. Median / p99 in ms (browse: median / slowest).\n"
    )
    print("| workload | read | as in the matrix | registry modelled |")
    print("|---|---|---|---|")
    reads = [
        ("explain a name, newest version", "explain_name_head_again", "p99_us"),
        ("explain a name, first version", "explain_name_history_again", "p99_us"),
        ("explain an address", "explain_ip_head_again", "p99_us"),
        ("browse a page", "browse_page", "max_us"),
    ]
    for w, control, modelled in pairs:
        for title, key, high in reads:
            cells = []
            for r in (control, modelled):
                lat = r["extra"]["latency"][key]
                cells.append(f"{fmt(lat['p50_us'] / 1000, 2)} / {fmt(lat[high] / 1000, 2)}")
            print(f"| `{w}` | {title} | {cells[0]} | {cells[1]} |")
    print()
    print("| workload | key filters held in memory (MiB) | open segments | peak resident memory, feed runs / builds (MiB): matrix code, registry |")
    print("|---|---|---|---|")
    for w, control, modelled in pairs:
        st = modelled["stats"]

        def rss(r):
            feeds = max(p["peak_rss_bytes"] for p in r["phases"] if p["name"].startswith(("import", "update-")))
            builds = max(p["peak_rss_bytes"] for p in r["phases"] if p["name"].startswith("build-"))
            return f"{fmt(feeds / MIB, 0)} / {fmt(builds / MIB, 0)}"

        print(
            f"| `{w}` | {fmt(st['filters_in_memory_bytes'] / MIB)} | {st['open_segments']} | "
            f"{rss(control)}, {rss(modelled)} |"
        )
    print()


def large(res):
    """The one-large-feed experiment: `segments-z` as in the matrix, and with compressed sort runs."""
    runs = []
    for d, label in [("large-feed", "sort runs as in the matrix"), ("large-feed-packed", "sort runs compressed")]:
        f = res / d / "segments-z-1.json"
        if f.is_file():
            runs.append((label, json.loads(f.read_text())))
    if not runs:
        return
    r = runs[0][1]
    imp = phase(r, "import")["detail"]
    print("### One large feed\n")
    print(
        f"`segments-z` on {imp['feeds']} feeds of {fmt(imp['added'], 0)} entries, the largest of 10 000 000 "
        f"lines ({fmt(r['source_bytes'] / MIB)} MiB of sources): five times the largest feed of the matrix. Per "
        "phase: elapsed / written / peak resident memory / extra disk over the state before the phase. Both "
        "runs shared the machine with SQL runs of the matrix (load average at the start: "
        + " and ".join(run["extra"]["loadavg_at_start"].split()[0] for _, run in runs)
        + "), so their times are not a comparison of the two; memory, disk and written bytes are.\n"
    )
    print("| phase | " + " | ".join(label for label, _ in runs) + " |")
    print("|---|" + "---|" * len(runs))
    names = [
        ("import", "import"),
        ("build-fresh", "first build (four bundles)"),
        ("update-1", "update, 0.5 % replaced"),
        ("build-1", "incremental build after it"),
        ("update-2", "update, 10 % of the large feed replaced"),
        ("build-2", "incremental build after it"),
        ("build-full", "full rebuild of the first bundle"),
    ]
    for name, title in names:
        cells = []
        for _, run in runs:
            ph = run["phases"]
            i = next(i for i, x in enumerate(ph) if x["name"] == name)
            before = ph[i - 1]["disk_after_total"] if i else 0
            x = ph[i]
            cells.append(
                f"{fmt(x['elapsed_ms'] / 1000)} s / {fmt(x['written_bytes'] / MIB, 0)} MiB / "
                f"{fmt(x['peak_rss_bytes'] / MIB, 0)} MiB / {fmt((x['disk_peak_total'] - before) / MIB, 0)} MiB"
            )
        print(f"| {title} | " + " | ".join(cells) + " |")
    print()
    print("| at the end of the import | " + " | ".join(label for label, _ in runs) + " |")
    print("|---|" + "---|" * len(runs))
    for key, title in [("feed_files", "segment files (MiB)"), ("sources", "kept downloads, gzip (MiB)")]:
        cells = [fmt(phase(run, "import")["disk_after"].get(key, 0) / MIB) for _, run in runs]
        print(f"| {title} | " + " | ".join(cells) + " |")
    print()


if __name__ == "__main__":
    main()
