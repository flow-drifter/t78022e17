#!/usr/bin/env python3
"""Runs the edge activation tests that timed out on a busy machine (#209) under a recorded load.

Three copies of the test binary run at once, as in the issue, beside busy loops that keep
`--load-per-core` runnable threads for every core (load average 50 to 60 on 16 cores) and
processes that write and fsync files in TMPDIR, which should be on a disk. The disk matters: the
edge fsyncs its state at every activation step, and the tests timed out while it was on that
disk, not under the CPU load alone. Their directories are in memory since.

It leaves the machine unusable for anything else: run it through the `load` input of the
`activation-gates` workflow, not on a shared machine.

    scripts/activation-under-load.py <out-dir>
"""

import argparse
import csv
import json
import multiprocessing
import os
import pathlib
import platform
import re
import subprocess
import sys
import tempfile
import threading
import time

EDGE = pathlib.Path(__file__).resolve().parent.parent / "apps/picket-edge"
COPIES = 3
# 4 on 16 cores, as in the issue.
TEST_THREADS = max(1, os.cpu_count() // 4)
WRITE_MIB = 8
# Seconds of load before the tests start: the load average is a one-minute mean.
SETTLE = 60
AFFECTED = [
    "a_batch_short_at_a_steps_allowance_runs_the_rest_as_single_steps",
    "a_degraded_transition_allows_by_both_allow_lists_until_the_swap",
    "an_excluded_bundle_split_by_a_degraded_transition_keeps_its_names_excluded",
    "object_transitions_degraded_never_block_what_the_split_leaves_alone",
    "object_transitions_never_block_what_every_revision_allows",
    "object_transitions_step_by_step_never_block_what_every_revision_allows",
    "object_transitions_under_random_headroom_never_block_what_every_revision_allows",
]


def build():
    """The activation test binary, in the dev profile as a plain `cargo test` builds it."""
    args = ["cargo", "test", "--no-run", "--locked", "--features", "testkit", "--test", "activation"]
    out = subprocess.run([*args, "--message-format", "json"], cwd=EDGE, check=True, stdout=subprocess.PIPE)
    for m in map(json.loads, out.stdout.splitlines()):
        if m.get("executable") and m["target"]["name"] == "activation":
            return m["executable"]
    sys.exit("cargo named no activation test binary")


def spin():
    # Busy work for one CPU until the process is stopped: no sleep, no I/O.
    while True:
        continue


def write_and_sync(path):
    block = os.urandom(WRITE_MIB << 20)
    with open(path, "wb", buffering=0) as f:
        while True:
            f.seek(0)
            f.write(block)
            os.fsync(f.fileno())


def pressure(resource):
    """The share of the last 10 s in which some task waited for `resource`, in percent."""
    try:
        text = pathlib.Path(f"/proc/pressure/{resource}").read_text()
    except OSError:
        return ""
    return re.search(r"some avg10=([\d.]+)", text).group(1)


def record(out, disk, stop, samples):
    """Every 5 s: the load average, the CPU and I/O pressure, and how long one small fsync took."""
    began = time.monotonic()
    with open(out / "load.csv", "w", encoding="utf-8", newline="") as f, open(disk / "probe", "wb", buffering=0) as probe:
        w = csv.writer(f)
        w.writerow(["elapsed_s", "load1", "cpu_some_pct", "io_some_pct", "fsync_ms"])
        while not stop.is_set():
            t = time.monotonic()
            probe.seek(0)
            probe.write(os.urandom(4096))
            os.fsync(probe.fileno())
            sync = (time.monotonic() - t) * 1000
            load = os.getloadavg()[0]
            samples.append((load, sync))
            w.writerow([round(t - began), load, pressure("cpu"), pressure("io"), round(sync, 1)])
            f.flush()
            stop.wait(5)


def run_copies(out, binary, round_no):
    """One round: COPIES of the binary at once. Returns [(copy, test, result)] and the exit codes."""
    running = []
    for copy in range(1, COPIES + 1):
        log = out / f"round{round_no}-copy{copy}.log"
        args = [binary, f"--test-threads={TEST_THREADS}", "--exact", *AFFECTED]
        with open(log, "wb") as f:
            running.append((copy, log, subprocess.Popen(args, cwd=EDGE, stdout=f, stderr=subprocess.STDOUT)))
    rows, codes = [], []
    for copy, log, p in running:
        codes.append(p.wait())
        found = re.findall(r"^test (\S+) \.\.\. (ok|FAILED|ignored)", log.read_text(errors="replace"), re.MULTILINE)
        rows += [(copy, t, r) for t, r in sorted(found)]
    return rows, codes


def main():
    cores = os.cpu_count()
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("out", type=pathlib.Path)
    a.add_argument("--load-per-core", type=float, default=3.5)
    a.add_argument("--disk-writers", type=int, default=2 * cores, help="processes that write and fsync")
    a.add_argument("--rounds", type=int, default=1)
    o = a.parse_args()
    o.out.mkdir(parents=True, exist_ok=True)
    binary = build()

    with tempfile.TemporaryDirectory(prefix="load") as d:
        disk = pathlib.Path(d)
        spinners = max(0, round(cores * o.load_per_core) - COPIES * TEST_THREADS)
        load = [multiprocessing.Process(target=spin, daemon=True) for _ in range(spinners)]
        load += [
            multiprocessing.Process(target=write_and_sync, args=(disk / str(i),), daemon=True)
            for i in range(o.disk_writers)
        ]
        for p in load:
            p.start()
        stop, samples = threading.Event(), []
        recorder = threading.Thread(target=record, args=(o.out, disk, stop, samples))
        recorder.start()
        rows, crashed = [], False
        try:
            time.sleep(SETTLE)
            settled = len(samples)
            for n in range(1, o.rounds + 1):
                began = time.monotonic()
                got, codes = run_copies(o.out, binary, n)
                crashed |= any(codes)
                rows += [(n, *r) for r in got]
                print(f"round {n}: exit codes {codes}, {time.monotonic() - began:.0f} s", flush=True)
            if not all(p.is_alive() for p in load):
                sys.exit("a load process ended early: the load was less than recorded")
        finally:
            stop.set()
            recorder.join()
            for p in load:
                p.terminate()
            for p in load:
                p.join()

    with open(o.out / "results.csv", "w", encoding="utf-8", newline="") as f:
        csv.writer(f).writerows([("round", "copy", "test", "result"), *rows])
    loads, syncs = zip(*samples[settled:])
    failed = [r for r in rows if r[3] == "FAILED"]
    summary = [
        (f"{platform.machine()}, {cores} cores: {COPIES} copies at --test-threads={TEST_THREADS}, "
         f"{spinners} busy loops, {o.disk_writers} disk writers of {WRITE_MIB} MiB, {o.rounds} rounds"),
        (f"load average: mean {sum(loads) / len(loads):.1f}, max {max(loads):.1f} "
         f"({sum(loads) / len(loads) / cores:.1f} per core)"),
        f"4 KiB fsync: median {sorted(syncs)[len(syncs) // 2]:.1f} ms, max {max(syncs):.1f} ms",
        f"results: {sum(r[3] == 'ok' for r in rows)} ok, {len(failed)} failed",
        *(f"  round {n} copy {c}: {t}" for n, c, t, _ in failed),
    ]
    (o.out / "summary.txt").write_text("\n".join(summary) + "\n")
    print("\n".join(summary))
    # A copy that crashed fails the run as a failed test does, and so does one that ran nothing.
    sys.exit(1 if crashed or not rows else 0)


if __name__ == "__main__":
    main()
