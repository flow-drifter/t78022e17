# ruff: noqa: ISC004, RUF007
"""Turns a run's samples and step times into figures and a short summary. Also: summary.py RESULTS-FOLDER."""
import gzip
import json
import re
import socket
import subprocess
import sys
from pathlib import Path

GB = 2**30


def slice_of(step):
    return "s_" + step.replace("-", "_") + ".slice"


def parts(log):
    """The stages a package step names (`== name`), and each finished cargo build, with their times."""
    marks = []
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        at, _, text = line.partition(" ")
        if text.startswith("== "):
            marks.append([text[3:], float(at)])
        elif m := re.search(r"Finished `(\S+)` profile", text):
            marks.append([f"(cargo finished: {m[1]})", float(at)])
        elif m := re.search(r"Summary \[ *([\d.]+)s\] (.*)", text):
            marks.append([f"(tests: {m[2]})", float(at)])
    return marks


def clock(seconds):
    s = round(seconds)
    return f"{s // 3600} h {s % 3600 // 60:02d} min" if s >= 3600 else f"{s // 60}:{s % 60:02d} min"


def figures(results, state):
    """From the samples: CPU, memory, disk and network over the whole build."""
    s = []
    with gzip.open(results / "samples.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            try:
                s.append(json.loads(line))
            except ValueError:
                break
    a, b = s[0], s[-1]
    span, n = b["t"] - a["t"], state["machine"]["cpus_used"]
    pairs = [(p, q, max(q["t"] - p["t"], 0.01)) for p, q in zip(s, s[1:])]
    rate = lambda f: sorted(f(p, q) / d for p, q, d in pairs)
    at = lambda values, q: values[int(q * (len(values) - 1))]
    busy = rate(lambda p, q: q["cpu"][0][0] - p["cpu"][0][0])
    disk = {k: rate(lambda p, q, i=i: q["disk"][i] - p["disk"][i]) for i, k in enumerate(("read", "written", "reads", "writes", "busy_ms"))}
    total = lambda i: b["disk"][i] - a["disk"][i]
    out = {
        "cpu_hours": round((b["cpu"][0][0] - a["cpu"][0][0]) / 3600, 2), "cpus_busy_mean": round((b["cpu"][0][0] - a["cpu"][0][0]) / span, 2),
        "time_all_cpus_busy": round(sum(d for (p, q, d) in pairs if (q["cpu"][0][0] - p["cpu"][0][0]) / d > 0.9 * n) / span, 3),
        "iowait_cpu_seconds": round(b["cpu"][0][1] - a["cpu"][0][1]), "steal_cpu_seconds": round(b["cpu"][0][2] - a["cpu"][0][2]),
        "ram_before_gb": round(a["mem"]["used"] / GB, 1), "ram_peak_gb": round(max(x["mem"]["used"] for x in s) / GB, 1),
        "swap_peak_gb": round(max(x["mem"]["swap"] for x in s) / GB, 1),
        "disk_read_gb": round(total(0) / GB, 1), "disk_written_gb": round(total(1) / GB, 1), "disk_requests": total(2) + total(3),
        "disk_busy": round(total(4) / 1000 / span, 3), "disk_used_peak_gb": round((max(x["space"][0] for x in s) - a["space"][0]) / GB, 1),
        "network_in_gb": round((b["net"][0] - a["net"][0]) / GB, 2),
        "percentiles": {k: {p: round(at(v, q) * u, 1) for p, q in (("50", .5), ("90", .9), ("99", .99), ("100", 1))}
                        for k, v, u in (("cpus_busy", busy, 1), ("read_mb_s", disk["read"], 1e-6), ("written_mb_s", disk["written"], 1e-6),
                                        ("read_iops", disk["reads"], 1), ("write_iops", disk["writes"], 1), ("disk_busy_percent", disk["busy_ms"], 0.1))},
    }
    if len(a["space"]) > 1:
        out["ram_disk_peak_gb"] = round(max(x["space"][1] for x in s) / GB, 1)
    return out


def chain(steps):
    """The steps that nothing could have shortened but themselves: back from the last to end."""
    ran = {k: v for k, v in steps.items() if "end" in v}
    at, out = max(ran, key=lambda k: ran[k]["end"]), []
    while at:
        out.append(at)
        at = max((d for d in ran[at]["deps"] if d in ran), key=lambda k: ran[k]["end"], default=None)
    return out[::-1]


def write(results):
    results = Path(results)
    state = json.loads((results / "results.json").read_text())
    m = state["machine"]
    out = [f"# Release build box, {state['date']}", "",
           f"{m['cpu']}, {m['cpus_used']} of {m['cpus']} CPUs ({m['threads_per_core']} threads a core), {m['ram_gb']} GB of RAM, {m['system']}, {m['architecture']}, "
           f"{m['virtualization']} ({m['maker']} {m['product']})", ""]
    if b := state.get("bench"):
        fio = {k[4:]: v for k, v in b.items() if k.startswith("fio_")}
        out += ["## Bench", "", "| Test | Score |", "|---|---:|",
                *(f"| {k} | {v:,} |" for k, v in b.items() if not isinstance(v, dict)), "",
                "| Disk (fio) | MB/s | IOPS | ms (mean) |", "|---|---:|---:|---:|",
                *(f"| {k} | {v['mb_s']:,} | {v['iops']:,} | {v.get('sync_ms', v['mean_ms'])} |" for k, v in fio.items()), ""]
    if "steps" in state:
        for name, s in state["steps"].items():
            if (log := results / "logs" / f"{name}.log").exists():
                s["parts"] = parts(log)
        f = state["figures"] = figures(results, state)
        state["critical_chain"] = chain(state["steps"])
        bad = [f"{k} ({v['result']})" for k, v in state["steps"].items() if v["result"] != "passed"]
        ram = f", {f['ram_disk_peak_gb']} GB in RAM" if "ram_disk_peak_gb" in f else ""
        out += ["## Build and tests", "", f"**{clock(state['seconds'])}** (before it, {clock(state['prepare_seconds'])} to install and download)", "",
                f"- CPU: {f['cpu_hours']} hours of CPU time; {f['cpus_busy_mean']} CPUs busy on average; nearly all busy {f['time_all_cpus_busy']:.0%} of the time; "
                f"stolen {f['steal_cpu_seconds']} s; waiting for the disk {f['iowait_cpu_seconds']} s",
                f"- RAM: at most {f['ram_peak_gb']} GB (before the start {f['ram_before_gb']} GB), swap {f['swap_peak_gb']} GB",
                f"- Disk: {f['disk_written_gb']} GB written, {f['disk_read_gb']} GB read, {f['disk_used_peak_gb']} GB used at most{ram}; busy {f['disk_busy']:.0%} of the time",
                f"- Not passed: {', '.join(bad) or 'none'}", f"- The longest chain: {' → '.join(state['critical_chain'])}", "",
                "| Step | Result | Start | Time | CPU time | CPUs | RAM GB | Written GB |", "|---|---|---:|---:|---:|---:|---:|---:|"]
        first = min(v["start"] for v in state["steps"].values() if "start" in v)
        for k, v in sorted(state["steps"].items(), key=lambda x: x[1].get("start", 9e99)):
            if "seconds" in v:
                out.append(f"| {k} | {v['result']} | {clock(v['start'] - first)} | {clock(v['seconds'])} | {clock(v['cpu'])} | "
                           f"{v['cpu'] / max(v['seconds'], 0.1):.1f} | {v['peak'] / GB:.1f} | {v['io'][1] / GB:.1f} |")
            else:
                out.append(f"| {k} | not run: {v['why']} | | | | | | |")
        out += ["", "Left out on this machine: " + "; ".join(state["left_out"]) + "."]
        if d := state.get("different"):
            out += ["", "Otherwise than in production:", "", *(f"- {x}" for x in d)]
        (results / "results.json").write_text(json.dumps(state, indent=1) + "\n")
    text = "\n".join(out) + "\n"
    (results / "summary.md").write_text(text)
    return text


def scrub(results):
    """The machine's name and addresses, should a log hold them."""
    names = {socket.gethostname(), socket.getfqdn()}
    found = subprocess.run(["ip", "-o", "addr"], capture_output=True, text=True, check=False).stdout
    names |= {a for a in re.findall(r"inet6? ([0-9a-f.:]+)", found) if not a.startswith(("127.", "::1", "172.17.")) and len(a) > 6}
    names = sorted((n for n in names if len(n) > 3 and n not in ("localhost", "ubuntu", "debian")), key=len, reverse=True)
    for f in Path(results).rglob("*"):
        # The two results files name neither, and hold words a machine could be called.
        if f.is_file() and f.suffix != ".gz" and f.name not in ("results.json", "summary.md"):
            text = f.read_text(encoding="utf-8", errors="surrogateescape")
            new = text
            for n in names:
                new = re.sub(rf"(?<![\w.-]){re.escape(n)}(?![\w-])", "[machine]", new)
            if new != text:
                f.write_text(new, encoding="utf-8", errors="surrogateescape")


if __name__ == "__main__":
    print(write(sys.argv[1]))
