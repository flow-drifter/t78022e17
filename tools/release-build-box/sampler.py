# ruff: noqa: SIM115
"""Samples the machine and each step's cgroup once a second. Reads only /proc, /sys/fs/cgroup and statvfs."""
import json
import os
import re
import threading
import time

TICK = os.sysconf("SC_CLK_TCK")
DISK = re.compile(r"^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+)$")


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def pairs(path):
    return {k: int(v) for k, _, v in (x.partition(" ") for x in read(path).splitlines()) if v.isdigit()}


def cpus():
    """For the whole machine and each CPU: busy, iowait and steal, in seconds."""
    out = []
    for line in read("/proc/stat").splitlines():
        if not line.startswith("cpu"):
            break
        f = [int(x) for x in line.split()[1:]]  # user nice system idle iowait irq softirq steal
        out.append([round((f[0] + f[1] + f[2] + f[5] + f[6]) / TICK, 2), round(f[4] / TICK, 2), round(f[7] / TICK, 2)])
    return out


def memory():
    m = {k: int(v.split()[0]) << 10 for k, _, v in (x.partition(":") for x in read("/proc/meminfo").splitlines())}
    return {"used": m["MemTotal"] - m["MemAvailable"], "shmem": m["Shmem"], "dirty": m["Dirty"],
            "swap": m["SwapTotal"] - m["SwapFree"]}


def disks():
    """Since boot, all disks together: bytes and requests read and written, and the busiest one's busy ms."""
    r = w = rio = wio = busy = 0
    for line in read("/proc/diskstats").splitlines():
        f = line.split()
        if DISK.match(f[2]):
            rio, r = rio + int(f[3]), r + int(f[5]) * 512
            wio, w = wio + int(f[7]), w + int(f[9]) * 512
            busy = max(busy, int(f[12]))
    return [r, w, rio, wio, busy]


def network():
    rx = tx = 0
    for line in read("/proc/net/dev").splitlines()[2:]:
        name, _, rest = line.partition(":")
        if re.match(r"^\s*(eth|en)", name):
            f = rest.split()
            rx, tx = rx + int(f[0]), tx + int(f[8])
    return [rx, tx]


def used(path):
    try:
        s = os.statvfs(path)
    except OSError:
        return 0
    return (s.f_blocks - s.f_bfree) * s.f_frsize


def whole_disk(number, known={}):  # noqa: B006 (a cache on purpose)
    if number not in known:
        known[number] = bool(DISK.match(os.path.basename(os.path.realpath(f"/sys/dev/block/{number}"))))
    return known[number]


def cgroup(path, shmem=True):
    """What a step has used: CPU seconds, bytes and requests to the disk, and its memory now without the cache."""
    io = [0, 0, 0, 0]
    for line in read(f"{path}/io.stat").splitlines():
        f = dict(x.split("=") for x in line.split()[1:] if "=" in x)
        # Only disks: what goes through a loop device or LVM is counted at the disk as well.
        if whole_disk(line.split()[0]):
            for i, k in enumerate(("rbytes", "wbytes", "rios", "wios")):
                io[i] += int(f.get(k, 0))
    stat = pairs(f"{path}/memory.stat")
    return {"cpu": round(pairs(f"{path}/cpu.stat").get("usage_usec", 0) / 1e6, 2), "io": io,
            "mem": stat.get("anon", 0) + (stat.get("shmem", 0) if shmem else 0)}


class Sampler(threading.Thread):
    """Writes samples.jsonl, and keeps each running step's memory, now and at its highest."""

    def __init__(self, path, spaces):
        super().__init__(daemon=True)
        self.out = open(path, "a", buffering=1, encoding="utf-8")
        self.spaces, self.steps, self.peak, self.now = spaces, {}, {}, {}
        self.shmem = True  # not with a RAM disk, whose files count as the shared memory of the step that wrote them
        self.busy, self.phase, self.done = [], "", threading.Event()

    def run(self):
        due, last = time.monotonic(), None
        while not self.done.is_set():
            now, cpu = time.time(), cpus()
            steps = {}
            for name, path in list(self.steps.items()):
                c = cgroup(path, self.shmem)
                if c["cpu"] or c["mem"]:
                    steps[name] = [c["cpu"], c["mem"], c["io"][0], c["io"][1]]
                    self.now[name] = c["mem"]
                    self.peak[name] = max(self.peak.get(name, 0), c["mem"])
            if last:
                self.busy = [*self.busy[-9:], (cpu[0][0] - last[1]) / max(now - last[0], 0.01)]
            last = (now, cpu[0][0])
            self.out.write(json.dumps({"t": round(now, 2), "phase": self.phase, "cpu": cpu, "mem": memory(), "disk": disks(),
                                       "space": [used(p) for p in self.spaces], "net": network(), "steps": steps}) + "\n")
            due = max(due + 1, time.monotonic())
            self.done.wait(max(0, due - time.monotonic()))

    def stop(self):
        self.done.set()
        self.join(10)
        self.out.close()
