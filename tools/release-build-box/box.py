# ruff: noqa: FURB122, FURB167, PLW1508, PLW1510, SIM905, UP017 (it also runs on Python 3.10)
"""Prepares the box, runs the bench and the build with its tests, and measures. Started by run.sh, as root.

The machine itself only gets a few packages. A container (systemd-nspawn, booted, with the kernel's full rights
but its own files, accounts, services and network) holds Ubuntu 24.04, the distribution the release packages are
built on. The tests that install packages get throwaway copies of it. The network of each goes through
slirp4netns, a program, so the machine's firewall isn't touched.
"""
import argparse
import datetime
import errno
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import summary
from sampler import Sampler, cgroup, read
from steps import ALWAYS_LEFT_OUT, DIFFERENT, LEFT_OUT, SOURCE, steps

HERE = Path(__file__).resolve().parent
HOST = platform.machine()
OTHER = "aarch64" if HOST == "x86_64" else "x86_64"
CGROUPS = Path("/sys/fs/cgroup/picketbox.slice")
BASE = {  # Ubuntu's own base image
    "x86_64": ("amd64", "e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86"),
    "aarch64": ("arm64", "a91d5a93010193712d346d761372b7c9db6dfcf093893161c64ca107f05914f2"),
}
MODULES = ("overlay br_netfilter loop tun veth dummy binfmt_misc ip_tables ip6_tables iptable_filter iptable_nat iptable_mangle "
           "ip6table_filter ip6table_nat ip6table_mangle nf_tables nft_compat nf_conntrack xt_conntrack xt_comment xt_limit xt_tcpudp xt_set "
           "xt_NFLOG xt_multiport xt_connbytes xt_addrtype xt_MASQUERADE xt_mark xt_connmark xt_REDIRECT xt_nat nfnetlink_log ipt_REJECT "
           "ip6t_REJECT nft_reject nft_reject_inet ebt_mark ip_set ip_set_hash_ip ip_set_hash_net ip_set_hash_netnet").split()
SYSCTLS = {"fs.inotify.max_user_instances": 1024, "fs.inotify.max_user_watches": 524288}
# Folders for --ramdisk with their size in GB at the most: first those the tests write to, which wait for the disk.
RAM_DIRS = [("tmp", 6), ("t/core", 7), ("t/edge", 7), ("t/ui", 2), ("t/partners", 4), ("t/workload", 1), ("t/provider", 2),
            ("t/lint", 3), ("t/zig", 3), ("t/edge-aarch64", 5), ("t/edge-x86_64", 5), ("t/core-aarch64", 6), ("t/core-x86_64", 6),
            ("t/fuzz-edge", 9), ("t/fuzz-other", 9), ("t/fuzz-core", 16)]


def say(text):
    print(time.strftime("%H:%M:%S"), text, flush=True)


def sh(*cmd, check=True, quiet=True, **k):
    r = subprocess.run([str(c) for c in cmd], text=True, capture_output=quiet, stdin=subprocess.DEVNULL, **k)
    if check and r.returncode:
        raise SystemExit(f"{' '.join(map(str, cmd))[:300]}\n{(r.stdout or '')[-2000:]}{(r.stderr or '')[-2000:]}")
    return r


class Box:
    def __init__(self, a):
        self.a, self.dir = a, Path(a.dir)
        self.root, self.work, self.tmp = self.dir / "root", self.dir / "work", self.dir / "tmp"
        self.online = os.cpu_count()
        self.cpus = min(a.cpus or self.online, self.online)
        self.memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30
        self.machines, self.ram, self.stopped = [], 0.0, False
        self.part = 0.6  # of a step's highest RAM that is kept for it
        self.undo_file = self.dir / "undo.json"

    # --- the machine ---

    def set_up(self):
        for d in (self.root, self.work, self.tmp):
            d.mkdir(parents=True, exist_ok=True)
        self.undo()
        missing = [m for m in MODULES if sh("modprobe", "-q", m, check=False).returncode and
                   f"/{m}.ko" not in read(f"/lib/modules/{platform.release()}/modules.builtin")]
        if missing:
            extra = f"linux-modules-extra-{platform.release()}"
            say(f"Kernel modules missing: {' '.join(missing)}. Trying the package {extra} ...")
            before = set(sh("dpkg-query", "-W", "-f", "${binary:Package}\n").stdout.split())
            sh("apt-get", "-o", "DPkg::Lock::Timeout=600", "install", "-y", "-qq", extra, check=False)
            with open(self.dir / "installed", "a", encoding="utf-8") as f:
                f.writelines(p + "\n" for p in set(sh("dpkg-query", "-W", "-f", "${binary:Package}\n").stdout.split()) - before)
            missing = [m for m in missing if sh("modprobe", "-q", m, check=False).returncode]
            if missing:
                say(f"Still missing: {' '.join(missing)}. The tests that need them will fail; the build doesn't.")
        old = {}
        for k, v in SYSCTLS.items():
            now = int(sh("sysctl", "-n", k).stdout)
            if now < v:
                old[k] = now
                sh("sysctl", "-qw", f"{k}={v}")
        self.undo_file.write_text(json.dumps(old))
        swap = sum(int(x.split()[2]) for x in read("/proc/swaps").splitlines()[1:]) / 2**20
        if self.memory < 56 and swap < 7 and not self.a.bench_only:
            # With 63 GB the build takes up to 47 GB. With less RAM the peaks can meet: then some of it moves to the disk.
            file = self.dir / "swap"
            file.touch(mode=0o600)
            if any(sh(*c, check=False).returncode for c in (["fallocate", "-l", "8G", file], ["mkswap", file], ["swapon", file])):
                file.unlink()
                self.part = 1
                say("No swap file possible here: fewer steps side by side.")

    def undo(self):
        """What a run changes on the machine, put back. Also after a run that was killed."""
        for unit in sh("systemctl", "list-units", "--plain", "--no-legend", "--all", "picket-box-*").stdout.split("\n"):
            if unit:
                sh("systemctl", "stop", unit.split()[0], check=False)
        sh("systemctl", "reset-failed", "picket-box-*", check=False)
        for ns in sh("ip", "netns", "list").stdout.split("\n"):
            if ns.startswith("picket-box-"):
                sh("ip", "netns", "delete", ns.split()[0], check=False)
        binfmt = Path("/proc/sys/fs/binfmt_misc/picket-box")
        if binfmt.exists():
            binfmt.write_text("-1")
        mounts = [line.split()[1] for line in read("/proc/mounts").splitlines() if line.split()[1].startswith(f"{self.dir}/")]
        for m in sorted(mounts, key=len, reverse=True):
            sh("umount", "-l", m, check=False)
        if (self.dir / "swap").exists():
            sh("swapoff", self.dir / "swap", check=False)
            (self.dir / "swap").unlink()
        if self.undo_file.exists():
            for k, v in json.loads(self.undo_file.read_text()).items():
                sh("sysctl", "-qw", f"{k}={v}", check=False)
            self.undo_file.unlink()

    def clean(self):
        self.undo()
        for name in ("root", "work", "tmp", "machines", "ram"):
            sh("rm", "-rf", "--one-file-system", self.dir / name)
        installed, kept = [p for p in read(self.dir / "installed").split() if p], ""
        if installed:
            # Only what the box installed: if something else needs it by now, it stays.
            would = re.findall(r"^Purg (\S+)", sh("apt-get", "-s", "purge", *installed, check=False).stdout, re.M)
            if extra := set(would) - {p.split(":")[0] for p in installed}:
                kept = f"Kept, as other packages need them now ({' '.join(sorted(extra))}): {' '.join(installed)}"
            elif sh("apt-get", "-o", "DPkg::Lock::Timeout=300", "purge", "-y", *installed, check=False).returncode:
                raise SystemExit(f"The packages couldn't be removed; run it again, or: apt-get purge {' '.join(installed)}")
        for name in ("installed", "box", "apt.log", "log", "exit"):
            sh("rm", "-rf", self.dir / name)
        if self.dir.is_dir() and not any(self.dir.iterdir()):
            self.dir.rmdir()
        print(f"Removed. {f'The results are still in {self.dir}/results' if self.dir.exists() else ''}\n{kept or 'Packages removed: ' + (' '.join(installed) or 'none')}")

    # --- the containers ---

    def boot(self, name):
        """main runs on the prepared system itself, every other container on a throwaway copy."""
        root, unit = self.root, f"picket-box-{name}"
        if name != "main":
            m = self.dir / "machines" / name
            for d in ("upper", "work", "merged"):
                (m / d).mkdir(parents=True, exist_ok=True)
            root = m / "merged"
            sh("mount", "-t", "overlay", "overlay", "-o", f"lowerdir={self.root},upperdir={m}/upper,workdir={m}/work", root)
        (self.tmp / name).mkdir(exist_ok=True)
        (self.tmp / name).chmod(0o1777)
        sh("ip", "netns", "add", unit)
        sh("ip", "-n", unit, "link", "set", "lo", "up")
        sh("systemd-run", "--quiet", "--collect", f"--unit={unit}-net", "--slice=picketbox.slice", "slirp4netns", "--configure", "--mtu=65520",
           "--disable-host-loopback", "--netns-type=path", f"/run/netns/{unit}", "eth0")
        limits = [f"--property=AllowedCPUs=0-{self.cpus - 1}"] if self.cpus < self.online else []
        sh("systemd-run", "--quiet", "--collect", f"--unit={unit}", "--slice=picketbox.slice", "--property=Delegate=yes", "--property=TasksMax=infinity",
           "--property=LimitNOFILE=1048576", "--property=LimitMEMLOCK=infinity", "--property=KillMode=mixed", "--property=OOMPolicy=continue", *limits,
           "--setenv=SYSTEMD_SECCOMP=0", "--setenv=SYSTEMD_NSPAWN_API_VFS_WRITABLE=1", "--setenv=SYSTEMD_NSPAWN_TMPFS_TMP=0",
           "systemd-nspawn", "--quiet", "--keep-unit", "--boot", f"--directory={root}", f"--machine={unit}", "--hostname=box", "--capability=all",
           f"--network-namespace-path=/run/netns/{unit}", "--private-users=no", "--resolv-conf=off", "--timezone=off", "--link-journal=no",
           "--console=read-only", f"--bind={self.work}:/work", f"--bind={HERE}:/box", f"--bind={self.tmp / name}:/tmp", "--bind-ro=/lib/modules")
        self.machines.append(name)
        for _ in range(90):
            if sh("systemctl", "-M", unit, "is-system-running", check=False).stdout.strip() in ("running", "degraded"):
                break
            time.sleep(1)
        else:
            raise SystemExit(f"the container {unit} didn't start:\n" + sh("journalctl", "-n", "40", "--no-pager", "-u", unit, check=False).stdout)
        self.inside(name, "root", "for i in $(seq 0 31); do [ -e /dev/loop$i ] || mknod -m 660 /dev/loop$i b 7 $i; done\n"
                    "[ -e /dev/loop-control ] || mknod -m 660 /dev/loop-control c 10 237")

    def stop(self, name):
        if name in self.machines:
            self.machines.remove(name)
            sh("systemctl", "stop", f"picket-box-{name}", f"picket-box-{name}-net", check=False)
            sh("ip", "netns", "delete", f"picket-box-{name}", check=False)
            if name != "main":
                sh("umount", "-l", self.dir / "machines" / name / "merged", check=False)
                sh("rm", "-rf", self.dir / "machines" / name, self.tmp / name)

    def command(self, machine, user, slice_=None, seconds=0):
        limit = [f"--property=RuntimeMaxSec={seconds}"] if seconds else []
        return ["systemd-run", f"--machine=picket-box-{machine}", "--quiet", "--pipe", "--wait", "--collect", f"--uid={user}",
                *([f"--slice={slice_}"] if slice_ else []), "--property=LimitNOFILE=65536:1048576", "--property=TasksMax=infinity", *limit, "/bin/bash"]

    def inside(self, machine, user, script, check=True):
        r = subprocess.run([*self.command(machine, user), "-euo", "pipefail", "-c", script], text=True, stdin=subprocess.DEVNULL,
                           stderr=subprocess.STDOUT, check=False)
        if check and r.returncode:
            raise SystemExit(f"failed in the container ({r.returncode}): {script[:200]}")
        return r

    # --- before the clock starts ---

    def prepare(self, full):
        """The system, the tools and every download. A step that is done is not done again."""
        times, done = {}, self.root / "var/lib/box-prepared"

        def once(name, action):
            if (done / name).exists():
                return
            say(f"Preparing: {name} ...")
            t = time.time()
            action()
            done.mkdir(parents=True, exist_ok=True)
            (done / name).touch()
            times[name] = round(time.time() - t)

        def base():
            arch, digest = BASE[HOST]
            tar = self.dir / "base.tar.gz"
            for _ in range(3):
                sh("curl", "-fsSL", "--retry", "3", "-o", tar,
                   f"https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-{arch}.tar.gz", check=False)
                if tar.exists() and sh("sha256sum", tar).stdout.split()[0] == digest:
                    break
            else:
                raise SystemExit("the Ubuntu base image couldn't be downloaded, or has the wrong checksum")
            sh("tar", "-xzf", tar, "-C", self.root, "--numeric-owner")
            tar.unlink()

        def system(which):
            # Not booted yet, so with the machine's own network.
            (self.root / "etc/resolv.conf").unlink(missing_ok=True)
            shutil.copy("/run/systemd/resolve/resolv.conf" if Path("/run/systemd/resolve/resolv.conf").exists() else "/etc/resolv.conf",
                        self.root / "etc/resolv.conf")
            r = sh("systemd-nspawn", "--quiet", f"--directory={self.root}", "--resolv-conf=off", "--timezone=off", f"--bind-ro={HERE}:/box",
                   "--register=no", "--keep-unit", "bash", "/box/prepare.sh", "system", *which, quiet=False, check=False,
                   env={**os.environ, "SYSTEMD_SECCOMP": "0"})
            if r.returncode:
                raise SystemExit("the container's packages couldn't be installed")
            (self.root / "etc/resolv.conf").unlink(missing_ok=True)
            (self.root / "etc/resolv.conf").write_text("nameserver 10.0.2.3\n")

        once("base system", base)
        if full:
            once("system packages", lambda: system([]))
        elif not (done / "system packages").exists():
            once("system packages for the bench", lambda: system(["bench"]))
        units = self.root / "etc/systemd/system"
        for s in steps(HOST, self.cpus):  # a slice for each step, to measure it and to share the CPU
            weight = {"test": 10000, "light": 10000}.get(s.kind, 600 if s.group == "packages" else 100)
            if s.id in (f"edge-{OTHER}", f"core-{OTHER}"):
                weight = 3000  # their training runs through QEMU against the clock
            name = summary.slice_of(s.id)
            (units / name).write_text(f"[Slice]\nCPUWeight={weight}\nCPUAccounting=yes\nMemoryAccounting=yes\nIOAccounting=yes\nTasksMax=infinity\n")
            wants = units / "multi-user.target.wants" / name
            wants.parent.mkdir(exist_ok=True)
            if not wants.is_symlink():
                wants.symlink_to(f"../{name}")
        # What would change the machine's own kernel settings and devices from inside.
        for u in ("systemd-sysctl.service", "systemd-modules-load.service", "systemd-udevd.service", "systemd-udev-trigger.service",
                  "systemd-udevd-control.socket", "systemd-udevd-kernel.socket", "systemd-binfmt.service"):
            (units / u).unlink(missing_ok=True)
            (units / u).symlink_to("/dev/null")
        sh("rm", "-rf", self.tmp / "main")
        self.boot("main")
        sh("chown", "1000:1000", self.work)
        if not self.a.no_bench:
            once("bench images", lambda: self.inside("main", "root", "bash /box/prepare.sh bench"))
        if full:
            if HOST == "aarch64":
                once("QEMU", lambda: self.inside("main", "root", "bash /box/prepare.sh qemu"))
            self.binfmt()
            once(f"source {SOURCE[:12]}", lambda: (self.inside("main", "root", "rm -rf /work/{ci,ui,ext,pkg}"),
                                                     self.inside("main", "build", f"bash /box/prepare.sh checkout {SOURCE}")))
            once("toolchains and tools", lambda: self.inside("main", "build", "bash /box/prepare.sh tools"))
            once(f"downloads {SOURCE[:12]}", lambda: self.inside(
                "main", "build", "export PATH=$(paste -sd: /work/path.txt):$PATH; bash /box/prepare.sh sources"))
            say("Clearing what an earlier build left ...")  # each run is a cold one
            self.inside("main", "root", "rm -rf /work/t /work/edges /work/out /work/keys /work/suricata/zig /work/suricata/build-* /home/build/.cache/zig "
                        "/home/build/.cache/cargo-zigbuild; docker builder prune -af >/dev/null; docker image rm -f picket-provider-run:ci >/dev/null 2>&1 || true\n"
                        "for d in ci ui ext pkg; do git -c safe.directory='*' -C /work/$d reset -q --hard && git -c safe.directory='*' -C /work/$d clean -qfdx; done\n"
                        "install -d -o build -g build /work/t /work/edges /work/out /work/steps")
        return times

    def binfmt(self):
        """The kernel starts the other architecture's programs with QEMU's user mode. Undone at the end."""
        magic = {"aarch64": (r"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00",
                             r"\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff"),
                 "x86_64": (r"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00",
                            r"\xff\xff\xff\xff\xff\xfe\xfe\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff")}[OTHER]
        if not Path("/proc/sys/fs/binfmt_misc/register").exists():
            sh("mount", "-t", "binfmt_misc", "binfmt_misc", "/proc/sys/fs/binfmt_misc")
        # F: the kernel opens QEMU now, so that it is found in every container. P: it also passes the program's name as it
        # was called, which the newer QEMU on arm64 takes for granted.
        flags = "FP" if HOST == "aarch64" else "F"
        Path("/proc/sys/fs/binfmt_misc/register").write_text(f":picket-box:M::{magic[0]}:{magic[1]}:{self.root}/usr/bin/qemu-{OTHER}-static:{flags}")

    def ramdisk(self):
        """As many of the build's folders as fit in half of the RAM."""
        size = self.memory * 0.5
        chosen, total = [], 0.0
        for name, gb in RAM_DIRS:
            if total + gb <= size:
                chosen.append(name)
                total += gb
        ram = self.dir / "ram"
        ram.mkdir(exist_ok=True)
        sh("mount", "-t", "tmpfs", "-o", f"size={int(size + 2)}G,mode=755", "tmpfs", ram)
        for name in chosen:
            here = self.tmp if name == "tmp" else self.work / name
            for d in (ram / name, here):
                d.mkdir(parents=True, exist_ok=True)
            os.chown(ram / name, 1000, 1000)
            sh("mount", "--bind", ram / name, here)
        self.ram = total
        say(f"In RAM ({total:.0f} GB at the most): {', '.join(chosen)}")
        return chosen

    # --- the clock runs ---

    def build(self, results, sampler):
        todo = steps(HOST, self.cpus)
        if self.a.only:
            wanted, queue = set(), self.a.only.split(",")
            while queue:
                name = queue.pop()
                wanted.add(name)
                queue += [d for s in todo if s.id == name for d in s.deps + s.beside]
            if unknown := wanted - {s.id for s in todo}:
                raise SystemExit(f"no such step: {', '.join(unknown)}. There are: {' '.join(s.id for s in todo)}")
            todo = [s for s in todo if s.id in wanted]
        if self.a.forty_rounds:  # production's number, for a run of this step alone: it changes the checkout
            for s in todo:
                if s.id == f"core-{OTHER}":
                    s.run = "sed -i 's/ rounds=10$/ rounds=40/' /work/pkg/scripts/check-packages.sh\ngrep -q ' rounds=40$' /work/pkg/scripts/check-packages.sh\n" + s.run
        by_id = {s.id: s for s in todo}
        # How long the chain is that waits for a step: the longest first.
        ahead = {}

        def chain(s):
            if s.id not in ahead:
                ahead[s.id] = s.est + max((chain(n) for n in todo if s.id in n.deps + n.beside), default=0)
            return ahead[s.id]

        for s in todo:
            chain(s)
        # One pool of places for the compilers of all of ci's steps, as many as there are CPUs (GNU make's jobserver).
        fifo = self.work / "jobserver"
        fifo.unlink(missing_ok=True)
        os.mkfifo(fifo)
        fifo.chmod(0o666)
        pool = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        os.write(pool, b"+" * (self.cpus - 1))
        budget = self.memory - 1.5 - self.ram
        running, over, launched = {}, {}, 0.0
        start = time.time()
        while len(over) < len(todo):
            if self.stopped:
                say("Stopped: writing what there is.")
                for n in todo:
                    if n.id in running:
                        box = running[n.id][1]
                        box.update(end=time.time(), result="stopped")
                        over[n.id] = box
                        self.finish(n, box, over, [], sampler)
                    elif n.id not in over:
                        over[n.id] = {"result": "not run", "why": "the run was stopped"}
                break
            for name, (thread, box) in list(running.items()):
                if not thread.is_alive():
                    del running[name]
                    over[name] = box
                    self.finish(by_id[name], box, over, todo, sampler)
            # What the running steps have, and part of what they may still take: their peaks seldom meet.
            part = self.part
            in_use, waits = sum(max(sampler.now.get(n, 0) / 2**30, part * by_id[n].mem) for n in running), 0.0
            for s in sorted((s for s in todo if s.id not in over and s.id not in running), key=lambda s: -ahead[s.id]):
                if bad := [d for d in s.deps if d in over and over[d]["result"] != "passed" and
                           (by_id[d].kind != "test" or over[d]["result"] == "not run")]:
                    over[s.id] = {"result": "not run", "why": f"{', '.join(bad)} failed"}
                    say(f"  not run: {s.id} ({bad[0]} failed)")
                    continue
                if any(d not in over for d in s.deps) or any(d not in over and d not in running for d in s.beside):
                    continue
                if running and (in_use + s.mem > budget or (waits and s.mem > max(1, budget - waits))):
                    # It waits for RAM. Smaller steps may go first only if they fit beside it later.
                    waits = max(waits, s.mem)
                    continue
                busy = sampler.busy[-4:]
                if s.kind != "light" and running and (time.time() - launched < 2 or not busy or sum(busy) / len(busy) > 0.9 * self.cpus):
                    continue
                if s.machine not in self.machines:
                    self.boot(s.machine)
                box = {"start": time.time()}
                sampler.steps[s.id] = str(CGROUPS / f"picket-box-{s.machine}.service/payload" / summary.slice_of(s.id))
                thread = threading.Thread(target=self.step, args=(s, results / "logs" / f"{s.id}.log", box), daemon=True)
                thread.start()
                running[s.id] = (thread, box)
                in_use += part * s.mem
                if s.kind != "light":
                    launched = time.time()
                say(f"  start: {s.id} ({s.what}); {len(running)} running, {len(over)} of {len(todo)} done")
            time.sleep(0.5)
        seconds = time.time() - start
        left = 0
        try:
            left = len(os.read(pool, 4096))
        except OSError as e:
            if e.errno != errno.EAGAIN:
                raise
        os.close(pool)
        if left != self.cpus - 1:
            say(f"(compiler places at the end: {left} of {self.cpus - 1})")
        return seconds, todo, over

    def step(self, s, log, box):
        script = self.work / "steps" / f"{s.id}.sh"
        script.write_text(
            "set -euo pipefail\nexport PATH=$(paste -sd: /work/path.txt):/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
            "export CI=true CI_REPEATS=1 CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0 CARGO_NET_RETRY=5 RUST_BACKTRACE=1 NO_COLOR=1 LANG=C.UTF-8 TMPDIR=/tmp\n"
            f"export npm_config_fetch_timeout=60000 NEXTEST_NO_FAIL_FAST=true HELPER_KERNEL_DISPOSABLE=1 BOX_CGROUP=/{summary.slice_of(s.id)}\n"
            # The packages are what everything ends up waiting for: their compilers don't queue for a place, and get more CPU.
            + ("" if s.group == "packages" else f'export CARGO_MAKEFLAGS="-j{self.cpus} --jobserver-auth=fifo:/work/jobserver"\n') + f"{s.run}\n",
            encoding="utf-8")
        cmd = self.command(s.machine, "build", summary.slice_of(s.id), s.timeout)
        with open(log, "w", buffering=1, encoding="utf-8") as f:
            p = subprocess.Popen([*cmd, f"/work/steps/{s.id}.sh"], text=True, errors="replace", stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
            for line in p.stdout:
                f.write(f"{time.time() - box['start']:.1f} {line}")
            code = p.wait()
        if "end" not in box:
            box.update(end=time.time(), result="passed" if code == 0 else "failed", code=code)

    def finish(self, s, box, over, todo, sampler):
        c = cgroup(sampler.steps.pop(s.id), sampler.shmem)
        box.update(seconds=round(box["end"] - box["start"], 1), cpu=c["cpu"], io=c["io"], peak=max(c["mem"], sampler.peak.get(s.id, 0)))
        say(f"  {box['result']}: {s.id} after {box['seconds']:.0f} s ({box['cpu'] / max(box['seconds'], 1):.1f} CPUs busy on average)")
        for n in todo:
            if n.clean and n.id == s.id:
                for d in n.clean:
                    # On a RAM disk the folder is a mount: only what is in it goes.
                    sh("find", self.work / d, "-mindepth", "1", "-delete", check=False)
        if s.machine != "main" and all(n.id in over for n in todo if n.machine == s.machine):
            self.stop(s.machine)

    def facts(self):
        model = re.search(r"^model name\s*: (.*)", read("/proc/cpuinfo"), re.M)
        lscpu = dict(re.findall(r"^([^:\n]+):\s+(.*)$", sh("lscpu").stdout, re.M))
        source = sh("findmnt", "-n", "-o", "SOURCE,FSTYPE", "-T", self.dir).stdout.split()
        release = dict(re.findall(r'^(\w+)="?([^"\n]*)', read("/etc/os-release"), re.M))
        return {
            "architecture": HOST, "cpu": model[1] if model else lscpu.get("Model name", "?"), "cpus": self.online, "cpus_used": self.cpus,
            "threads_per_core": lscpu.get("Thread(s) per core"), "l3_cache": lscpu.get("L3 cache"), "ram_gb": round(self.memory, 1),
            "virtualization": sh("systemd-detect-virt", check=False).stdout.strip(), "maker": read("/sys/class/dmi/id/sys_vendor").strip(),
            "product": read("/sys/class/dmi/id/product_name").strip(), "kernel": platform.release(), "system": release.get("PRETTY_NAME"),
            "filesystem": source[1] if len(source) > 1 else "?",
            "disks": [{"gb": int(read(d / "size") or 0) * 512 // 10**9, "rotational": read(d / "queue/rotational").strip(),
                       "scheduler": read(d / "queue/scheduler").strip()} for d in Path("/sys/block").iterdir()
                      if re.match(r"(sd|vd|xvd|nvme)", d.name)],
            "swap_gb": round(sum(int(x.split()[2]) for x in read("/proc/swaps").splitlines()[1:]) / 2**20, 1),
        }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dir", required=True)
    p.add_argument("--cpus", type=int)
    p.add_argument("--ramdisk", action="store_true")
    p.add_argument("--only")
    for flag in ("--undo", "--forty-rounds", "--no-bench", "--bench-only", "--prepare-only", "--clean", "--keep"):
        p.add_argument(flag, action="store_true")
    a = p.parse_args()
    box = Box(a)
    if a.undo:
        return box.undo()
    if a.clean:
        return box.clean()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))
    code = 1
    try:
        code = run(box, a)
    except SystemExit as e:
        print(e.code, flush=True)
    finally:
        box.undo()
        if not a.keep:
            for d in ("work/t", "work/edges", "work/out", "machines"):
                sh("rm", "-rf", "--one-file-system", box.dir / d, check=False)
        (box.dir / "exit").write_text(f"{code}\n")
    return code


def run(box, a):
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    kind = "bench" if a.bench_only else "build"
    results = box.dir / "results" / f"{stamp}-{kind}{f'-{box.cpus}cpus' if box.cpus < box.online else ''}{'-ramdisk' if a.ramdisk else ''}"
    (results / "logs").mkdir(parents=True)
    box.set_up()
    began = time.time()
    prepared = box.prepare(full=not a.bench_only)
    state = {"format": 1, "date": stamp, "source": SOURCE, "ram_part": box.part, "arguments": {k: v for k, v in vars(a).items() if v and k != "dir"}, "machine": box.facts(),
             "prepare_seconds": round(time.time() - began), "prepare": prepared, "left_out": LEFT_OUT[HOST] + ALWAYS_LEFT_OUT, "different": DIFFERENT}
    if a.prepare_only:
        say("Prepared.")
        return 0
    if not a.no_bench:
        say("Bench ...")
        sh("sync")
        r = box.inside("main", "root", "rm -rf /work/bench; mkdir -p /work/bench; nice -n -20 bash /box/bench.sh run /work/bench", check=False)
        if r.returncode == 0:
            state["bench"] = json.loads((box.work / "bench/scores.json").read_text())
        shutil.copytree(box.work / "bench", results / "bench", ignore=shutil.ignore_patterns("fio.dat"))
        shutil.rmtree(box.work / "bench")
    if not a.bench_only:
        if a.ramdisk:
            box.stop("main")
            state["in_ram"] = box.ramdisk()
            box.boot("main")
        sh("sync")
        Path("/proc/sys/vm/drop_caches").write_text("3")
        sampler = Sampler(results / "samples.jsonl", [box.dir, *([box.dir / "ram"] if a.ramdisk else [])])
        sampler.phase, sampler.shmem = "build", not a.ramdisk
        sampler.start()
        time.sleep(3)
        say("The clock runs: build and tests ...")
        signal.signal(signal.SIGTERM, lambda *_: setattr(box, "stopped", True))
        seconds, todo, over = box.build(results, sampler)
        t = time.time()
        sh("sync")
        time.sleep(2)
        sampler.stop()
        sh("gzip", results / "samples.jsonl")
        state["seconds"], state["sync_seconds"] = round(seconds, 1), round(time.time() - t - 2, 1)
        state["steps"] = {s.id: {"group": s.group, "what": s.what, "kind": s.kind, "deps": s.deps + s.beside, "machine": s.machine, "mem_planned": round(s.mem, 1),
                                 **over[s.id]} for s in todo}
        for f in (box.work / "out").rglob("*"):
            if f.is_file() and (f.name == "BUILD-INFO.tsv" or f.parent.name == "results" or "evidence" in f.parts):
                to = results / "packages" / f.relative_to(box.work / "out")
                to.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(f, to)
        state["files"] = {str(f.relative_to(box.work)): f.stat().st_size for d in ("out", "edges") for f in sorted((box.work / d).rglob("*"))
                          if f.is_file() and re.search(r"\.(deb|ddeb|tar\.gz|zip|xpi|tar)$", f.name)}
    (results / "results.json").write_text(json.dumps(state, indent=1) + "\n")
    text = summary.write(results)
    summary.scrub(results)
    owner = int(os.environ.get("SUDO_UID", 0)) or None
    if owner:
        sh("chown", "-R", str(owner), results)
    sh("tar", "-C", results.parent, "--owner=0", "--group=0", "--numeric-owner", "-czf", f"{results}.tar.gz", results.name)
    print("\n" + text)
    say(f"The results are in {results} and, as one file, {results}.tar.gz")
    return 1 if box.stopped else 0


if __name__ == "__main__":
    sys.exit(main())
