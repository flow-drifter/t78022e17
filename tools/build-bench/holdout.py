"""Temporary: CPU seconds of commands that no PGO training ran, for each Core build.

holdout.py WORKLOAD EDGE OUT.json BIN_DIR...   (the first directory is the base build)
"""
import json
import os
import random
import subprocess
import sys
from pathlib import Path

workload, edge, out, *dirs = sys.argv[1:]
work = Path("holdout").resolve()
work.mkdir()
rng = random.Random(3)
WORDS = ["ads", "track", "cdn", "pixel", "metric", "shop", "news", "cloud", "game", "bank", "mail", "stat"]


def name(i: int) -> str:
    return f"{rng.choice(WORDS)}{i}.{rng.choice(WORDS)}-{rng.randrange(9999)}.{rng.choice(['com', 'net', 'org', 'xyz'])}"


def write(file: str, lines) -> str:
    path = work / file
    path.write_text("\n".join(lines) + "\n")
    return str(path)


feeds = {
    "hosts": write("hosts.txt", (f"0.0.0.0 {name(i)}" for i in range(600_000))),
    "suricata": write(
        "rules.txt",
        (
            f'alert dns $HOME_NET any -> any any (msg:"T{i}"; dns.query; content:"{name(i)}"; nocase; endswith; '
            f"classtype:trojan-activity; sid:{i + 1}; rev:1;)"
            for i in range(60_000)
        ),
    ),
    "misp-warninglist": write(
        "misp.json",
        [json.dumps({"name": "x", "type": "hostname", "version": 1, "list": [name(i) for i in range(400_000)]})],
    ),
}
env = {**os.environ, "MALLOC_ARENA_MAX": "2"}
# An instance with lists and logs in it, to back up.
subprocess.run(
    [workload, "run", "--core-bin", f"{dirs[0]}/picket-core", "--edge-bin", edge, "--profile", "standard", "--repeat", "1",
     "--label", "holdout", "--out", str(work / "run"), "--keep-work"],
    check=True, env=env,
)
data = str(work / "run/work/run-1/core")


def cost(command: list[str]) -> dict:
    child = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    error = child.stderr.read()
    _, status, used = os.wait4(child.pid, 0)
    if status != 0:
        raise SystemExit(f"{command}: {status} {error[-500:]!r}")
    return {"cpu_s": used.ru_utime + used.ru_stime, "rss_mib": used.ru_maxrss / 1024}


results: dict = {}
for turn in range(5):
    for d in dirs if turn % 2 == 0 else dirs[::-1]:
        core = f"{d}/picket-core"
        got = {f: cost([core, "check-feed", "--format", f, path]) for f, path in feeds.items()}
        archive = work / "backup.tar.zst"
        got["backup"] = cost([core, "backup", "--data-dir", data, "--output", str(archive)])
        archive.unlink()
        for k, v in got.items():
            results.setdefault(Path(d).name, {}).setdefault(k, []).append(v)
        print(turn, Path(d).name, {k: round(v["cpu_s"], 2) for k, v in got.items()}, flush=True)
Path(out).write_text(json.dumps(results))
