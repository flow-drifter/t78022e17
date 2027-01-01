#!/usr/bin/env python3
"""Records what a release leaves behind, for the upgrade tests of the releases after it.

  uv run --locked --no-build --project tools/schemathesis tools/schemathesis/release_data.py OUT [--quick]

Run it from the release's own source, with its executables (run.py says how it finds them). It fills a new
Core with made-up data, as run.py does, and writes to OUT:

  core.tar.gz      Core's data directory after an ordinary stop
  backup.tar.zst   an instance backup of it
  answers.json     what Core's API said about its configuration, entries, logs and alerts
  *-schema.sql     the schemas of core.db and metrics.db
  about.json       the release, the versions of these schemas and the time

It takes about six minutes, as Core runs ANALYZE five minutes after its start: the statistics tables that
makes are part of the schema an upgrade starts from. --quick goes without them, to try something out.

answers.json holds only what Core still said after a restart: times, counters and states that move by
themselves would fail a later comparison for nothing. fixtures/releases/README.md says more.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

from api import Api
from run import (
    DNS_PORT,
    EDGE_PORT,
    HTTPS_PORT,
    ROOT,
    isolate,
    output,
    run_core,
    start_core,
    start_edges,
    start_servers,
    stop,
)
from sample_data import (
    add_objects,
    choose_beside_defaults,
    connect_edge,
    send_queries,
    wait_for,
)

# Collections of objects, and what is read for each feed.
COLLECTIONS = ("bundles", "edges", "feed-providers", "feeds", "forward-zones", "lookup-providers", "profiles", "proxies",
               "secrets", "sqs-queues", "trust-stores", "unifi/bindings", "unifi/controllers", "upstream-groups",
               "upstreams")
SINGLE = ("account", "alerts?limit=200", "identity", "logs/totals", "settings", "unifi/network-policies")
MISSING = object()


def read(api: Api) -> dict[str, object]:
    answers = {f"/{path}": api.call("GET", f"/{path}") for path in (*COLLECTIONS, *SINGLE)}
    for feed in answers["/feeds"]["items"]:
        path = f"/feeds/{urllib.parse.quote(feed['id'], safe='')}"
        answers[f"{path}/entries?limit=100"] = api.call("GET", f"{path}/entries?limit=100")
        if feed.get("picket"):
            # Without their texts, which any release may reword.
            rules = api.call("GET", f"{path}/picket-rules")
            answers[f"{path}/picket-rules"] = [{k: rule.get(k) for k in ("id", "on", "why")} for rule in rules]
    for profile in answers["/profiles"]["items"]:
        # What it sets itself. The rest follows the defaults of the release.
        path = f"/profiles/{urllib.parse.quote(profile['id'], safe='')}/resolved"
        answers[path] = {"stored": api.call("GET", path)["stored"]}
    answers["/feeds/manual-ignore/uses"] = api.call("GET", "/feeds/manual-ignore/uses")
    for bundle in ("commonignored", "ownignored", "noneignored"):
        for name in ("downloaded.example", "shared.example"):
            path = f"/bundles/{bundle}/explain?name={name}"
            answers[path] = {"outcome": api.call("GET", path)["outcome"]}
    return answers


def common(a: object, b: object) -> object:
    """What both say. A list counts only as a whole, or an entry could take the place of another."""
    if isinstance(a, dict) and isinstance(b, dict):
        both = {k: common(a[k], b[k]) for k in a if k in b}
        return {k: v for k, v in both.items() if v is not MISSING}
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        both = [common(x, y) for x, y in zip(a, b, strict=True)]
        return both if MISSING not in both else MISSING
    return a if type(a) is type(b) and a == b else MISSING


def write_schema(database: Path, out: Path) -> int:
    """Writes the statements that make the database's tables, indexes, views and triggers, as SQLite keeps
    them, for the upgrade step that starts from this release. Returns the schema's version."""
    with sqlite3.connect(database) as db:
        rows = db.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
                          "ORDER BY type = 'trigger', type = 'view', type = 'index', name")
        out.write_text("".join(f"{sql};\n" for (sql,) in rows), encoding="utf-8")
        return db.execute("PRAGMA user_version").fetchone()[0]


def analyzed(database: Path) -> bool:
    with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as db:
        return bool(db.execute("SELECT 1 FROM sqlite_master WHERE name = 'sqlite_stat1'").fetchone())


def quiet(api: Api) -> bool:
    """Every bundle is built."""
    return all(b["status"] == "ok" for b in api.call("GET", "/bundle-status"))


def record(out: Path, logs: Path, quick: bool) -> None:
    core = Path(os.environ.get("PICKET_CORE_BIN", ROOT / "target/ci/picket-core")).resolve()
    edge_binary = Path(os.environ.get("PICKET_TEST_EDGE_BIN", ROOT / "target/ci/picket-test-edge")).resolve()
    with tempfile.TemporaryDirectory(dir="/run") as tmp:
        work, processes = Path(tmp), []
        data = work / "core"
        try:
            ca = start_servers(work)
            api = start_core(processes, core, data, logs / "core.log")
            add_objects(api, ca, DNS_PORT, HTTPS_PORT)
            choose_beside_defaults(api)
            key, controller = start_edges(processes, edge_binary, output(core, "identity", "--data-dir", data).strip(), work, logs)
            connect_edge(api, key, controller)
            send_queries(api, EDGE_PORT)
            wait_for("every bundle built", lambda: quiet(api), 120)
            if not quick:
                wait_for("Core's statistics", lambda: analyzed(data / "core.db"), 600)
        finally:
            stop(processes)
        password = (data / "initial-password").read_text(encoding="utf-8").strip()
        both = []
        for i in range(2):
            processes = []
            try:
                api = run_core(processes, core, data, logs / f"core-again-{i}.log", password)
                wait_for("every bundle built", lambda api=api: quiet(api), 120)
                both.append(read(api))
            finally:
                stop(processes)
            time.sleep(1.1)  # so that times in whole seconds differ
        answers = common(*both)
        for path in COLLECTIONS:
            found = answers.get(f"/{path}")
            if not (found.get("items") if isinstance(found, dict) else found):
                raise RuntimeError(f"/{path} has nothing that stayed as it was")
        out.mkdir(parents=True, exist_ok=True)
        backup = work / "backup.tar.zst"
        output(core, "backup", "--data-dir", data, "--output", backup)
        shutil.move(backup, out / backup.name)
        subprocess.run(["tar", "--sort=name", "--owner=0", "--group=0", "--numeric-owner", "-C", work, "-czf",
                        out / "core.tar.gz", "core"], check=True)
        schema = {name: write_schema(data / f"{name}.db", out / f"{name}-schema.sql") for name in ("core", "metrics")}
    release = output(core, "--version").split()[-1]
    about = {"release": release, "schema": schema, "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    for name, value in (("answers", answers), ("about", about)):
        (out / f"{name}.json").write_text(json.dumps(value, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> int:
    isolate(__file__, *sys.argv[1:])
    quick = "--quick" in sys.argv[2:]
    if len(sys.argv) != 2 + quick:
        sys.exit("usage: release_data.py OUT [--quick]")
    logs = ROOT / "target/release-data"
    logs.mkdir(parents=True, exist_ok=True)
    record(Path(sys.argv[1]).resolve(), logs, quick)
    return 0


if __name__ == "__main__":
    sys.exit(main())
