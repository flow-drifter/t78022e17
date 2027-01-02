"""Schemathesis hooks: point most requests at objects that exist, and start from valid bodies.

Schemathesis alone invents ids and bodies, which Core refuses before it does any work. So most
requests get the id of an existing object, and most bodies are valid ones with one or two fields
replaced by what Schemathesis generated. The rest stay as generated.
"""

from __future__ import annotations

import base64
import copy
import json
import os
import random
from pathlib import Path
from urllib.parse import urlencode

import schemathesis
from api import PREFIX, Api

# Written by run.py.
RUN = json.loads(Path(os.environ["PICKET_RUN"]).read_text())
# The bodies that created the sample data, by kind.
SAMPLES: dict[str, list[dict]] = RUN["samples"]
EDGE: str = RUN["edge"]
CONTROLLER: dict[str, str] = RUN["controller"]

api = Api(RUN["ca"], RUN["cookie"], RUN["headers"])
rng = random.Random(RUN["seed"])
succeeded: set[str] = set()

EDGES = "/edges"
BINDINGS = "/unifi/bindings"
UPLOADS = "/plugin-uploads"

# Where to find the ids of objects that Core creates itself.
LISTS = {
    "alerts": ("/alerts?limit=50", "id"),
    "devices": ("/devices?limit=50", "key"),
    "logs": ("/logs?limit=50", "id"),
    "dnssec": ("/dnssec/results?limit=50", "id"),
    "queues": ("/queues", "id"),
    "feed-presets": ("/feed-presets", "id"),
}


def chance(probability: float) -> bool:
    return rng.random() < probability


def new_name() -> str:
    return f"new{rng.randrange(10**9)}"


def listed(path: str, key: str = "id") -> list:
    page = api.get(path) or []
    items = page["items"] if isinstance(page, dict) else page
    return [item[key] for item in items if item.get(key) is not None]


def one_of(values: list):
    return rng.choice(values) if values else None


def sample(kind: str) -> str:
    return rng.choice(SAMPLES[kind])["id"]


def new_object(kind: str) -> dict:
    """A copy of a sample under a new name."""
    body = copy.deepcopy(rng.choice(SAMPLES[kind]))
    name = body["id"] = new_name()
    if "name" in body:
        body["name"] = name
    if kind == "forward-zones":
        body["zone"] = f"{name}.example"
    if kind == "sqs-queues":
        body["queue_url"] += name
    return body


def new_edge() -> dict:
    return {"name": new_name(), "key": "SHA256:" + base64.b64encode(rng.randbytes(32)).decode().rstrip("=")}


def to_delete(kind: str) -> str:
    """The id of an object to delete, so that the samples stay."""
    if kind == "edges":
        # The test's second edge asks to join again once it is deleted.
        joined = [edge for edge in listed(EDGES) if edge != EDGE]
        return one_of(joined) or api.call("POST", EDGES, new_edge())["id"]
    body = new_object(kind)
    # A feed provider with files has feeds, and can't be deleted before them.
    body.pop("files", None)
    api.send("POST", f"/{kind}", body)
    return body["id"]


# --- Paths ------------------------------------------------------------------------------------


def existing_id(kind: str, path: str, method: str) -> str | int | None:
    if kind in LISTS:
        return one_of(listed(*LISTS[kind]))
    if kind == "plugin-uploads":
        # Core has one upload at a time, the newest.
        return api.call("POST", UPLOADS, BODIES[UPLOADS]({}))["id"]
    if method == "DELETE" and path == f"/{kind}/{{id}}":
        return to_delete(kind)
    if kind in ("edges", "diagnostics"):
        return EDGE
    if path == "/lookup-providers/{id}/test" and chance(0.7):
        return "lookupdns"
    return sample(kind)


def trial_bundle(profile: str) -> str | None:
    trials = (api.get(f"/profiles/{profile}") or {}).get("trial_bundles")
    if not trials:
        api.send("POST", f"/profiles/{profile}/trials", {"feed": f"feed{rng.randint(2, 5)}"})
        trials = (api.get(f"/profiles/{profile}") or {}).get("trial_bundles")
    return one_of(trials or [])


def existing_path(path: str, method: str, names: set[str]) -> dict:
    """Values for the path's parameters that name something that exists."""
    if path == "/secrets/{name}":
        name = new_name()
        if method == "DELETE":
            api.call("PUT", f"/secrets/{name}", {"value": "x"})
        return {"name": name}
    if "fp" in names:
        return {"fp": one_of(listed("/edges/pending", "key_path"))}
    if "edge" in names:
        return {"edge": EDGE}
    if "module" in names:
        return {"module": one_of(["http_json", "dns"] if "lookup" in path else ["http", "github", "gitlab", "misp"])}
    if "id" not in names:
        return {}
    found = {"id": existing_id(path.split("/")[1], path, method)}
    if "run" in names:
        found["run"] = one_of(listed(f"/feeds/{found['id']}/runs?limit=20"))
    if "record" in names:
        found["record"] = one_of(listed(f"/alerts/{found['id']}/evidence?limit=20"))
    if "allow" in names:
        found["allow"] = one_of(listed("/allow-grants?limit=50"))
    if "bundle" in names:
        found["bundle"] = trial_bundle(found["id"])
    return found


# --- Bodies -----------------------------------------------------------------------------------


def generation() -> str:
    return api.call("GET", f"/unifi/controllers/{EDGE}")["generation"]


def binding(_: dict) -> dict:
    network = CONTROLLER["network"]
    here = [b for b in api.get(BINDINGS) or [] if b["edge"] == EDGE and b["object"] == network]
    current = here[0] if here else {}
    change = {"edge": EDGE, "generation": generation(), "object": network, "profile": sample("profiles")}
    # What the change started from, else it is refused.
    return {"upsert": [change | ({"id": current["id"]} if current else {})],
            "base": {b["id"]: b["profile"] for b in here}}


def network_policy(_: dict) -> dict:
    network = CONTROLLER["network"]
    rows = api.get(f"/unifi/network-policies?edge={EDGE}") or []
    base = next((r["policy"] for r in rows if r["network"] == network), {"network": network})
    return {"edge": EDGE, "generation": generation(), "base": base,
            "policy": {"network": network, "destination": one_of(["off", "monitor", "enforce"])}}


def unifi_write(_: dict) -> dict:
    mac = one_of(listed("/unifi/devices", "mac") + listed("/unifi/known-devices", "mac")) or "02:00:00:00:00:02"
    operation = one_of([
        {"rename_client": {"mac": mac, "name": "Sample"}},
        {"rename_device": {"mac": mac, "name": "Sample"}},
        {"set_profiles": {"mac": mac, "profile": sample("profiles")}},
    ])
    return {"edge": EDGE, "generation": generation(), "op": operation}


def preview(_: dict) -> dict:
    return {"edge": EDGE, "device": f"127.0.0.{rng.randint(2, 9)}", "name": one_of(["ads0.example", "good.example"]),
            "qtype": one_of(["A", "AAAA", "HTTPS"]), "policy": one_of(["serving", "published", "saved"])}


def accept_run(params: dict) -> dict:
    run = api.get(f"/feeds/{params['id']}/runs/{params['run']}") or {}
    return {"blob": run.get("blob")}


# Valid bodies for the path's parameters. Other paths create or replace an object of SAMPLES.
BODIES = {
    "/alerts/resolve": lambda _: {"ids": listed("/alerts?limit=2") or [1]},
    EDGES: lambda _: new_edge(),
    "/edges/pending/{fp}/approve": lambda _: {"name": new_name()},
    "/edges/{id}/allows": lambda _: {"record": one_of(listed("/logs?limit=50")), "duration_s": 600},
    "/edges/{id}/allows/{allow}/revoke": lambda _: {},
    "/edges/{id}/flush": lambda _: {},
    "/edges/{id}/update": lambda _: {},
    "/feed-providers-add-url": lambda _: {"url": f"https://127.0.0.1:8099/{new_name()}.txt"},
    "/feeds/{id}/file/lines": lambda _: {"lines": [f"||{new_name()}.example^"]},
    "/feeds/{id}/parser-replay": lambda _: {},
    "/feeds/{id}/runs/{run}/accept": accept_run,
    "/lookup-providers/{id}/flush": lambda _: {},
    "/lookup-providers/{id}/test": lambda _: {},
    UPLOADS: lambda _: {"size": rng.randrange(1, 1 << 20)},
    "/preview": preview,
    "/profiles/{id}/trials": lambda _: {"feed": f"feed{rng.randint(2, 5)}"},
    "/profiles/{id}/trials/{bundle}/promote": lambda _: {"into": one_of(["bundle1", "bundle2", "bundle3"])},
    "/secrets/{name}": lambda _: {"value": "x"},
    BINDINGS: binding,
    "/unifi/controllers/{edge}": lambda _: {
        "url": CONTROLLER["url"], "pin_sha256": CONTROLLER["pin_sha256"], "api_key_secret": "unifi"},
    "/unifi/network-policies": network_policy,
    "/unifi/writes": unifi_write,
}


def valid_body(path: str, method: str, params: dict) -> dict | None:
    if path in BODIES:
        return BODIES[path](params)
    kind = path.split("/")[1]
    if method == "POST" and path == f"/{kind}" and kind in SAMPLES:
        return new_object(kind)
    if method == "PUT" and path == f"/{kind}/{{id}}":
        body = api.get(f"/{kind}/{params['id']}")
        if body:
            body.pop("status", None)
            body.pop("gateway_id", None)
        return body
    return None


def set_body(case, path: str) -> None:
    body = valid_body(path, case.method, case.path_parameters or {})
    if body is None:
        return
    generated = [k for k in case.body if k != "id"] if isinstance(case.body, dict) else []
    if generated and chance(0.65):
        for field in rng.sample(generated, min(len(generated), rng.choice([1, 1, 2]))):
            body[field] = case.body[field]
    case.body = body
    case.media_type = "application/json"


def set_upload(case, path: str) -> None:
    """Uploads and imports of a feed's file take plain text and the version they replace."""
    if chance(0.6):
        case.media_type = "text/plain"
        case.body = f"||{new_name()}.example^\n||shared.example^\n"
    if path == "/feeds/import":
        case.query = {"id": new_name()}
        return
    version = (api.get(f"/feeds/{case.path_parameters['id']}/file") or {}).get("version")
    case.query = {"base_version": version} if version else {}
    if path.endswith("/import"):
        case.query["mode"] = one_of(["replace", "merge"])


# --- Queries ----------------------------------------------------------------------------------

# Optional conditions on the current state, which generated values never meet.
CONDITIONS = ("base_revision", "bundle_revision", "base_version", "revision", "source_version", "expect_bundles",
              "expect_profiles", "expect_action", "expect_rule_type", "cursor")


def set_query(case, path: str) -> None:
    query = case.query
    if chance(0.6):
        for name in CONDITIONS:
            query.pop(name, None)
    if case.method != "GET" or chance(0.2):
        return
    if path in ("/metrics", "/query-summary", "/queues/{id}"):
        query.pop("from", None)
        query.pop("to", None)
    if path == "/metrics":
        query["series"] = one_of(["queries", "latency_us.p50", "upstream.queries,cache_hits", "upstream.up0.queries"])
    if path == "/query-summary":
        query.pop("device", None)
        query["profile"] = sample("profiles")
    if path == "/references":
        kind = one_of(list(SAMPLES))
        query["kind"] = "proxy" if kind == "proxies" else kind.removesuffix("s").replace("-", "_")
        query["id"] = sample(kind)
    if "edge" in query:
        query["edge"] = one_of(["all", EDGE])


# The HTTP server under Core takes an address of 65,534 bytes at most, and answers a longer one itself, with an
# empty 414. This leaves room for the path.
MAX_QUERY = 60_000


def fit_query(query: dict) -> None:
    """Drops the longest values until the address is one that Core gets to see: a character can take 12 bytes."""
    while len(urlencode(query, doseq=True)) > MAX_QUERY:
        del query[max(query, key=lambda name: len(urlencode({name: query[name]}, doseq=True)))]


# --- Hooks ------------------------------------------------------------------------------------


@schemathesis.hook
def before_call(_context, case, **_kwargs) -> None:
    path = case.path.removeprefix(PREFIX)
    # Core refuses a write without these headers before it looks at anything else.
    case.headers = {**(case.headers or {}), **api.headers}
    if case.path_parameters and chance(0.92):
        found = existing_path(path, case.method, set(case.path_parameters))
        case.path_parameters.update({k: v for k, v in found.items() if v is not None})
    if case.query is None:
        case.query = {}
    set_query(case, path)
    if case.method in ("POST", "PUT") and chance(0.88):
        if path in ("/feeds/{id}/file", "/feeds/{id}/import", "/feeds/import"):
            set_upload(case, path)
        else:
            set_body(case, path)
    fit_query(case.query)


@schemathesis.hook
def after_call(_context, case, response) -> None:
    label = case.operation.label
    if 200 <= response.status_code < 300 and label not in succeeded:
        succeeded.add(label)
        with Path(RUN["succeeded"]).open("a") as file:
            file.write(label + "\n")
