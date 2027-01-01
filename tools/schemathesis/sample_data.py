"""Fills a new Core with valid objects through its API, so that most operations have something to
act on. Any refusal ends the run: with less data, Schemathesis would test less without saying so."""

from __future__ import annotations

import socket
import struct
import time
import urllib.parse
from collections.abc import Callable

from api import Api

BLOCKLIST = "||ads{}.example^\n||shared.example^\n||tracker.example^$important\n@@||good.example^\n192.0.2.7\n"
SURICATA = (
    'alert dns any any -> any any (msg:"x"; dns.query; content:"suri.example"; nocase; sid:1000001; rev:1;)\n'
)


def wait_for(what: str, probe: Callable[[], object], seconds: int = 60):
    """The first truthy answer of `probe`."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if found := probe():
            return found
        time.sleep(0.2)
    raise TimeoutError(f"{what}: nothing after {seconds} s")


def add_objects(api: Api, ca: str, dns_port: int, https_port: int) -> dict[str, list[dict]]:
    """Returns the body of each object it created, by kind."""
    created: dict[str, list[dict]] = {}

    def add(kind: str, name: str, **fields: object) -> None:
        # A forward zone has no name.
        body = {"id": name, **({} if kind == "forward-zones" else {"name": name}), **fields}
        api.call("POST", f"/{kind}", body)
        created.setdefault(kind, []).append(body)

    for name in ("unifi", "credential", "spare1", "spare2"):
        api.call("PUT", f"/secrets/{name}", {"value": "not-a-real-value"})
    credential = "${secret:credential}"

    # Four of most kinds: requests change and delete some while others refer to them.
    for i in range(4):
        add("upstreams", f"up{i}", protocol="udp", ip="127.0.0.1", port=dns_port, operator="local")
    add("upstreams", "updoh", protocol="doh", ip="192.0.2.53", port=443, tls_host="resolver.example",
        path="/dns-query", operator="x")
    for i in range(4):
        add("upstream-groups", f"group{i}", upstreams=[f"up{i}"])
    add("upstream-groups", "encrypted", preset={"id": "quad9", "params": {"transport": "dot"}})
    for i in range(4):
        add("proxies", f"proxy{i}", protocol="socks5", address="127.0.0.1:1080",
            authentication={"username": "core", "password_secret": credential})
        add("sqs-queues", f"queue{i}", queue_url=f"https://sqs.eu-west-1.amazonaws.com/123456789012/q{i}",
            access_key_id=credential, secret_access_key=credential)
        add("forward-zones", f"zone{i}", zone=f"corp{i}.example", group="group0")
        add("trust-stores", f"ca{i}", pem=ca)
    for i in range(4):
        add("lookup-providers", f"lookup{i}", module="http_json", trust_store="ca0", config={
            "url": f"https://127.0.0.1:{https_port}/risk/{{domain}}",
            "verdict": {"path": "$.risk", "block_if": ">= 7"},
        })
    add("lookup-providers", "lookupdns", module="dns", preset={"id": "quad9"},
        config={"servers": {"group": "encrypted"}})

    # Blocks by a security feed raise alerts; those by a privacy feed don't.
    for i in range(6):
        add("feeds", f"feed{i}", format="adblock", category="security" if i < 3 else "privacy")
        api.call("PUT", f"/feeds/feed{i}/file", BLOCKLIST.format(i))
        version = urllib.parse.quote(api.call("GET", f"/feeds/feed{i}/file")["version"])
        api.call("PUT", f"/feeds/feed{i}/file?base_version={version}", BLOCKLIST.format(i) + "||second.example^\n")
    add("feeds", "feedplain", format="plain", category="privacy", format_options={"domains_as": "subdomains"})
    api.call("PUT", "/feeds/feedplain/file", "plain.example\nshared.example\n")
    add("feeds", "feedsuricata", format="suricata", category="security")
    api.call("PUT", "/feeds/feedsuricata/file", SURICATA)
    for i in range(4):
        add("feed-providers", f"provider{i}", module="http", trust_store="ca0",
            config={"url": f"https://127.0.0.1:{https_port}/list{i}.txt"},
            files=[{"match": "response", "feed": {"name": f"download{i}", "format": "adblock"}}],
            trigger={"kind": "cron", "cron": "0 */6 * * *"})

    for i in range(4):
        add("bundles", f"bundle{i}", purpose="block",
            feeds=[{"feed": "feed0"}, {"feed": f"feed{i + 1}"}, {"feed": "feedplain"}])
    add("bundles", "bundleallow", purpose="allow", feeds=[{"feed": "feed5"}])
    # Every stored choice once that isn't a default: the upgrade tests can only miss a renamed one that no data has.
    add("upstreams", "uptcp", protocol="tcp", ip="127.0.0.99", port=53, operator="y")
    add("upstreams", "updot", protocol="dot", ip="192.0.2.55", port=853, tls_host="dot.example", operator="z")
    for strategy, member in (("fastest", "uptcp"), ("failover", "updot")):
        add("upstream-groups", strategy, upstreams=[member], strategy=strategy)
    add("forward-zones", "zonedefault", zone="fallback.example", group="group0", fallback="default")
    add("proxies", "proxyhttp", protocol="http", address="127.0.0.1:3128")
    add("feeds", "feedhosts", format="hosts", category="mixed")
    api.call("PUT", "/feeds/feedhosts/file", "0.0.0.0 hosts.example\n")
    for purpose in ("reference", "lookup_scope"):
        add("bundles", purpose, purpose=purpose, feeds=[{"feed": "feedplain"}])
    add("lookup-providers", "lookupclosed", module="http_json", trust_store="ca0", category="privacy", fail_mode="closed",
        config={"url": f"https://127.0.0.1:{https_port}/risk/{{domain}}",
                "verdict": {"path": "$.risk", "block_if": ">= 7"}})
    add("profiles", "choices", upstream_group="failover", block=["bundle0"], colour="pink", private_reverse="upstream",
        response_checks="all", query_log="blocked_and_problems")
    for i in range(4):
        add("profiles", f"profile{i}", upstream_group="group0", block=["bundle0"], allow=["bundleallow"],
            forward_zones=["zone0"], lookup_providers=[], temporary_allows={"self_service": True})
        api.call("POST", f"/profiles/profile{i}/trials", {"feed": f"feed{i % 3 + 3}"})
    # Core tries each new provider at once. This also proves that it accepts the server's certificate.
    wait_for("a download", lambda: api.call("GET", "/feed-providers/provider0/status").get("last_ok"))
    return created


def choose_beside_defaults(api: Api) -> None:
    """What an admin can set apart from Picket's own defaults, which every release may change. Call it after
    `add_objects`. Only for the data of a release: generated requests don't need it."""
    # A rule of Picket's own lists, and a feed that Picket gives a system bundle.
    api.call("PUT", "/feeds/picket--block/picket-rules/firefox-dns-over-https", {"on": False})
    off, bundle = "picket--lookup-exclude", api.call("GET", "/bundles/lookup-exclude")
    bundle["feeds"] = [f for f in bundle["feeds"] if f["feed"] != off]
    api.call("PUT", "/bundles/lookup-exclude", {**bundle, "picket_off": [off]})
    # The default profile follows Picket's upstream group. This one names the same group itself.
    default = api.call("GET", "/profiles/default")["upstream_group"]
    api.call("POST", "/profiles", {"id": "pinned", "name": "pinned", "upstream_group": default})

    # The three ways a block bundle can ignore rules of a provider's list, which has downloaded.example and
    # shared.example: by the common ignores, which take the first, by its own, which take the second, or not.
    rule = urllib.parse.quote("||downloaded.example^")
    api.call("POST", "/feeds", {"id": "ownignored", "name": "ownignored", "format": "plain", "category": "mixed"})
    api.call("PUT", "/feeds/ownignored/file", "shared.example\n")
    api.call("POST", "/bundles", {"id": "ownignores", "name": "ownignores", "purpose": "ignore",
                                  "feeds": [{"feed": "ownignored"}]})
    for name, ignore in (("commonignored", None), ("ownignored", {"bundle": "ownignores"}), ("noneignored", {"bundle": None})):
        api.call("POST", "/bundles", {"id": name, "name": name, "purpose": "block", "feeds": [{"feed": "provider0"}],
                                      "ignore": ignore})
    preview = f"/ignore-preview?feed=provider0&bundle=commonignored&rule={rule}"
    wait_for("the rules of a download", lambda: api.call("GET", preview)["rules"])
    entry = api.call("GET", preview)["entry"]

    # Rules with a comment at the end of their line, as the console saves them.
    for feed, line in (("manual-ignore", entry), ("manual-block", "||commented.example^"),
                       ("manual-allow", "@@||commented-allow.example^")):
        api.call("POST", f"/feeds/{feed}/file/lines", {"lines": [f"{line}  # why it is here"]})


def connect_edge(api: Api, key: str, controller: dict[str, str]) -> str:
    """Approves the test edge and gives the network of its simulated UniFi controller a profile.

    Returns the edge's id."""
    pending = wait_for("the edge asking to join", lambda: next(
        (e for e in api.call("GET", "/edges/pending")["items"] if e["key"] == key), None))
    path = urllib.parse.quote(pending["key_path"], safe="")
    edge = api.call("POST", f"/edges/pending/{path}/approve", {"name": "edge0"})["id"]
    api.call("PUT", "/secrets/unifi", {"value": controller["api_key"]})
    generation = api.call("PUT", f"/unifi/controllers/{edge}", {
        "url": controller["url"], "pin_sha256": controller["pin_sha256"], "api_key_secret": "unifi",
    })["generation"]
    wait_for("the edge reading its controller", lambda: any(
        e["edge"] == edge and (e.get("site") or {}).get("read_id") for e in api.call("GET", "/unifi/status")["edges"]))
    change = {"upsert": [
        {"edge": edge, "generation": generation, "object": controller["network"], "profile": "profile0"},
    ], "base": {}}
    api.call("POST", "/unifi/bindings", change)
    return edge


def query(port: int, name: str, qtype: int, client: str) -> int | None:
    """Asks the edge on `port` as `client`: the response code, or None without an answer."""
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    packet = struct.pack(">6H", 0x1234, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">2H", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((client, 0))
        s.settimeout(2)
        try:
            s.sendto(packet, ("127.0.0.1", port))
            return s.recv(4096)[3] & 0xF
        except OSError:
            return None


def send_queries(api: Api, port: int) -> None:
    """Fills the logs, alerts and devices."""
    wait_for("the edge applying the profile", lambda: query(port, "ok.example", 1, "127.0.0.2") == 0)
    names = ("ads0", "ads1", "plain", "good", "shared", "a.corp0", "ok", "ads3")
    for i in range(20):
        for name in names:
            for qtype in (1, 28, 65):  # A, AAAA, HTTPS
                query(port, f"{name}.example", qtype, f"127.0.0.{i + 2}")
    for path in ("/logs?limit=1", "/alerts?limit=1", "/devices?limit=1"):
        wait_for(f"items in {path}", lambda path=path: api.call("GET", path)["items"])
