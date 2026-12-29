"""Helpers for check-packages.sh stage E2 (#166): core's UI API and DNS over UDP.

Standard library only, so it runs on a fresh runner. The shell script does what needs root,
systemd and the packages; this file talks to core and to the edge's DNS listener:

  upstream PORT LOG          a DNS server on 127.0.0.1:PORT that answers every name under
                             e2.picket.example.org with ALLOWED_ADDRESS and logs each name it is asked
  lan GATEWAY CLIENT         (root) makes a LAN whose one client is a network namespace: each side's
                             address and prefix
  expect HOST:PORT NAME allowed|blocked
                             (root) asks the edge for NAME (A) from that client and checks the answer
  reach CLIENT SERVER NAME   (root) sends the start of a TLS connection for NAME from that client to SERVER
  read-names EDGE on|off     switches the edge's reader of connection names, and waits until it works
  wait-recent EDGE COUNT     until the reader saw COUNT connections to a blocked name, and no more, which the edge
                             holds back as recent changes for minutes after its start
  enroll NAME                approves the one pending edge as NAME; prints its id
  policy EDGE UPSTREAM_PORT CONTROLLER
                             connects EDGE to the UniFi controller CONTROLLER names (the file
                             `picket-test-edge controller` wrote) and gives its network the
                             default profile, with the policy E2 checks: an upstream group with
                             the local server above, BLOCKED_NAME in the manual block feed, and automatic updates off for
                             EDGE (the update E2 makes is the operator's)
  edge-id NAME               the id of the edge named NAME
  edge-port                  core's edge API port (settings)
  wait-online EDGE yes|no SECONDS
  wait-running EDGE VERSION SECONDS
                             until the edge is online and its hello reports release VERSION
  wait-applied EDGE SECONDS [NAME]
                             until the edge runs everything core names for it (rollout applied), a block list
                             with NAME included
  versions EDGE CORE RUNNING RELATION NEXT
                             what the edge's page shows of releases (`-` for "not reported")
  update EDGE                asks for the offered release (POST edges/{id}/update); prints its id
  update-refused EDGE        the same must be refused as a downgrade (409 would_downgrade)
  block NAME                 adds NAME to the manual block feed. The list is built after that: wait-applied
  remember FILE              writes down what E3 compares after an upgrade: who core is, the edges and the
                             policy above
  unchanged FILE             core still says the same

API calls read core's address from PICKET_E2_BASE (https://127.0.0.1:8443) and the session
cookie from the curl cookie file PICKET_E2_COOKIES (check-packages.sh signs in). They verify core's
certificate (#55), as scripts/core-curl.sh does: PICKET_E2_CA is core's LAN CA root (lanca/ca.crt
in its data directory), PICKET_E2_TLS_NAME a name its web certificate carries
(`core-curl.sh --tls-name`) and PICKET_E2_CERT that certificate (lanca/web.crt), which the server's
must be. The certificate never names loopback, so the request goes to PICKET_E2_BASE with its
Host, and TLS checks the certificate against PICKET_E2_TLS_NAME.
"""

from __future__ import annotations

import http.client
import json
import os
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import NamedTuple

ZONE = "e2.picket.example.org"
ALLOWED_NAME = f"allowed.{ZONE}"
BLOCKED_NAME = f"blocked.{ZONE}"
ALLOWED_ADDRESS = "192.0.2.80"
LAN_LINK = "picket-lan"
LAN_NETNS = f"/run/netns/{LAN_LINK}"
HTTP_TIMEOUT = 20
# Of core's API.
EDGES = "/edges"
PROFILE = "/profiles/default"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def fail(msg: str) -> None:
    print(f"package-transitions: {msg}", file=sys.stderr)
    sys.exit(1)


# --- DNS ---------------------------------------------------------------------------------------


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not 0 < len(raw) < 64:
            raise ValueError(f"bad label in {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\0"


def read_name(msg: bytes, off: int) -> tuple[str, int]:
    """The name at `off` and the offset after it (compression pointers followed, bounded)."""
    labels: list[str] = []
    end = None
    for _ in range(128):
        n = msg[off]
        if n & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((n & 0x3F) << 8) | msg[off + 1]
            continue
        if n == 0:
            return ".".join(labels).lower(), (end if end is not None else off + 1)
        labels.append(msg[off + 1 : off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    raise ValueError("name loop")


def query(server: tuple[str, int], name: str, qtype: int = 1) -> tuple[str, list[str]]:
    """Asks `server` for `name` over UDP: the rcode and the A addresses of the answer section."""
    qid = secrets.randbelow(1 << 16)
    packet = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack(">HH", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.sendto(packet, server)
        while True:
            msg, _ = s.recvfrom(65535)
            if len(msg) >= 12 and struct.unpack(">H", msg[:2])[0] == qid:
                break
    _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    for _ in range(qd):
        _, off = read_name(msg, off)
        off += 4
    addresses = []
    for _ in range(an):
        _, off = read_name(msg, off)
        rtype, _, _, rdlen = struct.unpack(">HHIH", msg[off : off + 10])
        off += 10
        if rtype == 1 and rdlen == 4:
            addresses.append(socket.inet_ntoa(msg[off : off + 4]))
        off += rdlen
    return RCODES.get(flags & 0xF, str(flags & 0xF)), addresses


def answer(msg: bytes) -> tuple[bytes, str] | None:
    """The stub upstream's reply to `msg`, and the name asked."""
    if len(msg) < 12:
        return None
    qid, flags, qd, _, _, _ = struct.unpack(">HHHHHH", msg[:12])
    if flags & 0x8000 or qd != 1:
        return None
    name, off = read_name(msg, 12)
    qtype, qclass = struct.unpack(">HH", msg[off : off + 4])
    question = msg[12 : off + 4]
    ours = name == ZONE or name.endswith("." + ZONE)
    records = b""
    if ours and qtype == 1 and qclass == 1:
        records = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + socket.inet_aton(ALLOWED_ADDRESS)
    rcode = 0 if ours else 3
    head = struct.pack(">HHHHHH", qid, 0x8180 | rcode, 1, 1 if records else 0, 0, 0)
    return head + question + records, name


def upstream(port: int, log: str) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", port))
        print(f"answering {ZONE} on 127.0.0.1:{port}", flush=True)
        while True:
            msg, peer = s.recvfrom(65535)
            try:
                reply = answer(msg)
            except (ValueError, IndexError, struct.error):
                continue
            if reply is None:
                continue
            with open(log, "a", encoding="utf-8") as f:
                f.write(reply[1] + "\n")
            s.sendto(reply[0], peer)


def lan(gateway: str, client: str) -> None:
    # This isolated link has exactly two peers. Give them locally administered
    # addresses derived from the fixture IPs so neither depends on host link policy.
    gateway_ip = gateway.split("/")[0]
    client_ip = client.split("/")[0]
    gateway_mac = (b"\x02\x00" + socket.inet_aton(gateway_ip)).hex(":")
    client_mac = (b"\x02\x00" + socket.inet_aton(client_ip)).hex(":")
    if not os.path.exists(LAN_NETNS):
        for command in (
            f"netns add {LAN_LINK}",
            f"link add {LAN_LINK} address {gateway_mac} type veth peer name eth0 address {client_mac} netns {LAN_LINK}",
            f"addr add {gateway} dev {LAN_LINK}",
            f"link set {LAN_LINK} up",
            f"-n {LAN_LINK} addr add {client} dev eth0",
            f"-n {LAN_LINK} link set eth0 up",
        ):
            subprocess.run(["ip", *command.split()], check=True)
    # Edge needs the client's neighbour entry. A one-way datagram does not
    # guarantee either peer still has the right entry when the DNS checks run.
    for command in (
        f"neigh replace {client_ip} lladdr {client_mac} nud permanent dev {LAN_LINK}",
        f"-n {LAN_LINK} neigh replace {gateway_ip} lladdr {gateway_mac} nud permanent dev eth0",
    ):
        subprocess.run(["ip", *command.split()], check=True)


def enter_lan() -> None:
    """Continue as the LAN's client."""
    fd = os.open(LAN_NETNS, os.O_RDONLY)
    os.setns(fd, os.CLONE_NEWNET)
    os.close(fd)


def expect(server: str, name: str, want: str) -> None:
    host, port = server.rsplit(":", 1)
    try:
        rcode, addresses = query((host, int(port)), name)
    except OSError as e:
        fail(f"{name}: no answer from {server}: {e}")
    got = f"{rcode} {','.join(addresses) or '-'}"
    print(f"{name}: {got}")
    if want == "allowed":
        ok = rcode == "NOERROR" and addresses == [ALLOWED_ADDRESS]
    else:
        # The profile's block_response is null_ip (the default): 0.0.0.0; NXDOMAIN also blocks.
        ok = rcode == "NXDOMAIN" or (rcode == "NOERROR" and addresses == ["0.0.0.0"])
    if not ok:
        fail(f"{name}: expected {want}, got {got}")


def checksum(data: bytes) -> int:
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def reach(client: str, server: str, name: str) -> None:
    """One packet with a ClientHello, as if the handshake had been before the rule was there: nobody answers."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    context = ssl.create_default_context()
    # A hybrid key exchange would need a second packet.
    context.set_ecdh_curve("prime256v1")
    tls = context.wrap_bio(incoming, outgoing, server_hostname=name)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass  # It waits for an answer: the hello is written.
    hello = outgoing.read()
    port = 20000 + secrets.randbelow(40000)
    head = struct.pack("!HHIIBBH", port, 443, 1000, 1000, 5 << 4, 0x18, 64240)
    pseudo = socket.inet_aton(client) + socket.inet_aton(server) + struct.pack("!HH", 6, 20 + len(hello))
    whole = pseudo + head + bytes(4) + hello
    packet = head + struct.pack("!HH", checksum(whole + bytes(len(whole) % 2)), 0) + hello
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP) as s:
        s.sendto(packet, (server, 0))


# --- Core's UI API -----------------------------------------------------------------------------


def session_cookie() -> str:
    path = os.environ["PICKET_E2_COOKIES"]
    with open(path, encoding="utf-8") as f:
        for line in f:
            fields = line.rstrip("\n").split("\t")
            if len(fields) == 7 and fields[5].endswith("picket-session"):
                return f"{fields[5]}={fields[6]}"
    fail(f"no picket-session cookie in {path}")
    return ""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP redirects so session cookies never leave the loopback Core."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"unexpected redirect ({code}) to {newurl}",
            headers,
            fp,
        )


def _validate_base_url(base: str) -> str:
    parsed = urllib.parse.urlparse(base)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in LOOPBACK_HOSTS:
        fail(f"PICKET_E2_BASE must be an https loopback origin, got {base!r}")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        fail(f"PICKET_E2_BASE must not carry credentials, query or fragment: {base!r}")
    return base.rstrip("/")


class CoreTLS(NamedTuple):
    """How API calls verify core (#55): its LAN CA root as the only trust anchor, hostname checks
    on against `name`, a name its web certificate carries (it never names loopback), and that
    certificate itself, the first in `cert_file`, read again for every connection."""

    context: ssl.SSLContext
    name: str
    cert_file: str


def _first_cert_der(path: str) -> bytes:
    with open(path, encoding="ascii") as f:
        pem = f.read()
    begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
    start = pem.find(begin)
    stop = pem.find(end, start)
    if start < 0 or stop < 0:
        raise ssl.SSLError(f"no certificate in {path}")
    return ssl.PEM_cert_to_DER_cert(pem[start : stop + len(end)])


class _CoreHTTPSConnection(http.client.HTTPSConnection):
    """Connects to the loopback address of the URL and verifies core's certificate (CoreTLS)."""

    def __init__(self, *args, core_tls: CoreTLS, **kwargs) -> None:
        super().__init__(*args, context=core_tls.context, **kwargs)
        self._core_tls = core_tls

    def connect(self) -> None:
        http.client.HTTPConnection.connect(self)
        sock = self._core_tls.context.wrap_socket(self.sock, server_hostname=self._core_tls.name)
        self.sock = sock
        # The same root signs the edges' certificates: only core's own certificate will do.
        if sock.getpeercert(binary_form=True) != _first_cert_der(self._core_tls.cert_file):
            sock.close()
            raise ssl.SSLCertVerificationError(1, f"core's certificate is not the one in {self._core_tls.cert_file}")


class _CoreHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, core_tls: CoreTLS) -> None:
        super().__init__(context=core_tls.context)
        self._core_tls = core_tls

    def https_open(self, req):
        return self.do_open(_CoreHTTPSConnection, req, core_tls=self._core_tls)


def _core_tls() -> CoreTLS:
    cafile = os.environ.get("PICKET_E2_CA", "")
    name = os.environ.get("PICKET_E2_TLS_NAME", "")
    cert_file = os.environ.get("PICKET_E2_CERT", "")
    if not cafile or not name or not cert_file:
        fail(
            "PICKET_E2_CA (core's LAN CA root), PICKET_E2_TLS_NAME (a name its web certificate "
            "carries) and PICKET_E2_CERT (that certificate) must be set"
        )
    try:
        ctx = ssl.create_default_context(cafile=cafile)
    except OSError as e:  # ssl.SSLError included
        fail(f"PICKET_E2_CA {cafile!r}: {e}")
    return CoreTLS(ctx, name, cert_file)


def _build_loopback_opener(core_tls: CoreTLS) -> urllib.request.OpenerDirector:
    """Build an HTTPS-only, no-proxy, non-redirecting opener for the local test Core."""
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler({}),
        urllib.request.UnknownHandler(),
        _CoreHTTPSHandler(core_tls),
        urllib.request.HTTPDefaultErrorHandler(),
        _NoRedirectHandler(),
        urllib.request.HTTPErrorProcessor(),
    ):
        opener.add_handler(handler)
    return opener


def api(method: str, path: str, body: object | None = None, ok: tuple[int, ...] = (200, 201, 204)) -> tuple[int, object]:
    base = _validate_base_url(os.environ.get("PICKET_E2_BASE", "https://127.0.0.1:8443"))
    if not path.startswith("/") or path.startswith("//"):
        fail(f"invalid API path: {path!r}")
    url = base + "/api/ui/v1" + path
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Cookie", session_cookie())
    req.add_header("X-Picket-UI", "1")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    opener = _build_loopback_opener(_core_tls())
    try:
        with opener.open(req, timeout=HTTP_TIMEOUT) as r:
            status, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    except urllib.error.URLError as e:
        fail(f"{method} {path}: {getattr(e.reason, 'strerror', None) or e.reason}")
    value = json.loads(raw) if raw else None
    if status not in ok:
        fail(f"{method} {path}: {status} {raw[:500]!r}")
    return status, value


def get(path: str) -> dict:
    return api("GET", path)[1]  # type: ignore[return-value]


def until(seconds: int, what: str, probe) -> object:
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if last:
            return last
        time.sleep(2)
    fail(f"{what}: not within {seconds} s")
    return None


def enroll(name: str) -> None:
    def pending():
        items = get("/edges/pending").get("items", [])
        return items if len(items) == 1 else None

    items = until(180, "exactly one pending edge key", pending)
    key_path = items[0]["key_path"]  # type: ignore[index]
    api("POST", f"/edges/pending/{key_path}/approve", {"name": name})
    edges = [e for e in get(EDGES).get("items", []) if e.get("name") == name]
    if len(edges) != 1:
        fail(f"no edge named {name} after the approval")
    print(edges[0]["id"])


def connect(edge: str, controller: str) -> None:
    """Connect the edge to its controller, and bind the one network it reads to a profile."""
    with open(controller, encoding="utf-8") as f:
        c = json.load(f)
    api("PUT", "/secrets/e2_unifi", {"value": c["api_key"]})
    settings = {"url": c["url"], "api_key_secret": "e2_unifi", "pin_sha256": c["pin_sha256"]}
    generation = api("PUT", f"/unifi/controllers/{edge}", settings)[1]["generation"]  # type: ignore[index]
    until(120, "the edge has read its UniFi controller",
          lambda: unifi_status(edge).get("site", {}).get("read_id"))
    # The network has no assignment yet: `base` names those a save starts from.
    binding = {"edge": edge, "generation": generation, "object": c["network"], "profile": "default"}
    api("POST", "/unifi/bindings", {"base": {}, "upsert": [binding]})


def unifi_status(edge: str) -> dict:
    return next((e for e in get("/unifi/status")["edges"] if e["edge"] == edge), {})


def policy(edge: str, upstream_port: int, controller: str) -> None:
    connect(edge, controller)
    api(
        "POST",
        "/upstreams",
        {"id": "e2-local", "name": "E2 local resolver", "protocol": "udp", "ip": "127.0.0.1",
         "port": upstream_port, "operator": "lan"},
    )
    api("POST", "/upstream-groups", {"id": "e2-local", "name": "E2 local resolver", "upstreams": ["e2-local"]})
    profile = get(PROFILE)
    profile["upstream_group"] = "e2-local"
    api("PUT", PROFILE, profile)
    # Both names match the block bundle. Only the allow bundle can rescue ALLOWED_NAME.
    api("POST", "/feeds/manual-allow/file/lines", {"lines": [f"||{ALLOWED_NAME}^"]})
    api("POST", "/feeds/manual-block/file/lines", {"lines": [f"||{BLOCKED_NAME}^", f"||{ALLOWED_NAME}^"]})
    e = get(f"/edges/{edge}")
    for view in ("status", "gateway_id"):
        e.pop(view, None)
    # Edge settings are flattened into the edge object (EdgeDef `#[serde(flatten)] settings`).
    e["auto_update"] = False
    api("PUT", f"/edges/{edge}", e)
    if get(f"/edges/{edge}").get("auto_update") is not False:
        fail("automatic updates are still on for the edge after the PUT")


def read_names(edge: str, want: str) -> None:
    e = get(f"/edges/{edge}")
    for view in ("status", "gateway_id"):
        e.pop(view, None)
    e["name_reader"] = want == "on"
    api("PUT", f"/edges/{edge}", e)

    def probe():
        reader = status(edge).get("name_reader")
        print(reader, file=sys.stderr)
        if want == "off":
            return reader is None
        # A gateway that hasn't reported it yet has no status.
        return reader and reader["status"] and reader["status"]["reason"] is None

    until(120, f"the reader of connection names {want}", probe)


def wait_recent(edge: str, count: int) -> None:
    def seen() -> int:
        names = (status(edge).get("name_reader") or {}).get("names") or {}
        return names.get("uncertain", {}).get("recent_change", 0)

    # They are judged in the order in which they came.
    got = until(120, f"{count} connections to a blocked name seen", lambda: (n := seen()) >= count and n)
    if got != count:
        fail(f"{got} connections to a blocked name seen, expected {count}")


def edge_id(name: str) -> None:
    edges = [e for e in get(EDGES).get("items", []) if e.get("name") == name]
    if len(edges) != 1:
        fail(f"no edge named {name}")
    print(edges[0]["id"])


def edge_port() -> None:
    print(get("/settings")["settings"]["edge_api"]["port"])


def status(edge: str) -> dict:
    return get(f"/edges/{edge}/status")


def wait_running(edge: str, version: str, seconds: int) -> None:
    def probe():
        s = status(edge)
        return s.get("online") and (s.get("hello") or {}).get("edge_version") == version

    until(seconds, f"the edge online, reporting release {version}", probe)


def wait_online(edge: str, want: str, seconds: int) -> None:
    target = want == "yes"
    until(seconds, f"edge online={want}", lambda: status(edge).get("online") is target)


def matches(bundle: str, head: str, name: str, outcome: str) -> bool:
    """Check the actual published head, since the previous one can still be applied."""
    if not head:
        return False
    _, out = api("GET", f"/bundles/{bundle}/explain?name={name}&head={head}", ok=(200, 410))
    return isinstance(out, dict) and out.get("outcome") == outcome


def wait_applied(edge: str, seconds: int, also_blocked: str = "") -> None:
    """Wait for both the allow rule and the block rules it overrides."""

    def probe():
        s = status(edge)
        r = s.get("rollout", {})
        bundles = {b.get("target"): b for b in r.get("bundles", [])}
        block = bundles.get("block-common") or {}
        allow = bundles.get("allow-common") or {}
        assignment = unifi_status(edge).get("state")
        ok = (s.get("online") and assignment == "active" and r.get("state") == "applied" and block.get("state") == "applied"
              and allow.get("state") == "applied"
              and matches("block-common", block.get("published", ""), BLOCKED_NAME, "block")
              and matches("block-common", block.get("published", ""), ALLOWED_NAME, "block")
              and (not also_blocked or matches("block-common", block.get("published", ""), also_blocked, "block"))
              and matches("allow-common", allow.get("published", ""), ALLOWED_NAME, "allow"))
        if not ok:
            summary = {"online": s.get("online"), "assignment": assignment, "state": r.get("state"),
                       "config": (r.get("config") or {}).get("state"),
                       "bundles": {k: b.get("state") for k, b in bundles.items()}}
            print(f"waiting: {json.dumps(summary)}", file=sys.stderr)
        return ok

    until(seconds, "the edge has applied both the allow and block rules", probe)


def versions(edge: str, core: str, running: str, relation: str, nxt: str) -> None:
    rs = status(edge).get("release_state", {})
    seen = {"core_version": rs.get("core_version"), "running": rs.get("running"),
            "relation": rs.get("relation"), "next": rs.get("next"), "offered": rs.get("offered")}
    print(json.dumps(seen))
    want = {"core_version": core, "running": None if running == "-" else running,
            "relation": relation, "next": nxt}
    bad = {k: (seen[k], v) for k, v in want.items() if seen[k] != v}
    if bad:
        fail(f"release state differs (seen, expected): {bad}")


def update(edge: str) -> None:
    _, out = api("POST", f"/edges/{edge}/update", {})
    print(out["request_id"])  # type: ignore[index]


def update_refused(edge: str) -> None:
    status_code, out = api("POST", f"/edges/{edge}/update", {}, ok=(409,))
    code = (out.get("error") or {}).get("code") if isinstance(out, dict) else None
    print(f"{status_code} {code}")
    if code != "would_downgrade":
        fail(f"expected 409 would_downgrade, got {status_code} {out}")


def block(name: str) -> None:
    api("POST", "/feeds/manual-block/file/lines", {"lines": [f"||{name}^"]})


def facts() -> dict:
    """Only what no later release may change, so that a new field or default is no difference."""
    who = get("/identity")
    pick = lambda of, *names: {n: of[n] for n in names}
    return {
        "identity": pick(who, "instance_id", "fingerprint", "lanca_fingerprint"),
        "edges": [pick(e, "id", "name", "key", "auto_update") for e in get(EDGES)["items"]],
        "upstream": pick(get("/upstreams/e2-local"), "name", "protocol", "ip", "port", "operator"),
        "group": get("/upstream-groups/e2-local")["upstreams"],
        "profile": get(PROFILE)["upstream_group"],
        "feeds": {f: get(f"/feeds/{f}/file")["content"] for f in ("manual-allow", "manual-block")},
        "bindings": [pick(b, "edge", "object", "profile") for b in get("/unifi/bindings")],
    }


def unchanged(file: str) -> None:
    with open(file, encoding="utf-8") as f:
        was = json.load(f)
    now = facts()
    bad = {k: (was[k], now[k]) for k in was if was[k] != now[k]}
    if bad:
        fail(f"core changed (before, now): {json.dumps(bad)}")


def remember(file: str) -> None:
    with open(file, "w", encoding="utf-8") as f:
        json.dump(facts(), f)


def main(argv: list[str]) -> None:
    if not argv:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    cmd, args = argv[0], argv[1:]
    commands = {
        "upstream": lambda: upstream(int(args[0]), args[1]),
        "lan": lambda: lan(args[0], args[1]),
        "expect": lambda: (enter_lan(), expect(args[0], args[1], args[2])),
        "reach": lambda: (enter_lan(), reach(args[0], args[1], args[2])),
        "read-names": lambda: read_names(args[0], args[1]),
        "wait-recent": lambda: wait_recent(args[0], int(args[1])),
        "enroll": lambda: enroll(args[0]),
        "policy": lambda: policy(args[0], int(args[1]), args[2]),
        "edge-id": lambda: edge_id(args[0]),
        "edge-port": edge_port,
        "wait-online": lambda: wait_online(args[0], args[1], int(args[2])),
        "wait-running": lambda: wait_running(args[0], args[1], int(args[2])),
        "wait-applied": lambda: wait_applied(args[0], int(args[1]), *args[2:]),
        "versions": lambda: versions(*args[:5]),
        "update": lambda: update(args[0]),
        "update-refused": lambda: update_refused(args[0]),
        "block": lambda: block(args[0]),
        "remember": lambda: remember(args[0]),
        "unchanged": lambda: unchanged(args[0]),
    }
    if cmd not in commands:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    commands[cmd]()


if __name__ == "__main__":
    main(sys.argv[1:])
