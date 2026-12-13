// The demo's Network area (DESIGN §10): listeners on three edges in every state an edge can
// report (opened, failed with a reason, refused by the edge's own configuration, waiting for an
// offline edge), a key waiting for approval, edge conditions and history, and a LAN CA whose
// zones can be changed. It wraps the rest of the demo's API (`inner`): what it does not answer
// itself it passes on, and it adds what the edges report to the edge reads.
import { intents } from "./intents";
import { edgeIntentView } from "../src/test/local-core";
import { demoRetentionH } from "./system";
import { createHash, X509Certificate } from "node:crypto";
import type { EdgeDef, ListenerDef } from "../src/api/types";
import { hex, iso, type DemoState } from "./seed";
import { clashNote } from "../src/features/network/addresses";
import { bindConflict } from "../src/test/listener-core";
import { NetStore, SYSTEM_GROUP, viewOf } from "../src/test/net-model";

interface Answer {
  status: number;
  body: unknown;
}
type Inner = (s: DemoState, method: string, rawPath: string, q: URLSearchParams, body: unknown, now: number) => Answer;
type Rec = Record<string, unknown>;

const MIN = 60_000;
const HOUR = 60 * MIN;
const ok = (body: unknown): Answer => ({ status: 200, body });
const refuse = (status: number, code: string, message: string, issues?: Rec[]): Answer => ({ status, body: { error: { code, message, ...(issues ? { issues } : {}) } } });
const page = <T>(items: T[]) => ({ items, next_cursor: null });

interface Root {
  fingerprint: string;
  zones: string[];
  createdAt: number;
  pem: string;
}

interface Network {
  listeners: ListenerDef[];
  pending: { key: string; key_path: string; claimed_name: string; addr: string; first_seen: string; last_seen: string }[];
  root: Root;
  /** The root the last zones change replaced and when: the edges serve it until they have re-issued (#160). */
  replaced: { fingerprint: string; at: number } | null;
  webNames: string[];
  /** Requests an admin made of an edge (Update, Flush), by edge: the demo's edges never confirm them. */
  requests: Record<string, Rec[]>;
  /** Upstreams and groups as core keeps them (#12): intents, read back resolved, with each group's members built from its preset. */
  net: NetStore;
  /** Trust stores (#11): the certificates each holds, as core reads them. */
  trustStores: Rec[];
}

/**
 * The demo's upstreams and groups, as intents (decision record 0220): the system Cloudflare group;
 * Quad9 from its preset over DoT with its IPv6 members left out and an upstream of the admin's own
 * (Quad9's ECS resolver, from the Quad9 preset with its address and TLS name set here), which the
 * q9 lookup provider asks; and the home router as a plain group of its own.
 */
function demoNet(): NetStore {
  return new NetStore(
    [
      { id: "quad9-ecs", name: "Quad9 with ECS", preset: { id: "quad9", params: {} }, ip: "9.9.9.11", tls_host: "dns11.quad9.net" },
      { id: "router", name: "Home router", protocol: "udp", ip: "192.168.1.1", port: 53, operator: "lan" },
    ],
    [SYSTEM_GROUP, { id: "quad9", name: "Quad9", preset: { id: "quad9", params: {} }, exclude: ["v6a", "v6b"], upstreams: ["quad9-ecs"] }, { id: "lan", name: "Home router", upstreams: ["router"], strategy: "failover" }],
  );
}

/** Two self-signed home CAs, made once with openssl (their keys thrown away): the demo's trust store. */
const HOME_CA_PEM = `-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIUEOFsqTXVet8TrIAxRUzIE69EPEgwCgYIKoZIzj0EAwIw
LjEaMBgGA1UECgwRRXhhbXBsZSBob3VzZWhvbGQxEDAOBgNVBAMMB0hvbWUgQ0Ew
IBcNMjYxMjA1MDY1NDMxWhgPMjEyNjExMTEwNjU0MzFaMC4xGjAYBgNVBAoMEUV4
YW1wbGUgaG91c2Vob2xkMRAwDgYDVQQDDAdIb21lIENBMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEgmraVy1Jo6ALSBG95lxHbMolVwETGtJObhWCzgAPIwyp1tU5
uhTMSFNkJtjyRNa3gixeu+BsoQFpbWjSQnVqhKNTMFEwHQYDVR0OBBYEFE8ipdNm
yg7o92y+tLs/88l/rJewMB8GA1UdIwQYMBaAFE8ipdNmyg7o92y+tLs/88l/rJew
MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAJptwSqSIVxdP7Bu
zrynpVhQIItQXsYPkJWsJcs57CmoAiAUTVbRXded3sBGD0INN9lIxqDPKON7QVzk
WWoCB0mZXA==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBvjCCAWOgAwIBAgIUQQs5lYFCFJMsOj38oqa7yo93pyUwCgYIKoZIzj0EAwIw
MzEaMBgGA1UECgwRRXhhbXBsZSBob3VzZWhvbGQxFTATBgNVBAMMDEhvbWUgQ0Eg
MjAyNzAgFw0yNjEyMDUwNjU0MzFaGA8yMTI2MTExMTA2NTQzMVowMzEaMBgGA1UE
CgwRRXhhbXBsZSBob3VzZWhvbGQxFTATBgNVBAMMDEhvbWUgQ0EgMjAyNzBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABAYxueGhHIZFatdFV/ovWuMQ4OrhEgt2o8IM
xovrMys2SQNCSOIeSl23IIZnfEO1rwOb2xPG984lbfojAos/mrejUzBRMB0GA1Ud
DgQWBBR6qC9Y/n4ij/dq3yEs7wzN/xeWMzAfBgNVHSMEGDAWgBR6qC9Y/n4ij/dq
3yEs7wzN/xeWMzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQC/
C2XWIJ4nuTZOw5dPe1/pNlJBboDO7gz/Ntty+/733QIhAMeWEPi+bpe78IVsFED8
S78VhpPZmatLtkzIs3Tb1D18
-----END CERTIFICATE-----
`;

const states = new WeakMap<DemoState, Network>();

/** A root for the zones: a stand-in certificate (the demo signs nothing), its fingerprint computed as core computes one. */
function makeRoot(zones: string[], now: number, n: number): Root {
  const der = Buffer.from(`Picket demo LAN CA root ${n} for ${zones.join(", ")}: a stand-in, not a certificate`);
  const b64 = der.toString("base64").replace(/(.{64})/g, "$1\n");
  return { fingerprint: `SHA256:${createHash("sha256").update(der).digest("hex")}`, zones, createdAt: now, pem: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n` };
}

function listener(template: ListenerDef, over: Partial<ListenerDef>): ListenerDef {
  return { ...template, ...over };
}

function network(s: DemoState): Network {
  let n = states.get(s);
  if (n) return n;
  const t = (s.fixtures["/listeners"] as { items: ListenerDef[] }).items[0];
  const now = s.startedAt;
  n = {
    listeners: [
      listener(t, { id: "lan-dns", name: "DNS for the LAN", proto: "dns", bind: "0.0.0.0:53", interfaces: ["br0", "br20"], tls: null, api: false, edges: ["e-home", "e-cabin"] }),
      // Names an interface the edge does not report (a planned guest network): the listener serves
      // the other network it names, and core's check says so on both pages.
      listener(t, { id: "guest-dns", name: "DNS for the guest network", proto: "dns", bind: "0.0.0.0:5353", interfaces: ["br20", "br50"], tls: null, api: false, edges: ["e-home"] }),
      listener(t, { id: "home-dot", name: "DNS over TLS at home", proto: "dot", bind: "192.168.1.1:853", interfaces: [], tls: { managed: "dns.home.arpa" } as ListenerDef["tls"], api: false, edges: ["e-home"] }),
      listener(t, { id: "home-doh", name: "DNS over HTTPS at home", proto: "doh", bind: "192.168.1.1:443", interfaces: [], tls: { managed: "doh.home.arpa" } as ListenerDef["tls"], api: true, edges: ["e-home"] }),
      listener(t, { id: "office-dns", name: "Office DNS", proto: "dns", bind: "10.20.0.2:53", interfaces: [], tls: null, api: false, edges: ["e-office"] }),
      listener(t, { id: "office-doh", name: "Office DNS over HTTPS", proto: "doh", bind: "10.20.0.2:443", interfaces: [], tls: { managed: "doh.office.home.arpa" } as ListenerDef["tls"], api: false, edges: ["e-office"] }),
      listener(t, { id: "cabin-dot", name: "DNS over TLS at the cabin", proto: "dot", bind: "192.168.88.1:853", interfaces: [], tls: { managed: "dns.cabin.home.arpa" } as ListenerDef["tls"], api: false, edges: ["e-cabin"] }),
    ],
    pending: [
      {
        key: "SHA256:Zk3vQ0p7m1Xc9sLwT2bYh8RjN4uEa6dGf5oKiPqUxWy",
        key_path: "Zk3vQ0p7m1Xc9sLwT2bYh8RjN4uEa6dGf5oKiPqUxWy",
        claimed_name: "garage-gateway",
        addr: "192.168.1.47:51820",
        first_seen: iso(now - 26 * MIN),
        last_seen: iso(now - 40_000),
      },
    ],
    root: makeRoot(["home.arpa"], now - 41 * 24 * HOUR, 1),
    replaced: null,
    webNames: ["picket.home.arpa"],
    requests: {},
    net: demoNet(),
    trustStores: [
      // Its summary is read from the PEM, as a save reads it.
      { id: "home-ca", name: "Home CA", pem: HOME_CA_PEM, mozilla_roots: false, ...certificatesOf(HOME_CA_PEM) },
    ],
  };
  states.set(s, n);
  return n;
}

/** Core's refusal of a line outside a certificate block: null for a blank line or the start of a CERTIFICATE block. */
function outsideRefusal(line: string): string | null {
  if (line === "") return null;
  const label = /^-----BEGIN (.*)-----$/.exec(line)?.[1];
  if (label === "CERTIFICATE") return null;
  return label ? `a ${label} block; a trust store holds CERTIFICATE blocks only (never a key)` : "text outside a certificate block";
}

const certificateBlock = (lines: string[]) => `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;

/**
 * The CERTIFICATE blocks of PEM text, as core splits them; core's refusal for anything else.
 * None is fine only for a store that trusts Mozilla's roots too (#73).
 */
function pemBlocks(pem: string, mozillaRoots = false): { blocks: string[] } | { refusal: string } {
  const blocks: string[] = [];
  let open: string[] | null = null;
  for (const raw of pem.split("\n")) {
    const line = raw.trim();
    if (open !== null) {
      if (line === "-----END CERTIFICATE-----") {
        blocks.push(certificateBlock(open));
        open = null;
      } else open.push(line);
      continue;
    }
    const refusal = outsideRefusal(line);
    if (refusal) return { refusal };
    if (line !== "") open = [];
  }
  if (open !== null || (blocks.length === 0 && !mozillaRoots)) return { refusal: "no complete certificate" };
  return { blocks };
}

/**
 * A trust store's certificates as core reads them (config/trust.rs): CERTIFICATE blocks only,
 * each one X.509; null with core's refusal otherwise. The demo parses with Node's own reader.
 */
function readCertificates(pem: string, mozillaRoots = false): { certificates: Rec[] } | { refusal: string } {
  const read = pemBlocks(pem, mozillaRoots);
  if ("refusal" in read) return read;
  try {
    return {
      certificates: read.blocks.map((b) => {
        const c = new X509Certificate(b);
        return { subject: c.subject.replace(/\n/g, ", "), issuer: c.issuer.replace(/\n/g, ", "), not_before: new Date(c.validFrom).toISOString(), not_after: new Date(c.validTo).toISOString(), ca: c.ca };
      }),
    };
  } catch {
    return { refusal: "a block that isn't an X.509 certificate" };
  }
}

/** The summaries of the demo's own PEM, which always reads. */
function certificatesOf(pem: string): { certificates: Rec[] } {
  const read = readCertificates(pem);
  if ("refusal" in read) throw new Error(read.refusal);
  return read;
}

const underZones = (name: string, zones: string[]) => zones.some((z) => name === z || name.endsWith(`.${z}`));

/** What each demo edge's own configuration permits listeners on (`allowed_binds` in its hello). */
const ALLOWED: Record<string, string[]> = { "e-home": ["*"], "e-office": ["10.20.0.2:53", "10.20.0.2:853"], "e-cabin": ["*"] };
const ADDR: Record<string, string> = { "e-home": "192.168.1.1", "e-office": "10.20.0.2", "e-cabin": "192.168.88.1" };

/** The release the demo's core offers, and what each edge runs: Office was updated by hand, ahead of core. */
const OFFERED = "0.1.1";
const RUNNING: Record<string, string> = { "e-home": "0.1.1", "e-office": "0.1.2", "e-cabin": "0.1.0" };

/** `EdgeStatusView.release_state` (#184), as core derives it from the two releases and the edge's settings. */
function releaseState(id: string, autoUpdate: boolean): Rec {
  const running = RUNNING[id] ?? OFFERED;
  const relation = running === OFFERED ? "same" : running > OFFERED ? "edge_newer" : "edge_older";
  const next = relation === "same" ? "none" : relation === "edge_newer" ? "downgrade" : autoUpdate ? "automatic" : "update";
  return { core_version: OFFERED, offered: OFFERED, running, relation, next };
}

/**
 * The interfaces each demo edge reports (`EdgeStatusView.interfaces`, #125): Home's list carries
 * every link state a report can hold (up with a carrier, up without one, administratively down).
 */
const INTERFACES: Record<string, { name: string; kind: string; mac: string | null; up?: boolean; carrier?: boolean; addresses: string[] }[]> = {
  "e-home": [
    { name: "eth8", kind: "ethernet", mac: "74:ac:b9:00:10:08", addresses: ["203.0.113.24/24"] },
    { name: "br0", kind: "bridge", mac: "74:ac:b9:00:10:01", addresses: ["192.168.1.1/24", "fd3a:1c2b::1/64"] },
    { name: "br20", kind: "bridge", mac: "74:ac:b9:00:10:02", addresses: ["192.168.20.1/24"] },
    { name: "eth9", kind: "ethernet", mac: "74:ac:b9:00:10:09", up: false, carrier: false, addresses: [] },
    { name: "wg0", kind: "wireguard", mac: null, carrier: false, addresses: ["198.51.100.1/24"] },
  ],
  "e-office": [{ name: "eth0", kind: "ethernet", mac: "52:54:00:20:00:02", addresses: ["10.20.0.2/24"] }],
  "e-cabin": [{ name: "br0", kind: "bridge", mac: "74:ac:b9:00:88:01", addresses: ["192.168.88.1/24"] }],
};

/**
 * Reports that are not a whole, current list: Office cannot read its interfaces now (core keeps
 * its last read, and checks nothing against it) and that read was cut short, so a name it does
 * not list may still be there.
 */
const REPORT: Record<string, { unavailable?: boolean; truncated?: boolean }> = { "e-office": { unavailable: true, truncated: true } };

function interfacesOf(id: string, online: boolean, lastSeen: unknown, now: number): Rec {
  const items = INTERFACES[id];
  if (!items) return { state: "never", reported_at: null, since: null, items: [], truncated: false };
  const how = REPORT[id] ?? {};
  let state: "unavailable" | "ok" | "stale" = online ? "ok" : "stale";
  if (online && how.unavailable) state = "unavailable";
  return {
    state,
    reported_at: online ? iso(now - 20_000) : (lastSeen ?? null),
    since: iso(now - 9 * 24 * HOUR),
    truncated: how.truncated === true,
    items: items.map((i, n) => ({ ...i, index: n + 2, up: i.up ?? true, carrier: i.carrier ?? true })),
  };
}

/** Checks a listener's interfaces and bind address against a current (`ok`) demo inventory. */
function checkReportedInventory(l: { interfaces?: string[] }, bind: string, inv: Rec, problems: Rec[]): boolean {
  const items = inv.items as { name: string; addresses: string[] }[];
  const truncated = inv.truncated === true;
  let unseen = false;
  const absent = (l.interfaces ?? []).filter((name) => !items.some((i) => i.name === name));
  if (absent.length > 0) {
    if (truncated) unseen = true;
    else for (const detail of absent) problems.push({ code: "interface_missing", detail });
  }
  const ip = /^\[?([^\]]+)\]?:\d+$/.exec(bind)?.[1] ?? "";
  const needsAddress = ip !== "" && !/^(0\.0\.0\.0|[0:]+|127\..*|::1)$/.test(ip);
  if (needsAddress && !items.some((i) => i.addresses.some((a) => a.split("/")[0] === ip))) {
    if (truncated) unseen = true;
    else problems.push({ code: "address_missing", detail: ip });
  }
  return unseen;
}

/** Core's check of a listener on one edge (edges/interfaces.rs `check_listener`). */
function listenerFit(l: { bind?: string; interfaces?: string[] }, id: string, inv: Rec, connected: boolean, taken?: string): Rec {
  const bind = l.bind ?? "";
  const problems: Rec[] = [];
  if (connected && !(ALLOWED[id] ?? ["*"]).some((b) => b === "*" || b === bind)) problems.push({ code: "bind_not_permitted", detail: bind });
  const unseen = inv.state === "ok" && checkReportedInventory(l, bind, inv, problems);
  if (taken !== undefined) problems.push({ code: "bind_conflict", detail: taken });
  let state = "unknown";
  if (problems.length > 0) state = "problem";
  else if (inv.state === "ok" && !unseen) state = "ok";
  return { state, inventory: inv.state, problems };
}

/** The conditions an edge holds open. */
function conditions(id: string, now: number): Rec[] {
  if (id === "e-home") return [{ kind: "listener_failed", key: "home-doh", since: iso(now - 47 * MIN), detail: "bind 192.168.1.1:443: address already in use" }];
  if (id === "e-cabin") return [{ kind: "spool_evicting", key: null, since: iso(now - 3 * HOUR - 30 * MIN), detail: null }];
  return [];
}

/** Adds what the edge reports to the status the rest of the demo built (its versions and connection). */
function withReports(s: DemoState, id: string, status: Rec, now: number): Rec {
  const n = network(s);
  const online = status.online === true;
  const platform = s.edges.find((e) => e.def.id === id)?.def.platform ?? "unifi";
  const since = now - (id === "e-home" ? 9 * 24 * HOUR : 2 * 24 * HOUR);
  const hello = {
    addr: `${ADDR[id] ?? "192.0.2.1"}:50000`,
    allowed_binds: ALLOWED[id] ?? ["*"],
    arch: platform === "unifi" ? "aarch64" : "x86_64",
    at: iso(since),
    boot: hex(`boot:${id}`, 12),
    edge_version: RUNNING[id] ?? OFFERED,
    firmware: platform === "unifi" ? "4.1.13" : null,
    firmware_changed_at: null,
    kernel: platform === "unifi" ? "5.15.72" : "6.1.0-28",
    mem_total: platform === "unifi" ? 3_000_000_000 : 2_000_000_000,
    os: platform === "unifi" ? "UniFi OS" : "Debian 12",
    platform,
    starts: 1,
    updates_enabled: true,
  };
  const mine = n.listeners.filter((l) => (l.edges ?? []).includes(id));
  const interfaces = interfacesOf(id, online, status.last_seen, now);
  const autoUpdate = s.edges.find((e) => e.def.id === id)?.def.auto_update !== false;
  const events = [
    ...(id === "e-office" ? [{ at: iso(now - 5 * HOUR + 12_000), kind: "listener_rejected", detail: { listener: "office-doh", bind: "10.20.0.2:443" } }] : []),
    ...(id === "e-home" ? [{ at: iso(now - 47 * MIN), kind: "condition", detail: { change: "opened", kind: "listener_failed", key: "home-doh", detail: "bind 192.168.1.1:443: address already in use" } }] : []),
    { at: iso(now - 5 * HOUR + 9_000), kind: "activated", detail: { config: status.config, head: status.config } },
    ...(id !== "e-cabin" ? [{ at: iso(now - 26 * HOUR), kind: "update_ok", detail: { version: "0.1.1" } }] : []),
  ];
  return {
    ...status,
    hello,
    session: online ? { addr: hello.addr, since: iso(since), boot: hello.boot } : null,
    conditions: conditions(id, now),
    listeners: mine.map((l) => ({ id: l.id, bind: l.bind, allowed: (ALLOWED[id] ?? ["*"]).includes("*") || (ALLOWED[id] ?? []).includes(l.bind ?? ""), fit: listenerFit(l, id, interfaces, true) })),
    interfaces,
    events,
    requests: n.requests[id] ?? [],
    release: { version: OFFERED },
    release_state: releaseState(id, autoUpdate),
  };
}

/** An edge as the collection reads it: its listeners as the demo keeps them, and its open conditions. */
function withListeners(s: DemoState, e: Rec, now: number): Rec {
  const id = String(e.id);
  const st = (e.status ?? {}) as Rec;
  return {
    ...e,
    listeners: network(s)
      .listeners.filter((l) => (l.edges ?? []).includes(id))
      .map((l) => l.id),
    status: { ...st, conditions: conditions(id, now) },
  };
}

/** How long an online demo edge takes to re-issue its listener certificates from a new root. */
const REISSUE_MS = 40_000;

/**
 * What each assigned managed listener serves, as its edge reports it (`lanca.listeners`, #160):
 * an offline edge reports nothing, a listener that failed to open has no certificate, and after
 * a zones change the online edges serve the replaced root for a moment.
 */
function listenerCerts(s: DemoState, n: Network, now: number): Rec[] {
  const behind = n.replaced && now < n.replaced.at + REISSUE_MS ? n.replaced.fingerprint : null;
  return n.listeners
    .filter((l) => l.tls?.managed)
    .flatMap((l) =>
      (l.edges ?? []).map((id): Rec => {
        const e = s.edges.find((x) => x.def.id === id);
        const base = { edge_id: id, edge_name: e?.def.name ?? id, listener: l.id ?? "" };
        if (!e?.online) return { ...base, root: null, state: "offline" };
        if (conditions(id, now).some((c) => c.kind === "listener_failed" && c.key === l.id)) return { ...base, root: null, state: "none" };
        return behind ? { ...base, root: behind, state: "other_root" } : { ...base, root: n.root.fingerprint, state: "current" };
      }),
    )
    .sort((x, y) => String(x.edge_name).localeCompare(String(y.edge_name)) || String(x.listener).localeCompare(String(y.listener)));
}

function lancaView(s: DemoState, n: Network, now: number) {
  return {
    clock_synced: true,
    created_at: iso(n.root.createdAt),
    download: "/lanca/ca.crt",
    pem: n.root.pem,
    fingerprint: n.root.fingerprint,
    zones: n.root.zones,
    listeners: listenerCerts(s, n, now),
  };
}

const MIB = 1024 * 1024;

/**
 * An edge's own measurements in their real units. The rest of the demo draws every series as a
 * small wave (`v`, about 0 to 12); here each named series gets the size it has on an edge, so
 * memory is in bytes, a counter in its step's units and the limits sit where they would.
 */
const EDGE_SERIES: Record<string, (v: number, t: number, step: number) => number> = {
  "fw.entries": (v) => Math.round(9_000 + v * 1_400),
  "fw.max": () => 65_536,
  "cgroup_mem.unit": (v) => Math.round((300 + v * 9) * MIB),
  rss: (v) => Math.round((210 + v * 7) * MIB),
  "cgroup_mem.helper_rss": (v) => Math.round((14 + v * 0.4) * MIB),
  mem_available: (v) => Math.round((1_450 - v * 25) * MIB),
  "cpu_ms.edge": (v, _t, step) => Math.round(step * 1000 * (0.015 + v * 0.008)),
  "cpu_ms.helper": (v, _t, step) => Math.round(step * 1000 * (0.002 + v * 0.0008)),
  "spool.bytes": (v) => Math.round(v * 48 * 1024),
  "spool.oldest_ts": (v, t) => t - Math.round(4 + v * 2),
  "disk.data_dir.used": (v) => Math.round((420 + v) * MIB),
  "disk.data_dir.free": (v) => Math.round((5_300 - v) * MIB),
  "disk.ssd_dir.used": (v) => Math.round((2_100 + v * 3) * MIB),
  "disk.ssd_dir.free": (v) => Math.round((112_000 - v * 3) * MIB),
  convergence_lag_s: (v) => Math.round((2 + v * 0.5) * 10) / 10,
  activations_failed: () => 0,
  tls_refused_unlogged: (v) => (v > 9 ? 1 : 0),
  panics: () => 0,
  fw_drift: () => 0,
  fw_repairs: (v) => (v > 10 ? 1 : 0),
};

function edgeMetrics(body: { step_s: number; series: { name: string; points: [number, number][] }[] }) {
  return {
    ...body,
    series: body.series.map((l) => {
      const f = EDGE_SERIES[l.name];
      return f ? { ...l, points: l.points.map(([t, v]): [number, number] => [t, f(v, t, body.step_s)]) } : l;
    }),
  };
}

/** The demo's root as core serves it outside the UI API (`/lanca/ca.pem`, `/lanca/ca.crt`), or null for another path. */
export function rootFile(s: DemoState, path: string): { type: string; body: string | Buffer } | null {
  const n = network(s);
  if (path === "/lanca/ca.pem") return { type: "application/x-pem-file", body: n.root.pem };
  if (path === "/lanca/ca.crt") return { type: "application/x-x509-ca-cert", body: Buffer.from(n.root.pem.replace(/-----[A-Z ]+-----|\s+/g, ""), "base64") };
  return null;
}

/**
 * The demo's API with the Network area: `inner` answers everything this does not. A Network
 * change is a configuration change: `publish` has core name a new configuration for every edge.
 */
export function withNetwork(inner: Inner, publish: (s: DemoState, now: number) => void): Inner {
  return (s, method, rawPath, q, body, now) => {
    const n = network(s);
    const republish = () => publish(s, now);
    const path = rawPath.replace(/\/$/, "") || "/";
    const seg = path.split("/").filter(Boolean).map(decodeURIComponent);

    if (method === "GET") {
      if (path === "/listeners") return ok(page(n.listeners));
      if (seg[0] === "listeners" && seg.length === 2) {
        const l = n.listeners.find((x) => x.id === seg[1]);
        return l ? ok(l) : refuse(404, "not_found", "no such listener");
      }
      if (path === "/edges/pending") return ok(page(n.pending));
      // Upstreams and groups with live defaults (#12): the store's, resolved as core resolves them.
      if (path === "/upstreams") return ok(page(n.net.allUpstreams()));
      if (path === "/upstream-groups") return ok(page(n.net.allGroups()));
      if (seg[0] === "upstreams" && seg.length === 2) return n.net.upstream(seg[1]) ? ok(n.net.upstream(seg[1])) : refuse(404, "not_found", "no such upstream");
      if (seg[0] === "upstream-groups" && seg.length === 2) return n.net.group(seg[1]) ? ok(n.net.group(seg[1])) : refuse(404, "not_found", "no such upstream group");
      if (seg[0] === "upstreams" && seg[2] === "resolved") return n.net.upstreamView(seg[1]) ? ok(n.net.upstreamView(seg[1])) : refuse(404, "not_found", "no such upstream");
      if (seg[0] === "upstream-groups" && seg[2] === "resolved") return n.net.groupView(seg[1]) ? ok(n.net.groupView(seg[1])) : refuse(404, "not_found", "no such upstream group");
      if (path === "/trust-stores") return ok(page(n.trustStores));
      if (seg[0] === "trust-stores" && seg.length === 2) {
        const t = n.trustStores.find((x) => x.id === seg[1]);
        return t ? ok(t) : refuse(404, "not_found", "no such trust store");
      }
      // One forward zone: from the captured collection (core's fixtures hold the list).
      if (seg[0] === "forward-zones" && seg.length === 2) {
        const all = (s.fixtures[`/${seg[0]}`] as { items: { id?: string }[] } | undefined)?.items ?? [];
        const one = all.find((x) => x.id === seg[1]);
        return one ? ok(one) : refuse(404, "not_found", `no such ${seg[0].replace(/s$/, "").replace("-", " ")}`);
      }
      const a = inner(s, method, rawPath, q, body, now);
      if (a.status !== 200) return a;
      if (path === "/edges") return ok(page((a.body as { items: Rec[] }).items.map((e) => withListeners(s, e, now))));
      if (seg[0] === "edges" && seg.length === 2) return ok(withListeners(s, a.body as Rec, now));
      if (seg[0] === "edges" && seg[2] === "status") return ok(withReports(s, seg[1], a.body as Rec, now));
      if (path === "/settings") {
        const v = a.body as { settings: Rec };
        return ok({ ...v, settings: { ...v.settings, web: { ...(v.settings.web as Rec), names: n.webNames }, lanca: { zones: n.root.zones } }, lanca: lancaView(s, n, now) });
      }
      if (path === "/identity") return ok({ ...(a.body as Rec), lanca_fingerprint: n.root.fingerprint, lanca_zones: n.root.zones });
      if (path === "/metrics" && q.get("edge")) return ok(edgeMetrics(a.body as Parameters<typeof edgeMetrics>[0]));
      return a;
    }

    // A draft upstream's or group's view (#12): its overrides applied over its preset, as core does.
    if (method === "POST" && path === "/upstream-drafts/resolve") return ok(viewOf("upstream", body));
    if (method === "POST" && path === "/upstream-group-drafts/resolve") return ok(viewOf("group", body));

    // Trust stores: created, edited and deleted as core does, refused where core refuses.
    if (seg[0] === "trust-stores") {
      const def = (body ?? {}) as Rec;
      // Upstreams from the store (their effective trust store); providers from the captured collections.
      const users = (id: string) => [
        ...n.net.allUpstreams().filter((x) => x.trust_store === id),
        ...["/feed-providers", "/lookup-providers"].flatMap((p) => ((s.fixtures[p] as { items?: Rec[] } | undefined)?.items ?? []).filter((x) => x.trust_store === id)),
      ];
      if (method === "DELETE" && seg.length === 2) {
        const i = n.trustStores.findIndex((x) => x.id === seg[1]);
        if (i < 0) return refuse(404, "not_found", "no such trust store");
        if (users(seg[1]).length > 0) return refuse(409, "conflict", `trust store "${seg[1]}" is used: choose another trust store there first`);
        n.trustStores.splice(i, 1);
        return ok({ id: seg[1], entity: null, warnings: [] });
      }
      if ((method === "POST" && seg.length === 1) || (method === "PUT" && seg.length === 2)) {
        const id = seg[1] ?? String(def.id ?? "");
        if (method === "POST" && n.trustStores.some((x) => x.id === id)) return refuse(409, "conflict", `trust store "${id}" already exists`);
        if (method === "PUT" && !n.trustStores.some((x) => x.id === id)) return refuse(404, "not_found", "no such trust store");
        // Mozilla's roots too unless the store turns them off (#73).
        const mozilla_roots = def.mozilla_roots !== false;
        const pem = typeof def.pem === "string" ? def.pem : "";
        const read = readCertificates(pem, mozilla_roots);
        if ("refusal" in read) return refuse(422, "validation", "the change was refused", [{ severity: "error", entity: "trust_store", id, field: "pem", code: "bad_trust_store", message: read.refusal }]);
        const saved = { id, name: typeof def.name === "string" ? def.name : id, pem, mozilla_roots, certificates: read.certificates };
        n.trustStores = [...n.trustStores.filter((x) => x.id !== id), saved].sort((a, b) => String(a.id).localeCompare(String(b.id)));
        return { status: method === "POST" ? 201 : 200, body: { id, entity: saved, warnings: [] } };
      }
    }

    // A zones change: a new root, as core makes one, refused as core refuses.
    const patch = body as { lanca?: { zones?: string[]; rotate_from?: string } } | undefined;
    if (method === "PUT" && path === "/settings" && patch?.lanca) {
      const zones = [...new Set((patch.lanca.zones ?? []).map((z) => z.trim().replace(/\.$/, "").toLowerCase()).filter(Boolean))];
      if (zones.length === 0) return refuse(422, "invalid", "lanca.zones needs at least one zone");
      if (patch.lanca.rotate_from !== n.root.fingerprint) return refuse(409, "lanca_root_changed", `lanca.rotate_from names ${patch.lanca.rotate_from}, but the LAN CA root is ${n.root.fingerprint} now`);
      const lost = [
        ...n.listeners.filter((l) => l.tls?.managed && !underZones(l.tls.managed, zones)).map((l) => `${l.tls?.managed} (listener ${l.id})`),
        ...n.webNames.filter((w) => !underZones(w, zones)).map((w) => `${w} (web.names)`),
      ];
      if (lost.length > 0) return refuse(422, "invalid", `lanca.zones ${zones.join(", ")} would orphan names in use: ${lost.join(", ")}. Managed listener names and web.names must be under lanca.zones`);
      // Nothing waits for the edges: the old root is dropped at once, and they re-issue when they can.
      n.replaced = { fingerprint: n.root.fingerprint, at: now };
      n.root = makeRoot(zones, now, Math.floor(now / 1000));
      const a = inner(s, "GET", "/settings", new URLSearchParams(), undefined, now);
      const v = a.body as { settings: Rec };
      return ok({ ...v, settings: { ...v.settings, web: { ...(v.settings.web as Rec), names: n.webNames }, lanca: { zones } }, lanca: lancaView(s, n, now) });
    }

    if (seg[0] === "listeners") {
      const def = body as ListenerDef;
      const clash = (id: string | undefined) => (def.edges ?? []).map((e) => bindConflict(n.listeners, { ...def, id }, e)).find((l) => l !== undefined);
      const issue = (other: ListenerDef) => {
        const edge = (other.edges ?? []).find((e) => (def.edges ?? []).includes(e)) ?? "";
        const message = `listener "${other.id}" already binds ${other.bind}${clashNote(other.bind ?? "", def.bind ?? "")} on edge "${edge}"`;
        return refuse(422, "invalid", message, [{ severity: "error", entity: "listener", id: def.id ?? "", field: "bind", code: "bind_conflict", message }]);
      };
      if (method === "POST" && seg.length === 1) {
        if (n.listeners.some((l) => l.id === def.id)) return refuse(409, "conflict", `a listener with the id ${def.id} exists`);
        const other = clash(def.id);
        if (other) return issue(other);
        n.listeners.push(def);
        republish();
        return { status: 201, body: { id: def.id, entity: def, warnings: [] } };
      }
      const i = n.listeners.findIndex((l) => l.id === seg[1]);
      if (i < 0) return refuse(404, "not_found", "no such listener");
      if (method === "PUT") {
        const other = clash(seg[1]);
        if (other) return issue(other);
        n.listeners[i] = { ...def, id: seg[1] };
        republish();
        return ok({ id: seg[1], entity: n.listeners[i], warnings: [] });
      }
      if (method === "DELETE") {
        n.listeners.splice(i, 1);
        republish();
        return ok({ id: seg[1], entity: null, warnings: [] });
      }
    }

    if (seg[0] === "edges" && seg[1] === "pending" && seg.length >= 3) {
      const i = n.pending.findIndex((p) => p.key_path === seg[2]);
      if (i < 0) return refuse(404, "not_found", "no such pending key");
      const [p] = n.pending.splice(i, 1);
      if (method === "DELETE") return ok({});
      if (method === "POST" && seg[3] === "approve") {
        const def = body as { name?: string; platform?: EdgeDef["platform"] };
        const id = `e-${hex(p.key, 8)}`;
        // Core stores what the approval names and nothing else (#71): every setting inherits, from
        // the defaults and the platform (Debian's overlay budget), and no interface is covered yet.
        const intent = { id, name: def.name ?? "", platform: def.platform ?? "unifi", key: p.key };
        intents(s, "edges").set(id, intent);
        const runs = edgeIntentView(intent, demoRetentionH(s)).effective as Record<string, unknown>;
        s.edges.push({ def: { ...runs, created_at: iso(now), listeners: [], status: { conditions: [], edge: id, last_seen: null, online: false, alert_after_s: 300, offline_since: null } } as (typeof s.edges)[number]["def"], online: false, lastSeen: 0 });
        s.config[id] = { id: hex(`config:${id}`), namedAt: now, activeAt: null };
        for (const b of s.bundles) b.named[id] = b.head;
        return { status: 201, body: { id, warnings: [] } };
      }
    }

    if (method === "POST" && seg[0] === "edges" && seg.length === 3 && seg[2] === "interface-checks") {
      const e = s.edges.find((x) => x.def.id === seg[1]);
      if (!e) return refuse(404, "not_found", "no such edge");
      const names = (body as { names?: unknown } | null)?.names;
      if (!Array.isArray(names) || !names.every((name) => typeof name === "string")) return refuse(422, "invalid", "expected an array of interface names");
      if (names.length > 128) return refuse(400, "bad_request", "at most 128 interface names");
      const inv = interfacesOf(seg[1], e.online, e.lastSeen ? iso(e.lastSeen) : null, now);
      const reported = new Set((inv.items as { name: string }[]).map((i) => i.name));
      const fit = (name: string) => {
        if (inv.state !== "ok") return "unknown";
        if (reported.has(name)) return "ok";
        return inv.truncated ? "unknown" : "problem";
      };
      return ok({ inventory: inv.state, names: Object.fromEntries(names.map((name: string) => [name, fit(name)])) });
    }

    // Core's check of a listener draft on its edges (every edge when it names none): it changes nothing.
    if (method === "POST" && path === "/listener-checks") {
      const draft = (body ?? {}) as ListenerDef;
      const ids = [...new Set(draft.edges?.length ? draft.edges : s.edges.map((e) => e.def.id ?? ""))].sort();
      return ok({
        edges: ids.map((id) => {
          const e = s.edges.find((x) => x.def.id === id);
          const heard = e?.lastSeen ? iso(e.lastSeen) : null;
          const inv = e ? interfacesOf(id, e.online, heard, now) : { state: "never", items: [] };
          return { edge: id, name: e?.def.name ?? null, ...listenerFit(draft, id, inv, !!e, bindConflict(n.listeners, draft, id)?.id) };
        }),
      });
    }

    // Update and Flush: a request the edge has yet to confirm. An older release than the edge
    // runs is installed only when asked for as a downgrade (#184).
    if (method === "POST" && seg[0] === "edges" && seg.length === 3 && (seg[2] === "update" || seg[2] === "flush")) {
      const e = s.edges.find((x) => x.def.id === seg[1]);
      if (!e) return refuse(404, "not_found", `no edge "${seg[1]}"`);
      const kind = seg[2] === "update" ? "install_now" : "flush_dns";
      if (kind === "install_now") {
        const running = RUNNING[seg[1]] ?? OFFERED;
        if (running > OFFERED && (body as { downgrade?: boolean } | null)?.downgrade !== true) {
          return refuse(409, "conflict", `the edge runs ${running}, newer than the release core offers (${OFFERED}); installing the older release is a downgrade and must be asked for as one (downgrade: true)`);
        }
      }
      const request_id = hex(`${kind}:${seg[1]}:${now}`, 16);
      n.requests[seg[1]] = [...(n.requests[seg[1]] ?? []).filter((r) => r.kind !== kind), { kind, request_id, requested_at: iso(now), pending: true }];
      return ok({ request_id });
    }

    if (method === "PUT" && seg[0] === "edges" && seg.length === 2) {
      const e = s.edges.find((x) => x.def.id === seg[1]);
      if (!e) return refuse(404, "not_found", "no such edge");
      // The body is the edge's intent (#71): it is kept, and the edge runs with what it resolves to,
      // its settings' objects whole (an edit of one field keeps the others). The log retention is core's.
      const intent = { ...(body as Record<string, unknown>), id: e.def.id };
      intents(s, "edges").set(e.def.id ?? seg[1], intent);
      const runs = edgeIntentView(intent, demoRetentionH(s)).effective as Record<string, unknown>;
      e.def = { ...e.def, ...runs, id: e.def.id, status: e.def.status } as typeof e.def;
      republish();
      // Core answers the edge as stored: its settings, not the runtime status or the listeners a
      // list read adds.
      const { status: _status, listeners: _listeners, ...entity } = e.def as typeof e.def & { status?: unknown; listeners?: unknown };
      return ok({ id: seg[1], entity, warnings: [] });
    }

    return inner(s, method, rawPath, q, body, now);
  };
}
