// The demo's Network area (DESIGN §10): three edges, one of which can't open its DoH port and one
// offline, a key waiting for approval, edge conditions and history, and a LAN CA whose
// zones can be changed. It wraps the rest of the demo's API (`inner`): what it does not answer
// itself it passes on, and it adds what the edges report to the edge reads.
import { intents } from "./intents";
import { edgeIntentView } from "../src/test/local-core";
import { demoRetentionH } from "./system";
import { diagLog } from "./diagnostics";
import { createHash, X509Certificate } from "node:crypto";
import type { Settings } from "../src/api/types";
import { hex, iso, type DemoState } from "./seed";
import { NetStore, SECURITY_GROUP, SYSTEM_GROUP, viewOf } from "../src/test/net-model";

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
 * The demo's upstreams and groups, as intents (decision record 0220): the system Cloudflare and
 * Cloudflare Security groups; Quad9 from its preset over DoT with its IPv6 members left out and an
 * upstream of the admin's own (Quad9's ECS resolver, from the Quad9 preset with its address and TLS
 * name set here), which the q9 lookup provider asks; and the home router as a plain group of its
 * own.
 */
function demoNet(): NetStore {
  return new NetStore(
    [
      { id: "quad9-ecs", name: "Quad9 with ECS", preset: { id: "quad9", params: {} }, ip: "9.9.9.11", tls_host: "dns11.quad9.net" },
      { id: "router", name: "Home router", protocol: "udp", ip: "192.168.1.1", port: 53, operator: "lan" },
    ],
    [SYSTEM_GROUP, SECURITY_GROUP, { id: "quad9", name: "Quad9", preset: { id: "quad9", params: {} }, exclude: ["v6a", "v6b"], upstreams: ["quad9-ecs"] }, { id: "lan", name: "Home router", upstreams: ["router"], strategy: "failover" }],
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

/** One request an admin made of an edge (`RequestView`). */
const request = (kind: string, state: "pending" | "applied" | "retired", at: number, more: Rec = {}): Rec => ({ kind, request_id: hex(`request:${kind}:${at}`, 16), requested_at: iso(at), state, pending: state === "pending", ...more });

/** A root for the zones: a stand-in certificate (the demo signs nothing), its fingerprint computed as core computes one. */
function makeRoot(zones: string[], now: number, n: number): Root {
  const der = Buffer.from(`Picket demo LAN CA root ${n} for ${zones.join(", ")}: a stand-in, not a certificate`);
  const b64 = der.toString("base64").replace(/(.{64})/g, "$1\n");
  return { fingerprint: `SHA256:${createHash("sha256").update(der).digest("hex")}`, zones, createdAt: now, pem: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n` };
}

function network(s: DemoState): Network {
  let n = states.get(s);
  if (n) return n;
  const now = s.startedAt;
  n = {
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
    // Home's were done, Office's no longer applied, and Cabin's waits for it to connect.
    requests: {
      "e-home": [request("flush_lookups", "applied", now - 3 * HOUR, { provider: "q9" }), request("install_now", "applied", now - 26 * HOUR - 2 * MIN, { version: RUNNING["e-home"] })],
      "e-office": [request("flush_lookups", "retired", now - 8 * HOUR, { provider: "q9", retired_at: iso(now - 7 * HOUR), retired_reason: "provider_not_on_edge" })],
      "e-cabin": [request("flush_dns", "pending", now - 2 * HOUR)],
    },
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

/** The conditions an edge holds open. */
function conditions(id: string, now: number): Rec[] {
  if (id === "e-home") return [{ kind: "listener_failed", key: "doh", since: iso(now - 47 * MIN), detail: "bind [::]:9853: address already in use" }];
  if (id === "e-cabin") return [{ kind: "spool_evicting", key: null, since: iso(now - 3 * HOUR - 30 * MIN), detail: null }];
  return [];
}

/** Adds what the edge reports to the status the rest of the demo built (its versions and connection). */
function withReports(s: DemoState, id: string, status: Rec, now: number): Rec {
  const n = network(s);
  const online = status.online === true;
  const since = now - (id === "e-home" ? 9 * 24 * HOUR : 2 * 24 * HOUR);
  const hello = {
    addr: `${ADDR[id] ?? "192.0.2.1"}:50000`,
    arch: "aarch64",
    at: iso(since),
    boot: hex(`boot:${id}`, 12),
    edge_version: RUNNING[id] ?? OFFERED,
    firmware: "4.1.13",
    firmware_changed_at: null,
    kernel: "5.15.72",
    mem_total: 3_000_000_000,
    os: "UniFi OS",
    starts: 1,
    updates_enabled: true,
  };
  const interfaces = interfacesOf(id, online, status.last_seen, now);
  const autoUpdate = s.edges.find((e) => e.def.id === id)?.def.auto_update !== false;
  const events = [
    ...(id === "e-home" ? [{ at: iso(now - 47 * MIN), kind: "condition", detail: { change: "opened", kind: "listener_failed", key: "doh", detail: "bind [::]:9853: address already in use" } }] : []),
    { at: iso(now - 5 * HOUR + 9_000), kind: "activated", detail: { config: status.config, head: status.config } },
    ...(id !== "e-cabin" ? [{ at: iso(now - 26 * HOUR), kind: "update_ok", detail: { version: hello.edge_version } }] : []),
  ];
  const updated = events.find((e) => e.kind === "update_ok");
  return {
    ...status,
    hello,
    session: online ? { addr: hello.addr, since: iso(since), boot: hello.boot } : null,
    conditions: conditions(id, now),
    interfaces,
    diag_log: diagLog(id, status.last_seen),
    events,
    requests: n.requests[id] ?? [],
    update: updated ? { at: updated.at, outcome: "ok", result_id: hex(`update:${id}`, 16), stage: null, version: hello.edge_version } : null,
    release: { version: OFFERED },
    release_state: releaseState(id, autoUpdate),
  };
}

/** An edge as the collection reads it, with its open conditions. */
function withConditions(e: Rec, now: number): Rec {
  const id = String(e.id);
  const st = (e.status ?? {}) as Rec;
  return {
    ...e,
    status: { ...st, conditions: conditions(id, now) },
  };
}

/** How long an online demo edge takes to re-issue its certificates from a new root. */
const REISSUE_MS = 40_000;

/**
 * What each edge's DoT and DoH serve, as it reports them (`lanca.listeners`, #160): an offline
 * edge reports nothing, and after a zones change the online edges serve the replaced root for a
 * moment.
 */
function edgeCerts(s: DemoState, n: Network, now: number, name: string | undefined): Rec[] {
  if (!name) return [];
  const behind = n.replaced && now < n.replaced.at + REISSUE_MS ? n.replaced.fingerprint : null;
  return s.edges
    .flatMap((e) =>
      ["doh", "dot"].map((listener): Rec => {
        const base = { edge_id: e.def.id ?? "", edge_name: e.def.name ?? "", listener };
        if (!e.online) return { ...base, root: null, state: "offline" };
        return behind ? { ...base, root: behind, state: "other_root" } : { ...base, root: n.root.fingerprint, state: "current" };
      }),
    )
    .sort((x, y) => String(x.edge_name).localeCompare(String(y.edge_name)) || String(x.listener).localeCompare(String(y.listener)));
}

/** The settings as the demo has them: what `inner` keeps, with this page's names, zones and root. */
function settingsView(s: DemoState, n: Network, v: { settings: Rec; stored: string[] }, now: number) {
  const edge_dns = { ...(v.settings.edge_dns as Rec & { name?: string }) };
  if (!v.stored.includes("edge_dns.name")) edge_dns.name = `dns.${n.root.zones[0]}`;
  return { ...v, settings: { ...v.settings, web: { ...(v.settings.web as Rec), names: n.webNames }, edge_dns, lanca: { zones: n.root.zones } }, lanca: lancaView(s, n, now, edge_dns.name) };
}

function lancaView(s: DemoState, n: Network, now: number, name: string | undefined) {
  return {
    clock_synced: true,
    created_at: iso(n.root.createdAt),
    download: "/lanca/ca.crt",
    pem: n.root.pem,
    fingerprint: n.root.fingerprint,
    zones: n.root.zones,
    listeners: edgeCerts(s, n, now, name),
  };
}

const MIB = 1024 * 1024;

/**
 * An edge's own measurements in their real units. The rest of the demo draws every series as a
 * small wave (`v`, about 0 to 12); here each named series gets the size it has on an edge, so
 * memory is in bytes, a counter in its step's units and the limits sit where they would.
 */
const FW_MAXELEM = 262_144;

const EDGE_SERIES: Record<string, (v: number, t: number, step: number) => number> = {
  "cgroup_mem.unit": (v) => Math.round((300 + v * 9) * MIB),
  rss: (v) => Math.round((210 + v * 7) * MIB),
  bundle_mem: (v) => Math.round((96 + v) * MIB),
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
  "disk.data_dir.size": () => 6_144 * MIB,
  "disk.data_dir.reserved": () => 308 * MIB,
  "disk.data_dir.floor": () => 512 * MIB,
  "disk.ssd_dir.size": () => 120_000 * MIB,
  "disk.ssd_dir.reserved": () => 5_900 * MIB,
  "disk.ssd_dir.floor": () => 2_048 * MIB,
  host_mem_size: () => 3_000_000_000,
  cgroup_mem_limit: () => 768 * MIB,
  host_zram_mem_used: (v) => Math.round((28 + v) * MIB),
  host_cpu_busy_ratio: (v) => Math.round((0.08 + v * 0.02) * 1000) / 1000,
  host_cpu_count: () => 4,
  cgroup_cpu_throttled_ms: (v) => (v > 9 ? Math.round(v * 6) : 0),
  tls_refused_unlogged: (v) => (v > 9 ? 1 : 0),
  panics: () => 0,
  fw_repairs: (v) => (v > 10 ? 1 : 0),
};

/** The series an edge splits by a label, with its values' lines, each sized as above. */
const SPLIT_SERIES: Record<string, { label: string; lines: Record<string, (v: number) => number> }> = {
  "fw.entries": { label: "set", lines: { picket4: (v) => Math.round(9_000 + v * 1_400), picket6: (v) => Math.round(2_500 + v * 400), "picket-g4": () => 0, "picket-g6": () => 0 } },
  "fw.max": { label: "set", lines: { picket4: () => FW_MAXELEM, picket6: () => FW_MAXELEM, "picket-g4": () => FW_MAXELEM, "picket-g6": () => FW_MAXELEM } },
  convergence_lag_s: { label: "kind", lines: { config: (v) => Math.round((2 + v * 0.5) * 10) / 10, bundle: (v) => Math.round((5 + v * 0.7) * 10) / 10, verdict_set: (v) => Math.round((1 + v * 0.2) * 10) / 10 } },
  activations_failed: { label: "kind", lines: { config: () => 0, bundle: () => 0 } },
  fw_drift: { label: "kind", lines: { missing: () => 0, unknown: () => 0, longer: () => 0 } },
  fw_servfail: { label: "cause", lines: { ack_timeout: (v) => (v > 10 ? 1 : 0), set_full: () => 0 } },
  host_swap_used: { label: "backing", lines: { disk: (v) => Math.round((6 + v) * MIB), zram: (v) => Math.round((90 + v * 4) * MIB) } },
  host_swap_size: { label: "backing", lines: { disk: () => 512 * MIB, zram: () => 1_024 * MIB } },
  "disk.ssd_dir.parts": { label: "part", lines: { bundles: (v) => Math.round((1_950 + v * 2) * MIB), spool: (v) => Math.round(v * 48 * 1024), verdicts: () => 2 * MIB, logs: (v) => Math.round((140 + v) * MIB) } },
};

function edgeMetrics(body: { step_s: number; series: { name: string; labels: Record<string, string>; points: [number, number][] }[] }) {
  return {
    ...body,
    series: body.series.flatMap((l) => {
      const split = SPLIT_SERIES[l.name];
      if (split) return Object.entries(split.lines).map(([value, f]) => ({ ...l, labels: { ...l.labels, [split.label]: value }, points: l.points.map(([t, v]): [number, number] => [t, f(v)]) }));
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
      const a = inner(s, method, rawPath, q, body, now);
      if (a.status !== 200) return a;
      if (path === "/edges") return ok(page((a.body as { items: Rec[] }).items.map((e) => withConditions(e, now))));
      if (seg[0] === "edges" && seg.length === 2) return ok(withConditions(a.body as Rec, now));
      if (seg[0] === "edges" && seg[2] === "status") return ok(withReports(s, seg[1], a.body as Rec, now));
      if (path === "/settings") return ok(settingsView(s, n, a.body as { settings: Rec; stored: string[] }, now));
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
      const before = inner(s, "GET", "/settings", new URLSearchParams(), undefined, now).body as { settings: Settings & Rec; stored: string[] };
      const edges = before.stored.includes("edge_dns.name") ? before.settings.edge_dns?.name : undefined;
      const lost = [
        ...(edges && !underZones(edges, zones) ? [`${edges} (edge_dns.name)`] : []),
        ...n.webNames.filter((w) => !underZones(w, zones)).map((w) => `${w} (web.names)`),
      ];
      if (lost.length > 0) return refuse(422, "invalid", `lanca.zones ${zones.join(", ")} would orphan names in use: ${lost.join(", ")}. edge_dns.name and web.names must be under lanca.zones`);
      // Nothing waits for the edges: the old root is dropped at once, and they re-issue when they can.
      n.replaced = { fingerprint: n.root.fingerprint, at: now };
      n.root = makeRoot(zones, now, Math.floor(now / 1000));
      return ok(settingsView(s, n, before, now));
    }

    // Core stores the name and key and nothing else (#71): every setting inherits from the defaults.
    const addEdge = (name: string, key: string): Answer => {
      const id = `e-${hex(key, 8)}`;
      const intent = { id, name, key };
      intents(s, "edges").set(id, intent);
      const runs = edgeIntentView(intent, demoRetentionH(s)).effective as Record<string, unknown>;
      s.edges.push({ def: { ...runs, created_at: iso(now), status: { conditions: [], edge: id, last_seen: null, online: false, alert_after_s: 300, offline_since: null } } as (typeof s.edges)[number]["def"], online: false, lastSeen: 0 });
      s.config[id] = { id: hex(`config:${id}`), namedAt: now, activeAt: null };
      for (const b of s.bundles) b.named[id] = b.head;
      return { status: 201, body: { id, warnings: [] } };
    };
    if (method === "POST" && path === "/edges") {
      const def = body as { name: string; key: string };
      return addEdge(def.name, def.key);
    }
    if (seg[0] === "edges" && seg[1] === "pending" && seg.length >= 3) {
      const i = n.pending.findIndex((p) => p.key_path === seg[2]);
      if (i < 0) return refuse(404, "not_found", "no such pending key");
      const [p] = n.pending.splice(i, 1);
      if (method === "DELETE") return ok({});
      if (method === "POST" && seg[3] === "approve") {
        return addEdge((body as { name?: string }).name ?? "", p.key);
      }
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
      n.requests[seg[1]] = [...(n.requests[seg[1]] ?? []).filter((r) => r.kind !== kind), request(kind, "pending", now, { request_id })];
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
      // Core answers the edge as stored: its settings, not the runtime status a list read adds.
      const { status: _status, ...entity } = e.def as typeof e.def & { status?: unknown };
      return ok({ id: seg[1], entity, warnings: [] });
    }

    return inner(s, method, rawPath, q, body, now);
  };
}
