// Seeded demo data (DESIGN §10): a small household-and-office install with enough going on to
// review the UI without a core: three edges (one offline), profiles and clients, devices, a day of
// queries, a held feed update, new feeds to review and open alerts. Times are relative to the
// moment the demo starts, so ranges and "last seen" read naturally.
import type { Alert, BundleDef, ClientDef, EdgeView, FeedDef, LogRecord, NetworkDef, NetworkRef, ProfileDef, SeenDevice } from "../src/api/types";

/** Deterministic descending comparison for keyset pagination in the demo adapter. */
export function compareKeyDesc(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? 1 : -1;
}

/** Core orders log rows by timestamp, edge, boot, and unsigned sequence within that boot. */
export const logCursorKey = (r: LogRecord): string =>
  [r.ts, r.edge, r.boot, String(r.seq).padStart(20, "0")].join("\u001f");

/** Keyset pagination over a demo list sorted newest-first by `keyOf`. */
export function pageByKey<T>(
  items: readonly T[],
  q: URLSearchParams,
  keyOf: (item: T) => string,
  most = 500,
  usual = 100,
): { items: T[]; next_cursor: string | null } {
  const limit = Math.max(1, Math.min(Number(q.get("limit") ?? usual) || usual, most));
  const cursor = q.get("cursor");
  const sorted = [...items].sort((a, b) => compareKeyDesc(keyOf(a), keyOf(b)));
  const eligible = cursor ? sorted.filter((item) => keyOf(item) < cursor) : sorted;
  const pageItems = eligible.slice(0, limit);
  const last = pageItems.at(-1);
  return {
    items: pageItems,
    next_cursor: eligible.length > limit && last !== undefined ? keyOf(last) : null,
  };
}

/** What core's captured answers give (src/test/fixtures/core.json): the demo starts from them. */
export type Fixtures = Record<string, unknown>;

/** The area core files an alert kind under (`GET alert-kinds`, among the fixtures): each demo alert carries it, as core's do. */
export function areaOfKind(fixtures: Fixtures, kind: string): Alert["area"] {
  const kinds = (fixtures["/alert-kinds"] as { kind: string; area: Alert["area"] }[] | undefined) ?? [];
  return kinds.find((k) => k.kind === kind)?.area ?? "health";
}

export interface DemoEdge {
  def: EdgeView;
  online: boolean;
  lastSeen: number;
}

export interface DemoBundle {
  def: BundleDef;
  head: string;
  builtAt: number;
  /** A build in flight after a save: the new head, and when each stage completes. */
  next?: { head: string; builtAt: number; publishedAt: number; appliedAt: number };
  /** The head each edge's configuration names, and the head each edge reported active. */
  named: Record<string, string>;
  active: Record<string, string>;
}

export interface DemoState {
  startedAt: number;
  fixtures: Fixtures;
  edges: DemoEdge[];
  profiles: ProfileDef[];
  /** The household's own networks; the built-in ones are core's (demo/networks.ts). */
  networks: NetworkDef[];
  clients: ClientDef[];
  bundles: DemoBundle[];
  feeds: FeedDef[];
  devices: SeenDevice[];
  logs: LogRecord[];
  alerts: Alert[];
  defaultProfile: string | null;
  /** The configuration each edge is served: its id, when core named it and when the edge applied it. */
  config: Record<string, { id: string; namedAt: number; activeAt: number | null }>;
  configSeq: number;
}

type LogInsertListener = (added: readonly LogRecord[], replaced: boolean) => void;

interface LogWatcher {
  logs: LogRecord[];
  knownIds: Set<string>;
  ingestOrder: WeakMap<LogRecord, number>;
  seq: number;
  listener?: LogInsertListener;
}

const logWatchers = new WeakMap<DemoState, LogWatcher>();

function wrapLogsArray(arr: LogRecord[], watcher: LogWatcher): LogRecord[] {
  const stampAndNotify = (items: readonly LogRecord[]) => {
    if (items.length === 0) return;
    for (const r of items) {
      watcher.knownIds.add(r.id);
      watcher.ingestOrder.set(r, ++watcher.seq);
    }
    watcher.listener?.(items, false);
  };
  Object.defineProperties(arr, {
    push: {
      configurable: true,
      writable: true,
      value(...items: LogRecord[]) {
        const res = Array.prototype.push.apply(arr, items);
        stampAndNotify(items);
        return res;
      },
    },
    unshift: {
      configurable: true,
      writable: true,
      value(...items: LogRecord[]) {
        const res = Array.prototype.unshift.apply(arr, items);
        stampAndNotify(items);
        return res;
      },
    },
    splice: {
      configurable: true,
      writable: true,
      value(start: number, deleteCount?: number, ...items: LogRecord[]) {
        const res =
          deleteCount === undefined
            ? Array.prototype.splice.call(arr, start, arr.length)
            : Array.prototype.splice.apply(arr, [start, deleteCount, ...items]);
        stampAndNotify(items);
        return res;
      },
    },
  });
  return arr;
}

function attachLogWatcher(state: DemoState): LogWatcher {
  const existing = logWatchers.get(state);
  if (existing) return existing;
  const watcher: LogWatcher = {
    logs: state.logs,
    knownIds: new Set(state.logs.map((r) => r.id)),
    ingestOrder: new WeakMap(),
    seq: 0,
  };
  wrapLogsArray(watcher.logs, watcher);
  Object.defineProperty(state, "logs", {
    enumerable: true,
    configurable: true,
    get: () => watcher.logs,
    set: (next: LogRecord[]) => {
      const added = next.filter((r) => !watcher.knownIds.has(r.id));
      for (const r of next) watcher.knownIds.add(r.id);
      if (added.length > 0) {
        const batchSeq = ++watcher.seq;
        for (const r of added) watcher.ingestOrder.set(r, batchSeq);
      }
      watcher.logs = wrapLogsArray(next, watcher);
      watcher.listener?.(added, true);
    },
  });
  logWatchers.set(state, watcher);
  return watcher;
}

/** Registers an insertion-time listener for records added to `state.logs`. */
export function observeDemoLogs(state: DemoState, listener: LogInsertListener): void {
  attachLogWatcher(state).listener = listener;
}

/** Monotonic insertion sequence for records added after initial seeding (0 for initial seed). */
export function getLogIngestSeq(state: DemoState, record: LogRecord): number {
  return logWatchers.get(state)?.ingestOrder.get(record) ?? 0;
}

export const iso = (ms: number) => new Date(ms).toISOString().replace("Z", "000Z");

/** A deterministic generator, so the demo looks the same on every start. */
function mulberry32(seed: number) {
  let a = seed;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function hex(seed: string, len = 64): string {
  let h = 2166136261;
  let out = "";
  for (let i = 0; out.length < len; i++) {
    for (const c of `${seed}:${i}`) h = Math.imul(h ^ c.charCodeAt(0), 16777619);
    out += (h >>> 0).toString(16).padStart(8, "0");
  }
  return out.slice(0, len);
}

const MIN = 60_000;
const HOUR = 60 * MIN;

/** Names the demo's lists decide, by bundle: what `explain` and the generated queries agree on. */
export const LISTED: Record<string, { bundle: string; feed: string; rule: string; line: number }> = {
  "ads.example.net": { bundle: "block-common", feed: "hagezi-light", rule: "||ads.example.net^", line: 1042 },
  "tracker.example.com": { bundle: "block-common", feed: "hagezi-light", rule: "||tracker.example.com^", line: 2210 },
  "telemetry.vendor.example": { bundle: "block-common", feed: "manual-block", rule: "||telemetry.vendor.example^", line: 3 },
  "malware-c2.example.org": { bundle: "block-common", feed: "hagezi-tif", rule: "||malware-c2.example.org^", line: 88213 },
  "videos.example.tv": { bundle: "block-kids", feed: "kids-video", rule: "||videos.example.tv^", line: 14 },
  "chat.example.social": { bundle: "block-kids", feed: "kids-social", rule: "||chat.example.social^", line: 7 },
};

const ALLOWED_NAMES = [
  "www.example.com",
  "api.weather.example",
  "mail.example.org",
  "updates.os.example",
  "cdn.example.net",
  "time.example.pool",
  "school.example.edu",
  "music.example.fm",
  "docs.example.dev",
  "photos.example.cloud",
];

function edge(template: EdgeView, id: string, name: string, platform: "unifi" | "debian", online: boolean, lastSeen: number, over: Partial<EdgeView> = {}): DemoEdge {
  return {
    def: { ...template, id, name, platform, listeners: ["doh-lan"], ...over, status: { conditions: [], edge: id, last_seen: iso(lastSeen), online } } as EdgeView,
    online,
    lastSeen,
  };
}

/** What an edge's own settings cover, by interface name: the destination firewall and, on UniFi, the port-53 redirect. */
function covers(fw: [string, "enforce" | "monitor" | "off"][], redirect: string[] | null, reach: NetworkRef[] = [], exempt: NetworkRef[] = []): Partial<EdgeView> {
  return {
    firewall: { ack_wait_ms: 20, always_reachable: reach, exempt_sources: exempt, interfaces: fw.map(([name, mode]) => ({ name, mode })) },
    unifi: { redirect: redirect ? { interfaces: redirect, ipv6: true } : null },
  } as Partial<EdgeView>;
}

function profile(template: ProfileDef, over: Partial<ProfileDef>): ProfileDef {
  return { ...template, ...over };
}

function feed(template: FeedDef, id: string, name: string, provider: string | null, category: "security" | "privacy" | "mixed"): FeedDef {
  return { ...template, id, name, provider, category, system: false, safety_check_against: null, rule_policy: provider ? { redirects: null, client_rules: null, browser_changes: null } : template.rule_policy, file: provider ? `adblock/${id.replace(`${provider}-`, "")}.txt` : null } as FeedDef;
}

export function seed(fixtures: Fixtures, now = Date.now()): DemoState {
  const items = <T>(path: string) => (fixtures[path] as { items: T[] }).items;
  const edgeT = items<EdgeView>("/edges")[0];
  const profileT = items<ProfileDef>("/profiles")[0];
  const feedT = items<FeedDef>("/feeds").find((f) => f.id === "manual-block") ?? items<FeedDef>("/feeds")[0];
  const bundleDefs = items<BundleDef>("/bundles");

  const edges = [
    // Home's firewall covers a network it no longer reports (br40).
    // Its firewall lets everyone reach the NAS and printers, and doesn't check the IoT devices.
    edge(edgeT, "e-home", "Home gateway", "unifi", true, now - 20_000, covers([["br0", "enforce"], ["br20", "monitor"], ["br40", "monitor"]], ["br0", "br20"], [{ network: "nas-printers" }], [{ network: "iot" }])),
    edge(edgeT, "e-office", "Office", "debian", true, now - 35_000, covers([["eth0", "monitor"]], null)),
    edge(edgeT, "e-cabin", "Cabin", "unifi", false, now - 3 * HOUR - 12 * MIN, covers([["br0", "enforce"]], ["br0"])),
  ];

  const profiles = [
    profile(profileT, { id: "default", name: "Default", block: ["block-common"], allow: ["allow-common"], trial_bundles: ["block-social-trial"] }),
    profile(profileT, {
      id: "kids",
      name: "Kids",
      block: ["block-common", "block-kids"],
      allow: ["allow-common"],
      trial_bundles: [],
      temporary_allows: { ...(profileT.temporary_allows ?? {}), self_service: true } as ProfileDef["temporary_allows"],
    }),
    profile(profileT, { id: "guests", name: "Guests", block: ["block-common"], allow: [], trial_bundles: [], query_log: "blocked_and_problems", admitted_sources: [{ network: "guest-wifi" }] }),
  ];

  const net = (id: string, name: string, entries: string[]): NetworkDef => ({ id, name, entries, system: false });
  const networks = [
    net("home-lan", "Home LAN", ["192.168.1.0/24", "fd00:1::/64"]),
    net("guest-wifi", "Guest Wi-Fi", ["192.168.50.0/24"]),
    net("iot", "IoT devices", ["192.168.40.0/24", "a4:83:e7:01:02:03", "d2:5f:11:aa:bb:cc", "3c:22:fb:99:88:77"]),
    net("monitoring", "Monitoring hosts", ["192.168.1.20", "192.168.1.21"]),
    net("nas-printers", "NAS and printers", ["192.168.1.5", "192.168.1.10"]),
  ];

  const clients: ClientDef[] = [
    { name: "emma-tablet", macs: ["3c:22:fb:10:20:30"], source_ips: [], profile: "kids", tags: ["kids"], position: 0 },
    { name: "kids-console", macs: ["7c:bb:8a:44:55:66"], source_ips: [], profile: "kids", tags: ["kids"], position: 1 },
    { name: "office-printers", macs: [], source_ips: ["10.0.20.0/28"], profile: null, tags: ["office"], position: 2 },
    { name: "guest-wifi", macs: [], source_ips: ["192.168.50.0/24"], profile: "guests", tags: [], position: 3 },
  ];

  const feeds = [
    ...items<FeedDef>("/feeds"),
    { ...feed(feedT, "hagezi-light", "HaGeZi Light", "hagezi", "privacy"), safety_check_against: ["warn-common"] } as FeedDef,
    feed(feedT, "hagezi-tif", "HaGeZi Threat Intelligence", "hagezi", "security"),
    feed(feedT, "hagezi-pro", "HaGeZi Pro", "hagezi", "privacy"),
    // Three files the provider's pattern began to match: new feeds, on and in no bundle yet.
    feed(feedT, "hagezi-ultimate", "HaGeZi Ultimate", "hagezi", "privacy"),
    feed(feedT, "hagezi-fake", "HaGeZi Fake", "hagezi", "security"),
    feed(feedT, "hagezi-popupads", "HaGeZi Pop-up Ads", "hagezi", "privacy"),
    { ...feed(feedT, "oisd-big", "OISD big", "oisd-big", "mixed"), file: "response" } as FeedDef,
    feed(feedT, "kids-video", "Video sites", null, "mixed"),
    feed(feedT, "kids-social", "Social networks", null, "mixed"),
  ];

  const bundleOf = (def: BundleDef, builtAgo: number): DemoBundle => {
    const head = hex(`bundle:${def.id}:1`);
    const named = Object.fromEntries(edges.map((e) => [e.def.id ?? "", head]));
    const active = Object.fromEntries(edges.filter((e) => e.online).map((e) => [e.def.id ?? "", head]));
    return { def, head, builtAt: now - builtAgo, named, active };
  };
  const blockT = bundleDefs.find((b) => b.id === "block-common") ?? bundleDefs[0];
  const bundles = [
    ...bundleDefs.map((b) =>
      bundleOf(b.id === "block-common" ? { ...b, feeds: [{ feed: "manual-block" }, { feed: "canaries" }, { feed: "hagezi-light" }, { feed: "hagezi-tif" }, { feed: "hagezi-pro" }] } : b, 5 * HOUR),
    ),
    bundleOf({ ...blockT, id: "block-kids", name: "Kids: video and social", system: false, feeds: [{ feed: "kids-video" }, { feed: "kids-social" }] }, 26 * HOUR),
    bundleOf({ ...blockT, id: "block-social-trial", name: "Social networks (trial)", system: false, feeds: [{ feed: "kids-social" }] }, 30 * HOUR),
  ];

  const devices: SeenDevice[] = [
    { key: "emma-tablet", mac: "3c:22:fb:10:20:30", macs: ["3c:22:fb:10:20:30"], addresses: ["192.168.1.140"], name: "emma-tablet", client: "emma-tablet", edge: "e-home", last_seen: iso(now - 4 * MIN), queries: 0, blocked: 0, configured: { reason: "none" } },
    { key: "kids-console", mac: "7c:bb:8a:44:55:66", macs: ["7c:bb:8a:44:55:66"], addresses: ["192.168.1.150"], name: "kids-console", client: "kids-console", edge: "e-home", last_seen: iso(now - 50 * MIN), queries: 0, blocked: 0, configured: { reason: "none" } },
    { key: "a4:83:e7:01:02:03", mac: "a4:83:e7:01:02:03", macs: ["a4:83:e7:01:02:03"], addresses: ["192.168.1.21"], name: null, dhcp_name: "living-room-tv", client: null, edge: "e-home", last_seen: iso(now - 2 * MIN), queries: 0, blocked: 0, configured: { reason: "none" } },
    { key: "d2:5f:11:aa:bb:cc", mac: "d2:5f:11:aa:bb:cc", macs: ["d2:5f:11:aa:bb:cc"], addresses: ["192.168.1.77", "192.168.1.78"], name: null, client: null, edge: "e-home", last_seen: iso(now - 11 * MIN), queries: 0, blocked: 0, configured: { reason: "none" } },
    { key: "10.0.20.5", mac: null, macs: [], addresses: ["10.0.20.5"], name: null, client: "office-printers", edge: "e-office", last_seen: iso(now - 26 * MIN), queries: 0, blocked: 0, configured: { reason: "none" } },
    { key: "10.0.10.31", mac: null, macs: ["00:15:5d:0a:0b:0c"], addresses: ["10.0.10.31"], name: null, client: null, edge: "e-office", last_seen: iso(now - 90_000), queries: 0, blocked: 0, configured: { reason: "none" } },
    { key: "192.168.50.23", mac: null, macs: [], addresses: ["192.168.50.23"], name: null, client: "guest-wifi", edge: "e-home", last_seen: iso(now - 6 * HOUR), queries: 0, blocked: 0, configured: { reason: "none" } },
    { key: "192.168.7.12", mac: null, macs: [], addresses: ["192.168.7.12"], name: null, client: null, edge: "e-cabin", last_seen: iso(now - 3 * HOUR - 20 * MIN), queries: 0, blocked: 0, configured: { reason: "none" } },
  ];
  const profileOf: Record<string, string> = {
    "emma-tablet": "kids",
    "kids-console": "kids",
    "192.168.50.23": "guests",
  };

  // A day of queries: mostly allowed, with the blocks the lists above explain.
  const rand = mulberry32(20261129);
  const pick = <T>(xs: T[]) => xs[Math.floor(rand() * xs.length)];
  const logs: LogRecord[] = [];
  const blockedNames = Object.keys(LISTED);
  for (let i = 0; i < 260; i++) {
    const dev = pick(devices);
    const edgeId = dev.edge ?? "e-home";
    const offline = edgeId === "e-cabin";
    const ts = now - Math.floor((offline ? 3 * HOUR + 20 * MIN : 0) + rand() ** 1.6 * 26 * HOUR) - i * 137;
    const prof = profileOf[dev.key] ?? "default";
    const kids = prof === "kids";
    const roll = rand();
    let qname = pick(ALLOWED_NAMES);
    let decision = "allow";
    let reason: unknown = null;
    if (roll < 0.22) {
      const candidates = blockedNames.filter((n) => LISTED[n].bundle === "block-common" || kids);
      qname = pick(candidates);
      decision = "block";
      reason = { step: 3, bundle: LISTED[qname].bundle, key: qname, kind: "subs", stage: "query" };
    } else if (roll < 0.25 && kids) {
      qname = "videos.example.tv";
      reason = { step: 1, kind: "temp_allow", stage: "query", allow_id: "a-19" };
    } else if (roll < 0.27) {
      qname = "broken.example.invalid";
      decision = "servfail";
    }
    const id = Buffer.from(`${iso(ts)}\t${edgeId}\tb-demo\t${i}`).toString("base64url");
    logs.push({
      id,
      ts: iso(ts),
      edge: edgeId,
      boot: "b-demo",
      seq: i,
      listener: "doh-lan",
      proto: edgeId === "e-office" ? "udp" : "doh",
      source_addr: dev.addresses[0],
      device: dev.key,
      profile: prof,
      qname,
      qtype: rand() < 0.8 ? "A" : "AAAA",
      rcode: decision === "servfail" ? "SERVFAIL" : "NOERROR",
      decision,
      reason,
      answers: decision === "allow" ? ["203.0.113.10"] : decision === "block" ? ["0.0.0.0"] : [],
      targets: [],
      cname: [],
      truncated: false,
      tc: false,
      answer_missing: false,
      do: false,
      upstream: decision === "allow" ? { cached: rand() < 0.4, group: "cloudflare", ms: Math.floor(rand() * 40), stale: false, upstream: "cloudflare--dot-v4a" } : null,
      us: { filter: 4 + Math.floor(rand() * 20), total: 30 + Math.floor(rand() * 400) },
      cold_unchecked: [],
      wire_check: "ok",
      incomplete: false,
    } as LogRecord);
  }
  logs.sort((a, b) => compareKeyDesc(logCursorKey(a), logCursorKey(b)));
  for (const d of devices) d.queries = logs.filter((r) => r.device === d.key).length;

  let alertId = 100;
  const alert = (a: Partial<Alert> & Pick<Alert, "kind" | "severity" | "title">, agoMs: number): Alert =>
    ({
      id: alertId++,
      type: a.kind === "category_blocked" ? "security" : "operational",
      area: areaOfKind(fixtures, a.kind),
      dedupe_key: `${a.kind}:${a.feed ?? a.edge ?? a.bundle ?? alertId}`,
      details: {},
      edge: null,
      feed_provider: null,
      feed: null,
      bundle: null,
      first_seen: iso(now - agoMs),
      last_seen: iso(now - Math.floor(agoMs / 3)),
      count: 1,
      state: "open",
      ...a,
    }) as Alert;
  const alerts = [
    alert({ kind: "edge_offline", severity: "critical", title: "Edge Cabin is offline", edge: "e-cabin" }, 3 * HOUR + 10 * MIN),
    alert({ kind: "feed_held", severity: "warning", title: "An update of HaGeZi Pro is held: it would remove 38% of its entries", feed: "hagezi-pro", feed_provider: "hagezi" }, 2 * HOUR),
    alert({ kind: "category_blocked", severity: "warning", title: "living-room-tv was blocked from malware-c2.example.org by a feed its profile alerts on", edge: "e-home", count: 4 }, 40 * MIN),
    alert({ kind: "feed_added", severity: "info", title: "New feed from HaGeZi: adblock/ultimate.txt", feed_provider: "hagezi", feed: "hagezi-ultimate" }, 9 * HOUR),
    alert({ kind: "feed_added", severity: "info", title: "New feed from HaGeZi: adblock/fake.txt", feed_provider: "hagezi", feed: "hagezi-fake" }, 9 * HOUR),
    alert({ kind: "feed_added", severity: "info", title: "New feed from HaGeZi: adblock/popupads.txt", feed_provider: "hagezi", feed: "hagezi-popupads" }, 9 * HOUR),
    alert({ kind: "feed_added", severity: "info", title: "New feed from OISD big: response", feed_provider: "oisd-big", feed: "oisd-big" }, 30 * HOUR),
    // Files past the provider's feed cap got no feed: core keeps the first names with one alert.
    alert(
      {
        kind: "feed_added",
        severity: "warning",
        title: "HaGeZi: 2 selected files were not added past the provider's feed cap",
        feed_provider: "hagezi",
        dedupe_key: "feed_added:provider:hagezi",
        details: { skipped: ["adblock/native.apple.txt", "adblock/native.winoffice.txt"], count: 2 },
      },
      9 * HOUR,
    ),
  ];

  const config = Object.fromEntries(
    edges.map((e) => [e.def.id ?? "", { id: hex("config:1"), namedAt: now - 5 * HOUR, activeAt: e.online ? now - 5 * HOUR + 9_000 : null }]),
  );
  // The offline edge missed the last change: core names it, the edge has not applied it.
  config["e-cabin"] = { id: hex("config:1"), namedAt: now - 2 * HOUR, activeAt: null };

  const state: DemoState = { startedAt: now, fixtures, edges, profiles, networks, clients, bundles, feeds, devices, logs, alerts, defaultProfile: "default", config, configSeq: 1 };
  attachLogWatcher(state);
  return state;
}
