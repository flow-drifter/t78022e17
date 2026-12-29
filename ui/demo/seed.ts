import type { FeedStatusPage, QueueJob, RunRow, TypeCounts } from "../src/api/schema";
import { required } from "./required";
// Seeded demo data (DESIGN §10): a small household-and-office install with enough going on to
// review the UI without a core: three edges (one offline), profiles, devices, a day of
// queries, a held feed update, new feeds to review and open alerts. Times are relative to the
// moment the demo starts, so ranges and "last seen" read naturally.
import type { Alert, BundleDef, BundleFeed, EdgeView, FeedDef, LogRecord, ProfileDef, SeenDevice } from "../src/api/types";
import { feedDefaults } from "../src/test/feed-core";
import { placeholderBuilds, type DemoBuild } from "./extension";
import { lookupsOf, STEPS_US } from "./trace";
import { homePolicies, mac, ordinaryAccess, seedUniFi } from "./unifi";
import { initInvestigate, recordId } from "./investigate";
import { feedStatus } from "./lists";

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

/** The release the demo's core offers, and what each edge runs: Office was updated by hand, ahead of core. */
export const RELEASE = "0.1.0";
export const RUNNING: Record<string, string> = { "e-home": RELEASE, "e-office": "0.1.1", "e-cabin": "0.0.9" };

/** The keys of the two named devices: their MACs. */
export const TABLET = "02:00:00:00:00:18";
export const KIDS = "02:00:00:00:00:17";

/** An unspecified rule selection includes all types for this feed in this bundle. */
export function includesDns(source: BundleFeed) {
  return source.rule_types == null || source.rule_types.includes("dns");
}

export interface DemoBundle {
  def: BundleDef;
  head: string;
  builtAt: number;
  /** The DNS entries the last build read, by feed: the bundle's figures until it is built again. */
  built: Record<string, number>;
  /** The run of each feed the last build read (`feedRuns`). */
  runs: Record<string, number>;
  /**
   * A build in flight: the new head, what it read, when each stage completes and whether core
   * names every edge a new configuration once it is published (`startBuild`).
   */
  next?: { head: string; built: Record<string, number>; runs: Record<string, number>; builtAt: number; publishedAt: number; appliedAt: number; config: boolean };
  /** The head each edge's configuration names, and the head each edge reported active. */
  named: Record<string, string>;
  active: Record<string, string>;
}

export interface DemoRequest {
  method: string;
  path: string;
  seg: string[];
  q: URLSearchParams;
  body: unknown;
  now: number;
  publish: () => void;
}

export interface DemoState {
  startedAt: number;
  fixtures: Fixtures;
  unifi: ReturnType<typeof seedUniFi>;
  edges: DemoEdge[];
  profiles: ProfileDef[];
  bundles: DemoBundle[];
  feeds: FeedDef[];
  manualRuns: Map<string, RunRow[]>;
  /** Accepted import runs recorded on provider feeds, newest first. */
  providerRuns: Map<string, RunRow[]>;
  /** Seeded baseline totals for provider feeds whose initial counts differ from `SEEDED_ENTRIES`. */
  providerTotals: Map<string, TypeCounts>;
  /** How an admin ended a feed's held update: accepted or discarded, when, and its run id. */
  ended: Record<string, { how: "accepted" | "discarded"; at: number; run: number }>;
  devices: SeenDevice[];
  logs: LogRecord[];
  /** Unfiltered generated query traffic used for live Follow replay before query_log admission. */
  traffic: LogRecord[];
  alerts: Alert[];
  /** The heavy jobs that wait for the running one, in the order they would run. */
  waitingJobs: QueueJob[];
  /** The configuration each edge is served: its id, when core named it and when the edge applied it. */
  config: Record<string, { id: string; namedAt: number; activeAt: number | null }>;
  configSeq: number;
  /** The browser extension builds core lists and serves: placeholders unless the dev server reads packaged ones (demo/extension.ts). */
  extension: () => DemoBuild[];
}

type LogInsertListener = (added: readonly LogRecord[]) => void;

interface LogWatcher {
  logs: LogRecord[];
  listener?: LogInsertListener;
}

const logWatchers = new WeakMap<DemoState, LogWatcher>();

function wrapLogsArray(arr: LogRecord[], watcher: LogWatcher): LogRecord[] {
  const notifyAdded = (items: readonly LogRecord[]) => {
    if (items.length === 0 || arr !== watcher.logs) return;
    watcher.listener?.(items);
  };
  Object.defineProperties(arr, {
    push: {
      configurable: true,
      writable: true,
      value(...items: LogRecord[]) {
        const res = Array.prototype.push.apply(arr, items);
        notifyAdded(items);
        return res;
      },
    },
    unshift: {
      configurable: true,
      writable: true,
      value(...items: LogRecord[]) {
        const res = Array.prototype.unshift.apply(arr, items);
        notifyAdded(items);
        return res;
      },
    },
    splice: {
      configurable: true,
      writable: true,
      value(...args: unknown[]) {
        const res = Array.prototype.splice.apply(arr, args as [number, number, ...LogRecord[]]);
        if (args.length > 2) notifyAdded(args.slice(2) as LogRecord[]);
        return res;
      },
    },
  });
  return arr;
}

function collectNewlyAssignedLogs(prev: readonly LogRecord[], next: readonly LogRecord[]): LogRecord[] {
  if (next.length === 0) return [];
  const prevIds = new Set<string>();
  for (const r of prev) prevIds.add(r.id);
  const seen = new Set<string>();
  const added: LogRecord[] = [];
  for (const r of next) {
    if (prevIds.has(r.id) || seen.has(r.id)) continue;
    seen.add(r.id);
    added.push(r);
  }
  return added;
}

function attachLogWatcher(state: DemoState): LogWatcher {
  const existing = logWatchers.get(state);
  if (existing) return existing;
  const watcher: LogWatcher = {
    logs: state.logs,
  };
  wrapLogsArray(watcher.logs, watcher);
  Object.defineProperty(state, "logs", {
    enumerable: true,
    configurable: true,
    get: () => watcher.logs,
    set: (next: LogRecord[]) => {
      const added = collectNewlyAssignedLogs(watcher.logs, next);
      watcher.logs = wrapLogsArray(next, watcher);
      if (added.length > 0) watcher.listener?.(added);
    },
  });
  logWatchers.set(state, watcher);
  return watcher;
}

/** Registers an insertion-time listener for records added to `state.logs`. */
export function observeDemoLogs(state: DemoState, listener: LogInsertListener): void {
  attachLogWatcher(state).listener = listener;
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
  let i = 0;
  while (out.length < len) {
    for (const c of `${seed}:${i}`) h = Math.imul(h ^ c.charCodeAt(0), 16777619);
    out += (h >>> 0).toString(16).padStart(8, "0");
    i++;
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
  "c2.malware-hub.example": { bundle: "block-common", feed: "hagezi-tif", rule: "||c2.malware-hub.example^", line: 88213 },
  "videos.example.tv": { bundle: "block-kids", feed: "kids-video", rule: "||videos.example.tv^", line: 14 },
  "chat.example.social": { bundle: "block-kids", feed: "kids-social", rule: "||chat.example.social^", line: 7 },
};

/** What a network device asks for itself. */
const DEVICE_NAMES = ["updates.os.example", "time.example.pool"];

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

function edge(template: EdgeView, id: string, name: string, online: boolean, lastSeen: number, over: Partial<EdgeView> = {}): DemoEdge {
  return {
    def: { ...template, id, name, ...over, status: { conditions: [], edge: id, last_seen: iso(lastSeen), online } } as EdgeView,
    online,
    lastSeen,
  };
}

function profile(template: ProfileDef, over: Partial<ProfileDef>): ProfileDef {
  return { ...template, ...over, dns_name: over.dns_name ?? over.id ?? template.dns_name };
}

/** When core last heard from an edge: null for one that never connected. */
export function lastSeenOf(e: DemoEdge, now = Date.now()): string | null {
  if (e.online) return iso(now - 15_000);
  return e.lastSeen ? iso(e.lastSeen) : null;
}

/** The DNS entries of a provider feed's seeded update, and of the smaller one held for HaGeZi Pro (demo/lists.ts `feedStatus`). */
export const SEEDED_ENTRIES = 184_000;
const providerGates = feedDefaults("adblock", false).update_gates as NonNullable<FeedDef["update_gates"]>;
export const HELD_CHANGE = {
  previous: SEEDED_ENTRIES,
  added: 390,
  removed: 110_400,
  limit: Math.floor(SEEDED_ENTRIES * providerGates.max_change_ratio!),
};
export const HELD_ENTRIES = SEEDED_ENTRIES + HELD_CHANGE.added - HELD_CHANGE.removed;
export const HELD_REASON = `${HELD_CHANGE.added + HELD_CHANGE.removed} dns changes (+${HELD_CHANGE.added} −${HELD_CHANGE.removed}) against ${HELD_CHANGE.previous} entries, over the limit of ${HELD_CHANGE.limit}`;

export function capturedStatus(s: DemoState, id: string) {
  return (s.fixtures["/feed-status"] as FeedStatusPage).items.find((row) => row.feed === id);
}

export function recordManualRun(s: DemoState, feed: string, now: number, added: TypeCounts, removed: TypeCounts = {}) {
  const rows = s.manualRuns.get(feed) ?? [];
  const saved = capturedStatus(s, feed);
  const id = (rows[0]?.id ?? saved?.latest_run?.id ?? 0) + 1;
  const before = rows[0]?.total ?? saved?.totals;
  const count = (type: keyof TypeCounts) => (before?.[type] ?? 0) + (added[type] ?? 0) - (removed[type] ?? 0);
  const at = iso(now);
  const blob = hex(`file:${feed}:${id}`);
  rows.unshift({
    id, feed_id: feed, kind: "save", status: "accepted", blob, version: blob.slice(0, 16),
    confirmed_at: at, updated_at: at, downloaded_at: at, added, removed, policy_dropped: {},
    total: { dns: count("dns"), ip: count("ip"), browser: count("browser") },
  });
  s.manualRuns.set(feed, rows);
}

export function baseProviderTotals(s: DemoState, f: FeedDef): TypeCounts {
  const id = f.id ?? "";
  const seeded = s.providerTotals.get(id);
  if (seeded) return { dns: seeded.dns ?? 0, ip: seeded.ip ?? 0, browser: seeded.browser ?? 0 };
  if (f.format === "suricata" || f.format === "misp-warninglist") return { dns: 0, ip: 0, browser: 0 };
  return { dns: SEEDED_ENTRIES, ip: 0, browser: 0 };
}

export function nextProviderRunId(s: DemoState, f: FeedDef): number {
  const id = f.id ?? "";
  const latest = s.providerRuns.get(id)?.[0]?.id ?? 0;
  const ended = s.ended[id];
  const acceptedRun = ended?.how === "accepted" ? ended.run : 0;
  const base = id === "hagezi-pro" || id === "hagezi-fake" ? 12 : 11;
  return Math.max(base, acceptedRun, latest) + 1;
}

export function latestProviderAccepted(s: DemoState, f: FeedDef, at = Infinity): { run: number; total: TypeCounts; at?: number } {
  const id = f.id ?? "";
  const imp = s.providerRuns.get(id)?.find((row) => Date.parse(row.confirmed_at ?? "") <= at);
  const ended = s.ended[id];
  const accepted =
    ended?.how === "accepted" && ended.at <= at
      ? { run: ended.run, total: { dns: HELD_ENTRIES, ip: 0, browser: 0 }, at: ended.at }
      : undefined;
  if (imp && (!accepted || imp.id > accepted.run)) {
    return { run: imp.id, total: imp.total, at: Date.parse(imp.confirmed_at ?? "") };
  }
  if (accepted) return accepted;
  return { run: 11, total: baseProviderTotals(s, f) };
}

export function recordProviderImport(s: DemoState, feed: string, now: number, added: TypeCounts) {
  const f = s.feeds.find((x) => x.id === feed);
  if (!f?.provider) return;
  const rows = s.providerRuns.get(feed) ?? [];
  const before = latestProviderAccepted(s, f).total;
  const id = nextProviderRunId(s, f);
  const count = (type: keyof TypeCounts) => (before[type] ?? 0) + (added[type] ?? 0);
  const at = iso(now);
  const blob = hex(`import:${feed}:${id}`);
  rows.unshift({
    id,
    feed_id: feed,
    kind: "import",
    status: "accepted",
    blob,
    version: blob.slice(0, 16),
    confirmed_at: at,
    updated_at: at,
    downloaded_at: at,
    added: { dns: added.dns ?? 0, ip: added.ip ?? 0, browser: added.browser ?? 0 },
    removed: { dns: 0, ip: 0, browser: 0 },
    policy_dropped: {},
    total: { dns: count("dns"), ip: count("ip"), browser: count("browser") },
  });
  s.providerRuns.set(feed, rows);
}

export function feedTotals(s: DemoState, f: FeedDef, at = Infinity): TypeCounts {
  if (f.provider) return { ...latestProviderAccepted(s, f, at).total };
  const id = f.id ?? "";
  const latest = s.manualRuns.get(id)?.find((row) => Date.parse(row.confirmed_at ?? "") <= at);
  const totals = latest?.total ?? capturedStatus(s, id)?.totals;
  return { dns: totals?.dns ?? 0, ip: totals?.ip ?? 0, browser: totals?.browser ?? 0 };
}

export function feedEntries(s: DemoState, f: FeedDef, at = Infinity): number {
  return feedTotals(s, f, at).dns ?? 0;
}

/**
 * The id of a feed's latest accepted run, as `GET feed-status` gives it (demo/lists.ts): a
 * provider feed's latest accepted update or import run, and a manual list's captured run,
 * incremented each time lines are saved or imported.
 */
export function feedRun(s: DemoState, f: FeedDef): number {
  if (f.provider) return latestProviderAccepted(s, f).run;
  const id = f.id ?? "";
  return s.manualRuns.get(id)?.[0]?.id ?? capturedStatus(s, id)?.latest_run?.id ?? 0;
}

/** The run of each of the bundle's feeds a build reads now. */
export function feedRuns(s: DemoState, b: DemoBundle): Record<string, number> {
  return Object.fromEntries((b.def.feeds ?? []).map((m) => [m.feed ?? "", feedRun(s, s.feeds.find((f) => f.id === m.feed) ?? { id: m.feed })]));
}

/** How long each stage of a change takes in the demo. */
export const BUILD_MS = 3_000;
export const PUBLISH_MS = 5_000;
export const APPLY_MS = 9_000;

/** What a build of the bundle reads now. */
function bundleEntries(s: DemoState, b: DemoBundle): Record<string, number> {
  return Object.fromEntries((b.def.feeds ?? []).map((m) => [m.feed ?? "", feedEntries(s, s.feeds.find((f) => f.id === m.feed) ?? {})]));
}

/** A configuration change: core names a new configuration for every edge; online edges apply it shortly. */
export function publishConfig(s: DemoState, now: number) {
  s.configSeq += 1;
  for (const e of s.edges) s.config[e.def.id ?? ""] = { id: hex(`config:${s.configSeq}`), namedAt: now, activeAt: null };
}

/** Moves a bundle's build in flight forward to `now`. */
export function settleBuild(s: DemoState, b: DemoBundle, now: number) {
  const n = b.next;
  if (!n) return;
  if (now >= n.builtAt && b.builtAt < n.builtAt) {
    b.head = n.head;
    b.built = n.built;
    b.runs = n.runs;
    b.builtAt = n.builtAt;
  }
  if (now >= n.publishedAt) {
    for (const e of s.edges) b.named[e.def.id ?? ""] = n.head;
    if (n.config) {
      n.config = false;
      publishConfig(s, n.publishedAt);
    }
  }
  if (now >= n.appliedAt) {
    for (const e of s.edges) if (e.online) b.active[e.def.id ?? ""] = n.head;
    b.next = undefined;
  }
}

/**
 * Builds the bundle again, as core does when its feeds or their entries change. With `config`
 * (a configuration change that needs the build), core names every edge a new configuration once
 * the build is published; a build this one replaces before that passes it on.
 */
export function startBuild(s: DemoState, b: DemoBundle, now: number, config = false) {
  settleBuild(s, b, now);
  b.next = {
    head: hex(`bundle:${b.def.id}:${Math.floor(now / 1000)}`),
    built: bundleEntries(s, b),
    runs: feedRuns(s, b),
    builtAt: now + BUILD_MS,
    publishedAt: now + PUBLISH_MS,
    appliedAt: now + APPLY_MS,
    config: config || (b.next?.config ?? false),
  };
}

function feed(template: FeedDef, id: string, name: string, provider: string | null, category: "security" | "privacy" | "mixed"): FeedDef {
  const file = provider ? `adblock/${id.replace(provider + "-", "")}.txt` : null;
  return { ...template, id, name, provider, category, update_gates: provider ? { ...providerGates } : template.update_gates, system: false, rule_policy: provider ? { redirects: null, client_rules: null, browser_changes: null } : template.rule_policy, file } as FeedDef;
}

type Rand = () => number;
const pick = <T>(rand: Rand, xs: T[]) => required(xs[Math.floor(rand() * xs.length)], "sample choice");
type Sample = { qname: string; decision: "allow" | "block" | "servfail" | "refused"; reason: unknown; answers: string[] };

function sampleQuery(rand: Rand, kids: boolean): Sample {
  const roll = rand();
  let qname = pick(rand, ALLOWED_NAMES);
  let decision: "allow" | "block" | "servfail" = "allow";
  let reason: unknown = null;
  if (roll < 0.22) {
    const candidates = Object.keys(LISTED).filter((n) => LISTED[n]?.bundle === "block-common" || kids);
    qname = pick(rand, candidates);
    decision = "block";
    reason = { step: 3, bundle: required(LISTED[qname], "sample rule").bundle, key: qname, kind: "subs", stage: "query" };
  } else if (roll < 0.25 && kids) {
    qname = "videos.example.tv";
    reason = { step: 1, kind: "temp_allow", stage: "query", allow_id: "a-19" };
  } else if (roll < 0.27) {
    qname = "broken.example.invalid";
    decision = "servfail";
  }
  const answers = { allow: ["203.0.113.10"], block: ["0.0.0.0"], servfail: [] };
  return { qname, decision, reason, answers: answers[decision] };
}

/** One logged query. `plain` asks over plain DNS; every query of Office does. */
function logQuery(rand: Rand, dev: SeenDevice, i: number, ts: number, prof: string | null, { qname, decision, reason, answers }: Sample, plain: boolean): LogRecord {
  const edgeId = dev.edge ?? "e-home";
  const qtype = rand() < 0.8 ? "A" : "AAAA";
  // An answer that failed is one no upstream gave in time.
  const upstream = {
    allow: () => ({ cached: rand() < 0.4, group: "cloudflare", ms: Math.floor(rand() * 40), stale: false, upstream: "cloudflare--dot-v4a" }),
    servfail: () => ({ cached: false, group: "cloudflare", ms: 2_000, stale: false, upstream: null, cause: "timeout" }),
    block: () => null,
    refused: () => null,
  }[decision]();
  const filter = decision === "refused" ? 0 : 4 + Math.floor(rand() * 20);
  const waited = upstream && !upstream.cached ? upstream.ms * 1000 : 0;
  return {
    id: recordId(ts, edgeId, i),
    ts: iso(ts),
    edge: edgeId,
    boot: "b-demo",
    seq: i,
    ...(plain || edgeId === "e-office" ? { listener: "dns", proto: "udp" } : { listener: "doh", proto: "doh" }),
    source_addr: dev.addresses[0],
    device: dev.key,
    ctag: prof && "picket_" + prof.replaceAll("-", "_"),
    profile: prof,
    qname,
    qtype,
    rcode: { allow: "NOERROR", block: "NOERROR", servfail: "SERVFAIL", refused: "REFUSED" }[decision],
    decision,
    reason,
    answers,
    targets: [],
    cname: [],
    truncated: false,
    tc: false,
    answer_missing: false,
    do: false,
    upstream,
    us: { filter, total: filter + waited + STEPS_US + Math.floor(rand() * 400) },
    cold_unchecked: [],
    wire_check: "ok",
    incomplete: false,
  } as LogRecord;
}

/** How many queries the devices seen on the network share; the other devices' are numbered after them. */
const SEEN_QUERIES = 260;

export interface QueryLookupSignal {
  verdict?: string | null;
  timed_out?: boolean;
  rejected?: boolean | null;
  retry?: boolean;
}

export interface QueryAdmissionRecord {
  decision: string;
  rcode?: string;
  cold_unchecked?: readonly string[] | null;
  lookups?: readonly QueryLookupSignal[];
}

function hasLookupFailure(lookups: readonly QueryLookupSignal[]): boolean {
  return lookups.some(
    (l) =>
      l.timed_out === true ||
      l.rejected === true ||
      l.retry === true ||
      l.verdict === "timeout" ||
      l.verdict === "error" ||
      l.verdict === "rejected",
  );
}

/**
 * Mirrors `query_admitted` in `apps/picket-edge/src/logs/mod.rs`:
 * `all` admits every query, and `blocked_and_problems` admits blocks,
 * rewrites, refused queries, SERVFAIL and REFUSED (an upstream's own has the decision `allow`), lookup failures, and unchecked cold lookups
 * while excluding ordinary allowed queries.
 */
export function queryAdmitted(
  level: ProfileDef["query_log"] | null | undefined,
  q: QueryAdmissionRecord,
  lookups: readonly QueryLookupSignal[] = [],
): boolean {
  if ((level ?? "all") === "all") return true;
  if (q.decision === "block" || q.decision === "rewrite" || q.decision === "refused" || q.decision === "servfail")
    return true;
  if (q.rcode === "SERVFAIL" || q.rcode === "REFUSED") return true;
  if ((q.cold_unchecked?.length ?? 0) > 0) return true;
  return hasLookupFailure([...(q.lookups ?? []), ...lookups]);
}

/** Whether a query record is emitted by the edge: admitted by `query_log` or captured for an active trial hit. */
export function queryLogged(
  level: ProfileDef["query_log"] | null | undefined,
  q: QueryAdmissionRecord & { trials?: readonly unknown[] },
  lookups: readonly QueryLookupSignal[] = [],
): boolean {
  return queryAdmitted(level, q, lookups) || (q.trials?.length ?? 0) > 0;
}

/**
 * A day of queries over plain DNS from a client or device the controllers list, `n` its place there:
 * under the profile its network, group or tag gives it, and refused where that gives none.
 */
function listedQueries(
  rand: Rand,
  dev: SeenDevice,
  n: number,
  lastSeen: number,
  prof: ProfileDef | undefined,
  unifiDevice: boolean,
): { logs: LogRecord[]; traffic: LogRecord[] } {
  const logs: LogRecord[] = [];
  const traffic: LogRecord[] = [];
  for (let i = 0; i < 24; i++) {
    const asked: Sample = unifiDevice ? { qname: pick(rand, DEVICE_NAMES), decision: "allow", reason: null, answers: ["203.0.113.10"] } : sampleQuery(rand, prof?.id === "kids");
    const sample = prof ? asked : { ...asked, decision: "refused" as const, reason: null, answers: [] };
    // Keep the main PRNG stream deterministic for admitted rows by using an isolated per-row PRNG for unadmitted traffic.
    const recRand = queryAdmitted(prof?.query_log, sample) ? rand : mulberry32(20261129 ^ ((n + 1) * 1009 + i * 37));
    const ts = lastSeen - Math.floor(recRand() ** 1.6 * 24 * HOUR) - i * 137;
    const record = logQuery(recRand, dev, SEEN_QUERIES + n * 24 + i, ts, prof?.id ?? null, sample, true);
    traffic.push(record);
    if (queryAdmitted(prof?.query_log, record, lookupsOf(record))) logs.push(record);
  }
  return { logs, traffic };
}

export function seed(fixtures: Fixtures, now = Date.now()): DemoState {
  const items = <T>(path: string) => (fixtures[path] as { items: T[] }).items;
  const edgeT = items<EdgeView>("/edges")[0];
  const profileT = items<ProfileDef>("/profiles")[0];
  const feedT = items<FeedDef>("/feeds").find((f) => f.id === "manual-block") ?? items<FeedDef>("/feeds")[0];
  if (!edgeT || !profileT || !feedT) throw new Error("Incomplete demo fixtures");
  const bundleDefs = items<BundleDef>("/bundles");

  const edges = [
    edge(edgeT, "e-home", "Home gateway", true, now - 20_000, {
      firewall: { ack_wait_ms: 20 },
      unifi: { networks: structuredClone(homePolicies) },
    }),
    edge(edgeT, "e-office", "Office", true, now - 35_000, { firewall: { ack_wait_ms: 20 } }),
    edge(edgeT, "e-cabin", "Cabin", false, now - 3 * HOUR - 12 * MIN, { unifi: {}, firewall: { ack_wait_ms: 20 } }),
  ];

  const temporary_allows = { ...profileT.temporary_allows, self_service: true };
  const profiles = [
    profile(profileT, { id: "default", colour: "teal", temporary_allows: { ...temporary_allows, ips: true }, name: "Default", block: ["block-common"], allow: ["allow-common"], trial_bundles: ["block-social-trial"], forward_zones: ["home-lan"] }),
    profile(profileT, {
      id: "kids",
      name: "Kids",
      colour: "orange",
      block: ["block-common", "block-kids"],
      allow: ["allow-common"],
      trial_bundles: [],
      temporary_allows,
    }),
    profile(profileT, { id: "guests", name: "Guests", colour: "indigo", block: ["block-common"], allow: [], trial_bundles: [], query_log: "blocked_and_problems" }),
  ];

  const feeds = [
    ...items<FeedDef>("/feeds"),
    feed(feedT, "hagezi-light", "HaGeZi Light", "hagezi", "privacy"),
    feed(feedT, "hagezi-tif", "HaGeZi Threat Intelligence", "hagezi", "security"),
    feed(feedT, "hagezi-pro", "HaGeZi Pro", "hagezi", "privacy"),
    // Three files the provider's pattern began to match: new feeds, on and in no bundle yet.
    feed(feedT, "hagezi-ultimate", "HaGeZi Ultimate", "hagezi", "privacy"),
    feed(feedT, "hagezi-fake", "HaGeZi Fake", "hagezi", "security"),
    feed(feedT, "hagezi-popupads", "HaGeZi Pop-up Ads", "hagezi", "privacy"),
    { ...feed(feedT, "oisd-big", "OISD big", "oisd-big", "mixed"), file: "response" } as FeedDef,
    // From the provider that is checked when an SQS message arrives (demo/lists.ts).
    { ...feed(feedT, "partner-threats", "Partner threat list", "partner-threats", "security"), file: "response" } as FeedDef,
    feed(feedT, "kids-video", "Video sites", null, "mixed"),
    feed(feedT, "kids-social", "Social networks", null, "mixed"),
  ];

  const bundleOf = (def: BundleDef, builtAgo: number): DemoBundle => {
    const head = hex(`bundle:${def.id}:1`);
    const named = Object.fromEntries(edges.map((e) => [e.def.id ?? "", head]));
    const active = Object.fromEntries(edges.filter((e) => e.online).map((e) => [e.def.id ?? "", head]));
    return { def, head, builtAt: now - builtAgo, built: {}, runs: {}, named, active };
  };
  const blockT = bundleDefs.find((b) => b.id === "block-common") ?? bundleDefs[0];
  const bundles = [
    ...bundleDefs.map((b) =>
      bundleOf(b.id === "block-common" ? { ...b, feeds: [{ feed: "manual-block" }, { feed: "canaries" }, { feed: "hagezi-light" }, { feed: "hagezi-tif" }, { feed: "hagezi-pro" }, { feed: "partner-threats" }] } : b, 5 * HOUR),
    ),
    bundleOf({ ...blockT, id: "block-kids", name: "Kids: video and social", system: false, feeds: [{ feed: "kids-video" }, { feed: "kids-social" }] }, 26 * HOUR),
    bundleOf({ ...blockT, id: "block-social-trial", name: "Social networks (trial)", system: false, feeds: [{ feed: "kids-social" }] }, 30 * HOUR),
  ];

  const devices: SeenDevice[] = [
    { key: TABLET, mac: "02:00:00:00:00:18", macs: ["02:00:00:00:00:18"], addresses: ["192.0.2.24"], dhcp_name: "family-tablet", edge: "e-home", last_seen: iso(now - 4 * MIN), queries: 0, blocked: 0 },
    { key: KIDS, mac: "02:00:00:00:00:17", macs: ["02:00:00:00:00:17"], addresses: ["192.0.2.23"], dhcp_name: "kids-console", edge: "e-home", last_seen: iso(now - 50 * MIN), queries: 0, blocked: 0 },
    { key: "02:00:00:00:00:1b", mac: "02:00:00:00:00:1b", macs: ["02:00:00:00:00:1b"], addresses: ["192.0.2.27"], dhcp_name: "living-room-tv", edge: "e-home", last_seen: iso(now - 2 * MIN), queries: 0, blocked: 0 },
    { key: "02:00:00:00:00:4d", mac: "02:00:00:00:00:4d", macs: ["02:00:00:00:00:4d"], addresses: ["192.0.2.77", "192.0.2.78"], edge: "e-home", last_seen: iso(now - 11 * MIN), queries: 0, blocked: 0 },
    { key: "10.20.0.5", mac: null, macs: [], addresses: ["10.20.0.5"], edge: "e-office", last_seen: iso(now - 26 * MIN), queries: 0, blocked: 0 },
    { key: "10.20.0.31", mac: null, macs: ["02:00:00:00:00:3c"], addresses: ["10.20.0.31"], edge: "e-office", last_seen: iso(now - 90_000), queries: 0, blocked: 0 },
    { key: "198.51.100.23", mac: null, macs: [], addresses: ["198.51.100.23"], edge: "e-home", last_seen: iso(now - 6 * HOUR), queries: 0, blocked: 0 },
    { key: mac(51), mac: mac(51), macs: [mac(51)], addresses: ["192.168.7.12"], edge: "e-cabin", last_seen: iso(now - 3 * HOUR - 20 * MIN), queries: 0, blocked: 0 },
  ];
  const profileOf: Record<string, string> = {
    [TABLET]: "kids",
    [KIDS]: "kids",
    "198.51.100.23": "guests",
  };

  // A day of queries: mostly allowed, with the blocks the lists above explain.
  const rand = mulberry32(20261129);
  const logs: LogRecord[] = [];
  const traffic: LogRecord[] = [];
  const profileLogLevel = (id: string | null) => profiles.find((p) => p.id === id)?.query_log;
  for (let i = 0; i < SEEN_QUERIES; i++) {
    const dev = pick(rand, devices);
    const offline = dev.edge === "e-cabin";
    const ts = now - Math.floor((offline ? 3 * HOUR + 20 * MIN : 0) + rand() ** 1.6 * 26 * HOUR) - i * 137;
    const prof = profileOf[dev.key] ?? "default";
    const record = logQuery(rand, dev, i, ts, prof, sampleQuery(rand, prof === "kids"), false);
    traffic.push(record);
    if (queryAdmitted(profileLogLevel(prof), record, lookupsOf(record))) logs.push(record);
  }
  // The other clients and devices the controllers list.
  const unifi = seedUniFi(devices, now);
  for (const [n, d] of unifi.stations.entries()) {
    if (devices.some((x) => x.key === d.mac)) continue;
    const lastSeen = (d.last_seen ?? 0) * 1000;
    const dev: SeenDevice = { key: d.mac, mac: d.mac, macs: [d.mac], addresses: d.ips ?? [], edge: d.edge, last_seen: iso(lastSeen), queries: 0, blocked: 0 };
    devices.push(dev);
    const gets = ordinaryAccess(unifi, d).profile;
    const listed = listedQueries(rand, dev, n, lastSeen, profiles.find((p) => p.id === gets), "adoption" in d);
    logs.push(...listed.logs);
    traffic.push(...listed.traffic);
  }
  logs.sort((a, b) => compareKeyDesc(logCursorKey(a), logCursorKey(b)));
  traffic.sort((a, b) => compareKeyDesc(logCursorKey(a), logCursorKey(b)));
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
      resolved_by_hand: false,
      ...a,
    }) as Alert;
  const alerts = [
    alert({ kind: "edge_offline", severity: "warning", title: "Edge Cabin is offline", edge: "e-cabin", details: { edge: "e-cabin", last_seen: iso(now - 3 * HOUR - 12 * MIN) } }, 3 * HOUR + 7 * MIN),
    alert({ kind: "feed_held", severity: "warning", title: "Feed HaGeZi Pro: a run was held by an update gate", feed: "hagezi-pro", details: { run: 12, status: "held", gate: "change_ratio", reason: HELD_REASON } }, 2 * HOUR),
    alert({ kind: "category_blocked", severity: "warning", title: "Living room TV was blocked from malware-hub.example by a feed its profile alerts on", edge: "e-home", count: 4 }, 40 * MIN),
    alert({ kind: "feed_added", severity: "info", title: "New feed HaGeZi Ultimate: review it for bundles", feed_provider: "hagezi", feed: "hagezi-ultimate", details: { provider: "hagezi", file: "adblock/ultimate.txt" } }, 9 * HOUR),
    alert({ kind: "feed_added", severity: "info", title: "New feed HaGeZi Fake: review it for bundles", feed_provider: "hagezi", feed: "hagezi-fake", details: { provider: "hagezi", file: "adblock/fake.txt" } }, 9 * HOUR),
    alert({ kind: "feed_added", severity: "info", title: "New feed HaGeZi Pop-up Ads: review it for bundles", feed_provider: "hagezi", feed: "hagezi-popupads", details: { provider: "hagezi", file: "adblock/popupads.txt" } }, 9 * HOUR),
    alert({ kind: "feed_added", severity: "info", title: "New feed OISD big: review it for bundles", feed_provider: "oisd-big", feed: "oisd-big", details: { provider: "oisd-big", file: "response" } }, 30 * HOUR),
    // Files past the provider's feed cap got no feed: core keeps the first names with one alert.
    alert(
      {
        kind: "feed_added",
        severity: "info",
        title: "Feed provider HaGeZi: files not added past its feed cap",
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

  const state: DemoState = { startedAt: now, fixtures, unifi, edges, profiles, bundles, feeds, ended: {}, manualRuns: new Map(), providerRuns: new Map(), providerTotals: new Map(), devices, logs, traffic, alerts, waitingJobs: [], config, configSeq: 1, extension: placeholderBuilds };
  attachLogWatcher(state);
  const { rules } = initInvestigate(state, now);
  const held = required(alerts.find((a) => a.kind === "feed_held"), "held update's alert");
  (held.details as { pending_update?: unknown }).pending_update = feedStatus(state, required(feeds.find((f) => f.id === held.feed), "held feed"), now).status.pending_update;
  // The first manual runs must predate both the kids’ bundle and the trial build.
  for (const id of ["kids-video", "kids-social"]) {
    recordManualRun(state, id, now - 36 * HOUR, { dns: rules.filter((r) => r.feed === id).length });
  }
  for (const b of bundles) {
    b.built = bundleEntries(state, b);
    b.runs = feedRuns(state, b);
  }
  return state;
}
