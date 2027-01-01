import FEED_PRESETS from "../../apps/picket-core/data/feed-presets.json" with { type: "json" };
import { blockId, EDGE_CABIN, EDGE_HOME, EDGE_OFFICE, fingerprint, KIDS_BUNDLE, KIDS_SOCIAL, KIDS_VIDEO, MISP_EVENTS, PARTNER_THREATS, providerFeedId, random, SOCIAL_TRIAL } from "./ids";
import type { FeedStatusPage, QueueJob, RunRow, TypeCounts } from "../src/api/schema";
import { required } from "./required";
// Seeded demo data (DESIGN §10): a small household-and-office install with enough going on to
// review the UI without a core: three edges (one offline), profiles, devices, a day of
// queries, a held feed update, new feeds to review and open alerts. Times are relative to the
// moment the demo starts, so ranges and "last seen" read naturally.
import type { Alert, BundleDef, BundleFeed, EdgeView, FeedDef, FeedProviderDef, LogRecord, ProfileDef, SeenDevice } from "../src/api/types";
import { feedDefaults } from "../src/test/feed-core";
import { ignoringBundles } from "../src/features/bundles/picket";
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
export const RELEASE = "1.0.5";
export const RUNNING: Record<string, string> = { [EDGE_HOME]: RELEASE, [EDGE_OFFICE]: "1.0.6", [EDGE_CABIN]: "1.0.4" };
/** The start of each edge's process that its log records name. */
export const BOOTS: Record<string, string> = { [EDGE_HOME]: "4c1f09a7be32", [EDGE_OFFICE]: "d85b3e60f417", [EDGE_CABIN]: "09e7c2ab5d68" };

/** Who answers the queries that the edges forward. */
export const ANSWERED_BY = { upstream: "cloudflare--dot-v4a", ip: "1.1.1.1", tls_host: "one.one.one.one", operator: "cloudflare" };
/** Office lost its controller this long ago. Its edge refuses all queries since. */
const NO_CONTROLLER_MIN = 40;
/** The allow that answers the tablet's blocked videos, and since when. */
export const VIDEO_ALLOW = { name: "videos.example.tv", id: "a-" + random("allow:19", 12), minutes: 25 };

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
  /** The ids of deleted feeds: one created again with such an id starts without the seeded updates. */
  deleted: Set<string>;
  devices: SeenDevice[];
  logs: LogRecord[];
  /** Unfiltered generated query traffic used for live Follow replay before query_log admission. */
  traffic: LogRecord[];
  alerts: Alert[];
  /** The heavy jobs that wait for the running one, in the order they would run. */
  waitingJobs: QueueJob[];
  /** The id of the configuration each edge is served. */
  config: Record<string, string>;
  configSeq: number;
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

export const hex = (seed: string, len = 64) => random(seed, len);

const MIN = 60_000;
const HOUR = 60 * MIN;

/** Names the demo's lists decide, by bundle: what `explain` and the generated queries agree on. */
export const LISTED: Record<string, { bundle: string; feed: string; rule: string; line: number }> = {
  "ads.example.net": { bundle: "block-common", feed: "hagezi-adblock-light", rule: "||ads.example.net^", line: 1042 },
  "tracker.example.com": { bundle: "block-common", feed: "hagezi-adblock-light", rule: "||tracker.example.com^", line: 2210 },
  "telemetry.vendor.example": { bundle: "block-common", feed: "manual-block", rule: "||telemetry.vendor.example^", line: 3 },
  "c2.malware-hub.example": { bundle: "block-common", feed: "hagezi-adblock-tif", rule: "||c2.malware-hub.example^", line: 88213 },
  "videos.example.tv": { bundle: KIDS_BUNDLE, feed: KIDS_VIDEO, rule: "||videos.example.tv^", line: 14 },
  "chat.example.social": { bundle: KIDS_BUNDLE, feed: KIDS_SOCIAL, rule: "||chat.example.social^", line: 7 },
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
    def: { ...template, logging: { ...template.logging, query_waterfall: true }, id, name, key: fingerprint(`key:${id}`), ...over, status: { conditions: [], edge: id, last_seen: iso(lastSeen), online } } as EdgeView,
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

type Preset = Required<Pick<FeedProviderDef, "id" | "name" | "module" | "config">> & { files: { match: string; feed: Partial<FeedDef> }[] };
/** What Core installs for a preset (feeds/presets.rs), from the presets it has. */
export const presetProvider = (id: string) => required(FEED_PRESETS.find((p) => p.id === id)?.provider as Preset | undefined, "feed preset");

/** Two files that Emerging Threats Open selects beside its preset's twelve, which are as many as a provider may have here. */
export const PAST_CAP = ["rules/ciarmy.rules", "rules/emerging-info.rules"] as const;
const FEEDS_PER_PROVIDER = 12;

/** DNS and IP entries of the feeds, and a Suricata feed's rules, where they aren't the seeded number. */
const HELD_BY: Record<string, { dns?: number; ip?: number; signatures?: number }> = {
  "hagezi-adblock-tif": { dns: 642_310 },
  "hagezi-adblock-ultimate": { dns: 271_905 },
  "hagezi-adblock-fake": { dns: 14_820 },
  "hagezi-adblock-popupads": { dns: 52_344 },
  "oisd-big-abp-big": { dns: 213_677 },
  alphamountain: { dns: 1_000 },
  "emerging-threats-rules-emerging-malware": { dns: 9_412, signatures: 14_206 },
  "emerging-threats-rules-emerging-exploit-kit": { dns: 214, signatures: 1_093 },
  "emerging-threats-rules-emerging-phishing": { dns: 1_860, signatures: 2_417 },
  "emerging-threats-rules-emerging-mobile-malware": { dns: 1_121, signatures: 1_508 },
  "emerging-threats-rules-emerging-coinminer": { dns: 96, signatures: 143 },
  "emerging-threats-rules-emerging-current-events": { dns: 37, signatures: 88 },
  "emerging-threats-rules-botcc": { ip: 312, signatures: 21 },
  "emerging-threats-rules-compromised": { ip: 540, signatures: 27 },
  "emerging-threats-rules-compromised-ips": { ip: 540 },
  "emerging-threats-rules-drop": { ip: 1_431, signatures: 48 },
  "emerging-threats-rules-dshield": { ip: 20, signatures: 1 },
  "emerging-threats-rules-threatview-cs-c2": { ip: 187, signatures: 12 },
  [providerFeedId(MISP_EVENTS, "Phishing campaign 2026-12")]: { dns: 214 },
};
export const signaturesOf = (feed: string) => HELD_BY[feed]?.signatures ?? 0;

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
  const known = HELD_BY[id];
  if (known) return { dns: known.dns ?? 0, ip: known.ip ?? 0, browser: 0 };
  if (f.format === "suricata" || f.format === "misp-warninglist") return { dns: 0, ip: 0, browser: 0 };
  return { dns: SEEDED_ENTRIES, ip: 0, browser: 0 };
}

/** Whether the seeded update that the change limit holds is this feed's. */
export const hasHeldUpdate = (s: DemoState, f: FeedDef | undefined) => f?.id === "hagezi-adblock-pro" && !s.deleted.has(f.id);

export function nextProviderRunId(s: DemoState, f: FeedDef): number {
  const id = f.id ?? "";
  const latest = s.providerRuns.get(id)?.[0]?.id ?? 0;
  const ended = s.ended[id];
  const acceptedRun = ended?.how === "accepted" ? ended.run : 0;
  const base = !s.deleted.has(id) && (id === "hagezi-adblock-pro" || id === "hagezi-adblock-fake") ? 12 : 11;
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

/** What a build of the bundle reads now, of the sources whose DNS rules it takes. */
export function bundleEntries(s: DemoState, b: DemoBundle): Record<string, number> {
  return Object.fromEntries((b.def.feeds ?? []).map((m) =>
    [m.feed ?? "", includesDns(m) ? feedEntries(s, s.feeds.find((f) => f.id === m.feed) ?? {}) : 0]));
}

/** A configuration change: core names a new configuration for every edge. */
export function publishConfig(s: DemoState) {
  s.configSeq += 1;
  for (const e of s.edges) s.config[e.def.id ?? ""] = hex(`config:${s.configSeq}`);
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
  if (now >= n.publishedAt && n.config) {
    n.config = false;
    publishConfig(s);
  }
  if (now >= n.appliedAt) b.next = undefined;
}

/**
 * Builds the bundle again, as core does when its feeds or their entries change. With `config`
 * (a configuration change that needs the build), core names every edge a new configuration once
 * the build is published; a build this one replaces before that passes it on.
 */
export function startBuild(s: DemoState, b: DemoBundle, now: number, config = false) {
  // An ignore bundle is never built. The block bundles that use it are.
  if (b.def.purpose === "ignore") {
    const users = new Set(ignoringBundles(b.def.id ?? "", s.bundles.map((x) => x.def)));
    for (const x of s.bundles) if (users.has(x.def)) startBuild(s, x, now, config);
    return;
  }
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

/** What a feed runs with where nothing is set: a manual one keeps all kinds of rules, a downloaded one doesn't. */
const withDefaults = (f: FeedDef): FeedDef => ({ ...f, ...(feedDefaults(f.format, !f.provider) as Partial<FeedDef>), ...(f.modes ? { modes: f.modes } : {}) });

const manual = (template: FeedDef, id: string, name: string): FeedDef => withDefaults({ ...template, id, name, system: false });

/** A provider's feed as its file made it, under the name and with the settings that its `files` entry or a person gave it. */
function downloaded(provider: string, file: string, set: Partial<FeedDef> = {}, id = providerFeedId(provider, file)): FeedDef {
  const { modes, format_options, ...own } = set;
  const base = withDefaults({ id, provider, file, name: file, category: "mixed", format: "adblock", enabled: true, system: false } as FeedDef);
  return {
    ...base, ...own,
    ...(modes ? { modes: { ...base.modes, ...modes } } : {}),
    ...(format_options ? { format_options: { ...base.format_options, ...format_options } } : {}),
  };
}

const presetFeeds = (preset: string): FeedDef[] => {
  const { id, files } = presetProvider(preset);
  return files.map(({ match, feed }) => downloaded(id, match, feed));
};

type Rand = () => number;
const pick = <T>(rand: Rand, xs: T[]) => required(xs[Math.floor(rand() * xs.length)], "sample choice");
type Sample = { qname: string; decision: "allow" | "block" | "servfail" | "refused"; reason: unknown; answers: string[]; allowable?: boolean; refusal?: string };

function sampleQuery(rand: Rand, kids: boolean): Sample {
  const roll = rand();
  let qname = pick(rand, ALLOWED_NAMES);
  let decision: "allow" | "block" | "servfail" = "allow";
  let reason: unknown = null;
  let allowable = false;
  if (roll < 0.22) {
    const candidates = Object.keys(LISTED).filter((n) => LISTED[n]?.bundle === "block-common" || kids);
    qname = pick(rand, candidates);
    decision = "block";
    reason = { step: 3, bundle: required(LISTED[qname], "sample rule").bundle, key: qname, kind: "subs", stage: "query", block_id: blockId(qname) };
  } else if (roll < 0.25 && kids) {
    qname = "videos.example.tv";
    allowable = true;
  } else if (roll < 0.27) {
    qname = "broken.example.invalid";
    decision = "servfail";
  }
  const answers = { allow: ["203.0.113.10"], block: ["0.0.0.0"], servfail: [] };
  return { qname, decision, reason, answers: answers[decision], allowable };
}

/** What the edge decides of a question at its time: the tablet's allow is young, and Office has no controller now. */
function decided(sample: Sample, dev: SeenDevice, ts: number, now: number): Sample {
  if (dev.edge === EDGE_OFFICE && ts > now - NO_CONTROLLER_MIN * MIN) return { ...sample, decision: "refused", refusal: "assignment_missing", reason: null, answers: [] };
  if (!sample.allowable) return sample;
  if (dev.key === TABLET && ts > now - VIDEO_ALLOW.minutes * MIN) return { ...sample, reason: { step: 1, kind: "temp_allow", stage: "query", allow_id: VIDEO_ALLOW.id } };
  // Without the allow the video list decides.
  return { ...sample, decision: "block", answers: ["0.0.0.0"], reason: { step: 3, bundle: KIDS_BUNDLE, key: sample.qname, kind: "subs", stage: "query", block_id: blockId(sample.qname) } };
}

/** The sample answers are IPv4. A question for AAAA gets their IPv6 counterparts. */
const AAAA_ANSWERS: Record<string, string> = { "203.0.113.10": "2001:db8::10", "0.0.0.0": "::" };

/** One logged query. `plain` asks over plain DNS; every query of Office does. */
function logQuery(rand: Rand, dev: SeenDevice, i: number, ts: number, prof: string | null, { qname, decision, reason, answers, refusal }: Sample, plain: boolean): LogRecord {
  const edgeId = dev.edge ?? EDGE_HOME;
  const qtype = rand() < 0.8 ? "A" : "AAAA";
  // An answer that failed is one no upstream gave in time.
  const upstream = {
    allow: () => {
      const [cached, ms] = [rand() < 0.4, Math.floor(rand() * 40)];
      return { ...ANSWERED_BY, cached, group: "cloudflare", ms: cached ? 0 : ms, stale: false };
    },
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
    boot: BOOTS[edgeId] ?? "",
    seq: i,
    ...(plain || edgeId === EDGE_OFFICE ? { listener: "dns", proto: "udp" } : { listener: "doh", proto: "doh" }),
    source_addr: dev.addresses[0],
    device: dev.key,
    ctag: prof && "picket_" + prof.replaceAll("-", "_"),
    profile: prof,
    qname,
    qtype,
    rcode: { allow: "NOERROR", block: "NOERROR", servfail: "SERVFAIL", refused: "REFUSED" }[decision],
    decision,
    reason,
    ...(refusal ? { refusal } : {}),
    answers: qtype === "AAAA" ? answers.map((a) => AAAA_ANSWERS[a] ?? a) : answers,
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
  answer?: { blocked: boolean };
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
 * the upstream's own among them, rewrites, refused queries, SERVFAIL and REFUSED (an upstream's own has the decision `allow`), lookup failures, and unchecked cold lookups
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
  if (q.answer?.blocked || q.rcode === "SERVFAIL" || q.rcode === "REFUSED") return true;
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
  now: number,
): { logs: LogRecord[]; traffic: LogRecord[] } {
  const logs: LogRecord[] = [];
  const traffic: LogRecord[] = [];
  for (let i = 0; i < 24; i++) {
    const asked: Sample = unifiDevice ? { qname: pick(rand, DEVICE_NAMES), decision: "allow", reason: null, answers: ["203.0.113.10"] } : sampleQuery(rand, prof?.id === "kids");
    const sample = prof ? asked : { ...asked, decision: "refused" as const, reason: null, answers: [] };
    // Keep the main PRNG stream deterministic for admitted rows by using an isolated per-row PRNG for unadmitted traffic.
    const recRand = queryAdmitted(prof?.query_log, sample) ? rand : mulberry32(20261129 ^ ((n + 1) * 1009 + i * 37));
    const ts = lastSeen - Math.floor(recRand() ** 1.6 * 24 * HOUR) - i * 137;
    const record = logQuery(recRand, dev, SEEN_QUERIES + n * 24 + i, ts, prof?.id ?? null, decided(sample, dev, ts, now), true);
    traffic.push(record);
    if (queryAdmitted(prof?.query_log, record, lookupsOf(record))) logs.push(record);
  }
  return { logs, traffic };
}

/** `present` is the demo's own moment, where `now` stands for an earlier day whose queries fill the log. */
export function seed(fixtures: Fixtures, now = Date.now(), present = now): DemoState {
  const items = <T>(path: string) => (fixtures[path] as { items: T[] }).items;
  const edgeT = items<EdgeView>("/edges")[0];
  const profileT = items<ProfileDef>("/profiles")[0];
  const feedT = items<FeedDef>("/feeds").find((f) => f.id === "manual-block") ?? items<FeedDef>("/feeds")[0];
  if (!edgeT || !profileT || !feedT) throw new Error("Incomplete demo fixtures");
  const bundleDefs = items<BundleDef>("/bundles");
  const saved = fixtures["/settings"] as { settings: { feeds?: { max_per_provider?: number } }; stored: string[] };
  saved.settings.feeds = { ...saved.settings.feeds, max_per_provider: FEEDS_PER_PROVIDER };
  if (!saved.stored.includes("feeds.max_per_provider")) saved.stored.push("feeds.max_per_provider");

  const edges = [
    edge(edgeT, EDGE_HOME, "Home gateway", true, now - 20_000, {
      firewall: { ack_wait_ms: 20 },
      unifi: { networks: structuredClone(homePolicies) },
    }),
    edge(edgeT, EDGE_OFFICE, "Office", true, now - 35_000, { firewall: { ack_wait_ms: 20 } }),
    edge(edgeT, EDGE_CABIN, "Cabin", false, now - 3 * HOUR - 12 * MIN, { unifi: {}, firewall: { ack_wait_ms: 20 } }),
  ];

  const temporary_allows = { ...profileT.temporary_allows, self_service: true };
  const profiles = [
    profile(profileT, { id: "default", colour: "teal", temporary_allows: { ...temporary_allows, ips: true }, name: "Default", block: ["block-common"], allow: ["allow-common"], trial_bundles: [SOCIAL_TRIAL], forward_zones: ["localdomain"] }),
    profile(profileT, {
      id: "kids",
      name: "Kids",
      colour: "orange",
      block: ["block-common", KIDS_BUNDLE],
      allow: ["allow-common"],
      trial_bundles: [],
      temporary_allows,
    }),
    profile(profileT, { id: "guests", name: "Guests", colour: "indigo", block: ["block-common"], allow: [], trial_bundles: [], query_log: "blocked_and_problems" }),
  ];

  const [alphaMountain] = presetFeeds("alphamountain-threat-1000");
  const inBlock = [
    ...presetFeeds("hagezi"),
    ...presetFeeds("oisd-big"),
    ...presetFeeds("emerging-threats-open"),
    // A provider with one fixed file gives its feed its own id and name.
    { ...required(alphaMountain, "alphaMountain's feed"), id: "alphamountain", name: presetProvider("alphamountain-threat-1000").name },
  ];
  const feeds = [
    ...items<FeedDef>("/feeds").map(withDefaults),
    { ...manual(feedT, "manual-ignore", "Manual ignore"), system: true },
    ...inBlock,
    // Its rewrite of a search site is wanted.
    downloaded("hagezi", "adblock/light.txt", { name: "HaGeZi Light", category: "privacy", rule_policy: { redirects: "keep", client_rules: "drop", browser_changes: "keep" } }),
    // An update of this one waits for a day, so that a person can look at it.
    downloaded("hagezi", "adblock/pro.txt", { name: "HaGeZi Pro", category: "privacy", update_gates: { ...providerGates, confirm_after: "1d" } }),
    // Two files the provider's pattern began to match: new feeds, on and in no bundle yet.
    downloaded("hagezi", "adblock/fake.txt", { category: "security" }),
    downloaded("hagezi", "adblock/popupads.txt"),
    downloaded(MISP_EVENTS, "Phishing campaign 2026-12", { category: "security", format: "plain" }),
    // From the provider that is checked when an SQS message arrives (demo/lists.ts).
    downloaded(PARTNER_THREATS, "response", { name: "Partner threat list", category: "security" }, PARTNER_THREATS),
    manual(feedT, KIDS_VIDEO, "Video sites"),
    manual(feedT, KIDS_SOCIAL, "Social networks"),
  ];

  const bundleOf = (def: BundleDef, builtAgo: number): DemoBundle => {
    return { def, head: hex(`bundle:${def.id}:1`), builtAt: now - builtAgo, built: {}, runs: {} };
  };
  const blockT = bundleDefs.find((b) => b.id === "block-common") ?? bundleDefs[0];
  const bundles = [
    ...bundleDefs.map((b) =>
      bundleOf(b.id === "block-common" ? { ...b, feeds: [{ feed: "manual-block" }, { feed: "picket--block" }, { feed: "hagezi-adblock-light" }, { feed: "hagezi-adblock-pro" }, { feed: PARTNER_THREATS }, ...inBlock.map((f) => ({ feed: f.id ?? "" }))] } : b, 5 * HOUR),
    ),
    bundleOf({ id: "ignore-common", name: "Common ignores", purpose: "ignore", system: true, feeds: [{ feed: "manual-ignore" }], picket: ["manual-ignore"] }, 26 * HOUR),
    bundleOf({ ...blockT, picket: undefined, id: KIDS_BUNDLE, name: "Kids: video and social", ignore: { bundle: null }, system: false, feeds: [{ feed: KIDS_VIDEO }, { feed: KIDS_SOCIAL }] }, 26 * HOUR),
    bundleOf({ ...blockT, picket: undefined, id: SOCIAL_TRIAL, name: "Social networks (trial)", system: false, feeds: [{ feed: KIDS_SOCIAL }] }, 30 * HOUR),
  ];

  const devices: SeenDevice[] = [
    { key: TABLET, mac: "02:00:00:00:00:18", macs: ["02:00:00:00:00:18"], addresses: ["192.0.2.24"], dhcp_name: "family-tablet", edge: EDGE_HOME, last_seen: iso(now - 4 * MIN), queries: 0, blocked: 0 },
    { key: KIDS, mac: "02:00:00:00:00:17", macs: ["02:00:00:00:00:17"], addresses: ["192.0.2.23"], dhcp_name: "kids-console", edge: EDGE_HOME, last_seen: iso(now - 50 * MIN), queries: 0, blocked: 0 },
    { key: "02:00:00:00:00:1b", mac: "02:00:00:00:00:1b", macs: ["02:00:00:00:00:1b"], addresses: ["192.0.2.27"], dhcp_name: "living-room-tv", edge: EDGE_HOME, last_seen: iso(now - 2 * MIN), queries: 0, blocked: 0 },
    { key: "02:00:00:00:00:4d", mac: "02:00:00:00:00:4d", macs: ["02:00:00:00:00:4d"], addresses: ["192.0.2.77", "192.0.2.78"], edge: EDGE_HOME, last_seen: iso(now - 11 * MIN), queries: 0, blocked: 0 },
    { key: "10.20.0.5", mac: null, macs: [], addresses: ["10.20.0.5"], edge: EDGE_OFFICE, last_seen: iso(now - 26 * MIN), queries: 0, blocked: 0 },
    { key: "10.20.0.31", mac: null, macs: ["02:00:00:00:00:3c"], addresses: ["10.20.0.31"], edge: EDGE_OFFICE, last_seen: iso(now - 90_000), queries: 0, blocked: 0 },
    { key: "198.51.100.23", mac: null, macs: [], addresses: ["198.51.100.23"], edge: EDGE_HOME, last_seen: iso(now - 6 * HOUR), queries: 0, blocked: 0 },
    { key: mac(51), mac: mac(51), macs: [mac(51)], addresses: ["192.168.7.12"], edge: EDGE_CABIN, last_seen: iso(now - 3 * HOUR - 20 * MIN), queries: 0, blocked: 0 },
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
    const offline = dev.edge === EDGE_CABIN;
    const ts = now - Math.floor((offline ? 3 * HOUR + 20 * MIN : 0) + rand() ** 1.6 * 26 * HOUR) - i * 137;
    const prof = profileOf[dev.key] ?? "default";
    const sample = decided(sampleQuery(rand, prof === "kids"), dev, ts, present);
    const record = logQuery(rand, dev, i, ts, sample.refusal ? null : prof, sample, false);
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
    const listed = listedQueries(rand, dev, n, lastSeen, profiles.find((p) => p.id === gets), "adoption" in d, present);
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
      last_seen: iso(now - agoMs),
      count: 1,
      state: "open",
      resolved_by_hand: false,
      ...a,
    }) as Alert;
  const alerts = [
    alert({ kind: "edge_offline", severity: "warning", title: "Edge Cabin is offline", edge: EDGE_CABIN, details: { edge: EDGE_CABIN, last_seen: iso(now - 3 * HOUR - 12 * MIN) } }, 3 * HOUR + 7 * MIN),
    alert({ kind: "feed_held", severity: "warning", title: "Feed HaGeZi Pro: a run was held by an update gate", feed: "hagezi-adblock-pro", details: { run: 12, status: "held", gate: "change_ratio", reason: HELD_REASON } }, 2 * HOUR + 42 * MIN),
    alert({ kind: "category_blocked", severity: "warning", title: "Living room TV was blocked from malware-hub.example by a feed its profile alerts on", edge: EDGE_HOME, count: 4 }, 40 * MIN),
    ...["adblock/fake.txt", "adblock/popupads.txt"].map((file) =>
      alert({ kind: "feed_added", severity: "info", title: `New feed ${file}: review it for bundles`, feed_provider: "hagezi", feed: providerFeedId("hagezi", file), details: { provider: "hagezi", file } }, 9 * HOUR)),
    // Files past the installation's cap of feeds for each provider got no feed.
    alert(
      {
        kind: "feed_added",
        severity: "info",
        title: "Feed provider Emerging Threats Open: files not added past its feed cap",
        feed_provider: "emerging-threats",
        dedupe_key: "feed_added:provider:emerging-threats",
        details: { skipped: [...PAST_CAP], count: PAST_CAP.length },
      },
      9 * HOUR,
    ),
  ];

  const config = Object.fromEntries(edges.map((e) => [e.def.id ?? "", hex("config:1")]));

  const state: DemoState = { startedAt: now, fixtures, unifi, edges, profiles, bundles, feeds, ended: {}, deleted: new Set(), manualRuns: new Map(), providerRuns: new Map(), providerTotals: new Map(), devices, logs, traffic, alerts, waitingJobs: [], config, configSeq: 1 };
  attachLogWatcher(state);
  const { rules } = initInvestigate(state, now);
  const held = required(alerts.find((a) => a.kind === "feed_held"), "held update's alert");
  (held.details as { pending_update?: unknown }).pending_update = feedStatus(state, required(feeds.find((f) => f.id === held.feed), "held feed"), now).status.pending_update;
  // The first manual runs must predate both the kids’ bundle and the trial build.
  for (const id of [KIDS_VIDEO, KIDS_SOCIAL]) {
    recordManualRun(state, id, now - 36 * HOUR, { dns: rules.filter((r) => r.feed === id).length });
  }
  recordManualRun(state, "manual-ignore", now - 36 * HOUR, { dns: 1, ip: 1 });
  for (const b of bundles) {
    b.built = bundleEntries(state, b);
    b.runs = feedRuns(state, b);
  }
  return state;
}
