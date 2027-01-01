import FEED_PRESETS from "../../apps/picket-core/data/feed-presets.json" with { type: "json" };
import { COMMUNITY_IDS, EDGE_HOME, EDGE_OFFICE, EXAMPLE_THREATS, KIDS_BUNDLE, KIDS_SOCIAL, LOCAL_IDS, MISP_EVENTS, OFFICE_LIST, PARTNER_THREATS, providerFeedId } from "../demo/ids";
import { groupSettings, dnsGroups } from "./dns-groups";
import type { FeedModes } from "./feed-policy";
import { escapeControl } from "../src/lib/text";
import { required } from "../demo/required";
import { QUAD9_ID, SQS_QUEUES } from "../demo/connections";
import { defaultSafety, sampleOverlaps, usesReference, type SafetySettings, type Overlap } from "./safety";
import { acceptsFeed, appendSource, ruleValue, sourceRows, writeSource, parseList, type ImportedRule } from "./feed-files";
import { groupServers, layerFor } from "./layers";
import { isProfileId, slugFromName } from "../src/lib/ids";
import { fillCatalog, fillState, truncateTimings } from "../demo/full";
import { EXAMPLE, OFFICE, REPUTATION } from "../demo/plugin-ids";
import { demoPlugins, PLUGIN_NAMES } from "../demo/plugins";
import { lookupsOf as sampleLookups } from "../demo/trace";
import type { DataSet } from "./data-set";
import { FieldError } from "./setting-focus";
import schema from "../src/api/openapi.json";
import fixtures from "virtual:review-data";
import { uniFi, mac, gatewayOf, ids as networkIds } from "../demo/unifi";
import { creation, demoId, entry, initialCatalog, isPluginSource, providerModuleFor, specs, trustStore, type Area, type Entry } from "./catalog";
import { names, parseDiagSourceId, queryTime, severityRank, windowTime, type DiagSourceRef } from "./routes";
export {
  age,
  countLabel,
  fmt,
  lowerLabel,
  memory,
  names,
  pages,
  severityRank,
  type Go,
  type LinkProps,
  type List,
  type Page,
  type SelectTab,
} from "./routes";
import { ANSWERED_BY, TABLET, VIDEO_ALLOW, areaOfKind, bundleEntries, feedRuns, feedTotals, includesDns, queryLogged, recordManualRun, recordProviderImport, seed, LISTED, RELEASE, RUNNING, signaturesOf, hex, startBuild, type DemoBundle } from "../demo/seed";
import { demoRetentionH } from "../demo/system";
import { trialStarted, wouldBlocks } from "../demo/protect";
import { initInvestigate, recordId, trimStoreToCap } from "../demo/investigate";
import { intents } from "../demo/intents";
import { excludeFile, globMatches, PARTNER_FAILURES, resolveReviewed } from "../demo/lists";
import { handle } from "../demo/api";
import {
  CORE_STATUS_SERIES,
  EDGE_PERFORMANCE_SERIES,
  metricsRangeParams,
} from "../src/features/status/metrics";
import type { QueueRow } from "../src/features/status/queues";
import type {
  AlertKindView,
  LookupProviderDef,
  EdgeDef,
  ResolvedView,
  AlertDetail,
  BundleStatus,
  FeedStatus,
  LogDetail,
  LogRecord,
  ProfileDef,
  PicketRule,
  SaveResult,
} from "../src/api/types";
import type {
  AsyncWaterfall,
  Chart,
  DiagPage,
  DiagRecord,
  EdgeDiagGap,
  EdgeDiagPage,
  EvidenceView,
  Explanation,
  IgnorePreview,
  FeedDef,
  FeedFormat,
  FeedProviderDef,
  FeedDefPage,
  BundleDefPage,
  ClientView,
  DeviceView,
  IdentityInfo,
  NetworkView,
  StatusView,
  PolicyRow,
  ProviderCheckView,
  CheckView,
} from "../src/api/schema";
import { assignmentReason } from "../src/features/unifi/reasons";

// Demo query IDs contain timestamps. Reuse the seed time when reopening a query link.
const hash = window.location.hash;
const sample = Number(new URLSearchParams(hash.split("?")[1]).get("sample"));
const clock = Math.floor(Date.now() / 1000) * 1000;
const now = sample && Number.isSafeInteger(sample) && sample <= clock && sample >= clock - 72 * 3600000 ? sample : clock;
export const sampleTime = now;
export const MAX_ALLOW_HOURS = 72;
export type Log = LogRecord & { answer?: Pick<NonNullable<LogDetail["answer"]>, "blocked" | "errors">; returnedRecords?: string[]; async_waterfall?: AsyncWaterfall; traceTruncated?: boolean; trials?: ReturnType<typeof wouldBlocks> };
// Keep the shared demo's Quad9 references aligned with the standalone fixture across reloads.
export const lookupId = (id: string) => (id === "q9" ? QUAD9_ID : id);
export const lookupsOf = (log: Log) => sampleLookups(log).map((l) => ({ ...l, provider: lookupId(l.provider) }));
export type Station = (ClientView | DeviceView) & { id: string; mac: string; name: string };
type ProfileSettings = ProfileDef & { dns_name?: string };
export type Profile = ProfileSettings & { id: string; name: string };
export const isDnsLabel = (label: string) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label);
export function coreHosts(names: readonly string[] | undefined, zones: readonly string[]): [string, ...string[]] {
  const [first, ...rest] = (names ?? []).filter(Boolean);
  return first ? [first, ...rest] : [`picket.${zones[0] ?? "home.arpa"}`];
}
export type Net = NetworkView & { id: string; name: string };
export const defaultGrace = 120;
const services = schema.components.schemas.Settings.properties;
export const corePortDefaults = {
  web: services.web.default.port,
  downloads: services.downloads.default.port,
  edge_api: services.edge_api.default.port,
  metrics: services.metrics.default.port,
};
export const publishesIds = (purpose: string) => ["block", "allow", "ids"].includes(purpose);
export const purpose = (p: string) => ({ allow: "Allow", block: "Block" })[p] || names[p] || p;
export const reason = (r: string) =>
  ({
    group_conflict: "Profile conflict",
    tag_conflict: "Tag conflict",
    device_untagged: "No profile",
    network_unassigned: "No network default",
    default_none: "No default profile",
    pending_adoption: "Pending adoption",
  })[r] || assignmentReason(r);
export const online = (s: Station) => ("adoption" in s ? s.connected : (s as ClientView).active);
export function location(s: Station) {
  if (s.uplink?.essid) return "Wi-Fi";
  if (s.uplink?.switch_mac) return "Wired";
  return "Gateway";
}
// Neither an explicit refusal nor an unmanaged network is a configuration fault.
export const isPolicyRefusal = (refusal?: string | null) => refusal === "network_unassigned" || refusal === "default_none";
export const policy = (s: Station) => s.effective[0]?.ordinary;
export const mainBinding = (n: Net) => n.bindings.find((b) => !b.additional && b.state === "active");
export const asClient = (s: Station) => s as ClientView;
export const servedForClients = (l: Log, gateway: Station) => l.edge === gateway.edge && l.device !== gateway.mac;
export const trialLimit = 64;
export const profileBundles = (p: Profile) => [...(p.block ?? []), ...(p.allow ?? []), ...(p.trial_bundles ?? [])];
export type TimeSpan = { from: number; to: number; hours?: number };
export const preset = (hours: number, to = now): TimeSpan => ({ from: to - hours * 3600000, to, hours });
export const shortestRange = 60_000;
export function rangeLabel({ hours }: TimeSpan) {
  if (hours === 1) return "Last hour";
  if (hours) return `Last ${hours} hours`;
  return "Custom";
}
export const tickTime = (range: TimeSpan) => (range.to - range.from < 3600000 ? queryTime : windowTime);
export function assignmentAtQuery(log: Pick<Log, "refusal" | "selected">) {
  const choice = log.refusal ?? log.selected;
  if (!choice) return "Not recorded";
  if (choice === "network_profile") return "Network default";
  if (choice === "group_profile") return "UniFi client group";
  if (choice === "device_tag") return "Device tag";
  return escapeControl(reason(choice));
}
export const recent = (logs: Log[], { from, to }: TimeSpan) =>
  logs.filter((l) => {
    const time = Date.parse(l.ts);
    return time >= from && time < to;
  });
export function buckets(logs: { ts: string; decision: string }[], { from, to }: TimeSpan, count: number) {
  const span = to - from;
  const rows = Array.from({ length: count }, (_, i) => ({
    time: from + (i * span) / count,
    end: from + ((i + 1) * span) / count,
    total: 0,
    blocked: 0,
    refused: 0,
    failed: 0,
    rewritten: 0,
  }));
  for (const l of logs) {
    const bucket = rows[Math.min(count - 1, Math.floor(((Date.parse(l.ts) - from) * count) / span))];
    if (!bucket) continue;
    bucket.total++;
    if (l.decision === "block") bucket.blocked++;
    if (l.decision === "refused") bucket.refused++;
    if (l.decision === "servfail") bucket.failed++;
    if (l.decision === "rewrite") bucket.rewritten++;
  }
  return rows;
}

// The real Guard report is local to UniFi OS. These sample reports are independent
// of controller access. An absent report never means the package is missing.
export type GuardReport =
  | {
      status: "Enforcing" | "Repaired" | "Failed";
      mode: string;
      version: string;
      checkedAt: number;
      repairs: number;
      summary?: string;
      repairedIssues?: string[];
      failures?: string[];
    }
  | { status: "Not installed" | "Unknown" };
const guardReports: Record<string, GuardReport> = {
  [EDGE_HOME]: { status: "Enforcing", mode: "enforce", version: RELEASE, checkedAt: now - 60_000, repairs: 0 },
  [EDGE_OFFICE]: { status: "Not installed" },
};
function guardReport(edge: string, online: boolean): GuardReport {
  return (online && guardReports[edge]) || { status: "Unknown" };
}

// Use the layer underneath a saved override, including when the draft resets it.
function settingsView<T>(view: ResolvedView) {
  return {
    stored: view.stored as T,
    inherited: view.inherited as T,
    source(path: string) {
      const field = view.provenance[path];
      if ((field?.inherited_from ?? field?.source) !== "preset") return "Picket default";
      const preset = view.chain.find((layer) => layer.layer === "preset");
      const name = preset?.title || field?.preset || preset?.id;
      return name ? "Preset · " + name : "Preset";
    },
  };
}

function sourceTotals(source: ImportedRule[]) {
  const ip = source.filter((r) => r.recordKind === "ip").length;
  const browser = source.filter((r) => r.recordKind === "browser").length;
  const only = source.filter((r) => r.recordKind === "source").length;
  return { dns: source.length - ip - browser - only, ip, browser };
}

function trimTrailingHyphens(value: string) {
  let end = value.length;
  while (end > 0 && value[end - 1] === "-") end--;
  return value.slice(0, end);
}

function hageziFormatForPath(path: string): FeedFormat {
  if (path.startsWith("hosts/")) return "hosts";
  if (path.startsWith("wildcard/")) return "plain";
  return "adblock";
}

/** A connected gateway was heard from moments ago, whenever the page is read. */
const heardFrom = (online: boolean, lastSeen: number, at: number) => (online ? at - 15_000 : lastSeen);

function sampleEdgeVersion(id: string, lastSeen: number) {
  return lastSeen ? (RUNNING[id] ?? RELEASE) : undefined;
}

type SeedState = ReturnType<typeof seed>;
type Investigation = ReturnType<typeof initInvestigate>;
type DemoCatalog = ReturnType<typeof initialCatalog>;
type ApiCall = (path: string, method?: string, body?: unknown, params?: URLSearchParams) => unknown;

/** Why an edge took no new configuration (edge/bundles). */
export const ACTIVATION_FAILED = "removing the firewall rules first: iptables-restore: Resource temporarily unavailable (os error 11)";
/** The grant that a gateway refused. */
const REFUSED_GRANT = "g-" + hex("grant:refused", 12);
const REJECTED_BLOB = hex("hagezi-adblock-fake-12");
const DEMO_REJECTION = {
  run: 12,
  status: "rejected",
  gate: "parse_errors",
  reason: "300 of 10000 rule lines can't be read (3.00 % > 1.00 %)",
} as const;
const DEMO_REJECTED_PARSE = {
  rule_lines: 10000,
  errors: 300,
  error_samples: [
    { line_no: 43, reason: "BadName", text: "||-ads-.example^" },
    { line_no: 78, reason: "BadAddress", text: "192.0.2.999/32" },
  ],
};

const SEED_EXTRA_RULES: Record<string, string[]> = {
  "lookup-exclude": ["accounts.example.net", "billing.example.org", "private.example.com"],
  [KIDS_SOCIAL]: ["messages.example.social"],
  "manual-warn": ["connectivitycheck.gstatic.com", "time.apple.com", "ocsp.digicert.com"],
  // The answered alert predates this feed entry.
  "hagezi-adblock-tif": ["connectivitycheck.gstatic.com", "telemetry.badcdn.example"],
  "hagezi-adblock-light": ["time.apple.com", "ocsp.digicert.com"],
  "hagezi-adblock-fake": ["time.apple.com"],
};

function createDemoIdsFixtures() {
  const ids = {
    id: LOCAL_IDS,
    rules: parseList([
      'alert dns any any -> any any (dns.query; content:"malware.example"; endswith; sid:10001;)',
      String.raw`alert dns any any -> any any (dns.query; pcre:"/^tracker[0-9]+\.example$/"; sid:10002;)`,
      'alert ip any any -> 192.0.2.0/24 any (sid:10003;)',
      'alert http any any -> any any (http.uri; content:"/sample"; sid:10004;)',
    ].join("\n"), "suricata"),
  };
  const community = {
    id: COMMUNITY_IDS,
    provider: COMMUNITY_IDS,
    rules: parseList([
      'alert dns any any -> any any (dns.query; content:"bot.example"; endswith; sid:20001;)',
      'alert ip any any -> 198.51.100.0/24 any (sid:20002;)',
      'alert http any any -> any any (http.uri; content:"/sample-path"; sid:20003;)',
    ].join("\n"), "suricata"),
  };
  return { ids, community };
}

function prepareSeedState(
  sample: typeof fixtures,
  ids: ReturnType<typeof createDemoIdsFixtures>["ids"],
  community: ReturnType<typeof createDemoIdsFixtures>["community"],
) {
  (sample["/feeds"] as FeedDefPage).items.push({
    id: ids.id,
    name: "Local IDS rules",
    category: "security",
    format: "suricata",
    enabled: true,
    provider: null,
  }, {
    id: community.id,
    name: "Community IDS rules",
    category: "security",
    format: "suricata",
    enabled: true,
    provider: community.provider,
    file: "response",
  });
  required((sample["/bundles"] as BundleDefPage).items.find((b) => b.id === "ids-common"), "IDS bundle").feeds = [
    { feed: ids.id }, { feed: community.id },
  ];
  // Captured test listeners use temporary ports. Start this preview on Core defaults.
  const listeners = (sample["/settings"] as import("../src/api/schema").SettingsView).settings;
  if (listeners.web) listeners.web.port = corePortDefaults.web;
  if (listeners.downloads) listeners.downloads.port = corePortDefaults.downloads;
  if (listeners.edge_api) listeners.edge_api.port = corePortDefaults.edge_api;
  const state = seed(sample, now);
  const aggregate = required(state.feeds.find((f) => f.id === "hagezi-adblock-light"), "aggregate feed");
  aggregate.modes = { ...aggregate.modes, dns: { mode: "aggregate", expire_after: "7d" } };
  // The shared simulator seeds DNS counts only. Seed the demo's Suricata and browser baselines
  // in DemoState so feed status, history, and bundle builds share one source of truth.
  const communityTotals = sourceTotals(community.rules);
  state.providerTotals.set(community.id, communityTotals);
  state.providerTotals.set(PARTNER_THREATS, { dns: 3_120, ip: 0, browser: 120 });
  // Its browser rules are wanted for the browser lists.
  const partner = required(state.feeds.find((f) => f.id === PARTNER_THREATS), "partner feed");
  partner.modes = { ...partner.modes, browser: { mode: "replace" } };
  // The Block bundle also uses the extracted records.
  const common = required(state.bundles.find((b) => b.def.id === "block-common"), "block bundle");
  common.def.feeds ??= [];
  common.def.feeds.push({ feed: ids.id, rule_types: ["dns", "ip"] });
  // The proposed policy covers both names and addresses with the same switch.
  for (const p of state.profiles) {
    if (p.temporary_allows?.self_service) p.temporary_allows.ips = true;
  }
  return state;
}

function seedSecurityEvidenceAndThreats(state: SeedState, investigation: Investigation) {
  const security = state.alerts.find((a) => a.kind === "category_blocked" && a.state === "open" &&
    (a.details as { name?: string } | null)?.name === "c2.malware-hub.example");
  const replies = new Map<string, string[]>();
  if (security) {
    // Show a capped alert while keeping all six occurrences in History.
    const store = investigation.evidence.get(security.id);
    if (store) trimStoreToCap(store, 4);
    const copy = store?.rows.find(({ record }) =>
      record.id === (security.details as { record?: string }).record);
    if (copy) {
      replies.set(copy.record.id, ["c2.malware-hub.example. 60 IN A 0.0.0.0"]);
      Object.assign(copy.record, {
        response: "EjSBgAABAAEAAAAAAmMyC21hbHdhcmUtaHViB2V4YW1wbGUAAAEAAcAMAAEAAQAAADwABAAAAAA=",
      });
    }
  }
  // Keep the original query, rule and evidence for matching and export. Only
  // defang domains identified by security feeds or security lookup alerts.
  const threats = new Set<string>();
  for (const alert of state.alerts) {
    if (alert.type !== "security" || !["category_blocked", "category_answered"].includes(alert.kind)) continue;
    const details = alert.details as { name?: string; qname?: string; domain?: string } | null;
    for (const name of [details?.name ?? details?.qname, details?.domain]) {
      if (name?.includes(".")) threats.add(name.toLowerCase());
    }
  }
  return { replies, threats };
}

function seedSampleRules(
  state: SeedState,
  investigation: Investigation,
  ids: ReturnType<typeof createDemoIdsFixtures>["ids"],
  community: ReturnType<typeof createDemoIdsFixtures>["community"],
) {
  for (const source of [ids, community]) {
    source.rules.forEach((rule, i) => investigation.rules.push({ ...rule, feed: source.id, line: i + 1 }));
  }
  recordManualRun(state, ids.id, now - 86400000, sourceTotals(ids.rules));
  for (const [feed, names] of Object.entries(SEED_EXTRA_RULES)) {
    let line = investigation.rules.filter((r) => r.feed === feed).length;
    for (const name of names) investigation.rules.push({ feed, text: "||" + name + "^", line: ++line, name, does: "block" });
  }
  // Rules of kinds the shared simulator doesn't seed.
  for (const { feed, rules } of [
    {
      feed: "hagezi-adblock-tif",
      rules: [
        String.raw`/^beacon[0-9]+\.example\.org$/`,
        String.raw`/^track-[a-z]+\.example\.net$/`,
        ...Array.from({ length: 51 }, (_, i) => String.raw`/^ad${i + 1}-[a-z]+\.example\.com$/`),
      ],
    },
    { feed: "hagezi-adblock-light", rules: ["||search.example.net^$dnsrewrite=NOERROR;CNAME;safe.example.net"] },
  ]) {
    const parsed = parseList(rules.join("\n"), "adblock");
    parsed.forEach((rule, i) => investigation.rules.push({ ...rule, feed, line: 2100 + i }));
  }
  // Sample entry timestamps belong to the seeded rules. Never infer them from the latest feed update.
  const seen = new WeakMap<object, string>();
  for (const r of investigation.rules) {
    const hours = r.name === "telemetry.badcdn.example" ? 1 : 72 + r.line % 360;
    seen.set(r, new Date(now - hours * 3600000).toISOString());
  }
  return seen;
}

function seedGuardAlerts(state: SeedState, investigation: Investigation) {
  for (const { def, online, lastSeen } of state.edges) {
    if (!def.id || guardReport(def.id, online).status !== "Not installed") continue;
    const id = Math.max(0, ...state.alerts.map((a) => a.id)) + 1;
    const at = new Date(lastSeen).toISOString();
    state.alerts.push({
      id,
      kind: "guard_missing",
      edge: def.id,
      dedupe_key: "guard_missing:" + def.id,
      title: "Picket Guard is not installed on " + (def.name ?? def.id),
      type: "operational",
      area: "health",
      severity: "warning",
      first_seen: at,
      last_seen: at,
      count: 1,
      state: "open",
      resolved_by_hand: false,
      details: { edge: def.id, state: "not_installed" },
    });
    investigation.history.set(id, [{ at, change: "raised", detail: null }]);
  }
}

function makeRedirectAlert(
  id: number,
  network: string,
  name: string,
  ago: number,
  gap: boolean,
): { detected: string; restored: string; alert: SeedState["alerts"][number] } {
  const start = now - ago * 60000;
  const detected = new Date(start).toISOString();
  const restored = new Date(start + (gap ? 75000 : 12000)).toISOString();
  const rule = `PicketEdge:DNS:${name}:IPv4`;
  const kind = gap ? "dns_redirect_exposure" : "dns_redirect_repaired";
  const steps = [
    gap
      ? `Detected missing ${rule} redirect without verified uninterrupted gateway DNS firewall coverage on Home gateway.`
      : `Detected missing ${rule} redirect while gateway DNS firewall blocked direct DNS.`,
    "Recreated IPV4 DNAT redirect rule and verified controller read-back and helper TCP/UDP coverage.",
  ];
  if (gap) steps.push(`Review UniFi traffic logs between ${detected} and ${restored} before resolving this alert.`);
  return {
    detected,
    restored,
    alert: {
      id,
      kind,
      dedupe_key: `${kind}:${EDGE_HOME}:${network}:ipv4:${detected}`,
      edge: EDGE_HOME,
      title: gap ? "Home gateway · DNS protection interrupted (IPV4)" : "Home gateway · IPV4 DNS redirect restored",
      type: gap ? "security" : "operational",
      area: "health",
      severity: gap ? "warning" : "info",
      // Core hears of it with the repair.
      first_seen: restored,
      last_seen: restored,
      count: 1,
      state: gap ? "open" : "resolved",
      resolved_by_hand: false,
      details: {
        edge: EDGE_HOME,
        network,
        family: "ipv4",
        rule,
        detected_at: detected,
        verified_at: restored,
        uninterrupted_protection: !gap,
        steps,
        ...(gap ? { unprotected_from: detected, protected_at: restored } : {}),
      },
    },
  };
}

function seedRedirectAlerts(state: SeedState, investigation: Investigation) {
  // Guest traffic stayed protected by the firewall. Home lost both defences and requires review.
  for (const [network, name, ago, gap] of [
    [networkIds.guests, "Guest Wi-Fi", 18, false],
    [networkIds.main, "Home", 45, true],
  ] as const) {
    const id = Math.max(...state.alerts.map((a) => a.id)) + 1;
    const { restored, alert } = makeRedirectAlert(id, network, name, ago, gap);
    state.alerts.push(alert);
    const history: { at: string; change: "raised" | "reopened" | "reopened_by_hand" | "resolved"; detail: unknown }[] = [
      { at: restored, change: "raised", detail: alert.details },
    ];
    if (!gap) history.push({ at: restored, change: "resolved", detail: { verified_at: restored, uninterrupted_protection: true } });
    investigation.history.set(id, history);
  }
}

function buildSeededQueries(state: SeedState, replies: Map<string, string[]>) {
  // The normal demo seeds about one day. Fill older gaps with the same
  // generator at earlier times, retaining original query IDs and evidence.
  const day = 86400000;
  const existing = new Set(state.logs.map((l) => l.id));
  const earlier = [1, 2].flatMap((i) =>
    seed(structuredClone(fixtures), now - i * day, now).logs.filter((l) => {
      const t = Date.parse(l.ts);
      // The tablet's temporary allow is of today.
      if ((l.reason as { kind?: string } | null)?.kind === "temp_allow") return false;
      return !existing.has(l.id) && t < now - i * day && t >= now - (i + 1) * day;
    }),
  );
  // Give the existing Kids CNAME rewrite its own recorded decisions.
  const source = required(state.logs.find((l) => l.profile === "kids" && !l.refusal && l.device), "Kids query");
  const rewrites: Log[] = [19, 72, 245, 605, 990].map((minutes, i) => ({
    ...source, id: recordId(now - minutes * 60000, source.edge, 30000 + i), seq: 30000 + i, ts: new Date(now - minutes * 60000).toISOString(),
    qname: "search.example.com", qtype: "A", decision: "rewrite", rcode: "NOERROR",
    reason: { step: 3, bundle: KIDS_BUNDLE, key: "search.example.com", kind: "rich", stage: "query", block_id: null },
    answers: ["203.0.113.10"], cname: ["safe.search.example.com"], targets: [],
    // The edge asks for the name that the rule gives instead.
    upstream: { ...ANSWERED_BY, cached: false, group: "cloudflare", ms: 18, stale: false }, us: { filter: 20, total: 18_065 },
  }));
  // A name that no list has, but that a filtering upstream blocks.
  const blocked: Log = {
    ...source, id: recordId(now - 31 * 60000, source.edge, 30100), seq: 30100, ts: new Date(now - 31 * 60000).toISOString(),
    qname: "login.phishing-kit.example", qtype: "A", decision: "allow", rcode: "NOERROR", reason: null,
    answers: ["0.0.0.0"], cname: [], targets: [], answer: { blocked: true, errors: [{ code: 16, name: "Censored", text: "" }] },
    upstream: { group: "cloudflare-security", upstream: "cloudflare-security--dot-v4a", ip: "1.1.1.2", tls_host: "security.cloudflare-dns.com", operator: "cloudflare", cached: false, ms: 18, stale: false },
    us: { filter: 20, total: 18_065 },
  };
  const queries: (Log & { name: string })[] = [...state.logs, ...earlier, ...rewrites, blocked]
    .sort((a, b) => b.ts.localeCompare(a.ts))
    .map((l) => ({ ...l, name: l.qname, returnedRecords: replies.get(l.id), trials: wouldBlocks(state, l) }));
  // Replay live Follow samples from the union of unfiltered 24h traffic, seeded investigation logs,
  // and rewrites (deduplicated by id), so Follow includes both alert fixtures and unadmitted profile traffic.
  const seenTraffic = new Set(state.traffic.map((l) => l.id));
  const replay: (Log & { name: string })[] = [
    ...state.traffic,
    ...state.logs.filter((l) => !seenTraffic.has(l.id)),
    ...rewrites,
  ]
    // What is asked now: of a gateway that is there and has a controller, and as it answers today.
    .filter((l) => l.edge === EDGE_HOME && !l.refusal && Date.parse(l.ts) >= now - day && !(l.device === TABLET && l.qname === VIDEO_ALLOW.name && l.decision === "block"))
    .sort((a, b) => b.ts.localeCompare(a.ts))
    .map((l) => ({ ...l, name: l.qname, returnedRecords: replies.get(l.id) }));
  // The offline seed only supplies inline checks. Pair one live lookup with
  // illustrative core timings from the shared lookup example in query-log.test.tsx.
  const example: Log | undefined = queries.find(
    (l) => l.decision === "allow" && lookupsOf(l).some((v) => v.source === "provider" && v.ms && v.ms > 1),
  );
  if (example) {
    example.async_waterfall = {
      truncated: false,
      spans: [
        {
          provider: lookupId("q9"),
          prior_failures: 0,
          outcome: "clean",
          shared: true,
          queued_us: 0,
          start_us: 24000,
          end_us: 89000,
        },
      ],
    };
  }
  // Two recent background failures account for the temporary pause on Core.
  const retryAt = now + 10 * 60000;
  const fallbackTargets = queries
    .filter((q) => q.decision === "allow" && q.profile === "default" && !lookupsOf(q).length && (!example || q.ts < example.ts))
    .slice(0, 2);
  for (const [i, log] of fallbackTargets.entries()) {
    log.async_waterfall = {
      truncated: false,
      spans: [{ provider: lookupId("q9"), prior_failures: 1 - i, outcome: "error", shared: false,
        queued_us: 0, start_us: 4000, end_us: 18000 }],
    };
  }
  return { queries, replay, retryAt };
}

function normalizeSeededCatalog(state: SeedState, catalog: DemoCatalog) {
  for (const provider of catalog.lookups) {
    const id = lookupId(provider.id);
    for (const alert of state.alerts) {
      const details = alert.details as { provider?: string } | null;
      if (details?.provider !== provider.id) continue;
      details.provider = id;
      alert.dedupe_key = alert.dedupe_key.replace(`:${provider.id}`, `:${id}`);
    }
    provider.id = id;
  }
  for (const profile of state.profiles) {
    for (const l of profile.lookup_providers ?? []) {
      if (l.provider) l.provider = lookupId(l.provider);
    }
    const alerts = profile.traffic_alerts;
    if (alerts?.lookup_providers) alerts.lookup_providers = alerts.lookup_providers.map(lookupId);
  }
  // Keep controller API key secrets separate from typed controller origin and certificate trust.
  for (const c of Object.values(state.unifi.controllers)) {
    const name = `${state.edges.find((e) => e.def.id === c.edge)?.def.name} UniFi API key`;
    c.api_key_secret = slugFromName(name);
    c.pin_sha256 = hex("demo-console-" + c.edge);
    catalog.secrets.push(
      entry(c.api_key_secret, name, {
        kind: "Generic credential",
        revision: hex("secret:" + c.api_key_secret, 16),
      }),
    );
  }
}

function seedOperationalAlerts(state: SeedState, investigation: Investigation) {
  const activationId = Math.max(...state.alerts.map((a) => a.id)) + 1;
  const failedAt = new Date(now - 3 * 3600000).toISOString();
  const activeAt = new Date(now - 3 * 3600000 + 120000).toISOString();
  state.alerts.push({
    id: activationId, kind: "edge_activation_failed", dedupe_key: `edge_activation_failed:${EDGE_HOME}:config:${hex("config:0")}`,
    title: "Edge Home gateway can't put its new configuration into service; the settings before it stay in use", edge: EDGE_HOME,
    type: "operational", area: "health", severity: "warning", state: "resolved", resolved_by_hand: false,
    first_seen: failedAt, last_seen: failedAt, count: 1,
    details: { edge: EDGE_HOME, target: { config: hex("config:0") }, part: null, stage: "firewall", reason: ACTIVATION_FAILED, dns_ends: null },
  });
  investigation.history.set(activationId, [
    { at: failedAt, change: "raised", detail: null },
    { at: activeAt, change: "resolved", detail: null },
  ]);
  // One incomplete comparison illustrates a coverage gap independently of positive findings.
  const skippedId = Math.max(...state.alerts.map((a) => a.id)) + 1;
  const skippedAt = new Date(now - 75 * 60000).toISOString();
  state.alerts.push({
    id: skippedId, kind: "safety_check_incomplete", type: "operational", area: "lists", severity: "warning",
    dedupe_key: "safety_check_incomplete:warn-common", bundle: "warn-common",
    title: "Safety check against Common warninglist could not run", state: "open", count: 1,
    first_seen: skippedAt, last_seen: skippedAt, resolved_by_hand: false,
    details: { reference: "warn-common", reason: "reference_too_large", over: "patterns", count: 200_001, limit: 200_000 },
  });
  investigation.history.set(skippedId, [{ at: skippedAt, change: "raised", detail: null }]);
  // UniFi confirmed deletion of this network. Only an owned redirect still needs cleanup.
  const cleanupId = skippedId + 1;
  const cleanupAt = new Date(now - 26 * 60000).toISOString();
  state.alerts.push({
    id: cleanupId, kind: "network_cleanup_failed", type: "operational", area: "health", severity: "warning",
    edge: EDGE_HOME, dedupe_key: `network_cleanup_failed:${EDGE_HOME}:${networkIds.guestLab}:ipv4`,
    title: "Home gateway couldn't remove an obsolete IPV4 DNS redirect", state: "open", count: 1,
    first_seen: cleanupAt, last_seen: cleanupAt, resolved_by_hand: false,
    details: {
      edge: EDGE_HOME, network: networkIds.guestLab, family: "ipv4", marker: hex("marker:0", 16), rule_id: "00000000-0000-4000-8000-000000000001",
      code: "forbidden", reason: "UniFi denied permission to remove the IPv4 redirect.",
      steps: [
        "Verify UniFi controller write permissions for Home gateway.",
        "Check IPV4 redirect cleanup on network Guest lab in UniFi Policy Table.",
      ],
    },
  });
  investigation.history.set(cleanupId, [{ at: cleanupAt, change: "raised", detail: null }]);
}

function buildProviderListings(api: ApiCall) {
  const providerPaths = (api("/feed-providers/hagezi/listing", "GET", undefined, new URLSearchParams({ q: "/" })) as { items: { file: string }[] }).items.map((r) => r.file);
  // Simulate Core's detection results for the offline listing. Unknown files have no inferred format.
  const samples = new Map<string, FeedFormat | undefined>([
    ["examples/community.rules", "suricata"],
    ["examples/domains.txt", undefined],
    ["examples/warninglist.json", "misp-warninglist"],
  ]);
  for (let i = 1; i <= 104; i++) samples.set("examples/region-" + String(i).padStart(2, "0") + ".txt", "adblock");
  const hagezi = new Map(samples);
  for (const path of providerPaths) {
    if (path.endsWith(".txt")) hagezi.set(path, hageziFormatForPath(path));
  }
  const etPaths = (api("/feed-providers/emerging-threats/listing", "GET", undefined, new URLSearchParams({ q: "/" })) as { items: { file: string }[] }).items.map((r) => r.file);
  const emergingThreats = new Map<string, FeedFormat | undefined>(
    etPaths.map((path) => [path, path.endsWith(".txt") ? "plain" : "suricata"]),
  );
  const mispPaths = (api(`/feed-providers/${MISP_EVENTS}/listing`, "GET") as { items: { file: string }[] }).items.map((r) => r.file);
  const misp = new Map<string, FeedFormat | undefined>(mispPaths.map((path) => [path, "plain"]));
  const oisdPaths = (api("/feed-providers/oisd-big/listing", "GET") as { items: { file: string }[] }).items.map((r) => r.file);
  const oisd = new Map<string, FeedFormat | undefined>(oisdPaths.map((path) => [path, path.endsWith(".txt") ? "adblock" : undefined]));
  return { samples, hagezi, emergingThreats, misp, oisd };
}

function resolveOverlapAlert(
  state: SeedState,
  investigation: Investigation,
  key: string,
  at: string,
) {
  const existing = state.alerts.find((a) => a.dedupe_key === key);
  if (!existing) return;
  if (existing.state === "open") investigation.history.get(existing.id)?.push({ at, change: "resolved", detail: null });
  existing.state = "resolved";
  existing.resolved_by_hand = false;
}

function raiseOverlapAlert(
  state: SeedState,
  investigation: Investigation,
  key: string,
  examples: Overlap[],
  at: string,
) {
  const existing = state.alerts.find((a) => a.dedupe_key === key);
  if (existing) {
    const reopened = existing.state === "resolved";
    existing.state = "open";
    existing.resolved_by_hand = false;
    existing.last_seen = at;
    existing.count++;
    investigation.history.get(existing.id)?.push({ at, change: reopened ? "reopened" : "repeated", detail: existing.details });
    return;
  }
  const r = examples[0];
  if (!r) return;
  const id = Math.max(...state.alerts.map((a) => a.id), 0) + 1;
  const target = state.bundles.find((b) => b.def.id === r.by_bundle)?.def;
  const warning = key.startsWith("safety_finding:");
  const source = warning
    ? state.feeds.find((f) => f.id === r.feed)?.name
    : state.bundles.find((b) => b.def.id === r.bundle)?.def.name;
  state.alerts.push({
    id,
    dedupe_key: key,
    kind: warning ? "safety_finding" : "allow_override",
    area: "lists",
    type: "operational",
    severity: "info",
    title: warning
      ? `Feed ${source} lists names warn bundle ${target?.name} warns about`
      : `Allow bundle ${target?.name} overrides blocks of bundle ${source}`,
    feed: warning ? r.feed : null,
    bundle: warning ? null : r.bundle,
    first_seen: at,
    last_seen: at,
    count: 1,
    state: "open",
    resolved_by_hand: false,
    details: { by_bundle: r.by_bundle, pair: warning ? r.feed : r.bundle, new: examples.length, sample: examples.slice(0, 5).map((e) => e.value), open_findings: examples.length },
  });
  investigation.history.set(id, [{ at, change: "raised", detail: null }]);
}

function profileReferences(p: ProfileDef, page: Area, id: string) {
  if (page === "groups") return p.upstream_group === id;
  if (page === "lookups") {
    return !!p.lookup_providers?.some((l) => l.provider === id) || !!p.traffic_alerts?.lookup_providers?.includes(id);
  }
  if (page === "zones") return !!p.forward_zones?.includes(id);
  return false;
}

function collectCatalogDependencies(catalog: DemoCatalog, page: Area, id: string) {
  const names: string[] = [];
  for (const [area, rows] of Object.entries(catalog)) {
    const fields = specs[area as Area].fields;
    for (const row of rows) {
      const refsPage = fields.some(
        (f) => f.ref === page && (!f.when || f.when(row.values)) && [row.values[f.key]].flat().includes(id),
      );
      if (refsPage) names.push(row.name);
    }
  }
  return names;
}

function validateCorePortCollisions(
  patch: Record<string, Record<string, unknown>>,
  current: import("../src/api/schema").Settings,
) {
  if (!patch.metrics && !patch.web && !patch.downloads && !patch.edge_api) return;
  const listening = new Set<number>();
  const metricsEnabled =
    patch.metrics?.enabled === undefined ? Boolean(current.metrics?.enabled) : patch.metrics.enabled === true;
  for (const key of ["web", "downloads", "edge_api", "metrics"] as const) {
    if (key === "metrics" && !metricsEnabled) continue;
    const changed = patch[key]?.port;
    const port = changed === undefined ? current[key]?.port : changed ?? corePortDefaults[key];
    if (typeof port !== "number") continue;
    if (listening.has(port)) throw new Error(`Core port ${port} is already in use by another service.`);
    listening.add(port);
  }
}

/** A gateway's lines have no area. */
type DiagLine = Omit<DiagRecord, "area" | "plugin"> & Partial<Pick<DiagRecord, "area" | "plugin">>;

function fetchDiagnosticPages(api: ApiCall, path: string, process: string, q: URLSearchParams, gaps: Set<EdgeDiagGap>, records: DiagLine[]) {
  for (;;) {
    const result = api(path, "GET", undefined, q) as DiagPage | EdgeDiagPage;
    if ("gaps" in result) {
      for (const g of result.gaps) gaps.add(g);
    } else if (result.gap) {
      gaps.add(result.gap);
    }
    for (const line of result.items) {
      records.push("target" in line ? line : { ...line, id: process + "/" + line.id, target: process });
    }
    if (!result.next_cursor) return;
    q.set("cursor", result.next_cursor);
  }
}

function appendImportedRules(
  investigation: Investigation,
  seen: WeakMap<object, string>,
  feed: string,
  previous: (ImportedRule & { line: number })[],
  entries: ImportedRule[],
  replace: boolean,
) {
  let line = replace ? 0 : previous.reduce((max, r) => Math.max(max, r.line), 0);
  const original = new Map(previous.map((r) => [r.text, seen.get(r)]));
  for (const rule of entries) {
    const entry = { ...rule, feed, line: ++line };
    seen.set(entry, original.get(rule.text) ?? new Date().toISOString());
    investigation.rules.push(entry);
  }
}

function recordImportTotals(params: {
  state: SeedState;
  feed: string;
  provider: string | null | undefined;
  previous: ImportedRule[];
  entries: ImportedRule[];
  replace: boolean;
  whole: boolean;
  at: number;
}) {
  const { state, feed, provider, previous, entries, replace, whole, at } = params;
  if (provider) {
    recordProviderImport(state, feed, at, sourceTotals(entries));
    return;
  }
  const key = (r: ImportedRule) => `${r.text}\0${r.recordKind ?? ""}`;
  const prevKeys = new Set(previous.map(key));
  const nextKeys = new Set(entries.map(key));
  const added = replace ? entries.filter((r) => !prevKeys.has(key(r))) : entries;
  const removed = sourceTotals(replace ? previous.filter((r) => !nextKeys.has(key(r))) : []);
  if (whole) {
    // Nothing of the old content stays, so the simulated records that have no rule to show go as well.
    const before = feedTotals(state, required(state.feeds.find((f) => f.id === feed), "feed"));
    const shown = sourceTotals(previous);
    for (const type of ["dns", "ip", "browser"] as const) removed[type] += Math.max(0, (before[type] ?? 0) - shown[type]);
  }
  recordManualRun(state, feed, at, sourceTotals(added), removed);
}

function updateManualFeedSource(params: {
  files: Map<string, string>;
  feed: string;
  format: FeedFormat;
  previous: ImportedRule[];
  entries: ImportedRule[];
  known: Set<string>;
  replace: boolean;
  source?: string;
}) {
  const { files, feed, format, previous, entries, known, replace, source } = params;
  const input = source ?? entries.map((r) => r.text + "\n").join("");
  if (replace || (!previous.length && !files.has(feed))) {
    files.set(feed, input);
    return;
  }
  const base = files.get(feed) ?? previous.map((r) => r.text + "\n").join("");
  const file = sourceRows(input, format);
  const added = file.rows.filter((row) => {
    if (row.comment) return true;
    const value = ruleValue(row.text, format);
    if (known.has(value)) return false;
    known.add(value);
    return true;
  });
  files.set(feed, appendSource(base, writeSource(added, format, { ...file, header: file.header.replace(/^\ufeff/, "") })));
}

function applyFeedStatusOverrides(
  f: FeedDef,
  status: FeedStatus,
  rejected: boolean,
  checks: ProviderCheckView[] | undefined,
  rejectedChecks: CheckView[],
  source: ImportedRule[],
) {
  if (checks?.[0]) {
    const good = checks.findIndex((row) => row.ok);
    status.failures = good < 0 ? checks.length : good;
    status.failing_since = checks[status.failures - 1]?.t ?? null;
    status.last_check = checks[0].t;
    status.last_ok = checks[good]?.t;
  }
  // A rejected parse and a failed download leave the last accepted records in service.
  if (rejected && status.latest_run) {
    status.last_download = status.last_check;
    status.pending_update = rejectedUpdate(status.latest_run, required(rejectedChecks[0], "rejected feed check").t);
    status.latest_run = {
      ...status.latest_run,
      id: DEMO_REJECTION.run,
      blob: REJECTED_BLOB,
      version: hex("commit:hagezi:12", 40),
      // Its lines are judged before anything is compared.
      added: { dns: 0, ip: 0, browser: 0 },
      removed: { dns: 0, ip: 0, browser: 0 },
      status: DEMO_REJECTION.status,
      gate: DEMO_REJECTION.gate,
      confirmed_at: null,
      updated_at: status.last_check,
      downloaded_at: status.last_check,
      error: DEMO_REJECTION.reason,
      parse: DEMO_REJECTED_PARSE,
    };
  }
  if (f.format === "suricata") {
    status.original_signatures = source.length || signaturesOf(f.id ?? "");
  }
}

function rejectedUpdate(inUse: NonNullable<FeedStatus["latest_run"]>, downloadedAt: string): NonNullable<FeedStatus["pending_update"]> {
  return {
    ...DEMO_REJECTION, since: null, downloaded_at: downloadedAt, blob: REJECTED_BLOB, parse: DEMO_REJECTED_PARSE,
    // Its lines are judged before anything is compared.
    changes: [{ rule_type: "dns", added: 0, removed: 0, previous: inUse.total.dns ?? 0, limit: Math.floor((inUse.total.dns ?? 0) / 2) }],
    in_use: { run: inUse.id, at: inUse.confirmed_at, total: inUse.total },
    next: {
      kind: "none", ways: [], earliest: null,
      explanation: "Not tried again by itself: a change of the feed's settings judges it again, and the feed's next download replaces it",
    },
    actions: ["discard", "check_now"], accept: null, regate_queued: false, last_judged: null,
  };
}

// This read/write boundary is entirely in memory. The simulated controller already knows how
// to calculate access, validate changes and preview the devices a network edit will affect.
export function session(dataSet: DataSet = "basic") {
  // Suricata source rules and the entries copied from them have different units.
  // The shared simulator only seeds adblock feeds, so include a small review example.
  const sample = structuredClone(fixtures);
  const { ids, community } = createDemoIdsFixtures();
  const state = prepareSeedState(sample, ids, community);
  if (dataSet === "full") fillState(state);
  // The simulator has no gateways that wait for approval.
  let pendingEdges = [
    {
      key: "SHA256:Zk3vQ0p7m1Xc9sLwT2bYh8RjN4uEa6dGf5oKiPqUxWy",
      claimed_name: "garage-gateway",
      addr: "192.0.2.47",
      last_seen: new Date(now - 40000).toISOString(),
    },
  ];

  function checkDnsName(name: string, current?: string) {
    if (!isDnsLabel(name)) throw new FieldError("DNS name", "Use 1–63 lowercase letters, digits or internal hyphens for the DNS name.");
    if (state.profiles.some((p: ProfileSettings) => p.id !== current && (p.dns_name ?? p.id) === name))
      throw new FieldError("DNS name", "A profile with this DNS name already exists.");
  }
  const investigation = initInvestigate(state);
  const { replies, threats } = seedSecurityEvidenceAndThreats(state, investigation);
  function display(text: string) {
    return escapeControl(text).replace(/(?<![\w-])[\w-]+(?:\.[\w-]+)+/g, (host) =>
      threats.has(host.toLowerCase()) ? host.replaceAll(".", "[.]") : host);
  }
  let safety = defaultSafety;
  let graceSeconds: number | undefined;
  const seen = seedSampleRules(state, investigation, ids, community);
  seedGuardAlerts(state, investigation);
  const { queries, replay, retryAt } = buildSeededQueries(state, replies);
  if (dataSet === "full") truncateTimings(queries);
  const flushed = new Map<string, Set<string>>();
  let sequence = 0;
  // Match the JSON request boundary. A reset removes the key from stored intent.
  function profileBody(profile: ProfileSettings) {
    if ((profile.trial_bundles?.length ?? 0) > trialLimit) throw new Error("A profile can have up to 64 trials.");
    return Object.fromEntries(Object.entries<unknown>(profile).filter(([, value]) => value !== undefined));
  }
  function emptyChart(range: TimeSpan): Chart {
    return {
      step_s: 60,
      series: [],
      boundaries: [],
      scopes: {},
      stale_after_s: {},
      range: {
        from: new Date(range.from).toISOString(),
        to: new Date(range.to).toISOString(),
        step_s: 60,
        retained_from: null,
        clipped: false,
        complete: true,
        incomplete_reason: null,
      },
    };
  }
  function api(path: string, method = "GET", body?: unknown, params = new URLSearchParams()): unknown {
    const reply = handle(state, method, path, params, body, Date.now());
    if (reply.status >= 400) throw new Error((reply.body as { error: { message: string } }).error.message);
    return reply.body;
  }
  function request(path: string, body?: unknown, method = body ? "POST" : "GET"): unknown {
    const [resource = "", query] = path.split("?");
    const answer = uniFi(state, method, ["unifi", ...resource.split("/")], new URLSearchParams(query), body, now);
    if (answer.status >= 400) throw new Error((answer.body as { error: { message: string } }).error.message);
    return structuredClone(answer.body);
  }
  const overlaps = new Map<string, Overlap[]>();
  const core = api("/identity") as IdentityInfo;
  const activePairs = new Set<string>();
  // The sample alerts predate any edits. Keep their names and matched rules at seed time.
  const initialBuilds = api("/bundle-status") as BundleStatus[];
  const initialClients = request("clients") as Station[];
  const initialProfiles = new Map(state.profiles.map((p) => [p.id, p.name]));
  const initialRules = new Map(Object.entries(LISTED).map(([name, match]) => {
    const build = initialBuilds.find((b) => b.bundle === match.bundle);
    return [name, {
      ...match,
      bundleName: state.bundles.find((b) => b.def.id === match.bundle)?.def.name,
      head: build?.head,
      feedName: state.feeds.find((f) => f.id === match.feed)?.name,
      run: build?.feed_runs[match.feed],
    }];
  }));

  function refreshChecks() {
    const current = sampleOverlaps(
      state.feeds,
      state.bundles.map((b) => b.def),
      state.profiles,
      investigation.rules,
      safety,
    );
    for (const key of new Set([...activePairs, ...current.keys()])) {
      const examples = current.get(key);
      if (examples) overlaps.set(key, examples);
      if (!!examples === activePairs.has(key)) continue;
      const at = new Date().toISOString();
      if (!examples) {
        activePairs.delete(key);
        resolveOverlapAlert(state, investigation, key, at);
      } else {
        activePairs.add(key);
        raiseOverlapAlert(state, investigation, key, examples, at);
      }
    }
  }
  refreshChecks();
  seedRedirectAlerts(state, investigation);
  const checks = (api("/dnssec/results") as import("../src/api/schema").DnssecResultPage).items.toSorted((a, b) =>
    b.at.localeCompare(a.at),
  );
  const catalog = initialCatalog(
    fixtures,
    (api("/feed-providers") as { items: FeedProviderDef[] }).items,
    fixtures["/lookup-providers/q9"] as LookupProviderDef,
  );
  normalizeSeededCatalog(state, catalog);
  if (dataSet === "full") {
    fillCatalog(catalog);
    // The group forwards queries itself, so the independent checks are paused and an alert says so.
    api("/settings", "PUT", { crosscheck: { enabled: true, group: "cloudflare" } });
  }
  function connect(
    edge: string,
    config: {
      url: string;
      api_key_secret: string;
      trust_store?: string | null;
      pin_sha256?: string | null;
      refresh_s?: number;
      max_age_s?: number;
    },
  ) {
    request(
      "controllers/" + edge,
      {
        url: config.url,
        api_key_secret: config.api_key_secret,
        trust_store: config.trust_store ?? null,
        pin_sha256: config.pin_sha256 ?? null,
        refresh_s: config.refresh_s ?? 300,
        max_age_s: config.max_age_s ?? 86400,
      },
      "PUT",
    );
  }
  const captured = (sample["/feed-status"] as { items: { feed: string; totals: { dns: number } }[] }).items;
  const mispTypes = new Map<string, string>();
  const files = new Map<string, string>();
  // Include console-only feeds in the seeded builds. The later social feed edit
  // below leaves the two bundles that use it waiting for their next build.
  for (const b of state.bundles) b.runs = feedRuns(state, b);
  recordManualRun(state, KIDS_SOCIAL, now - 20 * 3600000, { dns: 1 });
  for (const row of captured) {
    row.totals.dns = Math.max(row.totals.dns, investigation.rules.filter((r) => r.feed === row.feed).length);
  }
  // The last builds read those same feeds, except the ones that changed since.
  for (const b of state.bundles) {
    const runs = feedRuns(state, b);
    if (Object.keys(runs).every((feed) => runs[feed] === b.runs[feed])) b.built = bundleEntries(state, b);
  }
  // Give each preset rule the same identity in every session.
  function layer(page: Area, values: Entry["values"], id: string) {
    const layer = layerFor(page, values, (...args) => api(...args) as ResolvedView);
    for (const rule of layer.rules) rule.id = hex([id, values.preset, rule.id].join("/"), 32);
    return layer;
  }
  const resolved = (area: Area) =>
    catalog[area].map((row) => {
      const { baseline, rules } = layer(area, row.values, row.id);
      return {
        ...row,
        intent: row.values,
        values: { ...baseline, ...row.values },
        effectiveRules: row.rules ?? rules,
      };
    });
  // Keep timestamps stable as manual checks move earlier results into history.
  const checkHistory = new Map<string, ProviderCheckView[]>();
  const alertChecks = new Map<number, CheckView[]>();
  type Warning = Pick<(typeof state.alerts)[number], "kind" | "title" | "dedupe_key" | "details" | "feed" | "feed_provider" | "edge">;
  function seedWarning(at: string, fields: Warning) {
    const id = Math.max(...state.alerts.map((a) => a.id)) + 1;
    state.alerts.push({
      ...fields, id, type: "operational", area: areaOfKind(sample, fields.kind), severity: "warning", state: "open",
      first_seen: at, last_seen: at, count: 1, resolved_by_hand: false,
    });
    investigation.history.set(id, [{ at, change: "raised", detail: fields.details }]);
    return id;
  }
  function failureAlert(checks: CheckView[], fields: Warning) {
    const id = seedWarning(required(checks[0], "failed check").t, fields);
    alertChecks.set(id, checks.slice());
  }
  const rejectedChecks = (api("/feeds/hagezi-adblock-fake/checks") as { items: CheckView[] }).items;
  // The check found a new file. Its rules were rejected afterwards.
  const foundRejected = { ...required(rejectedChecks[0], "rejected feed check"), changed: true, method: "download", bytes: 4_210_000 };
  rejectedChecks[0] = foundRejected;
  const inUse = required((api("/feeds/hagezi-adblock-fake/status") as FeedStatus).latest_run, "update in use");
  failureAlert(rejectedChecks, {
    kind: "feed_held", dedupe_key: "feed_held:hagezi-adblock-fake", feed: "hagezi-adblock-fake",
    title: "Feed adblock/fake.txt: a run was rejected by an update gate", details: {
      ...DEMO_REJECTION,
      pending_update: rejectedUpdate(inUse, foundRejected.t),
    },
  });
  for (const provider of catalog.providers) {
    const rows = (api("/feed-providers/" + provider.id + "/checks") as { items: ProviderCheckView[] }).items;
    // Failing for longer than the alert's delay of an hour.
    const since = rows[PARTNER_FAILURES - 1];
    if (provider.id === PARTNER_THREATS && since) {
      failureAlert(rows, {
        kind: "feed_provider_down", dedupe_key: "feed_provider_down:" + provider.id, feed_provider: provider.id,
        title: `Feed provider ${provider.name}: every check is failing`, details: { since: since.t, last_error: rows[0]?.error, plugin_in_place_of: null },
      });
    }
    checkHistory.set(provider.id, rows);
  }
  seedOperationalAlerts(state, investigation);
  catalog.providers.push(entry(community.provider, "Community IDS", {
    source: "HTTP", enabled: "Yes", url: "https://ids.example/community.rules", pattern: ["response"], omit: [],
  }));
  checkHistory.set(community.provider, (api("/feeds/" + community.id + "/checks") as { items: CheckView[] }).items.map(
    ({ id, t, ok, duration_ms }) => ({ id, t, ok, duration_ms, cause: "trigger" }),
  ));
  const plugins = demoPlugins(now, (module) =>
    [
      ...catalog.providers.filter((p) => p.values.source === module || (!isPluginSource(p.values.source) && providerModuleFor(p.values.source) === module)),
      ...catalog.lookups.filter((p) => p.values.module === module),
    ].map(({ id, name, values }) => ({ id, name, enabled: values.enabled !== "No" })));
  seedPluginProviders();
  const { samples, hagezi, emergingThreats, misp, oisd } = buildProviderListings(api);
  function listing(provider: Entry) {
    if (provider.values.source === "Emerging Threats Open") return emergingThreats;
    if (provider.values.source === "MISP") return misp;
    if (provider.id === "oisd-big") return oisd;
    if (isPluginSource(provider.values.source)) return new Map<string, FeedFormat>([["domains.txt", "plain"]]);
    return provider.id === "hagezi" || provider.values.preset === "hagezi" ? hagezi : samples;
  }
  function detectedFormat(provider: Entry, file: string) {
    if (["GitHub", "GitLab", "Emerging Threats Open"].includes(String(provider.values.source))) {
      return listing(provider).get(file);
    }
    if (provider.values.source === "alphaMountain" || provider.values.source === "MISP") return "plain";
    return state.feeds.find((f) => f.provider === provider.id && f.file === file)?.format;
  }
  const feedFiles = (id: string) => state.feeds.filter((f) => f.provider === id);
  function checkFeedLimit(id: string, count: number) {
    if (!count) return;
    const limit = (api("/settings") as import("../src/api/schema").SettingsView).settings.feeds?.max_per_provider;
    if (limit == null) return;
    const remaining = Math.max(0, limit - feedFiles(id).length);
    if (count > remaining)
      throw new Error(
        `This selection needs ${count} new feed${count === 1 ? "" : "s"}. ` +
          `${remaining} of ${limit} slots remain. Review Settings → Feed limits.`,
      );
  }
  // Requested changes are separate from confirmed UniFi assignments and active grants.
  const pendingProfiles = new Map([[mac(21), "kids"]]);
  const asked = required(state.logs.find((r) => r.device === mac(22) && r.qname === "telemetry.vendor.example"), "refused query");
  const refused = {
    name: asked.qname,
    refusal:
      "The profile doesn't apply to the device now, or no longer permits temporary allows. The device may be on another network, or the gateway's UniFi data out of date. Ask again once the device is back.",
  };
  const refusalId = seedWarning(new Date(now - 12 * 60000).toISOString(), {
    kind: "temporary_allow_refused", edge: EDGE_HOME, title: `Temporary allow refused for ${mac(22)} on Home gateway`,
    dedupe_key: `temporary_allow_refused:${EDGE_HOME}:${REFUSED_GRANT}`,
    details: { edge: EDGE_HOME, grant: REFUSED_GRANT, record: asked.id, device: mac(22), source_addr: asked.source_addr, name: refused.name, profile: asked.profile, code: "bypass_off", reason: refused.refusal },
  });
  const grantRequests = new Map([
    [mac(22), { ...refused, alertId: String(refusalId) }],
    [mac(25), { name: "video.example.org", refusal: null, alertId: null }],
  ]);
  const proxyTests = new Map<string, { at: string; reachable: string[]; skipped: string[] }>();
  const lookupStatus = new Map<
    string,
    {
      last?: { name: string; expected: string; passed: boolean; at: string };
      flush?: { edge: string; at: string };
      retryAt?: number;
      alertId?: string;
    }
  >();
  const pausedId = seedWarning(new Date(now - 2 * 60000).toISOString(), {
    kind: "lookup_provider_down", title: "Lookup provider Quad9 is down",
    dedupe_key: "lookup_provider_down:" + lookupId("q9"),
    details: {
      provider: lookupId("q9"),
      breaker_open: false, breaker_open_on_core: false, breaker_open_on_edges: [],
      paused: true, paused_on_core: true, paused_on_edges: [],
      refused_on_core: true, refused_on_edges: [],
      paused_until: new Date(retryAt).toISOString(), retry_at: new Date(retryAt).toISOString(),
    },
  });
  lookupStatus.set(lookupId("q9"), { retryAt, alertId: String(pausedId) });
  // Replay one incident. Another delayed report arrives after 30 seconds, then
  // the next report starts five uninterrupted minutes of healthy heartbeats.
  const started = Date.now();
  const firewallReports = [
    { at: started - 60000, observed: 5, reports: 3 },
    { at: started + 30000, observed: 8, reports: 4 },
    { at: started + 360000, observed: 0, reports: 0 },
  ] as const;
  const delayAlert = ({ observed, reports }: typeof firewallReports[number]) => ({
    title: `Edge Home gateway: ${observed} late firewall confirmations in the last 5 min`,
    details: {
      edge: EDGE_HOME, observed, reports, window_s: 300,
      steps: "Check gateway CPU load and picket-edge-helper logs on Home gateway. If sustained delays continue under normal traffic, review the gateway's firewall acknowledgement wait (ack_wait_ms) or per-network confirm_before_answer setting.",
    },
  });
  const lateId = seedWarning(new Date(firewallReports[0].at).toISOString(), {
    kind: "edge_fw_ack_late", edge: EDGE_HOME, dedupe_key: `edge_fw_ack_late:${EDGE_HOME}`,
    ...delayAlert(firewallReports[0]),
  });
  const pendingReports = firewallReports.slice(1);
  function updateFirewallAlert() {
    const alert = state.alerts.find((a) => a.id === lateId && a.kind === "edge_fw_ack_late");
    while (pendingReports[0] && pendingReports[0].at <= Date.now()) {
      const report = pendingReports[0];
      pendingReports.shift();
      if (alert?.state !== "open") continue;
      const at = new Date(report.at).toISOString();
      if (report.observed) {
        alert.count++;
        alert.last_seen = at;
        Object.assign(alert, delayAlert(report));
      } else {
        alert.state = "resolved";
      }
      investigation.history.get(lateId)?.push({ at, change: report.observed ? "repeated" : "resolved", detail: report.observed ? alert.details : null });
    }
  }
  function lookupUsers(id: string) {
    return resolved("lookups").filter(({ values: v }) => v.include_bundles?.includes(id) || v.exclude_bundles?.includes(id));
  }
  function bundleInUse(id: string) {
    return usesReference(safety, id) || lookupUsers(id).length > 0 || state.profiles.some((p) =>
      profileBundles(p as Profile).includes(id) || p.lookup_providers?.some((l) =>
        l.include_bundles?.includes(id) || l.exclude_bundles?.includes(id)));
  }
  // A shared trial bundle becomes an ordinary bundle when its owner's trial ends.
  function releaseTrials(owner: string) {
    const active = state.profiles.find((p) => p.id === owner)?.trial_bundles;
    state.bundles = state.bundles.filter(({ def }) => {
      if (def.trial_profile !== owner || !def.id || active?.includes(def.id)) return true;
      delete def.trial_profile;
      return bundleInUse(def.id);
    });
  }
  function dependencies(page: Area, id: string) {
    const names = collectCatalogDependencies(catalog, page, id);
    if (page === "secrets") {
      const edgeUsers = state.edges
        .filter((e) => e.def.id && state.unifi.controllers[e.def.id]?.api_key_secret === id)
        .map((e) => e.def.name ?? required(e.def.id, "edge ID"));
      names.push(...edgeUsers);
    }
    if (page === "groups") {
      const { settings } = api("/settings") as import("../src/api/schema").SettingsView;
      names.push(...groupSettings(settings, id).map((s) => s.name));
    }
    if (page === "providers") {
      names.push(...state.feeds.filter((f) => f.provider === id && f.name).map((f) => required(f.name, "feed name")));
    }
    for (const p of state.profiles) {
      if (profileReferences(p, page, id)) names.push(required(p.name, "profile name"));
    }
    return names;
  }
  function presetServers() {
    const servers = catalog.groups.flatMap((g) => groupServers(g.id, g.values));
    const counts = new Map<string, number>();
    for (const server of servers) counts.set(server.name, (counts.get(server.name) ?? 0) + 1);
    for (const server of servers) {
      if ((counts.get(server.name) ?? 0) > 1) {
        const group = catalog.groups.find((g) => g.id === server.owner);
        // The server comes first: a long group name would push it out of a table.
        if (group) server.name += " · " + group.name;
      }
    }
    return servers;
  }
  function namedRecords(page: keyof typeof creation) {
    switch (page) {
      case "profiles":
        return state.profiles;
      case "feeds":
        return state.feeds;
      case "bundles":
        return state.bundles.map((b) => b.def);
      case "unifi":
        return state.edges.map((e) => e.def);
      case "plugins":
        return plugins.list().map((p) => ({ id: p.module, name: p.name ?? p.module }));
      case "upstreams":
        return [...catalog.upstreams, ...presetServers()];
      default:
        return catalog[page];
    }
  }
  // Pickers show only names. Check both the editor and inline renames against the same list.
  function checkName(page: keyof typeof creation, name: string, current?: string) {
    const label = name.trim().toLowerCase();
    if (!label) throw new FieldError("Name", "Enter a name.");
    if (namedRecords(page).some((r) => r.id !== current && r.name?.trim().toLowerCase() === label))
      throw new FieldError("Name", "That name already exists. Choose another name.");
  }
  function canGrant(client: Station, profile: string | null | undefined) {
    const enabled = (id?: string | null) => state.profiles.some((p) => p.id === id && p.temporary_allows?.self_service);
    return (
      !!profile &&
      enabled(profile) &&
      client.effective.some((e) => e.ordinary.profile === profile || e.named.profiles.includes(profile)) &&
      client.effective.every((e) => !e.ordinary.profile || enabled(e.ordinary.profile))
    );
  }
  function providerChecks(id: string, at: number) {
    const rows = checkHistory.get(id) ?? [];
    const checking = !!rows[0] && Date.parse(rows[0].t) > at;
    return { at, checking, rows: checking ? rows.slice(1) : rows, last: rows[checking ? 1 : 0] };
  }
  /** The next sample that its gateway would answer the same way now: it is still there, and no allow began or ended since. */
  function nextAsked(at: number) {
    const from = sequence % replay.length;
    const inTurn = [...replay.slice(from), ...replay.slice(0, from)];
    const next = inTurn.findIndex((l) => {
      const allowed = investigation.allows.some((a) => a.state === "active" && a.kind === "dns" && a.edge === l.edge && a.device === l.device
        && a.target === l.qname && Date.parse(a.expires_at) > at);
      const byAllow = (l.reason as { kind?: string } | null)?.kind === "temp_allow";
      const same = byAllow ? allowed : !(allowed && l.decision === "block");
      return same && state.edges.some((e) => e.def.id === l.edge);
    });
    sequence += next + 1;
    return inTurn[next];
  }
  /** The id of a new feed: a provider with one file gives its feed its own. */
  const fileFeedId = (provider: string, file: string) => {
    const oneFile = catalog.providers.some((p) => p.id === provider && (p.values.source === "HTTP" || p.values.source === "alphaMountain"));
    return freeId(oneFile ? provider : providerFeedId(provider, file), state.feeds);
  };
  /** Core adds `-2`, `-3` … to an id that another feed has, and gives no new object the id `new`. */
  const freeId = (wanted: string, taken: readonly { id?: string }[], n = 1): string => {
    const suffix = `-${n}`;
    const id = n === 1 ? wanted : trimTrailingHyphens(wanted.slice(0, 64 - suffix.length)) + suffix;
    return id === "new" || taken.some((r) => r.id === id) ? freeId(wanted, taken, n + 1) : id;
  };
  function addProviderFiles(
    provider: Entry,
    paths: string[],
    selected: FeedDef[],
    patterns: Set<string>,
    omit: Set<string>,
    formats: Map<string, FeedFormat>,
    bundle?: string,
  ) {
    if ([...omit].some((pattern) => pattern.includes("*") && paths.some((file) => globMatches(pattern, file)))) {
      throw new Error("Change the matching exclusion in File selection first.");
    }
    const newFiles = paths.filter((path) => !selected.some((f) => f.file === path));
    checkFeedLimit(provider.id, newFiles.length);
    const additions = newFiles.map((file) => {
      const format = detectedFormat(provider, file) ?? formats.get(file);
      if (!format) throw new Error("Choose a format for " + escapeControl(file) + ".");
      return { file, format };
    });
    const target = bundle ? state.bundles.find((b) => b.def.id === bundle) : undefined;
    if (bundle && (!target || [...selected, ...additions].some((f) => !acceptsFeed(target.def.purpose, f.format)))) {
      throw new Error("Choose a compatible bundle.");
    }
    const ids = selected.map((f) => required(f.id, "feed ID"));
    for (const { file, format } of additions) {
      const key = fileFeedId(provider.id, file);
      state.feeds.push({
        id: key, provider: provider.id, file, name: escapeControl(file),
        enabled: true, system: false, format, category: "mixed",
      });
      ids.push(key);
    }
    for (const file of paths) {
      omit.delete(file);
      if (![...patterns].some((p) => globMatches(p, file))) patterns.add(file);
    }
    for (const f of selected) f.enabled = true;
    if (target) {
      target.def.feeds = [...new Set([...(target.def.feeds ?? []).map((m) => m.feed), ...ids])].map(
        (feed) => target.def.feeds?.find((m) => m.feed === feed) ?? { feed },
      );
      startBuild(state, target, Date.now());
    }
  }
  function reconcileFeedAlerts(at: number) {
    resolveReviewed(state);
    for (const alert of state.alerts) {
      if (alert.kind !== "feed_provider_down" || alert.state !== "open" || !alert.feed_provider) continue;
      const last = providerChecks(alert.feed_provider, at).last;
      if (last?.ok && last.t > alert.last_seen) {
        alert.state = "resolved";
        investigation.history.get(alert.id)?.push({ at: last.t, change: "resolved", detail: null });
      }
    }
  }
  function reconcileCrosscheckAlert(
    crosscheck: import("../src/api/schema").Settings["crosscheck"],
    groups: ReturnType<typeof resolved>,
    upstreams: Entry[],
    profiles: Profile[],
  ) {
    const second = crosscheck?.enabled ? groups.find((g) => g.id === crosscheck.group) : undefined;
    const [conflict, ...others] = second ? dnsGroups({ ...catalog, groups, upstreams, profiles }).overlaps(second.id) : [];
    const paused = state.alerts.find((a) => a.kind === "crosscheck_paused" && a.state === "open");
    if (second && conflict && !paused) {
      seedWarning(new Date().toISOString(), {
        kind: "crosscheck_paused", dedupe_key: "crosscheck_paused", title: "Independent DNS checks paused",
        details: {
          group: second.id,
          reason: conflict.message,
          conflicts: [conflict, ...others],
          status: "paused",
        },
      });
    } else if (!conflict && paused) {
      paused.state = "resolved";
      paused.details = { ...(paused.details as { reason: string }), status: crosscheck?.enabled ? "resumed" : "disabled" };
      investigation.history.get(paused.id)?.push({ at: new Date().toISOString(), change: "resolved", detail: null });
    }
  }
  function buildFeedView(f: FeedDef, at: number) {
    const id = required(f.id, "feed ID");
    const feedStatus = api("/feeds/" + id + "/status") as FeedStatus;
    const check = f.provider && f.id === PARTNER_THREATS ? providerChecks(f.provider, at) : undefined;
    const failedCheck = check?.last?.ok === false ? check.last : undefined;
    const source: ImportedRule[] = investigation.rules.filter((r) => r.feed === f.id);
    applyFeedStatusOverrides(f, feedStatus, f.id === "hagezi-adblock-fake" && !state.deleted.has(f.id), check?.rows, rejectedChecks, source);
    const modes: FeedModes | undefined = f.modes;
    const idsMode = f.format === "suricata" ? modes?.suricata?.mode ?? "replace" : undefined;
    const special = f.format === "suricata" || f.format === "misp-warninglist";
    return {
      ...f,
      failedCheck,
      providerName: catalog.providers.find((p) => p.id === f.provider)?.name,
      id,
      name: required(f.name, "feed name"),
      format: required(f.format, "feed format"),
      status: feedStatus,
      source: f.provider || f.format === "misp-warninglist" ? undefined : files.get(id) ?? source.map((r) => r.text + "\n").join(""),
      recordVersion: state.manualRuns.get(id)?.length ?? state.providerRuns.get(id)?.length ?? 0,
      // One retained DNS example for the offline Aggregate view.
      retainedRule: id === "hagezi-adblock-light" && modes?.dns?.mode === "aggregate" ? "||ocsp.digicert.com^" : undefined,
      idsMode,
      idsRules: f.format === "suricata" ? feedStatus.original_signatures : undefined,
      mispType: mispTypes.get(id) ?? source[0]?.mispType,
      recordKinds: new Map(source.map((r) => [r.text, r.recordKind])),
      regex: special ? source.filter((r) => r.recordKind === "regex").length : undefined,
    };
  }
  function seedPluginProviders() {
    for (const [id, name, source, config] of [
      [EXAMPLE_THREATS, "Example threats", EXAMPLE, { url: "https://lists.example/threats", key: "${secret:partner-key}", tags: ["malware", "phishing"] }],
      [OFFICE_LIST, "Office list", OFFICE, { url: "https://office.example/list" }],
    ] as const) {
      catalog.providers.push(entry(id, name, { source, enabled: "Yes", pluginConfig: JSON.stringify({ config }), pattern: ["domains.txt"], omit: [] }));
      checkHistory.set(id, [1, 2, 3].map((n) => ({
        id: n, t: new Date(now - (n * 35 + (source === OFFICE ? 1440 : 0)) * 60000).toISOString(), ok: true, duration_ms: 1200, cause: "trigger",
      })));
    }
    const config = { server: "https://reputation.example", key: "${secret:partner-key}" };
    catalog.lookups.push(entry("name-reputation", "Name reputation", { module: REPUTATION, pluginConfig: JSON.stringify({ config }) }));
    // The full data has an example of each kind of alert already.
    if (dataSet === "basic") raisePluginMissing(OFFICE, new Date(now - 1440 * 60000).toISOString());
  }
  function raisePluginMissing(module: string, at: string) {
    const { kind, providers: waiting = [] } = plugins.list().find((p) => p.module === module) ?? {};
    if (waiting.length === 0) return;
    const noun = kind === "lookup" ? "lookup" : "feed";
    seedWarning(at, {
      kind: "plugin_missing", dedupe_key: "plugin_missing:" + module,
      title: `Plugin ${PLUGIN_NAMES.get(module) ?? module} can't run: ${waiting.length} ${noun} provider${waiting.length === 1 ? " waits" : "s wait"} for it`,
      details: { module, reason: plugins.waiting(module), count: waiting.length, providers: waiting },
    });
  }
  function resolvePluginMissing(module: string) {
    for (const alert of state.alerts) {
      if (alert.kind === "plugin_missing" && alert.dedupe_key === "plugin_missing:" + module) alert.state = "resolved";
    }
  }
  const ca = { zones: ["home.arpa"], version: 1, needsDownload: false };
  return {
    plugins: {
      ...plugins,
      install(id: string) {
        resolvePluginMissing(plugins.install(id, Date.now()).module);
      },
      remove(module: string) {
        plugins.remove(module);
        resolvePluginMissing(module);
        raisePluginMissing(module, new Date().toISOString());
      },
      switchOff(module: string) {
        plugins.switchOff(module);
        resolvePluginMissing(module);
      },
    },
    listing,
    detectedFormat,
    providerChecks,
    checkProvider(id: string) {
      const rows = checkHistory.get(id) ?? [];
      const t = new Date(Date.now() + 2000).toISOString();
      rows.unshift({ id: (rows[0]?.id ?? 0) + 1, t, ok: true, cause: "check_now", duration_ms: 2000 });
      checkHistory.set(id, rows);
    },
    updateFiles(id: string, paths: string[], action: "add" | "ignore" | "remove", formats: Map<string, FeedFormat>, bundle?: string) {
      const provider = catalog.providers.find((p) => p.id === id);
      if (!provider) throw new Error("The provider no longer exists.");
      const selected = feedFiles(id).filter((f) => f.file && paths.includes(f.file));
      if (action === "remove") {
        for (const f of selected) this.remove("feeds", required(f.id, "feed ID"));
      }
      const patterns = new Set(provider.values.pattern);
      const omit = new Set(provider.values.omit);
      if (action === "add") addProviderFiles(provider, paths, selected, patterns, omit, formats, bundle);
      if (action === "ignore") {
        if (selected.some((f) => state.bundles.some((b) => b.def.feeds?.some((m) => m.feed === f.id)))) {
          throw new Error("Remove feeds in use separately so you can review their bundles.");
        }
        for (const file of paths) omit.add(file);
        for (const f of selected) f.enabled = false;
      }
      provider.values = { ...provider.values, pattern: [...patterns], omit: [...omit] };
      const cap = state.alerts.find((a) => a.kind === "feed_added" && a.dedupe_key === "feed_added:provider:" + id);
      const skipped = (cap?.details as { skipped?: string[] } | undefined)?.skipped;
      if (cap && skipped?.every((path) => omit.has(path) || feedFiles(id).some((f) => f.file === path))) cap.state = "resolved";
      refreshChecks();
    },
    rebuild(id: string) {
      startBuild(
        state,
        required(state.bundles.find((b) => b.def.id === id), "bundle"),
        Date.now(),
      );
    },
    access: { idle: 60, lifetime: 720, changedAt: 0 },
    queueHealth(item: Entry) {
      if (!SQS_QUEUES.some((q) => q.id === item.id && q.queue_url === item.values.url)) return;
      return api("/sqs-queues/" + item.id + "/status") as import("../src/api/schema").QueueStatus;
    },
    logs(source: string | DiagSourceRef, process: string, since: number | null) {
      const ref = typeof source === "string" ? parseDiagSourceId(source) : source;
      // Office has only the last 12 hours of helper logs in this example.
      const cutoff = now - 12 * 3600000;
      const expired =
        ref.kind === "edge" && ref.id === EDGE_OFFICE && process === "helper" && (since === null || since < cutoff);
      const q = new URLSearchParams({ process });
      if (expired) {
        q.set("from", new Date(cutoff).toISOString());
      } else if (since !== null) {
        q.set("from", new Date(since).toISOString());
      }
      const path = ref.kind === "core" ? "/diagnostics/core" : "/diagnostics/edges/" + encodeURIComponent(ref.id);
      const records: DiagLine[] = [];
      const gaps = new Set<EdgeDiagGap>();
      if (expired) gaps.add("removed");
      fetchDiagnosticPages(api, path, process, q, gaps, records);
      return { records, gaps };
    },
    ca,
    canGrant,
    dependencies,
    lookupUsers,
    proxyTests,
    lookupStatus,
    testLookup({ id, values }: Entry) {
      // A fixed sample response lets the offline preview show both outcomes without making a DNS request.
      lookupStatus.set(id, {
        ...lookupStatus.get(id),
        last: {
          name: String(values.test),
          expected: String(values.expected),
          passed: values.expected === "block",
          at: new Date().toISOString(),
        },
      });
    },
    clearLookup(id: string, edge: string) {
      lookupStatus.set(id, { ...lookupStatus.get(id), flush: { edge, at: new Date().toISOString() } });
    },
    layer,
    connect,
    /** The id of a new record: a preset's own for a provider, a UUID for one without and for a lookup provider, else the name's. */
    entryId(page: Area, name: string, values: Entry["values"], drawn: string) {
      if (page === "lookups") return drawn;
      if (page === "providers") return freeId(FEED_PRESETS.find((p) => p.id === values.preset)?.provider?.id ?? drawn, catalog.providers);
      return freeId(slugFromName(page === "zones" ? String(values.zone) : name) || drawn, namedRecords(page));
    },
    saveEntry(page: Area, item: Entry, create: boolean, rotate = false) {
      const values = { ...item.values, updated: new Date().toISOString() };
      checkName(page, item.name, item.id);
      if (page === "secrets") {
        const previous = catalog.secrets.find((s) => s.id === item.id);
        Object.assign(values, { revision: create || rotate ? hex(`secret:${item.id}:${Date.now()}`, 16) : previous?.values.revision });
        if (create || rotate) {
          api("/secrets/" + encodeURIComponent(item.id), "PUT", { value: "demo-secret" });
        }
      }
      if (page === "proxies") proxyTests.delete(item.id);
      const next = page === "stores" ? trustStore({ ...item, values }) : { ...item, values };
      catalog[page] = create ? [next, ...catalog[page]] : catalog[page].map((row) => (row.id === item.id ? next : row));
    },
    renameEntry(page: Area, id: string, name: string) {
      checkName(page, name, id);
      // Changing the label of a secret does not rotate its value.
      catalog[page] = catalog[page].map((row) => (row.id === id ? { ...row, name } : row));
    },
    deleteEntry(page: Area, id: string) {
      if (dependencies(page, id).length) throw new Error("Remove references before deleting.");
      if (page === "lookups") lookupStatus.delete(id);
      if (page === "proxies") proxyTests.delete(id);
      catalog[page] = catalog[page].filter((row) => row.id !== id);
    },
    firstSeen(rule: object) {
      return seen.get(rule);
    },
    feedUpdates(feed: { id: string; status: FeedStatus }) {
      const page = api("/feeds/" + feed.id + "/runs") as { items: import("../src/api/schema").RunRow[] };
      const latest = feed.status.latest_run;
      return (latest && !page.items.some((r) => r.id === latest.id) ? [latest, ...page.items] : page.items).slice(0, 10);
    },
    performance(edge: string, range: TimeSpan, series: readonly string[] = EDGE_PERFORMANCE_SERIES) {
      const params = new URLSearchParams({
        edge,
        ...metricsRangeParams(range),
        series: series.join(","),
      });
      const reply = handle(state, "GET", "/metrics", params, undefined, Math.max(Date.now(), range.to));
      if (reply.status >= 400) return emptyChart(range);
      return reply.body as Chart;
    },
    systemStatus(range?: TimeSpan) {
      const active = range ?? preset(24, Date.now());
      const rangeParams = metricsRangeParams(active);
      const metricsParams = new URLSearchParams({
        ...rangeParams,
        edge: "each",
        series: CORE_STATUS_SERIES.join(","),
      });
      const queueParams = new URLSearchParams(rangeParams);
      const clock = Math.max(Date.now(), range?.to ?? 0);
      const metricsReply = handle(state, "GET", "/metrics", metricsParams, undefined, clock);
      const queuesReply = handle(state, "GET", "/queues", queueParams, undefined, clock);
      return {
        core,
        queues: queuesReply.status >= 400 ? undefined : (queuesReply.body as QueueRow[]),
        alertKinds: api("/alert-kinds") as AlertKindView[],
        chart: metricsReply.status >= 400 ? emptyChart(active) : (metricsReply.body as Chart),
      };
    },
    saveSettings({ firewall, ...patch }: Record<string, Record<string, unknown>>, nextSafety: SafetySettings, resolver?: string | null) {
      const current = (api("/settings") as import("../src/api/schema").SettingsView).settings;
      validateCorePortCollisions(patch, current);
      if (Object.keys(patch).length || resolver !== undefined) {
        const resolverPatch = resolver ? { group: resolver } : null;
        const payload = resolver === undefined ? patch : { ...patch, resolver: resolverPatch };
        api("/settings", "PUT", payload);
      }
      safety = nextSafety;
      if (firewall) graceSeconds = typeof firewall.grace_s === "number" ? firewall.grace_s : undefined;
      refreshChecks();
    },
    // Simulate the edge accepting an exact-name grant. Preserve the recorded block.
    grant(log: Log, minutes: number) {
      const client = (request("clients") as Station[]).find((c) => c.edge === log.edge && c.mac === log.device);
      if (!client || !canGrant(client, log.profile)) throw new Error("Temporary allows are off for this device.");
      if (!Number.isInteger(minutes) || minutes < 1 || minutes > MAX_ALLOW_HOURS * 60)
        throw new Error(`Choose a duration between one minute and ${MAX_ALLOW_HOURS} hours.`);
      const created = Date.now();
      investigation.allows.push({
        edge: log.edge,
        device: log.device ?? null,
        source_addr: log.source_addr,
        profile: log.profile ?? null,
        allow_id: "g-" + hex(`grant:${created}`, 12),
        kind: "dns",
        target: log.qname.replace(/\.$/, ""),
        state: "active",
        created_at: new Date(created).toISOString(),
        expires_at: new Date(created + 60000 * minutes).toISOString(),
        ended_at: null,
        revoke_requested_at: null,
        revoke_acked_at: null,
        revoke_pending: false,
      });
    },
    revoke(edge: string, id: string) {
      api("/edges/" + edge + "/allows/" + id + "/revoke", "POST", {});
    },
    flushCache(edge: string) {
      flushed.set(edge, new Set());
    },
    followQuery() {
      // Replay a sample at the current time without altering the historical record.
      const timestamp = Date.now();
      const sample = nextAsked(timestamp);
      if (!sample) return timestamp + 1;
      const row = { ...sample, id: recordId(timestamp, sample.edge, 40000 + sequence), seq: 40000 + sequence, ts: new Date(timestamp).toISOString() };
      row.trials = wouldBlocks(state, row);
      const warm = flushed.get(row.edge);
      if (warm && row.upstream && row.decision === "allow") {
        const key = [row.profile, row.qname, row.qtype].join("/");
        if (!warm.has(key)) row.upstream = { ...row.upstream, cached: false, stale: false };
        warm.add(key);
      }
      // Simulate admission after trial matching using the shared edge query_admitted rules.
      // A match keeps the same row once, even if multiple trials or the normal query log also need it.
      const level = state.profiles.find((p) => p.id === row.profile)?.query_log ?? "all";
      if (queryLogged(level, row, lookupsOf(row))) queries.unshift(row);
      const cutoff = timestamp - demoRetentionH(state) * 3600000;
      while (Date.parse(queries.at(-1)?.ts ?? "") < cutoff) queries.pop();
      return timestamp + 1;
    },
    evidence(id: string) {
      const path = "/alerts/" + id + "/evidence";
      const params = new URLSearchParams({ limit: "500" });
      const view = api(path, "GET", undefined, params) as EvidenceView;
      while (view.next_cursor) {
        params.set("cursor", view.next_cursor);
        const next = api(path, "GET", undefined, params) as EvidenceView;
        view.items.push(...next.items);
        view.answers.push(...next.answers);
        view.next_cursor = next.next_cursor;
      }
      const items = view.items.map((record) => {
        const match = initialRules.get(record.qname);
        const bundle = (record.reason as { bundle?: string } | null)?.bundle;
        return {
          ...record,
          returnedRecords: replies.get(record.id),
          clientName: initialClients.find((c) => c.mac === record.device && c.edge === record.edge)?.name,
          profileName: initialProfiles.get(record.profile ?? ""),
          match: record.decision === "block" && match?.bundle === bundle ? match : undefined,
        };
      });
      return { ...view, items };
    },
    read() {
      const readAt = Date.now();
      updateFirewallAlert();
      const clients = request("clients") as Station[];
      const managed = request("devices") as Station[];
      const stations = clients.concat(managed);
      const networks = request("networks") as Net[];
      const profiles = [...state.profiles] as Profile[];
      const status = request("status") as StatusView;
      const policies = request("network-policies") as PolicyRow[];
      const feeds = state.feeds.map((f) => buildFeedView(f, readAt));
      const view = api("/settings") as import("../src/api/schema").SettingsView;
      const origin = new URL(required((sample["/identity"] as IdentityInfo).services.downloads, "download origin"));
      origin.hostname = coreHosts(view.settings.web?.names, ca.zones)[0];
      origin.port = String(view.settings.web?.port);
      const adminUrl = origin.origin;
      origin.port = String(view.settings.downloads?.port);
      const downloads = origin.origin;
      origin.port = String(view.settings.edge_api?.port);
      const gatewayUrl = origin.origin;
      const suricata = new Set(feeds.filter((f) => f.idsMode && f.idsMode !== "drop").map((f) => f.id));
      const builds = api("/bundle-status") as BundleStatus[];
      const bundles = state.bundles.map((source) => {
        const { def: b } = source;
        // Stand in for Core's behind_feeds using the simulator's accepted runs.
        const behind = b.purpose !== "ignore" && Object.entries(feedRuns(state, source)).some(([feed, run]) => run !== (source.runs[feed] ?? 0));
        const id = required(b.id, "bundle ID");
        const build = required(builds.find((x) => x.bundle === id), "bundle status");
        const path = downloads && downloads + "/lists/" + encodeURIComponent(id);
        const purpose = b.purpose ?? "block";
        const idsFile = publishesIds(purpose) && b.feeds?.some((m) => m.feed && suricata.has(m.feed));
        const stats = build.stats as { hot_keys: number; cold_keys: number; edge_mem_bytes: number; cold_page_bytes: number };
        return {
          ...b,
          id,
          name: required(b.name, "bundle name"),
          purpose,
          behind,
          build,
          rulesUrl: path && idsFile ? path + ".rules" : null,
          keys: stats.hot_keys + stats.cold_keys,
          ram: stats.edge_mem_bytes,
          disk: stats.cold_page_bytes,
        };
      });
      const browserFeeds = new Set(feeds.filter((f) => f.status.totals.browser).map((f) => f.id));
      const browserBundles = new Set(
        bundles
          .filter((b) =>
            b.feeds?.some((m) => m.feed && browserFeeds.has(m.feed) && (m.rule_types == null || m.rule_types.includes("browser"))),
          )
          .map((b) => b.id),
      );
      reconcileFeedAlerts(readAt);
      const groups = resolved("groups");
      const upstreams = [...resolved("upstreams"), ...presetServers()];
      reconcileCrosscheckAlert(view.settings.crosscheck, groups, upstreams, profiles);
      const alerts = state.alerts
        .map((a) => {
          const detail = api(`/alerts/${a.id}`) as AlertDetail;
          return {
            ...a,
            id: String(a.id),
            name: display(a.title),
            checks: alertChecks.get(a.id),
            overlaps: overlaps.get(a.dedupe_key),
            history: detail.history,
            history_dropped: detail.history_dropped,
          };
        })
        .sort((a, b) => severityRank[b.severity] - severityRank[a.severity] || Date.parse(b.last_seen) - Date.parse(a.last_seen));
      const edgeDns = view.settings.edge_dns;
      const reportedEndpoints = (online: boolean) => [
        ...(edgeDns?.port
          ? [{ id: "dns", proto: "dns" as const, bind: `[::]:${edgeDns.port}`, addresses: online ? [`[::]:${edgeDns.port}`] : [], bound: online }]
          : []),
        ...(edgeDns?.name && edgeDns.dot_port
          ? [{ id: "dot", proto: "dot" as const, bind: `[::]:${edgeDns.dot_port}`, addresses: online ? [`[::]:${edgeDns.dot_port}`] : [], bound: online }]
          : []),
        ...(edgeDns?.name && edgeDns.doh_port
          ? [{ id: "doh", proto: "doh" as const, bind: `[::]:${edgeDns.doh_port}`, addresses: online ? [`[::]:${edgeDns.doh_port}`] : [], bound: online }]
          : []),
      ];
      const edges = state.edges.map(({ def, online, lastSeen }) => {
        const id = required(def.id, "edge ID");
        const gateway = managed.find((d) => d.edge === id && "is_gateway" in d && d.is_gateway);
        return {
          ...def,
          id,
          name: required(def.name, "edge name"),
          online,
          connection: status.edges.find((e) => e.edge === id),
          guard: guardReport(id, online),
          delay: alerts.find((a) => a.edge === id && a.kind === "edge_fw_ack_late" && a.state === "open"),
          // Sample the version reported by each gateway independently of Core.
          edgeVersion: sampleEdgeVersion(id, lastSeen),
          dnsEndpoints: lastSeen ? reportedEndpoints(online) : [],
          lastSeen: heardFrom(online, lastSeen, readAt),
          gatewayId: gateway?.id ?? gatewayOf(state, id) ?? id,
          gateway,
        };
      });
      // A removed controller leaves the Picket gateway in inventory, without UniFi telemetry.
      const unifi = [
        ...managed,
        ...edges.filter((e) => !e.gateway).map((edge) => ({ id: edge.gatewayId, name: edge.name, standalone: edge })),
      ];
      const rules = [...investigation.rules];
      const stationFor = (log: Log) => stations.find((d) => d.edge === log.edge && d.mac === log.device);
      const networkOf = (d: Station) => networks.find((n) => n.id === asClient(d).network_id && n.edge === d.edge);
      const parent = (d: Station) =>
        managed.find((p) => p.edge === d.edge && p.mac === (d.uplink?.ap_mac || d.uplink?.switch_mac));
      const edge = (id: string) => state.edges.find((e) => e.def.id === id)?.def.name || id;
      const active = (id: string) => status.edges.find((e) => e.edge === id)?.state === "active";
      const lookups = resolved("lookups").map((p) => ({ ...p, waiting: plugins.waiting(String(p.values.module)) }));
      return {
        ...catalog,
        readAt,
        display,
        identity: core,
        adminUrl, gatewayUrl,
        version: core.version,
        safety,
        settings: {
          ...view,
          settings: { ...view.settings, firewall: { grace_s: graceSeconds ?? defaultGrace } },
          stored: graceSeconds === undefined ? view.stored : [...view.stored, "firewall.grace_s"],
        },
        providers: resolved("providers").map((p) => ({ ...p, waiting: plugins.waiting(String(p.values.source)) })),
        plugins: plugins.list().map((p) => ({ ...p, id: p.module, name: p.name ?? p.module })),
        groups,
        lookups,
        upstreams,
        pendingProfile: (device: Station) => device.edge === EDGE_HOME ? profiles.find((p) => p.id === pendingProfiles.get(device.mac)) : undefined,
        grantRequest: (device: Station) => device.edge === EDGE_HOME && grantRequests.get(device.mac),
        allowsFor: (device: Station) =>
          investigation.allows.filter(
            (a) =>
              a.edge === device.edge && a.device === device.mac && a.state === "active" && Date.parse(a.expires_at) > Date.now(),
          ),
        // Results are domain checks and may cover multiple requests. Never assign
        // the verdict to an individual response based on its name alone.
        latestCheck: (log: Log) =>
          checks.find(
            (r) =>
              r.name.replace(/\.$/, "").toLowerCase() === log.qname.replace(/\.$/, "").toLowerCase() && r.qtype === log.qtype,
          ),
        listed: LISTED,
        edges,
        rules,
        clients,
        unifi,
        managed,
        networks,
        stations,
        profiles,
        browserLists(profile: Profile) {
          // The demo API returns a relative root. Use the example host for copyable offline URLs.
          const sources = [...(profile.allow ?? []), ...(profile.block ?? [])];
          if (!downloads || !sources.some((id) => browserBundles.has(id))) return null;
          const base = downloads + "/lists/profiles/" + encodeURIComponent(profile.id);
          return { not_covered_by_dns: base + ".txt", all: base + "-all.txt" };
        },
        upstreamGroups: catalog.groups,
        lookupProviders: lookups.map(({ id, name, values: v }) => ({
          id,
          name,
          scope: {
            include_bundles: v.include_bundles as string[],
            exclude_bundles: v.exclude_bundles as string[],
            qtypes: v.qtypes as string[],
          },
        })),
        feeds,
        bundles,
        dnsBundles: bundles.map((b) => ({
          ...b, feeds: b.feeds?.filter(includesDns),
        })),
        alerts,
        queries: [...queries],
        policies,
        networkOf,
        stationFor,
        parent,
        edge,
        active,
        now: now,
      };
    },
    nextChange(readAt: number) {
      const report = pendingReports[0];
      const pending = [
        ...(report ? [report.at] : []),
        ...(retryAt > readAt ? [retryAt] : []),
        ...[...checkHistory.values()].map((rows) => Date.parse(rows[0]?.t ?? "")).filter((t) => t > readAt),
        ...investigation.reraise.values(),
        ...investigation.allows
          .filter((a) => a.state === "active")
          .map((a) => Date.parse(a.expires_at))
          .filter((t) => t > readAt),
        ...state.bundles.flatMap((b) =>
          b.next ? [b.next.builtAt, b.next.publishedAt, b.next.appliedAt].filter((t) => t > readAt) : [],
        ),
      ];
      return pending.length ? Math.min(...pending) : undefined;
    },
    savePolicy(n: Net, policy: PolicyRow["policy"]) {
      request("network-policies", { generation: n.generation, edge: n.edge, policy }, "PUT");
    },
    pendingEdges() {
      return pendingEdges;
    },
    addEdge(name: string, key: string) {
      if (state.edges.some((e) => e.def.key?.replace(/=$/, "") === key)) throw new Error("This key is already registered.");
      checkName("unifi", name);
      const id = "gw-" + demoId().slice(0, 8);
      const intent = { id, name, key };
      const { effective } = api("/edge-drafts/resolve", "POST", intent) as ResolvedView;
      intents(state, "edges").set(id, intent);
      const status = { conditions: [], dns_endpoints: [], edge: id, guard: null, last_seen: null, online: false, alert_after_s: 300, offline_since: null };
      state.edges.push({
        def: { ...(effective as EdgeDef), ...intent, status, created_at: new Date().toISOString() },
        online: false,
        lastSeen: 0,
      });
      this.dismissEdge(key);
      return id;
    },
    dismissEdge(key: string) {
      pendingEdges = pendingEdges.filter((p) => p.key !== key);
    },
    removeEdge(id: string) {
      const proxy = catalog.proxies.find((p) => p.values.reachableEdges?.includes(id));
      if (proxy) throw new Error("Remove this gateway from " + proxy.name + " before deleting it.");
      // Forget this controller's inventory and bindings, keeping the query history.
      state.edges = state.edges.filter((e) => e.def.id !== id);
      Reflect.deleteProperty(state.unifi.controllers, id);
      state.unifi.bindings = state.unifi.bindings.filter((b) => b.edge !== id);
      intents(state, "edges").delete(id);
      for (const a of state.alerts) {
        if (a.edge !== id || !["edge_offline", "guard_missing"].includes(a.kind)) continue;
        investigation.reraise.delete(a.id);
        if (a.state === "open")
          investigation.history.get(a.id)?.push({ change: "resolved", at: new Date().toISOString(), detail: null });
        a.state = "resolved";
        a.resolved_by_hand = false;
      }
    },
    rename(d: Station, name: string) {
      request("writes", {
        generation: d.generation,
        edge: d.edge,
        op: { ["adoption" in d ? "rename_device" : "rename_client"]: { mac: d.mac, name } },
      });
    },
    createFeed(f: FeedDef & { id: string }) {
      checkName("feeds", required(f.name, "feed name"));
      const file = f.provider ? f.file?.trim() : null;
      if (f.provider) {
        if (!file) throw new Error("Enter a provider file.");
        if (feedFiles(f.provider).some((feed) => feed.file === file)) {
          throw new Error("Another feed already uses this provider file.");
        }
        checkFeedLimit(f.provider, 1);
      }
      state.feeds.push({ ...f, file, system: false });
    },
    /** The id that Core gives a new feed of the provider for the file. */
    newFeedId(provider: string, file: string) {
      return fileFeedId(provider, file.trim());
    },
    trialStarted(profile: string, bundle: string) {
      return trialStarted(state, profile, bundle);
    },
    startTrial(profile: string, feed: string) {
      const p = required(state.profiles.find((p) => p.id === profile), "profile");
      const f = required(state.feeds.find((f) => f.id === feed), "feed");
      if (f.enabled === false || !acceptsFeed("block", f.format)) throw new Error("Choose an enabled feed for a block bundle.");
      const trials = p.trial_bundles ?? [];
      const id = trimTrailingHyphens(`trial-${feed}`.slice(0, 52)) + "-" + demoId().slice(0, 8);
      const base = required(f.name, "feed name").trim();
      let name = base;
      let i = 2;
      while (state.bundles.some((b) => b.def.name?.trim().toLowerCase() === name.toLowerCase()))
        name = `${base} (${i++})`;
      // A rejected profile save must not leave a generated bundle behind.
      this.editProfile(profile, { trial_bundles: [...trials, id] });
      this.createBundle({ id, name, purpose: "block", feeds: [{ feed }], trial_profile: profile });
    },
    promoteTrial(profile: string, bundle: string, into: string) {
      const p = required(state.profiles.find((p) => p.id === profile), "profile");
      const source = required(state.bundles.find((b) => b.def.id === bundle), "trial bundle").def;
      const target = required(state.bundles.find((b) => b.def.id === into), "block bundle");
      if (!p.trial_bundles?.includes(bundle) || !p.block?.includes(into) || target.def.trial_profile || target.def.purpose !== "block")
        throw new Error("Check the trial and destination bundle.");
      const feeds = target.def.feeds ?? [];
      const added = source.feeds?.filter((m) => !feeds.some((f) => f.feed === m.feed)) ?? [];
      if (!added.length) throw new Error("This bundle already includes the trial feeds.");
      this.editProfile(profile, { trial_bundles: p.trial_bundles.filter((id) => id !== bundle) });
      target.def.feeds = [...feeds, ...added];
      startBuild(state, target, Date.now());
      refreshChecks();
    },
    createBundle(def: DemoBundle["def"] & { id: string }) {
      checkName("bundles", required(def.name, "bundle name"));
      const b = { def, head: hex(def.id), builtAt: Date.now(), built: {}, runs: {} };
      state.bundles.push(b);
      refreshChecks();
      startBuild(state, b, Date.now());
    },
    picketRules: (feed: string) => api("/feeds/" + feed + "/picket-rules") as PicketRule[],
    switchPicketRule(feed: string, rule: string, on: boolean) {
      api("/feeds/" + feed + "/picket-rules/" + rule, "PUT", { on });
      refreshChecks();
      return on ? "Rule switched on" : "Rule switched off";
    },
    feedSettings(id: string) {
      return (api("/feeds/" + id + "/resolved") as ResolvedView).stored as FeedDef;
    },
    editFeed(id: string, changes: FeedDef) {
      if (changes.name !== undefined) checkName("feeds", changes.name, id);
      const path = "/feeds/" + id;
      const view = api(path + "/resolved") as ResolvedView;
      api(path, "PUT", { ...(view.stored as object), ...changes });
      refreshChecks();
    },
    profileView(id: string) {
      const view = id
        ? api("/profiles/" + id + "/resolved") as ResolvedView
        : api("/profile-drafts/resolve", "POST", {}) as ResolvedView;
      return settingsView<ProfileDef>(view);
    },
    editProfile(id: string, changes: ProfileSettings) {
      if (changes.name !== undefined) checkName("profiles", changes.name, id);
      if (changes.dns_name !== undefined) checkDnsName(changes.dns_name, id);
      const next = { ...this.profileView(id).stored, ...changes };
      const wasEnabled = state.profiles.find((p) => p.id === id)?.temporary_allows?.self_service;
      api("/profiles/" + id, "PUT", profileBody(next));
      if (changes.trial_bundles) releaseTrials(id);
      if (wasEnabled && !state.profiles.find((p) => p.id === id)?.temporary_allows?.self_service) {
        // Simulate policy activation on connected edges. IP allows only carry a device, not a profile.
        const clients = request("clients") as Station[];
        for (const a of investigation.allows) {
          if (a.state !== "active" || !state.edges.some((e) => e.def.id === a.edge && e.online)) continue;
          const client = clients.find((c) => c.edge === a.edge && c.mac === a.device);
          if (a.profile === id || client?.effective.some((e) => e.ordinary.profile === id)) {
            a.state = "revoked";
            a.ended_at = new Date().toISOString();
            a.revoke_pending = false;
          }
        }
      }
      refreshChecks();
    },
    createProfile(profile: ProfileSettings & { name: string; dns_name: string }) {
      checkName("profiles", profile.name);
      checkDnsName(profile.dns_name);
      // UniFi group names and list URLs use this immutable label. A renamed profile
      // can free up its DNS name while its original group still exists.
      let id = profile.dns_name;
      let i = 2;
      while (id === "new" || !isProfileId(id) || state.profiles.some((p) => p.id === id)) {
        const suffix = `-${i++}`;
        id = trimTrailingHyphens(profile.dns_name.slice(0, 63 - suffix.length)) + suffix;
      }
      api("/profiles", "POST", profileBody({ ...profile, id }));
      refreshChecks();
      return id;
    },
    editBundle(id: string, name: string, changes?: Pick<DemoBundle["def"], "feeds" | "hot_max_mib" | "ignore" | "picket_off">) {
      checkName("bundles", name, id);
      const def = required(state.bundles.find((b) => b.def.id === id), "bundle").def;
      api("/bundles/" + id, "PUT", { ...def, ...changes, name });
      refreshChecks();
    },
    remove(page: "feeds" | "profiles" | "bundles", id: string) {
      if (page === "profiles") {
        api("/profiles/" + id, "DELETE");
        releaseTrials(id);
        refreshChecks();
        return;
      }
      if (page === "feeds") {
        const feed = state.feeds.find((f) => f.id === id);
        api("/feeds/" + id, "DELETE");
        const provider = catalog.providers.find((p) => p.id === feed?.provider);
        if (provider && feed?.file) {
          provider.values = { ...provider.values, omit: excludeFile(provider.values.omit, feed.file) };
        }
        const i = captured.findIndex((f) => f.feed === id);
        if (i >= 0) captured.splice(i, 1);
        investigation.rules = investigation.rules.filter((r) => r.feed !== id);
        mispTypes.delete(id);
        files.delete(id);
        refreshChecks();
        return;
      }
      if (usesReference(safety, id)) throw new Error("Remove this reference bundle from Settings → Safety checks first.");
      if (lookupUsers(id).length) throw new Error("Remove this bundle from lookup provider scope first.");
      // The offline API only supplies PUT for bundles.
      const b = state.bundles.find((b) => b.def.id === id);
      if (!b || b.def.system || bundleInUse(id))
        throw new Error("Remove this bundle from its profiles first.");
      state.bundles = state.bundles.filter((x) => x !== b);
      refreshChecks();
    },
    explain(bundle: string, l: { qname: string; qtype: string; source_addr?: string }) {
      const params = new URLSearchParams({ name: l.qname, qtype: l.qtype });
      if (l.source_addr) params.set("source_addr", l.source_addr);
      return api("/bundles/" + bundle + "/explain", "GET", undefined, params) as Explanation;
    },
    /** `edited`: the rows of Records with their changes, which leave records without a row alone. */
    importRules(feed: string, rules: ImportedRule[], replace: boolean, source?: string, edited = false) {
      const { provider, format } = required(state.feeds.find((f) => f.id === feed), "feed");
      if (provider && replace) throw new Error("Provider feeds only support merging.");
      const previous = investigation.rules.filter((r) => r.feed === feed);
      const known = new Set(previous.map((r) => r.text));
      const entries = replace ? rules : rules.filter((r) => !known.has(r.text));
      if (!replace && !entries.length) return 0;
      if (!provider && format && format !== "misp-warninglist") {
        updateManualFeedSource({ files, feed, format, previous, entries, known, replace, source });
      }
      const mispType = entries[0]?.mispType ?? rules[0]?.mispType;
      if (format === "misp-warninglist" && mispType) mispTypes.set(feed, mispType);
      if (replace) investigation.rules = investigation.rules.filter((r) => r.feed !== feed);
      appendImportedRules(investigation, seen, feed, previous, entries, replace);
      const at = Date.now();
      recordImportTotals({ state, feed, provider, previous, entries, replace, whole: replace && !edited, at });
      refreshChecks();
      for (const b of state.bundles) {
        if (b.def.feeds?.some((m) => m.feed === feed)) startBuild(state, b, at);
      }
      return entries.length;
    },
    previewIgnore({ feed, rule, bundle, name }: { feed: string; rule: string; bundle?: string; name?: string }) {
      const params = new URLSearchParams({ feed, rule });
      if (bundle) params.set("bundle", bundle);
      if (name) params.set("name", name);
      return api("/ignore-preview", "GET", undefined, params) as IgnorePreview;
    },
    /** Returns the warnings of the save. */
    addRule(feed: string, text: string): string[] {
      const saved = api("/feeds/" + feed + "/file/lines", "POST", { lines: [text] }) as SaveResult;
      if (saved.changed) {
        const rule = investigation.rules.at(-1);
        if (rule?.feed === feed) seen.set(rule, new Date().toISOString());
        const file = files.get(feed);
        if (file !== undefined) files.set(feed, appendSource(file, text));
        refreshChecks();
      }
      return saved.warnings.map((w) => w.message);
    },
    edgeView(id: string) {
      const view = api("/edges/" + id + "/resolved") as ResolvedView;
      return settingsView<EdgeDef>(view);
    },
    saveEdge(id: string, draft: EdgeDef, applyDevice?: () => void) {
      if (draft.name !== undefined) checkName("unifi", draft.name, id);
      // Resolve the draft as the simulator does, and retain just the overrides.
      const edge = required(state.edges.find((e) => e.def.id === id), "edge");
      const view = api("/edge-drafts/resolve", "POST", draft) as ResolvedView;
      // Validate and resolve the whole edge before committing either half of a gateway edit.
      applyDevice?.();
      intents(state, "edges").set(id, { ...draft, id });
      edge.def = { ...edge.def, ...(view.effective as EdgeDef), id };
    },
    updateAlert(id: string, action: "resolve" | "reopen" | "delete") {
      if (action === "delete") api("/alerts/" + id, "DELETE");
      else {
        api("/alerts/" + id + "/" + action, "POST");
        const alert = state.alerts.find((a) => a.id === Number(id));
        if (action === "resolve" && alert?.kind === "guard_missing") investigation.reraise.set(alert.id, Date.now() + 8000);
      }
    },
    decideUpdate(feed: { id: string; status: FeedStatus }, action: "accept" | "discard") {
      const run = required(feed.status.pending_update, "pending update");
      api(`/feeds/${feed.id}/runs/${run.run}/${action}`, "POST", { blob: run.blob });
    },
    assign(d: Station, profile: string, allowed: string[]) {
      const preservePending = d.edge === EDGE_HOME && pendingProfiles.get(d.mac) === profile;
      request("writes", {
        generation: d.generation,
        edge: d.edge,
        op: {
          set_profiles: { mac: d.mac, profile: preservePending ? d.profiles[0] ?? null : profile || null, allowed },
        },
      });
      if (d.edge === EDGE_HOME && !preservePending) pendingProfiles.delete(d.mac);
    },
    assignNetwork(n: Net, profile: string, allowed: string[]) {
      const primary = n.bindings.find((b) => !b.additional);
      const extras = n.bindings.filter((b) => b.additional);
      const network = { generation: n.generation, edge: n.edge, object: n.id };
      const change = profile
        ? {
            upsert: [
              { ...network, id: primary?.id, profile },
              ...allowed.map((id) => ({
                ...network,
                id: extras.find((b) => b.profile === id)?.id,
                profile: id,
                additional: true,
              })),
            ],
            delete: extras.filter((b) => !allowed.includes(b.profile)).map((b) => b.id),
          }
        : { delete: n.bindings.map((b) => b.id) };
      request("bindings", { base: Object.fromEntries(n.bindings.map((b) => [b.id, b.profile])), ...change });
    },
  };
}
export type Session = ReturnType<typeof session>;
export type Data = ReturnType<Session["read"]>;
export type Feed = Data["feeds"][number];
export const feedCount = (f: Feed) => (f.status.totals.dns ?? 0) + (f.status.totals.ip ?? 0) + (f.status.totals.browser ?? 0);
export type Alert = Data["alerts"][number];

// A historic alert for the same feed must never act on a different update.
export function matchesUpdate(alert: Alert, feed: Feed, run?: number) {
  return (
    run != null &&
    alert.kind === "feed_held" &&
    alert.feed === feed.id &&
    (alert.details as { run?: number } | null)?.run === run
  );
}

export function providerFailure(alerts: Alert[], provider: string) {
  return alerts.find((a) => a.state === "open" && a.kind === "feed_provider_down" && a.feed_provider === provider);
}

export type Bundle = Data["bundles"][number];

export function sampleRandom(id: string) {
  let n = 1;
  for (const c of id) n = (n * 31 + c.charCodeAt(0)) >>> 0;
  return () => {
    n = (Math.imul(n, 1664525) + 1013904223) >>> 0;
    return n / 4294967296;
  };
}

// Illustrative daily totals, only for the proposed historical view. Work backwards from
// the demo count so each day's additions, removals and balance agree for every range.
export function history(id: string, total: number, days: number) {
  const random = sampleRandom(id);
  let end = total;
  return Array.from({ length: days }, (_, i) => {
    const scale = end * 0.006;
    const added = Math.round(scale * random() ** 2 * (i % 12 === 3 ? 3 : 1.3));
    const removed = Math.round(scale * random() ** 2 * (i % 18 === 9 ? 2 : 1));
    const row = { added, removed, total: end, time: now - i * 86400000 };
    end = end - added + removed;
    return row;
  }).reverse();
}
