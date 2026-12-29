import { required } from "./required";
import { hasControlCharacter, MAX_PASSWORD_BYTES, passwordByteLength } from "../src/lib/password";
// The demo's System area (DESIGN §10, area 5): what Overview, Status, Settings, Secrets, History
// and the password form read and save, in core's shapes. Settings are kept per stored key the way
// core keeps them; secrets can be stored and deleted, and a delete is refused while a provider
// names the secret; the password can be changed. A backup is refused: the demo has no instance
// to back up, and recovery history is empty.
// Charts of core's own resources get plausible values, so limits and headroom have something to
// show. Nothing here pretends a change it does not make: what it cannot do is refused.
import { durationSecs, edgeRetentionH } from "../src/test/local-core";
import type { components } from "../src/api/schema";
import type { SecretView } from "../src/api/types";
import { PROXIES, SQS_QUEUES } from "./connections";
import { feedEntries, hex, iso, lastSeenOf, type DemoState } from "./seed";
import { providerView } from "../src/test/feed-core";
import { feedBlocks, savedIntent } from "./lists";
import { parseCoreDuration } from "../src/lib/duration";
import { rangeOf } from "./window";
import { rotateControllersForSecret } from "./unifi";
import openapi from "../src/api/openapi.json";

interface Answer {
  status: number;
  body: unknown;
}
type Inner = (s: DemoState, method: string, rawPath: string, q: URLSearchParams, body: unknown, now: number) => Answer;
type Rec = Record<string, unknown>;

const ok = (body: unknown): Answer => ({ status: 200, body });
const done: Answer = { status: 204, body: undefined };
const refuse = (status: number, code: string, message: string, issues?: unknown[]): Answer => ({ status, body: { error: { code, message, ...(issues ? { issues } : {}) } } });
const page = <T>(items: T[]) => ({ items, next_cursor: null });

type Queue = Omit<components["schemas"]["QueueRow"], "dropped">;

function lightQueue(id: string, name: string, ready: number): Queue {
  return {
    id, name, lane: "light", ready, delayed: 0, in_flight: 0, oldest_ready_s: ready ? 2 : null,
    status: { state: ready ? "ready" : "idle", waiting_reason: null },
  };
}

const RUNNING_JOB = {
  kind: "feed_ingest", name: "Feed ingest", target: "hagezi-tif", priority: 1, base_priority: 1,
  phase: "Read feed entries", completed_steps: 2, wait_ms: 5,
};
const HEAVY_LANE: Queue = {
  id: "heavy", name: "Heavy lane", lane: "heavy", ready: 0, delayed: 0, in_flight: 1,
  oldest_ready_s: null, status: { state: "running", waiting_reason: null },
};
// Heavy kinds have their own detail view, even when no work of that kind is queued.
const IDLE_HEAVY_KINDS = [
  ["bundle_build", "Bundle builds and compaction"], ["feed_store_maintenance", "Feed store maintenance"],
  ["feed_rebuild", "Feed store rebuilds"], ["retention", "Retention"], ["feed_reingest", "Feed re-ingest"],
  ["feed_confirm", "Feed confirmations"], ["feed_regate", "Feed gate checks"], ["feed_accept", "Accepted feed runs"],
  ["feed_expire", "Feed expiry"], ["feed_import", "Feed imports"], ["feed_purge", "Feed purges"],
  ["browser_list", "Browser list builds"], ["tier_dry_run", "Tier dry runs"], ["cold_share", "Cold share checks"],
  ["warnings_recheck", "Warning checks"], ["warnings_resolve", "Warning resolution"], ["verdict_base", "Verdict set bases"],
  ["verdict_delta", "Verdict set deltas"],
] as const;
const QUEUE_ROWS: Queue[] = [
  lightQueue("light", "Light lane", 2), HEAVY_LANE,
  lightQueue("crosscheck", "Cross-check", 0), lightQueue("dnssec", "DNSSEC validation", 6),
  lightQueue("lookup", "Async lookups", 0), lightQueue("attribution", "Log analysis", 14),
  lightQueue("feed_check", "Feed checks", 0), lightQueue("retro_match", "Retro-match", 0),
  { ...HEAVY_LANE, id: RUNNING_JOB.kind, name: RUNNING_JOB.name },
  ...IDLE_HEAVY_KINDS.map(([id, name]): Queue => ({
    ...HEAVY_LANE, id, name, in_flight: 0, status: { state: "idle", waiting_reason: null },
  })),
];

function queues(s: DemoState, q: URLSearchParams, now: number, id?: string): Answer {
  const waitingFor = (queue: Queue) => queue.lane === "heavy" ? s.waitingJobs.filter(job => queue.id === "heavy" || job.kind === queue.id) : [];
  const rows = QUEUE_ROWS.map((queue): Queue => {
    if (["attribution", "retro_match"].includes(queue.id)) return { ...queue, sampled_at: iso(now) };
    const waiting = waitingFor(queue);
    if (!waiting.length) return queue;
    const oldest = Math.floor(Math.max(...waiting.map(job => job.wait_ms)) / 1000);
    return { ...queue, ready: waiting.length, oldest_ready_s: oldest, status: queue.in_flight ? queue.status : { state: "ready", waiting_reason: null } };
  });
  const row = rows.find(queue => queue.id === id);
  if (id !== undefined && !row) return refuse(404, "not_found", "unknown queue");
  const parsed = rangeOf(q, now);
  if (!parsed.ok) return parsed.answer;
  const dropped = { window_s: parsed.range.spanS, by_reason: {} };
  if (!row) return ok(rows.map(queue => ({ ...queue, dropped })));
  const running = row.in_flight > 0 ? RUNNING_JOB : null;
  const detail: components["schemas"]["QueueDetail"] = {
    ...row, dropped, retries: 0, next_retry: null,
    wait_ms: running?.wait_ms ?? null, run_ms: null,
    heavy: row.lane === "heavy" ? { running, waiting: waitingFor(row).slice(0, 100), waiting_total: row.ready } : null,
  };
  return ok(detail);
}

const MIB = 1024 * 1024;
const DEMO_CORE_DISK_SIZE = 49_000 * MIB;
const DEMO_CORE_DISK_LOW = Math.max(2 * 1024 * MIB, Math.floor(DEMO_CORE_DISK_SIZE * 0.1));
const DEMO_CORE_CGROUP_LIMIT = 2_048 * MIB;
const DEMO_CORE_HOST_MEM = 8_192 * MIB;
const DEMO_EDGE_CGROUP_LIMIT = 810 * MIB;
const DEMO_EDGE_HOST_MEM = 3_000_000_000;
const DEMO_EDGE_MEM_LOW = 512 * MIB;

interface SystemState {
  /** The settings as stored: core's captured ones with the demo's saves applied. */
  settings: Rec;
  /** The captured settings, for a key that is reset. */
  fresh: Rec;
  /** The keys stored (`SettingsView.stored`): a key not listed follows its default. */
  stored: Set<string>;
  secrets: { name: string; has_value: boolean }[];
  account: {
    theme: "light" | "dark" | null;
    compact_rows: boolean;
    initial_password: boolean;
    password_changed_at: string | null;
  };
}

const states = new WeakMap<DemoState, SystemState>();
const capListeners = new WeakMap<DemoState, (cap: number) => void>();

/** Registers a callback invoked immediately when `PUT /settings` changes `alerts.evidence_per_alert`. */
export function onEvidenceCapChange(s: DemoState, fn: (cap: number) => void): void {
  capListeners.set(s, fn);
}

/** Effective `alerts.evidence_per_alert` setting for `s` (Core default: 1000, min: 2). */
export function getEvidencePerAlert(s: DemoState): number {
  const st = states.get(s);
  const rawSettings = st ? st.settings : (s.fixtures["/settings"] as { settings?: Rec } | undefined)?.settings;
  const alerts = rawSettings?.alerts as Rec | undefined;
  const limit = alerts?.evidence_per_alert;
  return typeof limit === "number" && Number.isFinite(limit) && limit >= 2 ? Math.floor(limit) : 1000;
}

/** Effective `edge_dns` listener settings for `s` (ports + encrypted DNS hostname). */
export function getEdgeDns(s: DemoState): { port: number | null; dot_port: number | null; doh_port: number | null; name: string | null } {
  const st = states.get(s);
  const rawSettings = st ? st.settings : (s.fixtures["/settings"] as { settings?: Rec } | undefined)?.settings;
  const dns = rawSettings?.edge_dns as Rec | undefined;
  const portOf = (v: unknown) => typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 65535 ? v : null;
  const name = typeof dns?.name === "string" && dns.name.trim() !== "" ? dns.name.trim() : null;
  return {
    port: portOf(dns?.port),
    dot_port: portOf(dns?.dot_port),
    doh_port: portOf(dns?.doh_port),
    name,
  };
}

function system(s: DemoState): SystemState {
  let st = states.get(s);
  if (!st) {
    const view = s.fixtures["/settings"] as { settings: Rec; stored: string[] };
    const fresh = structuredClone(view.settings);
    st = {
      fresh,
      settings: structuredClone(fresh),
      // The name this page answers to is the demo's own (network.ts `webNames`), set there.
      stored: new Set([...view.stored, "web.names"]),
      secrets: DEMO_SECRETS.map((name) => ({ name, has_value: name !== "quad9_key" })),
      account: { theme: null, compact_rows: false, initial_password: false, password_changed_at: iso(s.startedAt) },
    };
    states.set(s, st);
  }
  return st;
}

/** Core's log retention for every edge, from the demo's settings as they are now (edges/render.rs `log_retention_h`). */
export function demoRetentionH(s: DemoState): number {
  const retention = system(s).settings.retention as { short_term?: string } | undefined;
  return edgeRetentionH(retention?.short_term);
}

/**
 * The demo's stored secrets: enough (52) that the secret picker shows the many-secrets case, one
 * without a value (`quad9_key`). The GitHub provider uses `github_token`.
 */
export const DEMO_SECRETS = [
  "github_token",
  "unifi_key",
  "quad9_key",
  "proxy-user",
  "proxy-password",
  "threat_api_token",
  "feed_api_key",
  "aws_access_key_id",
  "aws_secret_key",
  ...["abuseipdb", "alienvault", "censys", "crowdsec", "greynoise", "hybrid_analysis", "ipinfo", "maxmind", "misp", "opencti", "phishtank", "pulsedive", "safebrowsing", "securitytrails", "shodan", "spamhaus", "threatfox", "urlhaus", "urlscan", "virustotal", "whoisxml"].map((v) => `${v}_key`),
  ...["cabin", "home", "office"].flatMap((site) => [`${site}-proxy-user`, `${site}-proxy-password`]),
  ...["partner_a", "partner_b", "partner_c", "partner_d", "partner_e", "partner_f", "partner_g"].map((p) => `${p}_feed_token`),
  ...["s3_lists", "sqs_lists", "sqs_staging"].flatMap((q) => [`${q}_access_key`, `${q}_secret_key`]),
  "webhook_signing_key",
  "nextdns_api_key",
];

/** The settings core stores as one value each although they are objects (settings.rs `KEYS`). The cross-check is stored per field (#71). */
const WHOLE = new Set(["resolver"]);

/** Keys deeper in a section that core stores whole although they may be objects (settings.rs `KEYS`). */
const WHOLE_PATHS = new Set(["alerts.delays", "web.tls"]);

/** Applies a nested partial settings object the way core does: each named key replaced, `null` back to the default (`{"crosscheck": null}`: each of its fields). */
function applyPatch(st: SystemState, patch: Rec) {
  for (const [section, v] of Object.entries(patch)) {
    if (WHOLE.has(section) || v === null || typeof v !== "object" || Array.isArray(v)) replaceSection(st, section, v);
    else patchSection(st, section, v as Rec);
  }
}

/**
 * What a reset (`null`) brings back: core's code default for the key, as its OpenAPI document
 * states it; the captured value only where the document states none. A captured value may itself
 * be set there (the demo's web port), so it is not the default.
 */
function defaultFor(key: string, captured: unknown): unknown {
  const def = settingsDefault(key);
  return structuredClone(def === undefined ? captured : def);
}

type SchemaNode = { $ref?: string; default?: unknown; properties?: Record<string, SchemaNode>; allOf?: SchemaNode[] };
const SCHEMAS = (openapi as unknown as { components: { schemas: Record<string, SchemaNode> } }).components.schemas;
const deref = (n: SchemaNode | undefined): SchemaNode | undefined => {
  if (n?.$ref) return deref(SCHEMAS[n.$ref.split("/").at(-1) ?? ""]);
  return n?.allOf?.length === 1 ? deref(n.allOf[0]) : n;
};

/** The default the OpenAPI document states for a settings key: a parent's default names its fields, else the field's own. */
function settingsDefault(key: string): unknown {
  let node: SchemaNode | undefined = SCHEMAS.Settings;
  let value: unknown = undefined;
  for (const part of key.split(".")) {
    const next: SchemaNode | undefined = deref(node)?.properties?.[part];
    const fromParent = value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Rec)[part] : undefined;
    value = fromParent !== undefined ? fromParent : (next?.default ?? deref(next)?.default);
    node = next;
  }
  return value;
}

/** A key stored whole, or a section reset (`null`): its value replaced, its stored keys with it. */
function replaceSection(st: SystemState, section: string, v: unknown) {
  st.settings[section] = v === null ? defaultFor(section, st.fresh[section]) : v;
  markStored(st, section, v !== null);
}

/** Records a key as stored, or (with every key under it) as following its default. */
function markStored(st: SystemState, key: string, stored: boolean) {
  for (const k of st.stored) if (k === key || k.startsWith(`${key}.`)) st.stored.delete(k);
  if (stored) st.stored.add(key);
}

/** A section's fields, each stored or (`null`) back to its default: nested groups down to the keys core declares (`dnssec.audit.enabled`), a key stored whole (`alerts.delays`) as one. */
function patchSection(st: SystemState, section: string, fields: Rec) {
  st.settings[section] = patched(st, section, st.settings[section] as Rec | undefined, st.fresh[section] as Rec | undefined, fields);
}

function patched(st: SystemState, path: string, current: Rec | undefined, fresh: Rec | undefined, fields: Rec): Rec {
  const now = { ...current };
  for (const [field, value] of Object.entries(fields)) {
    const key = `${path}.${field}`;
    // A group of keys (`dnssec.audit`) is walked to the keys in it.
    if (value !== null && typeof value === "object" && !Array.isArray(value) && !WHOLE_PATHS.has(key)) {
      now[field] = patched(st, key, now[field] as Rec | undefined, fresh?.[field] as Rec | undefined, value as Rec);
      continue;
    }
    now[field] = value === null ? defaultFor(key, fresh?.[field]) : value;
    markStored(st, key, value !== null);
  }
  return now;
}

function isPortInRange(v: unknown, min: number): boolean {
  return typeof v === "number" && Number.isInteger(v) && v >= min && v <= 65_535;
}

function settingError(id: string, message: string) {
  return { severity: "error", entity: "settings", id, field: null, code: "bad_setting", message };
}

function corePortIssues(patch: Rec, issues: unknown[]) {
  for (const key of ["web.port", "downloads.port", "downloads.http_port", "edge_api.port"]) {
    const [section, field] = key.split(".");
    if (!section || !field) continue;
    const v = (patch[section] as Rec | null | undefined)?.[field];
    if (v !== undefined && v !== null && !isPortInRange(v, 1)) {
      issues.push(settingError(key, `${key} must be a port from 1 to 65535`));
    }
  }
}

function resolveMetricsField(patchVal: unknown, currentVal: unknown, key: string): unknown {
  if (patchVal === undefined) return currentVal;
  if (patchVal === null) return defaultFor(key, undefined);
  return patchVal;
}

function metricsPortIssues(patch: Rec, current: Rec, issues: unknown[]) {
  const metricsPatch = patch.metrics as Rec | null | undefined;
  const metricsCurrent = current.metrics as Rec | undefined;
  const metricsEnabled = resolveMetricsField(metricsPatch?.enabled, metricsCurrent?.enabled, "metrics.enabled") === true;
  const metricsPort = resolveMetricsField(metricsPatch?.port, metricsCurrent?.port, "metrics.port");
  const portPatched = metricsPatch?.port !== undefined && metricsPatch.port !== null;
  const min = metricsEnabled ? 1 : 0;
  if (portPatched && !isPortInRange(metricsPort, min)) {
    issues.push(settingError("metrics.port", `metrics.port must be a port from ${min} to 65535`));
  } else if (!portPatched && metricsEnabled && !isPortInRange(metricsPort, 1)) {
    issues.push(settingError("metrics.port", "metrics.port must be a port from 1 to 65535"));
  }
}

function retentionIssues(patch: Rec, issues: unknown[]) {
  for (const field of ["short_term", "long_term"] as const) {
    const v = (patch.retention as Rec | null | undefined)?.[field];
    if (v === undefined || v === null) continue;
    const secs = typeof v === "string" ? durationSecs(v) : null;
    if (secs === null || secs < 3600 || secs > 366 * 86_400) {
      issues.push(settingError(`retention.${field}`, `retention.${field}: a retention window must be between 1h and 366d`));
    }
  }
}

/** What core refuses of a settings patch, as far as the demo checks: invalid ports or retention durations. */
function settingsIssues(patch: Rec, current: Rec) {
  const issues: unknown[] = [];
  corePortIssues(patch, issues);
  metricsPortIssues(patch, current, issues);
  retentionIssues(patch, issues);
  return issues;
}

/** The secret names a value refers to as `${secret:name}`. */
function refs(value: unknown, out = new Set<string>()): Set<string> {
  if (typeof value === "string") for (const m of value.matchAll(/\$\{secret:([^}]*)\}/g)) out.add(m[1] ?? "");
  else if (Array.isArray(value)) for (const v of value) refs(v, out);
  else if (value !== null && typeof value === "object") for (const v of Object.values(value)) refs(v, out);
  return out;
}

/**
 * The demo's GitHub provider signs in with a stored token, so one secret is in use. A provider
 * saved in the demo is what its save set (#70): a token taken out there stays out.
 */
const tokenOf =
  (s: DemoState) =>
  (p: Rec): Rec => {
    const id = typeof p.id === "string" ? p.id : "";
    if (p.module !== "github" || savedIntent(s, "feed-providers", id)) return p;
    return { ...p, config: { ...(p.config as Rec), token: "${secret:github_token}" } };
  };

function offlineCutoffOf(entry: DemoState["edges"][number] | undefined): number | null {
  if (!entry || entry.online) return null;
  const lastSeen = lastSeenOf(entry);
  return lastSeen === null ? -Infinity : Date.parse(lastSeen);
}

function edgePhase(edge: string) {
  if (edge === "e-home") return 0;
  if (edge === "e-office") return 4;
  return 11;
}

/** A chart line of plausible values around `base`, one point per step, aligned to the requested range. */
function line(name: string, labels: Record<string, string>, q: URLSearchParams, now: number, base: number, shape: (i: number, n: number) => number, cutoffMs: number | null = null) {
  const parsed = rangeOf(q, now);
  const step = parsed.ok ? parsed.range.stepS : 900;
  const span = parsed.ok ? parsed.range.spanS : 86_400;
  const endAt = parsed.ok ? parsed.range.to : now;
  const start = parsed.ok && parsed.range.explicit
    ? Math.floor(parsed.range.from / 1000 / step) * step
    : Math.floor((endAt / 1000 - span) / step) * step;
  const end = parsed.ok && parsed.range.explicit
    ? Math.ceil(parsed.range.to / 1000 / step) * step
    : start + Math.ceil(span / step) * step;
  const n = Math.max(1, Math.round((end - start) / step));
  return {
    step,
    line: {
      name,
      labels,
      edge: null,
      points: Array.from({ length: n }, (_, i): [number, number | null] => {
        const ts = start + i * step;
        if (cutoffMs !== null && (ts + step) * 1000 > cutoffMs) return [ts, null];
        return [ts, Math.max(0, Math.round(base * shape(i, n)))];
      }),
    },
  };
}

// An edge-filtered chart represents just that gateway's readings, with null gaps when offline.
function dnsMetric(name: string, q: URLSearchParams, now: number, s: DemoState, base: number, shape: (i: number, n: number) => number, edge = q.get("edge")) {
  if (!edge || edge === "all") return line(name, {}, q, now, base, shape);
  const phase = edgePhase(edge);
  const cutoff = offlineCutoffOf(s.edges.find((e) => e.def.id === edge));
  const made = line(name, { edge }, q, now, base, (i, n) => shape(i + phase, n), cutoff);
  return { ...made, line: { ...made.line, edge } as unknown as typeof made.line };
}

const flat = (wobble: number, phase = 0) => (i: number) => 1 + Math.sin(i * 0.37 + phase) * wobble;
const growing = (by: number) => (i: number, n: number) => 1 + (by * i) / Math.max(1, n - 1);

/** One change in a day's points, as a list that is published once a day has. */
const daily = (i: number) => (i % 96 === 40 ? 1 : 0);
const providerFeeds = (s: DemoState) => s.feeds.filter((f) => f.provider).map((f) => f.id ?? "");

/** A line core keeps per edge: the edge is the line's own, as core answers it. */
function perEdge(name: string, edge: string, q: URLSearchParams, now: number, base: number, shape: (i: number, n: number) => number, labels: Record<string, string> = {}): ReturnType<typeof line> {
  const made = line(name, { edge, ...labels }, q, now, base, shape);
  return { ...made, line: { ...made.line, edge } as unknown as typeof made.line };
}

type Shape = (i: number, n: number) => number;
type Made = (q: URLSearchParams, now: number) => ReturnType<typeof line>[];
/** A series of core's split by one label: each value's size and shape. */
const split = (name: string, label: string, values: Record<string, [base: number, shape: Shape]>): Record<string, Made> => ({
  [name]: (q, now) => Object.entries(values).map(([value, [base, shape]]) => line(name, { [label]: value }, q, now, base, shape)),
});
/** Once or twice a day. */
const seldom = (at: number) => (i: number) => (i % 60 === at ? 1 : 0);
/** What the DNSSEC audit made of Home's answers, by class; Office's queries are not logged whole. */
const AUDITED: [cls: string, outcome: string, base: number][] = [["secure", "", 9], ["insecure", "", 21], ["bogus", "", 0], ["fallback", "secure", 2], ["forward_zone", "", 1], ["edge", "", 1]];

/** The series of core's own state the demo gives values to. Any other series is the inner answer's. */
const CORE_SERIES: Record<string, (q: URLSearchParams, now: number, s: DemoState) => ReturnType<typeof line>[]> = {
  core_rss: (q, now) => [line("core_rss", {}, q, now, 182 * MIB, flat(0.04))],
  core_cpu_ms: (q, now) => {
    const parsed = rangeOf(q, now);
    const step = parsed.ok ? parsed.range.stepS : 900;
    return [line("core_cpu_ms", {}, q, now, Math.round((4_200 * step) / 900), flat(0.5))];
  },
  core_disk_used: (q, now) => [line("core_disk_used", {}, q, now, 2_300 * MIB, growing(0.03))],
  core_disk_free: (q, now) => [line("core_disk_free", {}, q, now, 41_000 * MIB, growing(-0.002))],
  db_bytes: (q, now) => [line("db_bytes", { db: "core" }, q, now, 38 * MIB, growing(0.01)), line("db_bytes", { db: "metrics" }, q, now, 410 * MIB, growing(0.02)), line("db_bytes", { db: "logs" }, q, now, 1_640 * MIB, growing(0.04))],
  core_disk_size: (q, now) => [line("core_disk_size", {}, q, now, 49_000 * MIB, flat(0))],
  core_host_mem_size: (q, now) => [line("core_host_mem_size", {}, q, now, 8_192 * MIB, flat(0))],
  core_host_mem_available: (q, now) => [line("core_host_mem_available", {}, q, now, 5_300 * MIB, flat(0.04))],
  core_cgroup_mem_limit: (q, now) => [line("core_cgroup_mem_limit", {}, q, now, 2_048 * MIB, flat(0))],
  core_host_cpu_count: (q, now) => [line("core_host_cpu_count", {}, q, now, 4, flat(0))],
  // A ratio of a few hundredths, which `line` would round away.
  core_host_cpu_busy_ratio: (q, now) => {
    const made = line("core_host_cpu_busy_ratio", {}, q, now, 70, flat(0.4));
    for (const p of made.line.points) if (p[1] !== null) p[1] /= 1000;
    return [made];
  },
  core_host_zram_mem_used: (q, now) => [line("core_host_zram_mem_used", {}, q, now, 12 * MIB, flat(0.1))],
  ...split("core_host_swap_used", "backing", { disk: [4 * MIB, flat(0.1)], zram: [40 * MIB, flat(0.1, 1)] }),
  ...split("core_host_swap_size", "backing", { disk: [2_048 * MIB, flat(0)], zram: [1_024 * MIB, flat(0)] }),
  ...split("store_bytes", "part", { segments: [310 * MIB, growing(0.03)], downloads: [120 * MIB, growing(0.02)], blobs: [260 * MIB, growing(0.04)], key_sets: [45 * MIB, growing(0.02)], staging: [8 * MIB, seldom(40)] }),
  ...split("analysis_skipped", "work", { trial_pending: [0, flat(0)], metric_outbox: [0, flat(0)] }),
  ...split("retro_hits", "feed", { "hagezi-tif": [2, seldom(40)] }),
  ...split("dnssec_dropped", "reason", { full: [0, flat(0)] }),
  ...split("dnssec_results", "outcome", { secure: [9, flat(0.4)], insecure: [21, flat(0.3, 1)], bogus: [1, seldom(52)], indeterminate: [1, seldom(30)] }),
  dnssec_fallback: (q, now) => [line("dnssec_fallback", {}, q, now, 2, flat(0.6))],
  dnssec_answers: (q, now) => [perEdge("dnssec_answers", "e-home", q, now, 36, flat(0.3))],
  dnssec_coverage: (q, now) => AUDITED.map(([cls, outcome, base]) => perEdge("dnssec_coverage", "e-home", q, now, base, flat(0.3), { class: cls, outcome })),
  // Cabin's spool filled while it was away, and some of Office's records came without their answer.
  log_dropped: (q, now) => [perEdge("log_dropped", "e-home", q, now, 0, flat(0), { reason: "store_failed" })],
  "logs.dropped": (q, now, s) =>
    s.edges.filter((e) => e.def.id === "e-cabin").map(() => perEdge("logs.dropped", "e-cabin", q, now, 40, seldom(20), { reason: "evicted" })),
  log_answer_missing: (q, now) => [perEdge("log_answer_missing", "e-office", q, now, 1, seldom(25))],
  wire_mismatch: (q, now) => ["cname", "answers", "targets"].map((kind) => perEdge("wire_mismatch", "e-office", q, now, 1, (i, n) => (n - i === 28 ? 1 : 0), { kind })),
  evidence_bytes: (q, now) => [line("evidence_bytes", {}, q, now, 44 * MIB, growing(0.12))],
  // The log pipeline: records core took from each edge, and the names sent only for its checks
  // (#186: queries of profiles that do not log them; Office logs blocked and problem queries only).
  log_records: (q, now) => [perEdge("log_records", "e-home", q, now, 5_400, flat(0.3)), perEdge("log_records", "e-office", q, now, 310, flat(0.4, 1))],
  log_checks: (q, now) => [perEdge("log_checks", "e-home", q, now, 140, flat(0.5, 2)), perEdge("log_checks", "e-office", q, now, 1_250, flat(0.35, 3))],
  // The last maintenance of core.db, in bytes (retention.rs): it frees down to the reserve.
  core_db_maintenance: (q, now) =>
    (
      [
        ["free_before", 9 * MIB, flat(0.25)],
        ["freed", 3 * MIB, flat(0.6)],
        ["free_after", 6 * MIB, flat(0.05)],
        ["reserve", 6 * MIB, flat(0.05)],
        ["build_work", 5 * MIB, flat(0.1, 1)],
        ["wal_before", 4 * MIB, flat(0.5, 2)],
        ["wal_after", 0, flat(0)],
      ] as const
    ).map(([measure, base, shape]) => line("core_db_maintenance", { measure }, q, now, base, shape)),
  // The attribution self-check, by result and reason (logs/attribution.rs).
  attribution_self_checks: (q, now) =>
    (
      [
        ["ok", "", 78],
        ["unverified", "no_key", 2],
        ["skipped", "unavailable", 1],
      ] as const
    ).map(([result, reason, base], k) => line("attribution_self_checks", { result, reason }, q, now, base, flat(0.3, k))),
  // None, as the queues themselves say (`queues`).
  queue_dropped: (q, now) => [line("queue_dropped", { queue: "attribution", reason: "full" }, q, now, 0, flat(0))],
  queue_depth: (q, now) => QUEUE_ROWS.filter(row => row.lane === "light" || row.id === "heavy")
    .map((row, k) => line("queue_depth", { queue: row.id }, q, now, row.ready + row.delayed + row.in_flight, flat(0.8, k))),
  "job_ms.p50": (q, now) => ["feed_ingest", "bundle_build"].map((kind, k) => line("job_ms.p50", { kind }, q, now, [900, 2_400][k] ?? 0, flat(0.2, k))),
  "job_ms.p99": (q, now) => ["feed_ingest", "bundle_build"].map((kind, k) => line("job_ms.p99", { kind }, q, now, [3_800, 9_500][k] ?? 0, flat(0.3, k))),
  // The totals Overview computes, in proportion to each other.
  queries: (q, now, s) =>
    q.get("edge") === "each"
      ? s.edges.filter((e) => e.online || e.lastSeen).map((e) => dnsMetric("queries", q, now, s, 27, flat(0.3), e.def.id))
      : [line("queries", {}, q, now, 82, flat(0.3))],
  cache_hits: (q, now, s) => [dnsMetric("cache_hits", q, now, s, 51, flat(0.3))],
  cache_misses: (q, now, s) => [dnsMetric("cache_misses", q, now, s, 24, flat(0.3, 1))],
  "by_decision.block": (q, now) => [line("by_decision.block", {}, q, now, 11, flat(0.4, 2))],
  "latency_us.p50": (q, now, s) => [dnsMetric("latency_us.p50", q, now, s, 900, flat(0.2))],
  "latency_us.p99": (q, now, s) => [dnsMetric("latency_us.p99", q, now, s, 14_000, flat(0.3, 1))],
  stale_served: (q, now) => [line("stale_served", {}, q, now, 1, (i) => (i % 37 === 0 ? 1 : 0))],
  queries_by_transport: (q, now) => ["udp", "dot", "doh"].map((transport, k) => line("queries_by_transport", { transport }, q, now, [40, 9, 22][k] ?? 0, flat(0.4, k))),
  "upstream.queries": (q, now) => ["cloudflare--doh-v4a", "cloudflare--dot-v4a"].map((upstream, k) => line("upstream.queries", { upstream }, q, now, [30, 11][k] ?? 0, flat(0.4, k))),
  "upstream.hedges": (q, now) => ["cloudflare--doh-v4a", "cloudflare--dot-v4a"].map((upstream, k) => line("upstream.hedges", { upstream }, q, now, [1, 2][k] ?? 0, flat(0.9, k))),
  "upstream.errors": (q, now) => ["cloudflare--doh-v4a", "cloudflare--dot-v4a"].map((upstream, k) => line("upstream.errors", { upstream }, q, now, [0, 1][k] ?? 0, flat(0.9, k))),
  "upstream.rtt_ms.p50": (q, now) => ["cloudflare--doh-v4a", "cloudflare--dot-v4a"].map((upstream, k) => line("upstream.rtt_ms.p50", { upstream }, q, now, [14, 19][k] ?? 0, flat(0.15, k))),
  "upstream.rtt_ms.p99": (q, now) => ["cloudflare--doh-v4a", "cloudflare--dot-v4a"].map((upstream, k) => line("upstream.rtt_ms.p99", { upstream }, q, now, [61, 88][k] ?? 0, flat(0.25, k))),
  "upstream.scrubbed": (q, now) => [line("upstream.scrubbed", { upstream: "cloudflare--doh-v4a", reason: "padding" }, q, now, 30, flat(0.4))],
  // What each feed holds and what its checks found (feeds/metrics.rs); a manual list is not checked.
  feed_records: (q, now, s) =>
    s.feeds.map((f) => {
      const made = line("feed_records", { feed: f.id ?? "", type: "dns" }, q, now, 0, flat(0));
      // Each point is what the feed held at its step's end, and the last what it holds now.
      made.line.points.forEach((p, i, all) => (p[1] = feedEntries(s, f, i === all.length - 1 ? now : (p[0] + made.step) * 1000)));
      return made;
    }),
  feed_records_added: (q, now, s) => providerFeeds(s).map((f) => line("feed_records_added", { feed: f, type: "dns" }, q, now, 310, daily)),
  feed_records_deleted: (q, now, s) => providerFeeds(s).map((f) => line("feed_records_deleted", { feed: f, type: "dns" }, q, now, 120, daily)),
  feed_checks: (q, now, s) =>
    s.feeds
      .filter((f) => f.provider)
      .flatMap((f) => {
        const feed = f.id ?? "";
        // Only HaGeZi's checks failed (demo/lists.ts `checksOf`).
        const failed = f.provider === "hagezi" ? 1 : 0;
        return [line("feed_checks", { feed, result: "ok" }, q, now, 1, (i) => i % 2), line("feed_checks", { feed, result: "failed" }, q, now, failed, (i, n) => (n - i === 18 || n - i === 20 ? 1 : 0))];
      }),
  feed_parse_errors: (q, now, s) => providerFeeds(s).map((feed) => line("feed_parse_errors", { feed }, q, now, 0, flat(0))),
  feed_held_runs: (q, now) => [line("feed_held_runs", { feed: "hagezi-pro" }, q, now, 1, (i, n) => (n - i === 8 ? 1 : 0))],
  feed_hits: (q, now, s) =>
    s.feeds.map((f) => {
      const made = line("feed_hits", { feed: f.id ?? "", role: "decisive" }, q, now, 0, flat(0));
      for (const r of feedBlocks(s, f.id ?? "")) {
        const point = made.line.points[Math.floor((Date.parse(r.ts) / 1000 - required(made.line.points[0], "first metric point")[0]) / made.step)];
        if (point && point[1] !== null) point[1] += 1;
      }
      return made;
    }),
  // Core's own calls to the lookup provider (metrics/mod.rs `CORE_SERIES`).
  ...Object.fromEntries(
    (
      [
        ["lookup_calls", {}, 24, 0.4],
        ["lookup_timeouts", {}, 0, 0],
        ["lookup_errors", {}, 0, 0],
        ["lookup_rejected", {}, 0, 0],
        ["lookup_call_ms.p50", {}, 14, 0.2],
        ["lookup_call_ms.p99", {}, 61, 0.3],
        ["lookup_queue", {}, 1, 0.9],
        ["lookup_dropped", { reason: "attempts" }, 0, 0],
        ["recheck_blocks", {}, 0, 0],
        ["lookup_breaker_open", {}, 0, 0],
        ["lookup_paused", {}, 0, 0],
        ["verdict_set_records", {}, 1_840, 0.02],
        ["verdict_set_overlay_bytes", {}, 18_400, 0.1],
        ["verdict_set_bases", {}, 0, 0],
        ["verdict_set_deltas", {}, 2, 0.6],
      ] as const
    ).map(([name, labels, base, wobble]) => [name, (q: URLSearchParams, now: number) => [line(name, { provider: "q9", ...labels }, q, now, base, flat(wobble))]]),
  ),
  lookup_verdicts: (q, now) => ([["clean", 22], ["block", 2]] as const).map(([result, base], k) => line("lookup_verdicts", { provider: "q9", result }, q, now, base, flat(0.4, k))),
  rechecks: (q, now) => [line("rechecks", { provider: "q9", result: "run" }, q, now, 5, flat(0.4))],
  cold_missed_blocks: (q, now, s) => s.bundles.map((b) => line("cold_missed_blocks", { bundle: b.def.id ?? "" }, q, now, 0, flat(0))),
};

/**
 * The demo's API with the System area: `inner` answers everything this does not, and gives the
 * answers this adds to.
 */
export function withSystem(inner: Inner): Inner {
  return (s, method, rawPath, q, body, now) => {
    const st = system(s);
    const path = rawPath.replace(/\/$/, "") || "/";
    const seg = path.split("/").filter(Boolean).map(decodeURIComponent);
    /** The settings view: the inner one with the stored settings. Sections another part of the demo keeps (the LAN CA's zones) stay its own. */
    const settingsView = (): Answer => {
      const a = inner(s, "GET", "/settings", new URLSearchParams(), undefined, now);
      if (a.status !== 200) return a;
      const v = a.body as { settings: Rec };
      return ok({ ...v, settings: { ...st.settings, lanca: v.settings.lanca }, stored: [...st.stored].sort((a, b) => a.localeCompare(b)) });
    };

    if (method === "GET") {
      if (path === "/account") {
        return ok({ user: "admin", provider: "local", ...st.account });
      }
      if (seg[0] === "queues" && seg.length <= 2) return queues(s, q, now, seg[1]);
      if (path === "/secrets") {
        const items = st.secrets.map((secret): SecretView => ({
          ...secret,
          reference: `\${secret:${secret.name}}`,
          source: "local",
          source_unavailable: false,
          writable: true,
          edges: [],
        }));
        return ok(page(items));
      }
      if (path === "/config/issues") {
        return ok(page([]));
      }
      if (path === "/jobs") return ok({ snapshot_epoch: "demo-jobs-epoch", snapshot_seq: 1, light_depth: 2, light_dropped: 0, heavy_depth: s.waitingJobs.length, heavy_dropped: 0, heavy_completed: 214, heavy_failed: 1, heavy_running: `${RUNNING_JOB.kind}:${RUNNING_JOB.target}` });
      if (path === "/dnssec/queue") return ok({ items: [], depth: 6, crosscheck_depth: 0, crosscheck_items: [] });
      // No recovery ever ran here (decision record 0240); a backup is refused.
      if (path === "/instance/recovery") {
        const dataset = (s.fixtures["/identity"] as { dataset?: string } | undefined)?.dataset ?? "d-0000000000000001";
        return ok({ current: null, recent: [], dataset });
      }
      if (path === "/instance/backup") return refuse(403, "forbidden", "the demo has no instance to back up");
      if (path === "/settings") return settingsView();
      if (path === "/alert-kinds") {
        const raw = s.fixtures["/alert-kinds"] as components["schemas"]["AlertKindView"][] | undefined;
        if (raw) {
          const delays = ((st.settings.alerts as Rec | undefined)?.delays ?? {}) as Record<string, string>;
          const evidenceMib = ((st.settings.alerts as Rec | undefined)?.evidence_total_mib as number | undefined) ?? 128;
          return ok(
            raw.map((entry) => {
              const hasOverride = entry.delay.applicable && Object.hasOwn(delays, entry.kind);
              const parsed = hasOverride ? parseCoreDuration(delays[entry.kind] ?? "") : null;
              let effective_s: number | null = null;
              if (entry.delay.applicable) {
                effective_s = parsed ?? entry.delay.default_s ?? null;
              }
              let boundary = entry.boundary;
              if (entry.kind === "core_disk_low" && boundary) {
                boundary = { ...boundary, value: DEMO_CORE_DISK_LOW };
              } else if (entry.kind === "alert_evidence_full" && boundary) {
                boundary = { ...boundary, value: Math.ceil(evidenceMib * MIB * 0.8) };
              }
              return {
                ...entry,
                delay: { ...entry.delay, effective_s, overridden: hasOverride },
                boundary,
              };
            }),
          );
        }
      }
      const a = inner(s, method, rawPath, q, body, now);
      if (a.status !== 200) return a;
      if (path === "/feed-providers") return ok({ ...(a.body as Rec), items: ((a.body as { items: Rec[] }).items ?? []).map(tokenOf(s)) });
      if (seg[0] === "feed-providers" && seg.length === 2) return ok(tokenOf(s)(a.body as Rec));
      // Its view (#70) holds the token too, set here.
      // A provider not saved in the demo: its view holds the token too, set here. A saved one's
      // view is its saved intent's.
      if (seg[0] === "feed-providers" && seg[2] === "resolved" && !savedIntent(s, "feed-providers", seg[1] ?? "")) {
        const inner2 = inner(s, method, `/feed-providers/${seg[1]}`, q, body, now);
        if (inner2.status === 200) return ok(providerView(tokenOf(s)(inner2.body as Rec)));
      }
      if (path === "/metrics") {
        const m = a.body as { step_s: number; series: { name: string }[]; boundaries?: unknown[] };
        const requested = (q.get("series") ?? "").split(",").filter(Boolean);
        const names = requested.filter((n) => Object.hasOwn(CORE_SERIES, n));
        const made = names.flatMap((n) => CORE_SERIES[n]?.(q, now, s) ?? []);
        const delays = ((st.settings.alerts as Rec | undefined)?.delays ?? {}) as Record<string, string>;
        const diskDelay = Object.hasOwn(delays, "core_disk_low") ? (parseCoreDuration(delays.core_disk_low ?? "") ?? 0) : 0;
        const edgeMemDelay = Object.hasOwn(delays, "edge_memory_low") ? (parseCoreDuration(delays.edge_memory_low ?? "") ?? 0) : 0;
        const edge = q.get("edge");
        const edgeVal = edge && edge !== "all" && edge !== "each" ? edge : null;
        const boundaries: unknown[] = [...(m.boundaries ?? [])];
        for (const name of requested) {
          if (name === "core_disk_free") {
            boundaries.push({ series: name, kind: "alert_boundary", label: "Core disk space low alert", direction: "below", value: DEMO_CORE_DISK_LOW, unit: "bytes", edge: null, alert_kind: "core_disk_low", delay_s: diskDelay, recovers: null, source: "disk_size", as_of: "current" });
          } else if (name === "core_disk_used") {
            boundaries.push({ series: name, kind: "limit", label: "Disk size", direction: "above", value: DEMO_CORE_DISK_SIZE, unit: "bytes", edge: null, alert_kind: null, delay_s: null, recovers: null, source: "disk_size", as_of: "current" });
          } else if (name === "core_rss") {
            boundaries.push({ series: name, kind: "limit", label: "Memory limit", direction: "above", value: DEMO_CORE_CGROUP_LIMIT, unit: "bytes", edge: null, alert_kind: null, delay_s: null, recovers: null, source: "cgroup", as_of: "current" });
          } else if (name === "core_host_mem_available") {
            boundaries.push({ series: name, kind: "limit", label: "Host memory", direction: "above", value: DEMO_CORE_HOST_MEM, unit: "bytes", edge: null, alert_kind: null, delay_s: null, recovers: null, source: "host", as_of: "current" });
          } else if ((name === "rss" || name === "cgroup_mem.unit") && edgeVal) {
            boundaries.push({ series: name, kind: "limit", label: "Memory limit", direction: "above", value: DEMO_EDGE_CGROUP_LIMIT, unit: "bytes", edge: edgeVal, alert_kind: null, delay_s: null, recovers: null, source: "edge_report", as_of: "current" });
          } else if (name === "mem_available" && edgeVal) {
            boundaries.push(
              { series: name, kind: "limit", label: "Host memory", direction: "above", value: DEMO_EDGE_HOST_MEM, unit: "bytes", edge: edgeVal, alert_kind: null, delay_s: null, recovers: null, source: "edge_report", as_of: "current" },
              { series: name, kind: "alert_boundary", label: "Edge low on memory alert", direction: "below", value: DEMO_EDGE_MEM_LOW, unit: "bytes", edge: null, alert_kind: "edge_memory_low", delay_s: edgeMemDelay, recovers: null, source: "fixed", as_of: "current" },
            );
          }
        }
        return ok({
          ...m,
          series: names.length === 0 ? m.series : [...m.series.filter((l) => !names.includes(l.name)), ...made.map((x) => x.line)],
          boundaries,
        });
      }
      return a;
    }

    if (method === "PUT" && path === "/settings") {
      const patch = { ...(body as Rec) };
      // Core refuses null at a section, but the cross-check's, which resets each of its fields (#71).
      const nulled = Object.entries(patch).filter(([k, v]) => v === null && !WHOLE.has(k) && k !== "crosscheck" && typeof st.fresh[k] === "object" && st.fresh[k] !== null);
      if (nulled.length > 0) return refuse(422, "invalid", `${nulled.map(([k]) => k).join(", ")}: a section can't be reset whole; reset its settings one by one`);
      // The LAN CA's zones are changed on their own page (demo/network.ts).
      if ("lanca" in patch) return inner(s, method, rawPath, q, body, now);
      const issues = settingsIssues(patch, st.settings);
      if (issues.length > 0) return refuse(422, "invalid", "the settings were refused", issues);
      applyPatch(st, patch);
      capListeners.get(s)?.(getEvidencePerAlert(s));
      return settingsView();
    }

    if (seg[0] === "secrets" && seg.length === 2) {
      const name = seg[1] ?? "";
      const at = st.secrets.findIndex((x) => x.name === name);
      if (method === "PUT") {
        if (!/^[a-z0-9_-]{1,64}$/.test(name)) return refuse(422, "invalid", "a secret's name is 1 to 64 of a-z, 0-9, - and _");
        if (typeof (body as { value?: unknown } | undefined)?.value !== "string" || (body as { value: string }).value === "") return refuse(422, "invalid", "a secret's value must not be empty");
        if (at >= 0) {
          st.secrets[at] = { name, has_value: true };
        } else {
          st.secrets.push({ name, has_value: true });
        }
        rotateControllersForSecret(s, name, now);
        return done;
      }
      if (method === "DELETE") {
        if (at < 0) return refuse(404, "not_found", "no such secret");
        if (Object.values(s.unifi.controllers).some((c) => c.api_key_secret === name)) return refuse(409, "conflict", "A controller uses this secret.");
        const providers = inner(s, "GET", "/feed-providers", new URLSearchParams(), undefined, now).body as { items?: Rec[] } | undefined;
        const user = (providers?.items ?? []).map(tokenOf(s)).find((p) => refs([p.config, p.trigger]).has(name));
        if (user) return refuse(409, "conflict", `feed provider ${String(user.id)} refers to the secret ${name}`);
        const connection = [...PROXIES, ...SQS_QUEUES].find((c) => refs(c).has(name));
        if (connection) return refuse(409, "conflict", `${connection.name} refers to the secret ${name}`);
        st.secrets.splice(at, 1);
        return done;
      }
    }

    if (method === "PUT" && path === "/account/preferences") {
      const b = body as Record<string, unknown> | undefined;
      if (!b || typeof b !== "object" || Array.isArray(b)) return refuse(400, "bad_request", "invalid account preferences");
      const keys = Object.keys(b);
      if (keys.length === 0 || keys.some((k) => k !== "theme" && k !== "compact_rows")) {
        return refuse(422, "invalid", "name theme or compact_rows, and nothing else");
      }
      if ("theme" in b && b.theme !== null && b.theme !== "light" && b.theme !== "dark") {
        return refuse(422, "invalid", "theme must be light, dark or null");
      }
      if ("compact_rows" in b && typeof b.compact_rows !== "boolean") {
        return refuse(422, "invalid", "compact_rows must be true or false");
      }
      if ("theme" in b) st.account.theme = b.theme as "light" | "dark" | null;
      if ("compact_rows" in b) st.account.compact_rows = b.compact_rows as boolean;
      return ok({ user: "admin", provider: "local", ...st.account });
    }

    if (method === "POST" && path === "/account/password") {
      const b = body as { current?: string; new?: string } | undefined;
      // Any current password is taken, except the word "wrong", to show core's refusal.
      if (b?.current === "wrong") return refuse(403, "forbidden", "the current password is wrong");
      if (typeof b?.new !== "string" || b.new.length === 0) return refuse(422, "invalid", "the password must not be empty");
      if (passwordByteLength(b.new) > MAX_PASSWORD_BYTES) return refuse(422, "invalid", "the password is too long (at most 1024 bytes)");
      if (hasControlCharacter(b.new)) return refuse(422, "invalid", "the password cannot contain control characters");
      st.account.initial_password = false;
      st.account.password_changed_at = iso(now);
      return done;
    }

    return inner(s, method, rawPath, q, body, now);
  };
}

/**
 * The settings' `version` as core gives one (A-50): it changes with every write that changes a
 * value (a LAN CA rotation included) or the keys stored (#249). A write that names another
 * version as its base (`?base_version=`) is refused with `409 settings_changed` and changes
 * nothing. Wraps the whole demo, so every part's settings count.
 */
/**
 * Profiles and edges (#71): core's view of a saved one carries the revision of what it was read
 * from, and a save sent with an older one (`base_revision`) is refused (`409 intent_changed`),
 * nothing changed, as core refuses it. A draft's view has none.
 */
export function withRevisions(inner: Inner): Inner {
  const revisionOf = (view: { stored?: unknown; effective?: unknown }) => hex(`intent:${JSON.stringify([view.stored, view.effective])}`, 32);
  return (s, method, rawPath, q, body, now) => {
    const path = rawPath.replace(/\/$/, "") || "/";
    const one = /^\/(profiles|edges)\/([^/]+)$/.exec(path);
    const base = q.get("base_revision");
    if (method === "PUT" && one && base !== null) {
      const cur = inner(s, "GET", `${path}/resolved`, new URLSearchParams(), undefined, now);
      const has = cur.status === 200 ? revisionOf(cur.body as { stored?: unknown; effective?: unknown }) : null;
      if (has !== null && has !== base) return refuse(409, "intent_changed", `this ${one[1] === "edges" ? "edge" : "profile"} changed since its settings were read: read it again and save on what it holds now`);
    }
    const a = inner(s, method, rawPath, q, body, now);
    if (method === "GET" && a.status === 200 && /^\/(profiles|edges)\/[^/]+\/resolved$/.test(path)) return ok({ ...(a.body as object), revision: revisionOf(a.body as { stored?: unknown; effective?: unknown }) });
    return a;
  };
}

export function withSettingsVersion(inner: Inner): Inner {
  const versionOf = (view: Rec) => hex(`settings:${JSON.stringify([view.stored, view.settings])}`, 16);
  return (s, method, rawPath, q, body, now) => {
    if ((rawPath.replace(/\/$/, "") || "/") !== "/settings") return inner(s, method, rawPath, q, body, now);
    const read = () => inner(s, "GET", "/settings", new URLSearchParams(), undefined, now);
    const base = q.get("base_version");
    if (method === "PUT" && base !== null) {
      const cur = read();
      const has = cur.status === 200 ? versionOf(cur.body as Rec) : null;
      if (has !== null && has !== base) return refuse(409, "settings_changed", `the settings changed since they were read (version ${base}, now ${has}); load them again and make the change on the current values. Nothing changed`);
    }
    const a = inner(s, method, rawPath, q, body, now);
    if (a.status !== 200) return a;
    // A save is answered with the settings as a read after it gives them, as core does.
    const view = (method === "PUT" ? read() : a).body as Rec;
    return ok({ ...view, version: versionOf(view) });
  };
}
