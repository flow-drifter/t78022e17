// The demo's stand-in for what the profile and trial pages read and write (DESIGN §10): profiles
// created, replaced and deleted with the refusals core makes, the change journal those leave,
// trial results and the trial metric counted from the seeded queries, and one lookup provider.
// A trial counts from when it starts and never looks back, as in core.
import type { ConfigChange, LogRecord, ProfileDef } from "../src/api/types";
import { LISTED, hex, iso, type DemoRequest, type DemoState } from "./seed";
import { intents } from "./intents";
import { deviceIdOf } from "./unifi";
import { profileIntentView } from "../src/test/local-core";
import { badWindow, windowOf } from "./window";

interface Answer {
  status: number;
  body: unknown;
}

const ok = (body: unknown): Answer => ({ status: 200, body });
const HOUR = 3_600_000;

/** Names the demo's social-network feed lists that devices outside the Kids profile ask for. */
const SOCIAL: Record<string, { feed: string; rule: string; line: number }> = {
  "music.example.fm": { feed: "kids-social", rule: "||music.example.fm^", line: 21 },
  "photos.example.cloud": { feed: "kids-social", rule: "||photos.example.cloud^", line: 33 },
};

interface Trial {
  profile: string;
  bundle: string;
  from: number;
  to: number | null;
}

interface Protect {
  journal: ConfigChange[];
  trials: Trial[];
  seq: number;
}

const states = new WeakMap<DemoState, Protect>();

const change = (id: number, at: number, profile: string, diff: Record<string, unknown>): ConfigChange => ({ id, at: iso(at), entity: "profile", entity_id: profile, source_ip: "192.0.2.20", diff: { source: "ui", ...diff } });

/** The Protect part of the demo's state: made on first use, so the seed stays as it is. */
function protectOf(s: DemoState): Protect {
  const had = states.get(s);
  if (had) return had;
  const t = s.startedAt;
  const kids = s.profiles.find((p) => p.id === "kids");
  // The Kids profile asks a lookup provider before answering.
  if (kids) kids.lookup_providers = [{ provider: "q9", timing: "before_answer", include_bundles: [], exclude_bundles: [] }];
  const made: Protect = {
    seq: 400,
    trials: [{ profile: "default", bundle: "block-social-trial", from: t - 22 * HOUR, to: null }],
    journal: [
      change(312, t - 5 * HOUR, "kids", { op: "update", changes: { temporary_allows: { before: { self_service: false }, after: { self_service: true } } } }),
      change(305, t - 22 * HOUR, "default", { op: "update", changes: { trial_bundles: { before: [], after: ["block-social-trial"] } } }),
      change(298, t - 49 * HOUR, "guests", { op: "update", changes: { query_log: { before: "all", after: "blocked_and_problems" } } }),
      change(290, t - 9 * 24 * HOUR, "kids", { op: "update", changes: { block: { before: ["block-common"], after: ["block-common", "block-kids"] } } }),
    ],
  };
  states.set(s, made);
  return made;
}

export function trialStarted(s: DemoState, profile: string, bundle: string) {
  return protectOf(s).trials.find((t) => t.profile === profile && t.bundle === bundle && t.to === null)?.from;
}

/** The rule of `bundle` that lists a name, if one does. */
function ruleOf(s: DemoState, bundle: string, name: string): { feed: string; rule: string; line: number } | null {
  const def = s.bundles.find((b) => b.def.id === bundle)?.def;
  if (!def) return null;
  const feeds = new Set((def.feeds ?? []).map((f) => f.feed));
  const listed = LISTED[name];
  if (listed && feeds.has(listed.feed)) return listed;
  const social = SOCIAL[name];
  return social && feeds.has(social.feed) ? social : null;
}

/**
 * The trials a record counts under: it was allowed, its profile had the bundle on trial when it
 * was answered, and the bundle lists its name.
 */
export function wouldBlocks(s: DemoState, r: LogRecord): { bundle: string; feed: string; rule: string; line: number }[] {
  if (r.decision !== "allow") return [];
  const at = Date.parse(r.ts);
  const out: { bundle: string; feed: string; rule: string; line: number }[] = [];
  for (const t of protectOf(s).trials) {
    if (t.profile !== r.profile || at < t.from || (t.to !== null && at >= t.to)) continue;
    const rule = ruleOf(s, t.bundle, r.qname);
    if (rule && !out.some((o) => o.bundle === t.bundle)) out.push({ bundle: t.bundle, ...rule });
  }
  return out;
}

function matching(s: DemoState, q: URLSearchParams, span: number, now: number): LogRecord[] {
  const profile = q.get("profile");
  const bundle = q.get("bundle");
  const from = now - span * 1000;
  const edge = q.get("edge");
  return s.logs.filter((r) => Date.parse(r.ts) >= from && r.profile === profile && (!edge || edge === "all" || r.edge === edge) && wouldBlocks(s, r).some((w) => w.bundle === bundle));
}

function trialResults(s: DemoState, q: URLSearchParams, span: number, now: number) {
  const bundle = q.get("bundle") ?? "";
  const records = matching(s, q, span, now);
  const tally = (key: (r: LogRecord) => string | null | undefined) => {
    const counts = new Map<string, number>();
    for (const r of records) {
      const k = key(r);
      if (k) counts.set(k, (counts.get(k) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
  };
  const names = tally((r) => r.qname);
  const devices = tally((r) => r.device ?? r.source_addr);
  return {
    total: records.length,
    complete: true,
    partial: [],
    names_total: names.length,
    devices_total: devices.length,
    unattributed: 0,
    coverage: { query_log: s.profiles.find((p) => p.id === q.get("profile"))?.query_log ?? null, records_pending: 0, state: "complete" },
    names: names.slice(0, 100).map(([name, count]) => {
      const rule = ruleOf(s, bundle, name);
      return { name, count, stage: "query", matches: rule ? [{ feed: rule.feed, rule: rule.rule, role: "would_block" }] : [] };
    }),
    devices: devices.slice(0, 100).map(([key, count]) => ({ key, id: deviceIdOf(s, key), count })),
    limits: [
      "Query log is All queries: every query is logged, so every query a trial takes is checked.",
      "Results arrive after ingest and expire under ordinary query-log retention; queries checked before the bundle went on trial aren't checked again, so results cover only the time it has been on trial.",
      "The ladder isn't replayed with the bundle added: a name response checks would still let through counts too, and before-answer lookups are approximated from the logged verdicts.",
    ],
  };
}

function trialStepSeconds(span: number) {
  if (span <= 3600) return 60;
  if (span <= 21_600) return 300;
  if (span <= 86_400) return 900;
  return 3600;
}

function recordTrialPoint(
  lines: Map<string, { profile: string; bundle: string; points: [number, number][] }>,
  profile: string | null | undefined,
  bundle: string,
  bucket: number,
  start: number,
  step: number,
  n: number,
) {
  const key = `${String(profile)}\n${bundle}`;
  let line = lines.get(key);
  if (!line) {
    line = {
      profile: profile ?? "",
      bundle,
      points: Array.from({ length: n }, (_, k): [number, number] => [start + k * step, 0]),
    };
    lines.set(key, line);
  }
  const point = line.points[bucket];
  if (point) point[1] += 1;
}

/** `trial_would_block`: one line per profile and bundle on trial, counted when each query happened. */
function trialMetric(s: DemoState, q: URLSearchParams, span: number, now: number) {
  const step = trialStepSeconds(span);
  const start = Math.floor((now / 1000 - span) / step) * step;
  const n = Math.ceil(span / step);
  const rawEdge = q.get("edge");
  const edge = rawEdge && rawEdge !== "all" ? rawEdge : null;
  const lines = new Map<string, { profile: string; bundle: string; points: [number, number][] }>();
  for (const r of s.logs) {
    if (edge && r.edge !== edge) continue;
    const i = Math.floor((Date.parse(r.ts) / 1000 - start) / step);
    if (i < 0 || i >= n) continue;
    for (const w of wouldBlocks(s, r)) {
      recordTrialPoint(lines, r.profile, w.bundle, i, start, step, n);
    }
  }
  return {
    step_s: step,
    series: [...lines.values()].map((l) => ({
      name: "trial_would_block",
      labels: { profile: l.profile, bundle: l.bundle },
      edge,
      points: l.points,
    })),
  };
}

const refused = (issues: { field?: string; code: string; message: string }[], profile: string): Answer => ({
  status: 422,
  body: { error: { code: "validation", message: "the change was refused", issues: issues.map((i) => ({ severity: "error", entity: "profile", id: profile, ...i })) } },
});

const isDnsLabel = (s: string) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(s);
const isProfileId = (id: string) => isDnsLabel(id) && !id.endsWith("-all");

/** What changed between two saved profiles, as the journal records it. */
function diffOf(before: ProfileDef, after: ProfileDef): Record<string, { before: unknown; after: unknown }> {
  const out: Record<string, { before: unknown; after: unknown }> = {};
  const a = before as Record<string, unknown>;
  const b = after as Record<string, unknown>;
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) if (JSON.stringify(a[k]) !== JSON.stringify(b[k])) out[k] = { before: a[k], after: b[k] };
  return out;
}

/** Moves the demo's trials with a profile's trial list: a trial starts when it is saved and ends when it leaves the list. */
function followTrials(p: Protect, profile: string, before: string[], after: string[], now: number) {
  for (const t of p.trials) if (t.profile === profile && t.to === null && !after.includes(t.bundle)) t.to = now;
  for (const b of after) if (!before.includes(b)) p.trials.push({ profile, bundle: b, from: now, to: null });
}

/**
 * Answers what the Protect pages need, or null for anything else. `publish` is what a saved
 * configuration change does next: core names a new configuration for every edge.
 */
export function protect(s: DemoState, req: DemoRequest): Answer | null {
  const { method, seg } = req;
  const p = protectOf(s);
  if (method === "GET") return protectGet(s, p, req);
  if (seg[0] !== "profiles") return null;
  if (method === "POST" && seg.length === 1) return createProfile(s, p, req);
  const i = s.profiles.findIndex((x) => x.id === seg[1]);
  const before = s.profiles[i];
  if (seg.length !== 2 || !seg[1] || !before) return method === "PUT" || method === "DELETE" ? { status: 404, body: { error: { code: "not_found", message: "no such profile" } } } : null;
  if (method === "PUT") return updateProfile(s, p, req, i, before, seg[1]);
  if (method === "DELETE") return deleteProfile(s, p, req, i, before, seg[1]);
  return null;
}

function protectGet(s: DemoState, p: Protect, { path, q, now }: DemoRequest): Answer | null {
  if (path === "/trial-results" || (path === "/metrics" && q.get("series") === "trial_would_block")) {
    const span = windowOf(q);
    if (span === null) return badWindow;
    return ok(path === "/trial-results" ? trialResults(s, q, span, now) : trialMetric(s, q, span, now));
  }
  if (path === "/config-changes") {
    const older = (s.fixtures["/config-changes"] as { items: ConfigChange[] }).items;
    const limit = Math.min(Number(q.get("limit") ?? 100) || 100, 500);
    return ok({ items: [...p.journal, ...older].slice(0, limit), next_cursor: null });
  }
  if (path === "/lookup-providers/q9/status") {
    const captured = s.fixtures[path] as { cache_generation: string; last_self_test: object };
    return ok({
      ...captured,
      calls: 2_310,
      errors: 4,
      timeouts: 3,
      error_rate: 4 / 2_310,
      latency_ms: { p50: 14, p99: 61 },
      queue: 1,
      queue_by_reason: { recheck: 1 },
      verdicts: 1_846,
      tombstones: 6,
      blocks: 37,
      verdict_set: { head: hex("verdict-set:q9"), generation: captured.cache_generation, seq: 12, base_records: 1_610, overlay_entries: 236, overlay_bytes: 18_400, base_at: iso(now - 31 * HOUR), published_at: iso(now - HOUR / 4) },
      last_self_test: { ...captured.last_self_test, at: iso(Math.floor(now / HOUR) * HOUR), next_at: iso(Math.ceil((now + 1) / HOUR) * HOUR) },
    });
  }
  if (path === "/lookup-providers") return ok({ items: [s.fixtures["/lookup-providers/q9"]], next_cursor: null });
  return null;
}

function createProfile(s: DemoState, p: Protect, { body, now, publish }: DemoRequest): Answer {
  const def = body as ProfileDef;
  const id = def.id ?? "";
  const dnsName = def.dns_name ?? id;
  if (!isProfileId(id)) return refused([{ field: "id", code: "bad_profile_id", message: `"${id}" is not a profile id` }], id);
  if (!isDnsLabel(dnsName)) return refused([{ field: "dns_name", code: "bad_dns_name", message: `"${dnsName}" is not a valid DNS name` }], id);
  if (s.profiles.some((x) => x.id === id)) return { status: 409, body: { error: { code: "conflict", message: `a profile with the id ${id} exists` } } };
  if (s.profiles.some((x) => (x.dns_name || x.id) === dnsName)) return refused([{ field: "dns_name", code: "duplicate_dns_name", message: `another profile uses the DNS name "${dnsName}"` }], id);
  // The body is the profile's intent (#71): it is kept, and the profile runs with what it resolves to.
  const nextIntent = { ...(def as Record<string, unknown>), dns_name: dnsName, system: false };
  intents(s, "profiles").set(id, nextIntent);
  const created = { ...(profileIntentView(nextIntent).effective as ProfileDef), system: false };
  s.profiles.push(created);
  followTrials(p, id, [], created.trial_bundles ?? [], now);
  p.journal.unshift(change(++p.seq, now, id, { op: "create", after: created }));
  publish();
  return { status: 201, body: { id, entity: created, warnings: [] } };
}

function updateProfile(s: DemoState, p: Protect, { body, now, publish }: DemoRequest, i: number, before: ProfileDef, id: string): Answer {
  const def = body as ProfileDef;
  // The body is the profile's intent (#71): it is kept, and the profile runs with what it resolves to.
  // Kept only once the save is taken: a refused one changes nothing, its view included.
  const dnsName = def.dns_name ?? before.dns_name ?? before.id ?? "";
  if (!isDnsLabel(dnsName)) return refused([{ field: "dns_name", code: "bad_dns_name", message: `"${dnsName}" is not a valid DNS name` }], id);
  if (s.profiles.some((x) => x.id !== before.id && (x.dns_name || x.id) === dnsName)) return refused([{ field: "dns_name", code: "duplicate_dns_name", message: `another profile uses the DNS name "${dnsName}"` }], id);
  const intent = { ...(def as Record<string, unknown>), id: before.id, dns_name: dnsName, system: before.system };
  const after = { ...(profileIntentView(intent).effective as ProfileDef), id: before.id, dns_name: dnsName, system: before.system };
  const twice = (after.trial_bundles ?? []).filter((b) => (after.block ?? []).includes(b));
  if (twice.length > 0) return refused([{ field: "trial_bundles", code: "trial_in_block", message: `${twice.join(", ")} is also a block bundle of the profile` }], id);
  intents(s, "profiles").set(before.id ?? id, intent);
  const changes = diffOf(before, after);
  s.profiles[i] = after;
  if (Object.keys(changes).length > 0) {
    followTrials(p, id, before.trial_bundles ?? [], after.trial_bundles ?? [], now);
    p.journal.unshift(change(++p.seq, now, id, { op: "update", changes }));
    publish();
  }
  return ok({ id, entity: after, warnings: [] });
}

function deleteProfile(s: DemoState, p: Protect, { now, publish }: DemoRequest, i: number, before: ProfileDef, id: string): Answer {
  if (s.unifi.bindings.some(b => b.profile === id)) return { status: 409, body: { error: { code: "conflict", message: "A network uses the profile." } } };
  if (before.system) return { status: 409, body: { error: { code: "conflict", message: "a system profile cannot be deleted" } } };
  s.profiles.splice(i, 1);
  // Its groups and tags go with it.
  for (const d of s.unifi.stations) {
    d.profiles = d.profiles.filter((x) => x !== id);
    d.allowed = d.allowed.filter((x) => x !== id);
  }
  intents(s, "profiles").delete(id);
  followTrials(p, id, before.trial_bundles ?? [], [], now);
  p.journal.unshift(change(++p.seq, now, id, { op: "delete", before }));
  publish();
  return ok({ id, entity: null, warnings: [] });
}
