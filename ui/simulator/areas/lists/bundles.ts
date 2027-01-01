// The routes of bundles: their builds and versions, and the files that Core serves of them.
import type { BundleDef } from "../../../src/api/types";
import { RELEASE, type Core } from "../../core";
import { entityRoutes } from "../../entities";
import { hash, seedOf } from "../../ids";
import { pageOf } from "../../paging";
import { found, invalid, Refusal, type Routes, type Schemas } from "../../routes";
import { iso, SECOND } from "../../time";
import { broadBlocks, refuseBroad } from "./files";
import { explain, membersOf } from "./match";
import { acceptedSubdomains } from "./review";
import type { Rule } from "./rules";
import { byReference, checksFor, findingsOf, previewIgnore } from "./safety";
import { keeps, stateOf, type Build, type ListsState } from "./state";
import { cancellations, publicSuffixes, suffixRules } from "./warnings";

/** Reference, IDS and ignore bundles have no version that a gateway gets. */
const isPublished = (b: BundleDef) => !["reference", "ids", "ignore"].includes(b.purpose ?? "block");
const NEVER: Build = { head: null, builtAt: null, attempt: 0, runs: {}, versions: [], stats: {} };

/** What the bundle compiles to, by the kind of its feeds' rules. */
export function totalsOf(s: ListsState, bundle: BundleDef): Schemas["CompiledTotals"] {
  const out = { dns_keys: 0, hot_keys: 0, cold_keys: 0, wildcard_patterns: 0, regex_patterns: 0, rich_rules: 0, ip_runs: 0, browser_rules: 0, suricata_signatures: 0 };
  for (const m of bundle.feeds ?? []) {
    const def = s.def(m.feed);
    if (!def || def.enabled === false) continue;
    const { counts: c, signatures } = s.feed(m.feed).content;
    const takes = (type: Rule["type"]) => keeps(def, type) && (m.rule_types ?? [type]).includes(type);
    if (takes("dns")) {
      const keys = c.dns_exact + c.dns_subdomains + c.dns_rewrite + c.dns_exception;
      out.dns_keys += keys;
      out[m.tier === "cold" ? "cold_keys" : "hot_keys"] += keys;
      out.wildcard_patterns += c.dns_pattern;
      out.regex_patterns += c.dns_regex;
      out.rich_rules += c.dns_rewrite + c.dns_exception;
    }
    if (takes("ip")) out.ip_runs += c.ip_literal + c.ip_range;
    if (takes("browser")) out.browser_rules += c.browser_network + c.browser_cosmetic + c.browser_other;
    out.suricata_signatures += signatures;
  }
  return out;
}

const runsOf = (s: ListsState, bundle: BundleDef) =>
  Object.fromEntries(membersOf(s, bundle).flatMap((m) => {
    const run = s.inUse(m.id);
    return run ? [[m.id, run.id]] : [];
  }));

const HOT_BYTES = 17;
const COLD_BYTES = 24;

function statsOf(s: ListsState, bundle: BundleDef, before: number, reasons: string[]): Record<string, unknown> {
  const t = totalsOf(s, bundle);
  const memory = isPublished(bundle) ? 181 + t.hot_keys * HOT_BYTES + t.ip_runs * 32 + Math.ceil(t.cold_keys * 1.3) + (t.regex_patterns + t.wildcard_patterns) * 900 : 0;
  return {
    mode: "incremental", duration_ms: 48 + Math.floor((t.dns_keys + t.ip_runs) / 140) + (seedOf(`build:${bundle.id}`) % 40), reasons,
    keys_added: Math.max(0, t.dns_keys - before), keys_deleted: Math.max(0, before - t.dns_keys), keys_changed: 0, changed_keys: Math.abs(t.dns_keys - before),
    hot_keys: t.hot_keys, cold_keys: t.cold_keys, hot_bytes: t.hot_keys * HOT_BYTES, edge_mem_bytes: memory, ip_runs: t.ip_runs, ip_shards: t.ip_runs > 0 ? 1 : 0, rich_rules: t.rich_rules,
    patterns: t.regex_patterns + t.wildcard_patterns, shards: 1,
  };
}

/** Builds a bundle from what its feeds hold now. */
export function build(s: ListsState, id: string, at: number, reason = "definition change"): Build {
  const bundle = found(s.core.config.bundles.get(id), "bundle");
  const before = s.builds.get(id) ?? NEVER;
  const runs = runsOf(s, bundle);
  const { feeds, ignore, purpose, hot_max_mib } = bundle;
  const definition = hash(JSON.stringify([feeds, ignore, purpose, hot_max_mib]));
  const keys = Number(before.stats.hot_keys ?? 0) + Number(before.stats.cold_keys ?? 0);
  const stats = statsOf(s, bundle, keys, [reason]);
  const head = isPublished(bundle) ? hash(JSON.stringify([id, definition, runs, [...s.picketOff.keys()], s.changes])) : null;
  const version = head === null ? [] : [{ head, current: true, definition_hash: definition, feed_runs: runs, published_at: iso(at), last_used_at: iso(at), stats }];
  const made: Build = {
    ...before, head, builtAt: at, attempt: before.attempt + 1, runs, stats,
    versions: [...version, ...before.versions.map((v) => ({ ...v, current: false }))],
  };
  delete made.failed;
  s.builds.set(id, made);
  return made;
}

/** The build that the rollout started has ended. */
export function built(s: ListsState, id: string): { head: string; stats: Record<string, unknown> } {
  const made = build(s, id, s.core.now());
  return { head: made.head ?? "", stats: made.stats };
}

const publishedList = (b: BundleDef) => (["allow", "block"].includes(b.purpose ?? "block") ? `/lists/${b.id}.txt` : null);

/** How many alerts about each bundle are open. */
function openAlerts(s: ListsState): Map<string, number> {
  const open = new Map<string, number>();
  for (const { bundle, state } of s.core.areas.alerts.all()) if (bundle && state === "open") open.set(bundle, (open.get(bundle) ?? 0) + 1);
  return open;
}

/** What a failed build leaves: the version before it, or an earlier build that isn't published. */
function leftBy({ head, builtAt }: Pick<Build, "head" | "builtAt">, published: boolean): Schemas["Previous"] {
  if (published && head) return "version";
  return builtAt === null ? "none" : "build";
}

function bundleStatus(s: ListsState, bundle: BundleDef, open: ReadonlyMap<string, number>): Schemas["BundleStatus"] {
  const id = bundle.id ?? "";
  const b = s.builds.get(id) ?? NEVER;
  const now = runsOf(s, bundle);
  const totals = totalsOf(s, bundle);
  const state = b.builtAt === null ? "never" : "ok";
  return {
    bundle: id, purpose: bundle.purpose ?? "block", status: b.failed ? "failed" : state, building: s.core.rollout.building.has(id), attempt: b.attempt,
    head: b.head, built_at: b.builtAt === null ? null : iso(b.builtAt), feed_runs: b.runs, stats: b.stats, compiled_totals: totals,
    behind_feeds: b.builtAt === null ? [] : Object.keys(now).filter((f) => now[f] !== b.runs[f]),
    error: b.failed?.error ?? null, failed_at: b.failed ? iso(b.failed.at) : null, previous: leftBy(b, isPublished(bundle)),
    pattern_notice: b.patterns ?? null, earlier_parser_feeds: b.earlierParser ?? [], browser_list: b.builtAt === null ? null : publishedList(bundle),
    rules_file: totals.suricata_signatures > 0 ? `/lists/${id}.rules` : null,
    open_alerts: open.get(id) ?? 0,
  };
}

/** Whether a profile or a lookup provider names the bundle, so that the gateways have it. */
function isUsed(core: Core, id: string): boolean {
  const profiles = core.config.profiles.list().flatMap((p) => [...(p.allow ?? []), ...(p.block ?? []), ...(p.trial_bundles ?? [])]);
  const lookups = core.config["lookup-providers"].list().flatMap((l) => [...(l.scope?.include_bundles ?? []), ...(l.scope?.exclude_bundles ?? [])]);
  return [...profiles, ...lookups].includes(id);
}

/** Where the version is on each gateway: the same as its configuration. */
function rollout({ core }: ListsState, id: string, { head, builtAt }: Build): Record<string, Schemas["RolloutItem"]> {
  if (head === null || builtAt === null || !isUsed(core, id)) return {};
  const on = (edge: string): Schemas["RolloutItem"] => {
    const shared = { kind: "bundle", target: id, mixed: false, published: head, published_at: iso(builtAt), detail: null };
    const online = core.gatewayOnline(edge);
    const applied = core.rollout.applied.get(edge);
    if (online && applied && applied.config === core.rollout.offered.get(edge)) {
      return { ...shared, state: "applied", applied: head.slice(0, 16), applied_at: iso(Math.max(builtAt + 4 * SECOND, applied.at)), pending_since: null, reason: null };
    }
    return { ...shared, state: "pending", applied: null, applied_at: null, pending_since: iso(builtAt), reason: online ? "activating" : "offline" };
  };
  return Object.fromEntries(core.config.edges.ids().map((edge) => [edge, on(edge)]));
}

function shard(b: Build, part: "hot" | "cold", keys: number): Schemas["ShardView"][] {
  if (keys === 0) return [];
  const cold = part === "cold";
  return [{
    part, shard: 0, keys, base: b.head, deltas: Math.min(3, b.versions.length - 1), overlay_entries: 0, created_at: b.builtAt === null ? null : iso(b.builtAt),
    mem_bytes: cold ? Math.ceil(keys * 1.3) : keys * HOT_BYTES, disk_bytes: cold ? keys * COLD_BYTES : 0,
  }];
}

function bundleDetail(s: ListsState, id: string): Schemas["BundleDetail"] {
  const bundle = found(s.core.config.bundles.get(id), "bundle");
  const status = bundleStatus(s, bundle, openAlerts(s));
  const b = s.builds.get(id) ?? NEVER;
  const { hot_keys, cold_keys, ip_runs } = status.compiled_totals;
  const published = b.head !== null;
  const alert = s.core.areas.alerts.all().find((a) => a.kind === "bundle_pattern_budget" && a.bundle === id && a.state === "open");
  return {
    ...status, edges: rollout(s, id, b), safety_checks: checksFor(s, id), dry_run: b.dryRun ?? null, pattern_alert_id: alert?.id ?? null,
    shards: published ? [...shard(b, "hot", hot_keys), ...shard(b, "cold", cold_keys)] : [],
    ip_shards: published && ip_runs > 0 ? [{ ip_shard: "v6", base: b.head, deltas: 0, mem_bytes: ip_runs * 32, overlay_entries: 0, runs: ip_runs }] : [],
  };
}

// Saves

/** Picket's entries of a system bundle stay unless they are switched off by name (apps/picket-core/src/config/picket.rs). */
function keepPicket(next: BundleDef, before: BundleDef | undefined): BundleDef {
  const { picket = [], picket_off = [] } = before ?? {};
  const defaults = [...picket, ...picket_off];
  if (defaults.length === 0) return { ...next, picket: undefined, picket_off: undefined };
  const off = new Set((next.picket_off ?? picket_off).filter((f) => defaults.includes(f)));
  const feeds = [...(next.feeds ?? [])];
  for (const [at, m] of (before?.feeds ?? []).entries()) {
    if (picket.includes(m.feed) && !off.has(m.feed) && !feeds.some((f) => f.feed === m.feed)) feeds.splice(Math.min(at, feeds.length), 0, m);
  }
  const on = new Set(feeds.map((m) => m.feed));
  return { ...next, feeds, picket: defaults.filter((f) => on.has(f)), picket_off: defaults.filter((f) => !on.has(f)) };
}

function checkBundle(core: Core, next: BundleDef, before: BundleDef | undefined): BundleDef {
  const id = next.id ?? "";
  for (const [i, m] of (next.feeds ?? []).entries()) {
    const feed = core.config.feeds.get(m.feed);
    if (!feed) throw invalid("bundle", id, `feeds[${i}]`, `feed "${m.feed}" doesn't exist`, "unknown_feed");
    if (feed.format === "misp-warninglist" && next.purpose !== "reference") throw invalid("bundle", id, `feeds[${i}]`, `"${feed.name}" is a MISP warninglist, which only a reference bundle takes`, "reference_only");
  }
  const own = { ...next };
  delete own.revision;
  return { ...keepPicket(own, before), trial_profile: before?.trial_profile ?? null };
}

const content = (b: BundleDef) => JSON.stringify({ ...b, name: "", description: "" });

const entity = entityRoutes("bundles", {
  check: checkBundle,
  saved: (core, next, before) => {
    const s = stateOf(core);
    const id = next.id ?? "";
    s.changes += 1;
    if (!s.builds.has(id)) s.builds.set(id, { ...NEVER });
    return before && content(before) === content(next) ? [] : [id];
  },
  deleted: (core, gone) => {
    stateOf(core).builds.delete(gone.id ?? "");
    return undefined;
  },
  shown: (core, b) => ({ ...b, revision: core.config.bundles.revision(b.id ?? "") }),
});

/** The broad blocks that members make effective which the bundle doesn't have yet. */
function reviewBroad(s: ListsState, next: BundleDef) {
  const before = s.core.config.bundles.get(next.id);
  if ((next.purpose ?? "block") !== "block") return;
  const had = new Set(membersOf(s, before).map((m) => m.id));
  refuseBroad(membersOf(s, next).filter((m) => !had.has(m.id)).flatMap((m) => broadBlocks(m.id, s.feed(m.id).content.parsed.rules.filter(m.takes))));
}

// What Core serves

function browserLists(s: ListsState): Schemas["ListView"][] {
  const list = (kind: string, target: string, url: string, at: number, rules: number): Schemas["ListView"] => ({
    kind, target, url, blake3: hash(`${url}:${at}`), version: iso(at).replace(/\D/g, "").slice(0, 12), written_at: iso(at), stats: { rules, added: 0, removed: 0, dropped: 0 },
  });
  const { config } = s.core;
  const size = (id: string) => {
    const bundle = config.bundles.get(id);
    return bundle ? { all: totalsOf(s, bundle).dns_keys + totalsOf(s, bundle).browser_rules, browser: totalsOf(s, bundle).browser_rules } : { all: 0, browser: 0 };
  };
  const at = (id: string) => s.builds.get(id)?.builtAt ?? 0;
  const bundles = config.bundles.list().filter((b) => publishedList(b) && at(b.id ?? "") > 0).map((b) => list("bundle", b.id ?? "", publishedList(b) ?? "", at(b.id ?? ""), size(b.id ?? "").all));
  const profiles = config.profiles.list().flatMap((p) => {
    const ids = [...(p.allow ?? []), ...(p.block ?? [])];
    const newest = Math.max(0, ...ids.map(at));
    const sum = (key: "all" | "browser") => ids.reduce((n, id) => n + size(id)[key], 0);
    if (newest === 0) return [];
    return [list("all", p.id ?? "", `/lists/profiles/${p.id}-all.txt`, newest, sum("all")), list("not_covered_by_dns", p.id ?? "", `/lists/profiles/${p.id}.txt`, newest, sum("browser"))];
  });
  return [...bundles, ...profiles].sort((a, b) => a.url.localeCompare(b.url));
}

const extensionBuilds = (): Schemas["BrowserExtensionBuilds"] => ({
  items: (["brave.zip", "firefox.xpi"] as const).map((name, i) => {
    const file = `picket-browser-extension-${RELEASE}-${name}`;
    return { browser: name.split(".")[0] ?? "", version: RELEASE, file, path: `/browser-extension/${file}`, size: 184_320 + i * 2_048, sha256: hash(file) };
  }),
});

/** A query parameter that a route can't do without. */
function asked(value: string | undefined, name: string): string {
  if (!value) throw new Refusal(400, "bad_request", `missing field \`${name}\``);
  return value;
}

export const bundleRoutes = {
  ...entity,
  "POST /bundles": (core, call) => {
    acceptedSubdomains(stateOf(core), { bundle: call.body }, call.query.accept_subdomains);
    return entity["POST /bundles"](core, call);
  },
  "PUT /bundles/{id}": (core, call) => {
    const s = stateOf(core);
    const next = { ...call.body, id: call.path.id };
    found(core.config.bundles.get(call.path.id), "bundle");
    if (call.query.review_broad === "true") reviewBroad(s, next);
    acceptedSubdomains(s, { bundle: next }, call.query.accept_subdomains);
    return entity["PUT /bundles/{id}"](core, call);
  },
  "GET /bundle-status": (core) => {
    const open = openAlerts(stateOf(core));
    return core.config.bundles.list().map((b) => bundleStatus(stateOf(core), b, open));
  },
  "GET /bundles/{id}/status": (core, { path }) => bundleDetail(stateOf(core), path.id),
  "GET /bundles/{id}/versions": (core, { path, query }) => {
    found(core.config.bundles.get(path.id), "bundle");
    return pageOf(stateOf(core).builds.get(path.id)?.versions ?? [], query, (v) => v.head);
  },
  "POST /bundles/{id}/build": (core, { path }) => {
    const bundle = found(core.config.bundles.get(path.id), "bundle");
    if (bundle.purpose === "ignore") throw new Refusal(409, "conflict", "an ignore bundle is never built: the block bundles that use it are");
    core.rollout.build(path.id);
    return { bundle: path.id, queued: true, attempt: stateOf(core).builds.get(path.id)?.attempt ?? 0 };
  },
  "GET /bundles/{id}/explain": (core, { path, query }) => explain(stateOf(core), path.id, { ...query, name: asked(query.name, "name") }),
  "GET /bundles/{id}/cancellations": (core, { path, query }) => cancellations(stateOf(core), path.id, query),
  "GET /bundles/{id}/public-suffixes": (core, { path, query }) => publicSuffixes(stateOf(core), path.id, query),
  "GET /bundles/{id}/public-suffixes/rules": (core, { path, query }) => suffixRules(stateOf(core), path.id, { ...query, feed: asked(query.feed, "feed"), suffix: asked(query.suffix, "suffix") }),
  "GET /bundles/{id}/safety-findings": (core, { path, query }) => findingsOf(stateOf(core), path.id, query),
  "GET /safety-findings": (core) => byReference(stateOf(core)),
  "GET /ignore-preview": (core, { query }) => previewIgnore(stateOf(core), { ...query, feed: asked(query.feed, "feed"), rule: asked(query.rule, "rule") }),
  "GET /browser-lists": (core) => browserLists(stateOf(core)),
  "GET /browser-extension": () => extensionBuilds(),
} satisfies Partial<Routes>;
