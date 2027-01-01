// What the block bundles hold that a reference bundle warns of or an allow bundle lifts, and what ignoring a rule would do.
import type { BundleDef, FeedDef } from "../../../src/api/types";
import { ignoreBundleOf, ignoringBundles } from "../../../src/features/bundles/picket";
import { seedOf, sorted } from "../../ids";
import { pageOf } from "../../paging";
import { found, type Schemas } from "../../routes";
import { iso } from "../../time";
import { evaluate, membersOf } from "./match";
import { ruleTarget, type Rule } from "./rules";
import { keepsRule, type ListsState } from "./state";

type Finding = Schemas["SafetyFinding"];
const CATEGORIES = ["security", "privacy", "mixed"] as const;
const SAFETY_ALERTS = new Set(["safety_finding", "allow_override", "safety_check_incomplete"]);
/** The patterns that a reference bundle may have to be compared. */
const PATTERN_LIMIT = 200_000;

const isBlock = (b: BundleDef) => (b.purpose ?? "block") === "block";
const idOf = (b: BundleDef) => b.id ?? "";

/** The categories whose feeds are compared with a reference bundle. */
function categoriesOf(s: ListsState, reference: string) {
  const checks = s.core.settings.safety_checks;
  return CATEGORIES.filter((c) => (checks?.[c] ?? (c === "security" ? ["warn-common"] : [])).includes(reference));
}

interface Pair {
  kind: "warn" | "allow";
  reference: BundleDef;
  /** Null for the feeds that are in no bundle. */
  block: BundleDef | null;
  feeds: FeedDef[];
}

function pairs(s: ListsState): Pair[] {
  const { config } = s.core;
  const bundles = config.bundles.list();
  const blocks = bundles.filter(isBlock);
  const used = new Set(bundles.flatMap((b) => (b.feeds ?? []).map((m) => m.feed)));
  const free = config.feeds.list().filter((f) => f.enabled !== false && !used.has(f.id ?? ""));
  const out: Pair[] = [];
  for (const reference of bundles.filter((b) => b.purpose === "reference")) {
    const of = categoriesOf(s, idOf(reference));
    const fits = (f: FeedDef) => of.includes(f.category ?? "mixed");
    for (const block of blocks) out.push({ kind: "warn", reference, block, feeds: membersOf(s, block).map((m) => m.def).filter(fits) });
    out.push({ kind: "warn", reference, block: null, feeds: free.filter(fits) });
  }
  const together = new Set(config.profiles.list().flatMap((p) => (p.allow ?? []).flatMap((a) => (p.block ?? []).map((b) => `${a} ${b}`))));
  for (const reference of bundles.filter((b) => b.purpose === "allow")) {
    for (const block of blocks) {
      if (together.has(`${idOf(reference)} ${idOf(block)}`)) out.push({ kind: "allow", reference, block, feeds: membersOf(s, block).map((m) => m.def) });
    }
  }
  return out.filter((p) => p.feeds.length > 0);
}

/** The names that a reference or allow bundle holds. Those of a long list aren't compared. */
function namesOf(s: ListsState, reference: BundleDef): { feed: string; name: string }[] {
  return membersOf(s, reference).flatMap((m) =>
    s.feed(m.id).content.parsed.rules.filter((r) => r.type === "dns" && !r.matches && r.effect !== "badfilter" && (reference.purpose === "allow" || r.effect === "block")).map((r) => ({ feed: m.id, name: r.target })));
}

const pairKey = (p: Pair) => `${idOf(p.reference)} ${p.block ? idOf(p.block) : ""}`;

const known = new WeakMap<ListsState, { at: string; pairs: Pair[]; findings: Map<string, Finding[]> }>();

/** The rule of a feed that blocks a name, unless the feed exempts it. */
function blocking(s: ListsState, feed: FeedDef, name: string): Rule | undefined {
  const rules = s.feed(feed.id ?? "").content.matching(name).filter(keepsRule(feed));
  return rules.some((r) => r.effect === "allow") ? undefined : rules.find((r) => r.effect !== "badfilter" && !r.conditional);
}

function findingsIn(s: ListsState, p: Pair): Finding[] {
  const shared = { kind: p.kind, bundle: p.block ? idOf(p.block) : null, by_bundle: idOf(p.reference), status: "open" };
  const changedAt = (feed: string) => s.feed(feed).changedAt ?? 0;
  return namesOf(s, p.reference).flatMap(({ feed: by_feed, name }) => p.feeds.flatMap((f) => {
    const feed = f.id ?? "";
    const rule = feed === by_feed ? undefined : blocking(s, f, name);
    if (!rule) return [];
    const seen = iso(Math.max(changedAt(feed), changedAt(by_feed)));
    return [{ ...shared, id: seedOf(`finding:${pairKey(p)}:${feed}:${name}`), feed, by_feed, value: name, raw: rule.raw, first_seen: seen, last_seen: seen }];
  }));
}

function compared(s: ListsState) {
  const at = `${s.changes} ${s.core.rollout.revision} ${JSON.stringify(s.core.settings.safety_checks)}`;
  const before = known.get(s);
  if (before?.at === at) return before;
  const all = pairs(s);
  const findings = new Map(all.filter((p) => !s.tooLarge.has(pairKey(p))).map((p) => [pairKey(p), findingsIn(s, p)]));
  const made = { at, pairs: all, findings };
  known.set(s, made);
  return made;
}

/** How one comparison stands: it waits for a build, was skipped for its size, or is done. */
function stateOfPair(s: ListsState, p: Pair): Pick<Schemas["SafetyCheck"], "state" | "pending" | "checked_at" | "names" | "reason" | "over" | "limit"> {
  const builtAt = s.builds.get(idOf(p.block ?? p.reference))?.builtAt;
  const open = { names: null, reason: null, over: null, limit: null };
  if (builtAt == null) return { ...open, state: "pending", pending: "not_checked_yet", checked_at: null };
  const checked_at = iso(builtAt);
  const names = { ...open, names: namesOf(s, p.reference).length };
  if (p.block && s.core.rollout.building.has(idOf(p.block))) return { ...names, state: "pending", pending: "build_waiting", checked_at };
  if (s.tooLarge.has(pairKey(p))) return { names: null, state: "skipped", pending: null, checked_at, reason: "reference_too_large", over: "patterns", limit: PATTERN_LIMIT };
  return { ...names, state: "checked", pending: null, checked_at };
}

/** The checks that a bundle is part of, on either side. */
export const checksFor = (s: ListsState, id: string): Schemas["SafetyCheck"][] =>
  compared(s).pairs.filter((p) => idOf(p.reference) === id || (p.block && idOf(p.block) === id)).map((p) => ({
    kind: p.kind, reference: idOf(p.reference), bundle: p.block ? idOf(p.block) : null, unassigned: p.block === null, feeds: p.feeds.map((f) => f.id ?? ""), ...stateOfPair(s, p),
  }));

/** The findings of every pair, such as the alerts are raised for. */
export const allFindings = (s: ListsState): Finding[] => [...compared(s).findings.values()].flat();

export function findingsOf(s: ListsState, id: string, q: { kind?: string; feed?: string; cursor?: string; limit?: string }): Schemas["BundleSafetyFindings"] {
  const bundle = found(s.core.config.bundles.get(id), "bundle");
  const own = allFindings(s).filter((f) => (isBlock(bundle) ? f.bundle : f.by_bundle) === id && (!q.feed || f.feed === q.feed));
  const count = (kind: string) => own.filter((f) => f.kind === kind).length;
  return {
    counts: { warn: count("warn"), allow: count("allow"), complete: checksFor(s, id).every((c) => c.state === "checked") },
    alerts: s.core.areas.alerts.all().filter((a) => a.state === "open" && a.bundle === id && SAFETY_ALERTS.has(a.kind)),
    findings: pageOf(own.filter((f) => !q.kind || f.kind === q.kind), q, (f) => f.id),
  };
}

/** How each reference bundle stands, for the settings of the checks. */
export function byReference(s: ListsState): Schemas["ReferenceSafetyFindings"][] {
  const all = compared(s);
  return s.core.config.bundles.list().filter((b) => b.purpose === "reference").map((b) => {
    const own = all.pairs.filter((p) => idOf(p.reference) === b.id);
    const ids = (of: Pair[]) => sorted(new Set(of.flatMap((p) => p.feeds.map((f) => f.id ?? ""))));
    return {
      bundle: idOf(b), name: b.name ?? idOf(b), feeds: (b.feeds ?? []).map((m) => m.feed), checked_feeds: ids(own), unassigned_feeds: ids(own.filter((p) => p.block === null)),
      open_findings: own.reduce((n, p) => n + (all.findings.get(pairKey(p))?.length ?? 0), 0), incomplete: own.some((p) => s.tooLarge.has(pairKey(p))),
    };
  });
}

// Ignoring a rule

const NOTHING: Schemas["IgnorePreview"] = {
  target: null, entry: null, subdomains: false, save_to: null, exists: false, reason: null, bundles: [], profiles: [], rules: 0, feeds: 0, more: false, blocked_by: null,
};

/** The manual feed of an ignore bundle that takes new lines. */
const takesEntries = (f: FeedDef | undefined) => f !== undefined && !f.provider && !f.picket && f.enabled !== false && f.format === "adblock";

export function previewIgnore(s: ListsState, q: { feed: string; rule: string; bundle?: string; name?: string }): Schemas["IgnorePreview"] {
  const { config } = s.core;
  const feed = found(config.feeds.get(q.feed), "feed");
  if (!feed.provider) return { ...NOTHING, reason: "manual_rule" };
  const target = ruleTarget(q.rule);
  const holdsRule = (r: Rule) => r.raw === q.rule && r.effect === "block";
  if (q.rule.startsWith("@@") || (target && !s.feed(q.feed).content.blocksOf(target).some(holdsRule))) return { ...NOTHING, reason: q.rule.startsWith("@@") ? "not_a_block" : "gone" };
  if (!target) return { ...NOTHING, reason: "pattern" };
  const blocks = config.bundles.list().filter(isBlock);
  const holds = (b: BundleDef | undefined, id: string) => b?.feeds?.some((m) => m.feed === id) === true;
  const deciding = blocks.filter((b) => (q.bundle ? b.id === q.bundle : holds(b, q.feed)));
  const ignore = deciding.map((b) => config.bundles.get(ignoreBundleOf(b))).find((b) => b?.purpose === "ignore");
  if (!ignore) return { ...NOTHING, target, entry: target, reason: "no_ignore_bundle" };
  const users = ignoringBundles(idOf(ignore), blocks);
  const feeds = config.feeds.list().filter((f) => f.provider && users.some((b) => holds(b, f.id ?? "")));
  const skipped = feeds.flatMap((f) => s.feed(f.id ?? "").content.blocksOf(target).map((r) => ({ feed: f.id, raw: r.raw })));
  const saveTo = (ignore.feeds ?? []).find((m) => takesEntries(config.feeds.get(m.feed)))?.feed ?? null;
  const block = deciding.find((b) => users.includes(b));
  const still = block && evaluate(s, block, (q.name ?? target).toLowerCase(), target);
  const left = still?.outcome === "block" ? still.matches.find((m) => m.role === "decisive") : undefined;
  return {
    target, entry: target, subdomains: skipped.some((r) => r.raw.startsWith("||")), save_to: saveTo, reason: saveTo ? null : "no_manual_feed",
    exists: (ignore.feeds ?? []).some((m) => s.feed(m.feed).content.blocksOf(target).length > 0),
    bundles: users.map(idOf),
    profiles: config.profiles.list().filter((p) => p.block?.some((id) => users.some((b) => b.id === id))).map((p) => p.id ?? ""),
    rules: skipped.length, feeds: new Set(skipped.map((r) => r.feed)).size, more: false,
    blocked_by: left && block ? { bundle: idOf(block), feed: left.feed, line: left.rule.line, rule: left.rule.raw, rewrites: false } : null,
  };
}
