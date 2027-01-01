// What a bundle says of a name, by the rules its feeds hold now.
import type { BundleDef, FeedDef } from "../../../src/api/types";
import { ignoreBundleOf } from "../../../src/features/bundles/picket";
import { found, Refusal, type Schemas } from "../../routes";
import type { Listed } from "../../world";
import { blockedTarget, isAddress, type Rule } from "./rules";
import { keepsRule, type ListsState } from "./state";

interface Found {
  feed: string;
  rule: Rule;
}
interface Member {
  def: FeedDef;
  id: string;
  takes: (r: Rule) => boolean;
}
export interface Verdict {
  outcome: unknown;
  step: string | null;
  matches: (Found & { role: "decisive" | "also_matched" | "overridden" })[];
}

/** A bundle's feeds that are on, with what it takes of each. */
export function membersOf(s: ListsState, bundle: BundleDef | undefined): Member[] {
  return (bundle?.feeds ?? []).flatMap((m) => {
    const def = s.def(m.feed);
    if (!def || def.enabled === false) return [];
    const kept = keepsRule(def);
    return [{ def, id: m.feed, takes: (r: Rule) => kept(r) && (m.rule_types ?? [r.type]).includes(r.type) }];
  });
}

/** Whether a `$badfilter` rule cancels a rule: in a block bundle one of its own feed, else one of any feed. */
function cancelling(s: ListsState, bundle: BundleDef, members: readonly Member[]) {
  const own = (bundle.purpose ?? "block") === "block";
  const all = new Set(own ? [] : members.flatMap((m) => [...s.feed(m.id).content.badfilters.keys()]));
  return (feed: string, r: Rule) => (own ? s.feed(feed).content.badfilters.has(r.raw) : all.has(r.raw));
}

/** The names and ranges whose blocks a block bundle leaves out of its providers' feeds. */
function isIgnored(s: ListsState, bundle: BundleDef, target: string): boolean {
  if ((bundle.purpose ?? "block") !== "block") return false;
  const ignore = s.core.config.bundles.get(ignoreBundleOf(bundle));
  return ignore?.purpose === "ignore" && membersOf(s, ignore).some((m) => !m.def.provider && s.feed(m.id).content.ignores(target));
}

function rewritten({ answer = "" }: Rule) {
  if (isAddress(answer)) return { rewrite: { rcode: 0, records: [[answer.includes(":") ? 28 : 1, { ip: answer }]] } };
  const code = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"].indexOf(answer);
  return { rewrite: code >= 0 ? { rcode: code } : { rcode: 0, cname: answer } };
}

function rank(found: Found[], wins: (r: Rule) => boolean): Verdict["matches"] {
  const first = found.find((f) => wins(f.rule));
  const lesser = (f: Found) => (wins(f.rule) ? "also_matched" : "overridden");
  return found.map((f) => ({ ...f, role: f === first ? "decisive" : lesser(f) }));
}

/** Every rule that matches a name and isn't cancelled or ignored. `ignoring` is a target that is taken for ignored too. */
function matching(s: ListsState, bundle: BundleDef, name: string, ignoring: string | undefined): Found[] {
  const members = membersOf(s, bundle);
  const isCancelled = cancelling(s, bundle, members);
  const ignored = (r: Rule) => {
    const target = blockedTarget(r);
    return target !== undefined && (target === ignoring || isIgnored(s, bundle, target));
  };
  // The admin's own rules are never ignored. Those for some clients or query types decide nothing for everyone.
  return members.flatMap((m) => s.feed(m.id).content.matching(name)
    .filter((r) => m.takes(r) && !r.conditional && !isCancelled(m.id, r) && !(m.def.provider && ignored(r)))
    .map((rule) => ({ feed: m.id, rule })));
}

/**
 * The rules that exceptions leave in force. An exception lifts the blocks of its own feed only, one with $dnsrewrite the
 * rewrites of every feed, and a regular expression none.
 */
function standingRules(all: readonly Found[]): Set<Rule> {
  const exceptions = all.filter((f) => f.rule.effect === "allow");
  const lifted = new Set(exceptions.filter((f) => f.rule.answer === undefined && !f.rule.raw.startsWith("@@/")).map((f) => f.feed));
  const keepsRewrites = exceptions.every((f) => f.rule.answer === undefined);
  return new Set(all.filter(({ feed, rule }) => {
    if (rule.effect === "allow" || (rule.effect === "rewrite" && !keepsRewrites)) return false;
    return rule.important || !lifted.has(feed);
  }).map((f) => f.rule));
}

export function evaluate(s: ListsState, bundle: BundleDef, name: string, ignoring?: string): Verdict {
  const purpose = bundle.purpose ?? "block";
  const all = purpose === "ids" || purpose === "ignore" ? [] : matching(s, bundle, name, ignoring);
  const verdict = (outcome: unknown, step: string | null, wins: (r: Rule) => boolean): Verdict => ({ outcome, step, matches: rank(all, wins) });
  if (all.length === 0) return { outcome: "none", step: null, matches: [] };
  if (purpose === "allow") return verdict("allow", "network", () => true);
  const standing = standingRules(all);
  const rewrite = [...standing].find((r) => r.effect === "rewrite");
  if (rewrite && purpose === "block") return verdict(rewritten(rewrite), "rewrite", (r) => r.effect === "rewrite" && standing.has(r));
  if (standing.size > 0) return verdict(purpose === "lookup_scope" ? "in_scope" : "block", "network", (r) => standing.has(r));
  return verdict("exception", "network", (r) => r.effect === "allow");
}

const decisions = new WeakMap<ListsState, { at: string; known: Map<string, Listed | undefined> }>();

/** The rule of a bundle that decides a name. */
export function listedIn(s: ListsState, bundle: BundleDef, name: string): Listed | undefined {
  const { outcome, matches } = evaluate(s, bundle, name);
  const match = matches.find((m) => m.role === "decisive");
  if (!match || outcome === "exception" || outcome === "none") return undefined;
  const plain = outcome === "allow" ? "allow" : "block";
  const does = typeof outcome === "object" ? "rewrite" : plain;
  return { name, does, feed: match.feed, bundle: bundle.id ?? "", rule: match.rule.raw, line: match.rule.line, ...(match.rule.answer ? { answer: match.rule.answer } : {}) };
}

/** What a profile's allow bundles decide for a name, then its block bundles. */
export function decide(s: ListsState, profile: string | null, name: string): Listed | undefined {
  if (profile === null) return undefined;
  const { config } = s.core;
  const at = `${s.changes} ${s.core.rollout.revision}`;
  let cache = decisions.get(s);
  if (cache?.at !== at) {
    cache = { at, known: new Map() };
    decisions.set(s, cache);
  }
  const key = `${profile} ${name}`;
  if (cache.known.has(key)) return cache.known.get(key);
  const def = config.profiles.get(profile);
  let decided: Listed | undefined;
  for (const id of [...(def?.allow ?? []), ...(def?.block ?? [])]) {
    const bundle = config.bundles.get(id);
    decided ??= bundle && listedIn(s, bundle, name);
  }
  cache.known.set(key, decided);
  return decided;
}

interface ExplainQuery {
  name: string;
  head?: string;
  block?: string;
  answer?: string;
}

export function explain(s: ListsState, id: string, q: ExplainQuery): Schemas["Explanation"] {
  const bundle = found(s.core.config.bundles.get(id), "bundle");
  const name = q.name.replace(/\.$/, "").toLowerCase();
  const { outcome, step, matches } = evaluate(s, bundle, name);
  const build = s.builds.get(id);
  const members = membersOf(s, bundle);
  const wanted = (q.block ?? name).toLowerCase();
  const exempting = members.filter((m) => {
    const { content } = s.feed(m.id);
    return content.badfilters.has(`||${wanted}^`) || content.matching(wanted).some((r) => r.effect === "allow" && !r.conditional);
  });
  const cancels = members.flatMap((m) => {
    const r = s.feed(m.id).content.badfilters.get(`@@||${wanted}^`);
    return r ? [{ feed: m.id, rule: r.raw, line: r.line }] : [];
  });
  const head = q.head ?? null;
  // Until something is built anew, every version decides as the feeds do now.
  if (head && head !== build?.head && (build?.builtAt ?? 0) > s.core.startedAt) throw new Refusal(410, "version_not_retained", `version ${head} of bundle "${id}" is no longer kept`);
  const same = members.every((m) => s.inUse(m.id)?.id === build?.runs[m.id]);
  const builtState = same ? "same" : "differs";
  return {
    bundle: id,
    name,
    outcome,
    step,
    matches: matches.map(({ feed, rule, role }) => ({ feed, rule: rule.raw, line: rule.line, role, level: rule.important ? "important" : null })),
    partial: false,
    block_cancelled_in: (bundle.purpose ?? "block") === "block" ? exempting.map((m) => m.id) : [],
    allow_cancelled_by: bundle.purpose === "allow" ? cancels : [],
    allow_leaves_answer: false,
    feed_runs: Object.fromEntries(members.map((m) => [m.id, s.inUse(m.id)?.id ?? 0])),
    rewrite_order_unknown: false,
    built: build?.builtAt ? builtState : "not_built",
    represents: head
      ? { kind: "head", head, built_at: build?.versions.find((v) => v.head === head)?.published_at ?? null }
      : { kind: "current_feeds", head: null, built_at: null },
  };
}
