// What a build finds in a bundle's rules: exceptions that undo other feeds' rules or can't be applied, and blocks of
// whole public suffixes.
import type { BundleDef } from "../../../src/api/types";
import { random } from "../../ids";
import { pageOf } from "../../paging";
import { found, Refusal, type Schemas } from "../../routes";
import { membersOf } from "./match";
import { breadth, suffixSection, type Rule } from "./rules";
import type { ListsState } from "./state";

const under = (name: string, zone: string) => name === zone || name.endsWith(`.${zone}`);
const bundleOf = (s: ListsState, id: string) => found(s.core.config.bundles.get(id), "bundle");
const isBuilt = (s: ListsState, id: string) => (s.builds.get(id)?.builtAt ?? null) !== null;
/** The written rules of a feed in a bundle. None of those made for a long list cancels or is broad. */
const rulesIn = (s: ListsState, bundle: BundleDef) => membersOf(s, bundle).map((m) => ({ feed: m.id, rules: s.feed(m.id).content.parsed.rules.filter(m.takes) }));

/** The rules of other feeds that one rule of `feed` undoes. In a block bundle only an exception with $dnsrewrite does. */
function undone(bundle: BundleDef, rule: Rule, others: readonly Rule[]): Rule[] | undefined {
  if ((bundle.purpose ?? "block") === "block") {
    if (rule.effect !== "allow" || rule.answer === undefined) return undefined;
    return others.filter((r) => r.effect === "rewrite" && under(r.target, rule.target));
  }
  if (rule.effect !== "badfilter") return undefined;
  const cancels = rule.raw.replace(/\$badfilter$/, "").replace(/,badfilter/, "");
  return others.filter((r) => r.raw === cancels);
}

const causeOf = (rule: Rule): Schemas["Unsupported"] | undefined => {
  if (rule.effect !== "allow" || rule.type !== "dns" || rule.answer !== undefined) return undefined;
  if (rule.conditional) return "conditional";
  if (!rule.matches) return undefined;
  return rule.raw.startsWith("@@/") ? "regex" : "wildcard";
};

function canceller(feed: string, rule: Rule, cancelled: readonly Rule[], more: Partial<Schemas["CancellerView"]>): Schemas["CancellerView"] {
  return {
    id: `${feed}:${random(rule.raw, 12)}:${rule.line}`, feed, rule: rule.raw, line: rule.line, cancelled: cancelled.length, sample: cancelled.slice(0, 3).map((r) => r.raw),
    proven: cancelled.length > 0, exhaustive: true, own_name: cancelled.some((r) => r.target === rule.target), cause: null, ...more,
  };
}

type Members = ReturnType<typeof rulesIn>;

/** The rules of some feeds that undo rules of the others. */
const crossing = (bundle: BundleDef, members: Members, wanted: Members) => wanted.flatMap((m) => {
  const others = members.filter((o) => o.feed !== m.feed).flatMap((o) => o.rules);
  return m.rules.flatMap((r) => {
    const gone = undone(bundle, r, others) ?? [];
    return gone.length > 0 ? [canceller(m.feed, r, gone, {})] : [];
  });
});

/** The exceptions that leave blocks of their own feed in place. */
const unsupported = (wanted: Members) => wanted.flatMap((m) => {
  const blocks = m.rules.filter((r) => r.effect === "block" && r.type === "dns");
  return m.rules.flatMap((r) => {
    const cause = causeOf(r);
    const { matches = (name: string) => under(name, r.target) || under(r.target, name) } = r;
    return cause ? [canceller(m.feed, r, blocks.filter((b) => matches(b.target)), { cause })] : [];
  });
});

export function cancellations(s: ListsState, id: string, q: { feed?: string; warning?: string; cursor?: string; limit?: string }): Schemas["Cancellations"] {
  const bundle = bundleOf(s, id);
  if (q.warning && q.warning !== "cross_feed_cancellation" && q.warning !== "unsupported_exception") throw new Refusal(400, "bad_request", "warning: cross_feed_cancellation or unsupported_exception");
  if (!isBuilt(s, id)) return { items: [], next_cursor: null, scanned: false, total: 0 };
  const members = rulesIn(s, bundle);
  const wanted = members.filter((m) => !q.feed || m.feed === q.feed);
  const isBlock = (bundle.purpose ?? "block") === "block";
  const all = [
    ...(q.warning === "unsupported_exception" ? [] : crossing(bundle, members, wanted)),
    ...(q.warning === "cross_feed_cancellation" || !isBlock ? [] : unsupported(wanted)),
  ];
  return { ...pageOf(all, q, (c) => c.id), scanned: true, total: all.length };
}

/** The suffixes that a bundle's feeds block whole, each with the rules that do. */
function suffixes(s: ListsState, bundle: BundleDef) {
  return rulesIn(s, bundle).flatMap(({ feed, rules }) => {
    const by = new Map<string, Rule[]>();
    for (const r of rules) {
      const broad = breadth(r);
      if (broad === "public_suffix" || broad === "private_suffix") by.set(r.target, [...(by.get(r.target) ?? []), r]);
    }
    return [...by].map(([suffix, of]) => ({ feed, suffix, section: suffixSection(suffix) ?? "icann", rules: of }));
  });
}

const SHOWN = 5;
const ruleView = (r: Rule) => ({ line: r.line, rule: r.raw });

export function publicSuffixes(s: ListsState, id: string, q: { feed?: string; section?: string; cursor?: string; limit?: string }): Schemas["PublicSuffixes"] {
  const bundle = bundleOf(s, id);
  if (!isBuilt(s, id)) return { items: [], next_cursor: null, scanned: false, total: 0 };
  const all = suffixes(s, bundle).filter((x) => (!q.feed || x.feed === q.feed) && (!q.section || x.section === q.section));
  const page = pageOf(all, q, (x) => `${x.feed} ${x.suffix}`);
  return {
    items: page.items.map(({ feed, suffix, section, rules }) => {
      const first = pageOf(rules, { limit: String(SHOWN) }, (r) => r.line);
      return { feed, suffix, section, rule_count: rules.length, rules: first.items.map(ruleView), rules_cursor: first.next_cursor };
    }),
    next_cursor: page.next_cursor, scanned: true, total: all.length,
  };
}

export function suffixRules(s: ListsState, id: string, q: { feed: string; suffix: string; cursor?: string; limit?: string }): Schemas["PublicSuffixRulePage"] {
  const { rules } = found(suffixes(s, bundleOf(s, id)).find((x) => x.feed === q.feed && x.suffix === q.suffix), "blocked suffix");
  const page = pageOf(rules, q, (r) => r.line);
  return { items: page.items.map(ruleView), next_cursor: page.next_cursor };
}
