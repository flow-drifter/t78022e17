// What Core would raise alerts for now: what the safety checks found, and what builds warn of.
import type { NewAlert } from "../alerts";
import type { Schemas } from "../../routes";
import { allFindings } from "./safety";
import type { ListsState } from "./state";
import { cancellations, publicSuffixes } from "./warnings";

/** An alert, and since when its cause holds. */
export interface ListAlert extends NewAlert {
  since: number;
}

const SHOWN = 5;
const MOST = { limit: "500" };

function ofFindings(s: ListsState): ListAlert[] {
  const nameOf = (kind: "feeds" | "bundles", id: string) => s.core.config[kind].get(id)?.name ?? id;
  const groups = new Map<string, ReturnType<typeof allFindings>>();
  for (const f of allFindings(s)) {
    const key = f.kind === "warn" ? `safety_finding:${f.by_bundle}:${f.feed}` : `allow_override:${f.by_bundle}:${f.bundle}`;
    groups.set(key, [...(groups.get(key) ?? []), f]);
  }
  return [...groups].map(([dedupe_key, list]) => {
    const [first] = list;
    const { by_bundle, feed, bundle } = { by_bundle: first?.by_bundle ?? "", feed: first?.feed ?? "", bundle: first?.bundle ?? "" };
    // A feed can have a name in several bundles.
    const names = [...new Set(list.map((f) => f.value))];
    const details = { by_bundle, new: names.length, sample: names.slice(0, SHOWN), open_findings: names.length };
    const since = Math.min(...list.map((f) => Date.parse(f.first_seen)));
    const shared = { severity: "info", dedupe_key, since } as const;
    return first?.kind === "warn"
      ? { ...shared, kind: "safety_finding", feed, title: `Feed ${nameOf("feeds", feed)} lists names warn bundle ${nameOf("bundles", by_bundle)} warns about`, details: { ...details, pair: feed } }
      : { ...shared, kind: "allow_override", bundle, title: `Allow bundle ${nameOf("bundles", by_bundle)} overrides blocks of bundle ${nameOf("bundles", bundle)}`, details: { ...details, pair: bundle } };
  });
}

type Guardrail = (key: string, feed: string, title: string, details: object) => ListAlert;
const counted = (n: number, one: string, more = `${one}s`) => `${n} ${n === 1 ? one : more}`;
const WARNINGS = ["cross_feed_cancellation", "unsupported_exception"] as const;

/** The exceptions of one feed that undo other feeds' rules, or that can't be applied. */
function ofExceptions(name: string, feedName: string, warning: (typeof WARNINGS)[number], items: readonly Schemas["CancellerView"][]): [title: string, details: object] {
  const cancelled = items.reduce((n, c) => n + c.cancelled, 0);
  const title = warning === "unsupported_exception"
    ? `Bundle ${name} can't fully apply ${counted(items.length, "exception")} of feed ${feedName}`
    : `Feed ${feedName} in bundle ${name} cancels ${counted(cancelled, "rule")} of other feeds`;
  return [title, {
    warning, cancellers: items.length, cancellations: cancelled, exhaustive: true, unproven: items.filter((c) => !c.proven).length, own_name: items.filter((c) => c.own_name).length,
    preview: items.slice(0, SHOWN).map(({ rule, line, cancelled: n, proven, exhaustive }) => ({ rule, line, cancelled: n, proven, exhaustive })), more: Math.max(0, items.length - SHOWN),
  }];
}

/** The whole suffixes of one section that one feed blocks. */
function ofSuffixes(name: string, feedName: string, section: Schemas["PslSection"], own: readonly Schemas["PublicSuffixView"][]): [title: string, details: object] {
  const names = own.map((x) => x.suffix);
  const kind = section === "icann" ? "public" : "shared";
  return [`Feed ${feedName} in bundle ${name} blocks ${names.length} whole ${kind} ${names.length === 1 ? "suffix" : "suffixes"}: ${names.slice(0, SHOWN).join(", ")}`, {
    warning: "public_suffix", section, suffixes: names.length, rules: own.reduce((n, x) => n + x.rule_count, 0), at_least: false, preview: names.slice(0, SHOWN), more: Math.max(0, names.length - SHOWN), added: [], added_count: 0,
  }];
}

/** One bundle's warnings, each about one of its feeds. */
function ofBundle(s: ListsState, id: string, name: string): ListAlert[] {
  const since = s.builds.get(id)?.builtAt;
  if (since == null) return [];
  const feedName = (feed: string) => s.def(feed)?.name ?? feed;
  const guardrail: Guardrail = (key, feed, title, details) => ({
    kind: "bundle_guardrail", severity: "warning", dedupe_key: `bundle_guardrail:${id}:${key}:${feed}`, bundle: id, feed, title, since, details: { bundle: id, feed, ...details },
  });
  const undoing = cancellations(s, id, MOST).items;
  const exceptions = WARNINGS.flatMap((warning) => {
    const own = undoing.filter((c) => (c.cause !== null) === (warning === "unsupported_exception"));
    return [...new Set(own.map((c) => c.feed))].map((feed) => guardrail(warning, feed, ...ofExceptions(name, feedName(feed), warning, own.filter((c) => c.feed === feed))));
  });
  const suffixes = publicSuffixes(s, id, MOST).items;
  const whole = (["icann", "private"] as const).flatMap((section) => {
    const own = suffixes.filter((x) => x.section === section);
    const key = section === "icann" ? "public_suffix" : "public_suffix_private";
    return [...new Set(own.map((x) => x.feed))].map((feed) => guardrail(key, feed, ...ofSuffixes(name, feedName(feed), section, own.filter((x) => x.feed === feed))));
  });
  return [...exceptions, ...whole];
}

const known = new WeakMap<ListsState, { at: string; alerts: ListAlert[] }>();

export function listAlerts(s: ListsState): ListAlert[] {
  const at = `${s.changes} ${s.core.rollout.revision} ${[...s.builds.values()].reduce((n, b) => n + b.attempt, 0)}`;
  const last = known.get(s);
  if (last?.at === at) return last.alerts;
  const bundles = s.core.config.bundles.list().filter((b) => !["reference", "ids", "ignore"].includes(b.purpose ?? "block"));
  const alerts = [...ofFindings(s), ...bundles.flatMap((b) => ofBundle(s, b.id ?? "", b.name ?? b.id ?? ""))];
  known.set(s, { at, alerts });
  return alerts;
}
