// The demo's ignore bundles: what they leave out of the block bundles that use them, and what ignoring a rule would do.
import type { BundleDef, FeedDef } from "../src/api/types";
import type { IgnorePreview } from "../src/api/schema";
import { ignoreBundleOf, ignoringBundles } from "../src/features/bundles/picket";
import { splitRule } from "../src/features/bundles/rule-comment";
import type { Rule } from "./investigate";
import type { DemoState } from "./seed";

const ADDRESS = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[\da-f]*:[\da-f:]+)(?:\/\d{1,3})?$/i;

/** The name, address or range that a rule is written for, or null for a wildcard or a pattern. */
export function ruleTarget(text: string): string | null {
  const { rule } = splitRule(text);
  if (ADDRESS.test(rule)) return rule.toLowerCase();
  const name = /^(?:\|\|([\w.-]+)\^|(?:0\.0\.0\.0\s+|127\.0\.0\.1\s+)?([\w.-]+))$/.exec(rule);
  return (name?.[1] ?? name?.[2])?.toLowerCase() ?? null;
}

const holds = (b: BundleDef | undefined, feed: string) => Boolean(b?.feeds?.some((m) => m.feed === feed));
const fromProvider = (s: DemoState, feed: string) => Boolean(s.feeds.find((f) => f.id === feed)?.provider);

function ignoreBundle(s: DemoState, block: BundleDef): BundleDef | undefined {
  const id = ignoreBundleOf(block);
  return s.bundles.find((b) => b.def.id === id && b.def.purpose === "ignore")?.def;
}

/** Whether a block bundle goes without the rule. `more` is a target that isn't saved yet. */
export function ignoredBy(s: DemoState, rules: readonly Rule[], block: BundleDef, more?: string | null) {
  const ignore = ignoreBundle(s, block);
  const targets = new Set(rules.filter((r) => r.does === "block" && holds(ignore, r.feed)).map((r) => ruleTarget(r.text)));
  if (more) targets.add(more);
  targets.delete(null);
  return (r: Rule) => r.does === "block" && fromProvider(s, r.feed) && targets.has(ruleTarget(r.text));
}

const NOTHING: IgnorePreview = {
  target: null, entry: null, subdomains: false, save_to: null, exists: false, reason: null,
  bundles: 0, rules: 0, feeds: 0, more: false, blocked_by: null,
};

const takesEntries = (f: FeedDef) => !f.provider && !f.picket && f.enabled !== false && f.format === "adblock";

/** `GET ignore-preview`. `blocker` is what would block a name in a block bundle once `target` is ignored too. */
export function previewIgnore(
  s: DemoState,
  rules: readonly Rule[],
  q: URLSearchParams,
  blocker: (block: BundleDef, name: string, target: string) => IgnorePreview["blocked_by"],
): IgnorePreview {
  const feed = q.get("feed") ?? "";
  const line = q.get("rule") ?? "";
  if (!fromProvider(s, feed)) return { ...NOTHING, reason: "manual_rule" };
  if (rules.find((r) => r.feed === feed && r.text === line)?.does !== "block") return { ...NOTHING, reason: "not_a_block" };
  const target = ruleTarget(line);
  if (!target) return { ...NOTHING, reason: "pattern" };
  const blocks = s.bundles.map((b) => b.def).filter((b) => (b.purpose ?? "block") === "block");
  const asked = q.get("bundle");
  const deciding = blocks.filter((b) => (asked ? b.id === asked : holds(b, feed)));
  const ignore = deciding.map((b) => ignoreBundle(s, b)).find(Boolean);
  if (!ignore?.id) return { ...NOTHING, target, entry: target, reason: "no_ignore_bundle" };
  const users = ignoringBundles(ignore.id, blocks);
  const skipped = rules.filter(
    (r) => r.does === "block" && ruleTarget(r.text) === target && fromProvider(s, r.feed) && users.some((b) => holds(b, r.feed)),
  );
  const saveTo = s.feeds.find((f) => takesEntries(f) && holds(ignore, f.id ?? ""))?.id;
  const block = deciding.find((b) => users.includes(b));
  return {
    target,
    entry: target,
    subdomains: skipped.some((r) => r.text.startsWith("||")),
    save_to: saveTo ?? null,
    exists: rules.some((r) => holds(ignore, r.feed) && ruleTarget(r.text) === target),
    reason: saveTo ? null : "no_manual_feed",
    bundles: users.length,
    rules: skipped.length,
    feeds: new Set(skipped.map((r) => r.feed)).size,
    more: false,
    blocked_by: block ? blocker(block, q.get("name") ?? target, target) : null,
  };
}
