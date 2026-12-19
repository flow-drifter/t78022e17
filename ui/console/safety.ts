import { required } from "../demo/required";
import { groupBy } from "./group";
import type { BundleDef, BundleFeed, Category, FeedDef, ProfileDef } from "../src/api/schema";

export const feedCategories: Category[] = ["security", "privacy", "mixed"];
export type SafetySettings = Record<Category, string[]>;
export const defaultSafety: SafetySettings = { security: ["warn-common"], privacy: [], mixed: [] };
export const usesReference = (settings: SafetySettings, id: string) => Object.values(settings).some((ids) => ids.includes(id));

const blocks = (b: BundleDef) => (b.purpose ?? "block") === "block";
const hasMember = (bundle: BundleDef, feedId?: string) => !!feedId && !!bundle.feeds?.some((m) => m.feed === feedId);
const includesDns = (member: BundleFeed) => member.rule_types == null || member.rule_types.includes("dns");
const feedTakesDns = (feed: FeedDef) => feed.modes?.dns?.mode !== "drop";
const hasDnsMember = (bundle: BundleDef, feed: FeedDef) =>
  bundle.purpose !== "ids" &&
  feedTakesDns(feed) &&
  !!feed.id &&
  !!bundle.feeds?.some((m) => m.feed === feed.id && includesDns(m));

const assignments = (feed: FeedDef, bundles: BundleDef[]) => bundles.filter((b) => hasMember(b, feed.id));
const dnsBlockAssignments = (feed: FeedDef, bundles: BundleDef[]) =>
  bundles.filter((b) => blocks(b) && hasDnsMember(b, feed));

export function checksFor(feed: FeedDef, bundles: BundleDef[], config: SafetySettings) {
  if (feed.enabled === false) return [];
  const used = assignments(feed, bundles);
  if (used.length === 0) return feed.format === "misp-warninglist" ? [] : config[feed.category ?? "mixed"];
  if (!used.some(blocks)) return [];
  return config[feed.category ?? "mixed"].filter((id) => !used.some((b) => b.id === id));
}

export type Overlap = { feed: string; by_feed: string; by_bundle: string; bundle?: string; value: string };
type SampleRule = { feed: string; name: string; does: string };
type EnabledFeed = FeedDef & { id: string };

function collectTargetNames(
  target: BundleDef,
  warning: boolean,
  enabled: EnabledFeed[],
  records: Map<string, SampleRule[]>,
) {
  const names = new Map<string, string>();
  for (const f of enabled) {
    if (!warning && !f.provider) continue;
    if (!hasDnsMember(target, f)) continue;
    for (const r of records.get(f.id) ?? []) {
      if (r.name && (!warning || r.does !== "allow")) names.set(r.name, r.feed);
    }
  }
  return names;
}

function pairedBundles(
  source: BundleDef[],
  unassigned: boolean,
  warning: boolean,
  targetId: string,
  profiles: ProfileDef[],
) {
  if (warning) {
    if (unassigned) return [undefined];
    return source[0]?.id ? [source[0].id] : [];
  }
  return source
    .map((b) => b.id)
    .filter((id) => id && profiles.some((p) => p.block?.includes(id) && p.allow?.includes(targetId)));
}

function recordBundleOverlaps(
  result: Map<string, Overlap[]>,
  targetId: string,
  warning: boolean,
  feedId: string,
  paired: (string | undefined)[],
  matches: SampleRule[],
  names: Map<string, string>,
) {
  for (const bundle of paired) {
    const key = warning
      ? "safety_finding:" + targetId + ":" + feedId
      : "allow_override:" + targetId + ":" + required(bundle, "allow bundle");
    const entries = result.get(key) ?? [];
    for (const r of matches) {
      entries.push({
        feed: r.feed,
        by_feed: required(names.get(r.name), "matching feed"),
        by_bundle: targetId,
        bundle,
        value: r.name,
      });
    }
    result.set(key, entries);
  }
}

function collectTargetOverlaps(params: {
  result: Map<string, Overlap[]>;
  targetId: string;
  warning: boolean;
  enabled: EnabledFeed[];
  bundles: BundleDef[];
  profiles: ProfileDef[];
  records: Map<string, SampleRule[]>;
  config: SafetySettings;
  names: Map<string, string>;
}) {
  const { result, targetId, warning, enabled, bundles, profiles, records, config, names } = params;
  for (const f of enabled) {
    if (!feedTakesDns(f)) continue;
    if (warning && !checksFor(f, bundles, config).includes(targetId)) continue;
    const used = assignments(f, bundles);
    const source = dnsBlockAssignments(f, bundles);
    const paired = pairedBundles(source, used.length === 0, warning, targetId, profiles);
    if (!paired.length) continue;
    const matches = (records.get(f.id) ?? []).filter((r) => r.does === "block" && names.has(r.name));
    if (!matches.length) continue;
    recordBundleOverlaps(result, targetId, warning, f.id, paired, matches, names);
  }
}

// Offline illustration only. Compare exact names in the small sample and imported
// records. The live console needs findings from core's rule compiler.
export function sampleOverlaps(
  feeds: FeedDef[],
  bundles: BundleDef[],
  profiles: ProfileDef[],
  rules: SampleRule[],
  config: SafetySettings,
) {
  const result = new Map<string, Overlap[]>();
  const records = groupBy(rules, (r) => r.feed);
  const enabled = feeds.filter((f): f is EnabledFeed => f.enabled !== false && !!f.id);
  for (const target of bundles) {
    const warning = target.purpose === "reference";
    if (!target.id || (!warning && target.purpose !== "allow")) continue;
    const names = collectTargetNames(target, warning, enabled, records);
    if (!names.size) continue;
    collectTargetOverlaps({ result, targetId: target.id, warning, enabled, bundles, profiles, records, config, names });
  }
  return result;
}
