import { required } from "../demo/required";
import { groupBy } from "./group";
import type { Category, FeedDef, BundleDef, ProfileDef } from "../src/api/schema";

export const feedCategories: Category[] = ["security", "privacy", "mixed"];
export type SafetySettings = Record<Category, string[]>;
export const defaultSafety: SafetySettings = { security: ["warn-common"], privacy: [], mixed: [] };
export const usesReference = (settings: SafetySettings, id: string) => Object.values(settings).some((ids) => ids.includes(id));

const assignments = (feed: FeedDef, bundles: BundleDef[]) => bundles.filter((b) => b.feeds?.some((m) => m.feed === feed.id));
const blocks = (b: BundleDef) => (b.purpose ?? "block") === "block";
export function checksFor(feed: FeedDef, bundles: BundleDef[], config: SafetySettings) {
  if (feed.enabled === false) return [];
  const used = assignments(feed, bundles);
  if (used.length && !used.some(blocks)) return [];
  return config[feed.category ?? "mixed"].filter((id) => !used.some((b) => b.id === id));
}

export type Overlap = { feed: string; by_feed: string; by_bundle: string; bundle?: string; value: string };
// Offline illustration only. Compare exact names in the small sample and imported
// records. The live console needs findings from core's rule compiler.
export function sampleOverlaps(
  feeds: FeedDef[],
  bundles: BundleDef[],
  profiles: ProfileDef[],
  rules: { feed: string; name: string; does: string }[],
  config: SafetySettings,
) {
  const result = new Map<string, Overlap[]>();
  const records = groupBy(rules, (r) => r.feed);
  const enabled = feeds.filter((f): f is FeedDef & { id: string } => f.enabled !== false && !!f.id);
  for (const target of bundles) {
    const warning = target.purpose === "reference";
    if (!target.id || (!warning && target.purpose !== "allow")) continue;
    const targetId = target.id;
    const names = new Map<string, string>();
    for (const f of enabled) {
      if (!warning && !f.provider) continue;
      if (!target.feeds?.some((m) => m.feed === f.id)) continue;
      for (const r of records.get(f.id) ?? []) if (r.name) names.set(r.name, r.feed);
    }
    if (!names.size) continue;
    for (const f of enabled) {
      const source = assignments(f, bundles).filter(blocks);
      if (warning && !checksFor(f, bundles, config).includes(target.id)) continue;
      const matches = (records.get(f.id) ?? []).filter((r) => r.does === "block" && names.has(r.name));
      if (!matches.length) continue;
      const paired = warning
        ? [source[0]?.id]
        : source
            .map((b) => b.id)
            .filter((id) => id && profiles.some((p) => p.block?.includes(id) && p.allow?.includes(targetId)));
      for (const bundle of paired) {
        const key = warning ? "safety_finding:" + target.id + ":" + f.id : "allow_override:" + target.id + ":" + required(bundle, "allow bundle");
        const entries = result.get(key) ?? [];
        for (const r of matches)
          entries.push({ feed: r.feed, by_feed: required(names.get(r.name), "matching feed"), by_bundle: target.id, bundle, value: r.name });
        result.set(key, entries);
      }
    }
  }
  return result;
}
