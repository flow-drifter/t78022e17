// The feeds that a provider's files give: each listed file that its patterns select, up to the limits.
import type { FeedDef, FeedProviderDef } from "../../../src/api/types";
import { found, type Schemas } from "../../routes";
import { Content } from "./content";
import { glob } from "./glob";
import { feedIdOf, fixedFile, longList } from "./sources";
import type { ListedFile, ListsState } from "./state";

/** The feeds that an installation may have. */
const MOST_FEEDS = 2048;
const mostPerProvider = (s: ListsState) => s.core.settings.feeds?.max_per_provider ?? 100;

export const providerOf = (s: ListsState, id: string): FeedProviderDef => found(s.core.config["feed-providers"].get(id), "feed provider");
export const providerState = (s: ListsState, id: string) => found(s.providers.get(id), "feed provider");
export const feedsOf = (s: ListsState, provider: string) => s.core.config.feeds.list().filter((f) => f.provider === provider);

export const excludedBy = (p: FeedProviderDef, file: string) => (p.exclude ?? []).filter((x) => glob(x, file));
const entryFor = (p: FeedProviderDef, file: string) => p.files?.find((f) => glob(f.match, file));
export const isSelected = (p: FeedProviderDef, file: string) => entryFor(p, file) !== undefined && excludedBy(p, file).length === 0;

interface Skipped extends ListedFile {
  reason: "provider_cap" | "install_limit" | "pending";
}

/** The files a provider selects that have no feed, each with why. */
export function skippedOf(s: ListsState, p: FeedProviderDef): Skipped[] {
  const id = p.id ?? "";
  const taken = new Set(feedsOf(s, id).map((f) => f.file));
  const full = taken.size >= mostPerProvider(s);
  const limit = s.core.config.feeds.ids().length >= MOST_FEEDS;
  const room = limit ? "install_limit" : "pending";
  return (s.providers.get(id)?.files ?? []).filter((f) => isSelected(p, f.file) && !taken.has(f.file)).map((f) => ({ ...f, reason: full ? "provider_cap" : room }));
}

export function skippedCounts(s: ListsState, p: FeedProviderDef): Schemas["SkippedCounts"] {
  const counts = { cap: mostPerProvider(s), limit: MOST_FEEDS, provider_cap: 0, install_limit: 0, pending: 0 };
  for (const { reason } of skippedOf(s, p)) counts[reason] += 1;
  return counts;
}

/** The feed that Core makes for a file. */
function feedFor(s: ListsState, p: FeedProviderDef, { file, holds }: ListedFile): FeedDef {
  const fixed = fixedFile(p.module);
  const set = (entryFor(p, file)?.feed ?? {}) as Partial<FeedDef>;
  const made = fixed ? (p.id ?? "") : feedIdOf(p.id ?? "", file);
  let id = made;
  let n = 2;
  while (s.core.config.feeds.has(id)) id = `${made}-${n++}`;
  const format = holds === "ambiguous" || holds === "error" || holds === null ? "adblock" : holds;
  return { format, category: "mixed", enabled: true, ...set, id, name: set.name ?? (fixed ? p.name : file), provider: p.id, file };
}

/** Adds the feeds that are missing. Returns their ids. */
export function addFeeds(s: ListsState, p: FeedProviderDef, at: number, written: Record<string, Record<number, string>> = {}): string[] {
  const added: string[] = [];
  const room = Math.min(mostPerProvider(s) - feedsOf(s, p.id ?? "").length, MOST_FEEDS - s.core.config.feeds.ids().length);
  for (const listed of skippedOf(s, p).slice(0, Math.max(0, room))) {
    const def = s.core.config.feeds.save(feedFor(s, p, listed));
    const id = def.id ?? "";
    const content = new Content(def, longList(id, def.format ?? "adblock", written[id]));
    const total = s.totals(def, content);
    s.feeds.set(id, { content, changedAt: at, foundAt: at, runs: [s.run(id, { kind: "download", at, total, added: total, content })] });
    added.push(id);
  }
  s.changes += added.length;
  return added;
}

/** The feeds of a provider that wait for a review: on, in no bundle, and nobody decided to keep them so. */
export const waitingFeeds = (s: ListsState, provider: string) =>
  feedsOf(s, provider).filter((f) => f.enabled !== false && !s.feed(f.id ?? "").kept && s.bundlesOf(f.id ?? "").length === 0);

/** Puts feeds into a bundle that are not in it. Returns whether any was added. */
export function addToBundle(s: ListsState, bundle: string, feeds: readonly string[]): boolean {
  const def = s.core.config.bundles.get(bundle);
  const missing = feeds.filter((f) => !def?.feeds?.some((m) => m.feed === f));
  if (!def || missing.length === 0) return false;
  s.core.config.bundles.save({ ...def, feeds: [...(def.feeds ?? []), ...missing.map((feed) => ({ feed }))] });
  s.changes += 1;
  return true;
}
