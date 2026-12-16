// The URL state of the Lists area's pages (DESIGN §3, §5): the open tab, the open record, the
// folder of a file browser, and the range and edge where a tab shows history. Addresses the old
// pages used keep working: a tab that moved is read as the tab that holds it now.
import { parseStep } from "@/lib/step";
import { parseInvestigationSearch, searchText as str, type InvestigationSearch } from "@/lib/time-range";

/** A tab id from the URL: one of `tabs` (not the first, which is the bare path), or what an old id became. */
function tabOf<const T extends string>(v: unknown, tabs: readonly T[], moved: Record<string, T | undefined> = {}): T | undefined {
  const t = str(v, 64);
  if (t === undefined) return undefined;
  if (Object.hasOwn(moved, t)) return moved[t];
  return (tabs as readonly string[]).includes(t) ? (t as T) : undefined;
}

export const BUNDLE_TABS = ["findings", "settings", "advanced"] as const;
export interface BundleSearch extends InvestigationSearch {
  tab?: (typeof BUNDLE_TABS)[number];
}
export function parseBundleSearch(s: Record<string, unknown>): BundleSearch {
  return {
    ...parseInvestigationSearch(s),
    // The feeds and "find a name" are on the overview; the build's internals are under Advanced.
    tab: tabOf(s.tab, BUNDLE_TABS, { overview: undefined, feeds: undefined, explain: undefined, warnings: "findings", shards: "advanced", versions: "advanced", cold: "advanced" }),
  };
}

export const PURPOSES = ["block", "allow", "lookup_scope", "reference", "ids"] as const;
export interface NewBundleSearch {
  purpose?: (typeof PURPOSES)[number];
}
export function parseNewBundleSearch(s: Record<string, unknown>): NewBundleSearch {
  const p = str(s.purpose, 16);
  return { purpose: (PURPOSES as readonly string[]).includes(p ?? "") ? (p as NewBundleSearch["purpose"]) : undefined };
}

export interface SafetyChecksSearch {
  /** The reference bundle whose findings are open. */
  bundle?: string;
}
export function parseSafetyChecksSearch(s: Record<string, unknown>): SafetyChecksSearch {
  return { bundle: str(s.bundle, 128) };
}

export const FEED_LIST_VIEWS = [
  { value: "attention", label: "Needing attention" },
  { value: "unused", label: "In no bundle" },
  { value: "manual", label: "Manual lists" },
  { value: "provider", label: "From a provider" },
] as const;

export function feedListView(value: unknown) {
  return FEED_LIST_VIEWS.find(option => option.value === value)?.value;
}

export function parseListFilterSearch(s: Record<string, unknown>): { q?: string } {
  const q = str(s.q);
  return { q: q?.trim() ? q : undefined };
}

export function parseFeedListSearch(s: Record<string, unknown>): { q?: string; show?: (typeof FEED_LIST_VIEWS)[number]["value"] } {
  return { ...parseListFilterSearch(s), show: feedListView(s.show) };
}

/** The part of a Settings tab that is open (`patterns/steps.tsx`). */
export interface StepSearch {
  step?: string;
}

export const FEED_TABS = ["file", "entries", "settings", "updates", "advanced"] as const;
export interface FeedSearch extends InvestigationSearch, StepSearch {
  tab?: (typeof FEED_TABS)[number] | "overview";
  /** The update whose detail is open (its id). */
  update?: string;
}
export function parseFeedSearch(s: Record<string, unknown>): FeedSearch {
  const update = str(typeof s.update === "number" ? String(s.update) : s.update, 32);
  return {
    ...parseInvestigationSearch(s),
    step: parseStep(s.step),
    // A manual feed leads with its file, so its overview is a named tab; a downloaded feed's is the bare path.
    tab: tabOf(s.tab, [...FEED_TABS, "overview"] as const, { runs: "updates", checks: "advanced", metrics: "advanced" }),
    update: update && /^\d+$/.test(update) ? update : undefined,
  };
}

export const NEW_FEED_STARTS = ["manual", "import"] as const;
export interface NewFeedSearch {
  start?: (typeof NEW_FEED_STARTS)[number];
}
export function parseNewFeedSearch(s: Record<string, unknown>): NewFeedSearch {
  return { start: s.start === "import" ? "import" : s.start === "manual" ? "manual" : undefined };
}

export const PROVIDER_TABS = ["files", "settings", "activity", "advanced"] as const;
export interface FeedProviderSearch extends InvestigationSearch, StepSearch {
  tab?: (typeof PROVIDER_TABS)[number];
  /** The Files tab's folder and search, so Back walks up a folder or out of a search. */
  prefix?: string;
  q?: string;
  /** The Files tab shows only what waits for a review, or every file the provider lists; neither: its feeds. */
  show?: "review" | "all";
}

/**
 * core's bounds (feeds/api.rs `MAX_LISTING_PREFIX`, `MAX_LISTING_Q`): `prefix` at most 4,096 bytes
 * and `q` 256 characters; past them, dropped. A prefix is a folder: one typed without its last
 * `/` gets it, so names are never cut mid-segment.
 */
export function parseFeedProviderSearch(s: Record<string, unknown>): FeedProviderSearch {
  const raw = str(s.prefix, 4096);
  const folder = raw && !raw.endsWith("/") ? `${raw}/` : raw;
  const text = str(s.q, 1024);
  // Past core's bounds a folder or a search is dropped, and with it the view it would have opened.
  const prefix = folder && new TextEncoder().encode(folder).length <= 4096 ? folder : undefined;
  const q = text && Array.from(text).length <= 256 ? text : undefined;
  const tab = tabOf(s.tab, PROVIDER_TABS, { status: undefined, overview: undefined, feeds: "files", review: "files", checks: "activity", backtest: "advanced" });
  return {
    ...parseInvestigationSearch(s),
    step: parseStep(s.step),
    tab,
    prefix,
    q,
    // A folder or a search is of the whole listing, as in the addresses the old page used.
    show: s.show === "review" || s.tab === "review" ? "review" : s.show === "all" || prefix || q ? "all" : undefined,
  };
}

export const NEW_PROVIDER_STARTS = ["preset", "url", "module"] as const;
export interface NewFeedProviderSearch {
  start?: (typeof NEW_PROVIDER_STARTS)[number];
}
export function parseNewFeedProviderSearch(s: Record<string, unknown>): NewFeedProviderSearch {
  const v = str(s.start, 16);
  return { start: (NEW_PROVIDER_STARTS as readonly string[]).includes(v ?? "") ? (v as NewFeedProviderSearch["start"]) : undefined };
}

export const LOOKUP_TABS = ["settings", "activity"] as const;
export interface LookupProviderSearch extends InvestigationSearch, StepSearch {
  tab?: (typeof LOOKUP_TABS)[number];
}
export function parseLookupProviderSearch(s: Record<string, unknown>): LookupProviderSearch {
  return { ...parseInvestigationSearch(s), step: parseStep(s.step), tab: tabOf(s.tab, LOOKUP_TABS, { status: undefined, overview: undefined, charts: "activity" }) };
}
