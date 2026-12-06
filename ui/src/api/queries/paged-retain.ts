// Monotonic cutoff retention summaries and reference-preserving structural sharing for `usePagedList`.
// All per-page and per-predicate caches use WeakMaps keyed on immutable objects with zero strong
// references to row objects, so pruned/evicted/removed pages are collected automatically.
import { replaceEqualDeep, type InfiniteData } from "@tanstack/react-query";

/** A page of a list, newest first: each next page starts after the previous page's last row. */
export interface ListPage {
  items: unknown[];
  next_cursor?: string | null;
}

export type ListData<P extends ListPage> = InfiniteData<P, string | undefined>;

export interface MonotonicCutoffSpec<R = unknown> {
  readonly rank: (row: R) => number;
  readonly cutoff: number;
  readonly floor: number;
}

interface PageRankSummary {
  readonly rank: (row: unknown) => number;
  readonly floor: number;
  readonly length: number;
  readonly minInBand: number;
  readonly maxInBand: number;
  readonly hasExempt: boolean;
}

interface RankBoundsAcc {
  min: number;
  max: number;
  hasExempt: boolean;
}

export type PageRetainClass = "all_kept" | "all_dropped" | "mixed";

/** Shared no-op predicate recognized in O(1) by retention scanners and render filters. */
export const KEEP_ALL_ROWS: (row: unknown) => boolean = () => true;

const monotonicCutoffs = new WeakMap<object, MonotonicCutoffSpec>();
const pageRankSummaries = new WeakMap<ListPage, PageRankSummary>();

export function isKeepAll(retain: unknown): boolean {
  return retain === KEEP_ALL_ROWS;
}

export function getMonotonicCutoff(retain: unknown): MonotonicCutoffSpec | undefined {
  return typeof retain === "function" ? monotonicCutoffs.get(retain) : undefined;
}

/**
 * Builds a retention predicate keeping rows whose numeric `rank(row)` is `NaN`, strictly below
 * `floor`, or at least `cutoff`, while attaching monotonic bounds metadata so immutable pages are
 * summarized once and classified in O(1) as `cutoff` rolls forward.
 */
export function retainFromCutoff<R>(opts: {
  rank: (row: R) => number;
  cutoff: number;
  floor?: number;
}): (row: R) => boolean {
  const floor = opts.floor ?? Number.NEGATIVE_INFINITY;
  const { rank, cutoff } = opts;
  if (Number.isNaN(cutoff) || Number.isNaN(floor) || cutoff <= floor) {
    return KEEP_ALL_ROWS;
  }
  const fn = (row: R): boolean => {
    const v = rank(row);
    return Number.isNaN(v) || v < floor || v >= cutoff;
  };
  monotonicCutoffs.set(fn, { rank: rank as (row: unknown) => number, cutoff, floor });
  return fn;
}

function getCachedSummary(page: ListPage, spec: MonotonicCutoffSpec): PageRankSummary | undefined {
  const existing = pageRankSummaries.get(page);
  if (!existing) return undefined;
  const same =
    existing.rank === spec.rank &&
    existing.floor === spec.floor &&
    existing.length === page.items.length;
  return same ? existing : undefined;
}

function createBoundsAcc(): RankBoundsAcc {
  return { min: Number.POSITIVE_INFINITY, max: Number.NEGATIVE_INFINITY, hasExempt: false };
}

function recordRankValue(acc: RankBoundsAcc, value: number, floor: number): void {
  if (Number.isNaN(value) || value < floor) {
    acc.hasExempt = true;
    return;
  }
  if (value < acc.min) acc.min = value;
  if (value > acc.max) acc.max = value;
}

function storeSummary(page: ListPage, spec: MonotonicCutoffSpec, acc: RankBoundsAcc): PageRankSummary {
  const summary: PageRankSummary = {
    rank: spec.rank,
    floor: spec.floor,
    length: page.items.length,
    minInBand: acc.min,
    maxInBand: acc.max,
    hasExempt: acc.hasExempt,
  };
  pageRankSummaries.set(page, summary);
  return summary;
}

function summarizePage(page: ListPage, spec: MonotonicCutoffSpec): PageRankSummary {
  const cached = getCachedSummary(page, spec);
  if (cached) return cached;
  const acc = createBoundsAcc();
  for (let i = 0; i < page.items.length; i++) {
    recordRankValue(acc, spec.rank(page.items[i]), spec.floor);
  }
  return storeSummary(page, spec, acc);
}

function classifyBySummary(summary: PageRankSummary, cutoff: number): PageRetainClass {
  if (cutoff <= summary.minInBand) return "all_kept";
  if (cutoff > summary.maxInBand && !summary.hasExempt) return "all_dropped";
  return "mixed";
}

/** Classifies a page against `retain` in O(1) when clean or covered by a cached monotonic summary. */
export function classifyPageRetain<P extends ListPage>(
  page: P,
  retain: (row: P["items"][number]) => boolean,
  cleanPages?: ReadonlySet<ListPage>,
): PageRetainClass {
  if (isKeepAll(retain) || page.items.length === 0 || cleanPages?.has(page)) return "all_kept";
  const spec = getMonotonicCutoff(retain);
  if (!spec) return "mixed";
  return classifyBySummary(summarizePage(page, spec), spec.cutoff);
}

function filterPageMonotonic<P extends ListPage>(page: P, spec: MonotonicCutoffSpec): { page?: P; dropped: boolean } {
  const existing = getCachedSummary(page, spec);
  if (existing) {
    const cls = classifyBySummary(existing, spec.cutoff);
    if (cls === "all_kept") return { page, dropped: false };
    if (cls === "all_dropped") return { dropped: true };
  }
  const kept: P["items"] = [];
  const fullAcc = createBoundsAcc();
  const keptAcc = createBoundsAcc();
  let dropped = false;
  for (let i = 0; i < page.items.length; i++) {
    const row = page.items[i];
    const v = spec.rank(row);
    recordRankValue(fullAcc, v, spec.floor);
    if (Number.isNaN(v) || v < spec.floor || v >= spec.cutoff) {
      recordRankValue(keptAcc, v, spec.floor);
      kept.push(row);
    } else {
      dropped = true;
    }
  }
  storeSummary(page, spec, fullAcc);
  if (!dropped) return { page, dropped: false };
  if (kept.length === 0) return { dropped: true };
  const nextPage: P = { ...page, items: kept };
  storeSummary(nextPage, spec, keptAcc);
  return { page: nextPage, dropped: true };
}

/** Filters one page by `retain`, populating and reusing monotonic page bounds in a single pass. */
export function filterPageWithRetain<P extends ListPage>(
  page: P | undefined,
  retain: (row: P["items"][number]) => boolean,
  cleanPages?: ReadonlySet<ListPage>,
): { page?: P; dropped: boolean } {
  if (!page) return { dropped: false };
  if (isKeepAll(retain) || page.items.length === 0 || cleanPages?.has(page)) return { page, dropped: false };
  const spec = getMonotonicCutoff(retain);
  if (spec) return filterPageMonotonic(page, spec);
  const items = page.items.filter(retain);
  const dropped = items.length < page.items.length;
  if (items.length === 0) return { dropped };
  return { page: dropped ? { ...page, items } : page, dropped };
}

function appendRetainedPageItems<P extends ListPage>(
  page: P,
  retain: ((row: P["items"][number]) => boolean) | undefined,
  out: P["items"],
): void {
  if (!retain || isKeepAll(retain)) {
    for (const item of page.items) out.push(item);
    return;
  }
  const cls = classifyPageRetain(page, retain);
  if (cls === "all_kept") {
    for (const item of page.items) out.push(item);
    return;
  }
  if (cls !== "mixed") return;
  for (const item of page.items) {
    if (retain(item)) out.push(item);
  }
}

/** Collects retained rows across cached pages in O(1) per clean monotonic page for view rendering. */
export function collectRetainedRows<P extends ListPage>(
  pages: readonly P[] | undefined,
  retain: ((row: P["items"][number]) => boolean) | undefined,
): P["items"] {
  if (!pages || pages.length === 0) return [];
  const out: P["items"] = [];
  for (let i = 0; i < pages.length; i++) {
    const page = pages[i];
    if (page && page.items.length > 0) appendRetainedPageItems(page, retain, out);
  }
  return out;
}

function isInfiniteListData(value: unknown): value is ListData<ListPage> {
  if (value === null || typeof value !== "object") return false;
  const v = value as Partial<ListData<ListPage>>;
  return Array.isArray(v.pages) && Array.isArray(v.pageParams);
}

function sharePageExtras(
  oldPage: ListPage,
  newPage: ListPage,
): { equal: boolean; replacedFromNew: boolean; merged: Record<string, unknown> } {
  const oldRec = oldPage as unknown as Record<string, unknown>;
  const newRec = newPage as unknown as Record<string, unknown>;
  const newKeys = Object.keys(newRec);
  let equal = Object.keys(oldRec).length === newKeys.length;
  let replacedFromNew = false;
  const merged: Record<string, unknown> = {};
  for (const k of newKeys) {
    if (k === "items") continue;
    if (!Object.hasOwn(oldRec, k)) {
      equal = false;
      merged[k] = newRec[k];
      continue;
    }
    const prevVal = oldRec[k];
    const nextVal = newRec[k];
    const shared = prevVal === nextVal ? prevVal : replaceEqualDeep(prevVal, nextVal);
    merged[k] = shared;
    if (shared !== prevVal) equal = false;
    if (shared !== nextVal) replacedFromNew = true;
  }
  return { equal, replacedFromNew, merged };
}

function areItemsSameRef(a: readonly unknown[], b: readonly unknown[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function shareItemsByKey(
  oldItems: readonly unknown[],
  newItems: readonly unknown[],
  rowKey: (row: unknown) => string,
): { items: unknown[]; samePositions: boolean; replacedAny: boolean } {
  const oldByKey = new Map<string, unknown>();
  for (let i = 0; i < oldItems.length; i++) {
    oldByKey.set(rowKey(oldItems[i]), oldItems[i]);
  }
  const sharedItems = new Array<unknown>(newItems.length);
  let samePositions = oldItems.length === newItems.length;
  let replacedAny = false;
  for (let i = 0; i < newItems.length; i++) {
    const nextRow = newItems[i];
    const prevRow = oldByKey.get(rowKey(nextRow));
    const sharedRow = prevRow === undefined || prevRow === nextRow ? nextRow : replaceEqualDeep(prevRow, nextRow);
    sharedItems[i] = sharedRow;
    if (sharedRow !== nextRow) replacedAny = true;
    if (sharedRow !== oldItems[i]) samePositions = false;
  }
  return { items: sharedItems, samePositions, replacedAny };
}

function shareSinglePage<P extends ListPage>(
  oldPage: P,
  newPage: P,
  rowKey: (row: unknown) => string,
): P {
  if (oldPage === newPage) return oldPage;
  if (areItemsSameRef(oldPage.items, newPage.items)) {
    const extras = sharePageExtras(oldPage, newPage);
    if (extras.equal) return oldPage;
    return extras.replacedFromNew ? ({ ...extras.merged, items: oldPage.items } as P) : newPage;
  }
  const rows = shareItemsByKey(oldPage.items, newPage.items, rowKey);
  const extras = sharePageExtras(oldPage, newPage);
  if (rows.samePositions && extras.equal) return oldPage;
  if (!rows.replacedAny && !extras.replacedFromNew) return newPage;
  return { ...extras.merged, items: rows.replacedAny ? rows.items : newPage.items } as P;
}

function matchesFirstKey(
  candidate: ListPage | undefined,
  reusedOldPages: ReadonlySet<ListPage>,
  firstKey: string,
  rowKey: (row: unknown) => string,
): candidate is ListPage {
  if (!candidate || reusedOldPages.has(candidate) || candidate.items.length === 0) return false;
  return rowKey(candidate.items[0]) === firstKey;
}

function getUnusedByFirstKey(
  oldPages: readonly ListPage[],
  reusedOldPages: ReadonlySet<ListPage>,
  rowKey: (row: unknown) => string,
  lazyIndex: { byFirst?: Map<string, ListPage> },
): Map<string, ListPage> {
  if (lazyIndex.byFirst) return lazyIndex.byFirst;
  const map = new Map<string, ListPage>();
  for (let i = 0; i < oldPages.length; i++) {
    const p = oldPages[i];
    if (p && !reusedOldPages.has(p) && p.items.length > 0) map.set(rowKey(p.items[0]), p);
  }
  lazyIndex.byFirst = map;
  return map;
}

function findMatchingOldPage(args: {
  newPage: ListPage;
  index: number;
  shift: number;
  oldPages: readonly ListPage[];
  reusedOldPages: ReadonlySet<ListPage>;
  rowKey: (row: unknown) => string;
  lazyIndex: { byFirst?: Map<string, ListPage> };
}): ListPage | undefined {
  const { newPage, index, shift, oldPages, reusedOldPages, rowKey, lazyIndex } = args;
  const direct = oldPages[index];
  if (newPage.items.length === 0) {
    return direct && !reusedOldPages.has(direct) && direct.items.length === 0 ? direct : undefined;
  }
  if (index === 0 && direct && !reusedOldPages.has(direct)) return direct;
  const firstKey = rowKey(newPage.items[0]);
  if (matchesFirstKey(direct, reusedOldPages, firstKey, rowKey)) return direct;
  const shifted = index - shift >= 0 ? oldPages[index - shift] : undefined;
  if (matchesFirstKey(shifted, reusedOldPages, firstKey, rowKey)) return shifted;
  return getUnusedByFirstKey(oldPages, reusedOldPages, rowKey, lazyIndex).get(firstKey);
}

function markReusedPages(oldPages: readonly ListPage[], newPages: readonly ListPage[]): {
  reusedOldPages: Set<ListPage>;
  sharedPages: ListPage[];
} {
  const oldPageSet = new Set<ListPage>(oldPages);
  const reusedOldPages = new Set<ListPage>();
  const sharedPages = new Array<ListPage>(newPages.length);
  for (let i = 0; i < newPages.length; i++) {
    const nextPage = newPages[i];
    if (nextPage && oldPageSet.has(nextPage)) {
      reusedOldPages.add(nextPage);
      sharedPages[i] = nextPage;
    }
  }
  return { reusedOldPages, sharedPages };
}

function areParamsIdentical(a: readonly unknown[], b: readonly unknown[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < b.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function resolveSharedPage(args: {
  newPage: ListPage;
  index: number;
  shift: number;
  hasUnusedOld: boolean;
  oldPages: readonly ListPage[];
  reusedOldPages: ReadonlySet<ListPage>;
  rowKey: (row: unknown) => string;
  lazyIndex: { byFirst?: Map<string, ListPage> };
}): ListPage {
  if (!args.hasUnusedOld) return args.newPage;
  const candidate = findMatchingOldPage(args);
  return candidate ? shareSinglePage(candidate, args.newPage, args.rowKey) : args.newPage;
}

/**
 * Identity- and row-key-aware structural sharing for `usePagedList` infinite data.
 * Unchanged pages carried forward by reference (even when shifted by prepended head pages) are
 * kept in O(1) with zero row-object enumerations, while freshly fetched pages structurally share
 * matching rows by `rowKey` against only the unused old pages and preserve `oldData` / `oldPage`
 * reference identity when unchanged.
 */
export function sharePagedData(
  oldData: unknown,
  newData: unknown,
  rowKey: (row: unknown) => string,
): unknown {
  if (oldData === newData) return oldData;
  if (!isInfiniteListData(oldData) || !isInfiniteListData(newData)) {
    return replaceEqualDeep(oldData, newData);
  }
  const { pages: oldPages, pageParams: oldParams } = oldData;
  const { pages: newPages, pageParams: newParams } = newData;
  const { reusedOldPages, sharedPages } = markReusedPages(oldPages, newPages);
  const hasUnusedOld = reusedOldPages.size < oldPages.length;
  const shift = newPages.length - oldPages.length;
  const lazyIndex: { byFirst?: Map<string, ListPage> } = {};
  let pagesIdentical = oldPages.length === newPages.length;
  for (let i = 0; i < newPages.length; i++) {
    const nextPage = newPages[i];
    if (!nextPage) {
      pagesIdentical = false;
      continue;
    }
    const resolved =
      sharedPages[i] ??
      resolveSharedPage({ newPage: nextPage, index: i, shift, hasUnusedOld, oldPages, reusedOldPages, rowKey, lazyIndex });
    sharedPages[i] = resolved;
    if (resolved !== oldPages[i]) pagesIdentical = false;
  }
  const paramsIdentical = areParamsIdentical(oldParams, newParams);
  if (pagesIdentical && paramsIdentical) return oldData;
  return {
    pages: pagesIdentical ? oldPages : sharedPages,
    pageParams: paramsIdentical ? oldParams : newParams,
  };
}
