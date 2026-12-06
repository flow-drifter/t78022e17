// Pure row-key validation and incremental page-position indexing for `usePagedList`, keeping
// bounded continuation walks linear instead of rescanning verified prefixes or preserved tails.
import type { InfiniteData } from "@tanstack/react-query";

/** A page of a list, newest first: each next page starts after the previous page's last row. */
export interface ListPage {
  items: unknown[];
  next_cursor?: string | null;
}

export type ListData<P extends ListPage> = InfiniteData<P, string | undefined>;

export interface PagePos {
  pageIndex: number;
  rowIndex: number;
}

export interface KeyPos {
  page: ListPage;
  rowIndex: number;
}

/**
 * Incremental row-key index carried on `HeadMeta` across continuation passes:
 * - `indexedPages`: exact `ListPage` object references already indexed in `byKey`.
 * - `byKey`: maps `rowKey(row)` to the owning page reference and row index inside that page.
 * Entries for dropped pages are ignored in O(1) when matched against the active page list.
 */
export interface PageKeyIndex {
  indexedPages: Set<ListPage>;
  byKey: Map<string, KeyPos>;
}

export interface PageLookup {
  pageOrder: Map<ListPage, number>;
  byKey: ReadonlyMap<string, KeyPos>;
  overlay: Map<string, KeyPos>;
  addedPages: ListPage[];
}

export const DUPLICATE_CURSOR_ERROR = "The server repeated a pagination cursor. Retry to refresh the list.";

/** Validates intra-page row uniqueness and optional collision against accepted prefix/step sets without mutating them. */
export function collectUniqueRowKeys<P extends ListPage>(
  items: P["items"],
  rowKey: (row: P["items"][number]) => string,
  seen?: ReadonlySet<string>,
  stepSeen?: ReadonlySet<string>,
): Map<string, number> {
  const pageKeys = new Map<string, number>();
  for (let i = 0; i < items.length; i++) {
    const key = rowKey(items[i]);
    if (pageKeys.has(key) || seen?.has(key) || stepSeen?.has(key)) {
      throw new Error(DUPLICATE_CURSOR_ERROR);
    }
    pageKeys.set(key, i);
  }
  return pageKeys;
}

export function indexPageKeys<P extends ListPage>(
  page: P,
  rowKey: (row: P["items"][number]) => string,
  target: Map<string, KeyPos>,
): void {
  for (let i = 0; i < page.items.length; i++) {
    target.set(rowKey(page.items[i]), { page, rowIndex: i });
  }
}

export function indexPageFromKeyMap(
  page: ListPage,
  keys: ReadonlyMap<string, number>,
  target: Map<string, KeyPos>,
): void {
  for (const [key, rowIndex] of keys) {
    target.set(key, { page, rowIndex });
  }
}

/** Ensures every page in `pages` is indexed in `base` (returning a fresh overlay without mutating `base`). */
export function buildPageLookup<P extends ListPage>(
  pages: readonly (P | undefined)[],
  rowKey: (row: P["items"][number]) => string,
  base?: PageKeyIndex,
): PageLookup {
  const pageOrder = new Map<ListPage, number>();
  const overlay = new Map<string, KeyPos>();
  const addedPages: ListPage[] = [];
  for (let i = 0; i < pages.length; i++) {
    const page = pages[i];
    if (!page) continue;
    pageOrder.set(page, i);
    if (!base?.indexedPages.has(page)) {
      indexPageKeys(page, rowKey, overlay);
      addedPages.push(page);
    }
  }
  return { pageOrder, byKey: base?.byKey ?? overlay, overlay, addedPages };
}

/** Finds the deepest (oldest) overlap of `fresh` keys in the lookup's pages in O(|fresh|) time. */
export function findOverlapIndexed(
  fresh: Iterable<string>,
  lookup: Pick<PageLookup, "pageOrder" | "byKey" | "overlay">,
): PagePos | null {
  let best: PagePos | null = null;
  for (const key of fresh) {
    const hit = lookup.overlay.get(key) ?? lookup.byKey.get(key);
    if (!hit) continue;
    const pageIndex = lookup.pageOrder.get(hit.page);
    if (pageIndex === undefined) continue;
    if (!best || pageIndex > best.pageIndex || (pageIndex === best.pageIndex && hit.rowIndex > best.rowIndex)) {
      best = { pageIndex, rowIndex: hit.rowIndex };
    }
  }
  return best;
}

export function deeperPos(a: PagePos | null, b: PagePos | null): PagePos | null {
  if (!a) return b;
  if (!b) return a;
  if (b.pageIndex > a.pageIndex || (b.pageIndex === a.pageIndex && b.rowIndex > a.rowIndex)) return b;
  return a;
}

function compactKeyIndex(indexedPages: Set<ListPage>, byKey: Map<string, KeyPos>, livePages: readonly ListPage[]): void {
  const live = new Set<ListPage>(livePages);
  for (const p of indexedPages) {
    if (!live.has(p)) indexedPages.delete(p);
  }
  for (const [k, pos] of byKey) {
    if (!live.has(pos.page)) byKey.delete(k);
  }
}

/** Commits newly indexed pages and key updates into a `PageKeyIndex` only once a refresh succeeds. */
export function commitKeyIndex(
  base: PageKeyIndex | undefined,
  addedPages: readonly ListPage[],
  overlay: ReadonlyMap<string, KeyPos>,
  livePages: readonly ListPage[],
): PageKeyIndex {
  const indexedPages = base ? base.indexedPages : new Set<ListPage>();
  const byKey = base ? base.byKey : new Map<string, KeyPos>();
  for (const page of addedPages) indexedPages.add(page);
  for (const [key, pos] of overlay) byKey.set(key, pos);
  if (indexedPages.size > livePages.length * 2 + 32) compactKeyIndex(indexedPages, byKey, livePages);
  return { indexedPages, byKey };
}

export function collectPagesKeys<P extends ListPage>(
  pages: readonly P[],
  rowKey: (row: P["items"][number]) => string,
): Set<string> {
  const seen = new Set<string>();
  for (const page of pages) {
    for (const item of page.items) seen.add(rowKey(item));
  }
  return seen;
}

export function pickCheckpoints<R>(
  source: Map<string, string> | undefined,
  items: R[],
  rowKey: (row: R) => string,
  knownKeys?: ReadonlyMap<string, number>,
): Map<string, string> {
  const next = new Map<string, string>();
  if (!source || source.size === 0) return next;
  if (knownKeys) {
    for (const [k, v] of source) {
      if (knownKeys.has(k)) next.set(k, v);
    }
    return next;
  }
  const kept = new Set(items.map(rowKey));
  for (const [k, v] of source) {
    if (kept.has(k)) next.set(k, v);
  }
  return next;
}

export function collectCheckpoints<P extends ListPage>(args: {
  pages: readonly (P | undefined)[];
  absorbedThrough: number;
  headTail: P["items"][number] | undefined;
  headNextCursor: string;
  prevCheckpoints: Map<string, string> | undefined;
  mergedItems: P["items"];
  knownKeys?: ReadonlyMap<string, number>;
  rowKey: (row: P["items"][number]) => string;
}): Map<string, string> {
  const { pages, absorbedThrough, headTail, headNextCursor, prevCheckpoints, mergedItems, knownKeys, rowKey } = args;
  const combined = new Map<string, string>(prevCheckpoints);
  for (let p = 0; p <= absorbedThrough; p++) {
    const absorbed = pages[p];
    const tail = absorbed?.items.at(-1);
    if (tail !== undefined && absorbed?.next_cursor != null) combined.set(rowKey(tail), absorbed.next_cursor);
  }
  if (headTail !== undefined) combined.set(rowKey(headTail), headNextCursor);
  return pickCheckpoints(combined, mergedItems, rowKey, knownKeys);
}

export function assertDistinctOlderPage<P extends ListPage>(
  page: P,
  pageParam: string,
  seenCursors: ReadonlySet<string>,
  seenRowKeys: ReadonlySet<string>,
  rowKey: (row: P["items"][number]) => string,
): Map<string, number> {
  if (page.next_cursor != null && (page.next_cursor === pageParam || seenCursors.has(page.next_cursor))) {
    throw new Error(DUPLICATE_CURSOR_ERROR);
  }
  return collectUniqueRowKeys(page.items, rowKey, seenRowKeys);
}

export function assertDistinctPaginationPage<P extends ListPage>(
  page: P,
  pageParam: string,
  existing: ListData<P> | undefined,
  rowKey: (row: P["items"][number]) => string,
): void {
  const seenCursors = new Set<string>();
  const seenRowKeys = new Set<string>();
  if (existing) {
    for (const param of existing.pageParams) {
      if (param !== undefined) seenCursors.add(param);
    }
    for (const existingPage of existing.pages) {
      for (const item of existingPage.items) seenRowKeys.add(rowKey(item));
    }
  }
  assertDistinctOlderPage(page, pageParam, seenCursors, seenRowKeys, rowKey);
}

function prunePage<P extends ListPage>(page: P | undefined, keep: (row: P["items"][number]) => boolean): { page?: P; dropped: boolean } {
  if (!page) return { dropped: false };
  const items = page.items.filter(keep);
  const dropped = items.length < page.items.length;
  if (items.length === 0) return { dropped };
  return { page: dropped ? { ...page, items } : page, dropped };
}

/**
 * Drops rows failing `keep` from loaded pages (newest first), removing pages that become empty.
 * Once any row is pruned, the last retained page's `next_cursor` is cleared as well so pagination
 * stops at the pruned boundary; when every loaded row passes `keep`, the pages and cursor stay
 * intact so pagination within the retained window continues.
 */
export function prunePages<P extends ListPage>(data: ListData<P>, keep: (row: NoInfer<P>["items"][number]) => boolean): ListData<P> {
  const pages: P[] = [];
  const pageParams: (string | undefined)[] = [];
  let dropped = false;
  for (let i = 0; i < data.pages.length; i++) {
    const res = prunePage(data.pages[i], keep);
    if (res.dropped) dropped = true;
    if (!res.page) continue;
    pages.push(res.page);
    pageParams.push(data.pageParams[i]);
  }
  if (!dropped) return data;
  if (pages.length === 0) {
    const first = data.pages[0];
    return first ? { pages: [{ ...first, items: [], next_cursor: null }], pageParams: [data.pageParams[0]] } : data;
  }
  const last = pages.at(-1);
  if (last && last.next_cursor != null) {
    pages[pages.length - 1] = { ...last, next_cursor: null };
  }
  return { pages, pageParams };
}

export function findFirstPruned<P extends ListPage>(
  pages: readonly (P | undefined)[],
  keep: (row: P["items"][number]) => boolean,
): PagePos | null {
  for (let j = 0; j < pages.length; j++) {
    const page = pages[j];
    if (!page) continue;
    const rowIndex = page.items.findIndex((row) => !keep(row));
    if (rowIndex !== -1) return { pageIndex: j, rowIndex };
  }
  return null;
}

export function findLastValid<P extends ListPage>(
  pages: readonly P[],
  retain: (row: P["items"][number]) => boolean,
): PagePos | null {
  for (let p = pages.length - 1; p >= 0; p--) {
    const page = pages[p];
    if (!page) continue;
    for (let i = page.items.length - 1; i >= 0; i--) {
      if (retain(page.items[i])) return { pageIndex: p, rowIndex: i };
    }
  }
  return null;
}

export function isAtOrPast(pos: PagePos, target: PagePos): boolean {
  return pos.pageIndex > target.pageIndex || (pos.pageIndex === target.pageIndex && pos.rowIndex >= target.rowIndex);
}

function collectRemainingValid<P extends ListPage>(
  tailPages: readonly P[],
  hasSeenKey: (key: string) => boolean,
  retain: (row: P["items"][number]) => boolean,
  rowKey: (row: P["items"][number]) => string,
): { items: P["items"]; lastPageIntact: boolean } {
  const items = tailPages.flatMap((p) => p.items.filter((row) => retain(row) && !hasSeenKey(rowKey(row))));
  const last = tailPages.at(-1);
  const lastPageIntact = last !== undefined && last.items.length > 0 && last.items.every(retain);
  return { items, lastPageIntact };
}

function pruneTailRange<P extends ListPage>(
  tailPages: readonly P[],
  tailParams: readonly (string | undefined)[],
  retain: (row: P["items"][number]) => boolean,
  tailMayPrune: boolean,
): { pages: P[]; params: (string | undefined)[] } {
  if (tailPages.length === 0) return { pages: [], params: [] };
  if (!tailMayPrune) return { pages: [...tailPages], params: [...tailParams] };
  const pruned = prunePages({ pages: [...tailPages], pageParams: [...tailParams] }, retain);
  if (pruned.pages[0]?.items.length === 0) return { pages: [], params: [] };
  return { pages: pruned.pages, params: pruned.pageParams };
}

function trimMatchedTailPage<P extends ListPage>(args: {
  tailPages: readonly P[];
  maxOverlap: PagePos;
  authoritative: boolean;
  hasSeenKey: (key: string) => boolean;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): { page?: P; stopAfter: boolean } {
  const { tailPages, maxOverlap, authoritative, hasSeenKey, retain, rowKey } = args;
  const matched = tailPages[maxOverlap.pageIndex];
  if (!matched) return { stopAfter: false };
  if (authoritative) {
    const restAll = matched.items.slice(maxOverlap.rowIndex + 1);
    const rest = restAll.filter((r) => retain(r) && !hasSeenKey(rowKey(r)));
    if (rest.length === 0) return { stopAfter: false };
    const clipped = restAll.some((r) => !retain(r));
    return { page: { ...matched, items: rest, next_cursor: clipped ? null : (matched.next_cursor ?? null) }, stopAfter: clipped };
  }
  const { items, lastPageIntact } = collectRemainingValid(tailPages.slice(0, maxOverlap.pageIndex + 1), hasSeenKey, retain, rowKey);
  if (items.length === 0) return { stopAfter: false };
  return {
    page: { ...matched, items, next_cursor: lastPageIntact ? (matched.next_cursor ?? null) : null },
    stopAfter: !lastPageIntact,
  };
}

/** Preserves untouched provisional tail pages after `maxOverlap` without flattening or rescanning every row. */
export function sliceRemainingTail<P extends ListPage>(args: {
  tailPages: readonly P[];
  tailParams: readonly (string | undefined)[];
  resumeCursor: string;
  maxOverlap: PagePos | null;
  authoritative: boolean;
  hasSeenKey: (key: string) => boolean;
  tailMayPrune: boolean;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): { pages: P[]; params: (string | undefined)[]; syntheticOffsets: number[] } {
  const { tailPages, tailParams, resumeCursor, maxOverlap, authoritative, hasSeenKey, tailMayPrune, retain, rowKey } = args;
  const outPages: P[] = [];
  const outParams: (string | undefined)[] = [];
  const syntheticOffsets: number[] = [];
  const afterStart = maxOverlap ? maxOverlap.pageIndex + 1 : 0;
  if (maxOverlap) {
    const trimmed = trimMatchedTailPage({ tailPages, maxOverlap, authoritative, hasSeenKey, retain, rowKey });
    if (trimmed.page) {
      syntheticOffsets.push(outPages.length);
      outPages.push(trimmed.page);
      outParams.push(resumeCursor);
      if (trimmed.stopAfter) return { pages: outPages, params: outParams, syntheticOffsets };
    }
  }
  const restTail = pruneTailRange(tailPages.slice(afterStart), tailParams.slice(afterStart), retain, tailMayPrune);
  for (let i = 0; i < restTail.pages.length; i++) {
    const page = restTail.pages[i];
    if (!page) continue;
    if (page !== tailPages[afterStart + i]) syntheticOffsets.push(outPages.length);
    outPages.push(page);
    outParams.push(outPages.length === 1 ? resumeCursor : restTail.params[i]);
  }
  return { pages: outPages, params: outParams, syntheticOffsets };
}

/** Updates carried verified-prefix keys across a head merge without re-hashing unchanged pages. */
export function carryVerifiedKeys<P extends ListPage>(
  prevKeys: Set<string> | undefined,
  overlap: PagePos,
  page: P,
  rest: P["items"],
  headKeys: ReadonlyMap<string, number>,
  rowKey: (row: P["items"][number]) => string,
): Set<string> | undefined {
  if (!prevKeys || overlap.pageIndex !== 0) return undefined;
  if (rest.length === 0 && headKeys.size === page.items.length) {
    let allPresent = true;
    for (const k of headKeys.keys()) {
      if (!prevKeys.has(k)) {
        allPresent = false;
        break;
      }
    }
    if (allPresent) return prevKeys;
  }
  const next = new Set(prevKeys);
  for (let i = 0; i <= overlap.rowIndex; i++) next.delete(rowKey(page.items[i]));
  for (const k of headKeys.keys()) next.add(k);
  return next;
}

export async function walkBoundedCursors<P extends ListPage, R>(args: {
  startCursor: string;
  initialSeen: Iterable<string | undefined>;
  prefixKeys: ReadonlySet<string>;
  maxSteps: number;
  fetchCursor: (cursor: string) => Promise<P>;
  superseded: () => boolean;
  rowKey: (row: P["items"][number]) => string;
  onPage: (cursor: string, raw: P, rawKeys: ReadonlyMap<string, number>, step: number) => { done: R } | { nextCursor: string };
  onCapped: (resumeCursor: string, stepKeys: ReadonlySet<string>, stepPages: readonly { page: P; keys: ReadonlyMap<string, number> }[]) => R;
}): Promise<R | null> {
  const seenCursors = new Set<string | undefined>(args.initialSeen);
  const stepKeys = new Set<string>();
  const stepPages: { page: P; keys: ReadonlyMap<string, number> }[] = [];
  let cursor = args.startCursor;
  for (let step = 0; step < args.maxSteps; step++) {
    seenCursors.add(cursor);
    const raw = await args.fetchCursor(cursor);
    if (args.superseded()) return null;
    if (raw.next_cursor != null && seenCursors.has(raw.next_cursor)) {
      throw new Error(DUPLICATE_CURSOR_ERROR);
    }
    const rawKeys = collectUniqueRowKeys(raw.items, args.rowKey, args.prefixKeys, stepKeys);
    const outcome = args.onPage(cursor, raw, rawKeys, step);
    if ("done" in outcome) return outcome.done;
    for (const key of rawKeys.keys()) stepKeys.add(key);
    stepPages.push({ page: raw, keys: rawKeys });
    cursor = outcome.nextCursor;
  }
  return args.onCapped(cursor, stepKeys, stepPages);
}

export function commitContinuationIndex<P extends ListPage>(args: {
  baseIndex: PageKeyIndex | undefined;
  tailLookup: PageLookup;
  stepStart: number;
  remainingStart: number;
  stepPages: readonly { page: P; keys: ReadonlyMap<string, number> }[];
  syntheticOffsets: readonly number[];
  committedPages: readonly ListPage[];
  rowKey: (row: P["items"][number]) => string;
}): PageKeyIndex {
  const { baseIndex, tailLookup, stepStart, remainingStart, stepPages, syntheticOffsets, committedPages, rowKey } = args;
  const overlay = new Map<string, KeyPos>(tailLookup.overlay);
  const addedPages: ListPage[] = [...tailLookup.addedPages];
  for (let i = 0; i < stepStart; i++) {
    const p = committedPages[i];
    if (p && !baseIndex?.indexedPages.has(p)) {
      indexPageKeys(p as P, rowKey, overlay);
      addedPages.push(p);
    }
  }
  for (let j = 0; j < stepPages.length; j++) {
    const p = committedPages[stepStart + j];
    const entry = stepPages[j];
    if (p && entry) {
      indexPageFromKeyMap(p, entry.keys, overlay);
      addedPages.push(p);
    }
  }
  for (const off of syntheticOffsets) {
    const p = committedPages[remainingStart + off];
    if (p) {
      indexPageKeys(p as P, rowKey, overlay);
      addedPages.push(p);
    }
  }
  return commitKeyIndex(baseIndex, addedPages, overlay, committedPages);
}
