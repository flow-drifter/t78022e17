// Pure row-key validation, zero-copy verified-key deltas, bounded page-position indexing, and
// single-pass capped tail assembly for `usePagedList`, keeping continuations linear and leak-free.
import {
  classifyPageRetain,
  filterPageWithRetain,
  type ListData,
  type ListPage,
} from "./paged-retain";

export {
  classifyPageRetain,
  collectRetainedRows,
  filterPageWithRetain,
  isKeepAll,
  KEEP_ALL_ROWS,
  retainFromCutoff,
  sharePagedData,
  type ListData,
  type ListPage,
} from "./paged-retain";

export interface PagePos {
  pageIndex: number;
  rowIndex: number;
}

export interface KeyPos {
  page: ListPage;
  rowIndex: number;
}

export interface KeySetLookup {
  has(key: string): boolean;
}

/**
 * Zero-copy delta over an existing `verifiedKeys` Set, applied only on commit so moving heads
 * never clone tens of thousands of already-verified keys per pass.
 */
export interface VerifiedKeysDelta {
  base: Set<string>;
  added: Set<string>;
  removed: Set<string>;
}

/**
 * Bounded row-key index carried on `HeadMeta` only while a continuation is pending:
 * - `sourcePages`: exact post-commit `pages` array reference for O(1) lookup reuse.
 * - `pageKeys`: live `ListPage` -> its indexed row keys (used for O(|dropped|) eviction).
 * - `pageOrder`: live `ListPage` -> its index in `sourcePages`.
 * - `byKey`: `rowKey(row)` -> owning live page reference and row index.
 */
export interface PageKeyIndex {
  sourcePages: readonly ListPage[];
  pageKeys: Map<ListPage, string[]>;
  pageOrder: Map<ListPage, number>;
  byKey: Map<string, KeyPos>;
}

export interface PageLookup {
  pageOrder: ReadonlyMap<ListPage, number>;
  rangeStart: number;
  rangeEnd: number;
  byKey: ReadonlyMap<string, KeyPos>;
  overlay: Map<string, KeyPos>;
  addedPageKeys: Map<ListPage, string[]>;
}

/**
 * Bounded per-snapshot set of pages already verified clean against a `keep` predicate, compacted
 * to live committed pages on every commit so moving-window continuations avoid redundant scans.
 */
export interface RetainCleanCache {
  snap: unknown;
  hasSnapshot: boolean;
  fn: unknown;
  cleanPages: Set<ListPage>;
}

export const DUPLICATE_CURSOR_ERROR = "The server repeated a pagination cursor. Retry to refresh the list.";

const EMPTY_KEY_MAP: Map<string, KeyPos> = new Map();
const EMPTY_PAGE_KEYS: Map<ListPage, string[]> = new Map();

/** Validates intra-page row uniqueness and optional collision against accepted prefix/step sets without mutating them. */
export function collectUniqueRowKeys<P extends ListPage>(
  items: P["items"],
  rowKey: (row: P["items"][number]) => string,
  seen?: KeySetLookup,
  stepSeen?: KeySetLookup,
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
): string[] {
  const keys = new Array<string>(page.items.length);
  for (let i = 0; i < page.items.length; i++) {
    const key = rowKey(page.items[i]);
    keys[i] = key;
    target.set(key, { page, rowIndex: i });
  }
  return keys;
}

export function indexPageFromKeyMap(
  page: ListPage,
  keys: ReadonlyMap<string, number>,
  target: Map<string, KeyPos>,
): string[] {
  const list = new Array<string>(keys.size);
  let i = 0;
  for (const [key, rowIndex] of keys) {
    list[i++] = key;
    target.set(key, { page, rowIndex });
  }
  return list;
}

/** Reuses `base.pageOrder` in O(1) when `pages` matches `base.sourcePages`, else builds a fresh range lookup. */
export function buildRangeLookup<P extends ListPage>(
  pages: readonly (P | undefined)[],
  start: number,
  end: number,
  rowKey: (row: P["items"][number]) => string,
  base?: PageKeyIndex,
): PageLookup {
  if (base && base.sourcePages === pages) {
    return {
      pageOrder: base.pageOrder,
      rangeStart: start,
      rangeEnd: end,
      byKey: base.byKey,
      overlay: EMPTY_KEY_MAP,
      addedPageKeys: EMPTY_PAGE_KEYS,
    };
  }
  const pageOrder = new Map<ListPage, number>();
  const overlay = new Map<string, KeyPos>();
  const addedPageKeys = new Map<ListPage, string[]>();
  for (let i = start; i < end; i++) {
    const page = pages[i];
    if (!page) continue;
    pageOrder.set(page, i - start);
    if (!base?.pageKeys.has(page)) {
      addedPageKeys.set(page, indexPageKeys(page, rowKey, overlay));
    }
  }
  return { pageOrder, rangeStart: 0, rangeEnd: end - start, byKey: base?.byKey ?? overlay, overlay, addedPageKeys };
}

/** Looks up a single row key's position inside the lookup's active slice in O(1) time. */
export function findKeyPosIndexed(
  key: string | undefined,
  lookup: Pick<PageLookup, "pageOrder" | "rangeStart" | "rangeEnd" | "byKey" | "overlay">,
): PagePos | null {
  if (key === undefined) return null;
  const hit = lookup.overlay.get(key) ?? lookup.byKey.get(key);
  if (!hit) return null;
  const rawIndex = lookup.pageOrder.get(hit.page);
  if (rawIndex === undefined || rawIndex < lookup.rangeStart || rawIndex >= lookup.rangeEnd) return null;
  return { pageIndex: rawIndex - lookup.rangeStart, rowIndex: hit.rowIndex };
}

/** Detects whether a fresh page-0 read differs from the cached head prefix (observable change). */
export function didHeadChange<P extends ListPage>(
  oldHead: P | undefined,
  freshHead: P,
  overlap: PagePos | null,
  rowKey: (row: P["items"][number]) => string,
  oldKeyIndex?: PageKeyIndex,
): boolean {
  if (!oldHead) return freshHead.items.length > 0;
  if (freshHead.items.length === 0) {
    return oldHead.items.length > 0 || oldHead.next_cursor !== freshHead.next_cursor;
  }
  if (!overlap || overlap.pageIndex !== 0 || overlap.rowIndex + 1 !== freshHead.items.length) return true;
  const cachedOldKeys = oldKeyIndex?.pageKeys.get(oldHead);
  for (let i = 0; i < freshHead.items.length; i++) {
    const oldK = cachedOldKeys ? cachedOldKeys[i] : rowKey(oldHead.items[i]);
    if (rowKey(freshHead.items[i]) !== oldK) return true;
  }
  if (oldHead.items.length === freshHead.items.length && oldHead.next_cursor !== freshHead.next_cursor) {
    return true;
  }
  return false;
}

/** Finds the deepest (oldest) overlap of `fresh` keys within the lookup's active page slice in O(|fresh|) time. */
export function findOverlapIndexed(
  fresh: Iterable<string>,
  lookup: Pick<PageLookup, "pageOrder" | "rangeStart" | "rangeEnd" | "byKey" | "overlay">,
): PagePos | null {
  let best: PagePos | null = null;
  for (const key of fresh) {
    const hit = lookup.overlay.get(key) ?? lookup.byKey.get(key);
    if (!hit) continue;
    const rawIndex = lookup.pageOrder.get(hit.page);
    if (rawIndex === undefined || rawIndex < lookup.rangeStart || rawIndex >= lookup.rangeEnd) continue;
    const pageIndex = rawIndex - lookup.rangeStart;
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

/** Evicts every non-live page and its exclusive key mappings in O(|live| + |dropped rows|) with zero `rowKey` calls. */
export function pruneKeyIndex(index: PageKeyIndex, livePages: readonly ListPage[]): void {
  const nextOrder = new Map<ListPage, number>();
  for (let i = 0; i < livePages.length; i++) {
    const page = livePages[i];
    if (page) nextOrder.set(page, i);
  }
  for (const [page, keys] of index.pageKeys) {
    if (nextOrder.has(page)) continue;
    index.pageKeys.delete(page);
    for (const k of keys) {
      if (index.byKey.get(k)?.page === page) index.byKey.delete(k);
    }
  }
  index.pageOrder = nextOrder;
  index.sourcePages = livePages;
}

export function compactCleanPages(cache: RetainCleanCache, livePages: readonly ListPage[]): void {
  const live = new Set<ListPage>(livePages);
  for (const p of cache.cleanPages) {
    if (!live.has(p)) cache.cleanPages.delete(p);
  }
}

export function sameSnapshot(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") return false;
  if (Array.isArray(a) || Array.isArray(b)) return false;
  const oa = a as Record<string, unknown>;
  const ob = b as Record<string, unknown>;
  const keysA = Object.keys(oa);
  if (keysA.length !== Object.keys(ob).length) return false;
  for (const k of keysA) {
    if (!Object.prototype.hasOwnProperty.call(ob, k) || !Object.is(oa[k], ob[k])) return false;
  }
  return true;
}

export function activeCleanPages(
  cache: RetainCleanCache | undefined,
  snap: unknown,
  hasSnapshot: boolean,
  retain: unknown,
): Set<ListPage> | undefined {
  if (!cache) return undefined;
  if (hasSnapshot && cache.hasSnapshot && sameSnapshot(cache.snap, snap)) return cache.cleanPages;
  if (!hasSnapshot && !cache.hasSnapshot && cache.fn === retain) return cache.cleanPages;
  return undefined;
}

export function collectPagesKeys<P extends ListPage>(
  pages: readonly P[],
  start: number,
  end: number,
  rowKey: (row: P["items"][number]) => string,
): Set<string> {
  const seen = new Set<string>();
  for (let i = start; i < end; i++) {
    const page = pages[i];
    if (!page) continue;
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
    const res = filterPageWithRetain(data.pages[i], keep);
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

export function findFirstPrunedRange<P extends ListPage>(
  pages: readonly (P | undefined)[],
  start: number,
  end: number,
  keep: (row: P["items"][number]) => boolean,
  cleanPages?: ReadonlySet<ListPage>,
): PagePos | null {
  for (let j = start; j < end; j++) {
    const page = pages[j];
    if (!page) continue;
    const cls = classifyPageRetain(page, keep, cleanPages);
    if (cls === "all_kept") continue;
    if (cls === "all_dropped") return { pageIndex: j, rowIndex: 0 };
    const rowIndex = page.items.findIndex((row) => !keep(row));
    if (rowIndex !== -1) return { pageIndex: j, rowIndex };
  }
  return null;
}

export function findLastValidRange<P extends ListPage>(
  pages: readonly P[],
  start: number,
  end: number,
  retain: (row: P["items"][number]) => boolean,
  cleanPages?: ReadonlySet<ListPage>,
): PagePos | null {
  for (let p = end - 1; p >= start; p--) {
    const page = pages[p];
    if (!page || page.items.length === 0) continue;
    const cls = classifyPageRetain(page, retain, cleanPages);
    if (cls === "all_kept") return { pageIndex: p - start, rowIndex: page.items.length - 1 };
    if (cls === "all_dropped") continue;
    for (let i = page.items.length - 1; i >= 0; i--) {
      if (retain(page.items[i])) return { pageIndex: p - start, rowIndex: i };
    }
  }
  return null;
}

export function isAtOrPast(pos: PagePos, target: PagePos): boolean {
  return pos.pageIndex > target.pageIndex || (pos.pageIndex === target.pageIndex && pos.rowIndex >= target.rowIndex);
}

function collectRemainingValid<P extends ListPage>(
  tailSource: readonly P[],
  tailStart: number,
  throughIndex: number,
  hasSeenKey: (key: string) => boolean,
  retain: (row: P["items"][number]) => boolean,
  rowKey: (row: P["items"][number]) => string,
): { items: P["items"]; lastPageIntact: boolean } {
  const items: P["items"] = [];
  for (let idx = tailStart; idx <= tailStart + throughIndex; idx++) {
    const page = tailSource[idx];
    if (!page) continue;
    for (const row of page.items) {
      if (retain(row) && !hasSeenKey(rowKey(row))) items.push(row);
    }
  }
  const last = tailSource[tailStart + throughIndex];
  const lastPageIntact = last !== undefined && last.items.length > 0 && last.items.every(retain);
  return { items, lastPageIntact };
}

function trimMatchedTailPage<P extends ListPage>(args: {
  tailSource: readonly P[];
  tailStart: number;
  maxOverlap: PagePos;
  authoritative: boolean;
  hasSeenKey: (key: string) => boolean;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): { page?: P; stopAfter: boolean } {
  const { tailSource, tailStart, maxOverlap, authoritative, hasSeenKey, retain, rowKey } = args;
  const matched = tailSource[tailStart + maxOverlap.pageIndex];
  if (!matched) return { stopAfter: false };
  if (authoritative) {
    const restAll = matched.items.slice(maxOverlap.rowIndex + 1);
    const rest = restAll.filter((r) => retain(r) && !hasSeenKey(rowKey(r)));
    if (rest.length === 0) return { stopAfter: false };
    const clipped = restAll.some((r) => !retain(r));
    return { page: { ...matched, items: rest, next_cursor: clipped ? null : (matched.next_cursor ?? null) }, stopAfter: clipped };
  }
  const { items, lastPageIntact } = collectRemainingValid(tailSource, tailStart, maxOverlap.pageIndex, hasSeenKey, retain, rowKey);
  if (items.length === 0) return { stopAfter: false };
  return {
    page: { ...matched, items, next_cursor: lastPageIntact ? (matched.next_cursor ?? null) : null },
    stopAfter: !lastPageIntact,
  };
}

function clearLastTailCursor(
  outPages: ListPage[],
  syntheticOffsets: number[],
  remainingStart: number,
): void {
  if (outPages.length <= remainingStart) return;
  const last = outPages.at(-1);
  if (!last || last.next_cursor == null) return;
  const off = outPages.length - 1 - remainingStart;
  if (!syntheticOffsets.includes(off)) syntheticOffsets.push(off);
  outPages[outPages.length - 1] = { ...last, next_cursor: null };
}

function appendTailPage<P extends ListPage>(args: {
  page: P;
  param: string | undefined;
  outPages: P[];
  outParams: (string | undefined)[];
  syntheticOffsets: number[];
  remainingStart: number;
  tailMayPrune: boolean;
  retain: (row: P["items"][number]) => boolean;
  cleanPages?: ReadonlySet<ListPage>;
}): boolean {
  const { page, param, outPages, outParams, syntheticOffsets, remainingStart, tailMayPrune, retain, cleanPages } = args;
  if (!tailMayPrune || cleanPages?.has(page)) {
    outPages.push(page);
    outParams.push(param);
    return false;
  }
  const res = filterPageWithRetain(page, retain, cleanPages);
  if (res.page) {
    if (res.page !== page) syntheticOffsets.push(outPages.length - remainingStart);
    outPages.push(res.page);
    outParams.push(param);
  }
  return res.dropped;
}

export function appendRemainingTail<P extends ListPage>(args: {
  outPages: P[];
  outParams: (string | undefined)[];
  syntheticOffsets: number[];
  remainingStart: number;
  tailSource: readonly P[];
  tailParamSource: readonly (string | undefined)[];
  startIdx: number;
  tailEnd: number;
  resumeCursor: string | undefined;
  tailMayPrune: boolean;
  retain: (row: P["items"][number]) => boolean;
  cleanPages?: ReadonlySet<ListPage>;
}): boolean {
  const { outPages, outParams, syntheticOffsets, remainingStart, tailSource, tailParamSource, startIdx, tailEnd, resumeCursor, tailMayPrune, retain, cleanPages } = args;
  let droppedAny = false;
  for (let i = startIdx; i < tailEnd; i++) {
    const page = tailSource[i];
    if (!page) continue;
    const param = outPages.length === remainingStart && resumeCursor !== undefined ? resumeCursor : tailParamSource[i];
    if (appendTailPage({ page, param, outPages, outParams, syntheticOffsets, remainingStart, tailMayPrune, retain, cleanPages })) {
      droppedAny = true;
    }
  }
  if (droppedAny) clearLastTailCursor(outPages, syntheticOffsets, remainingStart);
  return droppedAny;
}

function pushPrefixAndSteps<P extends ListPage>(args: {
  prefixSource: readonly P[];
  prefixParamSource: readonly (string | undefined)[];
  prefixStart: number;
  prefixEnd: number;
  headOverride?: P;
  headParamOverride?: string | undefined;
  stepPages: readonly P[];
  stepParams: readonly (string | undefined)[];
}): { outPages: P[]; outParams: (string | undefined)[] } {
  const { prefixSource, prefixParamSource, prefixStart, prefixEnd, headOverride, headParamOverride, stepPages, stepParams } = args;
  const outPages: P[] = [];
  const outParams: (string | undefined)[] = [];
  for (let i = prefixStart; i < prefixEnd; i++) {
    const isHead = i === prefixStart && headOverride !== undefined;
    const p = isHead ? headOverride : prefixSource[i];
    if (!p) continue;
    outPages.push(p);
    outParams.push(isHead ? headParamOverride : prefixParamSource[i]);
  }
  const prevLast = outPages.at(-1);
  const firstStepCursor = stepParams[0];
  if (prevLast && firstStepCursor !== undefined && prevLast.next_cursor !== firstStepCursor) {
    outPages[outPages.length - 1] = { ...prevLast, next_cursor: firstStepCursor };
  }
  for (let j = 0; j < stepPages.length; j++) {
    const p = stepPages[j];
    if (!p) continue;
    outPages.push(p);
    outParams.push(stepParams[j]);
  }
  return { outPages, outParams };
}

/** Assembles prefix + step + preserved tail into one final `pages` / `pageParams` pair with minimal allocations. */
export function assembleCappedPages<P extends ListPage>(args: {
  prefixSource: readonly P[];
  prefixParamSource: readonly (string | undefined)[];
  prefixStart: number;
  prefixEnd: number;
  headOverride?: P;
  headParamOverride?: string | undefined;
  stepPages: readonly P[];
  stepParams: readonly (string | undefined)[];
  tailSource: readonly P[];
  tailParamSource: readonly (string | undefined)[];
  tailStart: number;
  tailEnd: number;
  resumeCursor: string;
  maxOverlap: PagePos | null;
  authoritative: boolean;
  hasSeenKey: (key: string) => boolean;
  tailMayPrune: boolean;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
  cleanPages?: ReadonlySet<ListPage>;
}): { pages: P[]; pageParams: (string | undefined)[]; remainingCount: number; syntheticOffsets: number[] } {
  const { tailSource, tailParamSource, tailStart, tailEnd, resumeCursor, maxOverlap, authoritative, hasSeenKey, tailMayPrune, retain, rowKey, cleanPages } = args;
  const { outPages, outParams } = pushPrefixAndSteps(args);
  const remainingStart = outPages.length;
  const syntheticOffsets: number[] = [];
  const afterRel = maxOverlap ? maxOverlap.pageIndex + 1 : 0;
  let stopAfter = false;
  if (maxOverlap) {
    const trimmed = trimMatchedTailPage({ tailSource, tailStart, maxOverlap, authoritative, hasSeenKey, retain, rowKey });
    if (trimmed.page) {
      syntheticOffsets.push(0);
      outPages.push(trimmed.page);
      outParams.push(resumeCursor);
      stopAfter = trimmed.stopAfter;
    }
  }
  if (!stopAfter) {
    appendRemainingTail({
      outPages,
      outParams,
      syntheticOffsets,
      remainingStart,
      tailSource,
      tailParamSource,
      startIdx: tailStart + afterRel,
      tailEnd,
      resumeCursor,
      tailMayPrune,
      retain,
      cleanPages,
    });
  }
  return { pages: outPages, pageParams: outParams, remainingCount: outPages.length - remainingStart, syntheticOffsets };
}

/** Builds a zero-copy lookup view over a `VerifiedKeysDelta`. */
export function makeVerifiedView(delta: VerifiedKeysDelta): KeySetLookup {
  if (delta.added.size === 0 && delta.removed.size === 0) return delta.base;
  return {
    has: (key: string) => delta.added.has(key) || (!delta.removed.has(key) && delta.base.has(key)),
  };
}

/** Computes a zero-copy verified-prefix delta across a head merge without cloning `prevKeys`. */
export function carryVerifiedKeys<P extends ListPage>(
  prevKeys: Set<string> | undefined,
  overlap: PagePos,
  page: P,
  headKeys: ReadonlyMap<string, number>,
  rowKey: (row: P["items"][number]) => string,
): VerifiedKeysDelta | undefined {
  if (!prevKeys || overlap.pageIndex !== 0) return undefined;
  const added = new Set<string>();
  for (const k of headKeys.keys()) {
    if (!prevKeys.has(k)) added.add(k);
  }
  const removed = new Set<string>();
  if (added.size === 0 && overlap.rowIndex + 1 === headKeys.size && overlap.rowIndex + 1 === page.items.length) {
    return { base: prevKeys, added, removed };
  }
  for (let i = 0; i <= overlap.rowIndex; i++) {
    const k = rowKey(page.items[i]);
    if (!headKeys.has(k) && prevKeys.has(k)) removed.add(k);
  }
  return { base: prevKeys, added, removed };
}

function collectRemovedFromItems<R>(
  items: readonly R[],
  limit: number,
  fresh: ReadonlySet<string>,
  prevKeys: ReadonlySet<string>,
  rowKey: (row: R) => string,
  removed: Set<string>,
): void {
  for (let i = 0; i < limit; i++) {
    const k = rowKey(items[i] as R);
    if (!fresh.has(k) && prevKeys.has(k)) removed.add(k);
  }
}

/** Computes a zero-copy verified-prefix delta when a disjoint head bridge joins before or at `oldSplit`. */
export function carryBridgeVerifiedKeys<P extends ListPage>(args: {
  prevKeys: Set<string> | undefined;
  oldPages: readonly P[];
  overlap: PagePos;
  oldSplit: number;
  bridgeKeys: readonly ReadonlyMap<string, number>[];
  rowKey: (row: P["items"][number]) => string;
}): VerifiedKeysDelta | undefined {
  const { prevKeys, oldPages, overlap, oldSplit, bridgeKeys, rowKey } = args;
  if (!prevKeys || oldSplit === -1 || overlap.pageIndex > oldSplit) return undefined;
  const fresh = new Set<string>();
  const added = new Set<string>();
  for (const map of bridgeKeys) {
    for (const k of map.keys()) {
      fresh.add(k);
      if (!prevKeys.has(k)) added.add(k);
    }
  }
  const removed = new Set<string>();
  for (let p = 0; p < overlap.pageIndex; p++) {
    const oldPage = oldPages[p];
    if (oldPage) collectRemovedFromItems(oldPage.items, oldPage.items.length, fresh, prevKeys, rowKey, removed);
  }
  const matched = oldPages[overlap.pageIndex];
  if (matched) collectRemovedFromItems(matched.items, overlap.rowIndex + 1, fresh, prevKeys, rowKey, removed);
  return { base: prevKeys, added, removed };
}

/** Applies a deferred verified-prefix delta plus committed step keys synchronously on commit. */
export function applyVerifiedKeysDelta(
  source: VerifiedKeysDelta | Set<string>,
  stepKeys: ReadonlySet<string>,
): Set<string> {
  if (source instanceof Set) {
    for (const k of stepKeys) source.add(k);
    return source;
  }
  for (const k of source.removed) source.base.delete(k);
  for (const k of source.added) source.base.add(k);
  for (const k of stepKeys) source.base.add(k);
  return source.base;
}

export async function walkBoundedCursors<P extends ListPage, R>(args: {
  startCursor: string;
  initialSeen: Iterable<string | undefined>;
  prefixKeys: KeySetLookup;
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

function rebindPageKeys(page: ListPage, keys: string[], target: Map<string, KeyPos>): void {
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i];
    if (key !== undefined) target.set(key, { page, rowIndex: i });
  }
}

function indexCommittedPage<P extends ListPage>(args: {
  index: number;
  actual: ListPage;
  assembled: ListPage | undefined;
  stepStart: number;
  remainingStart: number;
  stepPages: readonly { page: P; keys: ReadonlyMap<string, number> }[];
  syntheticIndices: ReadonlySet<number>;
  pageKeys: Map<ListPage, string[]>;
  byKey: Map<string, KeyPos>;
  rowKey: (row: P["items"][number]) => string;
}): void {
  const { index, actual, assembled, stepStart, remainingStart, stepPages, syntheticIndices, pageKeys, byKey, rowKey } = args;
  if (index >= stepStart && index < remainingStart) {
    const entry = stepPages[index - stepStart];
    if (entry) pageKeys.set(actual, indexPageFromKeyMap(actual, entry.keys, byKey));
    return;
  }
  if (syntheticIndices.has(index)) {
    pageKeys.set(actual, indexPageKeys(actual as P, rowKey, byKey));
    return;
  }
  if (pageKeys.has(actual)) return;
  const reusedKeys = assembled ? pageKeys.get(assembled) : undefined;
  if (reusedKeys) {
    pageKeys.set(actual, reusedKeys);
    rebindPageKeys(actual, reusedKeys, byKey);
    return;
  }
  pageKeys.set(actual, indexPageKeys(actual as P, rowKey, byKey));
}

export function commitContinuationIndex<P extends ListPage>(args: {
  baseIndex: PageKeyIndex | undefined;
  tailLookup: PageLookup;
  stepStart: number;
  remainingStart: number;
  stepPages: readonly { page: P; keys: ReadonlyMap<string, number> }[];
  syntheticOffsets: readonly number[];
  assembledPages: readonly ListPage[];
  committedPages: readonly ListPage[];
  rowKey: (row: P["items"][number]) => string;
}): PageKeyIndex {
  const { baseIndex, tailLookup, stepStart, remainingStart, stepPages, syntheticOffsets, assembledPages, committedPages, rowKey } = args;
  const pageKeys = baseIndex ? baseIndex.pageKeys : new Map<ListPage, string[]>();
  const byKey = baseIndex ? baseIndex.byKey : new Map<string, KeyPos>();
  const syntheticIndices = new Set<number>();
  for (const off of syntheticOffsets) syntheticIndices.add(remainingStart + off);
  for (const [page, keys] of tailLookup.addedPageKeys) pageKeys.set(page, keys);
  for (const [key, pos] of tailLookup.overlay) byKey.set(key, pos);
  for (let i = 0; i < committedPages.length; i++) {
    const actual = committedPages[i];
    if (!actual) continue;
    indexCommittedPage({
      index: i,
      actual,
      assembled: assembledPages[i],
      stepStart,
      remainingStart,
      stepPages,
      syntheticIndices,
      pageKeys,
      byKey,
      rowKey,
    });
  }
  const index: PageKeyIndex = { sourcePages: committedPages, pageKeys, pageOrder: new Map(), byKey };
  pruneKeyIndex(index, committedPages);
  return index;
}
