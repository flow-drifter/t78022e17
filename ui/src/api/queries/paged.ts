// Lists read a page at a time with "Load more": how they refresh without re-reading every page.
import * as React from "react";
import { focusManager, hashKey, useInfiniteQuery, useQueryClient, type InfiniteData, type Query, type QueryClient, type QueryFilters } from "@tanstack/react-query";

/** A list read a page at a time with "Load more" (api.md §7 paging). */
type Paged = { state: { data?: unknown } };

/**
 * Per-committed-`pages[0]` metadata used only by bounded (`keep`-enabled) paged lists:
 * - `merged`: page 0 holds merged rows beyond a single server page, so refreshes continue using
 *   head-merge semantics even when pruning leaves one page.
 * - `checkpoints`: server `next_cursor` checkpoints absorbed into page 0 (`rowKey -> cursor`) so
 *   pruning inside page 0 can revalidate from the nearest preceding server cursor.
 * - `revisit`: cursor to revisit on subsequent refreshes after an empty boundary read dropped the
 *   boundary page, so late records arriving below the last retained row remain reachable.
 * - `pending`: cursor where a capped boundary reread paused before a provisional preserved tail
 *   page, so subsequent refreshes advance through large late bursts without dropping history.
 */
interface HeadMeta {
  merged: boolean;
  checkpoints: Map<string, string>;
  revisit?: { cursor: string; afterKey: string };
  pending?: { cursor: string; afterKey: string };
}

const headMeta = new WeakMap<object, HeadMeta>();
/**
 * Bounded (`keep`-enabled) TanStack `Query` instances that have entered terminal-tail tracking
 * after boundary revalidation. Keyed on the `Query` instance rather than `pages[0]` so a
 * successful reconnect/TanStack refetch that replaces `pages[0]` preserves tail tracking for that
 * query's lifetime, while cache eviction/clear or key changes release it automatically.
 */
const tailTracked = new WeakSet<object>();

/** How many pages a paged list's query has loaded. */
export const pagesLoaded = (q: Paged) => (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.length ?? 0;

function hasPreservedHeadMeta(first: unknown): boolean {
  if (first == null || typeof first !== "object") return false;
  const meta = headMeta.get(first);
  return meta !== undefined && (meta.merged || meta.revisit !== undefined || meta.pending !== undefined);
}

function usesHeadRefresh(q: Paged, keepMerged: boolean): boolean {
  const pages = (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages;
  if (!pages || pages.length === 0) return false;
  if (pages.length > 1) return true;
  return keepMerged && hasPreservedHeadMeta(pages[0]);
}

function needsMergedResync(q: Paged): boolean {
  const pages = (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages;
  return Boolean(pages && pages.length > 0 && hasPreservedHeadMeta(pages[0]));
}

/**
 * TanStack's own refresh of a paged list: a refetch reads every loaded page again, one request
 * each, so its focus refetch and polling (`interval`, for changes core sends no event for) run
 * only while one page is loaded (or one unmerged page when `keepMerged` is enabled); past that,
 * `usePagedList` reads the first page alone. Reconnects and most events still refresh every loaded
 * page (api/events.ts); events that only add rows go through `refreshPagedLists`.
 */
export function pagedRefresh(interval?: number, keepMerged = false) {
  return {
    refetchOnWindowFocus: (q: Paged) => !usesHeadRefresh(q, keepMerged),
    refetchInterval: (q: Paged) => (interval !== undefined && !usesHeadRefresh(q, keepMerged) ? interval : false),
  };
}

/** A page of a list, newest first: each next page starts after the previous page's last row. */
export interface ListPage {
  items: unknown[];
  next_cursor?: string | null;
}

type ListData<P extends ListPage> = InfiniteData<P, string | undefined>;

function pickCheckpoints<R>(source: Map<string, string> | undefined, items: R[], rowKey: (row: R) => string): Map<string, string> {
  const next = new Map<string, string>();
  if (!source || source.size === 0) return next;
  const kept = new Set(items.map(rowKey));
  for (const [k, v] of source) {
    if (kept.has(k)) next.set(k, v);
  }
  return next;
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

function findOverlap<P extends ListPage>(
  pages: readonly (P | undefined)[],
  fresh: ReadonlySet<string>,
  rowKey: (row: P["items"][number]) => string,
): { pageIndex: number; rowIndex: number } | null {
  for (let m = pages.length - 1; m >= 0; m--) {
    const page = pages[m];
    if (!page) continue;
    for (let i = page.items.length - 1; i >= 0; i--) {
      if (fresh.has(rowKey(page.items[i]))) return { pageIndex: m, rowIndex: i };
    }
  }
  return null;
}

function collectCheckpoints<P extends ListPage>(
  pages: readonly (P | undefined)[],
  absorbedThrough: number,
  headTail: P["items"][number] | undefined,
  headNextCursor: string,
  prevCheckpoints: Map<string, string> | undefined,
  mergedItems: P["items"],
  rowKey: (row: P["items"][number]) => string,
): Map<string, string> {
  const combined = new Map<string, string>(prevCheckpoints);
  for (let p = 0; p <= absorbedThrough; p++) {
    const absorbed = pages[p];
    const tail = absorbed?.items.at(-1);
    if (tail !== undefined && absorbed?.next_cursor != null) combined.set(rowKey(tail), absorbed.next_cursor);
  }
  if (headTail !== undefined) combined.set(rowKey(headTail), headNextCursor);
  return pickCheckpoints(combined, mergedItems, rowKey);
}

function preserveRevisit<P extends ListPage>(
  prevRevisit: HeadMeta["revisit"],
  lastPage: P,
  rowKey: (row: P["items"][number]) => string,
): HeadMeta["revisit"] {
  if (!prevRevisit || lastPage.next_cursor != null) return undefined;
  const lastItem = lastPage.items.at(-1);
  return lastItem !== undefined && rowKey(lastItem) === prevRevisit.afterKey ? prevRevisit : undefined;
}

function findPendingSplit<P extends ListPage>(
  pending: HeadMeta["pending"],
  pages: readonly P[],
  rowKey: (row: P["items"][number]) => string,
): number {
  if (!pending) return -1;
  for (let i = 0; i < pages.length - 1; i++) {
    const page = pages[i];
    const tail = page?.items.at(-1);
    if (tail !== undefined && page?.next_cursor === pending.cursor && rowKey(tail) === pending.afterKey) return i;
  }
  return -1;
}

function preservePending<P extends ListPage>(
  prevPending: HeadMeta["pending"],
  pages: readonly P[],
  rowKey: (row: P["items"][number]) => string,
): HeadMeta["pending"] {
  return findPendingSplit(prevPending, pages, rowKey) !== -1 ? prevPending : undefined;
}

function mergeHead<P extends ListPage>(
  data: ListData<P>,
  head: P,
  rowKey: (row: P["items"][number]) => string,
): { data: ListData<P>; meta: HeadMeta } {
  const first = data.pageParams[0];
  const headTail = head.items.at(-1);
  const aloneCheckpoints = new Map<string, string>();
  if (headTail !== undefined && head.next_cursor != null) {
    aloneCheckpoints.set(rowKey(headTail), head.next_cursor);
  }
  const alone = { data: { pages: [head], pageParams: [first] }, meta: { merged: false, checkpoints: aloneCheckpoints } };
  if (head.next_cursor == null) return alone;
  const overlap = findOverlap(data.pages, new Set(head.items.map(rowKey)), rowKey);
  if (!overlap) return alone;
  const page = data.pages[overlap.pageIndex];
  if (!page) return alone;
  const prevMeta = data.pages[0] ? headMeta.get(data.pages[0]) : undefined;
  const rest = page.items.slice(overlap.rowIndex + 1);
  // Rows left on page m: go on where page m did. None: from `head`'s last row, which may be
  // past page m's (a cursor from page m would read rows twice).
  const next = rest.length > 0 ? page.next_cursor : head.next_cursor;
  const mergedItems = [...head.items, ...rest];
  const mergedPage0: P = { ...head, items: mergedItems, next_cursor: next };
  const tailPages = data.pages.slice(overlap.pageIndex + 1);
  const nextPages = [mergedPage0, ...tailPages];
  const lastPage = tailPages.at(-1) ?? mergedPage0;
  return {
    data: {
      pages: nextPages,
      pageParams: [first, ...data.pageParams.slice(overlap.pageIndex + 1)],
    },
    meta: {
      merged: rest.length > 0,
      checkpoints: collectCheckpoints(data.pages, overlap.pageIndex, headTail, head.next_cursor, prevMeta?.checkpoints, mergedItems, rowKey),
      revisit: preserveRevisit(prevMeta?.revisit, lastPage, rowKey),
      pending: preservePending(prevMeta?.pending, nextPages, rowKey),
    },
  };
}

type BoundaryPlan<P extends ListPage> =
  | { kind: "none" }
  | { kind: "prune" }
  | {
      kind: "revalidate";
      prefixPages: P[];
      prefixParams: (string | undefined)[];
      tailPages: P[];
      tailParams: (string | undefined)[];
      cursor: string;
      prefixMeta: HeadMeta;
    };

function findFirstPruned<P extends ListPage>(
  pages: readonly (P | undefined)[],
  keep: (row: P["items"][number]) => boolean,
): { pageIndex: number; rowIndex: number } | null {
  for (let j = 0; j < pages.length; j++) {
    const page = pages[j];
    if (!page) continue;
    const rowIndex = page.items.findIndex((row) => !keep(row));
    if (rowIndex !== -1) return { pageIndex: j, rowIndex };
  }
  return null;
}

function planPage0Boundary<P extends ListPage>(
  merged: ListData<P>,
  page: P,
  firstDrop: number,
  meta: HeadMeta,
  headLength: number,
  rowKey: (row: P["items"][number]) => string,
): BoundaryPlan<P> {
  for (let c = firstDrop - 1; c >= 0; c--) {
    const cursor = meta.checkpoints.get(rowKey(page.items[c]));
    if (cursor === undefined) continue;
    const prefixItems = page.items.slice(0, c + 1);
    const tailPage0: P = { ...page, items: page.items.slice(c + 1), next_cursor: page.next_cursor };
    return {
      kind: "revalidate",
      prefixPages: [{ ...page, items: prefixItems, next_cursor: cursor }],
      prefixParams: [merged.pageParams[0]],
      tailPages: [tailPage0, ...merged.pages.slice(1)],
      tailParams: [cursor, ...merged.pageParams.slice(1)],
      cursor,
      prefixMeta: {
        merged: prefixItems.length > headLength,
        checkpoints: pickCheckpoints(meta.checkpoints, prefixItems, rowKey),
      },
    };
  }
  return { kind: "prune" };
}

function planTailRevisit<P extends ListPage>(
  merged: ListData<P>,
  meta: HeadMeta,
  rowKey: (row: P["items"][number]) => string,
  watchTail: boolean,
): BoundaryPlan<P> {
  const lastPage = merged.pages.at(-1);
  if (!lastPage || lastPage.next_cursor != null) return { kind: "none" };
  const prefixMeta: HeadMeta = { merged: meta.merged, checkpoints: new Map(meta.checkpoints) };
  const lastItem = lastPage.items.at(-1);
  if (meta.revisit && lastItem !== undefined && rowKey(lastItem) === meta.revisit.afterKey) {
    return {
      kind: "revalidate",
      prefixPages: merged.pages,
      prefixParams: merged.pageParams,
      tailPages: [],
      tailParams: [],
      cursor: meta.revisit.cursor,
      prefixMeta,
    };
  }
  const tailCursor = merged.pages.length > 1 ? merged.pageParams.at(-1) : undefined;
  if (watchTail && tailCursor !== undefined) {
    return {
      kind: "revalidate",
      prefixPages: merged.pages.slice(0, -1),
      prefixParams: merged.pageParams.slice(0, -1),
      tailPages: merged.pages.slice(-1),
      tailParams: merged.pageParams.slice(-1),
      cursor: tailCursor,
      prefixMeta,
    };
  }
  return { kind: "none" };
}

function planPendingContinuation<P extends ListPage>(
  merged: ListData<P>,
  meta: HeadMeta,
  rowKey: (row: P["items"][number]) => string,
): BoundaryPlan<P> | null {
  const split = findPendingSplit(meta.pending, merged.pages, rowKey);
  if (split === -1 || !meta.pending) return null;
  return {
    kind: "revalidate",
    prefixPages: merged.pages.slice(0, split + 1),
    prefixParams: merged.pageParams.slice(0, split + 1),
    tailPages: merged.pages.slice(split + 1),
    tailParams: merged.pageParams.slice(split + 1),
    cursor: meta.pending.cursor,
    prefixMeta: { merged: meta.merged, checkpoints: new Map(meta.checkpoints) },
  };
}

function planBoundary<P extends ListPage>(
  merged: ListData<P>,
  meta: HeadMeta,
  headLength: number,
  rowKey: (row: P["items"][number]) => string,
  keep: (row: P["items"][number]) => boolean,
  watchTail: boolean,
): BoundaryPlan<P> {
  const pruned = findFirstPruned(merged.pages, keep);
  if (!pruned) return planPendingContinuation(merged, meta, rowKey) ?? planTailRevisit(merged, meta, rowKey, watchTail);
  if (pruned.pageIndex === 0) {
    const first = merged.pages[0];
    return first ? planPage0Boundary(merged, first, pruned.rowIndex, meta, headLength, rowKey) : { kind: "prune" };
  }
  const cursor = merged.pageParams[pruned.pageIndex];
  if (cursor === undefined) return { kind: "prune" };
  return {
    kind: "revalidate",
    prefixPages: merged.pages.slice(0, pruned.pageIndex),
    prefixParams: merged.pageParams.slice(0, pruned.pageIndex),
    tailPages: merged.pages.slice(pruned.pageIndex),
    tailParams: merged.pageParams.slice(pruned.pageIndex),
    cursor,
    prefixMeta: { merged: meta.merged, checkpoints: new Map(meta.checkpoints) },
  };
}

/**
 * The loaded pages with the first page read again (`head`), older pages kept as loaded. Pages
 * hold rows in core's order and `rowKey` names a row, so `head` replaces the rows from the top
 * down to the last loaded row it also has (a row there it doesn't have has left the list); the
 * rows after that one stay, with the pages after them. A `head` with nothing after it is the
 * whole list; one sharing no row with the loaded pages can't be joined to them (more new rows
 * than a page), so the list starts again from it. When `keep` is given, merged pages are also
 * pruned with `prunePages` so rows that aged out of a moving window leave the cache.
 */
export function withHead<P extends ListPage>(
  data: ListData<P>,
  head: P,
  rowKey: (row: NoInfer<P>["items"][number]) => string,
  keep?: (row: NoInfer<P>["items"][number]) => boolean,
): ListData<P> {
  const { data: merged } = mergeHead(data, head, rowKey);
  return keep ? prunePages(merged, keep) : merged;
}

/** The shortest time between two reads of a mounted paged list that its events cause (`refreshPagedLists`). */
export const PAGED_EVENT_GAP_MS = 2_000;

/** The mounted `usePagedList`s' event refreshes and reconnect handlers, per query client and query hash. */
const pagedRefreshers = new WeakMap<QueryClient, Map<string, Set<() => void>>>();
type PagedResyncHandler = (replaced: boolean) => boolean;
const pagedResyncers = new WeakMap<QueryClient, Map<string, Set<PagedResyncHandler>>>();

function registerInMap<Fn>(store: WeakMap<QueryClient, Map<string, Set<Fn>>>, qc: QueryClient, hash: string, fn: Fn): () => void {
  let byHash = store.get(qc);
  if (!byHash) {
    byHash = new Map<string, Set<Fn>>();
    store.set(qc, byHash);
  }
  let fns = byHash.get(hash);
  if (!fns) {
    fns = new Set<Fn>();
    byHash.set(hash, fns);
  }
  fns.add(fn);
  const own = fns;
  return () => {
    own.delete(fn);
    if (own.size === 0 && byHash.get(hash) === own) byHash.delete(hash);
  };
}

function clearBoundedCacheMeta(qc: QueryClient): void {
  for (const query of qc.getQueryCache().getAll()) {
    tailTracked.delete(query);
    const first = (query.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.[0];
    if (first != null && typeof first === "object") headMeta.delete(first);
  }
}

/**
 * Coordinates reconnect / `lagged` / core dataset replacement for mounted bounded paged lists.
 * - On `replaced = true`, clears cached bounded metadata and terminal-tail tracking, aborts any
 *   in-flight custom refresh, and returns an empty set so `invalidateAll` performs a clean reset.
 * - On `replaced = false`, mounted bounded lists holding merged history, a revisit checkpoint, or
 *   a pending burst continuation run a merge-preserving bounded refresh instead of TanStack's
 *   single-page refetch, returning their query hashes so `invalidateAll` does not overwrite them.
 */
export function resyncPagedLists(qc: QueryClient, replaced = false): Set<string> {
  if (replaced) clearBoundedCacheMeta(qc);
  const handled = new Set<string>();
  const byHash = pagedResyncers.get(qc);
  if (!byHash) return handled;
  for (const [hash, handlers] of [...byHash]) {
    for (const handle of [...handlers]) {
      if (handle(replaced)) handled.add(hash);
    }
  }
  return handled;
}

/**
 * Refreshes the paged lists matching `filters` after an event that says rows were added (lists
 * whose loaded rows never change, new ones coming first): a list a mounted `usePagedList` shows
 * reads again as that hook does, at most once per PAGED_EVENT_GAP_MS (an event within it, or
 * while a read is out, reads once at its end), one loaded page by TanStack's refetch and more by
 * the first page alone joined to them (`withHead`), so no read cancels another. Lists nobody shows
 * are only marked stale.
 */
export function refreshPagedLists(qc: QueryClient, filters: QueryFilters) {
  const mounted = pagedRefreshers.get(qc);
  for (const query of qc.getQueryCache().findAll(filters)) {
    const fns = mounted?.get(query.queryHash);
    if (fns && fns.size > 0) for (const fn of [...fns]) fn();
    else void qc.invalidateQueries({ queryKey: query.queryKey, exact: true });
  }
}

interface FailedHeadRead {
  hash: string;
  query: object;
  updateCount: number;
  errorCount: number;
  error: Error;
}

interface PagedCallbacks<P extends ListPage, S> {
  fetchPage: (cursor: string | undefined, signal: AbortSignal, snap?: S) => Promise<P>;
  rowKey: (row: P["items"][number]) => string;
  snapshot?: () => S;
  keep?: (snap: S) => ((row: P["items"][number]) => boolean) | undefined;
}

type CachedPagedQuery<P extends ListPage> = Query<P, Error, ListData<P>>;

const toError = (e: unknown): Error => (e instanceof Error ? e : new Error(String(e)));

function isSuperseded<P extends ListPage>(
  signal: AbortSignal,
  current: CachedPagedQuery<P> | undefined,
  query: CachedPagedQuery<P>,
  baseline: { at: number; updateCount: number; errorCount: number },
): boolean {
  if (signal.aborted || current !== query || query.state.fetchStatus !== "idle") return true;
  return (
    query.state.dataUpdatedAt !== baseline.at ||
    query.state.dataUpdateCount !== baseline.updateCount ||
    query.state.errorUpdateCount !== baseline.errorCount
  );
}

function buildPrunedCommit<P extends ListPage>(
  merged: ListData<P>,
  meta: HeadMeta,
  headLength: number,
  retain: (row: P["items"][number]) => boolean,
  rowKey: (row: P["items"][number]) => string,
): { data: ListData<P>; meta: HeadMeta | undefined } {
  const pruned = prunePages(merged, retain);
  const firstItems = pruned.pages[0]?.items ?? [];
  if (firstItems.length === 0) return { data: pruned, meta: undefined };
  return {
    data: pruned,
    meta: { merged: firstItems.length > headLength, checkpoints: pickCheckpoints(meta.checkpoints, firstItems, rowKey) },
  };
}

const MAX_BOUNDARY_PAGES = 8;

interface PagePos {
  pageIndex: number;
  rowIndex: number;
}

function findLastValid<P extends ListPage>(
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

function isAtOrPast(pos: PagePos, target: PagePos): boolean {
  return pos.pageIndex > target.pageIndex || (pos.pageIndex === target.pageIndex && pos.rowIndex >= target.rowIndex);
}

function trySpliceBoundaryTail<P extends ListPage>(
  boundary: P,
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>,
  overlap: PagePos | null,
  retain: (row: P["items"][number]) => boolean,
  rowKey: (row: P["items"][number]) => string,
): { page: P; afterPages: P[]; afterParams: (string | undefined)[] } | null {
  if (!overlap || plan.tailPages.at(-1)?.next_cursor == null) return null;
  const matched = plan.tailPages[overlap.pageIndex];
  const boundaryLast = boundary.items.at(-1);
  if (!matched || boundaryLast === undefined) return null;
  if (rowKey(boundaryLast) !== rowKey(matched.items[overlap.rowIndex])) return null;
  const rest = matched.items.slice(overlap.rowIndex + 1);
  const afterPages = plan.tailPages.slice(overlap.pageIndex + 1);
  if (rest.length === 0 && afterPages.length === 0) return null;
  if (!rest.every(retain) || !afterPages.every((p) => p.items.every(retain))) return null;
  return {
    page: { ...boundary, items: [...boundary.items, ...rest], next_cursor: matched.next_cursor },
    afterPages,
    afterParams: plan.tailParams.slice(overlap.pageIndex + 1),
  };
}

function finishEmptyBoundary<P extends ListPage>(
  pages: P[],
  pageParams: (string | undefined)[],
  cursor: string,
  nextCursor: string | null,
  prefixMeta: HeadMeta,
  rowKey: (row: P["items"][number]) => string,
): { data: ListData<P>; meta: HeadMeta } {
  const last = pages.at(-1);
  if (last) pages[pages.length - 1] = { ...last, next_cursor: nextCursor };
  const tailItem = pages.at(-1)?.items.at(-1);
  const revisit = nextCursor == null && tailItem !== undefined ? { cursor, afterKey: rowKey(tailItem) } : undefined;
  return { data: { pages, pageParams }, meta: { ...prefixMeta, revisit } };
}

function applyBoundaryStep<P extends ListPage>(args: {
  pages: P[];
  pageParams: (string | undefined)[];
  cursor: string;
  rawBoundary: P;
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>;
  lastValid: PagePos | null;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): { done: { data: ListData<P>; meta: HeadMeta } } | { nextCursor: string } {
  const { pages, pageParams, cursor, rawBoundary, plan, lastValid, retain, rowKey } = args;
  const boundaryItems = rawBoundary.items.filter(retain);
  const clipped = boundaryItems.length < rawBoundary.items.length;
  const boundary: P = clipped ? { ...rawBoundary, items: boundaryItems, next_cursor: null } : rawBoundary;
  if (boundary.items.length === 0) {
    return { done: finishEmptyBoundary(pages, pageParams, cursor, boundary.next_cursor ?? null, plan.prefixMeta, rowKey) };
  }
  const prev = pages.at(-1);
  if (prev && prev.next_cursor !== cursor) pages[pages.length - 1] = { ...prev, next_cursor: cursor };
  pages.push(boundary);
  pageParams.push(cursor);
  const nextCursor = boundary.next_cursor;
  if (clipped || nextCursor == null || !lastValid) {
    return { done: { data: { pages, pageParams }, meta: { ...plan.prefixMeta, revisit: undefined } } };
  }
  const overlap = findOverlap(plan.tailPages, new Set(boundary.items.map(rowKey)), rowKey);
  if (overlap && isAtOrPast(overlap, lastValid)) {
    return { done: { data: { pages, pageParams }, meta: { ...plan.prefixMeta, revisit: undefined } } };
  }
  const spliced = trySpliceBoundaryTail(boundary, plan, overlap, retain, rowKey);
  if (spliced) {
    pages[pages.length - 1] = spliced.page;
    pages.push(...spliced.afterPages);
    pageParams.push(...spliced.afterParams);
    return { done: { data: { pages, pageParams }, meta: { ...plan.prefixMeta, revisit: undefined } } };
  }
  return { nextCursor };
}

function collectRemainingValid<P extends ListPage>(
  tailPages: readonly P[],
  seenKeys: ReadonlySet<string>,
  retain: (row: P["items"][number]) => boolean,
  rowKey: (row: P["items"][number]) => string,
): { items: P["items"]; lastPageIntact: boolean } {
  const items = tailPages.flatMap((p) => p.items.filter((row) => retain(row) && !seenKeys.has(rowKey(row))));
  const last = tailPages.at(-1);
  const lastPageIntact = last !== undefined && last.items.length > 0 && last.items.every(retain);
  return { items, lastPageIntact };
}

function appendCappedTail<P extends ListPage>(args: {
  pages: P[];
  pageParams: (string | undefined)[];
  resumeCursor: string;
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): { data: ListData<P>; meta: HeadMeta } {
  const { pages, pageParams, resumeCursor, plan, retain, rowKey } = args;
  const lastFetched = pages.at(-1);
  const lastTailPage = plan.tailPages.at(-1);
  const afterItem = lastFetched?.items.at(-1);
  if (!lastTailPage || afterItem === undefined) {
    return { data: { pages, pageParams }, meta: { ...plan.prefixMeta, revisit: undefined, pending: undefined } };
  }
  const seen = new Set(pages.flatMap((p) => p.items.map(rowKey)));
  const { items, lastPageIntact } = collectRemainingValid(plan.tailPages, seen, retain, rowKey);
  if (items.length === 0) {
    return { data: { pages, pageParams }, meta: { ...plan.prefixMeta, revisit: undefined, pending: undefined } };
  }
  const tailNext = lastPageIntact ? (lastTailPage.next_cursor ?? null) : null;
  pages.push({ ...lastTailPage, items, next_cursor: tailNext });
  pageParams.push(resumeCursor);
  return {
    data: { pages, pageParams },
    meta: { ...plan.prefixMeta, revisit: undefined, pending: { cursor: resumeCursor, afterKey: rowKey(afterItem) } },
  };
}

async function revalidateBoundary<P extends ListPage>(
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>,
  fetchCursor: (cursor: string) => Promise<P>,
  superseded: () => boolean,
  retain: (row: P["items"][number]) => boolean,
  rowKey: (row: P["items"][number]) => string,
): Promise<{ data: ListData<P>; meta: HeadMeta } | null> {
  const pages = [...plan.prefixPages];
  const pageParams = [...plan.prefixParams];
  const lastValid = findLastValid(plan.tailPages, retain);
  const seenCursors = new Set(plan.prefixParams);
  let cursor = plan.cursor;
  for (let step = 0; step < MAX_BOUNDARY_PAGES; step++) {
    seenCursors.add(cursor);
    const rawBoundary = await fetchCursor(cursor);
    if (superseded()) return null;
    if (rawBoundary.next_cursor != null && seenCursors.has(rawBoundary.next_cursor)) {
      throw new Error("The server repeated a pagination cursor. Retry to refresh the list.");
    }
    const outcome = applyBoundaryStep({ pages, pageParams, cursor, rawBoundary, plan, lastValid, retain, rowKey });
    if ("done" in outcome) return outcome.done;
    cursor = outcome.nextCursor;
  }
  return appendCappedTail({ pages, pageParams, resumeCursor: cursor, plan, retain, rowKey });
}

function commitHeadData<P extends ListPage>(
  qc: QueryClient,
  query: CachedPagedQuery<P>,
  result: ListData<P>,
  meta: HeadMeta | undefined,
  bounded: boolean,
  trackTail: boolean,
  clearError: () => void,
) {
  qc.setQueryData<ListData<P>>(query.queryKey, result);
  // Attach metadata only for bounded (`keep`) lists and onto the post-structural-sharing
  // page 0 reference actually stored in the cache.
  const committed = query.state.data?.pages[0];
  if (committed) {
    if (meta && bounded) headMeta.set(committed, meta);
    else headMeta.delete(committed);
  }
  if (trackTail && bounded) tailTracked.add(query);
  clearError();
}

/** Reads the first page and joins it; false when the list's data changed meanwhile (the read is dropped). */
async function executeHeadRead<P extends ListPage, S>(deps: {
  qc: QueryClient;
  hash: string;
  signal: AbortSignal;
  query: CachedPagedQuery<P>;
  find: () => CachedPagedQuery<P> | undefined;
  latest: React.RefObject<PagedCallbacks<P, S>>;
  setFailed: React.Dispatch<React.SetStateAction<FailedHeadRead | null>>;
}): Promise<boolean> {
  const { qc, hash, signal, query, find, latest, setFailed } = deps;
  const baseline = {
    at: query.state.dataUpdatedAt,
    updateCount: query.state.dataUpdateCount,
    errorCount: query.state.errorUpdateCount,
  };
  const superseded = () => isSuperseded(signal, find(), query, baseline);
  const snap = latest.current.snapshot ? latest.current.snapshot() : (undefined as S);
  const commit = (result: ListData<P>, meta: HeadMeta | undefined, trackTail = false): boolean => {
    if (superseded()) return false;
    commitHeadData(qc, query, result, meta, latest.current.keep !== undefined, trackTail, () => setFailed(null));
    return true;
  };
  try {
    const head = await latest.current.fetchPage(undefined, signal, snap);
    if (superseded() || !query.state.data) return false;
    const retain = latest.current.keep?.(snap);
    const { data: merged, meta } = mergeHead(query.state.data, head, latest.current.rowKey);
    if (!retain) return commit(merged, undefined);
    const plan = planBoundary(merged, meta, head.items.length, latest.current.rowKey, retain, tailTracked.has(query));
    if (plan.kind === "none") return commit(merged, meta);
    if (plan.kind === "prune") {
      const pruned = buildPrunedCommit(merged, meta, head.items.length, retain, latest.current.rowKey);
      return commit(pruned.data, pruned.meta);
    }
    // Revalidate from the server cursor immediately before the pruned or exhausted boundary using
    // the same request snapshot, continuing through displaced still-valid rows and keeping cursors aligned.
    const revalidated = await revalidateBoundary(
      plan,
      (cursor) => latest.current.fetchPage(cursor, signal, snap),
      superseded,
      retain,
      latest.current.rowKey,
    );
    if (!revalidated) return false;
    return commit(revalidated.data, revalidated.meta, true);
  } catch (e) {
    if (!superseded()) {
      setFailed({ hash, query, updateCount: baseline.updateCount, errorCount: baseline.errorCount, error: toError(e) });
    }
    return true;
  }
}

function subscribeCacheSuccess(
  qc: QueryClient,
  hash: string,
  setFailed: React.Dispatch<React.SetStateAction<FailedHeadRead | null>>,
): () => void {
  // A refetch can succeed with identical pages, leaving every observed result field unchanged.
  // Clear the head-read error on the cache's success notification in that case too.
  return qc.getQueryCache().subscribe((event) => {
    if (event.type !== "updated" || event.action.type !== "success" || event.query.queryHash !== hash) return;
    const completed = event.query.state.dataUpdateCount;
    setFailed((previous) => (previous?.query === event.query && previous.updateCount < completed ? null : previous));
  });
}

interface PagedEventDeps<P extends ListPage> {
  qc: QueryClient;
  hash: string;
  signal: AbortSignal;
  find: () => CachedPagedQuery<P> | undefined;
  isReading: () => boolean;
  isBounded: () => boolean;
  readHead: (query: CachedPagedQuery<P>) => Promise<boolean>;
}

function runPagedEventRead<P extends ListPage>(
  deps: PagedEventDeps<P>,
  schedule: (ms: number) => void,
  markRead: () => void,
  hasTimer: () => boolean,
): void {
  const query = deps.find();
  if (deps.signal.aborted || !query) return;
  if (deps.isReading() || query.state.fetchStatus !== "idle") {
    schedule(PAGED_EVENT_GAP_MS);
    return;
  }
  markRead();
  if (!usesHeadRefresh(query, deps.isBounded())) {
    void deps.qc.invalidateQueries({ queryKey: query.queryKey, exact: true });
    return;
  }
  void deps.readHead(query).then((joined) => {
    if (!joined && !deps.signal.aborted && !hasTimer()) schedule(PAGED_EVENT_GAP_MS);
  });
}

function subscribePagedEvents<P extends ListPage>(deps: PagedEventDeps<P>): () => void {
  // Events that add rows (refreshPagedLists): one read at a time, PAGED_EVENT_GAP_MS apart. A
  // read that is out (this hook's, TanStack's refetch or next page) may predate the event, so
  // the event's read waits for it; one dropped because the data changed meanwhile is retried.
  let last = Number.NEGATIVE_INFINITY;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const later = (ms: number) => {
    timer = setTimeout(eventRead, ms);
  };
  const eventRead = () => {
    timer = undefined;
    runPagedEventRead(
      deps,
      later,
      () => {
        last = Date.now();
      },
      () => timer !== undefined,
    );
  };
  const unregister = registerInMap(pagedRefreshers, deps.qc, deps.hash, () => {
    // A read already due covers this event too.
    if (timer !== undefined) return;
    const wait = last + PAGED_EVENT_GAP_MS - Date.now();
    if (wait > 0) later(wait);
    else eventRead();
  });
  return () => {
    clearTimeout(timer);
    unregister();
  };
}

async function runHeadRefresh<P extends ListPage>(
  query: CachedPagedQuery<P> | undefined,
  bounded: boolean,
  reading: boolean,
  onFocus: boolean,
  readHead: (query: CachedPagedQuery<P>) => Promise<boolean>,
): Promise<void> {
  if (reading || !query || !usesHeadRefresh(query, bounded)) return;
  if (query.state.fetchStatus !== "idle" || (onFocus && !query.isStale())) return;
  await readHead(query);
}

async function runRetryHead<P extends ListPage>(
  query: CachedPagedQuery<P> | undefined,
  bounded: boolean,
  reading: boolean,
  readHead: (query: CachedPagedQuery<P>) => Promise<boolean>,
): Promise<boolean> {
  if (!query || !usesHeadRefresh(query, bounded)) return false;
  if (reading || query.state.fetchStatus !== "idle") return true;
  await readHead(query);
  return true;
}

function resyncAfterCancel<P extends ListPage>(args: {
  qc: QueryClient;
  query: CachedPagedQuery<P>;
  mountSignal: AbortSignal;
  isCurrent: () => boolean;
  find: () => CachedPagedQuery<P> | undefined;
  readHead: (query: CachedPagedQuery<P>) => Promise<boolean>;
}): void {
  const { qc, query, mountSignal, isCurrent, find, readHead } = args;
  if (query.state.fetchStatus === "idle") {
    void readHead(query);
    return;
  }
  void qc.cancelQueries({ queryKey: query.queryKey, exact: true }, { silent: true }).then(() => {
    if (mountSignal.aborted || !isCurrent()) return;
    const current = find();
    if (current && current.state.fetchStatus === "idle") void readHead(current);
  });
}

function createReadRunner<P extends ListPage, S>(deps: {
  qc: QueryClient;
  hash: string;
  mountSignal: AbortSignal;
  find: () => CachedPagedQuery<P> | undefined;
  latest: React.RefObject<PagedCallbacks<P, S>>;
  setFailed: React.Dispatch<React.SetStateAction<FailedHeadRead | null>>;
}) {
  const { qc, hash, mountSignal, find, latest, setFailed } = deps;
  let activeRead: { ctrl: AbortController; token: number } | null = null;
  let nextToken = 0;
  const abortActiveRead = () => {
    nextToken++;
    if (!activeRead) return;
    activeRead.ctrl.abort();
    activeRead = null;
  };
  const clearIfCurrent = (token: number) => {
    if (activeRead?.token === token) activeRead = null;
  };
  const readHead = async (query: CachedPagedQuery<P>): Promise<boolean> => {
    const readCtrl = new AbortController();
    const token = ++nextToken;
    activeRead = { ctrl: readCtrl, token };
    const onUnmount = () => readCtrl.abort();
    mountSignal.addEventListener("abort", onUnmount, { once: true });
    try {
      return await executeHeadRead({ qc, hash, signal: readCtrl.signal, query, find, latest, setFailed });
    } finally {
      mountSignal.removeEventListener("abort", onUnmount);
      clearIfCurrent(token);
    }
  };
  const resyncHead = (query: CachedPagedQuery<P>) => {
    abortActiveRead();
    const token = nextToken;
    resyncAfterCancel({ qc, query, mountSignal, isCurrent: () => nextToken === token, find, readHead });
  };
  return { isReading: () => activeRead !== null, abortActiveRead, readHead, resyncHead };
}

function attachPagedRefresh<P extends ListPage, S>(deps: {
  qc: QueryClient;
  hash: string;
  interval: number | undefined;
  latest: React.RefObject<PagedCallbacks<P, S>>;
  retryHeadRef: React.RefObject<(() => Promise<boolean>) | null>;
  setFailed: React.Dispatch<React.SetStateAction<FailedHeadRead | null>>;
}): () => void {
  const { qc, hash, interval, latest, retryHeadRef, setFailed } = deps;
  const ctrl = new AbortController();
  const find = () => qc.getQueryCache().get<P, Error, ListData<P>>(hash);
  const isBounded = () => latest.current.keep !== undefined;
  const runner = createReadRunner({ qc, hash, mountSignal: ctrl.signal, find, latest, setFailed });
  const refresh = (onFocus: boolean) => runHeadRefresh(find(), isBounded(), runner.isReading(), onFocus, runner.readHead);
  retryHeadRef.current = () => runRetryHead(find(), isBounded(), runner.isReading(), runner.readHead);
  const stopEvents = subscribePagedEvents({
    qc,
    hash,
    signal: ctrl.signal,
    find,
    isReading: runner.isReading,
    isBounded,
    readHead: runner.readHead,
  });
  const unregisterResync = registerInMap(pagedResyncers, qc, hash, (replaced: boolean) => {
    runner.abortActiveRead();
    if (replaced) {
      setFailed(null);
      return false;
    }
    const query = find();
    if (!query || !isBounded() || !needsMergedResync(query)) return false;
    runner.resyncHead(query);
    return true;
  });
  // As TanStack's own: polling only while the page is in view, the focus only for stale data.
  const poll =
    interval === undefined
      ? undefined
      : setInterval(() => {
          if (focusManager.isFocused()) void refresh(false);
        }, interval);
  const unsubscribeCache = subscribeCacheSuccess(qc, hash, setFailed);
  const unsubscribeFocus = focusManager.subscribe((focused) => {
    if (focused) void refresh(true);
  });
  return () => {
    ctrl.abort();
    retryHeadRef.current = null;
    clearInterval(poll);
    stopEvents();
    unregisterResync();
    unsubscribeCache();
    unsubscribeFocus();
  };
}

function activeRefreshError(
  failed: FailedHeadRead | null,
  cached: { state: { dataUpdateCount: number; errorUpdateCount: number } } | undefined,
  hash: string,
  isFetchNextPageError: boolean,
): Error | null {
  if (isFetchNextPageError || !failed || !cached) return null;
  if (failed.hash !== hash || failed.query !== cached) return null;
  if (failed.updateCount !== cached.state.dataUpdateCount || failed.errorCount !== cached.state.errorUpdateCount) return null;
  return failed.error;
}

function retryOrRefetch(retry: (() => Promise<boolean>) | null, fallback: () => Promise<unknown>) {
  if (!retry) return fallback();
  return retry().then((ran) => (ran ? undefined : fallback()));
}

/**
 * A list read a page at a time with "Load more" (api.md §7 paging, newest first) that refreshes
 * by itself: on focus while stale and, with `interval`, by polling, for changes core sends no
 * event for. While one page is loaded TanStack refetches it (`pagedRefresh`); past that, only
 * the first page is read again and joined to the loaded ones (`withHead`), so new rows show
 * without reading every page. A read is joined only to the data it was sent after: a refetch or
 * next page that lands meanwhile, or is still out, holds reads as new. A failed read shows as the
 * list's error until the list's data changes again (Retry reads every loaded page, or runs a
 * merge-preserving head refresh when `keep` bounds a live window). Events that add rows read the
 * same way, throttled (`refreshPagedLists`).
 */
export function usePagedList<P extends ListPage, S = undefined>({
  queryKey,
  fetchPage,
  rowKey,
  snapshot,
  keep,
  interval,
}: {
  queryKey: readonly unknown[];
  fetchPage: (cursor: string | undefined, signal: AbortSignal, snap?: S) => Promise<P>;
  rowKey: (row: NoInfer<P>["items"][number]) => string;
  /** Captures request parameters once per refresh so head, boundary revalidation, and pruning agree. */
  snapshot?: () => S;
  /** Builds a predicate for rows to keep when a head refresh merges into loaded pages. */
  keep?: (snap: NoInfer<S>) => ((row: NoInfer<P>["items"][number]) => boolean) | undefined;
  interval?: number;
}) {
  const qc = useQueryClient();
  const bounded = keep !== undefined;
  const q = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) => fetchPage(pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p, _pages, _param, params) =>
      p.next_cursor != null && !params.includes(p.next_cursor) ? p.next_cursor : undefined,
    ...pagedRefresh(interval, bounded),
  });
  const latest = React.useRef<PagedCallbacks<P, S>>({ fetchPage, rowKey, snapshot, keep });
  React.useEffect(() => {
    latest.current = { fetchPage, rowKey, snapshot, keep };
  });
  const hash = hashKey(queryKey);
  const [failed, setFailed] = React.useState<FailedHeadRead | null>(null);
  const retryHeadRef = React.useRef<(() => Promise<boolean>) | null>(null);
  React.useEffect(() => attachPagedRefresh({ qc, hash, interval, latest, retryHeadRef, setFailed }), [qc, hash, interval]);
  const cached = qc.getQueryCache().get(hash);
  // Read `q.error` unconditionally so TanStack's tracked observer always re-renders on error changes.
  const queryError = q.error;
  const refreshError = activeRefreshError(failed, cached, hash, q.isFetchNextPageError);
  const wrapRefetch = bounded && !q.isFetchNextPageError;
  if (!refreshError && !wrapRefetch) return q;
  return new Proxy(q, {
    get(target, prop) {
      if (prop === "error") return refreshError ?? queryError;
      if (prop === "refetch" && wrapRefetch) {
        return () => retryOrRefetch(retryHeadRef.current, () => target.refetch());
      }
      return Reflect.get(target, prop, target) as unknown;
    },
  });
}
