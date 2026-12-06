// Lists read a page at a time with "Load more": how they refresh without re-reading every page.
import * as React from "react";
import {
  focusManager,
  hashKey,
  onlineManager,
  useInfiniteQuery,
  useQueryClient,
  type InfiniteData,
  type Query,
  type QueryClient,
  type QueryFilters,
} from "@tanstack/react-query";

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
  pending?: { cursor: string; afterKey: string; authoritative?: boolean };
}

const headMeta = new WeakMap<object, HeadMeta>();
/**
 * Bounded (`keep`-enabled) TanStack `Query` instances that have entered terminal-tail tracking
 * after boundary revalidation. Keyed on the `Query` instance rather than `pages[0]` so a
 * successful reconnect/TanStack refetch that replaces `pages[0]` preserves tail tracking for that
 * query's lifetime, while cache eviction/clear or key changes release it automatically.
 */
const tailTracked = new WeakSet<object>();
/**
 * Queries fenced by a true core dataset replacement (`resync(qc, true)`) until their first
 * successful authoritative TanStack refetch advances `dataUpdateCount` past the recorded count.
 */
const pendingReplacement = new WeakMap<object, number>();
/**
 * Queries that received an ordinary `resync(qc, false)` and still require an authoritative
 * bounded revalidation across their loaded range before returning to head-only refreshes.
 */
const pendingResync = new WeakSet<object>();

interface ActiveQueryRead {
  ctrl: AbortController;
  token: number;
}
/** Shared per-`Query` in-flight custom refresh state so sibling observers do not race or duplicate reads. */
const activeQueryReads = new WeakMap<object, ActiveQueryRead>();
let globalReadToken = 0;

function isReplacementPending(q: { state: { dataUpdateCount: number } } | undefined): boolean {
  if (!q) return false;
  const fencedAt = pendingReplacement.get(q);
  if (fencedAt === undefined) return false;
  if (q.state.dataUpdateCount > fencedAt) {
    pendingReplacement.delete(q);
    return false;
  }
  return true;
}

function abortQueryRead(query: object | undefined): void {
  globalReadToken++;
  if (!query) return;
  const active = activeQueryReads.get(query);
  if (!active) return;
  activeQueryReads.delete(query);
  active.ctrl.abort();
}

/** How many pages a paged list's query has loaded. */
export const pagesLoaded = (q: Paged) => (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.length ?? 0;

function hasPreservedHeadMeta(first: unknown): boolean {
  if (first == null || typeof first !== "object") return false;
  const meta = headMeta.get(first);
  return meta !== undefined && (meta.merged || meta.revisit !== undefined || meta.pending !== undefined);
}

function usesHeadRefresh(q: Paged, keepMerged: boolean): boolean {
  if (isReplacementPending(q as { state: { dataUpdateCount: number } })) return false;
  const pages = (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages;
  if (!pages || pages.length === 0) return false;
  if (pages.length > 1) return true;
  return keepMerged && hasPreservedHeadMeta(pages[0]);
}

/**
 * TanStack's own refresh of a paged list: a refetch reads every loaded page again, one request
 * each, so its focus, reconnect, mount, and polling refreshes run only while one unmerged page is
 * loaded (or while a dataset replacement fence is active); past that, `usePagedList` handles
 * refreshes without discarding merged depth.
 */
export function pagedRefresh(interval?: number, keepMerged = false) {
  return {
    refetchOnWindowFocus: (q: Paged) => !usesHeadRefresh(q, keepMerged),
    refetchOnReconnect: (q: Paged) => !usesHeadRefresh(q, keepMerged),
    refetchOnMount: (q: Paged) => !usesHeadRefresh(q, keepMerged),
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

function carryPending<P extends ListPage>(
  prevPending: HeadMeta["pending"],
  oldPages: readonly P[],
  overlapPageIndex: number,
  mergedPage: P,
  nextPages: readonly P[],
  rowKey: (row: P["items"][number]) => string,
): HeadMeta["pending"] {
  if (!prevPending) return undefined;
  const kept = preservePending(prevPending, nextPages, rowKey);
  if (kept) return kept;
  if (overlapPageIndex !== findPendingSplit(prevPending, oldPages, rowKey)) return undefined;
  if (mergedPage.next_cursor == null || nextPages.at(-1) === mergedPage) return undefined;
  const tail = mergedPage.items.at(-1);
  if (tail === undefined) return undefined;
  return { cursor: mergedPage.next_cursor, afterKey: rowKey(tail), authoritative: prevPending.authoritative };
}

function mergeHead<P extends ListPage>(
  data: ListData<P>,
  head: P,
  rowKey: (row: P["items"][number]) => string,
): { data: ListData<P>; meta: HeadMeta; disjoint: boolean } {
  const first = data.pageParams[0];
  const headTail = head.items.at(-1);
  const aloneCheckpoints = new Map<string, string>();
  if (headTail !== undefined && head.next_cursor != null) {
    aloneCheckpoints.set(rowKey(headTail), head.next_cursor);
  }
  const alone = (disjoint: boolean) => ({
    data: { pages: [head], pageParams: [first] },
    meta: { merged: false, checkpoints: aloneCheckpoints },
    disjoint,
  });
  if (head.next_cursor == null) return alone(false);
  const overlap = findOverlap(data.pages, new Set(head.items.map(rowKey)), rowKey);
  if (!overlap) return alone(true);
  const page = data.pages[overlap.pageIndex];
  if (!page) return alone(true);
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
      pending: carryPending(prevMeta?.pending, data.pages, overlap.pageIndex, mergedPage0, nextPages, rowKey),
    },
    disjoint: false,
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
      authoritative?: boolean;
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
    authoritative: meta.pending.authoritative,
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

/** The mounted `usePagedList`s' event refreshes, reconnect handlers, and error sinks per client and query hash. */
const pagedRefreshers = new WeakMap<QueryClient, Map<string, Set<() => void>>>();
interface PagedObserverEntry {
  onResync: (replaced: boolean) => boolean;
  setFailed: React.Dispatch<React.SetStateAction<FailedHeadRead | null>>;
}
const pagedObservers = new WeakMap<QueryClient, Map<string, Set<PagedObserverEntry>>>();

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

function notifyObserversFailed(qc: QueryClient, hash: string, failed: FailedHeadRead | null): void {
  const entries = pagedObservers.get(qc)?.get(hash);
  if (!entries) return;
  for (const entry of [...entries]) entry.setFailed(failed);
}

function fenceReplacementCache(qc: QueryClient): void {
  for (const query of qc.getQueryCache().getAll()) {
    abortQueryRead(query);
    tailTracked.delete(query);
    pendingResync.delete(query);
    const first = (query.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.[0];
    if (first != null && typeof first === "object") headMeta.delete(first);
    if (query.state.data !== undefined) pendingReplacement.set(query, query.state.dataUpdateCount);
  }
}

function markInactiveBoundedResync(qc: QueryClient, handled: ReadonlySet<string>): void {
  for (const query of qc.getQueryCache().getAll()) {
    if (handled.has(query.queryHash) || query.getObserversCount() > 0 || isReplacementPending(query)) continue;
    const pages = (query.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages;
    if (pages && (pages.length > 1 || hasPreservedHeadMeta(pages[0]))) pendingResync.add(query);
  }
}

function clearMountedErrors(qc: QueryClient): void {
  const byHash = pagedObservers.get(qc);
  if (!byHash) return;
  for (const entries of [...byHash.values()]) {
    for (const entry of [...entries]) entry.setFailed(null);
  }
}

function resyncObserverGroup(entries: ReadonlySet<PagedObserverEntry>): boolean {
  for (const entry of [...entries]) {
    if (entry.onResync(false)) return true;
  }
  return false;
}

/**
 * Coordinates reconnect / `lagged` / core dataset replacement for mounted bounded paged lists.
 * - On `replaced = true`, fences cached queries against head-merge until the first successful
 *   authoritative TanStack refetch, clears bounded metadata and terminal-tail tracking, aborts
 *   in-flight custom reads, and returns an empty set so `invalidateAll` performs a clean reset.
 * - On `replaced = false`, mounted bounded lists with loaded multi-page or merged history mark
 *   themselves stale (`refetchType: "none"`) and run authoritative bounded range revalidation,
 *   returning their query hashes so `invalidateAll` does not overwrite them with a single page.
 */
export function resyncPagedLists(qc: QueryClient, replaced = false): Set<string> {
  const handled = new Set<string>();
  if (replaced) {
    fenceReplacementCache(qc);
    clearMountedErrors(qc);
    return handled;
  }
  const byHash = pagedObservers.get(qc);
  if (byHash) {
    for (const [hash, entries] of [...byHash]) {
      if (resyncObserverGroup(entries)) handled.add(hash);
    }
  }
  markInactiveBoundedResync(qc, handled);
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
  if (signal.aborted || current !== query || query.state.fetchStatus !== "idle" || isReplacementPending(query)) return true;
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
  const spliced = plan.authoritative ? null : trySpliceBoundaryTail(boundary, plan, overlap, retain, rowKey);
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
    meta: {
      ...plan.prefixMeta,
      revisit: undefined,
      pending: { cursor: resumeCursor, afterKey: rowKey(afterItem), authoritative: plan.authoritative },
    },
  };
}

const DUPLICATE_CURSOR_ERROR = "The server repeated a pagination cursor. Retry to refresh the list.";

async function revalidateBoundary<P extends ListPage>(
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>,
  fetchCursor: (cursor: string) => Promise<P>,
  superseded: () => boolean,
  retain: (row: P["items"][number]) => boolean,
  rowKey: (row: P["items"][number]) => string,
  maxSteps = MAX_BOUNDARY_PAGES,
): Promise<{ data: ListData<P>; meta: HeadMeta } | null> {
  const pages = [...plan.prefixPages];
  const pageParams = [...plan.prefixParams];
  const lastValid = findLastValid(plan.tailPages, retain);
  const seenCursors = new Set(plan.prefixParams);
  let cursor = plan.cursor;
  for (let step = 0; step < maxSteps; step++) {
    seenCursors.add(cursor);
    const rawBoundary = await fetchCursor(cursor);
    if (superseded()) return null;
    if (rawBoundary.next_cursor != null && seenCursors.has(rawBoundary.next_cursor)) {
      throw new Error(DUPLICATE_CURSOR_ERROR);
    }
    const outcome = applyBoundaryStep({ pages, pageParams, cursor, rawBoundary, plan, lastValid, retain, rowKey });
    if ("done" in outcome) return outcome.done;
    cursor = outcome.nextCursor;
  }
  return appendCappedTail({ pages, pageParams, resumeCursor: cursor, plan, retain, rowKey });
}

type HeadBridgeResult<P extends ListPage> =
  | { kind: "done"; data: ListData<P>; meta: HeadMeta }
  | { kind: "bridged"; data: ListData<P>; meta: HeadMeta; stepsUsed: number };

function joinBridgeOverlap<P extends ListPage>(args: {
  pages: P[];
  pageParams: (string | undefined)[];
  cursor: string;
  bridge: P;
  oldData: ListData<P>;
  overlap: PagePos;
  headMetaBase: HeadMeta;
  rowKey: (row: P["items"][number]) => string;
}): { data: ListData<P>; meta: HeadMeta } {
  const { pages, pageParams, cursor, bridge, oldData, overlap, headMetaBase, rowKey } = args;
  const matched = oldData.pages[overlap.pageIndex];
  const rest = matched ? matched.items.slice(overlap.rowIndex + 1) : [];
  const nextCursor = rest.length > 0 ? matched?.next_cursor : bridge.next_cursor;
  const mergedBridge: P = { ...bridge, items: [...bridge.items, ...rest], next_cursor: nextCursor };
  const keepTail = rest.length > 0 || bridge.next_cursor != null;
  const tailPages = keepTail ? oldData.pages.slice(overlap.pageIndex + 1) : [];
  const tailParams = keepTail ? oldData.pageParams.slice(overlap.pageIndex + 1) : [];
  const nextPages = [...pages, mergedBridge, ...tailPages];
  const nextParams = [...pageParams, cursor, ...tailParams];
  const prevMeta = oldData.pages[0] ? headMeta.get(oldData.pages[0]) : undefined;
  const lastPage = tailPages.at(-1) ?? mergedBridge;
  return {
    data: { pages: nextPages, pageParams: nextParams },
    meta: {
      merged: false,
      checkpoints: new Map(headMetaBase.checkpoints),
      revisit: preserveRevisit(prevMeta?.revisit, lastPage, rowKey),
      pending: carryPending(prevMeta?.pending, oldData.pages, overlap.pageIndex, mergedBridge, nextPages, rowKey),
    },
  };
}

type BridgeStepOutcome<P extends ListPage> =
  | { kind: "done"; result: HeadBridgeResult<P> }
  | { kind: "continue"; nextCursor: string };

function applyBridgeStep<P extends ListPage>(args: {
  pages: P[];
  pageParams: (string | undefined)[];
  cursor: string;
  raw: P;
  oldData: ListData<P>;
  headMetaBase: HeadMeta;
  step: number;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): BridgeStepOutcome<P> {
  const { pages, pageParams, cursor, raw, oldData, headMetaBase, step, retain, rowKey } = args;
  const kept = raw.items.filter(retain);
  const clipped = kept.length < raw.items.length;
  const bridge: P = clipped ? { ...raw, items: kept, next_cursor: null } : raw;
  if (bridge.items.length === 0) {
    return { kind: "done", result: { kind: "done", ...finishEmptyBoundary(pages, pageParams, cursor, bridge.next_cursor ?? null, headMetaBase, rowKey) } };
  }
  const overlap = clipped ? null : findOverlap(oldData.pages, new Set(bridge.items.map(rowKey)), rowKey);
  if (overlap) {
    return {
      kind: "done",
      result: { kind: "bridged", ...joinBridgeOverlap({ pages, pageParams, cursor, bridge, oldData, overlap, headMetaBase, rowKey }), stepsUsed: step + 1 },
    };
  }
  pages.push(bridge);
  pageParams.push(cursor);
  if (clipped || bridge.next_cursor == null) {
    return { kind: "done", result: { kind: "done", data: { pages, pageParams }, meta: headMetaBase } };
  }
  return { kind: "continue", nextCursor: bridge.next_cursor };
}

/**
 * Bridges a disjoint fresh head page to still-valid cached pages in bounded steps (<= MAX_BOUNDARY_PAGES),
 * preserving existing loaded rows and pending burst continuations instead of discarding history on an ordinary burst.
 */
async function bridgeHeadGap<P extends ListPage>(args: {
  oldData: ListData<P>;
  head: P;
  headMetaBase: HeadMeta;
  fetchCursor: (cursor: string) => Promise<P>;
  superseded: () => boolean;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): Promise<HeadBridgeResult<P> | null> {
  const { oldData, head, headMetaBase, fetchCursor, superseded, retain, rowKey } = args;
  const headItems = head.items.filter(retain);
  if (headItems.length < head.items.length) {
    return { kind: "done", data: { pages: [{ ...head, items: headItems, next_cursor: null }], pageParams: [oldData.pageParams[0]] }, meta: { merged: false, checkpoints: new Map() } };
  }
  if (head.next_cursor == null || !findLastValid(oldData.pages, retain)) {
    return { kind: "done", data: { pages: [head], pageParams: [oldData.pageParams[0]] }, meta: headMetaBase };
  }
  const pages: P[] = [head];
  const pageParams: (string | undefined)[] = [oldData.pageParams[0]];
  const seenCursors = new Set<string | undefined>([undefined]);
  let cursor = head.next_cursor;
  for (let step = 0; step < MAX_BOUNDARY_PAGES; step++) {
    seenCursors.add(cursor);
    const raw = await fetchCursor(cursor);
    if (superseded()) return null;
    if (raw.next_cursor != null && seenCursors.has(raw.next_cursor)) throw new Error(DUPLICATE_CURSOR_ERROR);
    const outcome = applyBridgeStep({ pages, pageParams, cursor, raw, oldData, headMetaBase, step, retain, rowKey });
    if (outcome.kind === "done") return outcome.result;
    cursor = outcome.nextCursor;
  }
  const cappedPlan: Extract<BoundaryPlan<P>, { kind: "revalidate" }> = {
    kind: "revalidate",
    prefixPages: pages,
    prefixParams: pageParams,
    tailPages: oldData.pages,
    tailParams: oldData.pageParams,
    cursor,
    prefixMeta: headMetaBase,
  };
  return { kind: "done", ...appendCappedTail({ pages, pageParams, resumeCursor: cursor, plan: cappedPlan, retain, rowKey }) };
}

function makeHeadOnlyMeta<P extends ListPage>(head: P, rowKey: (row: P["items"][number]) => string): HeadMeta {
  const checkpoints = new Map<string, string>();
  const tail = head.items.at(-1);
  if (tail !== undefined && head.next_cursor != null) checkpoints.set(rowKey(tail), head.next_cursor);
  return { merged: false, checkpoints };
}

async function executeAuthoritativeResync<P extends ListPage>(args: {
  oldData: ListData<P>;
  head: P;
  fetchCursor: (cursor: string) => Promise<P>;
  superseded: () => boolean;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): Promise<{ data: ListData<P>; meta: HeadMeta } | null> {
  const { oldData, head, fetchCursor, superseded, retain, rowKey } = args;
  const headItems = head.items.filter(retain);
  const clipped = headItems.length < head.items.length;
  const cleanHead: P = clipped ? { ...head, items: headItems, next_cursor: null } : head;
  const headMetaBase = makeHeadOnlyMeta(cleanHead, rowKey);
  const lastValid = findLastValid(oldData.pages, retain);
  if (clipped || cleanHead.next_cursor == null || !lastValid) {
    return { data: { pages: [cleanHead], pageParams: [oldData.pageParams[0]] }, meta: headMetaBase };
  }
  const overlap = findOverlap(oldData.pages, new Set(cleanHead.items.map(rowKey)), rowKey);
  if (overlap && isAtOrPast(overlap, lastValid)) {
    return { data: { pages: [cleanHead], pageParams: [oldData.pageParams[0]] }, meta: headMetaBase };
  }
  const plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }> = {
    kind: "revalidate",
    prefixPages: [cleanHead],
    prefixParams: [oldData.pageParams[0]],
    tailPages: oldData.pages,
    tailParams: oldData.pageParams,
    cursor: cleanHead.next_cursor,
    prefixMeta: headMetaBase,
    authoritative: true,
  };
  return revalidateBoundary(plan, fetchCursor, superseded, retain, rowKey, MAX_BOUNDARY_PAGES);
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

type RefreshMode = "head" | "resync";

type ResolvedRefresh<P extends ListPage> = {
  data: ListData<P>;
  meta: HeadMeta | undefined;
  trackTail: boolean;
  clearedResync: boolean;
};

async function resolveResyncRefresh<P extends ListPage>(args: {
  query: CachedPagedQuery<P>;
  oldData: ListData<P>;
  head: P;
  fetchCursor: (cursor: string) => Promise<P>;
  superseded: () => boolean;
  retain: ((row: P["items"][number]) => boolean) | undefined;
  rowKey: (row: P["items"][number]) => string;
}): Promise<ResolvedRefresh<P> | null> {
  const { query, oldData, head, fetchCursor, superseded, retain, rowKey } = args;
  const effectiveRetain = retain ?? (() => true);
  const hadPruned = findFirstPruned(oldData.pages, effectiveRetain) !== null;
  const res = await executeAuthoritativeResync({ oldData, head, fetchCursor, superseded, retain: effectiveRetain, rowKey });
  if (!res) return null;
  return {
    data: res.data,
    meta: retain ? res.meta : undefined,
    trackTail: hadPruned || tailTracked.has(query),
    clearedResync: true,
  };
}

async function resolvePlannedBoundary<P extends ListPage>(args: {
  query: CachedPagedQuery<P>;
  merged: ListData<P>;
  meta: HeadMeta;
  headLength: number;
  remainingSteps: number;
  fetchCursor: (cursor: string) => Promise<P>;
  superseded: () => boolean;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): Promise<ResolvedRefresh<P> | null> {
  const { query, merged, meta, headLength, remainingSteps, fetchCursor, superseded, retain, rowKey } = args;
  const plan = planBoundary(merged, meta, headLength, rowKey, retain, tailTracked.has(query));
  if (plan.kind === "none") return { data: merged, meta, trackTail: false, clearedResync: false };
  if (plan.kind === "prune") {
    const pruned = buildPrunedCommit(merged, meta, headLength, retain, rowKey);
    return { data: pruned.data, meta: pruned.meta, trackTail: false, clearedResync: false };
  }
  const revalidated = await revalidateBoundary(plan, fetchCursor, superseded, retain, rowKey, remainingSteps);
  if (!revalidated) return null;
  return { data: revalidated.data, meta: revalidated.meta, trackTail: true, clearedResync: false };
}

async function resolveBoundedRefresh<P extends ListPage>(args: {
  query: CachedPagedQuery<P>;
  oldData: ListData<P>;
  head: P;
  mode: RefreshMode;
  fetchCursor: (cursor: string) => Promise<P>;
  superseded: () => boolean;
  retain: ((row: P["items"][number]) => boolean) | undefined;
  rowKey: (row: P["items"][number]) => string;
}): Promise<ResolvedRefresh<P> | null> {
  const { query, oldData, head, mode, fetchCursor, superseded, retain, rowKey } = args;
  if (mode === "resync") return resolveResyncRefresh(args);
  const initial = mergeHead(oldData, head, rowKey);
  if (!retain) return { data: initial.data, meta: undefined, trackTail: false, clearedResync: false };
  let merged = initial.data;
  let meta = initial.meta;
  let remainingSteps = MAX_BOUNDARY_PAGES;
  if (initial.disjoint) {
    const bridged = await bridgeHeadGap({ oldData, head, headMetaBase: initial.meta, fetchCursor, superseded, retain, rowKey });
    if (!bridged) return null;
    if (bridged.kind === "done") return { data: bridged.data, meta: bridged.meta, trackTail: tailTracked.has(query), clearedResync: false };
    merged = bridged.data;
    meta = bridged.meta;
    remainingSteps = MAX_BOUNDARY_PAGES - bridged.stepsUsed;
  }
  return resolvePlannedBoundary({ query, merged, meta, headLength: head.items.length, remainingSteps, fetchCursor, superseded, retain, rowKey });
}

/** Reads the first page and joins or authoritatively revalidates it; false when superseded. */
async function executeHeadRead<P extends ListPage, S>(deps: {
  qc: QueryClient;
  hash: string;
  signal: AbortSignal;
  query: CachedPagedQuery<P>;
  find: () => CachedPagedQuery<P> | undefined;
  latest: React.RefObject<PagedCallbacks<P, S>>;
  mode: RefreshMode;
}): Promise<boolean> {
  const { qc, hash, signal, query, find, latest, mode } = deps;
  const baseline = {
    at: query.state.dataUpdatedAt,
    updateCount: query.state.dataUpdateCount,
    errorCount: query.state.errorUpdateCount,
  };
  const superseded = () => isSuperseded(signal, find(), query, baseline);
  const snap = latest.current.snapshot ? latest.current.snapshot() : (undefined as S);
  try {
    const head = await latest.current.fetchPage(undefined, signal, snap);
    if (superseded() || !query.state.data) return false;
    const retain = latest.current.keep?.(snap);
    const resolved = await resolveBoundedRefresh({
      query,
      oldData: query.state.data,
      head,
      mode,
      fetchCursor: (cursor) => latest.current.fetchPage(cursor, signal, snap),
      superseded,
      retain,
      rowKey: latest.current.rowKey,
    });
    if (!resolved || superseded()) return false;
    if (resolved.clearedResync) pendingResync.delete(query);
    commitHeadData(qc, query, resolved.data, resolved.meta, latest.current.keep !== undefined, resolved.trackTail, () =>
      notifyObserversFailed(qc, hash, null),
    );
    return true;
  } catch (e) {
    if (!superseded()) {
      notifyObserversFailed(qc, hash, { hash, query, updateCount: baseline.updateCount, errorCount: baseline.errorCount, error: toError(e) });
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
  // Clear the head-read error and lift any satisfied replacement fence on cache success too.
  return qc.getQueryCache().subscribe((event) => {
    if (event.type !== "updated" || event.action.type !== "success" || event.query.queryHash !== hash) return;
    isReplacementPending(event.query);
    pendingResync.delete(event.query);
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
  readHead: (query: CachedPagedQuery<P>, mode?: RefreshMode) => Promise<boolean>;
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
  const mode: RefreshMode = pendingResync.has(query) ? "resync" : "head";
  void deps.readHead(query, mode).then((joined) => {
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
  onlyIfStale: boolean,
  readHead: (query: CachedPagedQuery<P>, mode?: RefreshMode) => Promise<boolean>,
): Promise<void> {
  if (reading || !query || !usesHeadRefresh(query, bounded)) return;
  if (query.state.fetchStatus !== "idle" || (onlyIfStale && !query.isStale())) return;
  await readHead(query, pendingResync.has(query) ? "resync" : "head");
}

async function runRetryHead<P extends ListPage>(
  query: CachedPagedQuery<P> | undefined,
  bounded: boolean,
  reading: boolean,
  readHead: (query: CachedPagedQuery<P>, mode?: RefreshMode) => Promise<boolean>,
): Promise<boolean> {
  if (!query || !usesHeadRefresh(query, bounded)) return false;
  if (reading || query.state.fetchStatus !== "idle") return true;
  await readHead(query, pendingResync.has(query) ? "resync" : "head");
  return true;
}

function resyncAfterCancel<P extends ListPage>(args: {
  qc: QueryClient;
  hash: string;
  query: CachedPagedQuery<P>;
  mountSignal: AbortSignal;
  isCurrent: () => boolean;
  find: () => CachedPagedQuery<P> | undefined;
  readHead: (query: CachedPagedQuery<P>, mode?: RefreshMode) => Promise<boolean>;
}): void {
  const { qc, hash, query, mountSignal, isCurrent, find, readHead } = args;
  if (query.state.fetchStatus === "idle") {
    void readHead(query, "resync");
    return;
  }
  void qc.cancelQueries({ queryKey: query.queryKey, exact: true }, { silent: true }).then(() => {
    if (!isCurrent()) return;
    if (mountSignal.aborted) {
      const sibling = pagedObservers.get(qc)?.get(hash)?.values().next().value;
      sibling?.onResync(false);
      return;
    }
    const current = find();
    if (current && current.state.fetchStatus === "idle") void readHead(current, "resync");
  });
}

function clearActiveQueryRead(query: object, token: number): void {
  if (activeQueryReads.get(query)?.token === token) activeQueryReads.delete(query);
}

function createReadRunner<P extends ListPage, S>(deps: {
  qc: QueryClient;
  hash: string;
  mountSignal: AbortSignal;
  find: () => CachedPagedQuery<P> | undefined;
  latest: React.RefObject<PagedCallbacks<P, S>>;
}) {
  const { qc, hash, mountSignal, find, latest } = deps;
  const isReading = () => {
    const q = find();
    return q !== undefined && activeQueryReads.has(q);
  };
  const readHead = async (query: CachedPagedQuery<P>, mode: RefreshMode = "head"): Promise<boolean> => {
    const readCtrl = new AbortController();
    const token = ++globalReadToken;
    activeQueryReads.set(query, { ctrl: readCtrl, token });
    try {
      return await executeHeadRead({ qc, hash, signal: readCtrl.signal, query, find, latest, mode });
    } finally {
      clearActiveQueryRead(query, token);
    }
  };
  const resyncHead = (query: CachedPagedQuery<P>) => {
    abortQueryRead(query);
    const token = globalReadToken;
    resyncAfterCancel({ qc, hash, query, mountSignal, isCurrent: () => globalReadToken === token, find, readHead });
  };
  return { isReading, readHead, resyncHead };
}

function handleObserverResync<P extends ListPage>(args: {
  qc: QueryClient;
  query: CachedPagedQuery<P> | undefined;
  bounded: boolean;
  resyncHead: (query: CachedPagedQuery<P>) => void;
}): boolean {
  const { qc, query, bounded, resyncHead } = args;
  abortQueryRead(query);
  if (!query || !bounded || !usesHeadRefresh(query, true)) return false;
  pendingResync.add(query);
  // Keep cache marked stale while the authoritative resync is in flight so an unmount/remount
  // during disconnect recovery never treats missed updates as fresh.
  void qc.invalidateQueries({ queryKey: query.queryKey, exact: true, refetchType: "none" });
  resyncHead(query);
  return true;
}

function triggerMountRefresh<P extends ListPage>(
  initialQuery: CachedPagedQuery<P> | undefined,
  signal: AbortSignal,
  refresh: (onlyIfStale: boolean) => Promise<void>,
): void {
  if (initialQuery && pendingResync.has(initialQuery) && initialQuery.state.fetchStatus !== "idle") {
    const afterFetch = () => {
      if (!signal.aborted) void refresh(true);
    };
    void initialQuery.promise?.then(afterFetch, afterFetch);
    return;
  }
  void refresh(true);
}

function subscribeRefreshTriggers(interval: number | undefined, refresh: (onlyIfStale: boolean) => Promise<void>): () => void {
  const poll =
    interval === undefined
      ? undefined
      : setInterval(() => {
          if (focusManager.isFocused()) void refresh(false);
        }, interval);
  const unsubscribeFocus = focusManager.subscribe((focused) => {
    if (focused) void refresh(true);
  });
  const unsubscribeOnline = onlineManager.subscribe((online) => {
    if (online) void refresh(true);
  });
  return () => {
    clearInterval(poll);
    unsubscribeFocus();
    unsubscribeOnline();
  };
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
  const runner = createReadRunner({ qc, hash, mountSignal: ctrl.signal, find, latest });
  const refresh = (onlyIfStale: boolean) => runHeadRefresh(find(), isBounded(), runner.isReading(), onlyIfStale, runner.readHead);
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
  const unregisterObserver = registerInMap(pagedObservers, qc, hash, {
    setFailed,
    onResync: () => handleObserverResync({ qc, query: find(), bounded: isBounded(), resyncHead: runner.resyncHead }),
  });
  // Handle mount-on-stale and browser online reconnect via our depth-preserving path (since
  // TanStack's built-in refetchOnMount / refetchOnReconnect are disabled while usesHeadRefresh holds).
  triggerMountRefresh(find(), ctrl.signal, refresh);
  const unsubscribeTriggers = subscribeRefreshTriggers(interval, refresh);
  const unsubscribeCache = subscribeCacheSuccess(qc, hash, setFailed);
  return () => {
    ctrl.abort();
    retryHeadRef.current = null;
    stopEvents();
    unregisterObserver();
    if (!pagedObservers.get(qc)?.get(hash)?.size) abortQueryRead(find());
    unsubscribeTriggers();
    unsubscribeCache();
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
  const hash = hashKey(queryKey);
  const q = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) => fetchPage(pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p, _pages, _param, params) =>
      !isReplacementPending(qc.getQueryCache().get(hash)) && p.next_cursor != null && !params.includes(p.next_cursor)
        ? p.next_cursor
        : undefined,
    ...pagedRefresh(interval, bounded),
  });
  const latest = React.useRef<PagedCallbacks<P, S>>({ fetchPage, rowKey, snapshot, keep });
  React.useEffect(() => {
    latest.current = { fetchPage, rowKey, snapshot, keep };
  });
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
