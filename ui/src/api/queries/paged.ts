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
import {
  assertDistinctOlderPage,
  assertDistinctPaginationPage,
  DUPLICATE_CURSOR_ERROR,
  hasPreservedHeadMeta,
  forgetHeadMeta,
  rememberHeadMeta,
  resolveBoundedRefresh,
  type HeadMeta,
  type ListData,
  type ListPage,
  type RefreshMode,
} from "./paged-merge";

export { prunePages, withHead, type ListPage } from "./paged-merge";

/** A list read a page at a time with "Load more" (api.md §7 paging). */
type Paged = { state: { data?: unknown } };

interface RefetchCycle {
  signal: AbortSignal;
  seenCursors: Set<string>;
  seenRowKeys: Set<string>;
  replacementGen: number;
  resyncGen: number;
}

interface AuthoritativeCommit {
  cycle: RefetchCycle;
  beforeUpdateCount: number;
  replacementGen: number;
  resyncGen: number;
}

interface ActiveQueryRead {
  ctrl: AbortController;
  token: number;
}

/**
 * Per-`Query` lifecycle state for bounded/unbounded paged lists:
 * - `bounded`: whether a `keep`-enabled observer owns this query (preserved across unmount for inactive resyncs).
 * - `tailTracked`: query entered terminal-tail boundary tracking (survives `pages[0]` replacement).
 * - `replacementGen` / `replacementClearedGen`: dataset-replacement fence lifted only by authoritative page-0 success.
 * - `resyncGen` / `resyncClearedGen`: pending ordinary resync cleared only by authoritative resync or page-0 refetch.
 * - `readGen` / `activeRead`: per-query custom read & post-cancel generation guard shared across sibling observers.
 * - `inFlightRefetch` / `authoritativeCommit`: distinguishes authoritative page-0 refetches from pagination/no-op commits.
 */
interface PagedQueryState {
  bounded: boolean;
  tailTracked: boolean;
  replacementGen: number;
  replacementClearedGen: number;
  resyncGen: number;
  resyncClearedGen: number;
  readGen: number;
  activeRead?: ActiveQueryRead;
  inFlightRefetch?: RefetchCycle;
  authoritativeCommit?: AuthoritativeCommit;
}

const queryStates = new WeakMap<object, PagedQueryState>();
const syncedClients = new WeakSet<QueryClient>();

function getQueryState(query: object): PagedQueryState {
  let state = queryStates.get(query);
  if (!state) {
    state = {
      bounded: false,
      tailTracked: false,
      replacementGen: 0,
      replacementClearedGen: 0,
      resyncGen: 0,
      resyncClearedGen: 0,
      readGen: 0,
    };
    queryStates.set(query, state);
  }
  return state;
}

type TrackedQueryState = { state: { dataUpdateCount: number; fetchStatus?: string; status?: string } };

function flushAuthoritativeCommit(q: TrackedQueryState | undefined): PagedQueryState | undefined {
  if (!q) return undefined;
  const state = queryStates.get(q);
  const commit = state?.authoritativeCommit;
  if (
    commit &&
    q.state.status === "success" &&
    q.state.fetchStatus === "idle" &&
    q.state.dataUpdateCount > commit.beforeUpdateCount
  ) {
    state.authoritativeCommit = undefined;
    if (state.inFlightRefetch === commit.cycle) state.inFlightRefetch = undefined;
    state.replacementClearedGen = Math.max(state.replacementClearedGen, commit.replacementGen);
    state.resyncClearedGen = Math.max(state.resyncClearedGen, commit.resyncGen);
  }
  return state;
}

function isReplacementPending(q: TrackedQueryState | undefined): boolean {
  const state = flushAuthoritativeCommit(q);
  return state !== undefined && state.replacementClearedGen < state.replacementGen;
}

function isResyncPending(q: TrackedQueryState | undefined): boolean {
  const state = flushAuthoritativeCommit(q);
  return state !== undefined && state.resyncClearedGen < state.resyncGen;
}

function abortQueryRead(query: object | undefined): number {
  const state = query ? queryStates.get(query) : undefined;
  if (!state) return 0;
  state.readGen++;
  const active = state.activeRead;
  if (active) {
    state.activeRead = undefined;
    active.ctrl.abort();
  }
  return state.readGen;
}

/** How many pages a paged list's query has loaded. */
export const pagesLoaded = (q: Paged) => (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.length ?? 0;

function usesHeadRefresh(q: Paged, keepMerged: boolean): boolean {
  if (isReplacementPending(q as { state: { dataUpdateCount: number; fetchStatus?: string } })) return false;
  const pages = (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages;
  if (!pages || pages.length === 0) return false;
  if (pages.length > 1) return true;
  return keepMerged && hasPreservedHeadMeta(pages[0]);
}

/**
 * TanStack's own refresh of a paged list: a refetch reads every loaded page again, one request
 * each, so its focus and polling refreshes run only while one unmerged page is loaded (or while a
 * replacement fence is active). For bounded (`keepMerged`) lists, mount and reconnect are also
 * routed through `usePagedList` so collapsed merged depth is preserved; unbounded mutable lists
 * (such as temporary allows) keep TanStack's authoritative mount/reconnect refetch so deleted
 * older rows drop on remount.
 */
export function pagedRefresh(interval?: number, keepMerged = false) {
  return {
    refetchOnWindowFocus: (q: Paged) => !usesHeadRefresh(q, keepMerged),
    ...(keepMerged
      ? {
          refetchOnReconnect: (q: Paged) => !usesHeadRefresh(q, true),
          refetchOnMount: (q: Paged) => !usesHeadRefresh(q, true),
        }
      : {}),
    refetchInterval: (q: Paged) => (interval !== undefined && !usesHeadRefresh(q, keepMerged) ? interval : false),
  };
}

/** The shortest time between two reads of a mounted paged list that its events cause (`refreshPagedLists`). */
export const PAGED_EVENT_GAP_MS = 2_000;

interface FailedHeadRead {
  hash: string;
  query: object;
  updateCount: number;
  errorCount: number;
  error: Error;
}

interface PagedObserverEntry {
  onEvent: () => void;
  onResync: (replaced: boolean) => boolean;
  setFailed: React.Dispatch<React.SetStateAction<FailedHeadRead | null>>;
}

/** Mounted `usePagedList` observers per client and query hash (events, resync, error sink). */
const pagedObservers = new WeakMap<QueryClient, Map<string, Set<PagedObserverEntry>>>();

function registerObserver(qc: QueryClient, hash: string, entry: PagedObserverEntry): () => void {
  let byHash = pagedObservers.get(qc);
  if (!byHash) {
    byHash = new Map<string, Set<PagedObserverEntry>>();
    pagedObservers.set(qc, byHash);
  }
  let entries = byHash.get(hash);
  if (!entries) {
    entries = new Set<PagedObserverEntry>();
    byHash.set(hash, entries);
  }
  entries.add(entry);
  const own = entries;
  return () => {
    own.delete(entry);
    if (own.size === 0 && byHash.get(hash) === own) byHash.delete(hash);
  };
}

// A callback can synchronously change subscriptions. Deliver each notification to the
// observers registered when that dispatch started.
function observerSnapshot<T>(observers: Iterable<T>): T[] {
  return Array.from(observers);
}

function notifyObserversFailed(qc: QueryClient, hash: string, failed: FailedHeadRead | null): void {
  const entries = pagedObservers.get(qc)?.get(hash);
  if (!entries) return;
  for (const entry of observerSnapshot(entries)) entry.setFailed(failed);
}

function clearObserversFailedBefore(qc: QueryClient, hash: string, query: object, completed: number): void {
  const entries = pagedObservers.get(qc)?.get(hash);
  if (!entries) return;
  for (const entry of observerSnapshot(entries)) {
    entry.setFailed((previous) => (previous?.query === query && previous.updateCount < completed ? null : previous));
  }
}

function handleCacheUpdate(
  qc: QueryClient,
  query: { queryHash: string; queryKey: readonly unknown[]; state: { dataUpdateCount: number; fetchStatus?: string; status?: string } },
  action: { type: string; manual?: boolean },
): void {
  const state = queryStates.get(query);
  if (action.type === "error") {
    if (state) {
      state.inFlightRefetch = undefined;
      state.authoritativeCommit = undefined;
    }
    return;
  }
  if (action.type !== "success") return;
  if (action.manual) {
    // Manual setQueryData writes must not clear active TanStack refetch bookkeeping; shift any
    // armed beforeUpdateCount so a subsequent failure cannot falsely satisfy it.
    if (state?.authoritativeCommit) {
      state.authoritativeCommit.beforeUpdateCount = query.state.dataUpdateCount;
    }
  } else {
    flushAuthoritativeCommit(query);
    if (state) {
      state.inFlightRefetch = undefined;
      state.authoritativeCommit = undefined;
    }
  }
  if (isReplacementPending(query) || isResyncPending(query)) {
    void qc.invalidateQueries({ queryKey: query.queryKey, exact: true, refetchType: "none" });
  }
  clearObserversFailedBefore(qc, query.queryHash, query, query.state.dataUpdateCount);
}

function ensureClientCacheSync(qc: QueryClient): void {
  if (syncedClients.has(qc)) return;
  syncedClients.add(qc);
  qc.getQueryCache().subscribe((event) => {
    if (event.type === "updated") {
      // Cancellation restores the last manual write, including its pre-replacement freshness.
      if (event.action.type === "setState" && event.action.state.fetchStatus === "idle") {
        const state = queryStates.get(event.query);
        if (state && state.replacementGen > state.replacementClearedGen) event.query.invalidate();
      }
      const action = event.action as { type: string; manual?: boolean };
      handleCacheUpdate(qc, event.query, action);
    }
  });
}

function fenceReplacementCache(qc: QueryClient): void {
  for (const query of qc.getQueryCache().getAll()) {
    const existing = queryStates.get(query);
    const first = (query.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.[0];
    const hadMeta = forgetHeadMeta(first);
    // Only fence genuine `usePagedList` queries (active or inactive); non-paged queries and direct
    // `useInfiniteQuery` callers have no replacement-commit hook and must not be pinned stale.
    if (!existing && !hadMeta) continue;
    abortQueryRead(query);
    const state = existing ?? getQueryState(query);
    state.tailTracked = false;
    state.resyncClearedGen = state.resyncGen;
    state.inFlightRefetch = undefined;
    state.authoritativeCommit = undefined;
    if (query.state.data !== undefined) state.replacementGen++;
  }
}

function markInactiveBoundedResync(qc: QueryClient, handled: ReadonlySet<string>): void {
  for (const query of qc.getQueryCache().getAll()) {
    if (handled.has(query.queryHash) || query.getObserversCount() > 0 || isReplacementPending(query)) continue;
    const pages = (query.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages;
    if (!pages) continue;
    const isBoundedCached = queryStates.get(query)?.bounded === true || hasPreservedHeadMeta(pages[0]);
    if (isBoundedCached && (pages.length > 1 || hasPreservedHeadMeta(pages[0]))) {
      getQueryState(query).resyncGen++;
    }
  }
}

function clearMountedErrors(qc: QueryClient): void {
  const byHash = pagedObservers.get(qc);
  if (!byHash) return;
  for (const entries of observerSnapshot(byHash.values())) {
    for (const entry of observerSnapshot(entries)) entry.setFailed(null);
  }
}

function resyncObserverGroup(entries: ReadonlySet<PagedObserverEntry>): boolean {
  for (const entry of observerSnapshot(entries)) {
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
  ensureClientCacheSync(qc);
  const handled = new Set<string>();
  if (replaced) {
    fenceReplacementCache(qc);
    clearMountedErrors(qc);
    return handled;
  }
  const byHash = pagedObservers.get(qc);
  if (byHash) {
    for (const [hash, entries] of observerSnapshot(byHash)) {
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
  const mounted = pagedObservers.get(qc);
  for (const query of qc.getQueryCache().findAll(filters)) {
    const entries = mounted?.get(query.queryHash);
    if (entries && entries.size > 0) for (const entry of observerSnapshot(entries)) entry.onEvent();
    else void qc.invalidateQueries({ queryKey: query.queryKey, exact: true });
  }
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
    if (meta && bounded) rememberHeadMeta(committed, meta);
    else forgetHeadMeta(committed);
  }
  if (bounded) {
    const state = getQueryState(query);
    state.bounded = true;
    if (trackTail) state.tailTracked = true;
  }
  clearError();
}

/** Reads the first page and joins or authoritatively revalidates it; false when superseded. */
async function executeHeadRead<P extends ListPage, S>(deps: {
  qc: QueryClient;
  hash: string;
  signal: AbortSignal;
  query: CachedPagedQuery<P>;
  find: () => CachedPagedQuery<P> | undefined;
  callbacks: PagedCallbacks<P, S>;
  mode: RefreshMode;
}): Promise<boolean> {
  const { qc, hash, signal, query, find, callbacks, mode } = deps;
  const startedResyncGen = getQueryState(query).resyncGen;
  const baseline = {
    at: query.state.dataUpdatedAt,
    updateCount: query.state.dataUpdateCount,
    errorCount: query.state.errorUpdateCount,
  };
  const superseded = () => isSuperseded(signal, find(), query, baseline);
  const snap = callbacks.snapshot ? callbacks.snapshot() : (undefined as S);
  try {
    const head = await callbacks.fetchPage(undefined, signal, snap);
    if (superseded() || !query.state.data) return false;
    const retain = callbacks.keep?.(snap);
    const resolved = await resolveBoundedRefresh({
      oldData: query.state.data,
      head,
      mode,
      tailTracked: queryStates.get(query)?.tailTracked === true,
      fetchCursor: (cursor) => callbacks.fetchPage(cursor, signal, snap),
      superseded,
      retain,
      rowKey: callbacks.rowKey,
    });
    if (!resolved || superseded()) return false;
    if (resolved.clearedResync) {
      const state = getQueryState(query);
      state.resyncClearedGen = Math.max(state.resyncClearedGen, startedResyncGen);
    }
    commitHeadData(qc, query, resolved.data, resolved.meta, callbacks.keep !== undefined, resolved.trackTail, () =>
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

function clearRefetchCycle(state: PagedQueryState, cycle: RefetchCycle): void {
  if (state.inFlightRefetch === cycle) state.inFlightRefetch = undefined;
  if (state.authoritativeCommit?.cycle === cycle) state.authoritativeCommit = undefined;
}

async function fetchAuthoritativeHeadPage<P extends ListPage>(args: {
  query: CachedPagedQuery<P> | undefined;
  state: PagedQueryState | undefined;
  signal: AbortSignal;
  fetchPage: (cursor: string | undefined, signal: AbortSignal) => Promise<P>;
  rowKey: (row: P["items"][number]) => string;
}): Promise<P> {
  const { query, state, signal, fetchPage, rowKey } = args;
  const cycle: RefetchCycle | undefined = state
    ? { signal, seenCursors: new Set(), seenRowKeys: new Set(), replacementGen: state.replacementGen, resyncGen: state.resyncGen }
    : undefined;
  if (state && cycle) {
    state.inFlightRefetch = cycle;
    state.authoritativeCommit = undefined;
    signal.addEventListener("abort", () => clearRefetchCycle(state, cycle), { once: true });
  }
  const head = await fetchPage(undefined, signal);
  if (signal.aborted) return head;
  if (state && query && cycle && state.inFlightRefetch === cycle) {
    for (const item of head.items) cycle.seenRowKeys.add(rowKey(item));
    state.authoritativeCommit = {
      cycle,
      beforeUpdateCount: query.state.dataUpdateCount,
      replacementGen: cycle.replacementGen,
      resyncGen: cycle.resyncGen,
    };
  }
  return head;
}

async function fetchRefetchOlderPage<P extends ListPage>(
  cycle: RefetchCycle,
  pageParam: string,
  signal: AbortSignal,
  fetchPage: (cursor: string | undefined, signal: AbortSignal) => Promise<P>,
  rowKey: (row: P["items"][number]) => string,
): Promise<P> {
  if (cycle.seenCursors.has(pageParam)) throw new Error(DUPLICATE_CURSOR_ERROR);
  const page = await fetchPage(pageParam, signal);
  if (signal.aborted) return page;
  assertDistinctOlderPage(page, pageParam, cycle.seenCursors, cycle.seenRowKeys, rowKey);
  cycle.seenCursors.add(pageParam);
  for (const item of page.items) cycle.seenRowKeys.add(rowKey(item));
  return page;
}

function makePagedQueryFn<P extends ListPage>(args: {
  qc: QueryClient;
  hash: string;
  bounded: boolean;
  fetchPage: (cursor: string | undefined, signal: AbortSignal) => Promise<P>;
  rowKey: (row: P["items"][number]) => string;
}) {
  return ({ pageParam, signal }: { pageParam: string | undefined; signal: AbortSignal }) =>
    runInfiniteQueryFn({ ...args, pageParam, signal });
}

async function runInfiniteQueryFn<P extends ListPage>(args: {
  qc: QueryClient;
  hash: string;
  bounded: boolean;
  pageParam: string | undefined;
  signal: AbortSignal;
  fetchPage: (cursor: string | undefined, signal: AbortSignal) => Promise<P>;
  rowKey: (row: P["items"][number]) => string;
}): Promise<P> {
  const { qc, hash, bounded, pageParam, signal, fetchPage, rowKey } = args;
  ensureClientCacheSync(qc);
  const query = qc.getQueryCache().get<P, Error, ListData<P>>(hash);
  const state = query ? getQueryState(query) : undefined;
  if (state && bounded) state.bounded = true;
  if (pageParam === undefined) return fetchAuthoritativeHeadPage({ query, state, signal, fetchPage, rowKey });
  if (state?.inFlightRefetch?.signal === signal) {
    return fetchRefetchOlderPage(state.inFlightRefetch, pageParam, signal, fetchPage, rowKey);
  }
  const page = await fetchPage(pageParam, signal);
  if (signal.aborted) return page;
  assertDistinctPaginationPage(page, pageParam, query?.state.data, rowKey);
  return page;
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
  const mode: RefreshMode = isResyncPending(query) ? "resync" : "head";
  void deps.readHead(query, mode).then((joined) => {
    if (!joined && !deps.signal.aborted && !hasTimer()) schedule(PAGED_EVENT_GAP_MS);
  });
}

function createPagedEventHandler<P extends ListPage>(deps: PagedEventDeps<P>): { onEvent: () => void; stop: () => void } {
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
  const onEvent = () => {
    // A read already due covers this event too.
    if (timer !== undefined) return;
    const wait = last + PAGED_EVENT_GAP_MS - Date.now();
    if (wait > 0) later(wait);
    else eventRead();
  };
  return { onEvent, stop: () => clearTimeout(timer) };
}

async function runHeadRefresh<P extends ListPage>(
  query: CachedPagedQuery<P> | undefined,
  bounded: boolean,
  reading: boolean,
  onlyIfStale: boolean,
  readHead: (query: CachedPagedQuery<P>, mode?: RefreshMode) => Promise<boolean>,
): Promise<void> {
  if (reading || !query || !usesHeadRefresh(query, bounded)) return;
  const needsResync = isResyncPending(query);
  if (query.state.fetchStatus !== "idle" || (onlyIfStale && !query.isStale() && !needsResync)) return;
  await readHead(query, needsResync ? "resync" : "head");
}

async function runRetryHead<P extends ListPage>(
  query: CachedPagedQuery<P> | undefined,
  bounded: boolean,
  reading: boolean,
  readHead: (query: CachedPagedQuery<P>, mode?: RefreshMode) => Promise<boolean>,
): Promise<boolean> {
  if (!query || !usesHeadRefresh(query, bounded)) return false;
  if (reading || query.state.fetchStatus !== "idle") return true;
  await readHead(query, isResyncPending(query) ? "resync" : "head");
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
    // Re-mark stale after cancel({ revert: true }) restores pre-fetch isInvalidated: false.
    if (isResyncPending(query)) {
      void qc.invalidateQueries({ queryKey: query.queryKey, exact: true, refetchType: "none" });
    }
    if (!isCurrent()) return;
    if (mountSignal.aborted) {
      const sibling = pagedObservers.get(qc)?.get(hash)?.values().next().value;
      sibling?.onResync(false);
      return;
    }
    const current = find();
    if (current?.state.fetchStatus === "idle") void readHead(current, "resync");
  });
}

function clearActiveQueryRead(query: object, token: number): void {
  const state = queryStates.get(query);
  if (state?.activeRead?.token === token) state.activeRead = undefined;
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
    return q !== undefined && queryStates.get(q)?.activeRead !== undefined;
  };
  const readHead = async (query: CachedPagedQuery<P>, mode: RefreshMode = "head"): Promise<boolean> => {
    if (mountSignal.aborted) return false;
    // Freeze observer callbacks on start so re-keying the initiating observer cannot redirect shared reads.
    const callbacks = latest.current;
    const state = getQueryState(query);
    const readCtrl = new AbortController();
    const token = ++state.readGen;
    state.activeRead = { ctrl: readCtrl, token };
    try {
      return await executeHeadRead({ qc, hash, signal: readCtrl.signal, query, find, callbacks, mode });
    } finally {
      clearActiveQueryRead(query, token);
    }
  };
  const resyncHead = (query: CachedPagedQuery<P>) => {
    const state = getQueryState(query);
    const token = abortQueryRead(query);
    resyncAfterCancel({
      qc,
      hash,
      query,
      mountSignal,
      isCurrent: () => state.readGen === token,
      find,
      readHead,
    });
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
  const state = getQueryState(query);
  state.bounded = true;
  state.resyncGen++;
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
  if (initialQuery && isResyncPending(initialQuery) && initialQuery.state.fetchStatus !== "idle") {
    const afterFetch = () => {
      if (!signal.aborted) void refresh(true);
    };
    void initialQuery.promise?.then(afterFetch, afterFetch);
    return;
  }
  void refresh(true);
}

function subscribeRefreshTriggers(
  interval: number | undefined,
  isBounded: () => boolean,
  refresh: (onlyIfStale: boolean) => Promise<void>,
): () => void {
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
    if (online && isBounded()) void refresh(true);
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
  ensureClientCacheSync(qc);
  const ctrl = new AbortController();
  const find = () => qc.getQueryCache().get<P, Error, ListData<P>>(hash);
  const isBounded = () => latest.current.keep !== undefined;
  const initialQuery = find();
  if (initialQuery) {
    const state = getQueryState(initialQuery);
    if (isBounded()) state.bounded = true;
  }
  const runner = createReadRunner({ qc, hash, mountSignal: ctrl.signal, find, latest });
  const refresh = (onlyIfStale: boolean) => runHeadRefresh(find(), isBounded(), runner.isReading(), onlyIfStale, runner.readHead);
  retryHeadRef.current = () => runRetryHead(find(), isBounded(), runner.isReading(), runner.readHead);
  const events = createPagedEventHandler({
    qc,
    hash,
    signal: ctrl.signal,
    find,
    isReading: runner.isReading,
    isBounded,
    readHead: runner.readHead,
  });
  const unregisterObserver = registerObserver(qc, hash, {
    onEvent: events.onEvent,
    setFailed,
    onResync: () => handleObserverResync({ qc, query: find(), bounded: isBounded(), resyncHead: runner.resyncHead }),
  });
  // Handle mount-on-stale and browser online reconnect via our depth-preserving path for bounded
  // lists (unbounded mutable lists use TanStack's authoritative mount/reconnect refetch).
  if (isBounded()) triggerMountRefresh(initialQuery, ctrl.signal, refresh);
  const unsubscribeTriggers = subscribeRefreshTriggers(interval, isBounded, refresh);
  return () => {
    ctrl.abort();
    retryHeadRef.current = null;
    events.stop();
    unregisterObserver();
    if (!pagedObservers.get(qc)?.get(hash)?.size) abortQueryRead(find());
    unsubscribeTriggers();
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
  const queryFn = makePagedQueryFn({ qc, hash, bounded, fetchPage, rowKey });
  const q = useInfiniteQuery({
    queryKey,
    queryFn,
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
