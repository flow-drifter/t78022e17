// Lists read a page at a time with "Load more": how they refresh without re-reading every page.
import * as React from "react";
import {
  focusManager,
  hashKey,
  InfiniteQueryObserver,
  onlineManager,
  useInfiniteQuery,
  useQueryClient,
  type InfiniteData,
  type InfiniteQueryObserverOptions,
  type QueryClient,
  type QueryFilters,
} from "@tanstack/react-query";
import {
  assertDistinctOlderPage,
  collectUniqueRowKeys,
  commitHeadMeta,
  DUPLICATE_CURSOR_ERROR,
  forgetHeadMeta,
  rememberHeadMeta,
  resolveBoundedRefresh,
  sharePagedData,
  type HeadMeta,
  type ListData,
  type ListPage,
  type RefreshMode,
  type ResolvedRefresh,
} from "./paged-merge";
import {
  abortQueryRead,
  clearActiveQueryRead,
  clearContinueTimer,
  clearMountedErrors,
  clearQueryTransientCaches,
  clearRefetchCycle,
  consumeSupersededRetryBudget,
  continueQueryResync,
  ensureClientCacheSync,
  fenceReplacementCache,
  getQueryFailedHead,
  getQueryState,
  hasPendingGap,
  isReplacementPending,
  isResyncPending,
  markActiveUnhandledResync,
  markInactiveBoundedResync,
  notifyObserversResyncing,
  observerSnapshot,
  pagedObservers,
  queryStates,
  registerObserver,
  resyncObserverGroup,
  setOlderUnchecked,
  setQueryFailedHead,
  syncPaginationSeen,
  usesHeadRefresh,
  type CachedPagedQuery,
  type Paged,
  type PagedQueryState,
  type RefetchCycle,
} from "./paged-state";

export {
  collectRetainedRows,
  isKeepAll,
  KEEP_ALL_ROWS,
  prunePages,
  retainFromCutoff,
  withHead,
  type ListPage,
} from "./paged-merge";

/** How many pages a paged list's query has loaded. */
export const pagesLoaded = (q: Paged) => (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.length ?? 0;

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

/** Yield/backpressure pause between bounded multi-pass reconnect continuation batches. */
export const RESYNC_CONTINUE_GAP_MS = 150;

/**
 * Coordinates reconnect / `lagged` / core dataset replacement for mounted bounded paged lists.
 * - On `replaced = true`, discards cached rows and fences queries against head-merge until the
 *   first successful authoritative TanStack page-0 refetch, clears bounded metadata and
 *   terminal-tail tracking, aborts in-flight custom reads, and returns an empty set so
 *   `invalidateAll` performs a clean reset.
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
  markActiveUnhandledResync(qc, handled);
  markInactiveBoundedResync(qc, handled);
  return handled;
}

/**
 * "Re-check loaded pages": reads a mounted bounded list's loaded range again through the reconnect
 * path (`resyncPagedLists`), keeping its depth. Its sweep reads every loaded page, so its later
 * passes do not mark the pages earlier ones read (`olderUnchecked`).
 */
function recheckLoadedPages(qc: QueryClient, hash: string): void {
  const entries = pagedObservers.get(qc)?.get(hash);
  const query = qc.getQueryCache().get(hash);
  if (!entries || !query || !resyncObserverGroup(entries)) return;
  const state = getQueryState(query);
  state.recheckGen = state.resyncGen;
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

type HeadReadOutcome = "committed" | "error" | "superseded";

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
  const existingState = queryStates.get(query);
  if (existingState) existingState.seenIndex = undefined;
  if (bounded) {
    const state = existingState ?? getQueryState(query);
    state.bounded = true;
    state.pendingGap = meta?.pending?.authoritative === true;
    if (trackTail) state.tailTracked = true;
    if (meta && result.pages[0]) rememberHeadMeta(result.pages[0], meta);
  }
  qc.setQueryData<ListData<P>>(query.queryKey, result);
  // Attach metadata only for bounded (`keep`) lists and onto the post-structural-sharing
  // page 0 reference actually stored in the cache.
  const committedPages = query.state.data?.pages;
  const committed = committedPages?.[0];
  if (committed) {
    if (meta && bounded) commitHeadMeta(committedPages, meta);
    else forgetHeadMeta(committed);
  }
  notifyObserversResyncing(qc, query.queryHash, hasPendingGap(query));
  clearError();
}

/**
 * Whether older loaded pages are still kept without having been read again (`olderUnchecked`) once
 * a read commits: a reconnect pass that kept pages an earlier pass read marks them, unless the
 * operator's re-check started that sweep; a reconnect's first pass reads the loaded range again,
 * so it clears the mark, as does a list left with one page. (A first-page-only read on mount or
 * coming back online marks them when it starts: `attachPagedRefresh`.)
 */
function noteUncheckedPages<P extends ListPage>(
  qc: QueryClient,
  hash: string,
  query: CachedPagedQuery<P>,
  mode: RefreshMode,
  resolved: ResolvedRefresh<P>,
  startedResyncGen: number,
): void {
  const state = getQueryState(query);
  let next = state.olderUnchecked;
  if (resolved.data.pages.length <= 1) next = false;
  else if (mode === "resync") next = resolved.reusedScanned && (next || startedResyncGen !== state.recheckGen);
  setOlderUnchecked(qc, hash, query, next);
}

/** Reads the first page and joins or authoritatively revalidates it. */
async function executeHeadRead<P extends ListPage, S>(deps: {
  qc: QueryClient;
  hash: string;
  signal: AbortSignal;
  query: CachedPagedQuery<P>;
  find: () => CachedPagedQuery<P> | undefined;
  callbacks: PagedCallbacks<P, S>;
  mode: RefreshMode;
}): Promise<HeadReadOutcome> {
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
    if (superseded() || !query.state.data) return "superseded";
    const retain = callbacks.keep?.(snap);
    const resolved = await resolveBoundedRefresh({
      oldData: query.state.data,
      head,
      mode,
      tailTracked: queryStates.get(query)?.tailTracked === true,
      resyncGen: mode === "resync" ? startedResyncGen : undefined,
      snap,
      hasSnapshot: callbacks.snapshot !== undefined,
      fetchCursor: (cursor) => callbacks.fetchPage(cursor, signal, snap),
      superseded,
      retain,
      rowKey: callbacks.rowKey,
    });
    if (!resolved || superseded()) return "superseded";
    if (resolved.clearedResync) {
      const state = getQueryState(query);
      state.resyncClearedGen = Math.max(state.resyncClearedGen, startedResyncGen);
      state.pendingGap = false;
      state.lastResyncResumeCount = -1;
    }
    noteUncheckedPages(qc, hash, query, mode, resolved, startedResyncGen);
    commitHeadData(qc, query, resolved.data, resolved.meta, callbacks.keep !== undefined, resolved.trackTail, () =>
      setQueryFailedHead(qc, hash, query, null),
    );
    return "committed";
  } catch (e) {
    if (!superseded()) {
      setQueryFailedHead(qc, hash, query, { updateCount: baseline.updateCount, errorCount: baseline.errorCount, error: toError(e) });
      return "error";
    }
    return "superseded";
  }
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
  const headKeys = collectUniqueRowKeys(head.items, rowKey);
  if (state && query && cycle && state.inFlightRefetch === cycle) {
    cycle.seenRowKeys = new Set(headKeys.keys());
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
  const pageKeys = assertDistinctOlderPage(page, pageParam, cycle.seenCursors, cycle.seenRowKeys, rowKey);
  cycle.seenCursors.add(pageParam);
  for (const key of pageKeys.keys()) cycle.seenRowKeys.add(key);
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
  const seen = syncPaginationSeen(state, query?.state.data, rowKey);
  assertDistinctOlderPage(page, pageParam, seen.cursors, seen.keys, rowKey);
  return page;
}

interface PagedEventDeps<P extends ListPage> {
  qc: QueryClient;
  hash: string;
  signal: AbortSignal;
  find: () => CachedPagedQuery<P> | undefined;
  isReading: () => boolean;
  isBounded: () => boolean;
  readHead: (query: CachedPagedQuery<P>, mode?: RefreshMode) => Promise<HeadReadOutcome>;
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
  void deps.readHead(query, mode).then((outcome) => {
    if (outcome === "superseded" && !deps.signal.aborted && !hasTimer()) schedule(PAGED_EVENT_GAP_MS);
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
  onHeadRead: ((query: CachedPagedQuery<P>) => void) | undefined,
  readHead: (query: CachedPagedQuery<P>, mode?: RefreshMode) => Promise<HeadReadOutcome>,
): Promise<void> {
  if (reading || !query || !usesHeadRefresh(query, bounded)) return;
  const needsResync = isResyncPending(query);
  if (query.state.fetchStatus !== "idle" || (onlyIfStale && !query.isStale() && !needsResync)) return;
  if (!needsResync) onHeadRead?.(query);
  await readHead(query, needsResync ? "resync" : "head");
}

async function runRetryHead<P extends ListPage>(
  query: CachedPagedQuery<P> | undefined,
  bounded: boolean,
  reading: boolean,
  readHead: (query: CachedPagedQuery<P>, mode?: RefreshMode) => Promise<HeadReadOutcome>,
): Promise<boolean> {
  if (!query || !usesHeadRefresh(query, bounded)) return false;
  if (reading || query.state.fetchStatus !== "idle") return true;
  await readHead(query, isResyncPending(query) ? "resync" : "head");
  return true;
}

function canResumeResync<P extends ListPage>(
  qc: QueryClient,
  hash: string,
  query: CachedPagedQuery<P>,
  token: number,
): boolean {
  if (qc.getQueryCache().get(hash) !== query) return false;
  const state = queryStates.get(query);
  if (state?.readGen !== token || state.activeRead !== undefined) return false;
  return isResyncPending(query) && !isReplacementPending(query) && query.state.error === null;
}

function scheduleIdleResync<P extends ListPage>(
  qc: QueryClient,
  hash: string,
  query: CachedPagedQuery<P>,
  token: number,
): void {
  const resume = () => {
    if (!canResumeResync(qc, hash, query, token)) return;
    if (query.state.fetchStatus !== "idle") {
      void query.promise?.then(resume, resume);
      return;
    }
    continueQueryResync(qc, hash);
  };
  if (query.state.fetchStatus === "idle") queueMicrotask(resume);
  else void query.promise?.then(resume, resume);
}

function scheduleResyncContinuation<P extends ListPage>(
  qc: QueryClient,
  hash: string,
  query: CachedPagedQuery<P>,
  token: number,
): void {
  const state = getQueryState(query);
  clearContinueTimer(query);
  state.continueTimer = setTimeout(() => {
    state.continueTimer = undefined;
    if (!canResumeResync(qc, hash, query, token)) return;
    if (query.state.fetchStatus !== "idle") {
      scheduleIdleResync(qc, hash, query, token);
      return;
    }
    continueQueryResync(qc, hash);
  }, RESYNC_CONTINUE_GAP_MS);
}

function resyncAfterCancel<P extends ListPage>(args: {
  qc: QueryClient;
  hash: string;
  query: CachedPagedQuery<P>;
  token: number;
  mountSignal: AbortSignal;
  isCurrent: () => boolean;
  find: () => CachedPagedQuery<P> | undefined;
  readHead: (query: CachedPagedQuery<P>, mode?: RefreshMode) => Promise<HeadReadOutcome>;
}): void {
  const { qc, hash, query, token, mountSignal, isCurrent, find, readHead } = args;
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
      continueQueryResync(qc, hash);
      return;
    }
    const current = find();
    if (!current) return;
    if (current.state.fetchStatus === "idle") void readHead(current, "resync");
    else if (isResyncPending(current) && !isReplacementPending(current)) {
      scheduleIdleResync(qc, hash, current, token);
    }
  });
}

function finishHeadRead<P extends ListPage>(args: {
  qc: QueryClient;
  hash: string;
  query: CachedPagedQuery<P>;
  state: PagedQueryState;
  token: number;
  mode: RefreshMode;
  outcome: HeadReadOutcome;
  aborted: boolean;
}): void {
  const { qc, hash, query, state, token, mode, outcome, aborted } = args;
  clearActiveQueryRead(query, token);
  if (outcome === "committed") {
    state.supersededRetries = 0;
    if (isResyncPending(query) && !isReplacementPending(query)) {
      scheduleResyncContinuation(qc, hash, query, token);
    }
    return;
  }
  const canRetrySuperseded =
    outcome === "superseded" &&
    mode === "resync" &&
    !aborted &&
    canResumeResync(qc, hash, query, token) &&
    consumeSupersededRetryBudget(state);
  if (canRetrySuperseded) {
    scheduleIdleResync(qc, hash, query, token);
  }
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
  const readHead = async (query: CachedPagedQuery<P>, mode: RefreshMode = "head"): Promise<HeadReadOutcome> => {
    if (mountSignal.aborted) return "superseded";
    // Freeze observer callbacks on start so re-keying the initiating observer cannot redirect shared reads.
    const callbacks = latest.current;
    const state = getQueryState(query);
    clearContinueTimer(query);
    const readCtrl = new AbortController();
    const token = ++state.readGen;
    state.activeRead = { ctrl: readCtrl, token };
    let outcome: HeadReadOutcome = "superseded";
    try {
      outcome = await executeHeadRead({ qc, hash, signal: readCtrl.signal, query, find, callbacks, mode });
      return outcome;
    } finally {
      finishHeadRead({ qc, hash, query, state, token, mode, outcome, aborted: readCtrl.signal.aborted });
    }
  };
  const resyncHead = (query: CachedPagedQuery<P>) => {
    const state = getQueryState(query);
    const token = abortQueryRead(query);
    resyncAfterCancel({
      qc,
      hash,
      query,
      token,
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
  state.supersededRetries = 0;
  state.lastResyncResumeCount = query.state.dataUpdateCount;
  // Keep cache marked stale while the authoritative resync is in flight so an unmount/remount
  // during disconnect recovery never treats missed updates as fresh.
  void qc.invalidateQueries({ queryKey: query.queryKey, exact: true, refetchType: "none" });
  resyncHead(query);
  return true;
}

function handleContinueResync<P extends ListPage>(args: {
  query: CachedPagedQuery<P> | undefined;
  bounded: boolean;
  reading: boolean;
  readHead: (query: CachedPagedQuery<P>, mode?: RefreshMode) => Promise<HeadReadOutcome>;
}): boolean {
  const { query, bounded, reading, readHead } = args;
  if (!query || !bounded || reading || !usesHeadRefresh(query, true) || !isResyncPending(query)) return false;
  if (query.state.fetchStatus !== "idle") return false;
  void readHead(query, "resync");
  return true;
}

function triggerMountRefresh<P extends ListPage>(
  initialQuery: CachedPagedQuery<P> | undefined,
  signal: AbortSignal,
  refresh: (onlyIfStale: boolean, markKept?: boolean) => Promise<void>,
): void {
  if (initialQuery && isResyncPending(initialQuery) && initialQuery.state.fetchStatus !== "idle") {
    const afterFetch = () => {
      if (!signal.aborted) void refresh(true, true);
    };
    void initialQuery.promise?.then(afterFetch, afterFetch);
    return;
  }
  void refresh(true, true);
}

function subscribeRefreshTriggers(
  interval: number | undefined,
  isBounded: () => boolean,
  refresh: (onlyIfStale: boolean, markKept?: boolean) => Promise<void>,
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
    if (online && isBounded()) void refresh(true, true);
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
  notifyFailed: () => void;
  setResyncing: React.Dispatch<React.SetStateAction<boolean>>;
}): () => void {
  const { qc, hash, interval, latest, retryHeadRef, notifyFailed, setResyncing } = deps;
  ensureClientCacheSync(qc);
  const ctrl = new AbortController();
  const find = () => qc.getQueryCache().get<P, Error, ListData<P>>(hash);
  const isBounded = () => latest.current.keep !== undefined;
  const initialQuery = find();
  if (initialQuery) {
    const state = getQueryState(initialQuery);
    if (isBounded()) state.bounded = true;
  }
  setResyncing(hasPendingGap(initialQuery));
  const runner = createReadRunner({ qc, hash, mountSignal: ctrl.signal, find, latest });
  // Mount and coming back online may follow missed records anywhere in the list: a first-page-only
  // read then marks the older pages it keeps (`olderUnchecked`) as it starts, so a failed read and
  // its Retry leave them marked too.
  const markOlder = (q: CachedPagedQuery<P>) => {
    if (pagesLoaded(q) > 1) setOlderUnchecked(qc, hash, q, true);
  };
  const refresh = (onlyIfStale: boolean, markKept = false) =>
    runHeadRefresh(find(), isBounded(), runner.isReading(), onlyIfStale, markKept ? markOlder : undefined, runner.readHead);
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
    notifyFailed,
    setResyncing,
    onResync: () => handleObserverResync({ qc, query: find(), bounded: isBounded(), resyncHead: runner.resyncHead }),
    onContinueResync: () => handleContinueResync({ query: find(), bounded: isBounded(), reading: runner.isReading(), readHead: runner.readHead }),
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
    if (!pagedObservers.get(qc)?.get(hash)?.size) {
      const cached = find();
      abortQueryRead(cached);
      clearQueryTransientCaches(cached);
    }
    unsubscribeTriggers();
  };
}

function activeRefreshError(
  cached: { state: { dataUpdateCount: number; errorUpdateCount: number } } | undefined,
  isPaginationError: boolean,
): Error | null {
  if (isPaginationError || !cached) return null;
  const failed = getQueryFailedHead(cached);
  if (!failed) return null;
  if (failed.updateCount !== cached.state.dataUpdateCount || failed.errorCount !== cached.state.errorUpdateCount) return null;
  return failed.error;
}

function queryPaginationErrorFlags(
  cached: { state: { status: string; fetchMeta: { fetchMore?: { direction?: string } } | null } } | undefined,
): { isFetchNextPageError: boolean; isFetchPreviousPageError: boolean } {
  if (cached?.state.status !== "error") {
    return { isFetchNextPageError: false, isFetchPreviousPageError: false };
  }
  const direction = cached.state.fetchMeta?.fetchMore?.direction;
  return {
    isFetchNextPageError: direction === "forward",
    isFetchPreviousPageError: direction === "backward",
  };
}

function retryOrRefetch(
  retry: (() => Promise<boolean>) | null,
  fallback: () => Promise<unknown>,
  current: () => unknown,
) {
  if (!retry) return fallback();
  return retry().then((ran) => (ran ? current() : fallback()));
}

function resultStatus(isError: boolean, isSuccess: boolean): "error" | "success" | "pending" {
  if (isError) return "error";
  return isSuccess ? "success" : "pending";
}

interface BoundQueryContext<P extends ListPage> {
  qc: QueryClient;
  hash: string;
  target: PagedQueryTarget;
  options: InfiniteQueryObserverOptions<P, Error, ListData<P>, readonly unknown[], string | undefined>;
  rowKey: (row: P["items"][number]) => string;
  getLatest: () => { hash: string; result: PagedQueryTarget };
}

function runDetachedAction<P extends ListPage, R>(
  ctx: BoundQueryContext<P>,
  run: (obs: InfiniteQueryObserver<P, Error, ListData<P>, readonly unknown[], string | undefined>) => Promise<R>,
): Promise<R> {
  const obs = new InfiniteQueryObserver(ctx.qc, {
    ...ctx.options,
    structuralSharing: (oldData: unknown, newData: unknown) => sharePagedData(oldData, newData, ctx.rowKey),
  });
  return run(obs).finally(() => obs.destroy());
}

function runBoundFetchNextPage<P extends ListPage>(
  ctx: BoundQueryContext<P>,
  callArgs: Parameters<PagedQueryTarget["fetchNextPage"]>,
) {
  if (isReplacementPending(ctx.qc.getQueryCache().get(ctx.hash))) {
    return Promise.resolve(blockedReplacementResult(ctx));
  }
  const latest = ctx.getLatest();
  if (latest.hash === ctx.hash) return latest.result.fetchNextPage(...callArgs);
  return runDetachedAction(ctx, (obs) => obs.fetchNextPage(...callArgs));
}

function boundActionProp<P extends ListPage>(ctx: BoundQueryContext<P>, prop: PropertyKey): unknown {
  if (prop === "fetchNextPage") {
    return (...callArgs: Parameters<PagedQueryTarget["fetchNextPage"]>) => runBoundFetchNextPage(ctx, callArgs);
  }
  if (prop === "fetchPreviousPage") {
    return (...callArgs: Parameters<PagedQueryTarget["fetchPreviousPage"]>) => {
      const latest = ctx.getLatest();
      if (latest.hash === ctx.hash) return latest.result.fetchPreviousPage(...callArgs);
      return runDetachedAction(ctx, (obs) => obs.fetchPreviousPage(...callArgs));
    };
  }
  if (prop === "refetch") {
    return (...callArgs: Parameters<PagedQueryTarget["refetch"]>) => {
      const latest = ctx.getLatest();
      if (latest.hash === ctx.hash) return latest.result.refetch(...callArgs);
      return runDetachedAction(ctx, (obs) => obs.refetch(...callArgs));
    };
  }
  return undefined;
}

function currentRefetchResult<P extends ListPage>(ctx: BoundQueryContext<P>): PagedQueryTarget {
  const cached = ctx.qc.getQueryCache().get<P, Error, ListData<P>>(ctx.hash);
  if (isReplacementPending(cached)) return blockedReplacementResult(ctx);
  const latest = ctx.getLatest();
  const base = latest.hash === ctx.hash ? latest.result : ctx.target;
  const data = cached?.state.data;
  const queryError = cached?.state.error instanceof Error ? cached.state.error : null;
  const { isFetchNextPageError, isFetchPreviousPageError } = queryPaginationErrorFlags(cached);
  const isPaginationError = isFetchNextPageError || isFetchPreviousPageError;
  const effectiveError = activeRefreshError(cached, isPaginationError) ?? queryError;
  const lastPage = data?.pages.at(-1);
  const hasNextPage = lastPage !== undefined && data !== undefined && nextPagedCursor(ctx.qc, ctx.hash, lastPage, data.pageParams) !== undefined;
  const isError = effectiveError !== null;
  const isSuccess = !isError && data !== undefined;
  const isPending = !isError && data === undefined;
  const isRefetchError = isError && data !== undefined && !isPaginationError;
  const overrides = new Map<PropertyKey, unknown>([
    ["data", data],
    ["error", effectiveError],
    ["status", resultStatus(isError, isSuccess)],
    ["isError", isError],
    ["isFetchNextPageError", isFetchNextPageError],
    ["isFetchPreviousPageError", isFetchPreviousPageError],
    ["isRefetchError", isRefetchError],
    ["isSuccess", isSuccess],
    ["isPending", isPending],
    ["hasNextPage", hasNextPage],
    ["isResyncing", hasPendingGap(cached) || isResyncPending(cached)],
  ]);
  return new Proxy(base, {
    get(t, prop): unknown {
      const action = boundActionProp(ctx, prop);
      if (action !== undefined) return action;
      if (overrides.has(prop)) return overrides.get(prop);
      return Reflect.get(t, prop, t);
    },
  });
}

const REPLACEMENT_PROPS = new Set<PropertyKey>([
  "data",
  "hasNextPage",
  "isFetchNextPageError",
  "isRefetchError",
  "status",
  "isPending",
  "isError",
  "isSuccess",
]);

function replacementProp(prop: PropertyKey, error: Error | null): unknown {
  switch (prop) {
    case "data":
      return undefined;
    case "hasNextPage":
    case "isFetchNextPageError":
    case "isRefetchError":
    case "isSuccess":
      return false;
    case "status":
      return error ? "error" : "pending";
    case "isPending":
      return !error;
    case "isError":
      return error !== null;
    default:
      return undefined;
  }
}

function nextPagedCursor(
  qc: QueryClient,
  hash: string,
  page: ListPage,
  params: readonly (string | undefined)[],
): string | undefined {
  if (isReplacementPending(qc.getQueryCache().get(hash))) return undefined;
  return page.next_cursor != null && !params.includes(page.next_cursor) ? page.next_cursor : undefined;
}

interface PagedQueryTarget {
  fetchNextPage: (...args: never[]) => Promise<unknown>;
  fetchPreviousPage: (...args: never[]) => Promise<unknown>;
  refetch: (...args: never[]) => Promise<unknown>;
}

function trackObserved(..._values: unknown[]): void {
  // Triggers TanStack's tracked observer getters when the proxy overrides fields during replacement.
}

function currentReplacementError(cached: { state: { error: unknown } } | undefined): Error | null {
  const err = cached?.state.error;
  return err instanceof Error ? err : null;
}

function blockedReplacementResult<P extends ListPage>(ctx: BoundQueryContext<P>): PagedQueryTarget {
  const effectiveError = currentReplacementError(ctx.qc.getQueryCache().get(ctx.hash));
  const latest = ctx.getLatest();
  const base = latest.hash === ctx.hash ? latest.result : ctx.target;
  return new Proxy(base, {
    get(t, prop): unknown {
      const action = boundActionProp(ctx, prop);
      if (action !== undefined) return action;
      return readPagedProxyProp(t, prop, {
        isResyncing: false,
        replacementPending: true,
        effectiveError,
        isRefetchError: false,
      });
    },
  });
}

function readPagedProxyProp(
  target: PagedQueryTarget,
  prop: PropertyKey,
  opts: {
    isResyncing: boolean;
    replacementPending: boolean;
    effectiveError: Error | null;
    isRefetchError?: boolean;
  },
): unknown {
  if (prop === "isResyncing") return opts.isResyncing;
  if (prop === "error") return opts.effectiveError;
  if (opts.replacementPending && REPLACEMENT_PROPS.has(prop)) return replacementProp(prop, opts.effectiveError);
  if (prop === "isRefetchError" && opts.isRefetchError !== undefined) return opts.isRefetchError;
  return Reflect.get(target, prop, target);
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
 * same way, throttled (`refreshPagedLists`). A bounded list says when older loaded pages were kept
 * without being read again (`olderUnchecked`); `recheckLoaded` reads them all again.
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
  const latest = React.useRef<PagedCallbacks<P, S>>({ fetchPage, rowKey, snapshot, keep });
  React.useEffect(() => {
    latest.current = { fetchPage, rowKey, snapshot, keep };
  });
  const structuralSharing = React.useCallback(
    (oldData: unknown, newData: unknown) => sharePagedData(oldData, newData, latest.current.rowKey),
    [],
  );
  const queryFn = makePagedQueryFn({ qc, hash, bounded, fetchPage, rowKey });
  const queryOptions: InfiniteQueryObserverOptions<P, Error, ListData<P>, readonly unknown[], string | undefined> = {
    queryKey,
    queryFn,
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p, _pages, _param, params) => nextPagedCursor(qc, hash, p, params),
    structuralSharing,
    ...pagedRefresh(interval, bounded),
  };
  const q = useInfiniteQuery(queryOptions);
  const latestResult = React.useRef<{ hash: string; result: PagedQueryTarget }>({ hash, result: q });
  React.useEffect(() => {
    latestResult.current = { hash, result: q };
  });
  const [, bumpFailed] = React.useReducer((n: number) => n + 1, 0);
  const [resyncing, setResyncing] = React.useState(() => hasPendingGap(qc.getQueryCache().get(hash)));
  const retryHeadRef = React.useRef<(() => Promise<boolean>) | null>(null);
  React.useEffect(() => attachPagedRefresh({ qc, hash, interval, latest, retryHeadRef, notifyFailed: bumpFailed, setResyncing }), [qc, hash, interval]);
  const cached = qc.getQueryCache().get(hash);
  // Read tracked fields unconditionally so TanStack's observer always re-renders on state changes.
  trackObserved(q.data, q.status);
  const queryError = q.error;
  const replacementPending = isReplacementPending(cached);
  const isPaginationError = q.isFetchNextPageError || q.isFetchPreviousPageError;
  const effectiveError = activeRefreshError(cached, isPaginationError) ?? queryError;
  const wrapRefetch = bounded && !q.isFetchNextPageError && !replacementPending;
  const isResyncing = hasPendingGap(cached) || (!replacementPending && resyncing && isResyncPending(cached));
  const isRefetchError = !replacementPending && effectiveError !== null && q.data !== undefined && !isPaginationError;
  const olderUnchecked =
    bounded && !replacementPending && !isResyncing && (q.data?.pages.length ?? 0) > 1 && cached !== undefined && queryStates.get(cached)?.olderUnchecked === true;
  return new Proxy(q as typeof q & { isResyncing: boolean; olderUnchecked: boolean; recheckLoaded: () => void }, {
    get(target, prop) {
      if (prop === "olderUnchecked") return olderUnchecked;
      if (prop === "recheckLoaded") return () => recheckLoadedPages(qc, hash);
      if (prop === "refetch" && wrapRefetch) {
        return () =>
          retryOrRefetch(
            retryHeadRef.current,
            () => target.refetch(),
            () =>
              currentRefetchResult({
                qc,
                hash,
                target,
                options: queryOptions,
                rowKey,
                getLatest: () => latestResult.current,
              }),
          );
      }
      if (prop === "fetchNextPage") {
        return (...callArgs: Parameters<PagedQueryTarget["fetchNextPage"]>) =>
          runBoundFetchNextPage(
            {
              qc,
              hash,
              target,
              options: queryOptions,
              rowKey,
              getLatest: () => latestResult.current,
            },
            callArgs,
          );
      }
      return readPagedProxyProp(target, prop, { isResyncing, replacementPending, effectiveError, isRefetchError });
    },
  });
}
