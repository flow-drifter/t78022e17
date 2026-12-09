// Per-Query lifecycle state, replacement fencing, observer registry, and incremental pagination
// seen-index for `usePagedList` (kept separate from hook orchestration and pure page merging).
import type * as React from "react";
import type { InfiniteData, Query, QueryClient } from "@tanstack/react-query";
import {
  forgetHeadMeta,
  hasPendingAuthoritativeGap,
  hasPreservedHeadMeta,
  stripEphemeralHeadMeta,
  type ListData,
  type ListPage,
} from "./paged-merge";

/** A list read a page at a time with "Load more" (api.md §7 paging). */
export type Paged = { state: { data?: unknown } };

export type CachedPagedQuery<P extends ListPage> = Query<P, Error, ListData<P>>;

export interface RefetchCycle {
  signal: AbortSignal;
  seenCursors: Set<string>;
  seenRowKeys: Set<string>;
  replacementGen: number;
  resyncGen: number;
}

export interface AuthoritativeCommit {
  cycle: RefetchCycle;
  beforeUpdateCount: number;
  replacementGen: number;
  resyncGen: number;
}

export interface ActiveQueryRead {
  ctrl: AbortController;
  token: number;
}

export interface PaginationSeenIndex {
  pages: readonly ListPage[];
  pageParams: (string | undefined)[];
  cursors: Set<string>;
  keys: Set<string>;
}

export interface PagedQueryState {
  bounded: boolean;
  tailTracked: boolean;
  pendingGap: boolean;
  replacementGen: number;
  replacementClearedGen: number;
  resyncGen: number;
  resyncClearedGen: number;
  supersededRetries: number;
  lastUserSuccessCount: number;
  lastResyncResumeCount: number;
  readGen: number;
  /** Older loaded pages were kept without being read again (a first-page-only refresh on mount or
   * coming back online, or a reconnect pass that reused pages scanned before it). */
  olderUnchecked: boolean;
  /** The resync generation the operator's "Re-check loaded pages" started, or -1. */
  recheckGen: number;
  activeRead?: ActiveQueryRead;
  continueTimer?: ReturnType<typeof setTimeout>;
  inFlightRefetch?: RefetchCycle;
  authoritativeCommit?: AuthoritativeCommit;
  seenIndex?: PaginationSeenIndex;
  failedHead?: FailedHeadRead;
}

export interface FailedHeadRead {
  updateCount: number;
  errorCount: number;
  error: Error;
}

export interface PagedObserverEntry {
  onEvent: () => void;
  onResync: () => boolean;
  onContinueResync: () => boolean;
  notifyFailed: () => void;
  setResyncing: React.Dispatch<React.SetStateAction<boolean>>;
}

export const MAX_SUPERSEDED_RESYNC_RETRIES = 4;

export type TrackedQueryState = { state: { dataUpdateCount: number; fetchStatus?: string; status?: string; error?: unknown } };

export const queryStates = new WeakMap<object, PagedQueryState>();
const syncedClients = new WeakSet<QueryClient>();

/** Mounted `usePagedList` observers per client and query hash (events, resync, error sink). */
export const pagedObservers = new WeakMap<QueryClient, Map<string, Set<PagedObserverEntry>>>();

export function getQueryState(query: object): PagedQueryState {
  let state = queryStates.get(query);
  if (!state) {
    state = {
      bounded: false,
      tailTracked: false,
      pendingGap: false,
      replacementGen: 0,
      replacementClearedGen: 0,
      resyncGen: 0,
      resyncClearedGen: 0,
      supersededRetries: 0,
      lastUserSuccessCount: -1,
      lastResyncResumeCount: -1,
      readGen: 0,
      olderUnchecked: false,
      recheckGen: -1,
    };
    queryStates.set(query, state);
  }
  return state;
}

export function flushAuthoritativeCommit(q: TrackedQueryState | undefined): PagedQueryState | undefined {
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
    if (state.resyncClearedGen >= state.resyncGen) {
      state.pendingGap = false;
      state.supersededRetries = 0;
      state.lastResyncResumeCount = -1;
    }
  }
  return state;
}

export function isReplacementPending(q: TrackedQueryState | undefined): boolean {
  const state = flushAuthoritativeCommit(q);
  return state !== undefined && state.replacementClearedGen < state.replacementGen;
}

export function isResyncPending(q: TrackedQueryState | undefined): boolean {
  const state = flushAuthoritativeCommit(q);
  return state !== undefined && state.resyncClearedGen < state.resyncGen;
}

export function hasPendingGap(q: (TrackedQueryState & Paged) | undefined): boolean {
  if (!q || isReplacementPending(q) || !isResyncPending(q)) return false;
  if (queryStates.get(q)?.pendingGap) return true;
  const first = (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.[0];
  return hasPendingAuthoritativeGap(first);
}

export function clearContinueTimer(query: object | undefined): void {
  const state = query ? queryStates.get(query) : undefined;
  if (!state?.continueTimer) return;
  clearTimeout(state.continueTimer);
  state.continueTimer = undefined;
}

export function abortQueryRead(query: object | undefined): number {
  const state = query ? queryStates.get(query) : undefined;
  if (!state) return 0;
  clearContinueTimer(query);
  state.readGen++;
  const active = state.activeRead;
  if (active) {
    state.activeRead = undefined;
    active.ctrl.abort();
  }
  return state.readGen;
}

export function clearRefetchCycle(state: PagedQueryState, cycle: RefetchCycle): void {
  if (state.inFlightRefetch === cycle) state.inFlightRefetch = undefined;
  if (state.authoritativeCommit?.cycle === cycle) state.authoritativeCommit = undefined;
}

export function clearActiveQueryRead(query: object, token: number): void {
  const state = queryStates.get(query);
  if (state?.activeRead?.token === token) state.activeRead = undefined;
}

/** Releases ephemeral pagination and continuation lookup caches when a query has no active observers. */
export function clearQueryTransientCaches(query: (Paged & object) | undefined): void {
  if (!query) return;
  const state = queryStates.get(query);
  if (state) state.seenIndex = undefined;
  const first = (query.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.[0];
  stripEphemeralHeadMeta(first);
}

/** Distinguishes fresh user-driven progress from repeated identical superseding to prevent both stranding and loops. */
export function consumeSupersededRetryBudget(state: PagedQueryState, currentUserCount?: number): boolean {
  const progressCount = currentUserCount ?? state.lastUserSuccessCount;
  if (progressCount > state.lastResyncResumeCount) {
    state.lastResyncResumeCount = progressCount;
    state.supersededRetries = 0;
    return true;
  }
  if (state.supersededRetries < MAX_SUPERSEDED_RESYNC_RETRIES) {
    state.supersededRetries++;
    return true;
  }
  return false;
}

export function usesHeadRefresh(q: Paged, keepMerged: boolean): boolean {
  if (isReplacementPending(q as { state: { dataUpdateCount: number; fetchStatus?: string } })) return false;
  const pages = (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages;
  if (!pages || pages.length === 0) return false;
  if (pages.length > 1) return true;
  return keepMerged && hasPreservedHeadMeta(pages[0]);
}

export function registerObserver(qc: QueryClient, hash: string, entry: PagedObserverEntry): () => void {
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
export function observerSnapshot<T>(observers: Iterable<T>): T[] {
  return Array.from(observers);
}

export function notifyObserversFailed(qc: QueryClient, hash: string): void {
  const entries = pagedObservers.get(qc)?.get(hash);
  if (!entries) return;
  for (const entry of observerSnapshot(entries)) entry.notifyFailed();
}

/** Sets a query's `olderUnchecked` and re-renders its mounted lists: the flag is not query data. */
export function setOlderUnchecked(qc: QueryClient, hash: string, query: object, value: boolean): void {
  const state = getQueryState(query);
  if (state.olderUnchecked === value) return;
  state.olderUnchecked = value;
  notifyObserversFailed(qc, hash);
}

export function setQueryFailedHead(qc: QueryClient, hash: string, query: object, failed: FailedHeadRead | null): void {
  const state = failed ? getQueryState(query) : queryStates.get(query);
  if (!state) return;
  if (!failed && state.failedHead === undefined) return;
  state.failedHead = failed ?? undefined;
  notifyObserversFailed(qc, hash);
}

export function getQueryFailedHead(query: object | undefined): FailedHeadRead | undefined {
  return query ? queryStates.get(query)?.failedHead : undefined;
}

export function notifyObserversResyncing(qc: QueryClient, hash: string, pending: boolean): void {
  const entries = pagedObservers.get(qc)?.get(hash);
  if (!entries) return;
  for (const entry of observerSnapshot(entries)) entry.setResyncing(pending);
}

export function clearMountedErrors(qc: QueryClient): void {
  const byHash = pagedObservers.get(qc);
  if (!byHash) return;
  for (const entries of observerSnapshot(byHash.values())) {
    for (const entry of observerSnapshot(entries)) {
      entry.notifyFailed();
      entry.setResyncing(false);
    }
  }
}

export function resyncObserverGroup(entries: ReadonlySet<PagedObserverEntry>): boolean {
  for (const entry of observerSnapshot(entries)) {
    if (entry.onResync()) return true;
  }
  return false;
}

export function continueQueryResync(qc: QueryClient, hash: string): boolean {
  const entries = pagedObservers.get(qc)?.get(hash);
  if (!entries) return false;
  for (const entry of observerSnapshot(entries)) {
    if (entry.onContinueResync()) return true;
  }
  return false;
}

function resumePendingAfterSuccess(
  qc: QueryClient,
  query: { queryHash: string; queryKey: readonly unknown[]; state: { dataUpdateCount: number; fetchStatus?: string; status?: string; error?: unknown } },
  token: number,
): void {
  if (qc.getQueryCache().get(query.queryHash) !== query) return;
  const state = queryStates.get(query);
  if (state?.readGen !== token || state.activeRead !== undefined || state.continueTimer !== undefined) return;
  if (isReplacementPending(query) || !isResyncPending(query)) return;
  if (query.state.fetchStatus !== "idle" || query.state.error !== null || query.state.status === "error") return;
  const entries = pagedObservers.get(qc)?.get(query.queryHash);
  if (!entries || entries.size === 0) return;
  if (!continueQueryResync(qc, query.queryHash)) {
    void qc.invalidateQueries({ queryKey: query.queryKey, exact: true });
  }
}

function isSeenPrefix(
  prev: PaginationSeenIndex,
  currentPages: readonly unknown[] | undefined,
  currentParams: readonly unknown[] | undefined,
): boolean {
  if (!currentPages || !currentParams || currentPages.length < prev.pages.length || currentParams.length < prev.pageParams.length) {
    return false;
  }
  for (let i = 0; i < prev.pages.length; i++) {
    if (currentPages[i] !== prev.pages[i] || currentParams[i] !== prev.pageParams[i]) return false;
  }
  return true;
}

function pruneStaleSeenIndex(state: PagedQueryState | undefined, data: unknown): void {
  if (!state?.seenIndex) return;
  const inf = data as Partial<InfiniteData<unknown, string | undefined>> | undefined;
  if (!isSeenPrefix(state.seenIndex, inf?.pages, inf?.pageParams)) state.seenIndex = undefined;
}

function clearFailedHead(qc: QueryClient, hash: string, state: PagedQueryState | undefined): void {
  if (!state?.failedHead) return;
  state.failedHead = undefined;
  notifyObserversFailed(qc, hash);
}

function handleCacheError(qc: QueryClient, hash: string, state: PagedQueryState | undefined): void {
  if (!state) return;
  state.inFlightRefetch = undefined;
  state.authoritativeCommit = undefined;
  clearFailedHead(qc, hash, state);
}

function syncCommitBookkeeping(
  query: { state: { dataUpdateCount: number; fetchStatus?: string; status?: string; error?: unknown } },
  state: PagedQueryState | undefined,
  manual: boolean | undefined,
): void {
  if (manual) {
    // Manual setQueryData writes must not clear active TanStack refetch bookkeeping; shift any
    // armed beforeUpdateCount so a subsequent failure cannot falsely satisfy it.
    if (state?.authoritativeCommit) {
      state.authoritativeCommit.beforeUpdateCount = query.state.dataUpdateCount;
    }
    return;
  }
  flushAuthoritativeCommit(query);
  if (!state) return;
  state.inFlightRefetch = undefined;
  state.authoritativeCommit = undefined;
  state.lastUserSuccessCount = query.state.dataUpdateCount;
}

function handleCacheUpdate(
  qc: QueryClient,
  query: { queryHash: string; queryKey: readonly unknown[]; state: { data?: unknown; dataUpdateCount: number; fetchStatus?: string; status?: string; error?: unknown; fetchMeta?: unknown } },
  action: { type: string; manual?: boolean },
): void {
  const state = queryStates.get(query);
  if (action.type === "error") {
    handleCacheError(qc, query.queryHash, state);
    return;
  }
  if (action.type !== "success") return;
  pruneStaleSeenIndex(state, query.state.data);
  syncCommitBookkeeping(query, state, action.manual);
  // TanStack's refetch read every loaded page again; a next page only added one.
  if (state && !action.manual && !(query.state.fetchMeta as { fetchMore?: unknown } | null | undefined)?.fetchMore) {
    setOlderUnchecked(qc, query.queryHash, query, false);
  }
  const resyncPending = isResyncPending(query);
  const replacementPending = isReplacementPending(query);
  if (replacementPending || resyncPending) {
    void qc.invalidateQueries({ queryKey: query.queryKey, exact: true, refetchType: "none" });
  }
  notifyObserversResyncing(qc, query.queryHash, hasPendingGap(query));
  if (state?.failedHead && state.failedHead.updateCount < query.state.dataUpdateCount) {
    clearFailedHead(qc, query.queryHash, state);
  }
  if (
    !action.manual &&
    state &&
    resyncPending &&
    !replacementPending &&
    query.state.fetchStatus === "idle" &&
    query.state.error === null &&
    !state.activeRead &&
    !state.continueTimer &&
    consumeSupersededRetryBudget(state, query.state.dataUpdateCount)
  ) {
    const token = state.readGen;
    queueMicrotask(() => resumePendingAfterSuccess(qc, query, token));
  }
}

function enforceReplacementSetState(
  query: { state: { data?: unknown; error?: unknown }; setState: (s: Record<string, unknown>) => void; invalidate: () => void },
  actionState: { fetchStatus?: string },
): void {
  const state = queryStates.get(query);
  if (!state || state.replacementGen <= state.replacementClearedGen) return;
  if (query.state.data !== undefined) {
    query.setState({
      data: undefined,
      dataUpdatedAt: 0,
      status: query.state.error ? "error" : "pending",
      isInvalidated: true,
    });
  } else if (actionState.fetchStatus === "idle") {
    query.invalidate();
  }
}

export function ensureClientCacheSync(qc: QueryClient): void {
  if (syncedClients.has(qc)) return;
  syncedClients.add(qc);
  qc.getQueryCache().subscribe((event) => {
    if (event.type === "removed") {
      abortQueryRead(event.query);
      const removedState = queryStates.get(event.query);
      if (removedState) {
        removedState.seenIndex = undefined;
        removedState.inFlightRefetch = undefined;
        removedState.authoritativeCommit = undefined;
        clearFailedHead(qc, event.query.queryHash, removedState);
      }
      const first = (event.query.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.[0];
      forgetHeadMeta(first);
      return;
    }
    if (event.type === "updated") {
      // Guard against TanStack cancel({ revert: true }) restoring pre-replacement data or freshness.
      if (event.action.type === "setState") {
        enforceReplacementSetState(event.query, event.action.state as { fetchStatus?: string });
      }
      const action = event.action as { type: string; manual?: boolean };
      handleCacheUpdate(qc, event.query, action);
    }
  });
}

export function fenceReplacementCache(qc: QueryClient): void {
  for (const query of qc.getQueryCache().getAll()) {
    const existing = queryStates.get(query);
    const first = (query.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.[0];
    const hadMeta = forgetHeadMeta(first);
    // Only fence genuine `usePagedList` queries (active or inactive); non-paged queries and direct
    // `useInfiniteQuery` callers have no replacement-commit hook and must not be pinned stale.
    if (!existing && !hadMeta) continue;
    abortQueryRead(query);
    const state = existing ?? getQueryState(query);
    const hadPendingReplacement = isReplacementPending(query);
    state.tailTracked = false;
    state.pendingGap = false;
    state.supersededRetries = 0;
    state.lastResyncResumeCount = -1;
    state.resyncClearedGen = state.resyncGen;
    state.inFlightRefetch = undefined;
    state.authoritativeCommit = undefined;
    state.seenIndex = undefined;
    state.failedHead = undefined;
    state.olderUnchecked = false;
    // Cancel in-flight fetches without revert BEFORE clearing data/error so a subsequent
    // cancelQueries({ silent: true }) (which defaults revert: true) cannot restore old state.
    void query.cancel({ silent: true, revert: false });
    if (query.state.data !== undefined || hadPendingReplacement) state.replacementGen++;
    if (query.state.data !== undefined || query.state.error !== null || query.state.fetchStatus !== "idle") {
      query.setState({
        data: undefined,
        dataUpdatedAt: 0,
        status: "pending",
        error: null,
        fetchStatus: "idle",
        fetchFailureCount: 0,
        fetchFailureReason: null,
        isInvalidated: true,
      });
    }
  }
}

export function markActiveUnhandledResync(qc: QueryClient, handled: ReadonlySet<string>): void {
  const byHash = pagedObservers.get(qc);
  if (!byHash) return;
  for (const hash of observerSnapshot(byHash.keys())) {
    if (handled.has(hash)) continue;
    const query = qc.getQueryCache().get(hash);
    if (!query || isReplacementPending(query) || query.state.data === undefined) continue;
    const state = getQueryState(query);
    state.resyncGen++;
    state.supersededRetries = 0;
    state.lastResyncResumeCount = query.state.dataUpdateCount;
  }
}

export function markInactiveBoundedResync(qc: QueryClient, handled: ReadonlySet<string>): void {
  for (const query of qc.getQueryCache().getAll()) {
    if (handled.has(query.queryHash) || query.getObserversCount() > 0 || isReplacementPending(query)) continue;
    const pages = (query.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages;
    if (!pages) continue;
    const isBoundedCached = queryStates.get(query)?.bounded === true || hasPreservedHeadMeta(pages[0]);
    if (isBoundedCached && (pages.length > 1 || hasPreservedHeadMeta(pages[0]))) {
      const state = getQueryState(query);
      state.resyncGen++;
      state.supersededRetries = 0;
      state.lastResyncResumeCount = query.state.dataUpdateCount;
    }
  }
}

function indexPagesRange<P extends ListPage>(
  cursors: Set<string>,
  keys: Set<string>,
  pageParams: (string | undefined)[],
  existing: ListData<P>,
  startIndex: number,
  rowKey: (row: P["items"][number]) => string,
): void {
  for (let i = startIndex; i < existing.pages.length; i++) {
    const param = existing.pageParams[i];
    pageParams.push(param);
    if (param !== undefined) cursors.add(param);
    const items = existing.pages[i]?.items;
    if (!items) continue;
    for (const item of items) keys.add(rowKey(item));
  }
}

/** Incrementally maintains committed page cursors and row keys so `fetchNextPage` avoids full-cache rescans. */
export function syncPaginationSeen<P extends ListPage>(
  state: PagedQueryState | undefined,
  existing: ListData<P> | undefined,
  rowKey: (row: P["items"][number]) => string,
): { cursors: Set<string>; keys: Set<string> } {
  if (!existing) {
    if (state) state.seenIndex = undefined;
    return { cursors: new Set(), keys: new Set() };
  }
  const prev = state?.seenIndex;
  if (prev && isSeenPrefix(prev, existing.pages, existing.pageParams)) {
    indexPagesRange(prev.cursors, prev.keys, prev.pageParams, existing, prev.pages.length, rowKey);
    prev.pages = existing.pages;
    return prev;
  }
  const cursors = new Set<string>();
  const keys = new Set<string>();
  const pageParams: (string | undefined)[] = [];
  indexPagesRange(cursors, keys, pageParams, existing, 0, rowKey);
  const next: PaginationSeenIndex = { pages: existing.pages, pageParams, cursors, keys };
  if (state) state.seenIndex = next;
  return next;
}
