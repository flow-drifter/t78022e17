// Lists read a page at a time with "Load more": how they refresh without re-reading every page.
import * as React from "react";
import { focusManager, hashKey, useInfiniteQuery, useQueryClient, type InfiniteData, type QueryClient, type QueryFilters } from "@tanstack/react-query";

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
 */
interface HeadMeta {
  merged: boolean;
  checkpoints: Map<string, string>;
  revisit?: { cursor: string; afterKey: string };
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

function usesHeadRefresh(q: Paged, keepMerged: boolean): boolean {
  const pages = (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages;
  if (!pages || pages.length === 0) return false;
  if (pages.length > 1) return true;
  const first = pages[0];
  return keepMerged && first != null && typeof first === "object" && headMeta.get(first)?.merged === true;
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
    const page = data.pages[i];
    if (!page) continue;
    const items = page.items.filter(keep);
    if (items.length < page.items.length) dropped = true;
    if (items.length === 0) continue;
    pages.push(items.length === page.items.length ? page : { ...page, items });
    pageParams.push(data.pageParams[i]);
  }
  if (!dropped) return data;
  if (pages.length === 0) {
    const first = data.pages[0];
    if (!first) return data;
    return {
      pages: [{ ...first, items: [], next_cursor: null }],
      pageParams: [data.pageParams[0]],
    };
  }
  const last = pages.at(-1);
  if (last && last.next_cursor != null) {
    pages[pages.length - 1] = { ...last, next_cursor: null };
  }
  return { pages, pageParams };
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
  const fresh = new Set(head.items.map(rowKey));
  const prevMeta = data.pages[0] ? headMeta.get(data.pages[0]) : undefined;
  for (let m = data.pages.length - 1; m >= 0; m--) {
    const page = data.pages[m];
    if (!page) continue;
    const rows = page.items;
    for (let i = rows.length - 1; i >= 0; i--) {
      if (!fresh.has(rowKey(rows[i]))) continue;
      const rest = rows.slice(i + 1);
      // Rows left on page m: go on where page m did. None: from `head`'s last row, which may be
      // past page m's (a cursor from page m would read rows twice).
      const next = rest.length > 0 ? page.next_cursor : head.next_cursor;
      const mergedItems = [...head.items, ...rest];
      const mergedPage0: P = { ...head, items: mergedItems, next_cursor: next };
      const tailPages = data.pages.slice(m + 1);
      const combined = new Map<string, string>(prevMeta?.checkpoints);
      for (let p = 0; p <= m; p++) {
        const absorbed = data.pages[p];
        const tail = absorbed?.items.at(-1);
        if (tail !== undefined && absorbed?.next_cursor != null) combined.set(rowKey(tail), absorbed.next_cursor);
      }
      if (headTail !== undefined) combined.set(rowKey(headTail), head.next_cursor);
      const lastPage = tailPages.at(-1) ?? mergedPage0;
      const lastItem = lastPage.items.at(-1);
      const revisit =
        prevMeta?.revisit && lastPage.next_cursor == null && lastItem !== undefined && rowKey(lastItem) === prevMeta.revisit.afterKey
          ? prevMeta.revisit
          : undefined;
      return {
        data: {
          pages: [mergedPage0, ...tailPages],
          pageParams: [first, ...data.pageParams.slice(m + 1)],
        },
        meta: {
          merged: rest.length > 0,
          checkpoints: pickCheckpoints(combined, mergedItems, rowKey),
          revisit,
        },
      };
    }
  }
  return alone;
}

type BoundaryPlan<P extends ListPage> =
  | { kind: "none" }
  | { kind: "prune" }
  | { kind: "revalidate"; prefixPages: P[]; prefixParams: (string | undefined)[]; cursor: string; prefixMeta: HeadMeta };

function planBoundary<P extends ListPage>(
  merged: ListData<P>,
  meta: HeadMeta,
  headLength: number,
  rowKey: (row: P["items"][number]) => string,
  keep: (row: P["items"][number]) => boolean,
  watchTail: boolean,
): BoundaryPlan<P> {
  for (let j = 0; j < merged.pages.length; j++) {
    const page = merged.pages[j];
    if (!page) continue;
    const firstDrop = page.items.findIndex((row) => !keep(row));
    if (firstDrop === -1) continue;
    if (j >= 1) {
      const cursor = merged.pageParams[j];
      if (cursor === undefined) return { kind: "prune" };
      return {
        kind: "revalidate",
        prefixPages: merged.pages.slice(0, j),
        prefixParams: merged.pageParams.slice(0, j),
        cursor,
        prefixMeta: { merged: meta.merged, checkpoints: new Map(meta.checkpoints) },
      };
    }
    // First pruned row is in page 0: walk back to the nearest absorbed server cursor checkpoint.
    for (let c = firstDrop - 1; c >= 0; c--) {
      const cursor = meta.checkpoints.get(rowKey(page.items[c]));
      if (cursor === undefined) continue;
      const prefixItems = page.items.slice(0, c + 1);
      return {
        kind: "revalidate",
        prefixPages: [{ ...page, items: prefixItems, next_cursor: cursor }],
        prefixParams: [merged.pageParams[0]],
        cursor,
        prefixMeta: {
          merged: prefixItems.length > headLength,
          checkpoints: pickCheckpoints(meta.checkpoints, prefixItems, rowKey),
        },
      };
    }
    return { kind: "prune" };
  }
  // No row aged out: revisit an empty boundary cursor, or—once boundary tracking is active—re-read
  // a final page that ended with `next_cursor: null` (including after user-initiated fetchNextPage)
  // using its request cursor so later in-window records stay reachable and can restore pagination.
  const lastPage = merged.pages.at(-1);
  if (lastPage && lastPage.next_cursor == null) {
    const lastItem = lastPage.items.at(-1);
    if (meta.revisit && lastItem !== undefined && rowKey(lastItem) === meta.revisit.afterKey) {
      return {
        kind: "revalidate",
        prefixPages: merged.pages,
        prefixParams: merged.pageParams,
        cursor: meta.revisit.cursor,
        prefixMeta: { merged: meta.merged, checkpoints: new Map(meta.checkpoints) },
      };
    }
    const tailCursor = merged.pages.length > 1 ? merged.pageParams.at(-1) : undefined;
    if (watchTail && tailCursor !== undefined) {
      return {
        kind: "revalidate",
        prefixPages: merged.pages.slice(0, -1),
        prefixParams: merged.pageParams.slice(0, -1),
        cursor: tailCursor,
        prefixMeta: { merged: meta.merged, checkpoints: new Map(meta.checkpoints) },
      };
    }
  }
  return { kind: "none" };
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

/** The mounted `usePagedList`s' event refreshes, per query client and query hash. */
const pagedRefreshers = new WeakMap<QueryClient, Map<string, Set<() => void>>>();

function registerPagedRefresher(qc: QueryClient, hash: string, fn: () => void): () => void {
  let byHash = pagedRefreshers.get(qc);
  if (!byHash) {
    byHash = new Map<string, Set<() => void>>();
    pagedRefreshers.set(qc, byHash);
  }
  let fns = byHash.get(hash);
  if (!fns) {
    fns = new Set<() => void>();
    byHash.set(hash, fns);
  }
  fns.add(fn);
  const own = fns;
  return () => {
    own.delete(fn);
    if (own.size === 0 && byHash.get(hash) === own) byHash.delete(hash);
  };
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
    getNextPageParam: (p) => p.next_cursor ?? undefined,
    ...pagedRefresh(interval, bounded),
  });
  const latest = React.useRef({ fetchPage, rowKey, snapshot, keep });
  React.useEffect(() => {
    latest.current = { fetchPage, rowKey, snapshot, keep };
  });
  const hash = hashKey(queryKey);
  const [failed, setFailed] = React.useState<{ hash: string; query: object; updateCount: number; errorCount: number; error: Error } | null>(null);
  const retryHeadRef = React.useRef<(() => Promise<boolean>) | null>(null);
  React.useEffect(() => {
    const ctrl = new AbortController();
    let reading = false;
    type Query = NonNullable<ReturnType<typeof find>>;
    const find = () => qc.getQueryCache().get<P, Error, ListData<P>>(hash);
    /** Reads the first page and joins it; false when the list's data changed meanwhile (the read is dropped). */
    const readHead = async (query: Query): Promise<boolean> => {
      reading = true;
      const at = query.state.dataUpdatedAt;
      const updateCount = query.state.dataUpdateCount;
      const errorCount = query.state.errorUpdateCount;
      // Guard every async resume and commit against unmount/key change, cache eviction/clear,
      // concurrent fetches, and same-millisecond updates (monotonic dataUpdateCount).
      const superseded = () =>
        ctrl.signal.aborted ||
        find() !== query ||
        query.state.dataUpdatedAt !== at ||
        query.state.dataUpdateCount !== updateCount ||
        query.state.errorUpdateCount !== errorCount ||
        query.state.fetchStatus !== "idle";
      const snap = latest.current.snapshot ? latest.current.snapshot() : (undefined as S);
      const commit = (result: ListData<P>, meta: HeadMeta | undefined, trackTail = false): boolean => {
        if (superseded()) return false;
        qc.setQueryData<ListData<P>>(query.queryKey, result);
        // Attach metadata only for bounded (`keep`) lists and onto the post-structural-sharing
        // page 0 reference actually stored in the cache.
        const committed = query.state.data?.pages[0];
        if (committed) {
          if (meta && latest.current.keep !== undefined) headMeta.set(committed, meta);
          else headMeta.delete(committed);
        }
        if (trackTail && latest.current.keep !== undefined) tailTracked.add(query);
        setFailed(null);
        return true;
      };
      try {
        const head = await latest.current.fetchPage(undefined, ctrl.signal, snap);
        if (superseded()) return false;
        const current = query.state.data;
        if (!current) return false;
        const retain = latest.current.keep?.(snap);
        const { data: merged, meta } = mergeHead(current, head, latest.current.rowKey);
        if (!retain) return commit(merged, undefined);
        const plan = planBoundary(merged, meta, head.items.length, latest.current.rowKey, retain, tailTracked.has(query));
        if (plan.kind === "none") return commit(merged, meta);
        if (plan.kind === "prune") {
          const pruned = prunePages(merged, retain);
          const firstItems = pruned.pages[0]?.items ?? [];
          return commit(
            pruned,
            firstItems.length > 0
              ? { merged: firstItems.length > head.items.length, checkpoints: pickCheckpoints(meta.checkpoints, firstItems, latest.current.rowKey) }
              : undefined,
          );
        }
        // Revalidate from the server cursor immediately before the pruned or previously empty
        // boundary using the same request snapshot, preserving late-ingested rows and cursors.
        const rawBoundary = await latest.current.fetchPage(plan.cursor, ctrl.signal, snap);
        if (superseded()) return false;
        const boundaryItems = rawBoundary.items.filter(retain);
        const boundary: P =
          boundaryItems.length < rawBoundary.items.length ? { ...rawBoundary, items: boundaryItems, next_cursor: null } : rawBoundary;
        const pages = [...plan.prefixPages];
        const lastPrefix = pages.at(-1);
        if (boundary.items.length > 0) {
          if (lastPrefix && lastPrefix.next_cursor !== plan.cursor) {
            pages[pages.length - 1] = { ...lastPrefix, next_cursor: plan.cursor };
          }
          return commit(
            { pages: [...pages, boundary], pageParams: [...plan.prefixParams, plan.cursor] },
            { ...plan.prefixMeta, revisit: undefined },
            true,
          );
        }
        const nextCursor = boundary.next_cursor ?? null;
        if (lastPrefix) pages[pages.length - 1] = { ...lastPrefix, next_cursor: nextCursor };
        const tailItem = pages.at(-1)?.items.at(-1);
        const revisit =
          nextCursor == null && tailItem !== undefined ? { cursor: plan.cursor, afterKey: latest.current.rowKey(tailItem) } : undefined;
        return commit({ pages, pageParams: [...plan.prefixParams] }, { ...plan.prefixMeta, revisit }, true);
      } catch (e) {
        if (!superseded()) setFailed({ hash, query, updateCount, errorCount, error: e instanceof Error ? e : new Error(String(e)) });
      } finally {
        reading = false;
      }
      return true;
    };
    const refresh = async (onFocus: boolean) => {
      const query = find();
      const keepMerged = latest.current.keep !== undefined;
      if (reading || !query || !usesHeadRefresh(query, keepMerged) || query.state.fetchStatus !== "idle" || (onFocus && !query.isStale())) return;
      await readHead(query);
    };
    retryHeadRef.current = async () => {
      const query = find();
      if (!query || !usesHeadRefresh(query, latest.current.keep !== undefined)) return false;
      if (reading || query.state.fetchStatus !== "idle") return true;
      await readHead(query);
      return true;
    };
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
      const query = find();
      if (ctrl.signal.aborted || !query) return;
      if (reading || query.state.fetchStatus !== "idle") {
        later(PAGED_EVENT_GAP_MS);
        return;
      }
      last = Date.now();
      if (!usesHeadRefresh(query, latest.current.keep !== undefined)) {
        void qc.invalidateQueries({ queryKey: query.queryKey, exact: true });
        return;
      }
      void readHead(query).then((joined) => {
        if (!joined && !ctrl.signal.aborted && timer === undefined) later(PAGED_EVENT_GAP_MS);
      });
    };
    const unregister = registerPagedRefresher(qc, hash, () => {
      // A read already due covers this event too.
      if (timer !== undefined) return;
      const wait = last + PAGED_EVENT_GAP_MS - Date.now();
      if (wait > 0) later(wait);
      else eventRead();
    });
    // As TanStack's own: polling only while the page is in view, the focus only for stale data.
    const poll =
      interval === undefined
        ? undefined
        : setInterval(() => {
            if (focusManager.isFocused()) void refresh(false);
          }, interval);
    // A refetch can succeed with identical pages, leaving every observed result field unchanged.
    // Clear the head-read error on the cache's success notification in that case too.
    const unsubscribeCache = qc.getQueryCache().subscribe((event) => {
      if (event.type !== "updated" || event.action.type !== "success" || event.query.queryHash !== hash) return;
      const completed = event.query.state.dataUpdateCount;
      setFailed((previous) => previous?.query === event.query && previous.updateCount < completed ? null : previous);
    });
    const unsubscribe = focusManager.subscribe((focused) => {
      if (focused) void refresh(true);
    });
    return () => {
      ctrl.abort();
      retryHeadRef.current = null;
      clearInterval(poll);
      clearTimeout(timer);
      unregister();
      unsubscribeCache();
      unsubscribe();
    };
  }, [qc, hash, interval]);
  const cached = qc.getQueryCache().get(hash);
  // Read `q.error` unconditionally so TanStack's tracked observer always re-renders on error changes.
  const queryError = q.error;
  const refreshError =
    !q.isFetchNextPageError &&
    failed &&
    cached &&
    failed.hash === hash &&
    failed.query === cached &&
    failed.updateCount === cached.state.dataUpdateCount &&
    failed.errorCount === cached.state.errorUpdateCount
      ? failed.error
      : null;
  const wrapRefetch = bounded && !q.isFetchNextPageError;
  if (!refreshError && !wrapRefetch) return q;
  return new Proxy(q, {
    get(target, prop) {
      if (prop === "error") return refreshError ?? queryError;
      if (prop === "refetch" && wrapRefetch) {
        return () =>
          retryHeadRef.current
            ? retryHeadRef.current().then((ran) => (ran ? undefined : target.refetch()))
            : target.refetch();
      }
      return Reflect.get(target, prop, target) as unknown;
    },
  });
}
