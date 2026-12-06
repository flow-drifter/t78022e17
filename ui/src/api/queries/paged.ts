// Lists read a page at a time with "Load more": how they refresh without re-reading every page.
import * as React from "react";
import { focusManager, hashKey, useInfiniteQuery, useQueryClient, type InfiniteData, type QueryClient, type QueryFilters } from "@tanstack/react-query";

/** A list read a page at a time with "Load more" (api.md §7 paging). */
type Paged = { state: { data?: unknown } };

/**
 * Marks a cached first `ListPage` that holds merged rows beyond a single server page (created by
 * `withHead` when `head` was joined with older rows). Keying on `pages[0]` survives TanStack's
 * `fetchNextPage` wrapper replacement and lets `usePagedList` keep head-merge refreshes even when
 * pruning leaves only one merged page, rather than falling back to a single-page refetch that
 * would discard still-valid merged rows.
 */
const mergedHead = new WeakSet<object>();

/**
 * Server `next_cursor` checkpoints absorbed into a cached first `ListPage` (mapping a retained
 * row's `rowKey` to the server cursor immediately after it). When pruning drops rows from a merged
 * first page, the nearest checkpoint before the pruned tail lets `readHead` revalidate the
 * boundary page without hiding late-ingested records.
 */
const headCheckpoints = new WeakMap<object, Map<string, string>>();

/** How many pages a paged list's query has loaded. */
export const pagesLoaded = (q: Paged) => (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.length ?? 0;

function usesHeadRefresh(q: Paged): boolean {
  const pages = (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages;
  if (!pages || pages.length === 0) return false;
  const first = pages[0];
  return pages.length > 1 || (first != null && typeof first === "object" && mergedHead.has(first));
}

/**
 * TanStack's own refresh of a paged list: a refetch reads every loaded page again, one request
 * each, so its focus refetch and polling (`interval`, for changes core sends no event for) run
 * only while one unmerged page is loaded; past that (multiple pages, or a single merged page),
 * `usePagedList` reads the first page alone. Reconnects and most events still refresh every loaded
 * page (api/events.ts); events that only add rows go through `refreshPagedLists`.
 */
export function pagedRefresh(interval?: number) {
  return {
    refetchOnWindowFocus: (q: Paged) => !usesHeadRefresh(q),
    refetchInterval: (q: Paged) => (interval !== undefined && !usesHeadRefresh(q) ? interval : false),
  };
}

/** A page of a list, newest first: each next page starts after the previous page's last row. */
export interface ListPage {
  items: unknown[];
  next_cursor?: string | null;
}

type ListData<P extends ListPage> = InfiniteData<P, string | undefined>;

function copyCheckpoints(source: Map<string, string> | undefined, keptKeys: Set<string>): Map<string, string> | undefined {
  if (!source || source.size === 0) return undefined;
  const next = new Map<string, string>();
  for (const [k, v] of source) {
    if (keptKeys.has(k)) next.set(k, v);
  }
  return next.size > 0 ? next : undefined;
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
  let keptFirstPage = false;
  for (let i = 0; i < data.pages.length; i++) {
    const page = data.pages[i];
    if (!page) continue;
    const items = page.items.filter(keep);
    if (items.length < page.items.length) dropped = true;
    if (items.length > 0) {
      if (i === 0) keptFirstPage = true;
      pages.push(items.length === page.items.length ? page : { ...page, items });
      pageParams.push(data.pageParams[i]);
    }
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
  const origFirst = data.pages[0];
  const nextFirst = pages[0];
  if (keptFirstPage && origFirst && nextFirst && origFirst !== nextFirst) {
    if (mergedHead.has(origFirst)) mergedHead.add(nextFirst);
    const existing = headCheckpoints.get(origFirst);
    if (existing && existing.size > 0) headCheckpoints.set(nextFirst, new Map(existing));
  }
  return { pages, pageParams };
}

function mergeHead<P extends ListPage>(data: ListData<P>, head: P, rowKey: (row: P["items"][number]) => string): ListData<P> {
  const first = data.pageParams[0];
  const alonePage: P = { ...head };
  const alone: ListData<P> = { pages: [alonePage], pageParams: [first] };
  const headTail = head.items.at(-1);
  if (headTail !== undefined && head.next_cursor != null) {
    headCheckpoints.set(alonePage, new Map([[rowKey(headTail), head.next_cursor]]));
  }
  if (head.next_cursor == null) return alone;
  const fresh = new Set(head.items.map(rowKey));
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
      const result: ListData<P> = {
        pages: [mergedPage0, ...data.pages.slice(m + 1)],
        pageParams: [first, ...data.pageParams.slice(m + 1)],
      };
      if (rest.length > 0) mergedHead.add(mergedPage0);
      // Preserve server cursor checkpoints from absorbed pages and the fresh head.
      const origFirst = data.pages[0];
      const combined = new Map<string, string>(origFirst ? headCheckpoints.get(origFirst) : undefined);
      for (let p = 0; p <= m; p++) {
        const absorbed = data.pages[p];
        const tail = absorbed?.items.at(-1);
        if (tail !== undefined && absorbed?.next_cursor != null) {
          combined.set(rowKey(tail), absorbed.next_cursor);
        }
      }
      if (headTail !== undefined) combined.set(rowKey(headTail), head.next_cursor);
      const kept = copyCheckpoints(combined, new Set(mergedItems.map(rowKey)));
      if (kept) headCheckpoints.set(mergedPage0, kept);
      return result;
    }
  }
  return alone;
}

type PrunePlan<P extends ListPage> =
  | { kind: "none" }
  | { kind: "prune" }
  | {
      kind: "revalidate";
      prefixPages: P[];
      prefixParams: (string | undefined)[];
      cursor: string;
      prefixMerged: boolean;
      prefixCheckpoints: Map<string, string> | undefined;
    };

function planPruneRevalidation<P extends ListPage>(
  merged: ListData<P>,
  headLength: number,
  rowKey: (row: P["items"][number]) => string,
  keep: (row: P["items"][number]) => boolean,
): PrunePlan<P> {
  const mergedFirst = merged.pages[0];
  for (let j = 0; j < merged.pages.length; j++) {
    const page = merged.pages[j];
    if (!page) continue;
    const firstDrop = page.items.findIndex((row) => !keep(row));
    if (firstDrop === -1) continue;
    if (j >= 1) {
      const cursor = merged.pageParams[j];
      if (cursor === undefined) return { kind: "prune" };
      const existing = mergedFirst ? headCheckpoints.get(mergedFirst) : undefined;
      return {
        kind: "revalidate",
        prefixPages: merged.pages.slice(0, j),
        prefixParams: merged.pageParams.slice(0, j),
        cursor,
        prefixMerged: mergedFirst !== undefined && mergedHead.has(mergedFirst),
        prefixCheckpoints: existing ? new Map(existing) : undefined,
      };
    }
    // The first pruned row is inside page 0: look back for the nearest server cursor checkpoint
    // before it so we can revalidate from there without discarding still-valid newer rows.
    const checkpoints = mergedFirst ? headCheckpoints.get(mergedFirst) : undefined;
    if (checkpoints) {
      for (let c = firstDrop - 1; c >= 0; c--) {
        const cursor = checkpoints.get(rowKey(page.items[c]));
        if (cursor === undefined) continue;
        const prefixItems = page.items.slice(0, c + 1);
        const prefixPage0: P = { ...page, items: prefixItems, next_cursor: cursor };
        return {
          kind: "revalidate",
          prefixPages: [prefixPage0],
          prefixParams: [merged.pageParams[0]],
          cursor,
          prefixMerged: prefixItems.length > headLength,
          prefixCheckpoints: copyCheckpoints(checkpoints, new Set(prefixItems.map(rowKey))),
        };
      }
    }
    return { kind: "prune" };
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
  const merged = mergeHead(data, head, rowKey);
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
 * list's error (Retry reads every loaded page) until the list's data changes again. Events that
 * add rows read the same way, throttled (`refreshPagedLists`).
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
  const q = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) => fetchPage(pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p) => p.next_cursor ?? undefined,
    ...pagedRefresh(interval),
  });
  const latest = React.useRef({ fetchPage, rowKey, snapshot, keep });
  React.useEffect(() => {
    latest.current = { fetchPage, rowKey, snapshot, keep };
  });
  const hash = hashKey(queryKey);
  const [failed, setFailed] = React.useState<{ hash: string; at: number; error: Error } | null>(null);
  React.useEffect(() => {
    const ctrl = new AbortController();
    let reading = false;
    type Query = NonNullable<ReturnType<typeof find>>;
    const find = () => qc.getQueryCache().get<P, Error, ListData<P>>(hash);
    /** Reads the first page and joins it; false when the list's data changed meanwhile (the read is dropped). */
    const readHead = async (query: Query): Promise<boolean> => {
      reading = true;
      const at = query.state.dataUpdatedAt;
      const superseded = () => query.state.dataUpdatedAt !== at || query.state.fetchStatus !== "idle";
      const snap = latest.current.snapshot ? latest.current.snapshot() : (undefined as S);
      try {
        const head = await latest.current.fetchPage(undefined, ctrl.signal, snap);
        if (superseded()) return false;
        const current = query.state.data;
        if (!current) return false;
        const retain = latest.current.keep?.(snap);
        const merged = mergeHead(current, head, latest.current.rowKey);
        const commit = (result: ListData<P>, isMerged: boolean, checkpoints: Map<string, string> | undefined) => {
          qc.setQueryData<ListData<P>>(query.queryKey, result);
          // TanStack's structural sharing can clone pages[0] into a fresh object; attach metadata
          // to the exact object stored in the cache so polls and fetchNextPage preserve it.
          const committed = query.state.data?.pages[0];
          if (!committed) return;
          if (isMerged) mergedHead.add(committed);
          else mergedHead.delete(committed);
          if (checkpoints && checkpoints.size > 0) headCheckpoints.set(committed, new Map(checkpoints));
          else headCheckpoints.delete(committed);
        };
        const mergedFirst = merged.pages[0];
        if (!retain) {
          commit(merged, mergedFirst !== undefined && mergedHead.has(mergedFirst), mergedFirst ? headCheckpoints.get(mergedFirst) : undefined);
          return true;
        }
        const plan = planPruneRevalidation(merged, head.items.length, latest.current.rowKey, retain);
        if (plan.kind === "none") {
          commit(merged, mergedFirst !== undefined && mergedHead.has(mergedFirst), mergedFirst ? headCheckpoints.get(mergedFirst) : undefined);
          return true;
        }
        if (plan.kind === "prune") {
          const pruned = prunePages(merged, retain);
          const prunedFirst = pruned.pages[0];
          commit(pruned, prunedFirst !== undefined && mergedHead.has(prunedFirst), prunedFirst ? headCheckpoints.get(prunedFirst) : undefined);
          return true;
        }
        // Revalidate from the server cursor immediately before the pruned boundary using the same
        // request snapshot, so late-ingested records and the server's next_cursor are preserved.
        const rawBoundary = await latest.current.fetchPage(plan.cursor, ctrl.signal, snap);
        if (superseded()) return false;
        const boundaryItems = rawBoundary.items.filter(retain);
        const boundary: P =
          boundaryItems.length < rawBoundary.items.length ? { ...rawBoundary, items: boundaryItems, next_cursor: null } : rawBoundary;
        let next: ListData<P>;
        if (boundary.items.length > 0) {
          next = {
            pages: [...plan.prefixPages, boundary],
            pageParams: [...plan.prefixParams, plan.cursor],
          };
        } else {
          const pages = [...plan.prefixPages];
          const last = pages.at(-1);
          if (last) {
            pages[pages.length - 1] = { ...last, next_cursor: boundary.next_cursor ?? null };
          }
          next = { pages, pageParams: [...plan.prefixParams] };
        }
        commit(next, plan.prefixMerged, plan.prefixCheckpoints);
      } catch (e) {
        if (!ctrl.signal.aborted) setFailed({ hash, at, error: e instanceof Error ? e : new Error(String(e)) });
      } finally {
        reading = false;
      }
      return true;
    };
    const refresh = async (onFocus: boolean) => {
      const query = find();
      if (reading || !query || !usesHeadRefresh(query) || query.state.fetchStatus !== "idle" || (onFocus && !query.isStale())) return;
      await readHead(query);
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
      if (!usesHeadRefresh(query)) {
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
    const unsubscribe = focusManager.subscribe((focused) => {
      if (focused) void refresh(true);
    });
    return () => {
      ctrl.abort();
      clearInterval(poll);
      clearTimeout(timer);
      unregister();
      unsubscribe();
    };
  }, [qc, hash, interval]);
  const refreshError = failed && failed.hash === hash && failed.at === q.dataUpdatedAt ? failed.error : null;
  if (!refreshError || q.error) return q;
  return new Proxy(q, {
    get(target, prop) {
      if (prop === "error") return refreshError;
      return Reflect.get(target, prop, target) as unknown;
    },
  });
}
