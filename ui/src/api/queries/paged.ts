// Lists read a page at a time with "Load more": how they refresh without re-reading every page.
import * as React from "react";
import { focusManager, hashKey, useInfiniteQuery, useQueryClient, type InfiniteData, type QueryClient, type QueryFilters } from "@tanstack/react-query";

/** A list read a page at a time with "Load more" (api.md §7 paging). */
type Paged = { state: { data?: unknown } };

/** How many pages a paged list's query has loaded. */
export const pagesLoaded = (q: Paged) => (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.length ?? 0;

/**
 * TanStack's own refresh of a paged list: a refetch reads every loaded page again, one request
 * each, so its focus refetch and polling (`interval`, for changes core sends no event for) run
 * only while one page is loaded; past that, `usePagedList` reads the first page alone. Reconnects
 * and most events still refresh every loaded page (api/events.ts); events that only add rows go
 * through `refreshPagedLists`.
 */
export function pagedRefresh(interval?: number) {
  return {
    refetchOnWindowFocus: (q: Paged) => pagesLoaded(q) <= 1,
    refetchInterval: (q: Paged) => (interval !== undefined && pagesLoaded(q) <= 1 ? interval : false),
  };
}

/** A page of a list, newest first: each next page starts after the previous page's last row. */
export interface ListPage {
  items: unknown[];
  next_cursor?: string | null;
}

type ListData<P extends ListPage> = InfiniteData<P, string | undefined>;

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
    if (items.length > 0) {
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
  return { pages, pageParams };
}

function mergeHead<P extends ListPage>(data: ListData<P>, head: P, rowKey: (row: P["items"][number]) => string): ListData<P> {
  const first = data.pageParams[0];
  const alone = { pages: [head], pageParams: [first] };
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
      return {
        pages: [{ ...head, items: [...head.items, ...rest], next_cursor: next }, ...data.pages.slice(m + 1)],
        pageParams: [first, ...data.pageParams.slice(m + 1)],
      };
    }
  }
  return alone;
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
export function usePagedList<P extends ListPage>({
  queryKey,
  fetchPage,
  rowKey,
  keep,
  interval,
}: {
  queryKey: readonly unknown[];
  fetchPage: (cursor: string | undefined, signal: AbortSignal) => Promise<P>;
  rowKey: (row: NoInfer<P>["items"][number]) => string;
  /** Builds a predicate for rows to keep when a head refresh merges into loaded pages. */
  keep?: (at: number) => ((row: NoInfer<P>["items"][number]) => boolean) | undefined;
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
  const latest = React.useRef({ fetchPage, rowKey, keep });
  React.useEffect(() => {
    latest.current = { fetchPage, rowKey, keep };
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
      const retain = latest.current.keep?.(Date.now());
      try {
        const head = await latest.current.fetchPage(undefined, ctrl.signal);
        if (query.state.dataUpdatedAt !== at || query.state.fetchStatus !== "idle") return false;
        qc.setQueryData<ListData<P>>(query.queryKey, (d) => d && withHead(d, head, latest.current.rowKey, retain));
      } catch (e) {
        if (!ctrl.signal.aborted) setFailed({ hash, at, error: e instanceof Error ? e : new Error(String(e)) });
      } finally {
        reading = false;
      }
      return true;
    };
    const refresh = async (onFocus: boolean) => {
      const query = find();
      if (reading || !query || pagesLoaded(query) <= 1 || query.state.fetchStatus !== "idle" || (onFocus && !query.isStale())) return;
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
      if (pagesLoaded(query) <= 1) {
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
