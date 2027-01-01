// Lists read a page at a time with "Load more", which show new rows without re-reading every page.
import * as React from "react";
import { focusManager, hashKey, useInfiniteQuery, useQueryClient, type InfiniteData, type QueryClient, type QueryFilters } from "@tanstack/react-query";

/** One page of a list, newest rows first; `next_cursor` reads the page after it. */
export interface ListPage {
  items: unknown[];
  next_cursor?: string | null;
  /** Why lines are missing, on the lists that say (diagnostics). */
  gap?: unknown;
  /** Multiple gap reasons on one page (edge diagnostics). */
  gaps?: unknown[];
  /** Set here, not by core: the page also holds older loaded rows (`withNewest`). */
  joined?: boolean;
}

function mergeGaps(a?: unknown[], b?: unknown[]): unknown[] | undefined {
  if (!a?.length && !b?.length) return a ?? b;
  return [...new Set([...(a ?? []), ...(b ?? [])])];
}

type ListData<P> = InfiniteData<P, string | undefined>;
type Row<P extends ListPage> = P["items"][number];

/** How many pages a paged list's query has loaded. */
export const pagesLoaded = (q: { state: { data: unknown } }) => (q.state.data as Partial<InfiniteData<unknown>> | undefined)?.pages?.length ?? 0;

/**
 * Whether a list holds more than the page core sends first: more pages, or, for one that prunes the
 * rows that left its window, what is left of them in one page. Without `prunes` such a page is read
 * again whole, so that rows removed from its older end go.
 */
const hasOlderRows = (q: { state: { data: unknown } }, prunes: boolean) =>
  pagesLoaded(q) > 1 || (prunes && (q.state.data as InfiniteData<ListPage> | undefined)?.pages[0]?.joined === true);

const hasFailedNextPage = (q: { state: { status: string; fetchMeta: unknown } }) =>
  q.state.status === "error" && Boolean((q.state.fetchMeta as { fetchMore?: unknown } | null)?.fetchMore);

/** The shortest time between two reads of a mounted paged list that its events cause (`refreshPagedLists`). */
export const PAGED_EVENT_GAP_MS = 2_000;

/** How many pages a refresh reads to find the rows already loaded, before the list starts again from what it read. */
export const NEWEST_PAGES_MAX = 5;

/**
 * The loaded pages with the newest ones read again (`newest`): those replace the rows from the top
 * down to the last loaded row they also have (a row there they don't have has left the list); the
 * rows after that one stay, with the pages after them and what their page says of missing lines.
 * Newest pages with nothing after them are the whole list, and ones sharing no row with the loaded
 * pages can't be joined to them: the list is then what was read. Ones without any row but with more
 * after them (a sparse search of an edge's log) say nothing of the loaded rows, which stay; what
 * they say of missing lines goes on the first page.
 */
export function withNewest<P extends ListPage>(
  data: ListData<P>,
  newest: ListData<P>,
  rowKey: (row: Row<NoInfer<P>>) => string,
  joinPage?: (newestLast: P, overlappedPage: P, restItems: Row<NoInfer<P>>[]) => Partial<P>,
): ListData<P> {
  const fresh = new Set(newest.pages.flatMap((p) => p.items.map(rowKey)));
  const shared = (r: Row<P>) => fresh.has(rowKey(r));
  const last = newest.pages.at(-1);
  if (fresh.size === 0 && last?.next_cursor != null) {
    const gap = newest.pages.find((p) => p.gap != null)?.gap;
    const gaps = newest.pages.flatMap((p) => p.gaps ?? []);
    const [first, ...others] = data.pages;
    if (!first || (gap == null && gaps.length === 0)) return data;
    return {
      ...data,
      pages: [
        {
          ...first,
          ...(gap != null ? { gap: first.gap ?? gap } : {}),
          ...(gaps.length > 0 ? { gaps: mergeGaps(first.gaps, gaps) } : {}),
        },
        ...others,
      ],
    };
  }
  const i = data.pages.findLastIndex((p) => p.items.some(shared));
  const page = data.pages[i];
  if (!page || last?.next_cursor == null) return newest;
  const rest = page.items.slice(page.items.findLastIndex(shared) + 1);
  const older = data.pages.slice(i + 1);
  // They reach the last loaded row: Load more goes on from there.
  if (rest.length === 0 && older.length === 0) return newest;
  const mergedGaps = mergeGaps(page.gaps, last.gaps);
  const extra = joinPage ? joinPage(last, page, rest) : undefined;
  return {
    pages: [
      ...newest.pages.slice(0, -1),
      {
        ...last,
        ...extra,
        items: [...last.items, ...rest],
        next_cursor: page.next_cursor,
        gap: page.gap ?? last.gap,
        ...(mergedGaps !== undefined ? { gaps: mergedGaps } : {}),
        joined: true,
      },
      ...older,
    ],
    pageParams: [...newest.pageParams, ...data.pageParams.slice(i + 1)],
  };
}

/** The loaded pages without the rows `keep` turns away. Rows are in time order, so a page that loses one is the list's last: what comes after it has left the window too. */
export function pruned<P extends ListPage>(data: ListData<P>, keep: (row: Row<NoInfer<P>>) => boolean): ListData<P> {
  const i = data.pages.findIndex((p) => !p.items.every(keep));
  const page = data.pages[i];
  if (!page) return data;
  return {
    pages: [...data.pages.slice(0, i), { ...page, items: page.items.filter(keep), next_cursor: null }],
    pageParams: data.pageParams.slice(0, i + 1),
  };
}

/** Reads the newest pages, until one has a loaded row, the list ends, or NEWEST_PAGES_MAX were read. */
async function readNewest<P extends ListPage>(
  data: ListData<P>,
  fetchPage: (cursor: string | undefined, signal: AbortSignal) => Promise<P>,
  rowKey: (row: Row<P>) => string,
  signal: AbortSignal,
): Promise<ListData<P>> {
  const loaded = new Set(data.pages.flatMap((p) => p.items.map(rowKey)));
  const newest: ListData<P> = { pages: [], pageParams: [] };
  let cursor: string | undefined;
  do {
    const page = await fetchPage(cursor, signal);
    newest.pages.push(page);
    newest.pageParams.push(cursor);
    if (page.items.some((r) => loaded.has(rowKey(r)))) break;
    cursor = page.next_cursor ?? undefined;
  } while (cursor !== undefined && newest.pages.length < NEWEST_PAGES_MAX);
  return newest;
}

/**
 * Reads a list's one loaded page (`loaded`) again. A sparse search of an edge's log can answer
 * without any row but with more after it: the pages after it are then read too, up to
 * NEWEST_PAGES_MAX in all, and the first with rows is the list's page. If none has any, `loaded`
 * stays, with what they say of missing lines.
 */
async function readOnlyPage<P extends ListPage>(
  loaded: P | undefined,
  fetchPage: (cursor: string | undefined, signal: AbortSignal) => Promise<P>,
  signal: AbortSignal,
): Promise<P> {
  let page = await fetchPage(undefined, signal);
  if (!loaded?.items.length) return page;
  let gap = page.gap;
  let gaps = page.gaps;
  const moreAfterNone = () => page.items.length === 0 && page.next_cursor != null;
  for (let read = 1; read < NEWEST_PAGES_MAX && moreAfterNone(); read++) {
    page = await fetchPage(page.next_cursor ?? undefined, signal);
    gap ??= page.gap;
    gaps = mergeGaps(gaps, page.gaps);
  }
  const only = moreAfterNone() ? loaded : page;
  const mergedGaps = mergeGaps(only.gaps, gaps);
  if (gap == null && !mergedGaps?.length) return only;
  return {
    ...only,
    ...(gap != null ? { gap: only.gap ?? gap } : {}),
    ...(mergedGaps !== undefined ? { gaps: mergedGaps } : {}),
  };
}

/** The paged lists on screen, and how each is told that rows were added. */
const mounted = new Set<{ qc: QueryClient; hash: string; onRowsAdded: () => void }>();

/**
 * Refreshes the paged lists matching `filters` after an event that says rows were added: a list on
 * screen reads its newest rows, at most once per PAGED_EVENT_GAP_MS (an event within it, or while a
 * read is out, reads once after it), so no read cancels another. Lists nobody shows are only marked
 * stale.
 */
export function refreshPagedLists(qc: QueryClient, filters: QueryFilters) {
  for (const query of qc.getQueryCache().findAll(filters)) {
    const shown = [...mounted].filter((l) => l.qc === qc && l.hash === query.queryHash);
    if (shown.length === 0) void qc.invalidateQueries({ queryKey: query.queryKey, exact: true });
    for (const l of shown) l.onRowsAdded();
  }
}

/** Forgets every paged list's rows and reads the ones on screen from the top: core's data was replaced, and old rows must not stay beside new ones. */
export function resetPagedLists(qc: QueryClient) {
  void qc.resetQueries({ predicate: isPagedList });
}

/**
 * Reads every loaded page of the infinite list under `queryKey` again once it was marked changed
 * with more than one page loaded (which an event only marks: api/events.ts), at most once per
 * `gapMs`: during a storm of events each would otherwise send a request for every page. All pages
 * are read, not the first alone, since a change can be anywhere in the list.
 */
export function useLoadedPagesRefresh(queryKey: readonly unknown[], gapMs: number) {
  const qc = useQueryClient();
  const hash = hashKey(queryKey);
  React.useEffect(() => {
    // Whether a change was marked after the last read of the whole list was sent: by order, not by time.
    let seq = 0;
    let marked = 0;
    let sent = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const read = () => {
      timer = undefined;
      const query = qc.getQueryCache().get(hash);
      if (!query || marked < sent || pagesLoaded(query) <= 1) return;
      // A read that is out (a next page, or one sent before the change) does not cover it: after it.
      if (query.state.fetchStatus !== "idle") timer = setTimeout(read, 1_000);
      else void qc.refetchQueries({ queryKey: query.queryKey, exact: true });
    };
    const unsubscribe = qc.getQueryCache().subscribe((e) => {
      if (e.type !== "updated" || e.query.queryHash !== hash) return;
      if (e.action.type === "fetch" && !e.action.meta?.fetchMore) sent = ++seq;
      if (e.action.type !== "invalidate") return;
      marked = ++seq;
      if (timer === undefined && pagesLoaded(e.query) > 1) timer = setTimeout(read, Math.max(0, e.query.state.dataUpdatedAt + gapMs - Date.now()));
    });
    return () => {
      unsubscribe();
      clearTimeout(timer);
    };
  }, [qc, hash, gapMs]);
}

/** Whether a query is a `usePagedList`'s. */
export const isPagedList = (q: { meta?: Record<string, unknown> }) => q.meta?.pagedList === true;

/** Maximum pages `readRemainingPages` re-reads in one reconciliation pass; older pages reload via Load more. */
const RECONCILE_PAGES_MAX = NEWEST_PAGES_MAX * 2;

/** Reads remaining fresh pages after `newest` up to `targetPages` to reconcile middle evictions. */
async function readRemainingPages<P extends ListPage>(
  newest: ListData<P>,
  targetPages: number,
  fetchPage: (cursor: string | undefined, signal: AbortSignal) => Promise<P>,
  signal: AbortSignal,
): Promise<ListData<P>> {
  const pages = [...newest.pages];
  const pageParams = [...newest.pageParams];
  let cursor = pages.at(-1)?.next_cursor ?? undefined;
  while (cursor !== undefined && pages.length < targetPages) {
    const next = await fetchPage(cursor, signal);
    pages.push(next);
    pageParams.push(cursor);
    cursor = next.next_cursor ?? undefined;
  }
  return { pages, pageParams };
}

/**
 * A list read a page at a time with "Load more", newest rows first, that refreshes by itself: on
 * focus while stale, with `interval` by polling, and on events that add rows (`refreshPagedLists`).
 * With one page loaded that is TanStack's refetch (`readOnlyPage`). With more, only the newest rows
 * are read and joined to the loaded ones (`withNewest`), since a refetch reads every loaded page,
 * one request each; a reconnect, a return to the page once stale, Retry, and Load more after a
 * failed refresh refetch them all, so changes missed anywhere in the list show. The newest rows read join only the data they were read
 * for: if the list changed or another read started meanwhile, they are dropped.
 */
export function usePagedList<P extends ListPage>({
  queryKey,
  fetchPage,
  rowKey,
  keep,
  interval,
  joinPage,
  needsFullReconcile,
}: {
  queryKey: readonly unknown[];
  fetchPage: (cursor: string | undefined, signal: AbortSignal) => Promise<P>;
  rowKey: (row: Row<NoInfer<P>>) => string;
  /** For a time window that moves on: which loaded rows are still in it as a refresh lands. */
  keep?: () => (row: Row<NoInfer<P>>) => boolean;
  interval?: number;
  /** Merges page-scoped metadata (such as evidence answers) when `withNewest` joins two pages. */
  joinPage?: (newestLast: P, overlappedPage: P, restItems: Row<NoInfer<P>>[]) => Partial<P>;
  /** Returns true when middle evictions may have removed rows from older loaded pages. */
  needsFullReconcile?: (prev: ListData<P>, newest: ListData<P>, joined: ListData<P>) => boolean;
}) {
  const qc = useQueryClient();
  const hash = hashKey(queryKey);
  const prunes = keep !== undefined;
  const q = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) => {
      const data = qc.getQueryData<ListData<P>>(queryKey);
      if (pageParam !== undefined || data?.pages.length !== 1) return fetchPage(pageParam, signal);
      const inWindow = keep?.();
      const [loaded] = (inWindow ? pruned(data, inWindow) : data).pages;
      return readOnlyPage(loaded, fetchPage, signal);
    },
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p) => p.next_cursor ?? undefined,
    refetchOnWindowFocus: (query) => !hasOlderRows(query, prunes) && !hasFailedNextPage(query),
    refetchInterval: (query) => (!hasOlderRows(query, prunes) && !hasFailedNextPage(query) && interval) || false,
    meta: { pagedList: true },
  });
  const latest = React.useRef({ fetchPage, rowKey, keep, joinPage, needsFullReconcile });
  React.useEffect(() => {
    latest.current = { fetchPage, rowKey, keep, joinPage, needsFullReconcile };
  });
  // A failed read of the newest rows: the list's error until its data next changes.
  const [failed, setFailed] = React.useState<{ error: Error; data: unknown; at: number }>();

  React.useEffect(() => {
    const ctrl = new AbortController();
    const find = () => qc.getQueryCache().get<P, Error, ListData<P>>(hash);
    let reading = false;
    let readAt = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;

    /** Reads the newest rows; false when the list was busy or changed meanwhile, so they were not joined to it. */
    const refresh = async (): Promise<boolean> => {
      const query = find();
      if (!query) return true;
      if (reading || query.state.fetchStatus !== "idle") return false;
      readAt = Date.now();
      // A failed read of every page is made again: the newest rows alone would clear its error with older ones still unread.
      const failedWhole = query.state.status === "error" && !query.state.fetchMeta?.fetchMore;
      // Keep a failed Load more visible for Retry on 1-page and multi-page lists alike;
      // drop the background refresh instead of overwriting the error or rescheduling in a loop.
      if (hasFailedNextPage(query)) return true;
      if (!query.state.data || failedWhole || !hasOlderRows(query, prunes)) {
        void qc.refetchQueries({ queryKey: query.queryKey, exact: true });
        return true;
      }
      const before = query.state;
      const { fetchPage, rowKey, keep, joinPage, needsFullReconcile } = latest.current;
      const unchanged = () => !ctrl.signal.aborted && find() === query && query.state === before;
      reading = true;
      try {
        const newest = await readNewest(query.state.data, fetchPage, rowKey, ctrl.signal);
        if (!unchanged()) return false;
        const joined = withNewest(query.state.data, newest, rowKey, joinPage);
        const reconciled = needsFullReconcile?.(query.state.data, newest, joined)
          ? await readRemainingPages(
              newest,
              Math.min(query.state.data.pages.length, RECONCILE_PAGES_MAX),
              fetchPage,
              ctrl.signal,
            )
          : joined;
        if (!unchanged()) return false;
        qc.setQueryData(query.queryKey, keep ? pruned(reconciled, keep()) : reconciled);
      } catch (e) {
        if (!unchanged()) return false;
        setFailed({ error: e instanceof Error ? e : new Error(String(e)), data: before.data, at: before.dataUpdatedAt });
      } finally {
        reading = false;
      }
      return true;
    };

    const refreshIn = (ms: number) => {
      timer ??= setTimeout(() => {
        timer = undefined;
        void refresh().then((done) => {
          if (!done && !ctrl.signal.aborted) refreshIn(PAGED_EVENT_GAP_MS);
        });
      }, ms);
    };
    const entry = { qc, hash, onRowsAdded: () => refreshIn(Math.max(0, readAt + PAGED_EVENT_GAP_MS - Date.now())) };
    mounted.add(entry);

    // TanStack's own focus refetch and polling, for a list with older rows loaded.
    const refreshPages = () => {
      const query = find();
      if (query && hasOlderRows(query, prunes)) void refresh();
    };
    const poll = interval ? setInterval(() => focusManager.isFocused() && refreshPages(), interval) : undefined;
    const unsubscribe = focusManager.subscribe((focused) => {
      if (focused && find()?.isStale()) refreshPages();
    });
    return () => {
      ctrl.abort();
      mounted.delete(entry);
      clearTimeout(timer);
      clearInterval(poll);
      unsubscribe();
    };
  }, [qc, hash, interval, prunes]);

  const refreshError = failed && failed.data === q.data && failed.at === q.dataUpdatedAt ? failed.error : null;
  // A failed refresh of the loaded pages stands until they are read again: a next page read alone
  // would clear its error while rows missed above it stay missing. Load more then reads them again
  // instead; the next Load more goes on from them. A failed next page retries its own cursor.
  const loadedPagesFailed = (q.error != null && !q.isFetchNextPageError) || refreshError != null;
  const { refetch, fetchNextPage: readNextPage } = q;
  const fetchNextPage = () => (loadedPagesFailed ? refetch() : readNextPage());
  return {
    data: q.data,
    error: q.error ?? refreshError,
    isFetchNextPageError: q.isFetchNextPageError,
    hasNextPage: q.hasNextPage,
    isFetching: q.isFetching,
    /** A read waits to be sent, as the browser is offline. */
    isPaused: q.isPaused,
    // Load more reads the loaded pages again after a failed refresh.
    isFetchingNextPage: q.isFetchingNextPage || (loadedPagesFailed && q.isFetching),
    refetch,
    fetchNextPage,
  };
}
