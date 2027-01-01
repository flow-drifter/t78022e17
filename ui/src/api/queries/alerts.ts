// Alerts. (Investigate area.)
import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { client, unwrap } from "../http";
import { fetchAllPages, fetchAllPagesWithMeta } from "../entities";
import type { Alert, AlertKindView, Page, QueryParams } from "../types";
import { qk } from "./keys";
import { pagesLoaded, useLoadedPagesRefresh } from "./paged";

/** Refreshes single-page alert views immediately while letting multi-page lists refresh on their own timer. */
export function invalidateAlerts(qc: QueryClient) {
  void qc.invalidateQueries({ queryKey: ["alerts"], predicate: (q) => pagesLoaded(q) <= 1 });
  void qc.invalidateQueries({ queryKey: ["alerts"], predicate: (q) => pagesLoaded(q) > 1, refetchType: "none" });
  void qc.invalidateQueries({ queryKey: qk.attention });
}

/** What needs attention now (`GET /api/ui/v1/attention`): grouped open alerts, waiting counts, watched conditions, and exact counts. */
export function useAttention(opts: { enabled?: boolean; refetchInterval?: number | false } = {}) {
  return useQuery({
    queryKey: qk.attention,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/attention", { signal })),
    enabled: opts.enabled ?? true,
    refetchInterval: opts.refetchInterval,
    refetchIntervalInBackground: false,
  });
}

/** `GET alerts` filters, typed by core's OpenAPI document. */
export type AlertFilter = Omit<QueryParams<"listAlerts">, "cursor" | "limit">;

/**
 * The shortest time between two reads of an alert list with more than one page loaded that `alert`
 * events cause. Core sends up to one event a second, and a read of the list is one request a page.
 */
export const ALERT_PAGES_GAP_MS = 15_000;

/**
 * Core's list of alerts, a page at a time: open before resolved, then critical, warning and info,
 * the newest seen first within each. With one page loaded an `alert`
 * event reads it again at once, as every alert view (api/events.ts). With more, the event only
 * marks the list changed, and the list reads every loaded page again at most once per
 * ALERT_PAGES_GAP_MS: during a storm of alerts each event would otherwise send a request for
 * every page. All pages are read, not the first alone (`usePagedList`): an alert raised again
 * moves up and one resolved or deleted leaves its place, anywhere in the list.
 */
export function useAlerts(filter: AlertFilter, opts: { enabled?: boolean } = {}) {
  const queryKey = qk.alerts(filter);
  useLoadedPagesRefresh(queryKey, ALERT_PAGES_GAP_MS);
  return useInfiniteQuery({
    enabled: opts.enabled,
    queryKey,
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/alerts", {
          params: { query: { ...filter, cursor: pageParam, limit: 100 } },
          signal,
        }),
      ) as Promise<Page<Alert>>,
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
  });
}

/**
 * Core's catalogue of alert kinds (`GET alert-kinds`, one list): each kind's area, how its alerts
 * resolve, whether it is raised from query records and whether it keeps evidence. It changes with
 * core's version, and its delays with the settings: read once, and again after a settings save,
 * a reconnect or an instance recovery (which mark every read stale).
 */
export function useAlertKinds() {
  return useQuery({
    queryKey: qk.alertKinds,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/alert-kinds", { signal })) as Promise<AlertKindView[]>,
    staleTime: Infinity,
    // Many views read it at once (every alert row does): a read that failed is not started again
    // by each one that mounts. It is read again with everything else on a reconnect or a focus.
    retryOnMount: false,
  });
}

/** Exact alert counts (`GET /api/ui/v1/alerts/counts`), shared across navigation, Overview, and Alerts. */
export function useAlertCounts(state?: "open" | "resolved", opts: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: [...qk.alertCounts, state ?? "all"] as const,
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/alerts/counts", {
          params: { query: state ? { state } : {} },
          signal,
        }),
      ),
    enabled: opts.enabled,
    retry: false,
  });
}

/** Single bounded page of highest-priority open alerts (open + severity-first from Core). */
export function useOpenAlertsPreview(limit = 20, enabled = true) {
  return useQuery({
    enabled,
    queryKey: qk.alerts({ state: "open", preview: limit }),
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/alerts", {
          params: { query: { state: "open", limit } },
          signal,
        }),
      ) as Promise<Page<Alert>>,
  });
}

/** Open alerts (all pages, bounded), for counts and dashboard lists. */
export function useOpenAlerts(refetchInterval?: number, enabled = true) {
  return useQuery({
    refetchInterval,
    enabled,
    queryKey: qk.alerts({ state: "open", all: true }),
    queryFn: ({ signal }) =>
      fetchAllPages<Alert>((cursor) =>
        unwrap(client.GET("/api/ui/v1/alerts", { params: { query: { state: "open", cursor, limit: 500 } }, signal })),
      ),
  });
}

/** All alerts (open and resolved, bounded), shared by global search and query details. */
export function useAllAlerts(enabled = true) {
  return useQuery({
    enabled,
    queryKey: qk.alerts({ all: true }),
    queryFn: ({ signal }) =>
      fetchAllPagesWithMeta<Alert>((cursor) =>
        unwrap(client.GET("/api/ui/v1/alerts", { params: { query: { cursor, limit: 500 } }, signal })),
      ),
  });
}

/**
 * The resolved alerts of a filter (bounded), for a search to count in. They are read again each minute and after a change
 * made here, but not at each `alert` event as the lists are: that would be a request for every 500 alerts, up to once a second.
 */
export function useResolvedAlerts(filter: Omit<AlertFilter, "state">, enabled: boolean) {
  return useQuery({
    enabled,
    queryKey: ["resolved-alerts", filter] as const,
    queryFn: ({ signal }) =>
      fetchAllPagesWithMeta<Alert>((cursor) =>
        unwrap(client.GET("/api/ui/v1/alerts", { params: { query: { ...filter, state: "resolved", cursor, limit: 500 } }, signal })),
      ),
    staleTime: 60_000,
    refetchInterval: 60_000,
  });
}

export function useAlertMutation<V>(fn: (v: V) => Promise<unknown>) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["alerts"] });
      void qc.invalidateQueries({ queryKey: ["resolved-alerts"] });
      void qc.invalidateQueries({ queryKey: qk.attention });
      void qc.invalidateQueries({ queryKey: ["allow-grants"] });
    },
  });
}
