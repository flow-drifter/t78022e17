// Query log totals, paginated log reads, active devices, UniFi inventory, and profile reach.
import { keepPreviousData, useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { client, unwrap } from "../http";
import type { components } from "../schema";
import type { LogRecord, Page, QueryParams } from "../types";
import { qk } from "./keys";
import type { MetricsTimeRange } from "./metrics";

export type LogTotalsView = components["schemas"]["LogTotals"];
export type LogTotalsFilter = Omit<QueryParams<"getLogTotals">, "window">;
export type LogsPageFilter = Omit<QueryParams<"searchLogs">, "cursor">;
/** What a list of log records is about, apart from its time window. */
export type LogsScope = Omit<LogsPageFilter, "from" | "to">;
export type SeenDevicesFilter = Omit<QueryParams<"listDevices">, "cursor">;

const DISABLED_LOG_TOTALS_KEY = ["logs", "totals", "disabled"] as const;
const DISABLED_LOGS_LIST_KEY = ["logs", "list", "disabled"] as const;

/**
 * Totals, decision breakdown, time buckets, and optional top lists from `GET /api/ui/v1/logs/totals`.
 * Pass `null` when a required filter is unavailable so this query never shares an unfiltered cache entry.
 */
export function useLogTotals(
  filter: LogTotalsFilter | null,
  opts: { enabled?: boolean; keepPrevious?: boolean } = {},
) {
  return useQuery({
    queryKey: filter ? qk.logTotals(filter) : DISABLED_LOG_TOTALS_KEY,
    queryFn: ({ signal }) => {
      if (!filter) throw new Error("log totals filter is required");
      return unwrap(client.GET("/api/ui/v1/logs/totals", { params: { query: filter }, signal }));
    },
    enabled: (opts.enabled ?? true) && filter !== null,
    placeholderData: (previous, previousQuery) => {
      const shown = previousQuery?.queryKey[2];
      if (!opts.keepPrevious || !filter || typeof shown !== "object") return undefined;
      return logsScopeKey(shown) === logsScopeKey(filter) ? previous : undefined;
    },
  });
}

/** A log list filter apart from its time window, to compare. */
function logsScopeKey(filter: object): string {
  return JSON.stringify({ ...filter, from: undefined, to: undefined });
}

/**
 * Cursor-paginated query log records from `GET /api/ui/v1/logs`. `keepPrevious` shows the earlier
 * window's records while another window of the same scope loads.
 */
export function useLogsPage(
  filter: LogsPageFilter | null,
  opts: { enabled?: boolean; limit?: number; keepPrevious?: boolean } = {},
) {
  const limit = opts.limit ?? filter?.limit ?? 25;
  return useInfiniteQuery({
    enabled: (opts.enabled ?? true) && filter !== null,
    queryKey: filter ? qk.logs({ ...filter, limit }) : DISABLED_LOGS_LIST_KEY,
    queryFn: ({ pageParam, signal }) => {
      if (!filter) throw new Error("logs filter is required");
      return unwrap(
        client.GET("/api/ui/v1/logs", {
          params: { query: { ...filter, cursor: pageParam, limit } },
          signal,
        }),
      ) as Promise<Page<LogRecord>>;
    },
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: (previous, previousQuery) => {
      const shown = previousQuery?.queryKey[2];
      if (!opts.keepPrevious || !filter || typeof shown !== "object") return undefined;
      return logsScopeKey(shown) === logsScopeKey({ ...filter, limit }) ? previous : undefined;
    },
  });
}

/** Single-page devices summary observed in retained query logs over a time range (`GET /api/ui/v1/devices`). */
export function useSeenDevices(
  filter: SeenDevicesFilter,
  opts: { enabled?: boolean; keepPrevious?: boolean } = {},
) {
  return useQuery({
    queryKey: qk.devices(filter),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/devices", { params: { query: filter }, signal })),
    enabled: opts.enabled ?? true,
    placeholderData: opts.keepPrevious ? keepPreviousData : undefined,
  });
}

/** Cursor-paginated devices observed in retained query logs (`GET /api/ui/v1/devices`). */
export function useSeenDevicesPages(
  filter: SeenDevicesFilter,
  opts: { enabled?: boolean; limit?: number; keepPrevious?: boolean } = {},
) {
  const limit = opts.limit ?? filter.limit ?? 1000;
  return useInfiniteQuery({
    enabled: opts.enabled ?? true,
    queryKey: qk.devices({ ...filter, limit, paged: true }),
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/devices", {
          params: { query: { ...filter, cursor: pageParam, limit } },
          signal,
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: opts.keepPrevious ? keepPreviousData : undefined,
  });
}

/** Observed protection history for one controller-identified device (`GET /api/ui/v1/devices/{id}/protection`). */
export function useDeviceProtection(
  id: string | undefined,
  range: MetricsTimeRange,
  edge?: string,
  opts: { enabled?: boolean; keepPrevious?: boolean } = {},
) {
  return useQuery({
    queryKey: qk.deviceProtection(id ?? "", range.from, range.to, edge),
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/devices/{id}/protection", {
          params: {
            path: { id: id ?? "" },
            query: { from: range.from, to: range.to, ...(edge ? { edge } : {}) },
          },
          signal,
        }),
      ),
    enabled: (opts.enabled ?? true) && Boolean(id),
    placeholderData: opts.keepPrevious ? keepPreviousData : undefined,
  });
}

/** Devices reached by a profile in `[from, to)` (`GET /api/ui/v1/profiles/{id}/reach`). */
export function useProfileReach(
  id: string | undefined,
  range: MetricsTimeRange,
  edge?: string,
  opts: { enabled?: boolean; keepPrevious?: boolean } = {},
) {
  return useQuery({
    queryKey: qk.profileReach(id ?? "", range.from, range.to, edge),
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/profiles/{id}/reach", {
          params: {
            path: { id: id ?? "" },
            query: { from: range.from, to: range.to, ...(edge ? { edge } : {}) },
          },
          signal,
        }),
      ),
    enabled: (opts.enabled ?? true) && Boolean(id),
    placeholderData: opts.keepPrevious ? keepPreviousData : undefined,
  });
}
