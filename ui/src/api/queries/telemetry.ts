// Query log totals, paginated log reads, active devices, UniFi inventory, and profile reach.
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { client, unwrap } from "../http";
import { ApiError, isNotAvailable } from "../errors";
import type { components } from "../schema";
import type { LogRecord, Page, QueryParams } from "../types";
import { qk } from "./keys";
import type { MetricsTimeRange } from "./metrics";

export type LogTotalsView = components["schemas"]["LogTotals"];
export type DeviceListView = components["schemas"]["DeviceList"];
export type ProfileReachView = components["schemas"]["Reach"];
export type UnifiClientView = components["schemas"]["ClientView"];
export type UnifiDeviceView = components["schemas"]["DeviceView"];

export type LogTotalsFilter = Omit<QueryParams<"getLogTotals">, "window">;
export type LogsPageFilter = Omit<QueryParams<"searchLogs">, "cursor">;
export type SeenDevicesFilter = Omit<QueryParams<"listDevices">, "cursor">;

function shouldRetryRead(count: number, e: unknown): boolean {
  if (isNotAvailable(e)) return false;
  if (e instanceof ApiError && (e.status === 400 || e.status === 404 || e.status === 422)) return false;
  return count < 2;
}

/** Totals, decision breakdown, time buckets, and optional top lists from `GET /api/ui/v1/logs/totals`. */
export function useLogTotals(filter: LogTotalsFilter, opts: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: qk.logTotals(filter),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/logs/totals", { params: { query: filter }, signal })),
    enabled: opts.enabled ?? true,
    retry: shouldRetryRead,
  });
}

/** Cursor-paginated query log records from `GET /api/ui/v1/logs`. */
export function useLogsPage(filter: LogsPageFilter, opts: { enabled?: boolean; limit?: number } = {}) {
  const limit = opts.limit ?? filter.limit ?? 25;
  return useInfiniteQuery({
    enabled: opts.enabled ?? true,
    queryKey: qk.logs({ ...filter, limit }),
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/logs", {
          params: { query: { ...filter, cursor: pageParam, limit } },
          signal,
        }),
      ) as Promise<Page<LogRecord>>,
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    retry: shouldRetryRead,
  });
}

/** Devices observed in retained query logs over a time range (`GET /api/ui/v1/devices`). */
export function useSeenDevices(filter: SeenDevicesFilter, opts: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: qk.devices(filter),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/devices", { params: { query: filter }, signal })),
    enabled: opts.enabled ?? true,
    retry: shouldRetryRead,
  });
}

/** UniFi client snapshots from Core (`GET /api/ui/v1/unifi/clients`). */
export function useUnifiClients(opts: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: qk.unifiClients,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/clients", { signal })),
    enabled: opts.enabled ?? true,
    retry: shouldRetryRead,
  });
}

/** UniFi device snapshots (including gateways) from Core (`GET /api/ui/v1/unifi/devices`). */
export function useUnifiDevices(opts: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: qk.unifiDevices,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/devices", { signal })),
    enabled: opts.enabled ?? true,
    retry: shouldRetryRead,
  });
}

/** Devices reached by a profile in `[from, to)` (`GET /api/ui/v1/profiles/{id}/reach`). */
export function useProfileReach(
  id: string | undefined,
  range: MetricsTimeRange,
  edge?: string,
  opts: { enabled?: boolean } = {},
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
    retry: shouldRetryRead,
  });
}

/** Device or profile query summary (`GET /api/ui/v1/query-summary`). */
export function useQuerySummary(
  subject: { device?: string; profile?: string },
  range: MetricsTimeRange,
  edge?: string,
  opts: { enabled?: boolean } = {},
) {
  const active = Boolean(subject.device || subject.profile);
  const { from, to } = range;
  return useQuery({
    queryKey: [...qk.querySummary, subject, from, to, edge ?? "all"],
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/query-summary", {
          params: {
            query: {
              ...subject,
              from,
              to,
              ...(edge ? { edge } : {}),
            },
          },
          signal,
        }),
      ),
    enabled: (opts.enabled ?? true) && active,
    retry: shouldRetryRead,
  });
}
