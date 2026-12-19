// Upstreams, upstream groups, proxy probes, and DNSSEC audit queues/history.
import { useMutation, useQuery } from "@tanstack/react-query";
import { client, request, unwrap } from "../http";
import type {
  DnssecQueue,
  DnssecResult,
  Page,
  ProxyTestResult,
  ResolvedView,
  UpstreamGroupHealth,
  UpstreamHealth,
  UpstreamPresetInfo,
} from "../types";
import { qk } from "./keys";

export function useUpstreamPresets(enabled = true) {
  return useQuery({
    queryKey: qk.upstreamPresets,
    queryFn: ({ signal }): Promise<UpstreamPresetInfo[]> =>
      unwrap(client.GET("/api/ui/v1/upstream-presets", { signal })),
    staleTime: Infinity,
    enabled,
  });
}

export function useUpstreamGroupPresets(enabled = true) {
  return useQuery({
    queryKey: qk.upstreamGroupPresets,
    queryFn: ({ signal }): Promise<UpstreamPresetInfo[]> =>
      unwrap(client.GET("/api/ui/v1/upstream-group-presets", { signal })),
    staleTime: Infinity,
    enabled,
  });
}

export function useUpstreamResolved(id: string | undefined) {
  return useQuery({
    queryKey: qk.upstreamResolved(id ?? ""),
    queryFn: ({ signal }): Promise<ResolvedView> =>
      unwrap(client.GET("/api/ui/v1/upstreams/{id}/resolved", { params: { path: { id: id ?? "" } }, signal })),
    enabled: Boolean(id),
  });
}

export function useUpstreamGroupResolved(id: string | undefined) {
  return useQuery({
    queryKey: qk.upstreamGroupResolved(id ?? ""),
    queryFn: ({ signal }): Promise<ResolvedView> =>
      unwrap(client.GET("/api/ui/v1/upstream-groups/{id}/resolved", { params: { path: { id: id ?? "" } }, signal })),
    enabled: Boolean(id),
  });
}

export function resolveUpstreamDraft(body: Record<string, unknown>, signal?: AbortSignal): Promise<ResolvedView> {
  return request<ResolvedView>("POST", "/upstream-drafts/resolve", { body, signal });
}

export function resolveUpstreamGroupDraft(body: Record<string, unknown>, signal?: AbortSignal): Promise<ResolvedView> {
  return request<ResolvedView>("POST", "/upstream-group-drafts/resolve", { body, signal });
}

export function useUpstreamHealth(id: string | undefined, sender: string) {
  return useQuery({
    queryKey: qk.upstreamHealth(id ?? "", sender),
    queryFn: ({ signal }): Promise<UpstreamHealth> =>
      unwrap(
        client.GET("/api/ui/v1/upstreams/{id}/health", {
          params: { path: { id: id ?? "" }, query: { sender } },
          signal,
        }),
      ),
    enabled: Boolean(id),
  });
}

export function useUpstreamGroupHealth(id: string | undefined, sender: string) {
  return useQuery({
    queryKey: qk.upstreamGroupHealth(id ?? "", sender),
    queryFn: ({ signal }): Promise<UpstreamGroupHealth> =>
      unwrap(
        client.GET("/api/ui/v1/upstream-groups/{id}/health", {
          params: { path: { id: id ?? "" }, query: { sender } },
          signal,
        }),
      ),
    enabled: Boolean(id),
  });
}

export function useTestProxy() {
  return useMutation({
    mutationFn: (id: string): Promise<ProxyTestResult> =>
      unwrap(client.POST("/api/ui/v1/proxies/{id}/test", { params: { path: { id } } })),
  });
}

export function useDnssecQueue(enabled = true) {
  return useQuery({
    queryKey: qk.dnssecQueue,
    queryFn: ({ signal }): Promise<DnssecQueue> =>
      unwrap(client.GET("/api/ui/v1/dnssec/queue", { params: { query: { limit: 50 } }, signal })),
    enabled,
  });
}

export type DnssecOutcomeFilter = "all" | "secure" | "insecure" | "bogus" | "indeterminate";

export function useRecentDnssecResults(outcome: DnssecOutcomeFilter = "all", limit = 15, enabled = true) {
  return useQuery({
    queryKey: [...qk.dnssecResults, outcome, limit] as const,
    queryFn: ({ signal }): Promise<Page<DnssecResult>> =>
      request<Page<DnssecResult>>("GET", "/dnssec/results", {
        query: {
          limit,
          ...(outcome === "all" ? {} : { outcome }),
        },
        signal,
      }),
    enabled,
  });
}
