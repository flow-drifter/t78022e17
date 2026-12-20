// Lookup modules, provider status, resolved defaults, self-tests, flushes, profile scopes, and provider-scoped logs.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { fetchAllPages } from "../entities";
import { client, request, unwrap } from "../http";
import type {
  LogPage,
  LookupFlushed,
  LookupModuleInfo,
  LookupProviderStatus,
  LookupProviderStatusSummary,
  ProfileLookupScopes,
  RequestMade,
  ResolvedView,
  SelfTestView,
} from "../types";
import { qk } from "./keys";

export function useLookupModules(enabled = true) {
  return useQuery({
    queryKey: qk.lookupModules,
    queryFn: ({ signal }): Promise<LookupModuleInfo[]> =>
      unwrap(client.GET("/api/ui/v1/lookup-modules", { signal })),
    staleTime: Infinity,
    enabled,
  });
}

export function useLookupProvidersStatus(refetchInterval?: number, enabled = true) {
  return useQuery({
    queryKey: qk.lookupProviderStatuses,
    queryFn: ({ signal }): Promise<LookupProviderStatusSummary[]> =>
      fetchAllPages<LookupProviderStatusSummary>((cursor) =>
        unwrap(
          client.GET("/api/ui/v1/lookup-provider-status", {
            params: { query: { cursor, limit: 500 } },
            signal,
          }),
        ),
      ),
    enabled,
    refetchInterval,
  });
}

export function useLookupProviderStatus(id: string | undefined, refetchInterval?: number, enabled = true) {
  return useQuery({
    queryKey: qk.lookupProviderStatus(id ?? ""),
    queryFn: ({ signal }): Promise<LookupProviderStatus> =>
      unwrap(
        client.GET("/api/ui/v1/lookup-providers/{id}/status", {
          params: { path: { id: id ?? "" } },
          signal,
        }),
      ),
    enabled: Boolean(id && enabled),
    refetchInterval,
  });
}

export function useProfileLookupScopes(profileId: string | undefined, enabled = true) {
  return useQuery({
    queryKey: qk.profileLookupScopes(profileId ?? ""),
    queryFn: ({ signal }): Promise<ProfileLookupScopes> =>
      unwrap(
        client.GET("/api/ui/v1/profiles/{id}/lookup-scopes", {
          params: { path: { id: profileId ?? "" } },
          signal,
        }),
      ),
    enabled: Boolean(profileId) && enabled,
  });
}

export function useLookupProviderResolved(id: string | undefined) {
  return useQuery({
    queryKey: qk.lookupProviderResolved(id ?? ""),
    queryFn: ({ signal }): Promise<ResolvedView> =>
      unwrap(
        client.GET("/api/ui/v1/lookup-providers/{id}/resolved", {
          params: { path: { id: id ?? "" } },
          signal,
        }),
      ),
    enabled: Boolean(id),
  });
}

export function resolveLookupDraft(
  moduleId: string,
  body: Record<string, unknown>,
  signal?: AbortSignal,
): Promise<ResolvedView> {
  return request<ResolvedView>("POST", `/lookup-modules/${encodeURIComponent(moduleId)}/resolve`, {
    body,
    signal,
  });
}

export function useTestLookupProvider() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string): Promise<SelfTestView> =>
      request<SelfTestView>("POST", `/lookup-providers/${encodeURIComponent(id)}/test`, { body: {} }),
    onSettled: (_data, _err, id) => {
      void qc.invalidateQueries({ queryKey: qk.lookupProviderStatus(id) });
      void qc.invalidateQueries({ queryKey: qk.lookupProviderStatuses });
      void qc.invalidateQueries({ queryKey: qk.config("lookup-providers") });
      void qc.invalidateQueries({ queryKey: qk.attention });
    },
  });
}

export function useFlushLookupProvider() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string): Promise<LookupFlushed> =>
      request<LookupFlushed>("POST", `/lookup-providers/${encodeURIComponent(id)}/flush`, { body: {} }),
    onSettled: (_data, _err, id) => {
      void qc.invalidateQueries({ queryKey: qk.lookupProviderStatus(id) });
      void qc.invalidateQueries({ queryKey: qk.lookupProviderStatuses });
      void qc.invalidateQueries({ queryKey: qk.config("lookup-providers") });
      void qc.invalidateQueries({ queryKey: qk.attention });
    },
  });
}

export function useFlushEdgeLookup() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ edgeId, providerId }: { edgeId: string; providerId: string }): Promise<RequestMade> =>
      unwrap(
        client.POST("/api/ui/v1/edges/{id}/flush", {
          params: { path: { id: edgeId } },
          body: { provider: providerId },
        }),
      ),
    onSettled: (_data, _err, { edgeId, providerId }) => {
      void qc.invalidateQueries({ queryKey: qk.lookupProviderStatus(providerId) });
      void qc.invalidateQueries({ queryKey: qk.lookupProviderStatuses });
      void qc.invalidateQueries({ queryKey: qk.edgeStatus(edgeId) });
    },
  });
}

export function useLookupProviderLogs(providerId: string | undefined, limit = 10) {
  return useQuery({
    queryKey: [...qk.lookupProviderLogs(providerId ?? ""), limit] as const,
    queryFn: ({ signal }): Promise<LogPage> =>
      unwrap(
        client.GET("/api/ui/v1/logs", {
          params: { query: { lookup_provider: providerId, limit } },
          signal,
        }),
      ),
    enabled: Boolean(providerId),
  });
}
