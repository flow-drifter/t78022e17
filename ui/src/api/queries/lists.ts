// Feeds, feed providers, bundles, browser lists and reference bundles. (Lists area.)
import { useQuery } from "@tanstack/react-query";
import { client, unwrap } from "../http";
import { ordered } from "../order";
import { fetchAllPages } from "../entities";
import type { FeedStatus, ProviderStatus } from "../types";
import { qk } from "./keys";

export function useFeedStatuses(refetchInterval?: number) {
  return useQuery({
    refetchInterval,
    queryKey: qk.feedStatus,
    queryFn: ({ signal }) =>
      fetchAllPages<FeedStatus>((cursor) =>
        unwrap(client.GET("/api/ui/v1/feed-status", { params: { query: { cursor, limit: 500 } }, signal })),
      ),
  });
}

/**
 * Every feed's status, as `useFeedStatuses` gives it, with when each read was sent (api/order.ts):
 * for a view that ends a held run report by it (a feed isn't `busy` once its run ended). Its own
 * query, since its answers are never replaced by an equal earlier one (`structuralSharing: false`).
 */
export function useFeedStatusesRead() {
  return useQuery({
    queryKey: qk.feedStatusRead,
    queryFn: ordered((signal) =>
      fetchAllPages<FeedStatus>((cursor) => unwrap(client.GET("/api/ui/v1/feed-status", { params: { query: { cursor, limit: 500 } }, signal }))),
    ),
    structuralSharing: false,
  });
}

export function useProviderStatuses() {
  return useQuery({
    queryKey: qk.providerStatus,
    queryFn: ({ signal }) =>
      fetchAllPages<ProviderStatus>((cursor) =>
        unwrap(client.GET("/api/ui/v1/feed-provider-status", { params: { query: { cursor, limit: 500 } }, signal })),
      ),
  });
}

export function useReviewQueue() {
  return useQuery({
    queryKey: qk.review,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feed-providers-review", { signal })),
  });
}

export function useDownloadModules(opts: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: qk.downloadModules,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/download-modules", { signal })),
    staleTime: Infinity,
    enabled: opts.enabled ?? true,
  });
}

export function useBundleStatuses() {
  return useQuery({
    queryKey: qk.bundleStatus,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/bundle-status", { signal })),
  });
}

export function useBrowserLists() {
  return useQuery({
    queryKey: qk.browserLists,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/browser-lists", { signal })),
  });
}

export function useSafetyFindingsByReference() {
  return useQuery({
    queryKey: qk.safety_findings_by_reference,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/safety-findings", { signal })),
  });
}
