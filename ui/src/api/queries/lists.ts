// Feeds, feed providers, bundles, browser lists, trials and reference bundles. (Lists area.)
import {
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
  type Query,
  type QueryClient,
} from "@tanstack/react-query";
import { ApiError } from "../errors";
import { client, request, unwrap } from "../http";
import { ordered, stampOrder } from "../order";
import { fetchAllPages } from "../entities";
import type { ExportSize } from "../schema";
import type {
  ApplyFilesRequest,
  BundleDetail,
  BundleSafetyFindings,
  Discoveries,
  FeedDailySummary,
  FeedStatus,
  FileFormatProbe,
  Imported,
  ListingPage,
  ProviderStatus,
  QueryParams,
  ResolvedView,
  ReviewBody,
  Reviewed,
  RunDetail,
  SaveResult,
  SkippedPage,
  SuricataCoveragePage,
  TrialOutcome,
  TrialResults,
} from "../types";
import { withSubdomainsReview } from "../subdomains-review";
import { entityWrite, invalidateConfig, invalidateProviders, refreshConfig } from "./entities";
import { qk } from "./keys";

export function useFeedStatuses(refetchInterval?: number, opts: { enabled?: boolean } = {}) {
  return useQuery({
    refetchInterval,
    enabled: opts.enabled ?? true,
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

export function useFeedStatus(id: string | undefined, opts?: { enabled?: boolean; refetchInterval?: number | false }) {
  return useQuery({
    queryKey: qk.feed(id ?? "", "status"),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feeds/{id}/status", { params: { path: { id: id ?? "" } }, signal })),
    enabled: Boolean(id) && (opts?.enabled ?? true),
    refetchInterval: opts?.refetchInterval ?? false,
  });
}

/** What uses a feed, by effect: profiles and lookup providers. */
export function useFeedUses(id: string) {
  return useQuery({
    queryKey: qk.feedUses(id),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feeds/{id}/uses", { params: { path: { id } }, signal })),
  });
}

export function useFeedRuns(
  id: string | undefined,
  query?: QueryParams<"listFeedRuns">,
  opts?: { enabled?: boolean; refetchInterval?: number | false },
) {
  return useQuery({
    queryKey: [...qk.feed(id ?? "", "runs"), query] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/feeds/{id}/runs", { params: { path: { id: id ?? "" }, query }, signal })),
    enabled: Boolean(id) && (opts?.enabled ?? true),
    refetchInterval: opts?.refetchInterval ?? false,
  });
}

export function useFeedRun(id: string | undefined, run: number | undefined) {
  return useQuery({
    queryKey: qk.feed(id ?? "", `run:${run ?? ""}`),
    queryFn: ({ signal }): Promise<RunDetail> =>
      unwrap(
        client.GET("/api/ui/v1/feeds/{id}/runs/{run}", {
          params: { path: { id: id ?? "", run: run ?? 0 } },
          signal,
        }),
      ),
    enabled: Boolean(id && run !== undefined),
    retry: false,
  });
}

export function useFeedResolved(id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: qk.feedResolved(id ?? ""),
    queryFn: ({ signal }): Promise<ResolvedView> =>
      unwrap(client.GET("/api/ui/v1/feeds/{id}/resolved", { params: { path: { id: id ?? "" } }, signal })),
    enabled: Boolean(id) && enabled,
    retry: false,
  });
}

export function useFeedSummaries(id: string | undefined, query?: { from?: string; to?: string }) {
  return useQuery({
    queryKey: [...qk.feed(id ?? "", "summaries"), query] as const,
    queryFn: ({ signal }): Promise<FeedDailySummary[]> =>
      unwrap(client.GET("/api/ui/v1/feeds/{id}/summaries", { params: { path: { id: id ?? "" }, query }, signal })),
    enabled: Boolean(id),
  });
}

export function useFeedEntries(id: string | undefined, query: QueryParams<"listFeedEntries"> = {}, enabled = true) {
  return useQuery({
    queryKey: [...qk.feed(id ?? "", "entries"), query] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/feeds/{id}/entries", { params: { path: { id: id ?? "" }, query }, signal })),
    enabled: Boolean(id) && enabled,
  });
}

export function useFeedExportSize(id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: qk.feed(id ?? "", "export-size"),
    queryFn: ({ signal }): Promise<ExportSize> =>
      unwrap(client.GET("/api/ui/v1/feeds/{id}/export-size", { params: { path: { id: id ?? "" } }, signal })),
    enabled: Boolean(id) && enabled,
    retry: false,
  });
}

export function useFeedFile(id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: qk.manualFile(id ?? ""),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feeds/{id}/file", { params: { path: { id: id ?? "" } }, signal })),
    enabled: Boolean(id) && enabled,
    retry: false,
  });
}

export function useFeedPresets(enabled = true) {
  return useQuery({
    queryKey: qk.presets,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feed-presets", { signal })),
    enabled,
  });
}

export function useFeedFormats() {
  return useQuery({
    queryKey: qk.feedFormats,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feed-formats", { signal })),
    staleTime: Infinity,
  });
}

export function useProviderResolved(id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: qk.providerResolved(id ?? ""),
    queryFn: ({ signal }): Promise<ResolvedView> =>
      unwrap(client.GET("/api/ui/v1/feed-providers/{id}/resolved", { params: { path: { id: id ?? "" } }, signal })),
    enabled: Boolean(id) && enabled,
    retry: false,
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

export function useProviderStatus(
  id: string | undefined,
  refetchInterval?: number | false | ((query: Query<ProviderStatus>) => number | false | undefined),
) {
  return useQuery({
    queryKey: qk.provider(id ?? "", "status"),
    queryFn: ordered((signal) =>
      unwrap(client.GET("/api/ui/v1/feed-providers/{id}/status", { params: { path: { id: id ?? "" } }, signal })),
    ),
    structuralSharing: false,
    enabled: Boolean(id),
    refetchInterval,
  });
}

export function fetchProviderChecksPage(
  id: string,
  query?: QueryParams<"listFeedProviderChecks">,
  signal?: AbortSignal,
) {
  return unwrap(
    client.GET("/api/ui/v1/feed-providers/{id}/checks", {
      params: { path: { id }, query: query ?? { limit: 50 } },
      signal,
    }),
  );
}

export function useProviderChecks(id: string | undefined) {
  return useQuery({
    queryKey: qk.provider(id ?? "", "checks"),
    queryFn: ({ signal }) => fetchProviderChecksPage(id ?? "", { limit: 50 }, signal),
    enabled: Boolean(id),
  });
}

export function useProviderListing(
  id: string | undefined,
  query: QueryParams<"listFeedProviderListing"> = {},
  enabled = true,
) {
  return useQuery({
    queryKey: [...qk.provider(id ?? "", "listing"), query] as const,
    queryFn: ({ signal }): Promise<ListingPage> =>
      unwrap(client.GET("/api/ui/v1/feed-providers/{id}/listing", { params: { path: { id: id ?? "" }, query }, signal })),
    enabled: Boolean(id) && enabled,
  });
}

export function useProviderSkipped(
  id: string | undefined,
  query: QueryParams<"listFeedProviderSkipped"> = {},
  enabled = true,
) {
  return useQuery({
    queryKey: [...qk.provider(id ?? "", "skipped"), query] as const,
    queryFn: ({ signal }): Promise<SkippedPage> =>
      unwrap(client.GET("/api/ui/v1/feed-providers/{id}/skipped", { params: { path: { id: id ?? "" }, query }, signal })),
    enabled: Boolean(id) && enabled,
  });
}

export function useProviderDiscoveries(id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: qk.provider(id ?? "", "discoveries"),
    queryFn: ({ signal }): Promise<Discoveries> =>
      unwrap(client.GET("/api/ui/v1/feed-providers/{id}/discoveries", { params: { path: { id: id ?? "" } }, signal })),
    enabled: Boolean(id) && enabled,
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

export function useBundleStatuses(opts: { enabled?: boolean } = {}) {
  return useQuery({
    enabled: opts.enabled ?? true,
    queryKey: qk.bundleStatus,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/bundle-status", { signal })),
  });
}

export function useBundleDetail(
  id: string | undefined,
  refetchInterval?: number | false | ((query: Query<BundleDetail>) => number | false | undefined),
) {
  return useQuery({
    queryKey: qk.bundle(id ?? "", "status"),
    queryFn: ordered((signal) =>
      unwrap(client.GET("/api/ui/v1/bundles/{id}/status", { params: { path: { id: id ?? "" } }, signal })),
    ),
    structuralSharing: false,
    enabled: Boolean(id),
    refetchInterval,
  });
}

export function useInfiniteBundleVersions(id: string | undefined, enabled = true) {
  return useInfiniteQuery({
    queryKey: [...qk.bundle(id ?? "", "versions"), "paged"] as const,
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/bundles/{id}/versions", {
          params: { path: { id: id ?? "" }, query: { cursor: pageParam, limit: 30 } },
          signal,
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: Boolean(id) && enabled,
    retry: false,
  });
}

export function useBundleSafetyFindings(
  id: string | undefined,
  query: QueryParams<"listBundleSafetyFindings"> = {},
  enabled = true,
) {
  return useQuery({
    queryKey: [...qk.bundle(id ?? "", "safety"), query] as const,
    queryFn: ({ signal }): Promise<BundleSafetyFindings> =>
      unwrap(client.GET("/api/ui/v1/bundles/{id}/safety-findings", { params: { path: { id: id ?? "" }, query }, signal })),
    enabled: Boolean(id) && enabled,
  });
}

export function useBundleSuricataCoverage(
  id: string | undefined,
  query: QueryParams<"listBundleSuricataCoverage"> = {},
  enabled = true,
) {
  return useQuery({
    queryKey: [...qk.bundle(id ?? "", "suricata-coverage"), query] as const,
    queryFn: ({ signal }): Promise<SuricataCoveragePage> =>
      unwrap(client.GET("/api/ui/v1/bundles/{id}/suricata-coverage", { params: { path: { id: id ?? "" }, query }, signal })),
    enabled: Boolean(id) && enabled,
    staleTime: 0,
    retry: false,
  });
}

export function useBrowserLists() {
  return useQuery({
    queryKey: qk.browserLists,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/browser-lists", { signal })),
  });
}

export function useBrowserExtensionBuilds() {
  return useQuery({
    queryKey: qk.browserExtension,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/browser-extension", { signal })),
    staleTime: 5 * 60_000,
  });
}

export function useSafetyFindingsByReference(enabled = true) {
  return useQuery({
    queryKey: qk.safety_findings_by_reference,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/safety-findings", { signal })),
    enabled,
  });
}

export type TrialResultsRange =
  | "1h"
  | "6h"
  | "24h"
  | "72h"
  | { hours: number }
  | { from: string; to: string };

const HISTORICAL_RANGE_GRACE_MS = 60_000;

function trialRangeQueryParams(
  range: TrialResultsRange,
): { window?: "1h" | "6h" | "24h" | "72h"; from?: string; to?: string } {
  if (typeof range === "string") return { window: range };
  if ("hours" in range) {
    const now = Date.now();
    return {
      from: new Date(now - range.hours * 3_600_000).toISOString(),
      to: new Date(now).toISOString(),
    };
  }
  return { from: range.from, to: range.to };
}

function trialRangePollMs(
  range: TrialResultsRange,
  enabled: boolean,
  error: unknown,
): number | false {
  if (!enabled) return false;
  if (error instanceof ApiError && error.status >= 400 && error.status < 500) return false;
  if (typeof range === "object" && "to" in range) {
    const toMs = Date.parse(range.to);
    if (Number.isFinite(toMs) && toMs < Date.now() - HISTORICAL_RANGE_GRACE_MS) return false;
  }
  return 10_000;
}

export function useTrialResults(
  profile: string | undefined,
  bundle: string | undefined,
  range: TrialResultsRange = "24h",
  enabled = true,
) {
  return useQuery({
    queryKey: [...qk.trialResults, profile ?? "", bundle ?? "", range] as const,
    queryFn: ({ signal }): Promise<TrialResults> =>
      unwrap(
        client.GET("/api/ui/v1/trial-results", {
          params: {
            query: { profile: profile ?? "", bundle: bundle ?? "", ...trialRangeQueryParams(range) },
          },
          signal,
        }),
      ),
    enabled: Boolean(profile && bundle && enabled),
    refetchInterval: (query) => trialRangePollMs(range, enabled, query.state.error),
  });
}

// ---------------------------------------------------------------------------------------------
// Mutations for providers, feeds, bundles, and single-feed trials

export function useCheckProviderNow() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) =>
      stampOrder(await unwrap(client.POST("/api/ui/v1/feed-providers/{id}/check", { params: { path: { id } } }))),
    onSettled: () => {
      invalidateProviders(qc);
      void qc.invalidateQueries({ queryKey: ["feeds"] });
    },
  });
}

export function useInstallFeedPreset() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => unwrap(client.POST("/api/ui/v1/feed-presets/{id}", { params: { path: { id } } })),
    onSettled: () => {
      invalidateConfig(qc, "feed-providers");
      invalidateConfig(qc, "feeds");
      invalidateConfig(qc, "bundles");
      void qc.invalidateQueries({ queryKey: qk.presets });
    },
  });
}

export function useProbeProviderFiles() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      id,
      files,
      source_version,
    }: {
      id: string;
      files: string[];
      source_version?: string;
    }): Promise<FileFormatProbe[]> =>
      unwrap(
        client.POST("/api/ui/v1/feed-providers/{id}/files/probe", {
          params: { path: { id } },
          body: { files, ...(source_version ? { source_version } : {}) },
        }),
      ),
    onSettled: (_data, _err, vars) => {
      void qc.invalidateQueries({ queryKey: ["feed-providers", vars.id] });
    },
  });
}

export function useApplyProviderFiles() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: ApplyFilesRequest }) =>
      entityWrite("feed-providers", id, () =>
        withSubdomainsReview((accepted) =>
          unwrap(
            client.POST("/api/ui/v1/feed-providers/{id}/files/apply", {
              params: { path: { id } },
              body: accepted ? { ...body, accept_subdomains: true } : body,
            }),
          ),
        ),
      ),
    onSettled: async (_data, _err, vars) => {
      invalidateConfig(qc, "feeds");
      invalidateConfig(qc, "bundles");
      void qc.invalidateQueries({ queryKey: qk.provider(vars.id, "discoveries") });
      void qc.invalidateQueries({ queryKey: qk.review });
      void qc.invalidateQueries({ queryKey: ["alerts"] });
      await refreshConfig(qc, "feed-providers");
    },
  });
}

export function useReviewProviderDiscoveries() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: ReviewBody }): Promise<Reviewed> =>
      entityWrite("feed-providers", id, () =>
        unwrap(
          client.POST("/api/ui/v1/feed-providers/{id}/discoveries/review", {
            params: { path: { id } },
            body,
          }),
        ),
      ),
    onSettled: async (_data, _err, vars) => {
      invalidateConfig(qc, "feeds");
      invalidateConfig(qc, "bundles");
      void qc.invalidateQueries({ queryKey: qk.provider(vars.id, "discoveries") });
      void qc.invalidateQueries({ queryKey: qk.provider(vars.id, "listing") });
      void qc.invalidateQueries({ queryKey: qk.provider(vars.id, "skipped") });
      void qc.invalidateQueries({ queryKey: qk.providerStatus });
      void qc.invalidateQueries({ queryKey: qk.review });
      void qc.invalidateQueries({ queryKey: ["alerts"] });
      await refreshConfig(qc, "feed-providers");
    },
  });
}

export function useAcceptFeedRun() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, run, blob }: { id: string; run: number; blob: string }) =>
      unwrap(client.POST("/api/ui/v1/feeds/{id}/runs/{run}/accept", { params: { path: { id, run } }, body: { blob } })),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["feeds"] });
      void qc.invalidateQueries({ queryKey: ["bundles"] });
      void qc.invalidateQueries({ queryKey: ["alerts"] });
      void qc.invalidateQueries({ queryKey: qk.attention });
    },
  });
}

/** Approves the held replay `approve`, or without one tries a rejected replay again. */
export function useReplayFeedParser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, approve }: { id: string; approve?: number }) =>
      unwrap(
        client.POST("/api/ui/v1/feeds/{id}/parser-replay", {
          params: { path: { id } },
          body: approve === undefined ? {} : { approve },
        }),
      ),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["feeds"] });
      void qc.invalidateQueries({ queryKey: ["bundles"] });
      void qc.invalidateQueries({ queryKey: ["alerts"] });
      void qc.invalidateQueries({ queryKey: qk.attention });
    },
  });
}

export function useDiscardFeedRun() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, run }: { id: string; run: number }) =>
      unwrap(client.POST("/api/ui/v1/feeds/{id}/runs/{run}/discard", { params: { path: { id, run } } })),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["feeds"] });
      void qc.invalidateQueries({ queryKey: ["alerts"] });
      void qc.invalidateQueries({ queryKey: qk.attention });
    },
  });
}

export function useSaveFeedFile() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, content, baseVersion, reviewBroad = false }: { id: string; content: string; baseVersion?: string; reviewBroad?: boolean }): Promise<SaveResult> =>
      entityWrite("feeds", id, () =>
        request<SaveResult>("PUT", `/feeds/${encodeURIComponent(id)}/file`, {
          body: new Blob([content], { type: "text/plain; charset=utf-8" }),
          query: {
            ...(baseVersion ? { base_version: baseVersion } : {}),
            ...(reviewBroad ? { review_broad: true } : {}),
          },
        }),
      ),
    onSettled: (_data, _err, vars) => {
      void qc.invalidateQueries({ queryKey: qk.manualFile(vars.id) });
      void qc.invalidateQueries({ queryKey: ["feeds"] });
      void qc.invalidateQueries({ queryKey: ["bundles"] });
    },
  });
}

export function useAppendFeedLines() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      id,
      lines,
      query,
    }: {
      id: string;
      lines: string[];
      query?: QueryParams<"appendFeedLines">;
    }): Promise<SaveResult> =>
      entityWrite("feeds", id, () =>
        unwrap(
          client.POST("/api/ui/v1/feeds/{id}/file/lines", {
            params: { path: { id }, query },
            body: { lines },
          }),
        ),
      ),
    onSettled: (_data, _err, vars) => {
      void qc.invalidateQueries({ queryKey: qk.manualFile(vars.id) });
      void qc.invalidateQueries({ queryKey: ["feeds"] });
      void qc.invalidateQueries({ queryKey: ["bundles"] });
    },
  });
}

export type ImportFeedQuery = QueryParams<"importIntoFeed"> | QueryParams<"importNewFeed">;

export function useImportFeed() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      id,
      body,
      query,
    }: {
      id?: string;
      body: Blob;
      query?: ImportFeedQuery;
    }): Promise<Imported> => {
      const path = id ? `/feeds/${encodeURIComponent(id)}/import` : "/feeds/import";
      const run = () => request<Imported>("POST", path, { body, query: query as Record<string, string | number | boolean | undefined> });
      return id ? entityWrite("feeds", id, run) : run();
    },
    onSettled: (_data, _err, vars) => {
      if (vars.id) void qc.invalidateQueries({ queryKey: qk.manualFile(vars.id) });
      invalidateConfig(qc, "feeds");
      void qc.invalidateQueries({ queryKey: ["bundles"] });
    },
  });
}

export function useBuildBundleNow() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) =>
      stampOrder(await unwrap(client.POST("/api/ui/v1/bundles/{id}/build", { params: { path: { id } } }))),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["bundles"] });
      void qc.invalidateQueries({ queryKey: qk.jobs });
    },
  });
}

export function useStartProfileTrial() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ profileId, feedId, baseRevision }: { profileId: string; feedId: string; baseRevision?: string }): Promise<TrialOutcome> =>
      entityWrite("profiles", profileId, () =>
        unwrap(
          client.POST("/api/ui/v1/profiles/{id}/trials", {
            params: {
              path: { id: profileId },
              query: baseRevision ? { base_revision: baseRevision } : undefined,
            },
            body: { feed: feedId },
          }),
        ),
      ),
    onSettled: async () => {
      await Promise.all([
        refreshConfig(qc, "profiles"),
        refreshConfig(qc, "bundles"),
        qc.invalidateQueries({ queryKey: qk.trialResults }),
      ]);
    },
  });
}

function trialRevisionQuery(baseRevision?: string, bundleRevision?: string) {
  return {
    ...(baseRevision ? { base_revision: baseRevision } : {}),
    ...(bundleRevision ? { bundle_revision: bundleRevision } : {}),
  };
}

function settleTrialMutation(qc: QueryClient) {
  return Promise.all([
    refreshConfig(qc, "profiles"),
    refreshConfig(qc, "bundles"),
    qc.invalidateQueries({ queryKey: qk.trialResults }),
  ]);
}

export function usePromoteProfileTrial() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      profileId,
      bundleId,
      into,
      baseRevision,
      bundleRevision,
    }: {
      profileId: string;
      bundleId: string;
      into: string;
      baseRevision?: string;
      bundleRevision?: string;
    }): Promise<TrialOutcome> =>
      entityWrite("profiles", profileId, () =>
        withSubdomainsReview((accepted) =>
          unwrap(
            client.POST("/api/ui/v1/profiles/{id}/trials/{bundle}/promote", {
              params: {
                path: { id: profileId, bundle: bundleId },
                query: { ...trialRevisionQuery(baseRevision, bundleRevision), ...(accepted ? { accept_subdomains: true } : {}) },
              },
              body: { into },
            }),
          ),
        ),
      ),
    onSettled: () => settleTrialMutation(qc),
  });
}

export function useKeepProfileTrial() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      profileId,
      bundleId,
      baseRevision,
      bundleRevision,
    }: {
      profileId: string;
      bundleId: string;
      baseRevision?: string;
      bundleRevision?: string;
    }): Promise<TrialOutcome> =>
      entityWrite("profiles", profileId, () =>
        unwrap(
          client.POST("/api/ui/v1/profiles/{id}/trials/{bundle}/keep", {
            params: {
              path: { id: profileId, bundle: bundleId },
              query: trialRevisionQuery(baseRevision, bundleRevision),
            },
          }),
        ),
      ),
    onSettled: () => settleTrialMutation(qc),
  });
}

export function useStopProfileTrial() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      profileId,
      bundleId,
      baseRevision,
      bundleRevision,
    }: {
      profileId: string;
      bundleId: string;
      baseRevision?: string;
      bundleRevision?: string;
    }): Promise<TrialOutcome> =>
      entityWrite("profiles", profileId, () =>
        unwrap(
          client.DELETE("/api/ui/v1/profiles/{id}/trials/{bundle}", {
            params: {
              path: { id: profileId, bundle: bundleId },
              query: trialRevisionQuery(baseRevision, bundleRevision),
            },
          }),
        ),
      ),
    onSettled: () => settleTrialMutation(qc),
  });
}
