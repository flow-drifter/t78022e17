import { queryOptions, useMutation, useQuery, useQueryClient, type Query, type QueryClient } from "@tanstack/react-query";
import { fetchAllPagesWithMeta } from "@/api/entities";
import { client, unwrap } from "@/api/http";
import type {
  AllowGrant,
  BindingChanges,
  ControllerBody,
  EdgeView,
  GrantBody,
  NetworkPolicyBody,
  BindingView,
  ControllerView,
  PolicyRow,
  TempAllowView,
  UnifiEdgeStatus,
  WriteBody,
  WriteView,
} from "@/api/types";
import { hasPendingUnifiWrites, isWritePendingCompleteRead } from "@/features/unifi/writes";
import { grantAllow, revokeAllow } from "./edges";
import { qk } from "./keys";

type TempAllowsState = "active" | "all" | "recent";
type AllowGrantState = "requested" | "made" | "refused" | "expired" | "revoked";

export interface UnifiStatusView {
  edges: UnifiEdgeStatus[];
}

const SCOPED_UNIFI_INVENTORY_KEYS = new Set([
  "devices",
  "clients",
  "networks",
  "bindings",
  "network-policies",
]);

const GLOBAL_UNIFI_INVENTORY_KEYS = new Set([
  "profile-usage",
  "known-devices",
  "controllers",
]);

const observedControllerStatus = new WeakMap<QueryClient, Map<string, string>>();
const observedUnconfirmedWrites = new WeakMap<QueryClient, Map<string, number>>();

function trackUnconfirmedWrites(
  qc: QueryClient,
  writes: readonly WriteView[] | undefined,
  nowMs: number,
): Map<string, number> {
  let seen = observedUnconfirmedWrites.get(qc);
  if (!seen) {
    seen = new Map<string, number>();
    observedUnconfirmedWrites.set(qc, seen);
  }
  const activeIds = new Set<string>();
  for (const w of writes ?? []) {
    if (w.state === "accepted" || isWritePendingCompleteRead(w)) {
      activeIds.add(w.id);
      if (!seen.has(w.id)) seen.set(w.id, nowMs);
    }
  }
  for (const id of seen.keys()) {
    if (!activeIds.has(id)) seen.delete(id);
  }
  return seen;
}

/**
 * Matches UniFi and related inventory queries affected when one or more edges' controller state,
 * generation, or complete-read snapshot changes. Never matches `["unifi", "status"]` or write lists.
 */
export function isUnifiInventoryQueryKey(
  queryKey: readonly unknown[],
  edges: ReadonlySet<string>,
): boolean {
  const root = queryKey[0];
  if (root === "devices" || root === "alerts") return true;
  if (root !== "unifi") return false;
  const resource = queryKey[1];
  if (typeof resource !== "string") return false;
  if (GLOBAL_UNIFI_INVENTORY_KEYS.has(resource)) return true;
  if (!SCOPED_UNIFI_INVENTORY_KEYS.has(resource)) return false;
  const scope = queryKey[2];
  return scope === undefined || scope === "all" || (typeof scope === "string" && edges.has(scope));
}

function edgeStatusFingerprint(edge: UnifiEdgeStatus): string {
  const site = edge.site as UnifiEdgeStatus["site"] | undefined;
  return [
    edge.controller.generation,
    edge.last_complete_read?.read_id ?? "",
    site?.read_id ?? "",
    edge.assignment ?? "",
    edge.applied ?? "",
  ].join("\0");
}

function isStaleCachedEdgeItem(item: unknown, edge: string, generation: string): boolean {
  if (!item || typeof item !== "object") return false;
  const rec = item as { edge?: unknown; generation?: unknown };
  return rec.edge === edge && typeof rec.generation === "string" && rec.generation !== generation;
}

function hasStaleCachedInventoryForEdge(qc: QueryClient, edge: string, generation: string): boolean {
  for (const resource of ["devices", "clients"] as const) {
    for (const query of qc.getQueryCache().findAll({ queryKey: ["unifi", resource] })) {
      const scope = query.queryKey[2];
      if (scope !== undefined && scope !== "all" && scope !== edge) continue;
      const data = query.state.data;
      if (Array.isArray(data) && data.some((item) => isStaleCachedEdgeItem(item, edge, generation))) {
        return true;
      }
    }
  }
  return false;
}

function collectChangedEdges(
  qc: QueryClient,
  edges: readonly UnifiEdgeStatus[],
  prevMap: Map<string, string> | undefined,
  nextMap: Map<string, string>,
): Set<string> {
  const changed = new Set<string>();
  if (!prevMap) {
    for (const edge of edges) {
      if (hasStaleCachedInventoryForEdge(qc, edge.edge, edge.controller.generation)) {
        changed.add(edge.edge);
      }
    }
    return changed;
  }
  for (const [edgeId, fingerprint] of nextMap) {
    if (prevMap.get(edgeId) !== fingerprint) {
      changed.add(edgeId);
    }
  }
  for (const edgeId of prevMap.keys()) {
    if (!nextMap.has(edgeId)) {
      changed.add(edgeId);
    }
  }
  return changed;
}

/**
 * Compares a freshly fetched `/unifi/status` payload against the previous snapshot seen by `qc`
 * (and, on first observation for an edge, against any already-cached device/client generation)
 * and cancels + invalidates only the affected edge's and `"all"` inventory queries.
 */
export function reconcileControllerStatus(qc: QueryClient, status: UnifiStatusView): void {
  const nextMap = new Map<string, string>();
  for (const edge of status.edges) {
    nextMap.set(edge.edge, edgeStatusFingerprint(edge));
  }
  const prevMap = observedControllerStatus.get(qc);
  const changedEdges = collectChangedEdges(qc, status.edges, prevMap, nextMap);
  observedControllerStatus.set(qc, nextMap);
  if (changedEdges.size === 0) return;
  const filter = { predicate: (q: Query) => isUnifiInventoryQueryKey(q.queryKey, changedEdges) };
  void qc.cancelQueries(filter, { silent: true });
  void qc.invalidateQueries(filter);
}

export function useControllerStatus(refetchInterval = 30_000) {
  return useQuery({
    queryKey: ["unifi", "status"] as const,
    queryFn: async ({ signal, client: qc }) => {
      const status = await unwrap(client.GET("/api/ui/v1/unifi/status", { signal }));
      if (!signal.aborted) {
        reconcileControllerStatus(qc, status);
      }
      return status;
    },
    refetchInterval,
  });
}

/** Every edge's controller. Secret and trust store references change only when one is edited. */
export function useControllers() {
  return useQuery({
    queryKey: ["unifi", "controllers"] as const,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/controllers", { signal })),
  });
}

export function useUnifiNetworks(edge?: string, opts: { refetchInterval?: number | false; enabled?: boolean } = {}) {
  return useQuery({
    queryKey: ["unifi", "networks", edge ?? "all"] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/unifi/networks", { params: { query: edge ? { edge } : {} }, signal })),
    refetchInterval: opts.refetchInterval ?? false,
    enabled: opts.enabled ?? true,
  });
}

export function useUnifiDevices(edge?: string, opts: { enabled?: boolean } = {}) {
  return useQuery({
    enabled: opts.enabled ?? true,
    queryKey: ["unifi", "devices", edge ?? "all"] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/unifi/devices", { params: { query: edge ? { edge } : {} }, signal })),
  });
}

export function useUnifiClients(edge?: string, opts: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: [...qk.unifiClients, edge ?? "all"] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/unifi/clients", { params: { query: edge ? { edge } : {} }, signal })),
    enabled: opts.enabled ?? true,
  });
}

export function useKnownDevices(opts: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: qk.knownDevices,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/known-devices", { signal })),
    enabled: opts.enabled ?? true,
    retry: false,
  });
}

export function useUnifiBindings(edge?: string, opts: { refetchInterval?: number | false; enabled?: boolean } = {}) {
  return useQuery({
    queryKey: ["unifi", "bindings", edge ?? "all"] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/unifi/bindings", { params: { query: edge ? { edge } : {} }, signal })),
    refetchInterval: opts.refetchInterval ?? false,
    enabled: opts.enabled ?? true,
  });
}

export function useUnifiNetworkPolicies(edge?: string, opts: { refetchInterval?: number | false; enabled?: boolean } = {}) {
  return useQuery({
    queryKey: ["unifi", "network-policies", edge ?? "all"] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/unifi/network-policies", { params: { query: edge ? { edge } : {} }, signal })),
    refetchInterval: opts.refetchInterval ?? false,
    enabled: opts.enabled ?? true,
  });
}

export function useUnifiWrites(
  edge?: string,
  opts: { enabled?: boolean; refetchInterval?: number | false } = {},
) {
  const qc = useQueryClient();
  return useQuery({
    queryKey: ["unifi", "writes", edge ?? "all"] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/unifi/writes", { params: { query: edge ? { edge } : {} }, signal })),
    enabled: opts.enabled ?? true,
    refetchInterval:
      opts.refetchInterval ??
      ((query) => {
        const status = qc.getQueryData<UnifiStatusView>(["unifi", "status"]);
        const edgeList = qc.getQueryData<EdgeView[]>(qk.edges);
        const offlineEdges = new Set<string>();
        for (const e of edgeList ?? []) {
          if (e.id && e.status?.online === false) offlineEdges.add(e.id);
        }
        const nowMs = Date.now();
        const observedSince = trackUnconfirmedWrites(qc, query.state.data, nowMs);
        return hasPendingUnifiWrites(query.state.data, status?.edges, { offlineEdges, observedSince, nowMs })
          ? 3_000
          : 30_000;
      }),
  });
}

export function useUnifiProfileUsage(
  profile?: string,
  opts: { refetchInterval?: number | false } = {},
) {
  return useQuery({
    queryKey: ["unifi", "profile-usage", profile ?? "all"] as const,
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/unifi/profile-usage", {
          params: { query: profile ? { profile } : {} },
          signal,
        }),
      ),
    refetchInterval: opts.refetchInterval ?? false,
  });
}

function tempAllowsPageQuery(
  state: TempAllowsState | undefined,
  edge: string | undefined,
  device: string | undefined,
  cursor?: string,
) {
  return {
    cursor,
    limit: 500,
    ...(state ? { state } : {}),
    ...(edge ? { edge } : {}),
    ...(device ? { device } : {}),
  };
}

function tempAllowsOptions(
  params: { state?: TempAllowsState; edge?: string; device?: string } = {},
  opts: { enabled?: boolean } = {},
) {
  const { state, edge, device } = params;
  return queryOptions({
    queryKey: [...qk.tempAllows, state ?? "all", edge, device] as const,
    queryFn: ({ signal }) =>
      fetchAllPagesWithMeta<TempAllowView>((cursor) =>
        unwrap(
          client.GET("/api/ui/v1/temp-allows", {
            params: { query: tempAllowsPageQuery(state, edge, device, cursor) },
            signal,
          }),
        ),
      ),
    enabled: opts.enabled ?? true,
  });
}

export function useTempAllowsResult(
  params: { state?: TempAllowsState; edge?: string; device?: string } = {},
  opts: { enabled?: boolean } = {},
) {
  return useQuery(tempAllowsOptions(params, opts));
}

export function useTempAllows(
  params: { state?: TempAllowsState; edge?: string; device?: string } = {},
  opts: { enabled?: boolean } = {},
) {
  return useQuery({ ...tempAllowsOptions(params, opts), select: (result) => result.items });
}

function allowGrantsPageQuery(
  edge: string | undefined,
  record: string | undefined,
  state: AllowGrantState | undefined,
  cursor?: string,
) {
  return {
    cursor,
    limit: 500,
    ...(edge ? { edge } : {}),
    ...(record ? { record } : {}),
    ...(state ? { state } : {}),
  };
}

function allowGrantsQueryKey(
  edge: string | undefined,
  record: string | undefined,
  state: AllowGrantState | undefined,
) {
  return qk.allowGrants(
    record
      ? { edge: edge ?? "", record, state: state ?? "all" }
      : { edge: edge ?? "", state: state ?? "all" },
  );
}

function allowGrantsOptions(
  params: {
    edge?: string;
    record?: string;
    state?: AllowGrantState;
  } = {},
  opts: { enabled?: boolean } = {},
) {
  const { edge, record, state } = params;
  return queryOptions({
    queryKey: allowGrantsQueryKey(edge, record, state),
    queryFn: ({ signal }) =>
      fetchAllPagesWithMeta<AllowGrant>((cursor) =>
        unwrap(
          client.GET("/api/ui/v1/allow-grants", {
            params: { query: allowGrantsPageQuery(edge, record, state, cursor) },
            signal,
          }),
        ),
      ),
    enabled: opts.enabled ?? true,
  });
}

export function useAllowGrantsResult(
  params: {
    edge?: string;
    record?: string;
    state?: AllowGrantState;
  } = {},
  opts: { enabled?: boolean } = {},
) {
  return useQuery(allowGrantsOptions(params, opts));
}

export function useAllowGrants(
  params: {
    edge?: string;
    record?: string;
    state?: AllowGrantState;
  } = {},
  opts: { enabled?: boolean } = {},
) {
  return useQuery({ ...allowGrantsOptions(params, opts), select: (result) => result.items });
}

/** Saves an edge's UniFi controller (`PUT unifi/controllers/{edge}`). */
export function useSaveController() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ edge, body, revision }: { edge: string; body: ControllerBody; revision?: string }) =>
      unwrap(
        client.PUT("/api/ui/v1/unifi/controllers/{edge}", {
          params: { path: { edge }, query: revision ? { revision } : {} },
          body,
        }),
      ),
    // The next edit starts from what was just saved, not from what was read before it.
    onSuccess: (saved) =>
      qc.setQueryData<ControllerView[]>(["unifi", "controllers"], (all) => all && [...all.filter((c) => c.edge !== saved.edge), saved]),
    onSettled: () => {
      void qc.cancelQueries({ queryKey: ["unifi"] }, { silent: true });
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: ["references"] });
      void qc.invalidateQueries({ queryKey: qk.secrets });
      void qc.invalidateQueries({ queryKey: qk.edges });
      void qc.invalidateQueries({ queryKey: qk.issues });
      void qc.invalidateQueries({ queryKey: qk.attention });
      void qc.invalidateQueries({ queryKey: ["logs", "item"] });
    },
  });
}

/** Saves changes to one network's assignments. Core refuses them when their `base` is no longer what is saved. */
export function useSaveBindings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: BindingChanges) => unwrap(client.POST("/api/ui/v1/unifi/bindings", { body })),
    // As for a controller. Core answers with what it added or changed.
    onSuccess: (saved, { delete: removed = [] }) => {
      const replaced = new Set([...removed, ...saved.map((b) => b.id)]);
      const filter = { queryKey: ["unifi", "bindings"], predicate: ({ queryKey }: Query) => queryKey[2] === "all" || saved.every((b) => b.edge === queryKey[2]) };
      qc.setQueriesData<BindingView[]>(filter, (all) => all && [...all.filter((b) => !replaced.has(b.id)), ...saved]);
    },
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: ["devices"] });
      void qc.invalidateQueries({ queryKey: ["logs", "item"] });
    },
  });
}

export function useSaveNetworkPolicy() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: NetworkPolicyBody) => unwrap(client.PUT("/api/ui/v1/unifi/network-policies", { body })),
    // The next edit starts from what was just saved, not from the row read before it.
    onSuccess: (saved) =>
      qc.setQueriesData<PolicyRow[]>({ queryKey: ["unifi", "network-policies"] }, (rows) =>
        rows?.map((r) => (r.edge === saved.edge && r.network === saved.network ? saved : r)),
      ),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: qk.edges });
    },
  });
}

export function useDismissNatCleanup() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (marker: string) =>
      unwrap(client.DELETE("/api/ui/v1/unifi/network-policies/cleanup/{marker}", { params: { path: { marker } } })),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: ["alerts"] });
      void qc.invalidateQueries({ queryKey: qk.attention });
    },
  });
}

export function usePostUnifiWrite() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: WriteBody) => unwrap(client.POST("/api/ui/v1/unifi/writes", { body })),
    onSettled: (_data, _err, body) => {
      void qc.cancelQueries({ queryKey: ["unifi"] }, { silent: true });
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      if ("remove_member" in body.op) {
        void qc.invalidateQueries({ queryKey: ["alerts"] });
        void qc.invalidateQueries({ queryKey: qk.attention });
      }
    },
  });
}

export function useGrantTempAllow() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ edge, body }: { edge: string; body: GrantBody }) => grantAllow(edge, body),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: qk.tempAllows });
      void qc.invalidateQueries({ queryKey: ["allow-grants"] });
      void qc.invalidateQueries({ queryKey: ["logs", "item"] });
    },
  });
}

export function useRevokeTempAllow() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ edge, allowId }: { edge: string; allowId: string }) => revokeAllow(edge, allowId),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: qk.tempAllows });
      void qc.invalidateQueries({ queryKey: ["allow-grants"] });
      void qc.invalidateQueries({ queryKey: ["logs", "item"] });
    },
  });
}
