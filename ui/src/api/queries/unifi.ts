import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { fetchAllPages } from "@/api/entities";
import { client, unwrap } from "@/api/http";
import type {
  AllowGrant,
  BindingChanges,
  ControllerBody,
  GrantBody,
  NetworkPolicyBody,
  TempAllowView,
  UnifiEdgeStatus,
  WriteBody,
  WriteView,
} from "@/api/types";
import { grantAllow, revokeAllow } from "./edges";
import { qk } from "./keys";

function isPendingControllerWrite(write: WriteView): boolean {
  return write.state === "requested" || write.state === "accepted";
}

export function useControllerStatus(refetchInterval = 30_000) {
  return useQuery({
    queryKey: ["unifi", "status"] as const,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/status", { signal })),
    refetchInterval,
  });
}

/** One edge's entry of the UniFi status: its controller, reads, snapshot and lease. */
export function useEdgeUnifi(edge?: string): UnifiEdgeStatus | undefined {
  return useControllerStatus().data?.edges.find((e) => e.edge === edge);
}

/** Every edge's controller. Secret and trust store references change only when one is edited. */
export function useControllers() {
  return useQuery({
    queryKey: ["unifi", "controllers"] as const,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/controllers", { signal })),
  });
}

export function useUnifiNetworks(edge?: string, opts: { refetchInterval?: number | false } = {}) {
  return useQuery({
    queryKey: ["unifi", "networks", edge ?? "all"] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/unifi/networks", { params: { query: edge ? { edge } : {} }, signal })),
    refetchInterval: opts.refetchInterval ?? false,
  });
}

export function useUnifiDevices(edge?: string) {
  return useQuery({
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

export function useUnifiBindings(edge?: string, opts: { refetchInterval?: number | false } = {}) {
  return useQuery({
    queryKey: ["unifi", "bindings", edge ?? "all"] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/unifi/bindings", { params: { query: edge ? { edge } : {} }, signal })),
    refetchInterval: opts.refetchInterval ?? false,
  });
}

export function useUnifiNetworkPolicies(edge?: string, opts: { refetchInterval?: number | false } = {}) {
  return useQuery({
    queryKey: ["unifi", "network-policies", edge ?? "all"] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/unifi/network-policies", { params: { query: edge ? { edge } : {} }, signal })),
    refetchInterval: opts.refetchInterval ?? false,
  });
}

export function useUnifiWrites(
  edge?: string,
  opts: { enabled?: boolean; refetchInterval?: number | false } = {},
) {
  return useQuery({
    queryKey: ["unifi", "writes", edge ?? "all"] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/unifi/writes", { params: { query: edge ? { edge } : {} }, signal })),
    enabled: opts.enabled ?? true,
    refetchInterval:
      opts.refetchInterval ?? ((query) => (query.state.data?.some(isPendingControllerWrite) ? 3_000 : 30_000)),
  });
}

export function useUnifiProfileUsage(profile?: string) {
  return useQuery({
    queryKey: ["unifi", "profile-usage", profile ?? "all"] as const,
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/unifi/profile-usage", {
          params: { query: profile ? { profile } : {} },
          signal,
        }),
      ),
  });
}

export function useTempAllows(params: { state?: "active" | "all" | "recent"; edge?: string; device?: string } = {}) {
  return useQuery({
    queryKey: [...qk.tempAllows, params.state ?? "all", params.edge, params.device] as const,
    queryFn: ({ signal }) =>
      fetchAllPages<TempAllowView>((cursor) =>
        unwrap(
          client.GET("/api/ui/v1/temp-allows", {
            params: {
              query: {
                cursor,
                limit: 500,
                ...(params.state ? { state: params.state } : {}),
                ...(params.edge ? { edge: params.edge } : {}),
                ...(params.device ? { device: params.device } : {}),
              },
            },
            signal,
          }),
        ),
      ),
  });
}

export function useAllowGrants(
  params: {
    edge?: string;
    record?: string;
    state?: "requested" | "made" | "refused" | "expired" | "revoked";
  } = {},
  opts: { enabled?: boolean } = {},
) {
  const queryKey = params.record
    ? qk.allowGrants({ edge: params.edge ?? "", record: params.record, state: params.state ?? "all" })
    : ([...qk.tempAllows, "grants", params.edge, params.state ?? "all"] as const);
  return useQuery({
    queryKey,
    queryFn: ({ signal }) =>
      fetchAllPages<AllowGrant>((cursor) =>
        unwrap(
          client.GET("/api/ui/v1/allow-grants", {
            params: {
              query: {
                cursor,
                limit: 500,
                ...(params.edge ? { edge: params.edge } : {}),
                ...(params.record ? { record: params.record } : {}),
                ...(params.state ? { state: params.state } : {}),
              },
            },
            signal,
          }),
        ),
      ),
    enabled: opts.enabled ?? true,
  });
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
    onSettled: () => {
      void qc.cancelQueries({ queryKey: ["unifi"] }, { silent: true });
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: ["references"] });
      void qc.invalidateQueries({ queryKey: qk.secrets });
      void qc.invalidateQueries({ queryKey: qk.edges });
      void qc.invalidateQueries({ queryKey: qk.issues });
      void qc.invalidateQueries({ queryKey: ["logs", "item"] });
    },
  });
}

export function usePreviewBindings() {
  return useMutation({
    mutationFn: (body: BindingChanges) => unwrap(client.POST("/api/ui/v1/unifi/preview", { body })),
  });
}

export function useSaveBindings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ token, body }: { token: string; body: BindingChanges }) =>
      unwrap(client.POST("/api/ui/v1/unifi/bindings", { params: { query: { token } }, body })),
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
      if ("remove_member" in body.op) void qc.invalidateQueries({ queryKey: ["alerts"] });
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
      void qc.invalidateQueries({ queryKey: qk.querySummary });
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
      void qc.invalidateQueries({ queryKey: qk.querySummary });
      void qc.invalidateQueries({ queryKey: ["logs", "item"] });
    },
  });
}
