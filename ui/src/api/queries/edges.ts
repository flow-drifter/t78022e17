// Edges and pending edges. (Network area.)
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { deepEqual } from "@/lib/merge";
import { client, request, unwrap } from "../http";
import { fetchAllPages } from "../entities";
import { StaleEntity } from "../errors";
import type { EdgeDef, EdgeView, GrantAnswer, GrantBody, PendingEdge } from "../types";
import { composedWrite, serialised, type Composed } from "./entities";
import { qk } from "./keys";

export function useEdges(refetchInterval?: number, enabled = true) {
  return useQuery({
    refetchInterval,
    enabled,
    queryKey: qk.edges,
    queryFn: ({ signal }) =>
      fetchAllPages<EdgeView>((cursor) => unwrap(client.GET("/api/ui/v1/edges", { params: { query: { cursor, limit: 500 } }, signal }))),
  });
}

export function useEdgeStatus(id: string | undefined, refetchInterval?: number) {
  return useQuery({
    queryKey: qk.edgeStatus(id ?? ""),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/edges/{id}/status", { params: { path: { id: id ?? "" } }, signal })),
    enabled: !!id,
    refetchInterval,
  });
}

export function useEdgeResolved(id: string | undefined) {
  return useQuery({
    queryKey: ["edges", id ?? "", "resolved"] as const,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/edges/{id}/resolved", { params: { path: { id: id ?? "" } }, signal })),
    enabled: !!id,
  });
}

/** Core's live defaults for a new gateway draft (`POST /edge-drafts/resolve`), avoiding hardcoded defaults in the UI. */
export function useEdgeDefaults(enabled = true) {
  return useQuery({
    queryKey: ["edges", "defaults"] as const,
    queryFn: ({ signal }) => unwrap(client.POST("/api/ui/v1/edge-drafts/resolve", { body: {}, signal })),
    enabled,
    staleTime: 60_000,
  });
}

/** Edge keys waiting for approval. Core sends no event when one arrives: `refetchInterval` reads them again while a view shows them on every page (the top bar). */
export function usePendingEdges(refetchInterval?: number, enabled = true) {
  return useQuery({
    refetchInterval,
    enabled,
    queryKey: qk.pending,
    queryFn: ({ signal }) =>
      fetchAllPages<PendingEdge>((cursor) =>
        unwrap(client.GET("/api/ui/v1/edges/pending", { params: { query: { cursor, limit: 500 } }, signal })),
      ),
  });
}

export function useRegisterEdge() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: EdgeDef) => unwrap(client.POST("/api/ui/v1/edges", { body })),
    onSettled: async () => {
      void qc.cancelQueries({ queryKey: ["unifi"] }, { silent: true });
      await qc.invalidateQueries({ queryKey: qk.edges });
      void qc.invalidateQueries({ queryKey: qk.pending });
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: qk.attention });
    },
  });
}

export function useApprovePendingEdge() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ fp, name }: { fp: string; name: string }) =>
      unwrap(client.POST("/api/ui/v1/edges/pending/{fp}/approve", { params: { path: { fp } }, body: { name } })),
    onSettled: async () => {
      void qc.cancelQueries({ queryKey: ["unifi"] }, { silent: true });
      await qc.invalidateQueries({ queryKey: qk.edges });
      void qc.invalidateQueries({ queryKey: qk.pending });
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: qk.attention });
    },
  });
}

export function useDismissPendingEdge() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (fp: string) =>
      unwrap(client.DELETE("/api/ui/v1/edges/pending/{fp}", { params: { path: { fp } } })),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: qk.pending });
      void qc.invalidateQueries({ queryKey: qk.attention });
    },
  });
}

export function useDeleteEdge() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      serialised(`edges/${id}`, () => unwrap(client.DELETE("/api/ui/v1/edges/{id}", { params: { path: { id } } }))),
    onSettled: () => {
      void qc.cancelQueries({ queryKey: ["unifi"] }, { silent: true });
      void qc.cancelQueries({ queryKey: ["references"] }, { silent: true });
      void qc.cancelQueries({ queryKey: qk.secrets }, { silent: true });
      void qc.cancelQueries({ queryKey: qk.diagSources }, { silent: true });
      void qc.cancelQueries({ queryKey: ["allow-grants"] }, { silent: true });
      void qc.cancelQueries({ queryKey: qk.tempAllows }, { silent: true });
      void qc.invalidateQueries({ queryKey: qk.edges });
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: ["references"] });
      void qc.invalidateQueries({ queryKey: qk.secrets });
      void qc.invalidateQueries({ queryKey: qk.diagSources });
      void qc.invalidateQueries({ queryKey: ["allow-grants"] });
      void qc.invalidateQueries({ queryKey: qk.tempAllows });
      void qc.invalidateQueries({ queryKey: ["alerts"] });
      void qc.invalidateQueries({ queryKey: ["devices"] });
      void qc.invalidateQueries({ queryKey: qk.issues });
      void qc.invalidateQueries({ queryKey: qk.attention });
    },
  });
}

export function useFlushEdgeCache() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      unwrap(client.POST("/api/ui/v1/edges/{id}/flush", { params: { path: { id } }, body: {} })),
    onSettled: (_data, _err, id) => {
      void qc.invalidateQueries({ queryKey: qk.edgeStatus(id) });
    },
  });
}

export function useUpdateEdgeRelease() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      unwrap(client.POST("/api/ui/v1/edges/{id}/update", { params: { path: { id } }, body: {} })),
    onSettled: (_data, _err, id) => {
      void qc.invalidateQueries({ queryKey: qk.edgeStatus(id) });
    },
  });
}

/**
 * Any mutation that changes edges; invalidates the edge views, also when it failed: a save
 * refused because the edge changed elsewhere (`saveEdge`) is followed by what it is now, and a
 * request whose answer was lost may have been carried out. `removes` is for the one that deletes
 * an edge.
 */
export function useEdgeMutation<V>(fn: (v: V) => Promise<unknown>, opts: { removes?: boolean } = {}) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: fn,
    // A change other than a delete ends once the edges are read again (#146): a form that takes
    // its saved values as its new start then finds them in what it reads.
    onSettled: async () => {
      const edges = qc.invalidateQueries({ queryKey: qk.edges });
      // Cancel any in-flight UniFi read (including an initial read with no cached data) before
      // invalidating so pre-save UniFi status never masks the saved edge until the next 30 s poll.
      void qc.cancelQueries({ queryKey: ["unifi"] }, { silent: true });
      void qc.invalidateQueries({ queryKey: qk.pending });
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: qk.issues });
      void qc.invalidateQueries({ queryKey: qk.attention });
      if (!opts.removes) await edges;
    },
  });
}

/** An edge's settings as core stores them: the edge views add its status and its gateway, which a save does not send. */
export function edgeDef(e: EdgeView): EdgeDef {
  const { status: _status, gateway_id: _gateway, ...def } = e;
  return def;
}

/**
 * Replaces an edge's settings, in the edge's write queue. Like an entity's save
 * (`useSaveEntity`): with `base`, the edge the form was edited from, it sends `body` only while
 * the edge's settings still equal it, and otherwise throws `StaleEntity` and writes nothing. An
 * edge's status changes by itself and is not part of the comparison.
 */
export function saveEdge(id: string, body: EdgeDef, base?: EdgeView): Promise<unknown> {
  return serialised(`edges/${id}`, async () => {
    if (base !== undefined) {
      const current = await unwrap(client.GET("/api/ui/v1/edges/{id}", { params: { path: { id } } }));
      if (!deepEqual(edgeDef(current), edgeDef(base))) throw new StaleEntity(current);
    }
    return unwrap(client.PUT("/api/ui/v1/edges/{id}", { params: { path: { id } }, body }));
  });
}

/**
 * Saves an edge with a body worked out in its turn of the write queue (#71): `compose` reads what
 * core has now, throws `StaleEntity` itself where the edge changed, and answers the body to send.
 */
export function saveEdgeComposed(id: string, compose: () => Promise<Composed<EdgeDef>>): Promise<unknown> {
  return serialised(`edges/${id}`, () =>
    composedWrite(compose, (c) => unwrap(client.PUT("/api/ui/v1/edges/{id}", { params: { path: { id }, query: c.revision ? { base_revision: c.revision } : {} }, body: c.body }))),
  );
}

/** Requests a bounded temporary allow from a recorded block on an edge (`POST edges/{id}/allows`). */
export async function grantAllow(edge: string, body: GrantBody): Promise<GrantAnswer> {
  return unwrap(client.POST("/api/ui/v1/edges/{id}/allows", { params: { path: { id: edge } }, body }));
}

/** Revokes a temporary allow on an edge. The revoke waits until the edge reports it done. */
export async function revokeAllow(edge: string, allow: string) {
  return request("POST", `/edges/${encodeURIComponent(edge)}/allows/${encodeURIComponent(allow)}/revoke`, { body: {} });
}
