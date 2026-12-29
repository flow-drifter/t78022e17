// Edges and pending edges. (Network area.)
import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { client, request, unwrap } from "../http";
import { fetchAllPages } from "../entities";
import { noteOutcome } from "../save-warnings";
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

const resolvedKey = (id: string) => ["edges", id, "resolved"] as const;

export function useEdgeResolved(id: string | undefined) {
  return useQuery({
    queryKey: resolvedKey(id ?? ""),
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

/** Adds a new gateway to the list with core's answer: its page opens at once and has to find it there. */
function addEdge(qc: QueryClient, id: string | null | undefined, body: EdgeDef) {
  if (!id) return;
  // First: cancelling a read puts back the list from before it.
  void qc.cancelQueries({ queryKey: qk.edges, exact: true });
  qc.setQueryData<EdgeView[]>(qk.edges, (list) =>
    list?.some((e) => e.id === id) ? list : list?.concat({ ...body, id, status: null, gateway_id: null }),
  );
}

export function useRegisterEdge() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: EdgeDef) => noteOutcome("edges", () => unwrap(client.POST("/api/ui/v1/edges", { body }))),
    onSuccess: ({ id }, body) => addEdge(qc, id, body),
    onSettled: () => {
      void qc.cancelQueries({ queryKey: ["unifi"] }, { silent: true });
      void qc.invalidateQueries({ queryKey: qk.edges });
      void qc.invalidateQueries({ queryKey: qk.pending });
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: qk.attention });
    },
  });
}

/**
 * Takes the answered key `fp` off the list with core's answer. Its card would otherwise go with the next read,
 * and the cards below would move while someone presses a button there, which loses the click.
 */
function dropPendingEdge(qc: QueryClient, fp: string) {
  // First: cancelling a read puts back the list from before it.
  void qc.cancelQueries({ queryKey: qk.pending, exact: true });
  qc.setQueryData<PendingEdge[]>(qk.pending, (list) => list?.filter((p) => p.key_path !== fp));
}

export function useApprovePendingEdge() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (approval: { fp: string; key: string; name: string }) =>
      noteOutcome("edges", () =>
        unwrap(
          client.POST("/api/ui/v1/edges/pending/{fp}/approve", {
            params: { path: { fp: approval.fp } },
            body: { name: approval.name },
          }),
        ),
      ),
    onSuccess: ({ id }, { fp, key, name }) => {
      dropPendingEdge(qc, fp);
      addEdge(qc, id, { name, key });
    },
    onSettled: () => {
      void qc.cancelQueries({ queryKey: ["unifi"] }, { silent: true });
      void qc.invalidateQueries({ queryKey: qk.edges });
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
    onSuccess: (_answer, fp) => dropPendingEdge(qc, fp),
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
      serialised(`edges/${id}`, () =>
        noteOutcome("edges", () => unwrap(client.DELETE("/api/ui/v1/edges/{id}", { params: { path: { id } } }))),
      ),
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
    onSettled: (_data, _err, id) => qc.invalidateQueries({ queryKey: qk.edgeStatus(id) }),
  });
}

/**
 * A save of edge `id`'s settings; invalidates the edge views, also when it failed: a save
 * refused because the edge changed elsewhere (`saveEdgeComposed`) is followed by what it is now, and a
 * request whose answer was lost may have been carried out. `onSaved` runs with core's answer. The
 * mutation ends once the edge's settings are read again: a form that takes its saved values as its new
 * start then finds them there. It waits for no other read, and a refused save for none.
 */
export function useEdgeMutation<V>(id: string, fn: (v: V) => Promise<unknown>, onSaved: () => void) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: onSaved,
    onSettled: async (_answer, refused) => {
      void qc.invalidateQueries({ queryKey: qk.edges });
      // Cancel any in-flight UniFi read (including an initial read with no cached data) before
      // invalidating so pre-save UniFi status never masks the saved edge until the next 30 s poll.
      void qc.cancelQueries({ queryKey: ["unifi"] }, { silent: true });
      void qc.invalidateQueries({ queryKey: qk.pending });
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: qk.issues });
      void qc.invalidateQueries({ queryKey: qk.attention });
      // The read just begun, not another one.
      if (!refused) await qc.refetchQueries({ queryKey: resolvedKey(id), exact: true }, { cancelRefetch: false });
    },
  });
}

/**
 * Saves an edge with a body worked out in its turn of the write queue (#71): `compose` reads what
 * core has now, throws `StaleEntity` itself where the edge changed, and answers the body to send.
 */
export function saveEdgeComposed(id: string, compose: () => Promise<Composed<EdgeDef>>): Promise<unknown> {
  return serialised(`edges/${id}`, () =>
    composedWrite(compose, (c) => noteOutcome("edges", () => unwrap(client.PUT("/api/ui/v1/edges/{id}", { params: { path: { id }, query: c.revision ? { base_revision: c.revision } : {} }, body: c.body })))),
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
