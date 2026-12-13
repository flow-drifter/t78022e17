// Edges and pending edges. (Network area.)
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { deepEqual } from "@/lib/merge";
import { client, request, unwrap } from "../http";
import { fetchAllPages } from "../entities";
import { StaleEntity } from "../errors";
import type { EdgeDef, EdgeView, PendingEdge } from "../types";
import { composedWrite, serialised, type Composed } from "./entities";
import { qk } from "./keys";

export function useEdges(refetchInterval?: number) {
  return useQuery({
    refetchInterval,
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

/** Recheck committed names when this edge's inventory changes, including when it goes stale. */
export function useEdgeInterfaceCheck(id: string, selection: string[], report: string, enabled = true) {
  const names = [...new Set(selection)].sort((a, b) => a.localeCompare(b));
  return useQuery({
    queryKey: qk.edgeInterfaceCheck(id, names, report),
    queryFn: ({ signal }) => unwrap(client.POST("/api/ui/v1/edges/{id}/interface-checks", { params: { path: { id } }, body: { names }, signal })),
    enabled: enabled && !!id && names.length > 0,
    // Keep verdicts for names still selected while another name is checked against the same report.
    placeholderData: (previous, query) => query?.queryKey[1] === id && query.queryKey[3] === report ? previous : undefined,
    staleTime: 0,
    gcTime: 0,
    retry: false,
  });
}

/**
 * Core's check of a listener draft against what each of its edges permits and reports, and the
 * other listeners there (`POST /listener-checks`, #125): `id` is the edited listener's, "" for a new one. It changes nothing, so it is read like a GET: keyed by what the
 * check depends on. A session of one of its edges starting or ending reads it again (events.ts);
 * a heartbeat does not, so the check is not sent again every few seconds while the form is open.
 */
export function useListenerCheck(draft: { id: string; bind: string; interfaces: string[]; edges: string[] }, enabled: boolean) {
  return useQuery({
    queryKey: qk.listenerCheck(draft.bind, draft.interfaces, draft.edges, draft.id),
    queryFn: ({ signal }) => unwrap(client.POST("/api/ui/v1/listener-checks", { body: { id: draft.id, bind: draft.bind, interfaces: draft.interfaces, edges: draft.edges }, signal })),
    enabled,
    retry: false,
  });
}

/** Edge keys waiting for approval. Core sends no event when one arrives: `refetchInterval` reads them again while a view shows them on every page (the top bar). */
export function usePendingEdges(refetchInterval?: number) {
  return useQuery({
    refetchInterval,
    queryKey: qk.pending,
    queryFn: ({ signal }) =>
      fetchAllPages<PendingEdge>((cursor) =>
        unwrap(client.GET("/api/ui/v1/edges/pending", { params: { query: { cursor, limit: 500 } }, signal })),
      ),
  });
}

/**
 * Any mutation that changes edges; invalidates the edge views, also when it failed: a save
 * refused because the edge changed elsewhere (`saveEdge`) is followed by what it is now, and a
 * request whose answer was lost may have been carried out. `removes` is for the one that deletes
 * an edge: core takes the edge out of every listener that names it in the same change
 * (config/store.rs), so the listeners are read again too. Nothing else in the configuration holds
 * an edge's id.
 */
export function useEdgeMutation<V>(fn: (v: V) => Promise<unknown>, opts: { removes?: boolean } = {}) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: fn,
    // A change other than a delete ends once the edges are read again (#146): a form that takes
    // its saved values as its new start then finds them in what it reads.
    onSettled: async () => {
      const edges = qc.invalidateQueries({ queryKey: qk.edges });
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: qk.issues });
      if (opts.removes) void qc.invalidateQueries({ queryKey: qk.config("listeners") });
      else await edges;
    },
  });
}

/** An edge's settings as core stores them: the edge views add its listeners and its status, which a save does not send. */
export function edgeDef(e: EdgeView): EdgeDef {
  const { listeners: _listeners, status: _status, ...def } = e;
  return def;
}

/**
 * Replaces an edge's settings, in the edge's write queue. Like an entity's save
 * (`useSaveEntity`): with `base`, the edge the form was edited from, it sends `body` only while
 * the edge's settings still equal it, and otherwise throws `StaleEntity` and writes nothing. An
 * edge's status and listeners change by themselves and are not part of the comparison.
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

/** Revokes a temporary allow on an edge. The revoke waits until the edge reports it done. */
export async function revokeAllow(edge: string, allow: string) {
  return request("POST", `/edges/${encodeURIComponent(edge)}/allows/${encodeURIComponent(allow)}/revoke`, { body: {} });
}
