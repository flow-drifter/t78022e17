// Config entities: reads, and writes serialised per entity.
import { useMutation, useQuery, useQueryClient, type Query, type QueryClient } from "@tanstack/react-query";
import { deepEqual } from "@/lib/merge";
import { createEntity, deleteEntity, entityId, getEntity, listEntities, updateEntity, type EntityKind, type EntityTypes, type SaveFlags } from "../entities";
import { StaleEntity } from "../errors";
import { client, unwrap } from "../http";
import { nextOrder } from "../order";
import type { Outcome } from "../types";
import { qk } from "./keys";

// Highest page order (`api/order.ts`) at which a successful `GET` started for each live cached
// `Query`. Bound strictly to the `Query` object via `WeakMap`, so entries are garbage-collected
// automatically whenever TanStack Query evicts or removes the query from `QueryCache`.
const queryReadOrders = new WeakMap<Query, number>();

/** Highest page order at which a successful `GET` started for this live cached `Query`, or 0. */
export function queryReadOrder(query: Query | undefined): number {
  return query ? (queryReadOrders.get(query) ?? 0) : 0;
}

/** Highest page order (`api/order.ts`) at which a successful `GET` of `(kind, id)` started on its live cached query. */
export function latestEntityReadOrder(qc: QueryClient, kind: EntityKind, id: string): number {
  return queryReadOrder(qc.getQueryCache().find({ queryKey: qk.entity(kind, id), exact: true }));
}

export function useEntities<K extends EntityKind>(kind: K, opts: { enabled?: boolean; refetchInterval?: number } = {}) {
  return useQuery({
    queryKey: qk.config(kind),
    queryFn: ({ signal }) => listEntities(kind, signal),
    enabled: opts.enabled ?? true,
    refetchInterval: opts.refetchInterval,
  });
}

export function useEntity<K extends EntityKind>(kind: K, id: string | undefined) {
  return useQuery({
    queryKey: qk.entity(kind, id ?? ""),
    queryFn: async ({ client: queryClient, queryKey, signal }) => {
      const startedAt = nextOrder();
      const target = queryClient.getQueryCache().find({ queryKey, exact: true });
      const v = await getEntity(kind, id ?? "", signal);
      if (!signal.aborted && target && queryClient.getQueryCache().find({ queryKey, exact: true }) === target) {
        queryReadOrders.set(target, Math.max(queryReadOrders.get(target) ?? 0, startedAt));
      }
      return v;
    },
    enabled: !!id,
  });
}

// Entities have no server-side version check (api.md §7), so every write to one goes through
// one queue per entity (`serialised`): the read-modify-write actions (Add to bundle…, Enforce,
// Disable, …), form saves, creates and deletes alike. Each action reads the entity fresh inside
// its turn, applies its change and writes it back; a form save first checks that the entity is
// still the one the form was edited from (`StaleEntity` otherwise). So no write starts from a
// value read before an earlier write of this page landed.
const writeQueues = new Map<string, Promise<unknown>>();

/** Runs `fn` after every earlier write queued under `key`. */
export function serialised<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const prev = writeQueues.get(key) ?? Promise.resolve();
  const next = prev.catch(() => undefined).then(fn);
  writeQueues.set(key, next);
  void next.finally(() => {
    if (writeQueues.get(key) === next) writeQueues.delete(key);
  }).catch(() => undefined);
  return next;
}

const entityKey = (kind: EntityKind, id: string) => `${kind}/${id}`;

/** Runs another write to one entity (an action endpoint that changes it) in its queue. */
export function entityWrite<T>(kind: EntityKind, id: string, fn: () => Promise<T>): Promise<T> {
  return serialised(entityKey(kind, id), fn);
}

// `StaleEntity` lives with the other error classes (api/errors.ts), where the form pattern tells
// it by `instanceof`; it is exported from here too, beside the writes that throw it.
export { StaleEntity };

/**
 * Creates (no `id`) or replaces an entity, in its write queue; invalidates its kind and what
 * depends on it. A replace with `base` (the saved value the form was edited from) sends `body`
 * only while the entity still equals it; otherwise it throws `StaleEntity` and writes nothing.
 * `check` replaces that comparison where the form was edited from something else than the
 * entity's read (a lookup provider's stored intent, #12): it runs in the queue and throws
 * `StaleEntity` itself.
 */
export function useSaveEntity<K extends EntityKind>(kind: K) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body, base, flags, check }: { id?: string; body: EntityTypes[K]; base?: EntityTypes[K]; flags?: SaveFlags; check?: () => Promise<void> }) =>
      id
        ? serialised(entityKey(kind, id), async () => {
            if (check) await check();
            else if (base !== undefined) {
              const current = await getEntity(kind, id);
              if (!deepEqual(current, base)) throw new StaleEntity(current);
            }
            return updateEntity(kind, id, body, flags);
          })
        : serialised(entityKey(kind, entityId(kind, body)), () => createEntity(kind, body)),
    onSettled: () => invalidateConfig(qc, kind),
  });
}

/**
 * The kinds whose save is their intent (#70, decision record 0220): what a read-modify-write starts
 * from is the stored intent (the entity's own fields and what is set on it), so a change of one of
 * its own fields (on, off, its excluded files) never turns an inherited value into one set here.
 */
const INTENT_READ: Partial<Record<EntityKind, (id: string) => Promise<unknown>>> = {
  feeds: (id) => unwrap(client.GET("/api/ui/v1/feeds/{id}/resolved", { params: { path: { id } } })).then((v) => v.stored),
  "feed-providers": (id) => unwrap(client.GET("/api/ui/v1/feed-providers/{id}/resolved", { params: { path: { id } } })).then((v) => v.stored),
};

/** The result of a read-modify-write: the outcome, or null when the change was already there. */
export async function modifyEntity<K extends EntityKind>(
  kind: K,
  id: string,
  change: (current: EntityTypes[K]) => EntityTypes[K] | null,
  flags?: SaveFlags,
): Promise<Outcome | null> {
  return serialised(entityKey(kind, id), async () => {
    const intent = INTENT_READ[kind];
    const current = intent ? ((await intent(id)) as EntityTypes[K]) : await getEntity(kind, id);
    const next = change(current);
    if (next === null) return null;
    return updateEntity(kind, id, next, flags);
  });
}

/** `modifyEntity` as a mutation that invalidates the kind afterwards. */
export function useModifyEntity<K extends EntityKind>(kind: K) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, change, flags }: { id: string; change: (current: EntityTypes[K]) => EntityTypes[K] | null; flags?: SaveFlags }) =>
      modifyEntity(kind, id, change, flags),
    onSettled: () => invalidateConfig(qc, kind),
  });
}

export function useDeleteEntity(kind: EntityKind) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => serialised(entityKey(kind, id), () => deleteEntity(kind, id)),
    onSuccess: () => invalidateConfig(qc, kind),
  });
}

/**
 * Every feed provider's views read again, except backtests: one replays history only when Run asks
 * (core computes each in full, and a read sent over one in flight would have core compute two), so
 * it is only marked stale, and read when next shown.
 */
export function invalidateProviders(qc: ReturnType<typeof useQueryClient>) {
  const backtest = (q: { queryKey: readonly unknown[] }) => q.queryKey[2] === "backtest";
  void qc.invalidateQueries({ queryKey: ["feed-providers"], predicate: (q) => !backtest(q) });
  void qc.invalidateQueries({ queryKey: ["feed-providers"], predicate: backtest, refetchType: "none" });
}

export function invalidateConfig(qc: ReturnType<typeof useQueryClient>, kind?: EntityKind) {
  void qc.invalidateQueries({ queryKey: kind ? qk.config(kind) : ["config"] });
  void qc.invalidateQueries({ queryKey: qk.issues });
  void qc.invalidateQueries({ queryKey: qk.changes });
  // Statuses derive from definitions.
  if (!kind || kind === "feeds" || kind === "feed-providers" || kind === "proxies") {
    void qc.invalidateQueries({ queryKey: ["feeds"] });
    invalidateProviders(qc);
  }
  if (!kind || kind === "bundles" || kind === "feeds" || kind === "profiles") {
    void qc.invalidateQueries({ queryKey: ["bundles"] });
    void qc.invalidateQueries({ queryKey: qk.browserLists });
    void qc.invalidateQueries({ queryKey: qk.safety_findings_by_reference });
  }
  // An edge shows its firewall networks, and a network's entries change what its config holds.
  if (!kind || kind === "listeners" || kind === "networks") void qc.invalidateQueries({ queryKey: qk.edges });
  // What a device gets by the configuration is core's (`configured`, a device's protection, A-4).
  if (!kind || kind === "clients" || kind === "profiles" || kind === "listeners" || kind === "networks") void qc.invalidateQueries({ queryKey: ["devices"] });
}

export { entityId };
