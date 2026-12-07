// Config entities: reads, and writes serialised per entity.
import { useMutation, useQuery, useQueryClient, type Query, type QueryClient } from "@tanstack/react-query";
import { deepEqual } from "@/lib/merge";
import { createEntity, deleteEntity, entityId, getEntity, listEntities, updateEntity, type EntityKind, type EntityTypes, type SaveFlags } from "../entities";
import { ApiError, StaleEntity } from "../errors";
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
 * `StaleEntity` itself. `compose` replaces both the comparison and `body`: it runs in the queue,
 * reads what it needs, throws `StaleEntity` itself, and answers the body to send.
 */
export function useSaveEntity<K extends EntityKind>(kind: K) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body, base, flags, check, compose }: { id?: string; body: EntityTypes[K]; base?: EntityTypes[K]; flags?: SaveFlags; check?: () => Promise<void>; compose?: () => Promise<Composed<EntityTypes[K]>> }) =>
      id
        ? serialised(entityKey(kind, id), async () => {
            if (check) await check();
            else if (base !== undefined && !compose) {
              const current = await getEntity(kind, id);
              if (!deepEqual(current, base)) throw new StaleEntity(current);
            }
            // A save whose body depends on what core has now (#71: a profile's intent merged with
            // a change made elsewhere) reads it here, in the entity's turn, and checks it itself;
            // the write is conditional on that read.
            if (compose) return composedWrite(compose, (c) => updateEntity(kind, id, c.body, { ...flags, ...(c.revision ? { base_revision: c.revision } : {}) }));
            return updateEntity(kind, id, body, flags);
          })
        : serialised(entityKey(kind, entityId(kind, body)), () => createEntity(kind, body)),
    onSettled: () => invalidateConfig(qc, kind),
  });
}

/** A body composed from a read of core's resolved view, with that view's `revision` (#71). */
export interface Composed<T> {
  body: T;
  revision?: string | null;
}

/** How often a composed write reads and composes again after core refused it as stale. */
const COMPOSE_TRIES = 5;

/**
 * A write whose body is composed from a read (#71): sent conditional on the read's revision.
 * Core refuses it (`409 intent_changed`) when something wrote the entity between the read and
 * this write; it is then read and composed again, which asks again where the new state needs it.
 */
export async function composedWrite<T, R>(compose: () => Promise<Composed<T>>, put: (c: Composed<T>) => Promise<R>, tries = COMPOSE_TRIES): Promise<R> {
  const c = await compose();
  try {
    return await put(c);
  } catch (e) {
    if (tries > 1 && e instanceof ApiError && e.status === 409 && e.code === "intent_changed") return composedWrite(compose, put, tries - 1);
    throw e;
  }
}

/**
 * The kinds whose save is their intent (#70, #71, decision record 0220): what a read-modify-write starts
 * from is the stored intent (the entity's own fields and what is set on it), so a change of one of
 * its own fields (on, off, its excluded files) never turns an inherited value into one set here.
 */
const INTENT_READ: Partial<Record<EntityKind, (id: string) => Promise<{ stored: unknown; revision?: string | null }>>> = {
  feeds: (id) => unwrap(client.GET("/api/ui/v1/feeds/{id}/resolved", { params: { path: { id } } })).then((v) => ({ stored: v.stored })),
  "feed-providers": (id) => unwrap(client.GET("/api/ui/v1/feed-providers/{id}/resolved", { params: { path: { id } } })).then((v) => ({ stored: v.stored })),
  // #71: a profile's identity, relationships and the behaviour it sets, with the revision a write
  // from it is conditional on.
  // Core refuses a view over an intent it can't read; one without an object is refused here, so a
  // read-modify-write never drops what is set there.
  profiles: (id) =>
    unwrap(client.GET("/api/ui/v1/profiles/{id}/resolved", { params: { path: { id } } })).then((v) => {
      if (v.stored === null || typeof v.stored !== "object" || Array.isArray(v.stored)) throw new Error("Core could not read what this profile sets here, so it was not changed.");
      return { stored: v.stored, revision: v.revision };
    }),
};

/** A change already there: nothing to write. */
class Unchanged extends Error {}

/** The result of a read-modify-write: the outcome, or null when the change was already there. */
export async function modifyEntity<K extends EntityKind>(
  kind: K,
  id: string,
  change: (current: EntityTypes[K]) => EntityTypes[K] | null,
  flags?: SaveFlags,
): Promise<Outcome | null> {
  return serialised(entityKey(kind, id), async () => {
    const intent = INTENT_READ[kind];
    if (!intent) {
      const next = change(await getEntity(kind, id));
      return next === null ? null : updateEntity(kind, id, next, flags);
    }
    // Conditional on the read where core keeps a revision (#71): a write landing in between is
    // read and the change made again on it, rather than written over.
    const compose = async (): Promise<Composed<EntityTypes[K]>> => {
      const now = await intent(id);
      const next = change(now.stored as EntityTypes[K]);
      if (next === null) throw new Unchanged();
      return { body: next, revision: now.revision };
    };
    try {
      return await composedWrite(compose, (c) => updateEntity(kind, id, c.body, { ...flags, ...(c.revision ? { base_revision: c.revision } : {}) }));
    } catch (e) {
      if (e instanceof Unchanged) return null;
      throw e;
    }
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
