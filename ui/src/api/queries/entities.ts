// Config entities: reads, and writes serialised per entity.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { deepEqual } from "@/lib/merge";
import { createEntity, deleteEntity, entityId, getEntity, listEntities, updateEntity, type EntityKind, type EntityTypes, type SaveFlags } from "../entities";
import { ApiError, StaleEntity } from "../errors";
import { client, unwrap } from "../http";
import type { Outcome } from "../types";
import { qk } from "./keys";
import { invalidateAlerts } from "./alerts";

export function useEntities<K extends EntityKind>(kind: K, opts: { enabled?: boolean; refetchInterval?: number } = {}) {
  return useQuery({
    queryKey: qk.config(kind),
    queryFn: ({ signal }) => listEntities(kind, signal),
    enabled: opts.enabled ?? true,
    refetchInterval: opts.refetchInterval,
  });
}

export function useProfileResolved(id: string | undefined) {
  return useQuery({
    queryKey: ["config", "profiles", "resolved", id ?? ""] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/profiles/{id}/resolved", { params: { path: { id: id ?? "" } }, signal })),
    enabled: !!id,
  });
}

// Most entities have no server-side version check, so every write to one goes through
// one queue per entity (`serialised`): the read-modify-write actions (Add to bundle…, Enforce,
// Disable, …), form saves, creates and deletes alike. Each action reads the entity fresh inside
// its turn, applies its change and writes it back; a form save first checks that the entity is
// still the one the form was edited from (`StaleEntity` otherwise). So no write starts from a
// value read before an earlier write of this page landed. Kinds that carry a server revision
// (profiles, edges, feeds, feed providers and bundles) also pass `base_revision` on save.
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

/** Direct profile writes can delete generated bundles or clear their trial ownership. */
function refreshAfterWrite(qc: ReturnType<typeof useQueryClient>, kind: EntityKind) {
  if (kind === "profiles") void qc.invalidateQueries({ queryKey: qk.config("bundles") });
  return refreshConfig(qc, kind);
}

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
 * reads what it needs, throws `StaleEntity` itself, and answers the body to send. `over` is
 * "Save mine over it" (`modifyEntity`): it puts the form's edits on what core has now (the stored
 * intent, for a kind with live defaults), so a field nobody edited here keeps its current value.
 */
export function useSaveEntity<K extends EntityKind>(kind: K) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body, base, flags, check, compose, over }: { id?: string; body: EntityTypes[K]; base?: EntityTypes[K]; flags?: SaveFlags; check?: () => Promise<void>; compose?: () => Promise<Composed<EntityTypes[K]>>; over?: (current: EntityTypes[K]) => EntityTypes[K] }): Promise<Outcome> => {
      if (id && over) return overwriteEntity(kind, id, over, flags);
      return id
        ? serialised(entityKey(kind, id), async () => {
            const unchanged = async () => {
              if (check) return check();
              if (base === undefined) return;
              const current = await getEntity(kind, id);
              if (!deepEqual(current, base)) throw new StaleEntity(current);
            };
            // A save whose body depends on what core has now (#71: a profile's intent merged with
            // a change made elsewhere) reads it here, in the entity's turn, and checks it itself;
            // the write is conditional on that read.
            if (compose) {
              await check?.();
              return composedWrite(compose, (c) => updateEntity(kind, id, c.body, { ...flags, ...(c.revision ? { base_revision: c.revision } : {}) }));
            }
            const baseRevision = kind === "bundles" && base !== undefined ? (base as { revision?: string | null }).revision : undefined;
            return updateEntity(kind, id, body, baseRevision ? { ...flags, base_revision: baseRevision } : flags, unchanged);
          })
        : serialised(entityKey(kind, entityId(body)), () => createEntity(kind, body));
    },
    // The save ends once the kind is read again (#146): a form that takes its saved values as
    // its new start then finds them in what it reads, rather than the values from before.
    onSettled: () => refreshAfterWrite(qc, kind),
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
 * The kinds whose read-modify-write starts from a dedicated read: live-default kinds read their
 * stored intent (decision record 0220) so a change to one field never turns an inherited value
 * into an override, and kinds with a server revision (profiles, feeds, feed providers, bundles)
 * carry that `revision` so the write is conditional (`base_revision`).
 */
const INTENT_READ: Partial<Record<EntityKind, (id: string) => Promise<{ stored: unknown; revision?: string | null }>>> = {
  feeds: (id) =>
    unwrap(client.GET("/api/ui/v1/feeds/{id}/resolved", { params: { path: { id } } })).then((v) => {
      if (v.stored === null || typeof v.stored !== "object" || Array.isArray(v.stored)) {
        throw new Error("Core could not read what this feed sets here, so it was not changed.");
      }
      return { stored: v.stored, revision: v.revision };
    }),
  "feed-providers": (id) =>
    unwrap(client.GET("/api/ui/v1/feed-providers/{id}/resolved", { params: { path: { id } } })).then((v) => {
      if (v.stored === null || typeof v.stored !== "object" || Array.isArray(v.stored)) {
        throw new Error("Core could not read what this feed provider sets here, so it was not changed.");
      }
      return { stored: v.stored, revision: v.revision };
    }),
  "lookup-providers": (id) => unwrap(client.GET("/api/ui/v1/lookup-providers/{id}/resolved", { params: { path: { id } } })).then((v) => ({ stored: v.stored })),
  upstreams: (id) => unwrap(client.GET("/api/ui/v1/upstreams/{id}/resolved", { params: { path: { id } } })).then((v) => ({ stored: v.stored })),
  "upstream-groups": (id) => unwrap(client.GET("/api/ui/v1/upstream-groups/{id}/resolved", { params: { path: { id } } })).then((v) => ({ stored: v.stored })),
  // #71: a profile's identity, relationships and the behaviour it sets, with the revision a write
  // from it is conditional on.
  // Core refuses a view over an intent it can't read; one without an object is refused here, so a
  // read-modify-write never drops what is set there.
  profiles: (id) =>
    unwrap(client.GET("/api/ui/v1/profiles/{id}/resolved", { params: { path: { id } } })).then((v) => {
      if (v.stored === null || typeof v.stored !== "object" || Array.isArray(v.stored)) throw new Error("Core could not read what this profile sets here, so it was not changed.");
      return { stored: v.stored, revision: v.revision };
    }),
  bundles: (id) => getEntity("bundles", id).then((b) => ({ stored: b, revision: b.revision })),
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
    // Conditional on the read where core keeps a revision (profiles, edges and bundles): a write
    // landing in between is read and the change made again on it, rather than written over.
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

/** `modifyEntity` with a change that always gives a body, so there is always an outcome. */
async function overwriteEntity<K extends EntityKind>(kind: K, id: string, over: (current: EntityTypes[K]) => EntityTypes[K], flags?: SaveFlags): Promise<Outcome> {
  const outcome = await modifyEntity(kind, id, over, flags);
  if (outcome === null) throw new Error("Nothing was saved.");
  return outcome;
}

/** `modifyEntity` as a mutation that invalidates the kind afterwards. */
export function useModifyEntity<K extends EntityKind>(kind: K) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, change, flags }: { id: string; change: (current: EntityTypes[K]) => EntityTypes[K] | null; flags?: SaveFlags }) =>
      modifyEntity(kind, id, change, flags),
    onSettled: () => refreshAfterWrite(qc, kind),
  });
}

export function useDeleteEntity(kind: EntityKind) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => serialised(entityKey(kind, id), () => deleteEntity(kind, id)),
    onSuccess: () => void refreshAfterWrite(qc, kind),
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
  void refreshConfig(qc, kind);
}

/** `invalidateConfig`, settled once the kind's own reads (or every config read) are read again. */
export function refreshConfig(qc: ReturnType<typeof useQueryClient>, kind?: EntityKind): Promise<void> {
  const own = qc.invalidateQueries({ queryKey: kind ? qk.config(kind) : ["config"] });
  void qc.invalidateQueries({ queryKey: qk.issues });
  void qc.invalidateQueries({ queryKey: qk.attention });
  void qc.invalidateQueries({ queryKey: qk.changes });
  void qc.invalidateQueries({ queryKey: ["references"] });
  // Statuses derive from definitions.
  if (!kind || kind === "feeds" || kind === "bundles" || kind === "feed-providers" || kind === "proxies" || kind === "sqs-queues") {
    void qc.invalidateQueries({ queryKey: ["feeds"] });
    void qc.invalidateQueries({ queryKey: ["sqs-queues"] });
    invalidateProviders(qc);
  }
  // Deleting a feed cascades into affected bundles (removing it) and its provider (excluding its file).
  if (kind === "feeds") {
    // Which lines of a manual feed's file are comments depends on its format; the next open reads it again.
    void qc.invalidateQueries({ queryKey: qk.manualFile("").slice(0, 1), type: "inactive", refetchType: "none" });
    void qc.invalidateQueries({ queryKey: qk.config("bundles") });
    void qc.invalidateQueries({ queryKey: qk.config("feed-providers") });
  }
  if (!kind || kind === "trust-stores") {
    void qc.invalidateQueries({ queryKey: ["unifi"] });
  }
  if (!kind || kind === "bundles" || kind === "feeds" || kind === "profiles") {
    void qc.invalidateQueries({ queryKey: ["bundles"] });
    void qc.invalidateQueries({ queryKey: qk.browserLists });
    void qc.invalidateQueries({ queryKey: qk.safety_findings_by_reference });
  }
  if (!kind || kind === "upstreams" || kind === "upstream-groups" || kind === "proxies" || kind === "profiles" || kind === "forward-zones") {
    void qc.invalidateQueries({ queryKey: ["upstreams"] });
    void qc.invalidateQueries({ queryKey: ["upstream-groups"] });
    void qc.invalidateQueries({ queryKey: qk.settings });
    void qc.invalidateQueries({ queryKey: qk.dnssecQueue });
    if (kind !== "proxies") {
      invalidateAlerts(qc);
    }
  }
  if (!kind || kind === "lookup-providers" || kind === "proxies" || kind === "upstream-groups" || kind === "profiles") {
    void qc.invalidateQueries({ queryKey: ["lookup-providers"] });
  }
  if (!kind || kind === "lookup-providers" || kind === "profiles" || kind === "bundles") {
    void qc.invalidateQueries({
      queryKey: ["profiles"],
      predicate: (q) => q.queryKey[2] === "lookup-scopes",
    });
  }
  if (!kind) void qc.invalidateQueries({ queryKey: qk.edges });
  // What a device gets by the configuration is core's (`configured`, a device's protection, A-4).
  if (!kind || kind === "profiles") {
    void qc.invalidateQueries({ queryKey: ["devices"] });
    void qc.invalidateQueries({ queryKey: ["logs", "item"] });
    void qc.invalidateQueries({ queryKey: ["allow-grants"] });
    void qc.invalidateQueries({ queryKey: [...qk.tempAllows, "grants"] });
    void qc.invalidateQueries({ queryKey: ["unifi", "profile-usage"] });
    void qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
  }
  // Saving a preset upstream group creates or updates its owned member upstreams on Core.
  if (kind === "upstream-groups") {
    return Promise.all([own, qc.invalidateQueries({ queryKey: qk.config("upstreams") })]).then(() => undefined);
  }
  return own;
}

export { entityId };
