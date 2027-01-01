// The routes that every configuration entity has: list, read, add, save and delete.
import type { Entities, Intent, Kind } from "./collection";
import type { Core } from "./core";
import { uuid } from "./ids";
import { pageOf } from "./paging";
import { REF_KIND, refuseIfUsed } from "./references";
import { found, invalid, notFound, Refusal, type Routes, type Schemas } from "./routes";

type Described = { id?: string | null; name?: string | null; system?: boolean; revision?: string | null };

/** The kinds without live defaults: a read has the revision itself, as there is no resolved view to give it. */
const RETURNS_REVISION: readonly Kind[] = ["bundles", "forward-zones", "proxies", "sqs-queues", "trust-stores"];

/** What an area adds to the saves of one kind of entity. */
export interface Hooks<K extends Kind> {
  /** Refuses (by throwing a `Refusal`) what Core would refuse, or changes what gets stored. `before` is missing for a new one. */
  check?: (core: Core, next: Entities[K], before: Entities[K] | undefined) => Entities[K];
  /** After the save: what else changes. The bundles to build again, if any. */
  saved?: (core: Core, next: Entities[K], before: Entities[K] | undefined) => string[] | undefined;
  /** Before a delete. */
  deleting?: (core: Core, gone: Entities[K]) => void;
  deleted?: (core: Core, gone: Entities[K]) => string[] | undefined;
  /** What a list and a read show beyond the definition. */
  shown?: (core: Core, entity: Entities[K]) => Entities[K];
  /** More fields of the answer to a save. */
  outcome?: (core: Core, next: Entities[K], before: Entities[K] | undefined) => Partial<Schemas["Outcome"]>;
}

const isSlug = (id: string) => /^[a-z0-9][a-z0-9_-]{0,63}$/.test(id);

/** Someone else saves the same record first: the "Saves conflict" switch. */
function savedElsewhere(core: Core, kind: Kind, id: string) {
  const collection = core.config[kind] as unknown as { intent: (id: string) => Intent | undefined; save: (def: unknown) => unknown };
  const intent = collection.intent(id);
  if (!intent) return;
  const changed = typeof intent.name === "string" && !intent.name.endsWith("(renamed elsewhere)") ? { name: `${intent.name} (renamed elsewhere)` } : {};
  collection.save({ ...intent, ...changed });
}

type Name = "" | "/{id}";
type EntityRoutes<K extends Kind> = Pick<
  Routes,
  Extract<`GET /${K}${Name}` | `POST /${K}` | `PUT /${K}/{id}` | `DELETE /${K}/{id}`, keyof Routes>
>;

/** The generic routes of a kind. Their types are Core's for each kind; inside, one implementation serves all of them. */
export function entityRoutes<K extends Kind>(kind: K, hooks: Hooks<K> = {}): EntityRoutes<K> {
  type Def = Entities[K];
  const entity = REF_KIND[kind];
  const what = entity.replaceAll("_", " ");
  const of = (core: Core) => core.config[kind] as unknown as {
    list: () => Def[]; get: (id: string) => Def | undefined; has: (id: string) => boolean; save: (def: Def) => Def; remove: (id: string) => void; revision: (id: string) => string | undefined;
  };
  const show = (core: Core, def: Def) => {
    const shown = hooks.shown?.(core, def) ?? def;
    return RETURNS_REVISION.includes(kind) ? { ...shown, revision: of(core).revision((def as Described).id ?? "") } : shown;
  };

  const store = (core: Core, body: Def, id: string | undefined): Schemas["Outcome"] => {
    const collection = of(core);
    const before = id === undefined ? undefined : found(collection.get(id), what);
    const given = { ...(body as Described) };
    delete given.revision;
    const key = id ?? given.id ?? uuid(`${kind}:${core.now()}`);
    // A forward zone is known by its domain.
    if (kind !== "forward-zones" && !given.name?.trim()) throw invalid(entity, key, "name", "a name is required", "required");
    if (id === undefined) {
      if (!isSlug(key)) throw invalid(entity, key, "id", `"${key}" is not an id`, "bad_id");
      if (collection.has(key)) throw new Refusal(409, "conflict", `${what} ${key} exists`);
    }
    // Only Core says that a record is its own.
    const next = { ...given, id: key, system: (before as Described | undefined)?.system } as Def;
    if ((next as Described).system === undefined) delete (next as Described).system;
    const saved = collection.save(hooks.check?.(core, next, before) ?? next);
    const builds = hooks.saved?.(core, saved, before);
    return { id: key, entity: show(core, saved), warnings: [], effects: core.rollout.publish(builds), ...hooks.outcome?.(core, saved, before) };
  };

  const routes = {
    [`GET /${kind}`]: (core: Core, { query }: { query: { cursor?: string; limit?: string } }) =>
      pageOf(of(core).list().map((def) => show(core, def)), query, (def) => (def as Described).id ?? ""),
    [`GET /${kind}/{id}`]: (core: Core, { path }: { path: { id: string } }) => show(core, found(of(core).get(path.id), what)),
    [`POST /${kind}`]: (core: Core, { body }: { body: Def }) => store(core, body, undefined),
    [`PUT /${kind}/{id}`]: (core: Core, { path, query, body }: { path: { id: string }; query: { base_revision?: string }; body: Def }) => {
      if (core.faults.has("conflicts")) savedElsewhere(core, kind, path.id);
      if (query.base_revision !== undefined && query.base_revision !== of(core).revision(path.id)) {
        throw new Refusal(409, "intent_changed", `the ${what} changed since it was read`);
      }
      return store(core, body, path.id);
    },
    [`DELETE /${kind}/{id}`]: (core: Core, { path }: { path: { id: string } }): Schemas["Outcome"] => {
      const gone = of(core).get(path.id);
      if (!gone) throw notFound(what);
      if ((gone as Described).system) throw new Refusal(409, "system", `a system ${what} can't be deleted`);
      refuseIfUsed(core, entity, path.id);
      hooks.deleting?.(core, gone);
      of(core).remove(path.id);
      const builds = hooks.deleted?.(core, gone);
      return { id: path.id, entity: null, warnings: [], effects: core.rollout.publish(builds) };
    },
  };
  return routes as unknown as EntityRoutes<K>;
}
