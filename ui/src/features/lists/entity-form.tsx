// The form state of a bundle, a feed, a feed provider or a lookup provider (DESIGN §6.8): one
// draft of the whole entity, saved by one Save, checked against the entity it was edited from,
// and followed to the edges under the object's key.
//
// An entity that stores its intent (#12: lookup providers, feed providers, feeds) is edited in the inheritance mode
// (`inherit`, features/lists/inherit.ts): the form shows what the entity runs with, keeps the
// paths set here beside the values, says where every other value comes from (core's provenance),
// and a save sends the managed fields and the paths set here only. The other kinds keep the
// fallback of DESIGN §6.3: a value equal to the document's default reads as Default.
import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useHeldText, usePageDraftGuard } from "@/components/patterns/drafts";
import type { SectionNote } from "@/components/patterns/form";
import { useFormState, type FormApi } from "@/components/patterns/form-shell";
import { overrideChanges } from "@/components/patterns/overrides";
import type { Provenance } from "@/components/patterns/setting-field";
import { ENTITY_SCHEMA, getEntity, type EntityTypes, type SaveFlags } from "@/api/entities";
import { ApiError, StaleEntity } from "@/api/errors";
import { invalidateConfig, qk, useSaveEntity } from "@/api/queries";
import type { Issue, Outcome, ResolvedView } from "@/api/types";
import { humanize } from "@/lib/format";
import { deepEqual, mergeKeepingMine } from "@/lib/merge";
import { schemaDefault, schemaProvenance } from "@/lib/provenance";
import { endFollow, followEffects, type Follow } from "@/features/rollout/follow";
import { followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { OVERRIDES, at, byPath, changedLeaves, intentOf, leafPaths, leafRoot, mergeIntents, normalize, originOf, overlay, overridesOf, put, rebase, sameJson, storedIntent, tallyOf, tallyWords, under as inside, type Layers, type Origin } from "./inherit";

export type ListsKind = "bundles" | "feeds" | "feed-providers" | "lookup-providers";

/** The value at a dot-separated path of an entity. */
export function valueAt(v: unknown, path: string): unknown {
  let cur = v;
  for (const k of path.split(".")) cur = cur !== null && typeof cur === "object" ? (cur as Record<string, unknown>)[k] : undefined;
  return cur;
}

/** A copy of `v` with the value at a dot-separated path replaced. */
export function withValueAt<T>(v: T, path: string, x: unknown): T {
  const at = path.indexOf(".");
  if (at < 0) return { ...v, [path]: x };
  const head = path.slice(0, at);
  const inner = (v as Record<string, unknown>)[head];
  return {
    ...v,
    [head]: withValueAt(inner !== null && typeof inner === "object" ? inner : {}, path.slice(at + 1), x),
  };
}

/** Live defaults for a form (#12): what the entity inherits, and how its intent is kept. */
export interface Inherit {
  /**
   * Core's view: of the saved entity (`/resolved`) when editing one, of the draft (`/resolve`)
   * for a new one; undefined while it is read (a new one's draft then inherits `start`).
   */
  view: ResolvedView | undefined;
  /**
   * When editing a saved entity, core's view of what the draft would inherit where it differs
   * from the saved one (another preset chosen): the form shows that and follows it under the
   * paths set here. Undefined while the draft inherits what the saved entity does.
   */
  draft?: ResolvedView;
  layers: Layers;
  /** What a control shows where nothing is inherited, under the inherited values (a module's own defaults). */
  display?: unknown;
  /** Core's view of the saved entity read again: a save's check and "Save mine over it" compare stored intents. */
  read: (id: string) => Promise<ResolvedView>;
}

/** The inheritance mode's state, for the page around the form. */
export interface Inheritance {
  view: ResolvedView | undefined;
  /** The paths set here in the draft, sorted. */
  overrides: string[];
  /** Whether the draft sets the path, or a path inside it, here. */
  isSet: (path: string) => boolean;
  /** Where the value at a path comes from while nothing is set there. */
  origin: (path: string) => Origin;
  /** What the path would be without the draft's value (Inherit brings it back). */
  inherited: (path: string) => unknown;
  /**
   * Sets the path here with the value it has now, an inherited one included (a `dns` provider's
   * transport, once its servers are listed here, so a preset's change cannot change how they
   * are asked).
   */
  pin: (path: string) => void;
  /** What a save sends now. */
  intent: Record<string, unknown>;
  /** What the saved entity stores, in the same form; null for a new one. */
  savedIntent: Record<string, unknown> | null;
}

export interface ListsFormApi<K extends ListsKind> {
  /** What a save does to the overrides, for the save bar; empty outside the inheritance mode. */
  changes: string;
  kind: K;
  form: FormApi<EntityTypes[K]>;
  v: EntityTypes[K];
  /** The entity as core has it; undefined for a new one. */
  saved: EntityTypes[K] | undefined;
  creating: boolean;
  get: (path: string) => unknown;
  set: (path: string, value: unknown) => void;
  /** What a `Field` needs for the field at a path: the id the error summary links to, and its problem. */
  field: (path: string) => { id: string; error: string | null };
  /**
   * Where a value comes from: Overridden (with what Inherit brings back), its preset, or Picket's default.
   * In the inheritance mode by core's provenance; otherwise by core's API document.
   */
  prov: (path: string, say?: (def: unknown) => string) => Provenance | undefined;
  /** Puts back what is inherited (the document's default outside the inheritance mode). */
  reset: (path: string) => void;
  /** Problems under any of these paths, for a section's head. */
  errorsIn: (paths: readonly string[]) => number;
  /** Whether the draft changes any of these settings, or whether one is set here. */
  dirtyIn: (paths: readonly string[]) => boolean;
  /** Where these settings' values come from, in words for a section's head (#12): "2 set here · 4 from preset"; undefined outside the inheritance mode. */
  tallyIn: (paths: string[]) => string | undefined;
  /** Which of these settings are set here (differ from the default, outside the inheritance mode), for a collapsed section's head. */
  notesIn: (specs: { path: string; label: string; say?: (v: unknown) => string }[]) => SectionNote[];
  /** Field path → label, for the error summary. */
  labels: Record<string, string>;
  /** Problems whose field has no control on the page now (`FormShell`'s `unshown`). */
  unshown: Record<string, string>;
  guard: ReturnType<typeof usePageDraftGuard>;
  /** Text a control holds that is not in the value yet; the fields go inside `held.scope(…)`. */
  held: ReturnType<typeof useHeldText>;
  /** What core warned about on the last save. */
  warnings: Issue[];
  /** The inheritance mode's state; undefined outside it. */
  inheritance?: Inheritance;
}

/**
 * The problems no control on the page holds: a setting that is left out because it does not
 * apply to this object, or a path inside a module's own settings. The summary says such a
 * problem by its field's name and not as a link, since there is nothing to bring into view.
 * A control on a tab that is out of sight still counts as shown: its link opens that tab.
 *
 * Which controls exist is read from the document, which React reads again after each commit
 * (`useSyncExternalStore`), so the answer follows a field that appears or goes.
 */
function useUnshown(form: FormApi<object>): Record<string, string> {
  const ids = Object.keys(form.errors).map((path) => [path, form.field(path).id] as const);
  const missing = React.useSyncExternalStore(
    noSubscription,
    () =>
      ids
        .filter(([, id]) => !document.getElementById(id))
        .map(([path]) => path)
        .join("\n"),
    () => "",
  );
  return Object.fromEntries(
    missing
      .split("\n")
      .filter(Boolean)
      .map((path) => [path, ""]),
  );
}
const noSubscription = () => () => {};

/** The reader's answer to a question a save raises (a save that would delete feeds, say). */
export type SaveQuestion<K extends ListsKind> = (values: EntityTypes[K], saved: EntityTypes[K] | undefined) => Promise<boolean>;

const under = (path: string, root: string) => path === root || path.startsWith(`${root}.`) || path.startsWith(`${root}[`);

/** Nothing was written: the reader chose not to go on. */
export class NotSaved extends Error {
  constructor(why = "Nothing was saved. Your changes are still in the form.") {
    super(why);
  }
}

type Values = Record<string, unknown>;

/** The paths set here that a form's values carry. */
const overridesIn = (v: unknown): string[] => ((v as Values | undefined)?.[OVERRIDES] as string[] | undefined) ?? [];

/** A value in words, for "Default would be …" where the caller gives no words of its own. */

/** A list's value in words: "none", its items joined, or how many entries it has. */
function listWords(v: unknown[]): string {
  if (v.length === 0) return "none";
  if (v.every((x) => typeof x === "string" || typeof x === "number")) return v.join(", ");
  return v.length === 1 ? "1 entry" : String(v.length) + " entries";
}
function words(v: unknown): string {
  if (typeof v === "string") return v || "empty";
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  if (v === null) return "none";
  if (Array.isArray(v)) return listWords(v);
  return JSON.stringify(v);
}


type WriteArgs<K extends ListsKind> = { id?: string; body: EntityTypes[K]; base?: EntityTypes[K]; flags?: SaveFlags; check?: () => Promise<void> };

/**
 * Each problem's field in words, for the error summary: the label of the longest field path it
 * is under (a problem inside a list the form shows entry by entry, `files[1]`, says which
 * entry), else its last key.
 */
function problemLabels(paths: string[], fieldLabels: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const path of paths) {
    const known = Object.keys(fieldLabels)
      .filter((p) => under(path, p))
      .sort((a, b) => b.length - a.length)[0];
    out[path] = known === undefined ? humanize(path.split(".").pop() ?? path) : entryLabel(fieldLabels[known] ?? known, path.slice(known.length));
  }
  return out;
}

/** A field's label, with the list entry a problem is in (`.1`, `[1]`) when it is in one. */
function entryLabel(label: string, rest: string): string {
  const entry = /^[.[](\d+)/.exec(rest);
  return entry ? `${label}, entry ${Number(entry[1]) + 1}` : label;
}

/**
 * What the draft follows (inheritance mode): a new entity what it inherits now; a saved one the
 * draft's own view while it names another preset, else the saved entity's ("saved"). Empty
 * outside the inheritance mode.
 */
function followedInheritance(layers: Layers | undefined, creating: boolean, inheritedValues: Values | undefined, draftView: ResolvedView | undefined): string {
  if (!layers) return "";
  if (creating) return JSON.stringify(inheritedValues ?? null);
  return draftView ? JSON.stringify(draftView.inherited) : "saved";
}

/** Strips server-computed read-only `revision` so form draft comparisons track edited fields only. */
function withoutRevision<T>(v: T): T {
  if (v && typeof v === "object" && !Array.isArray(v) && "revision" in v) {
    const rest = { ...(v as Record<string, unknown>) };
    delete rest.revision;
    return rest as T;
  }
  return v;
}

/** A form's starting values: the entity (without read-only `revision`), or in the inheritance mode what it runs with (over what the controls show where nothing is inherited) with the paths its intent sets. */
function startingValues<T>(begin: T, saved: T | undefined, inherit: Inherit | undefined): T {
  const layers = inherit?.layers;
  if (!layers) return saved ? withoutRevision(saved) : begin;
  const view = inherit.view;
  if (saved && view) return { ...(overlay(inherit.display ?? {}, view.effective) as Values), [OVERRIDES]: [...overridesOf(view, layers)].sort(byPath) } as T;
  return { ...(begin as Values), [OVERRIDES]: [] } as T;
}

/**
 * The form of one entity of the Lists area. `start` is what a new one begins as. `followKey` is
 * the key its way to the edges is followed under. `flags` are sent with a replace (a lookup
 * provider's "clear cached verdicts", a feed provider's confirmed feed deletion). `inherit` puts
 * the form in the inheritance mode (entities with live defaults).
 */
export function useListsForm<K extends ListsKind>({
  kind,
  saved,
  start,
  followKey,
  what,
  labels: fieldLabels,
  validate,
  beforeSave,
  flags,
  onSaved,
  save: saveOver,
  issueAt,
  inherit,
  followFrom,
}: {
  kind: K;
  saved?: EntityTypes[K];
  start?: EntityTypes[K];
  followKey: (id: string) => string;
  /** The entity in words, capitalised: "Bundle", "Feed". */
  what: string;
  labels: Record<string, string>;
  validate?: (values: EntityTypes[K]) => Record<string, string>;
  /** Asked before a save is sent; a false answer keeps the form as it is. */
  beforeSave?: SaveQuestion<K>;
  flags?: () => SaveFlags | undefined;
  onSaved?: (id: string, outcome: Outcome) => void;
  /**
   * Where the form shows a problem core names: core's path for it may be a part of something
   * the form shows as one field (a part of a feed provider's `files` entry).
   */
  issueAt?: (issue: Issue) => Issue;
  /** Replaces the write itself (a save that needs a second, confirmed attempt). Gets the default write. */
  save?: (args: WriteArgs<K>, write: (args: WriteArgs<K>) => Promise<Outcome>) => Promise<Outcome>;
  inherit?: Inherit;
  /** What else a followed save starts from, read as it is sent (a bundle's build attempt). */
  followFrom?: () => Pick<Follow, "attempt">;
}): ListsFormApi<K> {
  const edges = useEdgeStatuses();
  const mutation = useSaveEntity(kind);
  const qc = useQueryClient();
  const guard = usePageDraftGuard({ staysOnPage: true });
  const held = useHeldText();
  const holds = React.useRef(false);
  React.useEffect(() => {
    holds.current = held.held;
  });
  const component = ENTITY_SCHEMA[kind];
  const creating = saved === undefined;
  const view = inherit?.view;
  // What the draft inherits: the saved entity's view, or the draft's own where it names another preset.
  const draftView = inherit?.draft;
  const source = draftView ?? view;
  const layers = inherit?.layers;
  const display = inherit?.display;
  const begin = React.useMemo(() => start ?? (schemaDefault(component) as EntityTypes[K]), [start, component]);
  // Inheritance mode: a new entity starts from `start` with nothing set, and takes what it
  // inherits as its draft view comes (below), so its starting values stay put under what is typed.
  const initial = React.useMemo(() => startingValues(begin, saved, inherit), [saved, begin, inherit]);
  const [warnings, setWarnings] = React.useState<Issue[]>([]);

  const form = useFormState<EntityTypes[K], unknown>({
    initial,
    // The entity the draft was started from (`base` below) is what a save checks core still has:
    // a read that brings other values under an edit does not move it, so a plain Save cannot
    // write over a change the form has just reported. In the inheritance mode, core's view.
    source: inherit ? view : saved,
    validate,
    save: async (values, { overwrite, base }) => {
      const id = (values as { id?: string }).id ?? "";
      const key = followKey(id);
      const send = async (args: WriteArgs<K>) => {
        const follow = followConfigChange(key, creating ? `${what} created` : `${what} saved`, edges, followFrom?.());
        try {
          const write = (a: WriteArgs<K>) => mutation.mutateAsync(a);
          const outcome = saveOver ? await saveOver(args, write) : await write(args);
          followEffects(key, (outcome as { effects?: NonNullable<Follow["effects"]> }).effects, follow);
          setWarnings(outcome.warnings.filter((w) => w.severity !== "error"));
          // A save that made or deleted feeds changed more than this entity: core also takes a
          // deleted feed out of its bundles, and no event says so. Everything configured is read again.
          if ((outcome.feeds_added ?? []).length > 0 || (outcome.feeds_deleted ?? []).length > 0) invalidateConfig(qc);
          return outcome;
        } catch (e) {
          endFollow(key, follow);
          if (issueAt && e instanceof ApiError) e.issues.forEach((issue, n) => (e.issues[n] = issueAt(issue)));
          throw e;
        }
      };
      if (holds.current) throw new NotSaved("Nothing was saved: a field holds text that is not part of the form yet (JSON that does not parse, or an item typed but not added). Correct or clear it, then save.");
      if (beforeSave && !(await beforeSave(values, saved))) throw new NotSaved();
      // What a save sends: the whole entity, or in the inheritance mode its intent.
      const intent = layers ? (intentOf(values, overridesIn(values), layers) as EntityTypes[K]) : values;
      if (!saved) {
        const outcome = await send({ body: intent });
        void qc.invalidateQueries({ queryKey: qk.changes });
        guard.allowNext();
        onSaved?.(id, outcome);
        return;
      }
      let outcome: Outcome;
      if (inherit && layers) {
        // The intent the draft was edited from, and core's now: "Save mine over it" merges the
        // stored forms, so a path set elsewhere stays set and one reset elsewhere stays reset.
        let against = (base as ResolvedView | undefined) ?? view;
        let body = intent;
        if (overwrite) {
          const current = await inherit.read(id);
          body = mergeIntents(storedIntent(against?.stored, layers), intent, storedIntent(current.stored, layers), layers);
          against = current;
        }
        const check = async () => {
          const now = await inherit.read(id);
          // Strictly: a `null` set here and a key left out (inherit) are different intents.
          if (!sameJson(storedIntent(now.stored, layers), storedIntent(against?.stored, layers))) throw new StaleEntity(now.effective);
        };
        outcome = await send({ id, body, flags: flags?.(), check });
      } else {
        let against = (base as EntityTypes[K] | undefined) ?? saved;
        let body = values;
        if (overwrite) {
          // "Save mine over it": the reader's changes on top of what core has now.
          const current = await getEntity(kind, id);
          body = mergeKeepingMine(withoutRevision(against), values, withoutRevision(current)).value;
          against = current;
        }
        outcome = await send({ id, body, base: against, flags: flags?.() });
      }
      void qc.invalidateQueries({ queryKey: qk.changes });
      // The page reads the entity again before another save can start from it.
      await qc.invalidateQueries({ queryKey: qk.entity(kind, id) });
      onSaved?.(id, outcome);
    },
  });

  const unshown = useUnshown(form);
  const v = form.values;
  // The values with every change of this event in them: several `set`s in one handler (a
  // module chosen, its settings put back) each start from the one before.
  const latest = React.useRef(v as Values);
  React.useLayoutEffect(() => {
    latest.current = form.values;
  });
  // Writes the fields that changed; `touched` (the field an edit was made in) is written in any
  // case, so core's complaint about the value it replaced goes with it.
  const write = React.useCallback(
    (next: Values, touched?: string) => {
      const cur = latest.current;
      latest.current = next;
      for (const k of new Set([...Object.keys(cur), ...Object.keys(next)])) {
        if (k === touched || (next[k] !== cur[k] && JSON.stringify(next[k]) !== JSON.stringify(cur[k]))) form.set(k as keyof EntityTypes[K], next[k] as never);
      }
    },
    [form],
  );
  const managed = React.useCallback((path: string) => !!layers && layers.managed.some((m) => inside(path, m)), [layers]);
  const set = React.useCallback(
    (path: string, value: unknown) => {
      const cur = latest.current;
      if (!layers) {
        write(withValueAt(cur, path, value), path.split(".")[0]);
        return;
      }
      // Paths as core writes them (`inherit.ts` `segment`); a value left out is a key removed.
      let next = put(cur, path, value);
      if (!managed(path)) {
        // An edit sets the leaves it changed here, and nothing else: inside a declared leaf (a
        // trigger, a rule type's mode), the whole of it.
        const changed = changedLeaves(at(cur, path), value, path).map((p) => leafRoot(layers.leaves, p));
        if (changed.length > 0) next = { ...next, [OVERRIDES]: normalize([...overridesIn(cur), ...changed], next, layers.leaves) };
      }
      write(next, path.split(".")[0]);
    },
    [layers, managed, write],
  );

  // What is inherited, as the controls show it: core's inherited values over what a control
  // shows where nothing is (a new entity's start until its draft view is read).
  const inheritedValues = React.useMemo(() => {
    if (!layers) return undefined;
    const base = source?.inherited ?? Object.fromEntries(Object.entries(begin as Values).filter(([k]) => !layers.managed.includes(k)));
    return overlay(display ?? {}, base) as Values;
  }, [layers, source, display, begin]);

  // The draft follows what it inherits, under every path set here: a new entity's module or
  // preset chosen, a saved entity's preset changed (or changed back). A saved entity's own
  // reads are not followed here: the form adopts them, or says they came under an edit.
  const following = followedInheritance(layers, creating, inheritedValues, draftView);
  const followed = React.useRef(creating ? "" : following);
  React.useEffect(() => {
    if (!following || !layers || !inheritedValues || followed.current === following) return;
    followed.current = following;
    const cur = latest.current;
    const next = { ...rebase(cur, overridesIn(cur), inheritedValues, layers), [OVERRIDES]: overridesIn(cur) };
    // Back on what the saved entity inherits, with nothing else changed: its values as read.
    write(!creating && sameJson(next, initial) ? initial : next);
    // Once per change of what is inherited.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [following]);

  const labels = problemLabels(Object.keys(form.errors), fieldLabels);
  // Text a control holds is unsaved work too, and Discard changes drops it with the rest.
  const shown: FormApi<EntityTypes[K]> = {
    ...form,
    dirty: form.dirty || held.held,
    reset: () => {
      form.reset();
      held.reset();
    },
  };

  const overrides = overridesIn(v);
  // Set here: the path, a path inside it, or the declared leaf it is inside.
  const isSet = (path: string) => overrides.some((p) => inside(p, path) || inside(path, p));
  const origin = (path: string) => originOf(source, path, layers?.presetGives ?? (() => false));
  const inheritedAt = (path: string) => at(inheritedValues, path);
  const inheritance: Inheritance | undefined = layers
    ? {
        view: source,
        overrides,
        isSet,
        origin,
        inherited: inheritedAt,
        pin: (at_) => {
          const path = leafRoot(layers.leaves, at_);
          const cur = latest.current;
          // A stored null is a value (a preset's block turned off), not a missing one.
          const own = at(cur, path);
          const now = own === undefined ? inheritedAt(path) : own;
          if (now === undefined || managed(path)) return;
          const next = put(cur, path, structuredClone(now));
          // An object that is no declared leaf is set here leaf by leaf.
          write({ ...next, [OVERRIDES]: normalize([...overridesIn(cur), ...leafPaths(now, path, layers.leaves)], next, layers.leaves) }, path.split(".")[0]);
        },
        intent: intentOf(v, overrides, layers),
        savedIntent: saved ? intentOf(initial, overridesIn(initial), layers) : null,
      }
    : undefined;

  // The overrides a save starts from and the ones it writes, by path.
  const overrideMap = (values: EntityTypes[K]) => new Map(overridesIn(values).map((p) => [p, at(values, p)]));

  return {
    kind,
    form: shown,
    changes: layers && form.dirty ? overrideChanges(overrideMap(initial), overrideMap(v)) : "",
    v,
    saved,
    creating,
    get: (path) => valueAt(v, path),
    set,
    field: (path) => form.field(path),
    prov: (path, say) => {
      if (!layers) return schemaProvenance(component, path.split("."), valueAt(v, path), say) ?? undefined;
      if (managed(path)) return undefined;
      const o = origin(path);
      if (isSet(path)) {
        const back = inheritedAt(path);
        let inherited: string | undefined;
        if (back !== undefined) inherited = say ? say(back) : words(back);
        return { source: "override", inherited, preset: o.source === "preset" ? o.preset : undefined };
      }
      return o.source === "preset" ? { source: "preset", preset: o.preset, id: o.id } : { source: "default" };
    },
    reset: (at_) => {
      if (!layers) {
        set(at_, schemaDefault(component, at_.split(".")));
        return;
      }
      // Removes what the draft sets at the path and inside it (all of a declared leaf it is
      // inside), and puts back what is inherited.
      const path = leafRoot(layers.leaves, at_);
      const cur = latest.current;
      const back = inheritedAt(path);
      // `put` removes the key where nothing is inherited (no own property left holding `undefined`).
      const next = put(cur, path, back === undefined ? undefined : structuredClone(back));
      write({ ...next, [OVERRIDES]: overridesIn(cur).filter((p) => !inside(p, path)) }, path.split(".")[0]);
    },
    errorsIn: (paths) => Object.keys(form.errors).filter((e) => paths.some((p) => under(e, p))).length,
    dirtyIn: (paths) => paths.some((p) => !sameJson(valueAt(v, p) ?? null, valueAt(initial, p) ?? null) || !sameJson(overridesIn(v).filter((o) => inside(o, p)), overridesIn(initial).filter((o) => inside(o, p)))),
    tallyIn: (paths) => (layers ? tallyWords(tallyOf(paths, isSet, origin)) || undefined : undefined),
    notesIn: (specs) =>
      specs
        .filter((s) => {
          if (layers) return isSet(s.path);
          const def = schemaDefault(component, s.path.split("."));
          return def !== undefined && !deepEqual(valueAt(v, s.path) ?? null, def ?? null);
        })
        .map((s) => {
          const cur = valueAt(v, s.path);
          return {
            label: s.label,
            value: s.say ? s.say(cur) : typeof cur === "string" || typeof cur === "number" || typeof cur === "boolean" ? String(cur) : cur == null ? "none" : JSON.stringify(cur),
          };
        }),
    labels,
    unshown,
    guard,
    held,
    warnings,
    inheritance,
  };
}
