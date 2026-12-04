// The form state of a bundle, a feed, a feed provider or a lookup provider (DESIGN §6.8): one
// draft of the whole entity, saved by one Save, checked against the entity it was edited from,
// and followed to the edges under the object's key.
import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useHeldText, usePageDraftGuard } from "@/components/patterns/drafts";
import type { SectionNote } from "@/components/patterns/form";
import { useFormState, type FormApi } from "@/components/patterns/form-shell";
import type { Provenance } from "@/components/patterns/setting-field";
import { ENTITY_SCHEMA, getEntity, type EntityTypes, type SaveFlags } from "@/api/entities";
import { ApiError } from "@/api/errors";
import { invalidateConfig, qk, useSaveEntity } from "@/api/queries";
import type { Issue, Outcome } from "@/api/types";
import { humanize } from "@/lib/format";
import { deepEqual, mergeKeepingMine } from "@/lib/merge";
import { schemaDefault, schemaProvenance } from "@/lib/provenance";
import { endFollow, followEffects } from "@/features/rollout/follow";
import { followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";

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

export interface ListsFormApi<K extends ListsKind> {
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
  /** Where a value comes from, by core's API document: Default, or Set here with what Reset brings back. */
  prov: (path: string, say?: (def: unknown) => string) => Provenance | undefined;
  /** Writes the document's default back. */
  reset: (path: string) => void;
  /** Problems under any of these paths, for a section's head. */
  errorsIn: (paths: string[]) => number;
  /** Which of these settings differ from the default, for a collapsed section's head. */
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

/**
 * The form of one entity of the Lists area. `start` is what a new one begins as. `followKey` is
 * the key its way to the edges is followed under. `flags` are sent with a replace (a lookup
 * provider's "clear cached verdicts", a feed provider's confirmed feed deletion).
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
  save?: (
    args: {
      id?: string;
      body: EntityTypes[K];
      base?: EntityTypes[K];
      flags?: SaveFlags;
    },
    write: (args: { id?: string; body: EntityTypes[K]; base?: EntityTypes[K]; flags?: SaveFlags }) => Promise<Outcome>,
  ) => Promise<Outcome>;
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
  const initial = React.useMemo(() => saved ?? start ?? (schemaDefault(component) as EntityTypes[K]), [saved, start, component]);
  const [warnings, setWarnings] = React.useState<Issue[]>([]);

  const form = useFormState<EntityTypes[K], EntityTypes[K] | undefined>({
    initial,
    // The entity the draft was started from (`base` below) is what a save checks core still has:
    // a read that brings other values under an edit does not move it, so a plain Save cannot
    // write over a change the form has just reported.
    source: saved,
    validate,
    save: async (values, { overwrite, base }) => {
      const id = (values as { id?: string }).id ?? "";
      const key = followKey(id);
      const send = async (args: { id?: string; body: EntityTypes[K]; base?: EntityTypes[K]; flags?: SaveFlags }) => {
        followConfigChange(key, creating ? `${what} created` : `${what} saved`, edges);
        try {
          const write = (a: typeof args) => mutation.mutateAsync(a);
          const outcome = saveOver ? await saveOver(args, write) : await write(args);
          followEffects(key, (outcome as { effects?: Parameters<typeof followEffects>[1] }).effects);
          setWarnings(outcome.warnings.filter((w) => w.severity !== "error"));
          // A save that made or deleted feeds changed more than this entity: core also takes a
          // deleted feed out of its bundles, and no event says so. Everything configured is read again.
          if ((outcome.feeds_added ?? []).length > 0 || (outcome.feeds_deleted ?? []).length > 0) invalidateConfig(qc);
          return outcome;
        } catch (e) {
          endFollow(key);
          if (issueAt && e instanceof ApiError) e.issues.forEach((issue, n) => (e.issues[n] = issueAt(issue)));
          throw e;
        }
      };
      if (holds.current) throw new NotSaved("Nothing was saved: a field holds text that is not part of the form yet (JSON that does not parse, or an item typed but not added). Correct or clear it, then save.");
      if (beforeSave && !(await beforeSave(values, saved))) throw new NotSaved();
      if (!saved) {
        const outcome = await send({ body: values });
        void qc.invalidateQueries({ queryKey: qk.changes });
        guard.allowNext();
        onSaved?.(id, outcome);
        return;
      }
      let against = base ?? saved;
      let body = values;
      if (overwrite) {
        // "Save mine over it": the reader's changes on top of what core has now.
        const current = await getEntity(kind, id);
        body = mergeKeepingMine(against, values, current).value;
        against = current;
      }
      const outcome = await send({ id, body, base: against, flags: flags?.() });
      void qc.invalidateQueries({ queryKey: qk.changes });
      // The page reads the entity again before another save can start from it.
      await qc.invalidateQueries({ queryKey: qk.entity(kind, id) });
      onSaved?.(id, outcome);
    },
  });

  const unshown = useUnshown(form);
  const v = form.values;
  const set = React.useCallback(
    (path: string, value: unknown) => {
      const at = path.indexOf(".");
      if (at < 0) {
        form.set(path as keyof EntityTypes[K], value as never);
        return;
      }
      const top = path.slice(0, at) as keyof EntityTypes[K];
      form.set(top, withValueAt(form.values, path, value)[top]);
    },
    [form],
  );
  const labels: Record<string, string> = {};
  for (const path of Object.keys(form.errors)) {
    const known = Object.keys(fieldLabels)
      .filter((p) => under(path, p))
      .sort((a, b) => b.length - a.length)[0];
    // A problem inside a list the form shows entry by entry (`files[1]`) says which entry.
    const entry = known ? /^[.[](\d+)/.exec(path.slice(known.length)) : null;
    const knownLabel = known ? (fieldLabels[known] ?? known) : undefined;
    labels[path] = knownLabel ? (entry ? `${knownLabel}, entry ${Number(entry[1]) + 1}` : knownLabel) : humanize(path.split(".").pop() ?? path);
  }
  // Text a control holds is unsaved work too, and Discard changes drops it with the rest.
  const shown: FormApi<EntityTypes[K]> = {
    ...form,
    dirty: form.dirty || held.held,
    reset: () => {
      form.reset();
      held.reset();
    },
  };
  return {
    kind,
    form: shown,
    v,
    saved,
    creating,
    get: (path) => valueAt(v, path),
    set,
    field: (path) => form.field(path),
    prov: (path, say) => {
      const p = schemaProvenance(component, path.split("."), valueAt(v, path), say);
      return p ?? undefined;
    },
    reset: (path) => set(path, schemaDefault(component, path.split("."))),
    errorsIn: (paths) => Object.keys(form.errors).filter((e) => paths.some((p) => under(e, p))).length,
    notesIn: (specs) =>
      specs
        .filter((s) => {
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
  };
}
