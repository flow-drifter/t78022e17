// A profile's form state (DESIGN §6.8): one draft of the whole profile, which the Protection and
// Settings parts both edit, so every staged change is saved by one Save and its impact is said
// once. Used by the profile's page (the parts on tabs) and by New profile (the parts one after
// the other).
import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import type { SectionNote } from "@/components/patterns/form";
import { useFormState, type FormApi } from "@/components/patterns/form-shell";
import { overrideChanges, type Overridden } from "@/components/patterns/overrides";
import { focusField } from "@/components/patterns/steps";
import type { Provenance } from "@/components/patterns/setting-field";
import { qk, useEntities, useSaveEntity } from "@/api/queries";
import { StaleEntity } from "@/api/errors";
import type { Composed } from "@/api/queries/entities";
import type { Issue, ProfileDef, ResolvedView } from "@/api/types";
import { COUPLED_FIELDS, deepEqual } from "@/lib/merge";
import { at, mergeIntents, overlapsOf, sameJson } from "@/features/lists/inherit";
import { endFollow, followEffects, type Follow } from "@/features/rollout/follow";
import { followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { getProfileResolved, profileFollowKey } from "./data";
import { FIELDS, PROFILE_LAYERS, bodyOf, soundValues, changeLines, replacedLine, withoutSystem, changedFields, fieldOf, hiddenWhy, inheritIn, inheritedValues, overrideKey, overridesOf, overriddenSettings, provenanceOf, validateProfile, valueAt, valueWords, valuesOf, withOverride, type ProfileField, type ProfileTab, type ProfileValues } from "./model";

/** Both sides changed these paths: the reader is asked before mine replaces theirs (#71). */
/** The firewall settings core checks together: confirming needs entries added. */
const FIREWALL_PAIR = ["firewall.add_entries", "firewall.confirm_before_answer"];

/** An intent with `path` set to `value`, or left out (inherited) where `value` is undefined. */
function withPath(intent: Record<string, unknown>, path: string, value: unknown): Record<string, unknown> {
  const [head, ...rest] = path.split(".");
  if (head === undefined) return intent;
  const others = Object.fromEntries(Object.entries(intent).filter(([k]) => k !== head));
  if (rest.length === 0) return value === undefined ? others : { ...others, [head]: value };
  const inner = intent[head];
  const next = withPath(inner !== null && typeof inner === "object" && !Array.isArray(inner) ? (inner as Record<string, unknown>) : {}, rest.join("."), value);
  return Object.keys(next).length === 0 ? others : { ...others, [head]: next };
}

/** The paths a profile's values set here, with their values. */
const overrideMap = (v: ProfileValues) => new Map(v.$overrides.map((p) => [p, valueAt(v, p)]));

class NeedsConfirmation extends Error {
  constructor(
    readonly lines: string[],
    readonly coupled: boolean,
    /** Each path with what both sides held there when asked. */
    readonly signature: [string, string][],
  ) {
    super("Saving yours replaces a change made elsewhere.");
  }
}

/** What a profile's draft is edited from (#71): the profile and core's view of it, read together. */
interface Snapshot {
  profile: ProfileDef;
  view: ResolvedView | undefined;
}

/** The reader chose not to save over a change made elsewhere: nothing was written, the choice stays open. */
class KeptOpen extends Error {
  constructor() {
    super("Nothing was saved. Your changes are still in the form, and what was changed elsewhere is still in place.");
  }
}

export interface ProfileFormApi {
  form: FormApi<ProfileValues>;
  v: ProfileValues;
  /** The profile as core has it; undefined for a new one. */
  saved: ProfileDef | undefined;
  savedValues: ProfileValues;
  creating: boolean;
  /** Sets the value at a field path (`"query_log"`, `"block_response.ttl"`). */
  set: (path: string, value: unknown) => void;
  /** What a `Field` needs for the field at a path: the id the error summary links to, and its problem. */
  field: (path: string) => { id: string; error: string | null };
  prov: (path: string) => Provenance | undefined;
  /** Puts back what the profile inherits (#71): the value, and the path no longer set here (a blocked reply or the TTL range whole). */
  reset: (path: string) => void;
  /** Problems inside a section, for its head. */
  errorsIn: (section: string) => number;
  /** What a section holds, for its card: problems, unsaved changes, overridden settings. */
  marksIn: (section: string) => { errors: number; dirty: boolean; overridden: number };
  /** The settings of a section that are set here, for its collapsed head. */
  notesIn: (paths: string[]) => SectionNote[];
  /** Whether the form shows a control for the field with the profile's choices as they are (model.ts `hiddenWhy`). */
  shown: (path: string) => boolean;
  /** Field path → label, for the error summary: core's paths inside a list or an object carry their field's label. */
  labels: Record<string, string>;
  /** Problem path → why the form shows no control for its field now, for the error summary (`FormShell`'s `unshown`). */
  unshown: Record<string, string>;
  guard: ReturnType<typeof usePageDraftGuard>;
  /** Which tabs hold unsaved changes and problems. */
  marks: Record<ProfileTab, { dirty: boolean; errors: number }>;
  /** What core warned about on the last save. */
  warnings: Issue[];
  /** Brings a problem's field into view: its tab, then the focus. Given to the page's click handler. */
  onProblemLink: (e: React.MouseEvent) => void;
  /** The settings it overrides, each beside what it would inherit. */
  overridden: Overridden[];
  /** Takes these overrides out of the draft, in one change. */
  inherit: (paths: string[]) => void;
  /** What a save does to the overrides, for the save bar. */
  changes: string;
  /** The dialogs the form may raise. */
  dialogs: React.ReactNode;
}

/**
 * The form of one profile. `tab` and `onTab` let a problem's link open the tab its field is on;
 * a page without tabs leaves them out.
 */
export function useProfileForm({
  saved,
  view,
  initial,
  initialOverrides,
  onSaved,
  tab,
}: {
  saved?: ProfileDef;
  /** Core's view of the saved profile (`GET profiles/{id}/resolved`, #71): what it sets here and what it inherits. */
  view?: ResolvedView;
  /** What a new profile starts from (a copy of another). */
  initial?: Partial<ProfileDef>;
  /** The paths a new profile starts out setting here: a copy's original's (#71). */
  initialOverrides?: string[];
  onSaved: (id: string) => void;
  /** The tab shown now, when the page has tabs. */
  tab?: string;
}): ProfileFormApi {
  const profiles = useEntities("profiles");
  const edges = useEdgeStatuses();
  // The edges' statuses as last read: a save that waited for a question starts its rollout from
  // these, not from the ones read when it was asked (#71).
  const latestEdges = React.useRef(edges);
  React.useEffect(() => {
    latestEdges.current = edges;
  });
  const save = useSaveEntity("profiles");
  const qc = useQueryClient();
  const navigate = useNavigate();
  // The form stays mounted across the page's tabs: switching one is not leaving.
  const guard = usePageDraftGuard({ staysOnPage: true });
  const creating = saved === undefined;
  const savedOverrides = React.useMemo(() => overridesOf(view?.stored), [view]);
  const start = React.useMemo(() => valuesOf(saved ?? initial, saved ? savedOverrides : (initialOverrides ?? [])), [saved, initial, savedOverrides, initialOverrides]);
  const savedValues = React.useMemo(() => valuesOf(saved, savedOverrides), [saved, savedOverrides]);
  // What the profile inherits: Inherit brings it back, and says it beside an override.
  const inherited = React.useMemo(() => inheritedValues(view), [view]);
  const existingIds = React.useMemo(() => (profiles.data ?? []).map((p) => p.id ?? ""), [profiles.data]);
  const [asking, setAsking] = React.useState<{ lines: string[]; coupled: boolean; answer: (ok: boolean) => void } | null>(null);
  // The question a "Save mine over it" waits on; leaving the page answers no, so no save waits on
  // a dialog nobody sees.
  const pendingAnswer = React.useRef<((ok: boolean) => void) | null>(null);
  React.useEffect(
    () => () => {
      pendingAnswer.current?.(false);
    },
    [],
  );
  const ask = (lines: string[], coupled: boolean) =>
    new Promise<boolean>((resolve) => {
      const answer = (ok: boolean) => {
        pendingAnswer.current = null;
        setAsking(null);
        resolve(ok);
      };
      pendingAnswer.current = answer;
      setAsking({ lines, coupled, answer });
    });
  const [warnings, setWarnings] = React.useState<Issue[]>([]);

  // What the draft is edited from: the profile and core's view of it, read together (#71). A save
  // checks core still has both, the intent included, so a value set elsewhere that equals its
  // default is not written over unseen.
  const snapshot = React.useMemo<Snapshot | undefined>(() => (saved ? { profile: saved, view } : undefined), [saved, view]);

  const form = useFormState<ProfileValues, Snapshot | undefined>({
    initial: start,
    // The snapshot the form's draft was edited from (`base` below) is what a save checks core still has.
    source: snapshot,
    validate: (x) => validateProfile(x, { creating, existingIds }),
    save: async (values, { overwrite, base }) => {
      const key = profileFollowKey(values.id);
      const write = async (args: Parameters<typeof save.mutateAsync>[0], what: string) => {
        // What each edge is served now, to tell the configuration this save produces from it:
        // taken as each write goes, a retried one included (core refused one on an older read),
        // so a configuration published before it is not taken for this one.
        const compose = args.compose;
        let follow = compose ? undefined : followConfigChange(key, what, latestEdges.current);
        const sent = compose
          ? {
              ...args,
              compose: async () => {
                const c = await compose();
                follow = followConfigChange(key, what, latestEdges.current);
                return c;
              },
            }
          : args;
        try {
          const outcome = await save.mutateAsync(sent);
          if (follow) followEffects(key, (outcome as { effects?: NonNullable<Follow["effects"]> }).effects, follow);
          setWarnings(((outcome as { warnings?: Issue[] }).warnings ?? []).filter((w) => w.severity !== "error"));
        } catch (e) {
          if (follow) endFollow(key, follow);
          throw e;
        }
        void qc.invalidateQueries({ queryKey: qk.changes });
      };
      if (!saved) {
        await write({ body: bodyOf(values) }, "Profile created");
        // The navigation a save makes is not a draft being dropped.
        guard.allowNext();
        onSaved(values.id);
        return;
      }
      const id = saved.id ?? "";
      const from = base ?? { profile: saved, view };
      const fromValues = valuesOf(from.profile, overridesOf(from.view?.stored));
      const mine = bodyOf(values, from.profile);
      // Core's view is read again in the profile's turn of the write queue, so nothing written in
      // between is missed: its intent and what it runs with, together.
      // Paths both sides changed that the reader confirmed, each with what both sides held then.
      const confirmed = new Map<string, string>();
      const compose = async (): Promise<Composed<ProfileDef>> => {
        const now = await getProfileResolved(id);
        const moved = !sameJson(withoutSystem(now.stored), withoutSystem(from.view?.stored)) || !deepEqual(now.effective, from.view?.effective);
        // The write is conditional on this read (`revision`): nothing written after it is lost.
        if (!moved) return { body: mine, revision: now.revision };
        if (!overwrite) throw new StaleEntity(now.effective);
        // "Save mine over it", path by path: what this draft did not change is taken as core has
        // it now (a value set or reset elsewhere stays so), what it changed is its own. The block
        // list, the trial list and the lookup providers are checked together by core, so they are
        // taken from one side as a whole. Where both sides changed the same setting, it is said in
        // words first, and asked again if either side's value there moved since.
        const ancestor = bodyOf(fromValues, from.profile);
        const theirs = valuesOf(now.effective as ProfileDef, overridesOf(now.stored));
        let merged = mergeIntents(ancestor, mine, now.stored, PROFILE_LAYERS);
        // Confirming the firewall needs entries added: a merge that would take entries off from
        // one side and confirmation on from the other (core refuses it) takes both from mine,
        // after saying so.
        const firewallClash = at(merged, "firewall.add_entries") === false && at(merged, "firewall.confirm_before_answer") === true;
        if (firewallClash) for (const p of FIREWALL_PAIR) merged = withPath(merged, p, at(mine, p));
        const overlap = [...new Set([...overlapsOf(ancestor, mine, now.stored, PROFILE_LAYERS), ...(firewallClash ? FIREWALL_PAIR.filter((p) => !sameJson(at(now.stored, p), at(ancestor, p)) && !sameJson(at(mine, p), at(now.stored, p))) : [])])].sort((a, b) => a.localeCompare(b));
        const signature = overlap.map((p): [string, string] => [p, JSON.stringify({ theirs: at(now.stored, p), mine: at(mine, p) })]);
        if (signature.some(([p, sig]) => confirmed.get(p) !== sig)) {
          const coupled = overlap.filter((p) => (COUPLED_FIELDS.profiles ?? []).flat().includes(p));
          const lines = [
            ...(coupled.length > 0 ? changeLines(theirs, { ...theirs, block: values.block, trial_bundles: values.trial_bundles, lookup_providers: values.lookup_providers }) : []),
            ...overlap.filter((p) => !coupled.includes(p)).map((p) => replacedLine(p, soundValues(values, from.profile), theirs)),
          ];
          throw new NeedsConfirmation(lines, coupled.length > 0, signature);
        }
        return { body: merged, revision: now.revision };
      };
      const attempt = async (): Promise<void> => {
        try {
          await write({ id, body: mine, compose }, "Profile saved");
        } catch (e) {
          if (!(e instanceof NeedsConfirmation)) throw e;
          // Nothing is written and the profile's write queue is free while the reader decides;
          // a yes reads the profile again and saves on what it holds then.
          if (!(await ask(e.lines, e.coupled))) throw new KeptOpen();
          for (const [p, sig] of e.signature) confirmed.set(p, sig);
          await attempt();
        }
      };
      await attempt();
      // The page reads the profile again before another save can start from it.
      await qc.invalidateQueries({ queryKey: qk.entity("profiles", id) });
      onSaved(id);
    },
  });

  const v = form.values;
  // Whether a path is set here, from the values as this event's earlier changes left them.
  const mark = React.useCallback(
    (path: string, set: boolean) => {
      if (overrideKey(path) === null) return;
      form.update((x) => withOverride(x, path, set));
    },
    [form],
  );
  const write = React.useCallback(
    (path: string, value: unknown) => {
      const at = path.indexOf(".");
      if (at < 0) {
        form.set(path as keyof ProfileValues, value as never);
        return;
      }
      const top = path.slice(0, at) as keyof ProfileValues;
      form.set(top, { ...(form.values[top] as object), [path.slice(at + 1)]: value } as never);
    },
    [form],
  );
  // A value changed here is set here (#71), even one equal to what the profile inherits.
  const set = React.useCallback(
    (path: string, value: unknown) => {
      write(path, value);
      mark(path, true);
    },
    [write, mark],
  );
  const inherit = (paths: string[]) => form.update((x) => inheritIn(x, paths, inherited));

  // Core's problems by the field that shows them; the form's own are keyed by field already. A
  // problem whose field the form does not show with the profile's choices as they are, or that
  // no field holds, has no control to sit on and no tab to count on: the summary says it by the
  // field's name, with why the field is not there (`unshown`).
  const byField = new Map<ProfileField, string>();
  const labels: Record<string, string> = {};
  const unshown: Record<string, string> = {};
  for (const [path, message] of Object.entries(form.errors)) {
    const owner = fieldOf(path);
    const why = owner ? hiddenWhy(owner, v) : "";
    if (owner && why === null) {
      if (!byField.has(owner)) byField.set(owner, message);
    } else unshown[path] = why ?? "";
    labels[path] = owner ? FIELDS[owner].label : path;
  }
  const field = (path: string) => {
    const f = fieldOf(path);
    return { id: form.field(path).id, error: (f ? byField.get(f) : undefined) ?? null };
  };
  const errorsIn = (section: string) => [...byField.keys()].filter((f) => FIELDS[f].section === section).length;
  const overridden = overriddenSettings(v, inherited);
  const sectionOf = (path: string) => {
    const f = fieldOf(path);
    return f ? FIELDS[f].section : null;
  };
  const dirtyFields = creating ? [] : changedFields(savedValues, v);
  const marks = {
    protection: { dirty: dirtyFields.some((f) => FIELDS[f].tab === "protection"), errors: [...byField.keys()].filter((f) => FIELDS[f].tab === "protection").length },
    settings: { dirty: dirtyFields.some((f) => FIELDS[f].tab === "settings"), errors: [...byField.keys()].filter((f) => FIELDS[f].tab === "settings").length },
  };

  // A problem's link: the error summary names each problem by its field; that field may be on
  // another tab or in a section that opens for its problem. Show it, then focus it.
  const wanted = React.useRef<string | null>(null);
  React.useEffect(() => {
    if (!wanted.current) return;
    const el = document.getElementById(wanted.current);
    if (!el) return;
    wanted.current = null;
    focusField(el);
  });
  const onProblemLink = (e: React.MouseEvent) => {
    const link = (e.target as HTMLElement).closest("[data-slot=error-summary] a[href^='#']");
    const href = link?.getAttribute("href")?.slice(1) ?? "";
    if (!href.startsWith(`${form.id}-`)) return;
    const owner = fieldOf(href.slice(form.id.length + 1));
    if (!owner) return;
    e.preventDefault();
    e.stopPropagation();
    const id = form.field(owner).id;
    const here = document.getElementById(id);
    if (here) {
      focusField(here);
      return;
    }
    // On another tab: open it, and focus the field once it is there.
    wanted.current = id;
    if (tab !== undefined && tab !== FIELDS[owner].tab) void navigate({ to: ".", search: ((prev: Record<string, unknown>) => ({ ...prev, tab: FIELDS[owner].tab })) as never });
  };

  const dialogs = (
    <AlertDialog open={asking !== null} onOpenChange={(o) => !o && asking?.answer(false)}>
      <AlertDialogContent data-slot="replace-confirm">
        <AlertDialogHeader>
          <AlertDialogTitle>Saving yours replaces a change made elsewhere</AlertDialogTitle>
          <AlertDialogDescription asChild>
            <div className="space-y-2 text-body text-foreground">
              {asking?.coupled ? (
                <p>
                  Since you opened this profile, its block bundles, bundles on trial or lookup providers were changed elsewhere, and you changed them too. Core checks these three together, so yours replace all three. Compared with
                  what is in place now, saving yours does this:
                </p>
              ) : (
                <p>Since you opened this profile, settings you changed were also changed elsewhere. Compared with what is in place now, saving yours does this:</p>
              )}
              <ul className="list-disc space-y-0.5 pl-5">
                {(asking?.lines ?? []).map((l) => (
                  <li key={l}>{l}</li>
                ))}
              </ul>
              <p className="text-small text-muted-foreground">To keep the other change, go back and choose Load the latest, then make your changes again.</p>
            </div>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel onClick={() => asking?.answer(false)}>Go back</AlertDialogCancel>
          <AlertDialogAction onClick={() => asking?.answer(true)}>Save mine over it</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );

  return {
    form,
    v,
    saved,
    savedValues,
    creating,
    set,
    field,
    prov: (path) => provenanceOf(path, v, inherited),
    overridden,
    inherit,
    marksIn: (section) => ({
      errors: errorsIn(section),
      dirty: dirtyFields.some((f) => FIELDS[f].section === section),
      overridden: overridden.filter((o) => sectionOf(o.key) === section).length,
    }),
    changes: overrideChanges(overrideMap(start), overrideMap(v)),
    reset: (path) => inherit([path]),
    errorsIn,
    notesIn: (paths) =>
      paths
        // Forward zones are the profile's own list, none by default: listed while it has any.
        .filter((p) => (p === "forward_zones" ? v.forward_zones.length > 0 : provenanceOf(p, v, inherited)?.source === "override"))
        .map((p) => {
          const f = fieldOf(p);
          return { label: f ? FIELDS[f].label : p, value: valueWords(p, v) };
        }),
    shown: (path) => hiddenWhy(path, v) === null,
    labels,
    unshown,
    guard,
    marks,
    warnings,
    onProblemLink,
    dialogs,
  };
}
