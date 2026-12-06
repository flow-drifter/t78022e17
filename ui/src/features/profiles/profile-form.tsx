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
import type { Provenance } from "@/components/patterns/setting-field";
import { getEntity } from "@/api/entities";
import { qk, useEntities, useSaveEntity } from "@/api/queries";
import type { Issue, ProfileDef, ResolvedView } from "@/api/types";
import { COUPLED_FIELDS, mergeKeepingMine } from "@/lib/merge";
import { endFollow, followEffects } from "@/features/rollout/follow";
import { followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { getProfileResolved, profileFollowKey } from "./data";
import { FIELDS, bodyOf, changeLines, changedFields, defaultOf, fieldOf, hiddenWhy, inheritedValues, overrideKey, overridesOf, provenanceOf, validateProfile, valueWords, valuesOf, withOverride, type ProfileField, type ProfileTab, type ProfileValues } from "./model";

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
  const save = useSaveEntity("profiles");
  const qc = useQueryClient();
  const navigate = useNavigate();
  // The form stays mounted across the page's tabs: switching one is not leaving.
  const guard = usePageDraftGuard({ staysOnPage: true });
  const creating = saved === undefined;
  const savedOverrides = React.useMemo(() => overridesOf(view?.stored), [view]);
  const start = React.useMemo(() => valuesOf(saved ?? initial, saved ? savedOverrides : (initialOverrides ?? [])), [saved, initial, savedOverrides, initialOverrides]);
  const savedValues = React.useMemo(() => valuesOf(saved, savedOverrides), [saved, savedOverrides]);
  // What the profile inherits: Reset brings it back, and "Set here" says it beside the value.
  const inherited = React.useMemo(() => inheritedValues(view), [view]);
  const existingIds = React.useMemo(() => (profiles.data ?? []).map((p) => p.id ?? ""), [profiles.data]);
  const [asking, setAsking] = React.useState<{ lines: string[]; answer: (ok: boolean) => void } | null>(null);
  const [warnings, setWarnings] = React.useState<Issue[]>([]);

  const form = useFormState<ProfileValues, ProfileDef | undefined>({
    initial: start,
    // The entity the form's draft was edited from (`base` below) is what a save checks core still has.
    source: saved,
    validate: (x) => validateProfile(x, { creating, existingIds }),
    save: async (values, { overwrite, base }) => {
      const key = profileFollowKey(values.id);
      const write = async (args: Parameters<typeof save.mutateAsync>[0], what: string) => {
        // What each edge is served now, to tell the configuration this save produces from it.
        followConfigChange(key, what, edges);
        try {
          const outcome = await save.mutateAsync(args);
          followEffects(key, (outcome as { effects?: Parameters<typeof followEffects>[1] }).effects);
          setWarnings(((outcome as { warnings?: Issue[] }).warnings ?? []).filter((w) => w.severity !== "error"));
        } catch (e) {
          endFollow(key);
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
      let against = base ?? saved;
      let body = bodyOf(values, against);
      if (overwrite) {
        // "Save mine over it": the reader's changes on top of what core has now. The block list,
        // the trial list and the lookup providers are checked together by core, so they are taken
        // from one side as a whole; when that replaces a change made elsewhere (an enforcement,
        // say), it is said in words first.
        const [current, currentView] = await Promise.all([getEntity("profiles", id), getProfileResolved(id)]);
        const theirs = valuesOf(current, overridesOf(currentView.stored));
        const merged = mergeKeepingMine(valuesOf(against, savedOverrides), values, theirs, COUPLED_FIELDS.profiles);
        if (merged.replaced.length > 0) {
          const ok = await new Promise<boolean>((answer) => setAsking({ lines: changeLines(theirs, merged.value), answer }));
          setAsking(null);
          if (!ok) throw new KeptOpen();
        }
        // What either side sets here stays set, but what this draft reset (#71).
        const dropped = savedOverrides.filter((o) => !values.$overrides.includes(o));
        const kept = [...new Set([...values.$overrides, ...theirs.$overrides])].filter((o) => !dropped.includes(o));
        against = current;
        body = bodyOf({ ...merged.value, $overrides: kept.sort((a, b) => a.localeCompare(b)) }, current);
      }
      await write({ id, body, base: against }, "Profile saved");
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
  const reset = (path: string) => {
    const key = overrideKey(path);
    if (key !== null && key !== path) {
      // A blocked reply or the TTL range is inherited whole.
      form.set(key as keyof ProfileValues, defaultOf(key, inherited) as never);
    } else write(path, defaultOf(path, inherited));
    mark(path, false);
  };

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
    el.focus();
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
      here.focus();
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
              <p>
                Since you opened this profile, its block bundles, bundles on trial or lookup providers were changed elsewhere, and you changed them too. Core checks these three together, so yours replace all three. Compared with
                what is in place now, saving yours does this:
              </p>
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
    reset,
    errorsIn,
    notesIn: (paths) =>
      paths
        .filter((p) => provenanceOf(p, v, inherited)?.source === "override")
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
