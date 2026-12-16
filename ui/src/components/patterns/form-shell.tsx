import * as React from "react";
import { useLocation } from "@tanstack/react-router";
import { TriangleAlertIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { ApiError, StaleEntity, errorMessage } from "@/api/errors";
import { cn } from "@/lib/utils";
import { useDraft, type usePageDraftGuard } from "./drafts";
import { focusField } from "./steps";

/**
 * A save that found the object changed since the form was opened: core's 409, or the client's own
 * check (`StaleEntity`), told by the class itself: a production build renames classes, so a
 * comparison with the class's name holds only in development.
 */
export function isConflict(e: unknown): boolean {
  return (e instanceof ApiError && e.status === 409) || e instanceof StaleEntity;
}

export interface FormOptions<T, S = undefined> {
  /** The saved value the form edits. A new one is adopted while the form holds no changes. */
  initial: T;
  /**
   * The saved object `initial` was made from, for a save that checks whether the object changed
   * (`useSaveEntity`'s `base`). The page replaces it with every read; the form keeps the one its
   * draft started from and hands that to `save` as `base`. Checking against the latest read
   * instead would let a plain Save write over a change the form has just reported.
   */
  source?: S;
  /** Preview forms have no write conflict or overwrite action. */
  purpose?: "save" | "preview";
  /** The form's own checks: field path → message. Core's answer is the authority; these save a round trip. */
  validate?: (values: T) => Record<string, string>;
  /**
   * Saves. Throws on failure: an `ApiError` with issues puts them on their fields, a conflict
   * (`isConflict`) brings up the choice to reload or save over. `overwrite` is true for the
   * second. `base` is the `source` the draft was started from.
   */
  save: (values: T, opts: { overwrite: boolean; base: S }) => Promise<void>;
  /**
   * Fields the form keeps under another name than core's path for them, or as a part of one:
   * field → core's path (`ip` → `bind`, `managed` → `tls`). A change to the field clears core's
   * problems at that path and inside it, as it does at the field's own name. Pass a constant: `set`
   * changes with it.
   */
  paths?: Partial<Record<keyof T, string>>;
}

export interface FormApi<T> {
  values: T;
  set: <K extends keyof T>(field: K, value: T[K]) => void;
  /** Changes the values from what they are now, after any change made before in the same event (a form's own bookkeeping, such as the paths set here, #71). */
  update: (change: (values: T) => T) => void;
  /** True while the form holds changes that are not saved. */
  dirty: boolean;
  /** Field path → message, from the form's checks (after the first save attempt) and from core. */
  errors: Record<string, string>;
  /** What a `Field` of this form needs: a stable id and the field's error. */
  field: (name: string) => { id: string; error: string | null };
  submitting: boolean;
  submit: (opts?: { overwrite?: boolean }) => Promise<boolean>;
  /** Drops the changes. */
  reset: () => void;
  /** The object changed elsewhere: at save (a conflict), or under an edit in progress. */
  conflict: "at-save" | "while-editing" | null;
  /** A failure that belongs to no field. */
  failure: unknown;
  /** Counts save attempts that left problems, for moving focus to the summary. */
  attempt: number;
  id: string;
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/**
 * The state of a form (DESIGN §6.8): values, what is unsaved, errors by field from the form's
 * own checks and from core (`ApiError.fieldErrors()`), a save in progress, and what to do when
 * the object changed under the edit.
 */
export function useFormState<T extends object, S = undefined>({ initial, source, validate, save, paths, purpose = "save" }: FormOptions<T, S>): FormApi<T> {
  const id = React.useId();
  const [values, setValues] = React.useState(initial);
  const [base, setBase] = React.useState(initial);
  const [server, setServer] = React.useState<Record<string, string>>({});
  const [tried, setTried] = React.useState(false);
  const [submitting, setSubmitting] = React.useState(false);
  const [conflict, setConflict] = React.useState<FormApi<T>["conflict"]>(null);
  const [failure, setFailure] = React.useState<unknown>(null);
  const [attempt, setAttempt] = React.useState(0);
  const dirty = !same(values, base);

  // The saved value changed (a refetch, another tab's save): take it while nothing is unsaved,
  // otherwise keep the edit and say that it now sits on something that moved. One equal to what
  // the edit is measured from (the read of the form's own save, #146) moved nothing under it.
  // Undefined: the saved value is to be taken again as if it were new (after a save, below).
  const [seen, setSeen] = React.useState<T | undefined>(initial);
  if (!same(seen, initial)) {
    setSeen(initial);
    if (!dirty || same(values, initial)) {
      setValues(initial);
      setBase(initial);
      setConflict(null);
    } else if (purpose === "save" && !submitting && !same(initial, base)) {
      // A save that was refused for this very change already said "Not saved": the refetch that
      // follows it brings the changed value and must not take that message back.
      setConflict((c) => c ?? "while-editing");
    }
  }

  // The object the draft started from: the latest `source` for as long as its values are the
  // ones the unsaved changes are measured from (a clean form, a read that changed nothing the
  // form holds, the read that follows the form's own save). A read that brought other values
  // under an edit does not move it, so a save still checks against what the edit began with.
  const [origin, setOrigin] = React.useState(source);
  if (origin !== source && same(initial, base)) setOrigin(source);

  const client = tried && validate ? validate(values) : {};
  const errors = { ...server, ...client };

  const set = React.useCallback(
    <K extends keyof T>(field: K, value: T[K]) => {
      setValues((v) => ({ ...v, [field]: value }));
      // Core's complaint was about the value that was just replaced: the field's own, and any
      // inside it (`block_response.ttl`, `macs.0`) when the field holds an object or a list.
      setServer((s) => {
        const names = [String(field), paths?.[field]].filter((n): n is string => !!n);
        const gone = Object.keys(s).filter((k) => names.some((name) => k === name || k.startsWith(`${name}.`) || k.startsWith(`${name}[`)));
        if (gone.length === 0) return s;
        return Object.fromEntries(Object.entries(s).filter(([k]) => !gone.includes(k)));
      });
    },
    [paths],
  );

  const update = React.useCallback((change: (values: T) => T) => setValues(change), []);

  const submit = async (opts: { overwrite?: boolean } = {}): Promise<boolean> => {
    setTried(true);
    setFailure(null);
    const problems = validate ? validate(values) : {};
    if (Object.keys(problems).length > 0) {
      setServer({});
      setAttempt((n) => n + 1);
      return false;
    }
    setSubmitting(true);
    const before = seen;
    try {
      await save(values, { overwrite: opts.overwrite ?? false, base: origin as S });
      // What was saved is what changes are measured from now. The saved value the page passes
      // in may still be the one from before until its read arrives: the form keeps showing what
      // was saved meanwhile, rather than taking that for a change.
      setBase(values);
      // A read that arrived during the save is taken again now, as core stores the save (a name
      // trimmed), with the object it came from.
      setSeen((s) => (s === before ? s : undefined));
      setServer({});
      setConflict(null);
      return true;
    } catch (e) {
      if (purpose === "save" && isConflict(e) && !opts.overwrite) setConflict("at-save");
      else if (e instanceof ApiError && Object.keys(e.fieldErrors()).length > 0) {
        setServer(e.fieldErrors());
        // Problems core names without a field stay visible beside the fields'.
        setFailure(e.issues.some((i) => !i.field && i.severity === "error") ? e : null);
      } else setFailure(e);
      setAttempt((n) => n + 1);
      return false;
    } finally {
      setSubmitting(false);
    }
  };

  const reset = () => {
    setValues(initial);
    setBase(initial);
    setServer({});
    setTried(false);
    setConflict(null);
    setFailure(null);
  };

  return {
    values,
    set,
    update,
    dirty,
    errors,
    // Core names a problem inside a list by its path (`macs.0`, `macs[0]`): it belongs to the list's field.
    field: (name) => ({ id: `${id}-${name}`, error: errors[name] ?? Object.entries(errors).find(([k]) => k.startsWith(`${name}.`) || k.startsWith(`${name}[`))?.[1] ?? null }),
    submitting,
    submit,
    reset,
    conflict,
    failure,
    attempt,
    id,
  };
}

/**
 * The frame of a form (DESIGN §6.8, §8): a summary of what keeps it from being saved (focused
 * after a failed save, each item a link to its field), the choice when the object changed
 * elsewhere, the fields, and a save bar that stays in view with what is unsaved. Unsaved changes
 * count as a draft: with `guard` (`usePageDraftGuard`), leaving the page asks first.
 */
export function FormShell<T>({
  form,
  purpose = "save",
  label,
  labels,
  unshown,
  saveLabel,
  savingLabel = "Saving…",
  guard,
  actions,
  changes,
  children,
  className,
}: {
  form: FormApi<T>;
  purpose?: "save" | "preview";
  /** The form's accessible name: "New client", "Edit client". */
  label: string;
  /** Field path → the field's label, for the summary. */
  labels: Record<string, string>;
  /**
   * Problem path → why the form shows no control for its field now ("not shown while …"), or ""
   * for a problem no field holds. Such a problem is said by its field's name with the reason and
   * is not a link: there is nothing to bring into view.
   */
  unshown?: Record<string, string>;
  saveLabel: string;
  savingLabel?: string;
  guard?: ReturnType<typeof usePageDraftGuard>;
  /** Other actions in the save bar (Delete), at its far end. */
  actions?: React.ReactNode;
  /** What the save does beyond the values, beside "Unsaved changes": "1 new override". */
  changes?: string;
  children: React.ReactNode;
  className?: string;
}) {
  const summary = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    if (form.attempt > 0) summary.current?.focus();
  }, [form.attempt]);
  const problems = Object.entries(form.errors);
  const body = (
    <form
      aria-label={label}
      noValidate
      data-slot="form"
      className={cn("space-y-4", className)}
      onSubmit={(e) => {
        // Only this form's own submit saves. React's submit event also arrives here from a form
        // rendered inside this one's content (a search box in a dialog or a portal): that form
        // answers it itself.
        if (e.target !== e.currentTarget) return;
        e.preventDefault();
        void form.submit();
      }}
    >
      <DraftMark dirty={purpose === "save" && form.dirty} />
      {purpose === "save" && <WantedField form={form} />}
      {(problems.length > 0 || form.failure !== null) && (
        <div ref={summary} tabIndex={-1} role="alert" data-slot="error-summary" className="rounded-md border border-critical/40 bg-critical-surface p-3 text-body outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50">
          <p className="flex items-center gap-2 font-medium text-critical-foreground">
            <TriangleAlertIcon className="size-4 shrink-0" aria-hidden />
            {problems.length > 0 ? `${problems.length} ${problems.length === 1 ? "problem keeps" : "problems keep"} this from being ${purpose === "preview" ? "previewed" : "saved"}` : purpose === "preview" ? "Preview failed" : "This was not saved"}
          </p>
          {problems.length > 0 && (
            <ul className="mt-1 list-disc space-y-0.5 pl-5">
              {problems.map(([field, message]) =>
                unshown?.[field] !== undefined ? (
                  <li key={field} data-slot="unshown-problem">
                    <span className="font-medium">{labels[field] ?? field}</span>
                    {unshown[field] !== "" && ` (${unshown[field]})`}: {message}
                  </li>
                ) : (
                  <li key={field}>
                    <a
                      href={`#${form.field(field).id}`}
                      className="font-medium underline underline-offset-2"
                      onClick={(e) => {
                        // A link to the field: focus it, which also scrolls it into view.
                        const el = controlOf(form, field);
                        if (el) {
                          e.preventDefault();
                          focusField(el);
                        }
                      }}
                    >
                      {labels[field] ?? field}
                    </a>
                    : {message}
                  </li>
                ),
              )}
            </ul>
          )}
          {form.failure !== null && <p className="mt-1 break-words">{errorMessage(form.failure)}</p>}
        </div>
      )}
      {purpose === "save" && form.conflict && (
        <div role="alert" data-slot="form-conflict" className="space-y-2 rounded-md border border-attention/50 bg-attention-surface p-3 text-body">
          <p className="font-medium text-attention-foreground">
            {form.conflict === "at-save" ? "Not saved: this was changed elsewhere after you opened it." : "This was changed elsewhere while you were editing."}
          </p>
          <p>Your changes are still in the form. Load the latest to see what changed (your changes are dropped), or save yours over it.</p>
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" size="sm" onClick={form.reset}>
              Load the latest
            </Button>
            <Button type="button" variant="outline" size="sm" disabled={form.submitting} onClick={() => void form.submit({ overwrite: true })}>
              Save mine over it
            </Button>
          </div>
        </div>
      )}
      {children}
      <div data-slot="save-bar" className="sticky bottom-0 z-10 -mx-1 flex flex-wrap items-center gap-2 border-t bg-background/95 px-1 py-3 backdrop-blur supports-[backdrop-filter]:bg-background/80">
        <Button type="submit" disabled={form.submitting}>
          {form.submitting ? savingLabel : saveLabel}
        </Button>
        {purpose === "save" && form.dirty && (
          <Button type="button" variant="ghost" onClick={form.reset} disabled={form.submitting}>
            Discard changes
          </Button>
        )}
        <span className="text-small text-muted-foreground" role="status">
          {purpose === "save" && form.dirty && ["Unsaved changes", changes].filter(Boolean).join(" · ")}
        </span>
        {actions && <span className="ml-auto flex flex-wrap items-center gap-2">{actions}</span>}
      </div>
    </form>
  );
  return guard ? (
    <>
      {guard.scope(body)}
      {guard.dialog}
    </>
  ) : (
    body
  );
}

/**
 * The control a problem at `path` belongs to: the field of that name, or else of the path it is
 * part of (`tls.managed` → `tls`, `limits.udp_payload` → `limits`, `macs[0]` → `macs`).
 */
function controlOf<T>(form: FormApi<T>, path: string): HTMLElement | null {
  for (let p = path; p !== ""; p = p.slice(0, Math.max(0, p.lastIndexOf("."), p.lastIndexOf("[")))) {
    const el = document.getElementById(form.field(p).id);
    if (el) return el;
  }
  return null;
}

declare module "@tanstack/react-router" {
  interface HistoryState {
    /** The field the page that opens is to focus, by its path: how a search leads to a setting. */
    field?: string;
  }
}

/** Focuses the field a link to this page asked for, once its control is there: once for each time the link is followed. */
function WantedField<T>({ form }: Readonly<{ form: FormApi<T> }>) {
  const { field, entry } = useLocation({ select: (l) => ({ field: l.state.field, entry: l.state.__TSR_key }) });
  const done = React.useRef<string | undefined>(undefined);
  React.useEffect(() => {
    if (field === undefined || done.current === entry) return;
    const el = controlOf(form, field);
    if (!el) return;
    done.current = entry;
    focusField(el);
    el.scrollIntoView({ block: "center" });
  });
  return null;
}

/** Reports the form's unsaved changes to the draft scope around it. */
export function DraftMark({ dirty }: { dirty: boolean }) {
  useDraft(dirty);
  return null;
}
