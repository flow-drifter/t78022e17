// The frame of an object page whose Settings tab edits the object (DESIGN §6.8 "One form across
// tabs"): the form's summary, conflict choice and save bar are on the Settings tab always, and
// above the other tabs' content only while the form has something of its own to show. While the
// form holds anything unsaved, including text a control holds that is not in the value yet (JSON
// that does not parse, a tag typed but not added), the Settings fields stay mounted out of sight,
// so a tab switch never drops it.
//
// Another tab's content is never inside the form: a tab has forms of its own (a search, a
// backtest), and a form inside a form would submit the outer one. It also keeps its place in the
// tree whether the form shows or not, so a save or a discard made from another tab does not
// mount it again (its own state and the focus would be lost).
import * as React from "react";
import { useNavigate } from "@tanstack/react-router";
import { FormShell } from "@/components/patterns/form-shell";
import { focusField } from "@/components/patterns/steps";
import { tabPanelProps } from "@/components/patterns/tabs";
import type { ListsFormApi, ListsKind } from "./entity-form";

/** A tab's label with what it holds: problems first, else unsaved changes. */
export function marked<K extends ListsKind>(name: string, api: ListsFormApi<K>): string {
  const n = Object.keys(api.form.errors).length;
  return n > 0 ? `${name} · ${n} ${n === 1 ? "problem" : "problems"}` : api.form.dirty ? `${name} · unsaved` : name;
}

/**
 * Why an action on another tab that writes the object itself (adding a feed to the bundle, taking
 * a file, deleting a provider's feeds) is off while the Settings hold unsaved changes: the write
 * would change the object under the draft, the form would report it as changed elsewhere, and
 * "Save mine over it" would put the old lists back. Null when nothing is unsaved.
 */
export function draftLock<K extends ListsKind>(api: ListsFormApi<K>): string | null {
  return api.form.dirty ? "Save or discard your settings changes first" : null;
}

/** The reason, where the locked actions are. `what` says what is off: "adding or removing a feed changes this bundle too". */
export function LockNote({ locked, what }: { locked: string | null | undefined; what: string }) {
  if (!locked) return null;
  return (
    <p role="note" data-slot="locked-note" className="rounded-md border border-attention/50 bg-attention-surface p-2 text-small">
      {locked}: {what}.
    </p>
  );
}

export function EditFrame<K extends ListsKind>({
  api,
  tab,
  settingsTab = "settings",
  label,
  saveLabel,
  fields,
  children,
  impact,
  actions,
  showImpact,
}: {
  api: ListsFormApi<K>;
  /** The open tab. */
  tab: string;
  settingsTab?: string;
  /** The form's accessible name: "Edit bundle". */
  label: string;
  saveLabel: string;
  /** The Settings tab's fields. */
  fields: React.ReactNode;
  /** The open tab's content when it is not Settings; null when the page shows that tab itself. */
  children: React.ReactNode;
  /** What saving changes, shown beside the save bar while there is something to save. */
  impact?: React.ReactNode;
  actions?: React.ReactNode;
  /** Shows `impact` although the form itself is clean (a save option was ticked). */
  showImpact?: boolean;
}) {
  const navigate = useNavigate();
  const editing = tab === settingsTab;
  const form = api.form;
  const framed = editing || form.dirty || form.conflict !== null || form.submitting || form.failure !== null || Object.keys(form.errors).length > 0;
  // A problem's link in the summary: its field is on the Settings tab. Open it, then focus the field.
  const wanted = React.useRef<string | null>(null);
  React.useEffect(() => {
    if (!wanted.current || !editing) return;
    const el = document.getElementById(wanted.current);
    if (!el) return;
    wanted.current = null;
    focusField(el);
  });
  const onProblemLink = (e: React.MouseEvent) => {
    if (editing) return;
    const link = (e.target as HTMLElement).closest("[data-slot=error-summary] a[href^='#']");
    const href = link?.getAttribute("href")?.slice(1);
    if (!href) return;
    e.preventDefault();
    e.stopPropagation();
    wanted.current = href;
    void navigate({
      to: ".",
      search: ((prev: Record<string, unknown>) => ({
        ...prev,
        tab: settingsTab,
      })) as never,
    });
  };
  const settings =
    // The fields stay in the document, out of sight, while the form holds changes or problems, so
    // a problem's link has its field to open.
    editing || form.dirty || Object.keys(form.errors).length > 0 ? (
      <div {...(editing ? tabPanelProps(tab) : {})} hidden={!editing} className="space-y-4 outline-none">
        {api.held.scope(fields)}
      </div>
    ) : null;
  const shown = !editing && children !== null && children !== undefined && children !== false;
  return (
    <div onClickCapture={onProblemLink} className="space-y-4" data-slot="edit-frame">
      {framed ? (
        <FormShell key="form" form={form} label={label} labels={api.labels} unshown={api.unshown} saveLabel={saveLabel} guard={api.guard} actions={actions} changes={api.changes}>
          {settings}
          {(form.dirty || showImpact) && impact}
        </FormShell>
      ) : null}
      {shown ? (
        <div key="tab" {...tabPanelProps(tab)} className="space-y-4 outline-none">
          {children}
        </div>
      ) : null}
    </div>
  );
}
