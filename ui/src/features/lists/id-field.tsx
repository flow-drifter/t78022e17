// The id of a new feed, bundle or provider: taken from the name until it is typed, shown before
// saving, and fixed from then on. Core derives no id and refuses an empty one.
import * as React from "react";
import { Field } from "@/components/patterns/field";
import { Input } from "@/components/ui/input";
import { idFromName, isSlug } from "@/lib/ids";

export interface DerivedId {
  /** The id sent. */
  id: string;
  /** What the input shows: the id, or "" after it was cleared (the id then shows as its placeholder). */
  input: string;
  /** The id the name gives (or the fallback). */
  derived: string;
  valid: boolean;
  /** It was typed rather than taken from the name. */
  edited: boolean;
  set: (v: string) => void;
}

/**
 * An id that follows a name until it is edited (feeds.md §1's rule). A cleared id counts as not
 * typed: it follows the name again, shown as the placeholder while the field stays empty
 * (refilling the field would undo the delete key mid-edit).
 */
export function useDerivedId(kind: string, name: string, fallback?: string): DerivedId {
  const [typed, setTyped] = React.useState<string | null>(null);
  const derived = fallback || idFromName(kind, name);
  const id = typed || derived;
  return { id, input: typed ?? derived, derived, valid: isSlug(id), edited: !!typed, set: setTyped };
}

export const ID_RULE = "1–64 of a-z, 0-9, - and _, starting with a letter or digit.";

/**
 * The id input of a create form, with what the id will be and its rule. `error` is core's
 * refusal of the id (a `422` naming the `id` field, such as `id_taken`); the form passes it only
 * while the id is the one core refused. A syntax problem found here shows instead.
 */
export function IdField({ id, state, label = "Id", error }: { id?: string; state: DerivedId; label?: string; error?: string | null }) {
  const bad = state.id !== "" && !state.valid;
  return (
    <Field
      id={id}
      label={label}
      error={bad ? ID_RULE : error || null}
      help={state.id === "" ? "Taken from the name; or type one." : state.edited ? "It never changes once created." : "From the name; edit it if you like. It never changes once created."}
    >
      {(control) => <Input {...control} value={state.input} placeholder={state.derived || undefined} onChange={(e) => state.set(e.target.value)} className="max-w-md font-mono" autoComplete="off" />}
    </Field>
  );
}

/** What the name-and-id pair of a create form needs from the form that holds them. */
interface NameIdForm {
  kind: string;
  get: (path: string) => unknown;
  set: (path: string, value: unknown) => void;
  field: (path: string) => { id: string; error: string | null };
}

/**
 * The name and the id of a new object, bound to its form: the id follows the name until it is
 * typed, and both are written to the form, so what is saved is what is shown.
 */
export function NameIdFields({ api, nameHelp, namePlaceholder }: { api: NameIdForm; nameHelp: React.ReactNode; namePlaceholder?: string }) {
  const [typed, setTyped] = React.useState<string | null>(null);
  const name = (api.get("name") as string | undefined) ?? "";
  const derived = idFromName(api.kind, name);
  const id = typed || derived;
  const n = api.field("name");
  const f = api.field("id");
  return (
    <>
      <Field id={n.id} label="Name" help={nameHelp} error={n.error} required>
        {(control) => (
          <Input
            {...control}
            value={name}
            className="max-w-md"
            placeholder={namePlaceholder}
            autoComplete="off"
            onChange={(e) => {
              api.set("name", e.target.value);
              if (!typed) api.set("id", idFromName(api.kind, e.target.value));
            }}
          />
        )}
      </Field>
      <IdField
        id={f.id}
        error={f.error}
        state={{
          id,
          input: typed ?? derived,
          derived,
          valid: isSlug(id),
          edited: !!typed,
          set: (t) => {
            // Emptied, it shows what the name gives and follows the name again.
            setTyped(t);
            api.set("id", t || derived);
          },
        }}
      />
    </>
  );
}

/** The checks every create form of the area makes before sending: core refuses an empty or malformed id. */
export function checkNameId(v: { id?: string; name?: string }, taken: string[], what: string): Record<string, string> {
  const out: Record<string, string> = {};
  const id = v.id ?? "";
  const unnamed = (v.name ?? "").trim() === "";
  if (id === "") out[unnamed ? "name" : "id"] = unnamed ? `Give the ${what} a name.` : "The name gives no id: type one.";
  else if (!isSlug(id)) out.id = ID_RULE;
  else if (taken.includes(id)) out.id = `Another ${what} already has this id.`;
  return out;
}
