import * as React from "react";
import { Field } from "@/components/patterns/field";
import { Input } from "@/components/ui/input";
import { isSlug, slugFromName } from "@/lib/ids";

/** What core takes as an id (config/validate.rs `is_slug`), as the form says it. */
export const ID_RULE = "1 to 64 of a-z, 0-9, - and _, starting with a letter or a digit.";

/** The form's own check of a new object's id; null when it is fine. */
export function idProblem(id: string): string | null {
  if (id === "") return "Give it an id. Other objects and links name it by this.";
  return isSlug(id) ? null : `Not a valid id: ${ID_RULE}`;
}

/**
 * A new object's name and id: the id follows the name until the id is typed, so it is shown
 * before saving (core derives none and refuses an empty one). An id cannot change after creation,
 * so an existing object shows it in its header instead of here.
 */
export function useNameAndId(set: (field: "name" | "id", value: string) => void) {
  const typed = React.useRef(false);
  return {
    setName: (name: string) => {
      set("name", name);
      if (!typed.current) set("id", slugFromName(name));
    },
    setId: (id: string) => {
      typed.current = id !== "";
      set("id", id);
    },
  };
}

export function IdField({ value, onChange, field }: { value: string; onChange: (id: string) => void; field: { id: string; error: string | null } }) {
  return (
    <Field label="Id" required help={`How other objects and links name it. It follows the name until you type one, and cannot be changed later. ${ID_RULE}`} {...field}>
      {(control) => <Input {...control} value={value} onChange={(e) => onChange(e.target.value)} autoComplete="off" spellCheck={false} className="max-w-md font-mono" />}
    </Field>
  );
}
