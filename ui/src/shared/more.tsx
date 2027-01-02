// Many names, or many entries: the first few, and how many more there are.
import { useState, type ReactNode } from "react";
import { fmt } from "./routes";

/** The first `shown` names and how many more: "One, Two +98 more" in a list, "One, Two and 98 more" in a sentence. */
export function firstNames(names: readonly string[], { shown = 3, all = names.length, sentence = false } = {}): string {
  const first = names.slice(0, shown).join(", ");
  const more = all - Math.min(shown, names.length);
  if (more <= 0) return first;
  return `${first} ${sentence ? "and " : "+"}${fmt(more)} more`;
}

/** The same in a list's cell, with two names. Long ones are cut, each in its share, so that both and the number stay in sight. */
export function NamesCell({ names, none }: Readonly<{ names: readonly string[]; none: string }>) {
  const [first, second] = names;
  if (first === undefined) return none;
  const more = names.length - 2;
  return (
    <span className="names-cell">
      <span>{first}</span>
      {second !== undefined && <small>, </small>}
      {second !== undefined && <span>{second}</span>}
      {more > 0 && <small>{` +${fmt(more)} more`}</small>}
    </span>
  );
}

/** The first entries of a list, and the others on demand. */
export function FirstOf<T>({ items, shown = 3, children }: Readonly<{ items: readonly T[]; shown?: number; children: (items: readonly T[]) => ReactNode }>) {
  const [open, setOpen] = useState(false);
  const more = items.length - shown;
  return (
    <>
      {children(open ? items : items.slice(0, shown))}
      {more > 0 && (
        <button type="button" className="text-link" aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? "Show fewer" : `+${fmt(more)} more`}
        </button>
      )}
    </>
  );
}
