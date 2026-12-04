import * as React from "react";
import { ArrowDownIcon, ArrowUpIcon, XIcon } from "lucide-react";
import type { ControlProps } from "@/components/patterns/field";
import { useListFocus } from "@/components/patterns/list-focus";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { escapeControl } from "@/lib/text";
import { cn } from "@/lib/utils";

export interface ListChoice {
  value: string;
  label?: string;
  /** Why it cannot be added; it is listed with the reason rather than left out. */
  blocked?: string | null;
}

/**
 * A list of objects chosen by id, in an order that matters (a profile's block bundles, its lookup
 * providers). Each row can be moved one place up or down and removed, by buttons that name the
 * row ("Move block-ads up"); after a move the focus stays on the row's button, so repeated moves
 * from the keyboard keep moving it, and its new place is announced once. After a row is removed,
 * or leaves the list by a button of `actions` (Enforce), the focus goes to the same button of the
 * next row, else the previous one, else the add control (`useListFocus`), and what left is
 * announced. New entries come from the objects that exist; one that cannot be added is listed
 * with the reason.
 *
 * The group takes the field's control props: the field's label names it, and the error summary's
 * link can focus it.
 */
export function OrderedIdList({
  label,
  value,
  onChange,
  choices,
  addLabel,
  renderItem,
  empty,
  ordered = true,
  actions,
  removeLabel,
  removeText,
  className,
  ...control
}: {
  /** The field's label: it names the add control and the remove buttons. */
  label: string;
  value: string[];
  onChange: (next: string[]) => void;
  /** What could be listed. Entries already in the list are left out here. */
  choices: ListChoice[];
  /** The add control's placeholder: "Add a block bundle". */
  addLabel: string;
  /** What a row shows for its id: a link, what the object is. Its id as text when left out. */
  renderItem?: (id: string, index: number) => React.ReactNode;
  /** What the empty list means, in a sentence. */
  empty: string;
  /** False for a list whose order means nothing: no numbers, no move buttons. */
  ordered?: boolean;
  /**
   * Further buttons for a row, before Remove. One that takes the row out of this list carries
   * `data-list-action` with a name of its own (`enforce`): the focus then goes to the same button
   * of a neighbouring row instead of being lost with the row.
   */
  actions?: (id: string, index: number) => React.ReactNode;
  /** What removing a row is called here, when "Remove … from <label>" does not say it: "Stop trial of block-new". */
  removeLabel?: (id: string) => string;
  /** Words on the remove button in place of the cross, where removing is an act with a name of its own: "Stop trial". */
  removeText?: string;
  className?: string;
} & Partial<ControlProps>) {
  const group = React.useRef<HTMLDivElement>(null);
  const add = React.useRef<HTMLButtonElement>(null);
  const [said, setSaid] = React.useState("");
  // With nothing left to go to, the add control; where there is nothing to add either, the list itself.
  const focus = useListFocus(value, () => add.current ?? group.current);
  // The add control is made anew for each entry added (below), and the one that had the focus
  // goes with the entry: the new one takes it, so the next entry can be added from the keyboard.
  const added = React.useRef(false);
  React.useEffect(() => {
    if (!added.current) return;
    added.current = false;
    (add.current ?? group.current)?.focus();
  }, [value.length]);
  const move = (index: number, step: -1 | 1) => {
    const to = index + step;
    const item = value[index];
    const other = value[to];
    if (to < 0 || to >= value.length || item === undefined || other === undefined) return;
    const next = [...value];
    next[index] = other;
    next[to] = item;
    setSaid(`${escapeControl(item)} is now ${to + 1} of ${value.length}.`);
    onChange(next);
  };
  const remove = (id: string) => {
    added.current = false;
    setSaid(`${escapeControl(id)} is no longer in ${label}.`);
    onChange(value.filter((x) => x !== id));
  };
  const open = choices.filter((c) => !value.includes(c.value));
  const Rows = ordered ? "ol" : "ul";
  return (
    <div
      ref={group}
      id={control.id}
      role="group"
      aria-labelledby={control.id ? `${control.id}-label` : undefined}
      aria-label={control.id ? undefined : label}
      aria-describedby={control["aria-describedby"]}
      aria-invalid={control["aria-invalid"]}
      tabIndex={-1}
      data-slot="ordered-list"
      className={cn("space-y-2 rounded-md outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50", control["aria-invalid"] && "ring-1 ring-critical", className)}
    >
      {value.length === 0 ? (
        <p className="text-small text-muted-foreground">{empty}</p>
      ) : (
        <Rows className="divide-y rounded-md border">
          {value.map((id, i) => (
            <li key={id} {...focus.row(id)} className="flex flex-wrap items-center gap-x-2 gap-y-1 px-2.5 py-1.5">
              {ordered && (
                <span aria-hidden className="w-5 shrink-0 text-right text-small text-muted-foreground tabular-nums">
                  {i + 1}.
                </span>
              )}
              <div className="min-w-0 flex-1">{renderItem ? renderItem(id, i) : <span className="font-mono text-small break-all">{escapeControl(id)}</span>}</div>
              <span className="flex shrink-0 items-center gap-1">
                {actions?.(id, i)}
                {ordered && (
                  <>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      aria-label={`Move ${escapeControl(id)} up`}
                      disabled={i === 0}
                      data-list-action="up"
                      onClick={() => move(i, -1)}
                    >
                      <ArrowUpIcon />
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      aria-label={`Move ${escapeControl(id)} down`}
                      disabled={i === value.length - 1}
                      data-list-action="down"
                      onClick={() => move(i, 1)}
                    >
                      <ArrowDownIcon />
                    </Button>
                  </>
                )}
                <Button
                  type="button"
                  variant={removeText ? "outline" : "ghost"}
                  size={removeText ? "sm" : "icon-sm"}
                  aria-label={removeLabel ? removeLabel(id) : `Remove ${escapeControl(id)} from ${label}`}
                  data-list-action="remove"
                  onClick={() => remove(id)}
                >
                  {removeText ?? <XIcon />}
                </Button>
              </span>
            </li>
          ))}
        </Rows>
      )}
      <p role="status" className="sr-only">
        {said}
      </p>
      {open.length > 0 && (
        // Keyed by the list's length: after an entry is added the control shows its placeholder again.
        <Select
          key={value.length}
          value=""
          onValueChange={(v) => {
            if (!v) return;
            added.current = true;
            onChange([...value, v]);
          }}
        >
          <SelectTrigger ref={add} aria-label={`${addLabel} (${label})`} className="w-full max-w-md">
            <SelectValue placeholder={`${addLabel}…`} />
          </SelectTrigger>
          <SelectContent>
            {open.map((c) => (
              <SelectItem key={c.value} value={c.value} disabled={!!c.blocked}>
                {escapeControl(c.label ?? c.value)}
                {c.blocked ? ` (${c.blocked})` : ""}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      )}
    </div>
  );
}
