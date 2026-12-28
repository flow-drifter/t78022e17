import { useCallback, useEffect, useRef, type ReactNode } from "react";
import { ArrowDown, ArrowUp, Trash2 } from "lucide-react";
import { escapeControl } from "@/lib/text";

type RowAction = "up" | "down" | "remove";
export type KeepFocus = (action: RowAction, index: number) => void;

// A button at the end of the list is disabled, so the focus goes to the next one of the row.
const CANDIDATES: Record<RowAction, readonly RowAction[]> = {
  up: ["up", "down", "remove"],
  down: ["down", "up", "remove"],
  remove: ["remove"],
};

function focusRow(row: Element | undefined, action: RowAction): boolean {
  for (const candidate of CANDIDATES[action]) {
    const button = row?.querySelector<HTMLButtonElement>(`:scope > [data-row-action="${candidate}"]:enabled`);
    if (button) {
      button.focus();
      return true;
    }
  }
  return false;
}

/**
 * Keeps the keyboard focus in a list of `OrderedRow`s while its rows move, go and come. `listRef`
 * is an element around the rows, `addRef` the add control or an element around it. `keepFocus`
 * names the button to focus once the changed list has rendered.
 */
export function useOrderedRows<List extends HTMLElement, Add extends HTMLElement = HTMLDivElement>() {
  const listRef = useRef<List>(null);
  const addRef = useRef<Add>(null);
  const pending = useRef<{ action: RowAction; index: number } | null>(null);
  useEffect(() => {
    const target = pending.current;
    if (!target) return;
    pending.current = null;
    const rows = listRef.current?.querySelectorAll("[data-ordered-row]") ?? [];
    if (focusRow(rows[target.index] ?? rows[target.index - 1], target.action)) return;
    const add = addRef.current;
    const control = add?.matches("button") ? add : add?.querySelector<HTMLElement>('[role="combobox"], button');
    (control ?? listRef.current)?.focus();
  });
  const keepFocus = useCallback<KeepFocus>((action, index) => {
    pending.current = { action, index };
  }, []);
  return { listRef, addRef, keepFocus };
}

/** One entry of a list whose order counts: its label, and buttons to move or remove it. */
export function OrderedRow({
  name,
  label,
  meta,
  position,
  index,
  total,
  keepFocus,
  onMove,
  onRemove,
}: Readonly<{
  /** Names the entry in the buttons: "Move <name> up". */
  name: string;
  /** Shown instead of the name. */
  label?: ReactNode;
  /** After the label, such as a state. */
  meta?: ReactNode;
  /** The number shown before the label. Leave it out where the order doesn't count. */
  position?: number;
  index: number;
  total: number;
  /** From `useOrderedRows` of the list. */
  keepFocus: KeepFocus;
  onMove: (step: -1 | 1) => void;
  onRemove?: () => void;
}>) {
  return (
    <div className="provider-order" data-ordered-row>
      <span>
        {position === undefined ? "" : `${position}. `}
        {label ?? escapeControl(name)}
        {meta}
      </span>
      {total > 1 && (
        <>
          <button
            type="button"
            className="icon"
            data-row-action="up"
            aria-label={`Move ${name} up`}
            disabled={index === 0}
            onClick={() => {
              keepFocus("up", index - 1);
              onMove(-1);
            }}
          >
            <ArrowUp size={14} />
          </button>
          <button
            type="button"
            className="icon"
            data-row-action="down"
            aria-label={`Move ${name} down`}
            disabled={index === total - 1}
            onClick={() => {
              keepFocus("down", index + 1);
              onMove(1);
            }}
          >
            <ArrowDown size={14} />
          </button>
        </>
      )}
      {onRemove && (
        <button
          type="button"
          className="icon"
          data-row-action="remove"
          aria-label={`Remove ${name}`}
          onClick={() => {
            keepFocus("remove", index);
            onRemove();
          }}
        >
          <Trash2 size={14} />
        </button>
      )}
    </div>
  );
}
