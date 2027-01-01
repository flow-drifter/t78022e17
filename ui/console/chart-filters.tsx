import type { ReactNode } from "react";
import { fmt } from "./routes";

export function toggle(values: string[], id: string) {
  if (!id) return [];
  return values.includes(id) ? values.filter((v) => v !== id) : [...values, id];
}
export function ChartFilters({
  label, items, selected, onChange, className, children, summary,
}: Readonly<{
  label: string;
  summary?: ReactNode;
  items: readonly { id: string; colour?: string }[];
  selected: string[];
  onChange: (next: string[]) => void;
  className: string;
  children: (id: string) => ReactNode;
}>) {
  // The empty filter shows every category. Its first click isolates one series.
  return (
    <fieldset className={className} aria-label={label}>
      {summary}
      {items.map(({ id, colour }) => {
        const active = !selected.length || selected.includes(id);
        return (
          <button type="button" key={id} className={colour} aria-pressed={active}
            onClick={() => {
              const next = toggle(selected, id);
              onChange(next.length === items.length ? [] : next);
            }}>
            {children(id)}
          </button>
        );
      })}
    </fieldset>
  );
}

export function ChartTotal({ total, visible }: Readonly<{ total: number; visible: number }>) {
  return (
    <small className="chart-total">
      {visible !== total && fmt(visible) + " of "}
      <span>{fmt(total)}</span> {total === 1 ? "query" : "queries"}
    </small>
  );
}
