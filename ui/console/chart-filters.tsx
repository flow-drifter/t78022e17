import type { ReactNode } from "react";
import { fmt } from "./routes";

export const decisionColours: Record<string, string> = { Allowed: "blue", Blocked: "red", Refused: "amber", Failed: "violet", Rewritten: "teal" };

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

function chartUnitLabel(total: number, lookup: boolean) {
  if (lookup) return total === 1 ? "lookup" : "lookups";
  return total === 1 ? "query" : "queries";
}

export function ChartTotal({ total, visible, lookup = false }: Readonly<{ total: number; visible: number; lookup?: boolean }>) {
  return (
    <small className="chart-total">
      {visible !== total && fmt(visible) + " of "}
      <span>{fmt(total)}</span> {chartUnitLabel(total, lookup)}
    </small>
  );
}

const outcomes = Object.entries(decisionColours).map(([id, colour]) => ({ id, colour }));
const verdicts = [
  { id: "Other verdicts", colour: "blue" },
  { id: "Block verdicts", colour: "red" },
  { id: "Failed", colour: "violet" },
];

export function DecisionFilters({
  decisions, selected, onChange, layout = "toolbar",
}: Readonly<{
  decisions: string[];
  selected: string[];
  onChange: (next: string[]) => void;
  layout?: "toolbar" | "dashboard" | "panel" | "lookup";
}>) {
  const toolbar = layout === "toolbar";
  const lookup = layout === "lookup";
  const visible = selected.length ? decisions.filter((d) => selected.includes(d)).length : decisions.length;
  return (
    <ChartFilters
      className={toolbar ? "decisions" : "decision-figures figures " + layout + "-figures"}
      label={lookup ? "Filter by verdict" : "Filter by decision"}
      items={lookup ? verdicts : outcomes}
      selected={selected}
      onChange={onChange}
      summary={toolbar && <ChartTotal total={decisions.length} visible={visible} />}
    >
      {(name) => {
        const count = fmt(decisions.filter((d) => d === name).length);
        return toolbar ? (
          <><i className="chart-key" />{count} {name.toLowerCase()}</>
        ) : (
          <><small>{name}</small><strong>{count}</strong></>
        );
      }}
    </ChartFilters>
  );
}
