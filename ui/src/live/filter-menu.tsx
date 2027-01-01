import type { ComponentProps, ReactNode } from "react";
import { Funnel, X } from "lucide-react";
import { Pop } from "../../console/primitives";
import { FilterPanel } from "../../console/table";

/** One thing the list is narrowed to. A click clears it. */
export interface FilterChip {
  key: string;
  label: ReactNode;
  ariaLabel: string;
  onClear: () => void;
}

export function FilterChips({ chips }: Readonly<{ chips: readonly FilterChip[] }>) {
  return (
    <div className="filter-chips">
      {chips.map(({ key, label, ariaLabel, onClear }) => (
        <button key={key} type="button" className="clear-filter" aria-label={ariaLabel} onClick={onClear}>
          {label}
          <X size={13} />
        </button>
      ))}
    </div>
  );
}

/** The button that opens a list's filters. */
export function FilterMenu({
  active,
  triggerLabel,
  children,
  ...panel
}: Readonly<{ active: boolean; triggerLabel?: string; /** Above the groups. */ children?: ReactNode }> &
  ComponentProps<typeof FilterPanel>) {
  return (
    <Pop label="Filter" triggerLabel={triggerLabel} active={active} trigger={<Funnel size={16} />} buttonClass="tool">
      {children}
      <FilterPanel {...panel} />
    </Pop>
  );
}
