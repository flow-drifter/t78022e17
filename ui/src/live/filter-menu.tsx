import { useContext, type ComponentProps, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Funnel, X } from "lucide-react";
import { escapeControl } from "@/lib/text";
import { HeadingTools } from "../../console/overlay-context";
import { ListSearch, Pop, type ChoiceOption } from "../../console/primitives";
import { cleanLiveFilters, type LiveFilterKey, type LiveFilters } from "../../console/routes";
import { capitalise, FilterPanel, type FilterKind } from "../../console/table";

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

/** A filter that takes one value, which the address holds. */
export interface ListFilter {
  kind: FilterKind;
  param: LiveFilterKey;
  value: string;
  /** The value that takes everything. */
  all?: string;
  /** What the list shows without the filter in its address. */
  initial?: string;
  options: readonly (ChoiceOption & { search?: string; /** What to call it where the label is a tag. */ name?: string })[];
}

/** A list's filters as on Queries. The button stands in the page's heading, and what is chosen above the table. */
export function ListFilters({
  items,
  filters,
  onChange,
  search,
}: Readonly<{
  items: readonly ListFilter[];
  filters: LiveFilters | undefined;
  onChange: (patch: { filters?: LiveFilters; search?: string }) => void;
  search?: { label: string; value: string };
}>) {
  const heading = useContext(HeadingTools);
  const patchOf = ({ param, all = "", initial = all }: ListFilter, value: string): LiveFilters => ({
    [param]: value === initial ? "" : value,
  });
  const set = (patch: LiveFilters) => ({ filters: cleanLiveFilters({ ...filters, ...patch }) });
  const chosen = items.filter(({ value, all = "" }) => value !== all);
  const optionsOf = ({ options, value, all = "" }: ListFilter): ListFilter["options"] => {
    const known = options.filter((option) => option.value !== all);
    // One that is gone or not read yet, such as from an old link.
    return value === all || known.some((option) => option.value === value)
      ? known
      : [...known, { value, label: escapeControl(value) }];
  };
  const nameOf = ({ value, label, name }: ListFilter["options"][number]) => name ?? (typeof label === "string" ? label : value);
  const text = search?.value.trim();
  const chips = chosen.map((item): FilterChip => {
    const option = optionsOf(item).find(({ value }) => value === item.value);
    return {
      key: item.param,
      label: <>{capitalise(item.kind)}: {option?.label}</>,
      ariaLabel: `Clear ${item.kind} filter ${option ? nameOf(option) : ""}`,
      onClear: () => onChange(set(patchOf(item, item.all ?? ""))),
    };
  });
  if (text) {
    chips.push({ key: "search", label: escapeControl(text), ariaLabel: `Clear search ${escapeControl(text)}`, onClear: () => onChange({ search: "" }) });
  }
  const menu = (
    <FilterMenu
      active={chips.length > 0}
      groups={items.map((item) => ({
        kind: item.kind,
        mode: "single",
        options: optionsOf(item).map((option) => ({ id: option.value, text: option.search ?? nameOf(option), label: option.label })),
      }))}
      selected={Object.fromEntries(chosen.map(({ kind, value }) => [kind, [value]]))}
      onChange={(kind, id) => {
        const item = items.find((candidate) => candidate.kind === kind);
        if (item) onChange(set(patchOf(item, id || (item.all ?? ""))));
      }}
      clear={() =>
        onChange({
          ...set(Object.assign({}, ...items.map((item) => patchOf(item, item.all ?? ""))) as LiveFilters),
          ...(search ? { search: "" } : {}),
        })
      }
      search={
        search && (
          <ListSearch
            className="table-search"
            label={search.label}
            placeholder={search.label}
            value={search.value}
            onChange={(e) => onChange({ search: e.target.value })}
          />
        )
      }
    />
  );
  return (
    <>
      {heading && createPortal(menu, heading)}
      <FilterChips chips={chips} />
    </>
  );
}
