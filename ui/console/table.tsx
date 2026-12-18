import { useState, type ReactNode } from "react";
import { ArrowLeft, ArrowRight, Check, Search } from "lucide-react";
import { decisionColours, MultiCheck } from "./shared";
import { fmt } from "./model";

export const filterKinds = [
  "status", "access", "preset", "guard", "lookup", "trial", "device", "profile", "category", "type", "area", "severity", "component", "feed", "bundle",
] as const;
export type FilterKind = (typeof filterKinds)[number];
type FilterOption = { id: string; text: string; label: ReactNode; chip?: ReactNode };
export type FilterGroup = { kind: FilterKind; options: FilterOption[] };
export type Selections = Partial<Record<FilterKind, string[]>>;
export const capitalise = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
const pluralOf = (kind: FilterKind) =>
  kind === "status" ? "statuses" : kind === "access" ? "clients" : kind === "category" ? "categories" : kind === "severity" ? "severities" : kind + "s";
export function toggle(values: string[], id: string) {
  if (!id) return [];
  return values.includes(id) ? values.filter((v) => v !== id) : [...values, id];
}
export function DecisionFilters({
  decisions,
  selected,
  onChange,
  figures = false,
}: {
  decisions: string[];
  selected: string[];
  onChange: (next: string[]) => void;
  figures?: boolean;
}) {
  return (
    <div className={figures ? "decision-figures figures" : "decisions"} role="group" aria-label="Filter by decision">
      {["", ...Object.keys(decisionColours)].map((name) => {
        const count = name ? decisions.filter((d) => d === name).length : decisions.length;
        const active = name ? selected.includes(name) : !selected.length;
        return (
          <button
            type="button"
            key={name}
            className={decisionColours[name]}
            aria-pressed={active}
            onClick={() => onChange(toggle(selected, name))}
          >
            {figures ? (
              <>
                <small>{name || "Queries"}</small>
                <strong>{fmt(count)}</strong>
              </>
            ) : (
              <>
                {active ? <Check size={13} /> : name && <i className="chart-key" />}
                {fmt(count)} {name ? name.toLowerCase() : count === 1 ? "query" : "queries"}
              </>
            )}
          </button>
        );
      })}
    </div>
  );
}
export function SelectPage<T extends string | number>({
  items,
  selected,
  onChange,
}: {
  items: T[];
  selected: T[];
  onChange: (next: T[]) => void;
}) {
  const ids = new Set(selected);
  const count = items.filter((id) => ids.has(id)).length;
  return (
    <input
      type="checkbox"
      aria-label="Select this page"
      disabled={!items.length}
      checked={!!items.length && count === items.length}
      ref={(el) => {
        if (el) el.indeterminate = count > 0 && count < items.length;
      }}
      onChange={(e) => {
        const next = new Set(selected);
        for (const id of items) {
          if (e.target.checked) next.add(id);
          else next.delete(id);
        }
        onChange([...next]);
      }}
    />
  );
}

function FilterChoices({
  kind,
  options,
  value,
  onChange,
}: {
  kind: FilterKind;
  options: FilterOption[];
  value: string[];
  onChange: (id: string) => void;
}) {
  const [search, setSearch] = useState("");
  const term = search.trim().toLowerCase();
  const results = term ? options.filter((o) => o.text.toLowerCase().includes(term)) : options;

  const plural = pluralOf(kind);
  function choose(id: string) {
    onChange(id);
    setSearch("");
  }
  const choices = (
    <>
      {!term && (
        <button aria-pressed={!value.length} onClick={() => choose("")}>
          <MultiCheck /> All {plural}
        </button>
      )}
      {results.map(({ id, label }) => (
        <button key={id} aria-pressed={value.includes(id)} onClick={() => choose(id)}>
          <MultiCheck /> {label}
        </button>
      ))}
      {!results.length && <p role="status">No matching {plural}</p>}
    </>
  );
  return (
    <div className="filter-list" role="group" aria-label={"Filter by " + kind}>
      <label className="source-search">
        <Search />
        <input
          type="search"
          aria-label={"Search " + plural}
          placeholder={kind === "device" ? "Search by name, IP or MAC" : "Search " + plural}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && results.length === 1 && results[0] && !e.nativeEvent.isComposing) choose(results[0].id);
          }}
        />
      </label>
      <div className="filter-results">{choices}</div>
    </div>
  );
}

export function FilterPanel({
  groups,
  selected,
  onChange,
  clear,
}: {
  groups: FilterGroup[];
  selected: Selections;
  onChange: (kind: FilterKind, id: string) => void;
  clear: () => void;
}) {
  const [current, show] = useState(() => groups.find(({ kind }) => selected[kind]?.length)?.kind ?? groups[0]?.kind);
  return (
    <div className="filter-panel">
      <button className="text-link reset-filters" onClick={clear}>
        Clear all
      </button>
      {groups.length > 1 && (
        <div className="segments" role="group" aria-label="Filter type">
          {groups.map(({ kind }) => (
            <button key={kind} aria-pressed={current === kind} onClick={() => show(kind)}>
              {capitalise(kind === "device" || kind === "profile" || kind === "trial" ? pluralOf(kind) : kind)}
              {!!selected[kind]?.length && <span>{selected[kind].length}</span>}
            </button>
          ))}
        </div>
      )}
      {groups.map(
        (group) =>
          group.kind === current && (
            <FilterChoices
              key={group.kind}
              {...group}
              value={selected[group.kind] ?? []}
              onChange={(id) => onChange(group.kind, id)}
            />
          ),
      )}
    </div>
  );
}

export const limit = 50;

type PageRange = {
  count: number;
  total: number;
  start: number;
  setPage: (start: number) => void;
  noun: string;
  action?: ReactNode;
};

export function Pagination({ count, total, start, setPage, noun, action, pageSize = limit }: PageRange & { pageSize?: number }) {
  return (
    <footer className="list-foot">
      <span role="status">
        {count > pageSize
          ? "Showing " + fmt(start + 1) + (pageSize === 1 ? "" : "–" + fmt(Math.min(count, start + pageSize))) + " of "
          : count > 1
            ? "Showing all "
            : "Showing "}
        {fmt(count)} {count < total && count <= pageSize ? "matching " : ""}
        {noun}
      </span>
      {action}
      {count > pageSize && (
        <div className="row">
          <button
            type="button"
            className="icon"
            aria-label="Previous page"
            disabled={!start}
            onClick={() => setPage(start - pageSize)}
          >
            <ArrowLeft />
          </button>
          <button
            type="button"
            aria-label="Next page"
            className="icon"
            disabled={start + pageSize >= count}
            onClick={() => setPage(start + pageSize)}
          >
            <ArrowRight />
          </button>
        </div>
      )}
    </footer>
  );
}

export function DataTable({
  label,
  className,
  empty,
  children,
  ...range
}: PageRange & {
  label: string;
  className: string;
  empty: ReactNode;
  children?: ReactNode;
}) {
  return (
    <>
      <table aria-label={label} className={"grid " + className}>
        {children}
      </table>
      {!range.count && empty}
      <Pagination {...range} />
    </>
  );
}
