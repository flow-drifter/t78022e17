import { isComposingKey } from "./keyboard";
import { Children, useState, type ReactNode } from "react";
import { ArrowLeft, ArrowRight, Check } from "lucide-react";
import { ListSearch, MultiCheck } from "./primitives";
import { fmt } from "./routes";

export const filterKinds = [
  "state", "status", "access", "preset", "guard", "lookup", "trial", "connection", "device", "gateway", "network", "profile", "purpose", "category", "type", "area", "severity", "process", "component", "feed", "bundle",
  "protocol", "source", "strategy", "route", "group",
] as const;
export type FilterKind = (typeof filterKinds)[number];
type FilterOption = { id: string; text: string; label: ReactNode; chip?: ReactNode };
export type FilterGroup = {
  kind: FilterKind;
  options: FilterOption[];
  mode?: "multi" | "single";
  /** What counts while none is chosen, where that isn't all of them. */
  initial?: string;
};
export type Selections = Partial<Record<FilterKind, string[]>>;
export const capitalise = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
const PLURALS: Partial<Record<FilterKind, string>> = {
  status: "statuses",
  access: "clients",
  category: "categories",
  severity: "severities",
  strategy: "strategies",
};
const pluralOf = (kind: FilterKind) => PLURALS[kind] ?? kind + "s";
const PLURAL_HEADINGS = new Set<FilterKind>(["device", "gateway", "network", "profile", "trial", "bundle", "feed", "group"]);
const groupHeading = (kind: FilterKind) => capitalise(PLURAL_HEADINGS.has(kind) ? pluralOf(kind) : kind);
export { toggle } from "./chart-filters";
export function SelectPage<T extends string | number>({
  items,
  selected,
  onChange,
}: Readonly<{
  items: T[];
  selected: T[];
  onChange: (next: T[]) => void;
}>) {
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
  mode = "multi",
  initial,
  searchable,
  value,
  onChange,
}: Readonly<{
  kind: FilterKind;
  options: FilterOption[];
  mode?: "multi" | "single";
  initial?: string;
  searchable: boolean;
  value: string[];
  onChange: (id: string) => void;
}>) {
  const [search, setSearch] = useState("");
  const term = search.trim().toLowerCase();
  const results = term ? options.filter((o) => o.text.toLowerCase().includes(term)) : options;

  const plural = pluralOf(kind);
  const single = mode === "single";
  const marker = single ? <Check className="single-check" aria-hidden size={14} /> : <MultiCheck />;
  const choices = (
    <>
      {!term && (
        <button type="button" aria-pressed={!value.length} onClick={() => onChange("")}>
          {marker} {initial ?? "All " + plural}
        </button>
      )}
      {results.map(({ id, label }) => (
        <button type="button" key={id} aria-pressed={value.includes(id)} onClick={() => onChange(id)}>
          {marker} {label}
        </button>
      ))}
      {!results.length && <output className="status-text">No matching {plural}</output>}
    </>
  );
  return (
    <fieldset className="filter-list" aria-label={"Filter by " + kind}>
      {single && <small className="filter-mode-hint">Choose one</small>}
      {searchable && <ListSearch
        label={"Filter " + plural}
        placeholder={kind === "device" ? "Filter by name, IP or MAC" : "Filter " + plural}
        value={search}
        onChange={(e) => setSearch(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && results.length === 1 && results[0] && !isComposingKey(e.nativeEvent)) {
            e.preventDefault();
            onChange(results[0].id);
          }
        }}
      />}
      <div className="filter-results">{choices}</div>
    </fieldset>
  );
}

export function FilterPanel({
  search,
  groups,
  selected,
  onChange,
  clear,
}: Readonly<{
  search?: ReactNode;
  groups: FilterGroup[];
  selected: Selections;
  onChange: (kind: FilterKind, id: string) => void;
  clear: () => void;
}>) {
  const [current, setCurrent] = useState(() => groups.find(({ kind }) => selected[kind]?.length)?.kind ?? groups[0]?.kind);
  return (
    <div className="filter-panel">
      {search}
      <button className="text-link reset-filters" onClick={clear}>
        Clear all
      </button>
      {groups.length > 1 ? (
        <fieldset className="segments" aria-label="Filter type">
          {groups.map(({ kind }) => (
            <button key={kind} aria-pressed={current === kind} onClick={() => setCurrent(kind)}>
              {groupHeading(kind)}
              {!!selected[kind]?.length && <span>{selected[kind].length}</span>}
            </button>
          ))}
        </fieldset>
      ) : (
        search && groups[0] && <div className="filter-group-label">{groupHeading(groups[0].kind)}</div>
      )}
      {groups.map(
        (group) =>
          group.kind === current && (
            <FilterChoices
              key={group.kind}
              searchable={group.options.length > 6}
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

function paginationPrefix(count: number, start: number, pageSize: number) {
  if (count > pageSize) {
    const endRange = pageSize === 1 ? "" : "–" + fmt(Math.min(count, start + pageSize));
    return "Showing " + fmt(start + 1) + endRange + " of ";
  }
  return count > 1 ? "Showing all " : "Showing ";
}

function PageButtons({ noun, previous, next }: Readonly<{
  noun?: string;
  previous?: () => void;
  next?: () => void;
}>) {
  const label = noun ? noun + " page" : "page";
  return (
    <div className="row">
      <button type="button" className="icon" aria-label={"Previous " + label} disabled={!previous} onClick={previous}>
        <ArrowLeft />
      </button>
      <button type="button" className="icon" aria-label={"Next " + label} disabled={!next} onClick={next}>
        <ArrowRight />
      </button>
    </div>
  );
}

export function CursorPagination({ noun, stack, nextCursor, shown, pages, always = false, disabled = false, onChange }: Readonly<{
  noun: string;
  stack: string[];
  nextCursor?: string | null;
  shown?: number;
  pages?: number;
  /** Also for a single page, where the list is the whole tab. Short lists in a card go without. */
  always?: boolean;
  /** Holds Next back, such as while the list is being read again. */
  disabled?: boolean;
  onChange: (stack: string[]) => void;
}>) {
  if (!always && !stack.length && !nextCursor) return null;
  const page = stack.length + 1;
  // A listing may change between reads. Trust the cursor if the total disagrees.
  const total = pages ?? (shown !== undefined && !nextCursor ? page : undefined);
  const consistent = total !== undefined && (nextCursor ? total > page : total === page);
  return (
    <footer className="list-foot">
      <output>
        Page {fmt(page)}{consistent && " of " + fmt(total)}
        {shown !== undefined && " · " + fmt(shown) + " shown"}
      </output>
      <PageButtons
        noun={noun}
        previous={stack.length ? () => onChange(stack.slice(0, -1)) : undefined}
        next={nextCursor && !disabled ? () => onChange([...stack, nextCursor]) : undefined}
      />
    </footer>
  );
}

export function Pagination({ count, total, start, setPage, noun, action, pageSize = limit }: PageRange & { pageSize?: number }) {
  return (
    <footer className="list-foot">
      <output>
        {paginationPrefix(count, start, pageSize)}
        {fmt(count)} {count < total && count <= pageSize ? "matching " : ""}
        {noun}
      </output>
      {action}
      {count > pageSize && (
        <PageButtons
          previous={start ? () => setPage(start - pageSize) : undefined}
          next={start + pageSize < count ? () => setPage(start + pageSize) : undefined}
        />
      )}
    </footer>
  );
}

// Short inspector lists stay inline. Keep the current page valid when a live
// update removes the last item on it.
export function useListPage<T>(rows: readonly T[], noun: string, pageSize = 8) {
  const [offset, setOffset] = useState(0);
  const count = rows.length;
  const start = Math.min(offset, Math.floor(Math.max(0, count - 1) / pageSize) * pageSize);
  const pager = count > pageSize && (
    <Pagination count={count} total={count} start={start} setPage={setOffset} pageSize={pageSize} noun={noun} />
  );
  return { items: rows.slice(start, start + pageSize), start, pager };
}

export function RelatedList({ children, noun }: Readonly<{ children: ReactNode; noun: string }>) {
  const { items, pager } = useListPage(Children.toArray(children), noun);
  return <>{items}{pager}</>;
}

/** What scrolls a page's table: the box around it, or the whole page on a screen too short for both. */
export function tablePane(box: HTMLElement | null) {
  if (!box || getComputedStyle(box).overflowY !== "visible") return box;
  return box.closest<HTMLElement>(".workspace") ?? box;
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
