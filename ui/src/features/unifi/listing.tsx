import { useEffect, useRef, useState, type ReactNode } from "react";
import { ArrowLeftIcon, ArrowDownIcon, ArrowUpIcon, ArrowUpDownIcon, ChevronRightIcon, RouterIcon } from "lucide-react";
import { useControllerStatus, useEntities } from "@/api/queries";
import { PageHeader } from "@/components/patterns/page";
import { SafeText } from "@/components/patterns/text";
import { escapeControl } from "@/lib/text";
import { cn } from "@/lib/utils";

const colours = [
  "bg-info-surface text-info-foreground border-info/20",
  "bg-observing-surface text-observing-foreground border-observing/20",
  "bg-ok-surface text-ok-foreground border-ok/20",
];

/**
 * A profile's colour: a visual key only, derived from its ID so it is the same on every page and
 * edge (the Profiles list shows it beside each profile). No profile is grey.
 */
export function profileColour(id?: string | null) {
  return id ? colours[Array.from(id).reduce((sum, ch) => (sum * 37 + ch.charCodeAt(0)) >>> 0, 0) % colours.length]
    : "bg-muted text-muted-foreground";
}

/** Profile names by ID, for showing a profile a report names by ID. */
export function useProfileNames(): Map<string, string> {
  const profiles = useEntities("profiles");
  return new Map(profiles.data?.flatMap(p => p.id && p.name ? [[p.id, p.name]] : []));
}

export function ProfilePill({ id, name }: Readonly<{ id?: string | null; name?: string }>) {
  const names = useProfileNames();
  return <span className={cn("inline-flex max-w-full rounded border px-2 py-0.5 text-caption font-semibold wrap-anywhere", profileColour(id))}>
    <SafeText>{name || (id && names.get(id)) || id || "Blocked"}</SafeText>
  </span>;
}

type Entry = {
  key: string; edge: string; name: string; icon: ReactNode; detail: ReactNode; profile?: string | null;
  fallback?: string; more?: string[]; source: ReactNode; warning?: ReactNode;
};

function GroupHeading({ edge, count, noun }: Readonly<{ edge: string; count: number; noun: string }>) {
  const status = useControllerStatus();
  const owner = status.data?.edges.find(e => e.edge === edge);
  const site = owner?.site;
  const pending = owner?.state === "pending";
  return <tr className="border-b bg-muted/70 max-sm:block"><th colSpan={3} scope="rowgroup" className="max-sm:block px-4 py-2 text-left text-small">
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
      <RouterIcon className="size-4 text-muted-foreground" aria-hidden />
      <SafeText className="font-semibold">{owner?.name || edge}</SafeText>
      {site && site.freshness !== "fresh" && <span className="text-attention-foreground">Inventory {site.freshness}</span>}
      {owner?.state !== "active" && <span className="font-medium text-attention-foreground">
        {pending ? "Awaiting activation" : owner?.state ?? "Unverified"}
      </span>}
      <span className="ml-auto font-normal text-caption text-muted-foreground">{count} {noun === "Group or tag" ? "mapping" : noun.toLowerCase()}{count === 1 ? "" : "s"}</span>
    </div>
  </th></tr>;
}

function EntryRow({ row, open, names }: Readonly<{ row: Entry; open: (key: string) => void; names: Map<string, string> }>) {
  return <tr className="relative border-b last:border-b-0 max-sm:grid max-sm:grid-cols-[56%_44%] hover:bg-accent/50 focus-within:bg-accent/50">
    <td className="pt-3 pl-3 pr-2 sm:pb-3 sm:pl-4">
      <div className="flex items-center gap-3">
        <span className="hidden size-7 sm:size-9 shrink-0 items-center justify-center rounded-lg border bg-info-surface text-info-foreground min-[368px]:flex [&_svg]:mt-0 [&_svg]:text-inherit">{row.icon}</span>
        <div className="min-w-0">
          <button type="button" className="text-left font-semibold after:absolute after:inset-0 focus-visible:after:ring-2 focus-visible:after:ring-inset focus-visible:after:ring-ring" onClick={() => open(row.key)}>
            <SafeText>{row.name}</SafeText>
          </button>
          <div className="text-caption text-muted-foreground">{row.detail}</div>
        </div>
      </div>
    </td>
    <td className="py-3 pl-2 pr-7 sm:pr-2 max-sm:row-span-2 max-sm:self-center">
      <ProfilePill id={row.profile} name={row.profile ? undefined : row.fallback} />
      {!!row.more?.length && <div className="mt-0.5 text-caption text-muted-foreground">+ <SafeText>{row.more.map(id => names.get(id) || id).join(", ")}</SafeText> via DoH / DoT</div>}
      {row.warning && <div className="text-caption text-attention-foreground">{row.warning}</div>}
      <ChevronRightIcon aria-hidden className="pointer-events-none absolute right-2 top-1/2 size-4 -translate-y-1/2 text-muted-foreground sm:right-4" />
    </td>
    <td className="pb-3 pl-3 pr-2 text-caption min-[368px]:pl-13 sm:py-3 sm:pl-2 sm:pr-10 sm:text-small">{row.source}</td>
  </tr>;
}

type Item = Pick<Entry, "key" | "edge" | "name"> & { render: () => Entry };

export function AssignmentList({ label, noun, column, entries, open, empty, limit = entries.length }: Readonly<{
  label: string; noun: string; column: string; entries: (Entry | Item)[]; limit?: number; open: (key: string) => void; empty: ReactNode;
}>) {
  const [sort, setSort] = useState(0);
  const names = useProfileNames();
  const groups = new Map<string, (Entry | Item)[]>();
  for (const item of entries) {
    const group = groups.get(item.edge);
    if (group) group.push(item);
    else groups.set(item.edge, [item]);
  }
  if (!entries.length) return empty;
  const visible = [];
  let remaining = limit;
  for (const [edge, items] of groups) {
    if (remaining <= 0) break;
    if (sort) items.sort((a, b) => sort * a.name.localeCompare(b.name));
    visible.push({ edge, count: items.length, rows: items.slice(0, remaining) });
    remaining -= items.length;
  }
  const direction = (["descending", "none", "ascending"] as const)[sort + 1];
  const SortIcon = [ArrowDownIcon, ArrowUpDownIcon, ArrowUpIcon][sort + 1] ?? ArrowUpDownIcon;
  return <div className="overflow-hidden rounded-lg border bg-card">
    <table className="w-full max-sm:block table-fixed text-left text-body wrap-anywhere" aria-label={label}>
      <thead className="border-b text-small text-muted-foreground max-sm:block">
        <tr className="max-sm:grid max-sm:grid-cols-[56%_44%] max-sm:items-center">
          <th className="pl-3 sm:w-[42%] sm:pl-4" aria-sort={direction}>
            <button type="button" className="flex items-center gap-1 py-2.5 font-semibold" onClick={() => setSort(sort === 1 ? -1 : 1)}>
              {noun}<SortIcon className="size-3.5" aria-hidden />
            </button>
          </th>
          <th className="pl-2 font-semibold sm:w-[32%]">Profile</th>
          <th className="hidden pl-2 font-semibold sm:table-cell">{column}</th>
        </tr>
      </thead>
      {visible.map(({ edge, rows, count }) => <tbody key={edge} className="border-b last:border-b-0 max-sm:block">
        <GroupHeading edge={edge} count={count} noun={noun} />
        {rows.map(row =>
          <EntryRow key={row.key} row={"render" in row ? row.render() : row} open={open} names={names} />)}
      </tbody>)}
    </table>
  </div>;
}

export function EditorPage({ back, close, title, description, children }: Readonly<{
  back: string; close: () => void; title: string; description: ReactNode; children: ReactNode;
}>) {
  const region = useRef<HTMLElement>(null);
  useEffect(() => { region.current?.focus(); }, []);
  return <section ref={region} aria-label={escapeControl(title)} tabIndex={-1} className="space-y-4 outline-none">
    <button type="button" className="flex items-center gap-1 text-small font-medium text-primary" onClick={close}>
      <ArrowLeftIcon className="size-4" aria-hidden />{back}
    </button>
    <PageHeader title={<SafeText>{title}</SafeText>} documentTitle={escapeControl(title)} description={description} />
    {children}
  </section>;
}
