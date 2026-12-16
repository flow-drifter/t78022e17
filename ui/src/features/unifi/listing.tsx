import { useEffect, useRef, type ReactNode } from "react";
import { ArrowLeftIcon, RouterIcon } from "lucide-react";
import { useControllerStatus, useEntities } from "@/api/queries";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { PageHeader, Panel } from "@/components/patterns/page";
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
  /** It has no page to open, so neither its name nor its row opens one. */
  noPage?: boolean; parent?: boolean; child?: boolean;
};

export function GroupHeading({ edge, count, noun, embedded }: Readonly<{ edge: string; count: number; noun: string; embedded?: boolean }>) {
  const status = useControllerStatus();
  const owner = status.data?.edges.find(e => e.edge === edge);
  const site = owner?.site;
  const pending = owner?.state === "pending";
  return <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
    {!embedded && <>
      <RouterIcon className="size-4 text-muted-foreground" aria-hidden />
      <SafeText className="font-semibold">{owner?.name || edge}</SafeText>
    </>}
    {site && site.freshness !== "fresh" && <span className="text-attention-foreground">Inventory {site.freshness}</span>}
    {owner?.state !== "active" && <span className="font-medium text-attention-foreground">
      {pending ? "Awaiting activation" : owner?.state ?? "Unverified"}
    </span>}
    <span className={cn("text-caption text-muted-foreground", !embedded && "ml-auto")}>{count} {noun === "Group or tag" ? "mapping" : noun.toLowerCase()}{count === 1 ? "" : "s"}</span>
  </div>;
}

type Item = Pick<Entry, "key" | "edge" | "name" | "noPage" | "parent"> & { render: () => Entry };

function NameCell({ row, noPage, open }: Readonly<{ row: Entry; noPage?: boolean; open: (key: string) => void }>) {
  return <div className={cn("flex items-center gap-3", row.child && "ms-4 sm:ms-8")}>
    <span className="flex size-7 shrink-0 items-center justify-center rounded-lg border bg-info-surface text-info-foreground sm:size-9 [&_svg]:size-4 sm:[&_svg]:size-5">{row.icon}</span>
    <div className="min-w-0">
      {noPage ? <SafeText className="font-semibold">{row.name}</SafeText> : <button type="button" className="text-left font-semibold underline underline-offset-2" onClick={(e) => { e.stopPropagation(); open(row.key); }}>
        <SafeText>{row.name}</SafeText>
      </button>}
      {row.parent && <span className="ms-2 rounded bg-info-surface px-1.5 py-0.5 text-caption font-semibold text-info-foreground">Edge</span>}
      <div className="text-caption text-muted-foreground">{row.detail}</div>
    </div>
  </div>;
}

function ProfileCell({ row }: Readonly<{ row: Entry }>) {
  const names = useProfileNames();
  return <>
    <ProfilePill id={row.profile} name={row.profile ? undefined : row.fallback} />
    {!!row.more?.length && <div className="mt-0.5 text-caption text-muted-foreground">+ <SafeText>{row.more.map(id => names.get(id) || id).join(", ")}</SafeText> via DoH / DoT</div>}
    {row.warning && <div className="text-caption text-attention-foreground">{row.warning}</div>}
  </>;
}

/** The columns of an `AssignmentList`; `entry` builds (once) a row whose building was deferred. */
function assignmentColumns(noun: string, column: string, entry: (item: Entry | Item) => Entry, open: (key: string) => void): Column<Entry | Item>[] {
  return [
    { id: "name", header: noun, priority: "primary", sort: (a, b) => a.name.localeCompare(b.name), cell: (item) => <NameCell row={entry(item)} noPage={item.noPage} open={open} /> },
    { id: "profile", header: "Profile", priority: "status", className: "sm:w-1/4", cell: (item) => <ProfileCell row={entry(item)} /> },
    { id: "source", header: column, priority: "detail", className: "sm:w-1/4", cell: (item) => entry(item).source },
  ];
}

/** Rows under a heading per edge. */
function byEdge(noun: string) {
  return { parent: (item: Entry | Item) => !!item.parent, key: (item: Entry | Item) => item.edge, heading: (edge: string, rows: unknown[]) => <GroupHeading edge={edge} count={rows.length} noun={noun} /> };
}

/**
 * A UniFi page's objects in the shared table, under a heading per edge: each object's profile,
 * and `column` (why it has it, or what else it controls). `entries` may defer building a row
 * (`render`) until the row is shown.
 */
export function AssignmentList({ label, noun, column, entries, open, empty, more }: Readonly<{
  label: string; noun: string; column: string; entries: (Entry | Item)[]; open: (key: string) => void; empty: ReactNode;
  more?: { limit: number; onMore: () => void };
}>) {
  const built = new Map<string, Entry>();
  const entry = (item: Entry | Item) => {
    if (!("render" in item)) return item;
    const done = built.get(item.key) ?? item.render();
    built.set(item.key, done);
    return done;
  };
  return <Panel>
    <CollectionTable label={label} columns={assignmentColumns(noun, column, entry, open)} rows={[...entries]} empty={empty}
      rowKey={(item) => item.key} rowLabel={(item) => item.name} onRowClick={(item) => open(item.key)} rowClickable={(item) => !item.noPage}
      group={byEdge(noun)}
      more={more && { limit: more.limit, hasMore: entries.length > more.limit, loading: false, onMore: more.onMore, label: "Load more" }} />
  </Panel>;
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
