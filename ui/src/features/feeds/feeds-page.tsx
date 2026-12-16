// Feeds (DESIGN §5, §11 area 3): every list of rules Picket holds, where each comes from,
// whether it is up to date, and which bundles use it. A feed that no bundle takes is said to be
// unused, since that is the one thing its row cannot show by a number.
import * as React from "react";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { FilePlusIcon, UploadIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, PageHeader, Panel } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { QueryView } from "@/components/patterns/states";
import { StatusBadge, StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { useListFilter } from "@/features/lists/use-list-filter";
import { Input } from "@/components/ui/input";
import { useEntities, useFeedStatuses } from "@/api/queries";
import type { BundleDef, FeedDef, FeedStatus } from "@/api/types";
import { formatNumber } from "@/lib/format";
import { CATEGORY, FEED_FORMAT, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { PresetPicker, PresetsButton } from "@/features/presets/preset-picker";
import { FEED_LIST_VIEWS, feedListView } from "@/features/lists/search";
import { OverrideCount } from "@/features/lists/override-count";
import { FEED_STATE, bundlesOf, feedState, sum, type FeedState } from "./data";

type Row = FeedDef & { st?: FeedStatus; state: FeedState | null; bundles: BundleDef[] | null };

const RANK: Record<FeedState, number> = { failing: 0, held: 1, retry: 2, busy: 3, empty: 4, off: 5, ok: 6 };

function columns(reading: boolean): Column<Row>[] {
  return [
    {
      id: "feed",
      header: "Feed",
      priority: "primary",
      sort: (a, b) => (a.name || a.id || "").localeCompare(b.name || b.id || ""),
      cell: (f) => (
        <span className="flex min-w-0 flex-col gap-0.5">
          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
            <Link to="/feeds/$feedId" params={{ feedId: f.id ?? "" }} className="font-medium underline underline-offset-2">
              <SafeText>{f.name || f.id}</SafeText>
            </Link>
            {f.system && <StatusBadge>System</StatusBadge>}
          </span>
          <span className="font-mono text-caption text-muted-foreground">{escapeControl(f.id ?? "")}</span>
          <OverrideCount kind="feeds" id={f.id} />
        </span>
      ),
    },
    {
      id: "state",
      header: "State",
      priority: "status",
      sort: (a, b) => (a.state ? RANK[a.state] : 9) - (b.state ? RANK[b.state] : 9),
      cell: (f) => {
        if (!f.state) return <span className="text-muted-foreground">{reading ? "Reading…" : "Not known"}</span>;
        const s = FEED_STATE[f.state];
        return (
          <span className="flex flex-col gap-0.5">
            <StatusText tone={s.tone}>{s.label}</StatusText>
            {f.state === "failing" && f.st && <span className="text-caption text-muted-foreground">{f.st.failures === 1 ? "1 check" : `${f.st.failures} checks`} in a row</span>}
          </span>
        );
      },
    },
    {
      id: "source",
      header: "Source",
      priority: "detail",
      from: "md",
      sort: (a, b) => (a.provider ?? "").localeCompare(b.provider ?? ""),
      cell: (f) =>
        f.provider ? (
          <Link to="/feed-providers/$providerId" params={{ providerId: f.provider }} className="font-mono text-small underline underline-offset-2">
            {escapeControl(f.provider)}
          </Link>
        ) : (
          "Manual list"
        ),
    },
    {
      id: "used",
      header: "Used by",
      priority: "detail",
      from: "md",
      cell: (f) => {
        if (f.bundles === null) return <span className="text-muted-foreground">Not known yet</span>;
        if (f.bundles.length === 0) return <StatusText tone="info">No bundle: unused</StatusText>;
        return (
          <span className="flex flex-wrap gap-x-2 gap-y-0.5">
            {f.bundles.map((b) => (
              <Link key={b.id} to="/bundles/$bundleId" params={{ bundleId: b.id ?? "" }} className="font-mono text-small underline underline-offset-2">
                {escapeControl(b.id ?? "")}
              </Link>
            ))}
          </span>
        );
      },
    },
    {
      id: "entries",
      header: "Entries",
      priority: "detail",
      from: "lg",
      align: "right",
      sort: (a, b) => sum(a.st?.totals) - sum(b.st?.totals),
      cell: (f) =>
        f.st ? (
          <span className="flex flex-col items-end gap-0.5">
            <span className="tabular-nums">{formatNumber(sum(f.st.totals))}</span>
            <span className="text-caption text-muted-foreground">
              DNS {formatNumber(f.st.totals.dns)} · IP {formatNumber(f.st.totals.ip)} · Browser {formatNumber(f.st.totals.browser)}
            </span>
          </span>
        ) : (
          <span className="text-muted-foreground">Not known</span>
        ),
    },
    {
      id: "decided",
      header: "Queries decided in 24 hours",
      priority: "detail",
      from: "xl",
      align: "right",
      sort: (a, b) => (a.st?.hits_24h.decisive ?? 0) - (b.st?.hits_24h.decisive ?? 0),
      cell: (f) => (f.st ? formatNumber(f.st.hits_24h.decisive) : <span className="text-muted-foreground">Not known</span>),
    },
    { id: "change", header: "Last changed", priority: "detail", from: "lg", sort: (a, b) => (a.st?.last_change ?? "").localeCompare(b.st?.last_change ?? ""), cell: (f) => (f.st?.last_change ? <TimeAgo value={f.st.last_change} /> : "Never") },
    { id: "kind", header: "Format and category", priority: "detail", from: "xl", cell: (f) => `${label(FEED_FORMAT, f.format ?? "adblock")}, ${label(CATEGORY, f.category ?? "mixed")}` },
  ];
}

const FILTERS = [{ value: "all", label: "All feeds" }, ...FEED_LIST_VIEWS];

export function FeedsPage() {
  const feeds = useEntities("feeds");
  const statuses = useFeedStatuses();
  const bundles = useEntities("bundles");
  const search = useSearch({ from: "/feeds" });
  const navigate = useNavigate({ from: "/feeds" });
  const { text, inputKey, inputProps, cancel } = useListFilter("/feeds");
  const filter = search.show ?? "all";
  const setFilter = (value: string | null) => {
    cancel();
    void navigate({
      search: prev => ({ ...prev, q: text.trim() ? text : undefined, show: feedListView(value) }),
      resetScroll: false,
    });
  };
  const byId = React.useMemo(() => new Map((statuses.data ?? []).map((s) => [s.feed, s])), [statuses.data]);
  const rows: Row[] = (feeds.data ?? []).map((f) => {
    const st = byId.get(f.id ?? "");
    return { ...f, st, state: feedState(f, st), bundles: bundles.data ? bundlesOf(f.id ?? "", bundles.data) : null };
  });
  const needle = text.trim().toLowerCase();
  const shown = rows.filter((f) => {
    if (needle && !`${f.name ?? ""} ${f.id ?? ""} ${f.provider ?? ""}`.toLowerCase().includes(needle)) return false;
    if (filter === "attention") return f.state === "failing" || f.state === "held" || f.state === "retry";
    if (filter === "unused") return f.bundles !== null && f.bundles.length === 0;
    if (filter === "manual") return !f.provider;
    if (filter === "provider") return !!f.provider;
    return true;
  });
  const create = (
    <>
      <PresetsButton />
      <Button asChild variant="outline">
        <Link to="/new/feed" search={{ start: "import" }}>
          <UploadIcon /> Import a list
        </Link>
      </Button>
      <Button asChild>
        <Link to="/new/feed">
          <FilePlusIcon /> New manual list
        </Link>
      </Button>
    </>
  );
  return (
    <div className="space-y-4">
      <PageHeader
        title="Feeds"
        description={
          <>
            A feed is one list of rules: a file that a{" "}
            <Link to="/feed-providers" className="underline underline-offset-2">
              feed provider
            </Link>{" "}
            downloads, or a manual list kept on core and edited here. A feed does nothing until a bundle takes it.
          </>
        }
        actions={create}
      />
      <Panel>
        <div className="flex flex-wrap items-end gap-2 pb-3" role="search" aria-label="Filter feeds">
          <label className="flex min-w-0 flex-col gap-1 text-small text-muted-foreground">
            Name, id or provider
            <Input key={inputKey} {...inputProps} placeholder="hagezi" className="h-9 w-64 max-w-full" aria-label="Filter feeds by name, id or provider" />
          </label>
          <label className="flex flex-col gap-1 text-small text-muted-foreground">
            Show
            <IdSelect aria-label="Which feeds to show" value={filter} onChange={setFilter} options={FILTERS} className="h-9 w-52" />
          </label>
          <span className="pb-2 text-small text-muted-foreground" role="status">
            {feeds.data ? (shown.length === rows.length ? `${formatNumber(rows.length)} feeds` : `${formatNumber(shown.length)} of ${formatNumber(rows.length)} feeds`) : ""}
          </span>
        </div>
        <QueryView query={feeds} what="Feeds" rows={6}>
          {() => (
            <CollectionTable
              label="Feeds"
              columns={columns(statuses.isPending)}
              rows={shown}
              rowKey={(f) => f.id ?? ""}
              rowLabel={(f) => f.name || f.id || ""}
              empty={
                rows.length === 0 ? (
                  <Empty title="No feeds yet." action={create}>
                    Add a feed provider to download lists, install a preset, or write a manual list of your own.
                  </Empty>
                ) : (
                  <Empty title="No feed matches.">
                    Change the text or what is shown.
                  </Empty>
                )
              }
            />
          )}
        </QueryView>
      </Panel>
      {statuses.error && !statuses.data ? <p className="text-small text-muted-foreground">The feeds' states could not be read, so each is shown as not known.</p> : null}
      {bundles.error && !bundles.data ? <p className="text-small text-muted-foreground">Which bundles use each feed could not be read.</p> : null}
      <PresetPicker page="feeds" />
    </div>
  );
}
