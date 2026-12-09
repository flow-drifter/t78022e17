import * as React from "react";
import { hashKey, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { ExternalLinkIcon, SearchIcon, XIcon } from "lucide-react";
import { ErrorState, LoadingState, PagedListError } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { EdgeSelector } from "@/components/patterns/scope";
import { Empty, Explain, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge } from "@/components/patterns/pair-badge";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { DetailSheet } from "@/components/patterns/detail-sheet";
import { useInvestigation } from "@/components/patterns/investigation";
import { TimeRangeBar } from "@/components/patterns/time-range";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { collectRetainedRows, isKeepAll, retainFromCutoff, useEntities, usePagedList } from "@/api/queries";
import { client, unwrap } from "@/api/http";
import type { LogRecord } from "@/api/types";
import { DECISION, options } from "@/lib/terms";
import { formatInstant, toInputValue, toUrlInstant, type Zone } from "@/lib/time-range";
import { DecisionBadge, RecordFlags } from "./evidence";
import { reasonWords } from "./reason";
import { RecordView } from "./record";
import { addressKey, filterCount, logFilters, sourcesDisagree, type QueriesSearch } from "./search";

const ANY = "__any__";

function requestBoundary(d: Date): Date {
  return new Date(toUrlInstant(d));
}

const logRowTime = (r: { ts: string }) => Date.parse(r.ts);

function windowFilter(from: Date | undefined, since: Date): ((row: { ts: string }) => boolean) | undefined {
  if (from === undefined) return undefined;
  const lower = from.getTime();
  const first = since.getTime();
  if (Number.isNaN(lower) || Number.isNaN(first)) return undefined;
  return retainFromCutoff({ rank: logRowTime, cutoff: lower, floor: first });
}

/**
 * The earliest `from` instant actually sent to core for each active followed query entry, keyed on
 * the TanStack `Query` instance so cache eviction or clear automatically releases old entries and
 * slow responses / short pause-resume cycles keep the true request start rather than `dataUpdatedAt`.
 */
const sentWindowStarts = new WeakMap<object, number>();

function recordSentFrom(qc: QueryClient, queryKey: readonly unknown[], sentFromMs: number) {
  if (Number.isNaN(sentFromMs)) return;
  const query = qc.getQueryCache().get(hashKey(queryKey));
  if (!query) return;
  const prev = sentWindowStarts.get(query);
  if (prev === undefined || query.state.data === undefined || sentFromMs < prev) {
    sentWindowStarts.set(query, sentFromMs);
  }
}

function readSentFrom(qc: QueryClient, queryKey: readonly unknown[], fallback: Date): Date {
  const query = qc.getQueryCache().get(hashKey(queryKey));
  const saved = query ? sentWindowStarts.get(query) : undefined;
  return saved !== undefined ? new Date(saved) : fallback;
}

/**
 * The rows that have not aged out of a followed window: a row from `since` (the window's start when
 * the list was first read) up to `from` (its start now) is dropped. Core sends nothing older than the
 * `from` it is sent, so this removes only rows the window has moved past while they stayed loaded.
 * Without `from` (a held or exact range), or for a row whose time does not parse, rows are kept.
 */
export function inWindow<R extends { ts: string }>(rows: R[], from: Date | undefined, since: Date): R[] {
  const keep = windowFilter(from, since);
  return !keep || isKeepAll(keep) ? rows : rows.filter(keep);
}

function Why({ r }: { r: LogRecord }) {
  const w = reasonWords(r.decision, r.reason, r.profile);
  if (!w.subject) return <span className="text-small text-muted-foreground">{w.short}</span>;
  return (
    <PairBadge k={w.short} mono>
      {w.subject.id}
    </PairBadge>
  );
}

/** A record's time: the time of day, with the date when it is not today's. */
function RecordTime({ ts, zone }: { ts: string; zone: Zone }) {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return <SafeText>{ts}</SafeText>;
  const today = toInputValue(new Date(), zone).slice(0, 10) === toInputValue(d, zone).slice(0, 10);
  return <time dateTime={d.toISOString()}>{formatInstant(d, zone, { date: !today })}</time>;
}

function ResyncStatus({ query }: Readonly<{ query: Readonly<{ isResyncing: boolean; error: unknown }> }>) {
  if (!query.isResyncing || query.error) return null;
  return (
    <output data-testid="resync-pending" className="block text-caption text-muted-foreground">
      Refreshing older loaded records after reconnect…
    </output>
  );
}

/** Older loaded pages kept without being read again (usePagedList's `olderUnchecked`), and the way to read them. */
function UncheckedPages({ query }: Readonly<{ query: Readonly<{ olderUnchecked: boolean; recheckLoaded: () => void }> }>) {
  if (!query.olderUnchecked) return null;
  return (
    <div data-testid="older-unchecked" className="flex flex-wrap items-center gap-2 text-caption text-muted-foreground">
      <span>Only the newest records were read again; older loaded records may be missing some that arrived meanwhile.</span>
      <Button variant="outline" size="sm" onClick={query.recheckLoaded}>
        Re-check loaded pages
      </Button>
    </div>
  );
}

export function QueryLogPage() {
  const search: QueriesSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  const qc = useQueryClient();
  const inv = useInvestigation({ sources: ["logs"] });
  const filters = React.useMemo(() => logFilters(search), [search]);
  // While the range is followed the list is one query whose head is read again on the live tick
  // (usePagedList joins new records to the loaded pages). Paused or exact, the interval is part
  // of the key and `to` is sent, so nothing newer arrives.
  // Two different source addresses (the Source filter, and a device keyed by its address): no record has both, and the page says so above core's empty list.
  const disagree = sourcesDisagree(search);
  const byAddress = addressKey(search.device);
  // A followed window moves on while older pages stay loaded (only the first page is read again):
  // rows that left it are pruned/revalidated in cached pages on head refreshes and hidden in view
  // against the whole-second request boundary actually sent to core.
  const queryKey = ["logs", filters, inv.key] as const;
  const windowFrom = requestBoundary(inv.interval.from);
  const sinceFrom = readSentFrom(qc, queryKey, windowFrom);
  const q = usePagedList({
    queryKey,
    snapshot: () => inv.bounds(),
    fetchPage: (cursor, signal, bounds) => {
      const active = bounds ?? inv.bounds();
      if (inv.following) recordSentFrom(qc, queryKey, Date.parse(active.from));
      return unwrap(client.GET("/api/ui/v1/logs", { params: { query: { ...filters, ...active, cursor, limit: 100 } }, signal }));
    },
    rowKey: (r) => r.id,
    keep: inv.following
      ? (bounds) => {
          const sentFrom = new Date(bounds.from);
          return windowFilter(sentFrom, readSentFrom(qc, queryKey, sentFrom));
        }
      : () => undefined,
    interval: inv.refetchInterval || undefined,
  });
  const apply = (s: QueriesSearch) => void navigate({ to: "/queries", search: s });
  const open = (id: string | undefined) => void navigate({ to: "/queries", search: { ...search, record: id } });
  const records = collectRetainedRows(q.data?.pages, inv.following ? windowFilter(windowFrom, sinceFrom) : undefined);
  const narrowed = filterCount(search);
  // The record last opened: where focus returns when the sheet closes after a page load with it open.
  const lastRecord = React.useRef(search.record);
  React.useEffect(() => {
    if (search.record) lastRecord.current = search.record;
  }, [search.record]);
  const columns: Column<LogRecord>[] = [
    {
      id: "name",
      header: "Name",
      priority: "primary",
      cell: (r) => (
        <>
          {/* The row's link: the keyboard and "open in a new tab" reach the record through it. */}
          <Link to="/queries" search={{ ...search, record: r.id }} data-record={r.id} className="hover:underline" onClick={(e) => e.stopPropagation()}>
            <SafeText mono>{r.qname}</SafeText>
          </Link>
          <span className="ml-1.5 text-caption text-muted-foreground">{r.qtype}</span>
          {/* At phone width the time is under the name; from tablet width it is a column. */}
          <span className="block text-caption text-muted-foreground tabular-nums sm:hidden">
            <RecordTime ts={r.ts} zone={inv.zone} />
          </span>
        </>
      ),
    },
    {
      id: "decision",
      header: "Decision and why",
      priority: "status",
      cell: (r) => (
        <span className="flex flex-wrap items-center gap-1.5">
          <DecisionBadge decision={r.decision} />
          <Why r={r} />
          <RecordFlags r={r} />
        </span>
      ),
    },
    { id: "time", header: "Time", priority: "detail", from: "sm", className: "text-small whitespace-nowrap tabular-nums", cell: (r) => <RecordTime ts={r.ts} zone={inv.zone} /> },
    { id: "device", header: "Device", priority: "detail", from: "md", className: "text-small", cell: (r) => <SafeText>{r.device ?? r.source_addr}</SafeText> },
    { id: "profile", header: "Profile", priority: "detail", from: "lg", className: "text-small", cell: (r) => <SafeText mono>{r.profile}</SafeText> },
    { id: "edge", header: "Edge", priority: "detail", from: "lg", className: "text-small", cell: (r) => <SafeText>{r.edge}</SafeText> },
  ];
  return (
    <div className="space-y-4">
      <PageHeader
        title="Queries"
        description="The DNS queries core keeps, newest first, with the decision each one got. Each profile's Query log setting decides which of its queries are kept."
      />
      <TimeRangeBar {...inv.bar} />
      {/* Keyed by the filters alone: opening a record or moving the range keeps what is typed here. */}
      <SearchForm key={JSON.stringify(filters)} search={search} apply={apply} />
      {disagree ? (
        <Explain>
          The filters name two source addresses: <SafeText mono>{search.source}</SafeText> as the source address, and the device <SafeText mono>{search.device}</SafeText>, which is known by its address. A record has one source address, so none
          matches both. Clear one of the two.
        </Explain>
      ) : byAddress ? (
        // A device known by its address alone: its key matches the records the edges gave no
        // device (A-60). The same address as the source filter finds the named devices' too.
        <Explain>
          Queries of the device known by its address <SafeText mono>{byAddress}</SafeText>: the ones the edges attributed to no named device.{" "}
          <Link to="/queries" search={{ ...search, device: undefined, source: byAddress, record: undefined }} className="font-medium underline underline-offset-2">
            All queries from this address
          </Link>{" "}
          also shows those of a named device that used it.
        </Explain>
      ) : filters.source_addr ? (
        // By source address: it also carries the queries of any named device there.
        <Explain>
          All queries from the address <SafeText mono>{filters.source_addr}</SafeText>, including any attributed to a named device.
        </Explain>
      ) : null}
      {q.data === undefined ? (
        q.error ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : (
          <LoadingState rows={8} />
        )
      ) : (
        // Loaded records stay on an error: a failed refresh above, a failed page below.
        <div className="space-y-3">
          <PagedListError query={q} placement="top" what="older records" />
          <ResyncStatus query={q} />
          <UncheckedPages query={q} />
          <CollectionTable
            label="Queries"
            columns={columns}
            rows={records}
            rowKey={(r) => r.id}
            rowLabel={(r) => r.qname}
            selectedRow={search.record}
            onRowClick={(r) => open(r.id)}
            empty={
              <Empty title="No records match.">
                {narrowed > 0
                  ? "No query in this time range matches the filters. Widen the range or clear a filter."
                  : "No query was logged in this time range. Only queries of profiles whose Query log keeps them appear here."}
              </Empty>
            }
          />
          <PagedListError query={q} placement="bottom" what="older records" />
          {q.hasNextPage && (
            <Button variant="outline" onClick={() => void q.fetchNextPage()} disabled={q.isFetching}>
              Load older records
            </Button>
          )}
        </div>
      )}
      <DetailSheet
        open={!!search.record}
        onClose={() => open(undefined)}
        title="Query record"
        returnFocus={() => (lastRecord.current ? document.querySelector<HTMLElement>(`[data-record="${CSS.escape(lastRecord.current)}"]`) : null)}
        description={
          <>
            What happened to this query, and why.{" "}
            {search.record && (
              <Link to="/queries/$recordId" params={{ recordId: search.record }} className="inline-flex items-center gap-1 underline underline-offset-2">
                Open as a page <ExternalLinkIcon className="size-3" aria-hidden />
              </Link>
            )}
          </>
        }
      >
        {search.record && <RecordView key={search.record} id={search.record} />}
      </DetailSheet>
    </div>
  );
}

/** A record by itself: the address to share or bookmark (DESIGN §5). */
export function QueryRecordPage() {
  const { recordId = "" } = useParams({ strict: false });
  return (
    <div className="space-y-4">
      <PageHeader title="Query record" crumbs={[{ label: "Queries", to: "/queries" }, { label: "Record" }]} description="What happened to this query, and why." />
      <RecordView key={recordId} id={recordId} />
    </div>
  );
}

function SearchForm({ search, apply }: { search: QueriesSearch; apply: (s: QueriesSearch) => void }) {
  const [draft, setDraft] = React.useState<QueriesSearch>(search);
  const profiles = useEntities("profiles");
  const bundles = useEntities("bundles");
  const set = (k: keyof QueriesSearch, v: string | undefined) => setDraft((d) => ({ ...d, [k]: v || undefined }));
  const kept = { range: search.range, from: search.from, to: search.to, tz: search.tz };
  // The less common filters stay folded away unless one of them is in use.
  const more = [search.device, search.source, search.profile, search.bundle, search.edge].filter(Boolean).length;
  return (
    <Panel>
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          // The range is the bar's, as it is now: the draft holds the one the form mounted with.
          apply({ ...draft, ...kept, record: undefined });
        }}
        aria-label="Filter queries"
      >
        <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_13rem] lg:grid-cols-[minmax(0,1fr)_13rem_12rem_auto] lg:items-end">
          <div className="space-y-1.5">
            <Label htmlFor="ql-qname">Name</Label>
            <Input id="ql-qname" value={draft.name ?? ""} onChange={(e) => set("name", e.target.value)} placeholder="example.com" className="font-mono" />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="ql-match">Name match</Label>
            <Select value={draft.match ?? "suffix"} onValueChange={(v) => set("match", v)}>
              <SelectTrigger id="ql-match" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="exact">Exactly this name</SelectItem>
                <SelectItem value="suffix">This name and below</SelectItem>
                <SelectItem value="substring">Contains</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="ql-decision">Decision</Label>
            <Select value={draft.decision ?? ANY} onValueChange={(v) => set("decision", v === ANY ? undefined : v)}>
              <SelectTrigger id="ql-decision" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ANY}>Any decision</SelectItem>
                {options(DECISION).map((d) => (
                  <SelectItem key={d.value} value={d.value}>
                    {d.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="flex items-end gap-2">
            <Button type="submit">
              <SearchIcon /> Search
            </Button>
            <Button type="button" variant="ghost" onClick={() => apply(kept)} disabled={filterCount(search) === 0 && filterCount(draft) === 0}>
              <XIcon /> Clear filters
            </Button>
          </div>
        </div>
        <details className="group" open={more > 0 ? true : undefined}>
          <summary className="w-fit cursor-pointer text-small font-medium text-muted-foreground hover:text-foreground">
            More filters{more > 0 ? ` (${more} in use)` : ""}: device, source address, profile, bundle, edge
          </summary>
          <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            <div className="space-y-1.5">
              <Label htmlFor="ql-device">Device</Label>
              <Input id="ql-device" value={draft.device ?? ""} onChange={(e) => set("device", e.target.value)} placeholder="name or MAC" />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ql-client">Source address</Label>
              <Input id="ql-client" value={draft.source ?? ""} onChange={(e) => set("source", e.target.value)} placeholder="192.168.1.20" className="font-mono" />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ql-profile">Profile</Label>
              <Select value={draft.profile ?? ANY} onValueChange={(v) => set("profile", v === ANY ? undefined : v)}>
                <SelectTrigger id="ql-profile" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ANY}>Any profile</SelectItem>
                  {(profiles.data ?? []).map((p) => (
                    <SelectItem key={p.id} value={p.id ?? ""}>
                      {p.id}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ql-bundle">Bundle</Label>
              <Select value={draft.bundle ?? ANY} onValueChange={(v) => set("bundle", v === ANY ? undefined : v)}>
                <SelectTrigger id="ql-bundle" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ANY}>Any bundle</SelectItem>
                  {(bundles.data ?? []).map((b) => (
                    <SelectItem key={b.id} value={b.id ?? ""}>
                      {b.id}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>Edge</Label>
              <EdgeSelector className="w-full" value={draft.edge ?? "all"} onChange={(v) => set("edge", v === "all" ? undefined : v)} />
            </div>
          </div>
        </details>
      </form>
    </Panel>
  );
}
