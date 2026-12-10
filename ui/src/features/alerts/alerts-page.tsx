// Alerts, by where they come from (DESIGN §4): a device's request (Traffic), a check of list
// content (Lists), or Picket itself (System health). Every alert carries its area and core
// filters by one (`GET alerts?area=`, API-NEEDS A-9). The open alerts are read whole (the read
// the top bar and the sidebar share) and each tab shows its own; resolved ones, and open ones
// past that read's bound, come from core a page at a time, each tab asking for its own area.
import * as React from "react";
import { Link, Navigate, useNavigate, useSearch } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { CheckIcon, Trash2Icon, XIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Confirm } from "@/components/patterns/confirm";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Empty, Explain, PageHeader } from "@/components/patterns/page";
import { ErrorState, LoadingState, PagedListError, RefetchError } from "@/components/patterns/states";
import { ObjectTabs, tabPanelProps, type ObjectTab, type TabCount } from "@/components/patterns/tabs";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { qk, useAlerts, useOpenAlerts } from "@/api/queries";
import { client, request, unwrap } from "@/api/http";
import type { Alert } from "@/api/types";
import { OPEN_ALERTS_READ } from "@/features/attention/attention";
import { formatNumber } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { ALERT_AREA, type AlertArea } from "@/lib/terms";
import { takeNote } from "./flash";
import { areaOfAlert, ORIGIN, originOf, useKindCatalogue } from "./kinds";
import { areaOf, areaSearch, SEVERITIES, type AlertsSearch } from "./search";
import { AlertStateBadge, SeverityBadge } from "./severity";
import { AlertSubjects } from "./subjects";

const AREAS: AlertArea[] = ["traffic", "lists", "health"];

/** Open alerts shown at first, and added by each "Show more" (they are all read already). */
export const OPEN_ALERTS_SHOWN = 200;
/** The most alerts core deletes in one request (alerts.rs). */
const DELETE_AT_MOST = 10_000;

const ANY = "__any__";
const plural = (n: number) => `${formatNumber(n)} ${n === 1 ? "alert" : "alerts"}`;

function Filter({ label, value, options, any, onChange }: { label: string; value: string | undefined; options: { value: string; label: string }[]; any: string; onChange: (v: string | undefined) => void }) {
  return (
    <label className="flex max-w-full min-w-0 flex-col gap-1 text-small text-muted-foreground">
      {label}
      <Select value={value ?? ANY} onValueChange={(v) => onChange(v === ANY ? undefined : v)}>
        <SelectTrigger size="sm" aria-label={label} className="min-w-36 text-foreground">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ANY}>{any}</SelectItem>
          {options.map((o) => (
            <SelectItem key={o.value} value={o.value}>
              {o.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </label>
  );
}

/**
 * The alerts a search asks for. Open alerts come from the whole bounded read and are filtered
 * here by their own area. Resolved ones, or both, come from core's list a page at a time, with
 * the tab's area, severity, kind, edge and bundle all filtered by core, so every page holds only
 * this tab's alerts; so do the open ones once the whole read has reached its bound (a tab is
 * never cut short by it). `hold` keeps both from being asked while the tab is not decided yet.
 */
function useAlertRows(search: AlertsSearch, whole: ReturnType<typeof useOpenAlerts>, hold: boolean, anyArea = false) {
  const area = areaOf(search);
  const bounded = (whole.data?.length ?? 0) >= OPEN_ALERTS_READ;
  const fromWhole = search.state === undefined && !bounded;
  const paged = useAlerts(
    { area: anyArea ? undefined : area, state: search.state === "all" ? undefined : (search.state ?? "open"), severity: search.severity, kind: search.kind as never, edge: search.edge, bundle: search.bundle },
    { enabled: !fromWhole && !hold },
  );
  const rows = React.useMemo(
    () =>
      fromWhole
        ? whole.data?.filter(
            (a) => (anyArea || areaOfAlert(a) === area) && (!search.severity || a.severity === search.severity) && (!search.kind || a.kind === search.kind) && (!search.edge || a.edge === search.edge) && (!search.bundle || a.bundle === search.bundle),
          )
        : paged.data?.pages.flatMap((p) => p.items),
    [fromWhole, whole.data, paged.data, area, anyArea, search.severity, search.kind, search.edge, search.bundle],
  );
  const q = fromWhole ? whole : paged;
  return { fromWhole, rows: rows ?? [], loaded: rows !== undefined, pending: hold || (rows === undefined && q.isPending), error: q.error, refetch: () => void q.refetch(), paged: fromWhole ? null : paged };
}

export function AlertsPage() {
  const search: AlertsSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  const qc = useQueryClient();
  const area = areaOf(search);
  const whole = useOpenAlerts();
  // A kind's alerts are on its area's tab, and core's catalogue says which area that is. A link
  // may name the kind alone (or with another tab): the page waits for the catalogue and opens
  // the kind's tab. A kind the catalogue does not list stays on the tab the address names.
  const kinds = useKindCatalogue();
  const kindArea = search.kind ? kinds.area(search.kind) : undefined;
  const deciding = !!search.kind && kinds.pending;
  const elsewhere = kindArea !== undefined && kindArea !== area;
  // A link that names the kind alone, when the catalogue could not say its area: every area's
  // alerts of the kind are listed, rather than an empty tab that is not the kind's.
  const anyArea = !!search.kind && search.tab === undefined && !kinds.pending && kindArea === undefined;
  // A kind the catalogue does not list (a mistyped link, or another version's): core refuses it
  // (#413), so the page says so with the way out instead of asking.
  const unknownKind = !!search.kind && kinds.list !== undefined && kindArea === undefined;
  const data = useAlertRows(search, whole, deciding || elsewhere || unknownKind, anyArea);
  const { outcome, run, clear, busy } = useOutcome();
  const [progress, setProgress] = React.useState<string | null>(null);
  // What another page left for this one to say (an alert deleted from its own page).
  const [note, setNote] = React.useState<string | null>(() => takeNote());
  const [noteAt] = React.useState(() => Date.now());
  const [checked, setChecked] = React.useState<ReadonlySet<string>>(new Set());
  const [held, setHeld] = React.useState<Map<string, number> | null>(null);
  const [shown, setShown] = React.useState(OPEN_ALERTS_SHOWN);
  // A filter or tab change clears the selection and starts the list from its top.
  const filterKey = [area, search.state, search.severity, search.kind, search.edge, search.bundle].join("/");
  const [at, setAt] = React.useState(filterKey);
  if (at !== filterKey) {
    setAt(filterKey);
    setChecked(new Set());
    setHeld(null);
    setShown(OPEN_ALERTS_SHOWN);
  }
  const set = (patch: Partial<AlertsSearch>) => void navigate({ to: "/alerts", search: { ...search, ...patch } });
  const filters = React.useRef<HTMLDivElement>(null);

  const paged = data.paged;

  // While rows are selected their order holds: an alert raised again would otherwise move under the pointer.
  const listed = data.fromWhole ? data.rows.slice(0, shown) : data.rows;
  const select = (next: ReadonlySet<string>) => {
    setChecked(next);
    setHeld((h) => (next.size === 0 ? null : (h ?? new Map(listed.map((x, i) => [String(x.id), i])))));
  };
  const visible = held ? [...listed].sort((x, y) => (held.get(String(x.id)) ?? Infinity) - (held.get(String(y.id)) ?? Infinity)) : listed;
  // Actions take only the selected rows on screen, so nothing hidden (another tab's rows, an alert
  // gone on refresh) is resolved or deleted.
  const selected = React.useMemo(() => new Set(visible.filter((a) => checked.has(String(a.id))).map((a) => String(a.id))), [visible, checked]);
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["alerts"] });
    void qc.invalidateQueries({ queryKey: qk.review });
  };

  const resolveSelected = () => {
    const ids = visible.filter((a) => selected.has(String(a.id)) && a.state === "open").map((a) => a.id);
    setNote(null);
    void run(
      {
        doing: `Resolving ${plural(ids.length)}…`,
        done: () => `Resolved ${plural(ids.length)}. An alert about a condition that still holds is raised again.`,
        failed: "Not every selected alert was resolved",
      },
      async () => {
        let failed = 0;
        let last: unknown;
        // One request per alert (core has no bulk resolve: API-NEEDS A-9); the lists are read again once, at the end.
        for (const [i, id] of ids.entries()) {
          setProgress(`${i + 1} of ${ids.length}`);
          try {
            await unwrap(client.POST("/api/ui/v1/alerts/{id}/resolve", { params: { path: { id: String(id) } } }));
          } catch (e) {
            failed++;
            last = e;
          }
        }
        setProgress(null);
        select(new Set());
        refresh();
        if (failed === 1 && ids.length === 1) throw last;
        if (failed) throw new Error(`${failed} of ${ids.length} could not be resolved${last instanceof Error ? `: ${last.message}` : ""}`);
      },
    );
  };
  const deleteSelected = () => {
    const ids = visible.filter((a) => selected.has(String(a.id))).map((a) => a.id);
    setNote(null);
    void run(
      {
        doing: `Deleting ${plural(ids.length)}…`,
        done: `Deleted ${plural(ids.length)} with their history and evidence. An alert whose cause remains is raised again, as a new alert.`,
        failed: "The selected alerts were not all deleted",
      },
      async () => {
        try {
          for (let i = 0; i < ids.length; i += DELETE_AT_MOST) await request("DELETE", "/alerts", { body: { ids: ids.slice(i, i + DELETE_AT_MOST) } });
        } finally {
          select(new Set());
          refresh();
        }
      },
    );
  };

  // The tabs count the open alerts, whatever state the list shows: what waits in each area.
  const bounded = (whole.data?.length ?? 0) >= OPEN_ALERTS_READ;
  const count = (a: AlertArea): number | null | TabCount => {
    if (whole.data === undefined) return whole.error ? { unknown: "The open alerts could not be read" } : null;
    const n = whole.data.filter((x) => areaOfAlert(x) === a).length;
    return bounded ? { atLeast: n } : n;
  };
  const tabs: ObjectTab<AlertArea>[] = AREAS.map((a) => ({ id: a, label: ALERT_AREA[a].label, count: count(a) }));
  // The kinds of this tab's area, from core's catalogue. Without it (it cannot be read), the
  // kinds of the open alerts in this tab: enough to narrow what is on screen.
  const kindOptions = (kinds.list ? kinds.list.filter((k) => areaOfAlert(k) === area).map((k) => k.kind) : [...new Set((whole.data ?? []).filter((x) => areaOfAlert(x) === area).map((x) => x.kind))])
    .map((k) => ({ value: k, label: kinds.label(k) }))
    .sort((x, y) => x.label.localeCompare(y.label));
  // A kind from a link that core's catalogue does not list (a mistyped one, or another version's):
  // the filter still names what is chosen, where it would show nothing.
  if (search.kind && !kindOptions.some((k) => k.value === search.kind)) kindOptions.push({ value: search.kind, label: `${escapeControl(kinds.label(search.kind))}${kinds.list ? " (not a kind this version lists)" : ""}` });
  const stateWord = search.state === "resolved" ? "resolved " : search.state === "all" ? "" : "open ";
  const filtered = !!(search.severity || search.kind || search.edge || search.bundle);

  const columns: Column<Alert>[] = [
    {
      id: "alert",
      header: "Alert",
      priority: "primary",
      cell: (a) => (
        <span className="flex flex-col gap-0.5">
          <Link to="/alerts/$alertId" params={{ alertId: String(a.id) }} className="font-medium underline-offset-2 hover:underline" onClick={(e) => e.stopPropagation()}>
            <SafeText>{a.title}</SafeText>
          </Link>
          {/* Never without its origin (DESIGN §4), at every width. */}
          <span className="text-caption text-muted-foreground">
            {originOf(a).label} · {kinds.label(a.kind)}
          </span>
        </span>
      ),
    },
    {
      id: "severity",
      header: "Severity",
      priority: "status",
      // The width of its badge at phone width (the table is laid out fixed there), so the title has the rest.
      className: "max-sm:w-28",
      cell: (a) => (
        <span className="flex flex-col items-start gap-1">
          <SeverityBadge severity={a.severity} />
          {search.state !== undefined && <AlertStateBadge state={a.state} />}
        </span>
      ),
    },
    { id: "about", header: "About", priority: "detail", from: "lg", className: "text-small", cell: (a) => <AlertSubjects alert={a} /> },
    { id: "count", header: "Times raised", priority: "detail", from: "md", align: "right", className: "tabular-nums", cell: (a) => formatNumber(a.count) },
    { id: "last", header: "Last raised", priority: "detail", from: "sm", className: "text-small whitespace-nowrap", cell: (a) => <TimeAgo value={a.last_seen} /> },
  ];

  let body: React.ReactNode;
  if (unknownKind)
    body = (
      <Explain>
        <SafeText mono>{search.kind}</SafeText> is not a kind of alert this version lists, so no alert has it.{" "}
        <Button variant="link" className="h-auto p-0" onClick={() => set({ kind: undefined })}>
          Clear the kind filter
        </Button>
      </Explain>
    );
  else if (data.pending) body = <LoadingState rows={8} />;
  else if (!data.loaded) body = <ErrorState error={data.error} onRetry={data.refetch} />;
  else
    body = (
      <div className="space-y-3">
        {data.error && !paged?.isFetchNextPageError && <RefetchError error={data.error} onRetry={data.refetch} />}
        {bounded && search.state === undefined && (
          <Explain>
            The read of the open alerts stopped at {formatNumber(OPEN_ALERTS_READ)}: there are at least that many, and the tabs count those read. This tab lists its own open alerts from core, a page at a time.
          </Explain>
        )}
        <CollectionTable
          label="Alerts"
          columns={columns}
          rows={visible}
          rowKey={(a) => String(a.id)}
          rowLabel={(a) => a.title}
          onRowClick={(a) => void navigate({ to: "/alerts/$alertId", params: { alertId: String(a.id) } })}
          empty={
            paged?.isFetching ? (
              <LoadingState rows={4} />
            ) : (
              <Empty title={`No ${stateWord}${ALERT_AREA[area].label.toLowerCase()} alerts${filtered ? " match the filters" : ""}.`}>{search.state === undefined && !filtered ? ALERT_AREA[area].help : undefined}</Empty>
            )
          }
          selection={{
            selected,
            onChange: select,
            label: (a) => `Select alert ${a.id}`,
            actions: (keys) => {
              // Only open alerts are resolved: the button counts those, not the resolved ones selected with them.
              const open = visible.filter((a) => keys.includes(String(a.id)) && a.state === "open").length;
              return (
                <>
                  {open > 0 && (
                    <Button size="sm" variant="outline" disabled={busy} onClick={resolveSelected}>
                      <CheckIcon /> Resolve {open}
                    </Button>
                  )}
                  <Confirm
                    title={`Delete ${plural(keys.length)}?`}
                    description="Deleted alerts are gone for good, with their history and their evidence. An alert whose cause remains is raised again, as a new alert without that history."
                    destructive
                    confirmLabel="Delete"
                    onConfirm={deleteSelected}
                  >
                    <Button size="sm" variant="destructive" disabled={busy}>
                      <Trash2Icon /> Delete {keys.length}
                    </Button>
                  </Confirm>
                </>
              );
            },
          }}
          more={
            data.fromWhole
              ? { hasMore: data.rows.length > shown, loading: false, onMore: () => setShown((n) => n + OPEN_ALERTS_SHOWN), label: `Show ${formatNumber(Math.min(OPEN_ALERTS_SHOWN, data.rows.length - shown))} more` }
              : undefined
          }
        />
        {paged && <PagedListError query={paged} placement="bottom" what="older alerts" />}
        {paged?.hasNextPage && (
          // Core pages this tab's alerts alone (`?area=`): every page adds rows here.
          <div className="flex flex-wrap items-center gap-3">
            <Button variant="outline" onClick={() => void paged.fetchNextPage()} disabled={paged.isFetching}>
              {paged.isFetching ? "Reading…" : "Load more"}
            </Button>
            <span className="text-small text-muted-foreground" role="status">
              {plural(data.rows.length)} read so far; older ones are not read yet.
            </span>
          </div>
        )}
      </div>
    );

  // The kind named by the address belongs to another tab: open that one, keeping the other filters.
  if (elsewhere) return <Navigate to="/alerts" search={{ ...search, ...areaSearch(kindArea), tab: areaSearch(kindArea).tab }} replace />;
  return (
    <div className="space-y-4">
      <PageHeader
        title="Alerts"
        description="What Picket noticed, by where it comes from. An alert stays until it is deleted here; one about a condition resolves by itself when the condition clears, the others when the same thing next succeeds, or by hand."
      />
      <ObjectTabs tabs={tabs} value={area} label="Alerts by origin" reset={["kind"]} />
      <div {...tabPanelProps(area)} className="space-y-3">
        <p className="text-small text-muted-foreground">{ORIGIN[area].request} The tabs count open alerts.</p>
        <div ref={filters} role="group" aria-label="Filters" tabIndex={-1} className="flex flex-wrap items-end gap-3 rounded-md">
          <Filter
            label="State"
            value={search.state}
            any="Open"
            options={[
              { value: "resolved", label: "Resolved" },
              { value: "all", label: "Resolved and open" },
            ]}
            onChange={(v) => set({ state: v as AlertsSearch["state"] })}
          />
          <Filter label="Severity" value={search.severity} any="Any severity" options={SEVERITIES.map((s) => ({ value: s, label: s.charAt(0).toUpperCase() + s.slice(1) }))} onChange={(v) => set({ severity: v as AlertsSearch["severity"] })} />
          <Filter label="Kind" value={search.kind} any="Any kind" options={kindOptions} onChange={(v) => set({ kind: v })} />
          {(["edge", "bundle"] as const).map((k) =>
            search[k] ? (
              <span key={k} className="inline-flex h-8 items-center gap-1 rounded-md border px-2 text-small">
                Only about {k} <SafeText mono>{search[k]}</SafeText>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  aria-label={`Show alerts about every ${k}`}
                  onClick={() => {
                    // The button goes with the filter: focus stays in the filters, not on the page's body.
                    filters.current?.focus();
                    set({ [k]: undefined });
                  }}
                >
                  <XIcon />
                </Button>
              </span>
            ) : null,
          )}
        </div>
        <OutcomeNote outcome={outcome} onDismiss={clear} />
        {busy && progress && (
          <p role="status" className="text-small text-muted-foreground">
            {progress}
          </p>
        )}
        {note && !outcome && <OutcomeNote outcome={{ state: "done", text: note, at: noteAt }} onDismiss={() => setNote(null)} />}
        {body}
      </div>
    </div>
  );
}
