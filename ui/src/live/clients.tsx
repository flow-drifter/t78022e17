import { useMemo, useState, type ReactNode } from "react";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  ArrowUpRight,
  Filter,
  Globe,
  MonitorSmartphone,
  Network,
  Router,
  ShieldCheck,
  X,
} from "lucide-react";
import { isRangeNotRetained } from "@/api/errors";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import {
  useDeviceProtection,
  useLogsPage,
  useLogTotals,
  useSeenDevices,
  useSeenDevicesPages,
  type LogsPageFilter,
  type LogTotalsFilter,
} from "@/api/queries/telemetry";
import {
  useAllowGrantsResult,
  useControllerStatus,
  useRevokeTempAllow,
  useTempAllowsResult,
  useUnifiBindings,
  useUnifiClients,
  useUnifiDevices,
  useUnifiNetworks,
  useUnifiWrites,
} from "@/api/queries/unifi";
import type {
  AllowGrant,
  BindingView,
  DeviceProtection,
  EdgeView,
  NetworkView,
  ProfileDef,
  TempAllowView,
  UnifiClientView,
  UnifiDeviceView,
  UnifiEdgeStatus,
  WriteView,
} from "@/api/types";
import { metricsRangeParams } from "@/features/status/metrics";
import { assignmentReason } from "@/features/unifi/reasons";
import { filterEdgeDeviceWrites, normalizeAllowedProfiles } from "@/features/unifi/writes";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { escapeControl } from "@/lib/text";
import { DeviceArt } from "../../console/art";
import {
  Action,
  Choice,
  FactList,
  Identity,
  LinkRow,
  ListSearch,
  Note,
  Panels,
  Section,
  State,
  type FactRow,
} from "../../console/primitives";
import { fmt, lowerLabel, pages, type Go, type LinkProps, type LiveFilters, type SelectTab } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { rangeLabel, type TimeSpan } from "../../console/time-span";
import {
  buildClientInspectorNotices,
  combineClients,
  compareClientRows,
  computeClientActiveSummary,
  countClientTemporaryAccess,
  DEFAULT_CLIENT_FILTERS,
  describeClientConnection,
  describeClientEffective,
  findKnownUnifiDeviceForClientKey,
  formatClientsFooter,
  hasActiveClientFilters,
  isKnownUnifiInfrastructureSeen,
  matchesClientFilters,
  matchesClientSearch,
  matchesDeviceAllows,
  matchesDeviceGrant,
  mergeSeenDevices,
  profileLabel,
  resolveClientLogFilter,
  unifiDeviceDestination,
  type ClientAllowCounts,
  type ClientEffectiveSummary,
  type ClientFilterState,
  type ClientRowContext,
  type ClientSortColumn,
  type ClientSortState,
  type CombinedClientRow,
} from "./client-model";
import {
  LiveDecisionSummary,
  LiveRecentQueriesSection,
  LiveTopDomainsSection,
  scopedQueriesFilters,
} from "./edge-telemetry";
import { shouldSelectLiveRow } from "./helpers";
import { encodeNetworkKey } from "./network-model";
import { LivePermanentRule } from "./permanent-rule";
import { useLiveSession } from "./provider";
import { ReadErrorNote } from "./read-note";
import { describeGrantState, refusalReasonText, useGrantExpiryNow } from "./temporary-allow";
import { ClippedRangeNote, RangeErrorNote } from "./time-range";
import { decodeClientKey } from "./unifi-identity";
import {
  UnifiProfileAssignmentSection,
  UnifiRenameSection,
  UnifiWriteHistorySection,
  type ClientNetworkInheritanceContext,
  type ProfileOverrideDraft,
} from "./unifi-writes";
import { mapWriteError } from "./write-feedback";

export { clientSearchFields, combineClients, mergeSeenDevices, type CombinedClientRow } from "./client-model";

function sortAriaValue(active: boolean, desc: boolean): "ascending" | "descending" | "none" {
  if (!active) return "none";
  return desc ? "descending" : "ascending";
}

function SortIcon({ active, desc }: Readonly<{ active: boolean; desc: boolean }>) {
  if (!active) return null;
  return desc ? <ArrowDown size={13} aria-hidden /> : <ArrowUp size={13} aria-hidden />;
}

function SortableClientHeader({
  column,
  label,
  className,
  sort,
  onSort,
}: Readonly<{
  column: ClientSortColumn;
  label: string;
  className?: string;
  sort: ClientSortState;
  onSort: (col: ClientSortColumn) => void;
}>) {
  const active = sort.column === column;
  return (
    <th className={className} aria-sort={sortAriaValue(active, sort.desc)}>
      <button type="button" onClick={() => onSort(column)}>
        {label}
        <SortIcon active={active} desc={sort.desc} />
      </button>
    </th>
  );
}

function formatAllowsSummaryBadge(counts: ClientAllowCounts, truncated: boolean, stale: boolean): ReactNode {
  const suffix = truncated ? "+" : "";
  const staleSuffix = stale ? " (stale)" : "";
  if (counts.refused > 0 && counts.active === 0 && counts.pending === 0 && counts.revokePending === 0) {
    return <State tone="red">{fmt(counts.refused)}{suffix} refused{staleSuffix}</State>;
  }
  const parts: string[] = [];
  if (counts.active > 0) parts.push(`${fmt(counts.active)}${suffix} active`);
  if (counts.revokePending > 0) parts.push(`${fmt(counts.revokePending)} revoking`);
  if (counts.pending > 0) parts.push(`${fmt(counts.pending)}${suffix} pending`);
  if (counts.refused > 0) parts.push(`${fmt(counts.refused)}${suffix} refused`);
  if (parts.length === 0) return stale ? "None (stale)" : "—";
  const tone = counts.refused > 0 ? "red" : "amber";
  return <State tone={tone}>{parts.join(" · ")}{staleSuffix}</State>;
}

function formatClientRowAllows(opts: {
  isPending: boolean;
  hasError: boolean;
  hasData: boolean;
  counts: ClientAllowCounts;
  truncated: boolean;
}): ReactNode {
  if (opts.isPending && !opts.hasData) return "…";
  if (opts.hasError && !opts.hasData) return "Unknown";
  return formatAllowsSummaryBadge(opts.counts, opts.truncated, opts.hasError && opts.hasData);
}

function compactStateLabel(presence: "online" | "offline" | "observed"): string {
  if (presence === "online") return "Online";
  if (presence === "offline") return "Offline";
  return "Observed";
}

function ClientsTableRow({
  ctx,
  selected,
  allowsCell,
  rowLink,
  selectRow,
}: Readonly<{
  ctx: ClientRowContext;
  selected: boolean;
  allowsCell: ReactNode;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
}>) {
  const { row, edgeName, netName, effective, connection } = ctx;
  const connText = connection.connectionDetail
    ? `${connection.connectionLabel} · ${connection.connectionDetail}`
    : connection.connectionLabel;
  return (
    <tr
      aria-selected={selected || undefined}
      onClick={(event) => {
        if (shouldSelectLiveRow(event)) selectRow(row.rowId);
      }}
    >
      <td>
        <a className="row-link" {...rowLink(row.rowId)}>
          <DeviceArt device={{ name: row.name }} size={20} />
          <span>{escapeControl(row.name)}</span>
        </a>
      </td>
      <td className="col-status">
        <State tone={connection.presenceTone}>{compactStateLabel(connection.presence)}</State>
      </td>
      <td className="col-secondary">{connText}</td>
      <td className="col-secondary">{escapeControl(edgeName)}</td>
      <td className="col-secondary">{escapeControl(netName)}</td>
      <td className="col-secondary">
        {effective.hasGroupConflict ? (
          <State tone="amber">{effective.tableText}</State>
        ) : (
          effective.tableText
        )}
      </td>
      <td className="col-secondary">
        {row.seen ? `${fmt(row.seen.queries)} (${fmt(row.seen.blocked)} blocked)` : "—"}
      </td>
      <td className="col-secondary">{allowsCell}</td>
    </tr>
  );
}

function ClientFilterToolbar({
  search,
  onSearchChange,
  filters,
  onFiltersChange,
  profiles,
  edges,
}: Readonly<{
  search: string;
  onSearchChange: (next: string) => void;
  filters: ClientFilterState;
  onFiltersChange: (next: ClientFilterState) => void;
  profiles: readonly ProfileDef[];
  edges: readonly EdgeView[];
}>) {
  const profileOptions = [
    { value: "all", label: "All profiles" },
    { value: "__unassigned__", label: "Unassigned / refused" },
    ...profiles
      .filter((p): p is ProfileDef & { id: string } => Boolean(p.id))
      .map((p) => ({ value: p.id, label: escapeControl(p.name || p.id) })),
  ];
  const edgeOptions = [
    { value: "all", label: "All gateways" },
    ...edges
      .filter((e): e is EdgeView & { id: string } => Boolean(e.id))
      .map((e) => ({ value: e.id, label: escapeControl(e.name || e.id) })),
  ];
  const activeFilters = hasActiveClientFilters(filters);

  return (
    <div className="log-tools">
      <ListSearch
        label={"Search " + lowerLabel(pages.clients)}
        value={search}
        onChange={(e) => onSearchChange(e.target.value)}
      />
      <Choice
        label="State filter"
        value={filters.state}
        options={[
          { value: "all", label: "All states" },
          { value: "online", label: "Online" },
          { value: "offline", label: "Offline" },
          { value: "observed", label: "Observed only" },
        ]}
        onChange={(v) => onFiltersChange({ ...filters, state: v as ClientFilterState["state"] })}
      />
      <Choice
        label="Connection filter"
        value={filters.connection}
        options={[
          { value: "all", label: "All connections" },
          { value: "wired", label: "Wired" },
          { value: "wireless", label: "Wireless" },
        ]}
        onChange={(v) => onFiltersChange({ ...filters, connection: v as ClientFilterState["connection"] })}
      />
      <Choice
        label="Temporary access filter"
        value={filters.tempAccess}
        options={[
          { value: "all", label: "All temporary access" },
          { value: "any", label: "Any temporary access" },
          { value: "active", label: "Active allows" },
          { value: "pending", label: "Pending requests" },
          { value: "refused", label: "Refused requests" },
        ]}
        onChange={(v) => onFiltersChange({ ...filters, tempAccess: v as ClientFilterState["tempAccess"] })}
      />
      {profiles.length > 0 && (
        <Choice
          label="Profile filter"
          value={filters.profile}
          options={profileOptions}
          onChange={(v) => onFiltersChange({ ...filters, profile: v })}
        />
      )}
      {edges.length > 1 && (
        <Choice
          label="Gateway filter"
          value={filters.edge}
          options={edgeOptions}
          onChange={(v) => onFiltersChange({ ...filters, edge: v })}
        />
      )}
      {activeFilters && (
        <button type="button" className="text-link" onClick={() => onFiltersChange(DEFAULT_CLIENT_FILTERS)}>
          Clear filters
        </button>
      )}
    </div>
  );
}

function ClientsPageAlerts({
  clientsError,
  clientsHasData,
  clientsFetching,
  onRetryClients,
  seenError,
  onRetrySeen,
  onRangeChange,
  allowsError,
  allowsHasData,
  allowsFetching,
  onRetryAllows,
  grantsError,
  grantsHasData,
  grantsFetching,
  onRetryGrants,
  tempAccessTruncated,
  firstPageRange,
  firstPageIncomplete,
}: Readonly<{
  clientsError: unknown;
  clientsHasData: boolean;
  clientsFetching: boolean;
  onRetryClients: () => void;
  seenError: unknown;
  onRetrySeen: () => void;
  onRangeChange: (next: TimeSpan) => void;
  allowsError: unknown;
  allowsHasData: boolean;
  allowsFetching: boolean;
  onRetryAllows: () => void;
  grantsError: unknown;
  grantsHasData: boolean;
  grantsFetching: boolean;
  onRetryGrants: () => void;
  tempAccessTruncated: boolean;
  firstPageRange: { clipped?: boolean; retained_from?: string | null } | undefined;
  firstPageIncomplete: boolean;
}>) {
  return (
    <>
      {Boolean(clientsError) && (
        <div className="log-gap" role="alert">
          <ReadErrorNote
            title={clientsHasData ? "Showing last loaded UniFi clients" : "Could not load UniFi client inventory"}
            prefix={clientsHasData ? "Could not refresh UniFi clients: " : undefined}
            error={clientsError}
            retrying={clientsFetching}
            onRetry={onRetryClients}
          />
        </div>
      )}
      {Boolean(seenError) && (
        <div className="log-gap" role="alert">
          <RangeErrorNote
            error={seenError}
            title="Could not load observed DNS clients"
            onRetry={onRetrySeen}
            onResetRange={onRangeChange}
          />
        </div>
      )}
      {Boolean(allowsError) && (
        <div className="log-gap" role="alert">
          <ReadErrorNote
            title={allowsHasData ? "Could not refresh temporary allows" : "Could not load temporary allows"}
            prefix={allowsHasData ? "Showing last loaded temporary allows. " : undefined}
            error={allowsError}
            retrying={allowsFetching}
            onRetry={onRetryAllows}
          />
        </div>
      )}
      {Boolean(grantsError) && (
        <div className="log-gap" role="alert">
          <ReadErrorNote
            title={
              grantsHasData ? "Could not refresh temporary allow requests" : "Could not load temporary allow requests"
            }
            prefix={grantsHasData ? "Showing last loaded temporary allow requests. " : undefined}
            error={grantsError}
            retrying={grantsFetching}
            onRetry={onRetryGrants}
          />
        </div>
      )}
      {tempAccessTruncated && (
        <div className="log-gap">
          <Note title="Temporary access list truncated">
            <p>
              Core reached the temporary access pagination limit; active, pending, and refused counts represent a lower
              bound.
            </p>
          </Note>
        </div>
      )}
      <ClippedRangeNote range={firstPageRange} hideIncomplete />
      {firstPageIncomplete && (
        <div className="log-gap">
          <Note title="Observed device list truncated">
            <p>Core reached its device scan limit for this time range; active counts represent a lower bound.</p>
          </Note>
        </div>
      )}
    </>
  );
}

export function LiveClientsPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
  range,
  onRangeChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
}>) {
  const [sort, setSort] = useState<ClientSortState>({ column: "name", desc: false });
  const [filters, setFilters] = useState<ClientFilterState>(DEFAULT_CLIENT_FILTERS);
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const trimmed = search.trim();
  const needle = trimmed.toLowerCase();

  const clientsQuery = useUnifiClients();
  const unifiDevicesQuery = useUnifiDevices();
  const seenQuery = useSeenDevicesPages(
    { ...rangeParams, per_edge: true },
    { limit: 1000, keepPrevious: Boolean(range.hours) },
  );
  const searchOffPage = Boolean(trimmed) && seenQuery.hasNextPage;
  const seenSearchQuery = useSeenDevicesPages(
    { ...rangeParams, per_edge: true, q: trimmed },
    { limit: 1000, enabled: searchOffPage, keepPrevious: Boolean(range.hours) },
  );
  const edgesQuery = useEdges();
  const networksQuery = useUnifiNetworks();
  const profilesQuery = useEntities("profiles");
  const allowsQuery = useTempAllowsResult({ state: "active" });
  const grantsQuery = useAllowGrantsResult();

  const profiles = useMemo(() => profilesQuery.data ?? [], [profilesQuery.data]);
  const edges = useMemo(() => edgesQuery.data ?? [], [edgesQuery.data]);
  const allows = useMemo(() => allowsQuery.data?.items ?? [], [allowsQuery.data]);
  const grants = useMemo(() => grantsQuery.data?.items ?? [], [grantsQuery.data]);
  const tempAccessTruncated = Boolean(allowsQuery.data?.truncated || grantsQuery.data?.truncated);

  const seenItems = useMemo(() => {
    const base = (seenQuery.data?.pages ?? []).flatMap((p) => p.items);
    if (!searchOffPage) return base;
    const searched = (seenSearchQuery.data?.pages ?? []).flatMap((p) => p.items);
    return mergeSeenDevices(base, searched);
  }, [seenQuery.data, seenSearchQuery.data, searchOffPage]);

  const firstPage = seenQuery.data?.pages[0];
  const edgeNames = useMemo(() => new Map(edges.map((e) => [e.id ?? "", e.name || e.id || ""])), [edges]);
  const edgeOfflineMap = useMemo(
    () => new Map(edges.map((e) => [e.id ?? "", e.status?.online === false])),
    [edges],
  );
  const netNames = useMemo(
    () =>
      new Map(
        (networksQuery.data ?? []).map((n) => [encodeNetworkKey(n.edge, n.id ?? ""), n.name || n.id || ""]),
      ),
    [networksQuery.data],
  );

  const excludedActiveCount = useMemo(
    () =>
      seenItems.filter((d) => d.queries > 0 && isKnownUnifiInfrastructureSeen(d, unifiDevicesQuery.data)).length,
    [seenItems, unifiDevicesQuery.data],
  );
  const rows = useMemo(
    () => combineClients(clientsQuery.data ?? [], seenItems, unifiDevicesQuery.data),
    [clientsQuery.data, seenItems, unifiDevicesQuery.data],
  );

  const asOfMs = Math.max(allowsQuery.dataUpdatedAt, grantsQuery.dataUpdatedAt);
  const contexts = useMemo<ClientRowContext[]>(
    () =>
      rows.map((row) => ({
        row,
        edgeName: edgeNames.get(row.edge) || row.edge,
        netName: row.networkId ? netNames.get(encodeNetworkKey(row.edge, row.networkId)) || row.networkId : "—",
        effective: describeClientEffective(row.client, profiles, profilesQuery.data !== undefined),
        connection: describeClientConnection(row, unifiDevicesQuery.data, edges),
        allows: countClientTemporaryAccess(row, allows, grants, edgeOfflineMap.get(row.edge) ?? false, asOfMs),
      })),
    [rows, edgeNames, netNames, profiles, profilesQuery.data, unifiDevicesQuery.data, edges, allows, grants, edgeOfflineMap, asOfMs],
  );

  const visibleContexts = useMemo(() => {
    const matched = contexts.filter(
      (ctx) =>
        matchesClientFilters(ctx, filters) &&
        matchesClientSearch(ctx.row, needle, edgeNames, netNames, {
          profiles,
          connection: ctx.connection,
          allows: ctx.allows,
        }),
    );
    return matched.sort((a, b) => compareClientRows(a, b, sort));
  }, [contexts, filters, needle, edgeNames, netNames, profiles, sort]);

  const seenError = seenQuery.error ?? (searchOffPage ? seenSearchQuery.error : null);
  const anyInventoryPending = clientsQuery.isPending || seenQuery.isPending;
  const searchingOffPage = searchOffPage && seenSearchQuery.isPending;
  const bothFailed = Boolean(clientsQuery.error && seenError);
  const isFiltered = Boolean(trimmed) || hasActiveClientFilters(filters);

  const { activeCount, activeComplete } = computeClientActiveSummary({
    allRows: rows,
    visibleRows: visibleContexts.map((c) => c.row),
    excludedActiveCount,
    isFiltered,
    firstPageTotal: firstPage?.total,
    firstPageComplete: firstPage?.complete ?? true,
    hasNextPage: searchOffPage ? seenSearchQuery.hasNextPage : seenQuery.hasNextPage,
  });

  const emptyText = rows.length === 0 ? "No client devices seen yet." : "No matching client devices.";
  const allowsAccessPending = allowsQuery.isPending && grantsQuery.isPending;
  const allowsAccessError = Boolean(allowsQuery.error || grantsQuery.error);
  const allowsAccessHasData = allowsQuery.data !== undefined || grantsQuery.data !== undefined;

  function toggleSort(column: ClientSortColumn) {
    setSort((prev) =>
      prev.column === column ? { column, desc: !prev.desc } : { column, desc: column === "queries" || column === "allows" },
    );
  }

  return (
    <>
      <ClientFilterToolbar
        search={search}
        onSearchChange={onSearchChange}
        filters={filters}
        onFiltersChange={setFilters}
        profiles={profiles}
        edges={edges}
      />

      <ClientsPageAlerts
        clientsError={clientsQuery.error}
        clientsHasData={clientsQuery.data !== undefined}
        clientsFetching={clientsQuery.isFetching}
        onRetryClients={() => void clientsQuery.refetch()}
        seenError={seenError}
        onRetrySeen={() => {
          void seenQuery.refetch();
          if (searchOffPage) void seenSearchQuery.refetch();
        }}
        onRangeChange={onRangeChange}
        allowsError={allowsQuery.error}
        allowsHasData={allowsQuery.data !== undefined}
        allowsFetching={allowsQuery.isFetching}
        onRetryAllows={() => void allowsQuery.refetch()}
        grantsError={grantsQuery.error}
        grantsHasData={grantsQuery.data !== undefined}
        grantsFetching={grantsQuery.isFetching}
        onRetryGrants={() => void grantsQuery.refetch()}
        tempAccessTruncated={tempAccessTruncated}
        firstPageRange={firstPage?.range}
        firstPageIncomplete={Boolean(firstPage && !firstPage.complete)}
      />

      <div className="grid-scroll">
        <table aria-label="Client Devices" className="grid clients">
          <thead>
            <tr>
              <SortableClientHeader column="name" label="Client" sort={sort} onSort={toggleSort} />
              <SortableClientHeader column="state" label="State" className="col-status" sort={sort} onSort={toggleSort} />
              <SortableClientHeader column="connection" label="Connection" className="col-secondary" sort={sort} onSort={toggleSort} />
              <SortableClientHeader column="edge" label="Gateway" className="col-secondary" sort={sort} onSort={toggleSort} />
              <SortableClientHeader column="network" label="Network" className="col-secondary" sort={sort} onSort={toggleSort} />
              <SortableClientHeader column="protection" label="Effective protection" className="col-secondary" sort={sort} onSort={toggleSort} />
              <SortableClientHeader column="queries" label="Queries" className="col-secondary" sort={sort} onSort={toggleSort} />
              <SortableClientHeader column="allows" label="Temporary access" className="col-secondary" sort={sort} onSort={toggleSort} />
            </tr>
          </thead>
          <tbody>
            {visibleContexts.map((ctx) => (
              <ClientsTableRow
                key={ctx.row.rowId}
                ctx={ctx}
                selected={selectedId === ctx.row.rowId}
                allowsCell={formatClientRowAllows({
                  isPending: allowsAccessPending,
                  hasError: allowsAccessError,
                  hasData: allowsAccessHasData,
                  counts: ctx.allows,
                  truncated: tempAccessTruncated,
                })}
                rowLink={rowLink}
                selectRow={selectRow}
              />
            ))}
          </tbody>
        </table>
        {anyInventoryPending && visibleContexts.length === 0 && (
          <p className="log-empty">Loading client devices…</p>
        )}
        {!anyInventoryPending && searchingOffPage && visibleContexts.length === 0 && (
          <p className="log-empty">Searching client devices…</p>
        )}
        {!anyInventoryPending && !searchingOffPage && !bothFailed && visibleContexts.length === 0 && (
          <p className="log-empty">{emptyText}</p>
        )}
      </div>
      <footer className="live-pager">
        <output>{formatClientsFooter(visibleContexts.length, rows.length, activeCount, activeComplete, range)}</output>
        {searchOffPage && seenSearchQuery.hasNextPage ? (
          <button
            type="button"
            className="action secondary"
            disabled={seenSearchQuery.isFetching}
            onClick={() => void seenSearchQuery.fetchNextPage()}
          >
            {seenSearchQuery.isFetchingNextPage ? "Loading more…" : "Load more devices"}
          </button>
        ) : (
          seenQuery.hasNextPage && (
            <button
              type="button"
              className="action secondary"
              disabled={seenQuery.isFetching}
              onClick={() => void seenQuery.fetchNextPage()}
            >
              {seenQuery.isFetchingNextPage ? "Loading more…" : "Load more devices"}
            </button>
          )
        )}
      </footer>
    </>
  );
}

function formatTempAllowKind(kind: string | null | undefined): string {
  if (!kind || kind === "dns") return "DNS";
  if (kind === "ip") return "IP";
  return escapeControl(kind);
}

function formatTempAllowState(allow: TempAllowView): { label: string; tone: string } {
  if (allow.revoke_pending) return { label: "Revoke pending", tone: "amber" };
  if (allow.state === "active") return { label: "Active", tone: "green" };
  if (allow.state === "revoked") return { label: "Revoked", tone: "gray" };
  if (allow.state === "expired") return { label: "Expired", tone: "gray" };
  return { label: "Ended", tone: "gray" };
}

function buildDnsTargetQueryFilters(opts: {
  edge: string;
  controllerId: string | null;
  sourceAddr: string | null | undefined;
  target: string;
  subdomains?: boolean;
}): LiveFilters {
  const cleanTarget = opts.target.replace(/\.$/, "");
  return {
    edge: opts.edge,
    ...(opts.controllerId ? { device: opts.controllerId } : opts.sourceAddr ? { source_addr: opts.sourceAddr } : {}),
    qname: cleanTarget,
    match: opts.subdomains ? "suffix" : "exact",
  };
}

function ActiveTempAllowCard({
  allow,
  clientLabel,
  edgeLabel,
  controllerId,
  profiles,
  flagged,
  revokePending,
  onRevoke,
  go,
}: Readonly<{
  allow: TempAllowView;
  clientLabel: string;
  edgeLabel: string;
  controllerId: string | null;
  profiles: readonly ProfileDef[];
  flagged: ReadonlySet<string>;
  revokePending: boolean;
  onRevoke: () => Promise<void>;
  go: Go;
}>) {
  const isDns = !allow.kind || allow.kind === "dns";
  const stateInfo = formatTempAllowState(allow);
  const displayTarget = displayText(allow.target || allow.allow_id, flagged);
  const queryFilters =
    isDns && allow.target
      ? buildDnsTargetQueryFilters({
          edge: allow.edge,
          controllerId,
          sourceAddr: allow.source_addr,
          target: allow.target,
        })
      : null;

  return (
    <div className="live-card">
      <FactList
        rows={[
          { label: "Target", value: <code>{displayTarget}</code> },
          { label: "Kind", value: formatTempAllowKind(allow.kind) },
          ...(allow.profile ? [{ label: "Profile", value: profileLabel(profiles, allow.profile) }] : []),
          {
            label: "Status",
            value: <State tone={stateInfo.tone}>{stateInfo.label}</State>,
          },
          ...(allow.created_at ? [{ label: "Granted", value: timestamp(allow.created_at) }] : []),
          ...(allow.expires_at ? [{ label: "Expires", value: timestamp(allow.expires_at) }] : []),
        ]}
      />
      <div className="live-banner-actions">
        {queryFilters && (
          <a className="text-link" {...go.link("queries", undefined, "", undefined, undefined, queryFilters)}>
            Open in Queries <ArrowUpRight size={14} />
          </a>
        )}
        {!allow.revoke_pending && allow.state === "active" && (
          <>
            {isDns && allow.target && allow.profile && (
              <LivePermanentRule
                action="allow"
                name={allow.target}
                log={{ profile: allow.profile }}
                expiresAt={allow.expires_at}
              />
            )}
            <Action
              label="Revoke"
              title="Revoke temporary allow?"
              submit="Revoke allow"
              danger
              submitDisabled={revokePending}
              apply={onRevoke}
            >
              <p>
                Request revocation of this active {formatTempAllowKind(allow.kind)} temporary allow for{" "}
                <strong>{clientLabel}</strong>. The change awaits acknowledgement from gateway{" "}
                <strong>{edgeLabel}</strong> before access ends.
              </p>
              <FactList
                rows={[
                  { label: "Client", value: clientLabel },
                  { label: "Target", value: <code>{displayTarget}</code> },
                  { label: "Scope", value: "Exact target only" },
                  ...(allow.profile ? [{ label: "Profile", value: profileLabel(profiles, allow.profile) }] : []),
                ]}
              />
            </Action>
          </>
        )}
      </div>
    </div>
  );
}

function GrantCard({
  grant,
  status,
  clientLabel,
  edgeLabel,
  controllerId,
  profiles,
  flagged,
  revokePending,
  onRevoke,
  go,
}: Readonly<{
  grant: AllowGrant;
  status: ReturnType<typeof describeGrantState>;
  clientLabel: string;
  edgeLabel: string;
  controllerId: string | null;
  profiles: readonly ProfileDef[];
  flagged: ReadonlySet<string>;
  revokePending: boolean;
  onRevoke: () => Promise<void>;
  go: Go;
}>) {
  const refused = status.kind === "refused";
  const pending = status.kind === "pending";
  const displayTarget = displayText(grant.target, flagged);
  const scopeText = grant.subdomains ? "Target and subdomains" : "Exact target only";
  const queryFilters = buildDnsTargetQueryFilters({
    edge: grant.edge,
    controllerId,
    sourceAddr: grant.source_addr,
    target: grant.target,
    subdomains: grant.subdomains,
  });

  let title = "Temporary allow pending";
  if (refused) title = "Temporary allow refused";
  else if (status.kind === "revoke_pending") title = "Temporary allow revoke pending";
  else if (status.kind === "acknowledged") title = "Temporary allow acknowledged";

  return (
    <Note severity={refused ? "warning" : undefined} title={title}>
      <FactList
        rows={[
          {
            label: "Target",
            value: (
              <>
                <code>{displayTarget}</code>
                {grant.subdomains ? " (and subdomains)" : ""}
              </>
            ),
          },
          { label: "Kind", value: "DNS" },
          { label: "Status", value: <State tone={status.tone}>{status.label}</State> },
          ...(grant.profile ? [{ label: "Profile", value: profileLabel(profiles, grant.profile) }] : []),
          { label: "Requested", value: timestamp(grant.requested_at) },
          { label: "Expires", value: timestamp(status.effectiveExpiresAt) },
          ...(grant.reported_at ? [{ label: "Reported", value: timestamp(grant.reported_at) }] : []),
          ...(grant.refusal
            ? [{ label: "Refusal reason", value: refusalReasonText(grant.refusal) ?? escapeControl(grant.refusal) }]
            : []),
        ]}
      />
      <p>{status.detail}</p>
      <div className="live-banner-actions">
        {grant.alert_id != null && (
          <a className="text-link" {...go.link("alerts", String(grant.alert_id))}>
            Open alert <ArrowUpRight size={14} />
          </a>
        )}
        <a className="text-link" {...go.link("queries", grant.record)}>
          View query <ArrowUpRight size={14} />
        </a>
        <a className="text-link" {...go.link("queries", undefined, "", undefined, undefined, queryFilters)}>
          Open in Queries <ArrowUpRight size={14} />
        </a>
        {status.canRevoke && (
          <Action
            label={pending ? "Cancel request" : "Revoke"}
            title={pending ? "Cancel pending temporary allow request?" : "Revoke temporary allow?"}
            submit={pending ? "Cancel request" : "Revoke allow"}
            danger
            submitDisabled={revokePending}
            apply={onRevoke}
          >
            <p>
              {pending
                ? `Cancel this pending temporary allow request for ${clientLabel} before gateway ${edgeLabel} activates it.`
                : `Request revocation of this acknowledged temporary allow for ${clientLabel}. Revocation awaits gateway ${edgeLabel} acknowledgement.`}
            </p>
            <FactList
              rows={[
                { label: "Client", value: clientLabel },
                { label: "Target", value: <code>{displayTarget}</code> },
                { label: "Scope", value: scopeText },
                ...(grant.profile ? [{ label: "Profile", value: profileLabel(profiles, grant.profile) }] : []),
              ]}
            />
          </Action>
        )}
      </div>
    </Note>
  );
}

interface AccessReadState {
  isPending: boolean;
  isFetching: boolean;
  hasData: boolean;
  truncated: boolean;
  error: unknown;
  onRetry: () => void;
}

function ClientAllowsSection({
  row,
  edgeLabel,
  profiles,
  allows,
  grants,
  asOfMs,
  edgeOffline,
  allowsState,
  grantsState,
  go,
}: Readonly<{
  row: CombinedClientRow;
  edgeLabel: string;
  profiles: readonly ProfileDef[];
  allows: TempAllowView[];
  grants: AllowGrant[];
  asOfMs: number;
  edgeOffline: boolean;
  allowsState: AccessReadState;
  grantsState: AccessReadState;
  go: Go;
}>) {
  const { notify } = useLiveSession();
  const openAlerts = useOpenAlerts().data;
  const flagged = useMemo(() => flaggedDomainsOf(openAlerts), [openAlerts]);
  const revokeMutation = useRevokeTempAllow();
  const activeAllowIds = useMemo(() => new Set(allows.map((a) => a.allow_id)), [allows]);
  const controllerId = row.client?.id?.trim() || row.seen?.id?.trim() || null;
  const clientLabel = row.mac ? `${escapeControl(row.name)} (${escapeControl(row.mac)})` : escapeControl(row.name);

  const visibleGrants = useMemo(
    () =>
      grants.flatMap((g) => {
        const status = describeGrantState(g, edgeOffline, asOfMs);
        if (status.kind === "refused" || status.kind === "pending") return [{ grant: g, status }];
        if ((status.kind === "acknowledged" || status.kind === "revoke_pending") && !activeAllowIds.has(g.id)) {
          return [{ grant: g, status }];
        }
        return [];
      }),
    [grants, activeAllowIds, edgeOffline, asOfMs],
  );

  async function requestRevoke(edge: string, allowId: string, pendingGrant = false) {
    try {
      await revokeMutation.mutateAsync({ edge, allowId });
      notify(pendingGrant ? "Pending temporary allow request cancelled" : "Temporary allow revoke requested");
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  const allowsLoading = allowsState.isPending && !allowsState.hasData;
  const grantsLoading = grantsState.isPending && !grantsState.hasData;
  const anyError = Boolean(allowsState.error || grantsState.error);
  const anyStale = Boolean(
    (allowsState.error && allowsState.hasData) || (grantsState.error && grantsState.hasData),
  );
  const allLoaded = allowsState.hasData && grantsState.hasData;
  const hasItems = allows.length > 0 || visibleGrants.length > 0;

  let loadingText: string | null = null;
  if (allowsLoading && grantsLoading) loadingText = "Loading temporary access…";
  else if (allowsLoading) loadingText = "Loading active temporary allows…";
  else if (grantsLoading) loadingText = "Loading temporary allow grants…";

  return (
    <Section title="Temporary access">
      {Boolean(allowsState.error) && (
        <ReadErrorNote
          title={
            allowsState.hasData
              ? "Showing last loaded active temporary allows"
              : "Could not load active temporary allows"
          }
          prefix={allowsState.hasData ? "Could not refresh active temporary allows: " : undefined}
          error={allowsState.error}
          retrying={allowsState.isFetching}
          onRetry={allowsState.onRetry}
        />
      )}
      {Boolean(grantsState.error) && (
        <ReadErrorNote
          title={
            grantsState.hasData
              ? "Showing last loaded temporary allow grants"
              : "Could not load temporary allow grants"
          }
          prefix={grantsState.hasData ? "Could not refresh temporary allow grants: " : undefined}
          error={grantsState.error}
          retrying={grantsState.isFetching}
          onRetry={grantsState.onRetry}
        />
      )}
      {(allowsState.truncated || grantsState.truncated) && (
        <Note title="Temporary access results truncated">
          <p>
            Core reached its pagination limit while loading temporary access for this gateway; additional records may
            not appear here.
          </p>
        </Note>
      )}
      {loadingText && <p>{loadingText}</p>}
      {!hasItems && allLoaded && !anyError && <p>No active temporary allows or recent grants.</p>}
      {!hasItems && allLoaded && anyStale && (
        <p>No active temporary allows or recent grants were listed in the last loaded results.</p>
      )}

      {allows.map((a) => (
        <ActiveTempAllowCard
          key={a.allow_id}
          allow={a}
          clientLabel={clientLabel}
          edgeLabel={edgeLabel}
          controllerId={controllerId}
          profiles={profiles}
          flagged={flagged}
          revokePending={revokeMutation.isPending}
          onRevoke={() => requestRevoke(a.edge, a.allow_id, false)}
          go={go}
        />
      ))}

      {visibleGrants.map(({ grant: g, status }) => (
        <GrantCard
          key={g.id}
          grant={g}
          status={status}
          clientLabel={clientLabel}
          edgeLabel={edgeLabel}
          controllerId={controllerId}
          profiles={profiles}
          flagged={flagged}
          revokePending={revokeMutation.isPending}
          onRevoke={() => requestRevoke(g.edge, g.id, status.kind === "pending")}
          go={go}
        />
      ))}
    </Section>
  );
}

function buildClientFacts(
  row: CombinedClientRow,
  connection: ReturnType<typeof describeClientConnection>,
  range: TimeSpan,
): FactRow[] {
  const client = row.client;
  const facts: FactRow[] = [];
  if (client?.hostname) {
    facts.push({ label: "Hostname", value: escapeControl(client.hostname) });
  }
  if (row.mac) facts.push({ label: "MAC", value: <code>{escapeControl(row.mac)}</code> });
  if (client) {
    const connText = connection.connectionDetail
      ? `${connection.connectionLabel} · ${connection.connectionDetail}`
      : connection.connectionLabel;
    facts.push({ label: "Connection", value: connText });
    if (connection.uplinkLabel && !connection.uplinkTarget) {
      facts.push({ label: "Uplink", value: connection.uplinkLabel });
    }
    facts.push({
      label: "Current addresses",
      value: row.currentIps.length > 0 ? row.currentIps.join(", ") : "None reported",
    });
  }
  const hasDistinctObserved =
    row.observedIps.length > 0 &&
    (!client || row.observedIps.some((ip) => !row.currentIps.includes(ip)));
  if (hasDistinctObserved) {
    facts.push({
      label: client ? "Observed addresses (logs)" : "Observed addresses",
      value: row.observedIps.join(", "),
    });
  } else if (!client) {
    facts.push({ label: "Addresses", value: "—" });
  }
  if (client?.oui) facts.push({ label: "Vendor", value: escapeControl(client.oui) });
  if (client) {
    facts.push({
      label: "Controller presence",
      value: (
        <>
          {connection.presenceLabel}
          {client.last_seen ? <> · {relativeTime(client.last_seen)}</> : null}
        </>
      ),
    });
  }
  if (row.seen) {
    facts.push({
      label: `DNS activity (${rangeLabel(range)})`,
      value: (
        <>
          {fmt(row.seen.queries)} queries ({fmt(row.seen.blocked)} blocked)
          {row.seen.last_seen ? <> · last query {relativeTime(row.seen.last_seen)}</> : null}
        </>
      ),
    });
  }
  return facts;
}

function EffectiveProtectionSection({
  summary,
  clientEdge,
  go,
}: Readonly<{
  summary: ClientEffectiveSummary;
  clientEdge: string | undefined;
  go: Go;
}>) {
  const defaultValue = summary.defaultSource
    ? `${summary.defaultLabel} (${summary.defaultSource})`
    : summary.defaultLabel;
  let namedValue: string;
  if (!summary.hasEffective) {
    namedValue = summary.defaultLabel;
  } else if (summary.namedProfiles.length > 0) {
    namedValue = summary.namedProfiles.map((p) => p.label).join(", ");
  } else if (summary.namedRefusal) {
    namedValue = `Refused — ${assignmentReason(summary.namedRefusal)}`;
  } else {
    namedValue = "None";
  }

  return (
    <Section title="Effective protection">
      {clientEdge && !summary.hasEffective && (
        <Note
          severity="warning"
          title="No assignment"
          action={
            <a className="text-link" {...go.link("diagnostics", "core", clientEdge)}>
              View logs <ArrowUpRight size={14} />
            </a>
          }
        >
          <p>
            Core has not issued a DNS assignment for the gateway. Picket cannot confirm which profiles apply to this
            device.
          </p>
        </Note>
      )}
      {summary.hasGroupConflict && (
        <Note severity="warning" title="Conflicting default profiles">
          <p>
            This client belongs to multiple default profile groups
            {summary.conflictProfileLabels.length > 0 ? ` (${summary.conflictProfileLabels.join(", ")})` : ""}. Resolve
            the conflict in Settings to restore DNS access.
          </p>
        </Note>
      )}
      {summary.namedOnly && (
        <Note title="Named DoH / DoT access only">
          <p>
            Ordinary DNS is refused ({summary.defaultLabel}), while named encrypted DNS remains permitted for{" "}
            {summary.namedProfiles.map((p) => p.label).join(", ")}.
          </p>
        </Note>
      )}
      <FactList
        rows={[
          { label: "Default profile", value: defaultValue },
          { label: "Named DoH / DoT profiles", value: namedValue },
        ]}
      />
    </Section>
  );
}

function ObservedProtectionHistorySection({
  controllerId,
  protection,
  isPending,
  error,
  profiles,
  profilesLoaded,
  edgeNames,
  onRetry,
  onResetRange,
}: Readonly<{
  controllerId: string | null;
  protection: DeviceProtection | undefined;
  isPending: boolean;
  error: unknown;
  profiles: readonly ProfileDef[];
  profilesLoaded: boolean;
  edgeNames: ReadonlyMap<string, string>;
  onRetry: () => void;
  onResetRange: (next: TimeSpan) => void;
}>) {
  let body: ReactNode;
  if (!controllerId) {
    body = (
      <Note title="Observed protection history unavailable">
        <p>
          Observed per-query assignment history requires a UniFi controller device ID. Recorded DNS activity and
          profiles used in this range remain available above.
        </p>
      </Note>
    );
  } else if (error) {
    body = (
      <RangeErrorNote
        error={error}
        title="Could not load observed protection history"
        onRetry={onRetry}
        onResetRange={onResetRange}
      />
    );
  } else if (isPending && !protection) {
    body = <p>Loading observed protection history…</p>;
  } else if (!protection || protection.observed.length === 0) {
    body = <p>No historical protection records found in this time range.</p>;
  } else {
    const knownProfileIds = new Set(profiles.map((p) => p.id).filter((id): id is string => Boolean(id)));
    body = (
      <>
        <ClippedRangeNote range={protection.range} />
        {!protection.complete && (
          <Note title="Observed protection history truncated">
            <p>Core reached its 1,000-row limit for observed protection history; older combinations are omitted.</p>
          </Note>
        )}
        <div className="status-queues">
          {protection.observed.map((obs, idx) => {
            const profLabel = obs.profile
              ? profileLabel(profiles, obs.profile)
              : "No profile (refused)";
            const missingProf = Boolean(obs.profile && profilesLoaded && !knownProfileIds.has(obs.profile));
            const reason = obs.selected ? assignmentReason(obs.selected) : "Reason not recorded";
            const gwLabel = escapeControl(edgeNames.get(obs.edge) || obs.edge);
            return (
              <div
                className="status-queue-row"
                key={`${idx}:${obs.edge}:${obs.listener}:${obs.profile ?? "none"}:${obs.selected ?? "unknown"}`}
              >
                <div>
                  <strong>
                    {profLabel}
                    {missingProf ? " (removed profile)" : ""}
                  </strong>
                  <div>
                    <small>
                      {reason} · {escapeControl(obs.listener)} · {gwLabel} · {relativeTime(obs.last_seen)}
                    </small>
                  </div>
                </div>
                <State tone={obs.profile ? "blue" : "amber"}>{fmt(obs.queries)}</State>
              </div>
            );
          })}
        </div>
      </>
    );
  }

  return (
    <Section title="Observed protection history" action={<small>Historical records</small>}>
      <p>Recorded profiles and assignment or refusal reasons from query logs in this range, separate from current Settings.</p>
      {body}
    </Section>
  );
}

function ClientActivityTab({
  row,
  range,
  onRangeChange,
  profiles,
  profilesLoaded,
  edgeNames,
  go,
}: Readonly<{
  row: CombinedClientRow;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  profiles: readonly ProfileDef[];
  profilesLoaded: boolean;
  edgeNames: ReadonlyMap<string, string>;
  go: Go;
}>) {
  const [selectedAddress, setSelectedAddress] = useState<string>("");
  const [selectedDecisions, setSelectedDecisions] = useState<string[]>([]);
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const keepPrevious = Boolean(range.hours);
  const logFilter = useMemo(() => resolveClientLogFilter(row, selectedAddress), [row, selectedAddress]);
  const controllerId = row.client?.id?.trim() || row.seen?.id?.trim() || null;
  const resolvedEdge = row.edge !== "unknown" ? row.edge : undefined;
  const queriesFilters = useMemo(() => {
    if (!logFilter) return undefined;
    const scope = logFilter.device
      ? { device: logFilter.device, ...(logFilter.edge ? { edge: logFilter.edge } : {}) }
      : { source_addr: logFilter.source_addr ?? "", ...(logFilter.edge ? { edge: logFilter.edge } : {}) };
    return scopedQueriesFilters(range, selectedDecisions, scope);
  }, [logFilter, range, selectedDecisions]);

  const totalsFilter: LogTotalsFilter | null = logFilter
    ? {
        ...rangeParams,
        ...(logFilter.edge ? { edge: logFilter.edge } : {}),
        ...(logFilter.device ? { device: logFilter.device } : {}),
        ...(logFilter.source_addr ? { source_addr: logFilter.source_addr } : {}),
        most: true,
      }
    : null;
  const logsFilter: LogsPageFilter | null = logFilter
    ? {
        ...rangeParams,
        ...(logFilter.edge ? { edge: logFilter.edge } : {}),
        ...(logFilter.device ? { device: logFilter.device } : {}),
        ...(logFilter.source_addr ? { source_addr: logFilter.source_addr } : {}),
      }
    : null;
  const totalsQuery = useLogTotals(totalsFilter, { keepPrevious });
  const logsQuery = useLogsPage(logsFilter, { limit: 25 });
  const protectionQuery = useDeviceProtection(controllerId ?? undefined, rangeParams, resolvedEdge, {
    enabled: Boolean(controllerId),
    keepPrevious,
  });

  const records = useMemo(
    () => (logsQuery.data?.pages ?? []).flatMap((p) => p.items),
    [logsQuery.data],
  );
  const profilesUsed = totalsQuery.data?.most?.profiles ?? [];
  const knownProfileIds = useMemo(
    () => new Set(profiles.map((p) => p.id).filter((id): id is string => Boolean(id))),
    [profiles],
  );

  let summaryBody = <p>Loading device DNS activity…</p>;
  if (!logFilter) {
    summaryBody = <p>Controller ID or source address is not available for detailed log filtering.</p>;
  } else if (totalsQuery.error) {
    summaryBody = (
      <RangeErrorNote
        error={totalsQuery.error}
        title="Could not load device DNS activity"
        onRetry={() => void totalsQuery.refetch()}
        onResetRange={onRangeChange}
      />
    );
  } else if (!totalsQuery.isPending) {
    summaryBody = (
      <LiveDecisionSummary
        totals={totalsQuery.data}
        range={range}
        summaryLabel="Device DNS activity"
        selectedDecisions={selectedDecisions}
        onSelectedChange={setSelectedDecisions}
      />
    );
  }

  return (
    <>
      {logFilter?.fallbackReason && (
        <Note title="Address-scoped activity">
          <p>{logFilter.fallbackReason}</p>
          {logFilter.availableAddresses.length > 1 && (
            <div className="field">
              Observed address
              <Choice
                label="Observed address"
                value={logFilter.source_addr ?? logFilter.availableAddresses[0] ?? ""}
                options={logFilter.availableAddresses.map((addr) => ({ value: addr, label: addr }))}
                onChange={setSelectedAddress}
              />
            </div>
          )}
        </Note>
      )}

      <Section
        title="DNS activity"
        action={
          logFilter ? (
            <span className="row">
              <small>{rangeLabel(range)}</small>
              <a
                className="text-link"
                {...go.link("queries", undefined, undefined, undefined, undefined, queriesFilters)}
              >
                View in Queries <ArrowUpRight size={14} />
              </a>
            </span>
          ) : (
            <small>{rangeLabel(range)}</small>
          )
        }
      >
        {summaryBody}
      </Section>

      {profilesUsed.length > 0 && (
        <Section
          title="Profiles used"
          action={<small>{profilesUsed.length >= 100 ? "Top 100 profiles" : rangeLabel(range)}</small>}
        >
          <p>Profiles recorded on queries in this range (historical activity, separate from current Settings).</p>
          {profilesUsed.map((item) => {
            const label = profileLabel(profiles, item.key);
            const exists = !profilesLoaded || knownProfileIds.has(item.key);
            if (!exists) {
              return (
                <div className="status-queue-row" key={item.key}>
                  <span>
                    <strong>{label}</strong> <small>(Removed profile)</small>
                  </span>
                  <State tone="gray">{fmt(item.count)}</State>
                </div>
              );
            }
            return (
              <LinkRow
                key={item.key}
                go={go}
                page="profiles"
                id={item.key}
                label={label}
                meta={`${fmt(item.count)} queries`}
                icon={<ShieldCheck size={16} />}
              />
            );
          })}
        </Section>
      )}

      <ObservedProtectionHistorySection
        controllerId={controllerId}
        protection={protectionQuery.data}
        isPending={protectionQuery.isPending}
        error={protectionQuery.error}
        profiles={profiles}
        profilesLoaded={profilesLoaded}
        edgeNames={edgeNames}
        onRetry={() => void protectionQuery.refetch()}
        onResetRange={onRangeChange}
      />

      {logFilter && (
        <LiveRecentQueriesSection
          records={records}
          isPending={logsQuery.isPending}
          error={logsQuery.error}
          paging={{
            hasNextPage: logsQuery.hasNextPage,
            loading: logsQuery.isFetching,
            loadingMore: logsQuery.isFetchingNextPage,
            onLoadMore: () => void logsQuery.fetchNextPage(),
          }}
          onRetry={() => void logsQuery.refetch()}
          onResetRange={onRangeChange}
        />
      )}

      {logFilter && totalsQuery.data?.most && (
        <LiveTopDomainsSection
          requested={totalsQuery.data.most.names}
          blocked={totalsQuery.data.most.blocked_names}
        />
      )}
    </>
  );
}

function findCombinedClient(
  rows: CombinedClientRow[],
  clientKey: string,
  parsed: { edge: string; key: string } | null,
): CombinedClientRow | undefined {
  const exact = rows.find((r) => r.rowId === clientKey);
  if (exact) return exact;
  if (parsed) {
    const normalizedKey = parsed.key.trim().toLowerCase();
    return rows.find(
      (r) =>
        r.edge === parsed.edge &&
        (r.key === parsed.key ||
          r.client?.id?.trim() === parsed.key ||
          r.seen?.id?.trim() === parsed.key ||
          r.seen?.key === parsed.key ||
          (r.mac !== null && r.mac === normalizedKey)),
    );
  }
  const normalizedKey = clientKey.trim().toLowerCase();
  const matches = rows.filter(
    (r) =>
      r.key === clientKey ||
      r.client?.id?.trim() === clientKey ||
      r.seen?.id?.trim() === clientKey ||
      r.seen?.key === clientKey ||
      (r.mac !== null && r.mac === normalizedKey),
  );
  return matches.length === 1 ? matches[0] : undefined;
}

function ClientRelatedSection({
  row,
  edgeLabel,
  network,
  networksLoaded,
  connection,
  effective,
  profilesLoaded,
  knownProfileIds,
  setTab,
  go,
}: Readonly<{
  row: CombinedClientRow;
  edgeLabel: string;
  network: NetworkView | undefined;
  networksLoaded: boolean;
  connection: ReturnType<typeof describeClientConnection>;
  effective: ClientEffectiveSummary;
  profilesLoaded: boolean;
  knownProfileIds: ReadonlySet<string>;
  setTab: SelectTab;
  go: Go;
}>) {
  const defaultProfileExists =
    Boolean(effective.defaultProfileId) && (!profilesLoaded || knownProfileIds.has(effective.defaultProfileId ?? ""));
  const additionalNamed = effective.namedProfiles.filter((p) => p.id !== effective.defaultProfileId);

  return (
    <Section title="Related">
      <a className="linkrow" {...setTab.link("Activity")}>
        <Activity size={16} />
        <span>DNS activity and protection history</span>
        <small>Activity</small>
      </a>
      {row.edge !== "unknown" && (
        <LinkRow
          go={go}
          page="unifi"
          id={row.edge}
          label={edgeLabel}
          meta="Gateway"
          icon={<Router size={16} />}
        />
      )}
      {row.networkId && row.edge !== "unknown" && (
        network || !networksLoaded ? (
          <LinkRow
            go={go}
            page="networks"
            id={encodeNetworkKey(row.edge, row.networkId)}
            label={escapeControl(network?.name || row.networkId)}
            meta="Network"
            icon={<Network size={16} />}
          />
        ) : (
          <div className="status-queue-row">
            <span>
              <strong>{escapeControl(row.networkId)}</strong> <small>(Removed network)</small>
            </span>
          </div>
        )
      )}
      {connection.uplinkTarget && connection.uplinkLabel && (
        <LinkRow
          go={go}
          page={connection.uplinkTarget.page}
          id={connection.uplinkTarget.id}
          label={connection.uplinkLabel}
          meta={connection.connectionKind === "wired" ? "Uplink switch" : "Uplink access point"}
          icon={<Globe size={16} />}
        />
      )}
      {effective.defaultProfileId && (
        defaultProfileExists ? (
          <LinkRow
            go={go}
            page="profiles"
            id={effective.defaultProfileId}
            label={effective.defaultLabel}
            meta="Default profile"
            icon={<ShieldCheck size={16} />}
          />
        ) : (
          <div className="status-queue-row">
            <span>
              <strong>{effective.defaultLabel}</strong> <small>(Removed default profile)</small>
            </span>
          </div>
        )
      )}
      {additionalNamed.map((p) =>
        p.exists ? (
          <LinkRow
            key={p.id}
            go={go}
            page="profiles"
            id={p.id}
            label={p.label}
            meta={effective.namedOnly ? "Named-only DoH / DoT profile" : "Additional named DoH / DoT profile"}
            icon={<ShieldCheck size={16} />}
          />
        ) : (
          <div className="status-queue-row" key={p.id}>
            <span>
              <strong>{p.label}</strong> <small>(Removed named profile)</small>
            </span>
          </div>
        ),
      )}
    </Section>
  );
}

function resolveKnownEdge(edge: string | undefined): string | undefined {
  return edge && edge !== "unknown" ? edge : undefined;
}

function ClientNotFoundPanel({
  loading,
  error,
  retrying,
  onRetry,
  onResetRange,
  unifiDeviceMatch,
  edges,
  go,
  dismiss,
}: Readonly<{
  loading: boolean;
  error: unknown;
  retrying: boolean;
  onRetry: () => void;
  onResetRange: (next: TimeSpan) => void;
  unifiDeviceMatch: UnifiDeviceView | undefined;
  edges: readonly EdgeView[] | undefined;
  go: Go;
  dismiss: () => void;
}>) {
  let heading = "Client not found";
  let body: ReactNode = (
    <Note severity="warning" title="Client not found">
      <p>This client is not present in the current UniFi inventory or recent query logs.</p>
    </Note>
  );
  if (loading) {
    heading = "Client details";
    body = <p data-settings-loading="true">Loading client…</p>;
  } else if (unifiDeviceMatch) {
    const dest = unifiDeviceDestination(unifiDeviceMatch, edges);
    const label = escapeControl(unifiDeviceMatch.name || unifiDeviceMatch.model || unifiDeviceMatch.mac || dest.id);
    heading = "UniFi device";
    body = (
      <Section title="UniFi infrastructure device">
        <Note title="Listed under UniFi Devices">
          <p>
            <strong>{label}</strong> is managed UniFi infrastructure rather than a client device. Open its UniFi device
            inspector instead.
          </p>
        </Note>
        <LinkRow
          go={go}
          page={dest.page}
          id={dest.id}
          label={label}
          meta="Open in UniFi Devices"
          icon={<Router size={16} />}
        />
      </Section>
    );
  } else if (error) {
    heading = "Client unavailable";
    body = isRangeNotRetained(error) ? (
      <RangeErrorNote
        error={error}
        title="Could not load client"
        onRetry={onRetry}
        onResetRange={onResetRange}
      />
    ) : (
      <ReadErrorNote title="Could not load client" error={error} retrying={retrying} onRetry={onRetry} />
    );
  }
  return (
    <>
      <div className="panel-head">
        <strong>{heading}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <div className="tab-body">{body}</div>
      </div>
    </>
  );
}

function ClientStateBadge({ client }: Readonly<{ client: UnifiClientView | undefined }>) {
  if (!client) return <State tone="gray">Observed in logs</State>;
  return <State tone={client.active ? "green" : "gray"}>{client.active ? "Online" : "Offline"}</State>;
}

function useResolvedClient(
  clientKey: string,
  parsed: { edge: string; key: string } | null,
  edgeScope: string | undefined,
  rangeParams: ReturnType<typeof metricsRangeParams>,
  keepPrevious: boolean,
) {
  const lookupKey = parsed?.key ?? clientKey;
  const edgeParam = edgeScope ? { edge: edgeScope } : {};
  const clientsQuery = useUnifiClients(edgeScope);
  const unifiDevicesQuery = useUnifiDevices(edgeScope);
  const seenQuery = useSeenDevicesPages(
    { ...rangeParams, per_edge: true, ...edgeParam },
    { limit: 1000, keepPrevious },
  );

  const baseSeenItems = useMemo(
    () => (seenQuery.data?.pages ?? []).flatMap((p) => p.items),
    [seenQuery.data],
  );
  const baseRows = useMemo(
    () => combineClients(clientsQuery.data ?? [], baseSeenItems, unifiDevicesQuery.data),
    [clientsQuery.data, baseSeenItems, unifiDevicesQuery.data],
  );
  const baseRow = findCombinedClient(baseRows, clientKey, parsed);
  const seenRangeExpired = isRangeNotRetained(seenQuery.error);
  const baseReady = !clientsQuery.isPending && !seenQuery.isPending && Boolean(lookupKey);

  const needRangeLookup = !baseRow && baseReady && !seenQuery.error && seenQuery.hasNextPage;
  const seenRangeLookup = useSeenDevices(
    { ...rangeParams, per_edge: true, q: lookupKey, ...edgeParam, limit: 1000 },
    { enabled: needRangeLookup },
  );
  const rangeItems = needRangeLookup ? seenRangeLookup.data?.items : undefined;
  const rangeRows = useMemo(
    () =>
      rangeItems
        ? combineClients(clientsQuery.data ?? [], mergeSeenDevices(baseSeenItems, rangeItems), unifiDevicesQuery.data)
        : baseRows,
    [rangeItems, clientsQuery.data, baseSeenItems, unifiDevicesQuery.data, baseRows],
  );
  const rangeRow = findCombinedClient(rangeRows, clientKey, parsed);

  const rangeSettled = !needRangeLookup || !seenRangeLookup.isPending;
  const needRetentionLookup =
    !rangeRow && baseReady && (!seenQuery.error || seenRangeExpired) && rangeSettled;
  const seenRetentionLookup = useSeenDevices(
    { per_edge: true, q: lookupKey, ...edgeParam, limit: 1000 },
    { enabled: needRetentionLookup },
  );
  const retentionItems = needRetentionLookup ? seenRetentionLookup.data?.items : undefined;
  const rows = useMemo(
    () =>
      retentionItems
        ? combineClients(
            clientsQuery.data ?? [],
            mergeSeenDevices(baseSeenItems, rangeItems ?? [], retentionItems),
            unifiDevicesQuery.data,
          )
        : rangeRows,
    [retentionItems, clientsQuery.data, baseSeenItems, rangeItems, unifiDevicesQuery.data, rangeRows],
  );

  const row = findCombinedClient(rows, clientKey, parsed);
  const unifiDeviceMatch = row ? undefined : findKnownUnifiDeviceForClientKey(clientKey, parsed, unifiDevicesQuery.data);
  const queries = [
    clientsQuery,
    seenQuery,
    ...(needRangeLookup ? [seenRangeLookup] : []),
    ...(needRetentionLookup ? [seenRetentionLookup] : []),
  ];

  return {
    row,
    unifiDeviceMatch,
    firstPage: seenQuery.data?.pages[0],
    clientsQuery,
    unifiDevicesQuery,
    loading: queries.some((q) => q.isPending) || (!row && unifiDevicesQuery.isPending),
    loadError: queries.find((q) => Boolean(q.error))?.error ?? null,
    retrying: queries.some((q) => q.isFetching),
    retry: () => {
      for (const q of queries) void q.refetch();
      void unifiDevicesQuery.refetch();
    },
  };
}

function buildNetworkInheritanceContext(opts: {
  client: UnifiClientView;
  network: NetworkView | undefined;
  bindings: readonly BindingView[] | undefined;
  bindingsPending: boolean;
  bindingsError: unknown;
  bindingsFetching: boolean;
  onRetryBindings: () => void;
}): ClientNetworkInheritanceContext | undefined {
  if (!opts.client.network_id) return undefined;
  const netBindings = (opts.bindings ?? []).filter(
    (b) => b.edge === opts.client.edge && b.object === opts.client.network_id,
  );
  const primary = netBindings.find((b) => b.primary);
  const additional = netBindings.filter((b) => !b.primary).map((b) => b.profile);
  return {
    networkName: opts.network?.name || opts.client.network_id,
    defaultProfile: primary?.profile ?? null,
    additionalProfiles: additional,
    loading: opts.bindingsPending && opts.bindings === undefined,
    error: opts.bindingsError,
    retrying: opts.bindingsFetching,
    onRetry: opts.onRetryBindings,
  };
}

function computeClientOverrideCount(
  client: UnifiClientView,
  draft: ProfileOverrideDraft | null,
): number {
  const defaultVal = draft ? draft.profile : (client.profiles[0] ?? (client.profiles.length > 1 ? "__conflict__" : ""));
  const allowedVal = draft
    ? normalizeAllowedProfiles(defaultVal || null, draft.allowed)
    : normalizeAllowedProfiles(defaultVal || null, client.allowed);
  let count = 0;
  if (defaultVal !== "" || (!draft && client.profiles.length > 0)) count += 1;
  if (allowedVal.length > 0) count += 1;
  return count;
}

function ClientSettingsTab({
  client,
  profiles,
  profilesLoaded,
  profilesLoading,
  profilesError,
  profilesRetrying,
  onRetryProfiles,
  edgeWrites,
  writesLoading,
  writesError,
  writesRetrying,
  onRetryWrites,
  edgeUnifi,
  statusError,
  statusRetrying,
  onRetryStatus,
  onRefreshInventory,
  inventoryRefreshing,
  edgeOnline,
  networkContext,
  settingsLoading,
  overridesOnly,
  onToggleOverridesOnly,
  onShowAllSettings,
}: Readonly<{
  client: UnifiClientView | undefined;
  profiles: readonly ProfileDef[];
  profilesLoaded: boolean;
  profilesLoading: boolean;
  profilesError: unknown;
  profilesRetrying: boolean;
  onRetryProfiles: () => void;
  edgeWrites: readonly WriteView[];
  writesLoading: boolean;
  writesError: unknown;
  writesRetrying: boolean;
  onRetryWrites: () => void;
  edgeUnifi: UnifiEdgeStatus | undefined;
  statusError: unknown;
  statusRetrying: boolean;
  onRetryStatus: () => void;
  onRefreshInventory: () => void;
  inventoryRefreshing: boolean;
  edgeOnline: boolean | undefined;
  networkContext: ClientNetworkInheritanceContext | undefined;
  settingsLoading: boolean;
  overridesOnly: boolean;
  onToggleOverridesOnly: () => void;
  onShowAllSettings: () => void;
}>) {
  const [profileDraft, setProfileDraft] = useState<ProfileOverrideDraft | null>(null);

  if (!client) {
    return (
      <Note title="UniFi controller record required">
        <p>Profile overrides and UniFi renames require a UniFi inventory record for this client.</p>
      </Note>
    );
  }

  const clientScopeKey = `${client.edge}:${client.mac ?? client.id ?? ""}`;
  const overrideCount = computeClientOverrideCount(client, profileDraft);

  return (
    <div data-settings-loading={settingsLoading ? "true" : undefined}>
      <div className="row settings-toolbar">
        <button
          type="button"
          className="action secondary"
          aria-pressed={overridesOnly}
          onClick={onToggleOverridesOnly}
        >
          <Filter size={14} />
          {overridesOnly ? `Showing overrides (${overrideCount})` : `Overrides only (${overrideCount})`}
        </button>
      </div>
      <UnifiProfileAssignmentSection
        key={`profiles:${clientScopeKey}`}
        kind="client"
        edge={client.edge}
        generation={client.generation}
        mac={client.mac}
        savedProfiles={client.profiles}
        savedAllowed={client.allowed}
        profiles={profiles}
        profilesLoaded={profilesLoaded}
        profilesLoading={profilesLoading}
        profilesError={profilesError}
        profilesRetrying={profilesRetrying}
        onRetryProfiles={onRetryProfiles}
        writes={edgeWrites}
        writesLoading={writesLoading}
        writesError={writesError}
        writesRetrying={writesRetrying}
        onRetryWrites={onRetryWrites}
        edgeUnifi={edgeUnifi}
        statusError={statusError}
        statusRetrying={statusRetrying}
        onRetryStatus={onRetryStatus}
        onRefreshInventory={onRefreshInventory}
        inventoryRefreshing={inventoryRefreshing}
        edgeOnline={edgeOnline}
        networkContext={networkContext}
        overridesOnly={overridesOnly}
        onDraftOverrideChange={setProfileDraft}
        onShowAllSettings={onShowAllSettings}
      />
      <UnifiRenameSection
        key={`rename:${clientScopeKey}`}
        kind="client"
        edge={client.edge}
        generation={client.generation}
        mac={client.mac}
        savedName={client.name ?? ""}
        writes={edgeWrites}
        writesLoading={writesLoading}
        writesError={writesError}
        writesRetrying={writesRetrying}
        onRetryWrites={onRetryWrites}
        edgeUnifi={edgeUnifi}
        statusError={statusError}
        statusRetrying={statusRetrying}
        onRetryStatus={onRetryStatus}
        edgeOnline={edgeOnline}
        hiddenWhenUnedited={overridesOnly}
      />
    </div>
  );
}

export function LiveClientInspector({
  clientKey,
  tab,
  field,
  revealSeq = 0,
  setTab,
  range,
  onRangeChange,
  go,
  dismiss,
}: Readonly<{
  clientKey: string;
  tab: string;
  field?: string;
  revealSeq?: number;
  setTab: SelectTab;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
  dismiss: () => void;
}>) {
  const [overridesOnly, setOverridesOnly] = useState(false);
  const [lastRevealSeq, setLastRevealSeq] = useState(revealSeq);
  if (revealSeq !== lastRevealSeq) {
    setLastRevealSeq(revealSeq);
    if (field && overridesOnly) setOverridesOnly(false);
  }

  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const keepPrevious = Boolean(range.hours);
  const parsed = decodeClientKey(clientKey);
  const edgeScope = resolveKnownEdge(parsed?.edge);
  const {
    row,
    unifiDeviceMatch,
    firstPage,
    clientsQuery,
    unifiDevicesQuery,
    loading,
    loadError,
    retrying,
    retry,
  } = useResolvedClient(clientKey, parsed, edgeScope, rangeParams, keepPrevious);

  const resolvedEdge = edgeScope ?? resolveKnownEdge(row?.edge);
  const edgesQuery = useEdges();
  const statusQuery = useControllerStatus();
  const profilesQuery = useEntities("profiles");
  const networksQuery = useUnifiNetworks(resolvedEdge);
  const bindingsQuery = useUnifiBindings(resolvedEdge);
  const allowsQuery = useTempAllowsResult({ state: "active", edge: resolvedEdge });
  const grantsQuery = useAllowGrantsResult({ edge: resolvedEdge });
  const writesQuery = useUnifiWrites(resolvedEdge, { enabled: Boolean(resolvedEdge) });

  const profiles = useMemo(() => profilesQuery.data ?? [], [profilesQuery.data]);
  const edges = useMemo(() => edgesQuery.data ?? [], [edgesQuery.data]);
  const edgeNames = useMemo(() => new Map(edges.map((e) => [e.id ?? "", e.name || e.id || ""])), [edges]);
  const knownProfileIds = useMemo(
    () => new Set(profiles.map((p) => p.id).filter((id): id is string => Boolean(id))),
    [profiles],
  );
  const edgeUnifi = resolvedEdge ? statusQuery.data?.edges.find((e) => e.edge === resolvedEdge) : undefined;
  const edgeRecord = resolvedEdge ? edges.find((e) => e.id === resolvedEdge) : undefined;
  const edgeOnline = edgeRecord?.status?.online;
  const edgeOffline = edgeOnline === false;
  const edgeLabel = resolvedEdge ? escapeControl(edgeRecord?.name || edgeUnifi?.name || resolvedEdge) : "Unknown gateway";

  const deviceAllows = useMemo(
    () => (row ? (allowsQuery.data?.items ?? []).filter((a) => matchesDeviceAllows(row, a)) : []),
    [allowsQuery.data, row],
  );
  const deviceGrants = useMemo(
    () => (row ? (grantsQuery.data?.items ?? []).filter((g) => matchesDeviceGrant(row, g)) : []),
    [grantsQuery.data, row],
  );
  const allowAsOfMs = useGrantExpiryNow(
    deviceGrants,
    Math.max(grantsQuery.dataUpdatedAt, allowsQuery.dataUpdatedAt),
    () => {
      void grantsQuery.refetch();
      void allowsQuery.refetch();
    },
    deviceAllows.map((a) => a.expires_at),
  );
  const edgeWrites = useMemo(
    () => (resolvedEdge ? (writesQuery.data ?? []).filter((w) => w.edge === resolvedEdge) : []),
    [writesQuery.data, resolvedEdge],
  );
  const deviceWrites = useMemo(
    () => filterEdgeDeviceWrites(edgeWrites, resolvedEdge, row?.mac),
    [edgeWrites, resolvedEdge, row?.mac],
  );

  if (!row) {
    return (
      <ClientNotFoundPanel
        loading={loading}
        error={loadError}
        retrying={retrying}
        onRetry={retry}
        onResetRange={onRangeChange}
        unifiDeviceMatch={unifiDeviceMatch}
        edges={edges}
        go={go}
        dismiss={dismiss}
      />
    );
  }

  const title = escapeControl(row.name);
  const client = row.client;
  const connection = describeClientConnection(row, unifiDevicesQuery.data, edges);
  const effective = describeClientEffective(client, profiles, profilesQuery.data !== undefined);
  const facts = buildClientFacts(row, connection, range);
  const statusNotices = buildClientInspectorNotices(edgeUnifi, edgeOnline);
  const network = row.networkId
    ? (networksQuery.data ?? []).find((n) => n.edge === row.edge && n.id === row.networkId)
    : undefined;
  const networkContext = client
    ? buildNetworkInheritanceContext({
        client,
        network,
        bindings: bindingsQuery.data,
        bindingsPending: bindingsQuery.isPending,
        bindingsError: bindingsQuery.error,
        bindingsFetching: bindingsQuery.isFetching,
        onRetryBindings: () => void bindingsQuery.refetch(),
      })
    : undefined;
  const aliasedSubtitle =
    client?.name && client.hostname && client.name !== client.hostname ? escapeControl(client.hostname) : null;

  const overview = (
    <>
      <Identity icon={<MonitorSmartphone size={22} />} title={title}>
        <ClientStateBadge client={client} />
        {aliasedSubtitle && <> · {aliasedSubtitle}</>}
      </Identity>

      <ClippedRangeNote range={firstPage?.range} hideIncomplete />

      {Boolean(clientsQuery.error) && (
        <ReadErrorNote
          title={
            clientsQuery.data !== undefined
              ? "Showing last loaded client details"
              : "Could not load UniFi client inventory"
          }
          prefix={clientsQuery.data !== undefined ? "Could not refresh UniFi clients: " : undefined}
          error={clientsQuery.error}
          retrying={clientsQuery.isFetching}
          onRetry={() => void clientsQuery.refetch()}
        />
      )}

      {Boolean(statusQuery.error) && (
        <ReadErrorNote
          title="Could not verify controller status"
          error={statusQuery.error}
          retrying={statusQuery.isFetching}
          onRetry={() => void statusQuery.refetch()}
        />
      )}

      {statusNotices.map((notice) => (
        <Note key={notice.key} severity={notice.severity} title={notice.title}>
          <p>{notice.body}</p>
        </Note>
      ))}

      <Section title="Device details">
        <FactList rows={facts} />
      </Section>

      <EffectiveProtectionSection summary={effective} clientEdge={client?.edge} go={go} />

      {Boolean(writesQuery.error) && (
        <ReadErrorNote
          title="Could not load recent UniFi writes"
          error={writesQuery.error}
          retrying={writesQuery.isFetching}
          onRetry={() => void writesQuery.refetch()}
        />
      )}

      <UnifiWriteHistorySection
        title="Pending and recent changes"
        writes={deviceWrites}
        allWrites={edgeWrites}
        edgeUnifi={edgeUnifi}
        edgeOnline={edgeOnline}
        profiles={profiles}
      />

      <ClientAllowsSection
        row={row}
        edgeLabel={edgeLabel}
        profiles={profiles}
        allows={deviceAllows}
        grants={deviceGrants}
        asOfMs={allowAsOfMs}
        edgeOffline={edgeOffline}
        allowsState={{
          isPending: allowsQuery.isPending,
          isFetching: allowsQuery.isFetching,
          hasData: allowsQuery.data !== undefined,
          truncated: Boolean(allowsQuery.data?.truncated),
          error: allowsQuery.error,
          onRetry: () => void allowsQuery.refetch(),
        }}
        grantsState={{
          isPending: grantsQuery.isPending,
          isFetching: grantsQuery.isFetching,
          hasData: grantsQuery.data !== undefined,
          truncated: Boolean(grantsQuery.data?.truncated),
          error: grantsQuery.error,
          onRetry: () => void grantsQuery.refetch(),
        }}
        go={go}
      />
      <ClientRelatedSection
        row={row}
        edgeLabel={edgeLabel}
        network={network}
        networksLoaded={networksQuery.data !== undefined}
        connection={connection}
        effective={effective}
        profilesLoaded={profilesQuery.data !== undefined}
        knownProfileIds={knownProfileIds}
        setTab={setTab}
        go={go}
      />
    </>
  );

  const clientSettingsLoading =
    edgesQuery.isPending || statusQuery.isPending || writesQuery.isPending || profilesQuery.isPending;

  return (
    <>
      <div className="panel-head">
        <strong>{title}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <Panels
          tab={tab}
          setTab={setTab}
          items={[
            { label: "Overview", content: overview },
            {
              label: "Activity",
              content: (
                <ClientActivityTab
                  row={row}
                  range={range}
                  onRangeChange={onRangeChange}
                  profiles={profiles}
                  profilesLoaded={profilesQuery.data !== undefined}
                  edgeNames={edgeNames}
                  go={go}
                />
              ),
            },
            {
              label: "Settings",
              content: (
                <ClientSettingsTab
                  client={client}
                  profiles={profiles}
                  profilesLoaded={profilesQuery.data !== undefined}
                  profilesLoading={profilesQuery.isPending}
                  profilesError={profilesQuery.error}
                  profilesRetrying={profilesQuery.isFetching}
                  onRetryProfiles={() => void profilesQuery.refetch()}
                  edgeWrites={edgeWrites}
                  writesLoading={writesQuery.isPending}
                  writesError={writesQuery.error}
                  writesRetrying={writesQuery.isFetching}
                  onRetryWrites={() => void writesQuery.refetch()}
                  edgeUnifi={edgeUnifi}
                  statusError={statusQuery.error}
                  statusRetrying={statusQuery.isFetching}
                  onRetryStatus={() => void statusQuery.refetch()}
                  onRefreshInventory={() => {
                    void clientsQuery.refetch();
                    void statusQuery.refetch();
                  }}
                  inventoryRefreshing={clientsQuery.isFetching || statusQuery.isFetching}
                  edgeOnline={edgeOnline}
                  networkContext={networkContext}
                  settingsLoading={clientSettingsLoading}
                  overridesOnly={overridesOnly}
                  onToggleOverridesOnly={() => setOverridesOnly((v) => !v)}
                  onShowAllSettings={() => setOverridesOnly(false)}
                />
              ),
            },
          ]}
        />
      </div>
    </>
  );
}
