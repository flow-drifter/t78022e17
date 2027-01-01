import { useEffect, useMemo, type ReactNode } from "react";
import {
  Globe,
  MonitorSmartphone,
  Network,
  Router,
  ShieldCheck,
} from "lucide-react";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import {
  useDeviceProtection,
  useLogTotals,
  useSeenDevicesPages,
  type LogsScope,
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
  ActivitySteps,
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
  LogTotals,
} from "@/api/types";
import { MiniChart, type ChartPoint } from "../../console/charts";
import { metricsRangeParams } from "@/features/status/metrics";
import { assignmentReason } from "@/features/unifi/reasons";
import { filterEdgeDeviceWrites } from "@/features/unifi/writes";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { ALLOW_STATE, label } from "@/lib/terms";
import { isIpAddress } from "@/lib/ip";
import { escapeControl } from "@/lib/text";
import { DeviceArt } from "../../console/art";
import { CopyValue } from "../../console/copy";
import {
  Action,
  FactList,
  HeaderLink,
  Identity,
  LinkRow,
  Note,
  Panels,
  Section,
  State,
  type FactRow,
} from "../../console/primitives";
import { fmt, lowerLabel, pages, type Go, type LinkProps, type LiveFilters, type SelectTab } from "../../console/routes";
import { capitalise, useListPage } from "../../console/table";
import { relativeTime, timestamp } from "../../console/time";
import { rangeLabel, windowTime, type RangeAnswered, type TimeSpan } from "../../console/time-span";
import { useDecisions } from "../../console/view-state";
import { sortedList } from "./sorting";
import { InspectorShell } from "./inspector-shell";
import { ListFilters } from "./filter-menu";
import { ListPage, ListRow } from "./list-page";
import { Loading, loadingFacts, loadingPanels } from "./loading";
import { ChartLoading } from "./chart-loading";
import {
  buildClientInspectorNotices,
  combineClients,
  CLIENT_COLUMNS,
  countClientTemporaryAccess,
  clientFiltersOf,
  NONE_PROFILE,
  describeClientConnection,
  describeClientEffective,
  findKnownUnifiDeviceForClientKey,
  formatClientsFooter,
  matchesClientFilters,
  matchesClientSearch,
  matchesDeviceAllows,
  matchesDeviceGrant,
  unifiDeviceDestination,
  type ClientAllowCounts,
  type ClientEffectiveSummary,
  type ClientFilterState,
  type ClientRowContext,
  type CombinedClientRow,
} from "./client-model";
import {
  LiveDecisionSummary,
  RecentQueries,
  LiveTopDomainsSection,
  scopedQueriesFilters,
  useRecentQueries,
} from "./edge-telemetry";
import { EffectiveProfiles, EncryptedDnsOffHint, useEncryptedDnsOff } from "./effective-profiles";
import { encodeNetworkKey, networkNames } from "./network-model";
import { LivePermanentRule } from "./permanent-rule";
import { profileChoice, ProfileLabel, ProfileName } from "./profile-label";
import { useLiveSession } from "./provider";
import { ClientsLeftOutNote } from "./clients-left-out";
import { NamesReadNote, PageReadGap, ReadErrorNote, useLastRead } from "./read-note";
import { describeGrantState, formatAllowDurationLabel, grantLink, refusedQueryRow, TemporaryAllowCard, useGrantExpiryNow } from "./temporary-allow";
import { PartialResultsNote, RangeErrorNote } from "./time-range";
import { decodeClientKey } from "./unifi-identity";
import {
  UnifiMemberSettings,
  UnifiWriteHistorySection,
  useUnifiRename,
  type UnifiRename,
  type ClientNetworkInheritanceContext,
} from "./unifi-writes";
import { mapWriteError } from "./write-feedback";

/** Allows in use are routine, so they are plain text. Only a refusal is marked. */
function formatAllowsSummary(counts: ClientAllowCounts, truncated: boolean, tag: string): ReactNode {
  const suffix = truncated ? "+" : "";
  const parts: string[] = [];
  if (counts.active > 0) parts.push(`${fmt(counts.active)}${suffix} active`);
  if (counts.revokePending > 0) parts.push(`${fmt(counts.revokePending)} revoking`);
  if (counts.pending > 0) parts.push(`${fmt(counts.pending)}${suffix} pending`);
  const routine = parts.join(" · ");
  if (counts.refused === 0) {
    if (routine) return routine + tag;
    return tag ? `None${tag}` : "—";
  }
  return (
    <>
      {routine && `${routine} · `}
      <State tone="red">{fmt(counts.refused)}{suffix} refused</State>
      {tag}
    </>
  );
}

function formatClientRowAllows(opts: {
  allowsPending: boolean;
  grantsPending: boolean;
  allowsError: boolean;
  grantsError: boolean;
  allowsHasData: boolean;
  grantsHasData: boolean;
  counts: ClientAllowCounts;
  truncated: boolean;
}): ReactNode {
  const anyData = opts.allowsHasData || opts.grantsHasData;
  const bothData = opts.allowsHasData && opts.grantsHasData;
  const anyPending = (opts.allowsPending && !opts.allowsHasData) || (opts.grantsPending && !opts.grantsHasData);
  const anyError = opts.allowsError || opts.grantsError;
  if (!anyData && anyPending) return <Loading layout="text">Loading temporary access count…</Loading>;
  if (!anyData && anyError) return "Unknown";
  if (anyPending && opts.counts.total === 0) return <Loading layout="text">Loading temporary access count…</Loading>;
  let tag = "";
  if (bothData && anyError) tag = " (stale)";
  else if (!bothData && (anyPending || anyError)) tag = " (partial)";
  return formatAllowsSummary(opts.counts, opts.truncated, tag);
}

function queriesText(row: CombinedClientRow): string {
  return row.seen ? `${fmt(row.seen.queries)} (${fmt(row.seen.blocked)} blocked)` : "—";
}

/** A client's queries, and a small chart of when they came. It has a scale of its own, so that a quiet client shows too. */
function QueriesCell({ row, steps }: Readonly<{ row: CombinedClientRow; steps: ActivitySteps | null | undefined }>) {
  const text = queriesText(row);
  const activity = row.seen?.activity;
  if (!row.seen || !steps || !activity) return text;
  const { queries, blocked } = activity;
  const most = fmt(Math.max(...queries));
  const points = queries.map((total, i): ChartPoint => {
    const stopped = blocked[i] ?? 0;
    return {
      time: (steps.start + i * steps.step_s) * 1000,
      total,
      parts: [["coral", stopped, "Blocked"], ["sub", total - stopped, "Not blocked"]],
    };
  });
  return (
    <>
      <MiniChart
        summary={`${text}, at most ${most} in ${formatAllowDurationLabel(steps.step_s)}. Each client’s chart has its own scale.`}
        points={points}
      />
      {fmt(row.seen.queries)} <span>({fmt(row.seen.blocked)} blocked)</span>
    </>
  );
}

function ClientsTableRow({
  ctx,
  profiles,
  selected,
  networksPending,
  countsPending,
  steps,
  allowsCell,
  rowLink,
}: Readonly<{
  ctx: ClientRowContext;
  profiles: readonly ProfileDef[];
  selected: boolean;
  networksPending: boolean;
  countsPending: boolean;
  /** Those of each device's activity. */
  steps: ActivitySteps | null | undefined;
  allowsCell: ReactNode;
  rowLink: (id: string) => LinkProps;
}>) {
  const { row, edgeName, netName, effective, connection } = ctx;
  const connText = connection.connectionDetail
    ? `${connection.connectionLabel} · ${connection.connectionDetail}`
    : connection.connectionLabel;
  return (
    <ListRow
      selected={selected}
      link={rowLink(row.rowId)}
      icon={<DeviceArt device={{ name: row.name }} size={20} />}
      name={escapeControl(row.name)}
    >
      <td className="col-status">
        <State tone={connection.presenceTone}>{connection.presenceLabel}</State>
      </td>
      <td className="col-secondary">{connText}</td>
      <td className="col-secondary">{escapeControl(edgeName)}</td>
      <td className="col-secondary">
        {row.networkId && networksPending ? <Loading layout="text">Loading network…</Loading> : escapeControl(netName)}
      </td>
      <td className="col-secondary">
        <EffectiveProfiles effective={effective} groupProfiles={row.client.profiles} profiles={profiles} kind="client" />
      </td>
      <td className="col-secondary wrap">
        {!row.seen && countsPending ? (
          <Loading layout="text">Loading query count…</Loading>
        ) : (
          <QueriesCell row={row} steps={steps} />
        )}
      </td>
      <td className="col-secondary wrap">{allowsCell}</td>
    </ListRow>
  );
}

function ClientFilterToolbar({
  search,
  filters,
  routeFilters,
  onRouteChange,
  profiles,
  edges,
}: Readonly<{
  search: string;
  filters: ClientFilterState;
  routeFilters: LiveFilters | undefined;
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }) => void;
  profiles: readonly ProfileDef[];
  edges: readonly EdgeView[];
}>) {
  const edgeOptions = edges
    .filter((e): e is EdgeView & { id: string } => Boolean(e.id))
    .map((e) => ({ value: e.id, label: escapeControl(e.name || e.id) }));
  const all = "all";
  return (
    <ListFilters
      filters={routeFilters}
      onChange={onRouteChange}
      search={{ label: "Search " + lowerLabel(pages.clients), value: search }}
      items={[
        {
          kind: "state",
          param: "state",
          value: filters.state,
          all,
          options: [
            { value: "online", label: "Online" },
            { value: "offline", label: "Offline" },
          ],
        },
        {
          kind: "connection",
          param: "connection",
          value: filters.connection,
          all,
          options: [
            { value: "wired", label: "Wired" },
            { value: "wireless", label: "Wireless" },
          ],
        },
        {
          kind: "access",
          param: "temporary",
          value: filters.tempAccess,
          all,
          options: [
            { value: "any", label: "Any temporary access" },
            { value: "active", label: "Active allows" },
            { value: "pending", label: "Pending requests" },
            { value: "refused", label: "Refused requests" },
          ],
        },
        {
          kind: "profile",
          param: "profile",
          value: filters.profile,
          all,
          options: [
            { value: NONE_PROFILE, label: "Unassigned / refused" },
            ...profiles.filter((p) => Boolean(p.id)).map(profileChoice),
          ],
        },
        ...(edges.length > 1 || filters.edge !== all
          ? [{ kind: "gateway", param: "edge", value: filters.edge, all, options: edgeOptions } as const]
          : []),
      ]}
    />
  );
}

function ClientReadAlert({
  error,
  hasData,
  fetching,
  titleFresh,
  titleStale,
  prefixFresh,
  prefixStale,
  onRetry,
}: Readonly<{
  error: unknown;
  hasData: boolean;
  fetching: boolean;
  titleFresh: string;
  titleStale: string;
  prefixFresh?: string;
  prefixStale?: string;
  onRetry: () => void;
}>) {
  return (
    <PageReadGap error={error}>
      <ReadErrorNote
        title={hasData ? titleStale : titleFresh}
        prefix={hasData ? prefixStale : prefixFresh}
        error={error}
        retrying={fetching}
        onRetry={onRetry}
      />
    </PageReadGap>
  );
}

function ClientsPageAlerts({
  clientsError,
  clientsHasData,
  clientsFetching,
  onRetryClients,
  unifiDevicesError,
  unifiDevicesHasData,
  unifiDevicesFetching,
  onRetryUnifiDevices,
  countsError,
  onRetryCounts,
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
  clientsLeftOut,
  countsCut,
  names,
}: Readonly<{
  clientsError: unknown;
  clientsHasData: boolean;
  clientsFetching: boolean;
  onRetryClients: () => void;
  unifiDevicesError: unknown;
  unifiDevicesHasData: boolean;
  unifiDevicesFetching: boolean;
  onRetryUnifiDevices: () => void;
  countsError: unknown;
  onRetryCounts: () => void;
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
  clientsLeftOut: number;
  countsCut: boolean;
  /** Why rows have IDs for names. */
  names: ReactNode;
}>) {
  return (
    <>
      <ClientReadAlert
        error={clientsError}
        hasData={clientsHasData}
        fetching={clientsFetching}
        titleFresh="Could not load UniFi client inventory"
        titleStale="Showing last loaded UniFi clients"
        prefixStale="Could not refresh UniFi clients: "
        onRetry={onRetryClients}
      />
      {clientsLeftOut > 0 && (
        <div className="log-gap">
          <ClientsLeftOutNote count={clientsLeftOut} />
        </div>
      )}
      <ClientReadAlert
        error={unifiDevicesError}
        hasData={unifiDevicesHasData}
        fetching={unifiDevicesFetching}
        titleFresh="UniFi equipment list unavailable"
        titleStale="Showing last loaded UniFi equipment list"
        prefixFresh="UniFi equipment could not be loaded; uplink names may be missing: "
        prefixStale="Could not refresh UniFi equipment; uplink names may be out of date: "
        onRetry={onRetryUnifiDevices}
      />
      <PageReadGap error={countsError}>
        <RangeErrorNote
          error={countsError}
          title="Could not load query counts"
          onRetry={onRetryCounts}
          onResetRange={onRangeChange}
        />
      </PageReadGap>
      <ClientReadAlert
        error={allowsError}
        hasData={allowsHasData}
        fetching={allowsFetching}
        titleFresh="Could not load temporary allows"
        titleStale="Could not refresh temporary allows"
        prefixStale="Showing last loaded temporary allows. "
        onRetry={onRetryAllows}
      />
      <ClientReadAlert
        error={grantsError}
        hasData={grantsHasData}
        fetching={grantsFetching}
        titleFresh="Could not load temporary allow requests"
        titleStale="Could not refresh temporary allow requests"
        prefixStale="Showing last loaded temporary allow requests. "
        onRetry={onRetryGrants}
      />
      {names}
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
      {countsCut && (
        <div className="log-gap">
          <Note title="Query counts incomplete">
            <p>Core reached its device scan limit for this time range, so some clients have no query count.</p>
          </Note>
        </div>
      )}
    </>
  );
}

function activeWindowText(range: TimeSpan, used: RangeAnswered | null | undefined): string {
  return used?.clipped ? `since ${windowTime(Date.parse(used.from))}` : `in ${rangeLabel(range)}`;
}

/**
 * What the query log has of each device in the range. A page holds 1,000 devices; the rest are read at once, so that
 * no client looks idle only because it is on a later page.
 */
function useDeviceCounts(range: TimeSpan) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  // Core leaves out known UniFi equipment before it counts and pages (`clients_only`).
  const query = useSeenDevicesPages(
    { ...rangeParams, per_edge: true, clients_only: true, activity: true },
    { limit: 1000, keepPrevious: Boolean(range.hours) },
  );
  const { hasNextPage, isFetching, isPlaceholderData, error: failed, fetchNextPage } = query;
  useEffect(() => {
    if (hasNextPage && !isFetching && !isPlaceholderData && !failed) void fetchNextPage();
  }, [hasNextPage, isFetching, isPlaceholderData, failed, fetchNextPage]);

  const { data, error } = useLastRead(query, range);
  const pages = data?.pages;
  const more = Boolean(pages?.at(-1)?.next_cursor);
  return {
    seen: useMemo(() => (pages ?? []).flatMap((p) => p.items), [pages]),
    range: pages?.[0]?.range,
    steps: pages?.[0]?.activity,
    pending: !failed && (pages === undefined || more),
    error,
    cut: pages?.some((p) => !p.complete) ?? false,
    partial: pages === undefined || more || pages.some((p) => !p.complete),
    retry: () => {
      if (query.isFetching) return;
      if (query.isFetchNextPageError) void query.fetchNextPage();
      else void query.refetch();
    },
  };
}

export function LiveClientsPage({
  selectedId,
  rowLink,
  search,
  filters: routeFilters,
  onRouteChange,
  range,
  onRangeChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  search: string;
  filters?: LiveFilters;
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }) => void;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
}>) {
  const filters = useMemo(() => clientFiltersOf(routeFilters), [routeFilters]);
  const needle = search.trim().toLowerCase();

  // Reconcile external inventory reads even when no client inspector is open.
  const controllerStatus = useControllerStatus().data;
  const clientsQuery = useUnifiClients();
  const unifiDevicesQuery = useUnifiDevices();
  const counts = useDeviceCounts(range);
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

  const edgeNames = useMemo(() => new Map(edges.map((e) => [e.id ?? "", e.name || e.id || ""])), [edges]);
  const edgeOfflineMap = useMemo(
    () => new Map(edges.map((e) => [e.id ?? "", e.status?.online === false])),
    [edges],
  );
  const netNames = useMemo(() => networkNames(networksQuery.data), [networksQuery.data]);

  const rows = useMemo(() => combineClients(clientsQuery.data ?? [], counts.seen), [clientsQuery.data, counts.seen]);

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

  // What a filter on temporary access goes by: without it, no client would match.
  const { tempAccess } = filters;
  let unreadAccess: { query: { isPending: boolean }; noun: string } | undefined;
  if ((tempAccess === "any" || tempAccess === "active") && !allowsQuery.data) {
    unreadAccess = { query: allowsQuery, noun: "temporary allows" };
  } else if (tempAccess !== "all" && tempAccess !== "active" && !grantsQuery.data) {
    unreadAccess = { query: grantsQuery, noun: "temporary allow requests" };
  }
  const filterBlocked = unreadAccess !== undefined;

  const visibleContexts = useMemo(() => {
    if (filterBlocked) return [];
    return contexts.filter(
      (ctx) =>
        matchesClientFilters(ctx, filters) &&
        matchesClientSearch(ctx.row, needle, edgeNames, netNames, {
          profiles,
          connection: ctx.connection,
          allows: ctx.allows,
        }),
    );
  }, [filterBlocked, contexts, filters, needle, edgeNames, netNames, profiles]);
  const list = sortedList(visibleContexts, CLIENT_COLUMNS, { filters: routeFilters, onRouteChange });

  let emptyText = rows.length > 0 ? "No matching client devices." : "UniFi lists no client devices yet.";
  if (unreadAccess && rows.length > 0) emptyText = `${capitalise(unreadAccess.noun)} could not be loaded. Retry above to use this filter.`;
  const active = visibleContexts.filter(({ row }) => (row.seen?.queries ?? 0) > 0).length;

  return (
    <ListPage
      label="Client Devices"
      className="clients"
      tools={
        <ClientFilterToolbar
          search={search}
          filters={filters}
          routeFilters={routeFilters}
          onRouteChange={onRouteChange}
          profiles={profiles}
          edges={edges}
        />
      }
      notes={
        <ClientsPageAlerts
          clientsError={clientsQuery.error}
          clientsHasData={clientsQuery.data !== undefined}
          clientsFetching={clientsQuery.isFetching}
          onRetryClients={() => void clientsQuery.refetch()}
          unifiDevicesError={unifiDevicesQuery.error}
          unifiDevicesHasData={unifiDevicesQuery.data !== undefined}
          unifiDevicesFetching={unifiDevicesQuery.isFetching}
          onRetryUnifiDevices={() => void unifiDevicesQuery.refetch()}
          countsError={counts.error}
          onRetryCounts={counts.retry}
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
          clientsLeftOut={(controllerStatus?.edges ?? []).reduce((n, e) => n + e.site.clients_left_out, 0)}
          countsCut={counts.cut}
          names={
            <>
              <NamesReadNote query={profilesQuery} noun="profile" />
              <NamesReadNote query={networksQuery} noun="network" />
              <NamesReadNote query={edgesQuery} noun="gateway" />
            </>
          }
        />
      }
      columns={list.columns}
      query={{
        isPending: clientsQuery.isPending || (!clientsQuery.error && unreadAccess?.query.isPending === true),
        error: clientsQuery.error,
      }}
      loading={clientsQuery.isPending || !unreadAccess ? "Loading client devices…" : `Loading ${unreadAccess.noun}…`}
      empty={visibleContexts.length === 0 && emptyText}
      count={formatClientsFooter({
        shown: visibleContexts.length,
        total: rows.length,
        active,
        partial: counts.partial,
        window: activeWindowText(range, counts.range),
      })}
      countPending={clientsQuery.isPending || counts.pending}
    >
      {list.rows.map((ctx) => (
        <ClientsTableRow
          key={ctx.row.rowId}
          ctx={ctx}
          profiles={profiles}
          selected={selectedId === ctx.row.rowId}
          networksPending={networksQuery.isPending}
          countsPending={counts.pending}
          steps={counts.steps}
          allowsCell={formatClientRowAllows({
            allowsPending: allowsQuery.isPending,
            grantsPending: grantsQuery.isPending,
            allowsError: Boolean(allowsQuery.error),
            grantsError: Boolean(grantsQuery.error),
            allowsHasData: allowsQuery.data !== undefined,
            grantsHasData: grantsQuery.data !== undefined,
            counts: ctx.allows,
            truncated: tempAccessTruncated,
          })}
          rowLink={rowLink}
        />
      ))}
    </ListPage>
  );
}

function formatTempAllowKind(kind: string | null | undefined): string {
  if (!kind || kind === "dns") return "DNS";
  if (kind === "ip") return "IP";
  return escapeControl(kind);
}

function formatTempAllowState(allow: TempAllowView): { label: string; tone: string } {
  if (allow.revoke_pending) return { label: "Revoke pending", tone: "amber" };
  return { label: label(ALLOW_STATE, allow.state), tone: allow.state === "active" ? "green" : "gray" };
}

/** Scope as Core reports it: a DNS allow's exact target or its subdomains too, an IP allow's address, or unknown. */
function formatAllowScopeLabel(isDns: boolean, subdomains: boolean | null | undefined): string {
  if (!isDns) return "This IP address only";
  if (subdomains === true) return "Target and subdomains";
  if (subdomains === false) return "Exact target only";
  return "Scope not reported by the gateway";
}

function buildDnsTargetQueryFilters(opts: {
  edge: string;
  controllerId: string | null;
  sourceAddr: string | null | undefined;
  target: string;
  subdomains?: boolean | null;
}): LiveFilters {
  const cleanTarget = opts.target.replace(/\.$/, "");
  const out: LiveFilters = {
    edge: opts.edge,
    qname: cleanTarget,
  };
  if (opts.controllerId) out.device = opts.controllerId;
  else if (opts.sourceAddr) out.source_addr = opts.sourceAddr;
  if (opts.subdomains === true) out.match = "suffix";
  else if (opts.subdomains === false) out.match = "exact";
  return out;
}

function ActiveTempAllowCard({
  allow,
  clientLabel,
  edgeLabel,
  controllerId,
  flagged,
  onRevoke,
  go,
}: Readonly<{
  allow: TempAllowView;
  clientLabel: string;
  edgeLabel: string;
  controllerId: string | null;
  flagged: ReadonlySet<string>;
  onRevoke: () => Promise<void>;
  go: Go;
}>) {
  const isDns = !allow.kind || allow.kind === "dns";
  const stateInfo = formatTempAllowState(allow);
  const displayTarget = displayText(allow.target || allow.allow_id, flagged);
  const scopeLabel = formatAllowScopeLabel(isDns, allow.subdomains);
  const queryFilters =
    isDns && allow.target
      ? buildDnsTargetQueryFilters({
          edge: allow.edge,
          controllerId,
          sourceAddr: allow.source_addr,
          target: allow.target,
          subdomains: allow.subdomains,
        })
      : null;

  return (
    <TemporaryAllowCard
      target={displayTarget}
      status={stateInfo}
      scope={`${formatTempAllowKind(allow.kind)} · ${scopeLabel}`}
      link={
        queryFilters && (
          <HeaderLink
            label="Open in Queries"
            link={go.link("queries", undefined, "", undefined, undefined, queryFilters)}
          />
        )
      }
      rows={[
        ...(allow.profile ? [{ label: "Profile", value: <ProfileName id={allow.profile} /> }] : []),
        ...(allow.created_at ? [{ label: "Granted", value: timestamp(allow.created_at) }] : []),
        ...(allow.expires_at ? [{ label: "Expires", value: timestamp(allow.expires_at) }] : []),
      ]}
    >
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
                { label: "Scope", value: scopeLabel },
                ...(allow.profile ? [{ label: "Profile", value: <ProfileName id={allow.profile} /> }] : []),
              ]}
            />
          </Action>
        </>
      )}
    </TemporaryAllowCard>
  );
}

function GrantCard({
  grant,
  status,
  clientLabel,
  edgeLabel,
  flagged,
  onRevoke,
  go,
}: Readonly<{
  grant: AllowGrant;
  status: ReturnType<typeof describeGrantState>;
  clientLabel: string;
  edgeLabel: string;
  flagged: ReadonlySet<string>;
  onRevoke: () => Promise<void>;
  go: Go;
}>) {
  const pending = status.kind === "pending";
  const displayTarget = displayText(grant.target, flagged);
  const scopeText = formatAllowScopeLabel(true, grant.subdomains);
  return (
    <TemporaryAllowCard
      target={displayTarget}
      status={status}
      scope={scopeText}
      link={grantLink(grant, go)}
      detail={status.detail}
      rows={[
        ...(grant.profile ? [{ label: "Profile", value: <ProfileName id={grant.profile} /> }] : []),
        { label: "Requested", value: timestamp(grant.requested_at) },
        { label: "Expires", value: timestamp(status.effectiveExpiresAt) },
        ...(grant.reported_at ? [{ label: "Reported", value: timestamp(grant.reported_at) }] : []),
        ...refusedQueryRow(grant, go),
      ]}
    >
      {status.canRevoke && (
        <Action
          label={pending ? "Cancel request" : "Revoke"}
          title={pending ? "Cancel pending temporary allow request?" : "Revoke temporary allow?"}
          submit={pending ? "Cancel request" : "Revoke allow"}
          danger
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
              ...(grant.profile ? [{ label: "Profile", value: <ProfileName id={grant.profile} /> }] : []),
            ]}
          />
        </Action>
      )}
    </TemporaryAllowCard>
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

function AccessReadErrorNote({
  state,
  noun,
}: Readonly<{
  state: AccessReadState;
  noun: string;
}>) {
  if (!state.error) return null;
  return (
    <ReadErrorNote
      title={state.hasData ? `Showing last loaded ${noun}` : `Could not load ${noun}`}
      prefix={state.hasData ? `Could not refresh ${noun}: ` : undefined}
      error={state.error}
      retrying={state.isFetching}
      onRetry={state.onRetry}
    />
  );
}

function ClientAllowsSection({
  row,
  edgeLabel,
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
  const controllerId = row.client.id?.trim() || null;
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
      <AccessReadErrorNote state={allowsState} noun="active temporary allows" />
      <AccessReadErrorNote state={grantsState} noun="temporary allow grants" />
      {(allowsState.truncated || grantsState.truncated) && (
        <Note title="Temporary access results truncated">
          <p>
            Core reached its pagination limit while loading temporary access for this gateway; additional records may
            not appear here.
          </p>
        </Note>
      )}
      {loadingText && <Loading layout="text">{loadingText}</Loading>}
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
          flagged={flagged}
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
          flagged={flagged}
          onRevoke={() => requestRevoke(g.edge, g.id, status.kind === "pending")}
          go={go}
        />
      ))}
    </Section>
  );
}

function appendControllerClientFacts(
  facts: FactRow[],
  currentIps: readonly string[],
  connection: ReturnType<typeof describeClientConnection>,
): void {
  const connText = connection.connectionDetail
    ? `${connection.connectionLabel} · ${connection.connectionDetail}`
    : connection.connectionLabel;
  facts.push({ label: "Connection", value: connText });
  if (connection.uplinkLabel && !connection.uplinkTarget) {
    facts.push({ label: "Uplink", value: connection.uplinkLabel });
  }
  facts.push({
    label: "Current addresses",
    value: currentIps.length > 0 ? currentIps.join(", ") : "None reported",
  });
}

function buildClientFacts(
  row: CombinedClientRow,
  connection: ReturnType<typeof describeClientConnection>,
  range: TimeSpan,
): FactRow[] {
  const client = row.client;
  const facts: FactRow[] = [];
  if (client.hostname) {
    facts.push({ label: "Hostname", value: escapeControl(client.hostname) });
  }
  if (row.mac) facts.push({ label: "MAC", value: <CopyValue label="Copy MAC" value={row.mac} /> });
  appendControllerClientFacts(facts, row.currentIps, connection);
  if (row.observedIps.some((ip) => !row.currentIps.includes(ip))) {
    facts.push({ label: "Addresses in the query log", value: row.observedIps.join(", ") });
  }
  if (client.oui) facts.push({ label: "Vendor", value: escapeControl(client.oui) });
  facts.push({
    label: "Controller presence",
    value: (
      <>
        {connection.presenceLabel}
        {client.last_seen ? <> · {relativeTime(client.last_seen)}</> : null}
      </>
    ),
  });
  if (row.seen) {
    facts.push(
      { label: `Queries (${rangeLabel(range)})`, value: queriesText(row) },
      { label: "Last query", value: row.seen.last_seen ? relativeTime(row.seen.last_seen) : "—" },
    );
  }
  return facts;
}

function EffectiveProtectionSection({
  summary,
  clientEdge,
  profiles,
  profilesLoaded,
  go,
}: Readonly<{
  summary: ClientEffectiveSummary;
  clientEdge: string | undefined;
  profiles: readonly ProfileDef[];
  profilesLoaded: boolean;
  go: Go;
}>) {
  function profileValue(id: string): ReactNode {
    const profile = profiles.find((p) => p.id === id);
    if (!profile && profilesLoaded) return `${escapeControl(id)} (removed)`;
    return (
      <a key={id} {...go.link("profiles", id)}>
        <ProfileLabel profile={profile ?? { id }} />
      </a>
    );
  }
  const encryptedOff = useEncryptedDnsOff();
  const defaultValue = summary.defaultProfileId ? profileValue(summary.defaultProfileId) : summary.defaultLabel;
  let namedValue: ReactNode;
  if (!summary.hasEffective) {
    namedValue = summary.defaultLabel;
  } else if (encryptedOff) {
    namedValue = <State tone="amber">Off</State>;
  } else if (summary.namedProfiles.length > 0) {
    namedValue = <span className="chips">{summary.namedProfiles.map((p) => profileValue(p.id))}</span>;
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
            <HeaderLink label="View logs" link={go.link("diagnostics", "core", clientEdge)} />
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
      {summary.namedOnly && !encryptedOff && (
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
          ...(summary.defaultSource ? [{ label: "Profile selection", value: summary.defaultSource }] : []),
          { label: "Named DoH / DoT profiles", value: namedValue },
        ]}
      />
      {summary.hasEffective && encryptedOff && <EncryptedDnsOffHint go={go} />}
    </Section>
  );
}

type ObservedProfile = {
  key: string;
  /** Null for queries that no profile applied to. */
  profile: string | null;
  queries: number;
  detail?: ReactNode;
};

/** What Core recorded: how each profile came to apply, or only the totals where that isn't known. */
function observedProfiles(
  protection: DeviceProtection | undefined,
  totals: ReadonlyArray<{ key: string; count: number }>,
  edgeNames: ReadonlyMap<string, string>,
): ObservedProfile[] {
  if (!protection?.observed.length) {
    return totals.map(({ key, count }) => ({ key, profile: key, queries: count }));
  }
  return protection.observed.map((obs, idx) => ({
    key: `${idx}:${obs.edge}:${obs.listener}:${obs.profile ?? ""}`,
    profile: obs.profile ?? null,
    queries: obs.queries,
    detail: (
      <>
        {obs.selected ? assignmentReason(obs.selected) : "Reason not recorded"} · {escapeControl(obs.listener)} ·{" "}
        {escapeControl(edgeNames.get(obs.edge) || obs.edge)} · {relativeTime(obs.last_seen)}
      </>
    ),
  }));
}

function ProfilesUsedSection({
  protection,
  totals,
  isPending,
  error,
  profiles,
  profilesLoaded,
  edgeNames,
  range,
  onRetry,
  onResetRange,
  go,
}: Readonly<{
  protection: DeviceProtection | undefined;
  totals: LogTotals | undefined;
  isPending: boolean;
  error: unknown;
  profiles: readonly ProfileDef[];
  profilesLoaded: boolean;
  edgeNames: ReadonlyMap<string, string>;
  range: TimeSpan;
  onRetry: () => void;
  onResetRange: (next: TimeSpan) => void;
  go: Go;
}>) {
  const byId = new Map(profiles.map((p) => [p.id, p]));
  const { items, pager } = useListPage(
    observedProfiles(protection, totals?.most?.profiles ?? [], edgeNames),
    "profiles",
  );
  // Without a protection history, the rows come from the totals, which can start later than asked.
  const counted = protection?.observed.length
    ? protection.range
    : totals && { clipped: Date.parse(totals.from) - range.from > totals.step_s * 1000, from: totals.from };
  // The totals' ranking leaves out queries that no profile answered, so no rows alone don't mean no queries.
  const queries = totals?.total;
  let emptyText = "Not available";
  if (queries === 0) emptyText = "No queries in this time range.";
  else if (queries) emptyText = `No profile answered the ${fmt(queries)} ${queries === 1 ? "query" : "queries"} in this time range.`;
  return (
    <Section title="Profiles used" action={<small>{rangeLabel(range, counted)}</small>}>
      {Boolean(error) && (
        <RangeErrorNote
          error={error}
          title="Could not load why each profile applied"
          onRetry={onRetry}
          onResetRange={onResetRange}
        />
      )}
      {protection && <PartialResultsNote range={protection.range} />}
      {protection && !protection.complete && (
        <Note title="Older profiles left out">
          <p>Core lists the latest 1,000 combinations of profile, reason and gateway.</p>
        </Note>
      )}
      {items.length === 0 && isPending && <Loading>Loading profiles used…</Loading>}
      {items.length === 0 && !isPending && !error && <p>{emptyText}</p>}
      {items.map(({ key, profile, queries, detail }) => {
        const known = profile !== null && (!profilesLoaded || byId.has(profile));
        const name = (
          <span className="related-name">
            {profile === null ? "No profile (refused)" : <ProfileLabel profile={byId.get(profile) ?? { id: profile }} />}
            {profile !== null && !known && " (removed)"}
            {detail && <small>{detail}</small>}
          </span>
        );
        const count = `${fmt(queries)} ${queries === 1 ? "query" : "queries"}`;
        return known ? (
          <LinkRow key={key} go={go} page="profiles" id={profile} label={name} meta={count} icon={<ShieldCheck size={16} />} />
        ) : (
          <div key={key} className="linkrow static">
            <ShieldCheck size={16} aria-hidden />
            {name}
            <small>{profile === null ? <State tone="amber">{count}</State> : count}</small>
          </div>
        );
      })}
      {pager}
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
  const [selectedDecisions, setSelectedDecisions] = useDecisions();
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const keepPrevious = Boolean(range.hours);
  const controllerId = row.client.id?.trim() || null;
  const scope = useMemo<LogsScope | null>(
    () => (controllerId ? { edge: row.edge, device: controllerId } : null),
    [controllerId, row.edge],
  );
  const queriesFilters = useMemo(
    () => (scope ? scopedQueriesFilters(range, selectedDecisions, { edge: row.edge, device: controllerId ?? "" }) : undefined),
    [scope, range, selectedDecisions, row.edge, controllerId],
  );

  const totalsFilter: LogTotalsFilter | null = scope && { ...rangeParams, ...scope, most: true };
  const totalsQuery = useLogTotals(totalsFilter, { keepPrevious });
  const { data: totals, error: totalsError } = useLastRead(totalsQuery, range, scope);
  const recentQueries = useRecentQueries(scope, range, selectedDecisions, queriesFilters);
  const protectionQuery = useDeviceProtection(controllerId ?? undefined, rangeParams, row.edge, {
    enabled: Boolean(controllerId),
    keepPrevious,
  });

  const { data: protection, error: protectionError } = useLastRead(protectionQuery, range, [controllerId, row.edge]);

  let summaryBody = <ChartLoading message="Loading device DNS activity…" />;
  if (!scope) {
    summaryBody = <p>UniFi gave this client no ID, so its queries can&apos;t be looked up.</p>;
  } else if (totalsError) {
    summaryBody = (
      <RangeErrorNote
        error={totalsError}
        title="Could not load device DNS activity"
        inCard
        onRetry={() => void totalsQuery.refetch()}
        onResetRange={onRangeChange}
      />
    );
  } else if (totals) {
    summaryBody = (
      <LiveDecisionSummary
        totals={totals}
        range={range}
        summaryLabel="Device DNS activity"
        selectedDecisions={selectedDecisions}
        onSelectedChange={setSelectedDecisions}
      />
    );
  }

  return (
    <>
      <Section
        title="DNS activity"
        action={
          <span className="row">
            <small>{rangeLabel(range)}</small>
            {scope && (
              <HeaderLink label="View in Queries" link={go.link("queries", undefined, undefined, undefined, undefined, queriesFilters)} />
            )}
          </span>
        }
      >
        {summaryBody}
        {scope && <RecentQueries {...recentQueries} onResetRange={onRangeChange} go={go} />}
      </Section>

      <ProfilesUsedSection
        protection={protection}
        totals={totals}
        isPending={(protectionQuery.isPending && Boolean(controllerId)) || (totalsQuery.isPending && Boolean(scope))}
        error={controllerId ? protectionError : null}
        profiles={profiles}
        profilesLoaded={profilesLoaded}
        edgeNames={edgeNames}
        range={range}
        onRetry={() => void protectionQuery.refetch()}
        onResetRange={onRangeChange}
        go={go}
      />

      {scope && !totalsError && (
        <LiveTopDomainsSection totals={totals} />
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
          (r.mac !== null && r.mac === normalizedKey)),
    );
  }
  const normalizedKey = clientKey.trim().toLowerCase();
  const matches = rows.filter(
    (r) =>
      r.key === clientKey ||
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
  uplinkPending,
  go,
}: Readonly<{
  row: CombinedClientRow;
  edgeLabel: string;
  network: NetworkView | undefined;
  networksLoaded: boolean;
  connection: ReturnType<typeof describeClientConnection>;
  uplinkPending: boolean;
  go: Go;
}>) {
  return (
    <Section title="Related">
      <LinkRow go={go} page="unifi" id={row.edge} label={edgeLabel} meta="Gateway" icon={<Router size={16} />} />
      {row.networkId && (
        network || !networksLoaded ? (
          <LinkRow
            go={go}
            page="networks"
            id={encodeNetworkKey(row.edge, row.networkId)}
            label={escapeControl(network?.name || row.networkId)}
            meta="Network"
            disabled={network?.enabled === false}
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
      {uplinkPending && connection.uplinkLabel && <Loading rows={1}>Loading uplink…</Loading>}
      {!uplinkPending && connection.uplinkTarget && connection.uplinkLabel && (
        <LinkRow
          go={go}
          page={connection.uplinkTarget.page}
          id={connection.uplinkTarget.id}
          label={connection.uplinkLabel}
          meta={connection.connectionKind === "wired" ? "Uplink switch" : "Uplink access point"}
          icon={<Globe size={16} />}
        />
      )}
    </Section>
  );
}

function ClientNotFoundPanel({
  clientKey,
  edge,
  error,
  retrying,
  onRetry,
  unifiDeviceMatch,
  edges,
  go,
  dismiss,
}: Readonly<{
  clientKey: string;
  edge: string | undefined;
  error: unknown;
  retrying: boolean;
  onRetry: () => void;
  unifiDeviceMatch: UnifiDeviceView | undefined;
  edges: readonly EdgeView[] | undefined;
  go: Go;
  dismiss: () => void;
}>) {
  let heading = "Client not found";
  const address = isIpAddress(clientKey) ? clientKey : null;
  let body: ReactNode = (
    <Note
      title="UniFi doesn&apos;t list this client"
      action={
        address && (
          <HeaderLink
            label="View in Queries"
            link={go.link("queries", undefined, undefined, undefined, undefined, { edge, source_addr: address })}
          />
        )
      }
    >
      <p>Client Devices lists the clients of your UniFi consoles. Queries has the requests of every device.</p>
    </Note>
  );
  if (unifiDeviceMatch) {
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
    body = <ReadErrorNote title="Could not load client" error={error} inCard retrying={retrying} onRetry={onRetry} />;
  }
  return (
    <InspectorShell title={heading} dismiss={dismiss}>
      <div className="tab-body">{body}</div>
    </InspectorShell>
  );
}

function ClientStateBadge({ client }: Readonly<{ client: UnifiClientView }>) {
  return <State tone={client.active ? "green" : "gray"}>{client.active ? "Online" : "Offline"}</State>;
}

function buildNetworkInheritanceContext(opts: {
  client: UnifiClientView;
  bindings: readonly BindingView[] | undefined;
  bindingsPending: boolean;
  bindingsError: unknown;
  bindingsFetching: boolean;
  onRetryBindings: () => void;
}): ClientNetworkInheritanceContext | undefined {
  if (!opts.client.network_id) return undefined;
  const netBindings = (opts.bindings ?? []).filter(
    (b) => b.edge === opts.client.edge && b.object === opts.client.network_id && b.state === "active",
  );
  const primary = netBindings.find((b) => !b.additional);
  const additional = netBindings.filter((b) => b.additional).map((b) => b.profile);
  return {
    defaultProfile: primary?.profile ?? null,
    additionalProfiles: additional,
    loading: opts.bindingsPending && opts.bindings === undefined,
    error: opts.bindingsError,
    retrying: opts.bindingsFetching,
    onRetry: opts.onRetryBindings,
  };
}

/** A network without a profile isn't redirected to Picket, so what its devices get there is up to the firewall. */
function UnansweredNote({ network, named }: Readonly<{ network: ReactNode; named: boolean }>) {
  const encryptedOff = useEncryptedDnsOff();
  const namedWorks = named && !encryptedOff;
  return (
    <Note severity="warning" title={namedWorks ? "Picket doesn’t answer this device’s ordinary DNS" : "Picket doesn’t answer this device"}>
      <p>
        {network} has no active profile, so Picket doesn’t filter its DNS. If the firewall blocks other DNS servers there,
        the device has no {namedWorks ? "ordinary DNS" : "DNS at all"}. Choose a profile for the network, or one for this
        device here.
      </p>
      {namedWorks && <p>Encrypted DNS that names one of its profiles still works.</p>}
    </Note>
  );
}

function ClientSettingsTab({
  client,
  rename,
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
  statusLoading,
  statusError,
  statusRetrying,
  onRetryStatus,
  onRefreshInventory,
  inventoryRefreshing,
  edgeOnline,
  networkContext,
  unansweredNote,
  settingsLoading,
}: Readonly<{
  client: UnifiClientView;
  rename: UnifiRename;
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
  statusLoading: boolean;
  statusError: unknown;
  statusRetrying: boolean;
  onRetryStatus: () => void;
  onRefreshInventory: () => void;
  inventoryRefreshing: boolean;
  edgeOnline: boolean | undefined;
  networkContext: ClientNetworkInheritanceContext | undefined;
  unansweredNote: ReactNode;
  settingsLoading: boolean;
}>) {
  return (
    <div data-settings-loading={settingsLoading ? "true" : undefined}>
      <UnifiMemberSettings
        rename={rename}
        member={client}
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
        statusLoading={statusLoading}
        statusError={statusError}
        statusRetrying={statusRetrying}
        onRetryStatus={onRetryStatus}
        onRefreshInventory={onRefreshInventory}
        inventoryRefreshing={inventoryRefreshing}
        edgeOnline={edgeOnline}
        networkContext={networkContext}
        note={unansweredNote}
      />
    </div>
  );
}

function ClientInspectorOverview({
  title,
  row,
  range,
  edgeLabel,
  edgeOnline,
  edgeOffline,
  edgeUnifi,
  connection,
  countsPending,
  uplinkPending,
  effective,
  network,
  networksLoaded,
  profiles,
  profilesLoaded,
  clientsError,
  clientsHasData,
  clientsFetching,
  onRetryClients,
  statusError,
  statusFetching,
  onRetryStatus,
  writesError,
  writesFetching,
  onRetryWrites,
  deviceWrites,
  edgeWrites,
  deviceAllows,
  deviceGrants,
  asOfMs,
  allowsState,
  grantsState,
  go,
}: Readonly<{
  title: string;
  row: CombinedClientRow;
  range: TimeSpan;
  edgeLabel: string;
  edgeOnline: boolean | undefined;
  edgeOffline: boolean;
  edgeUnifi: UnifiEdgeStatus | undefined;
  connection: ReturnType<typeof describeClientConnection>;
  countsPending: boolean;
  uplinkPending: boolean;
  effective: ClientEffectiveSummary;
  network: NetworkView | undefined;
  networksLoaded: boolean;
  profiles: readonly ProfileDef[];
  profilesLoaded: boolean;
  clientsError: unknown;
  clientsHasData: boolean;
  clientsFetching: boolean;
  onRetryClients: () => void;
  statusError: unknown;
  statusFetching: boolean;
  onRetryStatus: () => void;
  writesError: unknown;
  writesFetching: boolean;
  onRetryWrites: () => void;
  deviceWrites: WriteView[];
  edgeWrites: WriteView[];
  deviceAllows: TempAllowView[];
  deviceGrants: AllowGrant[];
  asOfMs: number;
  allowsState: AccessReadState;
  grantsState: AccessReadState;
  go: Go;
}>) {
  const client = row.client;
  const facts = buildClientFacts(row, uplinkPending ? { ...connection, uplinkLabel: null } : connection, range);
  if (!row.seen && countsPending) facts.push(...loadingFacts([`Queries (${rangeLabel(range)})`, "Last query"]));
  const statusNotices = buildClientInspectorNotices(edgeUnifi, edgeOnline, profiles);
  const aliasedSubtitle =
    client.name && client.hostname && client.name !== client.hostname ? escapeControl(client.hostname) : null;

  return (
    <>
      <Identity
        icon={<MonitorSmartphone size={22} />}
        title={title}
      >
        <ClientStateBadge client={client} />
        {aliasedSubtitle && <> · {aliasedSubtitle}</>}
      </Identity>

      {Boolean(clientsError) && (
        <ReadErrorNote
          title={clientsHasData ? "Showing last loaded client details" : "Could not load UniFi client inventory"}
          prefix={clientsHasData ? "Could not refresh UniFi clients: " : undefined}
          error={clientsError}
          retrying={clientsFetching}
          onRetry={onRetryClients}
        />
      )}

      {Boolean(statusError) && (
        <ReadErrorNote
          title="Could not verify controller status"
          error={statusError}
          retrying={statusFetching}
          onRetry={onRetryStatus}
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

      <EffectiveProtectionSection
        summary={effective}
        clientEdge={client.edge}
        profiles={profiles}
        profilesLoaded={profilesLoaded}
        go={go}
      />

      {Boolean(writesError) && (
        <ReadErrorNote
          title="Could not load recent UniFi writes"
          error={writesError}
          retrying={writesFetching}
          onRetry={onRetryWrites}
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
        allows={deviceAllows}
        grants={deviceGrants}
        asOfMs={asOfMs}
        edgeOffline={edgeOffline}
        allowsState={allowsState}
        grantsState={grantsState}
        go={go}
      />
      <ClientRelatedSection
        row={row}
        edgeLabel={edgeLabel}
        network={network}
        networksLoaded={networksLoaded}
        connection={connection}
        uplinkPending={uplinkPending}
        go={go}
      />
    </>
  );
}

export function LiveClientInspector({
  clientKey,
  tab,
  setTab,
  range,
  onRangeChange,
  go,
  dismiss,
}: Readonly<{
  clientKey: string;
  tab: string;
  setTab: SelectTab;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
  dismiss: () => void;
}>) {
  const parsed = useMemo(() => decodeClientKey(clientKey), [clientKey]);
  const clientsQuery = useUnifiClients(parsed?.edge);
  const unifiDevicesQuery = useUnifiDevices(parsed?.edge);
  const counts = useDeviceCounts(range);
  const row = useMemo(
    () => findCombinedClient(combineClients(clientsQuery.data ?? [], counts.seen), clientKey, parsed),
    [clientsQuery.data, counts.seen, clientKey, parsed],
  );

  const resolvedEdge = parsed?.edge ?? row?.edge;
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

  const rename = useUnifiRename({
    kind: "client",
    target: row?.client,
    shownName: row?.name,
    writes: edgeWrites,
    writesLoading: writesQuery.isPending,
    writesError: writesQuery.error,
    edgeUnifi,
    statusLoading: statusQuery.isPending,
    statusError: statusQuery.error,
    edgeOnline,
  });

  if (!row && (clientsQuery.isPending || unifiDevicesQuery.isPending)) {
    return (
      <InspectorShell title="Client details" dismiss={dismiss}>
        <Panels
          tab={tab}
          setTab={setTab}
          items={loadingPanels(["Overview", "Activity", "Settings"], tab, "Loading client…")}
        />
      </InspectorShell>
    );
  }
  if (!row) {
    return (
      <ClientNotFoundPanel
        clientKey={parsed?.key ?? clientKey}
        edge={parsed?.edge}
        error={clientsQuery.error}
        retrying={clientsQuery.isFetching}
        onRetry={() => void clientsQuery.refetch()}
        unifiDeviceMatch={findKnownUnifiDeviceForClientKey(clientKey, parsed, unifiDevicesQuery.data)}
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
  const network = row.networkId
    ? (networksQuery.data ?? []).find((n) => n.edge === row.edge && n.id === row.networkId)
    : undefined;
  const networkContext = buildNetworkInheritanceContext({
    client,
    bindings: bindingsQuery.data,
    bindingsPending: bindingsQuery.isPending,
    bindingsError: bindingsQuery.error,
    bindingsFetching: bindingsQuery.isFetching,
    onRetryBindings: () => void bindingsQuery.refetch(),
  });

  const clientSettingsLoading =
    edgesQuery.isPending || statusQuery.isPending || writesQuery.isPending || profilesQuery.isPending;

  return (
    <InspectorShell title={title} rename={rename.title} dismiss={dismiss}>
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          {
            label: "Overview",
            content: (
              <ClientInspectorOverview
                title={title}
                row={row}
                range={range}
                edgeLabel={edgeLabel}
                edgeOnline={edgeOnline}
                edgeOffline={edgeOffline}
                edgeUnifi={edgeUnifi}
                connection={connection}
                countsPending={counts.pending}
                uplinkPending={unifiDevicesQuery.isPending}
                effective={effective}
                network={network}
                networksLoaded={networksQuery.data !== undefined}
                profiles={profiles}
                profilesLoaded={profilesQuery.data !== undefined}
                clientsError={clientsQuery.error}
                clientsHasData={clientsQuery.data !== undefined}
                clientsFetching={clientsQuery.isFetching}
                onRetryClients={() => void clientsQuery.refetch()}
                statusError={statusQuery.error}
                statusFetching={statusQuery.isFetching}
                onRetryStatus={() => void statusQuery.refetch()}
                writesError={writesQuery.error}
                writesFetching={writesQuery.isFetching}
                onRetryWrites={() => void writesQuery.refetch()}
                deviceWrites={deviceWrites}
                edgeWrites={edgeWrites}
                deviceAllows={deviceAllows}
                deviceGrants={deviceGrants}
                asOfMs={allowAsOfMs}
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
            ),
          },
          {
            label: "Activity",
            content: (
              <ClientActivityTab
                key={clientKey}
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
                rename={rename}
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
                statusLoading={statusQuery.isPending}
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
                unansweredNote={
                  effective.ordinaryRefusal === "network_unassigned" && (
                    <UnansweredNote
                      network={
                        row.networkId ? (
                          <a className="text-link" {...go.link("networks", encodeNetworkKey(row.edge, row.networkId))}>
                            {escapeControl(network?.name || row.networkId)}
                          </a>
                        ) : (
                          "Its network"
                        )
                      }
                      named={effective.namedOnly}
                    />
                  )
                }
                settingsLoading={clientSettingsLoading}
              />
            ),
          },
        ]}
      />
    </InspectorShell>
  );
}
