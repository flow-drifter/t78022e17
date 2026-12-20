import { useMemo, useState, type ReactNode } from "react";
import { ArrowUpRight, MonitorSmartphone, Network, Router, ShieldCheck, X } from "lucide-react";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import {
  useLogsPage,
  useLogTotals,
  useSeenDevices,
  useSeenDevicesPages,
  type LogsPageFilter,
  type LogTotalsFilter,
} from "@/api/queries/telemetry";
import {
  useAllowGrants,
  useControllerStatus,
  useRevokeTempAllow,
  useTempAllows,
  useUnifiClients,
  useUnifiNetworks,
  useUnifiWrites,
} from "@/api/queries/unifi";
import type {
  AllowGrant,
  ProfileDef,
  SeenDevice,
  TempAllowView,
  UnifiClientView,
} from "@/api/types";
import { metricsRangeParams } from "@/features/status/metrics";
import { assignmentReason } from "@/features/unifi/reasons";
import { filterEdgeDeviceWrites } from "@/features/unifi/writes";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { escapeControl } from "@/lib/text";
import { DeviceArt } from "../../console/art";
import {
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
import { fmt, lowerLabel, pages, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { rangeLabel, type TimeSpan } from "../../console/time-span";
import {
  LiveDecisionSummary,
  LiveRecentQueriesSection,
  LiveTopDomainsSection,
  scopedQueriesFilters,
} from "./edge-telemetry";
import { encodeNetworkKey } from "./networks";
import { LivePermanentRule } from "./permanent-rule";
import { useLiveSession } from "./provider";
import { shouldSelectLiveRow } from "./helpers";
import { ReadErrorNote } from "./read-note";
import { describeGrantState, useGrantExpiryNow } from "./temporary-allow";
import { ClippedRangeNote, RangeErrorNote } from "./time-range";
import {
  decodeClientKey,
  encodeClientKey,
  unifiClientKey,
  unifiClientRowId,
} from "./unifi-identity";
import {
  UnifiProfileAssignmentSection,
  UnifiRenameSection,
  UnifiWriteHistorySection,
} from "./unifi-writes";
import { mapWriteError } from "./write-feedback";

const NONE_PROFILE = "none";

export interface CombinedClientRow {
  rowId: string;
  edge: string;
  key: string;
  name: string;
  mac: string | null;
  ips: string[];
  networkId: string | null;
  client?: UnifiClientView;
  seen?: SeenDevice;
}

export function mergeSeenDevices(...groups: ReadonlyArray<readonly SeenDevice[]>): SeenDevice[] {
  const seenKeys = new Set<string>();
  const out: SeenDevice[] = [];
  for (const group of groups) {
    for (const d of group) {
      const id = `${d.edge || "unknown"}|${d.key}`;
      if (seenKeys.has(id)) continue;
      seenKeys.add(id);
      out.push(d);
    }
  }
  return out;
}

export function combineClients(clients: readonly UnifiClientView[], seen: readonly SeenDevice[]): CombinedClientRow[] {
  const byEdgeMac = new Map<string, CombinedClientRow>();
  const byEdgeId = new Map<string, CombinedClientRow>();
  const rows: CombinedClientRow[] = [];

  for (const c of clients) {
    const mac = (c.mac ?? "").trim().toLowerCase();
    const ips = c.ips ?? [];
    const clientKey = unifiClientKey(c);
    const row: CombinedClientRow = {
      rowId: unifiClientRowId(c),
      edge: c.edge,
      key: clientKey,
      name: c.name || c.hostname || ips[0] || mac || clientKey,
      mac: mac || null,
      ips,
      networkId: c.network_id ?? null,
      client: c,
    };
    if (mac) byEdgeMac.set(`${c.edge}|${mac}`, row);
    const cid = c.id?.trim();
    if (cid) byEdgeId.set(`${c.edge}|${cid}`, row);
    rows.push(row);
  }

  for (const d of mergeSeenDevices(seen)) {
    const edge = d.edge || "unknown";
    const mac = d.mac?.trim().toLowerCase() || null;
    const seenId = d.id?.trim();
    const existing =
      (mac ? byEdgeMac.get(`${edge}|${mac}`) : undefined) ??
      (seenId ? byEdgeId.get(`${edge}|${seenId}`) : undefined);
    if (existing) {
      existing.seen = d;
      continue;
    }
    rows.push({
      rowId: encodeClientKey(edge, d.key),
      edge,
      key: d.key,
      name: d.dhcp_name || d.ptr || d.key,
      mac,
      ips: d.addresses,
      networkId: null,
      seen: d,
    });
  }
  return rows;
}

function effectiveForEdge(client: UnifiClientView | undefined) {
  if (!client) return undefined;
  return client.effective.find((e) => e.edge === client.edge) ?? client.effective[0];
}

function effectiveSummary(client: UnifiClientView | undefined, profiles: ProfileDef[]): string {
  const eff = effectiveForEdge(client);
  if (!eff) return "No effective assignment";
  if (eff.ordinary.profile) {
    const p = profiles.find((x) => x.id === eff.ordinary.profile);
    const label = escapeControl(p?.name || eff.ordinary.profile);
    const extra = eff.named.profiles.filter((x) => x !== eff.ordinary.profile).length;
    return extra > 0 ? `${label} (+${extra} named)` : label;
  }
  if (eff.ordinary.refusal) {
    return assignmentReason(eff.ordinary.refusal);
  }
  return "Unassigned";
}

function matchesDeviceAllows(row: CombinedClientRow, allow: TempAllowView): boolean {
  if (allow.edge !== row.edge) return false;
  if (allow.device || allow.device_id) {
    if (row.mac && allow.device?.toLowerCase() === row.mac) return true;
    return Boolean(row.client && allow.device_id && allow.device_id === row.client.id);
  }
  return Boolean(allow.source_addr && row.ips.includes(allow.source_addr));
}

function matchesDeviceGrant(row: CombinedClientRow, grant: AllowGrant): boolean {
  if (grant.edge !== row.edge) return false;
  if (grant.device || grant.device_id) {
    if (row.mac && grant.device?.toLowerCase() === row.mac) return true;
    return Boolean(row.client && grant.device_id && grant.device_id === row.client.id);
  }
  return row.ips.includes(grant.source_addr);
}

function formatClientRowAllows(
  isPending: boolean,
  hasError: boolean,
  hasData: boolean,
  activeAllows: number,
): ReactNode {
  if (isPending && !hasData) return "…";
  if (hasError && !hasData) return "Unknown";
  if (hasError && hasData) {
    return activeAllows > 0 ? (
      <State tone="amber">{fmt(activeAllows)} active (stale)</State>
    ) : (
      "None (stale)"
    );
  }
  return activeAllows > 0 ? <State tone="amber">{fmt(activeAllows)} active</State> : "—";
}

function ClientsTableRow({
  row,
  selected,
  edgeName,
  netName,
  profiles,
  allowsCell,
  rowLink,
  selectRow,
}: Readonly<{
  row: CombinedClientRow;
  selected: boolean;
  edgeName: string;
  netName: string;
  profiles: ProfileDef[];
  allowsCell: ReactNode;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
}>) {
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
      <td>{escapeControl(edgeName)}</td>
      <td>{escapeControl(netName)}</td>
      <td>{effectiveSummary(row.client, profiles)}</td>
      <td>{row.seen ? `${fmt(row.seen.queries)} (${fmt(row.seen.blocked)} blocked)` : "—"}</td>
      <td>{allowsCell}</td>
    </tr>
  );
}

function formatClientsFooter(
  shown: number,
  total: number,
  activeCount: number,
  activeComplete: boolean,
  range: TimeSpan,
): string {
  const countPart = shown === total ? fmt(shown) : `${fmt(shown)} of ${fmt(total)}`;
  const noun = total === 1 ? "client" : "clients";
  const activePart = `${fmt(activeCount)}${activeComplete ? "" : "+"}`;
  return `Showing ${countPart} ${noun} (${activePart} active in ${rangeLabel(range)})`;
}

export function clientSearchFields(
  row: CombinedClientRow,
  edgeNames: ReadonlyMap<string, string>,
  netNames: ReadonlyMap<string, string>,
): string[] {
  const netLabel = row.networkId ? netNames.get(encodeNetworkKey(row.edge, row.networkId)) : "";
  return [
    row.name,
    row.client?.hostname,
    row.client?.id,
    row.client?.oui,
    row.mac,
    row.key,
    row.edge !== "unknown" ? row.edge : "",
    edgeNames.get(row.edge),
    netLabel,
    ...row.ips,
    row.seen?.id,
    row.seen?.key,
    row.seen?.dhcp_name,
    row.seen?.ptr,
    ...(row.seen?.addresses ?? []),
    ...(row.seen?.macs ?? []),
  ].filter((v): v is string => typeof v === "string" && v.length > 0);
}

function matchesClientSearch(
  row: CombinedClientRow,
  needle: string,
  edgeNames: ReadonlyMap<string, string>,
  netNames: ReadonlyMap<string, string>,
): boolean {
  if (!needle) return true;
  return clientSearchFields(row, edgeNames, netNames).some((v) => v.toLowerCase().includes(needle));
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
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const trimmed = search.trim();
  const needle = trimmed.toLowerCase();
  const clientsQuery = useUnifiClients();
  const seenQuery = useSeenDevicesPages(rangeParams, { limit: 1000, keepPrevious: Boolean(range.hours) });
  const searchOffPage = Boolean(trimmed) && seenQuery.hasNextPage;
  const seenSearchQuery = useSeenDevicesPages(
    { ...rangeParams, q: trimmed },
    { limit: 1000, enabled: searchOffPage, keepPrevious: Boolean(range.hours) },
  );
  const edgesQuery = useEdges();
  const networksQuery = useUnifiNetworks();
  const profilesQuery = useEntities("profiles");
  const allowsQuery = useTempAllows({ state: "active" });

  const profiles = profilesQuery.data ?? [];
  const allows = allowsQuery.data ?? [];
  const seenItems = useMemo(() => {
    const base = (seenQuery.data?.pages ?? []).flatMap((p) => p.items);
    if (!searchOffPage) return base;
    const searched = (seenSearchQuery.data?.pages ?? []).flatMap((p) => p.items);
    return mergeSeenDevices(base, searched);
  }, [seenQuery.data, seenSearchQuery.data, searchOffPage]);
  const firstPage = seenQuery.data?.pages[0];
  const edgeNames = useMemo(
    () => new Map((edgesQuery.data ?? []).map((e) => [e.id ?? "", e.name || e.id || ""])),
    [edgesQuery.data],
  );
  const netNames = useMemo(
    () =>
      new Map(
        (networksQuery.data ?? []).map((n) => [encodeNetworkKey(n.edge, n.id ?? ""), n.name || n.id || ""]),
      ),
    [networksQuery.data],
  );
  const rows = useMemo(
    () => combineClients(clientsQuery.data ?? [], seenItems),
    [clientsQuery.data, seenItems],
  );

  const visible = useMemo(
    () => rows.filter((r) => matchesClientSearch(r, needle, edgeNames, netNames)),
    [rows, edgeNames, netNames, needle],
  );

  const loadError = seenQuery.error ?? (searchOffPage ? seenSearchQuery.error : null) ?? clientsQuery.error;
  const loading = clientsQuery.isPending && seenQuery.isPending;
  const searchingOffPage = searchOffPage && seenSearchQuery.isPending;
  const activeCount = firstPage?.total ?? rows.filter((r) => (r.seen?.queries ?? 0) > 0).length;
  const activeComplete = firstPage?.complete ?? true;
  const emptyText = rows.length === 0 ? "No client devices seen yet." : "No matching client devices.";

  return (
    <>
      <div className="log-tools">
        <ListSearch
          label={"Search " + lowerLabel(pages.clients)}
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
      </div>

      {Boolean(loadError) && (
        <div className="log-gap" role="alert">
          <RangeErrorNote
            error={loadError}
            title="Could not load client devices"
            onRetry={() => {
              void clientsQuery.refetch();
              void seenQuery.refetch();
              if (searchOffPage) void seenSearchQuery.refetch();
            }}
            onResetRange={onRangeChange}
          />
        </div>
      )}
      {Boolean(allowsQuery.error) && (
        <div className="log-gap" role="alert">
          <ReadErrorNote
            title={
              allowsQuery.data !== undefined
                ? "Could not refresh temporary allows"
                : "Could not load temporary allows"
            }
            prefix={allowsQuery.data !== undefined ? "Showing last loaded temporary allows. " : undefined}
            error={allowsQuery.error}
            retrying={allowsQuery.isFetching}
            onRetry={() => void allowsQuery.refetch()}
          />
        </div>
      )}
      <ClippedRangeNote range={firstPage?.range} hideIncomplete />
      {firstPage && !firstPage.complete && (
        <div className="log-gap">
          <Note title="Observed device list truncated">
            <p>Core reached its device scan limit for this time range; active counts represent a lower bound.</p>
          </Note>
        </div>
      )}

      <div className="grid-scroll">
        <table aria-label="Client Devices" className="grid clients">
          <thead>
            <tr>
              <th>Client</th>
              <th>Gateway</th>
              <th>Network</th>
              <th>Effective protection</th>
              <th>Queries</th>
              <th>Temporary allows</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((r) => {
              const activeAllows = allows.filter((a) => matchesDeviceAllows(r, a)).length;
              const netName = r.networkId
                ? netNames.get(encodeNetworkKey(r.edge, r.networkId)) || r.networkId
                : "—";
              return (
                <ClientsTableRow
                  key={r.rowId}
                  row={r}
                  selected={selectedId === r.rowId}
                  edgeName={edgeNames.get(r.edge) || r.edge}
                  netName={netName}
                  profiles={profiles}
                  allowsCell={formatClientRowAllows(
                    allowsQuery.isPending,
                    Boolean(allowsQuery.error),
                    allowsQuery.data !== undefined,
                    activeAllows,
                  )}
                  rowLink={rowLink}
                  selectRow={selectRow}
                />
              );
            })}
          </tbody>
        </table>
        {loading && <p className="log-empty">Loading client devices…</p>}
        {!loading && searchingOffPage && visible.length === 0 && <p className="log-empty">Searching client devices…</p>}
        {!loading && !searchingOffPage && !loadError && visible.length === 0 && <p className="log-empty">{emptyText}</p>}
      </div>
      <footer className="live-pager">
        <output>{formatClientsFooter(visible.length, rows.length, activeCount, activeComplete, range)}</output>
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

function ActiveTempAllowActions({
  allow,
  revokePending,
  onRevoke,
}: Readonly<{
  allow: TempAllowView;
  revokePending: boolean;
  onRevoke: () => void;
}>) {
  if (allow.revoke_pending || allow.state !== "active") return null;
  return (
    <div className="live-banner-actions">
      {allow.target && allow.profile && (
        <LivePermanentRule
          action="allow"
          name={allow.target}
          log={{ profile: allow.profile }}
          expiresAt={allow.expires_at}
        />
      )}
      <button type="button" className="action secondary" disabled={revokePending} onClick={onRevoke}>
        Revoke
      </button>
    </div>
  );
}

interface AccessReadState {
  isPending: boolean;
  isFetching: boolean;
  hasData: boolean;
  error: unknown;
  onRetry: () => void;
}

function ClientAllowsSection({
  allows,
  grants,
  asOfMs,
  edgeOffline,
  allowsState,
  grantsState,
  go,
}: Readonly<{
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
  const [revokeError, setRevokeError] = useState("");
  const activeAllowIds = useMemo(() => new Set(allows.map((a) => a.allow_id)), [allows]);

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

  function requestRevoke(edge: string, allowId: string, pendingGrant = false) {
    setRevokeError("");
    void revokeMutation
      .mutateAsync({ edge, allowId })
      .then(() => notify(pendingGrant ? "Pending temporary allow revoked" : "Temporary allow revoke requested"))
      .catch((e: unknown) => setRevokeError(mapWriteError(e).message));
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
      {revokeError && (
        <Note severity="warning" title="Revoke failed">
          <p>{revokeError}</p>
        </Note>
      )}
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
      {loadingText && <p>{loadingText}</p>}
      {!hasItems && allLoaded && !anyError && <p>No active temporary allows or recent grants.</p>}
      {!hasItems && allLoaded && anyStale && (
        <p>No active temporary allows or recent grants were listed in the last loaded results.</p>
      )}

      {allows.map((a) => (
        <div key={a.allow_id} className="live-card">
          <FactList
            rows={[
              { label: "Target", value: <code>{displayText(a.target || a.allow_id, flagged)}</code> },
              { label: "Kind", value: escapeControl(a.kind || "dns") },
              ...(a.profile ? [{ label: "Profile", value: escapeControl(a.profile) }] : []),
              {
                label: "Status",
                value: a.revoke_pending ? (
                  <State tone="amber">Revoke pending</State>
                ) : (
                  <State tone="green">{escapeControl(a.state)}</State>
                ),
              },
              ...(a.expires_at ? [{ label: "Expires", value: timestamp(a.expires_at) }] : []),
            ]}
          />
          <ActiveTempAllowActions
            allow={a}
            revokePending={revokeMutation.isPending}
            onRevoke={() => requestRevoke(a.edge, a.allow_id)}
          />
        </div>
      ))}

      {visibleGrants.map(({ grant: g, status }) => {
        const refused = status.kind === "refused";
        let title = "Temporary allow pending";
        if (refused) title = "Temporary allow refused";
        else if (status.kind === "revoke_pending") title = "Temporary allow revoke pending";
        else if (status.kind === "acknowledged") title = "Temporary allow acknowledged";
        return (
          <Note
            key={g.id}
            severity={refused ? "warning" : undefined}
            title={title}
            action={
              g.alert_id != null ? (
                <a className="text-link" {...go.link("alerts", String(g.alert_id))}>
                  Open alert <ArrowUpRight size={14} />
                </a>
              ) : (
                <a className="text-link" {...go.link("queries", g.record)}>
                  View query <ArrowUpRight size={14} />
                </a>
              )
            }
          >
            <p>
              <code>{displayText(g.target, flagged)}</code>
              {g.subdomains ? " (and subdomains)" : ""} · {status.detail}
            </p>
            {status.canRevoke && (
              <div className="live-banner-actions">
                <button
                  type="button"
                  className="action secondary"
                  disabled={revokeMutation.isPending}
                  onClick={() => requestRevoke(g.edge, g.id, status.kind === "pending")}
                >
                  Revoke
                </button>
              </div>
            )}
          </Note>
        );
      })}
    </Section>
  );
}

function buildClientFacts(row: CombinedClientRow): FactRow[] {
  const client = row.client;
  const facts: FactRow[] = [];
  if (row.mac) facts.push({ label: "MAC", value: <code>{escapeControl(row.mac)}</code> });
  facts.push({ label: "Addresses", value: row.ips.length > 0 ? row.ips.join(", ") : "—" });
  if (client?.oui) facts.push({ label: "Vendor", value: escapeControl(client.oui) });
  if (row.seen) {
    facts.push(
      { label: "Recorded queries", value: fmt(row.seen.queries) },
      { label: "Blocked queries", value: fmt(row.seen.blocked) },
    );
  }
  facts.push({ label: "Last seen", value: relativeTime(client?.last_seen ?? row.seen?.last_seen) });
  return facts;
}

function namedProfilesLabel(client: UnifiClientView | undefined): string {
  const list = effectiveForEdge(client)?.named.profiles ?? [];
  return list.length > 0 ? list.map(escapeControl).join(", ") : "None";
}

function resolveClientLogFilter(
  row: CombinedClientRow,
): { device: string; edge?: string } | { source_addr: string; edge?: string } | null {
  const edge = row.edge !== "unknown" ? row.edge : undefined;
  const controllerId = row.client?.id?.trim() || row.seen?.id?.trim() || null;
  if (controllerId) return edge ? { device: controllerId, edge } : { device: controllerId };
  const addr = row.ips.find((ip) => ip.trim().length > 0)?.trim() ?? null;
  if (addr) return edge ? { source_addr: addr, edge } : { source_addr: addr };
  return null;
}

function ClientDnsActivitySection({
  row,
  range,
  onRangeChange,
  go,
}: Readonly<{
  row: CombinedClientRow;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
}>) {
  const [selectedDecisions, setSelectedDecisions] = useState<string[]>([]);
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const keepPrevious = Boolean(range.hours);
  const logFilter = useMemo(() => resolveClientLogFilter(row), [row]);
  const queriesFilters = useMemo(
    () => (logFilter ? scopedQueriesFilters(range, selectedDecisions, logFilter) : undefined),
    [logFilter, range, selectedDecisions],
  );
  const totalsFilter: LogTotalsFilter | null = logFilter ? { ...rangeParams, ...logFilter, most: true } : null;
  const logsFilter: LogsPageFilter | null = logFilter ? { ...rangeParams, ...logFilter } : null;
  const totalsQuery = useLogTotals(totalsFilter, { keepPrevious });
  const logsQuery = useLogsPage(logsFilter, { limit: 25 });
  const records = useMemo(
    () => (logsQuery.data?.pages ?? []).flatMap((p) => p.items),
    [logsQuery.data],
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
  client,
  go,
}: Readonly<{
  row: CombinedClientRow;
  client: UnifiClientView | undefined;
  go: Go;
}>) {
  const effectiveProfile = effectiveForEdge(client)?.ordinary.profile;
  return (
    <Section title="Related">
      {row.edge !== "unknown" && (
        <LinkRow
          go={go}
          page="unifi"
          id={row.edge}
          label={escapeControl(row.edge)}
          meta="Gateway"
          icon={<Router size={16} />}
        />
      )}
      {row.networkId && row.edge !== "unknown" && (
        <LinkRow
          go={go}
          page="networks"
          id={encodeNetworkKey(row.edge, row.networkId)}
          label={escapeControl(row.networkId)}
          meta="Network"
          icon={<Network size={16} />}
        />
      )}
      {effectiveProfile && effectiveProfile !== NONE_PROFILE && (
        <LinkRow
          go={go}
          page="profiles"
          id={effectiveProfile}
          label={escapeControl(effectiveProfile)}
          meta="Effective profile"
          icon={<ShieldCheck size={16} />}
        />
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
  dismiss,
}: Readonly<{
  loading: boolean;
  error: unknown;
  retrying: boolean;
  onRetry: () => void;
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
  } else if (error) {
    heading = "Client unavailable";
    body = <ReadErrorNote title="Could not load client" error={error} retrying={retrying} onRetry={onRetry} />;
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
  return <State tone={client.active ? "green" : "gray"}>{client.active ? "Active" : "Inactive"}</State>;
}

function useResolvedClient(
  clientKey: string,
  parsed: { edge: string; key: string } | null,
  edgeScope: string | undefined,
  rangeParams: ReturnType<typeof metricsRangeParams>,
  keepPrevious: boolean,
) {
  const lookupKey = parsed?.key ?? clientKey;
  const clientsQuery = useUnifiClients(edgeScope);
  const seenQuery = useSeenDevicesPages(rangeParams, { limit: 1000, keepPrevious });
  const baseSeenItems = useMemo(
    () => (seenQuery.data?.pages ?? []).flatMap((p) => p.items),
    [seenQuery.data],
  );
  const baseRows = useMemo(
    () => combineClients(clientsQuery.data ?? [], baseSeenItems),
    [clientsQuery.data, baseSeenItems],
  );
  const baseRow = findCombinedClient(baseRows, clientKey, parsed);
  const readyForLookup = !clientsQuery.isPending && !seenQuery.isPending && !seenQuery.error && Boolean(lookupKey);

  const needRangeLookup = !baseRow && readyForLookup && seenQuery.hasNextPage;
  const edgeParam = edgeScope ? { edge: edgeScope } : {};
  const seenRangeLookup = useSeenDevices(
    { ...rangeParams, q: lookupKey, ...edgeParam, limit: 1000 },
    { enabled: needRangeLookup },
  );
  const rangeItems = needRangeLookup ? seenRangeLookup.data?.items : undefined;
  const rangeRows = useMemo(
    () =>
      rangeItems
        ? combineClients(clientsQuery.data ?? [], mergeSeenDevices(baseSeenItems, rangeItems))
        : baseRows,
    [rangeItems, clientsQuery.data, baseSeenItems, baseRows],
  );
  const rangeRow = findCombinedClient(rangeRows, clientKey, parsed);

  const rangeSettled = !needRangeLookup || !seenRangeLookup.isPending;
  const needRetentionLookup = !rangeRow && readyForLookup && rangeSettled;
  const seenRetentionLookup = useSeenDevices(
    { q: lookupKey, ...edgeParam, limit: 1000 },
    { enabled: needRetentionLookup },
  );
  const retentionItems = needRetentionLookup ? seenRetentionLookup.data?.items : undefined;
  const rows = useMemo(
    () =>
      retentionItems
        ? combineClients(clientsQuery.data ?? [], mergeSeenDevices(baseSeenItems, rangeItems ?? [], retentionItems))
        : rangeRows,
    [retentionItems, clientsQuery.data, baseSeenItems, rangeItems, rangeRows],
  );

  const queries = [
    clientsQuery,
    seenQuery,
    ...(needRangeLookup ? [seenRangeLookup] : []),
    ...(needRetentionLookup ? [seenRetentionLookup] : []),
  ];

  return {
    row: findCombinedClient(rows, clientKey, parsed),
    firstPage: seenQuery.data?.pages[0],
    clientsQuery,
    loading: queries.some((q) => q.isPending),
    loadError: queries.find((q) => Boolean(q.error))?.error ?? null,
    retrying: queries.some((q) => q.isFetching),
    retry: () => {
      for (const q of queries) void q.refetch();
    },
  };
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
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const keepPrevious = Boolean(range.hours);
  const parsed = decodeClientKey(clientKey);
  const edgeScope = resolveKnownEdge(parsed?.edge);
  const { row, firstPage, clientsQuery, loading, loadError, retrying, retry } = useResolvedClient(
    clientKey,
    parsed,
    edgeScope,
    rangeParams,
    keepPrevious,
  );
  const edgesQuery = useEdges();
  const statusQuery = useControllerStatus();
  const profilesQuery = useEntities("profiles");
  const allowsQuery = useTempAllows({ state: "active", edge: edgeScope });
  const grantsQuery = useAllowGrants({ edge: edgeScope });

  const resolvedEdge = edgeScope ?? resolveKnownEdge(row?.edge);
  const writesQuery = useUnifiWrites(resolvedEdge, { enabled: Boolean(resolvedEdge) });
  const profiles = profilesQuery.data ?? [];
  const edgeUnifi = resolvedEdge ? statusQuery.data?.edges.find((e) => e.edge === resolvedEdge) : undefined;
  const edgeOnline = resolvedEdge
    ? edgesQuery.data?.find((e) => e.id === resolvedEdge)?.status?.online
    : undefined;
  const edgeOffline = edgeOnline === false;

  const deviceAllows = useMemo(
    () => (row ? (allowsQuery.data ?? []).filter((a) => matchesDeviceAllows(row, a)) : []),
    [allowsQuery.data, row],
  );
  const deviceGrants = useMemo(
    () => (row ? (grantsQuery.data ?? []).filter((g) => matchesDeviceGrant(row, g)) : []),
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
        dismiss={dismiss}
      />
    );
  }

  const title = escapeControl(row.name);
  const client = row.client;
  const facts = buildClientFacts(row);

  const overview = (
    <>
      <Identity icon={<MonitorSmartphone size={22} />} title={title}>
        <ClientStateBadge client={client} />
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

      {edgeUnifi && !edgeUnifi.ready && (
        <Note severity="warning" title="Stale or unavailable UniFi inventory">
          <p>Gateway controller state is {escapeControl(edgeUnifi.state)}.</p>
        </Note>
      )}

      <Section title="Device details">
        <FactList rows={facts} />
      </Section>

      <Section title="Effective protection">
        {client && !effectiveForEdge(client) && (
          <Note
            severity="warning"
            title="No assignment"
            action={
              <a className="text-link" {...go.link("diagnostics", "core", client.edge)}>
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
        <FactList
          rows={[
            { label: "Default profile", value: effectiveSummary(client, profiles) },
            { label: "Named DoH / DoT profiles", value: namedProfilesLabel(client) },
          ]}
        />
      </Section>

      <UnifiWriteHistorySection
        title="Pending and recent changes"
        writes={deviceWrites}
        allWrites={edgeWrites}
        edgeUnifi={edgeUnifi}
        edgeOnline={edgeOnline}
        profiles={profiles}
      />
      <ClientAllowsSection
        allows={deviceAllows}
        grants={deviceGrants}
        asOfMs={allowAsOfMs}
        edgeOffline={edgeOffline}
        allowsState={{
          isPending: allowsQuery.isPending,
          isFetching: allowsQuery.isFetching,
          hasData: allowsQuery.data !== undefined,
          error: allowsQuery.error,
          onRetry: () => void allowsQuery.refetch(),
        }}
        grantsState={{
          isPending: grantsQuery.isPending,
          isFetching: grantsQuery.isFetching,
          hasData: grantsQuery.data !== undefined,
          error: grantsQuery.error,
          onRetry: () => void grantsQuery.refetch(),
        }}
        go={go}
      />
      <ClientDnsActivitySection key={clientKey} row={row} range={range} onRangeChange={onRangeChange} go={go} />
      <ClientRelatedSection row={row} client={client} go={go} />
    </>
  );

  const clientScopeKey = client ? `${client.edge}:${client.mac ?? client.id ?? ""}` : "";
  const clientSettingsLoading = edgesQuery.isPending || statusQuery.isPending || writesQuery.isPending;
  const settings = client ? (
    <div data-settings-loading={clientSettingsLoading ? "true" : undefined}>
      <UnifiProfileAssignmentSection
        key={`profiles:${clientScopeKey}`}
        kind="client"
        edge={client.edge}
        generation={client.generation}
        mac={client.mac}
        savedProfiles={client.profiles}
        savedAllowed={client.allowed}
        profiles={profiles}
        writes={edgeWrites}
        edgeUnifi={edgeUnifi}
        statusError={statusQuery.error}
        edgeOnline={edgeOnline}
      />
      <UnifiRenameSection
        key={`rename:${clientScopeKey}`}
        kind="client"
        edge={client.edge}
        generation={client.generation}
        mac={client.mac}
        savedName={client.name ?? ""}
        writes={edgeWrites}
        edgeUnifi={edgeUnifi}
        statusError={statusQuery.error}
        edgeOnline={edgeOnline}
      />
    </div>
  ) : (
    <Note title="UniFi controller record required">
      <p>Profile overrides and UniFi renames require a UniFi inventory record for this client.</p>
    </Note>
  );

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
            { label: "Settings", content: settings },
          ]}
        />
      </div>
    </>
  );
}
