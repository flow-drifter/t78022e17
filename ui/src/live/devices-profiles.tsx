import { useMemo, type MouseEvent as ReactMouseEvent, type ReactNode } from "react";
import { Monitor, Shield, X } from "lucide-react";
import { useEntities } from "@/api/queries/entities";
import {
  useLogsPage,
  useLogTotals,
  useProfileReach,
  useSeenDevicesPages,
  useUnifiClients,
  type UnifiClientView,
} from "@/api/queries/telemetry";
import type { ProfileDef, SeenDevice } from "@/api/types";
import { metricsRangeParams } from "@/features/status/metrics";
import { escapeControl } from "@/lib/text";
import {
  FactList,
  Identity,
  ListSearch,
  Note,
  QuickActions,
  Section,
  State,
  UnavailableAction,
} from "../../console/primitives";
import { fmt, lowerLabel, pages, type LinkProps } from "../../console/routes";
import { relativeTime } from "../../console/time";
import { rangeLabel, type TimeSpan } from "../../console/time-span";
import {
  LiveDecisionSummary,
  LiveRecentQueriesSection,
  LiveTopDomainsSection,
} from "./edge-telemetry";
import { ClippedRangeNote, RangeErrorNote } from "./time-range";

export interface MergedClientRow {
  rowId: string;
  controllerId: string | null;
  mac: string | null;
  name: string;
  address: string;
  active: boolean | null;
  queries: number;
  blocked: number;
  profiles: string[];
  lastSeen: string | number | null;
}

function shouldSelectRow(event: ReactMouseEvent<HTMLTableRowElement>): boolean {
  if (!(event.target instanceof Element)) return true;
  return event.currentTarget.contains(event.target) && !event.target.closest("a, button");
}

function clientDisplayName(client: UnifiClientView | undefined, seen: SeenDevice | undefined, fallback: string): string {
  const raw = client?.name || client?.hostname || seen?.dhcp_name || seen?.ptr || seen?.key || fallback;
  return escapeControl(raw);
}

function indexUnifiByMac(unifiClients: readonly UnifiClientView[] | undefined): Map<string, UnifiClientView> {
  const byMac = new Map<string, UnifiClientView>();
  for (const c of unifiClients ?? []) {
    const mac = c.mac?.toLowerCase();
    if (!mac) continue;
    const prev = byMac.get(mac);
    if (!prev || (!prev.active && c.active)) byMac.set(mac, c);
  }
  return byMac;
}

function rowFromSeen(d: SeenDevice, unifi: UnifiClientView | undefined): MergedClientRow {
  const mac = d.mac?.toLowerCase() ?? null;
  const controllerId = d.id ?? unifi?.id ?? null;
  const address = d.addresses[0] ?? unifi?.ips?.[0] ?? (mac ? "—" : d.key);
  return {
    rowId: controllerId ?? d.key,
    controllerId,
    mac,
    name: clientDisplayName(unifi, d, d.key),
    address,
    active: unifi ? Boolean(unifi.active) : null,
    queries: d.queries,
    blocked: d.blocked,
    profiles: unifi?.profiles ?? [],
    lastSeen: d.last_seen ?? unifi?.last_seen ?? null,
  };
}

function rowFromUnifi(c: UnifiClientView, usedRowIds: Set<string>): MergedClientRow | null {
  const mac = c.mac?.toLowerCase() ?? null;
  const baseId = c.id ?? mac ?? c.ips?.[0] ?? "";
  if (!baseId) return null;
  const rowId = usedRowIds.has(baseId) ? `${c.edge}:${baseId}` : baseId;
  usedRowIds.add(rowId);
  return {
    rowId,
    controllerId: c.id ?? null,
    mac,
    name: clientDisplayName(c, undefined, baseId),
    address: c.ips?.[0] ?? "—",
    active: Boolean(c.active),
    queries: 0,
    blocked: 0,
    profiles: c.profiles,
    lastSeen: c.last_seen ?? null,
  };
}

function mergeClients(
  unifiClients: readonly UnifiClientView[] | undefined,
  seenDevices: readonly SeenDevice[] | undefined,
): MergedClientRow[] {
  const byMac = indexUnifiByMac(unifiClients);
  const seenMacs = new Set<string>();
  const usedRowIds = new Set<string>();
  const rows: MergedClientRow[] = [];

  for (const d of seenDevices ?? []) {
    const mac = d.mac?.toLowerCase() ?? null;
    if (mac) seenMacs.add(mac);
    const row = rowFromSeen(d, mac ? byMac.get(mac) : undefined);
    usedRowIds.add(row.rowId);
    rows.push(row);
  }

  for (const c of unifiClients ?? []) {
    const mac = c.mac?.toLowerCase() ?? null;
    if (mac && seenMacs.has(mac)) continue;
    if (mac) seenMacs.add(mac);
    const row = rowFromUnifi(c, usedRowIds);
    if (row) rows.push(row);
  }

  rows.sort((a, b) => b.queries - a.queries || a.name.localeCompare(b.name));
  return rows;
}

function isIpLiteral(value: string): boolean {
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value)) return true;
  // IPv6 contains a colon and at least one hex segment outside standard 6-octet MAC format.
  if (value.includes(":") && !/^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i.test(value)) return true;
  return false;
}

export function LiveClientsPage({
  selectedId,
  rowLink,
  selectRow,
  search = "",
  onSearchChange,
  range,
  onRangeChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow?: (id: string) => void;
  search?: string;
  onSearchChange?: (next: string) => void;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
}>) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const seenQuery = useSeenDevicesPages(rangeParams, { limit: 1000, keepPrevious: Boolean(range.hours) });
  const unifiQuery = useUnifiClients();
  const seenItems = useMemo(
    () => (seenQuery.data?.pages ?? []).flatMap((p) => p.items),
    [seenQuery.data],
  );
  const firstPage = seenQuery.data?.pages[0];
  const rows = useMemo(() => mergeClients(unifiQuery.data, seenItems), [unifiQuery.data, seenItems]);
  const needle = search.trim().toLowerCase();
  const visible = useMemo(() => {
    if (!needle) return rows;
    return rows.filter((r) =>
      [r.name, r.address, r.mac, r.rowId, ...r.profiles].some(
        (v) => typeof v === "string" && v.toLowerCase().includes(needle),
      ),
    );
  }, [rows, needle]);

  const error = seenQuery.error ?? unifiQuery.error;
  const activeCount = firstPage ? firstPage.total : rows.filter((r) => r.queries > 0).length;
  const activeComplete = firstPage?.complete ?? true;

  return (
    <>
      {onSearchChange && (
        <div className="log-tools">
          <ListSearch
            label={"Search " + lowerLabel(pages.clients)}
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
          />
        </div>
      )}
      {Boolean(error) && (
        <div className="log-gap">
          <RangeErrorNote
            error={error}
            title="Could not load client devices"
            onRetry={() => {
              void seenQuery.refetch();
              void unifiQuery.refetch();
            }}
            onResetRange={onRangeChange}
          />
        </div>
      )}
      <ClippedRangeNote range={firstPage?.range} />
      {firstPage && !firstPage.complete && (
        <div className="log-gap">
          <Note title="Observed device list truncated">
            <p>Core reached its device scan limit for this time range; active counts represent a lower bound.</p>
          </Note>
        </div>
      )}
      <div className="grid-scroll">
        <table aria-label="Client devices" className="grid clients">
          <thead>
            <tr>
              <th>Device</th>
              <th>Status</th>
              <th>Queries</th>
              <th>Blocked</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((row) => (
              <tr
                key={row.rowId}
                aria-selected={selectedId === row.rowId || undefined}
                onClick={(event) => {
                  if (selectRow && shouldSelectRow(event)) selectRow(row.rowId);
                }}
              >
                <td>
                  <a className="row-link" {...rowLink(row.rowId)}>
                    <Monitor size={16} />
                    <span>{row.name}</span>
                  </a>
                </td>
                <td>
                  {row.active === null ? (
                    <span className="muted">Observed</span>
                  ) : (
                    <State tone={row.active ? "green" : "gray"}>{row.active ? "Online" : "Offline"}</State>
                  )}
                </td>
                <td>{fmt(row.queries)}</td>
                <td>{fmt(row.blocked)}</td>
                <td>{relativeTime(row.lastSeen, undefined, { inline: true })}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {seenQuery.isPending && unifiQuery.isPending && <p className="log-empty">Loading client devices…</p>}
        {!seenQuery.isPending && !error && visible.length === 0 && (
          <p className="log-empty">
            {rows.length > 0 ? "No matching client devices." : "No client devices observed in this time range."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <output>
          Showing {fmt(visible.length)}
          {visible.length === rows.length ? "" : ` of ${fmt(rows.length)}`}{" "}
          {rows.length === 1 ? "device" : "devices"} ({fmt(activeCount)}
          {activeComplete ? "" : "+"} active in {rangeLabel(range)}) (read-only)
        </output>
        {seenQuery.hasNextPage && (
          <button
            type="button"
            className="action secondary"
            disabled={seenQuery.isFetching}
            onClick={() => void seenQuery.fetchNextPage()}
          >
            {seenQuery.isFetchingNextPage ? "Loading more…" : "Load more devices"}
          </button>
        )}
      </footer>
    </>
  );
}

function resolveClientLogFilter(
  row: MergedClientRow | undefined,
  inventoryPending: boolean,
  clientId: string,
): { device: string } | { source_addr: string } | null {
  if (row?.controllerId) return { device: row.controllerId };
  if (row && row.address !== "—") return { source_addr: row.address };
  if (!row && !inventoryPending && isIpLiteral(clientId)) return { source_addr: clientId };
  return null;
}

function ClientIdentityStatus({ row }: Readonly<{ row: MergedClientRow | undefined }>) {
  if (!row || row.active === null) {
    return <span>Observed in logs</span>;
  }
  return <State tone={row.active ? "green" : "gray"}>{row.active ? "Online" : "Offline"}</State>;
}

function ClientDetailsSection({ row }: Readonly<{ row: MergedClientRow }>) {
  return (
    <Section title="Device details">
      <FactList
        rows={[
          { label: "Address", value: escapeControl(row.address) },
          ...(row.mac ? [{ label: "MAC address", value: <code>{row.mac.toUpperCase()}</code> }] : []),
          { label: "Queries in range", value: fmt(row.queries) },
          { label: "Blocked in range", value: fmt(row.blocked) },
          {
            label: "Assigned profiles",
            value: row.profiles.length > 0 ? row.profiles.map(escapeControl).join(", ") : "—",
          },
        ]}
      />
    </Section>
  );
}

function ClientActivityContent({
  inventoryPending,
  hasFilter,
  error,
  isPending,
  totals,
  range,
  onRetry,
  onResetRange,
}: Readonly<{
  inventoryPending: boolean;
  hasFilter: boolean;
  error: unknown;
  isPending: boolean;
  totals: ReturnType<typeof useLogTotals>["data"];
  range: TimeSpan;
  onRetry: () => void;
  onResetRange: (next: TimeSpan) => void;
}>) {
  if (inventoryPending) return <p>Loading device details…</p>;
  if (!hasFilter) return <p>Controller ID or source address is not available for detailed log filtering.</p>;
  if (error) {
    return (
      <RangeErrorNote
        error={error}
        title="Could not load device DNS activity"
        onRetry={onRetry}
        onResetRange={onResetRange}
      />
    );
  }
  if (isPending || !totals) return <p>Loading device DNS activity…</p>;
  return <LiveDecisionSummary totals={totals} range={range} summaryLabel="Device DNS activity" />;
}

export function LiveClientInspector({
  clientId,
  range,
  onRangeChange,
  dismiss,
}: Readonly<{
  clientId: string;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  dismiss: () => void;
}>) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const keepPrevious = Boolean(range.hours);
  const seenQuery = useSeenDevicesPages(rangeParams, { limit: 1000, keepPrevious });
  const unifiQuery = useUnifiClients();
  const seenItems = useMemo(
    () => (seenQuery.data?.pages ?? []).flatMap((p) => p.items),
    [seenQuery.data],
  );
  const firstPage = seenQuery.data?.pages[0];
  const rows = useMemo(() => mergeClients(unifiQuery.data, seenItems), [unifiQuery.data, seenItems]);
  const row = rows.find((r) => r.rowId === clientId);
  const inventoryPending = (seenQuery.isPending || unifiQuery.isPending) && !row;
  const inventoryError = seenQuery.error ?? unifiQuery.error;
  const logFilter = useMemo(
    () => resolveClientLogFilter(row, inventoryPending, clientId),
    [row, inventoryPending, clientId],
  );

  const totalsQuery = useLogTotals(logFilter ? { ...rangeParams, ...logFilter, most: true } : null, {
    keepPrevious,
  });
  const logsQuery = useLogsPage(logFilter ? { ...rangeParams, ...logFilter } : null, { limit: 25 });
  const records = useMemo(
    () => (logsQuery.data?.pages ?? []).flatMap((p) => p.items),
    [logsQuery.data],
  );
  const displayName = row?.name ?? escapeControl(clientId);

  return (
    <>
      <div className="panel-head">
        <strong>{displayName}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <div className="tab-body">
          <Identity icon={<Monitor size={22} />} title={displayName}>
            <ClientIdentityStatus row={row} />
            {row?.lastSeen && <> · {relativeTime(row.lastSeen)}</>}
          </Identity>
          {Boolean(inventoryError) && (
            <RangeErrorNote
              error={inventoryError}
              title="Could not load client inventory"
              onRetry={() => {
                void seenQuery.refetch();
                void unifiQuery.refetch();
              }}
              onResetRange={onRangeChange}
            />
          )}
          <ClippedRangeNote range={firstPage?.range} />
          {row && <ClientDetailsSection row={row} />}
          <Section title="DNS activity" action={<small>{rangeLabel(range)}</small>}>
            <ClientActivityContent
              inventoryPending={inventoryPending}
              hasFilter={logFilter !== null}
              error={totalsQuery.error}
              isPending={totalsQuery.isPending}
              totals={totalsQuery.data}
              range={range}
              onRetry={() => void totalsQuery.refetch()}
              onResetRange={onRangeChange}
            />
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
          <QuickActions>
            <UnavailableAction reason="Client assignment changes are not connected yet.">
              Edit client
            </UnavailableAction>
          </QuickActions>
        </div>
      </div>
    </>
  );
}

function profileBundleCount(p: ProfileDef | undefined): number {
  if (!p) return 0;
  return (p.allow?.length ?? 0) + (p.block?.length ?? 0);
}

function formatProfileRowQueries(
  isPending: boolean,
  hasError: boolean,
  hasData: boolean,
  truncatedTopProfiles: boolean,
  count: number | undefined,
): string {
  if (isPending) return "…";
  if (hasError && !hasData) return "—";
  if (count !== undefined) return fmt(count);
  return truncatedTopProfiles ? "—" : "0";
}

export function LiveProfilesPage({
  selectedId,
  rowLink,
  selectRow,
  search = "",
  onSearchChange,
  range,
  onRangeChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow?: (id: string) => void;
  search?: string;
  onSearchChange?: (next: string) => void;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
}>) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const profilesQuery = useEntities("profiles");
  const totalsQuery = useLogTotals({ ...rangeParams, most: true }, { keepPrevious: Boolean(range.hours) });

  const profiles = useMemo(() => profilesQuery.data ?? [], [profilesQuery.data]);
  const topProfiles = useMemo(() => totalsQuery.data?.most?.profiles ?? [], [totalsQuery.data?.most?.profiles]);
  const truncatedTopProfiles = topProfiles.length >= 100;

  const countsByProfile = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of topProfiles) {
      map.set(item.key, item.count);
    }
    return map;
  }, [topProfiles]);

  const needle = search.trim().toLowerCase();
  const visible = useMemo(() => {
    if (!needle) return profiles;
    return profiles.filter((p) =>
      [p.name, p.id].some((v) => typeof v === "string" && v.toLowerCase().includes(needle)),
    );
  }, [profiles, needle]);

  const activeCount = profiles.filter((p) => (countsByProfile.get(p.id ?? "") ?? 0) > 0).length;

  return (
    <>
      {onSearchChange && (
        <div className="log-tools">
          <ListSearch
            label={"Search " + lowerLabel(pages.profiles)}
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
          />
        </div>
      )}
      {profilesQuery.error && (
        <div className="log-gap">
          <RangeErrorNote
            error={profilesQuery.error}
            title="Could not load profiles"
            onRetry={() => void profilesQuery.refetch()}
            onResetRange={onRangeChange}
          />
        </div>
      )}
      {totalsQuery.error && !profilesQuery.error && (
        <div className="log-gap">
          <RangeErrorNote
            error={totalsQuery.error}
            title="Could not load profile activity totals"
            onRetry={() => void totalsQuery.refetch()}
            onResetRange={onRangeChange}
          />
        </div>
      )}
      {truncatedTopProfiles && (
        <div className="log-gap">
          <Note title="Showing top 100 active profiles">
            <p>Query counts are available for the top 100 active profiles; open any profile to inspect its exact totals.</p>
          </Note>
        </div>
      )}
      <div className="grid-scroll">
        <table aria-label="Profiles" className="grid profiles">
          <thead>
            <tr>
              <th>Profile</th>
              <th>Queries ({rangeLabel(range)})</th>
              <th>Bundles</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((p: ProfileDef) => {
              const id = p.id ?? "";
              return (
                <tr
                  key={id}
                  aria-selected={selectedId === id || undefined}
                  onClick={(event) => {
                    if (selectRow && shouldSelectRow(event)) selectRow(id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(id)}>
                      <Shield size={16} />
                      <span>{escapeControl(p.name || id)}</span>
                    </a>
                  </td>
                  <td>
                    {formatProfileRowQueries(
                      totalsQuery.isPending,
                      Boolean(totalsQuery.error),
                      Boolean(totalsQuery.data),
                      truncatedTopProfiles,
                      countsByProfile.get(id),
                    )}
                  </td>
                  <td>{fmt(profileBundleCount(p))}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {profilesQuery.isPending && <p className="log-empty">Loading profiles…</p>}
        {!profilesQuery.isPending && !profilesQuery.error && visible.length === 0 && (
          <p className="log-empty">{profiles.length > 0 ? "No matching profiles." : "No profiles configured."}</p>
        )}
      </div>
      <footer className="live-pager">
        <output>
          Showing {fmt(visible.length)}
          {visible.length === profiles.length ? "" : ` of ${fmt(profiles.length)}`}{" "}
          {profiles.length === 1 ? "profile" : "profiles"} ({fmt(activeCount)}
          {truncatedTopProfiles ? "+" : ""} active in {rangeLabel(range)}) (read-only)
        </output>
      </footer>
    </>
  );
}

function formatOptionalMetric(value: number | undefined, isPending: boolean): string {
  if (value !== undefined) return fmt(value);
  return isPending ? "…" : "—";
}

export function LiveProfileInspector({
  profileId,
  range,
  onRangeChange,
  dismiss,
}: Readonly<{
  profileId: string;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  dismiss: () => void;
}>) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const keepPrevious = Boolean(range.hours);
  const profilesQuery = useEntities("profiles");
  const profile = profilesQuery.data?.find((p) => p.id === profileId);
  const reachQuery = useProfileReach(profileId, rangeParams, undefined, { keepPrevious });
  const totalsQuery = useLogTotals({ ...rangeParams, profile: profileId, most: true }, { keepPrevious });

  const displayName = escapeControl(profile?.name || profileId);
  const reach = reachQuery.data;
  const totals = totalsQuery.data;
  const queriesInRange = formatOptionalMetric(totals?.total, totalsQuery.isPending);
  const blockedInRange = formatOptionalMetric(
    totals ? (totals.by_decision.block ?? 0) : undefined,
    totalsQuery.isPending,
  );
  const devicesReached = formatOptionalMetric(reach?.devices_total, reachQuery.isPending);

  let activityContent: ReactNode;
  if (totalsQuery.error) {
    activityContent = (
      <RangeErrorNote
        error={totalsQuery.error}
        title="Could not load profile activity"
        onRetry={() => void totalsQuery.refetch()}
        onResetRange={onRangeChange}
      />
    );
  } else if (totalsQuery.isPending || !totals) {
    activityContent = <p>Loading profile DNS activity…</p>;
  } else {
    activityContent = <LiveDecisionSummary totals={totals} range={range} summaryLabel="Profile DNS activity" />;
  }

  return (
    <>
      <div className="panel-head">
        <strong>{displayName}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <div className="tab-body">
          <Identity icon={<Shield size={22} />} title={displayName}>
            <span>{escapeControl(profileId)}</span>
          </Identity>
          {profilesQuery.error && !profile && (
            <RangeErrorNote
              error={profilesQuery.error}
              title="Could not load profile details"
              onRetry={() => void profilesQuery.refetch()}
              onResetRange={onRangeChange}
            />
          )}
          <Section title="Profile overview" action={<small>{rangeLabel(range)}</small>}>
            {reachQuery.error && (
              <RangeErrorNote
                error={reachQuery.error}
                title="Could not load profile reach"
                onRetry={() => void reachQuery.refetch()}
                onResetRange={onRangeChange}
              />
            )}
            <ClippedRangeNote range={reach?.range} />
            <FactList
              rows={[
                { label: "Active devices reached", value: devicesReached },
                { label: "Queries in range", value: queriesInRange },
                { label: "Blocked in range", value: blockedInRange },
                { label: "Bundles", value: fmt(profileBundleCount(profile)) },
              ]}
            />
            {reach && !reach.complete && (
              <Note title="Reach list truncated">
                <p>More than 1,000 device-selection rows matched this profile in the selected range.</p>
              </Note>
            )}
          </Section>
          <Section title="DNS activity" action={<small>{rangeLabel(range)}</small>}>
            {activityContent}
          </Section>
          {totals?.most && (
            <LiveTopDomainsSection requested={totals.most.names} blocked={totals.most.blocked_names} />
          )}
          <QuickActions>
            <UnavailableAction reason="Profile editing is not connected yet.">Edit profile</UnavailableAction>
          </QuickActions>
        </div>
      </div>
    </>
  );
}
