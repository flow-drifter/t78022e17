import { useMemo, type ReactNode } from "react";
import { Monitor, Shield, X } from "lucide-react";
import { useEntities } from "@/api/queries/entities";
import {
  useLogsPage,
  useLogTotals,
  useProfileReach,
  useQuerySummary,
  useSeenDevices,
  useUnifiClients,
  type UnifiClientView,
} from "@/api/queries/telemetry";
import type { ProfileDef, SeenDevice } from "@/api/types";
import { metricsRangeParams } from "@/features/status/metrics";
import { escapeControl } from "@/lib/text";
import {
  FactList,
  Identity,
  Note,
  QuickActions,
  Section,
  State,
  UnavailableAction,
} from "../../console/primitives";
import { fmt, type LinkProps } from "../../console/routes";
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

function clientDisplayName(client: UnifiClientView | undefined, seen: SeenDevice | undefined, fallback: string): string {
  const raw = client?.name || client?.hostname || seen?.dhcp_name || seen?.ptr || seen?.key || fallback;
  return escapeControl(raw);
}

function mergeClients(
  unifiClients: readonly UnifiClientView[] | undefined,
  seenDevices: readonly SeenDevice[] | undefined,
): MergedClientRow[] {
  const byMac = new Map<string, UnifiClientView>();
  for (const c of unifiClients ?? []) {
    if (c.mac) byMac.set(c.mac.toLowerCase(), c);
  }
  const seenMacs = new Set<string>();
  const rows: MergedClientRow[] = [];

  for (const d of seenDevices ?? []) {
    const mac = d.mac?.toLowerCase() ?? null;
    const unifi = mac ? byMac.get(mac) : undefined;
    if (mac) seenMacs.add(mac);
    const controllerId = d.id ?? unifi?.id ?? null;
    rows.push({
      rowId: controllerId ?? d.key,
      controllerId,
      mac,
      name: clientDisplayName(unifi, d, d.key),
      address: d.addresses[0] ?? unifi?.ips?.[0] ?? (mac ? "—" : d.key),
      active: unifi ? Boolean(unifi.active) : null,
      queries: d.queries,
      blocked: d.blocked,
      profiles: unifi?.profiles ?? [],
      lastSeen: d.last_seen ?? unifi?.last_seen ?? null,
    });
  }

  for (const c of unifiClients ?? []) {
    const mac = c.mac?.toLowerCase() ?? null;
    if (mac && seenMacs.has(mac)) continue;
    const rowId = c.id ?? mac ?? c.ips?.[0] ?? "";
    if (!rowId) continue;
    rows.push({
      rowId,
      controllerId: c.id ?? null,
      mac,
      name: clientDisplayName(c, undefined, rowId),
      address: c.ips?.[0] ?? "—",
      active: Boolean(c.active),
      queries: 0,
      blocked: 0,
      profiles: c.profiles,
      lastSeen: c.last_seen ?? null,
    });
  }

  rows.sort((a, b) => b.queries - a.queries || a.name.localeCompare(b.name));
  return rows;
}

export function LiveClientsPage({
  selectedId,
  rowLink,
  range,
  onRangeChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
}>) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const seenQuery = useSeenDevices({ ...rangeParams, limit: 1000 });
  const unifiQuery = useUnifiClients();
  const rows = useMemo(
    () => mergeClients(unifiQuery.data, seenQuery.data?.items),
    [unifiQuery.data, seenQuery.data?.items],
  );
  const error = seenQuery.error ?? unifiQuery.error;
  const activeCount = rows.filter((r) => r.queries > 0).length;

  return (
    <>
      {error && (
        <div className="log-gap" role="alert">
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
    <ClippedRangeNote range={seenQuery.data?.range} />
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
            {rows.map((row) => (
              <tr key={row.rowId} aria-selected={selectedId === row.rowId || undefined}>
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
                <td>{relativeTime(row.lastSeen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {seenQuery.isPending && unifiQuery.isPending && <p className="log-empty">Loading client devices…</p>}
        {!seenQuery.isPending && !error && rows.length === 0 && (
          <p className="log-empty">No client devices observed in this time range.</p>
        )}
      </div>
      <footer className="live-pager">
        <output>
          Showing {fmt(rows.length)} {rows.length === 1 ? "device" : "devices"} ({fmt(activeCount)} active in{" "}
          {rangeLabel(range)}) (read-only)
        </output>
      </footer>
    </>
  );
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
  const seenQuery = useSeenDevices({ ...rangeParams, limit: 1000 });
  const unifiQuery = useUnifiClients();
  const rows = useMemo(
    () => mergeClients(unifiQuery.data, seenQuery.data?.items),
    [unifiQuery.data, seenQuery.data?.items],
  );
  const row = rows.find((r) => r.rowId === clientId);
  const logFilter = useMemo(() => {
    if (row?.controllerId) return { device: row.controllerId };
    if (row && !row.mac && row.address !== "—") return { source_addr: row.address };
    return null;
  }, [row]);

  const totalsQuery = useLogTotals(
    { ...rangeParams, ...(logFilter ?? {}), most: true },
    { enabled: logFilter !== null },
  );
  const logsQuery = useLogsPage(
    { ...rangeParams, ...(logFilter ?? {}) },
    { enabled: logFilter !== null, limit: 25 },
  );
  const records = useMemo(
    () => (logsQuery.data?.pages ?? []).flatMap((p) => p.items),
    [logsQuery.data],
  );
  const displayName = row?.name ?? escapeControl(clientId);

  let activityContent: ReactNode;
  if (!logFilter) {
    activityContent = <p>Controller ID or source address is not available for detailed log filtering.</p>;
  } else if (totalsQuery.error) {
    activityContent = (
      <RangeErrorNote
        error={totalsQuery.error}
        title="Could not load device DNS activity"
        onRetry={() => void totalsQuery.refetch()}
        onResetRange={onRangeChange}
      />
    );
  } else if (totalsQuery.isPending || !totalsQuery.data) {
    activityContent = <p>Loading device DNS activity…</p>;
  } else {
    activityContent = (
      <LiveDecisionSummary totals={totalsQuery.data} range={range} summaryLabel="Device DNS activity" />
    );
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
          <Identity icon={<Monitor size={22} />} title={displayName}>
            {row?.active !== null && row !== undefined ? (
              <State tone={row.active ? "green" : "gray"}>{row.active ? "Online" : "Offline"}</State>
            ) : (
              <span>Observed in logs</span>
            )}
            {row?.lastSeen && <> · {relativeTime(row.lastSeen)}</>}
          </Identity>
          {row && (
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
          )}
          <Section title="DNS activity" action={<small>{rangeLabel(range)}</small>}>
            {activityContent}
          </Section>
          {logFilter && (
            <LiveRecentQueriesSection
              records={records}
              isPending={logsQuery.isPending}
              error={logsQuery.error}
              hasNextPage={logsQuery.hasNextPage}
              isFetchingNextPage={logsQuery.isFetchingNextPage}
              onLoadMore={() => void logsQuery.fetchNextPage()}
              onRetry={() => void logsQuery.refetch()}
              onResetRange={onRangeChange}
            />
          )}
          {totalsQuery.data?.most && (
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

export function LiveProfilesPage({
  selectedId,
  rowLink,
  range,
  onRangeChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
}>) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const profilesQuery = useEntities("profiles");
  const totalsQuery = useLogTotals({ ...rangeParams, most: true });

  const profiles = profilesQuery.data ?? [];
  const countsByProfile = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of totalsQuery.data?.most?.profiles ?? []) {
      map.set(item.key, item.count);
    }
    return map;
  }, [totalsQuery.data?.most?.profiles]);

  const activeCount = profiles.filter((p) => (countsByProfile.get(p.id ?? "") ?? 0) > 0).length;

  return (
    <>
      {profilesQuery.error && (
        <div className="log-gap" role="alert">
          <RangeErrorNote
            error={profilesQuery.error}
            title="Could not load profiles"
            onRetry={() => void profilesQuery.refetch()}
            onResetRange={onRangeChange}
          />
        </div>
      )}
      {totalsQuery.error && !profilesQuery.error && (
        <div className="log-gap" role="alert">
          <RangeErrorNote
            error={totalsQuery.error}
            title="Could not load profile activity totals"
            onRetry={() => void totalsQuery.refetch()}
            onResetRange={onRangeChange}
          />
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
            {profiles.map((p: ProfileDef) => {
              const id = p.id ?? "";
              const queries = countsByProfile.get(id) ?? 0;
              return (
                <tr key={id} aria-selected={selectedId === id || undefined}>
                  <td>
                    <a className="row-link" {...rowLink(id)}>
                      <Shield size={16} />
                      <span>{escapeControl(p.name || id)}</span>
                    </a>
                  </td>
                  <td>{totalsQuery.isPending ? "…" : fmt(queries)}</td>
                  <td>{fmt(profileBundleCount(p))}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {profilesQuery.isPending && <p className="log-empty">Loading profiles…</p>}
        {!profilesQuery.isPending && !profilesQuery.error && profiles.length === 0 && (
          <p className="log-empty">No profiles configured.</p>
        )}
      </div>
      <footer className="live-pager">
        <output>
          Showing {fmt(profiles.length)} {profiles.length === 1 ? "profile" : "profiles"} ({fmt(activeCount)} active in{" "}
          {rangeLabel(range)}) (read-only)
        </output>
      </footer>
    </>
  );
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
  const profilesQuery = useEntities("profiles");
  const profile = profilesQuery.data?.find((p) => p.id === profileId);
  const reachQuery = useProfileReach(profileId, rangeParams);
  const summaryQuery = useQuerySummary({ profile: profileId }, rangeParams);
  const totalsQuery = useLogTotals({ ...rangeParams, profile: profileId, most: true });

  const displayName = escapeControl(profile?.name || profileId);
  const reach = reachQuery.data;
  const summary = summaryQuery.data;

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
  } else if (totalsQuery.isPending || !totalsQuery.data) {
    activityContent = <p>Loading profile DNS activity…</p>;
  } else {
    activityContent = (
      <LiveDecisionSummary totals={totalsQuery.data} range={range} summaryLabel="Profile DNS activity" />
    );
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
          <Section title="Profile overview" action={<small>{rangeLabel(range)}</small>}>
            <FactList
              rows={[
                { label: "Active devices reached", value: reach ? fmt(reach.devices_total) : "—" },
                { label: "Queries in range", value: summary ? fmt(summary.queries) : "—" },
                { label: "Blocked in range", value: summary ? fmt(summary.blocked) : "—" },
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
          {totalsQuery.data?.most && (
            <LiveTopDomainsSection
              requested={totalsQuery.data.most.names}
              blocked={totalsQuery.data.most.blocked_names}
            />
          )}
          <QuickActions>
            <UnavailableAction reason="Profile editing is not connected yet.">Edit profile</UnavailableAction>
          </QuickActions>
        </div>
      </div>
    </>
  );
}
