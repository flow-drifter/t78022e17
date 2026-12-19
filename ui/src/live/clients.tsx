import { useMemo, useState } from "react";
import { ArrowUpRight, MonitorSmartphone, Network, Router, ShieldCheck, X } from "lucide-react";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import {
  useLogsPage,
  useLogTotals,
  useSeenDevicesPages,
  type LogsPageFilter,
  type LogTotalsFilter,
} from "@/api/queries/telemetry";
import {
  useAllowGrants,
  useControllerStatus,
  usePostUnifiWrite,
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
  WriteView,
} from "@/api/types";
import { metricsRangeParams } from "@/features/status/metrics";
import { assignmentReason } from "@/features/unifi/reasons";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { escapeControl } from "@/lib/text";
import { DeviceArt } from "../../console/art";
import {
  Choice,
  FactList,
  Identity,
  InlineEdit,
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
} from "./edge-telemetry";
import { encodeNetworkKey } from "./networks";
import { LivePermanentRule } from "./permanent-rule";
import { useLiveSession } from "./provider";
import { shouldSelectLiveRow } from "./helpers";
import { ClippedRangeNote, RangeErrorNote } from "./time-range";
import { mapWriteError } from "./write-feedback";

const NONE_PROFILE = "none";
const CONFLICT_PROFILE = "__conflict__";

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

export function encodeClientKey(edge: string, key: string): string {
  return `${edge}|${key}`;
}

export function decodeClientKey(raw: string): { edge: string; key: string } | null {
  const sep = raw.indexOf("|");
  if (sep <= 0 || sep === raw.length - 1) return null;
  return { edge: raw.slice(0, sep), key: raw.slice(sep + 1) };
}

function combineClients(clients: UnifiClientView[], seen: SeenDevice[]): CombinedClientRow[] {
  const byEdgeMac = new Map<string, CombinedClientRow>();
  const rows: CombinedClientRow[] = [];

  for (const c of clients) {
    const mac = (c.mac ?? "").toLowerCase();
    const ips = c.ips ?? [];
    const clientKey = c.id || mac || ips[0] || "";
    const row: CombinedClientRow = {
      rowId: encodeClientKey(c.edge, clientKey),
      edge: c.edge,
      key: clientKey,
      name: c.name || c.hostname || ips[0] || mac || clientKey,
      mac: mac || null,
      ips,
      networkId: c.network_id ?? null,
      client: c,
    };
    if (mac) byEdgeMac.set(`${c.edge}|${mac}`, row);
    rows.push(row);
  }

  for (const d of seen) {
    const edge = d.edge || "unknown";
    const mac = d.mac?.toLowerCase() ?? null;
    if (mac) {
      const existing = byEdgeMac.get(`${edge}|${mac}`);
      if (existing) {
        existing.seen = d;
        continue;
      }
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

function effectiveSummary(client: UnifiClientView | undefined, profiles: ProfileDef[]): string {
  const eff = client?.effective[0];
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
  if (grant.device) {
    return Boolean(row.mac && grant.device.toLowerCase() === row.mac);
  }
  return row.ips.includes(grant.source_addr);
}

function ClientsTableRow({
  row,
  selected,
  edgeName,
  netName,
  profiles,
  activeAllows,
  rowLink,
  selectRow,
}: Readonly<{
  row: CombinedClientRow;
  selected: boolean;
  edgeName: string;
  netName: string;
  profiles: ProfileDef[];
  activeAllows: number;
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
      <td>{activeAllows > 0 ? <State tone="amber">{fmt(activeAllows)} active</State> : "—"}</td>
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

function matchesClientSearch(
  row: CombinedClientRow,
  needle: string,
  edgeNames: Map<string, string>,
  netNames: Map<string, string>,
): boolean {
  if (!needle) return true;
  const netLabel = row.networkId ? netNames.get(encodeNetworkKey(row.edge, row.networkId)) : "";
  return [row.name, row.mac, row.key, edgeNames.get(row.edge), netLabel, ...row.ips]
    .filter((v): v is string => typeof v === "string")
    .some((v) => v.toLowerCase().includes(needle));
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
  const clientsQuery = useUnifiClients();
  const seenQuery = useSeenDevicesPages(rangeParams, { limit: 1000, keepPrevious: Boolean(range.hours) });
  const edgesQuery = useEdges();
  const networksQuery = useUnifiNetworks();
  const profilesQuery = useEntities("profiles");
  const allowsQuery = useTempAllows({ state: "active" });

  const profiles = profilesQuery.data ?? [];
  const allows = allowsQuery.data ?? [];
  const seenItems = useMemo(
    () => (seenQuery.data?.pages ?? []).flatMap((p) => p.items),
    [seenQuery.data],
  );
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

  const needle = search.trim().toLowerCase();
  const visible = useMemo(
    () => rows.filter((r) => matchesClientSearch(r, needle, edgeNames, netNames)),
    [rows, edgeNames, netNames, needle],
  );

  const loadError = seenQuery.error ?? clientsQuery.error;
  const loading = clientsQuery.isPending && seenQuery.isPending;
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
                  activeAllows={activeAllows}
                  rowLink={rowLink}
                  selectRow={selectRow}
                />
              );
            })}
          </tbody>
        </table>
        {loading && <p className="log-empty">Loading client devices…</p>}
        {!loading && !loadError && visible.length === 0 && <p className="log-empty">{emptyText}</p>}
      </div>
      <footer className="live-pager">
        <output>{formatClientsFooter(visible.length, rows.length, activeCount, activeComplete, range)}</output>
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

function ClientAllowsSection({
  allows,
  grants,
  go,
}: {
  allows: TempAllowView[];
  grants: AllowGrant[];
  go: Go;
}) {
  const { notify } = useLiveSession();
  const openAlerts = useOpenAlerts().data;
  const flagged = useMemo(() => flaggedDomainsOf(openAlerts), [openAlerts]);
  const revokeMutation = useRevokeTempAllow();
  const [revokeError, setRevokeError] = useState("");

  return (
    <Section title="Temporary access">
      {revokeError && (
        <Note severity="warning" title="Revoke failed">
          <p>{revokeError}</p>
        </Note>
      )}
      {allows.length === 0 && grants.length === 0 && <p>No active temporary allows or recent grants.</p>}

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
            onRevoke={() => {
              setRevokeError("");
              void revokeMutation
                .mutateAsync({ edge: a.edge, allowId: a.allow_id })
                .then(() => notify("Temporary allow revoke requested"))
                .catch((e: unknown) => setRevokeError(mapWriteError(e).message));
            }}
          />
        </div>
      ))}

      {grants
        .filter((g) => g.state === "requested" || g.state === "refused")
        .map((g) => (
          <Note
            key={g.id}
            severity={g.state === "refused" ? "warning" : undefined}
            title={g.state === "refused" ? "Temporary allow refused" : "Temporary allow pending"}
            action={
              g.alert_id != null ? (
                <a className="text-link" {...go.link("alerts", String(g.alert_id))}>
                  Open alert <ArrowUpRight size={14} />
                </a>
              ) : undefined
            }
          >
            <p>
              <code>{displayText(g.target, flagged)}</code>
              {g.refusal ? ` · ${escapeControl(g.refusal)}` : ""}
              {g.state === "requested" ? " · Waiting for gateway confirmation." : ""}
            </p>
          </Note>
        ))}
    </Section>
  );
}

function ClientSettingsForm({
  client,
  profiles,
}: {
  client: UnifiClientView;
  profiles: ProfileDef[];
}) {
  const { notify } = useLiveSession();
  const postWrite = usePostUnifiWrite();

  const hasDefaultConflict = client.profiles.length > 1;
  const initialDefault = hasDefaultConflict ? CONFLICT_PROFILE : (client.profiles[0] ?? "");
  const [selectedProfile, setSelectedProfile] = useState(initialDefault);
  const [allowed, setAllowed] = useState<string[]>(client.allowed);

  const profileOptions = [
    ...(selectedProfile === CONFLICT_PROFILE
      ? [{ value: CONFLICT_PROFILE, label: "Conflicting defaults (choose one)" }]
      : []),
    { value: "", label: "Network default (inherit)" },
    { value: NONE_PROFILE, label: "None (refuse ordinary DNS)" },
    ...profiles
      .filter((p) => p.id && p.id !== NONE_PROFILE)
      .map((p) => ({ value: p.id as string, label: p.name || (p.id as string) })),
  ];

  async function saveProfiles() {
    if (!client.mac) return;
    if (selectedProfile === CONFLICT_PROFILE) {
      throw new Error("Choose a single default profile (or inherit/none) to resolve the conflict before saving.");
    }
    try {
      await postWrite.mutateAsync({
        edge: client.edge,
        generation: client.generation,
        op: {
          set_profiles: {
            mac: client.mac,
            profile: selectedProfile || null,
            allowed,
          },
        },
      });
      notify("Client profile change queued for UniFi controller");
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  const dirty =
    selectedProfile !== initialDefault ||
    JSON.stringify(allowed.toSorted((a, b) => a.localeCompare(b))) !==
      JSON.stringify(client.allowed.toSorted((a, b) => a.localeCompare(b)));

  return (
    <Section title="Client profile assignment">
      {hasDefaultConflict && (
        <Note severity="warning" title="Conflicting default profiles">
          <p>
            This client currently belongs to multiple <code>Picket:Default:*</code> groups (
            {client.profiles.map((p) => escapeControl(p)).join(", ")}). Choose one default profile, None, or Network
            default before saving changes.
          </p>
        </Note>
      )}
      <p>
        Choosing a direct profile or <strong>None</strong> replaces the network’s inherited default and additional
        profiles with <code>Picket:Default:&lt;id&gt;</code>. Changes stay pending until confirmed by the controller.
      </p>
      <InlineEdit
        dirty={dirty}
        cancel={() => {
          setSelectedProfile(initialDefault);
          setAllowed(client.allowed);
        }}
        apply={saveProfiles}
        submit="Queue UniFi change"
      >
        <div className="field">
          Default profile
          <Choice
            label="Default profile"
            value={selectedProfile}
            options={profileOptions}
            onChange={setSelectedProfile}
          />
        </div>
        <fieldset className="field">
          <legend>Additional named DoH / DoT profiles</legend>
          {profiles
            .filter((p) => p.id && p.id !== NONE_PROFILE)
            .map((p) => {
              const pid = p.id as string;
              const checked = allowed.includes(pid);
              return (
                <label key={pid} className="row">
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={(e) =>
                      setAllowed(e.target.checked ? [...allowed, pid] : allowed.filter((x) => x !== pid))
                    }
                  />
                  <span>
                    {escapeControl(p.name || pid)} (<code>Picket:Allow:{escapeControl(pid)}</code>)
                  </span>
                </label>
              );
            })}
        </fieldset>
      </InlineEdit>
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
  const list = client?.effective[0]?.named.profiles ?? [];
  return list.length > 0 ? list.map(escapeControl).join(", ") : "None";
}

function resolveClientLogFilter(
  row: CombinedClientRow,
): { device: string; edge?: string } | { source_addr: string; edge?: string } | null {
  const edge = row.edge !== "unknown" ? row.edge : undefined;
  const controllerId = row.client?.id ?? row.seen?.id ?? null;
  if (controllerId) return edge ? { device: controllerId, edge } : { device: controllerId };
  const addr = row.ips[0];
  if (addr) return edge ? { source_addr: addr, edge } : { source_addr: addr };
  return null;
}

function ClientDnsActivitySection({
  row,
  range,
  onRangeChange,
}: Readonly<{
  row: CombinedClientRow;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
}>) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const keepPrevious = Boolean(range.hours);
  const logFilter = useMemo(() => resolveClientLogFilter(row), [row]);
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
    summaryBody = <LiveDecisionSummary totals={totalsQuery.data} range={range} summaryLabel="Device DNS activity" />;
  }

  return (
    <>
      <Section title="DNS activity" action={<small>{rangeLabel(range)}</small>}>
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

function findCombinedClient(rows: CombinedClientRow[], clientKey: string, hasEncodedEdge: boolean): CombinedClientRow | undefined {
  const exact = rows.find((r) => r.rowId === clientKey);
  if (exact || hasEncodedEdge) return exact;
  return rows.find(
    (r) =>
      r.key === clientKey ||
      r.client?.id === clientKey ||
      r.seen?.id === clientKey ||
      r.seen?.key === clientKey,
  );
}

function ClientWritesSection({ writes }: Readonly<{ writes: WriteView[] }>) {
  if (writes.length === 0) return null;
  return (
    <Section title="Pending and recent changes">
      {writes.slice(0, 5).map((w) => (
        <Note
          key={w.id}
          severity={w.state === "failed" ? "warning" : undefined}
          title={`Controller write · ${escapeControl(w.state)}`}
        >
          <p>
            Requested {relativeTime(w.requested_at)}
            {w.verified_at ? (
              <> · Verified {relativeTime(w.verified_at)}</>
            ) : (
              " · Not yet confirmed by controller."
            )}
          </p>
          {w.error?.detail && <p>{escapeControl(w.error.detail)}</p>}
        </Note>
      ))}
    </Section>
  );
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
  const effectiveProfile = client?.effective[0]?.ordinary.profile;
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

function filterDeviceWrites(writes: WriteView[] | undefined, mac: string | null | undefined): WriteView[] {
  if (!mac) return [];
  return (writes ?? []).filter((w) => {
    const op = w.op as Record<string, { mac?: string }>;
    return Object.values(op).some((v) => v.mac?.toLowerCase() === mac);
  });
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
  const edgeScope = parsed && parsed.edge !== "unknown" ? parsed.edge : undefined;
  const clientsQuery = useUnifiClients(edgeScope);
  const seenQuery = useSeenDevicesPages(rangeParams, { limit: 1000, keepPrevious });
  const statusQuery = useControllerStatus();
  const profilesQuery = useEntities("profiles");
  const allowsQuery = useTempAllows({ state: "active", edge: edgeScope });
  const grantsQuery = useAllowGrants({ edge: edgeScope });
  const writesQuery = useUnifiWrites(edgeScope);

  const seenItems = useMemo(
    () => (seenQuery.data?.pages ?? []).flatMap((p) => p.items),
    [seenQuery.data],
  );
  const firstPage = seenQuery.data?.pages[0];
  const rows = useMemo(
    () => combineClients(clientsQuery.data ?? [], seenItems),
    [clientsQuery.data, seenItems],
  );
  const row = findCombinedClient(rows, clientKey, parsed !== null);
  const profiles = profilesQuery.data ?? [];
  const edgeUnifi = row ? statusQuery.data?.edges.find((e) => e.edge === row.edge) : undefined;

  const deviceAllows = useMemo(
    () => (row ? (allowsQuery.data ?? []).filter((a) => matchesDeviceAllows(row, a)) : []),
    [allowsQuery.data, row],
  );
  const deviceGrants = useMemo(
    () => (row ? (grantsQuery.data ?? []).filter((g) => matchesDeviceGrant(row, g)) : []),
    [grantsQuery.data, row],
  );
  const deviceWrites = useMemo(
    () => filterDeviceWrites(writesQuery.data, row?.mac),
    [writesQuery.data, row?.mac],
  );

  if (!row) {
    const loading = clientsQuery.isPending || seenQuery.isPending;
    return (
      <>
        <div className="panel-head">
          <strong>{loading ? "Client details" : "Client not found"}</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            {loading ? (
              <p>Loading client…</p>
            ) : (
              <Note severity="warning" title="Client not found">
                <p>This client is not present in the current UniFi inventory or recent query logs.</p>
              </Note>
            )}
          </div>
        </div>
      </>
    );
  }

  const title = escapeControl(row.name);
  const client = row.client;
  const facts = buildClientFacts(row);

  const overview = (
    <>
      <Identity icon={<MonitorSmartphone size={22} />} title={title}>
        {client ? (
          <State tone={client.active ? "green" : "gray"}>{client.active ? "Active" : "Inactive"}</State>
        ) : (
          <State tone="gray">Observed in logs</State>
        )}
      </Identity>

      <ClippedRangeNote range={firstPage?.range} />

      {edgeUnifi && !edgeUnifi.ready && (
        <Note severity="warning" title="Stale or unavailable UniFi inventory">
          <p>Gateway controller state is {escapeControl(edgeUnifi.state)}.</p>
        </Note>
      )}

      <Section title="Device details">
        <FactList rows={facts} />
      </Section>

      <Section title="Effective protection">
        <FactList
          rows={[
            { label: "Default profile", value: effectiveSummary(client, profiles) },
            { label: "Named DoH / DoT profiles", value: namedProfilesLabel(client) },
          ]}
        />
      </Section>

      <ClientWritesSection writes={deviceWrites} />
      <ClientAllowsSection allows={deviceAllows} grants={deviceGrants} go={go} />
      <ClientDnsActivitySection row={row} range={range} onRangeChange={onRangeChange} />
      <ClientRelatedSection row={row} client={client} go={go} />
    </>
  );

  const settings = client ? (
    <ClientSettingsForm
      key={`${client.id ?? client.mac}:${client.generation}:${client.profiles.join(",")}:${client.allowed.join(",")}`}
      client={client}
      profiles={profiles}
    />
  ) : (
    <Note title="UniFi controller record required">
      <p>Profile overrides require a UniFi inventory record for this client.</p>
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
