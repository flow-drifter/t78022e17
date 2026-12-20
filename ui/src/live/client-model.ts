import type {
  AllowGrant,
  EdgeView,
  KnownDevice,
  ProfileDef,
  SeenDevice,
  TempAllowView,
  UnifiClientView,
  UnifiDeviceView,
  UnifiEdgeStatus,
} from "@/api/types";
import { assignmentReason } from "@/features/unifi/reasons";
import { escapeControl } from "@/lib/text";
import { fmt } from "../../console/routes";
import { rangeLabel, type TimeSpan } from "../../console/time-span";
import { encodeNetworkKey } from "./network-model";
import { describeGrantState } from "./temporary-allow";
import {
  encodeClientKey,
  unifiClientKey,
  unifiClientRowId,
  unifiDeviceKey,
  unifiDeviceRowId,
} from "./unifi-identity";

export const NONE_PROFILE = "none";

export interface CombinedClientRow {
  rowId: string;
  edge: string;
  key: string;
  name: string;
  mac: string | null;
  /** Current addresses reported by the UniFi controller. */
  currentIps: string[];
  /** Historical / observed addresses recorded in query logs. */
  observedIps: string[];
  /** Deduplicated union of current addresses (first) and observed addresses. */
  ips: string[];
  networkId: string | null;
  client?: UnifiClientView;
  seen?: SeenDevice;
}

function dedupeStrings(primary: readonly string[], secondary: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const list of [primary, secondary]) {
    for (const raw of list) {
      const value = raw.trim();
      if (!value || seen.has(value)) continue;
      seen.add(value);
      out.push(value);
    }
  }
  return out;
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

/**
 * Gateway-aware identity check deciding whether an observed log device is known UniFi
 * infrastructure (gateway, access point, or switch) listed in `/unifi/devices`.
 * Matches strictly on `(edge, mac)` or `(edge, controller id)` — never guesses from reused IPs.
 */
export function isKnownUnifiInfrastructureSeen(
  seen: SeenDevice,
  devices: readonly UnifiDeviceView[] | undefined,
): boolean {
  if (!devices || devices.length === 0) return false;
  const edge = seen.edge?.trim() ?? "";
  const mac = seen.mac?.trim().toLowerCase() ?? "";
  const id = seen.id?.trim() ?? "";
  if (!mac && !id) return false;
  return devices.some((u) => {
    if (edge && u.edge !== edge) return false;
    const uMac = u.mac?.trim().toLowerCase() ?? "";
    const uId = u.id?.trim() ?? "";
    return Boolean((mac && uMac === mac) || (id && uId === id));
  });
}

/** Finds a known UniFi infrastructure device when a `/clients/<key>` link actually addresses equipment. */
export function findKnownUnifiDeviceForClientKey(
  clientKey: string,
  parsed: { edge: string; key: string } | null,
  devices: readonly UnifiDeviceView[] | undefined,
): UnifiDeviceView | undefined {
  if (!devices || devices.length === 0) return undefined;
  if (parsed) {
    const lower = parsed.key.trim().toLowerCase();
    return devices.find(
      (u) =>
        u.edge === parsed.edge &&
        (unifiDeviceKey(u) === parsed.key ||
          u.id?.trim() === parsed.key ||
          u.mac?.trim().toLowerCase() === lower),
    );
  }
  const lower = clientKey.trim().toLowerCase();
  const matches = devices.filter(
    (u) => unifiDeviceKey(u) === clientKey || u.id?.trim() === clientKey || u.mac?.trim().toLowerCase() === lower,
  );
  return matches.length === 1 ? matches[0] : undefined;
}

export function unifiDeviceDestination(
  device: UnifiDeviceView,
  edges: readonly EdgeView[] | undefined,
): { page: "unifi"; id: string } {
  const edge = edges?.find((e) => e.id === device.edge);
  if (edge?.gateway_id && device.id && edge.gateway_id === device.id) {
    return { page: "unifi", id: device.edge };
  }
  return { page: "unifi", id: unifiDeviceRowId(device) };
}

export function combineClients(
  clients: readonly UnifiClientView[],
  seen: readonly SeenDevice[],
  unifiDevices?: readonly UnifiDeviceView[],
): CombinedClientRow[] {
  const byEdgeMac = new Map<string, CombinedClientRow>();
  const byEdgeId = new Map<string, CombinedClientRow>();
  const rows: CombinedClientRow[] = [];

  for (const c of clients) {
    const mac = (c.mac ?? "").trim().toLowerCase();
    const currentIps = dedupeStrings(c.ips ?? [], []);
    const clientKey = unifiClientKey(c);
    const row: CombinedClientRow = {
      rowId: unifiClientRowId(c),
      edge: c.edge,
      key: clientKey,
      name: c.name || c.hostname || currentIps[0] || mac || clientKey,
      mac: mac || null,
      currentIps,
      observedIps: [],
      ips: currentIps,
      networkId: c.network_id ?? null,
      client: c,
    };
    if (mac) byEdgeMac.set(`${c.edge}|${mac}`, row);
    const cid = c.id?.trim();
    if (cid) byEdgeId.set(`${c.edge}|${cid}`, row);
    rows.push(row);
  }

  for (const d of mergeSeenDevices(seen)) {
    if (isKnownUnifiInfrastructureSeen(d, unifiDevices)) continue;
    const edge = d.edge || "unknown";
    const mac = d.mac?.trim().toLowerCase() || null;
    const seenId = d.id?.trim();
    const observedIps = dedupeStrings(d.addresses, []);
    const existing =
      (mac ? byEdgeMac.get(`${edge}|${mac}`) : undefined) ??
      (seenId ? byEdgeId.get(`${edge}|${seenId}`) : undefined);
    if (existing) {
      existing.seen = d;
      existing.observedIps = observedIps;
      existing.ips = dedupeStrings(existing.currentIps, observedIps);
      continue;
    }
    rows.push({
      rowId: encodeClientKey(edge, d.key),
      edge,
      key: d.key,
      name: d.dhcp_name || d.ptr || d.key,
      mac,
      currentIps: [],
      observedIps,
      ips: observedIps,
      networkId: null,
      seen: d,
    });
  }
  return rows;
}

export function effectiveForEdge(client: UnifiClientView | undefined) {
  if (!client) return undefined;
  return client.effective.find((e) => e.edge === client.edge) ?? client.effective[0];
}

export function profileLabel(profiles: readonly ProfileDef[], id: string): string {
  if (id === NONE_PROFILE) return "None";
  return escapeControl(profiles.find((p) => p.id === id)?.name || id);
}

export interface NamedProfileEntry {
  id: string;
  label: string;
  exists: boolean;
}

export interface ClientEffectiveSummary {
  hasEffective: boolean;
  profileIds: string[];
  profileLabels: string[];
  tableText: string;
  defaultProfileId: string | null;
  defaultLabel: string;
  defaultSource: string | null;
  ordinaryRefusal: string | null;
  namedProfiles: NamedProfileEntry[];
  namedRefusal: string | null;
  namedOnly: boolean;
  hasGroupConflict: boolean;
  conflictProfileLabels: string[];
}

function buildMissingClientEffective(client: UnifiClientView | undefined): ClientEffectiveSummary {
  const missingController = !client;
  return {
    hasEffective: false,
    profileIds: [],
    profileLabels: [],
    tableText: missingController ? "Not in UniFi inventory" : "Unavailable",
    defaultProfileId: null,
    defaultLabel: missingController ? "Not in UniFi inventory" : "No effective assignment reported",
    defaultSource: null,
    ordinaryRefusal: null,
    namedProfiles: [],
    namedRefusal: null,
    namedOnly: false,
    hasGroupConflict: false,
    conflictProfileLabels: [],
  };
}

function resolveTableText(
  profileLabels: readonly string[],
  defaultProfileId: string | null,
  ordinaryRefusal: string | null,
  namedOnly: boolean,
): string {
  if (namedOnly) return `${profileLabels.join(", ")} (named only)`;
  if (profileLabels.length > 0) return profileLabels.join(", ");
  if (defaultProfileId === NONE_PROFILE) return "None";
  if (ordinaryRefusal) return assignmentReason(ordinaryRefusal);
  return "Unassigned";
}

function resolveDefaultLabel(
  defaultProfileId: string | null,
  ordinaryRefusal: string | null,
  profiles: readonly ProfileDef[],
): string {
  if (defaultProfileId) return profileLabel(profiles, defaultProfileId);
  if (ordinaryRefusal) return assignmentReason(ordinaryRefusal);
  return "Unassigned";
}

export function describeClientEffective(
  client: UnifiClientView | undefined,
  profiles: readonly ProfileDef[],
  profilesLoaded = true,
): ClientEffectiveSummary {
  const eff = effectiveForEdge(client);
  if (!client || !eff) return buildMissingClientEffective(client);

  const knownIds = new Set(profiles.map((p) => p.id).filter((id): id is string => Boolean(id)));
  const defaultProfileId = eff.ordinary.profile ?? null;
  const ordinaryRefusal = eff.ordinary.refusal ?? null;
  const namedRefusal = eff.named.refusal ?? null;
  const defaultSource = eff.ordinary.selected ? assignmentReason(eff.ordinary.selected) : null;

  const namedIds = dedupeStrings(eff.named.profiles, []).filter((id) => id !== NONE_PROFILE);
  const namedProfiles: NamedProfileEntry[] = namedIds.map((id) => ({
    id,
    label: profileLabel(profiles, id),
    exists: !profilesLoaded || knownIds.has(id),
  }));

  const profileIds = dedupeStrings(
    defaultProfileId && defaultProfileId !== NONE_PROFILE ? [defaultProfileId] : [],
    namedIds,
  );
  const profileLabels = profileIds.map((id) => profileLabel(profiles, id));
  const namedOnly = !defaultProfileId && namedProfiles.length > 0;
  const hasGroupConflict =
    ordinaryRefusal === "group_conflict" || namedRefusal === "group_conflict" || client.profiles.length > 1;
  const conflictProfileLabels = hasGroupConflict
    ? client.profiles.map((id) => profileLabel(profiles, id))
    : [];

  return {
    hasEffective: true,
    profileIds,
    profileLabels,
    tableText: resolveTableText(profileLabels, defaultProfileId, ordinaryRefusal, namedOnly),
    defaultProfileId: defaultProfileId && defaultProfileId !== NONE_PROFILE ? defaultProfileId : null,
    defaultLabel: resolveDefaultLabel(defaultProfileId, ordinaryRefusal, profiles),
    defaultSource,
    ordinaryRefusal,
    namedProfiles,
    namedRefusal,
    namedOnly,
    hasGroupConflict,
    conflictProfileLabels,
  };
}

export function effectiveSummary(client: UnifiClientView | undefined, profiles: readonly ProfileDef[]): string {
  return describeClientEffective(client, profiles).tableText;
}

export function namedProfilesLabel(
  client: UnifiClientView | undefined,
  profiles: readonly ProfileDef[] = [],
): string {
  const summary = describeClientEffective(client, profiles);
  if (!summary.hasEffective) return summary.defaultLabel;
  if (summary.namedProfiles.length > 0) {
    return summary.namedProfiles.map((p) => p.label).join(", ");
  }
  if (summary.namedRefusal) {
    return `Refused (${assignmentReason(summary.namedRefusal)})`;
  }
  return "None";
}

export function matchesDeviceAllows(row: CombinedClientRow, allow: TempAllowView): boolean {
  if (allow.edge !== row.edge) return false;
  if (allow.device || allow.device_id) {
    if (row.mac && allow.device?.toLowerCase() === row.mac) return true;
    const rowControllerId = row.client?.id ?? row.seen?.id ?? null;
    return Boolean(rowControllerId && allow.device_id && allow.device_id === rowControllerId);
  }
  const matchableIps = row.client ? row.currentIps : row.observedIps;
  return Boolean(allow.source_addr && matchableIps.includes(allow.source_addr));
}

export function matchesDeviceGrant(row: CombinedClientRow, grant: AllowGrant): boolean {
  if (grant.edge !== row.edge) return false;
  if (grant.device || grant.device_id) {
    if (row.mac && grant.device?.toLowerCase() === row.mac) return true;
    const rowControllerId = row.client?.id ?? row.seen?.id ?? null;
    return Boolean(rowControllerId && grant.device_id && grant.device_id === rowControllerId);
  }
  const matchableIps = row.client ? row.currentIps : row.observedIps;
  return matchableIps.includes(grant.source_addr);
}

export interface ClientAllowCounts {
  active: number;
  pending: number;
  refused: number;
  revokePending: number;
  total: number;
}

export function countClientTemporaryAccess(
  row: CombinedClientRow,
  allows: readonly TempAllowView[],
  grants: readonly AllowGrant[],
  edgeOffline: boolean,
  asOfMs: number,
): ClientAllowCounts {
  const matchingAllows = allows.filter((a) => matchesDeviceAllows(row, a));
  const activeAllowIds = new Set(matchingAllows.map((a) => a.allow_id));
  let active = matchingAllows.filter((a) => a.state === "active" && !a.revoke_pending).length;
  let revokePending = matchingAllows.filter((a) => a.revoke_pending).length;
  let pending = 0;
  let refused = 0;

  for (const g of grants) {
    if (!matchesDeviceGrant(row, g)) continue;
    const status = describeGrantState(g, edgeOffline, asOfMs);
    if (status.kind === "pending") pending += 1;
    else if (status.kind === "refused") refused += 1;
    else if (status.kind === "acknowledged" && !activeAllowIds.has(g.id)) active += 1;
    else if (status.kind === "revoke_pending" && !activeAllowIds.has(g.id)) revokePending += 1;
  }

  return {
    active,
    pending,
    refused,
    revokePending,
    total: active + pending + refused + revokePending,
  };
}

export type ClientPresence = "online" | "offline" | "observed";

export interface ClientConnectionInfo {
  presence: ClientPresence;
  presenceLabel: string;
  presenceTone: "green" | "gray";
  connectionKind: "wired" | "wireless" | "observed";
  connectionLabel: string;
  connectionDetail: string | null;
  uplinkMac: string | null;
  uplinkDevice?: UnifiDeviceView;
  uplinkLabel: string | null;
  uplinkTarget?: { page: "unifi"; id: string };
}

function formatWiredDetail(uplink: UnifiClientView["uplink"] | undefined): string | null {
  if (!uplink) return null;
  const portNum = uplink.port != null ? `Port ${uplink.port}` : null;
  const portName = uplink.port_name?.trim() ? escapeControl(uplink.port_name.trim()) : null;
  if (portNum && portName && portName.toLowerCase() !== portNum.toLowerCase()) {
    return `${portNum} (${portName})`;
  }
  return portName || portNum;
}

export function describeClientConnection(
  row: CombinedClientRow,
  unifiDevices: readonly UnifiDeviceView[] | undefined,
  edges: readonly EdgeView[] | undefined,
): ClientConnectionInfo {
  const client = row.client;
  if (!client) {
    return {
      presence: "observed",
      presenceLabel: "Observed in logs",
      presenceTone: "gray",
      connectionKind: "observed",
      connectionLabel: "—",
      connectionDetail: null,
      uplinkMac: null,
      uplinkLabel: null,
    };
  }
  const presence: ClientPresence = client.active ? "online" : "offline";
  const wired = Boolean(client.wired);
  const connectionKind = wired ? "wired" : "wireless";
  const connectionDetail = wired
    ? formatWiredDetail(client.uplink)
    : (client.uplink?.essid?.trim() ? escapeControl(client.uplink.essid.trim()) : null);
  const rawUplinkMac = wired
    ? (client.uplink?.switch_mac ?? client.uplink?.ap_mac ?? null)
    : (client.uplink?.ap_mac ?? client.uplink?.switch_mac ?? null);
  const uplinkMac = rawUplinkMac?.trim().toLowerCase() || null;
  const uplinkDevice = uplinkMac
    ? unifiDevices?.find((d) => d.edge === client.edge && d.mac?.trim().toLowerCase() === uplinkMac)
    : undefined;
  const uplinkLabel = uplinkDevice
    ? escapeControl(uplinkDevice.name || uplinkDevice.model || uplinkDevice.mac || uplinkMac || "")
    : (uplinkMac ? escapeControl(uplinkMac) : null);

  return {
    presence,
    presenceLabel: client.active ? "Online" : "Offline",
    presenceTone: client.active ? "green" : "gray",
    connectionKind,
    connectionLabel: wired ? "Wired" : "Wireless",
    connectionDetail,
    uplinkMac,
    uplinkDevice,
    uplinkLabel,
    uplinkTarget: uplinkDevice ? unifiDeviceDestination(uplinkDevice, edges) : undefined,
  };
}

export interface ClientStatusNotice {
  key: string;
  severity?: "warning" | "critical";
  title: string;
  body: string;
}

function freshnessNotice(edgeUnifi: UnifiEdgeStatus): ClientStatusNotice | null {
  const site = edgeUnifi.site as UnifiEdgeStatus["site"] | undefined;
  const freshness = site?.freshness;
  if (freshness === "stale") {
    return {
      key: "snapshot-stale",
      severity: "warning",
      title: "Stale controller snapshot",
      body: "The last complete UniFi read is older than three refresh periods. Existing assignments remain in force until the lease expires, but controller writes are paused.",
    };
  }
  if (freshness === "expired") {
    return {
      key: "snapshot-expired",
      severity: "warning",
      title: "Expired controller snapshot",
      body: "The controller snapshot passed its maximum age. The gateway refuses DNS until a fresh complete read succeeds.",
    };
  }
  if (freshness === "missing") {
    return {
      key: "snapshot-missing",
      severity: "warning",
      title: "No complete controller read yet",
      body: "Picket has not received a complete UniFi inventory read for this gateway yet.",
    };
  }
  return null;
}

function assignmentNotice(edgeUnifi: UnifiEdgeStatus): ClientStatusNotice | null {
  if (edgeUnifi.state === "pending") {
    const waiting = edgeUnifi.waiting;
    const waitDetail = waiting
      ? ` Configuration is held back (${escapeControl(waiting.reason)}) for profiles: ${waiting.profiles.map(escapeControl).join(", ")}.`
      : "";
    return {
      key: "assignment-pending",
      title: "Assignment pending gateway activation",
      body: `Core issued an updated assignment, but this gateway has not reported applying it yet.${waitDetail}`,
    };
  }
  if (edgeUnifi.state === "expired") {
    return {
      key: "assignment-expired",
      severity: "warning",
      title: "Gateway assignment lease expired",
      body: "This gateway’s assignment lease expired and it refuses DNS until a fresh assignment is activated.",
    };
  }
  const site = edgeUnifi.site as UnifiEdgeStatus["site"] | undefined;
  if (edgeUnifi.state === "missing" && site?.freshness !== "missing") {
    return {
      key: "assignment-missing",
      severity: "warning",
      title: "No active gateway assignment",
      body: "Core has not issued an active UniFi assignment for this gateway yet.",
    };
  }
  return null;
}

/**
 * Separates gateway connectivity, controller snapshot freshness, controller write readiness,
 * and gateway assignment activation so inspectors explain the real cause without hiding usable records.
 */
export function buildClientInspectorNotices(
  edgeUnifi: UnifiEdgeStatus | undefined,
  edgeOnline: boolean | undefined,
): ClientStatusNotice[] {
  const notices: ClientStatusNotice[] = [];
  if (edgeOnline === false) {
    const hasCompleteRead = Boolean(edgeUnifi?.last_complete_read);
    notices.push({
      key: "edge-offline",
      severity: "warning",
      title: "Gateway offline",
      body: hasCompleteRead
        ? "This gateway is currently offline. Showing the last complete UniFi inventory read captured before it disconnected."
        : "This gateway is currently offline and cannot report live UniFi updates or activate changes.",
    });
  }
  if (!edgeUnifi) return notices;

  const snap = freshnessNotice(edgeUnifi);
  if (snap) notices.push(snap);

  const assign = assignmentNotice(edgeUnifi);
  if (assign) notices.push(assign);

  if (!edgeUnifi.ready && !snap) {
    const readErr = edgeUnifi.last_read?.error?.detail;
    notices.push({
      key: "controller-unready",
      severity: "warning",
      title: "Controller writes paused",
      body: readErr
        ? `The last controller read reported an error (${escapeControl(readErr)}). Inventory remains readable while writes are paused.`
        : "Picket is waiting for a valid single-site controller read before enabling writes. Existing assignments remain active.",
    });
  }
  return notices;
}

export interface ClientLogFilter {
  kind: "device" | "source_addr";
  device?: string;
  source_addr?: string;
  edge?: string;
  availableAddresses: string[];
  fallbackReason: string | null;
}

export function resolveClientLogFilter(
  row: CombinedClientRow,
  selectedAddress?: string,
): ClientLogFilter | null {
  const edge = row.edge !== "unknown" ? row.edge : undefined;
  const controllerId = row.client?.id?.trim() || row.seen?.id?.trim() || null;
  const addresses = dedupeStrings(row.observedIps, row.currentIps);
  if (controllerId) {
    return {
      kind: "device",
      device: controllerId,
      ...(edge ? { edge } : {}),
      availableAddresses: addresses,
      fallbackReason: null,
    };
  }
  const chosen =
    (selectedAddress && addresses.includes(selectedAddress) ? selectedAddress : undefined) ??
    addresses[0];
  if (!chosen) return null;
  const fallbackReason =
    addresses.length > 1
      ? `No controller ID is available for this client, so DNS activity is scoped to observed address ${chosen}. Select another observed address to inspect its traffic.`
      : `No controller ID is available for this client, so DNS activity is scoped to source address ${chosen}.`;
  return {
    kind: "source_addr",
    source_addr: chosen,
    ...(edge ? { edge } : {}),
    availableAddresses: addresses,
    fallbackReason,
  };
}

export type ClientSortColumn =
  | "name"
  | "state"
  | "connection"
  | "edge"
  | "network"
  | "protection"
  | "queries"
  | "allows";

export interface ClientSortState {
  column: ClientSortColumn;
  desc: boolean;
}

export interface ClientFilterState {
  state: "all" | "online" | "offline" | "observed";
  connection: "all" | "wired" | "wireless";
  tempAccess: "all" | "any" | "active" | "pending" | "refused";
  profile: string;
  edge: string;
}

export const DEFAULT_CLIENT_FILTERS: ClientFilterState = {
  state: "all",
  connection: "all",
  tempAccess: "all",
  profile: "all",
  edge: "all",
};

export interface ClientRowContext {
  row: CombinedClientRow;
  edgeName: string;
  netName: string;
  effective: ClientEffectiveSummary;
  connection: ClientConnectionInfo;
  allows: ClientAllowCounts;
}

export function clientSearchFields(
  row: CombinedClientRow,
  edgeNames: ReadonlyMap<string, string>,
  netNames: ReadonlyMap<string, string>,
  extra?: {
    profiles?: readonly ProfileDef[];
    connection?: ClientConnectionInfo;
    allows?: ClientAllowCounts;
  },
): string[] {
  const netLabel = row.networkId ? netNames.get(encodeNetworkKey(row.edge, row.networkId)) : "";
  const eff = extra?.profiles ? describeClientEffective(row.client, extra.profiles) : null;
  const conn = extra?.connection;
  const allows = extra?.allows;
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
    ...(eff ? [eff.tableText, eff.defaultLabel, ...eff.profileLabels] : []),
    ...(conn
      ? [
          conn.presenceLabel,
          conn.connectionLabel,
          conn.connectionDetail,
          conn.uplinkLabel,
          conn.uplinkMac,
        ]
      : []),
    ...(allows && allows.active > 0 ? ["active temporary allow"] : []),
    ...(allows && allows.pending > 0 ? ["pending temporary allow"] : []),
    ...(allows && allows.refused > 0 ? ["refused temporary allow"] : []),
  ].filter((v): v is string => typeof v === "string" && v.length > 0);
}

export function matchesClientSearch(
  row: CombinedClientRow,
  needle: string,
  edgeNames: ReadonlyMap<string, string>,
  netNames: ReadonlyMap<string, string>,
  extra?: {
    profiles?: readonly ProfileDef[];
    connection?: ClientConnectionInfo;
    allows?: ClientAllowCounts;
  },
): boolean {
  if (!needle) return true;
  return clientSearchFields(row, edgeNames, netNames, extra).some((v) => v.toLowerCase().includes(needle));
}

function matchesTempAccessFilter(allows: ClientAllowCounts, filter: ClientFilterState["tempAccess"]): boolean {
  if (filter === "all") return true;
  if (filter === "any") return allows.total > 0;
  if (filter === "active") return allows.active > 0 || allows.revokePending > 0;
  if (filter === "pending") return allows.pending > 0;
  return allows.refused > 0;
}

function matchesProfileFilter(effective: ClientEffectiveSummary, filter: string): boolean {
  if (filter === "all") return true;
  if (filter === "__unassigned__") return effective.profileIds.length === 0;
  return effective.profileIds.includes(filter);
}

export function matchesClientFilters(ctx: ClientRowContext, filters: ClientFilterState): boolean {
  if (filters.state !== "all" && ctx.connection.presence !== filters.state) return false;
  if (filters.connection !== "all" && ctx.connection.connectionKind !== filters.connection) return false;
  if (filters.edge !== "all" && ctx.row.edge !== filters.edge) return false;
  if (!matchesProfileFilter(ctx.effective, filters.profile)) return false;
  return matchesTempAccessFilter(ctx.allows, filters.tempAccess);
}

export function hasActiveClientFilters(filters: ClientFilterState): boolean {
  return (
    filters.state !== "all" ||
    filters.connection !== "all" ||
    filters.tempAccess !== "all" ||
    filters.profile !== "all" ||
    filters.edge !== "all"
  );
}

const PRESENCE_RANK: Record<ClientPresence, number> = { online: 0, offline: 1, observed: 2 };

export function compareClientRows(a: ClientRowContext, b: ClientRowContext, sort: ClientSortState): number {
  let cmp = 0;
  switch (sort.column) {
    case "name":
      cmp = a.row.name.localeCompare(b.row.name);
      break;
    case "state":
      cmp = PRESENCE_RANK[a.connection.presence] - PRESENCE_RANK[b.connection.presence];
      break;
    case "connection":
      cmp = `${a.connection.connectionLabel} ${a.connection.connectionDetail ?? ""}`.localeCompare(
        `${b.connection.connectionLabel} ${b.connection.connectionDetail ?? ""}`,
      );
      break;
    case "edge":
      cmp = a.edgeName.localeCompare(b.edgeName);
      break;
    case "network":
      cmp = a.netName.localeCompare(b.netName);
      break;
    case "protection":
      cmp = a.effective.tableText.localeCompare(b.effective.tableText);
      break;
    case "queries":
      cmp = (a.row.seen?.queries ?? -1) - (b.row.seen?.queries ?? -1);
      break;
    case "allows":
      cmp = a.allows.total - b.allows.total;
      break;
  }
  if (cmp === 0) cmp = a.row.name.localeCompare(b.row.name);
  if (cmp === 0) cmp = a.row.rowId.localeCompare(b.row.rowId);
  return sort.desc ? -cmp : cmp;
}

export function computeClientActiveSummary(opts: {
  allRows: readonly CombinedClientRow[];
  visibleRows: readonly CombinedClientRow[];
  excludedActiveCount: number;
  isFiltered: boolean;
  firstPageTotal: number | undefined;
  firstPageComplete: boolean;
  hasNextPage: boolean;
}): { activeCount: number; activeComplete: boolean } {
  const visibleActive = opts.visibleRows.filter((r) => (r.seen?.queries ?? 0) > 0).length;
  if (opts.isFiltered) {
    return {
      activeCount: visibleActive,
      activeComplete: opts.firstPageComplete && !opts.hasNextPage,
    };
  }
  const loadedActive = opts.allRows.filter((r) => (r.seen?.queries ?? 0) > 0).length;
  if (!opts.hasNextPage && opts.firstPageComplete) {
    return { activeCount: loadedActive, activeComplete: true };
  }
  const adjustedTotal =
    opts.firstPageTotal !== undefined
      ? Math.max(loadedActive, opts.firstPageTotal - opts.excludedActiveCount)
      : loadedActive;
  return {
    activeCount: adjustedTotal,
    activeComplete: false,
  };
}

export function formatClientsFooter(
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

export function connectedClientsForDevice(
  device: UnifiDeviceView,
  clients: readonly UnifiClientView[] | undefined,
): UnifiClientView[] {
  const devMac = device.mac?.trim().toLowerCase();
  if (!devMac || !clients) return [];
  return clients
    .filter((c) => {
      if (c.edge !== device.edge) return false;
      const ap = c.uplink?.ap_mac?.trim().toLowerCase();
      const sw = c.uplink?.switch_mac?.trim().toLowerCase();
      return ap === devMac || sw === devMac;
    })
    .sort((a, b) => {
      if (a.active !== b.active) return a.active ? -1 : 1;
      const nameA = a.name || a.hostname || a.mac || "";
      const nameB = b.name || b.hostname || b.mac || "";
      return nameA.localeCompare(nameB);
    });
}

export interface VerifiedDeviceLink {
  page: "clients" | "unifi";
  id: string;
  label: string;
  meta: string;
}

/**
 * Resolves a verified destination for a refused temporary allow (matching strictly within one edge
 * by controller ID or case-insensitive MAC; never guessing from IP addresses).
 */
export function resolveRefusedAllowDeviceTarget(opts: {
  edgeId: string | undefined;
  deviceId: string | null | undefined;
  deviceMac: string | null | undefined;
  knownDevices: readonly KnownDevice[] | undefined;
  edges: readonly EdgeView[] | undefined;
}): VerifiedDeviceLink | null {
  const { edgeId, deviceId, deviceMac, knownDevices, edges } = opts;
  if (!edgeId || !knownDevices || (!deviceId && !deviceMac)) return null;
  const lowerMac = deviceMac?.trim().toLowerCase() ?? "";
  const match = knownDevices.find(
    (d) =>
      d.edge === edgeId &&
      ((deviceId && d.id === deviceId) || (lowerMac && d.mac.trim().toLowerCase() === lowerMac)),
  );
  if (!match) return null;
  if (match.unifi_device) {
    const edge = edges?.find((e) => e.id === match.edge);
    const isPrimaryGateway = Boolean(edge?.gateway_id && edge.gateway_id === match.id);
    return {
      page: "unifi",
      id: isPrimaryGateway ? match.edge : unifiDeviceRowId(match),
      label: escapeControl(match.name || match.mac || match.id),
      meta: isPrimaryGateway ? "Gateway" : "UniFi device",
    };
  }
  return {
    page: "clients",
    id: unifiClientRowId(match),
    label: escapeControl(match.name || match.mac || match.id),
    meta: "Client device",
  };
}

export interface CrossInventoryCandidate {
  known: KnownDevice;
  destination: VerifiedDeviceLink;
  edgeLabel: string;
}

export type CrossInventoryResolution =
  | { kind: "unique"; target: CrossInventoryCandidate }
  | { kind: "ambiguous"; candidates: CrossInventoryCandidate[] }
  | { kind: "not_found" };

/**
 * Resolves `/devices/<id>` (optionally scoped by `?edge=`) against Core's `known-devices`
 * without ever guessing when the same controller ID or MAC exists on multiple gateways.
 */
export function resolveCrossInventoryDevice(
  rawId: string,
  edgeFilter: string | undefined,
  knownDevices: readonly KnownDevice[],
  edges: readonly EdgeView[] | undefined,
): CrossInventoryResolution {
  const trimmed = rawId.trim();
  if (!trimmed) return { kind: "not_found" };
  const lower = trimmed.toLowerCase();
  const edgeNames = new Map((edges ?? []).map((e) => [e.id ?? "", escapeControl(e.name || e.id || "")]));
  const matches = knownDevices.filter((d) => {
    if (edgeFilter && d.edge !== edgeFilter) return false;
    return d.id === trimmed || d.mac.trim().toLowerCase() === lower;
  });
  if (matches.length === 0) return { kind: "not_found" };
  const candidates: CrossInventoryCandidate[] = matches.map((known) => {
    const edge = edges?.find((e) => e.id === known.edge);
    const isPrimaryGateway = Boolean(known.unifi_device && edge?.gateway_id && edge.gateway_id === known.id);
    let destination: VerifiedDeviceLink;
    if (known.unifi_device) {
      destination = {
        page: "unifi",
        id: isPrimaryGateway ? known.edge : unifiDeviceRowId(known),
        label: escapeControl(known.name || known.mac || known.id),
        meta: isPrimaryGateway ? "Gateway" : "UniFi device",
      };
    } else {
      destination = {
        page: "clients",
        id: unifiClientRowId(known),
        label: escapeControl(known.name || known.mac || known.id),
        meta: "Client device",
      };
    }
    return {
      known,
      destination,
      edgeLabel: edgeNames.get(known.edge) || escapeControl(known.edge),
    };
  });
  if (candidates.length === 1 && candidates[0]) {
    return { kind: "unique", target: candidates[0] };
  }
  return { kind: "ambiguous", candidates };
}
