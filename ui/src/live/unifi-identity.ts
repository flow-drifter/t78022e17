import type { EdgeView, KnownDevice, ProfileMember, UnifiDeviceView } from "@/api/types";

const UNIFI_DEVICE_PREFIX = "dev:";

export function encodeClientKey(edge: string, key: string): string {
  return `${edge}|${key}`;
}

export function decodeClientKey(raw: string): { edge: string; key: string } | null {
  const sep = raw.indexOf("|");
  if (sep <= 0 || sep === raw.length - 1) return null;
  return { edge: raw.slice(0, sep), key: raw.slice(sep + 1) };
}

export function unifiClientKey(client: {
  id?: string | null;
  mac?: string | null;
  ips?: readonly string[] | null;
}): string {
  const id = client.id?.trim();
  if (id) return id;
  const mac = client.mac?.trim().toLowerCase();
  if (mac) return mac;
  return client.ips?.[0]?.trim() || "";
}

export function unifiClientRowId(client: {
  edge: string;
  id?: string | null;
  mac?: string | null;
  ips?: readonly string[] | null;
}): string {
  return encodeClientKey(client.edge, unifiClientKey(client));
}

export function encodeUnifiDeviceId(edge: string, id: string): string {
  return `${UNIFI_DEVICE_PREFIX}${edge}:${id}`;
}

export function decodeUnifiDeviceId(raw: string): { edge: string; id: string } | null {
  if (!raw.startsWith(UNIFI_DEVICE_PREFIX)) return null;
  const rest = raw.slice(UNIFI_DEVICE_PREFIX.length);
  const sep = rest.indexOf(":");
  if (sep <= 0 || sep === rest.length - 1) return null;
  return { edge: rest.slice(0, sep), id: rest.slice(sep + 1) };
}

export function unifiDeviceKey(device: { id?: string | null; mac?: string | null }): string {
  const id = device.id?.trim();
  if (id) return id;
  return device.mac?.trim().toLowerCase() || "";
}

export function unifiDeviceRowId(device: {
  edge: string;
  id?: string | null;
  mac?: string | null;
}): string {
  return encodeUnifiDeviceId(device.edge, unifiDeviceKey(device));
}

export function findUnifiDevice(
  devices: readonly UnifiDeviceView[] | undefined,
  edgeId: string,
  deviceId: string,
): UnifiDeviceView | undefined {
  if (!devices) return undefined;
  const exact = devices.find((d) => d.edge === edgeId && unifiDeviceKey(d) === deviceId);
  if (exact) return exact;
  const normalized = deviceId.trim().toLowerCase();
  return devices.find((d) => d.edge === edgeId && d.mac?.trim().toLowerCase() === normalized);
}

export function profileMemberTarget(
  member: Pick<ProfileMember, "edge" | "kind" | "id" | "mac">,
): { page: "clients" | "unifi"; id: string } {
  if (member.kind === "device_tag") {
    return { page: "unifi", id: unifiDeviceRowId(member) };
  }
  return { page: "clients", id: unifiClientRowId(member) };
}

export interface VerifiedDeviceTarget {
  page: "clients" | "unifi";
  id: string;
  label: string;
  meta: string;
}

const MAC_PATTERN = /^[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}$/i;

export function normalizedMac(value: string | null | undefined): string | null {
  const trimmed = value?.trim();
  if (!trimmed || !MAC_PATTERN.test(trimmed)) return null;
  return trimmed.toLowerCase().replaceAll("-", ":");
}

function matchKnownDeviceOnEdge(
  onEdge: readonly KnownDevice[],
  deviceId: string | null,
  mac: string | null,
): KnownDevice | null {
  if (deviceId) {
    const byId = onEdge.filter((d) => d.id === deviceId);
    if (byId.length !== 1) return null;
    const candidate = byId[0];
    if (!candidate) return null;
    const candidateMac = normalizedMac(candidate.mac);
    if (mac && candidateMac && candidateMac !== mac) return null;
    return candidate;
  }
  if (!mac) return null;
  const byMac = onEdge.filter((d) => normalizedMac(d.mac) === mac);
  return byMac.length === 1 ? (byMac[0] ?? null) : null;
}

export function formatVerifiedDeviceTarget(
  matched: KnownDevice,
  edgeId: string,
  edges?: readonly EdgeView[],
): VerifiedDeviceTarget {
  const defaultLabel = matched.name?.trim() || matched.mac || matched.id;
  if (!matched.unifi_device) {
    return {
      page: "clients",
      id: encodeClientKey(edgeId, matched.id),
      label: defaultLabel,
      meta: "Client device",
    };
  }
  const edge = edges?.find((e) => e.id === edgeId);
  if (edge?.gateway_id && edge.gateway_id === matched.id) {
    return {
      page: "unifi",
      id: edgeId,
      label: edge.name || matched.name?.trim() || edgeId,
      meta: "Gateway",
    };
  }
  return {
    page: "unifi",
    id: encodeUnifiDeviceId(edgeId, matched.id),
    label: defaultLabel,
    meta: "UniFi device",
  };
}

/**
 * Resolves a verified console destination for a device recorded on a specific gateway.
 * Checks gateway and device identity together without matching by display name or across gateways.
 * Returns null when the device is deleted, unknown, or ambiguous so callers keep the recorded label.
 */
export function resolveVerifiedDeviceTarget(params: {
  edgeId: string | null | undefined;
  deviceId?: string | null;
  mac?: string | null;
  knownDevices: readonly KnownDevice[] | undefined;
  edges?: readonly EdgeView[];
}): VerifiedDeviceTarget | null {
  const edgeId = params.edgeId?.trim();
  if (!edgeId || !params.knownDevices || params.knownDevices.length === 0) return null;

  const deviceId = params.deviceId?.trim() || null;
  const mac = normalizedMac(params.mac);
  if (!deviceId && !mac) return null;

  const onEdge = params.knownDevices.filter((d) => d.edge === edgeId);
  const matched = onEdge.length > 0 ? matchKnownDeviceOnEdge(onEdge, deviceId, mac) : null;
  return matched ? formatVerifiedDeviceTarget(matched, edgeId, params.edges) : null;
}

export type UniqueDeviceResolution =
  | { status: "matched"; target: VerifiedDeviceTarget }
  | { status: "ambiguous"; count: number; gatewayCount: number }
  | { status: "unmatched" };

export type KnownDevicesByMac = ReadonlyMap<string, readonly KnownDevice[]>;

/** Builds a normalized-MAC index so cross-edge views resolve many rows without scanning repeatedly. */
export function indexKnownDevicesByMac(
  knownDevices: readonly KnownDevice[] | undefined,
): KnownDevicesByMac {
  const byMac = new Map<string, KnownDevice[]>();
  if (!knownDevices) return byMac;
  for (const device of knownDevices) {
    const mac = normalizedMac(device.mac);
    if (!mac) continue;
    const list = byMac.get(mac);
    if (list) list.push(device);
    else byMac.set(mac, [device]);
  }
  return byMac;
}

/**
 * Resolves a device key from cross-edge views (such as profile reach rows, which carry a MAC or
 * source address without a gateway ID) only when it is a MAC that uniquely matches one known
 * UniFi client or device across all gateways. Ambiguous or non-MAC keys never link.
 */
export function resolveUniqueKnownDeviceByMac(
  rawDevice: string | null | undefined,
  knownDevices: readonly KnownDevice[] | KnownDevicesByMac | undefined,
  edges?: readonly EdgeView[],
): UniqueDeviceResolution {
  const mac = normalizedMac(rawDevice);
  if (!mac || !knownDevices) return { status: "unmatched" };
  const matches: readonly KnownDevice[] =
    "get" in knownDevices
      ? (knownDevices.get(mac) ?? [])
      : knownDevices.filter((d) => normalizedMac(d.mac) === mac);
  if (matches.length === 0) return { status: "unmatched" };
  if (matches.length > 1) {
    const gatewayCount = new Set(matches.map((d) => d.edge)).size;
    return { status: "ambiguous", count: matches.length, gatewayCount };
  }
  const matched = matches[0];
  if (!matched) return { status: "unmatched" };
  return { status: "matched", target: formatVerifiedDeviceTarget(matched, matched.edge, edges) };
}
