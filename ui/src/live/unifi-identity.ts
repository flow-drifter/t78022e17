import type { ProfileMember, UnifiDeviceView } from "@/api/types";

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
