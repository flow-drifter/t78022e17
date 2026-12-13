import type { components } from "@/api/schema";
import type { ClientDef, ProfileDef, SeenDevice } from "@/api/types";
import { normalizeMac } from "./mac";

// Which protection a device gets (DESIGN §4; #123 "effective protection"), as core states it
// (API-NEEDS A-4): each seen device's `configured` (the profile a plain request gets by the
// configuration now, and why: its client entry by MAC or by range, the default, or none), and a
// device's own page reads `GET /devices/{key}/protection` for what its records show, with how
// the edge chose each profile (a listener endpoint included). The client the query log last
// attributed the device to is evidence beside it, never the answer. What an unsaved change does
// to the seen devices is core's answer too (`POST /config/impact`, `devices_changed`).

function parseV4(a: string): number | null {
  const p = a.split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    if (!/^\d{1,3}$/.test(x) || Number(x) > 255) return null;
    n = n * 256 + Number(x);
  }
  return n;
}

function parseV6(a: string): bigint | null {
  if (!/^[0-9a-f:]+$/i.test(a) || !a.includes(":")) return null;
  const halves = a.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? head.length !== 8 : missing < 1) return null;
  const groups = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...tail];
  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  return n;
}

/** Whether an address is in a source range: one address, or a CIDR prefix, of the same family. */
export function inRange(address: string, range: string): boolean {
  const [net = "", len] = range.trim().split("/");
  const a4 = parseV4(address);
  const n4 = parseV4(net);
  if (a4 !== null && n4 !== null) {
    const bits = len === undefined ? 32 : Number(len);
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    if (bits === 0) return true;
    const shift = 2 ** (32 - bits);
    return Math.floor(a4 / shift) === Math.floor(n4 / shift);
  }
  const a6 = parseV6(address);
  const n6 = parseV6(net);
  if (a6 !== null && n6 !== null) {
    const bits = len === undefined ? 128 : Number(len);
    if (!Number.isInteger(bits) || bits < 0 || bits > 128) return false;
    const shift = BigInt(128 - bits);
    return a6 >> shift === n6 >> shift;
  }
  return false;
}

export type ProfileSource = "client" | "default" | "none";

export interface Protection {
  /** The client entry that names the device by the current configuration, if any. */
  entry: ClientDef | null;
  /** How the entry was found. */
  matchedBy: "mac" | "source_range" | null;
  /** The profile the client list and the default give; null when queries are refused. */
  profileId: string | null;
  profile: ProfileDef | null;
  source: ProfileSource;
  /** The client the query log last attributed the device's queries to (evidence, not configuration). */
  loggedClient: string | null;
  /** Whether that agrees with `entry`. False after an edit the device's queries have not met yet, or when core matched differently. */
  agrees: boolean;
}

type DeviceLike = Pick<SeenDevice, "key" | "mac" | "addresses" | "client">;

/** The client entry that names the device by the list as it is now: the first by MAC, else the first by source range. */
export function clientEntryFor(device: Omit<DeviceLike, "client">, clients: ClientDef[]): { entry: ClientDef; matchedBy: "mac" | "source_range" } | null {
  const mac = device.mac ? normalizeMac(device.mac) : normalizeMac(device.key);
  if (mac) {
    const byMac = clients.find((c) => (c.macs ?? []).some((m) => normalizeMac(m) === mac));
    if (byMac) return { entry: byMac, matchedBy: "mac" };
  }
  const byRange = clients.find((c) => (c.source_ips ?? []).some((r) => device.addresses.some((a) => inRange(a, r))));
  return byRange ? { entry: byRange, matchedBy: "source_range" } : null;
}

export type Configured = SeenDevice["configured"];

/** Core's answer (`configured`) as a protection, with the client entry and the profile it names. */
export function protectionOf(c: Configured, loggedClient: string | null, clients: ClientDef[], profiles: ProfileDef[]): Protection {
  const entry = c.client ? (clients.find((x) => x.name === c.client) ?? null) : null;
  const byEntry = c.reason === "client_mac" || c.reason === "client_range";
  const profileId = c.profile ?? null;
  return {
    entry,
    matchedBy: c.reason === "client_mac" ? "mac" : c.reason === "client_range" ? "source_range" : null,
    profileId,
    profile: profiles.find((p) => p.id === profileId) ?? null,
    source: byEntry ? "client" : c.reason === "default" ? "default" : "none",
    loggedClient,
    agrees: loggedClient === (c.client ?? null),
  };
}

/** A device's protection: core's `configured` when the device carries it, else worked out from the configuration as it is. */
export function protectionFor(device: DeviceLike & { configured?: Configured }, clients: ClientDef[], profiles: ProfileDef[], defaultProfile: string | null | undefined): Protection {
  if (device.configured) return protectionOf(device.configured, device.client ?? null, clients, profiles);
  const found = clientEntryFor(device, clients);
  const fromEntry = found?.entry.profile ?? null;
  const profileId = fromEntry ?? defaultProfile ?? null;
  const loggedClient = device.client ?? null;
  return {
    entry: found?.entry ?? null,
    matchedBy: found?.matchedBy ?? null,
    profileId,
    profile: profiles.find((p) => p.id === profileId) ?? null,
    source: fromEntry ? "client" : defaultProfile ? "default" : "none",
    loggedClient,
    agrees: loggedClient === (found?.entry.name ?? null),
  };
}

export type DevicesChanged = NonNullable<components["schemas"]["Affected"]["devices_changed"]>;

/** A configured profile in words: "profile p1 (client entry tablet)", "the default profile (p1)", "no profile". */
export function configuredText(c: Configured): string {
  if (c.reason === "unifi_assignment") return "the UniFi assignment on the serving edge";
  if (!c.profile) return "no profile";
  if (c.reason === "default") return `the default profile (${c.profile})`;
  return c.client ? `profile ${c.profile} (client entry ${c.client})` : `profile ${c.profile}`;
}

/**
 * Core's answer to which seen devices a proposed change moves (`devices_changed`), as a line of an
 * impact note. `except` leaves out the device the note already speaks of.
 */
export function devicesChangedLine(changed: DevicesChanged, label: (key: string) => string, except?: string): string {
  const items = changed.items.filter((d) => d.key !== except);
  const days = Math.round(changed.window_s / 86_400);
  const other = except ? "other " : "";
  const partial = changed.complete ? "" : " Not every seen device was read, so there may be more.";
  if (items.length === 0) return changed.complete ? `No ${other}device seen in the last ${days} days changes protection.` : `No ${other}device among those read from the last ${days} days changes protection; not every seen device was read.`;
  const shown = items.slice(0, 5).map((d) => `${label(d.key)} from ${configuredText(d.before)} to ${configuredText(d.after)}`);
  const more = items.length > 5 ? `, and ${items.length - 5} more` : "";
  return `${items.length} ${other}seen ${items.length === 1 ? "device changes" : "devices change"} protection: ${shown.join("; ")}${more}.${partial}`;
}

/** The seen devices that get a profile through a client entry or as the default, as core says (`configured`). */
export function devicesUsingProfile<T extends { configured?: SeenDevice["configured"] | null }>(profileId: string, devices: T[]): T[] {
  return devices.filter((d) => d.configured?.profile === profileId);
}

/** Core's answer to a preview (`POST /config/impact`) as one line: the seen devices it moves, or why that is not known. */
export function impactLine(q: { data?: components["schemas"]["Impact"]; error: unknown }, label: (key: string) => string, except?: string): string {
  if (q.error) return "Which seen devices this changes could not be read.";
  if (!q.data) return "Which seen devices this changes is not known yet.";
  if (q.data.refusal) return `Core would refuse it: ${q.data.refusal.message}`;
  // Null: the change touches nothing that selects a device's profile.
  const changed = q.data.affected.devices_changed;
  return changed ? devicesChangedLine(changed, label, except) : "It changes no device's protection.";
}
