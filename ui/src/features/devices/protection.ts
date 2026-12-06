import type { ClientDef, NetworkDef, ProfileDef, SeenDevice, SourceRef } from "@/api/types";
import { EVERYONE, expandSources, isEveryone } from "@/features/networks/model";
import { normalizeMac, normalizeMacKey } from "./mac";

// Which protection a device gets (DESIGN §4; #123 "effective protection"), as core states it
// (API-NEEDS A-4): each seen device's `configured` (the profile a plain request gets by the
// configuration now, and why: its client entry by MAC or by range, the default, or none), and a
// device's own page reads `GET /devices/{key}/protection` for what its records show, with how
// the edge chose each profile (a listener endpoint included). The client the query log last
// attributed the device to is evidence beside it, never the answer. The local matcher stays for
// what core cannot know: which devices an unsaved client entry or pending edit would reach,
// following edge/core's MAC, longest-prefix, first-owner tie, and profile-fallthrough rules.

export type ParsedIp = { family: 4; value: number } | { family: 6; value: bigint };

export interface ParsedRange {
  family: 4 | 6;
  network: number | bigint;
  prefixLen: number;
  /** Canonical prefix key after truncating host bits and folding IPv4-mapped IPv6 (>= /96). */
  key: string;
}

function parseV4(a: string): number | null {
  const p = a.split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(x) || Number(x) > 255) return null;
    n = n * 256 + Number(x);
  }
  return n;
}

function parseV6(a: string): bigint | null {
  if (!/^[0-9a-f:.]+$/i.test(a) || !a.includes(":")) return null;
  const halves = a.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  // Optional embedded IPv4 in the final segment (e.g. `::ffff:192.168.1.5`).
  const lastList = halves.length === 2 ? (tail.length > 0 ? tail : null) : head;
  const lastSeg = lastList && lastList.length > 0 ? lastList[lastList.length - 1] : undefined;
  if (lastList && lastSeg !== undefined && lastSeg.includes(".")) {
    lastList.pop();
    const v4 = parseV4(lastSeg);
    if (v4 === null) return null;
    lastList.push(((v4 >>> 16) & 0xffff).toString(16), (v4 & 0xffff).toString(16));
  }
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

/** Parses an IPv4 or IPv6 address, folding IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4 as core/edge do. */
export function parseIp(address: string): ParsedIp | null {
  const s = address.trim();
  const v4 = parseV4(s);
  if (v4 !== null) return { family: 4, value: v4 };
  const v6 = parseV6(s);
  if (v6 === null) return null;
  if (v6 >> 32n === 0xffffn) return { family: 4, value: Number(v6 & 0xffffffffn) };
  return { family: 6, value: v6 };
}

/**
 * Parses an address range (CIDR or bare address), truncating host bits and folding IPv4-mapped
 * IPv6 ranges (`>= /96`) to IPv4, matching edge's `parse_range` and core's `net_of`.
 * Rejects incomplete prefixes (`192.168.1.0/`), extra `/` components, and malformed addresses.
 */
export function parseRange(range: string): ParsedRange | null {
  const parts = range.trim().split("/");
  if (parts.length > 2) return null;
  const [addr = "", len] = parts;
  if (!addr) return null;
  if (len !== undefined && !/^\d{1,3}$/.test(len)) return null;
  const v4 = parseV4(addr);
  if (v4 !== null) {
    const bits = len === undefined ? 32 : Number(len);
    if (bits > 32) return null;
    const network = bits === 0 ? 0 : (v4 & ((0xffffffff << (32 - bits)) >>> 0)) >>> 0;
    return { family: 4, network, prefixLen: bits, key: `4:${network}/${bits}` };
  }
  const v6 = parseV6(addr);
  if (v6 !== null) {
    const bits = len === undefined ? 128 : Number(len);
    if (bits > 128) return null;
    const shift = BigInt(128 - bits);
    const network = bits === 0 ? 0n : (v6 >> shift) << shift;
    if (bits >= 96 && network >> 32n === 0xffffn) {
      const v4Net = Number(network & 0xffffffffn);
      const v4Bits = bits - 96;
      return { family: 4, network: v4Net, prefixLen: v4Bits, key: `4:${v4Net}/${v4Bits}` };
    }
    return { family: 6, network, prefixLen: bits, key: `6:${network}/${bits}` };
  }
  return null;
}

function rangeContains(range: ParsedRange, ip: ParsedIp): boolean {
  if (range.family !== ip.family) return false;
  if (range.family === 4) {
    if (range.prefixLen === 0) return true;
    const mask = (0xffffffff << (32 - range.prefixLen)) >>> 0;
    return (((ip.value as number) & mask) >>> 0) === range.network;
  }
  if (range.prefixLen === 0) return true;
  const shift = BigInt(128 - range.prefixLen);
  return (((ip.value as bigint) >> shift) << shift) === range.network;
}

/** Whether an address is in a source range: one address, or a CIDR prefix, of the same family. */
export function inRange(address: string, range: string): boolean {
  const ip = parseIp(address);
  const net = parseRange(range);
  return ip !== null && net !== null && rangeContains(net, ip);
}

export type ProfileSource = "client" | "default" | "none";

export interface Protection {
  /** The client entry that gives the profile (or names the device when no entry supplies a profile), if any. */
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

/** The device's own normalized MAC address, never misreading an IPv6 address or client name as one. */
export function deviceMac(device: Pick<DeviceLike, "key" | "mac">): string | null {
  if (device.mac) return normalizeMac(device.mac);
  return normalizeMacKey(device.key);
}

function deviceIps(device: Pick<DeviceLike, "key" | "addresses">): ParsedIp[] {
  const out: ParsedIp[] = [];
  const seen = new Set<string>();
  const add = (raw: string) => {
    const parsed = parseIp(raw);
    if (!parsed) return;
    const k = `${parsed.family}:${parsed.value}`;
    if (seen.has(k)) return;
    seen.add(k);
    out.push(parsed);
  };
  for (const a of device.addresses) add(a);
  if (out.length === 0) add(device.key);
  return out;
}

interface CompiledClients {
  clients: readonly ClientDef[];
  /** Normalized MAC -> index of the first client listing it. */
  macOwner: Map<string, number>;
  /** Owned canonical prefixes: each prefix belongs solely to the first client listing it. */
  ranges: { net: ParsedRange; index: number }[];
}

function compileClients(clients: readonly ClientDef[]): CompiledClients {
  const macOwner = new Map<string, number>();
  const seenPrefixes = new Set<string>();
  const ranges: { net: ParsedRange; index: number }[] = [];
  for (let i = 0; i < clients.length; i++) {
    const c = clients[i];
    if (!c) continue;
    for (const m of c.macs ?? []) {
      const norm = normalizeMac(m);
      if (norm && !macOwner.has(norm)) macOwner.set(norm, i);
    }
    for (const r of c.source_ips ?? []) {
      const net = parseRange(r);
      if (net && !seenPrefixes.has(net.key)) {
        seenPrefixes.add(net.key);
        ranges.push({ net, index: i });
      }
    }
  }
  return { clients, macOwner, ranges };
}

/** Client indices whose owned source ranges contain `ip`, most specific prefix first, ties by list order. */
function rangeMatchesForIp(compiled: CompiledClients, ip: ParsedIp): { index: number; prefixLen: number }[] {
  const bestByClient = new Map<number, number>();
  for (const { net, index } of compiled.ranges) {
    if (!rangeContains(net, ip)) continue;
    const prev = bestByClient.get(index);
    if (prev === undefined || net.prefixLen > prev) bestByClient.set(index, net.prefixLen);
  }
  return [...bestByClient.entries()]
    .map(([index, prefixLen]) => ({ index, prefixLen }))
    .sort((a, b) => b.prefixLen - a.prefixLen || a.index - b.index);
}

export interface SelectionContext {
  profiles?: readonly ProfileDef[];
  networks?: readonly NetworkDef[];
}

const DEFAULT_SOURCES: SourceRef[] = [{ network: EVERYONE }];

function profileUsable(
  profileId: string | null | undefined,
  mac: string | null,
  ip: ParsedIp | null,
  clients: readonly ClientDef[],
  ctx?: SelectionContext,
): boolean {
  if (!profileId) return false;
  if (!ctx?.profiles) return true;
  const profile = ctx.profiles.find((p) => p.id === profileId);
  if (!profile) return false;
  const refs = profile.admitted_sources ?? DEFAULT_SOURCES;
  if (isEveryone(refs)) return true;
  if (!ctx.networks) return true;
  const expanded = expandSources(refs, ctx.networks, clients);
  let admitsAllV4 = false;
  let admitsAllV6 = false;
  for (const s of expanded) {
    const net = parseRange(s);
    if (net) {
      if (net.prefixLen === 0) {
        if (net.family === 4) admitsAllV4 = true;
        else admitsAllV6 = true;
      }
      if (ip !== null && rangeContains(net, ip)) return true;
      continue;
    }
    const m = normalizeMacKey(s.trim());
    if (m) {
      if (mac !== null && m === mac) return true;
      continue;
    }
    for (const c of clients) {
      if (c.name !== s) continue;
      if (mac !== null && (c.macs ?? []).some((cm) => normalizeMac(cm) === mac)) return true;
      if (
        ip !== null &&
        (c.source_ips ?? []).some((cr) => {
          const cnet = parseRange(cr);
          return cnet !== null && rangeContains(cnet, ip);
        })
      ) {
        return true;
      }
    }
  }
  return ip === null && admitsAllV4 && admitsAllV6;
}

export interface SelectionOutcome {
  /** The client that names the device (`$client` / `$ctag`): MAC first, else most specific range, even if names-only. */
  naming: { index: number; entry: ClientDef; matchedBy: "mac" | "source_range" } | null;
  /** The effective profile chosen; null when no profile admits the device. */
  profileId: string | null;
  source: ProfileSource;
  /** The client supplying `profileId`, when `source === "client"`. */
  profileClient: { index: number; entry: ClientDef; matchedBy: "mac" | "source_range" } | null;
}

function evaluateAt(
  compiled: CompiledClients,
  mac: string | null,
  ip: ParsedIp | null,
  defaultProfile: string | null | undefined,
  ctx?: SelectionContext,
): SelectionOutcome {
  const macIdx = mac !== null ? compiled.macOwner.get(mac) : undefined;
  const rangeMatches = ip !== null ? rangeMatchesForIp(compiled, ip) : [];

  const macClient = macIdx !== undefined ? compiled.clients[macIdx] : undefined;
  let naming: SelectionOutcome["naming"] = null;
  if (macIdx !== undefined && macClient) {
    naming = { index: macIdx, entry: macClient, matchedBy: "mac" };
  } else {
    const first = rangeMatches[0];
    const firstClient = first ? compiled.clients[first.index] : undefined;
    if (first && firstClient) {
      naming = { index: first.index, entry: firstClient, matchedBy: "source_range" };
    }
  }

  if (macIdx !== undefined && macClient && macClient.profile && profileUsable(macClient.profile, mac, ip, compiled.clients, ctx)) {
    return {
      naming,
      profileId: macClient.profile,
      source: "client",
      profileClient: { index: macIdx, entry: macClient, matchedBy: "mac" },
    };
  }
  for (const { index } of rangeMatches) {
    const c = compiled.clients[index];
    if (c && c.profile && profileUsable(c.profile, mac, ip, compiled.clients, ctx)) {
      return {
        naming,
        profileId: c.profile,
        source: "client",
        profileClient: { index, entry: c, matchedBy: "source_range" },
      };
    }
  }
  if (defaultProfile && profileUsable(defaultProfile, mac, ip, compiled.clients, ctx)) {
    return {
      naming,
      profileId: defaultProfile,
      source: "default",
      profileClient: null,
    };
  }
  return {
    naming,
    profileId: null,
    source: "none",
    profileClient: null,
  };
}

function namingForCompiled(device: Omit<DeviceLike, "client">, compiled: CompiledClients): { entry: ClientDef; matchedBy: "mac" | "source_range" } | null {
  const mac = deviceMac(device);
  if (mac !== null) {
    const idx = compiled.macOwner.get(mac);
    const entry = idx !== undefined ? compiled.clients[idx] : undefined;
    if (entry) return { entry, matchedBy: "mac" };
  }
  for (const ip of deviceIps(device)) {
    const first = rangeMatchesForIp(compiled, ip)[0];
    const entry = first ? compiled.clients[first.index] : undefined;
    if (entry) return { entry, matchedBy: "source_range" };
  }
  return null;
}

/**
 * The client entry that names the device by the edge's rules: first listing its MAC, else the
 * most specific source range (first owner on identical canonical prefixes).
 */
export function clientEntryFor(device: Omit<DeviceLike, "client">, clients: readonly ClientDef[]): { entry: ClientDef; matchedBy: "mac" | "source_range" } | null {
  return namingForCompiled(device, compileClients(clients));
}

function evaluateDeviceCompiled(
  device: Omit<DeviceLike, "client">,
  compiled: CompiledClients,
  defaultProfile: string | null | undefined,
  ctx?: SelectionContext,
): SelectionOutcome {
  const mac = deviceMac(device);
  const ips = deviceIps(device);
  if (ips.length === 0) return evaluateAt(compiled, mac, null, defaultProfile, ctx);
  // Check the first address that yields a client match (newest-seen first, matching core's last_ip);
  // otherwise evaluate the newest-seen address against default admission.
  for (const ip of ips) {
    const out = evaluateAt(compiled, mac, ip, defaultProfile, ctx);
    if (out.profileClient !== null || out.naming !== null) return out;
  }
  const firstIp = ips[0] ?? null;
  return evaluateAt(compiled, mac, firstIp, defaultProfile, ctx);
}

/** Core's `configured` answer worked out from the client list, default profile and optional admission context. */
export function configuredSelection(
  device: Omit<DeviceLike, "client">,
  clients: readonly ClientDef[],
  defaultProfile: string | null | undefined,
  ctx?: SelectionContext,
): SeenDevice["configured"] {
  const out = evaluateDeviceCompiled(device, compileClients(clients), defaultProfile, ctx);
  if (out.source === "client" && out.profileClient) {
    return {
      profile: out.profileId,
      reason: out.profileClient.matchedBy === "mac" ? "client_mac" : "client_range",
      client: out.profileClient.entry.name ?? null,
    };
  }
  return {
    profile: out.profileId,
    reason: out.source,
    client: out.naming?.entry.name ?? null,
  };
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

/** A device's protection: core's `configured` when the device carries it, else worked out by edge/core selection rules. */
export function protectionFor(
  device: DeviceLike & { configured?: Configured },
  clients: ClientDef[],
  profiles: ProfileDef[],
  defaultProfile: string | null | undefined,
  networks?: readonly NetworkDef[],
): Protection {
  if (device.configured) return protectionOf(device.configured, device.client ?? null, clients, profiles);
  const ctx = profiles.length > 0 ? { profiles, networks } : undefined;
  const out = evaluateDeviceCompiled(device, compileClients(clients), defaultProfile, ctx);
  const effectiveEntry = out.profileClient ?? out.naming;
  const loggedClient = device.client ?? null;
  return {
    entry: effectiveEntry?.entry ?? null,
    matchedBy: effectiveEntry?.matchedBy ?? null,
    profileId: out.profileId,
    profile: profiles.find((p) => p.id === out.profileId) ?? null,
    source: out.source,
    loggedClient,
    agrees: loggedClient === (effectiveEntry?.entry.name ?? null),
  };
}

export function devicesOf(entry: Pick<ClientDef, "name" | "macs" | "source_ips">, devices: SeenDevice[], clients: ClientDef[]): SeenDevice[] {
  const compiled = compileClients(clients);
  return devices.filter((d) => namingForCompiled(d, compiled)?.entry.name === entry.name);
}

/** The seen devices that get a profile through a client entry or as the default, as core says (`configured`). */
export function devicesUsingProfile<T extends { configured?: SeenDevice["configured"] | null }>(profileId: string, devices: T[]): T[] {
  return devices.filter((d) => d.configured?.profile === profileId);
}

/** Places `draft` in its intended list position: in place of `saved`, or appended when creating a new client. */
export function clientsWithDraft(
  clients: readonly ClientDef[],
  draft: ClientDef,
  saved?: ClientDef,
): { list: ClientDef[]; draftIndex: number } {
  if (saved !== undefined) {
    const idx = clients.findIndex((c) => c.name === saved.name);
    if (idx !== -1) {
      const list = clients.slice();
      list[idx] = draft;
      return { list, draftIndex: idx };
    }
    if (typeof saved.position === "number") {
      const at = Math.max(0, Math.min(saved.position, clients.length));
      const list = clients.slice();
      list.splice(at, 0, draft);
      return { list, draftIndex: at };
    }
  }
  return { list: [...clients, draft], draftIndex: clients.length };
}

export type ShadowReason = "mac" | "more_specific_range" | "earlier";

export interface DraftNamedDevice {
  device: SeenDevice;
  matchedBy: "mac" | "source_range";
  outcome: SelectionOutcome;
  before: SelectionOutcome | null;
}

export interface DraftProfileOnlyDevice {
  device: SeenDevice;
  namedBy: ClientDef;
  outcome: SelectionOutcome;
}

export interface DraftShadowedDevice {
  device: SeenDevice;
  winner: ClientDef;
  reason: ShadowReason;
}

export interface ClientDraftImpact {
  draftIndex: number;
  /** Seen devices the draft names (wins naming by MAC or most specific source range). */
  named: DraftNamedDevice[];
  /** Seen devices named by another entry with no usable profile, to which the draft still supplies its profile via fallthrough. */
  profileOnly: DraftProfileOnlyDevice[];
  /** Seen devices matching the draft's valid MACs or ranges that another entry beats for both naming and profile. */
  shadowed: DraftShadowedDevice[];
  /** Number of valid MACs and complete, valid source ranges on the draft. */
  validMatchers: number;
}

/**
 * Evaluates an unsaved client draft in its intended list position against `devices`, using edge/core's
 * MAC precedence, longest-prefix matching, first-owner ties, and profile-fallthrough rules.
 */
export function evaluateClientDraft(
  draft: ClientDef,
  saved: ClientDef | undefined,
  clients: readonly ClientDef[],
  devices: readonly SeenDevice[],
  defaultProfile: string | null | undefined,
  ctx?: SelectionContext,
): ClientDraftImpact {
  const { list, draftIndex } = clientsWithDraft(clients, draft, saved);
  const compiled = compileClients(list);
  const beforeCompiled = saved !== undefined ? compileClients(clients) : null;

  const draftMacs = new Set<string>();
  for (const m of draft.macs ?? []) {
    const norm = normalizeMac(m);
    if (norm) draftMacs.add(norm);
  }
  const draftRanges: ParsedRange[] = [];
  for (const r of draft.source_ips ?? []) {
    const net = parseRange(r);
    if (net) draftRanges.push(net);
  }
  const validMatchers = draftMacs.size + draftRanges.length;

  const named: DraftNamedDevice[] = [];
  const profileOnly: DraftProfileOnlyDevice[] = [];
  const shadowed: DraftShadowedDevice[] = [];

  if (validMatchers === 0) {
    return { draftIndex, named, profileOnly, shadowed, validMatchers };
  }

  for (const device of devices) {
    const mac = deviceMac(device);
    const ips = deviceIps(device);
    const matchesByMac = mac !== null && draftMacs.has(mac);
    const matchingIps = ips.filter((ip) => draftRanges.some((r) => rangeContains(r, ip)));
    if (!matchesByMac && matchingIps.length === 0) continue;

    const evalIps: (ParsedIp | null)[] = matchesByMac ? (ips.length > 0 ? ips : [null]) : matchingIps;
    const evaluations = evalIps.map((ip) => ({ ip, outcome: evaluateAt(compiled, mac, ip, defaultProfile, ctx) }));

    const namedHit = evaluations.find((e) => e.outcome.naming?.index === draftIndex);
    if (namedHit?.outcome.naming) {
      const before = beforeCompiled ? evaluateAt(beforeCompiled, mac, namedHit.ip, defaultProfile, ctx) : null;
      named.push({
        device,
        matchedBy: namedHit.outcome.naming.matchedBy,
        outcome: namedHit.outcome,
        before,
      });
      continue;
    }

    const profileHit = evaluations.find((e) => e.outcome.profileClient?.index === draftIndex);
    if (profileHit && profileHit.outcome.naming) {
      profileOnly.push({
        device,
        namedBy: profileHit.outcome.naming.entry,
        outcome: profileHit.outcome,
      });
      continue;
    }

    const first = evaluations[0];
    const winner = first?.outcome.naming;
    if (!first || !winner) continue;
    let reason: ShadowReason;
    if (winner.matchedBy === "mac") {
      reason = matchesByMac ? "earlier" : "mac";
    } else {
      const firstIp = first.ip;
      const draftBest = firstIp ? Math.max(...draftRanges.filter((r) => rangeContains(r, firstIp)).map((r) => r.prefixLen)) : -1;
      const winnerBest = firstIp ? (rangeMatchesForIp(compiled, firstIp)[0]?.prefixLen ?? -1) : -1;
      reason = winnerBest > draftBest ? "more_specific_range" : "earlier";
    }
    shadowed.push({ device, winner: winner.entry, reason });
  }

  return { draftIndex, named, profileOnly, shadowed, validMatchers };
}

export interface EntryDeviceChange {
  device: SeenDevice;
  before: SelectionOutcome;
  after: SelectionOutcome;
}

/**
 * Computes which seen devices are affected by replacing or deleting an existing client entry
 * (`next === null` deletes it), distinguishing naming and effective-profile fallthrough.
 */
export function evaluateEntryChange(
  saved: ClientDef,
  next: ClientDef | null,
  clients: readonly ClientDef[],
  devices: readonly SeenDevice[],
  defaultProfile: string | null | undefined,
  ctx?: SelectionContext,
): EntryDeviceChange[] {
  const beforeCompiled = compileClients(clients);
  const afterList = next === null ? clients.filter((c) => c.name !== saved.name) : clientsWithDraft(clients, next, saved).list;
  const afterCompiled = compileClients(afterList);
  const out: EntryDeviceChange[] = [];

  for (const device of devices) {
    const mac = deviceMac(device);
    const ips = deviceIps(device);
    const evalIps: (ParsedIp | null)[] = ips.length > 0 ? ips : [null];
    for (const ip of evalIps) {
      const before = evaluateAt(beforeCompiled, mac, ip, defaultProfile, ctx);
      const after = evaluateAt(afterCompiled, mac, ip, defaultProfile, ctx);
      const touched =
        next === null
          ? before.naming?.entry.name === saved.name || before.profileClient?.entry.name === saved.name
          : before.profileId !== after.profileId || before.profileClient?.entry.name !== after.profileClient?.entry.name;
      if (touched) {
        out.push({ device, before, after });
        break;
      }
    }
  }
  return out;
}
