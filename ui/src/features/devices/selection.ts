// Pure edge/core client-selection engine (relative imports only, shared by protection.ts, chooser.ts, tests and demo).
// Matches edge `dns::profiles::{Clients, Chooser}` and core `logs::protection::{naming_client, configured, range_clients}`.
import type { ClientDef, NetworkDef, ProfileDef, SeenDevice, SourceRef } from "../../api/types";
import { compareParsedIp, formatIp, normalizeMac, normalizeMacKey, parseIp, parseIpExact, parseRange, rangeContains, type ParsedIp, type ParsedRange } from "../../lib/net";

export type DeviceIdentity = Pick<SeenDevice, "key" | "mac" | "addresses">;

export interface OwnedRange {
  net: ParsedRange;
  /** Original source_ips string on the owning client. */
  raw: string;
  index: number;
}

export interface CompiledClients {
  clients: readonly ClientDef[];
  /** Normalized MAC -> index of the first client listing it. */
  macOwner: Map<string, number>;
  /** Owned canonical prefixes: each canonical prefix belongs solely to its first owner, even if names-only. */
  ranges: OwnedRange[];
  /** Owned canonical prefixes grouped by owning client index. */
  ownedRangesByClient: Map<number, ParsedRange[]>;
  /** Per client name: all its parsed MACs and ranges (for `admitted_sources` `{ client }` refs). */
  membersByName: Map<string, { macs: Set<string>; ranges: ParsedRange[] }>;
}

/** The network address of a parsed CIDR range as a discriminated `ParsedIp`. */
export function networkIpOf(r: ParsedRange): ParsedIp {
  return r.family === 4
    ? { family: 4, value: typeof r.network === "number" ? r.network : Number(r.network) }
    : { family: 6, value: typeof r.network === "bigint" ? r.network : BigInt(r.network) };
}

/** Whether two CIDR ranges share at least one address (same family and one contains the other's network address). */
export function rangesIntersect(a: ParsedRange, b: ParsedRange): boolean {
  if (a.family !== b.family) return false;
  return rangeContains(a, networkIpOf(b)) || rangeContains(b, networkIpOf(a));
}

/** Builds edge-compatible MAC and canonical-prefix ownership tables in list order. */
export function compileClients(clients: readonly ClientDef[]): CompiledClients {
  const macOwner = new Map<string, number>();
  const seenPrefixes = new Set<string>();
  const ranges: OwnedRange[] = [];
  const ownedRangesByClient = new Map<number, ParsedRange[]>();
  const membersByName = new Map<string, { macs: Set<string>; ranges: ParsedRange[] }>();

  for (let i = 0; i < clients.length; i++) {
    const c = clients[i];
    if (!c) continue;
    const memberKey = c.name ?? "";
    let member = membersByName.get(memberKey);
    if (!member) {
      member = { macs: new Set<string>(), ranges: [] };
      membersByName.set(memberKey, member);
    }
    for (const m of c.macs ?? []) {
      const norm = normalizeMac(m);
      if (norm) {
        if (!macOwner.has(norm)) macOwner.set(norm, i);
        member.macs.add(norm);
      }
    }
    for (const r of c.source_ips ?? []) {
      const net = parseRange(r);
      if (net) {
        if (!seenPrefixes.has(net.key)) {
          seenPrefixes.add(net.key);
          ranges.push({ net, raw: r, index: i });
          const owned = ownedRangesByClient.get(i);
          if (owned) owned.push(net);
          else ownedRangesByClient.set(i, [net]);
        }
        member.ranges.push(net);
      }
    }
  }

  return { clients, macOwner, ranges, ownedRangesByClient, membersByName };
}

export interface RangeMatch {
  index: number;
  prefixLen: number;
  range: string;
}

/**
 * Distinct clients whose owned canonical prefixes contain `ip`, ordered most specific prefix first,
 * ties by list order (matching edge `Clients::range_clients` and core `protection::range_clients`).
 */
export function rangeMatchesForIp(compiled: CompiledClients, ip: ParsedIp): RangeMatch[] {
  const bestByClient = new Map<number, { prefixLen: number; range: string }>();
  for (const { net, raw, index } of compiled.ranges) {
    if (!rangeContains(net, ip)) continue;
    const prev = bestByClient.get(index);
    if (prev === undefined || net.prefixLen > prev.prefixLen) {
      bestByClient.set(index, { prefixLen: net.prefixLen, range: raw });
    }
  }
  return [...bestByClient.entries()]
    .map(([index, { prefixLen, range }]) => ({ index, prefixLen, range }))
    .sort((a, b) => b.prefixLen - a.prefixLen || a.index - b.index);
}

/** The device's own normalized MAC address, never misreading an IPv6 address or client name as one. */
export function deviceMac(device: Pick<DeviceIdentity, "key" | "mac">): string | null {
  if (device.mac) return normalizeMac(device.mac);
  return normalizeMacKey(device.key);
}

/**
 * Whether a device identity can represent queries carrying an unconfigured MAC (one owned by no
 * client entry). On the edge (`Clients::log_name`), a MAC-keyed or MAC-owning client has known
 * MAC(s) and an address-keyed device only occurs when `d.mac` is absent; only a range-named client
 * key without configured MACs can hide an unconfigured MAC.
 */
export function mayCarryUnconfiguredMac(device: Pick<DeviceIdentity, "key" | "mac">): boolean {
  return deviceMac(device) === null && Boolean(device.key) && parseIpExact(device.key) === null;
}

/** Core's `identity` IP: the key itself when it is an exact IP address, else the newest-seen address (`addresses[0]`). */
export function lastIpOf(device: Pick<DeviceIdentity, "key" | "addresses">): ParsedIp | null {
  const keyIp = parseIpExact(device.key);
  if (keyIp !== null) return keyIp;
  const first = device.addresses[0];
  return first !== undefined ? parseIp(first) : null;
}

export interface CanonicalAddress {
  ip: ParsedIp;
  /** Deterministic canonical display form (IPv4 dotted quad or RFC 5952 IPv6). */
  label: string;
}

/**
 * All distinct valid addresses of a device in deterministic canonical order (IPv4 ascending, then
 * IPv6 ascending), independent of input array ordering or IPv4-mapped spelling.
 */
export function canonicalDeviceIps(device: Pick<DeviceIdentity, "key" | "addresses">): CanonicalAddress[] {
  const byKey = new Map<string, CanonicalAddress>();
  const add = (raw: string) => {
    const ip = parseIp(raw);
    if (!ip) return;
    const k = `${ip.family}:${ip.value}`;
    if (!byKey.has(k)) byKey.set(k, { ip, label: formatIp(ip) });
  };
  for (const a of device.addresses) add(a);
  if (byKey.size === 0) {
    const keyIp = parseIpExact(device.key);
    if (keyIp) byKey.set(`${keyIp.family}:${keyIp.value}`, { ip: keyIp, label: formatIp(keyIp) });
  }
  return [...byKey.values()].sort((a, b) => compareParsedIp(a.ip, b.ip));
}

export type AdmissionStatus = "admitted" | "denied" | "unknown";
export type UnknownCause = "profiles" | "networks" | "settings" | "address" | "mac";

export interface SelectionContext {
  profiles?: readonly ProfileDef[];
  networks?: readonly NetworkDef[];
  /** When true, missing `profiles` falls back to allowing assigned profile IDs (for mock/test callers without profile catalog). */
  assumeAdmittedWithoutProfiles?: boolean;
  /**
   * When true, missing source IP (`ip === null`) does not match subnet rules (matching core
   * `logs::protection::configured`). When false (default, for previews), subnet-restricted
   * admission with no source IP reports `unknown` (`cause: "address"`).
   */
  treatMissingAddressAsDenied?: boolean;
}

const EVERYONE = "everyone";
const DEFAULT_SOURCES: SourceRef[] = [{ network: EVERYONE }];
const ALL_V4 = parseRange("0.0.0.0/0");
const ALL_V6 = parseRange("::/0");

interface CompiledProfileAdmission {
  kind: "all" | "none" | "rules";
  ranges: ParsedRange[];
  macs: Set<string>;
  admitsAllV4: boolean;
  admitsAllV6: boolean;
  hasUnknownNetworks: boolean;
}

/** Precompiled per-profile `admitted_sources` table, parsed once per client-list evaluation. */
export class CompiledAdmissions {
  private readonly profilesById: Map<string, ProfileDef> | null;
  private readonly networksById: Map<string, NetworkDef> | null;
  private readonly compiled: CompiledClients;
  private readonly assumeWithoutProfiles: boolean;
  private readonly treatMissingAddressAsDenied: boolean;
  private readonly cache = new Map<string, CompiledProfileAdmission | null>();

  constructor(compiled: CompiledClients, ctx?: SelectionContext) {
    this.compiled = compiled;
    this.profilesById = ctx?.profiles ? new Map(ctx.profiles.map((p) => [p.id ?? "", p])) : null;
    this.networksById = ctx?.networks ? new Map(ctx.networks.map((n) => [n.id, n])) : null;
    this.assumeWithoutProfiles = ctx?.assumeAdmittedWithoutProfiles === true;
    this.treatMissingAddressAsDenied = ctx?.treatMissingAddressAsDenied === true;
  }

  /** Whether missing source IP is evaluated as denied (core `configured` semantics) rather than future-query prediction. */
  isMissingAddressDenied(): boolean {
    return this.treatMissingAddressAsDenied;
  }

  /** Whether `profileId` is known to exist and admit no sources at all (e.g. `admitted_sources: []`). */
  deniesAll(profileId: string | null | undefined): boolean {
    if (!profileId || !this.profilesById) return false;
    const rule = this.getRule(profileId);
    return rule !== null && rule.kind === "none";
  }

  /** Whether `profileId` is known to be missing from the loaded profile catalog. */
  isMissing(profileId: string | null | undefined): boolean {
    if (!profileId || !this.profilesById) return false;
    return this.getRule(profileId) === null;
  }

  /** Whether `profileId` depends on unread network definitions and is not already known to admit all sources. */
  hasUnknownNetworks(profileId: string | null | undefined): boolean {
    if (!profileId || !this.profilesById) return false;
    const rule = this.getRule(profileId);
    return rule !== null && rule.kind !== "all" && rule.hasUnknownNetworks;
  }

  /** Checks whether `profileId` admits `(mac, ip)`, distinguishing denied vs unread dependencies or missing address/MAC. */
  check(
    profileId: string | null | undefined,
    mac: string | null,
    ip: ParsedIp | null,
    opts: { allowUnconfiguredMac?: boolean } = {},
  ): { status: AdmissionStatus; cause?: "profiles" | "networks" | "address" | "mac" } {
    if (!profileId) return { status: "denied" };
    if (!this.profilesById) {
      return this.assumeWithoutProfiles ? { status: "admitted" } : { status: "unknown", cause: "profiles" };
    }
    const rule = this.getRule(profileId);
    if (rule === null || rule.kind === "none") return { status: "denied" };
    if (mac !== null && rule.macs.has(mac)) return { status: "admitted" };
    if (ip !== null) {
      if (rule.kind === "all") return { status: "admitted" };
      for (const r of rule.ranges) {
        if (rangeContains(r, ip)) return { status: "admitted" };
      }
      if (!this.treatMissingAddressAsDenied && mac === null && opts.allowUnconfiguredMac && this.hasUnconfiguredAdmittedMac(rule)) {
        return { status: "unknown", cause: "mac" };
      }
      if (rule.hasUnknownNetworks) return { status: "unknown", cause: "networks" };
      return { status: "denied" };
    }
    // Missing source address (`ip === null`):
    // - In core's `configured` mode (`treatMissingAddressAsDenied`), `ip_ok` is false even for
    //   wildcard prefixes (`0.0.0.0/0`, `::/0`, `everyone`), so only direct MAC rules admit.
    // - In prediction mode, a real future query carries an IPv4 or IPv6 address, so `kind === "all"`
    //   admits any future address while subnet-restricted rules depend on that unknown address (and
    //   range-named MAC-less identities can still carry an unconfigured admitted MAC).
    if (this.treatMissingAddressAsDenied) {
      if (rule.hasUnknownNetworks) return { status: "unknown", cause: "networks" };
      return { status: "denied" };
    }
    if (rule.kind === "all") return { status: "admitted" };
    if (rule.ranges.length > 0) return { status: "unknown", cause: "address" };
    if (mac === null && opts.allowUnconfiguredMac && this.hasUnconfiguredAdmittedMac(rule)) {
      return { status: "unknown", cause: "mac" };
    }
    if (rule.hasUnknownNetworks) return { status: "unknown", cause: "networks" };
    return { status: "denied" };
  }

  /** Whether `profileId` is known to unconditionally admit every IP address inside `range`. */
  admitsEntireRange(profileId: string | null | undefined, range: ParsedRange): boolean {
    if (!profileId || !this.profilesById) return false;
    const rule = this.getRule(profileId);
    if (rule === null || rule.kind === "none") return false;
    if (rule.kind === "all") return true;
    return rule.ranges.some(
      (r) => r.family === range.family && r.prefixLen <= range.prefixLen && rangeContains(r, networkIpOf(range)),
    );
  }

  /** Whether `rule.macs` contains at least one MAC not owned by any client entry. */
  private hasUnconfiguredAdmittedMac(rule: CompiledProfileAdmission): boolean {
    for (const admittedMac of rule.macs) {
      if (!this.compiled.macOwner.has(admittedMac)) return true;
    }
    return false;
  }

  /**
   * Whether `profileId` could admit `(mac, some ip)` for at least one address in `ownedRanges`
   * (matching core `logs::protection::missing_address_can_change_profile::may_admit`).
   * When `mac === null` and `opts.allowUnconfiguredMac` is true (e.g. a future query matching a
   * range-only client entry), an unconfigured admitted MAC can also admit the query.
   */
  mayAdmitInRanges(
    profileId: string | null | undefined,
    mac: string | null,
    ownedRanges: readonly ParsedRange[],
    opts: { allowUnconfiguredMac?: boolean } = {},
  ): { status: "possible" | "no" } | { status: "unknown"; cause: "profiles" | "networks" } {
    if (!profileId || ownedRanges.length === 0) return { status: "no" };
    if (!this.profilesById) {
      return this.assumeWithoutProfiles ? { status: "possible" } : { status: "unknown", cause: "profiles" };
    }
    const rule = this.getRule(profileId);
    if (rule === null || rule.kind === "none") return { status: "no" };
    if (rule.kind === "all") return { status: "possible" };
    if (mac !== null && rule.macs.has(mac)) return { status: "possible" };
    if (mac === null && opts.allowUnconfiguredMac && this.hasUnconfiguredAdmittedMac(rule)) {
      return { status: "possible" };
    }
    for (const r of rule.ranges) {
      for (const o of ownedRanges) {
        if (rangesIntersect(o, r)) return { status: "possible" };
      }
    }
    if (rule.hasUnknownNetworks) return { status: "unknown", cause: "networks" };
    return { status: "no" };
  }

  /**
   * Checks admission when the exact device MAC is unknown and only a candidate set `macs` is known
   * (e.g. a query record naming a multi-MAC client entry, an entry matching by MAC or range, or a
   * range-named query compatible with an unconfigured MAC admitted via a network).
   */
  checkCandidateMacs(
    profileId: string | null | undefined,
    macs: readonly string[],
    ip: ParsedIp | null,
    opts: { macPresenceUncertain?: boolean; allowUnconfiguredMac?: boolean } = {},
  ): { status: "admitted" | "denied" | "unknown" } | { status: "depends_on_mac"; reason: "partial_macs" | "mac_or_range" | "unconfigured_mac" } {
    if (!profileId) return { status: "denied" };
    if (!this.profilesById) {
      return this.assumeWithoutProfiles ? { status: "admitted" } : { status: "unknown" };
    }
    const rule = this.getRule(profileId);
    if (rule === null || rule.kind === "none") return { status: "denied" };
    if (ip !== null) {
      if (rule.kind === "all") return { status: "admitted" };
      for (const r of rule.ranges) {
        if (rangeContains(r, ip)) return { status: "admitted" };
      }
    } else if (!this.treatMissingAddressAsDenied && rule.kind === "all") {
      return { status: "admitted" };
    }
    if (macs.length > 0) {
      const hits = macs.filter((m) => rule.macs.has(m)).length;
      if (hits > 0) {
        if (opts.macPresenceUncertain) return { status: "depends_on_mac", reason: "mac_or_range" };
        if (hits === macs.length) return { status: "admitted" };
        return { status: "depends_on_mac", reason: "partial_macs" };
      }
    }
    if (opts.allowUnconfiguredMac && this.hasUnconfiguredAdmittedMac(rule)) {
      return { status: "depends_on_mac", reason: "unconfigured_mac" };
    }
    if (rule.hasUnknownNetworks) return { status: "unknown" };
    return { status: "denied" };
  }

  private getRule(profileId: string): CompiledProfileAdmission | null {
    if (this.cache.has(profileId)) return this.cache.get(profileId) ?? null;
    const profile = this.profilesById?.get(profileId);
    if (!profile) {
      this.cache.set(profileId, null);
      return null;
    }
    const refs = profile.admitted_sources ?? DEFAULT_SOURCES;
    // Explicitly empty admitted_sources always denies all, even without networks loaded.
    if (refs.length === 0) {
      const none: CompiledProfileAdmission = { kind: "none", ranges: [], macs: new Set(), admitsAllV4: false, admitsAllV6: false, hasUnknownNetworks: false };
      this.cache.set(profileId, none);
      return none;
    }

    const ranges: ParsedRange[] = [];
    const seenRangeKeys = new Set<string>();
    const macs = new Set<string>();
    let hasUnknownNetworks = false;

    const addRange = (net: ParsedRange) => {
      if (!seenRangeKeys.has(net.key)) {
        seenRangeKeys.add(net.key);
        ranges.push(net);
      }
    };

    for (const ref of refs) {
      if ("client" in ref) {
        const member = this.compiled.membersByName.get(ref.client);
        if (member) {
          for (const m of member.macs) macs.add(m);
          for (const r of member.ranges) addRange(r);
        }
        continue;
      }
      // Built-in `everyone` expands to `0.0.0.0/0` and `::/0`; keep iterating so any explicit MACs
      // in companion refs are still collected for core's missing-address check.
      if (ref.network === EVERYONE) {
        if (ALL_V4) addRange(ALL_V4);
        if (ALL_V6) addRange(ALL_V6);
        continue;
      }
      if (!this.networksById) {
        hasUnknownNetworks = true;
        continue;
      }
      const netDef = this.networksById.get(ref.network);
      if (!netDef) continue;
      for (const entry of netDef.entries) {
        const parsed = parseRange(entry);
        if (parsed) {
          addRange(parsed);
          continue;
        }
        const m = normalizeMacKey(entry.trim());
        if (m) macs.add(m);
      }
    }

    const admitsAllV4 = ranges.some((r) => r.prefixLen === 0 && r.family === 4);
    const admitsAllV6 = ranges.some((r) => r.prefixLen === 0 && r.family === 6);
    const compiledRule: CompiledProfileAdmission =
      admitsAllV4 && admitsAllV6
        ? { kind: "all", ranges, macs, admitsAllV4: true, admitsAllV6: true, hasUnknownNetworks }
        : !hasUnknownNetworks && ranges.length === 0 && macs.size === 0
          ? { kind: "none", ranges, macs, admitsAllV4: false, admitsAllV6: false, hasUnknownNetworks: false }
          : { kind: "rules", ranges, macs, admitsAllV4, admitsAllV6, hasUnknownNetworks };
    this.cache.set(profileId, compiledRule);
    return compiledRule;
  }
}

export type SelectionSource = "client" | "default" | "none" | "unknown";

export interface SelectionOutcome {
  /** The client that names the device (`$client` / `$ctag`): MAC first, else most specific range, even if names-only. */
  naming: { index: number; entry: ClientDef; matchedBy: "mac" | "source_range" } | null;
  /** The effective profile chosen; null when refused or unknown. */
  profileId: string | null;
  source: SelectionSource;
  /** The client supplying `profileId`, when `source === "client"`. */
  profileClient: { index: number; entry: ClientDef; matchedBy: "mac" | "source_range" } | null;
  /** Which unread dependency blocked a definite answer when `source === "unknown"`. */
  unknownCause?: UnknownCause;
  /** The profile whose admission could not be checked when `source === "unknown"`. */
  unknownProfile?: string;
  /** The client index where evaluation stopped on an unknown admission check, if any. */
  unknownClientIndex?: number;
}

/**
 * Evaluates edge/core naming and profile selection for a single `(mac, ip)` pair.
 * `defaultProfile === undefined` means settings are unread (unknown fallback, never false refusal);
 * `defaultProfile === null` means settings are loaded with no default profile (refuse).
 * When `opts.skipUnknownExceptIndex` is set, earlier unknown client entries (other than that index)
 * are treated as denied so callers can test whether an edited entry is reachable on fallthrough.
 */
export function evaluateAt(
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  mac: string | null,
  ip: ParsedIp | null,
  defaultProfile: string | null | undefined,
  opts?: { skipUnknownExceptIndex?: number; allowUnconfiguredMac?: boolean },
): SelectionOutcome {
  const macIdx = mac !== null ? compiled.macOwner.get(mac) : undefined;
  const macClient = macIdx !== undefined ? compiled.clients[macIdx] : undefined;
  const rangeMatches = ip !== null ? rangeMatchesForIp(compiled, ip) : [];
  const skipOtherUnknown = opts?.skipUnknownExceptIndex;
  const allowUnconfiguredMac = opts?.allowUnconfiguredMac === true && mac === null;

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

  if (macIdx !== undefined && macClient && macClient.profile) {
    const res = admissions.check(macClient.profile, mac, ip);
    if (res.status === "admitted") {
      return {
        naming,
        profileId: macClient.profile,
        source: "client",
        profileClient: { index: macIdx, entry: macClient, matchedBy: "mac" },
      };
    }
    if (res.status === "unknown" && (skipOtherUnknown === undefined || macIdx === skipOtherUnknown)) {
      return {
        naming,
        profileId: null,
        source: "unknown",
        profileClient: null,
        unknownCause: res.cause,
        unknownProfile: macClient.profile,
        unknownClientIndex: macIdx,
      };
    }
  }

  for (const { index } of rangeMatches) {
    const c = compiled.clients[index];
    if (!c || !c.profile) continue;
    const res = admissions.check(c.profile, mac, ip, { allowUnconfiguredMac });
    if (res.status === "admitted") {
      return {
        naming,
        profileId: c.profile,
        source: "client",
        profileClient: { index, entry: c, matchedBy: "source_range" },
      };
    }
    if (res.status === "unknown" && (skipOtherUnknown === undefined || index === skipOtherUnknown)) {
      return {
        naming,
        profileId: null,
        source: "unknown",
        profileClient: null,
        unknownCause: res.cause,
        unknownProfile: c.profile,
        unknownClientIndex: index,
      };
    }
  }

  let defaultOutcome: SelectionOutcome;
  if (defaultProfile === undefined) {
    defaultOutcome = {
      naming,
      profileId: null,
      source: "unknown",
      profileClient: null,
      unknownCause: "settings",
    };
  } else if (defaultProfile !== null) {
    const res = admissions.check(defaultProfile, mac, ip, { allowUnconfiguredMac });
    if (res.status === "admitted") {
      defaultOutcome = {
        naming,
        profileId: defaultProfile,
        source: "default",
        profileClient: null,
      };
    } else if (res.status === "unknown") {
      defaultOutcome = {
        naming,
        profileId: null,
        source: "unknown",
        profileClient: null,
        unknownCause: res.cause,
        unknownProfile: defaultProfile,
      };
    } else {
      defaultOutcome = {
        naming,
        profileId: null,
        source: "none",
        profileClient: null,
      };
    }
  } else {
    defaultOutcome = {
      naming,
      profileId: null,
      source: "none",
      profileClient: null,
    };
  }

  // In prediction mode with no observed IP address, a device that did not stop at its MAC entry can
  // still match an owned source-range client once it sends queries from an IP in that range
  // (mirroring core `logs::protection::missing_address_can_change_profile`).
  if (ip === null && !admissions.isMissingAddressDenied() && defaultOutcome.source !== "unknown") {
    let firstRangeUnknown: { cause: "profiles" | "networks"; profile: string; index: number } | null = null;
    for (const [idx, ownedRanges] of compiled.ownedRangesByClient) {
      const c = compiled.clients[idx];
      if (!c?.profile) continue;
      if (defaultOutcome.source === "default" && defaultOutcome.profileId === c.profile) continue;
      const res = admissions.mayAdmitInRanges(c.profile, mac, ownedRanges, { allowUnconfiguredMac });
      if (res.status === "possible") {
        return {
          naming,
          profileId: null,
          source: "unknown",
          profileClient: null,
          unknownCause: "address",
        };
      }
      if (res.status === "unknown" && firstRangeUnknown === null && (skipOtherUnknown === undefined || idx === skipOtherUnknown)) {
        firstRangeUnknown = { cause: res.cause, profile: c.profile, index: idx };
      }
    }
    if (firstRangeUnknown !== null) {
      return {
        naming,
        profileId: null,
        source: "unknown",
        profileClient: null,
        unknownCause: firstRangeUnknown.cause,
        unknownProfile: firstRangeUnknown.profile,
        unknownClientIndex: firstRangeUnknown.index,
      };
    }
  }

  return defaultOutcome;
}

/**
 * The client entry that names a device using core's `identity` (`last_ip`) and edge precedence:
 * first listing its MAC, else the most specific source range at its last IP (first owner on ties).
 */
export function namingForCompiled(
  device: DeviceIdentity,
  compiled: CompiledClients,
): { entry: ClientDef; matchedBy: "mac" | "source_range" } | null {
  const mac = deviceMac(device);
  if (mac !== null) {
    const idx = compiled.macOwner.get(mac);
    const entry = idx !== undefined ? compiled.clients[idx] : undefined;
    if (entry) return { entry, matchedBy: "mac" };
  }
  const ip = lastIpOf(device);
  if (ip !== null) {
    const first = rangeMatchesForIp(compiled, ip)[0];
    const entry = first ? compiled.clients[first.index] : undefined;
    if (entry) return { entry, matchedBy: "source_range" };
  }
  return null;
}

/**
 * The client entry that names the device by the edge's rules: first listing its MAC, else the
 * most specific source range at its last IP (first owner on identical canonical prefixes).
 */
export function clientEntryFor(
  device: DeviceIdentity,
  clients: readonly ClientDef[],
): { entry: ClientDef; matchedBy: "mac" | "source_range" } | null {
  return namingForCompiled(device, compileClients(clients));
}

/**
 * Core's `configured` answer worked out at `(mac, last_ip)` from precompiled client and admission
 * tables. Matches core `logs::protection::configured` (`client: null` on `default` and `none`).
 */
export function configuredForCompiled(
  device: DeviceIdentity,
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  defaultProfile: string | null,
): SeenDevice["configured"] {
  const out = evaluateAt(compiled, admissions, deviceMac(device), lastIpOf(device), defaultProfile);
  if (out.source === "client" && out.profileClient) {
    return {
      profile: out.profileId,
      reason: out.profileClient.matchedBy === "mac" ? "client_mac" : "client_range",
      client: out.profileClient.entry.name ?? null,
    };
  }
  if (out.source === "default") {
    return { profile: out.profileId, reason: "default", client: null };
  }
  return { profile: null, reason: "none", client: null };
}

/**
 * Core's `configured` answer worked out at `(mac, last_ip)` from the client list, default profile
 * and optional admission context. Matches core `logs::protection::configured` (`client: null` on
 * `default` and `none`).
 */
export function configuredSelection(
  device: DeviceIdentity,
  clients: readonly ClientDef[],
  defaultProfile: string | null,
  ctx?: SelectionContext,
): SeenDevice["configured"] {
  const compiled = compileClients(clients);
  const admissions = new CompiledAdmissions(compiled, {
    ...ctx,
    // Mock/demo stand-in for core: if a test did not stub `/profiles`, allow configured IDs rather than failing the mock.
    assumeAdmittedWithoutProfiles: ctx?.profiles === undefined,
    treatMissingAddressAsDenied: true,
  });
  return configuredForCompiled(device, compiled, admissions, defaultProfile);
}
