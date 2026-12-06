import type { ClientDef, NetworkDef, ProfileDef, SeenDevice } from "@/api/types";
import {
  ALL_V4_INTERVAL,
  NATIVE_V6_INTERVALS,
  appendDisjointV4Intervals,
  appendDisjointV6Intervals,
  compareParsedIp,
  excludeMappedV6,
  formatIp,
  inRange,
  mergeV4Intervals,
  mergeV6Intervals,
  normalizeMac,
  parseIp,
  parseIpExact,
  parseRange,
  v4IntervalOf,
  v4SplitIntervals,
  v4SplitPieces,
  v4UnionSorted,
  v6NativeIntervalsOf,
  v6SplitIntervals,
  v6SplitPieces,
  v6UnionSorted,
  type ParsedIp,
  type ParsedRange,
  type V4Interval,
  type V6Interval,
} from "@/lib/net";
import {
  CompiledAdmissions,
  buildRangePrefixIndex,
  canonicalDeviceIps,
  clientEntryFor,
  compileClients,
  configuredSelection,
  deviceEvalSlots,
  deviceKnownMacs,
  deviceMac,
  evaluateAddresslessRangeOnly,
  evaluateAt,
  getPrefixForest,
  lastIpOf,
  mayCarryUnconfiguredMac,
  namingForCompiled,
  rangeMatchesForIp,
  rangesIntersect,
  retainedLoggedClient,
  ruleHasMac,
  uncoveredOwnedRangesForClient,
  type CompiledClients,
  type CompiledPrefixForest,
  type CompiledProfileAdmission,
  type DeviceEvalSlot,
  type OwnedRange,
  type RangeMatch,
  type SelectionContext,
  type SelectionOutcome,
  type UnknownCause,
} from "./selection";

// Which protection a device gets (DESIGN §4; #123 "effective protection"), as core states it
// (API-NEEDS A-4): each seen device's `configured` (the profile a plain request gets by the
// configuration now, and why: its client entry by MAC or by range, the default, or none), and a
// device's own page reads `GET /devices/{key}/protection` for what its records show, with how
// the edge chose each profile (a listener endpoint included). The client the query log last
// attributed the device to is evidence beside it, never the answer. The local matcher stays for
// what core cannot know: which devices an unsaved client entry or pending edit would reach or
// drop, following edge/core's MAC, longest-prefix, first-owner tie, admission and fallthrough rules.

export {
  CompiledAdmissions,
  canonicalDeviceIps,
  clientEntryFor,
  compileClients,
  configuredSelection,
  deviceEvalSlots,
  deviceKnownMacs,
  deviceMac,
  evaluateAt,
  inRange,
  lastIpOf,
  mayCarryUnconfiguredMac,
  namingForCompiled,
  parseIp,
  parseRange,
  rangeMatchesForIp,
  rangesIntersect,
  retainedLoggedClient,
  type CompiledClients,
  type DeviceEvalSlot,
  type SelectionContext,
  type SelectionOutcome,
  type UnknownCause,
};

export type ProfileSource = "client" | "default" | "none";

export interface ProtectionSlotOutcome {
  label: string | null;
  outcome: SelectionOutcome;
}

export interface ProtectionVariation {
  by: "mac" | "address" | "mac_and_address";
  outcomes: ProtectionSlotOutcome[];
}

export interface Protection {
  /** The client entry that gives the profile (or names the device when no entry supplies a profile), if any. */
  entry: ClientDef | null;
  /** The current client entry that names the device (separate from a broader range supplier), if any. */
  namingEntry?: { entry: ClientDef; matchedBy: "mac" | "source_range" } | null;
  /** How the entry was found. */
  matchedBy: "mac" | "source_range" | null;
  /** The profile the client list and the default give; null when queries are refused. */
  profileId: string | null;
  profile: ProfileDef | null;
  source: ProfileSource;
  /** The client name retained in the query log (`device.key` when client-named, else null). */
  loggedClient: string | null;
  /** Whether `loggedClient` agrees with the current naming owner (or supplier when naming is unknown). */
  agrees: boolean;
  /** Present when protection differs across the device's feasible known MACs or observed addresses. */
  varies?: ProtectionVariation;
}

type DeviceLike = Pick<SeenDevice, "key" | "mac" | "addresses" | "client"> & { macs?: readonly string[] };
export type Configured = SeenDevice["configured"];

export type DeviceIdentityNaming =
  | { kind: "none" }
  | { kind: "single"; entry: ClientDef; matchedBy: "mac" | "source_range" }
  | {
      kind: "ambiguous";
      by: "mac" | "address" | "mac_and_address";
      entries: { entry: ClientDef | null; labels: string[] }[];
    };

/**
 * Resolves the client entry (or entries) that name a seen device in Identity under the edge's
 * naming rules (first client listing the device's own MAC, else most specific source range on each
 * observed address), distinct from whichever broader range entry supplies its profile.
 */
export function resolveDeviceIdentityNaming(
  device: Pick<SeenDevice, "key" | "mac" | "macs" | "addresses">,
  compiled: CompiledClients,
  configuredClient?: { entry: ClientDef; matchedBy: "mac" | "source_range" } | null,
): DeviceIdentityNaming {
  const ownMacs: string[] = [];
  const primaryMac = deviceMac(device);
  if (primaryMac) ownMacs.push(primaryMac);
  if (device.mac !== null && device.mac !== undefined) {
    for (const raw of device.macs) {
      const m = normalizeMac(raw);
      if (m && !ownMacs.includes(m)) ownMacs.push(m);
    }
  }
  const ips = canonicalDeviceIps(device);
  const rangeOwnerAt = (ip: ParsedIp): ClientDef | null => {
    const first = rangeMatchesForIp(compiled, ip)[0];
    return first ? (compiled.clients[first.index] ?? null) : null;
  };

  type SlotOutcome = { entry: ClientDef | null; label: string; byMac: boolean; splitByAddress: boolean };
  const slots: SlotOutcome[] = [];
  if (ownMacs.length > 0) {
    for (const m of ownMacs) {
      const idx = compiled.macOwner.get(m);
      if (idx !== undefined) {
        slots.push({ entry: compiled.clients[idx] ?? null, label: m, byMac: true, splitByAddress: false });
      } else if (ips.length === 0) {
        slots.push({ entry: null, label: m, byMac: false, splitByAddress: false });
      } else {
        const ipOwners = ips.map((x) => ({ ipLabel: x.label, entry: rangeOwnerAt(x.ip) }));
        const firstOwner = ipOwners[0]?.entry ?? null;
        const unanimous = ipOwners.every((x) => (x.entry?.name ?? null) === (firstOwner?.name ?? null));
        if (unanimous) {
          slots.push({ entry: firstOwner, label: m, byMac: false, splitByAddress: false });
        } else {
          for (const x of ipOwners) {
            slots.push({
              entry: x.entry,
              label: ownMacs.length > 1 ? `${m} at ${x.ipLabel}` : x.ipLabel,
              byMac: false,
              splitByAddress: true,
            });
          }
        }
      }
    }
  } else {
    for (const x of ips) {
      slots.push({ entry: rangeOwnerAt(x.ip), label: x.label, byMac: false, splitByAddress: true });
    }
  }

  if (slots.length === 0) {
    if (configuredClient?.matchedBy === "mac") {
      return { kind: "single", entry: configuredClient.entry, matchedBy: "mac" };
    }
    return { kind: "none" };
  }

  const byKey = new Map<string, { entry: ClientDef | null; labels: string[] }>();
  for (const s of slots) {
    const k = s.entry ? `c:${s.entry.name ?? ""}` : "none";
    const group = byKey.get(k);
    if (group) {
      if (!group.labels.includes(s.label)) group.labels.push(s.label);
    } else {
      byKey.set(k, { entry: s.entry, labels: [s.label] });
    }
  }

  if (byKey.size === 1) {
    const only = [...byKey.values()][0];
    if (!only?.entry) {
      if (configuredClient?.matchedBy === "mac") {
        return { kind: "single", entry: configuredClient.entry, matchedBy: "mac" };
      }
      return { kind: "none" };
    }
    const anyByMac = slots.some((s) => s.byMac);
    return { kind: "single", entry: only.entry, matchedBy: anyByMac ? "mac" : "source_range" };
  }

  const entries = [...byKey.values()].sort((a, b) => (a.entry === null ? 1 : b.entry === null ? -1 : 0));
  const anyMacOwned = slots.some((s) => s.byMac);
  const anyAddressSplit = slots.some((s) => s.splitByAddress);
  const by: "mac" | "address" | "mac_and_address" =
    ownMacs.length === 0 || (!anyMacOwned && ownMacs.length === 1)
      ? "address"
      : anyAddressSplit
        ? "mac_and_address"
        : "mac";
  return { kind: "ambiguous", by, entries };
}

function variationOutcomeKey(o: SelectionOutcome): string {
  return `${o.source}\0${o.profileId ?? ""}\0${o.profileClient?.entry.name ?? ""}\0${o.unknownCause ?? ""}\0${o.unknownProfile ?? ""}`;
}

const EMPTY_RANGE_MATCHES: readonly RangeMatch[] = [];

interface CachedParsedIp {
  ip: ParsedIp;
  label: string | null;
  key: string;
  leafId: number;
  topRangeClientIdx: number;
}

function ipLabelOf(entry: CachedParsedIp): string {
  if (entry.label === null) entry.label = formatIp(entry.ip);
  return entry.label;
}

interface LeafPathInfo {
  leafId: number;
  rangeMatches: RangeMatch[];
  uniformIp: boolean;
  macRulesOnChain: CompiledProfileAdmission[];
  leafNativeV4?: V4Interval[];
  leafNativeV6?: V6Interval[];
  macRuleSplitsLeaf?: Map<CompiledProfileAdmission, boolean>;
  noMacNoUnconf?: SelectionOutcome;
  noMacWithUnconf?: SelectionOutcome;
  defaultNoMacNoUnconf?: CachedDefaultVerdict;
  defaultNoMacWithUnconf?: CachedDefaultVerdict;
}

interface CachedDefaultVerdict {
  kind: "changed" | "unknown" | "retained";
  before: SelectionOutcome;
  after: SelectionOutcome;
}

/**
 * Per-batch prefix-leaf and IP-parsing cache shared across `protectionMapFor`, `computeProtectionVariation`,
 * and `evaluateDefaultChange` so multi-MAC / multi-IP fleets under deep nested prefixes locate each unique
 * IP once and reuse uniform prefix-leaf summaries without sacrificing partial-IP or unknown exactness.
 */
class SelectionBatchCache {
  readonly compiled: CompiledClients;
  readonly admissions: CompiledAdmissions;
  private readonly defaultRules: readonly (CompiledProfileAdmission | null)[];
  private forest: CompiledPrefixForest | null = null;
  private v4NodeByRange: Map<OwnedRange, number> | null = null;
  private v6NodeByRange: Map<OwnedRange, number> | null = null;
  private readonly rawIpCache = new Map<string, CachedParsedIp | null>();
  private readonly exactIpCache = new Map<string, CachedParsedIp | null>();
  private readonly v4LeafCache = new Map<number, LeafPathInfo>();
  private readonly v6LeafCache = new Map<number, LeafPathInfo>();

  constructor(
    compiled: CompiledClients,
    admissions: CompiledAdmissions,
    defaultProfiles: readonly (string | null | undefined)[],
  ) {
    this.compiled = compiled;
    this.admissions = admissions;
    const rules: (CompiledProfileAdmission | null)[] = [];
    if (admissions.hasProfiles()) {
      for (const pid of defaultProfiles) {
        if (pid) rules.push(admissions.getRuleInfo(pid));
      }
    }
    this.defaultRules = rules;
  }

  private ensureForest(): CompiledPrefixForest {
    if (this.forest) return this.forest;
    const forest = getPrefixForest(this.compiled);
    this.forest = forest;
    const v4Map = new Map<OwnedRange, number>();
    for (const n of forest.v4Nodes) v4Map.set(n.range, n.id);
    this.v4NodeByRange = v4Map;
    const v6Map = new Map<OwnedRange, number>();
    for (const n of forest.v6Nodes) v6Map.set(n.range, n.id);
    this.v6NodeByRange = v6Map;
    return forest;
  }

  private locateIp(ip: ParsedIp): { leafId: number; topRangeClientIdx: number } {
    if (ip.family === 4) {
      if (this.compiled.v4Buckets.length === 0) return { leafId: -1, topRangeClientIdx: -1 };
      const v = ip.value;
      for (const b of this.compiled.v4Buckets) {
        const hit = b.map.get((v & b.mask) >>> 0);
        if (hit) {
          this.ensureForest();
          return { leafId: this.v4NodeByRange?.get(hit) ?? -1, topRangeClientIdx: hit.index };
        }
      }
      return { leafId: -1, topRangeClientIdx: -1 };
    }
    if (this.compiled.v6Buckets.length === 0) return { leafId: -1, topRangeClientIdx: -1 };
    const v = ip.value;
    for (const b of this.compiled.v6Buckets) {
      const key = b.prefixLen === 0 ? 0n : (v >> b.shift) << b.shift;
      const hit = b.map.get(key);
      if (hit) {
        this.ensureForest();
        return { leafId: this.v6NodeByRange?.get(hit) ?? -1, topRangeClientIdx: hit.index };
      }
    }
    return { leafId: -1, topRangeClientIdx: -1 };
  }

  resolveRawIp(raw: string): CachedParsedIp | null {
    const hit = this.rawIpCache.get(raw);
    if (hit !== undefined) return hit;
    const ip = parseIp(raw);
    if (!ip) {
      this.rawIpCache.set(raw, null);
      return null;
    }
    const loc = this.locateIp(ip);
    const entry: CachedParsedIp = {
      ip,
      label: null,
      key: `${ip.family}:${ip.value}`,
      leafId: loc.leafId,
      topRangeClientIdx: loc.topRangeClientIdx,
    };
    this.rawIpCache.set(raw, entry);
    return entry;
  }

  resolveExactIp(raw: string): CachedParsedIp | null {
    const hit = this.exactIpCache.get(raw);
    if (hit !== undefined) return hit;
    const ip = parseIpExact(raw);
    if (!ip) {
      this.exactIpCache.set(raw, null);
      return null;
    }
    const loc = this.locateIp(ip);
    const entry: CachedParsedIp = {
      ip,
      label: null,
      key: `${ip.family}:${ip.value}`,
      leafId: loc.leafId,
      topRangeClientIdx: loc.topRangeClientIdx,
    };
    this.exactIpCache.set(raw, entry);
    return entry;
  }

  namingForDevice(device: Pick<SeenDevice, "key" | "mac" | "addresses">): { entry: ClientDef; matchedBy: "mac" | "source_range" } | null {
    const mac = deviceMac(device);
    if (mac !== null) {
      const idx = this.compiled.macOwner.get(mac);
      const entry = idx !== undefined ? this.compiled.clients[idx] : undefined;
      if (entry) return { entry, matchedBy: "mac" };
    }
    const lastIp = this.resolveLastIp(device);
    if (lastIp !== null && lastIp.topRangeClientIdx >= 0) {
      const entry = this.compiled.clients[lastIp.topRangeClientIdx];
      if (entry) return { entry, matchedBy: "source_range" };
    }
    return null;
  }

  resolveLastIp(device: Pick<SeenDevice, "key" | "addresses">): CachedParsedIp | null {
    const keyIp = this.resolveExactIp(device.key);
    if (keyIp !== null) return keyIp;
    const first = device.addresses[0];
    return first !== undefined ? this.resolveRawIp(first) : null;
  }

  resolveCanonicalIps(device: Pick<SeenDevice, "key" | "addresses">): CachedParsedIp[] {
    const addrs = device.addresses;
    if (addrs.length === 0) {
      const keyIp = this.resolveExactIp(device.key);
      return keyIp ? [keyIp] : [];
    }
    if (addrs.length === 1) {
      const only = addrs[0] !== undefined ? this.resolveRawIp(addrs[0]) : null;
      if (only) return [only];
      const keyIp = this.resolveExactIp(device.key);
      return keyIp ? [keyIp] : [];
    }
    const byKey = new Map<string, CachedParsedIp>();
    for (const raw of addrs) {
      const entry = this.resolveRawIp(raw);
      if (entry && !byKey.has(entry.key)) byKey.set(entry.key, entry);
    }
    if (byKey.size === 0) {
      const keyIp = this.resolveExactIp(device.key);
      if (keyIp) return [keyIp];
      return [];
    }
    const out = [...byKey.values()];
    if (out.length > 1) out.sort((a, b) => compareParsedIp(a.ip, b.ip));
    return out;
  }

  getLeafPathInfo(family: 4 | 6, leafId: number): LeafPathInfo {
    const cache = family === 4 ? this.v4LeafCache : this.v6LeafCache;
    const hit = cache.get(leafId);
    if (hit) return hit;
    const forest = this.ensureForest();
    const info =
      family === 4
        ? this.buildLeafPathInfo(leafId, forest.v4Nodes, V4_OPS, 4)
        : this.buildLeafPathInfo(leafId, forest.v6Nodes, V6_OPS, 6);
    cache.set(leafId, info);
    return info;
  }

  private buildLeafPathInfo<T>(
    leafId: number,
    nodes: readonly ForestNodeLike<T>[],
    ops: FamilyIntervalOps<T>,
    family: 4 | 6,
  ): LeafPathInfo {
    const leaf = nodes[leafId];
    const leafNative = leaf ? ops.nativeOf(leaf.interval) : [];
    const rangeMatches: RangeMatch[] = [];
    const seenClient = new Set<number>();
    let cur = leafId;
    while (cur >= 0) {
      const node = nodes[cur];
      if (!node) break;
      cur = node.parent;
      if (!seenClient.has(node.range.index)) {
        seenClient.add(node.range.index);
        rangeMatches.push({
          index: node.range.index,
          prefixLen: node.range.net.prefixLen,
          range: node.range.raw,
        });
      }
    }

    let uniformIp = leafNative.length > 0;
    const macRulesOnChain: CompiledProfileAdmission[] = [];
    const seenMacRule = new Set<CompiledProfileAdmission>();
    let stoppedByFullIp = false;
    if (leafNative.length > 0 && this.admissions.hasProfiles()) {
      for (const { index } of rangeMatches) {
        const c = this.compiled.clients[index];
        if (!c?.profile) continue;
        const rule = this.admissions.getRuleInfo(c.profile);
        if (!rule || rule.kind === "none") continue;
        if (rule.kind === "all") {
          stoppedByFullIp = true;
          break;
        }
        const sp = ops.splitRule(leafNative, rule);
        if (sp.intersected && sp.remaining.length === 0) {
          stoppedByFullIp = true;
          break;
        }
        if (sp.intersected && sp.remaining.length > 0) {
          uniformIp = false;
        }
        if (rule.macPieces.length > 0 && !seenMacRule.has(rule)) {
          seenMacRule.add(rule);
          macRulesOnChain.push(rule);
        }
      }
      if (uniformIp && !stoppedByFullIp) {
        for (const defRule of this.defaultRules) {
          if (!defRule || defRule.kind !== "rules") continue;
          const sp = ops.splitRule(leafNative, defRule);
          if (sp.intersected && sp.remaining.length > 0) {
            uniformIp = false;
            break;
          }
        }
      }
    }

    const info: LeafPathInfo = {
      leafId,
      rangeMatches,
      uniformIp,
      macRulesOnChain,
    };
    if (family === 4) info.leafNativeV4 = leafNative as V4Interval[];
    else info.leafNativeV6 = leafNative as V6Interval[];
    return info;
  }

  macRuleSplitsLeaf(family: 4 | 6, info: LeafPathInfo, rule: CompiledProfileAdmission): boolean {
    if (rule.kind !== "rules") return false;
    if (family === 4 ? rule.v4Pieces.length === 0 : rule.v6Pieces.length === 0) return false;
    let map = info.macRuleSplitsLeaf;
    if (!map) {
      map = new Map();
      info.macRuleSplitsLeaf = map;
    }
    const cached = map.get(rule);
    if (cached !== undefined) return cached;
    let splits = false;
    if (family === 4) {
      const native = info.leafNativeV4 ?? [];
      if (native.length > 0) {
        const sp = V4_OPS.splitRule(native, rule);
        splits = sp.intersected && sp.remaining.length > 0;
      }
    } else {
      const native = info.leafNativeV6 ?? [];
      if (native.length > 0) {
        const sp = V6_OPS.splitRule(native, rule);
        splits = sp.intersected && sp.remaining.length > 0;
      }
    }
    map.set(rule, splits);
    return splits;
  }

  isUnownedFamilyUniform(family: 4 | 6, extraMacRules: readonly CompiledProfileAdmission[]): boolean {
    for (const r of this.defaultRules) {
      if (r && r.kind === "rules" && (family === 4 ? r.v4Pieces.length > 0 : r.v6Pieces.length > 0)) {
        return false;
      }
    }
    for (const r of extraMacRules) {
      if (r.kind === "rules" && (family === 4 ? r.v4Pieces.length > 0 : r.v6Pieces.length > 0)) {
        return false;
      }
    }
    return true;
  }
}

function configuredOutcomeForPrimary(
  device: Pick<SeenDevice, "key" | "mac" | "addresses">,
  cache: SelectionBatchCache,
  configured: Configured | undefined,
  lastIp: ParsedIp | null,
): SelectionOutcome | null {
  if (!configured) return null;
  // Core evaluates `(primaryMac, lastIp)` with missing IP treated as denied; when `lastIp === null`
  // and `reason === "none"`, refusal only reflects the missing IP, not a verified denial of future queries.
  if (lastIp === null && configured.reason === "none") return null;
  const compiled = cache.compiled;
  const naming = cache.namingForDevice(device);
  const namingMatch = naming
    ? {
        index: compiled.indexByName.get(naming.entry.name ?? "") ?? -1,
        entry: naming.entry,
        matchedBy: naming.matchedBy,
      }
    : null;
  if (configured.reason === "client_mac" || configured.reason === "client_range") {
    const clientName = configured.client ?? "";
    const idx = compiled.indexByName.get(clientName) ?? -1;
    const entry = idx >= 0 ? compiled.clients[idx] : undefined;
    return {
      naming: namingMatch,
      profileId: configured.profile ?? null,
      source: "client",
      profileClient: entry
        ? { index: idx, entry, matchedBy: configured.reason === "client_mac" ? "mac" : "source_range" }
        : null,
    };
  }
  if (configured.reason === "default") {
    return {
      naming: namingMatch,
      profileId: configured.profile ?? null,
      source: "default",
      profileClient: null,
    };
  }
  return {
    naming: namingMatch,
    profileId: null,
    source: "none",
    profileClient: null,
  };
}

function computeProtectionVariationWithCache(
  device: Pick<SeenDevice, "key" | "mac" | "addresses"> & { macs?: readonly string[] },
  configured: Configured | undefined,
  cache: SelectionBatchCache,
  defaultProfile: string | null | undefined,
): ProtectionVariation | undefined {
  const { compiled, admissions } = cache;
  const knownMacs = deviceKnownMacs(device);
  const canonicalIps = cache.resolveCanonicalIps(device);
  const baseAllowUnconf = mayCarryUnconfiguredMac(device);

  let rangeOnlyIpIndices: number[] | null = null;
  let rangeOnlyUncovered: { v4: readonly V4Interval[]; v6: readonly V6Interval[] } | null = null;
  if (knownMacs.length > 0) {
    const retainedKey = retainedLoggedClient(device.key);
    const namedIdx = retainedKey !== null ? compiled.indexByName.get(retainedKey) : undefined;
    if (namedIdx !== undefined && compiled.ownedRangesByClient.has(namedIdx)) {
      if (canonicalIps.length > 0) {
        for (let j = 0; j < canonicalIps.length; j++) {
          if (canonicalIps[j]?.topRangeClientIdx === namedIdx) {
            if (!rangeOnlyIpIndices) rangeOnlyIpIndices = [];
            rangeOnlyIpIndices.push(j);
          }
        }
      } else {
        const uncov = uncoveredOwnedRangesForClient(compiled, namedIdx);
        if (uncov.v4.length > 0 || uncov.v6.length > 0) {
          rangeOnlyUncovered = uncov;
        }
      }
    }
  }

  const baseMacCount = knownMacs.length > 0 ? knownMacs.length : 1;
  const ipCount = canonicalIps.length > 0 ? canonicalIps.length : 1;
  const rangeOnlyCount = canonicalIps.length > 0 ? (rangeOnlyIpIndices?.length ?? 0) : rangeOnlyUncovered ? 1 : 0;
  const totalSlots = baseMacCount * ipCount + rangeOnlyCount;
  if (totalSlots <= 1) return undefined;

  const lastIp = cache.resolveLastIp(device);
  const configuredOutcome = configuredOutcomeForPrimary(device, cache, configured, lastIp?.ip ?? null);
  const primaryMac = deviceMac(device);
  const primaryMacRow = knownMacs.length > 0 ? (primaryMac !== null ? knownMacs.indexOf(primaryMac) : -1) : 0;
  const primaryIpCol = canonicalIps.length > 0 ? (lastIp !== null ? canonicalIps.findIndex((x) => x.key === lastIp.key) : -1) : 0;

  // Addressless multi-MAC (or MAC+range) path: at most 1 IP column (`ip === null`).
  if (canonicalIps.length === 0) {
    const rowOutcomes: { label: string | null; outcome: SelectionOutcome; key: string }[] = [];
    for (let i = 0; i < baseMacCount; i++) {
      const m = knownMacs[i] ?? null;
      let out = evaluateAt(compiled, admissions, m, null, defaultProfile, {
        allowUnconfiguredMac: m === null ? baseAllowUnconf : false,
      });
      if (i === primaryMacRow && configuredOutcome !== null && out.source === "unknown") {
        out = configuredOutcome;
      }
      rowOutcomes.push({ label: m, outcome: out, key: variationOutcomeKey(out) });
    }
    if (rangeOnlyUncovered) {
      const out = evaluateAddresslessRangeOnly(compiled, admissions, rangeOnlyUncovered, defaultProfile);
      rowOutcomes.push({ label: "without MAC", outcome: out, key: variationOutcomeKey(out) });
    }
    const firstKey = rowOutcomes[0]?.key;
    if (rowOutcomes.every((r) => r.key === firstKey)) return undefined;
    return {
      by: "mac",
      outcomes: rowOutcomes.map((r) => ({ label: r.label, outcome: r.outcome })),
    };
  }

  // Observed-IP fast path: deduplicate uniform leaf IPs and equivalent MAC classes before evaluating.
  const defRule = defaultProfile && admissions.hasProfiles() ? admissions.getRuleInfo(defaultProfile) : null;

  // 1. Collect unique MAC-client rules present on this device (needed to check partial-IP splits on leaves).
  const deviceMacRuleSet = new Set<CompiledProfileAdmission>();
  const deviceMacRules: CompiledProfileAdmission[] = [];
  if (admissions.hasProfiles()) {
    for (const m of knownMacs) {
      const idx = compiled.macOwner.get(m);
      const c = idx !== undefined ? compiled.clients[idx] : undefined;
      if (!c?.profile) continue;
      const r = admissions.getRuleInfo(c.profile);
      if (r && r.kind === "rules" && !deviceMacRuleSet.has(r)) {
        deviceMacRuleSet.add(r);
        deviceMacRules.push(r);
      }
    }
  }

  // 2. Partition observed IPs into IP equivalence classes and collect chain MAC rules across visited leaves.
  interface IpClass {
    rep: CachedParsedIp;
    leafInfo: LeafPathInfo | null;
    uniformLeaf: boolean;
  }
  const ipClasses: IpClass[] = [];
  const ipClassByKey = new Map<string, number>();
  const ipClassOf = new Int32Array(ipCount);
  const chainMacRuleSet = new Set<CompiledProfileAdmission>();
  const chainMacRules: CompiledProfileAdmission[] = [];
  const visitedLeaves = new Set<LeafPathInfo>();
  const v4UnownedUniform = cache.isUnownedFamilyUniform(4, deviceMacRules);
  const v6UnownedUniform = cache.isUnownedFamilyUniform(6, deviceMacRules);

  for (let j = 0; j < ipCount; j++) {
    const cIp = canonicalIps[j];
    if (!cIp) continue;
    if (cIp.leafId >= 0) {
      const info = cache.getLeafPathInfo(cIp.ip.family, cIp.leafId);
      if (!visitedLeaves.has(info)) {
        visitedLeaves.add(info);
        for (const r of info.macRulesOnChain) {
          if (!chainMacRuleSet.has(r)) {
            chainMacRuleSet.add(r);
            chainMacRules.push(r);
          }
        }
      }
      let uniformForDevice = info.uniformIp;
      if (uniformForDevice && deviceMacRules.length > 0) {
        for (const r of deviceMacRules) {
          if (cache.macRuleSplitsLeaf(cIp.ip.family, info, r)) {
            uniformForDevice = false;
            break;
          }
        }
      }
      const clsKey = uniformForDevice ? `${cIp.ip.family}:${cIp.leafId}` : `u:${j}`;
      let clsId = ipClassByKey.get(clsKey);
      if (clsId === undefined) {
        clsId = ipClasses.length;
        ipClassByKey.set(clsKey, clsId);
        ipClasses.push({ rep: cIp, leafInfo: info, uniformLeaf: uniformForDevice });
      }
      ipClassOf[j] = clsId;
    } else {
      const uniformUnowned = cIp.ip.family === 4 ? v4UnownedUniform : v6UnownedUniform;
      const clsKey = uniformUnowned ? `o:${cIp.ip.family}` : `u:${j}`;
      let clsId = ipClassByKey.get(clsKey);
      if (clsId === undefined) {
        clsId = ipClasses.length;
        ipClassByKey.set(clsKey, clsId);
        ipClasses.push({ rep: cIp, leafInfo: null, uniformLeaf: false });
      }
      ipClassOf[j] = clsId;
    }
  }

  // 3. Partition base MACs into MAC equivalence classes.
  interface MacClass {
    repMac: string | null;
    macIdx: number;
    allowUnconf: boolean;
    directAdmitOutcome: SelectionOutcome | null;
    canReuseLeafNoMac: boolean;
  }
  const macClasses: MacClass[] = [];
  const macClassByKey = new Map<string, number>();
  const macClassOf = new Int32Array(baseMacCount);

  if (knownMacs.length === 0) {
    macClasses.push({
      repMac: null,
      macIdx: -1,
      allowUnconf: baseAllowUnconf,
      directAdmitOutcome: null,
      canReuseLeafNoMac: true,
    });
    macClassOf[0] = 0;
  } else {
    for (let i = 0; i < knownMacs.length; i++) {
      const m = knownMacs[i];
      if (m === undefined) continue;
      const macIdx = compiled.macOwner.get(m);
      const macClient = macIdx !== undefined ? compiled.clients[macIdx] : undefined;
      const macRule = macClient?.profile && admissions.hasProfiles() ? admissions.getRuleInfo(macClient.profile) : null;
      const ownAdmit = Boolean(
        macClient?.profile && macIdx !== undefined && macRule && (macRule.kind === "all" || ruleHasMac(macRule, m)),
      );
      if (ownAdmit && macClient?.profile && macIdx !== undefined) {
        const clsKey = `a:${macIdx}`;
        let clsId = macClassByKey.get(clsKey);
        if (clsId === undefined) {
          clsId = macClasses.length;
          macClassByKey.set(clsKey, clsId);
          const macNaming = { index: macIdx, entry: macClient, matchedBy: "mac" as const };
          macClasses.push({
            repMac: m,
            macIdx,
            allowUnconf: false,
            directAdmitOutcome: {
              naming: macNaming,
              profileId: macClient.profile,
              source: "client",
              profileClient: macNaming,
            },
            canReuseLeafNoMac: false,
          });
        }
        macClassOf[i] = clsId;
        continue;
      }
      const defHit = Boolean(defRule && defRule.macPieces.length > 0 && ruleHasMac(defRule, m));
      let chainMask = "";
      let anyChainHit = false;
      for (const chainRule of chainMacRules) {
        if (ruleHasMac(chainRule, m)) {
          chainMask += "1";
          anyChainHit = true;
        } else {
          chainMask += "0";
        }
      }
      const clsKey = `m:${macIdx ?? -1}:${defHit ? 1 : 0}:${chainMask}`;
      let clsId = macClassByKey.get(clsKey);
      if (clsId === undefined) {
        clsId = macClasses.length;
        macClassByKey.set(clsKey, clsId);
        macClasses.push({
          repMac: m,
          macIdx: macIdx ?? -1,
          allowUnconf: false,
          directAdmitOutcome: null,
          canReuseLeafNoMac: !macClient?.profile && !defHit && !anyChainHit,
        });
      }
      macClassOf[i] = clsId;
    }
  }

  // 4. Evaluate only `(macClasses × ipClasses)` (plus range-only IP classes if present),
  //    reusing fleet-wide leaf summaries whenever applicable.
  const numMacClasses = macClasses.length;
  const numIpClasses = ipClasses.length;
  const gridOutcomes: SelectionOutcome[] = [];
  const gridKeys: string[] = [];
  let firstDistinctKey: string | null = null;
  let allSameKeys = true;

  const evalLeafNoMac = (ipCls: IpClass, allowUnconf: boolean): SelectionOutcome => {
    const info = ipCls.leafInfo;
    if (ipCls.uniformLeaf && info) {
      const cached = allowUnconf ? info.noMacWithUnconf : info.noMacNoUnconf;
      if (cached) return cached;
      const out = evaluateAt(compiled, admissions, null, ipCls.rep.ip, defaultProfile, {
        allowUnconfiguredMac: allowUnconf,
        rangeMatches: info.rangeMatches,
      });
      if (allowUnconf) info.noMacWithUnconf = out;
      else info.noMacNoUnconf = out;
      return out;
    }
    return evaluateAt(compiled, admissions, null, ipCls.rep.ip, defaultProfile, {
      allowUnconfiguredMac: allowUnconf,
      rangeMatches: info ? info.rangeMatches : EMPTY_RANGE_MATCHES,
    });
  };

  for (let mc = 0; mc < numMacClasses; mc++) {
    const mCls = macClasses[mc];
    if (!mCls) continue;
    const macClient = mCls.macIdx >= 0 ? compiled.clients[mCls.macIdx] : undefined;
    const macNaming = macClient ? { index: mCls.macIdx, entry: macClient, matchedBy: "mac" as const } : null;
    for (let ic = 0; ic < numIpClasses; ic++) {
      const ipCls = ipClasses[ic];
      if (!ipCls) continue;
      let out: SelectionOutcome;
      if (mCls.directAdmitOutcome) {
        out = mCls.directAdmitOutcome;
      } else if (mCls.canReuseLeafNoMac && ipCls.uniformLeaf && ipCls.leafInfo) {
        const base = evalLeafNoMac(ipCls, mCls.allowUnconf);
        out = macNaming ? { ...base, naming: macNaming } : base;
      } else {
        out = evaluateAt(compiled, admissions, mCls.repMac, ipCls.rep.ip, defaultProfile, {
          allowUnconfiguredMac: mCls.allowUnconf,
          rangeMatches: ipCls.leafInfo ? ipCls.leafInfo.rangeMatches : EMPTY_RANGE_MATCHES,
        });
      }
      const k = variationOutcomeKey(out);
      gridOutcomes.push(out);
      gridKeys.push(k);
      if (firstDistinctKey === null) firstDistinctKey = k;
      else if (k !== firstDistinctKey) allSameKeys = false;
    }
  }

  let rangeOnlyClassOutcomes: (SelectionOutcome | undefined)[] | null = null;
  let rangeOnlyClassKeys: (string | undefined)[] | null = null;
  if (rangeOnlyIpIndices && rangeOnlyIpIndices.length > 0) {
    rangeOnlyClassOutcomes = Array.from<SelectionOutcome | undefined>({ length: numIpClasses });
    rangeOnlyClassKeys = Array.from<string | undefined>({ length: numIpClasses });
    for (const j of rangeOnlyIpIndices) {
      const ic = ipClassOf[j] ?? 0;
      const ipCls = ipClasses[ic];
      if (!ipCls || rangeOnlyClassOutcomes[ic] !== undefined) continue;
      const out = evalLeafNoMac(ipCls, true);
      const k = variationOutcomeKey(out);
      rangeOnlyClassOutcomes[ic] = out;
      rangeOnlyClassKeys[ic] = k;
      if (firstDistinctKey === null) firstDistinctKey = k;
      else if (k !== firstDistinctKey) allSameKeys = false;
    }
  }

  // Keep core's verified answer for the primary `(primaryMacRow, primaryIpCol)` slot when local
  // evaluation returns `unknown` (e.g. unread `/networks`) so unresolved sibling slots never
  // collapse into definite refusal.
  let primaryOverridden = false;
  let configuredKey = "";
  if (configuredOutcome !== null && primaryMacRow >= 0 && primaryIpCol >= 0) {
    const pCell = (macClassOf[primaryMacRow] ?? 0) * numIpClasses + (ipClassOf[primaryIpCol] ?? 0);
    const primaryLocal = gridOutcomes[pCell];
    if (primaryLocal && primaryLocal.source === "unknown") {
      primaryOverridden = true;
      configuredKey = variationOutcomeKey(configuredOutcome);
      if (configuredKey !== firstDistinctKey) allSameKeys = false;
    }
  }

  // Fast exit: all feasible slots agree — zero slot arrays or label strings allocated.
  if (allSameKeys) return undefined;

  const keyAtBase = (i: number, j: number): string =>
    primaryOverridden && i === primaryMacRow && j === primaryIpCol
      ? configuredKey
      : (gridKeys[(macClassOf[i] ?? 0) * numIpClasses + (ipClassOf[j] ?? 0)] ?? "");

  if (primaryOverridden) {
    let allEqualConfigured = true;
    outer: for (let i = 0; i < baseMacCount; i++) {
      for (let j = 0; j < ipCount; j++) {
        if (keyAtBase(i, j) !== configuredKey) {
          allEqualConfigured = false;
          break outer;
        }
      }
    }
    if (allEqualConfigured && rangeOnlyIpIndices && rangeOnlyClassKeys) {
      for (const j of rangeOnlyIpIndices) {
        if (rangeOnlyClassKeys[ipClassOf[j] ?? 0] !== configuredKey) {
          allEqualConfigured = false;
          break;
        }
      }
    }
    if (allEqualConfigured) return undefined;
  }

  const outcomeAtBase = (i: number, j: number): SelectionOutcome | undefined =>
    primaryOverridden && i === primaryMacRow && j === primaryIpCol && configuredOutcome !== null
      ? configuredOutcome
      : gridOutcomes[(macClassOf[i] ?? 0) * numIpClasses + (ipClassOf[j] ?? 0)];

  const rangeOnlySet = rangeOnlyIpIndices ? new Set(rangeOnlyIpIndices) : null;
  const totalMacRows = baseMacCount + (rangeOnlySet && rangeOnlySet.size > 0 ? 1 : 0);

  let variesByMac = false;
  if (totalMacRows > 1) {
    for (let j = 0; j < ipCount && !variesByMac; j++) {
      const base = keyAtBase(0, j);
      for (let i = 1; i < baseMacCount; i++) {
        if (keyAtBase(i, j) !== base) {
          variesByMac = true;
          break;
        }
      }
      if (!variesByMac && rangeOnlySet?.has(j) && rangeOnlyClassKeys && rangeOnlyClassKeys[ipClassOf[j] ?? 0] !== base) {
        variesByMac = true;
      }
    }
  }

  let variesByIp = false;
  if (ipCount > 1) {
    for (let i = 0; i < baseMacCount && !variesByIp; i++) {
      const base = keyAtBase(i, 0);
      for (let j = 1; j < ipCount; j++) {
        if (keyAtBase(i, j) !== base) {
          variesByIp = true;
          break;
        }
      }
    }
    if (!variesByIp && rangeOnlyIpIndices && rangeOnlyIpIndices.length > 1 && rangeOnlyClassKeys) {
      const firstIdx = rangeOnlyIpIndices[0];
      const base = firstIdx !== undefined ? rangeOnlyClassKeys[ipClassOf[firstIdx] ?? 0] : undefined;
      for (let r = 1; r < rangeOnlyIpIndices.length; r++) {
        const idx = rangeOnlyIpIndices[r];
        if (idx !== undefined && rangeOnlyClassKeys[ipClassOf[idx] ?? 0] !== base) {
          variesByIp = true;
          break;
        }
      }
    }
    // Sparse `rangeOnly` row (feasible at a strict subset of IPs): if its outcome differs from
    // the base MACs where present, the set of feasible outcomes differs across IPs.
    if (!variesByIp && rangeOnlySet && rangeOnlySet.size > 0 && rangeOnlySet.size < ipCount && rangeOnlyClassKeys) {
      for (const j of rangeOnlySet) {
        const rKey = rangeOnlyClassKeys[ipClassOf[j] ?? 0];
        let matchedBase = false;
        for (let i = 0; i < baseMacCount; i++) {
          if (keyAtBase(i, j) === rKey) {
            matchedBase = true;
            break;
          }
        }
        if (!matchedBase) {
          variesByIp = true;
          break;
        }
      }
    }
  }

  const by: "mac" | "address" | "mac_and_address" =
    variesByMac && variesByIp ? "mac_and_address" : variesByMac ? "mac" : "address";

  if (by === "mac") {
    const outcomes: ProtectionSlotOutcome[] = [];
    for (let i = 0; i < baseMacCount; i++) {
      const outcome = outcomeAtBase(i, 0);
      if (outcome) outcomes.push({ label: knownMacs[i] ?? null, outcome });
    }
    if (rangeOnlyIpIndices && rangeOnlyIpIndices.length > 0 && rangeOnlyClassOutcomes) {
      const firstIdx = rangeOnlyIpIndices[0];
      const outcome = firstIdx !== undefined ? rangeOnlyClassOutcomes[ipClassOf[firstIdx] ?? 0] : undefined;
      if (outcome) outcomes.push({ label: "without MAC", outcome });
    }
    return { by, outcomes };
  }
  if (by === "address") {
    const outcomes: ProtectionSlotOutcome[] = [];
    for (let j = 0; j < ipCount; j++) {
      const cIp = canonicalIps[j];
      const outcome = outcomeAtBase(0, j);
      if (cIp && outcome) outcomes.push({ label: ipLabelOf(cIp), outcome });
    }
    return { by, outcomes };
  }

  const multiIp = ipCount > 1;
  const outcomes: ProtectionSlotOutcome[] = [];
  for (let i = 0; i < baseMacCount; i++) {
    const m = knownMacs[i] ?? null;
    for (let j = 0; j < ipCount; j++) {
      const cIp = canonicalIps[j];
      const outcome = outcomeAtBase(i, j);
      if (!cIp || !outcome) continue;
      const ipLabel = ipLabelOf(cIp);
      outcomes.push({
        label: m !== null ? (multiIp ? `${m} at ${ipLabel}` : m) : ipLabel,
        outcome,
      });
    }
  }
  if (rangeOnlyIpIndices && rangeOnlyClassOutcomes) {
    for (const j of rangeOnlyIpIndices) {
      const cIp = canonicalIps[j];
      const outcome = rangeOnlyClassOutcomes[ipClassOf[j] ?? 0];
      if (!cIp || !outcome) continue;
      const ipLabel = ipLabelOf(cIp);
      outcomes.push({
        label: multiIp ? `without MAC at ${ipLabel}` : "without MAC",
        outcome,
      });
    }
  }
  return { by, outcomes };
}

/**
 * Evaluates all feasible `(known MAC, observed IP)` slots (plus feasible range-only paths for
 * named MAC+range clients) when a device has multiple slots, returning a collapsed variation
 * summary whenever selection differs across MACs or addresses. Single-slot devices return
 * `undefined` with zero extra evaluations. When `configured` is supplied, core's verified answer
 * for the primary `(primaryMac, lastIp)` slot is preserved if local admission data is unread.
 */
export function computeProtectionVariation(
  device: Pick<SeenDevice, "key" | "mac" | "addresses"> & { macs?: readonly string[] },
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  defaultProfile: string | null | undefined,
  configured?: Configured,
): ProtectionVariation | undefined {
  const cache = new SelectionBatchCache(compiled, admissions, [defaultProfile]);
  return computeProtectionVariationWithCache(device, configured, cache, defaultProfile);
}

function protectionOfMaps(
  c: Configured,
  loggedClient: string | null,
  clientByName: ReadonlyMap<string, ClientDef>,
  profileById: ReadonlyMap<string, ProfileDef>,
  namingEntry?: { entry: ClientDef; matchedBy: "mac" | "source_range" } | null,
  varies?: ProtectionVariation,
): Protection {
  const byEntry = c.reason === "client_mac" || c.reason === "client_range";
  const configuredEntry = c.client ? (clientByName.get(c.client) ?? null) : null;
  const entry = configuredEntry ?? namingEntry?.entry ?? null;
  const matchedBy = c.reason === "client_mac" ? "mac" : c.reason === "client_range" ? "source_range" : (namingEntry?.matchedBy ?? null);
  const profileId = c.profile ?? null;
  return {
    entry,
    ...(namingEntry !== undefined ? { namingEntry } : {}),
    matchedBy,
    profileId,
    profile: profileId ? (profileById.get(profileId) ?? null) : null,
    source: byEntry ? "client" : c.reason === "default" ? "default" : "none",
    loggedClient,
    agrees: loggedClient === ((namingEntry?.entry ?? entry)?.name ?? null),
    ...(varies ? { varies } : {}),
  };
}

/**
 * Core's answer (`configured`) as a protection, with the client entry and the profile it names.
 * Because core sets `configured.client` to null on `default` and `none`, `namingEntry` supplies
 * the names-only client entry when one exists so the UI can distinguish a named-only device from
 * an unnamed one.
 */
export function protectionOf(
  c: Configured,
  loggedClient: string | null,
  clients: ClientDef[],
  profiles: ProfileDef[],
  namingEntry?: { entry: ClientDef; matchedBy: "mac" | "source_range" } | null,
): Protection {
  const clientByName = new Map(clients.map((x) => [x.name ?? "", x]));
  const profileById = new Map(profiles.map((p) => [p.id ?? "", p]));
  return protectionOfMaps(c, loggedClient, clientByName, profileById, namingEntry);
}

function protectionForCompiled(
  device: DeviceLike & { configured?: Configured },
  compiled: CompiledClients,
  clientByName: ReadonlyMap<string, ClientDef>,
  profileById: ReadonlyMap<string, ProfileDef>,
  getBatchCache: () => SelectionBatchCache,
  defaultProfile: string | null | undefined,
): Protection {
  const loggedClient = retainedLoggedClient(device.key);
  if (device.configured) {
    const cache = getBatchCache();
    const naming = cache.namingForDevice(device);
    const varies = computeProtectionVariationWithCache(device, device.configured, cache, defaultProfile);
    return protectionOfMaps(device.configured, loggedClient, clientByName, profileById, naming, varies);
  }
  const cache = getBatchCache();
  const lastIp = cache.resolveLastIp(device);
  const out = evaluateAt(compiled, cache.admissions, deviceMac(device), lastIp?.ip ?? null, defaultProfile ?? null, {
    rangeMatches:
      lastIp !== null
        ? lastIp.leafId >= 0
          ? cache.getLeafPathInfo(lastIp.ip.family, lastIp.leafId).rangeMatches
          : EMPTY_RANGE_MATCHES
        : undefined,
  });
  const effectiveEntry = out.profileClient ?? out.naming;
  const source: ProfileSource = out.source === "client" ? "client" : out.source === "default" ? "default" : "none";
  const naming = out.naming ? { entry: out.naming.entry, matchedBy: out.naming.matchedBy } : null;
  const varies = computeProtectionVariationWithCache(device, undefined, cache, defaultProfile ?? null);
  return {
    entry: effectiveEntry?.entry ?? null,
    namingEntry: naming,
    matchedBy: effectiveEntry?.matchedBy ?? null,
    profileId: out.profileId,
    profile: out.profileId ? (profileById.get(out.profileId) ?? null) : null,
    source,
    loggedClient,
    agrees: loggedClient === ((out.naming ?? effectiveEntry)?.entry.name ?? null),
    ...(varies ? { varies } : {}),
  };
}

/**
 * Computes protection for an entire list of seen devices, compiling client ranges and admission
 * rules once per list and evaluating each row once rather than per table cell.
 */
export function protectionMapFor(
  devices: readonly (DeviceLike & { configured?: Configured })[],
  clients: readonly ClientDef[],
  profiles: readonly ProfileDef[] | undefined,
  defaultProfile: string | null | undefined,
  networks?: readonly NetworkDef[],
): Map<string, Protection> {
  const compiled = compileClients(clients);
  const clientByName = new Map(clients.map((x) => [x.name ?? "", x]));
  const profileById = new Map((profiles ?? []).map((p) => [p.id ?? "", p]));
  let batchCache: SelectionBatchCache | null = null;
  const getBatchCache = () => {
    if (!batchCache) {
      const admissions = new CompiledAdmissions(compiled, {
        profiles: profiles !== undefined && profiles.length > 0 ? profiles : undefined,
        networks,
        assumeAdmittedWithoutProfiles: profiles !== undefined && profiles.length === 0,
      });
      batchCache = new SelectionBatchCache(compiled, admissions, [defaultProfile]);
    }
    return batchCache;
  };
  const map = new Map<string, Protection>();
  for (const device of devices) {
    map.set(device.key, protectionForCompiled(device, compiled, clientByName, profileById, getBatchCache, defaultProfile));
  }
  return map;
}

/** A device's protection: core's `configured` when the device carries it, else worked out by edge/core selection rules at `last_ip`. */
export function protectionFor(
  device: DeviceLike & { configured?: Configured },
  clients: ClientDef[],
  profiles: ProfileDef[] | undefined,
  defaultProfile: string | null | undefined,
  networks?: readonly NetworkDef[],
): Protection {
  const compiled = compileClients(clients);
  const clientByName = new Map(clients.map((x) => [x.name ?? "", x]));
  const profileById = new Map((profiles ?? []).map((p) => [p.id ?? "", p]));
  let batchCache: SelectionBatchCache | null = null;
  const getBatchCache = () => {
    if (!batchCache) {
      const admissions = new CompiledAdmissions(compiled, {
        profiles: profiles !== undefined && profiles.length > 0 ? profiles : undefined,
        networks,
        assumeAdmittedWithoutProfiles: profiles !== undefined && profiles.length === 0,
      });
      batchCache = new SelectionBatchCache(compiled, admissions, [defaultProfile]);
    }
    return batchCache;
  };
  return protectionForCompiled(device, compiled, clientByName, profileById, getBatchCache, defaultProfile);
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

export interface AddressOutcome {
  /** Canonical IP string, or null when the device has no observed IP address. */
  address: string | null;
  matchedBy: "mac" | "source_range";
  outcome: SelectionOutcome;
  before: SelectionOutcome | null;
}

export interface DraftNamedDevice {
  device: SeenDevice;
  /** Per-address outcomes in deterministic canonical IP order (IPv4 ascending, then IPv6 ascending). */
  addresses: AddressOutcome[];
}

export interface DraftProfileOnlySlot {
  address: string | null;
  namedBy: ClientDef;
  outcome: SelectionOutcome;
  before: SelectionOutcome | null;
}

export interface DraftProfileOnlyDevice {
  device: SeenDevice;
  addresses: DraftProfileOnlySlot[];
}

export interface DraftLostSlot {
  address: string | null;
  leftNaming: boolean;
  leftProfile: boolean;
  before: SelectionOutcome;
  after: SelectionOutcome;
}

export interface DraftLostDevice {
  device: SeenDevice;
  addresses: DraftLostSlot[];
}

export interface DraftShadowedSlot {
  address: string | null;
  winner: ClientDef;
  reason: ShadowReason;
  outcome: SelectionOutcome;
}

export interface DraftShadowedDevice {
  device: SeenDevice;
  addresses: DraftShadowedSlot[];
}

export interface DraftIndirectSlot {
  address: string | null;
  before: SelectionOutcome;
  after: SelectionOutcome;
}

export interface DraftIndirectDevice {
  device: SeenDevice;
  addresses: DraftIndirectSlot[];
}

export interface DraftUnknownSlot {
  address: string | null;
  outcome: SelectionOutcome;
  before: SelectionOutcome | null;
  /** True when the entry claims a formerly unconfigured MAC that may name this range-named device. */
  namingUncertainByMac?: boolean;
  /** True when both MAC and range paths are guaranteed to give the same profile through this draft entry itself. */
  alwaysProfiledByDraft?: boolean;
}

export interface DraftUnknownDevice {
  device: SeenDevice;
  addresses: DraftUnknownSlot[];
}

export type ProfileStatus =
  | { kind: "none" }
  | { kind: "admitted_all" }
  | { kind: "conditional" }
  | { kind: "denies_all" }
  | { kind: "missing" }
  | { kind: "unknown"; cause: UnknownCause };

export interface PossibleRangeFallthrough {
  /** Other profiled client entries whose owned source ranges can catch fallthrough from this names-only entry. */
  clients: string[];
  /** True when admission of one or more of those range clients is not known yet. */
  hasUnknown: boolean;
}

export interface DraftReachability {
  /** Whether this entry can directly name at least one future device (owns a MAC, or an uncovered native IP in its owned ranges). */
  canName: boolean;
  /**
   * Whether `entry.profile` can take effect for at least one future query through this entry
   * (either directly or by fallthrough from narrower/MAC entries). `"none"` when `entry.profile` is unset.
   */
  profile: "none" | "reachable" | "unreachable" | "unknown";
  /** Cause of `"unknown"` profile reachability (unread profiles or networks). */
  profileUnknownCause?: UnknownCause;
  /** True when `entry` owns at least one range and strictly more specific ranges cover every native IP in its owned ranges. */
  allOwnedRangesCoveredForNaming: boolean;
  /** True when `entry` cannot name any device directly, yet its profile can still take effect by fallthrough. */
  profileOnlyByFallthrough: boolean;
}

export interface ClientDraftImpact {
  draftIndex: number;
  /** Seen devices the draft names on one or more addresses (wins naming by MAC or most specific range). */
  named: DraftNamedDevice[];
  /** Seen devices named by another entry with no usable profile, where the draft supplies (or may supply) its profile via fallthrough. */
  profileOnly: DraftProfileOnlyDevice[];
  /** When editing an existing entry: seen devices/addresses that were named or profiled by `saved` and leave it after the edit. */
  lost: DraftLostDevice[];
  /** Seen devices/addresses whose effective protection changes indirectly (e.g. through a profile's client-referenced `admitted_sources`). */
  indirect: DraftIndirectDevice[];
  /** Seen devices/addresses matching the draft's valid MACs or ranges definitively beaten by another entry for both naming and profile. */
  shadowed: DraftShadowedDevice[];
  /** Seen devices/addresses matching the draft where an earlier entry's unread profiles/networks blocked a definite result. */
  unknown: DraftUnknownDevice[];
  /** Number of valid MACs and complete, valid source ranges on the draft. */
  validMatchers: number;
  /** Number of MACs and canonical prefixes actually owned by `draft` in the compiled list (0 when all are owned earlier). */
  ownedMatchers: number;
  /** True when `draft` has valid matchers, yet earlier entries permanently own every MAC and canonical prefix it lists. */
  permanentlyShadowed: boolean;
  /** Number of MACs and canonical prefixes owned by `saved` prior to this edit (0 when previously permanently shadowed). */
  savedOwnedMatchers: number;
  /** Actual naming vs profile reachability of `draft` across its owned MACs and source ranges (accounting for split coverage and fallthrough). */
  reachability: DraftReachability;
  /** Actual naming vs profile reachability of `saved` prior to this edit. */
  savedReachability: DraftReachability;
  /** Known admission status of `draft.profile` itself (e.g. `denies_all` for empty `admitted_sources: []`, or `unknown` when unread). */
  draftProfileStatus: ProfileStatus;
  /** Known admission status of `saved?.profile` against the pre-edit configuration. */
  savedProfileStatus: ProfileStatus;
  /** Known status of `defaultProfile` after this edit (distinguishing `none`, `denies_all`, `missing`, and `unknown`). */
  defaultProfileStatus: ProfileStatus;
  /** Known status of `defaultProfile` against the saved, before-edit client list (for previous-assignment copy). */
  savedDefaultProfileStatus: ProfileStatus;
  /** When `draft` is names-only, other profiled range clients that future matches of `draft` can still fall through to. */
  possibleRangeFallthrough: PossibleRangeFallthrough;
  /** When `saved` was names-only, other profiled range clients that future matches of `saved` could fall through to. */
  savedPossibleRangeFallthrough: PossibleRangeFallthrough;
}

interface ForestNodeLike<T> {
  id: number;
  range: OwnedRange;
  interval: T;
  parent: number;
  children: number[];
}

interface FamilyIntervalOps<T> {
  split(rem: readonly T[], sub: readonly T[]): { intersected: boolean; admitted: T[]; remaining: T[] };
  splitRule(rem: readonly T[], rule: CompiledProfileAdmission): { intersected: boolean; admitted: T[]; remaining: T[] };
  union(a: readonly T[], b: readonly T[]): T[];
  merge(intervals: readonly T[]): T[];
  appendDisjoint(out: T[], src: readonly T[]): void;
  nativeOf(interval: T): T[];
}

const V4_OPS: FamilyIntervalOps<V4Interval> = {
  split: v4SplitIntervals,
  splitRule: (rem, rule) => v4SplitPieces(rem, rule.v4Pieces),
  union: v4UnionSorted,
  merge: mergeV4Intervals,
  appendDisjoint: appendDisjointV4Intervals,
  nativeOf: (interval) => [interval],
};

const V6_OPS: FamilyIntervalOps<V6Interval> = {
  split: v6SplitIntervals,
  splitRule: (rem, rule) => v6SplitPieces(rem, rule.v6Pieces),
  union: v6UnionSorted,
  merge: mergeV6Intervals,
  appendDisjoint: appendDisjointV6Intervals,
  nativeOf: (interval) => excludeMappedV6([interval]),
};

/**
 * Shared exact prefix-forest check for unread `/profiles`: whether every address in `avail` is
 * covered by at least one descendant (excluding `skipClientIndex`) assigning `targetProfileId`.
 */
function isCoveredBySameProfileIdInSubtrees<T>(
  nodes: readonly ForestNodeLike<T>[],
  rootIds: readonly number[],
  avail: readonly T[],
  targetProfileId: string,
  compiled: CompiledClients,
  ops: FamilyIntervalOps<T>,
  skipClientIndex: number,
): boolean {
  if (avail.length === 0) return true;
  if (rootIds.length === 0) return false;
  const raw: T[] = [];
  const stack: number[] = [];
  for (let i = rootIds.length - 1; i >= 0; i--) {
    const rid = rootIds[i];
    if (rid !== undefined) stack.push(rid);
  }
  while (stack.length > 0) {
    const id = stack.pop();
    if (id === undefined) break;
    const v = nodes[id];
    if (!v) continue;
    const vNative = ops.nativeOf(v.interval);
    if (vNative.length === 0) continue;
    if (v.range.index !== skipClientIndex && compiled.clients[v.range.index]?.profile === targetProfileId) {
      for (const iv of vNative) raw.push(iv);
      continue;
    }
    for (let i = v.children.length - 1; i >= 0; i--) {
      const cid = v.children[i];
      if (cid !== undefined) stack.push(cid);
    }
  }
  if (raw.length === 0) return false;
  return ops.split(avail, ops.merge(raw)).remaining.length === 0;
}

/**
 * Shared exact per-unread-network coverage check across combined prefix-path admissions:
 * returns `true` iff at least one unread network `netId ∈ targetUnknownNets` leaves a non-empty
 * subset of `avail` uncovered by descendants (excluding `skipClientIndex`) referencing `netId`.
 */
function hasUncoveredUnknownNetworkInSubtrees<T>(
  nodes: readonly ForestNodeLike<T>[],
  rootIds: readonly number[],
  avail: readonly T[],
  targetUnknownNets: ReadonlySet<string>,
  admissions: CompiledAdmissions,
  compiled: CompiledClients,
  ops: FamilyIntervalOps<T>,
  skipClientIndex: number,
): boolean {
  if (targetUnknownNets.size === 0 || avail.length === 0) return false;
  if (rootIds.length === 0) return true;
  const targetList = [...targetUnknownNets];
  const rawByNet = new Map<string, T[]>();
  const stack: { id: number; covered: ReadonlySet<string> | null }[] = [];
  for (let i = rootIds.length - 1; i >= 0; i--) {
    const rid = rootIds[i];
    if (rid !== undefined) stack.push({ id: rid, covered: null });
  }
  while (stack.length > 0) {
    const item = stack.pop();
    if (!item) break;
    const v = nodes[item.id];
    if (!v) continue;
    const vNative = ops.nativeOf(v.interval);
    if (vNative.length === 0) continue;
    let nextCovered = item.covered;
    if (v.range.index !== skipClientIndex) {
      const other = compiled.clients[v.range.index];
      const rule = other?.profile ? admissions.getRuleInfo(other.profile) : null;
      if (rule && rule.kind !== "none" && rule.unknownNetworkIds.size > 0) {
        let added: Set<string> | null = null;
        for (const netId of targetList) {
          if (nextCovered?.has(netId)) continue;
          if (rule.unknownNetworkIds.has(netId)) {
            const list = rawByNet.get(netId);
            if (list) {
              for (const iv of vNative) list.push(iv);
            } else {
              rawByNet.set(netId, [...vNative]);
            }
            if (!added) added = new Set(nextCovered ?? []);
            added.add(netId);
          }
        }
        if (added) nextCovered = added;
      }
    }
    if (nextCovered && nextCovered.size >= targetList.length) continue;
    for (let i = v.children.length - 1; i >= 0; i--) {
      const cid = v.children[i];
      if (cid !== undefined) stack.push({ id: cid, covered: nextCovered });
    }
  }
  for (const netId of targetList) {
    const raw = rawByNet.get(netId);
    if (!raw || raw.length === 0) return true;
    if (ops.split(avail, ops.merge(raw)).remaining.length > 0) return true;
  }
  return false;
}

function findPossibleRangeFallthrough(
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  entryIndex: number,
  entry: ClientDef | undefined,
): PossibleRangeFallthrough {
  if (entryIndex < 0 || !entry || entry.profile) return { clients: [], hasUnknown: false };
  const entryOwnedMacSet = new Set<string>();
  for (const [m, owner] of compiled.macOwner) {
    if (owner === entryIndex) entryOwnedMacSet.add(m);
  }
  const entryOwnedRanges = compiled.ownedRangesByClient.get(entryIndex) ?? [];
  if (entryOwnedMacSet.size === 0 && entryOwnedRanges.length === 0) {
    return { clients: [], hasUnknown: false };
  }

  const combineStatus = (
    cur: "possible" | "unknown" | "no",
    nextStatus: "possible" | "unknown" | "no",
  ): "possible" | "unknown" | "no" => {
    if (nextStatus === "possible" || cur === "possible") return "possible";
    if (nextStatus === "unknown" || cur === "unknown") return "unknown";
    return "no";
  };
  const statusByClient = new Map<number, "possible" | "unknown">();
  const record = (idx: number, next: "possible" | "unknown" | "no") => {
    if (next === "no") return;
    const prev = statusByClient.get(idx) ?? "no";
    const merged = combineStatus(prev, next);
    if (merged !== "no") statusByClient.set(idx, merged);
  };

  // Deduplicate `entry`'s owned MACs by the set of non-universal range-client profiles whose
  // `admitted_sources` directly list each MAC. Profiles that admit *every* owned MAC behave like
  // unconditional base consumers for this draft and consume their subtrees in the base pass.
  let totalMacSignatures = 0;
  let hasEmptySignature = false;
  const universalMacProfiles = new Set<string>();
  const distinctNonEmptyMacSignatures: Set<string>[] = [];
  if (entryOwnedMacSet.size > 0) {
    if (!admissions.hasProfiles()) {
      totalMacSignatures = 1;
      hasEmptySignature = true;
    } else {
      const rangeProfileIds = new Set<string>();
      for (const [otherIdx] of compiled.ownedRangesByClient) {
        if (otherIdx === entryIndex) continue;
        const pid = compiled.clients[otherIdx]?.profile;
        if (pid) rangeProfileIds.add(pid);
      }
      const sortedRangeProfileIds = [...rangeProfileIds].sort();
      const macToProfiles = new Map<string, string[]>();
      for (const pid of sortedRangeProfileIds) {
        const rule = admissions.getRuleInfo(pid);
        if (!rule || rule.kind !== "rules" || rule.macPieces.length === 0) continue;
        if (rule.macUpperBound >= entryOwnedMacSet.size) {
          let allHit = true;
          for (const m of entryOwnedMacSet) {
            if (!ruleHasMac(rule, m)) {
              allHit = false;
              break;
            }
          }
          if (allHit) {
            universalMacProfiles.add(pid);
            continue;
          }
        }
        if (rule.macUpperBound <= entryOwnedMacSet.size) {
          for (const piece of rule.macPieces) {
            for (const m of piece) {
              if (!entryOwnedMacSet.has(m)) continue;
              const list = macToProfiles.get(m);
              if (list) {
                if (list[list.length - 1] !== pid) list.push(pid);
              } else {
                macToProfiles.set(m, [pid]);
              }
            }
          }
        } else {
          for (const m of entryOwnedMacSet) {
            if (!ruleHasMac(rule, m)) continue;
            const list = macToProfiles.get(m);
            if (list) list.push(pid);
            else macToProfiles.set(m, [pid]);
          }
        }
      }
      hasEmptySignature = macToProfiles.size < entryOwnedMacSet.size;
      const seenKeys = new Set<string>();
      for (const list of macToProfiles.values()) {
        const key = list.join("\0");
        if (!seenKeys.has(key)) {
          seenKeys.add(key);
          distinctNonEmptyMacSignatures.push(new Set(list));
        }
      }
      // Order signatures to resolve both ends early: smallest active set first (maximizes ancestor
      // availability for base-reachable nodes), then descending size (resolves active profiles fastest).
      if (distinctNonEmptyMacSignatures.length > 2) {
        let minIdx = 0;
        let minSize = distinctNonEmptyMacSignatures[0]?.size ?? 0;
        for (let i = 1; i < distinctNonEmptyMacSignatures.length; i++) {
          const sz = distinctNonEmptyMacSignatures[i]?.size ?? 0;
          if (sz < minSize) {
            minSize = sz;
            minIdx = i;
          }
        }
        const [smallest] = distinctNonEmptyMacSignatures.splice(minIdx, 1);
        distinctNonEmptyMacSignatures.sort((a, b) => b.size - a.size);
        if (smallest) distinctNonEmptyMacSignatures.unshift(smallest);
      }
      totalMacSignatures = (hasEmptySignature ? 1 : 0) + distinctNonEmptyMacSignatures.length;
    }
  }

  const unconfMacCoverageCache = new Map<string, boolean>();
  const hasUncoveredUnconfMac = (prevProfileIds: readonly string[], curProfileId: string, curRule: CompiledProfileAdmission): boolean => {
    const key = `${prevProfileIds.join("\0")}\x01${curProfileId}`;
    const cached = unconfMacCoverageCache.get(key);
    if (cached !== undefined) return cached;
    const prevPieceSet = new Set<ReadonlySet<string>>();
    for (const pid of prevProfileIds) {
      const r = admissions.getRuleInfo(pid);
      if (!r) continue;
      for (const piece of admissions.getUnconfiguredMacPieces(r)) {
        prevPieceSet.add(piece);
      }
    }
    const prevPieces = [...prevPieceSet];
    let uncovered = false;
    for (const piece of admissions.getUnconfiguredMacPieces(curRule)) {
      if (prevPieceSet.has(piece)) continue;
      for (const um of piece) {
        if (prevPieces.every((s) => !s.has(um))) {
          uncovered = true;
          break;
        }
      }
      if (uncovered) break;
    }
    unconfMacCoverageCache.set(key, uncovered);
    return uncovered;
  };

  const analyzeFamily = <T,>(
    nodes: readonly ForestNodeLike<T>[],
    ownNodeIds: readonly number[],
    ops: FamilyIntervalOps<T>,
  ) => {
    if (nodes.length === 0) return;

    // 1) Owned MACs on `entry`: a query carrying an owned MAC can arrive from any IP and walks
    //    owned ranges in exact edge order (most specific prefix first; canonical prefixes are owned
    //    solely by their first client in list order). Compute the base IP-only bottom-up pass once
    //    in `O(R log R)`, then apply incremental updates only to nodes (and ancestors) matched by
    //    each distinct MAC-profile signature.
    if (totalMacSignatures > 0) {
      const baseAvail: T[][] = Array.from({ length: nodes.length }, () => []);
      const baseConsumed: T[][] = Array.from({ length: nodes.length }, () => []);
      const baseUnconsumed: T[][] = Array.from({ length: nodes.length }, () => []);
      const baseStatus: ("possible" | "unknown" | "no")[] = Array.from({ length: nodes.length }, () => "no");

      // `nodes` is in DFS preorder (`parent < child`), so reverse order is an exact post-order.
      for (let i = nodes.length - 1; i >= 0; i--) {
        const u = nodes[i];
        if (!u) continue;
        const uNative = ops.nativeOf(u.interval);
        if (uNative.length === 0) {
          baseAvail[i] = [];
          baseConsumed[i] = [];
          baseUnconsumed[i] = [];
          continue;
        }
        // Children are already sorted by `lo` and pairwise disjoint: append in O(total length)
        // without quadratic re-copying of `descConsumed`.
        const descConsumed: T[] = [];
        for (const childId of u.children) {
          const cc = baseConsumed[childId];
          if (cc && cc.length > 0) ops.appendDisjoint(descConsumed, cc);
        }
        const avail = descConsumed.length > 0 ? ops.split(uNative, descConsumed).remaining : uNative;
        baseAvail[i] = avail;
        if (avail.length === 0) {
          baseConsumed[i] = uNative;
          baseUnconsumed[i] = [];
          continue;
        }
        const other = compiled.clients[u.range.index];
        if (u.range.index === entryIndex || !other?.profile) {
          baseConsumed[i] = descConsumed;
          baseUnconsumed[i] = avail;
          continue;
        }
        if (!admissions.hasProfiles()) {
          baseStatus[i] = isCoveredBySameProfileIdInSubtrees(nodes, u.children, avail, other.profile, compiled, ops, entryIndex)
            ? "no"
            : "unknown";
          baseConsumed[i] = descConsumed;
          baseUnconsumed[i] = avail;
          continue;
        }
        const rule = admissions.getRuleInfo(other.profile);
        if (rule === null || rule.kind === "none") {
          baseConsumed[i] = descConsumed;
          baseUnconsumed[i] = avail;
          continue;
        }
        if (rule.kind === "all" || universalMacProfiles.has(other.profile)) {
          baseStatus[i] = "possible";
          baseConsumed[i] = uNative;
          baseUnconsumed[i] = [];
          continue;
        }
        const sp = ops.splitRule(avail, rule);
        if (sp.intersected) {
          baseStatus[i] = "possible";
          baseConsumed[i] = sp.remaining.length === 0 ? uNative : ops.union(descConsumed, sp.admitted);
          baseUnconsumed[i] = sp.remaining;
        } else {
          baseStatus[i] =
            rule.hasUnknownNetworks &&
            hasUncoveredUnknownNetworkInSubtrees(
              nodes,
              u.children,
              avail,
              rule.unknownNetworkIds,
              admissions,
              compiled,
              ops,
              entryIndex,
            )
              ? "unknown"
              : "no";
          baseConsumed[i] = descConsumed;
          baseUnconsumed[i] = avail;
        }
      }

      // If at least one owned MAC matches zero non-universal MAC profiles, every base-reachable node
      // is immediately confirmed reachable under that empty signature.
      if (hasEmptySignature) {
        for (let i = 0; i < nodes.length; i++) {
          const st = baseStatus[i] ?? "no";
          const u = nodes[i];
          if (u && st !== "no") record(u.range.index, st);
        }
      }

      const markedCount = new Int32Array(nodes.length);
      if (distinctNonEmptyMacSignatures.length > 0) {
        const nodesByProfile = new Map<string, number[]>();
        const unresolvedBaseNodes = new Set<number>();
        for (let i = 0; i < nodes.length; i++) {
          const u = nodes[i];
          if (!u) continue;
          if (!hasEmptySignature && baseStatus[i] !== "no" && statusByClient.get(u.range.index) !== "possible") {
            unresolvedBaseNodes.add(i);
          }
          if (u.range.index === entryIndex) continue;
          const pid = compiled.clients[u.range.index]?.profile;
          if (!pid) continue;
          const list = nodesByProfile.get(pid);
          if (list) list.push(i);
          else nodesByProfile.set(pid, [i]);
        }
        // Track profiles that still own at least one node whose client is not yet `"possible"`,
        // plus unique parent IDs for leaf-only profiles so resolved leaf groups can skip in O(1).
        const unresolvedProfileNodes = new Map<string, number[]>();
        const leafParentsByProfile = new Map<string, number[]>();
        for (const [pid, ids] of nodesByProfile) {
          let allLeaves = true;
          const parentSet = new Set<number>();
          const unresolved: number[] = [];
          for (const id of ids) {
            const u = nodes[id];
            if (!u) continue;
            if (statusByClient.get(u.range.index) !== "possible") unresolved.push(id);
            if (u.children.length > 0) allLeaves = false;
            else if (u.parent >= 0) parentSet.add(u.parent);
          }
          if (unresolved.length > 0) unresolvedProfileNodes.set(pid, unresolved);
          if (allLeaves) leafParentsByProfile.set(pid, [...parentSet]);
        }
        const recordAndPrune = (idx: number, next: "possible" | "unknown" | "no") => {
          record(idx, next);
        };
        const pruneUnresolvedProfile = (pid: string): boolean => {
          const ids = unresolvedProfileNodes.get(pid);
          if (!ids) return false;
          let remaining: number[] | null = null;
          for (const id of ids) {
            const u = nodes[id];
            if (u && statusByClient.get(u.range.index) !== "possible") {
              if (!remaining) remaining = [];
              remaining.push(id);
            }
          }
          if (remaining) {
            unresolvedProfileNodes.set(pid, remaining);
            return true;
          }
          unresolvedProfileNodes.delete(pid);
          return false;
        };

        for (const activeProfiles of distinctNonEmptyMacSignatures) {
          // Prune base nodes whose owning client is already confirmed `"possible"`.
          for (const bId of unresolvedBaseNodes) {
            const bNode = nodes[bId];
            if (!bNode || statusByClient.get(bNode.range.index) === "possible") {
              unresolvedBaseNodes.delete(bId);
            }
          }
          if (unresolvedBaseNodes.size === 0 && unresolvedProfileNodes.size === 0) {
            break;
          }
          // If every base-reachable node's client AND every active profile's clients are already
          // confirmed `"possible"`, this signature cannot change `statusByClient`.
          if (unresolvedBaseNodes.size === 0) {
            let anyUnresolvedActive = false;
            for (const pid of activeProfiles) {
              if (pruneUnresolvedProfile(pid)) anyUnresolvedActive = true;
            }
            if (!anyUnresolvedActive) continue;
          }

          const markedSet = new Set<number>();
          const markedChildren = new Map<number, number[]>();
          for (const pid of activeProfiles) {
            // Skip an already-resolved leaf-only profile in O(1) when every parent of its leaves is
            // already resolved and either consumes all of its range in the base pass or is active here.
            const leafParents = leafParentsByProfile.get(pid);
            if (leafParents && !pruneUnresolvedProfile(pid)) {
              let canSkip = true;
              for (const pId of leafParents) {
                const pNode = nodes[pId];
                if (!pNode || statusByClient.get(pNode.range.index) !== "possible") {
                  canSkip = false;
                  break;
                }
                const pUnconsumed = baseUnconsumed[pId];
                if (pUnconsumed && pUnconsumed.length > 0) {
                  const pProf = pNode.range.index !== entryIndex ? compiled.clients[pNode.range.index]?.profile : null;
                  if (!pProf || (!activeProfiles.has(pProf) && !universalMacProfiles.has(pProf))) {
                    canSkip = false;
                    break;
                  }
                }
              }
              if (canSkip) continue;
            }
            for (const id of nodesByProfile.get(pid) ?? []) {
              let cur = id;
              while (cur >= 0 && !markedSet.has(cur)) {
                markedSet.add(cur);
                const parent = nodes[cur]?.parent ?? -1;
                if (parent >= 0) {
                  const list = markedChildren.get(parent);
                  if (list) list.push(cur);
                  else markedChildren.set(parent, [cur]);
                }
                cur = parent;
              }
            }
          }
          const markedList = [...markedSet].sort((a, b) => b - a);
          const deltaConsumed = new Map<number, T[]>();
          for (const id of markedList) {
            markedCount[id] = (markedCount[id] ?? 0) + 1;
            const u = nodes[id];
            if (!u) continue;
            const isRoot = u.parent < 0;
            const bUnconsumed = baseUnconsumed[id] ?? [];
            const clientResolved = statusByClient.get(u.range.index) === "possible";
            // A node whose client is already confirmed `"possible"` and that cannot add extra
            // consumption above itself (root or `bUnconsumed` empty) needs no further work.
            if (clientResolved && (isRoot || bUnconsumed.length === 0)) continue;
            const other = compiled.clients[u.range.index];
            const isActiveHere =
              u.range.index !== entryIndex &&
              Boolean(other?.profile && (activeProfiles.has(other.profile) || universalMacProfiles.has(other.profile)));
            // An active node whose client is already confirmed `"possible"` unconditionally consumes
            // its entire `bUnconsumed` regardless of child deltas: skip child merges and splits.
            if (clientResolved && isActiveHere) {
              if (!isRoot && bUnconsumed.length > 0) deltaConsumed.set(id, bUnconsumed);
              continue;
            }
            const mc = markedChildren.get(id);
            const extraFromChildren: T[] = [];
            if (mc) {
              if (mc.length > 1) mc.sort((a, b) => a - b);
              for (const childId of mc) {
                const dc = deltaConsumed.get(childId);
                if (dc && dc.length > 0) ops.appendDisjoint(extraFromChildren, dc);
              }
            }
            const bAvail = baseAvail[id] ?? [];
            const avail = extraFromChildren.length > 0 ? ops.split(bAvail, extraFromChildren).remaining : bAvail;
            if (avail.length === 0) {
              if (!isRoot && bUnconsumed.length > 0) deltaConsumed.set(id, bUnconsumed);
              continue;
            }
            if (u.range.index === entryIndex || !other?.profile) {
              if (!isRoot && extraFromChildren.length > 0) deltaConsumed.set(id, extraFromChildren);
              continue;
            }
            if (isActiveHere) {
              recordAndPrune(u.range.index, "possible");
              if (!isRoot && bUnconsumed.length > 0) deltaConsumed.set(id, bUnconsumed);
              continue;
            }
            if (!admissions.hasProfiles()) {
              if (!isCoveredBySameProfileIdInSubtrees(nodes, u.children, avail, other.profile, compiled, ops, entryIndex)) {
                recordAndPrune(u.range.index, "unknown");
              }
            } else {
              const rule = admissions.getRuleInfo(other.profile);
              if (rule && rule.kind !== "none") {
                if (rule.kind === "all" || universalMacProfiles.has(other.profile)) {
                  recordAndPrune(u.range.index, "possible");
                } else {
                  const sp = ops.splitRule(avail, rule);
                  if (sp.intersected) recordAndPrune(u.range.index, "possible");
                  else if (
                    rule.hasUnknownNetworks &&
                    hasUncoveredUnknownNetworkInSubtrees(
                      nodes,
                      u.children,
                      avail,
                      rule.unknownNetworkIds,
                      admissions,
                      compiled,
                      ops,
                      entryIndex,
                    )
                  ) {
                    recordAndPrune(u.range.index, "unknown");
                  }
                }
              }
            }
            if (!isRoot && extraFromChildren.length > 0 && bUnconsumed.length > 0) {
              const delta = ops.split(extraFromChildren, bUnconsumed).admitted;
              if (delta.length > 0) deltaConsumed.set(id, delta);
            }
          }
        }
      }

      if (!hasEmptySignature) {
        for (let i = 0; i < nodes.length; i++) {
          const st = baseStatus[i] ?? "no";
          const u = nodes[i];
          if (u && st !== "no" && (markedCount[i] ?? 0) < totalMacSignatures) {
            record(u.range.index, st);
          }
        }
      }
    }

    // 2) Owned ranges on `entry`: start with the exact reachable native IPs where each owned range
    //    is the winning (most specific) range — excluding mapped `::ffff:0:0/96` and strictly
    //    more-specific child ranges — then walk strictly enclosing ancestors in exact edge order
    //    (most specific prefix first), subtracting every IP region and unconfigured MAC already
    //    consumed by earlier enclosing admissions.
    for (const ownId of ownNodeIds) {
      const u = nodes[ownId];
      if (!u) continue;
      const uNative = ops.nativeOf(u.interval);
      if (uNative.length === 0) continue;
      const childIntervals: T[] = [];
      for (const childId of u.children) {
        const child = nodes[childId];
        if (child) ops.appendDisjoint(childIntervals, ops.nativeOf(child.interval));
      }
      let rem: T[] = childIntervals.length > 0 ? ops.split(uNative, childIntervals).remaining : uNative;
      if (rem.length === 0) continue;

      const macProfileIds: string[] = [];
      const macProfileSet = new Set<string>();
      const seenAncProfiles: string[] = [];
      let ancId = u.parent;
      while (ancId >= 0 && rem.length > 0) {
        const anc = nodes[ancId];
        if (!anc) break;
        ancId = anc.parent;
        const otherIdx = anc.range.index;
        if (otherIdx === entryIndex) continue;
        const other = compiled.clients[otherIdx];
        if (!other?.profile) continue;
        if (!admissions.hasProfiles()) {
          if (!seenAncProfiles.includes(other.profile)) {
            record(otherIdx, "unknown");
            seenAncProfiles.push(other.profile);
          }
          continue;
        }
        if (seenAncProfiles.some((p) => admissions.ruleSubsumes(p, other.profile))) {
          continue;
        }
        const rule = admissions.getRuleInfo(other.profile);
        if (rule === null || rule.kind === "none") continue;
        if (rule.kind === "all") {
          record(otherIdx, "possible");
          break;
        }
        const sp = ops.splitRule(rem, rule);
        let matchedHere = sp.intersected;
        if (sp.intersected) {
          record(otherIdx, "possible");
        }
        if (admissions.hasUnconfiguredAdmittedMac(rule)) {
          const uncovered =
            macProfileIds.length === 0
              ? true
              : macProfileSet.has(other.profile)
                ? false
                : hasUncoveredUnconfMac(macProfileIds, other.profile, rule);
          if (uncovered) {
            matchedHere = true;
            record(otherIdx, "possible");
          }
          if (!macProfileSet.has(other.profile) && sp.remaining.length > 0) {
            macProfileSet.add(other.profile);
            macProfileIds.push(other.profile);
          }
        }
        if (
          !matchedHere &&
          rule.hasUnknownNetworks &&
          !admissions.isSubsumedByUnion(seenAncProfiles, other.profile, "networks")
        ) {
          record(otherIdx, "unknown");
        }
        seenAncProfiles.push(other.profile);
        rem = sp.remaining;
      }
    }
  };

  const forest = getPrefixForest(compiled);
  analyzeFamily(forest.v4Nodes, forest.v4NodesByClient.get(entryIndex) ?? [], V4_OPS);
  analyzeFamily(forest.v6Nodes, forest.v6NodesByClient.get(entryIndex) ?? [], V6_OPS);

  const clients: string[] = [];
  let hasUnknown = false;
  for (let i = 0; i < compiled.clients.length; i++) {
    const st = statusByClient.get(i);
    if (!st) continue;
    const name = compiled.clients[i]?.name;
    if (name) clients.push(name);
    if (st === "unknown") hasUnknown = true;
  }
  return { clients, hasUnknown };
}

/**
 * Computes actual naming reachability and profile reachability for `entryIndex` across its owned
 * MACs and IPv4/IPv6 source ranges, accounting for split coverage by several more-specific ranges,
 * same-prefix ties, mapped IPv6 exclusion, profile admission, and fallthrough from narrower entries.
 */
function computeDraftReachability(
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  entryIndex: number,
  entry: ClientDef | undefined,
): DraftReachability {
  if (entryIndex < 0 || !entry) {
    return {
      canName: false,
      profile: entry?.profile ? "unreachable" : "none",
      allOwnedRangesCoveredForNaming: false,
      profileOnlyByFallthrough: false,
    };
  }
  const ownedMacs: string[] = [];
  for (const [m, owner] of compiled.macOwner) {
    if (owner === entryIndex) ownedMacs.push(m);
  }
  const forest = getPrefixForest(compiled);
  const ownV4 = forest.v4NodesByClient.get(entryIndex) ?? [];
  const ownV6 = forest.v6NodesByClient.get(entryIndex) ?? [];
  const hasAnyOwnedRange = ownV4.length > 0 || ownV6.length > 0;

  if (ownedMacs.length === 0 && !hasAnyOwnedRange) {
    return {
      canName: false,
      profile: entry.profile ? "unreachable" : "none",
      allOwnedRangesCoveredForNaming: false,
      profileOnlyByFallthrough: false,
    };
  }

  const hasUncoveredInFamily = <T,>(
    nodes: readonly ForestNodeLike<T>[],
    ownNodeIds: readonly number[],
    ops: FamilyIntervalOps<T>,
  ): boolean => {
    for (const ownId of ownNodeIds) {
      const u = nodes[ownId];
      if (!u) continue;
      const uNative = ops.nativeOf(u.interval);
      if (uNative.length === 0) continue;
      if (u.children.length === 0) return true;
      const childIntervals: T[] = [];
      for (const childId of u.children) {
        const child = nodes[childId];
        if (child) ops.appendDisjoint(childIntervals, ops.nativeOf(child.interval));
      }
      if (childIntervals.length === 0 || ops.split(uNative, childIntervals).remaining.length > 0) {
        return true;
      }
    }
    return false;
  };

  const canNameByRange =
    hasUncoveredInFamily(forest.v4Nodes, ownV4, V4_OPS) || hasUncoveredInFamily(forest.v6Nodes, ownV6, V6_OPS);
  const canName = ownedMacs.length > 0 || canNameByRange;
  const allOwnedRangesCoveredForNaming = hasAnyOwnedRange && !canNameByRange;

  if (!entry.profile) {
    return {
      canName,
      profile: "none",
      allOwnedRangesCoveredForNaming,
      profileOnlyByFallthrough: false,
    };
  }
  if (!admissions.hasProfiles()) {
    // Even without loaded profile definitions, if `entry` owns no MACs and every address of its
    // owned ranges is covered by more-specific entries assigning the exact same profile ID, any
    // source admitted by that profile stops at the covering descendant and any source denied by it
    // also fails here.
    if (ownedMacs.length === 0) {
      const coveredBySameProfileId = <T,>(
        nodes: readonly ForestNodeLike<T>[],
        ownNodeIds: readonly number[],
        ops: FamilyIntervalOps<T>,
      ): boolean => {
        for (const ownId of ownNodeIds) {
          const u = nodes[ownId];
          if (!u) continue;
          const uNative = ops.nativeOf(u.interval);
          if (uNative.length === 0) continue;
          if (!isCoveredBySameProfileIdInSubtrees(nodes, u.children, uNative, entry.profile ?? "", compiled, ops, entryIndex)) {
            return false;
          }
        }
        return true;
      };
      if (
        coveredBySameProfileId(forest.v4Nodes, ownV4, V4_OPS) &&
        coveredBySameProfileId(forest.v6Nodes, ownV6, V6_OPS)
      ) {
        return {
          canName,
          profile: "unreachable",
          allOwnedRangesCoveredForNaming,
          profileOnlyByFallthrough: false,
        };
      }
    }
    return {
      canName,
      profile: "unknown",
      profileUnknownCause: "profiles",
      allOwnedRangesCoveredForNaming,
      profileOnlyByFallthrough: false,
    };
  }
  const draftRule = admissions.getRuleInfo(entry.profile);
  if (draftRule === null || draftRule.kind === "none") {
    return {
      canName,
      profile: "unreachable",
      allOwnedRangesCoveredForNaming,
      profileOnlyByFallthrough: false,
    };
  }

  let sawUnknownNetwork = false;
  // 1) Owned MAC path: tried first before any range entry.
  if (ownedMacs.length > 0) {
    if (
      draftRule.kind === "all" ||
      draftRule.v4Pieces.length > 0 ||
      draftRule.v6Pieces.length > 0 ||
      (draftRule.macPieces.length > 0 && ownedMacs.some((m) => ruleHasMac(draftRule, m)))
    ) {
      return {
        canName,
        profile: "reachable",
        allOwnedRangesCoveredForNaming,
        profileOnlyByFallthrough: false,
      };
    }
    if (draftRule.hasUnknownNetworks) sawUnknownNetwork = true;
  }

  // 2) Owned range path: check whether any native IP in an owned range escapes more-specific
  //    descendants' admissions and can be admitted by `draftRule` (by IP, by MAC, or via unread networks).
  const draftUnknownNets = draftRule.unknownNetworkIds;

  const checkFamilyProfileReach = <T,>(
    nodes: readonly ForestNodeLike<T>[],
    ownNodeIds: readonly number[],
    ops: FamilyIntervalOps<T>,
  ): "reachable" | "unknown" | "unreachable" => {
    if (ownNodeIds.length === 0) return "unreachable";
    const certainConsumed = new Map<number, T[]>();
    const upperConsumed = new Map<number, T[]>();

    const ensureSubtreeConsumed = (rootId: number) => {
      if (certainConsumed.has(rootId)) return;
      const stack: { id: number; expanded: boolean }[] = [{ id: rootId, expanded: false }];
      while (stack.length > 0) {
        const top = stack.pop();
        if (!top) break;
        if (certainConsumed.has(top.id)) continue;
        const v = nodes[top.id];
        if (!v) {
          certainConsumed.set(top.id, []);
          upperConsumed.set(top.id, []);
          continue;
        }
        if (!top.expanded) {
          stack.push({ id: top.id, expanded: true });
          for (let i = v.children.length - 1; i >= 0; i--) {
            const cid = v.children[i];
            if (cid !== undefined && !certainConsumed.has(cid)) {
              stack.push({ id: cid, expanded: false });
            }
          }
          continue;
        }
        const vNative = ops.nativeOf(v.interval);
        if (vNative.length === 0) {
          certainConsumed.set(top.id, []);
          upperConsumed.set(top.id, []);
          continue;
        }
        const descCertain: T[] = [];
        const descUpper: T[] = [];
        for (const cid of v.children) {
          const cc = certainConsumed.get(cid);
          if (cc && cc.length > 0) ops.appendDisjoint(descCertain, cc);
          const uc = upperConsumed.get(cid);
          if (uc && uc.length > 0) ops.appendDisjoint(descUpper, uc);
        }
        if (v.range.index === entryIndex) {
          certainConsumed.set(top.id, descCertain);
          upperConsumed.set(top.id, descUpper);
          continue;
        }
        const other = compiled.clients[v.range.index];
        if (!other?.profile) {
          certainConsumed.set(top.id, descCertain);
          upperConsumed.set(top.id, descUpper);
          continue;
        }
        const rule = admissions.getRuleInfo(other.profile);
        if (rule === null || rule.kind === "none") {
          certainConsumed.set(top.id, descCertain);
          upperConsumed.set(top.id, descUpper);
          continue;
        }
        // Correlated identical/subsuming admission (including unread networks): any `(mac, ip)`
        // admitted by `draftRule` is already intercepted at `v`, and any denied by `v` also fails
        // `draftRule`, so `v` consumes 100% of `vNative` for `draftRule`'s reachability.
        if (rule.kind === "all" || admissions.ruleSubsumes(other.profile, entry.profile)) {
          certainConsumed.set(top.id, vNative);
          upperConsumed.set(top.id, vNative);
          continue;
        }
        const availCertain = descCertain.length > 0 ? ops.split(vNative, descCertain).remaining : vNative;
        const sp = availCertain.length > 0 ? ops.splitRule(availCertain, rule) : { intersected: false, admitted: [] as T[], remaining: [] as T[] };
        const nextCertain = sp.intersected ? (sp.remaining.length === 0 ? vNative : ops.union(descCertain, sp.admitted)) : descCertain;
        const nextUpper = rule.hasUnknownNetworks
          ? vNative
          : sp.intersected
            ? sp.remaining.length === 0
              ? vNative
              : ops.union(descUpper, sp.admitted)
            : descUpper;
        certainConsumed.set(top.id, nextCertain);
        upperConsumed.set(top.id, nextUpper);
      }
    };

    const hasUncoveredUnknownNetwork = (rootId: number, avail: readonly T[]): boolean => {
      const root = nodes[rootId];
      if (!root) return false;
      return hasUncoveredUnknownNetworkInSubtrees(
        nodes,
        root.children,
        avail,
        draftUnknownNets,
        admissions,
        compiled,
        ops,
        entryIndex,
      );
    };

    const collectMacDescsByRule = (rootId: number): { rule: CompiledProfileAdmission; intervals: T[] }[] => {
      const rawByRule = new Map<CompiledProfileAdmission, T[]>();
      const root = nodes[rootId];
      if (!root || root.children.length === 0) return [];
      const stack = [...root.children];
      while (stack.length > 0) {
        const nid = stack.pop();
        if (nid === undefined) continue;
        const v = nodes[nid];
        if (!v) continue;
        for (const cid of v.children) stack.push(cid);
        if (v.range.index === entryIndex) continue;
        const other = compiled.clients[v.range.index];
        if (!other?.profile) continue;
        const rule = admissions.getRuleInfo(other.profile);
        if (rule && rule.kind === "rules" && rule.macPieces.length > 0) {
          const native = ops.nativeOf(v.interval);
          if (native.length === 0) continue;
          const list = rawByRule.get(rule);
          if (list) {
            for (const iv of native) list.push(iv);
          } else {
            rawByRule.set(rule, [...native]);
          }
        }
      }
      const out: { rule: CompiledProfileAdmission; intervals: T[] }[] = [];
      for (const [rule, raw] of rawByRule) {
        out.push({ rule, intervals: ops.merge(raw) });
      }
      return out;
    };

    let familyUnknown = false;
    for (const ownId of ownNodeIds) {
      const u = nodes[ownId];
      if (!u) continue;
      const uNative = ops.nativeOf(u.interval);
      if (uNative.length === 0) continue;

      let possibleAvail: T[];
      let certainAvail: T[];
      if (u.children.length === 0) {
        possibleAvail = uNative;
        certainAvail = uNative;
      } else {
        const descCertain: T[] = [];
        const descUpper: T[] = [];
        for (const cid of u.children) {
          ensureSubtreeConsumed(cid);
          const cc = certainConsumed.get(cid);
          if (cc && cc.length > 0) ops.appendDisjoint(descCertain, cc);
          const uc = upperConsumed.get(cid);
          if (uc && uc.length > 0) ops.appendDisjoint(descUpper, uc);
        }
        possibleAvail = descCertain.length > 0 ? ops.split(uNative, descCertain).remaining : uNative;
        if (possibleAvail.length === 0) continue;
        certainAvail = descUpper.length > 0 ? ops.split(uNative, descUpper).remaining : uNative;
      }

      if (draftRule.kind === "all") {
        if (certainAvail.length > 0) return "reachable";
        familyUnknown = true;
        continue;
      }

      // Check IP admission on reachable portion of `u`.
      if (certainAvail.length > 0 && ops.splitRule(certainAvail, draftRule).intersected) {
        return "reachable";
      }
      if (ops.splitRule(possibleAvail, draftRule).intersected) {
        familyUnknown = true;
      }

      // Check MAC admission on reachable portion of `u` when IP alone did not admit.
      // Group MAC-admitting descendants by distinct compiled rule (merging their intervals once)
      // and share subtraction work across MACs with equivalent `(ownerRule, activeDescRules)` behavior.
      if (draftRule.macPieces.length > 0) {
        const macDescsByRule = collectMacDescsByRule(ownId);
        const ownerRuleIds = new Map<CompiledProfileAdmission, number>();
        const getOwnerRuleId = (r: CompiledProfileAdmission | null): number => {
          if (!r || r.kind !== "rules") return -1;
          const existing = ownerRuleIds.get(r);
          if (existing !== undefined) return existing;
          const id = ownerRuleIds.size;
          ownerRuleIds.set(r, id);
          return id;
        };
        const MAX_SIG_CACHE = 4096;
        const EMPTY_INDICES: readonly number[] = [];

        for (const piece of draftRule.macPieces) {
          let piecePoss = possibleAvail;
          let pieceCert = certainAvail;
          const remDescs: { rule: CompiledProfileAdmission; intervals: T[] }[] = [];
          for (const d of macDescsByRule) {
            if (d.rule === draftRule || d.rule.macPieces.includes(piece)) {
              piecePoss = ops.split(piecePoss, d.intervals).remaining;
              if (piecePoss.length === 0) {
                pieceCert = [];
                break;
              }
              if (pieceCert.length > 0) pieceCert = ops.split(pieceCert, d.intervals).remaining;
            } else {
              remDescs.push(d);
            }
          }
          if (piecePoss.length === 0) continue;

          let descIdsByMac: Map<string, number[]> | null = null;
          if (remDescs.length > 16) {
            descIdsByMac = new Map<string, number[]>();
            for (let dIdx = 0; dIdx < remDescs.length; dIdx++) {
              const d = remDescs[dIdx];
              if (!d) continue;
              if (d.rule.macUpperBound <= piece.size) {
                for (const dPiece of d.rule.macPieces) {
                  for (const dm of dPiece) {
                    if (!piece.has(dm)) continue;
                    const list = descIdsByMac.get(dm);
                    if (list) {
                      if (list[list.length - 1] !== dIdx) list.push(dIdx);
                    } else {
                      descIdsByMac.set(dm, [dIdx]);
                    }
                  }
                }
              } else {
                for (const pm of piece) {
                  if (!ruleHasMac(d.rule, pm)) continue;
                  const list = descIdsByMac.get(pm);
                  if (list) list.push(dIdx);
                  else descIdsByMac.set(pm, [dIdx]);
                }
              }
            }
          }

          const testedSignatures = new Set<string>();
          for (const m of piece) {
            const ownerIdx = compiled.macOwner.get(m);
            if (ownerIdx === entryIndex) continue;
            const ownerProfile = ownerIdx !== undefined ? compiled.clients[ownerIdx]?.profile : undefined;
            const ownerRule = ownerProfile ? admissions.getRuleInfo(ownerProfile) : null;
            if (ownerRule && (ownerRule.kind === "all" || ruleHasMac(ownerRule, m))) continue;

            let activeDescIndices: readonly number[];
            if (descIdsByMac !== null) {
              activeDescIndices = descIdsByMac.get(m) ?? EMPTY_INDICES;
            } else if (remDescs.length === 0) {
              activeDescIndices = EMPTY_INDICES;
            } else {
              const hits: number[] = [];
              for (let dIdx = 0; dIdx < remDescs.length; dIdx++) {
                const d = remDescs[dIdx];
                if (d && ruleHasMac(d.rule, m)) hits.push(dIdx);
              }
              activeDescIndices = hits;
            }

            const sigKey = `${getOwnerRuleId(ownerRule)}:${activeDescIndices.join(",")}`;
            if (testedSignatures.has(sigKey)) continue;
            if (testedSignatures.size < MAX_SIG_CACHE) testedSignatures.add(sigKey);

            let remPoss = ownerRule && ownerRule.kind === "rules" ? ops.splitRule(piecePoss, ownerRule).remaining : piecePoss;
            if (remPoss.length === 0) continue;
            let remCert = ownerRule?.hasUnknownNetworks
              ? []
              : ownerRule && ownerRule.kind === "rules"
                ? ops.splitRule(pieceCert, ownerRule).remaining
                : pieceCert;

            for (const dIdx of activeDescIndices) {
              const d = remDescs[dIdx];
              if (!d) continue;
              remPoss = ops.split(remPoss, d.intervals).remaining;
              if (remPoss.length === 0) {
                remCert = [];
                break;
              }
              if (remCert.length > 0) remCert = ops.split(remCert, d.intervals).remaining;
            }
            if (remCert.length > 0) return "reachable";
            if (remPoss.length > 0) familyUnknown = true;
          }
        }
      }

      if (draftRule.hasUnknownNetworks && !familyUnknown && hasUncoveredUnknownNetwork(ownId, possibleAvail)) {
        familyUnknown = true;
      }
    }
    return familyUnknown ? "unknown" : "unreachable";
  };

  const v4Reach = checkFamilyProfileReach(forest.v4Nodes, ownV4, V4_OPS);
  if (v4Reach === "reachable") {
    return {
      canName,
      profile: "reachable",
      allOwnedRangesCoveredForNaming,
      profileOnlyByFallthrough: !canName,
    };
  }
  const v6Reach = checkFamilyProfileReach(forest.v6Nodes, ownV6, V6_OPS);
  if (v6Reach === "reachable") {
    return {
      canName,
      profile: "reachable",
      allOwnedRangesCoveredForNaming,
      profileOnlyByFallthrough: !canName,
    };
  }
  if (sawUnknownNetwork || v4Reach === "unknown" || v6Reach === "unknown") {
    return {
      canName,
      profile: "unknown",
      profileUnknownCause: "networks",
      allOwnedRangesCoveredForNaming,
      profileOnlyByFallthrough: false,
    };
  }
  return {
    canName,
    profile: "unreachable",
    allOwnedRangesCoveredForNaming,
    profileOnlyByFallthrough: false,
  };
}

function mayChangeAfterUnknown(
  mac: string | null,
  ip: ParsedIp | null,
  allowUnconfiguredMac: boolean,
  saved: ClientDef,
  next: ClientDef | null,
  savedIndex: number,
  nextIndex: number,
  beforeCompiled: CompiledClients,
  beforeAdmissions: CompiledAdmissions,
  afterCompiled: CompiledClients,
  afterAdmissions: CompiledAdmissions,
  defaultProfile: string | null | undefined,
): boolean {
  if (ip !== null) {
    const bf = evaluateAt(beforeCompiled, beforeAdmissions, mac, ip, defaultProfile, { skipUnknownExceptIndex: savedIndex, allowUnconfiguredMac });
    const af = evaluateAt(afterCompiled, afterAdmissions, mac, ip, defaultProfile, { skipUnknownExceptIndex: nextIndex, allowUnconfiguredMac });
    return (
      outcomeChanged(bf, af) ||
      (savedIndex !== -1 && bf.source === "unknown" && bf.unknownClientIndex === savedIndex) ||
      (nextIndex !== -1 && af.source === "unknown" && af.unknownClientIndex === nextIndex)
    );
  }
  const macDefinitelyWins = (compiled: CompiledClients, admissions: CompiledAdmissions): boolean => {
    if (mac === null) return false;
    const idx = compiled.macOwner.get(mac);
    const c = idx !== undefined ? compiled.clients[idx] : undefined;
    return Boolean(c?.profile && admissions.check(c.profile, mac, null).status === "admitted");
  };
  if (macDefinitelyWins(beforeCompiled, beforeAdmissions) && macDefinitelyWins(afterCompiled, afterAdmissions)) {
    return false;
  }
  const beforeRanges = savedIndex >= 0 ? (beforeCompiled.ownedRangesByClient.get(savedIndex) ?? []) : [];
  const afterRanges = nextIndex >= 0 ? (afterCompiled.ownedRangesByClient.get(nextIndex) ?? []) : [];
  const sameRanges =
    beforeRanges.length === afterRanges.length &&
    beforeRanges.every((r, idx) => r.key === afterRanges[idx]?.key);
  if (next !== null && (saved.profile ?? null) === (next.profile ?? null) && sameRanges) return false;
  const beforeCould = Boolean(
    saved.profile &&
      beforeRanges.length > 0 &&
      beforeAdmissions.mayAdmitInRanges(saved.profile, mac, beforeRanges, { allowUnconfiguredMac }).status !== "no" &&
      (savedIndex < 0 ||
        (mac !== null && beforeCompiled.macOwner.get(mac) === savedIndex) ||
        computeDraftReachability(beforeCompiled, beforeAdmissions, savedIndex, saved).profile !== "unreachable"),
  );
  const afterCould = Boolean(
    next?.profile &&
      afterRanges.length > 0 &&
      afterAdmissions.mayAdmitInRanges(next.profile, mac, afterRanges, { allowUnconfiguredMac }).status !== "no" &&
      (nextIndex < 0 ||
        (mac !== null && afterCompiled.macOwner.get(mac) === nextIndex) ||
        computeDraftReachability(afterCompiled, afterAdmissions, nextIndex, next).profile !== "unreachable"),
  );
  return beforeCould || afterCould;
}

function countOwnedMatchers(compiled: CompiledClients, index: number): number {
  if (index < 0) return 0;
  let count = 0;
  for (const owner of compiled.macOwner.values()) {
    if (owner === index) count += 1;
  }
  for (const r of compiled.ranges) {
    if (r.index === index) count += 1;
  }
  return count;
}

function summarizeProfileStatus(
  profileId: string | null | undefined,
  admissions: CompiledAdmissions,
  missingCauseIfUndefined?: UnknownCause,
): ProfileStatus {
  if (profileId === undefined) {
    return missingCauseIfUndefined ? { kind: "unknown", cause: missingCauseIfUndefined } : { kind: "none" };
  }
  if (profileId === null || profileId === "") return { kind: "none" };
  if (admissions.isMissing(profileId)) return { kind: "missing" };
  if (admissions.deniesAll(profileId)) return { kind: "denies_all" };
  const probe = admissions.check(profileId, null, null);
  if (probe.status === "admitted") return { kind: "admitted_all" };
  if (admissions.hasUnknownNetworks(profileId)) return { kind: "unknown", cause: "networks" };
  if (probe.status === "unknown") {
    return probe.cause === "address" || probe.cause === "mac"
      ? { kind: "conditional" }
      : { kind: "unknown", cause: probe.cause ?? "profiles" };
  }
  return { kind: "conditional" };
}

interface NewlyOwnedMacProbeResult {
  /** Whether the draft claims at least one formerly unconfigured MAC that could name this range-named device. */
  namingMatch: boolean;
  /** True when the no-MAC path and every newly owned MAC path yield the exact same known effective profile (or all none). */
  sameGuaranteedProfile: boolean;
  /** True when every concrete path gets that guaranteed profile through `draft` itself. */
  alwaysProfiledByDraft: boolean;
  /** Alternative post-edit outcome under a newly owned MAC that differs in effective profile from `afterNoMac`. */
  diffProfileAfter: SelectionOutcome | null;
  /** True if there exists any newly owned MAC whose concrete pre-edit and post-edit outcomes differ. */
  anyConcreteChange: boolean;
}

function sameEffectiveProfile(a: SelectionOutcome, b: SelectionOutcome): boolean {
  return a.source !== "unknown" && b.source !== "unknown" && a.profileId === b.profileId;
}

function mergeHiddenMacAfter(
  rawAfter: SelectionOutcome,
  probe: NewlyOwnedMacProbeResult | null,
  draftIndex: number,
): SelectionOutcome {
  if (!probe || probe.sameGuaranteedProfile || !probe.diffProfileAfter) return rawAfter;
  return {
    naming: rawAfter.naming,
    profileId: null,
    source: "unknown",
    profileClient: null,
    unknownCause: "mac",
    unknownProfile: probe.diffProfileAfter.profileId ?? probe.diffProfileAfter.unknownProfile,
    unknownClientIndex:
      probe.diffProfileAfter.profileClient?.index ?? probe.diffProfileAfter.unknownClientIndex ?? draftIndex,
  };
}

/**
 * Lazily builds a per-address bitset-partition probe over ALL formerly unconfigured MACs newly
 * claimed by `draftIndex`. Instead of enumerating global representative MAC classes per device,
 * each address only evaluates the admission predicates of entries and default actually on that
 * address's `before` and `after` chains, partitioning all newly claimed MACs with compact word
 * bitsets in canonical sorted MAC order and caching identical chain results across devices.
 */
function buildNewlyOwnedMacProbe(
  beforeCompiled: CompiledClients,
  beforeAdmissions: CompiledAdmissions,
  afterCompiled: CompiledClients,
  afterAdmissions: CompiledAdmissions,
  draftIndex: number,
  draft: ClientDef | null,
  defaultProfile: string | null | undefined,
): ((ip: ParsedIp | null, afterNoMac: SelectionOutcome) => NewlyOwnedMacProbeResult) | null {
  if (draftIndex < 0 || draft === null) return null;
  const newlyOwnedMacs = new Set<string>();
  for (const [m, owner] of afterCompiled.macOwner) {
    if (owner === draftIndex && !beforeCompiled.macOwner.has(m)) {
      newlyOwnedMacs.add(m);
    }
  }
  if (newlyOwnedMacs.size === 0) return null;

  type BitMask = "full" | "empty" | Uint32Array;
  interface ChainBucket {
    mask: BitMask;
    outcome: SelectionOutcome;
  }
  interface PartitionedChain {
    key: string;
    prefix: ChainBucket[];
    rem: BitMask;
    tail: ChainBucket[] | null;
    tailKey: string;
  }

  let sortedMacs: string[] | null = null;
  let macIndex: Map<string, number> | null = null;
  let words = 0;
  let lastMask = 0;

  const ensureIndex = (): { sorted: string[]; idxMap: Map<string, number> } => {
    if (sortedMacs !== null && macIndex !== null) return { sorted: sortedMacs, idxMap: macIndex };
    const sorted = [...newlyOwnedMacs].sort();
    const idxMap = new Map<string, number>();
    for (let i = 0; i < sorted.length; i++) {
      const m = sorted[i];
      if (m !== undefined) idxMap.set(m, i);
    }
    words = (sorted.length + 31) >>> 5;
    const remBits = sorted.length & 31;
    lastMask = remBits === 0 ? 0xffffffff : ((1 << remBits) - 1) >>> 0;
    sortedMacs = sorted;
    macIndex = idxMap;
    return { sorted, idxMap };
  };

  const maskSplit = (rem: BitMask, filter: BitMask): { hit: BitMask; miss: BitMask } => {
    if (rem === "empty") return { hit: "empty", miss: "empty" };
    if (filter === "empty") return { hit: "empty", miss: rem };
    if (filter === "full") return { hit: rem, miss: "empty" };
    if (rem === "full") {
      const miss = new Uint32Array(words);
      let anyMiss = false;
      for (let w = 0; w < words; w++) {
        const inv = ~(filter[w] ?? 0) & (w === words - 1 ? lastMask : 0xffffffff);
        if (inv !== 0) {
          miss[w] = inv >>> 0;
          anyMiss = true;
        }
      }
      return { hit: filter, miss: anyMiss ? miss : "empty" };
    }
    const hit = new Uint32Array(words);
    const miss = new Uint32Array(words);
    let anyHit = false;
    let anyMiss = false;
    for (let w = 0; w < words; w++) {
      const r = rem[w] ?? 0;
      if (r === 0) continue;
      const f = filter[w] ?? 0;
      const h = (r & f) >>> 0;
      const ms = (r & ~f) >>> 0;
      if (h !== 0) {
        hit[w] = h;
        anyHit = true;
      }
      if (ms !== 0) {
        miss[w] = ms;
        anyMiss = true;
      }
    }
    return { hit: anyHit ? hit : "empty", miss: anyMiss ? miss : "empty" };
  };

  const masksIntersect = (a: BitMask, b: BitMask): boolean => {
    if (a === "empty" || b === "empty") return false;
    if (a === "full" || b === "full") return true;
    for (let w = 0; w < words; w++) {
      if (((a[w] ?? 0) & (b[w] ?? 0)) !== 0) return true;
    }
    return false;
  };

  const masksIntersect3 = (a: BitMask, b: BitMask, c: BitMask): boolean => {
    if (a === "empty" || b === "empty" || c === "empty") return false;
    if (a === "full") return masksIntersect(b, c);
    if (b === "full") return masksIntersect(a, c);
    if (c === "full") return masksIntersect(a, b);
    for (let w = 0; w < words; w++) {
      if (((a[w] ?? 0) & (b[w] ?? 0) & (c[w] ?? 0)) !== 0) return true;
    }
    return false;
  };

  const firstBit = (a: BitMask): number => {
    if (a === "full") return 0;
    if (a === "empty") return Number.POSITIVE_INFINITY;
    for (let w = 0; w < words; w++) {
      const v = a[w] ?? 0;
      if (v !== 0) return (w << 5) + (31 - Math.clz32((v & -v) >>> 0));
    }
    return Number.POSITIVE_INFINITY;
  };

  const firstIntersectBit = (a: BitMask, b: BitMask): number => {
    if (a === "empty" || b === "empty") return Number.POSITIVE_INFINITY;
    if (a === "full") return firstBit(b);
    if (b === "full") return firstBit(a);
    for (let w = 0; w < words; w++) {
      const v = ((a[w] ?? 0) & (b[w] ?? 0)) >>> 0;
      if (v !== 0) return (w << 5) + (31 - Math.clz32((v & -v) >>> 0));
    }
    return Number.POSITIVE_INFINITY;
  };

  const beforeBitsCache = new Map<string, BitMask>();
  const afterBitsCache = new Map<string, BitMask>();
  const getProfileBits = (admissions: CompiledAdmissions, cache: Map<string, BitMask>, profileId: string): BitMask => {
    const cached = cache.get(profileId);
    if (cached !== undefined) return cached;
    if (!admissions.hasProfiles()) {
      cache.set(profileId, "empty");
      return "empty";
    }
    const rule = admissions.getRuleInfo(profileId);
    if (!rule || rule.kind === "none") {
      cache.set(profileId, "empty");
      return "empty";
    }
    if (rule.kind === "all") {
      cache.set(profileId, "full");
      return "full";
    }
    if (rule.macPieces.length === 0) {
      cache.set(profileId, "empty");
      return "empty";
    }
    const { sorted, idxMap } = ensureIndex();
    const total = sorted.length;
    const bits = new Uint32Array(words);
    let count = 0;
    if (rule.macUpperBound <= total) {
      for (const piece of rule.macPieces) {
        for (const m of piece) {
          const idx = idxMap.get(m);
          if (idx === undefined) continue;
          const w = idx >>> 5;
          const bit = (1 << (idx & 31)) >>> 0;
          if (((bits[w] ?? 0) & bit) === 0) {
            bits[w] = ((bits[w] ?? 0) | bit) >>> 0;
            count++;
          }
        }
      }
    } else {
      for (let i = 0; i < total; i++) {
        const m = sorted[i];
        if (m !== undefined && ruleHasMac(rule, m)) {
          const w = i >>> 5;
          bits[w] = ((bits[w] ?? 0) | (1 << (i & 31))) >>> 0;
          count++;
        }
      }
    }
    const mask: BitMask = count === 0 ? "empty" : count === total ? "full" : bits;
    cache.set(profileId, mask);
    return mask;
  };

  const unionProfileMasks = (
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
    profiles: readonly string[],
    excludeProfile: string | null,
  ): BitMask => {
    let acc: Uint32Array | null = null;
    for (const pid of profiles) {
      if (excludeProfile !== null && pid === excludeProfile) continue;
      const pBits = getProfileBits(admissions, bitsCache, pid);
      if (pBits === "empty") continue;
      if (pBits === "full") return "full";
      if (!acc) {
        acc = new Uint32Array(pBits);
      } else {
        for (let w = 0; w < words; w++) {
          acc[w] = ((acc[w] ?? 0) | (pBits[w] ?? 0)) >>> 0;
        }
      }
    }
    if (!acc) return "empty";
    for (let w = 0; w < words; w++) {
      if ((acc[w] ?? 0) !== (w === words - 1 ? lastMask : 0xffffffff)) return acc;
    }
    return "full";
  };

  const missingAddrMacBitsCache = new WeakMap<CompiledAdmissions, Map<string, BitMask>>();
  const getMissingAddrMacBits = (
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
    defId: string | null,
  ): BitMask => {
    let byDef = missingAddrMacBitsCache.get(admissions);
    if (!byDef) {
      byDef = new Map();
      missingAddrMacBitsCache.set(admissions, byDef);
    }
    const key = defId ?? "";
    const cached = byDef.get(key);
    if (cached !== undefined) return cached;
    const idx = admissions.missingAddressRangeIndex();
    const mask =
      idx.macReachableProfiles.length === 0
        ? "empty"
        : unionProfileMasks(admissions, bitsCache, idx.macReachableProfiles, defId);
    byDef.set(key, mask);
    return mask;
  };

  const MAX_CHAIN_CACHE = 64;
  const MAX_TAIL_CACHE = 32;
  const MAX_TAIL_DIFF_CACHE = 128;
  const MAX_RESULT_CACHE = 4096;
  const lruGet = <V,>(map: Map<string, V>, key: string): V | undefined => {
    const val = map.get(key);
    if (val !== undefined) {
      map.delete(key);
      map.set(key, val);
    }
    return val;
  };
  const lruSet = <V,>(map: Map<string, V>, key: string, val: V, limit: number) => {
    if (map.has(key)) map.delete(key);
    else if (map.size >= limit) {
      const oldest = map.keys().next().value;
      if (oldest !== undefined) map.delete(oldest);
    }
    map.set(key, val);
  };

  const afterChainCache = new Map<string, PartitionedChain>();
  const beforeChainCache = new Map<string, PartitionedChain>();
  const afterTailCache = new Map<string, ChainBucket[]>();
  const beforeTailCache = new Map<string, ChainBucket[]>();
  const tailDiffCache = new Map<string, BitMask>();

  const outcomeEquivKey = (o: SelectionOutcome): string =>
    `${o.source}\0${o.profileId ?? ""}\0${o.profileClient?.entry.name ?? ""}\0${o.unknownCause ?? ""}\0${o.unknownProfile ?? ""}`;

  const groupBucketsByOutcome = (buckets: readonly ChainBucket[]): Map<string, "full" | Uint32Array> => {
    const map = new Map<string, "full" | Uint32Array>();
    for (const b of buckets) {
      if (b.mask === "empty") continue;
      const k = outcomeEquivKey(b.outcome);
      const prev = map.get(k);
      if (prev === undefined) {
        map.set(k, b.mask);
      } else if (prev === "full" || b.mask === "full") {
        map.set(k, "full");
      } else {
        const merged = new Uint32Array(words);
        let allFull = true;
        for (let w = 0; w < words; w++) {
          const v = ((prev[w] ?? 0) | (b.mask[w] ?? 0)) >>> 0;
          merged[w] = v;
          if (v !== (w === words - 1 ? lastMask : 0xffffffff)) allFull = false;
        }
        map.set(k, allFull ? "full" : merged);
      }
    }
    return map;
  };

  const getTailDiffMask = (
    afterTailKey: string,
    afterTail: readonly ChainBucket[],
    beforeTailKey: string,
    beforeTail: readonly ChainBucket[],
  ): BitMask => {
    const cacheKey = `${afterTailKey}\x02${beforeTailKey}`;
    const cached = lruGet(tailDiffCache, cacheKey);
    if (cached !== undefined) return cached;
    const aMap = groupBucketsByOutcome(afterTail);
    const bMap = groupBucketsByOutcome(beforeTail);
    const same = new Uint32Array(words);
    let allSameShortcut = false;
    for (const [k, aMask] of aMap) {
      const bMask = bMap.get(k);
      if (!bMask) continue;
      if (aMask === "full") {
        if (bMask === "full") {
          allSameShortcut = true;
          break;
        }
        for (let w = 0; w < words; w++) same[w] = ((same[w] ?? 0) | (bMask[w] ?? 0)) >>> 0;
      } else if (bMask === "full") {
        for (let w = 0; w < words; w++) same[w] = ((same[w] ?? 0) | (aMask[w] ?? 0)) >>> 0;
      } else {
        for (let w = 0; w < words; w++) {
          same[w] = ((same[w] ?? 0) | ((aMask[w] ?? 0) & (bMask[w] ?? 0))) >>> 0;
        }
      }
    }
    let diffMask: BitMask;
    if (allSameShortcut) {
      diffMask = "empty";
    } else {
      let anyDiff = false;
      let allDiff = true;
      for (let w = 0; w < words; w++) {
        const fullW = w === words - 1 ? lastMask : 0xffffffff;
        const d = (~(same[w] ?? 0) & fullW) >>> 0;
        same[w] = d;
        if (d !== 0) anyDiff = true;
        if (d !== fullW) allDiff = false;
      }
      diffMask = !anyDiff ? "empty" : allDiff ? "full" : same;
    }
    lruSet(tailDiffCache, cacheKey, diffMask, MAX_TAIL_DIFF_CACHE);
    return diffMask;
  };

  const evalChain = (
    compiled: CompiledClients,
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
    chainCache: Map<string, PartitionedChain>,
    tailCache: Map<string, ChainBucket[]>,
    includeDraft: boolean,
    ip: ParsedIp | null,
  ): PartitionedChain => {
    const rangeMatches = ip !== null ? rangeMatchesForIp(compiled, ip) : [];

    // Build the exact sequence of relevant steps for this address, pruning pure no-op steps
    // (denied by IP and admitting zero newly owned MACs) and stopping at the first unconditional
    // admission or unknown stop so identical suffixes share a single cached bucket partition.
    interface Step {
      kind: "mac" | "range" | "default";
      index: number;
      entry: ClientDef | null;
      profile: string;
      ipStatus: "admitted" | "denied" | "unknown";
      ipCause?: "profiles" | "networks" | "address" | "mac";
      key: string;
    }
    const steps: Step[] = [];
    const addStep = (kind: "mac" | "range" | "default", index: number, entry: ClientDef | null, profile: string): boolean => {
      const ipRes = admissions.check(profile, null, ip);
      let effectiveStatus = ipRes.status;
      if (effectiveStatus === "denied") {
        const pBits = getProfileBits(admissions, bitsCache, profile);
        if (pBits === "empty") return false;
        if (pBits === "full") effectiveStatus = "admitted";
      }
      const key = `${kind}:${index}:${profile}:${effectiveStatus}:${ipRes.cause ?? ""}`;
      steps.push({ kind, index, entry, profile, ipStatus: effectiveStatus, ipCause: ipRes.cause, key });
      return effectiveStatus === "admitted" || effectiveStatus === "unknown";
    };

    let stoppedChain = false;
    if (includeDraft && draft.profile) {
      stoppedChain = addStep("mac", draftIndex, draft, draft.profile);
    }
    if (!stoppedChain) {
      for (const { index } of rangeMatches) {
        if (includeDraft && index === draftIndex) continue;
        const c = compiled.clients[index];
        if (!c?.profile) continue;
        if (addStep("range", index, c, c.profile)) {
          stoppedChain = true;
          break;
        }
      }
    }
    let trailingMarker = "stopped";
    if (!stoppedChain) {
      if (defaultProfile === undefined) {
        trailingMarker = "def:undef";
      } else if (defaultProfile !== null) {
        if (!addStep("default", -1, null, defaultProfile)) {
          trailingMarker = "def:none";
        }
      } else {
        trailingMarker = "def:null";
      }
    }

    const ipTag = ip === null ? "null" : "ip";
    const chainKey = `${ipTag}|${steps.map((s) => s.key).join("|")}|${trailingMarker}`;
    const cached = lruGet(chainCache, chainKey);
    if (cached) return cached;

    ensureIndex();

    const pushDefaultFallback = (buckets: ChainBucket[], mask: BitMask, defaultOutcome: SelectionOutcome) => {
      if (mask === "empty") return;
      if (ip === null && !admissions.isMissingAddressDenied() && defaultOutcome.source !== "unknown") {
        const defId = defaultOutcome.source === "default" ? defaultOutcome.profileId : null;
        const idx = admissions.missingAddressRangeIndex();
        const pushBaseIdx = (subMask: BitMask) => {
          if (subMask === "empty") return;
          if (idx.ipProfiles.some((p) => defId === null || p !== defId)) {
            buckets.push({
              mask: subMask,
              outcome: { naming: null, profileId: null, source: "unknown", profileClient: null, unknownCause: "address" },
            });
            return;
          }
          const unk = idx.unknowns.find((u) => defId === null || u.profile !== defId);
          if (unk) {
            buckets.push({
              mask: subMask,
              outcome: {
                naming: null,
                profileId: null,
                source: "unknown",
                profileClient: null,
                unknownCause: unk.cause,
                unknownProfile: unk.profile,
                unknownClientIndex: unk.index,
              },
            });
          } else {
            buckets.push({ mask: subMask, outcome: defaultOutcome });
          }
        };

        if (idx.hasMacNodeWithAncestors && idx.macReachableProfiles.length > 0) {
          const anyMacBits = unionProfileMasks(admissions, bitsCache, idx.macReachableProfiles, null);
          const sp = maskSplit(mask, anyMacBits);
          pushBaseIdx(sp.miss);
          if (sp.hit !== "empty") {
            let parts: BitMask[] = [sp.hit];
            for (const pid of idx.macReachableProfiles) {
              const pBits = getProfileBits(admissions, bitsCache, pid);
              if (pBits === "empty" || pBits === "full") continue;
              const nextParts: BitMask[] = [];
              for (const part of parts) {
                const splitPart = maskSplit(part, pBits);
                if (splitPart.hit !== "empty") nextParts.push(splitPart.hit);
                if (splitPart.miss !== "empty") nextParts.push(splitPart.miss);
              }
              parts = nextParts;
            }
            const { sorted } = ensureIndex();
            for (const part of parts) {
              const repMac = sorted[firstBit(part)];
              if (repMac === undefined) continue;
              const hit = admissions.checkMissingAddressRangeFallback(repMac, false, defId, undefined);
              if (hit?.kind === "possible") {
                buckets.push({
                  mask: part,
                  outcome: { naming: null, profileId: null, source: "unknown", profileClient: null, unknownCause: "address" },
                });
              } else if (hit?.kind === "unknown") {
                buckets.push({
                  mask: part,
                  outcome: {
                    naming: null,
                    profileId: null,
                    source: "unknown",
                    profileClient: null,
                    unknownCause: hit.cause,
                    unknownProfile: hit.profile,
                    unknownClientIndex: hit.index,
                  },
                });
              } else {
                buckets.push({ mask: part, outcome: defaultOutcome });
              }
            }
          }
          return;
        }

        if (idx.ipProfiles.some((p) => defId === null || p !== defId)) {
          buckets.push({
            mask,
            outcome: { naming: null, profileId: null, source: "unknown", profileClient: null, unknownCause: "address" },
          });
          return;
        }
        const macBits = getMissingAddrMacBits(admissions, bitsCache, defId);
        const sp = maskSplit(mask, macBits);
        if (sp.hit !== "empty") {
          buckets.push({
            mask: sp.hit,
            outcome: { naming: null, profileId: null, source: "unknown", profileClient: null, unknownCause: "address" },
          });
        }
        pushBaseIdx(sp.miss);
        return;
      }
      buckets.push({ mask, outcome: defaultOutcome });
    };

    const runSteps = (
      stepSlice: readonly Step[],
      appendTrailing: boolean,
    ): { buckets: ChainBucket[]; rem: BitMask } => {
      const buckets: ChainBucket[] = [];
      let rem: BitMask = "full";
      for (const step of stepSlice) {
        if (rem === "empty") break;
        const admitOutcome: SelectionOutcome =
          step.kind === "default"
            ? { naming: null, profileId: step.profile, source: "default", profileClient: null }
            : {
                naming: null,
                profileId: step.profile,
                source: "client",
                profileClient: step.entry
                  ? { index: step.index, entry: step.entry, matchedBy: step.kind === "mac" ? "mac" : "source_range" }
                  : null,
              };
        if (step.ipStatus === "admitted") {
          if (step.kind === "default") pushDefaultFallback(buckets, rem, admitOutcome);
          else buckets.push({ mask: rem, outcome: admitOutcome });
          rem = "empty";
          break;
        }
        const pBits = getProfileBits(admissions, bitsCache, step.profile);
        const sp = maskSplit(rem, pBits);
        if (sp.hit !== "empty") {
          if (step.kind === "default") pushDefaultFallback(buckets, sp.hit, admitOutcome);
          else buckets.push({ mask: sp.hit, outcome: admitOutcome });
        }
        rem = sp.miss;
        if (rem !== "empty" && step.ipStatus === "unknown") {
          const unkOutcome: SelectionOutcome =
            step.kind === "default"
              ? {
                  naming: null,
                  profileId: null,
                  source: "unknown",
                  profileClient: null,
                  unknownCause: step.ipCause,
                  unknownProfile: step.profile,
                }
              : {
                  naming: null,
                  profileId: null,
                  source: "unknown",
                  profileClient: null,
                  unknownCause: step.ipCause,
                  unknownProfile: step.profile,
                  unknownClientIndex: step.index,
                };
          buckets.push({ mask: rem, outcome: unkOutcome });
          rem = "empty";
          break;
        }
      }
      if (appendTrailing && rem !== "empty") {
        if (defaultProfile === undefined) {
          buckets.push({
            mask: rem,
            outcome: { naming: null, profileId: null, source: "unknown", profileClient: null, unknownCause: "settings" },
          });
        } else {
          pushDefaultFallback(buckets, rem, { naming: null, profileId: null, source: "none", profileClient: null });
        }
        rem = "empty";
      }
      return { buckets, rem };
    };

    let result: PartitionedChain;
    if (steps.length < 4) {
      const fullRun = runSteps(steps, true);
      result = { key: chainKey, prefix: fullRun.buckets, rem: "empty", tail: null, tailKey: "" };
    } else {
      const splitAt = steps[0]?.kind === "mac" ? 2 : 1;
      const prefixRun = runSteps(steps.slice(0, splitAt), false);
      if (prefixRun.rem === "empty") {
        result = { key: chainKey, prefix: prefixRun.buckets, rem: "empty", tail: null, tailKey: "" };
      } else {
        const tailSteps = steps.slice(splitAt);
        const tailKey = `${ipTag}|${tailSteps.map((s) => s.key).join("|")}|${trailingMarker}`;
        let tail = lruGet(tailCache, tailKey);
        if (!tail) {
          tail = runSteps(tailSteps, true).buckets;
          lruSet(tailCache, tailKey, tail, MAX_TAIL_CACHE);
        }
        result = { key: chainKey, prefix: prefixRun.buckets, rem: prefixRun.rem, tail, tailKey };
      }
    }

    lruSet(chainCache, chainKey, result, MAX_CHAIN_CACHE);
    return result;
  };

  const resultCache = new Map<string, NewlyOwnedMacProbeResult>();

  return (ip: ParsedIp | null, afterNoMac: SelectionOutcome): NewlyOwnedMacProbeResult => {
    const afterChain = evalChain(afterCompiled, afterAdmissions, afterBitsCache, afterChainCache, afterTailCache, true, ip);
    const beforeChain = evalChain(beforeCompiled, beforeAdmissions, beforeBitsCache, beforeChainCache, beforeTailCache, false, ip);
    const resKey = `${afterChain.key}\x01${beforeChain.key}\x01${afterNoMac.source}|${afterNoMac.profileId ?? ""}|${afterNoMac.profileClient?.index ?? -1}|${afterNoMac.unknownCause ?? ""}|${afterNoMac.unknownProfile ?? ""}`;
    const cached = resultCache.get(resKey);
    if (cached) return cached;

    const state = {
      sameGuaranteedProfile: afterNoMac.source !== "unknown",
      alwaysProfiledByDraft: afterNoMac.source === "client" && afterNoMac.profileClient?.index === draftIndex,
      diffProfileAfter: null as SelectionOutcome | null,
      bestDiffHasProfile: false,
      bestDiffBit: Number.POSITIVE_INFINITY,
    };

    const inspectAfterBucket = (afterOut: SelectionOutcome, fb: number) => {
      if (!(afterOut.source === "client" && afterOut.profileClient?.index === draftIndex)) {
        state.alwaysProfiledByDraft = false;
      }
      if (!sameEffectiveProfile(afterNoMac, afterOut)) {
        state.sameGuaranteedProfile = false;
        const identicalNonMacUnknown =
          afterNoMac.source === "unknown" &&
          afterNoMac.unknownCause !== "mac" &&
          afterOut.source === "unknown" &&
          afterOut.unknownCause === afterNoMac.unknownCause &&
          afterOut.unknownProfile === afterNoMac.unknownProfile;
        if (!identicalNonMacUnknown) {
          const hasProf = afterOut.profileId !== null;
          if (
            state.diffProfileAfter === null ||
            (hasProf && !state.bestDiffHasProfile) ||
            (hasProf === state.bestDiffHasProfile && fb < state.bestDiffBit)
          ) {
            state.diffProfileAfter = afterOut;
            state.bestDiffHasProfile = hasProf;
            state.bestDiffBit = fb;
          }
        }
      }
    };

    for (const { mask, outcome } of afterChain.prefix) {
      inspectAfterBucket(outcome, firstBit(mask));
    }
    if (afterChain.tail && afterChain.rem !== "empty") {
      for (const { mask, outcome } of afterChain.tail) {
        const fb = firstIntersectBit(afterChain.rem, mask);
        if (fb === Number.POSITIVE_INFINITY) continue;
        inspectAfterBucket(outcome, fb);
        if (!state.alwaysProfiledByDraft && !state.sameGuaranteedProfile && state.bestDiffHasProfile && state.bestDiffBit === 0) {
          break;
        }
      }
    }

    let anyConcreteChange = false;
    outerPP: for (const a of afterChain.prefix) {
      for (const b of beforeChain.prefix) {
        if (outcomeChanged(b.outcome, a.outcome) && masksIntersect(a.mask, b.mask)) {
          anyConcreteChange = true;
          break outerPP;
        }
      }
    }
    if (!anyConcreteChange && beforeChain.tail && beforeChain.rem !== "empty") {
      outerPT: for (const a of afterChain.prefix) {
        for (const b of beforeChain.tail) {
          if (outcomeChanged(b.outcome, a.outcome) && masksIntersect3(a.mask, b.mask, beforeChain.rem)) {
            anyConcreteChange = true;
            break outerPT;
          }
        }
      }
    }
    if (!anyConcreteChange && afterChain.tail && afterChain.rem !== "empty") {
      outerTP: for (const a of afterChain.tail) {
        for (const b of beforeChain.prefix) {
          if (outcomeChanged(b.outcome, a.outcome) && masksIntersect3(a.mask, afterChain.rem, b.mask)) {
            anyConcreteChange = true;
            break outerTP;
          }
        }
      }
    }
    if (
      !anyConcreteChange &&
      afterChain.tail &&
      beforeChain.tail &&
      afterChain.rem !== "empty" &&
      beforeChain.rem !== "empty"
    ) {
      const diff = getTailDiffMask(afterChain.tailKey, afterChain.tail, beforeChain.tailKey, beforeChain.tail);
      if (masksIntersect3(afterChain.rem, beforeChain.rem, diff)) {
        anyConcreteChange = true;
      }
    }

    const result: NewlyOwnedMacProbeResult = {
      namingMatch: true,
      sameGuaranteedProfile: state.sameGuaranteedProfile,
      alwaysProfiledByDraft: state.sameGuaranteedProfile && state.alwaysProfiledByDraft,
      diffProfileAfter: state.diffProfileAfter,
      anyConcreteChange,
    };
    lruSet(resultCache, resKey, result, MAX_RESULT_CACHE);
    return result;
  };
}

/**
 * Evaluates an unsaved client draft in its intended list position against `devices`, using edge/core's
 * MAC precedence, longest-prefix matching, first-owner canonical prefix ties, profile admission and
 * fallthrough rules. Reports per-address outcomes in canonical IP order and tracks before/after losses
 * on edits. Unread `profiles`, `networks` or `settings` (`defaultProfile === undefined`) produce
 * explicit `unknown` outcomes rather than guessing protection or refusal.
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
  const afterCompiled = compileClients(list);
  const afterAdmissions = new CompiledAdmissions(afterCompiled, ctx);
  const savedIndex = saved !== undefined ? clients.findIndex((c) => c.name === saved.name) : -1;
  const beforeCompiled = compileClients(clients);
  const beforeAdmissions = new CompiledAdmissions(beforeCompiled, ctx);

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
  const draftRangeIndex = buildRangePrefixIndex(draftRanges);
  const validMatchers = draftMacs.size + draftRanges.length;
  const ownedMatchers = countOwnedMatchers(afterCompiled, draftIndex);
  const permanentlyShadowed = validMatchers > 0 && ownedMatchers === 0;
  const savedOwnedMatchers = countOwnedMatchers(beforeCompiled, savedIndex);

  const draftProfileStatus = summarizeProfileStatus(draft.profile ?? null, afterAdmissions);
  const savedProfileStatus = summarizeProfileStatus(saved?.profile ?? null, beforeAdmissions);
  const defaultProfileStatus = summarizeProfileStatus(defaultProfile, afterAdmissions, "settings");
  const savedDefaultProfileStatus = summarizeProfileStatus(defaultProfile, beforeAdmissions, "settings");
  const reachability = computeDraftReachability(afterCompiled, afterAdmissions, draftIndex, draft);
  const savedReachability = computeDraftReachability(beforeCompiled, beforeAdmissions, savedIndex, saved);
  const possibleRangeFallthrough = findPossibleRangeFallthrough(afterCompiled, afterAdmissions, draftIndex, draft);
  const savedPossibleRangeFallthrough = findPossibleRangeFallthrough(beforeCompiled, beforeAdmissions, savedIndex, saved);

  const named: DraftNamedDevice[] = [];
  const profileOnly: DraftProfileOnlyDevice[] = [];
  const lost: DraftLostDevice[] = [];
  const indirect: DraftIndirectDevice[] = [];
  const shadowed: DraftShadowedDevice[] = [];
  const unknown: DraftUnknownDevice[] = [];

  if (validMatchers === 0 && saved === undefined) {
    return {
      draftIndex,
      named,
      profileOnly,
      lost,
      indirect,
      shadowed,
      unknown,
      validMatchers,
      ownedMatchers,
      permanentlyShadowed,
      savedOwnedMatchers,
      reachability,
      savedReachability,
      draftProfileStatus,
      savedProfileStatus,
      defaultProfileStatus,
      savedDefaultProfileStatus,
      possibleRangeFallthrough,
      savedPossibleRangeFallthrough,
    };
  }

  const probeNewMacs = buildNewlyOwnedMacProbe(
    beforeCompiled,
    beforeAdmissions,
    afterCompiled,
    afterAdmissions,
    draftIndex,
    draft,
    defaultProfile,
  );

  const draftRangesIntersectUncovered = (uncov: { v4: readonly V4Interval[]; v6: readonly V6Interval[] }): boolean => {
    for (const r of draftRanges) {
      if (r.family === 4) {
        if (uncov.v4.length > 0 && V4_OPS.split(uncov.v4, [v4IntervalOf(r)]).intersected) return true;
      } else if (uncov.v6.length > 0) {
        const native = v6NativeIntervalsOf(r);
        if (native.length > 0 && V6_OPS.split(uncov.v6, native).intersected) return true;
      }
    }
    return false;
  };

  for (const device of devices) {
    const { slots: evalSlots } = deviceEvalSlots(device, beforeCompiled);

    const namedSlots: AddressOutcome[] = [];
    const profileOnlySlots: DraftProfileOnlySlot[] = [];
    const lostSlots: DraftLostSlot[] = [];
    const indirectSlots: DraftIndirectSlot[] = [];
    const shadowedSlots: DraftShadowedSlot[] = [];
    const unknownSlots: DraftUnknownSlot[] = [];

    for (const slot of evalSlots) {
      const mac = slot.mac;
      const ip = slot.ip;
      const address = slot.slotLabel;
      const allowUnconfiguredMac = slot.allowUnconfiguredMac;
      const matchesByMac = mac !== null && draftMacs.has(mac);
      const draftBest = ip !== null ? draftRangeIndex.bestPrefixLen(ip) : -1;
      const matchesByRange =
        draftBest >= 0 || (ip === null && slot.rangeOnly === true && slot.uncoveredRanges !== undefined && draftRangesIntersectUncovered(slot.uncoveredRanges));
      const draftMatchesSlot = matchesByMac || matchesByRange;

      const before =
        ip === null && slot.rangeOnly && slot.uncoveredRanges
          ? evaluateAddresslessRangeOnly(beforeCompiled, beforeAdmissions, slot.uncoveredRanges, defaultProfile)
          : evaluateAt(beforeCompiled, beforeAdmissions, mac, ip, defaultProfile, { allowUnconfiguredMac });
      const rawAfter =
        ip === null && slot.rangeOnly && slot.uncoveredRanges
          ? evaluateAddresslessRangeOnly(afterCompiled, afterAdmissions, slot.uncoveredRanges, defaultProfile)
          : evaluateAt(afterCompiled, afterAdmissions, mac, ip, defaultProfile, { allowUnconfiguredMac });
      const newMacAlt = allowUnconfiguredMac && probeNewMacs ? probeNewMacs(ip, rawAfter) : null;
      const after = mergeHiddenMacAfter(rawAfter, newMacAlt, draftIndex);
      const wasNamedBySaved = saved !== undefined && savedIndex !== -1 && before.naming?.index === savedIndex;
      const wasProfiledBySaved = saved !== undefined && savedIndex !== -1 && before.profileClient?.index === savedIndex;
      const wasUnknownOnSaved = saved !== undefined && savedIndex !== -1 && before.source === "unknown" && before.unknownClientIndex === savedIndex;
      const wasTouchedBefore = wasNamedBySaved || wasProfiledBySaved || wasUnknownOnSaved;
      const changedEffectively = outcomeChanged(before, after);
      const possibleFallthroughUnknown =
        !draftMatchesSlot &&
        !wasTouchedBefore &&
        !changedEffectively &&
        saved !== undefined &&
        (before.source === "unknown" || after.source === "unknown") &&
        mayChangeAfterUnknown(
          mac,
          ip,
          allowUnconfiguredMac,
          saved,
          draft,
          savedIndex,
          draftIndex,
          beforeCompiled,
          beforeAdmissions,
          afterCompiled,
          afterAdmissions,
          defaultProfile,
        );
      const hiddenMacReach = newMacAlt !== null && (newMacAlt.diffProfileAfter !== null || newMacAlt.namingMatch);

      if (!draftMatchesSlot && !wasTouchedBefore && !changedEffectively && !possibleFallthroughUnknown && !hiddenMacReach) continue;

      if (possibleFallthroughUnknown) {
        unknownSlots.push({ address, outcome: after.source === "unknown" ? after : before, before });
        continue;
      }

      if (after.naming?.index === draftIndex) {
        namedSlots.push({
          address,
          matchedBy: after.naming.matchedBy,
          outcome: after,
          before: saved !== undefined ? before : null,
        });
        continue;
      }

      if ((after.profileClient?.index === draftIndex || (after.source === "unknown" && after.unknownClientIndex === draftIndex)) && after.naming && !hiddenMacReach) {
        profileOnlySlots.push({
          address,
          namedBy: after.naming.entry,
          outcome: after,
          before: saved !== undefined ? before : null,
        });
        continue;
      }

      // A range-named seen device could carry a newly claimed formerly unknown MAC: keep it in
      // `unknown` rather than falsely asserting it leaves the entry or drops to refusal, while
      // preserving its known profile when both MAC and range paths select the exact same profile.
      if (hiddenMacReach) {
        unknownSlots.push({
          address,
          outcome: after,
          namingUncertainByMac: true,
          before: saved !== undefined ? before : null,
          alwaysProfiledByDraft: newMacAlt.alwaysProfiledByDraft,
        });
        continue;
      }

      if (wasTouchedBefore) {
        lostSlots.push({
          address,
          leftNaming: wasNamedBySaved,
          leftProfile: wasProfiledBySaved || wasUnknownOnSaved,
          before,
          after,
        });
        continue;
      }

      // Effective protection changed without this entry naming or supplying the profile directly
      // (for example, narrowing/widening a client entry referenced by another profile's `admitted_sources`).
      if (changedEffectively) {
        indirectSlots.push({ address, before, after });
        continue;
      }

      if (!draftMatchesSlot) continue;

      if (after.source === "unknown") {
        // Use the same fallthrough reachability probe as `evaluateEntryChangeWithSubject`: only
        // report unknown reach if this draft (or `saved` on an edit) can actually be reached when
        // earlier unknown entries deny admission, not when an intermediate unconditional entry
        // (e.g. a /16 above an edited /8) definitely intercepts fallthrough first.
        const afterFallthrough =
          ip === null && slot.rangeOnly && slot.uncoveredRanges
            ? evaluateAddresslessRangeOnly(afterCompiled, afterAdmissions, slot.uncoveredRanges, defaultProfile, {
                skipUnknownExceptIndex: draftIndex,
              })
            : evaluateAt(afterCompiled, afterAdmissions, mac, ip, defaultProfile, {
                skipUnknownExceptIndex: draftIndex,
                allowUnconfiguredMac,
              });
        const draftReachableAfterUnknown =
          afterFallthrough.profileClient?.index === draftIndex ||
          (afterFallthrough.source === "unknown" && afterFallthrough.unknownClientIndex === draftIndex);
        const editChangesAfterUnknown =
          saved !== undefined &&
          mayChangeAfterUnknown(
            mac,
            ip,
            allowUnconfiguredMac,
            saved,
            draft,
            savedIndex,
            draftIndex,
            beforeCompiled,
            beforeAdmissions,
            afterCompiled,
            afterAdmissions,
            defaultProfile,
          );
        if (draftReachableAfterUnknown || editChangesAfterUnknown) {
          unknownSlots.push({ address, outcome: after, before: saved !== undefined ? before : null });
          continue;
        }
      }

      const winner = after.naming;
      if (!winner) continue;
      let reason: ShadowReason;
      if (winner.matchedBy === "mac") {
        reason = matchesByMac ? "earlier" : "mac";
      } else {
        const winnerBest = ip ? (rangeMatchesForIp(afterCompiled, ip)[0]?.prefixLen ?? -1) : -1;
        reason = winnerBest > draftBest ? "more_specific_range" : "earlier";
      }
      shadowedSlots.push({ address, winner: winner.entry, reason, outcome: after });
    }

    if (namedSlots.length > 0) named.push({ device, addresses: namedSlots });
    if (profileOnlySlots.length > 0) profileOnly.push({ device, addresses: profileOnlySlots });
    if (lostSlots.length > 0) lost.push({ device, addresses: lostSlots });
    if (indirectSlots.length > 0) indirect.push({ device, addresses: indirectSlots });
    if (shadowedSlots.length > 0) shadowed.push({ device, addresses: shadowedSlots });
    if (unknownSlots.length > 0) unknown.push({ device, addresses: unknownSlots });
  }

  return {
    draftIndex,
    named,
    profileOnly,
    lost,
    indirect,
    shadowed,
    unknown,
    validMatchers,
    ownedMatchers,
    permanentlyShadowed,
    savedOwnedMatchers,
    reachability,
    savedReachability,
    draftProfileStatus,
    savedProfileStatus,
    defaultProfileStatus,
    savedDefaultProfileStatus,
    possibleRangeFallthrough,
    savedPossibleRangeFallthrough,
  };
}

export interface EntryAddressChange {
  address: string | null;
  before: SelectionOutcome;
  after: SelectionOutcome;
  /** Normalized MAC evaluated in this slot, or null for MAC-less / range-only slots. */
  mac?: string | null;
  /** Canonical IP label evaluated in this slot, or null when addressless. */
  ipLabel?: string | null;
  /** True when this slot represents the range-only (`without MAC`) path of a named MAC+range client. */
  rangeOnly?: boolean;
}

export interface EntryDeviceChange {
  device: SeenDevice;
  /** Per-address before/after outcomes in deterministic canonical IP order. */
  addresses: EntryAddressChange[];
}

export interface EntryChangeEvaluation {
  changes: EntryDeviceChange[];
  /** Every canonical address transition for the focus device (including unchanged addresses). */
  subject?: EntryAddressChange[];
  /** Seen devices (excluding `subjectDevice`) currently named by `saved`, whether or not their profile changes. */
  otherNamedCount: number;
}

export function outcomeChanged(before: SelectionOutcome, after: SelectionOutcome): boolean {
  return (
    before.source !== after.source ||
    before.profileId !== after.profileId ||
    before.profileClient?.entry.name !== after.profileClient?.entry.name ||
    before.unknownCause !== after.unknownCause ||
    before.unknownProfile !== after.unknownProfile
  );
}

function evaluateDeviceSlots(
  device: SeenDevice,
  beforeCompiled: CompiledClients,
  beforeAdmissions: CompiledAdmissions,
  afterCompiled: CompiledClients,
  afterAdmissions: CompiledAdmissions,
  defaultProfile: string | null | undefined,
  nextIndex: number,
  probeNewMacs: ((ip: ParsedIp | null, afterNoMac: SelectionOutcome) => NewlyOwnedMacProbeResult) | null,
): EntryAddressChange[] {
  const { slots: evalSlots } = deviceEvalSlots(device, beforeCompiled);
  return evalSlots.map((slot) => {
    const mac = slot.mac;
    const ip = slot.ip;
    const address = slot.slotLabel;
    const allowUnconfiguredMac = slot.allowUnconfiguredMac;
    const before =
      ip === null && slot.rangeOnly && slot.uncoveredRanges
        ? evaluateAddresslessRangeOnly(beforeCompiled, beforeAdmissions, slot.uncoveredRanges, defaultProfile)
        : evaluateAt(beforeCompiled, beforeAdmissions, mac, ip, defaultProfile, { allowUnconfiguredMac });
    const rawAfter =
      ip === null && slot.rangeOnly && slot.uncoveredRanges
        ? evaluateAddresslessRangeOnly(afterCompiled, afterAdmissions, slot.uncoveredRanges, defaultProfile)
        : evaluateAt(afterCompiled, afterAdmissions, mac, ip, defaultProfile, { allowUnconfiguredMac });
    const newMacAlt = allowUnconfiguredMac && probeNewMacs ? probeNewMacs(ip, rawAfter) : null;
    const after = mergeHiddenMacAfter(rawAfter, newMacAlt, nextIndex);
    return {
      address,
      mac,
      ipLabel: slot.ipLabel,
      ...(slot.rangeOnly ? { rangeOnly: true } : {}),
      before,
      after,
    };
  });
}

/**
 * Evaluates replacing or deleting an existing client entry (`next === null` deletes it) once across
 * `devices`, optionally returning every canonical address transition (even unchanged) for `subjectDevice`.
 */
export function evaluateEntryChangeWithSubject(
  saved: ClientDef,
  next: ClientDef | null,
  clients: readonly ClientDef[],
  devices: readonly SeenDevice[],
  defaultProfile: string | null | undefined,
  ctx?: SelectionContext,
  subjectDevice?: SeenDevice,
): EntryChangeEvaluation {
  const savedIndex = clients.findIndex((c) => c.name === saved.name);
  const beforeCompiled = compileClients(clients);
  const beforeAdmissions = new CompiledAdmissions(beforeCompiled, ctx);
  const nextRes = next === null ? null : clientsWithDraft(clients, next, saved);
  const afterList = nextRes === null ? clients.filter((c) => c.name !== saved.name) : nextRes.list;
  const nextIndex = nextRes === null ? -1 : nextRes.draftIndex;
  const afterCompiled = compileClients(afterList);
  const afterAdmissions = new CompiledAdmissions(afterCompiled, ctx);
  const probeNewMacs = buildNewlyOwnedMacProbe(
    beforeCompiled,
    beforeAdmissions,
    afterCompiled,
    afterAdmissions,
    nextIndex,
    next,
    defaultProfile,
  );
  const changes: EntryDeviceChange[] = [];
  let subject: EntryAddressChange[] | undefined;
  let otherNamedCount = 0;

  for (const device of devices) {
    const { slots: evalSlots } = deviceEvalSlots(device, beforeCompiled);
    const allSlotsWithIp = evalSlots.map((slot) => {
      const mac = slot.mac;
      const ip = slot.ip;
      const address = slot.slotLabel;
      const allowUnconfiguredMac = slot.allowUnconfiguredMac;
      const before =
        ip === null && slot.rangeOnly && slot.uncoveredRanges
          ? evaluateAddresslessRangeOnly(beforeCompiled, beforeAdmissions, slot.uncoveredRanges, defaultProfile)
          : evaluateAt(beforeCompiled, beforeAdmissions, mac, ip, defaultProfile, { allowUnconfiguredMac });
      const rawAfter =
        ip === null && slot.rangeOnly && slot.uncoveredRanges
          ? evaluateAddresslessRangeOnly(afterCompiled, afterAdmissions, slot.uncoveredRanges, defaultProfile)
          : evaluateAt(afterCompiled, afterAdmissions, mac, ip, defaultProfile, { allowUnconfiguredMac });
      const newMacAlt = allowUnconfiguredMac && probeNewMacs ? probeNewMacs(ip, rawAfter) : null;
      const after = mergeHiddenMacAfter(rawAfter, newMacAlt, nextIndex);
      const hiddenMacChanged = newMacAlt?.anyConcreteChange === true;
      return {
        mac,
        ip,
        allowUnconfiguredMac,
        hiddenMacChanged,
        entry: {
          address,
          mac,
          ipLabel: slot.ipLabel,
          ...(slot.rangeOnly ? { rangeOnly: true } : {}),
          before,
          after,
        },
      };
    });
    const allSlots = allSlotsWithIp.map((s) => s.entry);
    if (subjectDevice && device.key === subjectDevice.key) {
      subject = allSlots;
    } else if (allSlots.some((s) => s.before.naming?.entry.name === saved.name)) {
      otherNamedCount += 1;
    }
    const addrChanges = allSlotsWithIp
      .filter(({ mac, ip, allowUnconfiguredMac, hiddenMacChanged, entry: { before, after } }) => {
        if (hiddenMacChanged) return true;
        const direct =
          next === null
            ? before.naming?.entry.name === saved.name ||
              before.profileClient?.entry.name === saved.name ||
              (savedIndex !== -1 && before.source === "unknown" && before.unknownClientIndex === savedIndex) ||
              outcomeChanged(before, after)
            : outcomeChanged(before, after) ||
              (savedIndex !== -1 && before.source === "unknown" && before.unknownClientIndex === savedIndex) ||
              (nextIndex !== -1 && after.source === "unknown" && after.unknownClientIndex === nextIndex);
        if (direct) return true;
        if (before.source === "unknown" || after.source === "unknown") {
          return mayChangeAfterUnknown(
            mac,
            ip,
            allowUnconfiguredMac,
            saved,
            next,
            savedIndex,
            nextIndex,
            beforeCompiled,
            beforeAdmissions,
            afterCompiled,
            afterAdmissions,
            defaultProfile,
          );
        }
        return false;
      })
      .map((s) => s.entry);
    if (addrChanges.length > 0) {
      changes.push({ device, addresses: addrChanges });
    }
  }
  if (subjectDevice && subject === undefined) {
    subject = evaluateDeviceSlots(
      subjectDevice,
      beforeCompiled,
      beforeAdmissions,
      afterCompiled,
      afterAdmissions,
      defaultProfile,
      nextIndex,
      probeNewMacs,
    );
  }
  return { changes, subject, otherNamedCount };
}

/**
 * Computes which seen devices/addresses are affected by replacing or deleting an existing client
 * entry (`next === null` deletes it), comparing actual before/after selection across every observed
 * address in deterministic canonical order (including profile fallthrough and unknown dependencies).
 */
export function evaluateEntryChange(
  saved: ClientDef,
  next: ClientDef | null,
  clients: readonly ClientDef[],
  devices: readonly SeenDevice[],
  defaultProfile: string | null | undefined,
  ctx?: SelectionContext,
): EntryDeviceChange[] {
  return evaluateEntryChangeWithSubject(saved, next, clients, devices, defaultProfile, ctx).changes;
}

export interface DefaultDeviceChange extends EntryDeviceChange {
  /** Unchanged canonical addresses on the same device (e.g. an IPv4 address keeping its client profile while IPv6 loses default). */
  retained: EntryAddressChange[];
  /** Canonical addresses on the same device whose before/after outcome is unknown. */
  unknownAddresses: EntryAddressChange[];
}

export interface DefaultChangeImpact {
  /** Seen devices whose effective protection definitely changes on one or more addresses when the default profile changes. */
  changed: DefaultDeviceChange[];
  /** Seen devices with no definite address change whose admission/fallback depends on unread settings, profiles, networks, or missing addresses. */
  unknown: DefaultDeviceChange[];
}

/**
 * Computes which seen devices change protection (or have unknown impact due to unread settings,
 * profiles, admission networks, or missing addresses) when the default profile changes from
 * `currentDefault` (`undefined` when settings are unavailable) to `nextDefault`, compiling client
 * ranges and admissions once for the entire device list.
 */
export function evaluateDefaultChange(
  currentDefault: string | null | undefined,
  nextDefault: string | null,
  clients: readonly ClientDef[],
  devices: readonly SeenDevice[],
  ctx?: SelectionContext,
): DefaultChangeImpact {
  const compiled = compileClients(clients);
  const admissions = new CompiledAdmissions(compiled, ctx);
  const batchCache = new SelectionBatchCache(compiled, admissions, [currentDefault, nextDefault]);
  const forest = getPrefixForest(compiled);

  const curDefRule = currentDefault && admissions.hasProfiles() ? admissions.getRuleInfo(currentDefault) : null;
  const nextDefRule = nextDefault && admissions.hasProfiles() ? admissions.getRuleInfo(nextDefault) : null;
  const assumeWithoutProfiles = !ctx?.profiles && ctx?.assumeAdmittedWithoutProfiles === true;

  // Shared full-space missing-address default reachability checker (covers both IPv4 `0.0.0.0/0`
  // and native IPv6 `::/0 \ ::ffff:0:0/96`, reusing `hasUncoveredUnknownNetworkInSubtrees` and
  // `isCoveredBySameProfileIdInSubtrees`).
  const computeSpaceAvail = <T,>(
    nodes: readonly ForestNodeLike<T>[],
    roots: readonly number[],
    fullSpace: readonly T[],
    ops: FamilyIntervalOps<T>,
    mac: string | null,
  ): T[] => {
    if (nodes.length === 0) return fullSpace.slice();
    const consumed: T[][] = Array.from({ length: nodes.length }, () => []);
    for (let i = nodes.length - 1; i >= 0; i--) {
      const u = nodes[i];
      if (!u) continue;
      const uNative = ops.nativeOf(u.interval);
      if (uNative.length === 0) continue;
      const desc: T[] = [];
      for (const cid of u.children) {
        const cc = consumed[cid];
        if (cc && cc.length > 0) ops.appendDisjoint(desc, cc);
      }
      const avail = desc.length > 0 ? ops.split(uNative, desc).remaining : uNative;
      if (avail.length === 0) {
        consumed[i] = uNative;
        continue;
      }
      const c = compiled.clients[u.range.index];
      if (!c?.profile) {
        consumed[i] = desc;
        continue;
      }
      if (!admissions.hasProfiles()) {
        consumed[i] = desc;
        continue;
      }
      if (assumeWithoutProfiles) {
        consumed[i] = uNative;
        continue;
      }
      const rule = admissions.getRuleInfo(c.profile);
      if (!rule || rule.kind === "none") {
        consumed[i] = desc;
        continue;
      }
      if (rule.kind === "all" || (mac !== null && ruleHasMac(rule, mac))) {
        consumed[i] = uNative;
        continue;
      }
      const sp = ops.splitRule(avail, rule);
      consumed[i] = sp.intersected ? (sp.remaining.length === 0 ? uNative : ops.union(desc, sp.admitted)) : desc;
    }
    const rootConsumed: T[] = [];
    for (const rid of roots) {
      const cc = consumed[rid];
      if (cc && cc.length > 0) ops.appendDisjoint(rootConsumed, cc);
    }
    return rootConsumed.length > 0 ? ops.split(fullSpace, rootConsumed).remaining : fullSpace.slice();
  };

  let cachedNoMacSpaceAvail: { v4: V4Interval[]; v6: V6Interval[] } | null = null;
  const macSpaceAvailCache = new Map<string, { v4: V4Interval[]; v6: V6Interval[] }>();
  const getSpaceAvail = (mac: string | null): { v4: V4Interval[]; v6: V6Interval[] } => {
    if (mac === null) {
      if (!cachedNoMacSpaceAvail) {
        cachedNoMacSpaceAvail = {
          v4: computeSpaceAvail(forest.v4Nodes, forest.v4Roots, [ALL_V4_INTERVAL], V4_OPS, null),
          v6: computeSpaceAvail(forest.v6Nodes, forest.v6Roots, NATIVE_V6_INTERVALS, V6_OPS, null),
        };
      }
      return cachedNoMacSpaceAvail;
    }
    let hit = macSpaceAvailCache.get(mac);
    if (!hit) {
      hit = {
        v4: computeSpaceAvail(forest.v4Nodes, forest.v4Roots, [ALL_V4_INTERVAL], V4_OPS, mac),
        v6: computeSpaceAvail(forest.v6Nodes, forest.v6Roots, NATIVE_V6_INTERVALS, V6_OPS, mac),
      };
      macSpaceAvailCache.set(mac, hit);
    }
    return hit;
  };

  const missingAddrDefaultReachCache = new Map<string, "unreachable" | "possible" | "unknown">();
  const canDefaultApplyAtMissingAddress = (
    mac: string | null,
    allowUnconfiguredMac: boolean,
    profileId: string | null,
  ): "unreachable" | "possible" | "unknown" => {
    if (!profileId) return "unreachable";
    const key = `${mac ?? ""}\0${allowUnconfiguredMac ? "1" : "0"}\0${profileId}`;
    const cached = missingAddrDefaultReachCache.get(key);
    if (cached !== undefined) return cached;

    const compute = (): "unreachable" | "possible" | "unknown" => {
      const macIdx = mac !== null ? compiled.macOwner.get(mac) : undefined;
      const macClient = macIdx !== undefined ? compiled.clients[macIdx] : undefined;
      let macClientRule: CompiledProfileAdmission | null = null;
      let macClientUnknownNets: ReadonlySet<string> | null = null;
      if (macClient?.profile) {
        if (!admissions.hasProfiles()) {
          if (macClient.profile === profileId) return "unreachable";
        } else {
          const macRes = admissions.check(macClient.profile, mac, null);
          if (macRes.status === "admitted") return "unreachable";
          if (macRes.status === "unknown") {
            const macRule = admissions.getRuleInfo(macClient.profile);
            if (macRule) {
              macClientRule = macRule;
              if (macRule.unknownNetworkIds.size > 0) {
                macClientUnknownNets = macRule.unknownNetworkIds;
              }
            }
          }
        }
      }

      if (!admissions.hasProfiles()) {
        const v4Covered = isCoveredBySameProfileIdInSubtrees(
          forest.v4Nodes,
          forest.v4Roots,
          [ALL_V4_INTERVAL],
          profileId,
          compiled,
          V4_OPS,
          -1,
        );
        const v6Covered =
          v4Covered &&
          isCoveredBySameProfileIdInSubtrees(
            forest.v6Nodes,
            forest.v6Roots,
            NATIVE_V6_INTERVALS,
            profileId,
            compiled,
            V6_OPS,
            -1,
          );
        return v4Covered && v6Covered ? "unreachable" : "unknown";
      }

      const space = getSpaceAvail(mac);
      if (assumeWithoutProfiles) {
        return space.v4.length > 0 || space.v6.length > 0 ? "possible" : "unreachable";
      }

      const defRule = admissions.getRuleInfo(profileId);
      if (defRule === null || defRule.kind === "none") return "unreachable";

      const availV4 =
        macClientRule && macClientRule.kind === "rules" ? V4_OPS.splitRule(space.v4, macClientRule).remaining : space.v4;
      const availV6 =
        macClientRule && macClientRule.kind === "rules" ? V6_OPS.splitRule(space.v6, macClientRule).remaining : space.v6;
      let remUnknownNets: ReadonlySet<string> = defRule.unknownNetworkIds;
      if (macClientUnknownNets && remUnknownNets.size > 0) {
        const filtered = new Set<string>();
        for (const n of remUnknownNets) {
          if (!macClientUnknownNets.has(n)) filtered.add(n);
        }
        remUnknownNets = filtered;
      }

      const checkFamily = <T,>(
        nodes: readonly ForestNodeLike<T>[],
        roots: readonly number[],
        avail: readonly T[],
        ops: FamilyIntervalOps<T>,
      ): "unreachable" | "possible" | "unknown" => {
        if (avail.length === 0) return "unreachable";
        if (defRule.kind === "all") return "possible";
        if (mac !== null && ruleHasMac(defRule, mac)) return "possible";
        if (ops.splitRule(avail, defRule).intersected) return "possible";
        if (mac === null && allowUnconfiguredMac && admissions.hasUnconfiguredAdmittedMac(defRule)) {
          // Check whether any unconfigured MAC admitted by `defRule` escapes MAC-admitting range nodes.
          const unconfMacs = admissions.getUnconfiguredMacs(defRule);
          const macDescIntervals = new Map<CompiledProfileAdmission, T[]>();
          for (const node of nodes) {
            const c = compiled.clients[node.range.index];
            if (!c?.profile) continue;
            const r = admissions.getRuleInfo(c.profile);
            if (!r || r.kind !== "rules" || r.macPieces.length === 0) continue;
            const native = ops.nativeOf(node.interval);
            if (native.length === 0) continue;
            const list = macDescIntervals.get(r);
            if (list) {
              for (const iv of native) list.push(iv);
            } else {
              macDescIntervals.set(r, [...native]);
            }
          }
          const mergedMacDescs = [...macDescIntervals.entries()].map(([rule, raw]) => ({ rule, ivs: ops.merge(raw) }));
          for (const um of unconfMacs) {
            let rem = avail;
            for (const d of mergedMacDescs) {
              if (!ruleHasMac(d.rule, um)) continue;
              rem = ops.split(rem, d.ivs).remaining;
              if (rem.length === 0) break;
            }
            if (rem.length > 0) return "possible";
          }
        }
        if (
          remUnknownNets.size > 0 &&
          hasUncoveredUnknownNetworkInSubtrees(nodes, roots, avail, remUnknownNets, admissions, compiled, ops, -1)
        ) {
          return "unknown";
        }
        return "unreachable";
      };

      const v4Status = checkFamily(forest.v4Nodes, forest.v4Roots, availV4, V4_OPS);
      if (v4Status === "possible") return "possible";
      const v6Status = checkFamily(forest.v6Nodes, forest.v6Roots, availV6, V6_OPS);
      if (v6Status === "possible") return "possible";
      return v4Status === "unknown" || v6Status === "unknown" ? "unknown" : "unreachable";
    };

    const res = compute();
    missingAddrDefaultReachCache.set(key, res);
    return res;
  };

  const evaluateSlotDirect = (
    mac: string | null,
    ip: ParsedIp | null,
    allowUnconfiguredMac: boolean,
    rangeMatches?: readonly RangeMatch[],
  ): CachedDefaultVerdict => {
    const before = evaluateAt(compiled, admissions, mac, ip, currentDefault, { allowUnconfiguredMac, rangeMatches });
    const after = evaluateAt(compiled, admissions, mac, ip, nextDefault, { allowUnconfiguredMac, rangeMatches });
    if (before.source === "unknown" || after.source === "unknown") {
      if (currentDefault !== undefined) {
        if (ip !== null) {
          const bf = evaluateAt(compiled, admissions, mac, ip, currentDefault, {
            skipUnknownExceptIndex: -1,
            allowUnconfiguredMac,
            rangeMatches,
          });
          const af = evaluateAt(compiled, admissions, mac, ip, nextDefault, {
            skipUnknownExceptIndex: -1,
            allowUnconfiguredMac,
            rangeMatches,
          });
          if (bf.source !== "unknown" && af.source !== "unknown" && !outcomeChanged(bf, af)) {
            return { kind: "retained", before, after };
          }
        } else {
          const canBefore = canDefaultApplyAtMissingAddress(mac, allowUnconfiguredMac, currentDefault);
          const canAfter = canDefaultApplyAtMissingAddress(mac, allowUnconfiguredMac, nextDefault);
          if (canBefore === "unreachable" && canAfter === "unreachable") {
            return { kind: "retained", before, after };
          }
        }
      }
      return { kind: "unknown", before, after };
    }
    return { kind: outcomeChanged(before, after) ? "changed" : "retained", before, after };
  };

  const evaluateAddresslessRangeOnlyVerdict = (
    uncovered: { v4: readonly V4Interval[]; v6: readonly V6Interval[] },
  ): CachedDefaultVerdict => {
    const before = evaluateAddresslessRangeOnly(compiled, admissions, uncovered, currentDefault);
    const after = evaluateAddresslessRangeOnly(compiled, admissions, uncovered, nextDefault);
    if (before.source === "unknown" || after.source === "unknown") {
      if (currentDefault !== undefined) {
        const bf = evaluateAddresslessRangeOnly(compiled, admissions, uncovered, currentDefault, { skipUnknownExceptIndex: -1 });
        const af = evaluateAddresslessRangeOnly(compiled, admissions, uncovered, nextDefault, { skipUnknownExceptIndex: -1 });
        if (bf.source !== "unknown" && af.source !== "unknown" && !outcomeChanged(bf, af)) {
          return { kind: "retained", before, after };
        }
      }
      return { kind: "unknown", before, after };
    }
    return { kind: outcomeChanged(before, after) ? "changed" : "retained", before, after };
  };

  const changed: DefaultDeviceChange[] = [];
  const unknown: DefaultDeviceChange[] = [];
  for (const device of devices) {
    const knownMacs = deviceKnownMacs(device);
    const canonicalIps = batchCache.resolveCanonicalIps(device);
    const baseAllowUnconf = mayCarryUnconfiguredMac(device);

    let rangeOnlyIpIndices: number[] | null = null;
    let rangeOnlyUncovered: { v4: readonly V4Interval[]; v6: readonly V6Interval[] } | null = null;
    if (knownMacs.length > 0) {
      const retainedKey = retainedLoggedClient(device.key);
      const namedIdx = retainedKey !== null ? compiled.indexByName.get(retainedKey) : undefined;
      if (namedIdx !== undefined && compiled.ownedRangesByClient.has(namedIdx)) {
        if (canonicalIps.length > 0) {
          for (let j = 0; j < canonicalIps.length; j++) {
            if (canonicalIps[j]?.topRangeClientIdx === namedIdx) {
              if (!rangeOnlyIpIndices) rangeOnlyIpIndices = [];
              rangeOnlyIpIndices.push(j);
            }
          }
        } else {
          const uncov = uncoveredOwnedRangesForClient(compiled, namedIdx);
          if (uncov.v4.length > 0 || uncov.v6.length > 0) rangeOnlyUncovered = uncov;
        }
      }
    }

    // Addressless device path: evaluate each known MAC (or null) plus optional uncovered range-only path.
    if (canonicalIps.length === 0) {
      const macs: (string | null)[] = knownMacs.length > 0 ? knownMacs : [null];
      const multiMacAxis = knownMacs.length > 1 || rangeOnlyUncovered !== null;
      const addrChanges: EntryAddressChange[] = [];
      const addrUnknown: EntryAddressChange[] = [];
      const addrRetained: EntryAddressChange[] = [];
      for (const mac of macs) {
        const verdict = evaluateSlotDirect(mac, null, mac === null ? baseAllowUnconf : false);
        const entry: EntryAddressChange = {
          address: multiMacAxis ? mac : null,
          mac,
          ipLabel: null,
          before: verdict.before,
          after: verdict.after,
        };
        if (verdict.kind === "unknown") addrUnknown.push(entry);
        else if (verdict.kind === "changed") addrChanges.push(entry);
        else addrRetained.push(entry);
      }
      if (rangeOnlyUncovered) {
        const verdict = evaluateAddresslessRangeOnlyVerdict(rangeOnlyUncovered);
        const entry: EntryAddressChange = {
          address: "without MAC",
          mac: null,
          ipLabel: null,
          rangeOnly: true,
          before: verdict.before,
          after: verdict.after,
        };
        if (verdict.kind === "unknown") addrUnknown.push(entry);
        else if (verdict.kind === "changed") addrChanges.push(entry);
        else addrRetained.push(entry);
      }
      if (addrChanges.length > 0) {
        changed.push({ device, addresses: addrChanges, retained: addrRetained, unknownAddresses: addrUnknown });
      } else if (addrUnknown.length > 0) {
        unknown.push({ device, addresses: addrUnknown, retained: addrRetained, unknownAddresses: addrUnknown });
      }
      continue;
    }

    // Observed-IP fast path: deduplicate uniform leaf IPs and equivalent MAC classes before evaluating,
    // and skip completely retained devices without materializing slot arrays or label strings.
    const baseMacCount = knownMacs.length > 0 ? knownMacs.length : 1;
    const ipCount = canonicalIps.length;

    const deviceMacRuleSet = new Set<CompiledProfileAdmission>();
    const deviceMacRules: CompiledProfileAdmission[] = [];
    if (admissions.hasProfiles()) {
      for (const m of knownMacs) {
        const idx = compiled.macOwner.get(m);
        const c = idx !== undefined ? compiled.clients[idx] : undefined;
        if (!c?.profile) continue;
        const r = admissions.getRuleInfo(c.profile);
        if (r && r.kind === "rules" && !deviceMacRuleSet.has(r)) {
          deviceMacRuleSet.add(r);
          deviceMacRules.push(r);
        }
      }
    }

    interface DefIpClass {
      rep: CachedParsedIp;
      leafInfo: LeafPathInfo | null;
      uniformLeaf: boolean;
    }
    const ipClasses: DefIpClass[] = [];
    const ipClassByKey = new Map<string, number>();
    const ipClassOf = new Int32Array(ipCount);
    const chainMacRuleSet = new Set<CompiledProfileAdmission>();
    const chainMacRules: CompiledProfileAdmission[] = [];
    const visitedLeaves = new Set<LeafPathInfo>();
    const v4UnownedUniform = batchCache.isUnownedFamilyUniform(4, deviceMacRules);
    const v6UnownedUniform = batchCache.isUnownedFamilyUniform(6, deviceMacRules);

    for (let j = 0; j < ipCount; j++) {
      const cIp = canonicalIps[j];
      if (!cIp) continue;
      if (cIp.leafId >= 0) {
        const info = batchCache.getLeafPathInfo(cIp.ip.family, cIp.leafId);
        if (!visitedLeaves.has(info)) {
          visitedLeaves.add(info);
          for (const r of info.macRulesOnChain) {
            if (!chainMacRuleSet.has(r)) {
              chainMacRuleSet.add(r);
              chainMacRules.push(r);
            }
          }
        }
        let uniformForDevice = info.uniformIp;
        if (uniformForDevice && deviceMacRules.length > 0) {
          for (const r of deviceMacRules) {
            if (batchCache.macRuleSplitsLeaf(cIp.ip.family, info, r)) {
              uniformForDevice = false;
              break;
            }
          }
        }
        const clsKey = uniformForDevice ? `${cIp.ip.family}:${cIp.leafId}` : `u:${j}`;
        let clsId = ipClassByKey.get(clsKey);
        if (clsId === undefined) {
          clsId = ipClasses.length;
          ipClassByKey.set(clsKey, clsId);
          ipClasses.push({ rep: cIp, leafInfo: info, uniformLeaf: uniformForDevice });
        }
        ipClassOf[j] = clsId;
      } else {
        const uniformUnowned = cIp.ip.family === 4 ? v4UnownedUniform : v6UnownedUniform;
        const clsKey = uniformUnowned ? `o:${cIp.ip.family}` : `u:${j}`;
        let clsId = ipClassByKey.get(clsKey);
        if (clsId === undefined) {
          clsId = ipClasses.length;
          ipClassByKey.set(clsKey, clsId);
          ipClasses.push({ rep: cIp, leafInfo: null, uniformLeaf: false });
        }
        ipClassOf[j] = clsId;
      }
    }

    interface DefMacClass {
      repMac: string | null;
      macIdx: number;
      allowUnconf: boolean;
      directRetainedVerdict: CachedDefaultVerdict | null;
      canReuseLeafNoMac: boolean;
    }
    const macClasses: DefMacClass[] = [];
    const macClassByKey = new Map<string, number>();
    const macClassOf = new Int32Array(baseMacCount);

    if (knownMacs.length === 0) {
      macClasses.push({
        repMac: null,
        macIdx: -1,
        allowUnconf: baseAllowUnconf,
        directRetainedVerdict: null,
        canReuseLeafNoMac: true,
      });
      macClassOf[0] = 0;
    } else {
      for (let i = 0; i < knownMacs.length; i++) {
        const m = knownMacs[i];
        if (m === undefined) continue;
        const macIdx = compiled.macOwner.get(m);
        const macClient = macIdx !== undefined ? compiled.clients[macIdx] : undefined;
        const macRule = macClient?.profile && admissions.hasProfiles() ? admissions.getRuleInfo(macClient.profile) : null;
        const ownAdmit = Boolean(
          macClient?.profile && macIdx !== undefined && macRule && (macRule.kind === "all" || ruleHasMac(macRule, m)),
        );
        if (ownAdmit && macClient?.profile && macIdx !== undefined) {
          const clsKey = `a:${macIdx}`;
          let clsId = macClassByKey.get(clsKey);
          if (clsId === undefined) {
            clsId = macClasses.length;
            macClassByKey.set(clsKey, clsId);
            const macNaming = { index: macIdx, entry: macClient, matchedBy: "mac" as const };
            const outcome: SelectionOutcome = {
              naming: macNaming,
              profileId: macClient.profile,
              source: "client",
              profileClient: macNaming,
            };
            macClasses.push({
              repMac: m,
              macIdx,
              allowUnconf: false,
              directRetainedVerdict: { kind: "retained", before: outcome, after: outcome },
              canReuseLeafNoMac: false,
            });
          }
          macClassOf[i] = clsId;
          continue;
        }
        const curDefHit = Boolean(curDefRule && curDefRule.macPieces.length > 0 && ruleHasMac(curDefRule, m));
        const nextDefHit = Boolean(nextDefRule && nextDefRule.macPieces.length > 0 && ruleHasMac(nextDefRule, m));
        let chainMask = "";
        let anyChainHit = false;
        for (const chainRule of chainMacRules) {
          if (ruleHasMac(chainRule, m)) {
            chainMask += "1";
            anyChainHit = true;
          } else {
            chainMask += "0";
          }
        }
        const clsKey = `m:${macIdx ?? -1}:${curDefHit ? 1 : 0}${nextDefHit ? 1 : 0}:${chainMask}`;
        let clsId = macClassByKey.get(clsKey);
        if (clsId === undefined) {
          clsId = macClasses.length;
          macClassByKey.set(clsKey, clsId);
          macClasses.push({
            repMac: m,
            macIdx: macIdx ?? -1,
            allowUnconf: false,
            directRetainedVerdict: null,
            canReuseLeafNoMac: !macClient?.profile && !curDefHit && !nextDefHit && !anyChainHit,
          });
        }
        macClassOf[i] = clsId;
      }
    }

    const numMacClasses = macClasses.length;
    const numIpClasses = ipClasses.length;
    const gridVerdicts: CachedDefaultVerdict[] = [];
    let anyChanged = false;
    let anyUnknown = false;

    const evalLeafDefaultNoMac = (ipCls: DefIpClass, allowUnconf: boolean): CachedDefaultVerdict => {
      const info = ipCls.leafInfo;
      if (ipCls.uniformLeaf && info) {
        const cached = allowUnconf ? info.defaultNoMacWithUnconf : info.defaultNoMacNoUnconf;
        if (cached) return cached;
        const v = evaluateSlotDirect(null, ipCls.rep.ip, allowUnconf, info.rangeMatches);
        if (allowUnconf) info.defaultNoMacWithUnconf = v;
        else info.defaultNoMacNoUnconf = v;
        return v;
      }
      return evaluateSlotDirect(
        null,
        ipCls.rep.ip,
        allowUnconf,
        info ? info.rangeMatches : EMPTY_RANGE_MATCHES,
      );
    };

    for (let mc = 0; mc < numMacClasses; mc++) {
      const mCls = macClasses[mc];
      if (!mCls) continue;
      const macClient = mCls.macIdx >= 0 ? compiled.clients[mCls.macIdx] : undefined;
      const macNaming = macClient ? { index: mCls.macIdx, entry: macClient, matchedBy: "mac" as const } : null;
      for (let ic = 0; ic < numIpClasses; ic++) {
        const ipCls = ipClasses[ic];
        if (!ipCls) continue;
        let verdict: CachedDefaultVerdict;
        if (mCls.directRetainedVerdict) {
          verdict = mCls.directRetainedVerdict;
        } else if (mCls.canReuseLeafNoMac && ipCls.uniformLeaf && ipCls.leafInfo) {
          const base = evalLeafDefaultNoMac(ipCls, mCls.allowUnconf);
          verdict = macNaming
            ? {
                kind: base.kind,
                before: { ...base.before, naming: macNaming },
                after: { ...base.after, naming: macNaming },
              }
            : base;
        } else {
          verdict = evaluateSlotDirect(
            mCls.repMac,
            ipCls.rep.ip,
            mCls.allowUnconf,
            ipCls.leafInfo ? ipCls.leafInfo.rangeMatches : EMPTY_RANGE_MATCHES,
          );
        }
        gridVerdicts.push(verdict);
        if (verdict.kind === "changed") anyChanged = true;
        else if (verdict.kind === "unknown") anyUnknown = true;
      }
    }

    let rangeOnlyVerdicts: (CachedDefaultVerdict | undefined)[] | null = null;
    if (rangeOnlyIpIndices && rangeOnlyIpIndices.length > 0) {
      rangeOnlyVerdicts = Array.from<CachedDefaultVerdict | undefined>({ length: numIpClasses });
      for (const j of rangeOnlyIpIndices) {
        const ic = ipClassOf[j] ?? 0;
        const ipCls = ipClasses[ic];
        if (!ipCls || rangeOnlyVerdicts[ic] !== undefined) continue;
        const v = evalLeafDefaultNoMac(ipCls, true);
        rangeOnlyVerdicts[ic] = v;
        if (v.kind === "changed") anyChanged = true;
        else if (v.kind === "unknown") anyUnknown = true;
      }
    }

    if (!anyChanged && !anyUnknown) continue;

    const multiMacAxis = knownMacs.length > 1 || (rangeOnlyIpIndices !== null && rangeOnlyIpIndices.length > 0);
    const multiIp = ipCount > 1;
    const addrChanges: EntryAddressChange[] = [];
    const addrUnknown: EntryAddressChange[] = [];
    const addrRetained: EntryAddressChange[] = [];

    for (let i = 0; i < baseMacCount; i++) {
      const mac = knownMacs[i] ?? null;
      const mc = macClassOf[i] ?? 0;
      for (let j = 0; j < ipCount; j++) {
        const cIp = canonicalIps[j];
        const verdict = gridVerdicts[mc * numIpClasses + (ipClassOf[j] ?? 0)];
        if (!cIp || !verdict) continue;
        const ipLabel = ipLabelOf(cIp);
        const address = multiMacAxis ? (multiIp ? `${mac} at ${ipLabel}` : mac) : ipLabel;
        const entry: EntryAddressChange = { address, mac, ipLabel, before: verdict.before, after: verdict.after };
        if (verdict.kind === "unknown") addrUnknown.push(entry);
        else if (verdict.kind === "changed") addrChanges.push(entry);
        else addrRetained.push(entry);
      }
    }
    if (rangeOnlyIpIndices && rangeOnlyVerdicts) {
      for (const j of rangeOnlyIpIndices) {
        const cIp = canonicalIps[j];
        const verdict = rangeOnlyVerdicts[ipClassOf[j] ?? 0];
        if (!cIp || !verdict) continue;
        const ipLabel = ipLabelOf(cIp);
        const address = multiIp ? `without MAC at ${ipLabel}` : "without MAC";
        const entry: EntryAddressChange = {
          address,
          mac: null,
          ipLabel,
          rangeOnly: true,
          before: verdict.before,
          after: verdict.after,
        };
        if (verdict.kind === "unknown") addrUnknown.push(entry);
        else if (verdict.kind === "changed") addrChanges.push(entry);
        else addrRetained.push(entry);
      }
    }

    if (addrChanges.length > 0) {
      changed.push({ device, addresses: addrChanges, retained: addrRetained, unknownAddresses: addrUnknown });
    } else if (addrUnknown.length > 0) {
      unknown.push({ device, addresses: addrUnknown, retained: addrRetained, unknownAddresses: addrUnknown });
    }
  }
  return { changed, unknown };
}
