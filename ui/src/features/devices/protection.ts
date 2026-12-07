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
  /** Raw client name reported by core `configured.client` even when that entry is absent from the loaded `/clients` list. */
  configuredClientName?: string | null;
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

interface IdentitySlotOutcome {
  entry: ClientDef | null;
  label: string;
  byMac: boolean;
  splitByAddress: boolean;
}

function rangeOwnerAtIp(compiled: CompiledClients, ip: ParsedIp): ClientDef | null {
  const first = rangeMatchesForIp(compiled, ip)[0];
  return first ? (compiled.clients[first.index] ?? null) : null;
}

function appendUnownedMacIdentitySlots(
  mac: string,
  ownMacCount: number,
  ips: readonly { ip: ParsedIp; label: string }[],
  compiled: CompiledClients,
  slots: IdentitySlotOutcome[],
): void {
  if (ips.length === 0) {
    slots.push({ entry: null, label: mac, byMac: false, splitByAddress: false });
    return;
  }
  const ipOwners = ips.map((x) => ({ ipLabel: x.label, entry: rangeOwnerAtIp(compiled, x.ip) }));
  const firstOwner = ipOwners[0]?.entry ?? null;
  const unanimous = ipOwners.every((x) => (x.entry?.name ?? null) === (firstOwner?.name ?? null));
  if (unanimous) {
    slots.push({ entry: firstOwner, label: mac, byMac: false, splitByAddress: false });
    return;
  }
  for (const x of ipOwners) {
    slots.push({
      entry: x.entry,
      label: ownMacCount > 1 ? `${mac} at ${x.ipLabel}` : x.ipLabel,
      byMac: false,
      splitByAddress: true,
    });
  }
}

function appendIdentityMacSlots(
  ownMacs: readonly string[],
  ips: readonly { ip: ParsedIp; label: string }[],
  compiled: CompiledClients,
  slots: IdentitySlotOutcome[],
): void {
  if (ownMacs.length === 0) {
    for (const x of ips) {
      slots.push({ entry: rangeOwnerAtIp(compiled, x.ip), label: x.label, byMac: false, splitByAddress: true });
    }
    return;
  }
  for (const m of ownMacs) {
    const idx = compiled.macOwner.get(m);
    if (idx !== undefined) {
      slots.push({ entry: compiled.clients[idx] ?? null, label: m, byMac: true, splitByAddress: false });
    } else {
      appendUnownedMacIdentitySlots(m, ownMacs.length, ips, compiled, slots);
    }
  }
}

function appendIdentityRangeOnlySlots(
  deviceKey: string,
  ownMacCount: number,
  ips: readonly { ip: ParsedIp; label: string }[],
  compiled: CompiledClients,
  slots: IdentitySlotOutcome[],
): void {
  if (ownMacCount === 0) return;
  const retainedKey = retainedLoggedClient(deviceKey);
  const namedIdx = retainedKey !== null ? compiled.indexByName.get(retainedKey) : undefined;
  const namedClient = namedIdx !== undefined ? (compiled.clients[namedIdx] ?? null) : null;
  if (namedIdx === undefined || !namedClient || !compiled.ownedRangesByClient.has(namedIdx)) return;

  if (ips.length === 0) {
    const uncov = uncoveredOwnedRangesForClient(compiled, namedIdx);
    if (uncov.v4.length > 0 || uncov.v6.length > 0) {
      slots.push({ entry: namedClient, label: "without MAC", byMac: false, splitByAddress: false });
    }
    return;
  }
  const rangeOnlyIps = ips.filter((x) => rangeMatchesForIp(compiled, x.ip)[0]?.index === namedIdx);
  if (rangeOnlyIps.length === 0) return;
  if (rangeOnlyIps.length === ips.length) {
    slots.push({ entry: namedClient, label: "without MAC", byMac: false, splitByAddress: false });
    return;
  }
  for (const x of rangeOnlyIps) {
    slots.push({
      entry: namedClient,
      label: ips.length > 1 ? `without MAC at ${x.label}` : "without MAC",
      byMac: false,
      splitByAddress: true,
    });
  }
}

function groupIdentitySlots(slots: readonly IdentitySlotOutcome[]): Map<string, { entry: ClientDef | null; labels: string[] }> {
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
  return byKey;
}

function compareIdentityEntries(a: { entry: ClientDef | null }, b: { entry: ClientDef | null }): number {
  if (a.entry === null) return b.entry === null ? 0 : 1;
  return b.entry === null ? -1 : 0;
}

function resolveIdentityByAxis(
  ownMacCount: number,
  slots: readonly IdentitySlotOutcome[],
): "mac" | "address" | "mac_and_address" {
  const anyMacOwned = slots.some((s) => s.byMac);
  const anyAddressSplit = slots.some((s) => s.splitByAddress);
  if (ownMacCount === 0 || (!anyMacOwned && ownMacCount === 1)) return "address";
  return anyAddressSplit ? "mac_and_address" : "mac";
}

function fallbackConfiguredIdentity(
  configuredClient: { entry: ClientDef; matchedBy: "mac" | "source_range" } | null | undefined,
): DeviceIdentityNaming {
  if (configuredClient?.matchedBy === "mac") {
    return { kind: "single", entry: configuredClient.entry, matchedBy: "mac" };
  }
  return { kind: "none" };
}

/**
 * Resolves the client entry (or entries) that name a seen device in Identity under the edge's
 * naming rules (first client listing the device's own MAC, else most specific source range on each
 * observed address, including feasible range-only paths on MAC+range clients), distinct from
 * whichever broader range entry supplies its profile.
 */
export function resolveDeviceIdentityNaming(
  device: Pick<SeenDevice, "key" | "mac" | "macs" | "addresses">,
  compiled: CompiledClients,
  configuredClient?: { entry: ClientDef; matchedBy: "mac" | "source_range" } | null,
): DeviceIdentityNaming {
  const ownMacs = deviceKnownMacs(device, compiled);
  const ips = canonicalDeviceIps(device);
  const slots: IdentitySlotOutcome[] = [];
  appendIdentityMacSlots(ownMacs, ips, compiled, slots);
  appendIdentityRangeOnlySlots(device.key, ownMacs.length, ips, compiled, slots);

  if (slots.length === 0) return fallbackConfiguredIdentity(configuredClient);

  const byKey = groupIdentitySlots(slots);
  if (byKey.size === 1) {
    const only = [...byKey.values()][0];
    if (!only?.entry) return fallbackConfiguredIdentity(configuredClient);
    const anyByMac = slots.some((s) => s.byMac);
    return { kind: "single", entry: only.entry, matchedBy: anyByMac ? "mac" : "source_range" };
  }

  const entries = [...byKey.values()].sort(compareIdentityEntries);
  return { kind: "ambiguous", by: resolveIdentityByAxis(ownMacs.length, slots), entries };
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

function collectLeafRangeMatches<T>(leafId: number, nodes: readonly ForestNodeLike<T>[]): RangeMatch[] {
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
  return rangeMatches;
}

function ruleSplitsLeaf<T>(leafNative: readonly T[], rule: CompiledProfileAdmission, ops: FamilyIntervalOps<T>): boolean {
  if (rule.kind !== "rules") return false;
  const sp = ops.splitRule(leafNative, rule);
  return sp.intersected && sp.remaining.length > 0;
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
  private readonly configuredAdmissionsFactory?: () => CompiledAdmissions;
  private configuredAdmissions: CompiledAdmissions | null = null;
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
    configuredAdmissionsFactory?: () => CompiledAdmissions,
  ) {
    this.compiled = compiled;
    this.admissions = admissions;
    this.configuredAdmissionsFactory = configuredAdmissionsFactory;
    const rules: (CompiledProfileAdmission | null)[] = [];
    if (admissions.hasProfiles()) {
      for (const pid of defaultProfiles) {
        if (pid) rules.push(admissions.getRuleInfo(pid));
      }
    }
    this.defaultRules = rules;
  }

  getConfiguredAdmissions(): CompiledAdmissions {
    if (!this.configuredAdmissions) {
      this.configuredAdmissions = this.configuredAdmissionsFactory ? this.configuredAdmissionsFactory() : this.admissions;
    }
    return this.configuredAdmissions;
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

  private resolveKeyIpFallback(deviceKey: string): CachedParsedIp[] {
    const keyIp = this.resolveExactIp(deviceKey);
    return keyIp ? [keyIp] : [];
  }

  resolveCanonicalIps(device: Pick<SeenDevice, "key" | "addresses">): CachedParsedIp[] {
    const addrs = device.addresses;
    if (addrs.length === 0) return this.resolveKeyIpFallback(device.key);
    if (addrs.length === 1) {
      const only = addrs[0] !== undefined ? this.resolveRawIp(addrs[0]) : null;
      return only ? [only] : this.resolveKeyIpFallback(device.key);
    }
    const byKey = new Map<string, CachedParsedIp>();
    for (const raw of addrs) {
      const entry = this.resolveRawIp(raw);
      if (entry && !byKey.has(entry.key)) byKey.set(entry.key, entry);
    }
    if (byKey.size === 0) return this.resolveKeyIpFallback(device.key);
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

  private inspectLeafRangeStep<T>(
    index: number,
    leafNative: readonly T[],
    ops: FamilyIntervalOps<T>,
    seenMacRule: Set<CompiledProfileAdmission>,
    macRulesOnChain: CompiledProfileAdmission[],
  ): "stop" | "split" | "uniform" {
    const pid = this.compiled.clients[index]?.profile;
    const rule = pid ? this.admissions.getRuleInfo(pid) : null;
    if (!rule || rule.kind === "none") return "uniform";
    if (rule.kind === "all") return "stop";
    const sp = ops.splitRule(leafNative, rule);
    if (sp.intersected && sp.remaining.length === 0) return "stop";
    if (rule.macPieces.length > 0 && !seenMacRule.has(rule)) {
      seenMacRule.add(rule);
      macRulesOnChain.push(rule);
    }
    return sp.intersected ? "split" : "uniform";
  }

  private analyzeLeafChainUniformity<T>(
    leafNative: readonly T[],
    rangeMatches: readonly RangeMatch[],
    ops: FamilyIntervalOps<T>,
  ): { uniformIp: boolean; macRulesOnChain: CompiledProfileAdmission[] } {
    let uniformIp = leafNative.length > 0;
    const macRulesOnChain: CompiledProfileAdmission[] = [];
    if (leafNative.length === 0 || !this.admissions.hasProfiles()) {
      return { uniformIp, macRulesOnChain };
    }
    const seenMacRule = new Set<CompiledProfileAdmission>();
    let stoppedByFullIp = false;
    for (const { index } of rangeMatches) {
      const step = this.inspectLeafRangeStep(index, leafNative, ops, seenMacRule, macRulesOnChain);
      if (step === "stop") {
        stoppedByFullIp = true;
        break;
      }
      if (step === "split") uniformIp = false;
    }
    if (uniformIp && !stoppedByFullIp && this.defaultRules.some((r) => r && ruleSplitsLeaf(leafNative, r, ops))) {
      uniformIp = false;
    }
    return { uniformIp, macRulesOnChain };
  }

  private buildLeafPathInfo<T>(
    leafId: number,
    nodes: readonly ForestNodeLike<T>[],
    ops: FamilyIntervalOps<T>,
    family: 4 | 6,
  ): LeafPathInfo {
    const leaf = nodes[leafId];
    const leafNative = leaf ? ops.nativeOf(leaf.interval) : [];
    const rangeMatches = collectLeafRangeMatches(leafId, nodes);
    const { uniformIp, macRulesOnChain } = this.analyzeLeafChainUniformity(leafNative, rangeMatches, ops);
    const info: LeafPathInfo = { leafId, rangeMatches, uniformIp, macRulesOnChain };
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
    const splits =
      family === 4
        ? (info.leafNativeV4?.length ?? 0) > 0 && ruleSplitsLeaf(info.leafNativeV4 ?? [], rule, V4_OPS)
        : (info.leafNativeV6?.length ?? 0) > 0 && ruleSplitsLeaf(info.leafNativeV6 ?? [], rule, V6_OPS);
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

interface DeviceRangeOnlyTargets {
  rangeOnlyIpIndices: number[] | null;
  rangeOnlyUncovered: { v4: readonly V4Interval[]; v6: readonly V6Interval[] } | null;
}

function collectMatchingRangeOnlyIndices(canonicalIps: readonly CachedParsedIp[], namedIdx: number): number[] | null {
  let out: number[] | null = null;
  for (let j = 0; j < canonicalIps.length; j++) {
    if (canonicalIps[j]?.topRangeClientIdx !== namedIdx) continue;
    if (!out) out = [];
    out.push(j);
  }
  return out;
}

function collectDeviceRangeOnlyTargets(
  deviceKey: string,
  knownMacs: readonly string[],
  canonicalIps: readonly CachedParsedIp[],
  compiled: CompiledClients,
): DeviceRangeOnlyTargets {
  if (knownMacs.length === 0) return { rangeOnlyIpIndices: null, rangeOnlyUncovered: null };
  const retainedKey = retainedLoggedClient(deviceKey);
  const namedIdx = retainedKey !== null ? compiled.indexByName.get(retainedKey) : undefined;
  if (namedIdx === undefined || !compiled.ownedRangesByClient.has(namedIdx)) {
    return { rangeOnlyIpIndices: null, rangeOnlyUncovered: null };
  }
  if (canonicalIps.length > 0) {
    return { rangeOnlyIpIndices: collectMatchingRangeOnlyIndices(canonicalIps, namedIdx), rangeOnlyUncovered: null };
  }
  const uncov = uncoveredOwnedRangesForClient(compiled, namedIdx);
  const hasUncov = uncov.v4.length > 0 || uncov.v6.length > 0;
  return { rangeOnlyIpIndices: null, rangeOnlyUncovered: hasUncov ? uncov : null };
}

function collectDeviceMacRules(
  knownMacs: readonly string[],
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
): CompiledProfileAdmission[] {
  if (!admissions.hasProfiles()) return [];
  const seen = new Set<CompiledProfileAdmission>();
  const out: CompiledProfileAdmission[] = [];
  for (const m of knownMacs) {
    const idx = compiled.macOwner.get(m);
    const pid = idx !== undefined ? compiled.clients[idx]?.profile : undefined;
    const rule = pid ? admissions.getRuleInfo(pid) : null;
    if (rule && rule.kind === "rules" && !seen.has(rule)) {
      seen.add(rule);
      out.push(rule);
    }
  }
  return out;
}

interface DeviceIpClass {
  rep: CachedParsedIp;
  leafInfo: LeafPathInfo | null;
  uniformLeaf: boolean;
}

function collectNewChainMacRules(
  info: LeafPathInfo,
  visitedLeaves: Set<LeafPathInfo>,
  chainMacRuleSet: Set<CompiledProfileAdmission>,
  chainMacRules: CompiledProfileAdmission[],
): void {
  if (visitedLeaves.has(info)) return;
  visitedLeaves.add(info);
  for (const r of info.macRulesOnChain) {
    if (!chainMacRuleSet.has(r)) {
      chainMacRuleSet.add(r);
      chainMacRules.push(r);
    }
  }
}

function getOrRegisterIpClass(
  clsKey: string,
  rep: CachedParsedIp,
  leafInfo: LeafPathInfo | null,
  uniformLeaf: boolean,
  ipClassByKey: Map<string, number>,
  ipClasses: DeviceIpClass[],
): number {
  let clsId = ipClassByKey.get(clsKey);
  if (clsId === undefined) {
    clsId = ipClasses.length;
    ipClassByKey.set(clsKey, clsId);
    ipClasses.push({ rep, leafInfo, uniformLeaf });
  }
  return clsId;
}

function resolveObservedIpClassKey(
  cIp: CachedParsedIp,
  index: number,
  deviceMacRules: readonly CompiledProfileAdmission[],
  cache: SelectionBatchCache,
  visitedLeaves: Set<LeafPathInfo>,
  chainMacRuleSet: Set<CompiledProfileAdmission>,
  chainMacRules: CompiledProfileAdmission[],
): { clsKey: string; leafInfo: LeafPathInfo | null; uniformLeaf: boolean } {
  const info = cache.getLeafPathInfo(cIp.ip.family, cIp.leafId);
  collectNewChainMacRules(info, visitedLeaves, chainMacRuleSet, chainMacRules);
  const uniformForDevice =
    info.uniformIp && !deviceMacRules.some((r) => cache.macRuleSplitsLeaf(cIp.ip.family, info, r));
  return { clsKey: uniformForDevice ? `${cIp.ip.family}:${cIp.leafId}` : `u:${index}`, leafInfo: info, uniformLeaf: uniformForDevice };
}

function partitionDeviceIpClasses(
  canonicalIps: readonly CachedParsedIp[],
  deviceMacRules: readonly CompiledProfileAdmission[],
  cache: SelectionBatchCache,
): {
  ipClasses: DeviceIpClass[];
  ipClassOf: Int32Array;
  chainMacRules: CompiledProfileAdmission[];
} {
  const ipClasses: DeviceIpClass[] = [];
  const ipClassByKey = new Map<string, number>();
  const ipClassOf = new Int32Array(canonicalIps.length);
  const chainMacRuleSet = new Set<CompiledProfileAdmission>();
  const chainMacRules: CompiledProfileAdmission[] = [];
  const visitedLeaves = new Set<LeafPathInfo>();
  const v4UnownedUniform = cache.isUnownedFamilyUniform(4, deviceMacRules);
  const v6UnownedUniform = cache.isUnownedFamilyUniform(6, deviceMacRules);

  for (let j = 0; j < canonicalIps.length; j++) {
    const cIp = canonicalIps[j];
    if (!cIp) continue;
    if (cIp.leafId >= 0) {
      const { clsKey, leafInfo, uniformLeaf } = resolveObservedIpClassKey(
        cIp,
        j,
        deviceMacRules,
        cache,
        visitedLeaves,
        chainMacRuleSet,
        chainMacRules,
      );
      ipClassOf[j] = getOrRegisterIpClass(clsKey, cIp, leafInfo, uniformLeaf, ipClassByKey, ipClasses);
    } else {
      const uniformUnowned = cIp.ip.family === 4 ? v4UnownedUniform : v6UnownedUniform;
      const clsKey = uniformUnowned ? `o:${cIp.ip.family}` : `u:${j}`;
      ipClassOf[j] = getOrRegisterIpClass(clsKey, cIp, null, false, ipClassByKey, ipClasses);
    }
  }
  return { ipClasses, ipClassOf, chainMacRules };
}

interface DeviceMacClass {
  repMac: string | null;
  macIdx: number;
  allowUnconf: boolean;
  directAdmitOutcome: SelectionOutcome | null;
  canReuseLeafNoMac: boolean;
}

function buildMacRuleSignature(
  mac: string,
  defRules: readonly (CompiledProfileAdmission | null)[],
  chainMacRules: readonly CompiledProfileAdmission[],
): { defMask: string; chainMask: string; anyHit: boolean } {
  let defMask = "";
  let anyHit = false;
  for (const dr of defRules) {
    if (dr && dr.macPieces.length > 0 && ruleHasMac(dr, mac)) {
      defMask += "1";
      anyHit = true;
    } else {
      defMask += "0";
    }
  }
  let chainMask = "";
  for (const cr of chainMacRules) {
    if (ruleHasMac(cr, mac)) {
      chainMask += "1";
      anyHit = true;
    } else {
      chainMask += "0";
    }
  }
  return { defMask, chainMask, anyHit };
}

function getOrRegisterMacClass(
  clsKey: string,
  create: () => DeviceMacClass,
  macClassByKey: Map<string, number>,
  macClasses: DeviceMacClass[],
): number {
  let clsId = macClassByKey.get(clsKey);
  if (clsId === undefined) {
    clsId = macClasses.length;
    macClassByKey.set(clsKey, clsId);
    macClasses.push(create());
  }
  return clsId;
}

function resolveMacClassEntry(
  mac: string,
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  defRules: readonly (CompiledProfileAdmission | null)[],
  chainMacRules: readonly CompiledProfileAdmission[],
): { clsKey: string; create: () => DeviceMacClass } {
  const macIdx = compiled.macOwner.get(mac);
  const macClient = macIdx !== undefined ? compiled.clients[macIdx] : undefined;
  const macRule = macClient?.profile && admissions.hasProfiles() ? admissions.getRuleInfo(macClient.profile) : null;
  if (macClient?.profile && macIdx !== undefined && macRule && (macRule.kind === "all" || ruleHasMac(macRule, mac))) {
    const macProfile = macClient.profile;
    return {
      clsKey: `a:${macIdx}`,
      create: () => {
        const macNaming = { index: macIdx, entry: macClient, matchedBy: "mac" as const };
        return {
          repMac: mac,
          macIdx,
          allowUnconf: false,
          directAdmitOutcome: { naming: macNaming, profileId: macProfile, source: "client", profileClient: macNaming },
          canReuseLeafNoMac: false,
        };
      },
    };
  }
  const sig = buildMacRuleSignature(mac, defRules, chainMacRules);
  return {
    clsKey: `m:${macIdx ?? -1}:${sig.defMask}:${sig.chainMask}`,
    create: () => ({
      repMac: mac,
      macIdx: macIdx ?? -1,
      allowUnconf: false,
      directAdmitOutcome: null,
      canReuseLeafNoMac: !macClient?.profile && !sig.anyHit,
    }),
  };
}

function partitionDeviceMacClasses(
  knownMacs: readonly string[],
  baseAllowUnconf: boolean,
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  defRules: readonly (CompiledProfileAdmission | null)[],
  chainMacRules: readonly CompiledProfileAdmission[],
): { macClasses: DeviceMacClass[]; macClassOf: Int32Array } {
  const baseMacCount = knownMacs.length > 0 ? knownMacs.length : 1;
  const macClasses: DeviceMacClass[] = [];
  const macClassByKey = new Map<string, number>();
  const macClassOf = new Int32Array(baseMacCount);

  if (knownMacs.length === 0) {
    macClasses.push({ repMac: null, macIdx: -1, allowUnconf: baseAllowUnconf, directAdmitOutcome: null, canReuseLeafNoMac: true });
    macClassOf[0] = 0;
    return { macClasses, macClassOf };
  }

  for (let i = 0; i < knownMacs.length; i++) {
    const m = knownMacs[i];
    if (m === undefined) continue;
    const { clsKey, create } = resolveMacClassEntry(m, compiled, admissions, defRules, chainMacRules);
    macClassOf[i] = getOrRegisterMacClass(clsKey, create, macClassByKey, macClasses);
  }
  return { macClasses, macClassOf };
}

/** Exact `(mac, ip)` inputs that core evaluated to produce a `Configured` answer. */
export interface ConfiguredSlotInputs {
  mac: string | null;
  ip: ParsedIp | null;
}

function configuredOutcomeForPrimary(
  device: Pick<SeenDevice, "key" | "mac" | "addresses">,
  cache: SelectionBatchCache,
  configured: Configured | undefined,
  evaluatedIp: ParsedIp | null,
): SelectionOutcome | null {
  if (!configured) return null;
  // Core evaluates `(primaryMac, lastIp)` with missing IP treated as denied; when `evaluatedIp === null`
  // and `reason === "none"`, refusal only reflects the missing IP, not a verified denial of future queries.
  if (evaluatedIp === null && configured.reason === "none") return null;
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
    const matchedBy = configured.reason === "client_mac" ? "mac" : "source_range";
    return {
      naming: namingMatch,
      profileId: configured.profile ?? null,
      source: "client",
      profileClient: entry ? { index: idx, entry, matchedBy } : null,
    };
  }
  if (configured.reason === "default") {
    return { naming: namingMatch, profileId: configured.profile ?? null, source: "default", profileClient: null };
  }
  return { naming: namingMatch, profileId: null, source: "none", profileClient: null };
}

function matchConfiguredSlotIndices(
  knownMacs: readonly string[],
  canonicalIps: readonly CachedParsedIp[],
  configuredInputs: ConfiguredSlotInputs | null | undefined,
): { primaryMacRow: number; primaryIpCol: number } {
  if (!configuredInputs) return { primaryMacRow: -1, primaryIpCol: -1 };
  const cfgMac = configuredInputs.mac ? normalizeMac(configuredInputs.mac) : null;
  let primaryMacRow: number;
  if (knownMacs.length > 0) {
    primaryMacRow = cfgMac !== null ? knownMacs.indexOf(cfgMac) : -1;
  } else {
    primaryMacRow = cfgMac === null ? 0 : -1;
  }
  let primaryIpCol: number;
  if (canonicalIps.length > 0) {
    if (configuredInputs.ip === null) {
      primaryIpCol = -1;
    } else {
      const cfgIpKey = `${configuredInputs.ip.family}:${configuredInputs.ip.value}`;
      primaryIpCol = canonicalIps.findIndex((x) => x.key === cfgIpKey);
    }
  } else {
    primaryIpCol = configuredInputs.ip === null ? 0 : -1;
  }
  return { primaryMacRow, primaryIpCol };
}

interface AddresslessVariationInput {
  knownMacs: readonly string[];
  baseAllowUnconf: boolean;
  rangeOnlyUncovered: { v4: readonly V4Interval[]; v6: readonly V6Interval[] } | null;
  configuredOutcome: SelectionOutcome | null;
  primaryMacRow: number;
  primaryIpCol: number;
  cache: SelectionBatchCache;
  defaultProfile: string | null | undefined;
}

function isAdmissionUnreadOutcome(outcome: SelectionOutcome | undefined): boolean {
  return (
    outcome?.source === "unknown" &&
    outcome.unknownCause !== "mac" &&
    outcome.unknownCause !== "address"
  );
}

function computeAddresslessVariation(input: AddresslessVariationInput): ProtectionVariation | undefined {
  const { knownMacs, baseAllowUnconf, rangeOnlyUncovered, configuredOutcome, primaryMacRow, primaryIpCol, cache, defaultProfile } = input;
  const { compiled, admissions } = cache;
  const baseMacCount = knownMacs.length > 0 ? knownMacs.length : 1;
  const rowOutcomes: { label: string | null; outcome: SelectionOutcome; key: string }[] = [];
  for (let i = 0; i < baseMacCount; i++) {
    const m = knownMacs[i] ?? null;
    let out = evaluateAt(compiled, admissions, m, null, defaultProfile, {
      allowUnconfiguredMac: m === null ? baseAllowUnconf : false,
    });
    if (i === primaryMacRow && primaryIpCol === 0 && configuredOutcome !== null && isAdmissionUnreadOutcome(out)) {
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

function evalLeafNoMacVariation(
  ipCls: DeviceIpClass,
  allowUnconf: boolean,
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  defaultProfile: string | null | undefined,
): SelectionOutcome {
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
}

function evalVariationGridCell(
  mCls: DeviceMacClass,
  ipCls: DeviceIpClass,
  macNaming: SelectionOutcome["naming"],
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  defaultProfile: string | null | undefined,
): SelectionOutcome {
  if (mCls.directAdmitOutcome) return mCls.directAdmitOutcome;
  if (mCls.canReuseLeafNoMac && ipCls.uniformLeaf && ipCls.leafInfo) {
    const base = evalLeafNoMacVariation(ipCls, mCls.allowUnconf, compiled, admissions, defaultProfile);
    return macNaming ? { ...base, naming: macNaming } : base;
  }
  return evaluateAt(compiled, admissions, mCls.repMac, ipCls.rep.ip, defaultProfile, {
    allowUnconfiguredMac: mCls.allowUnconf,
    rangeMatches: ipCls.leafInfo ? ipCls.leafInfo.rangeMatches : EMPTY_RANGE_MATCHES,
  });
}

interface VariationGridResult {
  gridOutcomes: SelectionOutcome[];
  gridKeys: string[];
  rangeOnlyClassOutcomes: (SelectionOutcome | undefined)[] | null;
  rangeOnlyClassKeys: (string | undefined)[] | null;
  firstDistinctKey: string | null;
  allSameKeys: boolean;
}

function evaluateRangeOnlyVariationClasses(
  ipClasses: readonly DeviceIpClass[],
  ipClassOf: Int32Array,
  rangeOnlyIpIndices: readonly number[] | null,
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  defaultProfile: string | null | undefined,
  trackKey: (k: string) => void,
): {
  rangeOnlyClassOutcomes: (SelectionOutcome | undefined)[] | null;
  rangeOnlyClassKeys: (string | undefined)[] | null;
} {
  if (!rangeOnlyIpIndices || rangeOnlyIpIndices.length === 0) {
    return { rangeOnlyClassOutcomes: null, rangeOnlyClassKeys: null };
  }
  const rangeOnlyClassOutcomes = Array.from<SelectionOutcome | undefined>({ length: ipClasses.length });
  const rangeOnlyClassKeys = Array.from<string | undefined>({ length: ipClasses.length });
  for (const j of rangeOnlyIpIndices) {
    const ic = ipClassOf[j] ?? 0;
    const ipCls = ipClasses[ic];
    if (!ipCls || rangeOnlyClassOutcomes[ic] !== undefined) continue;
    const out = evalLeafNoMacVariation(ipCls, true, compiled, admissions, defaultProfile);
    const k = variationOutcomeKey(out);
    rangeOnlyClassOutcomes[ic] = out;
    rangeOnlyClassKeys[ic] = k;
    trackKey(k);
  }
  return { rangeOnlyClassOutcomes, rangeOnlyClassKeys };
}

function evaluateVariationGrid(
  macClasses: readonly DeviceMacClass[],
  ipClasses: readonly DeviceIpClass[],
  ipClassOf: Int32Array,
  rangeOnlyIpIndices: readonly number[] | null,
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  defaultProfile: string | null | undefined,
): VariationGridResult {
  const gridOutcomes: SelectionOutcome[] = [];
  const gridKeys: string[] = [];
  let firstDistinctKey: string | null = null;
  let allSameKeys = true;
  const trackKey = (k: string) => {
    if (firstDistinctKey === null) firstDistinctKey = k;
    else if (k !== firstDistinctKey) allSameKeys = false;
  };

  for (const mCls of macClasses) {
    const macClient = mCls.macIdx >= 0 ? compiled.clients[mCls.macIdx] : undefined;
    const macNaming = macClient ? { index: mCls.macIdx, entry: macClient, matchedBy: "mac" as const } : null;
    for (const ipCls of ipClasses) {
      const out = evalVariationGridCell(mCls, ipCls, macNaming, compiled, admissions, defaultProfile);
      const k = variationOutcomeKey(out);
      gridOutcomes.push(out);
      gridKeys.push(k);
      trackKey(k);
    }
  }
  const { rangeOnlyClassOutcomes, rangeOnlyClassKeys } = evaluateRangeOnlyVariationClasses(
    ipClasses,
    ipClassOf,
    rangeOnlyIpIndices,
    compiled,
    admissions,
    defaultProfile,
    trackKey,
  );
  return { gridOutcomes, gridKeys, rangeOnlyClassOutcomes, rangeOnlyClassKeys, firstDistinctKey, allSameKeys };
}

function allSlotsEqualKey(
  baseMacCount: number,
  ipCount: number,
  keyAtBase: (i: number, j: number) => string,
  rangeOnlyIpIndices: readonly number[] | null,
  rangeOnlyClassKeys: readonly (string | undefined)[] | null,
  ipClassOf: Int32Array,
  targetKey: string,
): boolean {
  for (let i = 0; i < baseMacCount; i++) {
    for (let j = 0; j < ipCount; j++) {
      if (keyAtBase(i, j) !== targetKey) return false;
    }
  }
  if (rangeOnlyIpIndices && rangeOnlyClassKeys) {
    for (const j of rangeOnlyIpIndices) {
      if (rangeOnlyClassKeys[ipClassOf[j] ?? 0] !== targetKey) return false;
    }
  }
  return true;
}

function checkVariesByMac(
  baseMacCount: number,
  ipCount: number,
  keyAtBase: (i: number, j: number) => string,
  rangeOnlySet: ReadonlySet<number> | null,
  rangeOnlyClassKeys: readonly (string | undefined)[] | null,
  ipClassOf: Int32Array,
): boolean {
  const totalMacRows = baseMacCount + (rangeOnlySet && rangeOnlySet.size > 0 ? 1 : 0);
  if (totalMacRows <= 1) return false;
  for (let j = 0; j < ipCount; j++) {
    const base = keyAtBase(0, j);
    for (let i = 1; i < baseMacCount; i++) {
      if (keyAtBase(i, j) !== base) return true;
    }
    if (rangeOnlySet?.has(j) && rangeOnlyClassKeys && rangeOnlyClassKeys[ipClassOf[j] ?? 0] !== base) {
      return true;
    }
  }
  return false;
}

function checkSparseRangeOnlyVariesByIp(
  baseMacCount: number,
  ipCount: number,
  keyAtBase: (i: number, j: number) => string,
  rangeOnlySet: ReadonlySet<number> | null,
  rangeOnlyClassKeys: readonly (string | undefined)[] | null,
  ipClassOf: Int32Array,
): boolean {
  if (!rangeOnlySet || rangeOnlySet.size === 0 || rangeOnlySet.size >= ipCount || !rangeOnlyClassKeys) return false;
  for (const j of rangeOnlySet) {
    const rKey = rangeOnlyClassKeys[ipClassOf[j] ?? 0];
    let matchedBase = false;
    for (let i = 0; i < baseMacCount; i++) {
      if (keyAtBase(i, j) === rKey) {
        matchedBase = true;
        break;
      }
    }
    if (!matchedBase) return true;
  }
  return false;
}

function checkRangeOnlyRowsVaryByIp(
  rangeOnlyIpIndices: readonly number[] | null,
  rangeOnlyClassKeys: readonly (string | undefined)[] | null,
  ipClassOf: Int32Array,
): boolean {
  if (!rangeOnlyIpIndices || rangeOnlyIpIndices.length <= 1 || !rangeOnlyClassKeys) return false;
  const firstIdx = rangeOnlyIpIndices[0];
  const base = firstIdx !== undefined ? rangeOnlyClassKeys[ipClassOf[firstIdx] ?? 0] : undefined;
  for (let r = 1; r < rangeOnlyIpIndices.length; r++) {
    const idx = rangeOnlyIpIndices[r];
    if (idx !== undefined && rangeOnlyClassKeys[ipClassOf[idx] ?? 0] !== base) return true;
  }
  return false;
}

function checkVariesByIp(
  baseMacCount: number,
  ipCount: number,
  keyAtBase: (i: number, j: number) => string,
  rangeOnlyIpIndices: readonly number[] | null,
  rangeOnlySet: ReadonlySet<number> | null,
  rangeOnlyClassKeys: readonly (string | undefined)[] | null,
  ipClassOf: Int32Array,
): boolean {
  if (ipCount <= 1) return false;
  for (let i = 0; i < baseMacCount; i++) {
    const base = keyAtBase(i, 0);
    for (let j = 1; j < ipCount; j++) {
      if (keyAtBase(i, j) !== base) return true;
    }
  }
  if (checkRangeOnlyRowsVaryByIp(rangeOnlyIpIndices, rangeOnlyClassKeys, ipClassOf)) return true;
  return checkSparseRangeOnlyVariesByIp(baseMacCount, ipCount, keyAtBase, rangeOnlySet, rangeOnlyClassKeys, ipClassOf);
}

function formatMacAndIpSlotLabel(mac: string | null, ipLabel: string, multiIp: boolean): string {
  if (mac === null) return ipLabel;
  return multiIp ? `${mac} at ${ipLabel}` : mac;
}

interface MaterializeVariationInput {
  by: "mac" | "address" | "mac_and_address";
  knownMacs: readonly string[];
  baseMacCount: number;
  canonicalIps: readonly CachedParsedIp[];
  rangeOnlyIpIndices: readonly number[] | null;
  rangeOnlyClassOutcomes: readonly (SelectionOutcome | undefined)[] | null;
  ipClassOf: Int32Array;
  outcomeAtBase: (i: number, j: number) => SelectionOutcome | undefined;
}

function materializeMacVariation(input: MaterializeVariationInput): ProtectionVariation {
  const outcomes: ProtectionSlotOutcome[] = [];
  for (let i = 0; i < input.baseMacCount; i++) {
    const outcome = input.outcomeAtBase(i, 0);
    if (outcome) outcomes.push({ label: input.knownMacs[i] ?? null, outcome });
  }
  if (input.rangeOnlyIpIndices && input.rangeOnlyIpIndices.length > 0 && input.rangeOnlyClassOutcomes) {
    const firstIdx = input.rangeOnlyIpIndices[0];
    const outcome = firstIdx !== undefined ? input.rangeOnlyClassOutcomes[input.ipClassOf[firstIdx] ?? 0] : undefined;
    if (outcome) outcomes.push({ label: "without MAC", outcome });
  }
  return { by: "mac", outcomes };
}

function materializeAddressVariation(input: MaterializeVariationInput): ProtectionVariation {
  const outcomes: ProtectionSlotOutcome[] = [];
  for (let j = 0; j < input.canonicalIps.length; j++) {
    const cIp = input.canonicalIps[j];
    const outcome = input.outcomeAtBase(0, j);
    if (cIp && outcome) outcomes.push({ label: ipLabelOf(cIp), outcome });
  }
  return { by: "address", outcomes };
}

function appendRangeOnlyVariationOutcomes(
  input: MaterializeVariationInput,
  multiIp: boolean,
  outcomes: ProtectionSlotOutcome[],
): void {
  if (!input.rangeOnlyIpIndices || !input.rangeOnlyClassOutcomes) return;
  for (const j of input.rangeOnlyIpIndices) {
    const cIp = input.canonicalIps[j];
    const outcome = input.rangeOnlyClassOutcomes[input.ipClassOf[j] ?? 0];
    if (!cIp || !outcome) continue;
    const ipLabel = ipLabelOf(cIp);
    outcomes.push({ label: multiIp ? `without MAC at ${ipLabel}` : "without MAC", outcome });
  }
}

function materializeMacAndAddressVariation(input: MaterializeVariationInput): ProtectionVariation {
  const multiIp = input.canonicalIps.length > 1;
  const outcomes: ProtectionSlotOutcome[] = [];
  for (let i = 0; i < input.baseMacCount; i++) {
    const m = input.knownMacs[i] ?? null;
    for (let j = 0; j < input.canonicalIps.length; j++) {
      const cIp = input.canonicalIps[j];
      const outcome = input.outcomeAtBase(i, j);
      if (cIp && outcome) outcomes.push({ label: formatMacAndIpSlotLabel(m, ipLabelOf(cIp), multiIp), outcome });
    }
  }
  appendRangeOnlyVariationOutcomes(input, multiIp, outcomes);
  return { by: "mac_and_address", outcomes };
}

function materializeVariationOutcomes(input: MaterializeVariationInput): ProtectionVariation {
  if (input.by === "mac") return materializeMacVariation(input);
  if (input.by === "address") return materializeAddressVariation(input);
  return materializeMacAndAddressVariation(input);
}

function resolvePrimaryConfiguredOverride(
  configuredOutcome: SelectionOutcome | null,
  primaryMacRow: number,
  primaryIpCol: number,
  macClassOf: Int32Array,
  ipClassOf: Int32Array,
  numIpClasses: number,
  grid: VariationGridResult,
): { primaryOverridden: boolean; configuredKey: string; allSameKeys: boolean } {
  if (configuredOutcome === null || primaryMacRow < 0 || primaryIpCol < 0) {
    return { primaryOverridden: false, configuredKey: "", allSameKeys: grid.allSameKeys };
  }
  const primaryLocal = grid.gridOutcomes[(macClassOf[primaryMacRow] ?? 0) * numIpClasses + (ipClassOf[primaryIpCol] ?? 0)];
  if (!isAdmissionUnreadOutcome(primaryLocal)) {
    return { primaryOverridden: false, configuredKey: "", allSameKeys: grid.allSameKeys };
  }
  const configuredKey = variationOutcomeKey(configuredOutcome);
  return { primaryOverridden: true, configuredKey, allSameKeys: grid.allSameKeys && configuredKey === grid.firstDistinctKey };
}

function resolveVariationAxis(variesByMac: boolean, variesByIp: boolean): "mac" | "address" | "mac_and_address" {
  if (variesByMac && variesByIp) return "mac_and_address";
  return variesByMac ? "mac" : "address";
}

interface ObservedVariationGridInput {
  knownMacs: readonly string[];
  canonicalIps: readonly CachedParsedIp[];
  baseAllowUnconf: boolean;
  rangeOnlyIpIndices: readonly number[] | null;
  configuredOutcome: SelectionOutcome | null;
  primaryMacRow: number;
  primaryIpCol: number;
  cache: SelectionBatchCache;
  defaultProfile: string | null | undefined;
}

function computeObservedVariationGrid(input: ObservedVariationGridInput): ProtectionVariation | undefined {
  const { knownMacs, canonicalIps, baseAllowUnconf, rangeOnlyIpIndices, configuredOutcome, primaryMacRow, primaryIpCol, cache, defaultProfile } = input;
  const { compiled, admissions } = cache;
  const baseMacCount = knownMacs.length > 0 ? knownMacs.length : 1;
  const ipCount = canonicalIps.length;
  const defRule = defaultProfile && admissions.hasProfiles() ? admissions.getRuleInfo(defaultProfile) : null;
  const deviceMacRules = collectDeviceMacRules(knownMacs, compiled, admissions);
  const { ipClasses, ipClassOf, chainMacRules } = partitionDeviceIpClasses(canonicalIps, deviceMacRules, cache);
  const { macClasses, macClassOf } = partitionDeviceMacClasses(
    knownMacs,
    baseAllowUnconf,
    compiled,
    admissions,
    [defRule],
    chainMacRules,
  );
  const grid = evaluateVariationGrid(macClasses, ipClasses, ipClassOf, rangeOnlyIpIndices, compiled, admissions, defaultProfile);
  const numIpClasses = ipClasses.length;
  const { primaryOverridden, configuredKey, allSameKeys } = resolvePrimaryConfiguredOverride(
    configuredOutcome,
    primaryMacRow,
    primaryIpCol,
    macClassOf,
    ipClassOf,
    numIpClasses,
    grid,
  );
  if (allSameKeys) return undefined;

  const isPrimaryCell = (i: number, j: number) => primaryOverridden && i === primaryMacRow && j === primaryIpCol;
  const keyAtBase = (i: number, j: number): string =>
    isPrimaryCell(i, j) ? configuredKey : (grid.gridKeys[(macClassOf[i] ?? 0) * numIpClasses + (ipClassOf[j] ?? 0)] ?? "");
  if (
    primaryOverridden &&
    allSlotsEqualKey(baseMacCount, ipCount, keyAtBase, rangeOnlyIpIndices, grid.rangeOnlyClassKeys, ipClassOf, configuredKey)
  ) {
    return undefined;
  }
  const outcomeAtBase = (i: number, j: number): SelectionOutcome | undefined =>
    isPrimaryCell(i, j) && configuredOutcome !== null
      ? configuredOutcome
      : grid.gridOutcomes[(macClassOf[i] ?? 0) * numIpClasses + (ipClassOf[j] ?? 0)];

  const rangeOnlySet = rangeOnlyIpIndices ? new Set(rangeOnlyIpIndices) : null;
  const variesByMac = checkVariesByMac(baseMacCount, ipCount, keyAtBase, rangeOnlySet, grid.rangeOnlyClassKeys, ipClassOf);
  const variesByIp = checkVariesByIp(baseMacCount, ipCount, keyAtBase, rangeOnlyIpIndices, rangeOnlySet, grid.rangeOnlyClassKeys, ipClassOf);
  return materializeVariationOutcomes({
    by: resolveVariationAxis(variesByMac, variesByIp),
    knownMacs,
    baseMacCount,
    canonicalIps,
    rangeOnlyIpIndices,
    rangeOnlyClassOutcomes: grid.rangeOnlyClassOutcomes,
    ipClassOf,
    outcomeAtBase,
  });
}

function computeProtectionVariationWithCache(
  device: Pick<SeenDevice, "key" | "mac" | "addresses"> & { macs?: readonly string[] },
  configured: Configured | undefined,
  cache: SelectionBatchCache,
  defaultProfile: string | null | undefined,
  configuredInputs: ConfiguredSlotInputs | null | undefined,
): ProtectionVariation | undefined {
  const { compiled } = cache;
  const knownMacs = deviceKnownMacs(device, compiled);
  const canonicalIps = cache.resolveCanonicalIps(device);
  const baseAllowUnconf = knownMacs.length === 0 && mayCarryUnconfiguredMac(device);
  const { rangeOnlyIpIndices, rangeOnlyUncovered } = collectDeviceRangeOnlyTargets(
    device.key,
    knownMacs,
    canonicalIps,
    compiled,
  );

  const baseMacCount = knownMacs.length > 0 ? knownMacs.length : 1;
  const ipCount = canonicalIps.length > 0 ? canonicalIps.length : 1;
  let rangeOnlyCount = 0;
  if (canonicalIps.length > 0) rangeOnlyCount = rangeOnlyIpIndices?.length ?? 0;
  else if (rangeOnlyUncovered) rangeOnlyCount = 1;
  if (baseMacCount * ipCount + rangeOnlyCount <= 1) return undefined;

  // Range-named devices with no configured MAC (`baseAllowUnconf`) represent any unrecorded MAC on
  // their single grid row rather than an exact `(MAC, IP)` tuple; never overwrite that row with Core's no-MAC result.
  const exactTupleInputs = baseAllowUnconf ? null : configuredInputs;
  const { primaryMacRow, primaryIpCol } = matchConfiguredSlotIndices(knownMacs, canonicalIps, exactTupleInputs);
  const configuredOutcome =
    primaryMacRow >= 0 && primaryIpCol >= 0
      ? configuredOutcomeForPrimary(device, cache, configured, configuredInputs?.ip ?? null)
      : null;

  if (canonicalIps.length === 0) {
    return computeAddresslessVariation({
      knownMacs,
      baseAllowUnconf,
      rangeOnlyUncovered,
      configuredOutcome,
      primaryMacRow,
      primaryIpCol,
      cache,
      defaultProfile,
    });
  }
  return computeObservedVariationGrid({
    knownMacs,
    canonicalIps,
    baseAllowUnconf,
    rangeOnlyIpIndices,
    configuredOutcome,
    primaryMacRow,
    primaryIpCol,
    cache,
    defaultProfile,
  });
}

/**
 * Evaluates all feasible `(known MAC, observed IP)` slots (plus feasible range-only paths for
 * named MAC+range clients) when a device has multiple slots, returning a collapsed variation
 * summary whenever selection differs across MACs or addresses. Single-slot devices return
 * `undefined` with zero extra evaluations. When `configured` and matching `configuredInputs` are
 * supplied, core's verified answer for that exact `(mac, ip)` slot is preserved if local admission
 * data is unread; if `configuredInputs` is absent or does not match a slot, locally unknown slots
 * remain unknown.
 */
export function computeProtectionVariation(
  device: Pick<SeenDevice, "key" | "mac" | "addresses"> & { macs?: readonly string[] },
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  defaultProfile: string | null | undefined,
  configured?: Configured,
  configuredInputs?: ConfiguredSlotInputs | null,
): ProtectionVariation | undefined {
  const cache = new SelectionBatchCache(compiled, admissions, [defaultProfile]);
  return computeProtectionVariationWithCache(device, configured, cache, defaultProfile, configuredInputs ?? null);
}

function matchedByFromConfigured(
  reason: Configured["reason"],
  namingEntry: { entry: ClientDef; matchedBy: "mac" | "source_range" } | null | undefined,
): "mac" | "source_range" | null {
  if (reason === "client_mac") return "mac";
  if (reason === "client_range") return "source_range";
  return namingEntry?.matchedBy ?? null;
}

function sourceFromConfigured(reason: Configured["reason"]): ProfileSource {
  if (reason === "client_mac" || reason === "client_range") return "client";
  return reason === "default" ? "default" : "none";
}

function protectionOfMaps(
  c: Configured,
  loggedClient: string | null,
  clientByName: ReadonlyMap<string, ClientDef>,
  profileById: ReadonlyMap<string, ProfileDef>,
  namingEntry?: { entry: ClientDef; matchedBy: "mac" | "source_range" } | null,
  varies?: ProtectionVariation,
): Protection {
  const configuredEntry = c.client ? (clientByName.get(c.client) ?? null) : null;
  const entry = c.client ? configuredEntry : (namingEntry?.entry ?? null);
  const profileId = c.profile ?? null;
  return {
    entry,
    ...(c.client ? { configuredClientName: c.client } : {}),
    ...(namingEntry !== undefined ? { namingEntry } : {}),
    matchedBy: matchedByFromConfigured(c.reason, namingEntry),
    profileId,
    profile: profileId ? (profileById.get(profileId) ?? null) : null,
    source: sourceFromConfigured(c.reason),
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

function rangeMatchesForCachedLastIp(cache: SelectionBatchCache, lastIp: CachedParsedIp | null): readonly RangeMatch[] | undefined {
  if (lastIp === null) return undefined;
  return lastIp.leafId >= 0 ? cache.getLeafPathInfo(lastIp.ip.family, lastIp.leafId).rangeMatches : EMPTY_RANGE_MATCHES;
}

function profileSourceOf(source: SelectionOutcome["source"]): ProfileSource {
  if (source === "client") return "client";
  return source === "default" ? "default" : "none";
}

/** Core caps per-device `addresses` at 32 while still computing `configured` at `last_addr`. */
const MAX_CORE_DEVICE_ADDRESSES = 32;

function protectionForCompiled(
  device: DeviceLike & { configured?: Configured },
  compiled: CompiledClients,
  clientByName: ReadonlyMap<string, ClientDef>,
  profileById: ReadonlyMap<string, ProfileDef>,
  getBatchCache: () => SelectionBatchCache,
  defaultProfile: string | null | undefined,
): Protection {
  const loggedClient = retainedLoggedClient(device.key);
  const cache = getBatchCache();
  const lastIp = cache.resolveLastIp(device);
  if (device.configured) {
    const naming = cache.namingForDevice(device);
    const addressCapped = device.addresses.length >= MAX_CORE_DEVICE_ADDRESSES && parseIpExact(device.key) === null;
    const configuredInputs: ConfiguredSlotInputs | null = addressCapped
      ? null
      : { mac: deviceMac(device), ip: lastIp?.ip ?? null };
    const varies = computeProtectionVariationWithCache(device, device.configured, cache, defaultProfile, configuredInputs);
    return protectionOfMaps(device.configured, loggedClient, clientByName, profileById, naming, varies);
  }
  const out = evaluateAt(compiled, cache.getConfiguredAdmissions(), deviceMac(device), lastIp?.ip ?? null, defaultProfile ?? null, {
    rangeMatches: rangeMatchesForCachedLastIp(cache, lastIp),
  });
  const effectiveEntry = out.profileClient ?? out.naming;
  const naming = out.naming ? { entry: out.naming.entry, matchedBy: out.naming.matchedBy } : null;
  const varies = computeProtectionVariationWithCache(device, undefined, cache, defaultProfile ?? null, null);
  return {
    entry: effectiveEntry?.entry ?? null,
    namingEntry: naming,
    matchedBy: effectiveEntry?.matchedBy ?? null,
    profileId: out.profileId,
    profile: out.profileId ? (profileById.get(out.profileId) ?? null) : null,
    source: profileSourceOf(out.source),
    loggedClient,
    agrees: loggedClient === ((out.naming ?? effectiveEntry)?.entry.name ?? null),
    ...(varies ? { varies } : {}),
  };
}

function makeBatchCacheGetter(
  compiled: CompiledClients,
  profiles: readonly ProfileDef[] | undefined,
  defaultProfile: string | null | undefined,
  networks?: readonly NetworkDef[],
): () => SelectionBatchCache {
  let batchCache: SelectionBatchCache | null = null;
  const baseCtx = {
    profiles: profiles !== undefined && profiles.length > 0 ? profiles : undefined,
    networks,
    assumeAdmittedWithoutProfiles: profiles !== undefined && profiles.length === 0,
  };
  return () => {
    if (!batchCache) {
      const admissions = new CompiledAdmissions(compiled, baseCtx);
      batchCache = new SelectionBatchCache(
        compiled,
        admissions,
        [defaultProfile],
        () => new CompiledAdmissions(compiled, { ...baseCtx, treatMissingAddressAsDenied: true }),
      );
    }
    return batchCache;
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
  const getBatchCache = makeBatchCacheGetter(compiled, profiles, defaultProfile, networks);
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
  const getBatchCache = makeBatchCacheGetter(compiled, profiles, defaultProfile, networks);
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

interface SubtreeSearchContext<T> {
  nodes: readonly ForestNodeLike<T>[];
  compiled: CompiledClients;
  ops: FamilyIntervalOps<T>;
  skipClientIndex: number;
  admissions?: CompiledAdmissions;
}

function pushIdsReversed(ids: readonly number[], stack: number[]): void {
  for (let i = ids.length - 1; i >= 0; i--) {
    const id = ids[i];
    if (id !== undefined) stack.push(id);
  }
}

function visitSameProfileSubtreeNode<T>(
  v: ForestNodeLike<T>,
  ctx: SubtreeSearchContext<T>,
  targetProfileId: string,
  raw: T[],
  stack: number[],
): void {
  const vNative = ctx.ops.nativeOf(v.interval);
  if (vNative.length === 0) return;
  if (v.range.index !== ctx.skipClientIndex && ctx.compiled.clients[v.range.index]?.profile === targetProfileId) {
    for (const iv of vNative) raw.push(iv);
    return;
  }
  pushIdsReversed(v.children, stack);
}

/**
 * Shared exact prefix-forest check for unread `/profiles`: whether every address in `avail` is
 * covered by at least one descendant (excluding `skipClientIndex`) assigning `targetProfileId`.
 */
function isCoveredBySameProfileIdInSubtrees<T>(
  ctx: SubtreeSearchContext<T>,
  rootIds: readonly number[],
  avail: readonly T[],
  targetProfileId: string,
): boolean {
  if (avail.length === 0) return true;
  if (rootIds.length === 0) return false;
  const raw: T[] = [];
  const stack: number[] = [];
  pushIdsReversed(rootIds, stack);
  while (stack.length > 0) {
    const id = stack.pop();
    const v = id !== undefined ? ctx.nodes[id] : undefined;
    if (v) visitSameProfileSubtreeNode(v, ctx, targetProfileId, raw, stack);
  }
  return raw.length > 0 && ctx.ops.split(avail, ctx.ops.merge(raw)).remaining.length === 0;
}

function appendIntervalsToNetBucket<T>(rawByNet: Map<string, T[]>, netId: string, vNative: readonly T[]): void {
  const list = rawByNet.get(netId);
  if (list) {
    for (const iv of vNative) list.push(iv);
  } else {
    rawByNet.set(netId, [...vNative]);
  }
}

function appendNodeUnknownNetCoverage<T>(
  v: ForestNodeLike<T>,
  vNative: readonly T[],
  prevCovered: ReadonlySet<string> | null,
  targetList: readonly string[],
  rawByNet: Map<string, T[]>,
  ctx: SubtreeSearchContext<T>,
): ReadonlySet<string> | null {
  if (v.range.index === ctx.skipClientIndex || !ctx.admissions) return prevCovered;
  const pid = ctx.compiled.clients[v.range.index]?.profile;
  const rule = pid ? ctx.admissions.getRuleInfo(pid) : null;
  if (!rule || rule.kind === "none" || rule.unknownNetworkIds.size === 0) return prevCovered;
  let added: Set<string> | null = null;
  for (const netId of targetList) {
    if (prevCovered?.has(netId) || !rule.unknownNetworkIds.has(netId)) continue;
    appendIntervalsToNetBucket(rawByNet, netId, vNative);
    added ??= new Set(prevCovered ?? []);
    added.add(netId);
  }
  return added ?? prevCovered;
}

function pushUnknownNetChildren(
  childIds: readonly number[],
  covered: ReadonlySet<string> | null,
  stack: { id: number; covered: ReadonlySet<string> | null }[],
): void {
  for (let i = childIds.length - 1; i >= 0; i--) {
    const cid = childIds[i];
    if (cid !== undefined) stack.push({ id: cid, covered });
  }
}

function hasAnyUncoveredTargetNet<T>(
  targetList: readonly string[],
  rawByNet: ReadonlyMap<string, T[]>,
  avail: readonly T[],
  ops: FamilyIntervalOps<T>,
): boolean {
  for (const netId of targetList) {
    const raw = rawByNet.get(netId);
    if (!raw || raw.length === 0) return true;
    if (ops.split(avail, ops.merge(raw)).remaining.length > 0) return true;
  }
  return false;
}

/**
 * Shared exact per-unread-network coverage check across combined prefix-path admissions:
 * returns `true` iff at least one unread network `netId ∈ targetUnknownNets` leaves a non-empty
 * subset of `avail` uncovered by descendants (excluding `skipClientIndex`) referencing `netId`.
 */
function hasUncoveredUnknownNetworkInSubtrees<T>(
  ctx: SubtreeSearchContext<T>,
  rootIds: readonly number[],
  avail: readonly T[],
  targetUnknownNets: ReadonlySet<string>,
): boolean {
  if (targetUnknownNets.size === 0 || avail.length === 0) return false;
  if (rootIds.length === 0) return true;
  const targetList = [...targetUnknownNets];
  const rawByNet = new Map<string, T[]>();
  const stack: { id: number; covered: ReadonlySet<string> | null }[] = [];
  pushUnknownNetChildren(rootIds, null, stack);
  while (stack.length > 0) {
    const item = stack.pop();
    const v = item ? ctx.nodes[item.id] : undefined;
    if (!item || !v) continue;
    const vNative = ctx.ops.nativeOf(v.interval);
    if (vNative.length === 0) continue;
    const nextCovered = appendNodeUnknownNetCoverage(v, vNative, item.covered, targetList, rawByNet, ctx);
    if (nextCovered && nextCovered.size >= targetList.length) continue;
    pushUnknownNetChildren(v.children, nextCovered, stack);
  }
  return hasAnyUncoveredTargetNet(targetList, rawByNet, avail, ctx.ops);
}

type FallthroughStatus = "possible" | "unknown" | "no";

interface OwnedMacSignatureSummary {
  totalMacSignatures: number;
  hasEmptySignature: boolean;
  universalMacProfiles: Set<string>;
  distinctNonEmptyMacSignatures: Set<string>[];
}

function ruleAdmitsAllMacs(rule: CompiledProfileAdmission, macs: ReadonlySet<string>): boolean {
  if (rule.macUpperBound < macs.size) return false;
  for (const m of macs) {
    if (!ruleHasMac(rule, m)) return false;
  }
  return true;
}

function pushMacProfileHit(macToProfiles: Map<string, string[]>, m: string, pid: string): void {
  const list = macToProfiles.get(m);
  if (list) {
    if (list[list.length - 1] !== pid) list.push(pid);
  } else {
    macToProfiles.set(m, [pid]);
  }
}

function recordRuleOwnedMacHits(
  rule: CompiledProfileAdmission,
  pid: string,
  entryOwnedMacSet: ReadonlySet<string>,
  macToProfiles: Map<string, string[]>,
): void {
  if (rule.macUpperBound <= entryOwnedMacSet.size) {
    for (const piece of rule.macPieces) {
      for (const m of piece) {
        if (entryOwnedMacSet.has(m)) pushMacProfileHit(macToProfiles, m, pid);
      }
    }
    return;
  }
  for (const m of entryOwnedMacSet) {
    if (ruleHasMac(rule, m)) pushMacProfileHit(macToProfiles, m, pid);
  }
}

function orderDistinctMacSignatures(signatures: Set<string>[]): void {
  if (signatures.length <= 2) return;
  let minIdx = 0;
  let minSize = signatures[0]?.size ?? 0;
  for (let i = 1; i < signatures.length; i++) {
    const sz = signatures[i]?.size ?? 0;
    if (sz < minSize) {
      minSize = sz;
      minIdx = i;
    }
  }
  const [smallest] = signatures.splice(minIdx, 1);
  signatures.sort((a, b) => b.size - a.size);
  if (smallest) signatures.unshift(smallest);
}

function collectSortedOtherRangeProfiles(compiled: CompiledClients, entryIndex: number): string[] {
  const rangeProfileIds = new Set<string>();
  for (const [otherIdx] of compiled.ownedRangesByClient) {
    if (otherIdx === entryIndex) continue;
    const pid = compiled.clients[otherIdx]?.profile;
    if (pid) rangeProfileIds.add(pid);
  }
  return [...rangeProfileIds].sort((a, b) => a.localeCompare(b));
}

function dedupeAndOrderMacSignatures(macToProfiles: ReadonlyMap<string, string[]>): Set<string>[] {
  const distinctNonEmptyMacSignatures: Set<string>[] = [];
  const seenKeys = new Set<string>();
  for (const list of macToProfiles.values()) {
    const key = list.join("\0");
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      distinctNonEmptyMacSignatures.push(new Set(list));
    }
  }
  orderDistinctMacSignatures(distinctNonEmptyMacSignatures);
  return distinctNonEmptyMacSignatures;
}

function collectOwnedMacSignatures(
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  entryIndex: number,
  entryOwnedMacSet: ReadonlySet<string>,
): OwnedMacSignatureSummary {
  const universalMacProfiles = new Set<string>();
  if (entryOwnedMacSet.size === 0) {
    return { totalMacSignatures: 0, hasEmptySignature: false, universalMacProfiles, distinctNonEmptyMacSignatures: [] };
  }
  if (!admissions.hasProfiles()) {
    return { totalMacSignatures: 1, hasEmptySignature: true, universalMacProfiles, distinctNonEmptyMacSignatures: [] };
  }
  const macToProfiles = new Map<string, string[]>();
  for (const pid of collectSortedOtherRangeProfiles(compiled, entryIndex)) {
    const rule = admissions.getRuleInfo(pid);
    if (!rule || rule.kind !== "rules" || rule.macPieces.length === 0) continue;
    if (ruleAdmitsAllMacs(rule, entryOwnedMacSet)) universalMacProfiles.add(pid);
    else recordRuleOwnedMacHits(rule, pid, entryOwnedMacSet, macToProfiles);
  }
  const hasEmptySignature = macToProfiles.size < entryOwnedMacSet.size;
  const distinctNonEmptyMacSignatures = dedupeAndOrderMacSignatures(macToProfiles);
  const totalMacSignatures = (hasEmptySignature ? 1 : 0) + distinctNonEmptyMacSignatures.length;
  return { totalMacSignatures, hasEmptySignature, universalMacProfiles, distinctNonEmptyMacSignatures };
}

function pieceHasUncoveredUnconfMac(piece: ReadonlySet<string>, prevPieces: readonly ReadonlySet<string>[]): boolean {
  for (const um of piece) {
    if (prevPieces.every((s) => !s.has(um))) return true;
  }
  return false;
}

function computeUncoveredUnconfMac(
  admissions: CompiledAdmissions,
  prevProfileIds: readonly string[],
  curRule: CompiledProfileAdmission,
): boolean {
  const prevPieceSet = new Set<ReadonlySet<string>>();
  for (const pid of prevProfileIds) {
    const r = admissions.getRuleInfo(pid);
    if (!r) continue;
    for (const piece of admissions.getUnconfiguredMacPieces(r)) prevPieceSet.add(piece);
  }
  const prevPieces = [...prevPieceSet];
  return admissions
    .getUnconfiguredMacPieces(curRule)
    .some((piece) => !prevPieceSet.has(piece) && pieceHasUncoveredUnconfMac(piece, prevPieces));
}

function makeUncoveredUnconfMacChecker(
  admissions: CompiledAdmissions,
): (prevProfileIds: readonly string[], curProfileId: string, curRule: CompiledProfileAdmission) => boolean {
  const cache = new Map<string, boolean>();
  return (prevProfileIds, curProfileId, curRule) => {
    const key = `${prevProfileIds.join("\0")}\x01${curProfileId}`;
    const cached = cache.get(key);
    if (cached !== undefined) return cached;
    const uncovered = computeUncoveredUnconfMac(admissions, prevProfileIds, curRule);
    cache.set(key, uncovered);
    return uncovered;
  };
}

interface FallthroughBasePass<T> {
  baseAvail: T[][];
  baseConsumed: T[][];
  baseUnconsumed: T[][];
  baseStatus: FallthroughStatus[];
}

function evalFallthroughBaseNode<T>(
  u: ForestNodeLike<T>,
  uNative: T[],
  descConsumed: T[],
  avail: T[],
  ctx: SubtreeSearchContext<T>,
  universalMacProfiles: ReadonlySet<string>,
): { status: FallthroughStatus; consumed: T[]; unconsumed: T[] } {
  if (avail.length === 0) return { status: "no", consumed: uNative, unconsumed: [] };
  const other = ctx.compiled.clients[u.range.index];
  if (u.range.index === ctx.skipClientIndex || !other?.profile) {
    return { status: "no", consumed: descConsumed, unconsumed: avail };
  }
  const admissions = ctx.admissions;
  if (!admissions?.hasProfiles()) {
    const covered = isCoveredBySameProfileIdInSubtrees(ctx, u.children, avail, other.profile);
    return { status: covered ? "no" : "unknown", consumed: descConsumed, unconsumed: avail };
  }
  const rule = admissions.getRuleInfo(other.profile);
  if (rule === null || rule.kind === "none") {
    return { status: "no", consumed: descConsumed, unconsumed: avail };
  }
  if (rule.kind === "all" || universalMacProfiles.has(other.profile)) {
    return { status: "possible", consumed: uNative, unconsumed: [] };
  }
  const sp = ctx.ops.splitRule(avail, rule);
  if (sp.intersected) {
    return {
      status: "possible",
      consumed: sp.remaining.length === 0 ? uNative : ctx.ops.union(descConsumed, sp.admitted),
      unconsumed: sp.remaining,
    };
  }
  const hasUnk =
    rule.hasUnknownNetworks && hasUncoveredUnknownNetworkInSubtrees(ctx, u.children, avail, rule.unknownNetworkIds);
  return { status: hasUnk ? "unknown" : "no", consumed: descConsumed, unconsumed: avail };
}

function runFallthroughBasePass<T>(
  ctx: SubtreeSearchContext<T>,
  universalMacProfiles: ReadonlySet<string>,
): FallthroughBasePass<T> {
  const n = ctx.nodes.length;
  const baseAvail: T[][] = Array.from({ length: n }, () => []);
  const baseConsumed: T[][] = Array.from({ length: n }, () => []);
  const baseUnconsumed: T[][] = Array.from({ length: n }, () => []);
  const baseStatus: FallthroughStatus[] = Array.from({ length: n }, () => "no");

  for (let i = n - 1; i >= 0; i--) {
    const u = ctx.nodes[i];
    if (!u) continue;
    const uNative = ctx.ops.nativeOf(u.interval);
    if (uNative.length === 0) continue;
    const descConsumed: T[] = [];
    for (const childId of u.children) {
      const cc = baseConsumed[childId];
      if (cc && cc.length > 0) ctx.ops.appendDisjoint(descConsumed, cc);
    }
    const avail = descConsumed.length > 0 ? ctx.ops.split(uNative, descConsumed).remaining : uNative;
    baseAvail[i] = avail;
    const res = evalFallthroughBaseNode(u, uNative, descConsumed, avail, ctx, universalMacProfiles);
    baseStatus[i] = res.status;
    baseConsumed[i] = res.consumed;
    baseUnconsumed[i] = res.unconsumed;
  }
  return { baseAvail, baseConsumed, baseUnconsumed, baseStatus };
}

interface MacSignatureWorkIndex {
  nodesByProfile: Map<string, number[]>;
  unresolvedBaseNodes: Set<number>;
  unresolvedProfileNodes: Map<string, number[]>;
  leafParentsByProfile: Map<string, number[]>;
}

function summarizeProfileNodes<T>(
  ids: readonly number[],
  nodes: readonly ForestNodeLike<T>[],
  statusByClient: ReadonlyMap<number, "possible" | "unknown">,
): { unresolved: number[]; leafParents: number[] | null } {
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
  return { unresolved, leafParents: allLeaves ? [...parentSet] : null };
}

function buildProfileLeafAndUnresolvedMaps<T>(
  nodes: readonly ForestNodeLike<T>[],
  nodesByProfile: ReadonlyMap<string, number[]>,
  statusByClient: ReadonlyMap<number, "possible" | "unknown">,
): { unresolvedProfileNodes: Map<string, number[]>; leafParentsByProfile: Map<string, number[]> } {
  const unresolvedProfileNodes = new Map<string, number[]>();
  const leafParentsByProfile = new Map<string, number[]>();
  for (const [pid, ids] of nodesByProfile) {
    const { unresolved, leafParents } = summarizeProfileNodes(ids, nodes, statusByClient);
    if (unresolved.length > 0) unresolvedProfileNodes.set(pid, unresolved);
    if (leafParents !== null) leafParentsByProfile.set(pid, leafParents);
  }
  return { unresolvedProfileNodes, leafParentsByProfile };
}

function buildMacSignatureWorkIndex<T>(
  nodes: readonly ForestNodeLike<T>[],
  compiled: CompiledClients,
  entryIndex: number,
  hasEmptySignature: boolean,
  baseStatus: readonly FallthroughStatus[],
  statusByClient: ReadonlyMap<number, "possible" | "unknown">,
): MacSignatureWorkIndex {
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
  const { unresolvedProfileNodes, leafParentsByProfile } = buildProfileLeafAndUnresolvedMaps(nodes, nodesByProfile, statusByClient);
  return { nodesByProfile, unresolvedBaseNodes, unresolvedProfileNodes, leafParentsByProfile };
}

function pruneUnresolvedProfileIds<T>(
  pid: string,
  nodes: readonly ForestNodeLike<T>[],
  unresolvedProfileNodes: Map<string, number[]>,
  statusByClient: ReadonlyMap<number, "possible" | "unknown">,
): boolean {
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
}

interface MacSignaturePassEnv<T> {
  ctx: SubtreeSearchContext<T>;
  base: FallthroughBasePass<T>;
  universalMacProfiles: ReadonlySet<string>;
  statusByClient: ReadonlyMap<number, "possible" | "unknown">;
  record: (idx: number, next: FallthroughStatus) => void;
}

function canSkipResolvedLeafProfile<T>(
  leafParents: readonly number[],
  activeProfiles: ReadonlySet<string>,
  env: MacSignaturePassEnv<T>,
): boolean {
  for (const pId of leafParents) {
    const pNode = env.ctx.nodes[pId];
    if (!pNode || env.statusByClient.get(pNode.range.index) !== "possible") return false;
    const pUnconsumed = env.base.baseUnconsumed[pId];
    if (!pUnconsumed || pUnconsumed.length === 0) continue;
    const pProf = pNode.range.index !== env.ctx.skipClientIndex ? env.ctx.compiled.clients[pNode.range.index]?.profile : null;
    if (!pProf || (!activeProfiles.has(pProf) && !env.universalMacProfiles.has(pProf))) return false;
  }
  return true;
}

function markAncestorsForProfileIds<T>(
  ids: readonly number[],
  nodes: readonly ForestNodeLike<T>[],
  markedSet: Set<number>,
  markedChildren: Map<number, number[]>,
): void {
  for (const id of ids) {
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

function recordInactiveMarkedNodeStatus<T>(
  u: ForestNodeLike<T>,
  profile: string,
  avail: readonly T[],
  ctx: SubtreeSearchContext<T>,
  universalMacProfiles: ReadonlySet<string>,
  record: (idx: number, next: FallthroughStatus) => void,
): void {
  const admissions = ctx.admissions;
  if (!admissions?.hasProfiles()) {
    if (!isCoveredBySameProfileIdInSubtrees(ctx, u.children, avail, profile)) {
      record(u.range.index, "unknown");
    }
    return;
  }
  const rule = admissions.getRuleInfo(profile);
  if (!rule || rule.kind === "none") return;
  if (rule.kind === "all" || universalMacProfiles.has(profile)) {
    record(u.range.index, "possible");
    return;
  }
  if (ctx.ops.splitRule(avail, rule).intersected) {
    record(u.range.index, "possible");
  } else if (
    rule.hasUnknownNetworks &&
    hasUncoveredUnknownNetworkInSubtrees(ctx, u.children, avail, rule.unknownNetworkIds)
  ) {
    record(u.range.index, "unknown");
  }
}

function collectMarkedChildrenDeltas<T>(
  mc: number[] | undefined,
  deltaConsumed: ReadonlyMap<number, T[]>,
  ops: FamilyIntervalOps<T>,
): T[] {
  const extra: T[] = [];
  if (!mc) return extra;
  if (mc.length > 1) mc.sort((a, b) => a - b);
  for (const childId of mc) {
    const dc = deltaConsumed.get(childId);
    if (dc && dc.length > 0) ops.appendDisjoint(extra, dc);
  }
  return extra;
}

function setDeltaIfNonRoot<T>(isRoot: boolean, id: number, intervals: T[], deltaConsumed: Map<number, T[]>): void {
  if (!isRoot && intervals.length > 0) deltaConsumed.set(id, intervals);
}

function finalizeInactiveMarkedNode<T>(
  id: number,
  u: ForestNodeLike<T>,
  otherProfile: string,
  avail: readonly T[],
  extraFromChildren: T[],
  env: MacSignaturePassEnv<T>,
  deltaConsumed: Map<number, T[]>,
): void {
  recordInactiveMarkedNodeStatus(u, otherProfile, avail, env.ctx, env.universalMacProfiles, env.record);
  const bUnconsumed = env.base.baseUnconsumed[id] ?? [];
  if (u.parent < 0 || extraFromChildren.length === 0 || bUnconsumed.length === 0) return;
  const delta = env.ctx.ops.split(extraFromChildren, bUnconsumed).admitted;
  if (delta.length > 0) deltaConsumed.set(id, delta);
}

function processMarkedFallthroughNode<T>(
  id: number,
  env: MacSignaturePassEnv<T>,
  markedChildren: ReadonlyMap<number, number[]>,
  deltaConsumed: Map<number, T[]>,
  activeProfiles: ReadonlySet<string>,
): void {
  const u = env.ctx.nodes[id];
  if (!u) return;
  const isRoot = u.parent < 0;
  const bUnconsumed = env.base.baseUnconsumed[id] ?? [];
  const clientResolved = env.statusByClient.get(u.range.index) === "possible";
  if (clientResolved && (isRoot || bUnconsumed.length === 0)) return;
  const otherProfile = u.range.index !== env.ctx.skipClientIndex ? env.ctx.compiled.clients[u.range.index]?.profile : undefined;
  const isActiveHere = Boolean(otherProfile && (activeProfiles.has(otherProfile) || env.universalMacProfiles.has(otherProfile)));
  if (clientResolved && isActiveHere) {
    setDeltaIfNonRoot(isRoot, id, bUnconsumed, deltaConsumed);
    return;
  }
  const extraFromChildren = collectMarkedChildrenDeltas(markedChildren.get(id), deltaConsumed, env.ctx.ops);
  const bAvail = env.base.baseAvail[id] ?? [];
  const avail = extraFromChildren.length > 0 ? env.ctx.ops.split(bAvail, extraFromChildren).remaining : bAvail;
  if (avail.length === 0) {
    setDeltaIfNonRoot(isRoot, id, bUnconsumed, deltaConsumed);
    return;
  }
  if (!otherProfile) {
    setDeltaIfNonRoot(isRoot, id, extraFromChildren, deltaConsumed);
    return;
  }
  if (isActiveHere) {
    env.record(u.range.index, "possible");
    setDeltaIfNonRoot(isRoot, id, bUnconsumed, deltaConsumed);
    return;
  }
  finalizeInactiveMarkedNode(id, u, otherProfile, avail, extraFromChildren, env, deltaConsumed);
}

function pruneResolvedBaseNodes<T>(
  unresolvedBaseNodes: Set<number>,
  nodes: readonly ForestNodeLike<T>[],
  statusByClient: ReadonlyMap<number, "possible" | "unknown">,
): void {
  for (const bId of unresolvedBaseNodes) {
    const bNode = nodes[bId];
    if (!bNode || statusByClient.get(bNode.range.index) === "possible") unresolvedBaseNodes.delete(bId);
  }
}

function hasAnyUnresolvedActiveProfile<T>(
  activeProfiles: ReadonlySet<string>,
  nodes: readonly ForestNodeLike<T>[],
  unresolvedProfileNodes: Map<string, number[]>,
  statusByClient: ReadonlyMap<number, "possible" | "unknown">,
): boolean {
  let any = false;
  for (const pid of activeProfiles) {
    if (pruneUnresolvedProfileIds(pid, nodes, unresolvedProfileNodes, statusByClient)) any = true;
  }
  return any;
}

function collectMarkedNodesForSignature<T>(
  activeProfiles: ReadonlySet<string>,
  work: MacSignatureWorkIndex,
  env: MacSignaturePassEnv<T>,
): { markedList: number[]; markedChildren: Map<number, number[]> } {
  const markedSet = new Set<number>();
  const markedChildren = new Map<number, number[]>();
  for (const pid of activeProfiles) {
    const leafParents = work.leafParentsByProfile.get(pid);
    if (
      leafParents &&
      !pruneUnresolvedProfileIds(pid, env.ctx.nodes, work.unresolvedProfileNodes, env.statusByClient) &&
      canSkipResolvedLeafProfile(leafParents, activeProfiles, env)
    ) {
      continue;
    }
    markAncestorsForProfileIds(work.nodesByProfile.get(pid) ?? [], env.ctx.nodes, markedSet, markedChildren);
  }
  return { markedList: [...markedSet].sort((a, b) => b - a), markedChildren };
}

function applyNonEmptyMacSignatures<T>(
  env: MacSignaturePassEnv<T>,
  sigSummary: OwnedMacSignatureSummary,
  markedCount: Int32Array,
): void {
  const work = buildMacSignatureWorkIndex(
    env.ctx.nodes,
    env.ctx.compiled,
    env.ctx.skipClientIndex,
    sigSummary.hasEmptySignature,
    env.base.baseStatus,
    env.statusByClient,
  );
  for (const activeProfiles of sigSummary.distinctNonEmptyMacSignatures) {
    pruneResolvedBaseNodes(work.unresolvedBaseNodes, env.ctx.nodes, env.statusByClient);
    if (work.unresolvedBaseNodes.size === 0 && work.unresolvedProfileNodes.size === 0) break;
    if (
      work.unresolvedBaseNodes.size === 0 &&
      !hasAnyUnresolvedActiveProfile(activeProfiles, env.ctx.nodes, work.unresolvedProfileNodes, env.statusByClient)
    ) {
      continue;
    }
    const { markedList, markedChildren } = collectMarkedNodesForSignature(activeProfiles, work, env);
    const deltaConsumed = new Map<number, T[]>();
    for (const id of markedList) {
      markedCount[id] = (markedCount[id] ?? 0) + 1;
      processMarkedFallthroughNode(id, env, markedChildren, deltaConsumed, activeProfiles);
    }
  }
}

function isUnconfMacUncovered(
  macProfileIds: readonly string[],
  macProfileSet: ReadonlySet<string>,
  otherProfile: string,
  rule: CompiledProfileAdmission,
  hasUncoveredUnconfMac: (prevProfileIds: readonly string[], curProfileId: string, curRule: CompiledProfileAdmission) => boolean,
): boolean {
  if (macProfileIds.length === 0) return true;
  if (macProfileSet.has(otherProfile)) return false;
  return hasUncoveredUnconfMac(macProfileIds, otherProfile, rule);
}

interface AncestorWalkState<T> {
  rem: T[];
  macProfileIds: string[];
  macProfileSet: Set<string>;
  seenAncProfiles: string[];
}

interface AncestorStepEnv<T> {
  ctx: SubtreeSearchContext<T>;
  hasUncoveredUnconfMac: (prevProfileIds: readonly string[], curProfileId: string, curRule: CompiledProfileAdmission) => boolean;
  record: (idx: number, next: FallthroughStatus) => void;
}

function checkAncestorUnconfMacStep<T>(
  otherIdx: number,
  otherProfile: string,
  rule: CompiledProfileAdmission,
  hasRemaining: boolean,
  state: AncestorWalkState<T>,
  env: AncestorStepEnv<T>,
): boolean {
  const admissions = env.ctx.admissions;
  if (!admissions?.hasUnconfiguredAdmittedMac(rule)) return false;
  const uncovered = isUnconfMacUncovered(state.macProfileIds, state.macProfileSet, otherProfile, rule, env.hasUncoveredUnconfMac);
  if (uncovered) env.record(otherIdx, "possible");
  if (!state.macProfileSet.has(otherProfile) && hasRemaining) {
    state.macProfileSet.add(otherProfile);
    state.macProfileIds.push(otherProfile);
  }
  return uncovered;
}

function evalAncestorFallthroughStep<T>(
  otherIdx: number,
  otherProfile: string,
  state: AncestorWalkState<T>,
  env: AncestorStepEnv<T>,
): "stop" | "continue" {
  const admissions = env.ctx.admissions;
  if (!admissions?.hasProfiles()) {
    if (!state.seenAncProfiles.includes(otherProfile)) {
      env.record(otherIdx, "unknown");
      state.seenAncProfiles.push(otherProfile);
    }
    return "continue";
  }
  if (state.seenAncProfiles.some((p) => admissions.ruleSubsumes(p, otherProfile))) return "continue";
  const rule = admissions.getRuleInfo(otherProfile);
  if (rule === null || rule.kind === "none") return "continue";
  if (rule.kind === "all") {
    env.record(otherIdx, "possible");
    return "stop";
  }
  const sp = env.ctx.ops.splitRule(state.rem, rule);
  if (sp.intersected) env.record(otherIdx, "possible");
  const unconfMatched = checkAncestorUnconfMacStep(otherIdx, otherProfile, rule, sp.remaining.length > 0, state, env);
  if (!sp.intersected && !unconfMatched && rule.hasUnknownNetworks && !admissions.isSubsumedByUnion(state.seenAncProfiles, otherProfile, "networks")) {
    env.record(otherIdx, "unknown");
  }
  state.seenAncProfiles.push(otherProfile);
  state.rem = sp.remaining;
  return "continue";
}

function computeOwnNodeUncovered<T>(u: ForestNodeLike<T>, ctx: SubtreeSearchContext<T>): T[] {
  const uNative = ctx.ops.nativeOf(u.interval);
  if (uNative.length === 0) return [];
  const childIntervals: T[] = [];
  for (const childId of u.children) {
    const child = ctx.nodes[childId];
    if (child) ctx.ops.appendDisjoint(childIntervals, ctx.ops.nativeOf(child.interval));
  }
  return childIntervals.length > 0 ? ctx.ops.split(uNative, childIntervals).remaining : uNative;
}

function walkSingleOwnNodeAncestors<T>(u: ForestNodeLike<T>, rem: T[], env: AncestorStepEnv<T>): void {
  const state: AncestorWalkState<T> = { rem, macProfileIds: [], macProfileSet: new Set(), seenAncProfiles: [] };
  let ancId = u.parent;
  while (ancId >= 0 && state.rem.length > 0) {
    const anc = env.ctx.nodes[ancId];
    if (!anc) break;
    ancId = anc.parent;
    const otherIdx = anc.range.index;
    if (otherIdx === env.ctx.skipClientIndex) continue;
    const otherProfile = env.ctx.compiled.clients[otherIdx]?.profile;
    if (!otherProfile) continue;
    if (evalAncestorFallthroughStep(otherIdx, otherProfile, state, env) === "stop") break;
  }
}

function walkOwnedRangeAncestors<T>(ownNodeIds: readonly number[], env: AncestorStepEnv<T>): void {
  for (const ownId of ownNodeIds) {
    const u = env.ctx.nodes[ownId];
    if (!u) continue;
    const rem = computeOwnNodeUncovered(u, env.ctx);
    if (rem.length > 0) walkSingleOwnNodeAncestors(u, rem, env);
  }
}

function recordBaseStatusEntries<T>(
  nodes: readonly ForestNodeLike<T>[],
  baseStatus: readonly FallthroughStatus[],
  markedCount: Int32Array | null,
  totalMacSignatures: number,
  record: (idx: number, next: FallthroughStatus) => void,
): void {
  for (let i = 0; i < nodes.length; i++) {
    const st = baseStatus[i] ?? "no";
    const u = nodes[i];
    if (!u || st === "no") continue;
    if (markedCount !== null && (markedCount[i] ?? 0) >= totalMacSignatures) continue;
    record(u.range.index, st);
  }
}

function analyzeFallthroughFamily<T>(
  ctx: SubtreeSearchContext<T>,
  ownNodeIds: readonly number[],
  sigSummary: OwnedMacSignatureSummary,
  hasUncoveredUnconfMac: (prevProfileIds: readonly string[], curProfileId: string, curRule: CompiledProfileAdmission) => boolean,
  statusByClient: ReadonlyMap<number, "possible" | "unknown">,
  record: (idx: number, next: FallthroughStatus) => void,
): void {
  if (ctx.nodes.length === 0) return;
  if (sigSummary.totalMacSignatures > 0) {
    const base = runFallthroughBasePass(ctx, sigSummary.universalMacProfiles);
    if (sigSummary.hasEmptySignature) {
      recordBaseStatusEntries(ctx.nodes, base.baseStatus, null, sigSummary.totalMacSignatures, record);
    }
    const markedCount = new Int32Array(ctx.nodes.length);
    if (sigSummary.distinctNonEmptyMacSignatures.length > 0) {
      applyNonEmptyMacSignatures(
        { ctx, base, universalMacProfiles: sigSummary.universalMacProfiles, statusByClient, record },
        sigSummary,
        markedCount,
      );
    }
    if (!sigSummary.hasEmptySignature) {
      recordBaseStatusEntries(ctx.nodes, base.baseStatus, markedCount, sigSummary.totalMacSignatures, record);
    }
  }
  walkOwnedRangeAncestors(ownNodeIds, { ctx, hasUncoveredUnconfMac, record });
}

function recordFallthroughStatus(statusByClient: Map<number, "possible" | "unknown">, idx: number, next: FallthroughStatus): void {
  if (next === "no" || statusByClient.get(idx) === "possible") return;
  statusByClient.set(idx, next === "possible" ? "possible" : "unknown");
}

function collectOwnedMacSet(compiled: CompiledClients, entryIndex: number): Set<string> {
  const out = new Set<string>();
  for (const [m, owner] of compiled.macOwner) {
    if (owner === entryIndex) out.add(m);
  }
  return out;
}

function findPossibleRangeFallthrough(
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  entryIndex: number,
  entry: ClientDef | undefined,
): PossibleRangeFallthrough {
  if (entryIndex < 0 || !entry || entry.profile) return { clients: [], hasUnknown: false };
  const entryOwnedMacSet = collectOwnedMacSet(compiled, entryIndex);
  const entryOwnedRanges = compiled.ownedRangesByClient.get(entryIndex) ?? [];
  if (entryOwnedMacSet.size === 0 && entryOwnedRanges.length === 0) return { clients: [], hasUnknown: false };

  const statusByClient = new Map<number, "possible" | "unknown">();
  const record = (idx: number, next: FallthroughStatus) => recordFallthroughStatus(statusByClient, idx, next);
  const sigSummary = collectOwnedMacSignatures(compiled, admissions, entryIndex, entryOwnedMacSet);
  const hasUncoveredUnconfMac = makeUncoveredUnconfMacChecker(admissions);
  const forest = getPrefixForest(compiled);
  analyzeFallthroughFamily(
    { nodes: forest.v4Nodes, compiled, ops: V4_OPS, skipClientIndex: entryIndex, admissions },
    forest.v4NodesByClient.get(entryIndex) ?? [],
    sigSummary,
    hasUncoveredUnconfMac,
    statusByClient,
    record,
  );
  analyzeFallthroughFamily(
    { nodes: forest.v6Nodes, compiled, ops: V6_OPS, skipClientIndex: entryIndex, admissions },
    forest.v6NodesByClient.get(entryIndex) ?? [],
    sigSummary,
    hasUncoveredUnconfMac,
    statusByClient,
    record,
  );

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

function hasUncoveredInFamily<T>(
  nodes: readonly ForestNodeLike<T>[],
  ownNodeIds: readonly number[],
  ops: FamilyIntervalOps<T>,
): boolean {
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
    if (childIntervals.length === 0 || ops.split(uNative, childIntervals).remaining.length > 0) return true;
  }
  return false;
}

function isFamilyCoveredBySameProfileId<T>(
  ctx: SubtreeSearchContext<T>,
  ownNodeIds: readonly number[],
  profileId: string,
): boolean {
  for (const ownId of ownNodeIds) {
    const u = ctx.nodes[ownId];
    if (!u) continue;
    const uNative = ctx.ops.nativeOf(u.interval);
    if (uNative.length === 0) continue;
    if (!isCoveredBySameProfileIdInSubtrees(ctx, u.children, uNative, profileId)) return false;
  }
  return true;
}

function mergeSplitConsumed<T>(
  desc: T[],
  vNative: T[],
  sp: { intersected: boolean; admitted: T[]; remaining: T[] },
  ops: FamilyIntervalOps<T>,
): T[] {
  if (!sp.intersected) return desc;
  return sp.remaining.length === 0 ? vNative : ops.union(desc, sp.admitted);
}

function computeNodeReachConsumed<T>(
  v: ForestNodeLike<T>,
  vNative: T[],
  descCertain: T[],
  descUpper: T[],
  ctx: SubtreeSearchContext<T>,
  targetProfile: string,
): { certain: T[]; upper: T[] } {
  const admissions = ctx.admissions;
  const otherProfile = v.range.index !== ctx.skipClientIndex ? ctx.compiled.clients[v.range.index]?.profile : undefined;
  const rule = otherProfile && admissions ? admissions.getRuleInfo(otherProfile) : null;
  if (!otherProfile || !admissions || rule === null || rule.kind === "none") {
    return { certain: descCertain, upper: descUpper };
  }
  if (rule.kind === "all" || admissions.ruleSubsumes(otherProfile, targetProfile)) {
    return { certain: vNative, upper: vNative };
  }
  const availCertain = descCertain.length > 0 ? ctx.ops.split(vNative, descCertain).remaining : vNative;
  const sp =
    availCertain.length > 0
      ? ctx.ops.splitRule(availCertain, rule)
      : { intersected: false, admitted: [] as T[], remaining: [] as T[] };
  return {
    certain: mergeSplitConsumed(descCertain, vNative, sp, ctx.ops),
    upper: rule.hasUnknownNetworks ? vNative : mergeSplitConsumed(descUpper, vNative, sp, ctx.ops),
  };
}

function pushUnvisitedSubtreeChildren(
  children: readonly number[],
  certainConsumed: ReadonlyMap<number, unknown>,
  stack: { id: number; expanded: boolean }[],
): void {
  for (let i = children.length - 1; i >= 0; i--) {
    const cid = children[i];
    if (cid !== undefined && !certainConsumed.has(cid)) stack.push({ id: cid, expanded: false });
  }
}

function collectDescendantConsumedPair<T>(
  children: readonly number[],
  certainConsumed: ReadonlyMap<number, T[]>,
  upperConsumed: ReadonlyMap<number, T[]>,
  ops: FamilyIntervalOps<T>,
): { descCertain: T[]; descUpper: T[] } {
  const descCertain: T[] = [];
  const descUpper: T[] = [];
  for (const cid of children) {
    const cc = certainConsumed.get(cid);
    if (cc && cc.length > 0) ops.appendDisjoint(descCertain, cc);
    const uc = upperConsumed.get(cid);
    if (uc && uc.length > 0) ops.appendDisjoint(descUpper, uc);
  }
  return { descCertain, descUpper };
}

function ensureSubtreeConsumedMaps<T>(
  rootId: number,
  ctx: SubtreeSearchContext<T>,
  targetProfile: string,
  certainConsumed: Map<number, T[]>,
  upperConsumed: Map<number, T[]>,
): void {
  if (certainConsumed.has(rootId)) return;
  const stack: { id: number; expanded: boolean }[] = [{ id: rootId, expanded: false }];
  while (stack.length > 0) {
    const top = stack.pop();
    if (!top || certainConsumed.has(top.id)) continue;
    const v = ctx.nodes[top.id];
    if (!v) {
      certainConsumed.set(top.id, []);
      upperConsumed.set(top.id, []);
      continue;
    }
    if (!top.expanded) {
      stack.push({ id: top.id, expanded: true });
      pushUnvisitedSubtreeChildren(v.children, certainConsumed, stack);
      continue;
    }
    const vNative = ctx.ops.nativeOf(v.interval);
    if (vNative.length === 0) {
      certainConsumed.set(top.id, []);
      upperConsumed.set(top.id, []);
      continue;
    }
    const { descCertain, descUpper } = collectDescendantConsumedPair(v.children, certainConsumed, upperConsumed, ctx.ops);
    const res = computeNodeReachConsumed(v, vNative, descCertain, descUpper, ctx, targetProfile);
    certainConsumed.set(top.id, res.certain);
    upperConsumed.set(top.id, res.upper);
  }
}

function recordMacDescNodeIntervals<T>(
  v: ForestNodeLike<T>,
  ctx: SubtreeSearchContext<T>,
  rawByRule: Map<CompiledProfileAdmission, T[]>,
): void {
  if (v.range.index === ctx.skipClientIndex || !ctx.admissions) return;
  const pid = ctx.compiled.clients[v.range.index]?.profile;
  const rule = pid ? ctx.admissions.getRuleInfo(pid) : null;
  if (!rule || rule.kind !== "rules" || rule.macPieces.length === 0) return;
  const native = ctx.ops.nativeOf(v.interval);
  if (native.length === 0) return;
  const list = rawByRule.get(rule);
  if (list) {
    for (const iv of native) list.push(iv);
  } else {
    rawByRule.set(rule, [...native]);
  }
}

function collectMacDescsByRule<T>(
  rootId: number,
  ctx: SubtreeSearchContext<T>,
): { rule: CompiledProfileAdmission; intervals: T[] }[] {
  const root = ctx.nodes[rootId];
  if (!root || root.children.length === 0 || !ctx.admissions) return [];
  const rawByRule = new Map<CompiledProfileAdmission, T[]>();
  const stack = [...root.children];
  while (stack.length > 0) {
    const nid = stack.pop();
    const v = nid !== undefined ? ctx.nodes[nid] : undefined;
    if (!v) continue;
    for (const cid of v.children) stack.push(cid);
    recordMacDescNodeIntervals(v, ctx, rawByRule);
  }
  const out: { rule: CompiledProfileAdmission; intervals: T[] }[] = [];
  for (const [rule, raw] of rawByRule) out.push({ rule, intervals: ctx.ops.merge(raw) });
  return out;
}

function recordDescMacHit(descIdsByMac: Map<string, number[]>, m: string, dIdx: number): void {
  const list = descIdsByMac.get(m);
  if (list) {
    if (list[list.length - 1] !== dIdx) list.push(dIdx);
  } else {
    descIdsByMac.set(m, [dIdx]);
  }
}

function indexSingleDescRuleByMac(
  dIdx: number,
  rule: CompiledProfileAdmission,
  piece: ReadonlySet<string>,
  descIdsByMac: Map<string, number[]>,
): void {
  if (rule.macUpperBound <= piece.size) {
    for (const dPiece of rule.macPieces) {
      for (const dm of dPiece) {
        if (piece.has(dm)) recordDescMacHit(descIdsByMac, dm, dIdx);
      }
    }
    return;
  }
  for (const pm of piece) {
    if (ruleHasMac(rule, pm)) recordDescMacHit(descIdsByMac, pm, dIdx);
  }
}

function buildDescIdsByMacIndex(
  piece: ReadonlySet<string>,
  remDescs: readonly { rule: CompiledProfileAdmission }[],
): Map<string, number[]> | null {
  if (remDescs.length <= 16) return null;
  const descIdsByMac = new Map<string, number[]>();
  for (let dIdx = 0; dIdx < remDescs.length; dIdx++) {
    const d = remDescs[dIdx];
    if (d) indexSingleDescRuleByMac(dIdx, d.rule, piece, descIdsByMac);
  }
  return descIdsByMac;
}

const EMPTY_DESC_INDICES: readonly number[] = [];

function resolveActiveDescIndicesForMac(
  mac: string,
  descIdsByMac: ReadonlyMap<string, number[]> | null,
  remDescs: readonly { rule: CompiledProfileAdmission }[],
): readonly number[] {
  if (descIdsByMac !== null) return descIdsByMac.get(mac) ?? EMPTY_DESC_INDICES;
  if (remDescs.length === 0) return EMPTY_DESC_INDICES;
  const hits: number[] = [];
  for (let dIdx = 0; dIdx < remDescs.length; dIdx++) {
    const d = remDescs[dIdx];
    if (d && ruleHasMac(d.rule, mac)) hits.push(dIdx);
  }
  return hits;
}

function subtractOwnerRuleFromCert<T>(
  pieceCert: T[],
  ownerRule: CompiledProfileAdmission | null,
  ops: FamilyIntervalOps<T>,
): T[] {
  if (ownerRule?.hasUnknownNetworks) return [];
  if (ownerRule && ownerRule.kind === "rules") return ops.splitRule(pieceCert, ownerRule).remaining;
  return pieceCert;
}

function filterCoveringMacDescs<T>(
  piece: ReadonlySet<string>,
  possibleAvail: T[],
  certainAvail: T[],
  draftRule: CompiledProfileAdmission,
  macDescsByRule: readonly { rule: CompiledProfileAdmission; intervals: T[] }[],
  ops: FamilyIntervalOps<T>,
): { piecePoss: T[]; pieceCert: T[]; remDescs: { rule: CompiledProfileAdmission; intervals: T[] }[] } {
  let piecePoss = possibleAvail;
  let pieceCert = certainAvail;
  const remDescs: { rule: CompiledProfileAdmission; intervals: T[] }[] = [];
  for (const d of macDescsByRule) {
    if (d.rule === draftRule || d.rule.macPieces.includes(piece)) {
      piecePoss = ops.split(piecePoss, d.intervals).remaining;
      if (piecePoss.length === 0) return { piecePoss: [], pieceCert: [], remDescs };
      if (pieceCert.length > 0) pieceCert = ops.split(pieceCert, d.intervals).remaining;
    } else {
      remDescs.push(d);
    }
  }
  return { piecePoss, pieceCert, remDescs };
}

function subtractActiveDescsForMac<T>(
  remPossInit: T[],
  remCertInit: T[],
  activeDescIndices: readonly number[],
  remDescs: readonly { rule: CompiledProfileAdmission; intervals: T[] }[],
  ops: FamilyIntervalOps<T>,
): "reachable" | "unknown" | "unreachable" {
  let remPoss = remPossInit;
  let remCert = remCertInit;
  for (const dIdx of activeDescIndices) {
    const d = remDescs[dIdx];
    if (!d) continue;
    remPoss = ops.split(remPoss, d.intervals).remaining;
    if (remPoss.length === 0) return "unreachable";
    if (remCert.length > 0) remCert = ops.split(remCert, d.intervals).remaining;
  }
  return remCert.length > 0 ? "reachable" : "unknown";
}

interface MacPieceEvalState<T> {
  piecePoss: T[];
  pieceCert: T[];
  remDescs: readonly { rule: CompiledProfileAdmission; intervals: T[] }[];
  descIdsByMac: ReadonlyMap<string, number[]> | null;
  testedSignatures: Set<string>;
  getOwnerRuleId: (r: CompiledProfileAdmission | null) => number;
}

function checkSingleMacReachInPiece<T>(
  m: string,
  state: MacPieceEvalState<T>,
  ctx: SubtreeSearchContext<T>,
): "reachable" | "unknown" | "unreachable" {
  const ownerIdx = ctx.compiled.macOwner.get(m);
  if (ownerIdx === ctx.skipClientIndex) return "unreachable";
  const ownerProfile = ownerIdx !== undefined ? ctx.compiled.clients[ownerIdx]?.profile : undefined;
  const ownerRule = ownerProfile && ctx.admissions ? ctx.admissions.getRuleInfo(ownerProfile) : null;
  if (ownerRule && (ownerRule.kind === "all" || ruleHasMac(ownerRule, m))) return "unreachable";
  const activeDescIndices = resolveActiveDescIndicesForMac(m, state.descIdsByMac, state.remDescs);
  const sigKey = `${state.getOwnerRuleId(ownerRule)}:${activeDescIndices.join(",")}`;
  if (state.testedSignatures.has(sigKey)) return "unreachable";
  if (state.testedSignatures.size < 4096) state.testedSignatures.add(sigKey);

  const remPoss = ownerRule && ownerRule.kind === "rules" ? ctx.ops.splitRule(state.piecePoss, ownerRule).remaining : state.piecePoss;
  if (remPoss.length === 0) return "unreachable";
  const remCert = subtractOwnerRuleFromCert(state.pieceCert, ownerRule, ctx.ops);
  return subtractActiveDescsForMac(remPoss, remCert, activeDescIndices, state.remDescs, ctx.ops);
}

function checkMacPieceReachability<T>(
  piece: ReadonlySet<string>,
  possibleAvail: T[],
  certainAvail: T[],
  draftRule: CompiledProfileAdmission,
  macDescsByRule: readonly { rule: CompiledProfileAdmission; intervals: T[] }[],
  ctx: SubtreeSearchContext<T>,
  getOwnerRuleId: (r: CompiledProfileAdmission | null) => number,
): "reachable" | "unknown" | "unreachable" {
  const { piecePoss, pieceCert, remDescs } = filterCoveringMacDescs(
    piece,
    possibleAvail,
    certainAvail,
    draftRule,
    macDescsByRule,
    ctx.ops,
  );
  if (piecePoss.length === 0) return "unreachable";
  const state: MacPieceEvalState<T> = {
    piecePoss,
    pieceCert,
    remDescs,
    descIdsByMac: buildDescIdsByMacIndex(piece, remDescs),
    testedSignatures: new Set<string>(),
    getOwnerRuleId,
  };
  let pieceUnknown = false;
  for (const m of piece) {
    const res = checkSingleMacReachInPiece(m, state, ctx);
    if (res === "reachable") return "reachable";
    if (res === "unknown") pieceUnknown = true;
  }
  return pieceUnknown ? "unknown" : "unreachable";
}

function checkNodeMacReachability<T>(
  ownId: number,
  possibleAvail: T[],
  certainAvail: T[],
  draftRule: CompiledProfileAdmission,
  ctx: SubtreeSearchContext<T>,
): "reachable" | "unknown" | "unreachable" {
  const macDescsByRule = collectMacDescsByRule(ownId, ctx);
  const ownerRuleIds = new Map<CompiledProfileAdmission, number>();
  const getOwnerRuleId = (r: CompiledProfileAdmission | null): number => {
    if (!r || r.kind !== "rules") return -1;
    const existing = ownerRuleIds.get(r);
    if (existing !== undefined) return existing;
    const id = ownerRuleIds.size;
    ownerRuleIds.set(r, id);
    return id;
  };
  let anyUnknown = false;
  for (const piece of draftRule.macPieces) {
    const res = checkMacPieceReachability(piece, possibleAvail, certainAvail, draftRule, macDescsByRule, ctx, getOwnerRuleId);
    if (res === "reachable") return "reachable";
    if (res === "unknown") anyUnknown = true;
  }
  return anyUnknown ? "unknown" : "unreachable";
}

function computeOwnNodeReachAvail<T>(
  u: ForestNodeLike<T>,
  uNative: T[],
  ctx: SubtreeSearchContext<T>,
  targetProfile: string,
  certainConsumed: Map<number, T[]>,
  upperConsumed: Map<number, T[]>,
): { possibleAvail: T[]; certainAvail: T[] } {
  if (u.children.length === 0) return { possibleAvail: uNative, certainAvail: uNative };
  const descCertain: T[] = [];
  const descUpper: T[] = [];
  for (const cid of u.children) {
    ensureSubtreeConsumedMaps(cid, ctx, targetProfile, certainConsumed, upperConsumed);
    const cc = certainConsumed.get(cid);
    if (cc && cc.length > 0) ctx.ops.appendDisjoint(descCertain, cc);
    const uc = upperConsumed.get(cid);
    if (uc && uc.length > 0) ctx.ops.appendDisjoint(descUpper, uc);
  }
  const possibleAvail = descCertain.length > 0 ? ctx.ops.split(uNative, descCertain).remaining : uNative;
  const certainAvail =
    possibleAvail.length > 0 && descUpper.length > 0 ? ctx.ops.split(uNative, descUpper).remaining : possibleAvail;
  return { possibleAvail, certainAvail };
}

function evalSingleOwnNodeProfileReach<T>(
  ownId: number,
  u: ForestNodeLike<T>,
  possibleAvail: T[],
  certainAvail: T[],
  draftRule: CompiledProfileAdmission,
  ctx: SubtreeSearchContext<T>,
): "reachable" | "unknown" | "unreachable" {
  if (draftRule.kind === "all") return certainAvail.length > 0 ? "reachable" : "unknown";
  if (certainAvail.length > 0 && ctx.ops.splitRule(certainAvail, draftRule).intersected) return "reachable";
  let nodeUnknown = ctx.ops.splitRule(possibleAvail, draftRule).intersected;
  if (draftRule.macPieces.length > 0) {
    const macRes = checkNodeMacReachability(ownId, possibleAvail, certainAvail, draftRule, ctx);
    if (macRes === "reachable") return "reachable";
    if (macRes === "unknown") nodeUnknown = true;
  }
  if (
    !nodeUnknown &&
    draftRule.hasUnknownNetworks &&
    hasUncoveredUnknownNetworkInSubtrees(ctx, u.children, possibleAvail, draftRule.unknownNetworkIds)
  ) {
    return "unknown";
  }
  return nodeUnknown ? "unknown" : "unreachable";
}

function checkFamilyProfileReach<T>(
  ctx: SubtreeSearchContext<T>,
  ownNodeIds: readonly number[],
  targetProfile: string,
  draftRule: CompiledProfileAdmission,
): "reachable" | "unknown" | "unreachable" {
  if (ownNodeIds.length === 0) return "unreachable";
  const certainConsumed = new Map<number, T[]>();
  const upperConsumed = new Map<number, T[]>();
  let familyUnknown = false;

  for (const ownId of ownNodeIds) {
    const u = ctx.nodes[ownId];
    if (!u) continue;
    const uNative = ctx.ops.nativeOf(u.interval);
    if (uNative.length === 0) continue;
    const { possibleAvail, certainAvail } = computeOwnNodeReachAvail(u, uNative, ctx, targetProfile, certainConsumed, upperConsumed);
    if (possibleAvail.length === 0) continue;
    const res = evalSingleOwnNodeProfileReach(ownId, u, possibleAvail, certainAvail, draftRule, ctx);
    if (res === "reachable") return "reachable";
    if (res === "unknown") familyUnknown = true;
  }
  return familyUnknown ? "unknown" : "unreachable";
}

interface NoProfileReachInput {
  canName: boolean;
  allOwnedRangesCoveredForNaming: boolean;
  ownedMacCount: number;
  entryIndex: number;
  entryProfile: string;
  compiled: CompiledClients;
  forest: CompiledPrefixForest;
  ownV4: readonly number[];
  ownV6: readonly number[];
}

function computeDraftReachabilityWithoutProfiles(input: NoProfileReachInput): DraftReachability {
  const { canName, allOwnedRangesCoveredForNaming, ownedMacCount, entryIndex, entryProfile, compiled, forest, ownV4, ownV6 } = input;
  if (
    ownedMacCount === 0 &&
    isFamilyCoveredBySameProfileId({ nodes: forest.v4Nodes, compiled, ops: V4_OPS, skipClientIndex: entryIndex }, ownV4, entryProfile) &&
    isFamilyCoveredBySameProfileId({ nodes: forest.v6Nodes, compiled, ops: V6_OPS, skipClientIndex: entryIndex }, ownV6, entryProfile)
  ) {
    return { canName, profile: "unreachable", allOwnedRangesCoveredForNaming, profileOnlyByFallthrough: false };
  }
  return {
    canName,
    profile: "unknown",
    profileUnknownCause: "profiles",
    allOwnedRangesCoveredForNaming,
    profileOnlyByFallthrough: false,
  };
}

function canOwnedMacsReachDraftRule(ownedMacs: readonly string[], draftRule: CompiledProfileAdmission): boolean {
  if (ownedMacs.length === 0) return false;
  if (draftRule.kind === "all" || draftRule.v4Pieces.length > 0 || draftRule.v6Pieces.length > 0) return true;
  return draftRule.macPieces.length > 0 && ownedMacs.some((m) => ruleHasMac(draftRule, m));
}

interface OwnedRangesReachInput {
  compiled: CompiledClients;
  admissions: CompiledAdmissions;
  forest: CompiledPrefixForest;
  entryIndex: number;
  entryProfile: string;
  draftRule: CompiledProfileAdmission;
  sawUnknownNetwork: boolean;
  canName: boolean;
  allOwnedRangesCoveredForNaming: boolean;
}

function evaluateOwnedRangesReachability(input: OwnedRangesReachInput): DraftReachability {
  const { compiled, admissions, forest, entryIndex, entryProfile, draftRule, sawUnknownNetwork, canName, allOwnedRangesCoveredForNaming } = input;
  const ownV4 = forest.v4NodesByClient.get(entryIndex) ?? [];
  const v4Reach = checkFamilyProfileReach(
    { nodes: forest.v4Nodes, compiled, ops: V4_OPS, skipClientIndex: entryIndex, admissions },
    ownV4,
    entryProfile,
    draftRule,
  );
  if (v4Reach === "reachable") {
    return { canName, profile: "reachable", allOwnedRangesCoveredForNaming, profileOnlyByFallthrough: !canName };
  }
  const ownV6 = forest.v6NodesByClient.get(entryIndex) ?? [];
  const v6Reach = checkFamilyProfileReach(
    { nodes: forest.v6Nodes, compiled, ops: V6_OPS, skipClientIndex: entryIndex, admissions },
    ownV6,
    entryProfile,
    draftRule,
  );
  if (v6Reach === "reachable") {
    return { canName, profile: "reachable", allOwnedRangesCoveredForNaming, profileOnlyByFallthrough: !canName };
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
  return { canName, profile: "unreachable", allOwnedRangesCoveredForNaming, profileOnlyByFallthrough: false };
}

function emptyDraftReachability(hasProfile: boolean): DraftReachability {
  return {
    canName: false,
    profile: hasProfile ? "unreachable" : "none",
    allOwnedRangesCoveredForNaming: false,
    profileOnlyByFallthrough: false,
  };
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
  if (entryIndex < 0 || !entry) return emptyDraftReachability(Boolean(entry?.profile));

  const ownedMacs = [...collectOwnedMacSet(compiled, entryIndex)];
  const forest = getPrefixForest(compiled);
  const ownV4 = forest.v4NodesByClient.get(entryIndex) ?? [];
  const ownV6 = forest.v6NodesByClient.get(entryIndex) ?? [];
  const hasAnyOwnedRange = ownV4.length > 0 || ownV6.length > 0;
  if (ownedMacs.length === 0 && !hasAnyOwnedRange) return emptyDraftReachability(Boolean(entry.profile));

  const canNameByRange =
    hasUncoveredInFamily(forest.v4Nodes, ownV4, V4_OPS) || hasUncoveredInFamily(forest.v6Nodes, ownV6, V6_OPS);
  const canName = ownedMacs.length > 0 || canNameByRange;
  const allOwnedRangesCoveredForNaming = hasAnyOwnedRange && !canNameByRange;

  if (!entry.profile) return { canName, profile: "none", allOwnedRangesCoveredForNaming, profileOnlyByFallthrough: false };
  if (!admissions.hasProfiles()) {
    return computeDraftReachabilityWithoutProfiles({
      canName,
      allOwnedRangesCoveredForNaming,
      ownedMacCount: ownedMacs.length,
      entryIndex,
      entryProfile: entry.profile,
      compiled,
      forest,
      ownV4,
      ownV6,
    });
  }
  const draftRule = admissions.getRuleInfo(entry.profile);
  if (draftRule === null || draftRule.kind === "none") {
    return { canName, profile: "unreachable", allOwnedRangesCoveredForNaming, profileOnlyByFallthrough: false };
  }
  if (canOwnedMacsReachDraftRule(ownedMacs, draftRule)) {
    return { canName, profile: "reachable", allOwnedRangesCoveredForNaming, profileOnlyByFallthrough: false };
  }
  return evaluateOwnedRangesReachability({
    compiled,
    admissions,
    forest,
    entryIndex,
    entryProfile: entry.profile,
    draftRule,
    sawUnknownNetwork: ownedMacs.length > 0 && draftRule.hasUnknownNetworks,
    canName,
    allOwnedRangesCoveredForNaming,
  });
}

interface UnknownChangeCheckInput {
  mac: string | null;
  ip: ParsedIp | null;
  allowUnconfiguredMac: boolean;
  saved: ClientDef;
  next: ClientDef | null;
  savedIndex: number;
  nextIndex: number;
  beforeCompiled: CompiledClients;
  beforeAdmissions: CompiledAdmissions;
  afterCompiled: CompiledClients;
  afterAdmissions: CompiledAdmissions;
  defaultProfile: string | null | undefined;
}

function macDefinitelyWinsAdmission(
  mac: string | null,
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
): boolean {
  if (mac === null) return false;
  const idx = compiled.macOwner.get(mac);
  const c = idx !== undefined ? compiled.clients[idx] : undefined;
  return Boolean(c?.profile && admissions.check(c.profile, mac, null).status === "admitted");
}

function clientRangeCouldAdmitAtUnknown(
  client: ClientDef | null,
  clientIndex: number,
  ranges: readonly ParsedRange[],
  mac: string | null,
  allowUnconfiguredMac: boolean,
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
): boolean {
  if (!client?.profile || ranges.length === 0) return false;
  if (admissions.mayAdmitInRanges(client.profile, mac, ranges, { allowUnconfiguredMac }).status === "no") return false;
  if (clientIndex < 0 || (mac !== null && compiled.macOwner.get(mac) === clientIndex)) return true;
  return computeDraftReachability(compiled, admissions, clientIndex, client).profile !== "unreachable";
}

function mayChangeAfterUnknown(input: UnknownChangeCheckInput): boolean {
  const {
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
  } = input;
  if (ip !== null) {
    const bf = evaluateAt(beforeCompiled, beforeAdmissions, mac, ip, defaultProfile, {
      skipUnknownExceptIndex: savedIndex,
      allowUnconfiguredMac,
    });
    const af = evaluateAt(afterCompiled, afterAdmissions, mac, ip, defaultProfile, {
      skipUnknownExceptIndex: nextIndex,
      allowUnconfiguredMac,
    });
    return (
      outcomeChanged(bf, af) ||
      (savedIndex !== -1 && bf.source === "unknown" && bf.unknownClientIndex === savedIndex) ||
      (nextIndex !== -1 && af.source === "unknown" && af.unknownClientIndex === nextIndex)
    );
  }
  if (
    macDefinitelyWinsAdmission(mac, beforeCompiled, beforeAdmissions) &&
    macDefinitelyWinsAdmission(mac, afterCompiled, afterAdmissions)
  ) {
    return false;
  }
  const beforeRanges = savedIndex >= 0 ? (beforeCompiled.ownedRangesByClient.get(savedIndex) ?? []) : [];
  const afterRanges = nextIndex >= 0 ? (afterCompiled.ownedRangesByClient.get(nextIndex) ?? []) : [];
  const sameRanges =
    beforeRanges.length === afterRanges.length &&
    beforeRanges.every((r, idx) => r.key === afterRanges[idx]?.key);
  if (next !== null && (saved.profile ?? null) === (next.profile ?? null) && sameRanges) return false;
  return (
    clientRangeCouldAdmitAtUnknown(saved, savedIndex, beforeRanges, mac, allowUnconfiguredMac, beforeCompiled, beforeAdmissions) ||
    clientRangeCouldAdmitAtUnknown(next, nextIndex, afterRanges, mac, allowUnconfiguredMac, afterCompiled, afterAdmissions)
  );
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

interface ProbeStep {
  kind: "mac" | "range" | "default";
  index: number;
  entry: ClientDef | null;
  profile: string;
  ipStatus: "admitted" | "denied" | "unknown";
  ipCause?: "profiles" | "networks" | "address" | "mac";
  key: string;
}

interface UncoveredRangesSpec {
  v4: readonly V4Interval[];
  v6: readonly V6Interval[];
}

type NewlyOwnedMacProbeFn = (
  ip: ParsedIp | null,
  afterNoMac: SelectionOutcome,
  uncoveredRanges?: UncoveredRangesSpec,
) => NewlyOwnedMacProbeResult;

function maskInvertFull(filter: Uint32Array, words: number, lastMask: number): BitMask {
  const miss = new Uint32Array(words);
  let anyMiss = false;
  for (let w = 0; w < words; w++) {
    const inv = ~(filter[w] ?? 0) & (w === words - 1 ? lastMask : 0xffffffff);
    if (inv !== 0) {
      miss[w] = inv >>> 0;
      anyMiss = true;
    }
  }
  return anyMiss ? miss : "empty";
}

function maskSplit(rem: BitMask, filter: BitMask, words: number, lastMask: number): { hit: BitMask; miss: BitMask } {
  if (rem === "empty") return { hit: "empty", miss: "empty" };
  if (filter === "empty") return { hit: "empty", miss: rem };
  if (filter === "full") return { hit: rem, miss: "empty" };
  if (rem === "full") return { hit: filter, miss: maskInvertFull(filter, words, lastMask) };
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
}

function masksIntersect(a: BitMask, b: BitMask, words: number): boolean {
  if (a === "empty" || b === "empty") return false;
  if (a === "full" || b === "full") return true;
  for (let w = 0; w < words; w++) {
    if (((a[w] ?? 0) & (b[w] ?? 0)) !== 0) return true;
  }
  return false;
}

function masksIntersect3(a: BitMask, b: BitMask, c: BitMask, words: number): boolean {
  if (a === "empty" || b === "empty" || c === "empty") return false;
  if (a === "full") return masksIntersect(b, c, words);
  if (b === "full") return masksIntersect(a, c, words);
  if (c === "full") return masksIntersect(a, b, words);
  for (let w = 0; w < words; w++) {
    if (((a[w] ?? 0) & (b[w] ?? 0) & (c[w] ?? 0)) !== 0) return true;
  }
  return false;
}

function firstBitOfMask(a: BitMask, words: number): number {
  if (a === "full") return 0;
  if (a === "empty") return Number.POSITIVE_INFINITY;
  for (let w = 0; w < words; w++) {
    const v = a[w] ?? 0;
    if (v !== 0) return (w << 5) + (31 - Math.clz32((v & -v) >>> 0));
  }
  return Number.POSITIVE_INFINITY;
}

function firstIntersectBitOfMasks(a: BitMask, b: BitMask, words: number): number {
  if (a === "empty" || b === "empty") return Number.POSITIVE_INFINITY;
  if (a === "full") return firstBitOfMask(b, words);
  if (b === "full") return firstBitOfMask(a, words);
  for (let w = 0; w < words; w++) {
    const v = ((a[w] ?? 0) & (b[w] ?? 0)) >>> 0;
    if (v !== 0) return (w << 5) + (31 - Math.clz32((v & -v) >>> 0));
  }
  return Number.POSITIVE_INFINITY;
}

function lruGet<V>(map: Map<string, V>, key: string): V | undefined {
  const val = map.get(key);
  if (val !== undefined) {
    map.delete(key);
    map.set(key, val);
  }
  return val;
}

function lruSet<V>(map: Map<string, V>, key: string, val: V, limit: number): void {
  if (map.has(key)) map.delete(key);
  else if (map.size >= limit) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, val);
}

function fillRuleBitsFromPieces(
  rule: CompiledProfileAdmission,
  idxMap: ReadonlyMap<string, number>,
  bits: Uint32Array,
): number {
  let count = 0;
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
  return count;
}

function fillRuleBitsFromSorted(
  rule: CompiledProfileAdmission,
  sorted: readonly string[],
  bits: Uint32Array,
): number {
  let count = 0;
  for (let i = 0; i < sorted.length; i++) {
    const m = sorted[i];
    if (m !== undefined && ruleHasMac(rule, m)) {
      const w = i >>> 5;
      bits[w] = ((bits[w] ?? 0) | (1 << (i & 31))) >>> 0;
      count++;
    }
  }
  return count;
}

function finalizeBitMask(bits: Uint32Array, count: number, total: number): BitMask {
  if (count === 0) return "empty";
  return count === total ? "full" : bits;
}

function orMasksInto(target: Uint32Array, src: Uint32Array, words: number): void {
  for (let w = 0; w < words; w++) {
    target[w] = ((target[w] ?? 0) | (src[w] ?? 0)) >>> 0;
  }
}

function isMaskAllFull(mask: Uint32Array, words: number, lastMask: number): boolean {
  for (let w = 0; w < words; w++) {
    if ((mask[w] ?? 0) !== (w === words - 1 ? lastMask : 0xffffffff)) return false;
  }
  return true;
}

function mergeTwoMaskArrays(a: Uint32Array, b: Uint32Array, words: number, lastMask: number): "full" | Uint32Array {
  const merged = new Uint32Array(words);
  let allFull = true;
  for (let w = 0; w < words; w++) {
    const v = ((a[w] ?? 0) | (b[w] ?? 0)) >>> 0;
    merged[w] = v;
    if (v !== (w === words - 1 ? lastMask : 0xffffffff)) allFull = false;
  }
  return allFull ? "full" : merged;
}

function outcomeEquivKey(o: SelectionOutcome): string {
  return `${o.source}\0${o.profileId ?? ""}\0${o.profileClient?.entry.name ?? ""}\0${o.unknownCause ?? ""}\0${o.unknownProfile ?? ""}`;
}

function groupChainBucketsByOutcome(
  buckets: readonly ChainBucket[],
  words: number,
  lastMask: number,
): Map<string, "full" | Uint32Array> {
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
      map.set(k, mergeTwoMaskArrays(prev, b.mask, words, lastMask));
    }
  }
  return map;
}

function accumulateSameOutcomeMask(
  aMap: ReadonlyMap<string, "full" | Uint32Array>,
  bMap: ReadonlyMap<string, "full" | Uint32Array>,
  same: Uint32Array,
  words: number,
): boolean {
  for (const [k, aMask] of aMap) {
    const bMask = bMap.get(k);
    if (!bMask) continue;
    if (aMask === "full") {
      if (bMask === "full") return true;
      orMasksInto(same, bMask, words);
    } else if (bMask === "full") {
      orMasksInto(same, aMask, words);
    } else {
      for (let w = 0; w < words; w++) {
        same[w] = ((same[w] ?? 0) | ((aMask[w] ?? 0) & (bMask[w] ?? 0))) >>> 0;
      }
    }
  }
  return false;
}

function invertSameMaskToDiff(same: Uint32Array, words: number, lastMask: number): BitMask {
  let anyDiff = false;
  let allDiff = true;
  for (let w = 0; w < words; w++) {
    const fullW = w === words - 1 ? lastMask : 0xffffffff;
    const d = (~(same[w] ?? 0) & fullW) >>> 0;
    same[w] = d;
    if (d !== 0) anyDiff = true;
    if (d !== fullW) allDiff = false;
  }
  if (!anyDiff) return "empty";
  return allDiff ? "full" : same;
}

function probeStepAdmitOutcome(step: ProbeStep): SelectionOutcome {
  if (step.kind === "default") {
    return { naming: null, profileId: step.profile, source: "default", profileClient: null };
  }
  const matchedBy = step.kind === "mac" ? "mac" : "source_range";
  return {
    naming: null,
    profileId: step.profile,
    source: "client",
    profileClient: step.entry ? { index: step.index, entry: step.entry, matchedBy } : null,
  };
}

function probeStepUnknownOutcome(step: ProbeStep): SelectionOutcome {
  if (step.kind === "default") {
    return {
      naming: null,
      profileId: null,
      source: "unknown",
      profileClient: null,
      unknownCause: step.ipCause,
      unknownProfile: step.profile,
    };
  }
  return {
    naming: null,
    profileId: null,
    source: "unknown",
    profileClient: null,
    unknownCause: step.ipCause,
    unknownProfile: step.profile,
    unknownClientIndex: step.index,
  };
}

interface ProbeAfterScanState {
  sameGuaranteedProfile: boolean;
  alwaysProfiledByDraft: boolean;
  diffProfileAfter: SelectionOutcome | null;
  bestDiffHasProfile: boolean;
  bestDiffBit: number;
}

function inspectAfterProbeBucket(
  state: ProbeAfterScanState,
  afterNoMac: SelectionOutcome,
  draftIndex: number,
  afterOut: SelectionOutcome,
  fb: number,
): void {
  if (!(afterOut.source === "client" && afterOut.profileClient?.index === draftIndex)) {
    state.alwaysProfiledByDraft = false;
  }
  if (sameEffectiveProfile(afterNoMac, afterOut)) return;
  state.sameGuaranteedProfile = false;
  const identicalNonMacUnknown =
    afterNoMac.source === "unknown" &&
    afterNoMac.unknownCause !== "mac" &&
    afterOut.source === "unknown" &&
    afterOut.unknownCause === afterNoMac.unknownCause &&
    afterOut.unknownProfile === afterNoMac.unknownProfile;
  if (identicalNonMacUnknown) return;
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

function bucketsHaveChangedIntersection(
  aList: readonly ChainBucket[],
  bList: readonly ChainBucket[],
  extraMask: BitMask | null,
  words: number,
): boolean {
  for (const a of aList) {
    for (const b of bList) {
      if (!outcomeChanged(b.outcome, a.outcome)) continue;
      const hits = extraMask === null ? masksIntersect(a.mask, b.mask, words) : masksIntersect3(a.mask, b.mask, extraMask, words);
      if (hits) return true;
    }
  }
  return false;
}

function detectChainConcreteChange(
  afterChain: PartitionedChain,
  beforeChain: PartitionedChain,
  words: number,
  getTailDiffMask: (ak: string, at: readonly ChainBucket[], bk: string, bt: readonly ChainBucket[]) => BitMask,
): boolean {
  if (bucketsHaveChangedIntersection(afterChain.prefix, beforeChain.prefix, null, words)) return true;
  if (
    beforeChain.tail &&
    beforeChain.rem !== "empty" &&
    bucketsHaveChangedIntersection(afterChain.prefix, beforeChain.tail, beforeChain.rem, words)
  ) {
    return true;
  }
  if (
    afterChain.tail &&
    afterChain.rem !== "empty" &&
    bucketsHaveChangedIntersection(afterChain.tail, beforeChain.prefix, afterChain.rem, words)
  ) {
    return true;
  }
  if (afterChain.tail && beforeChain.tail && afterChain.rem !== "empty" && beforeChain.rem !== "empty") {
    const diff = getTailDiffMask(afterChain.tailKey, afterChain.tail, beforeChain.tailKey, beforeChain.tail);
    return masksIntersect3(afterChain.rem, beforeChain.rem, diff, words);
  }
  return false;
}

function splitIntervalsByForestNodes<T extends { lo: number | bigint; hi: number | bigint }>(
  avail: readonly T[],
  nodes: readonly ForestNodeLike<T>[],
  ops: FamilyIntervalOps<T>,
): { intervals: T[]; leafId: number }[] {
  const out: { intervals: T[]; leafId: number }[] = [];
  let rem: readonly T[] = avail;
  for (let i = nodes.length - 1; i >= 0 && rem.length > 0; i--) {
    const u = nodes[i];
    if (!u) continue;
    const uNative = ops.nativeOf(u.interval);
    const uFirst = uNative[0];
    const uLast = uNative[uNative.length - 1];
    const rFirst = rem[0];
    const rLast = rem[rem.length - 1];
    if (!uFirst || !uLast || !rFirst || !rLast) continue;
    if (uFirst.lo > rLast.hi || uLast.hi < rFirst.lo) continue;
    const sp = ops.split(rem, uNative);
    if (sp.intersected) {
      out.push({ intervals: sp.admitted, leafId: i });
      rem = sp.remaining;
    }
  }
  if (rem.length > 0) out.push({ intervals: [...rem], leafId: -1 });
  return out;
}

function addProfileRuleIfRules(
  pid: string | null | undefined,
  admissions: CompiledAdmissions,
  seen: Set<CompiledProfileAdmission>,
  out: CompiledProfileAdmission[],
): void {
  if (!pid || !admissions.hasProfiles()) return;
  const r = admissions.getRuleInfo(pid);
  if (r && r.kind === "rules" && !seen.has(r)) {
    seen.add(r);
    out.push(r);
  }
}

function collectLeafChainRules<T>(
  leafId: number,
  nodes: readonly ForestNodeLike<T>[],
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  seen: Set<CompiledProfileAdmission>,
  out: CompiledProfileAdmission[],
): void {
  if (leafId < 0 || !admissions.hasProfiles()) return;
  for (const { index } of collectLeafRangeMatches(leafId, nodes)) {
    addProfileRuleIfRules(compiled.clients[index]?.profile, admissions, seen, out);
  }
}

const MAX_ATOMIC_UNCOVERED_PIECES = 64;

function refineIntervalsByRules<T>(
  initial: T[],
  rules: readonly CompiledProfileAdmission[],
  ops: FamilyIntervalOps<T>,
  budgetRemaining: number,
): { parts: T[][]; overflow: boolean } {
  let parts: T[][] = [initial];
  for (const rule of rules) {
    const next: T[][] = [];
    for (const part of parts) {
      const sp = ops.splitRule(part, rule);
      if (sp.intersected && sp.remaining.length > 0) {
        next.push(sp.admitted, sp.remaining);
      } else {
        next.push(part);
      }
      if (next.length > budgetRemaining) return { parts: next, overflow: true };
    }
    parts = next;
  }
  return { parts, overflow: false };
}

interface AtomicRepIpsInput<T extends { lo: number | bigint; hi: number | bigint }> {
  avail: readonly T[];
  family: 4 | 6;
  beforeNodes: readonly ForestNodeLike<T>[];
  afterNodes: readonly ForestNodeLike<T>[];
  ops: FamilyIntervalOps<T>;
  beforeCompiled: CompiledClients;
  beforeAdmissions: CompiledAdmissions;
  afterCompiled: CompiledClients;
  afterAdmissions: CompiledAdmissions;
  draftProfile: string | null | undefined;
  defaultProfile: string | null | undefined;
}

function collectRulesForLeafPair<T extends { lo: number | bigint; hi: number | bigint }>(
  beforeLeafId: number,
  afterLeafId: number,
  input: AtomicRepIpsInput<T>,
): CompiledProfileAdmission[] {
  const seen = new Set<CompiledProfileAdmission>();
  const rules: CompiledProfileAdmission[] = [];
  addProfileRuleIfRules(input.draftProfile, input.afterAdmissions, seen, rules);
  addProfileRuleIfRules(input.defaultProfile, input.beforeAdmissions, seen, rules);
  addProfileRuleIfRules(input.defaultProfile, input.afterAdmissions, seen, rules);
  collectLeafChainRules(beforeLeafId, input.beforeNodes, input.beforeCompiled, input.beforeAdmissions, seen, rules);
  collectLeafChainRules(afterLeafId, input.afterNodes, input.afterCompiled, input.afterAdmissions, seen, rules);
  return rules;
}

function appendRefinedRepIps<T extends { lo: number | bigint; hi: number | bigint }>(
  intervals: T[],
  rules: readonly CompiledProfileAdmission[],
  family: 4 | 6,
  ops: FamilyIntervalOps<T>,
  repIps: ParsedIp[],
): boolean {
  const budget = MAX_ATOMIC_UNCOVERED_PIECES - repIps.length;
  if (budget <= 0) return true;
  const refined = refineIntervalsByRules(intervals, rules, ops, budget);
  if (refined.overflow) return true;
  for (const part of refined.parts) {
    const first = part[0];
    if (!first) continue;
    repIps.push(family === 4 ? { family: 4, value: first.lo as number } : { family: 6, value: first.lo as bigint });
  }
  return false;
}

function collectFamilyAtomicRepIps<T extends { lo: number | bigint; hi: number | bigint }>(
  input: AtomicRepIpsInput<T>,
  repIps: ParsedIp[],
): boolean {
  if (input.avail.length === 0) return false;
  const beforePieces = splitIntervalsByForestNodes(input.avail, input.beforeNodes, input.ops);
  for (const bp of beforePieces) {
    const afterPieces = splitIntervalsByForestNodes(bp.intervals, input.afterNodes, input.ops);
    for (const ap of afterPieces) {
      const rules = collectRulesForLeafPair(bp.leafId, ap.leafId, input);
      if (appendRefinedRepIps(ap.intervals, rules, input.family, input.ops, repIps)) return true;
    }
  }
  return false;
}

function combinePieceProbeResult(
  acc: {
    sameGuaranteedProfile: boolean;
    alwaysProfiledByDraft: boolean;
    anyConcreteChange: boolean;
    diffProfileAfter: SelectionOutcome | null;
  },
  pieceRes: NewlyOwnedMacProbeResult,
): void {
  if (!pieceRes.sameGuaranteedProfile) acc.sameGuaranteedProfile = false;
  if (!pieceRes.alwaysProfiledByDraft) acc.alwaysProfiledByDraft = false;
  if (pieceRes.anyConcreteChange) acc.anyConcreteChange = true;
  if (pieceRes.diffProfileAfter) {
    const curHasProf = acc.diffProfileAfter?.profileId != null;
    const nextHasProf = pieceRes.diffProfileAfter.profileId !== null;
    if (acc.diffProfileAfter === null || (nextHasProf && !curHasProf)) {
      acc.diffProfileAfter = pieceRes.diffProfileAfter;
    }
  }
}

const PROBE_MAX_CHAIN_CACHE = 64;
const PROBE_MAX_TAIL_CACHE = 32;
const PROBE_MAX_TAIL_DIFF_CACHE = 128;
const PROBE_MAX_RESULT_CACHE = 4096;

function missingAddrHitOutcome(
  hit: ReturnType<CompiledAdmissions["checkMissingAddressRangeFallback"]>,
  defaultOutcome: SelectionOutcome,
): SelectionOutcome {
  if (hit?.kind === "possible") {
    return { naming: null, profileId: null, source: "unknown", profileClient: null, unknownCause: "address" };
  }
  if (hit?.kind === "unknown") {
    return {
      naming: null,
      profileId: null,
      source: "unknown",
      profileClient: null,
      unknownCause: hit.cause,
      unknownProfile: hit.profile,
      unknownClientIndex: hit.index,
    };
  }
  return defaultOutcome;
}

interface NewlyOwnedMacProberConfig {
  beforeCompiled: CompiledClients;
  beforeAdmissions: CompiledAdmissions;
  afterCompiled: CompiledClients;
  afterAdmissions: CompiledAdmissions;
  draftIndex: number;
  draft: ClientDef;
  defaultProfile: string | null | undefined;
  newlyOwnedMacs: ReadonlySet<string>;
}

interface ProbeStepTarget {
  kind: "mac" | "range" | "default";
  index: number;
  entry: ClientDef | null;
  profile: string;
}

class NewlyOwnedMacProber {
  private readonly beforeCompiled: CompiledClients;
  private readonly beforeAdmissions: CompiledAdmissions;
  private readonly afterCompiled: CompiledClients;
  private readonly afterAdmissions: CompiledAdmissions;
  private readonly draftIndex: number;
  private readonly draft: ClientDef;
  private readonly defaultProfile: string | null | undefined;
  private readonly newlyOwnedMacs: ReadonlySet<string>;

  private sortedMacs: string[] | null = null;
  private macIndex: Map<string, number> | null = null;
  private words = 0;
  private lastMask = 0;

  private readonly beforeBitsCache = new Map<string, BitMask>();
  private readonly afterBitsCache = new Map<string, BitMask>();
  private readonly missingAddrMacBitsCache = new WeakMap<CompiledAdmissions, Map<string, BitMask>>();
  private readonly afterChainCache = new Map<string, PartitionedChain>();
  private readonly beforeChainCache = new Map<string, PartitionedChain>();
  private readonly afterTailCache = new Map<string, ChainBucket[]>();
  private readonly beforeTailCache = new Map<string, ChainBucket[]>();
  private readonly tailDiffCache = new Map<string, BitMask>();
  private readonly resultCache = new Map<string, NewlyOwnedMacProbeResult>();

  constructor(cfg: NewlyOwnedMacProberConfig) {
    this.beforeCompiled = cfg.beforeCompiled;
    this.beforeAdmissions = cfg.beforeAdmissions;
    this.afterCompiled = cfg.afterCompiled;
    this.afterAdmissions = cfg.afterAdmissions;
    this.draftIndex = cfg.draftIndex;
    this.draft = cfg.draft;
    this.defaultProfile = cfg.defaultProfile;
    this.newlyOwnedMacs = cfg.newlyOwnedMacs;
  }

  private ensureIndex(): { sorted: string[]; idxMap: Map<string, number> } {
    if (this.sortedMacs !== null && this.macIndex !== null) {
      return { sorted: this.sortedMacs, idxMap: this.macIndex };
    }
    const sorted = [...this.newlyOwnedMacs].sort((a, b) => a.localeCompare(b));
    const idxMap = new Map<string, number>();
    for (let i = 0; i < sorted.length; i++) {
      const m = sorted[i];
      if (m !== undefined) idxMap.set(m, i);
    }
    this.words = (sorted.length + 31) >>> 5;
    const remBits = sorted.length & 31;
    this.lastMask = remBits === 0 ? 0xffffffff : ((1 << remBits) - 1) >>> 0;
    this.sortedMacs = sorted;
    this.macIndex = idxMap;
    return { sorted, idxMap };
  }

  private getProfileBits(admissions: CompiledAdmissions, cache: Map<string, BitMask>, profileId: string): BitMask {
    const cached = cache.get(profileId);
    if (cached !== undefined) return cached;
    if (!admissions.hasProfiles()) {
      cache.set(profileId, "empty");
      return "empty";
    }
    const rule = admissions.getRuleInfo(profileId);
    if (!rule || rule.kind === "none" || (rule.kind === "rules" && rule.macPieces.length === 0)) {
      cache.set(profileId, "empty");
      return "empty";
    }
    if (rule.kind === "all") {
      cache.set(profileId, "full");
      return "full";
    }
    const { sorted, idxMap } = this.ensureIndex();
    const bits = new Uint32Array(this.words);
    const count =
      rule.macUpperBound <= sorted.length
        ? fillRuleBitsFromPieces(rule, idxMap, bits)
        : fillRuleBitsFromSorted(rule, sorted, bits);
    const mask = finalizeBitMask(bits, count, sorted.length);
    cache.set(profileId, mask);
    return mask;
  }

  private unionProfileMasks(
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
    profiles: readonly string[],
    excludeProfile: string | null,
  ): BitMask {
    let acc: Uint32Array | null = null;
    for (const pid of profiles) {
      if (excludeProfile !== null && pid === excludeProfile) continue;
      const pBits = this.getProfileBits(admissions, bitsCache, pid);
      if (pBits === "empty") continue;
      if (pBits === "full") return "full";
      if (!acc) acc = new Uint32Array(pBits);
      else orMasksInto(acc, pBits, this.words);
    }
    if (!acc) return "empty";
    return isMaskAllFull(acc, this.words, this.lastMask) ? "full" : acc;
  }

  private getMissingAddrMacBits(
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
    defId: string | null,
  ): BitMask {
    let byDef = this.missingAddrMacBitsCache.get(admissions);
    if (!byDef) {
      byDef = new Map();
      this.missingAddrMacBitsCache.set(admissions, byDef);
    }
    const key = defId ?? "";
    const cached = byDef.get(key);
    if (cached !== undefined) return cached;
    const idx = admissions.missingAddressRangeIndex();
    const mask =
      idx.macReachableProfiles.length === 0
        ? "empty"
        : this.unionProfileMasks(admissions, bitsCache, idx.macReachableProfiles, defId);
    byDef.set(key, mask);
    return mask;
  }

  private getTailDiffMask(
    afterTailKey: string,
    afterTail: readonly ChainBucket[],
    beforeTailKey: string,
    beforeTail: readonly ChainBucket[],
  ): BitMask {
    const cacheKey = `${afterTailKey}\x02${beforeTailKey}`;
    const cached = lruGet(this.tailDiffCache, cacheKey);
    if (cached !== undefined) return cached;
    const aMap = groupChainBucketsByOutcome(afterTail, this.words, this.lastMask);
    const bMap = groupChainBucketsByOutcome(beforeTail, this.words, this.lastMask);
    const same = new Uint32Array(this.words);
    const diffMask: BitMask = accumulateSameOutcomeMask(aMap, bMap, same, this.words)
      ? "empty"
      : invertSameMaskToDiff(same, this.words, this.lastMask);
    lruSet(this.tailDiffCache, cacheKey, diffMask, PROBE_MAX_TAIL_DIFF_CACHE);
    return diffMask;
  }

  private pushMissingAddrBaseFallback(
    buckets: ChainBucket[],
    subMask: BitMask,
    defId: string | null,
    idx: ReturnType<CompiledAdmissions["missingAddressRangeIndex"]>,
    defaultOutcome: SelectionOutcome,
  ): void {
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
      return;
    }
    buckets.push({ mask: subMask, outcome: defaultOutcome });
  }

  private splitPartsByProfiles(
    hitMask: BitMask,
    profiles: readonly string[],
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
  ): BitMask[] {
    let parts: BitMask[] = [hitMask];
    for (const pid of profiles) {
      const pBits = this.getProfileBits(admissions, bitsCache, pid);
      if (pBits === "empty" || pBits === "full") continue;
      const nextParts: BitMask[] = [];
      for (const part of parts) {
        const splitPart = maskSplit(part, pBits, this.words, this.lastMask);
        if (splitPart.hit !== "empty") nextParts.push(splitPart.hit);
        if (splitPart.miss !== "empty") nextParts.push(splitPart.miss);
      }
      parts = nextParts;
    }
    return parts;
  }

  private pushMissingAddrMacAncestorsFallback(
    buckets: ChainBucket[],
    hitMask: BitMask,
    defId: string | null,
    idx: ReturnType<CompiledAdmissions["missingAddressRangeIndex"]>,
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
    defaultOutcome: SelectionOutcome,
  ): void {
    const parts = this.splitPartsByProfiles(hitMask, idx.macReachableProfiles, admissions, bitsCache);
    const { sorted } = this.ensureIndex();
    for (const part of parts) {
      const repMac = sorted[firstBitOfMask(part, this.words)];
      if (repMac === undefined) continue;
      const hit = admissions.checkMissingAddressRangeFallback(repMac, false, defId, undefined);
      buckets.push({ mask: part, outcome: missingAddrHitOutcome(hit, defaultOutcome) });
    }
  }

  private pushDefaultFallback(
    buckets: ChainBucket[],
    mask: BitMask,
    defaultOutcome: SelectionOutcome,
    ip: ParsedIp | null,
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
  ): void {
    if (mask === "empty") return;
    if (ip !== null || admissions.isMissingAddressDenied() || defaultOutcome.source === "unknown") {
      buckets.push({ mask, outcome: defaultOutcome });
      return;
    }
    const defId = defaultOutcome.source === "default" ? defaultOutcome.profileId : null;
    const idx = admissions.missingAddressRangeIndex();
    if (idx.hasMacNodeWithAncestors && idx.macReachableProfiles.length > 0) {
      const anyMacBits = this.unionProfileMasks(admissions, bitsCache, idx.macReachableProfiles, null);
      const sp = maskSplit(mask, anyMacBits, this.words, this.lastMask);
      this.pushMissingAddrBaseFallback(buckets, sp.miss, defId, idx, defaultOutcome);
      if (sp.hit !== "empty") {
        this.pushMissingAddrMacAncestorsFallback(buckets, sp.hit, defId, idx, admissions, bitsCache, defaultOutcome);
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
    const sp = maskSplit(mask, this.getMissingAddrMacBits(admissions, bitsCache, defId), this.words, this.lastMask);
    if (sp.hit !== "empty") {
      buckets.push({
        mask: sp.hit,
        outcome: { naming: null, profileId: null, source: "unknown", profileClient: null, unknownCause: "address" },
      });
    }
    this.pushMissingAddrBaseFallback(buckets, sp.miss, defId, idx, defaultOutcome);
  }

  private tryAppendProbeStep(
    target: ProbeStepTarget,
    ip: ParsedIp | null,
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
    steps: ProbeStep[],
  ): boolean {
    const ipRes = admissions.check(target.profile, null, ip);
    let effectiveStatus = ipRes.status;
    if (effectiveStatus === "denied") {
      const pBits = this.getProfileBits(admissions, bitsCache, target.profile);
      if (pBits === "empty") return false;
      if (pBits === "full") effectiveStatus = "admitted";
    }
    steps.push({
      kind: target.kind,
      index: target.index,
      entry: target.entry,
      profile: target.profile,
      ipStatus: effectiveStatus,
      ipCause: ipRes.cause,
      key: `${target.kind}:${target.index}:${target.profile}:${effectiveStatus}:${ipRes.cause ?? ""}`,
    });
    return effectiveStatus === "admitted" || effectiveStatus === "unknown";
  }

  private appendRangeProbeSteps(
    compiled: CompiledClients,
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
    includeDraft: boolean,
    ip: ParsedIp | null,
    steps: ProbeStep[],
  ): boolean {
    if (ip === null) return false;
    for (const { index } of rangeMatchesForIp(compiled, ip)) {
      if (includeDraft && index === this.draftIndex) continue;
      const c = compiled.clients[index];
      if (c?.profile && this.tryAppendProbeStep({ kind: "range", index, entry: c, profile: c.profile }, ip, admissions, bitsCache, steps)) {
        return true;
      }
    }
    return false;
  }

  private resolveTrailingProbeMarker(
    ip: ParsedIp | null,
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
    steps: ProbeStep[],
  ): string {
    if (this.defaultProfile === undefined) return "def:undef";
    if (this.defaultProfile === null) return "def:null";
    const stopped = this.tryAppendProbeStep(
      { kind: "default", index: -1, entry: null, profile: this.defaultProfile },
      ip,
      admissions,
      bitsCache,
      steps,
    );
    return stopped ? "stopped" : "def:none";
  }

  private buildProbeSteps(
    compiled: CompiledClients,
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
    includeDraft: boolean,
    ip: ParsedIp | null,
  ): { steps: ProbeStep[]; trailingMarker: string } {
    const steps: ProbeStep[] = [];
    let stoppedChain =
      includeDraft &&
      Boolean(this.draft.profile) &&
      this.tryAppendProbeStep(
        { kind: "mac", index: this.draftIndex, entry: this.draft, profile: this.draft.profile ?? "" },
        ip,
        admissions,
        bitsCache,
        steps,
      );
    if (!stoppedChain) {
      stoppedChain = this.appendRangeProbeSteps(compiled, admissions, bitsCache, includeDraft, ip, steps);
    }
    const trailingMarker = stoppedChain ? "stopped" : this.resolveTrailingProbeMarker(ip, admissions, bitsCache, steps);
    return { steps, trailingMarker };
  }

  private emitProbeStepBucket(
    step: ProbeStep,
    mask: BitMask,
    admitOutcome: SelectionOutcome,
    ip: ParsedIp | null,
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
    buckets: ChainBucket[],
  ): void {
    if (step.kind === "default") this.pushDefaultFallback(buckets, mask, admitOutcome, ip, admissions, bitsCache);
    else buckets.push({ mask, outcome: admitOutcome });
  }

  private appendTrailingProbeOutcome(
    rem: BitMask,
    ip: ParsedIp | null,
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
    buckets: ChainBucket[],
  ): void {
    if (this.defaultProfile === undefined) {
      buckets.push({
        mask: rem,
        outcome: { naming: null, profileId: null, source: "unknown", profileClient: null, unknownCause: "settings" },
      });
      return;
    }
    this.pushDefaultFallback(
      buckets,
      rem,
      { naming: null, profileId: null, source: "none", profileClient: null },
      ip,
      admissions,
      bitsCache,
    );
  }

  private runProbeSteps(
    stepSlice: readonly ProbeStep[],
    appendTrailing: boolean,
    ip: ParsedIp | null,
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
  ): { buckets: ChainBucket[]; rem: BitMask } {
    const buckets: ChainBucket[] = [];
    let rem: BitMask = "full";
    for (const step of stepSlice) {
      if (rem === "empty") break;
      const admitOutcome = probeStepAdmitOutcome(step);
      if (step.ipStatus === "admitted") {
        this.emitProbeStepBucket(step, rem, admitOutcome, ip, admissions, bitsCache, buckets);
        rem = "empty";
        break;
      }
      const sp = maskSplit(rem, this.getProfileBits(admissions, bitsCache, step.profile), this.words, this.lastMask);
      if (sp.hit !== "empty") this.emitProbeStepBucket(step, sp.hit, admitOutcome, ip, admissions, bitsCache, buckets);
      rem = sp.miss;
      if (rem !== "empty" && step.ipStatus === "unknown") {
        buckets.push({ mask: rem, outcome: probeStepUnknownOutcome(step) });
        rem = "empty";
        break;
      }
    }
    if (appendTrailing && rem !== "empty") {
      this.appendTrailingProbeOutcome(rem, ip, admissions, bitsCache, buckets);
      rem = "empty";
    }
    return { buckets, rem };
  }

  private evalChain(
    compiled: CompiledClients,
    admissions: CompiledAdmissions,
    bitsCache: Map<string, BitMask>,
    chainCache: Map<string, PartitionedChain>,
    tailCache: Map<string, ChainBucket[]>,
    includeDraft: boolean,
    ip: ParsedIp | null,
  ): PartitionedChain {
    const { steps, trailingMarker } = this.buildProbeSteps(compiled, admissions, bitsCache, includeDraft, ip);
    const ipTag = ip === null ? "null" : "ip";
    const chainKey = `${ipTag}|${steps.map((s) => s.key).join("|")}|${trailingMarker}`;
    const cached = lruGet(chainCache, chainKey);
    if (cached) return cached;

    this.ensureIndex();
    let result: PartitionedChain;
    if (steps.length < 4) {
      const fullRun = this.runProbeSteps(steps, true, ip, admissions, bitsCache);
      result = { key: chainKey, prefix: fullRun.buckets, rem: "empty", tail: null, tailKey: "" };
    } else {
      const splitAt = steps[0]?.kind === "mac" ? 2 : 1;
      const prefixRun = this.runProbeSteps(steps.slice(0, splitAt), false, ip, admissions, bitsCache);
      if (prefixRun.rem === "empty") {
        result = { key: chainKey, prefix: prefixRun.buckets, rem: "empty", tail: null, tailKey: "" };
      } else {
        const tailSteps = steps.slice(splitAt);
        const tailKey = `${ipTag}|${tailSteps.map((s) => s.key).join("|")}|${trailingMarker}`;
        let tail = lruGet(tailCache, tailKey);
        if (!tail) {
          tail = this.runProbeSteps(tailSteps, true, ip, admissions, bitsCache).buckets;
          lruSet(tailCache, tailKey, tail, PROBE_MAX_TAIL_CACHE);
        }
        result = { key: chainKey, prefix: prefixRun.buckets, rem: prefixRun.rem, tail, tailKey };
      }
    }

    lruSet(chainCache, chainKey, result, PROBE_MAX_CHAIN_CACHE);
    return result;
  }

  private probeAtSingleIp(ip: ParsedIp | null, afterNoMac: SelectionOutcome): NewlyOwnedMacProbeResult {
    const afterChain = this.evalChain(
      this.afterCompiled,
      this.afterAdmissions,
      this.afterBitsCache,
      this.afterChainCache,
      this.afterTailCache,
      true,
      ip,
    );
    const beforeChain = this.evalChain(
      this.beforeCompiled,
      this.beforeAdmissions,
      this.beforeBitsCache,
      this.beforeChainCache,
      this.beforeTailCache,
      false,
      ip,
    );
    const resKey = `${afterChain.key}\x01${beforeChain.key}\x01${afterNoMac.source}|${afterNoMac.profileId ?? ""}|${afterNoMac.profileClient?.index ?? -1}|${afterNoMac.unknownCause ?? ""}|${afterNoMac.unknownProfile ?? ""}`;
    const cached = this.resultCache.get(resKey);
    if (cached) return cached;

    const state: ProbeAfterScanState = {
      sameGuaranteedProfile: afterNoMac.source !== "unknown",
      alwaysProfiledByDraft: afterNoMac.source === "client" && afterNoMac.profileClient?.index === this.draftIndex,
      diffProfileAfter: null,
      bestDiffHasProfile: false,
      bestDiffBit: Number.POSITIVE_INFINITY,
    };
    for (const { mask, outcome } of afterChain.prefix) {
      inspectAfterProbeBucket(state, afterNoMac, this.draftIndex, outcome, firstBitOfMask(mask, this.words));
    }
    if (afterChain.tail && afterChain.rem !== "empty") {
      for (const { mask, outcome } of afterChain.tail) {
        const fb = firstIntersectBitOfMasks(afterChain.rem, mask, this.words);
        if (fb === Number.POSITIVE_INFINITY) continue;
        inspectAfterProbeBucket(state, afterNoMac, this.draftIndex, outcome, fb);
        if (!state.alwaysProfiledByDraft && !state.sameGuaranteedProfile && state.bestDiffHasProfile && state.bestDiffBit === 0) {
          break;
        }
      }
    }

    const result: NewlyOwnedMacProbeResult = {
      namingMatch: true,
      sameGuaranteedProfile: state.sameGuaranteedProfile,
      alwaysProfiledByDraft: state.sameGuaranteedProfile && state.alwaysProfiledByDraft,
      diffProfileAfter: state.diffProfileAfter,
      anyConcreteChange: detectChainConcreteChange(afterChain, beforeChain, this.words, (ak, at, bk, bt) =>
        this.getTailDiffMask(ak, at, bk, bt),
      ),
    };
    lruSet(this.resultCache, resKey, result, PROBE_MAX_RESULT_CACHE);
    return result;
  }

  private probeInUncoveredRanges(
    uncoveredRanges: UncoveredRangesSpec,
    afterNoMac: SelectionOutcome,
  ): NewlyOwnedMacProbeResult {
    const beforeForest = getPrefixForest(this.beforeCompiled);
    const afterForest = getPrefixForest(this.afterCompiled);
    const repIps: ParsedIp[] = [];
    const v4Overflow = collectFamilyAtomicRepIps(
      {
        avail: uncoveredRanges.v4,
        family: 4,
        beforeNodes: beforeForest.v4Nodes,
        afterNodes: afterForest.v4Nodes,
        ops: V4_OPS,
        beforeCompiled: this.beforeCompiled,
        beforeAdmissions: this.beforeAdmissions,
        afterCompiled: this.afterCompiled,
        afterAdmissions: this.afterAdmissions,
        draftProfile: this.draft.profile,
        defaultProfile: this.defaultProfile,
      },
      repIps,
    );
    const overflow =
      v4Overflow ||
      collectFamilyAtomicRepIps(
        {
          avail: uncoveredRanges.v6,
          family: 6,
          beforeNodes: beforeForest.v6Nodes,
          afterNodes: afterForest.v6Nodes,
          ops: V6_OPS,
          beforeCompiled: this.beforeCompiled,
          beforeAdmissions: this.beforeAdmissions,
          afterCompiled: this.afterCompiled,
          afterAdmissions: this.afterAdmissions,
          draftProfile: this.draft.profile,
          defaultProfile: this.defaultProfile,
        },
        repIps,
      );
    if (repIps.length === 0) return this.probeAtSingleIp(null, afterNoMac);

    const isAddressSplitAfterNoMac = afterNoMac.source === "unknown" && afterNoMac.unknownCause === "address";
    const acc = {
      sameGuaranteedProfile: afterNoMac.source !== "unknown",
      alwaysProfiledByDraft: afterNoMac.source === "client" && afterNoMac.profileClient?.index === this.draftIndex,
      anyConcreteChange: false,
      diffProfileAfter: null as SelectionOutcome | null,
    };
    for (const repIp of repIps) {
      const pieceNoMac = isAddressSplitAfterNoMac
        ? evaluateAt(this.afterCompiled, this.afterAdmissions, null, repIp, this.defaultProfile, { allowUnconfiguredMac: true })
        : afterNoMac;
      combinePieceProbeResult(acc, this.probeAtSingleIp(repIp, pieceNoMac));
    }
    if (overflow) {
      acc.sameGuaranteedProfile = false;
      acc.alwaysProfiledByDraft = false;
      acc.anyConcreteChange = true;
      acc.diffProfileAfter ??= {
        naming: afterNoMac.naming,
        profileId: null,
        source: "unknown",
        profileClient: null,
        unknownCause: "address",
      };
    }
    return {
      namingMatch: true,
      sameGuaranteedProfile: acc.sameGuaranteedProfile,
      alwaysProfiledByDraft: acc.sameGuaranteedProfile && acc.alwaysProfiledByDraft,
      diffProfileAfter: acc.diffProfileAfter,
      anyConcreteChange: acc.anyConcreteChange,
    };
  }

  probe(
    ip: ParsedIp | null,
    afterNoMac: SelectionOutcome,
    uncoveredRanges?: UncoveredRangesSpec,
  ): NewlyOwnedMacProbeResult {
    if (ip === null && uncoveredRanges && (uncoveredRanges.v4.length > 0 || uncoveredRanges.v6.length > 0)) {
      return this.probeInUncoveredRanges(uncoveredRanges, afterNoMac);
    }
    return this.probeAtSingleIp(ip, afterNoMac);
  }
}

/**
 * Lazily builds a per-address bitset-partition probe over ALL formerly unconfigured MACs newly
 * claimed by `draftIndex`. Instead of enumerating global representative MAC classes per device,
 * each address only evaluates the admission predicates of entries and default actually on that
 * address's `before` and `after` chains, partitioning all newly claimed MACs with compact word
 * bitsets in canonical sorted MAC order and caching identical chain results across devices.
 * For addressless range-only slots with known `uncoveredRanges`, restricts both sides of the
 * comparison to exact IP-uniform atomic pieces inside `uncoveredRanges`.
 */
function buildNewlyOwnedMacProbe(
  beforeCompiled: CompiledClients,
  beforeAdmissions: CompiledAdmissions,
  afterCompiled: CompiledClients,
  afterAdmissions: CompiledAdmissions,
  draftIndex: number,
  draft: ClientDef | null,
  defaultProfile: string | null | undefined,
): NewlyOwnedMacProbeFn | null {
  if (draftIndex < 0 || draft === null) return null;
  const newlyOwnedMacs = new Set<string>();
  for (const [m, owner] of afterCompiled.macOwner) {
    if (owner === draftIndex && !beforeCompiled.macOwner.has(m)) newlyOwnedMacs.add(m);
  }
  if (newlyOwnedMacs.size === 0) return null;
  const prober = new NewlyOwnedMacProber({
    beforeCompiled,
    beforeAdmissions,
    afterCompiled,
    afterAdmissions,
    draftIndex,
    draft,
    defaultProfile,
    newlyOwnedMacs,
  });
  return (ip, afterNoMac, uncoveredRanges) => prober.probe(ip, afterNoMac, uncoveredRanges);
}

function collectDraftMatchers(draft: ClientDef): {
  draftMacs: Set<string>;
  draftRanges: ParsedRange[];
  draftRangeIndex: ReturnType<typeof buildRangePrefixIndex>;
} {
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
  return { draftMacs, draftRanges, draftRangeIndex: buildRangePrefixIndex(draftRanges) };
}

function rangesIntersectUncovered(
  ranges: readonly ParsedRange[],
  uncov: UncoveredRangesSpec,
): boolean {
  for (const r of ranges) {
    if (r.family === 4) {
      if (uncov.v4.length > 0 && V4_OPS.split(uncov.v4, [v4IntervalOf(r)]).intersected) return true;
    } else if (uncov.v6.length > 0) {
      const native = v6NativeIntervalsOf(r);
      if (native.length > 0 && V6_OPS.split(uncov.v6, native).intersected) return true;
    }
  }
  return false;
}

interface DraftEvalEnv {
  draft: ClientDef;
  saved: ClientDef | undefined;
  draftIndex: number;
  savedIndex: number;
  beforeCompiled: CompiledClients;
  beforeAdmissions: CompiledAdmissions;
  afterCompiled: CompiledClients;
  afterAdmissions: CompiledAdmissions;
  defaultProfile: string | null | undefined;
  draftMacs: ReadonlySet<string>;
  draftRanges: readonly ParsedRange[];
  draftRangeIndex: ReturnType<typeof buildRangePrefixIndex>;
  probeNewMacs: NewlyOwnedMacProbeFn | null;
}

interface DraftDeviceBuckets {
  namedSlots: AddressOutcome[];
  profileOnlySlots: DraftProfileOnlySlot[];
  lostSlots: DraftLostSlot[];
  indirectSlots: DraftIndirectSlot[];
  shadowedSlots: DraftShadowedSlot[];
  unknownSlots: DraftUnknownSlot[];
}

interface SlotOutcomePairEnv {
  beforeCompiled: CompiledClients;
  beforeAdmissions: CompiledAdmissions;
  afterCompiled: CompiledClients;
  afterAdmissions: CompiledAdmissions;
  defaultProfile: string | null | undefined;
  nextIndex: number;
  probeNewMacs: NewlyOwnedMacProbeFn | null;
}

function evaluateSlotOutcomePair(
  slot: DeviceEvalSlot,
  env: SlotOutcomePairEnv,
): { before: SelectionOutcome; after: SelectionOutcome; newMacAlt: NewlyOwnedMacProbeResult | null } {
  const { mac, ip, allowUnconfiguredMac } = slot;
  const uncovered = ip === null && slot.rangeOnly ? slot.uncoveredRanges : undefined;
  const before = uncovered
    ? evaluateAddresslessRangeOnly(env.beforeCompiled, env.beforeAdmissions, uncovered, env.defaultProfile)
    : evaluateAt(env.beforeCompiled, env.beforeAdmissions, mac, ip, env.defaultProfile, { allowUnconfiguredMac });
  const rawAfter = uncovered
    ? evaluateAddresslessRangeOnly(env.afterCompiled, env.afterAdmissions, uncovered, env.defaultProfile)
    : evaluateAt(env.afterCompiled, env.afterAdmissions, mac, ip, env.defaultProfile, { allowUnconfiguredMac });
  const newMacAlt =
    allowUnconfiguredMac && env.probeNewMacs ? env.probeNewMacs(ip, rawAfter, uncovered) : null;
  return { before, after: mergeHiddenMacAfter(rawAfter, newMacAlt, env.nextIndex), newMacAlt };
}

function isDraftReachableOnUnknownSlot(slot: DeviceEvalSlot, env: DraftEvalEnv): boolean {
  const afterFallthrough =
    slot.ip === null && slot.rangeOnly && slot.uncoveredRanges
      ? evaluateAddresslessRangeOnly(env.afterCompiled, env.afterAdmissions, slot.uncoveredRanges, env.defaultProfile, {
          skipUnknownExceptIndex: env.draftIndex,
        })
      : evaluateAt(env.afterCompiled, env.afterAdmissions, slot.mac, slot.ip, env.defaultProfile, {
          skipUnknownExceptIndex: env.draftIndex,
          allowUnconfiguredMac: slot.allowUnconfiguredMac,
        });
  if (
    afterFallthrough.profileClient?.index === env.draftIndex ||
    (afterFallthrough.source === "unknown" && afterFallthrough.unknownClientIndex === env.draftIndex)
  ) {
    return true;
  }
  return (
    env.saved !== undefined &&
    mayChangeAfterUnknown({
      mac: slot.mac,
      ip: slot.ip,
      allowUnconfiguredMac: slot.allowUnconfiguredMac,
      saved: env.saved,
      next: env.draft,
      savedIndex: env.savedIndex,
      nextIndex: env.draftIndex,
      beforeCompiled: env.beforeCompiled,
      beforeAdmissions: env.beforeAdmissions,
      afterCompiled: env.afterCompiled,
      afterAdmissions: env.afterAdmissions,
      defaultProfile: env.defaultProfile,
    })
  );
}

function resolveShadowedSlotReason(
  winner: NonNullable<SelectionOutcome["naming"]>,
  matchesByMac: boolean,
  ip: ParsedIp | null,
  draftBest: number,
  afterCompiled: CompiledClients,
): ShadowReason {
  if (winner.matchedBy === "mac") return matchesByMac ? "earlier" : "mac";
  const winnerBest = ip ? (rangeMatchesForIp(afterCompiled, ip)[0]?.prefixLen ?? -1) : -1;
  return winnerBest > draftBest ? "more_specific_range" : "earlier";
}

function checkDraftSlotMatch(slot: DeviceEvalSlot, env: DraftEvalEnv): { matchesByMac: boolean; draftBest: number; draftMatchesSlot: boolean } {
  const matchesByMac = slot.mac !== null && env.draftMacs.has(slot.mac);
  const draftBest = slot.ip !== null ? env.draftRangeIndex.bestPrefixLen(slot.ip) : -1;
  const matchesByRange =
    draftBest >= 0 ||
    (slot.ip === null &&
      slot.rangeOnly === true &&
      slot.uncoveredRanges !== undefined &&
      rangesIntersectUncovered(env.draftRanges, slot.uncoveredRanges));
  return { matchesByMac, draftBest, draftMatchesSlot: matchesByMac || matchesByRange };
}

function classifyShadowedOrUnknownDraftSlot(
  slot: DeviceEvalSlot,
  before: SelectionOutcome,
  after: SelectionOutcome,
  matchesByMac: boolean,
  draftBest: number,
  env: DraftEvalEnv,
  buckets: DraftDeviceBuckets,
): void {
  const address = slot.slotLabel;
  if (after.source === "unknown" && isDraftReachableOnUnknownSlot(slot, env)) {
    buckets.unknownSlots.push({ address, outcome: after, before: env.saved !== undefined ? before : null });
    return;
  }
  if (!after.naming) return;
  const reason = resolveShadowedSlotReason(after.naming, matchesByMac, slot.ip, draftBest, env.afterCompiled);
  buckets.shadowedSlots.push({ address, winner: after.naming.entry, reason, outcome: after });
}

function isPossibleFallthroughUnknown(
  slot: DeviceEvalSlot,
  before: SelectionOutcome,
  after: SelectionOutcome,
  env: DraftEvalEnv,
): boolean {
  if (env.saved === undefined || (before.source !== "unknown" && after.source !== "unknown")) return false;
  return mayChangeAfterUnknown({
    mac: slot.mac,
    ip: slot.ip,
    allowUnconfiguredMac: slot.allowUnconfiguredMac,
    saved: env.saved,
    next: env.draft,
    savedIndex: env.savedIndex,
    nextIndex: env.draftIndex,
    beforeCompiled: env.beforeCompiled,
    beforeAdmissions: env.beforeAdmissions,
    afterCompiled: env.afterCompiled,
    afterAdmissions: env.afterAdmissions,
    defaultProfile: env.defaultProfile,
  });
}

interface DirectDraftSlotState {
  address: string | null;
  before: SelectionOutcome;
  after: SelectionOutcome;
  wasNamedBySaved: boolean;
  hiddenMacReach: boolean;
  newMacAlt: NewlyOwnedMacProbeResult | null;
}

function recordDirectDraftOutcome(
  st: DirectDraftSlotState,
  env: DraftEvalEnv,
  buckets: DraftDeviceBuckets,
): boolean {
  const beforeForSlot = env.saved !== undefined ? st.before : null;
  if (st.after.naming?.index === env.draftIndex) {
    buckets.namedSlots.push({ address: st.address, matchedBy: st.after.naming.matchedBy, outcome: st.after, before: beforeForSlot });
    return true;
  }
  const suppliedByDraft =
    st.after.profileClient?.index === env.draftIndex ||
    (st.after.source === "unknown" && st.after.unknownClientIndex === env.draftIndex);
  if (suppliedByDraft && st.after.naming && !st.hiddenMacReach) {
    buckets.profileOnlySlots.push({ address: st.address, namedBy: st.after.naming.entry, outcome: st.after, before: beforeForSlot });
    if (st.wasNamedBySaved) {
      buckets.lostSlots.push({ address: st.address, leftNaming: true, leftProfile: false, before: st.before, after: st.after });
    }
    return true;
  }
  if (st.hiddenMacReach && st.newMacAlt) {
    buckets.unknownSlots.push({
      address: st.address,
      outcome: st.after,
      namingUncertainByMac: true,
      before: beforeForSlot,
      alwaysProfiledByDraft: st.newMacAlt.alwaysProfiledByDraft,
    });
    return true;
  }
  return false;
}

function summarizeSavedSlotTouch(before: SelectionOutcome, env: DraftEvalEnv) {
  const hasSaved = env.saved !== undefined && env.savedIndex !== -1;
  const wasNamedBySaved = hasSaved && before.naming?.index === env.savedIndex;
  const wasProfiledBySaved = hasSaved && before.profileClient?.index === env.savedIndex;
  const wasUnknownOnSaved = hasSaved && before.source === "unknown" && before.unknownClientIndex === env.savedIndex;
  return {
    wasNamedBySaved,
    leftProfile: wasProfiledBySaved || wasUnknownOnSaved,
    wasTouchedBefore: wasNamedBySaved || wasProfiledBySaved || wasUnknownOnSaved,
  };
}

function classifySingleDraftSlot(slot: DeviceEvalSlot, env: DraftEvalEnv, buckets: DraftDeviceBuckets): void {
  const address = slot.slotLabel;
  const { matchesByMac, draftBest, draftMatchesSlot } = checkDraftSlotMatch(slot, env);
  const { before, after, newMacAlt } = evaluateSlotOutcomePair(slot, {
    beforeCompiled: env.beforeCompiled,
    beforeAdmissions: env.beforeAdmissions,
    afterCompiled: env.afterCompiled,
    afterAdmissions: env.afterAdmissions,
    defaultProfile: env.defaultProfile,
    nextIndex: env.draftIndex,
    probeNewMacs: env.probeNewMacs,
  });

  const savedTouch = summarizeSavedSlotTouch(before, env);
  const changedEffectively = outcomeChanged(before, after);
  const hiddenMacReach = newMacAlt !== null && (newMacAlt.diffProfileAfter !== null || newMacAlt.namingMatch);

  if (!draftMatchesSlot && !savedTouch.wasTouchedBefore && !changedEffectively) {
    if (isPossibleFallthroughUnknown(slot, before, after, env)) {
      buckets.unknownSlots.push({ address, outcome: after.source === "unknown" ? after : before, before });
      return;
    }
    if (!hiddenMacReach) return;
  }
  if (
    recordDirectDraftOutcome(
      { address, before, after, wasNamedBySaved: savedTouch.wasNamedBySaved, hiddenMacReach, newMacAlt },
      env,
      buckets,
    )
  ) {
    return;
  }
  if (savedTouch.wasTouchedBefore) {
    buckets.lostSlots.push({ address, leftNaming: savedTouch.wasNamedBySaved, leftProfile: savedTouch.leftProfile, before, after });
    return;
  }
  if (changedEffectively) {
    buckets.indirectSlots.push({ address, before, after });
    return;
  }
  if (draftMatchesSlot) classifyShadowedOrUnknownDraftSlot(slot, before, after, matchesByMac, draftBest, env, buckets);
}

function flushDraftDeviceBuckets(device: SeenDevice, buckets: DraftDeviceBuckets, impact: ClientDraftImpact): void {
  if (buckets.namedSlots.length > 0) impact.named.push({ device, addresses: buckets.namedSlots });
  if (buckets.profileOnlySlots.length > 0) impact.profileOnly.push({ device, addresses: buckets.profileOnlySlots });
  if (buckets.lostSlots.length > 0) impact.lost.push({ device, addresses: buckets.lostSlots });
  if (buckets.indirectSlots.length > 0) impact.indirect.push({ device, addresses: buckets.indirectSlots });
  if (buckets.shadowedSlots.length > 0) impact.shadowed.push({ device, addresses: buckets.shadowedSlots });
  if (buckets.unknownSlots.length > 0) impact.unknown.push({ device, addresses: buckets.unknownSlots });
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

  const { draftMacs, draftRanges, draftRangeIndex } = collectDraftMatchers(draft);
  const validMatchers = draftMacs.size + draftRanges.length;
  const ownedMatchers = countOwnedMatchers(afterCompiled, draftIndex);

  const impact: ClientDraftImpact = {
    draftIndex,
    named: [],
    profileOnly: [],
    lost: [],
    indirect: [],
    shadowed: [],
    unknown: [],
    validMatchers,
    ownedMatchers,
    permanentlyShadowed: validMatchers > 0 && ownedMatchers === 0,
    savedOwnedMatchers: countOwnedMatchers(beforeCompiled, savedIndex),
    reachability: computeDraftReachability(afterCompiled, afterAdmissions, draftIndex, draft),
    savedReachability: computeDraftReachability(beforeCompiled, beforeAdmissions, savedIndex, saved),
    draftProfileStatus: summarizeProfileStatus(draft.profile ?? null, afterAdmissions),
    savedProfileStatus: summarizeProfileStatus(saved?.profile ?? null, beforeAdmissions),
    defaultProfileStatus: summarizeProfileStatus(defaultProfile, afterAdmissions, "settings"),
    savedDefaultProfileStatus: summarizeProfileStatus(defaultProfile, beforeAdmissions, "settings"),
    possibleRangeFallthrough: findPossibleRangeFallthrough(afterCompiled, afterAdmissions, draftIndex, draft),
    savedPossibleRangeFallthrough: findPossibleRangeFallthrough(beforeCompiled, beforeAdmissions, savedIndex, saved),
  };

  if (validMatchers === 0 && saved === undefined) return impact;

  const env: DraftEvalEnv = {
    draft,
    saved,
    draftIndex,
    savedIndex,
    beforeCompiled,
    beforeAdmissions,
    afterCompiled,
    afterAdmissions,
    defaultProfile,
    draftMacs,
    draftRanges,
    draftRangeIndex,
    probeNewMacs: buildNewlyOwnedMacProbe(
      beforeCompiled,
      beforeAdmissions,
      afterCompiled,
      afterAdmissions,
      draftIndex,
      draft,
      defaultProfile,
    ),
  };

  for (const device of devices) {
    const buckets: DraftDeviceBuckets = {
      namedSlots: [],
      profileOnlySlots: [],
      lostSlots: [],
      indirectSlots: [],
      shadowedSlots: [],
      unknownSlots: [],
    };
    for (const slot of collectTransitionEvalSlots(device, beforeCompiled, afterCompiled)) {
      classifySingleDraftSlot(slot, env, buckets);
    }
    flushDraftDeviceBuckets(device, buckets, impact);
  }

  return impact;
}

function uncoveredRangesKey(uncovered: DeviceEvalSlot["uncoveredRanges"]): string {
  if (!uncovered) return "";
  const v4 = uncovered.v4.map((iv) => `${iv.lo}-${iv.hi}`).join(",");
  const v6 = uncovered.v6.map((iv) => `${iv.lo}-${iv.hi}`).join(",");
  return `${v4}|${v6}`;
}

function rangeOnlySlotKey(slot: DeviceEvalSlot): string {
  return slot.ipLabel !== null ? `ip:${slot.ipLabel}` : `ranges:${uncoveredRangesKey(slot.uncoveredRanges)}`;
}

function knownMacSlotKey(slot: DeviceEvalSlot): string {
  return `${slot.mac ?? ""}\0${slot.ipLabel ?? ""}`;
}

function transitionSlotLabel(slot: DeviceEvalSlot, multiMacAxis: boolean, multiIp: boolean): string | null {
  if (slot.rangeOnly || (slot.mac === null && multiMacAxis)) {
    return multiIp && slot.ipLabel !== null ? `without MAC at ${slot.ipLabel}` : "without MAC";
  }
  if (!multiMacAxis) return slot.ipLabel;
  if (multiIp && slot.ipLabel !== null) return `${slot.mac} at ${slot.ipLabel}`;
  return slot.mac;
}

function isKnownMacSlot(slot: DeviceEvalSlot): boolean {
  return !slot.rangeOnly && slot.mac !== null;
}

function isMacLessRangeSlot(slot: DeviceEvalSlot): boolean {
  return Boolean(slot.rangeOnly) || (slot.mac === null && slot.allowUnconfiguredMac && slot.ipLabel !== null);
}

function relabelTransitionSlots(combined: readonly DeviceEvalSlot[]): DeviceEvalSlot[] {
  const distinctMacs = new Set(combined.filter(isKnownMacSlot).map((s) => s.mac));
  const hasRangeOnly = combined.some((s) => Boolean(s.rangeOnly) || s.mac === null);
  const multiMacAxis = distinctMacs.size > 1 || (distinctMacs.size > 0 && hasRangeOnly);
  const distinctIps = new Set(combined.map((s) => s.ipLabel).filter((l): l is string => l !== null));
  const multiIp = distinctIps.size > 1;
  return combined.map((s) => {
    const label = transitionSlotLabel(s, multiMacAxis, multiIp);
    return label === s.slotLabel ? s : { ...s, slotLabel: label };
  });
}

export function collectTransitionEvalSlots(
  device: SeenDevice,
  beforeCompiled: CompiledClients,
  afterCompiled: CompiledClients,
): DeviceEvalSlot[] {
  const beforeRes = deviceEvalSlots(device, beforeCompiled);
  const afterRes = deviceEvalSlots(device, afterCompiled);
  const existingRangeOnlyKeys = new Set(beforeRes.slots.filter(isMacLessRangeSlot).map(rangeOnlySlotKey));
  const existingMacKeys = new Set(beforeRes.slots.filter(isKnownMacSlot).map(knownMacSlotKey));
  const addedMacSlots = afterRes.slots.filter((s) => isKnownMacSlot(s) && !existingMacKeys.has(knownMacSlotKey(s)));
  const addedRangeOnly = afterRes.slots.filter((s) => Boolean(s.rangeOnly) && !existingRangeOnlyKeys.has(rangeOnlySlotKey(s)));
  if (addedMacSlots.length === 0 && addedRangeOnly.length === 0) return beforeRes.slots;
  return relabelTransitionSlots([...beforeRes.slots, ...addedMacSlots, ...addedRangeOnly]);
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
  /** Focus-device slots affected by the edit (including hidden-under-unknown fallthrough). */
  subjectAffected?: EntryAddressChange[];
  /** Number of focus-device slots affected (including hidden-under-unknown fallthrough), even when outside `devices`. */
  subjectAffectedCount?: number;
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

interface EntryTransitionContext {
  saved: ClientDef;
  next: ClientDef | null;
  savedIndex: number;
  nextIndex: number;
  beforeCompiled: CompiledClients;
  beforeAdmissions: CompiledAdmissions;
  afterCompiled: CompiledClients;
  afterAdmissions: CompiledAdmissions;
  defaultProfile: string | null | undefined;
  probeNewMacs: NewlyOwnedMacProbeFn | null;
}

interface EvaluatedSlotTransition {
  mac: string | null;
  ip: ParsedIp | null;
  allowUnconfiguredMac: boolean;
  hiddenMacChanged: boolean;
  entry: EntryAddressChange;
}

function evaluateDeviceSlotTransitions(device: SeenDevice, ctx: EntryTransitionContext): EvaluatedSlotTransition[] {
  return collectTransitionEvalSlots(device, ctx.beforeCompiled, ctx.afterCompiled).map((slot) => {
    const { before, after, newMacAlt } = evaluateSlotOutcomePair(slot, ctx);
    return {
      mac: slot.mac,
      ip: slot.ip,
      allowUnconfiguredMac: slot.allowUnconfiguredMac,
      hiddenMacChanged: newMacAlt?.anyConcreteChange === true,
      entry: {
        address: slot.slotLabel,
        mac: slot.mac,
        ipLabel: slot.ipLabel,
        ...(slot.rangeOnly ? { rangeOnly: true } : {}),
        before,
        after,
      },
    };
  });
}

function isSlotAffectedByEntryChange(s: EvaluatedSlotTransition, ctx: EntryTransitionContext): boolean {
  if (s.hiddenMacChanged) return true;
  const { before, after } = s.entry;
  const touchedSavedUnknown = ctx.savedIndex !== -1 && before.source === "unknown" && before.unknownClientIndex === ctx.savedIndex;
  const direct =
    ctx.next === null
      ? before.naming?.entry.name === ctx.saved.name ||
        before.profileClient?.entry.name === ctx.saved.name ||
        touchedSavedUnknown ||
        outcomeChanged(before, after)
      : outcomeChanged(before, after) ||
        touchedSavedUnknown ||
        (ctx.nextIndex !== -1 && after.source === "unknown" && after.unknownClientIndex === ctx.nextIndex);
  if (direct) return true;
  if (before.source !== "unknown" && after.source !== "unknown") return false;
  return mayChangeAfterUnknown({
    mac: s.mac,
    ip: s.ip,
    allowUnconfiguredMac: s.allowUnconfiguredMac,
    saved: ctx.saved,
    next: ctx.next,
    savedIndex: ctx.savedIndex,
    nextIndex: ctx.nextIndex,
    beforeCompiled: ctx.beforeCompiled,
    beforeAdmissions: ctx.beforeAdmissions,
    afterCompiled: ctx.afterCompiled,
    afterAdmissions: ctx.afterAdmissions,
    defaultProfile: ctx.defaultProfile,
  });
}

function resolveSubjectRow(rawDevice: SeenDevice, subjectDevice: SeenDevice | undefined): SeenDevice {
  return subjectDevice && rawDevice.key === subjectDevice.key ? subjectDevice : rawDevice;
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
  const transitionCtx: EntryTransitionContext = {
    saved,
    next,
    savedIndex,
    nextIndex,
    beforeCompiled,
    beforeAdmissions,
    afterCompiled,
    afterAdmissions,
    defaultProfile,
    probeNewMacs: buildNewlyOwnedMacProbe(
      beforeCompiled,
      beforeAdmissions,
      afterCompiled,
      afterAdmissions,
      nextIndex,
      next,
      defaultProfile,
    ),
  };

  const changes: EntryDeviceChange[] = [];
  let subject: EntryAddressChange[] | undefined;
  let subjectAffected: EntryAddressChange[] | undefined;
  let subjectAffectedCount: number | undefined;
  let otherNamedCount = 0;

  for (const rawDevice of devices) {
    const device = resolveSubjectRow(rawDevice, subjectDevice);
    const evaluated = evaluateDeviceSlotTransitions(device, transitionCtx);
    const allSlots = evaluated.map((s) => s.entry);
    const addrChanges = evaluated.filter((s) => isSlotAffectedByEntryChange(s, transitionCtx)).map((s) => s.entry);
    if (subjectDevice && device.key === subjectDevice.key) {
      subject = allSlots;
      subjectAffected = addrChanges;
      subjectAffectedCount = addrChanges.length;
    } else if (allSlots.some((s) => s.before.naming?.entry.name === saved.name)) {
      otherNamedCount += 1;
    }
    if (addrChanges.length > 0) changes.push({ device, addresses: addrChanges });
  }
  if (subjectDevice && subject === undefined) {
    const evaluated = evaluateDeviceSlotTransitions(subjectDevice, transitionCtx);
    const addrChanges = evaluated.filter((s) => isSlotAffectedByEntryChange(s, transitionCtx)).map((s) => s.entry);
    subject = evaluated.map((s) => s.entry);
    subjectAffected = addrChanges;
    subjectAffectedCount = addrChanges.length;
  }
  return {
    changes,
    subject,
    ...(subjectAffected !== undefined ? { subjectAffected } : {}),
    ...(subjectAffectedCount !== undefined ? { subjectAffectedCount } : {}),
    otherNamedCount,
  };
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

interface SpaceAvailInput<T> {
  nodes: readonly ForestNodeLike<T>[];
  roots: readonly number[];
  fullSpace: readonly T[];
  compiled: CompiledClients;
  admissions: CompiledAdmissions;
  assumeWithoutProfiles: boolean;
  ops: FamilyIntervalOps<T>;
  mac: string | null;
}

function computeSpaceNodeConsumed<T>(u: ForestNodeLike<T>, uNative: T[], desc: T[], input: SpaceAvailInput<T>): T[] {
  const avail = desc.length > 0 ? input.ops.split(uNative, desc).remaining : uNative;
  if (avail.length === 0) return uNative;
  const pid = input.compiled.clients[u.range.index]?.profile;
  if (!pid || !input.admissions.hasProfiles()) return desc;
  if (input.assumeWithoutProfiles) return uNative;
  const rule = input.admissions.getRuleInfo(pid);
  if (!rule || rule.kind === "none") return desc;
  if (rule.kind === "all" || (input.mac !== null && ruleHasMac(rule, input.mac))) return uNative;
  const sp = input.ops.splitRule(avail, rule);
  if (!sp.intersected) return desc;
  return sp.remaining.length === 0 ? uNative : input.ops.union(desc, sp.admitted);
}

function collectIntervalsByIds<T>(ids: readonly number[], buckets: readonly (readonly T[])[], ops: FamilyIntervalOps<T>): T[] {
  const out: T[] = [];
  for (const id of ids) {
    const cc = buckets[id];
    if (cc && cc.length > 0) ops.appendDisjoint(out, cc);
  }
  return out;
}

function computeSpaceAvailFamily<T>(input: SpaceAvailInput<T>): T[] {
  if (input.nodes.length === 0) return input.fullSpace.slice();
  const consumed: T[][] = Array.from({ length: input.nodes.length }, () => []);
  for (let i = input.nodes.length - 1; i >= 0; i--) {
    const u = input.nodes[i];
    if (!u) continue;
    const uNative = input.ops.nativeOf(u.interval);
    if (uNative.length === 0) continue;
    const desc = collectIntervalsByIds(u.children, consumed, input.ops);
    consumed[i] = computeSpaceNodeConsumed(u, uNative, desc, input);
  }
  const rootConsumed = collectIntervalsByIds(input.roots, consumed, input.ops);
  return rootConsumed.length > 0 ? input.ops.split(input.fullSpace, rootConsumed).remaining : input.fullSpace.slice();
}

function collectFamilyMacDescIntervals<T>(
  nodes: readonly ForestNodeLike<T>[],
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  ops: FamilyIntervalOps<T>,
): { rule: CompiledProfileAdmission; ivs: T[] }[] {
  const macDescIntervals = new Map<CompiledProfileAdmission, T[]>();
  for (const node of nodes) {
    const pid = compiled.clients[node.range.index]?.profile;
    const r = pid ? admissions.getRuleInfo(pid) : null;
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
  return [...macDescIntervals.entries()].map(([rule, raw]) => ({ rule, ivs: ops.merge(raw) }));
}

function macEscapesDescIntervals<T>(
  um: string,
  avail: readonly T[],
  mergedMacDescs: readonly { rule: CompiledProfileAdmission; ivs: T[] }[],
  ops: FamilyIntervalOps<T>,
): boolean {
  let rem = avail;
  for (const d of mergedMacDescs) {
    if (!ruleHasMac(d.rule, um)) continue;
    rem = ops.split(rem, d.ivs).remaining;
    if (rem.length === 0) return false;
  }
  return rem.length > 0;
}

function hasEscapingUnconfMacInFamily<T>(
  nodes: readonly ForestNodeLike<T>[],
  avail: readonly T[],
  defRule: CompiledProfileAdmission,
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  ops: FamilyIntervalOps<T>,
): boolean {
  const mergedMacDescs = collectFamilyMacDescIntervals(nodes, compiled, admissions, ops);
  for (const um of admissions.getUnconfiguredMacs(defRule)) {
    if (macEscapesDescIntervals(um, avail, mergedMacDescs, ops)) return true;
  }
  return false;
}

function checkDefaultApplyInFamily<T>(
  ctx: SubtreeSearchContext<T>,
  roots: readonly number[],
  avail: readonly T[],
  defRule: CompiledProfileAdmission,
  mac: string | null,
  allowUnconfiguredMac: boolean,
  remUnknownNets: ReadonlySet<string>,
): "unreachable" | "possible" | "unknown" {
  if (avail.length === 0) return "unreachable";
  if (defRule.kind === "all") return "possible";
  if (mac !== null && ruleHasMac(defRule, mac)) return "possible";
  if (ctx.ops.splitRule(avail, defRule).intersected) return "possible";
  if (
    mac === null &&
    allowUnconfiguredMac &&
    ctx.admissions?.hasUnconfiguredAdmittedMac(defRule) &&
    hasEscapingUnconfMacInFamily(ctx.nodes, avail, defRule, ctx.compiled, ctx.admissions, ctx.ops)
  ) {
    return "possible";
  }
  if (remUnknownNets.size > 0 && hasUncoveredUnknownNetworkInSubtrees(ctx, roots, avail, remUnknownNets)) {
    return "unknown";
  }
  return "unreachable";
}

function inspectMacClientBeforeDefault(
  mac: string | null,
  profileId: string,
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
): { unreachable: boolean; rule: CompiledProfileAdmission | null; unknownNets: ReadonlySet<string> | null } {
  const macIdx = mac !== null ? compiled.macOwner.get(mac) : undefined;
  const macProfile = macIdx !== undefined ? compiled.clients[macIdx]?.profile : undefined;
  if (!macProfile) return { unreachable: false, rule: null, unknownNets: null };
  if (!admissions.hasProfiles()) {
    return { unreachable: macProfile === profileId, rule: null, unknownNets: null };
  }
  const macRes = admissions.check(macProfile, mac, null);
  if (macRes.status === "admitted") return { unreachable: true, rule: null, unknownNets: null };
  if (macRes.status !== "unknown") return { unreachable: false, rule: null, unknownNets: null };
  const macRule = admissions.getRuleInfo(macProfile);
  const unknownNets = macRule && macRule.unknownNetworkIds.size > 0 ? macRule.unknownNetworkIds : null;
  return { unreachable: false, rule: macRule, unknownNets };
}

function subtractUnknownNetSets(
  base: ReadonlySet<string>,
  covered: ReadonlySet<string> | null,
): ReadonlySet<string> {
  if (!covered || base.size === 0) return base;
  const filtered = new Set<string>();
  for (const n of base) {
    if (!covered.has(n)) filtered.add(n);
  }
  return filtered;
}

function pushVerdictEntry(
  verdict: CachedDefaultVerdict,
  entry: EntryAddressChange,
  addrChanges: EntryAddressChange[],
  addrUnknown: EntryAddressChange[],
  addrRetained: EntryAddressChange[],
): void {
  if (verdict.kind === "unknown") addrUnknown.push(entry);
  else if (verdict.kind === "changed") addrChanges.push(entry);
  else addrRetained.push(entry);
}

interface DefaultChangeEnv {
  currentDefault: string | null | undefined;
  nextDefault: string | null;
  compiled: CompiledClients;
  admissions: CompiledAdmissions;
  batchCache: SelectionBatchCache;
  curDefRule: CompiledProfileAdmission | null;
  nextDefRule: CompiledProfileAdmission | null;
  evaluateSlotDirect: (
    mac: string | null,
    ip: ParsedIp | null,
    allowUnconfiguredMac: boolean,
    rangeMatches?: readonly RangeMatch[],
  ) => CachedDefaultVerdict;
  evaluateAddresslessRangeOnlyVerdict: (uncovered: UncoveredRangesSpec) => CachedDefaultVerdict;
}

function evalLeafDefaultNoMac(
  ipCls: DeviceIpClass,
  allowUnconf: boolean,
  env: DefaultChangeEnv,
): CachedDefaultVerdict {
  const info = ipCls.leafInfo;
  if (ipCls.uniformLeaf && info) {
    const cached = allowUnconf ? info.defaultNoMacWithUnconf : info.defaultNoMacNoUnconf;
    if (cached) return cached;
    const v = env.evaluateSlotDirect(null, ipCls.rep.ip, allowUnconf, info.rangeMatches);
    if (allowUnconf) info.defaultNoMacWithUnconf = v;
    else info.defaultNoMacNoUnconf = v;
    return v;
  }
  return env.evaluateSlotDirect(null, ipCls.rep.ip, allowUnconf, info ? info.rangeMatches : EMPTY_RANGE_MATCHES);
}

function evalDefaultGridCell(
  mCls: DeviceMacClass,
  ipCls: DeviceIpClass,
  macNaming: SelectionOutcome["naming"],
  env: DefaultChangeEnv,
): CachedDefaultVerdict {
  if (mCls.directAdmitOutcome) {
    return { kind: "retained", before: mCls.directAdmitOutcome, after: mCls.directAdmitOutcome };
  }
  if (mCls.canReuseLeafNoMac && ipCls.uniformLeaf && ipCls.leafInfo) {
    const base = evalLeafDefaultNoMac(ipCls, mCls.allowUnconf, env);
    return macNaming
      ? { kind: base.kind, before: { ...base.before, naming: macNaming }, after: { ...base.after, naming: macNaming } }
      : base;
  }
  return env.evaluateSlotDirect(
    mCls.repMac,
    ipCls.rep.ip,
    mCls.allowUnconf,
    ipCls.leafInfo ? ipCls.leafInfo.rangeMatches : EMPTY_RANGE_MATCHES,
  );
}

function evaluateDefaultAddresslessDevice(
  device: SeenDevice,
  knownMacs: readonly string[],
  baseAllowUnconf: boolean,
  rangeOnlyUncovered: UncoveredRangesSpec | null,
  env: DefaultChangeEnv,
  changed: DefaultDeviceChange[],
  unknown: DefaultDeviceChange[],
): void {
  const macs: (string | null)[] = knownMacs.length > 0 ? [...knownMacs] : [null];
  const multiMacAxis = knownMacs.length > 1 || rangeOnlyUncovered !== null;
  const addrChanges: EntryAddressChange[] = [];
  const addrUnknown: EntryAddressChange[] = [];
  const addrRetained: EntryAddressChange[] = [];

  for (const mac of macs) {
    const verdict = env.evaluateSlotDirect(mac, null, mac === null ? baseAllowUnconf : false);
    const entry: EntryAddressChange = {
      address: multiMacAxis ? mac : null,
      mac,
      ipLabel: null,
      before: verdict.before,
      after: verdict.after,
    };
    pushVerdictEntry(verdict, entry, addrChanges, addrUnknown, addrRetained);
  }
  if (rangeOnlyUncovered) {
    const verdict = env.evaluateAddresslessRangeOnlyVerdict(rangeOnlyUncovered);
    const entry: EntryAddressChange = {
      address: "without MAC",
      mac: null,
      ipLabel: null,
      rangeOnly: true,
      before: verdict.before,
      after: verdict.after,
    };
    pushVerdictEntry(verdict, entry, addrChanges, addrUnknown, addrRetained);
  }
  if (addrChanges.length > 0) {
    changed.push({ device, addresses: addrChanges, retained: addrRetained, unknownAddresses: addrUnknown });
  } else if (addrUnknown.length > 0) {
    unknown.push({ device, addresses: addrUnknown, retained: addrRetained, unknownAddresses: addrUnknown });
  }
}

function formatDefaultObservedSlotAddress(
  mac: string | null,
  ipLabel: string,
  multiMacAxis: boolean,
  multiIp: boolean,
): string | null {
  if (!multiMacAxis) return ipLabel;
  return multiIp ? `${mac} at ${ipLabel}` : mac;
}

interface MaterializeDefaultObservedInput {
  device: SeenDevice;
  knownMacs: readonly string[];
  canonicalIps: readonly CachedParsedIp[];
  macClassOf: Int32Array;
  ipClassOf: Int32Array;
  numIpClasses: number;
  gridVerdicts: readonly CachedDefaultVerdict[];
  rangeOnlyIpIndices: readonly number[] | null;
  rangeOnlyVerdicts: readonly (CachedDefaultVerdict | undefined)[] | null;
  changed: DefaultDeviceChange[];
  unknown: DefaultDeviceChange[];
}

function appendRangeOnlyDefaultObserved(
  input: MaterializeDefaultObservedInput,
  multiIp: boolean,
  addrChanges: EntryAddressChange[],
  addrUnknown: EntryAddressChange[],
  addrRetained: EntryAddressChange[],
): void {
  if (!input.rangeOnlyIpIndices || !input.rangeOnlyVerdicts) return;
  for (const j of input.rangeOnlyIpIndices) {
    const cIp = input.canonicalIps[j];
    const verdict = input.rangeOnlyVerdicts[input.ipClassOf[j] ?? 0];
    if (!cIp || !verdict) continue;
    const ipLabel = ipLabelOf(cIp);
    const address = multiIp ? `without MAC at ${ipLabel}` : "without MAC";
    pushVerdictEntry(
      verdict,
      { address, mac: null, ipLabel, rangeOnly: true, before: verdict.before, after: verdict.after },
      addrChanges,
      addrUnknown,
      addrRetained,
    );
  }
}

function materializeDefaultObservedDevice(input: MaterializeDefaultObservedInput): void {
  const baseMacCount = input.knownMacs.length > 0 ? input.knownMacs.length : 1;
  const ipCount = input.canonicalIps.length;
  const multiMacAxis = input.knownMacs.length > 1 || (input.rangeOnlyIpIndices !== null && input.rangeOnlyIpIndices.length > 0);
  const multiIp = ipCount > 1;
  const addrChanges: EntryAddressChange[] = [];
  const addrUnknown: EntryAddressChange[] = [];
  const addrRetained: EntryAddressChange[] = [];

  for (let i = 0; i < baseMacCount; i++) {
    const mac = input.knownMacs[i] ?? null;
    const mc = input.macClassOf[i] ?? 0;
    for (let j = 0; j < ipCount; j++) {
      const cIp = input.canonicalIps[j];
      const verdict = input.gridVerdicts[mc * input.numIpClasses + (input.ipClassOf[j] ?? 0)];
      if (!cIp || !verdict) continue;
      const ipLabel = ipLabelOf(cIp);
      const address = formatDefaultObservedSlotAddress(mac, ipLabel, multiMacAxis, multiIp);
      pushVerdictEntry(verdict, { address, mac, ipLabel, before: verdict.before, after: verdict.after }, addrChanges, addrUnknown, addrRetained);
    }
  }
  appendRangeOnlyDefaultObserved(input, multiIp, addrChanges, addrUnknown, addrRetained);
  if (addrChanges.length > 0) {
    input.changed.push({ device: input.device, addresses: addrChanges, retained: addrRetained, unknownAddresses: addrUnknown });
  } else if (addrUnknown.length > 0) {
    input.unknown.push({ device: input.device, addresses: addrUnknown, retained: addrRetained, unknownAddresses: addrUnknown });
  }
}

function evaluateRangeOnlyDefaultVerdicts(
  ipClasses: readonly DeviceIpClass[],
  ipClassOf: Int32Array,
  rangeOnlyIpIndices: readonly number[] | null,
  env: DefaultChangeEnv,
  flags: { anyChanged: boolean; anyUnknown: boolean },
): (CachedDefaultVerdict | undefined)[] | null {
  if (!rangeOnlyIpIndices || rangeOnlyIpIndices.length === 0) return null;
  const rangeOnlyVerdicts = Array.from<CachedDefaultVerdict | undefined>({ length: ipClasses.length });
  for (const j of rangeOnlyIpIndices) {
    const ic = ipClassOf[j] ?? 0;
    const ipCls = ipClasses[ic];
    if (!ipCls || rangeOnlyVerdicts[ic] !== undefined) continue;
    const v = evalLeafDefaultNoMac(ipCls, true, env);
    rangeOnlyVerdicts[ic] = v;
    if (v.kind === "changed") flags.anyChanged = true;
    else if (v.kind === "unknown") flags.anyUnknown = true;
  }
  return rangeOnlyVerdicts;
}

interface DefaultObservedDeviceInput {
  device: SeenDevice;
  knownMacs: readonly string[];
  canonicalIps: readonly CachedParsedIp[];
  baseAllowUnconf: boolean;
  rangeOnlyIpIndices: readonly number[] | null;
  env: DefaultChangeEnv;
  changed: DefaultDeviceChange[];
  unknown: DefaultDeviceChange[];
}

function evaluateDefaultObservedDevice(input: DefaultObservedDeviceInput): void {
  const { device, knownMacs, canonicalIps, baseAllowUnconf, rangeOnlyIpIndices, env, changed, unknown } = input;
  const deviceMacRules = collectDeviceMacRules(knownMacs, env.compiled, env.admissions);
  const { ipClasses, ipClassOf, chainMacRules } = partitionDeviceIpClasses(canonicalIps, deviceMacRules, env.batchCache);
  const { macClasses, macClassOf } = partitionDeviceMacClasses(
    knownMacs,
    baseAllowUnconf,
    env.compiled,
    env.admissions,
    [env.curDefRule, env.nextDefRule],
    chainMacRules,
  );

  const gridVerdicts: CachedDefaultVerdict[] = [];
  const flags = { anyChanged: false, anyUnknown: false };
  for (const mCls of macClasses) {
    const macClient = mCls.macIdx >= 0 ? env.compiled.clients[mCls.macIdx] : undefined;
    const macNaming = macClient ? { index: mCls.macIdx, entry: macClient, matchedBy: "mac" as const } : null;
    for (const ipCls of ipClasses) {
      const verdict = evalDefaultGridCell(mCls, ipCls, macNaming, env);
      gridVerdicts.push(verdict);
      if (verdict.kind === "changed") flags.anyChanged = true;
      else if (verdict.kind === "unknown") flags.anyUnknown = true;
    }
  }

  const rangeOnlyVerdicts = evaluateRangeOnlyDefaultVerdicts(ipClasses, ipClassOf, rangeOnlyIpIndices, env, flags);
  if (!flags.anyChanged && !flags.anyUnknown) return;
  materializeDefaultObservedDevice({
    device,
    knownMacs,
    canonicalIps,
    macClassOf,
    ipClassOf,
    numIpClasses: ipClasses.length,
    gridVerdicts,
    rangeOnlyIpIndices,
    rangeOnlyVerdicts,
    changed,
    unknown,
  });
}

class DefaultChangeEvaluator {
  private readonly currentDefault: string | null | undefined;
  private readonly nextDefault: string | null;
  private readonly compiled: CompiledClients;
  private readonly admissions: CompiledAdmissions;
  private readonly batchCache: SelectionBatchCache;
  private readonly forest: CompiledPrefixForest;
  private readonly curDefRule: CompiledProfileAdmission | null;
  private readonly nextDefRule: CompiledProfileAdmission | null;
  private readonly assumeWithoutProfiles: boolean;
  private cachedNoMacSpaceAvail: { v4: V4Interval[]; v6: V6Interval[] } | null = null;
  private readonly macSpaceAvailCache = new Map<string, { v4: V4Interval[]; v6: V6Interval[] }>();
  private readonly missingAddrDefaultReachCache = new Map<string, "unreachable" | "possible" | "unknown">();

  constructor(
    currentDefault: string | null | undefined,
    nextDefault: string | null,
    clients: readonly ClientDef[],
    ctx?: SelectionContext,
  ) {
    this.currentDefault = currentDefault;
    this.nextDefault = nextDefault;
    this.compiled = compileClients(clients);
    this.admissions = new CompiledAdmissions(this.compiled, ctx);
    this.batchCache = new SelectionBatchCache(this.compiled, this.admissions, [currentDefault, nextDefault]);
    this.forest = getPrefixForest(this.compiled);
    this.curDefRule = currentDefault && this.admissions.hasProfiles() ? this.admissions.getRuleInfo(currentDefault) : null;
    this.nextDefRule = nextDefault && this.admissions.hasProfiles() ? this.admissions.getRuleInfo(nextDefault) : null;
    this.assumeWithoutProfiles = !ctx?.profiles && ctx?.assumeAdmittedWithoutProfiles === true;
  }

  private computeSpaceForMac(mac: string | null): { v4: V4Interval[]; v6: V6Interval[] } {
    return {
      v4: computeSpaceAvailFamily({
        nodes: this.forest.v4Nodes,
        roots: this.forest.v4Roots,
        fullSpace: [ALL_V4_INTERVAL],
        compiled: this.compiled,
        admissions: this.admissions,
        assumeWithoutProfiles: this.assumeWithoutProfiles,
        ops: V4_OPS,
        mac,
      }),
      v6: computeSpaceAvailFamily({
        nodes: this.forest.v6Nodes,
        roots: this.forest.v6Roots,
        fullSpace: NATIVE_V6_INTERVALS,
        compiled: this.compiled,
        admissions: this.admissions,
        assumeWithoutProfiles: this.assumeWithoutProfiles,
        ops: V6_OPS,
        mac,
      }),
    };
  }

  private getSpaceAvail(mac: string | null): { v4: V4Interval[]; v6: V6Interval[] } {
    if (mac === null) {
      this.cachedNoMacSpaceAvail ??= this.computeSpaceForMac(null);
      return this.cachedNoMacSpaceAvail;
    }
    let hit = this.macSpaceAvailCache.get(mac);
    if (!hit) {
      hit = this.computeSpaceForMac(mac);
      this.macSpaceAvailCache.set(mac, hit);
    }
    return hit;
  }

  private isFullSpaceCoveredWithoutProfiles(profileId: string): boolean {
    const v4Cov = isCoveredBySameProfileIdInSubtrees(
      { nodes: this.forest.v4Nodes, compiled: this.compiled, ops: V4_OPS, skipClientIndex: -1 },
      this.forest.v4Roots,
      [ALL_V4_INTERVAL],
      profileId,
    );
    if (!v4Cov) return false;
    return isCoveredBySameProfileIdInSubtrees(
      { nodes: this.forest.v6Nodes, compiled: this.compiled, ops: V6_OPS, skipClientIndex: -1 },
      this.forest.v6Roots,
      NATIVE_V6_INTERVALS,
      profileId,
    );
  }

  private checkMissingAddrDefaultFamilies(
    space: { v4: V4Interval[]; v6: V6Interval[] },
    macCheck: { rule: CompiledProfileAdmission | null; unknownNets: ReadonlySet<string> | null },
    defRule: CompiledProfileAdmission,
    mac: string | null,
    allowUnconfiguredMac: boolean,
  ): "unreachable" | "possible" | "unknown" {
    const availV4 =
      macCheck.rule && macCheck.rule.kind === "rules" ? V4_OPS.splitRule(space.v4, macCheck.rule).remaining : space.v4;
    const availV6 =
      macCheck.rule && macCheck.rule.kind === "rules" ? V6_OPS.splitRule(space.v6, macCheck.rule).remaining : space.v6;
    const remUnknownNets = subtractUnknownNetSets(defRule.unknownNetworkIds, macCheck.unknownNets);
    const v4Status = checkDefaultApplyInFamily(
      { nodes: this.forest.v4Nodes, compiled: this.compiled, ops: V4_OPS, skipClientIndex: -1, admissions: this.admissions },
      this.forest.v4Roots,
      availV4,
      defRule,
      mac,
      allowUnconfiguredMac,
      remUnknownNets,
    );
    if (v4Status === "possible") return "possible";
    const v6Status = checkDefaultApplyInFamily(
      { nodes: this.forest.v6Nodes, compiled: this.compiled, ops: V6_OPS, skipClientIndex: -1, admissions: this.admissions },
      this.forest.v6Roots,
      availV6,
      defRule,
      mac,
      allowUnconfiguredMac,
      remUnknownNets,
    );
    if (v6Status === "possible") return "possible";
    return v4Status === "unknown" || v6Status === "unknown" ? "unknown" : "unreachable";
  }

  private computeMissingAddrDefaultReach(
    mac: string | null,
    allowUnconfiguredMac: boolean,
    profileId: string,
  ): "unreachable" | "possible" | "unknown" {
    const macCheck = inspectMacClientBeforeDefault(mac, profileId, this.compiled, this.admissions);
    if (macCheck.unreachable) return "unreachable";
    if (!this.admissions.hasProfiles()) {
      return this.isFullSpaceCoveredWithoutProfiles(profileId) ? "unreachable" : "unknown";
    }
    const space = this.getSpaceAvail(mac);
    if (this.assumeWithoutProfiles) return space.v4.length > 0 || space.v6.length > 0 ? "possible" : "unreachable";
    const defRule = this.admissions.getRuleInfo(profileId);
    if (defRule === null || defRule.kind === "none") return "unreachable";
    return this.checkMissingAddrDefaultFamilies(space, macCheck, defRule, mac, allowUnconfiguredMac);
  }

  private canDefaultApplyAtMissingAddress(
    mac: string | null,
    allowUnconfiguredMac: boolean,
    profileId: string | null,
  ): "unreachable" | "possible" | "unknown" {
    if (!profileId) return "unreachable";
    const key = `${mac ?? ""}\0${allowUnconfiguredMac ? "1" : "0"}\0${profileId}`;
    const cached = this.missingAddrDefaultReachCache.get(key);
    if (cached !== undefined) return cached;
    const res = this.computeMissingAddrDefaultReach(mac, allowUnconfiguredMac, profileId);
    this.missingAddrDefaultReachCache.set(key, res);
    return res;
  }

  private isUnknownSlotRetained(
    mac: string | null,
    ip: ParsedIp | null,
    allowUnconfiguredMac: boolean,
    rangeMatches?: readonly RangeMatch[],
  ): boolean {
    if (this.currentDefault === undefined) return false;
    if (ip !== null) {
      const bf = evaluateAt(this.compiled, this.admissions, mac, ip, this.currentDefault, {
        skipUnknownExceptIndex: -1,
        allowUnconfiguredMac,
        rangeMatches,
      });
      const af = evaluateAt(this.compiled, this.admissions, mac, ip, this.nextDefault, {
        skipUnknownExceptIndex: -1,
        allowUnconfiguredMac,
        rangeMatches,
      });
      return bf.source !== "unknown" && af.source !== "unknown" && !outcomeChanged(bf, af);
    }
    return (
      this.canDefaultApplyAtMissingAddress(mac, allowUnconfiguredMac, this.currentDefault) === "unreachable" &&
      this.canDefaultApplyAtMissingAddress(mac, allowUnconfiguredMac, this.nextDefault) === "unreachable"
    );
  }

  private evaluateSlotDirect(
    mac: string | null,
    ip: ParsedIp | null,
    allowUnconfiguredMac: boolean,
    rangeMatches?: readonly RangeMatch[],
  ): CachedDefaultVerdict {
    const before = evaluateAt(this.compiled, this.admissions, mac, ip, this.currentDefault, { allowUnconfiguredMac, rangeMatches });
    const after = evaluateAt(this.compiled, this.admissions, mac, ip, this.nextDefault, { allowUnconfiguredMac, rangeMatches });
    if (before.source !== "unknown" && after.source !== "unknown") {
      return { kind: outcomeChanged(before, after) ? "changed" : "retained", before, after };
    }
    if (this.isUnknownSlotRetained(mac, ip, allowUnconfiguredMac, rangeMatches)) {
      return { kind: "retained", before, after };
    }
    return { kind: "unknown", before, after };
  }

  private evaluateAddresslessRangeOnlyVerdict(uncovered: UncoveredRangesSpec): CachedDefaultVerdict {
    const before = evaluateAddresslessRangeOnly(this.compiled, this.admissions, uncovered, this.currentDefault);
    const after = evaluateAddresslessRangeOnly(this.compiled, this.admissions, uncovered, this.nextDefault);
    if (before.source !== "unknown" && after.source !== "unknown") {
      return { kind: outcomeChanged(before, after) ? "changed" : "retained", before, after };
    }
    if (this.currentDefault !== undefined) {
      const bf = evaluateAddresslessRangeOnly(this.compiled, this.admissions, uncovered, this.currentDefault, { skipUnknownExceptIndex: -1 });
      const af = evaluateAddresslessRangeOnly(this.compiled, this.admissions, uncovered, this.nextDefault, { skipUnknownExceptIndex: -1 });
      if (bf.source !== "unknown" && af.source !== "unknown" && !outcomeChanged(bf, af)) {
        return { kind: "retained", before, after };
      }
    }
    return { kind: "unknown", before, after };
  }

  run(devices: readonly SeenDevice[]): DefaultChangeImpact {
    const env: DefaultChangeEnv = {
      currentDefault: this.currentDefault,
      nextDefault: this.nextDefault,
      compiled: this.compiled,
      admissions: this.admissions,
      batchCache: this.batchCache,
      curDefRule: this.curDefRule,
      nextDefRule: this.nextDefRule,
      evaluateSlotDirect: (mac, ip, allowUnconf, rangeMatches) => this.evaluateSlotDirect(mac, ip, allowUnconf, rangeMatches),
      evaluateAddresslessRangeOnlyVerdict: (uncov) => this.evaluateAddresslessRangeOnlyVerdict(uncov),
    };
    const changed: DefaultDeviceChange[] = [];
    const unknown: DefaultDeviceChange[] = [];
    for (const device of devices) {
      const knownMacs = deviceKnownMacs(device, this.compiled);
      const canonicalIps = this.batchCache.resolveCanonicalIps(device);
      const baseAllowUnconf = knownMacs.length === 0 && mayCarryUnconfiguredMac(device);
      const { rangeOnlyIpIndices, rangeOnlyUncovered } = collectDeviceRangeOnlyTargets(
        device.key,
        knownMacs,
        canonicalIps,
        this.compiled,
      );
      if (canonicalIps.length === 0) {
        evaluateDefaultAddresslessDevice(device, knownMacs, baseAllowUnconf, rangeOnlyUncovered, env, changed, unknown);
      } else {
        evaluateDefaultObservedDevice({
          device,
          knownMacs,
          canonicalIps,
          baseAllowUnconf,
          rangeOnlyIpIndices,
          env,
          changed,
          unknown,
        });
      }
    }
    return { changed, unknown };
  }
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
  return new DefaultChangeEvaluator(currentDefault, nextDefault, clients, ctx).run(devices);
}
