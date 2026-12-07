// Pure edge/core client-selection engine (relative imports only, shared by protection.ts, chooser.ts, tests and demo).
// Matches edge `dns::profiles::{Clients, Chooser}` and core `logs::protection::{naming_client, configured, range_clients}`.
import type { ClientDef, NetworkDef, ProfileDef, SeenDevice, SourceRef } from "../../api/types";
import {
  ALL_V4_COUNT,
  ALL_V4_INTERVAL,
  MAX_V6_VALUE,
  NATIVE_V6_COUNT,
  NATIVE_V6_INTERVALS,
  appendDisjointV4Intervals,
  appendDisjointV6Intervals,
  compareParsedIp,
  excludeMappedV6,
  formatIp,
  isAllNativeV6,
  mergeSortedV4Pieces,
  mergeSortedV6Pieces,
  mergeV4Intervals,
  mergeV6Intervals,
  normalizeMac,
  normalizeMacKey,
  parseIp,
  parseIpExact,
  parseRange,
  rangeContains,
  v4IntervalOf,
  v4PiecesContainPoint,
  v4PiecesContainRange,
  v4PiecesIntersect,
  v4SplitIntervals,
  v4SplitPieces,
  v4UnionSorted,
  v6IntervalOf,
  v6NativeIntervalsOf,
  v6PiecesContainPoint,
  v6PiecesContainRange,
  v6PiecesIntersect,
  v6SplitIntervals,
  v6SplitPieces,
  v6UnionSorted,
  type ParsedIp,
  type ParsedRange,
  type V4Interval,
  type V6Interval,
} from "../../lib/net";

export type DeviceIdentity = Pick<SeenDevice, "key" | "mac" | "addresses">;

export interface OwnedRange {
  net: ParsedRange;
  /** Original source_ips string on the owning client. */
  raw: string;
  index: number;
}

export interface V4PrefixBucket {
  prefixLen: number;
  mask: number;
  map: Map<number, OwnedRange>;
}

export interface V6PrefixBucket {
  prefixLen: number;
  shift: bigint;
  map: Map<bigint, OwnedRange>;
}

export interface V4ForestNode {
  id: number;
  range: OwnedRange;
  interval: V4Interval;
  parent: number;
  children: number[];
}

export interface V6ForestNode {
  id: number;
  range: OwnedRange;
  interval: V6Interval;
  parent: number;
  children: number[];
}

export interface CompiledPrefixForest {
  v4Nodes: V4ForestNode[];
  v6Nodes: V6ForestNode[];
  v4Roots: number[];
  v6Roots: number[];
  v4NodesByClient: Map<number, number[]>;
  v6NodesByClient: Map<number, number[]>;
}

export interface CompiledClients {
  clients: readonly ClientDef[];
  /** First client index by non-empty name (for O(1) retained logged client lookups). */
  indexByName: Map<string, number>;
  /** Normalized MAC -> index of the first client listing it. */
  macOwner: Map<string, number>;
  /** Owned canonical prefixes: each canonical prefix belongs solely to its first owner, even if names-only. */
  ranges: OwnedRange[];
  /** Owned canonical prefixes grouped by owning client index. */
  ownedRangesByClient: Map<number, ParsedRange[]>;
  /** Owned ranges indexed by IPv4 prefix length (descending) for O(<=33) lookups. */
  v4Buckets: V4PrefixBucket[];
  /** Owned ranges indexed by IPv6 prefix length (descending) for O(<=129) lookups. */
  v6Buckets: V6PrefixBucket[];
  /** Per client name: all its parsed MACs and ranges (for `admitted_sources` `{ client }` refs). */
  membersByName: Map<string, { macs: Set<string>; ranges: ParsedRange[] }>;
  /** Cached CIDR prefix forest, built lazily on first fallthrough analysis. */
  prefixForest?: CompiledPrefixForest;
  /** Lazily cached uncovered native IPv4/IPv6 intervals owned by each client index. */
  uncoveredRangeByClient?: Map<number, { v4: V4Interval[]; v6: V6Interval[] }>;
}

/** The network address of a parsed CIDR range as a discriminated `ParsedIp`. */
export function networkIpOf(r: ParsedRange): ParsedIp {
  if (r.family === 4) {
    return { family: 4, value: typeof r.network === "number" ? r.network : Number(r.network) };
  }
  return { family: 6, value: typeof r.network === "bigint" ? r.network : BigInt(r.network) };
}

/** Whether two CIDR ranges share at least one address (same family and one contains the other's network address). */
export function rangesIntersect(a: ParsedRange, b: ParsedRange): boolean {
  if (a.family !== b.family) return false;
  return rangeContains(a, networkIpOf(b)) || rangeContains(b, networkIpOf(a));
}

function getOrCreateMap<K, V>(map: Map<K, Map<V, OwnedRange>>, key: K): Map<V, OwnedRange> {
  let bucket = map.get(key);
  if (!bucket) {
    bucket = new Map<V, OwnedRange>();
    map.set(key, bucket);
  }
  return bucket;
}

function getOrCreateSet<K, V>(map: Map<K, Set<V>>, key: K): Set<V> {
  let set = map.get(key);
  if (!set) {
    set = new Set<V>();
    map.set(key, set);
  }
  return set;
}

function registerClientMacs(
  clientIndex: number,
  rawMacs: readonly string[] | undefined,
  macOwner: Map<string, number>,
  memberMacs: Set<string>,
): void {
  for (const m of rawMacs ?? []) {
    const norm = normalizeMac(m);
    if (!norm) continue;
    if (!macOwner.has(norm)) macOwner.set(norm, clientIndex);
    memberMacs.add(norm);
  }
}

interface RangeRegistrationAcc {
  seenPrefixes: Set<string>;
  ranges: OwnedRange[];
  ownedRangesByClient: Map<number, ParsedRange[]>;
  v4Maps: Map<number, Map<number, OwnedRange>>;
  v6Maps: Map<number, Map<bigint, OwnedRange>>;
}

function recordUniqueOwnedRange(
  clientIndex: number,
  raw: string,
  net: ParsedRange,
  acc: RangeRegistrationAcc,
): void {
  const ownedEntry: OwnedRange = { net, raw, index: clientIndex };
  acc.ranges.push(ownedEntry);
  const owned = acc.ownedRangesByClient.get(clientIndex);
  if (owned) owned.push(net);
  else acc.ownedRangesByClient.set(clientIndex, [ownedEntry.net]);
  if (net.family === 4) {
    const netNum = typeof net.network === "number" ? net.network : Number(net.network);
    getOrCreateMap(acc.v4Maps, net.prefixLen).set(netNum, ownedEntry);
  } else {
    const netBig = typeof net.network === "bigint" ? net.network : BigInt(net.network);
    getOrCreateMap(acc.v6Maps, net.prefixLen).set(netBig, ownedEntry);
  }
}

function registerClientRanges(
  clientIndex: number,
  rawRanges: readonly string[] | undefined,
  memberRanges: ParsedRange[],
  acc: RangeRegistrationAcc,
): void {
  for (const r of rawRanges ?? []) {
    const net = parseRange(r);
    if (!net) continue;
    if (!acc.seenPrefixes.has(net.key)) {
      acc.seenPrefixes.add(net.key);
      recordUniqueOwnedRange(clientIndex, r, net, acc);
    }
    memberRanges.push(net);
  }
}

function buildSortedV4Buckets(v4Maps: Map<number, Map<number, OwnedRange>>): V4PrefixBucket[] {
  return [...v4Maps.entries()]
    .sort((a, b) => b[0] - a[0])
    .map(([prefixLen, map]) => ({
      prefixLen,
      mask: prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0,
      map,
    }));
}

function buildSortedV6Buckets(v6Maps: Map<number, Map<bigint, OwnedRange>>): V6PrefixBucket[] {
  return [...v6Maps.entries()]
    .sort((a, b) => b[0] - a[0])
    .map(([prefixLen, map]) => ({
      prefixLen,
      shift: BigInt(128 - prefixLen),
      map,
    }));
}

/** Builds edge-compatible MAC and canonical-prefix ownership tables in list order. */
export function compileClients(clients: readonly ClientDef[]): CompiledClients {
  const indexByName = new Map<string, number>();
  const macOwner = new Map<string, number>();
  const membersByName = new Map<string, { macs: Set<string>; ranges: ParsedRange[] }>();
  const acc: RangeRegistrationAcc = {
    seenPrefixes: new Set<string>(),
    ranges: [],
    ownedRangesByClient: new Map<number, ParsedRange[]>(),
    v4Maps: new Map<number, Map<number, OwnedRange>>(),
    v6Maps: new Map<number, Map<bigint, OwnedRange>>(),
  };

  for (let i = 0; i < clients.length; i++) {
    const c = clients[i];
    if (!c) continue;
    const memberKey = c.name ?? "";
    if (memberKey && !indexByName.has(memberKey)) indexByName.set(memberKey, i);
    let member = membersByName.get(memberKey);
    if (!member) {
      member = { macs: new Set<string>(), ranges: [] };
      membersByName.set(memberKey, member);
    }
    registerClientMacs(i, c.macs, macOwner, member.macs);
    registerClientRanges(i, c.source_ips, member.ranges, acc);
  }

  return {
    clients,
    indexByName,
    macOwner,
    ranges: acc.ranges,
    ownedRangesByClient: acc.ownedRangesByClient,
    v4Buckets: buildSortedV4Buckets(acc.v4Maps),
    v6Buckets: buildSortedV6Buckets(acc.v6Maps),
    membersByName,
  };
}

/** Lightweight prefix-length hash index for matching an IP against an arbitrary range list in O(<=33 / <=129). */
export interface RangePrefixIndex {
  bestPrefixLen(ip: ParsedIp): number;
}

function matchBestPrefixLen(
  ip: ParsedIp,
  v4Buckets: readonly { prefixLen: number; mask: number; set: Set<number> }[],
  v6Buckets: readonly { prefixLen: number; shift: bigint; set: Set<bigint> }[],
): number {
  if (ip.family === 4) {
    const v = ip.value;
    for (const b of v4Buckets) {
      if (b.set.has((v & b.mask) >>> 0)) return b.prefixLen;
    }
    return -1;
  }
  const v = ip.value;
  for (const b of v6Buckets) {
    const key = b.prefixLen === 0 ? 0n : (v >> b.shift) << b.shift;
    if (b.set.has(key)) return b.prefixLen;
  }
  return -1;
}

export function buildRangePrefixIndex(ranges: readonly ParsedRange[]): RangePrefixIndex {
  const v4Maps = new Map<number, Set<number>>();
  const v6Maps = new Map<number, Set<bigint>>();
  for (const r of ranges) {
    if (r.family === 4) {
      const netNum = typeof r.network === "number" ? r.network : Number(r.network);
      getOrCreateSet(v4Maps, r.prefixLen).add(netNum);
    } else {
      const netBig = typeof r.network === "bigint" ? r.network : BigInt(r.network);
      getOrCreateSet(v6Maps, r.prefixLen).add(netBig);
    }
  }
  const v4Buckets = [...v4Maps.entries()]
    .sort((a, b) => b[0] - a[0])
    .map(([prefixLen, set]) => ({
      prefixLen,
      mask: prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0,
      set,
    }));
  const v6Buckets = [...v6Maps.entries()]
    .sort((a, b) => b[0] - a[0])
    .map(([prefixLen, set]) => ({
      prefixLen,
      shift: BigInt(128 - prefixLen),
      set,
    }));
  return {
    bestPrefixLen(ip: ParsedIp): number {
      return matchBestPrefixLen(ip, v4Buckets, v6Buckets);
    },
  };
}

function compareV6Preorder(
  a: { range: OwnedRange; interval: V6Interval },
  b: { range: OwnedRange; interval: V6Interval },
): number {
  if (a.interval.lo < b.interval.lo) return -1;
  if (a.interval.lo > b.interval.lo) return 1;
  return a.range.net.prefixLen - b.range.net.prefixLen;
}

function popNonEnclosingAncestors(
  stack: number[],
  nodes: readonly { interval: { hi: number | bigint } }[],
  itemHi: number | bigint,
): number {
  while (stack.length > 0) {
    const topIdx = stack[stack.length - 1];
    const topNode = topIdx !== undefined ? nodes[topIdx] : undefined;
    if (topNode && topNode.interval.hi < itemHi) stack.pop();
    else break;
  }
  return stack.length > 0 ? (stack[stack.length - 1] ?? -1) : -1;
}

function buildFamilyPrefixForest<I extends { lo: number | bigint; hi: number | bigint }>(
  raw: readonly { range: OwnedRange; interval: I }[],
): {
  nodes: { id: number; range: OwnedRange; interval: I; parent: number; children: number[] }[];
  roots: number[];
  nodesByClient: Map<number, number[]>;
} {
  const nodes: { id: number; range: OwnedRange; interval: I; parent: number; children: number[] }[] = [];
  const roots: number[] = [];
  const nodesByClient = new Map<number, number[]>();
  const stack: number[] = [];
  for (let i = 0; i < raw.length; i++) {
    const item = raw[i];
    if (!item) continue;
    const parent = popNonEnclosingAncestors(stack, nodes, item.interval.hi);
    nodes.push({ id: i, range: item.range, interval: item.interval, parent, children: [] });
    if (parent >= 0) nodes[parent]?.children.push(i);
    else roots.push(i);
    const list = nodesByClient.get(item.range.index);
    if (list) list.push(i);
    else nodesByClient.set(item.range.index, [i]);
    stack.push(i);
  }
  return { nodes, roots, nodesByClient };
}

/** Builds (and caches) the CIDR prefix forest over all owned ranges in `O(R log R)`. */
export function getPrefixForest(compiled: CompiledClients): CompiledPrefixForest {
  if (compiled.prefixForest) return compiled.prefixForest;

  const v4Raw: { range: OwnedRange; interval: V4Interval }[] = [];
  const v6Raw: { range: OwnedRange; interval: V6Interval }[] = [];
  for (const r of compiled.ranges) {
    if (r.net.family === 4) v4Raw.push({ range: r, interval: v4IntervalOf(r.net) });
    else v6Raw.push({ range: r, interval: v6IntervalOf(r.net) });
  }

  // Sort in preorder: ascending `lo`, then ascending `prefixLen` (strictly enclosing parents precede children).
  v4Raw.sort((a, b) => a.interval.lo - b.interval.lo || a.range.net.prefixLen - b.range.net.prefixLen);
  v6Raw.sort(compareV6Preorder);

  const v4 = buildFamilyPrefixForest(v4Raw);
  const v6 = buildFamilyPrefixForest(v6Raw);

  compiled.prefixForest = {
    v4Nodes: v4.nodes,
    v6Nodes: v6.nodes,
    v4Roots: v4.roots,
    v6Roots: v6.roots,
    v4NodesByClient: v4.nodesByClient,
    v6NodesByClient: v6.nodesByClient,
  };
  return compiled.prefixForest;
}

function collectUncoveredV4ForClient(forest: CompiledPrefixForest, clientIndex: number): V4Interval[] {
  const rawV4: V4Interval[] = [];
  for (const nodeId of forest.v4NodesByClient.get(clientIndex) ?? []) {
    const node = forest.v4Nodes[nodeId];
    if (!node) continue;
    if (node.children.length === 0) {
      rawV4.push(node.interval);
      continue;
    }
    const childIvs: V4Interval[] = [];
    for (const cid of node.children) {
      const ch = forest.v4Nodes[cid];
      if (ch) childIvs.push(ch.interval);
    }
    const rem = v4SplitIntervals([node.interval], mergeV4Intervals(childIvs)).remaining;
    for (const iv of rem) rawV4.push(iv);
  }
  return rawV4.length > 1 ? mergeV4Intervals(rawV4) : rawV4;
}

function collectChildNativeV6(forest: CompiledPrefixForest, children: readonly number[]): V6Interval[] {
  const childIvs: V6Interval[] = [];
  for (const cid of children) {
    const ch = forest.v6Nodes[cid];
    if (!ch) continue;
    for (const iv of excludeMappedV6([ch.interval])) childIvs.push(iv);
  }
  return childIvs;
}

function collectUncoveredV6ForClient(forest: CompiledPrefixForest, clientIndex: number): V6Interval[] {
  const rawV6: V6Interval[] = [];
  for (const nodeId of forest.v6NodesByClient.get(clientIndex) ?? []) {
    const node = forest.v6Nodes[nodeId];
    if (!node) continue;
    const uNative = excludeMappedV6([node.interval]);
    if (uNative.length === 0) continue;
    if (node.children.length === 0) {
      rawV6.push(...uNative);
      continue;
    }
    const childIvs = collectChildNativeV6(forest, node.children);
    const rem = childIvs.length > 0 ? v6SplitIntervals(uNative, mergeV6Intervals(childIvs)).remaining : uNative;
    rawV6.push(...rem);
  }
  return rawV6.length > 1 ? mergeV6Intervals(rawV6) : rawV6;
}

/**
 * Uncovered native IPv4 and IPv6 intervals where `clientIndex` is the winning (most specific)
 * owned range owner, cached lazily per client index on `compiled`.
 */
export function uncoveredOwnedRangesForClient(
  compiled: CompiledClients,
  clientIndex: number,
): { v4: V4Interval[]; v6: V6Interval[] } {
  if (!compiled.ownedRangesByClient.has(clientIndex)) return { v4: [], v6: [] };
  let cache = compiled.uncoveredRangeByClient;
  if (!cache) {
    cache = new Map();
    compiled.uncoveredRangeByClient = cache;
  }
  const hit = cache.get(clientIndex);
  if (hit) return hit;

  const forest = getPrefixForest(compiled);
  const res = {
    v4: collectUncoveredV4ForClient(forest, clientIndex),
    v6: collectUncoveredV6ForClient(forest, clientIndex),
  };
  cache.set(clientIndex, res);
  return res;
}

/** Whether `clientIndex` owns at least one native IPv4 or IPv6 address not covered by a more specific range. */
export function hasUncoveredOwnedRange(compiled: CompiledClients, clientIndex: number): boolean {
  const res = uncoveredOwnedRangesForClient(compiled, clientIndex);
  return res.v4.length > 0 || res.v6.length > 0;
}

export interface RangeMatch {
  index: number;
  prefixLen: number;
  range: string;
}

/**
 * Distinct clients whose owned canonical prefixes contain `ip`, ordered most specific prefix first,
 * ties by list order (matching edge `Clients::range_clients` and core `protection::range_clients`).
 * Uses prefix-length hash buckets (`O(<=33)` IPv4 / `O(<=129)` IPv6) rather than scanning all ranges.
 */
export function rangeMatchesForIp(compiled: CompiledClients, ip: ParsedIp): RangeMatch[] {
  const out: RangeMatch[] = [];
  const seenClient = new Set<number>();
  if (ip.family === 4) {
    const v = ip.value;
    for (const b of compiled.v4Buckets) {
      const hit = b.map.get((v & b.mask) >>> 0);
      if (hit && !seenClient.has(hit.index)) {
        seenClient.add(hit.index);
        out.push({ index: hit.index, prefixLen: b.prefixLen, range: hit.raw });
      }
    }
    return out;
  }
  const v = ip.value;
  for (const b of compiled.v6Buckets) {
    const key = b.prefixLen === 0 ? 0n : (v >> b.shift) << b.shift;
    const hit = b.map.get(key);
    if (hit && !seenClient.has(hit.index)) {
      seenClient.add(hit.index);
      out.push({ index: hit.index, prefixLen: b.prefixLen, range: hit.raw });
    }
  }
  return out;
}

/** The device's own normalized MAC address, never misreading an IPv6 address or client name as one. */
export function deviceMac(device: Pick<DeviceIdentity, "key" | "mac">): string | null {
  if (device.mac) return normalizeMac(device.mac);
  return normalizeMacKey(device.key);
}

function appendNormalizedMacs(rawMacs: readonly string[], out: string[]): void {
  for (const raw of rawMacs) {
    const m = normalizeMac(raw);
    if (m && !out.includes(m)) out.push(m);
  }
}

function compiledNamedClientMacs(deviceKey: string, compiled: CompiledClients | undefined): string[] {
  if (!compiled) return [];
  const retainedKey = retainedLoggedClient(deviceKey);
  const namedIdx = retainedKey !== null ? compiled.indexByName.get(retainedKey) : undefined;
  const namedMacs = namedIdx !== undefined ? compiled.clients[namedIdx]?.macs : undefined;
  if (!namedMacs || namedMacs.length === 0) return [];
  const out: string[] = [];
  appendNormalizedMacs(namedMacs, out);
  return out;
}

/**
 * All authoritative known MACs of a seen device (normalized, deduplicated, in deterministic order).
 * When `compiled` is supplied and `device.key` is a retained client name, reads the full saved
 * client entry's MAC list from `compiled` (avoiding `/devices`'s 16-MAC row cap). Always excludes
 * "seen at its address" hints on address-keyed devices (`device.mac == null`).
 */
export function deviceKnownMacs(
  device: Pick<DeviceIdentity, "key" | "mac"> & { macs?: readonly string[] },
  compiled?: CompiledClients,
): string[] {
  const out: string[] = [];
  const primary = deviceMac(device);
  if (primary) out.push(primary);
  if (device.mac !== null && device.mac !== undefined && device.macs) {
    appendNormalizedMacs(device.macs, out);
  }
  const fromCompiled = compiledNamedClientMacs(device.key, compiled);
  if (fromCompiled.length > 0) appendNormalizedMacs(fromCompiled, out);
  return out;
}

/**
 * The client name actually retained in the query log for `deviceKey`, or `null` when the log keyed
 * the device by MAC address or IP address. Unlike `Device.client` (which core derives from today's
 * client list in list order), `deviceKey` preserves the retained log identity.
 */
export function retainedLoggedClient(deviceKey: string | null | undefined): string | null {
  if (!deviceKey) return null;
  if (normalizeMacKey(deviceKey) !== null) return null;
  if (parseIpExact(deviceKey) !== null) return null;
  return deviceKey;
}

export interface DeviceEvalSlot {
  mac: string | null;
  ip: ParsedIp | null;
  /** Canonical IP label, or null when the device has no observed IP address. */
  ipLabel: string | null;
  /**
   * Display label for this `(mac, ip)` evaluation slot:
   * - Single-MAC (without a range-only path) or MAC-less devices: `ipLabel`.
   * - Multi-MAC devices or MAC+range devices with a feasible range-only path:
   *   `mac` (or `"without MAC"` for the range-only path), with ` at ${ipLabel}` when multi-IP.
   */
  slotLabel: string | null;
  /** Whether this slot can carry an unconfigured MAC (MAC-less named client or range-only path). */
  allowUnconfiguredMac: boolean;
  /** True when this slot is the MAC-less / unconfigured-MAC range path of a named client that also lists MACs. */
  rangeOnly?: boolean;
  /** Uncovered native intervals of the named client when `rangeOnly` is true and `ip === null`. */
  uncoveredRanges?: { v4: readonly V4Interval[]; v6: readonly V6Interval[] };
}

function collectRangeOnlyTargets(
  deviceKey: string,
  knownMacCount: number,
  canonicalIps: readonly CanonicalAddress[],
  compiled: CompiledClients | undefined,
): { rangeOnlyIps: (CanonicalAddress | null)[]; uncoveredRanges?: { v4: readonly V4Interval[]; v6: readonly V6Interval[] } } {
  if (!compiled || knownMacCount === 0) return { rangeOnlyIps: [] };
  const retainedKey = retainedLoggedClient(deviceKey);
  const namedIdx = retainedKey !== null ? compiled.indexByName.get(retainedKey) : undefined;
  if (namedIdx === undefined || !compiled.ownedRangesByClient.has(namedIdx)) return { rangeOnlyIps: [] };
  if (canonicalIps.length > 0) {
    const rangeOnlyIps = canonicalIps.filter((ipSlot) => rangeMatchesForIp(compiled, ipSlot.ip)[0]?.index === namedIdx);
    return { rangeOnlyIps };
  }
  const uncov = uncoveredOwnedRangesForClient(compiled, namedIdx);
  if (uncov.v4.length > 0 || uncov.v6.length > 0) {
    return { rangeOnlyIps: [null], uncoveredRanges: uncov };
  }
  return { rangeOnlyIps: [] };
}

function formatEvalSlotLabel(mac: string | null, ipLabel: string | null, multiMacAxis: boolean, multiIp: boolean): string | null {
  if (!multiMacAxis) return ipLabel;
  if (multiIp && ipLabel !== null) return `${mac} at ${ipLabel}`;
  return mac;
}

function appendBaseEvalSlots(
  macs: readonly (string | null)[],
  ips: readonly (CanonicalAddress | null)[],
  multiMacAxis: boolean,
  multiIp: boolean,
  baseAllowUnconf: boolean,
  slots: DeviceEvalSlot[],
): void {
  for (const mac of macs) {
    for (const ipSlot of ips) {
      const ip = ipSlot?.ip ?? null;
      const ipLabel = ipSlot?.label ?? null;
      slots.push({
        mac,
        ip,
        ipLabel,
        slotLabel: formatEvalSlotLabel(mac, ipLabel, multiMacAxis, multiIp),
        allowUnconfiguredMac: mac === null ? baseAllowUnconf : false,
      });
    }
  }
}

/**
 * Expands a device into every feasible `(known MAC, canonical IP)` evaluation slot, plus feasible
 * range-only (`without MAC`) slots when `compiled` is provided and `device.key` is a retained
 * client name owning both MACs and a winning source range at the observed address(es) (or an
 * uncovered owned range when addressless).
 */
export function deviceEvalSlots(
  device: Pick<DeviceIdentity, "key" | "mac" | "addresses"> & { macs?: readonly string[] },
  compiled?: CompiledClients,
): {
  knownMacs: string[];
  canonicalIps: CanonicalAddress[];
  slots: DeviceEvalSlot[];
} {
  const knownMacs = deviceKnownMacs(device, compiled);
  const canonicalIps = canonicalDeviceIps(device);
  const baseAllowUnconf = knownMacs.length === 0 && mayCarryUnconfiguredMac(device);
  const { rangeOnlyIps, uncoveredRanges } = collectRangeOnlyTargets(device.key, knownMacs.length, canonicalIps, compiled);

  const macs: (string | null)[] = knownMacs.length > 0 ? knownMacs : [null];
  const ips: (CanonicalAddress | null)[] = canonicalIps.length > 0 ? canonicalIps : [null];
  const multiMacAxis = knownMacs.length > 1 || rangeOnlyIps.length > 0;
  const multiIp = canonicalIps.length > 1;
  const slots: DeviceEvalSlot[] = [];
  appendBaseEvalSlots(macs, ips, multiMacAxis, multiIp, baseAllowUnconf, slots);
  for (const ipSlot of rangeOnlyIps) {
    const ip = ipSlot?.ip ?? null;
    const ipLabel = ipSlot?.label ?? null;
    const slotLabel = multiIp && ipLabel !== null ? `without MAC at ${ipLabel}` : "without MAC";
    slots.push({
      mac: null,
      ip,
      ipLabel,
      slotLabel,
      allowUnconfiguredMac: true,
      rangeOnly: true,
      ...(uncoveredRanges ? { uncoveredRanges } : {}),
    });
  }
  return { knownMacs, canonicalIps, slots };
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

export interface CompiledProfileAdmission {
  kind: "all" | "none" | "rules";
  /** Shared sorted disjoint IPv4 interval pieces admitted by this profile (never duplicates shared large sources). */
  v4Pieces: readonly (readonly V4Interval[])[];
  /** Shared sorted disjoint native IPv6 interval pieces (`::ffff:0:0/96` excluded). */
  v6Pieces: readonly (readonly V6Interval[])[];
  /** Shared MAC sets admitted by this profile (never duplicates shared large MAC banks across profiles). */
  macPieces: readonly ReadonlySet<string>[];
  /** Sum of piece sizes across `macPieces` (O(1) non-empty check and iteration upper bound). */
  macUpperBound: number;
  /** Coalesced, sorted, disjoint IPv4 intervals (lazily materialized on demand while sharing unmerged interval objects). */
  readonly v4Intervals: readonly V4Interval[];
  /** Coalesced, sorted, disjoint native IPv6 intervals (lazily materialized on demand while sharing unmerged interval objects). */
  readonly v6Intervals: readonly V6Interval[];
  /** Combined MAC set (lazily materialized on demand and shared across identical MAC-source sets). */
  readonly macs: ReadonlySet<string>;
  admitsAllV4: boolean;
  admitsAllV6: boolean;
  hasUnknownNetworks: boolean;
  /** Canonical deduplicated `admitted_sources` keys (e.g. `c:<name>`, `n:<id>`) for exact subsumption even with unread networks. */
  canonicalRefKeys?: ReadonlySet<string>;
  /** Unread network IDs referenced by this rule (empty when networks are loaded or unused). */
  unknownNetworkIds: ReadonlySet<string>;
  /** Lazily cached check for at least one MAC in `macPieces` not owned by any client entry. */
  hasUnconfiguredMac?: boolean;
  /** Lazily cached per-piece unconfigured MAC sets (shares unconfigured subsets across profiles). */
  unconfiguredMacPieces?: readonly ReadonlySet<string>[];
  /** Lazily cached set of MACs in `macPieces` not owned by any client entry. */
  unconfiguredMacs?: Set<string>;
}

/** Whether any shared MAC piece in `rule.macPieces` contains normalized `mac`. */
export function ruleHasMac(rule: CompiledProfileAdmission, mac: string): boolean {
  for (const piece of rule.macPieces) {
    if (piece.has(mac)) return true;
  }
  return false;
}

interface ParsedSourcePiece {
  v4Intervals: readonly V4Interval[];
  v4Count: number;
  v6Intervals: readonly V6Interval[];
  v6Count: bigint;
  macs: ReadonlySet<string>;
}

const EMPTY_V4_INTERVALS: readonly V4Interval[] = [];
const EMPTY_V6_INTERVALS: readonly V6Interval[] = [];
const EMPTY_V4_PIECES: readonly (readonly V4Interval[])[] = [];
const EMPTY_V6_PIECES: readonly (readonly V6Interval[])[] = [];
const EMPTY_MAC_PIECES: readonly ReadonlySet<string>[] = [];
const ALL_V4_INTERVALS: readonly V4Interval[] = [ALL_V4_INTERVAL];
const ALL_V4_PIECES: readonly (readonly V4Interval[])[] = [ALL_V4_INTERVALS];
const NATIVE_V6_PIECES: readonly (readonly V6Interval[])[] = [NATIVE_V6_INTERVALS];
const EMPTY_MAC_SET: ReadonlySet<string> = new Set();
const EMPTY_SOURCE_PIECE: ParsedSourcePiece = {
  v4Intervals: EMPTY_V4_INTERVALS,
  v4Count: 0,
  v6Intervals: EMPTY_V6_INTERVALS,
  v6Count: 0n,
  macs: EMPTY_MAC_SET,
};
const EVERYONE_SOURCE_PIECE: ParsedSourcePiece = {
  v4Intervals: ALL_V4_INTERVALS,
  v4Count: ALL_V4_COUNT,
  v6Intervals: NATIVE_V6_INTERVALS,
  v6Count: NATIVE_V6_COUNT,
  macs: EMPTY_MAC_SET,
};
/** Minimum interval count at which a shared piece is kept as a separate reference instead of merged with small pieces. */
const SHARED_PIECE_THRESHOLD = 64;

function countV4Intervals(ivs: readonly V4Interval[]): number {
  let total = 0;
  for (const iv of ivs) total += iv.hi - iv.lo + 1;
  return total;
}

function countV6Intervals(ivs: readonly V6Interval[]): bigint {
  let total = 0n;
  for (const iv of ivs) total += iv.hi - iv.lo + 1n;
  return total;
}

function isAllV4Intervals(ivs: readonly V4Interval[]): boolean {
  return ivs.length === 1 && ivs[0]?.lo === ALL_V4_INTERVAL.lo && ivs[0].hi === ALL_V4_INTERVAL.hi;
}

const DENY_ALL_RULE: CompiledProfileAdmission = {
  kind: "none",
  v4Pieces: EMPTY_V4_PIECES,
  v6Pieces: EMPTY_V6_PIECES,
  macPieces: EMPTY_MAC_PIECES,
  macUpperBound: 0,
  v4Intervals: EMPTY_V4_INTERVALS,
  v6Intervals: EMPTY_V6_INTERVALS,
  macs: EMPTY_MAC_SET,
  admitsAllV4: false,
  admitsAllV6: false,
  hasUnknownNetworks: false,
  unknownNetworkIds: EMPTY_MAC_SET,
  hasUnconfiguredMac: false,
};

export interface MissingAddressRangeIndex {
  /** Up to 2 distinct profiles reachable by IP on unshadowed owned ranges. */
  ipProfiles: string[];
  /** Up to 2 distinct profiles reachable via an unconfigured MAC on unshadowed owned ranges. */
  unconfMacProfiles: string[];
  /** Deduplicated profiles with MAC rules on unshadowed owned ranges (avoids per-client MAC-set expansion). */
  macReachableProfiles: string[];
  /** True if any unshadowed MAC-admitting range node has an enclosing ancestor range. */
  hasMacNodeWithAncestors: boolean;
  /** Unshadowed range clients whose admission could not be determined because profiles/networks are unread. */
  unknowns: { index: number; profile: string; cause: "profiles" | "networks" }[];
}

interface MissingAddressMacSummary {
  ipProfiles: string[];
  unknowns: { index: number; profile: string; cause: "profiles" | "networks" }[];
}

function recordProfileRefStats(
  refs: readonly SourceRef[],
  mix: number,
  stats: Map<string, { count: number; xor: number; sum: number }>,
): void {
  const seen = new Set<string>();
  for (const ref of refs) {
    const key = "client" in ref ? `c:${ref.client}` : `n:${ref.network}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const cur = stats.get(key);
    if (cur) {
      cur.count += 1;
      cur.xor = (cur.xor ^ mix) >>> 0;
      cur.sum = (cur.sum + mix) >>> 0;
    } else {
      stats.set(key, { count: 1, xor: mix, sum: mix });
    }
  }
}

function populateRefCooccurrenceGroups(
  profiles: readonly ProfileDef[],
  out: Map<string, string>,
): void {
  const stats = new Map<string, { count: number; xor: number; sum: number }>();
  for (let pIdx = 0; pIdx < profiles.length; pIdx++) {
    const refs = profiles[pIdx]?.admitted_sources ?? DEFAULT_SOURCES;
    if (refs.length === 0) continue;
    recordProfileRefStats(refs, Math.imul(pIdx + 1, 0x9e3779b1) >>> 0, stats);
  }
  for (const [key, st] of stats) {
    out.set(key, st.count === 1 ? "u" : `s:${st.count}:${st.xor}:${st.sum}`);
  }
}

function setContainsAll<T>(superset: ReadonlySet<T>, subset: ReadonlySet<T>): boolean {
  for (const item of subset) {
    if (!superset.has(item)) return false;
  }
  return true;
}

function macInAnyPiece(mac: string, pieces: readonly ReadonlySet<string>[]): boolean {
  for (const piece of pieces) {
    if (piece.has(mac)) return true;
  }
  return false;
}

function allUnconfPiecesCovered(
  targetUnconfPieces: readonly ReadonlySet<string>[],
  coveredPieceSet: ReadonlySet<ReadonlySet<string>>,
  coveredPieces: readonly ReadonlySet<string>[],
): boolean {
  for (const tp of targetUnconfPieces) {
    if (coveredPieceSet.has(tp)) continue;
    for (const m of tp) {
      if (!macInAnyPiece(m, coveredPieces)) return false;
    }
  }
  return true;
}

function ownedV4IntersectsPieces(ownedRanges: readonly ParsedRange[], pieces: readonly (readonly V4Interval[])[]): boolean {
  const ownedV4: V4Interval[] = [];
  for (const o of ownedRanges) {
    if (o.family === 4) ownedV4.push(v4IntervalOf(o));
  }
  return ownedV4.length > 0 && v4PiecesIntersect(pieces, mergeV4Intervals(ownedV4));
}

function ownedV6IntersectsPieces(ownedRanges: readonly ParsedRange[], pieces: readonly (readonly V6Interval[])[]): boolean {
  const ownedV6: V6Interval[] = [];
  for (const o of ownedRanges) {
    if (o.family !== 6) continue;
    for (const iv of v6NativeIntervalsOf(o)) ownedV6.push(iv);
  }
  return ownedV6.length > 0 && v6PiecesIntersect(pieces, mergeV6Intervals(ownedV6));
}

function findEligibleUnknownFallback(
  unknowns: readonly { index: number; profile: string; cause: "profiles" | "networks" }[],
  defaultProfileId: string | null,
  skipOtherUnknown: number | undefined,
): { kind: "unknown"; cause: "profiles" | "networks"; profile: string; index: number } | null {
  for (const u of unknowns) {
    if (defaultProfileId !== null && u.profile === defaultProfileId) continue;
    if (skipOtherUnknown === undefined || u.index === skipOtherUnknown) {
      return { kind: "unknown", cause: u.cause, profile: u.profile, index: u.index };
    }
  }
  return null;
}

function pushUpToTwoDistinct(arr: string[], pid: string): void {
  if (arr.length < 2 && !arr.includes(pid)) arr.push(pid);
}

function compareSourceRefKey(a: { key: string }, b: { key: string }): number {
  if (a.key < b.key) return -1;
  if (a.key > b.key) return 1;
  return 0;
}

function canonicalizeSourceRefs(refs: readonly SourceRef[]): { refKeysSet: Set<string>; canonicalRefs: { key: string; ref: SourceRef }[] } {
  const refKeysSet = new Set<string>();
  const canonicalRefs: { key: string; ref: SourceRef }[] = [];
  for (const ref of refs) {
    const key = "client" in ref ? `c:${ref.client}` : `n:${ref.network}`;
    if (!refKeysSet.has(key)) {
      refKeysSet.add(key);
      canonicalRefs.push({ key, ref });
    }
  }
  canonicalRefs.sort(compareSourceRefKey);
  return { refKeysSet, canonicalRefs };
}

function groupByCooccurrenceMap<T extends { key: string }>(
  items: readonly T[],
  refGroupKeyByRef: ReadonlyMap<string, string>,
): T[][] {
  if (items.length <= 1) return items.length === 1 && items[0] ? [[items[0]]] : [];
  const byGroup = new Map<string, T[]>();
  for (const item of items) {
    const gKey = refGroupKeyByRef.get(item.key) ?? "u";
    const list = byGroup.get(gKey);
    if (list) list.push(item);
    else byGroup.set(gKey, [item]);
  }
  return [...byGroup.values()];
}

function mergeSmallIntervalGroup<I>(
  group: readonly { key: string; ivs: readonly I[] }[],
  cache: Map<string, readonly I[]>,
  mergeFn: (combined: I[]) => readonly I[],
): readonly I[] {
  const smallKey = group.map((s) => s.key).join("\0");
  const hit = cache.get(smallKey);
  if (hit) return hit;
  const combined: I[] = [];
  for (const s of group) combined.push(...s.ivs);
  const merged = mergeFn(combined);
  cache.set(smallKey, merged);
  return merged;
}

function mergeCooccurringSmallIntervals<I>(
  small: readonly { key: string; ivs: readonly I[] }[],
  refGroupKeyByRef: ReadonlyMap<string, string>,
  cache: Map<string, readonly I[]>,
  mergeFn: (combined: I[]) => readonly I[],
  target: (readonly I[])[],
): void {
  for (const group of groupByCooccurrenceMap(small, refGroupKeyByRef)) {
    if (group.length === 1 && group[0]) target.push(group[0].ivs);
    else if (group.length > 1) target.push(mergeSmallIntervalGroup(group, cache, mergeFn));
  }
}

function partitionV4Sources(v4Sources: readonly { key: string; ivs: readonly V4Interval[]; count: number }[]) {
  let totalCount = 0;
  let minLo = 0xffffffff;
  let maxHi = 0;
  const large: (readonly V4Interval[])[] = [];
  const small: { key: string; ivs: readonly V4Interval[] }[] = [];
  for (const s of v4Sources) {
    totalCount += s.count;
    const first = s.ivs[0];
    const last = s.ivs[s.ivs.length - 1];
    if (first && first.lo < minLo) minLo = first.lo;
    if (last && last.hi > maxHi) maxHi = last.hi;
    if (isAllV4Intervals(s.ivs)) return { anyFull: true as const, totalCount, minLo, maxHi, large, small };
    if (s.ivs.length >= SHARED_PIECE_THRESHOLD) large.push(s.ivs);
    else small.push(s);
  }
  return { anyFull: false as const, totalCount, minLo, maxHi, large, small };
}

function compileV4RulePieces(
  hasEveryone: boolean,
  v4Sources: readonly { key: string; ivs: readonly V4Interval[]; count: number }[],
  refGroupKeyByRef: ReadonlyMap<string, string>,
  smallV4ByRefKey: Map<string, readonly V4Interval[]>,
): { v4Pieces: readonly (readonly V4Interval[])[]; v4Key: string; admitsAllV4: boolean } {
  if (hasEveryone) return { v4Pieces: ALL_V4_PIECES, v4Key: "", admitsAllV4: true };
  if (v4Sources.length === 0) return { v4Pieces: EMPTY_V4_PIECES, v4Key: "", admitsAllV4: false };
  const v4Key = v4Sources.map((s) => s.key).join("\0");
  const part = partitionV4Sources(v4Sources);
  if (part.anyFull) return { v4Pieces: ALL_V4_PIECES, v4Key, admitsAllV4: true };
  mergeCooccurringSmallIntervals(part.small, refGroupKeyByRef, smallV4ByRefKey, mergeV4Intervals, part.large);
  const admitsAllV4 =
    part.large.length === 1
      ? isAllV4Intervals(part.large[0] ?? EMPTY_V4_INTERVALS)
      : part.totalCount >= ALL_V4_COUNT &&
        part.minLo === 0 &&
        part.maxHi === 0xffffffff &&
        v4SplitPieces(ALL_V4_INTERVALS, part.large).remaining.length === 0;
  return { v4Pieces: admitsAllV4 ? ALL_V4_PIECES : part.large, v4Key, admitsAllV4 };
}

function partitionV6Sources(v6Sources: readonly { key: string; ivs: readonly V6Interval[]; count: bigint }[]) {
  let totalCount = 0n;
  let minLo = MAX_V6_VALUE;
  let maxHi = 0n;
  const large: (readonly V6Interval[])[] = [];
  const small: { key: string; ivs: readonly V6Interval[] }[] = [];
  for (const s of v6Sources) {
    totalCount += s.count;
    const first = s.ivs[0];
    const last = s.ivs[s.ivs.length - 1];
    if (first && first.lo < minLo) minLo = first.lo;
    if (last && last.hi > maxHi) maxHi = last.hi;
    if (isAllNativeV6(s.ivs)) return { anyFull: true as const, totalCount, minLo, maxHi, large, small };
    if (s.ivs.length >= SHARED_PIECE_THRESHOLD) large.push(s.ivs);
    else small.push(s);
  }
  return { anyFull: false as const, totalCount, minLo, maxHi, large, small };
}

function compileV6RulePieces(
  hasEveryone: boolean,
  v6Sources: readonly { key: string; ivs: readonly V6Interval[]; count: bigint }[],
  refGroupKeyByRef: ReadonlyMap<string, string>,
  smallV6ByRefKey: Map<string, readonly V6Interval[]>,
): { v6Pieces: readonly (readonly V6Interval[])[]; v6Key: string; admitsAllV6: boolean } {
  if (hasEveryone) return { v6Pieces: NATIVE_V6_PIECES, v6Key: "", admitsAllV6: true };
  if (v6Sources.length === 0) return { v6Pieces: EMPTY_V6_PIECES, v6Key: "", admitsAllV6: false };
  const v6Key = v6Sources.map((s) => s.key).join("\0");
  const part = partitionV6Sources(v6Sources);
  if (part.anyFull) return { v6Pieces: NATIVE_V6_PIECES, v6Key, admitsAllV6: true };
  mergeCooccurringSmallIntervals(
    part.small,
    refGroupKeyByRef,
    smallV6ByRefKey,
    (combined) => excludeMappedV6(mergeV6Intervals(combined)),
    part.large,
  );
  const admitsAllV6 =
    part.large.length === 1
      ? isAllNativeV6(part.large[0] ?? EMPTY_V6_INTERVALS)
      : part.totalCount >= NATIVE_V6_COUNT &&
        part.minLo === 0n &&
        part.maxHi === MAX_V6_VALUE &&
        v6SplitPieces(NATIVE_V6_INTERVALS, part.large).remaining.length === 0;
  return { v6Pieces: admitsAllV6 ? NATIVE_V6_PIECES : part.large, v6Key, admitsAllV6 };
}

function mergeSmallMacGroup(
  group: readonly { key: string; macs: ReadonlySet<string> }[],
  cache: Map<string, ReadonlySet<string>>,
): ReadonlySet<string> {
  const smallKey = group.map((s) => s.key).join("\0");
  const hit = cache.get(smallKey);
  if (hit) return hit;
  const combined = new Set<string>();
  for (const s of group) {
    for (const m of s.macs) combined.add(m);
  }
  cache.set(smallKey, combined);
  return combined;
}

function compileMacRulePieces(
  macSources: readonly { key: string; macs: ReadonlySet<string> }[],
  refGroupKeyByRef: ReadonlyMap<string, string>,
  smallMacsByRefKey: Map<string, ReadonlySet<string>>,
): { macPieces: readonly ReadonlySet<string>[]; macKey: string; macUpperBound: number } {
  if (macSources.length === 0) return { macPieces: EMPTY_MAC_PIECES, macKey: "", macUpperBound: 0 };
  if (macSources.length === 1) {
    const only = macSources[0]?.macs ?? EMPTY_MAC_SET;
    return { macPieces: only.size > 0 ? [only] : EMPTY_MAC_PIECES, macKey: "", macUpperBound: only.size };
  }
  const macKey = macSources.map((s) => s.key).join("\0");
  const largeMacs: ReadonlySet<string>[] = [];
  const smallMacs: { key: string; macs: ReadonlySet<string> }[] = [];
  let macUpperBound = 0;
  for (const s of macSources) {
    if (s.macs.size >= SHARED_PIECE_THRESHOLD) {
      largeMacs.push(s.macs);
      macUpperBound += s.macs.size;
    } else {
      smallMacs.push(s);
    }
  }
  for (const group of groupByCooccurrenceMap(smallMacs, refGroupKeyByRef)) {
    let piece: ReadonlySet<string> | undefined;
    if (group.length === 1) piece = group[0]?.macs;
    else if (group.length > 1) piece = mergeSmallMacGroup(group, smallMacsByRefKey);
    if (piece) {
      largeMacs.push(piece);
      macUpperBound += piece.size;
    }
  }
  return { macPieces: largeMacs, macKey, macUpperBound };
}

function materializeIntervalPieces<I>(
  pieces: readonly (readonly I[])[],
  refKey: string,
  cache: Map<string, readonly I[]>,
  empty: readonly I[],
  mergeSorted: (pieces: readonly (readonly I[])[]) => readonly I[],
): readonly I[] {
  if (pieces.length === 0) return empty;
  if (pieces.length === 1) return pieces[0] ?? empty;
  if (refKey) {
    const hit = cache.get(refKey);
    if (hit) return hit;
  }
  const merged = mergeSorted(pieces);
  if (refKey) cache.set(refKey, merged);
  return merged;
}

function materializeMacPieces(
  macPieces: readonly ReadonlySet<string>[],
  refKey: string,
  cache: Map<string, ReadonlySet<string>>,
): ReadonlySet<string> {
  if (macPieces.length === 0) return EMPTY_MAC_SET;
  if (macPieces.length === 1) return macPieces[0] ?? EMPTY_MAC_SET;
  if (refKey) {
    const hit = cache.get(refKey);
    if (hit) return hit;
  }
  const merged = new Set<string>();
  for (const piece of macPieces) {
    for (const m of piece) merged.add(m);
  }
  if (refKey) cache.set(refKey, merged);
  return merged;
}

function parseNetworkEntriesPiece(entries: readonly string[]): ParsedSourcePiece {
  const rawV4: V4Interval[] = [];
  const rawV6: V6Interval[] = [];
  const macs = new Set<string>();
  for (const entry of entries) {
    const parsed = parseRange(entry);
    if (parsed) {
      if (parsed.family === 4) rawV4.push(v4IntervalOf(parsed));
      else rawV6.push(v6IntervalOf(parsed));
      continue;
    }
    const m = normalizeMacKey(entry.trim());
    if (m) macs.add(m);
  }
  const v4Intervals = rawV4.length > 0 ? mergeV4Intervals(rawV4) : EMPTY_V4_INTERVALS;
  const v6Intervals = rawV6.length > 0 ? excludeMappedV6(mergeV6Intervals(rawV6)) : EMPTY_V6_INTERVALS;
  return {
    v4Intervals,
    v4Count: countV4Intervals(v4Intervals),
    v6Intervals,
    v6Count: countV6Intervals(v6Intervals),
    macs: macs.size > 0 ? macs : EMPTY_MAC_SET,
  };
}

interface MissingForestAcc {
  ipProfiles: string[];
  unconfMacProfiles: string[];
  macProfileSet: Set<string>;
  unknowns: { index: number; profile: string; cause: "profiles" | "networks" }[];
  hasMacNodeWithAncestors: boolean;
}

interface MissingForestFamilyOps<T> {
  nodes: readonly { range: OwnedRange; interval: T; parent: number; children: number[] }[];
  nativeOf: (iv: T) => T[];
  appendDisjoint: (out: T[], src: readonly T[]) => void;
  split: (rem: readonly T[], sub: readonly T[]) => { intersected: boolean; admitted: T[]; remaining: T[] };
  splitRule: (rem: readonly T[], rule: CompiledProfileAdmission) => { intersected: boolean; admitted: T[]; remaining: T[] };
  union: (a: readonly T[], b: readonly T[]) => T[];
}

/** Precompiled per-profile `admitted_sources` table, parsed once per client-list evaluation. */
export class CompiledAdmissions {
  private readonly profilesById: Map<string, ProfileDef> | null;
  private readonly networksById: Map<string, NetworkDef> | null;
  private readonly compiled: CompiledClients;
  private readonly assumeWithoutProfiles: boolean;
  private readonly treatMissingAddressAsDenied: boolean;
  private readonly cache = new Map<string, CompiledProfileAdmission | null>();
  /** Co-occurrence group key per canonical source ref so shared small banks merge once instead of per profile. */
  private readonly refGroupKeyByRef = new Map<string, string>();
  /** Shares compiled rules across profiles with identical canonical `admitted_sources` reference sets. */
  private readonly ruleBySourceKey = new Map<string, CompiledProfileAdmission>();
  /** Shares merged small IPv4/IPv6/MAC piece arrays across profiles with identical co-occurring small-piece ref subsets. */
  private readonly smallV4ByRefKey = new Map<string, readonly V4Interval[]>();
  private readonly smallV6ByRefKey = new Map<string, readonly V6Interval[]>();
  private readonly smallMacsByRefKey = new Map<string, ReadonlySet<string>>();
  /** Lazily caches materialized `v4Intervals`/`v6Intervals` across profiles with identical IP-contributing refs. */
  private readonly v4IntervalsByRefKey = new Map<string, readonly V4Interval[]>();
  private readonly v6IntervalsByRefKey = new Map<string, readonly V6Interval[]>();
  /** Lazily caches materialized `macs` across profiles with identical MAC-contributing refs. */
  private readonly macsByRefKey = new Map<string, ReadonlySet<string>>();
  /** Shares unconfigured-MAC checks across profiles sharing individual `ReadonlySet<string>` pieces. */
  private readonly hasUnconfByMacPiece = new WeakMap<ReadonlySet<string>, boolean>();
  private readonly unconfByMacPiece = new WeakMap<ReadonlySet<string>, Set<string>>();
  private readonly clientPieceCache = new Map<string, ParsedSourcePiece>();
  private readonly networkPieceCache = new Map<string, ParsedSourcePiece>();
  private missingAddrIndex?: MissingAddressRangeIndex;
  private missingAddrMacMap?: Map<string, string[]>;
  private readonly missingAddrByMac = new Map<string, MissingAddressMacSummary>();

  constructor(compiled: CompiledClients, ctx?: SelectionContext) {
    this.compiled = compiled;
    this.profilesById = ctx?.profiles ? new Map(ctx.profiles.map((p) => [p.id ?? "", p])) : null;
    this.networksById = ctx?.networks ? new Map(ctx.networks.map((n) => [n.id, n])) : null;
    this.assumeWithoutProfiles = ctx?.assumeAdmittedWithoutProfiles === true;
    this.treatMissingAddressAsDenied = ctx?.treatMissingAddressAsDenied === true;
    if (ctx?.profiles && ctx.profiles.length > 1) {
      populateRefCooccurrenceGroups(ctx.profiles, this.refGroupKeyByRef);
    }
  }

  /** Whether profile definitions are loaded (or assumed admitted in mock mode). */
  hasProfiles(): boolean {
    return this.profilesById !== null || this.assumeWithoutProfiles;
  }

  /** Returns the compiled admission rule for `profileId`, or `null` when missing/unread. */
  getRuleInfo(profileId: string): CompiledProfileAdmission | null {
    if (!profileId || !this.profilesById) return null;
    return this.getRule(profileId);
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

  /**
   * Whether `childProfileId` is guaranteed to admit every `(mac, ip)` admitted by `targetProfileId`,
   * even when profile or network definitions are unread (identical profile ID, identical compiled
   * admission rule, unconditional admission, or canonical source-ref superset).
   */
  ruleSubsumes(childProfileId: string | null | undefined, targetProfileId: string | null | undefined): boolean {
    if (!targetProfileId) return true;
    if (!childProfileId) return false;
    if (childProfileId === targetProfileId) return true;
    if (!this.profilesById) return this.assumeWithoutProfiles;
    const targetRule = this.getRule(targetProfileId);
    if (targetRule === null || targetRule.kind === "none") return true;
    const childRule = this.getRule(childProfileId);
    if (childRule === null || childRule.kind === "none") return false;
    if (childRule === targetRule || childRule.kind === "all") return true;
    const targetKeys = targetRule.canonicalRefKeys;
    const childKeys = childRule.canonicalRefKeys;
    if (!targetKeys || !childKeys || targetKeys.size > childKeys.size) return false;
    for (const k of targetKeys) {
      if (!childKeys.has(k)) return false;
    }
    return true;
  }

  private isSubsumedForNetworks(earlierProfiles: readonly string[], targetRule: CompiledProfileAdmission): boolean {
    if (targetRule.unknownNetworkIds.size === 0) return false;
    const coveredNets = new Set<string>();
    for (const p of earlierProfiles) {
      const r = this.getRule(p);
      if (!r) continue;
      if (r.kind === "all") return true;
      for (const n of r.unknownNetworkIds) coveredNets.add(n);
    }
    return setContainsAll(coveredNets, targetRule.unknownNetworkIds);
  }

  private isSubsumedForMac(earlierProfiles: readonly string[], targetRule: CompiledProfileAdmission): boolean {
    const coveredNets = new Set<string>();
    const coveredMacPieces: ReadonlySet<string>[] = [];
    const coveredMacPieceSet = new Set<ReadonlySet<string>>();
    for (const p of earlierProfiles) {
      const r = this.getRule(p);
      if (!r) continue;
      if (r.kind === "all") return true;
      for (const n of r.unknownNetworkIds) coveredNets.add(n);
      for (const mp of r.macPieces) {
        if (!coveredMacPieceSet.has(mp)) {
          coveredMacPieceSet.add(mp);
          coveredMacPieces.push(mp);
        }
      }
    }
    if (!setContainsAll(coveredNets, targetRule.unknownNetworkIds)) return false;
    return allUnconfPiecesCovered(this.getUnconfiguredMacPieces(targetRule), coveredMacPieceSet, coveredMacPieces);
  }

  private isSubsumedByCanonicalRefs(earlierProfiles: readonly string[], targetRule: CompiledProfileAdmission): boolean {
    const targetKeys = targetRule.canonicalRefKeys;
    if (!targetKeys) return false;
    const coveredKeys = new Set<string>();
    for (const p of earlierProfiles) {
      const r = this.getRule(p);
      if (!r) continue;
      if (r.kind === "all") return true;
      for (const k of r.canonicalRefKeys ?? []) coveredKeys.add(k);
    }
    return setContainsAll(coveredKeys, targetKeys);
  }

  /**
   * Whether `targetProfileId` (whose admission check returned `unknown` with `cause`) is guaranteed
   * to deny the same `(mac, ip)` whenever EVERY earlier unknown profile in `earlierProfiles` denied
   * it along the same evaluation path (accounting for combined admissions across multiple prefixes,
   * e.g. `/10 -> B` combined with `/9 -> A` covering `/8 -> A ∨ B`).
   */
  isSubsumedByUnion(
    earlierProfiles: readonly string[],
    targetProfileId: string | null | undefined,
    cause: "profiles" | "networks" | "address" | "mac" | undefined,
  ): boolean {
    if (!targetProfileId) return true;
    if (earlierProfiles.length === 0) return false;
    if (earlierProfiles.includes(targetProfileId)) return true;
    if (!this.profilesById) return this.assumeWithoutProfiles;
    const targetRule = this.getRule(targetProfileId);
    if (targetRule === null || targetRule.kind === "none") return true;
    if (earlierProfiles.some((p) => this.ruleSubsumes(p, targetProfileId))) return true;
    if (cause === "networks") return this.isSubsumedForNetworks(earlierProfiles, targetRule);
    if (cause === "mac") return this.isSubsumedForMac(earlierProfiles, targetRule);
    return this.isSubsumedByCanonicalRefs(earlierProfiles, targetRule);
  }

  private checkRuleWithIp(
    rule: CompiledProfileAdmission,
    mac: string | null,
    ip: ParsedIp,
    allowUnconfiguredMac: boolean,
  ): { status: AdmissionStatus; cause?: "profiles" | "networks" | "address" | "mac" } {
    if (rule.kind === "all") return { status: "admitted" };
    const matchedIp =
      ip.family === 4
        ? v4PiecesContainPoint(rule.v4Pieces, ip.value)
        : v6PiecesContainPoint(rule.v6Pieces, ip.value);
    if (matchedIp) return { status: "admitted" };
    if (!this.treatMissingAddressAsDenied && mac === null && allowUnconfiguredMac && this.hasUnconfiguredAdmittedMac(rule)) {
      return { status: "unknown", cause: "mac" };
    }
    return rule.hasUnknownNetworks ? { status: "unknown", cause: "networks" } : { status: "denied" };
  }

  private checkRuleWithoutIp(
    rule: CompiledProfileAdmission,
    mac: string | null,
    allowUnconfiguredMac: boolean,
  ): { status: AdmissionStatus; cause?: "profiles" | "networks" | "address" | "mac" } {
    if (this.treatMissingAddressAsDenied) {
      return rule.hasUnknownNetworks ? { status: "unknown", cause: "networks" } : { status: "denied" };
    }
    if (rule.kind === "all") return { status: "admitted" };
    if (rule.v4Pieces.length > 0 || rule.v6Pieces.length > 0) return { status: "unknown", cause: "address" };
    if (mac === null && allowUnconfiguredMac && this.hasUnconfiguredAdmittedMac(rule)) {
      return { status: "unknown", cause: "mac" };
    }
    return rule.hasUnknownNetworks ? { status: "unknown", cause: "networks" } : { status: "denied" };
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
    if (mac !== null && ruleHasMac(rule, mac)) return { status: "admitted" };
    const allowUnconf = opts.allowUnconfiguredMac === true;
    return ip !== null
      ? this.checkRuleWithIp(rule, mac, ip, allowUnconf)
      : this.checkRuleWithoutIp(rule, mac, allowUnconf);
  }

  /** Whether `profileId` is known to unconditionally admit every reachable IP address inside `range` (including via coalesced halves and excluding mapped `::ffff:0:0/96` for native IPv6). */
  admitsEntireRange(profileId: string | null | undefined, range: ParsedRange): boolean {
    if (!profileId || !this.profilesById) return false;
    const rule = this.getRule(profileId);
    if (rule === null || rule.kind === "none") return false;
    if (rule.kind === "all") return true;
    if (range.family === 4) {
      return v4PiecesContainRange(rule.v4Pieces, v4IntervalOf(range));
    }
    const native = v6NativeIntervalsOf(range);
    return native.every((iv) => v6PiecesContainRange(rule.v6Pieces, iv));
  }

  /** Whether `rule.macPieces` contains at least one MAC not owned by any client entry (cached per shared MAC piece). */
  hasUnconfiguredAdmittedMac(rule: CompiledProfileAdmission): boolean {
    if (rule.hasUnconfiguredMac !== undefined) return rule.hasUnconfiguredMac;
    for (const piece of rule.macPieces) {
      let pieceHas = this.hasUnconfByMacPiece.get(piece);
      if (pieceHas === undefined) {
        pieceHas = false;
        for (const admittedMac of piece) {
          if (!this.compiled.macOwner.has(admittedMac)) {
            pieceHas = true;
            break;
          }
        }
        this.hasUnconfByMacPiece.set(piece, pieceHas);
      }
      if (pieceHas) {
        rule.hasUnconfiguredMac = true;
        return true;
      }
    }
    rule.hasUnconfiguredMac = false;
    return false;
  }

  /** Lazily caches per-piece subsets of `rule.macPieces` not owned by any client entry without flattening shared pieces. */
  getUnconfiguredMacPieces(rule: CompiledProfileAdmission): readonly ReadonlySet<string>[] {
    if (rule.unconfiguredMacPieces) return rule.unconfiguredMacPieces;
    if (rule.macPieces.length === 0) {
      rule.hasUnconfiguredMac = false;
      rule.unconfiguredMacPieces = EMPTY_MAC_PIECES;
      return EMPTY_MAC_PIECES;
    }
    const pieceUnconf = (piece: ReadonlySet<string>): Set<string> => {
      const cached = this.unconfByMacPiece.get(piece);
      if (cached) return cached;
      const set = new Set<string>();
      for (const admittedMac of piece) {
        if (!this.compiled.macOwner.has(admittedMac)) set.add(admittedMac);
      }
      this.unconfByMacPiece.set(piece, set);
      this.hasUnconfByMacPiece.set(piece, set.size > 0);
      return set;
    };
    const nonEmpty: ReadonlySet<string>[] = [];
    for (const piece of rule.macPieces) {
      const u = pieceUnconf(piece);
      if (u.size > 0) nonEmpty.push(u);
    }
    const out = nonEmpty.length > 0 ? nonEmpty : EMPTY_MAC_PIECES;
    rule.unconfiguredMacPieces = out;
    rule.hasUnconfiguredMac = out.length > 0;
    return out;
  }

  /** Lazily caches the subset of `rule.macPieces` not owned by any client entry (reusing per-piece caches). */
  getUnconfiguredMacs(rule: CompiledProfileAdmission): ReadonlySet<string> {
    if (rule.unconfiguredMacs) return rule.unconfiguredMacs;
    const pieces = this.getUnconfiguredMacPieces(rule);
    if (pieces.length === 0) {
      rule.hasUnconfiguredMac = false;
      return EMPTY_MAC_SET;
    }
    if (pieces.length === 1) {
      const only = pieces[0];
      if (only instanceof Set) rule.unconfiguredMacs = only;
      return only ?? EMPTY_MAC_SET;
    }
    const out = new Set<string>();
    for (const piece of pieces) {
      for (const m of piece) out.add(m);
    }
    rule.unconfiguredMacs = out;
    rule.hasUnconfiguredMac = out.size > 0;
    return out;
  }

  private ruleAdmitsRangesByIp(rule: CompiledProfileAdmission, ownedRanges: readonly ParsedRange[]): boolean {
    if (rule.v4Pieces.length > 0 && ownedV4IntersectsPieces(ownedRanges, rule.v4Pieces)) return true;
    return rule.v6Pieces.length > 0 && ownedV6IntersectsPieces(ownedRanges, rule.v6Pieces);
  }

  /**
   * Whether `profileId` could admit `(mac, some ip)` for at least one address in `ownedRanges`
   * (matching core `logs::protection::missing_address_can_change_profile::may_admit`).
   * Uses coalesced interval intersection rather than Cartesian range scans.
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
    if (mac !== null && ruleHasMac(rule, mac)) return { status: "possible" };
    if (mac === null && opts.allowUnconfiguredMac && this.hasUnconfiguredAdmittedMac(rule)) {
      return { status: "possible" };
    }
    if (this.ruleAdmitsRangesByIp(rule, ownedRanges)) return { status: "possible" };
    return rule.hasUnknownNetworks ? { status: "unknown", cause: "networks" } : { status: "no" };
  }

  /**
   * Lazily indexes unshadowed range clients via the prefix forest for O(1) missing-address fallback
   * checks in `evaluateAt`, excluding completely shadowed ancestors (e.g. a /8 covered by two /9s)
   * and avoiding redundant per-client expansion of shared MAC profiles.
   */
  checkMissingAddressRangeFallback(
    mac: string | null,
    allowUnconfiguredMac: boolean,
    defaultProfileId: string | null,
    skipOtherUnknown: number | undefined,
  ): { kind: "possible" } | { kind: "unknown"; cause: "profiles" | "networks"; profile: string; index: number } | null {
    const idx = this.getMissingAddressRangeIndex();
    const hasDifferent = (profs: readonly string[] | undefined): boolean =>
      profs !== undefined && profs.some((p) => defaultProfileId === null || p !== defaultProfileId);

    // If `mac` hits a MAC-admitting range node that sits beneath an enclosing range, run a cached
    // per-MAC forest pass so MAC-admitted children accurately shadow their enclosing ancestors.
    if (mac !== null && idx.hasMacNodeWithAncestors && this.anyMacReachableProfileAdmits(idx, mac)) {
      const macSummary = this.getMissingAddressRangeIndexForMac(mac);
      if (hasDifferent(macSummary.ipProfiles)) return { kind: "possible" };
      return findEligibleUnknownFallback(macSummary.unknowns, defaultProfileId, skipOtherUnknown);
    }

    if (hasDifferent(idx.ipProfiles)) return { kind: "possible" };
    if (mac !== null && this.anyDifferentMacReachableProfileAdmits(idx, mac, defaultProfileId)) {
      return { kind: "possible" };
    }
    if (allowUnconfiguredMac && hasDifferent(idx.unconfMacProfiles)) return { kind: "possible" };
    return findEligibleUnknownFallback(idx.unknowns, defaultProfileId, skipOtherUnknown);
  }

  /** Returns the lazily indexed missing-address range fallback metadata for this compilation. */
  missingAddressRangeIndex(): MissingAddressRangeIndex {
    return this.getMissingAddressRangeIndex();
  }

  private getMissingAddressMacMap(idx: MissingAddressRangeIndex): Map<string, string[]> {
    if (this.missingAddrMacMap) return this.missingAddrMacMap;
    const map = new Map<string, string[]>();
    for (const pid of idx.macReachableProfiles) {
      const rule = this.getRule(pid);
      if (!rule) continue;
      for (const piece of rule.macPieces) {
        for (const m of piece) {
          const list = map.get(m);
          if (list) pushUpToTwoDistinct(list, pid);
          else map.set(m, [pid]);
        }
      }
    }
    this.missingAddrMacMap = map;
    return map;
  }

  private anyMacReachableProfileAdmits(idx: MissingAddressRangeIndex, mac: string): boolean {
    if (idx.macReachableProfiles.length === 0) return false;
    if (idx.macReachableProfiles.length <= 16) {
      for (const pid of idx.macReachableProfiles) {
        const rule = this.getRule(pid);
        if (rule && ruleHasMac(rule, mac)) return true;
      }
      return false;
    }
    return this.getMissingAddressMacMap(idx).has(mac);
  }

  private anyDifferentMacReachableProfileAdmits(
    idx: MissingAddressRangeIndex,
    mac: string,
    defaultProfileId: string | null,
  ): boolean {
    if (idx.macReachableProfiles.length === 0) return false;
    if (idx.macReachableProfiles.length <= 16) {
      for (const pid of idx.macReachableProfiles) {
        if (defaultProfileId !== null && pid === defaultProfileId) continue;
        const rule = this.getRule(pid);
        if (rule && ruleHasMac(rule, mac)) return true;
      }
      return false;
    }
    const list = this.getMissingAddressMacMap(idx).get(mac);
    return list !== undefined && list.some((p) => defaultProfileId === null || p !== defaultProfileId);
  }

  private recordMissingAddressMacNode(
    pid: string,
    parent: number,
    rule: CompiledProfileAdmission,
    acc: MissingForestAcc,
  ): void {
    acc.macProfileSet.add(pid);
    if (parent >= 0) acc.hasMacNodeWithAncestors = true;
    if (this.hasUnconfiguredAdmittedMac(rule)) pushUpToTwoDistinct(acc.unconfMacProfiles, pid);
  }

  private processMissingAddressNode<T>(
    u: { range: OwnedRange; interval: T; parent: number; children: number[] },
    uNative: T[],
    descConsumed: T[],
    avail: T[],
    macFilter: string | null,
    ops: MissingForestFamilyOps<T>,
    acc: MissingForestAcc,
  ): T[] {
    const pid = this.compiled.clients[u.range.index]?.profile;
    if (!pid) return descConsumed;
    if (!this.profilesById) {
      if (this.assumeWithoutProfiles) {
        pushUpToTwoDistinct(acc.ipProfiles, pid);
        return uNative;
      }
      acc.unknowns.push({ index: u.range.index, profile: pid, cause: "profiles" });
      return descConsumed;
    }
    const rule = this.getRule(pid);
    if (rule === null || rule.kind === "none") return descConsumed;
    if (rule.kind === "all" || (macFilter !== null && ruleHasMac(rule, macFilter))) {
      pushUpToTwoDistinct(acc.ipProfiles, pid);
      return uNative;
    }
    const sp = ops.splitRule(avail, rule);
    if (!sp.intersected && rule.hasUnknownNetworks) {
      acc.unknowns.push({ index: u.range.index, profile: pid, cause: "networks" });
    }
    if (macFilter === null && sp.remaining.length > 0 && rule.macPieces.length > 0) {
      this.recordMissingAddressMacNode(pid, u.parent, rule, acc);
    }
    if (!sp.intersected) return descConsumed;
    pushUpToTwoDistinct(acc.ipProfiles, pid);
    return sp.remaining.length === 0 ? uNative : ops.union(descConsumed, sp.admitted);
  }

  private collectDescConsumed<T>(
    children: readonly number[],
    consumed: readonly T[][],
    appendDisjoint: (out: T[], src: readonly T[]) => void,
  ): T[] {
    const descConsumed: T[] = [];
    for (const childId of children) {
      const cc = consumed[childId];
      if (cc && cc.length > 0) appendDisjoint(descConsumed, cc);
    }
    return descConsumed;
  }

  private walkMissingAddressFamily<T>(
    ops: MissingForestFamilyOps<T>,
    macFilter: string | null,
    acc: MissingForestAcc,
  ): void {
    const { nodes } = ops;
    if (nodes.length === 0) return;
    const consumed: T[][] = Array.from({ length: nodes.length }, () => []);
    for (let i = nodes.length - 1; i >= 0; i--) {
      const u = nodes[i];
      if (!u) continue;
      const uNative = ops.nativeOf(u.interval);
      if (uNative.length === 0) continue;
      const descConsumed = this.collectDescConsumed(u.children, consumed, ops.appendDisjoint);
      const avail = descConsumed.length > 0 ? ops.split(uNative, descConsumed).remaining : uNative;
      consumed[i] =
        avail.length === 0
          ? uNative
          : this.processMissingAddressNode(u, uNative, descConsumed, avail, macFilter, ops, acc);
    }
  }

  private runMissingAddressForest(macFilter: string | null): {
    ipProfiles: string[];
    unconfMacProfiles: string[];
    macReachableProfiles: string[];
    hasMacNodeWithAncestors: boolean;
    unknowns: { index: number; profile: string; cause: "profiles" | "networks" }[];
  } {
    const acc: MissingForestAcc = {
      ipProfiles: [],
      unconfMacProfiles: [],
      macProfileSet: new Set<string>(),
      unknowns: [],
      hasMacNodeWithAncestors: false,
    };
    const forest = getPrefixForest(this.compiled);
    this.walkMissingAddressFamily(
      {
        nodes: forest.v4Nodes,
        nativeOf: (iv) => [iv],
        appendDisjoint: appendDisjointV4Intervals,
        split: v4SplitIntervals,
        splitRule: (rem, rule) => v4SplitPieces(rem, rule.v4Pieces),
        union: v4UnionSorted,
      },
      macFilter,
      acc,
    );
    this.walkMissingAddressFamily(
      {
        nodes: forest.v6Nodes,
        nativeOf: (iv) => excludeMappedV6([iv]),
        appendDisjoint: appendDisjointV6Intervals,
        split: v6SplitIntervals,
        splitRule: (rem, rule) => v6SplitPieces(rem, rule.v6Pieces),
        union: v6UnionSorted,
      },
      macFilter,
      acc,
    );

    return {
      ipProfiles: acc.ipProfiles,
      unconfMacProfiles: acc.unconfMacProfiles,
      macReachableProfiles: [...acc.macProfileSet],
      hasMacNodeWithAncestors: acc.hasMacNodeWithAncestors,
      unknowns: acc.unknowns,
    };
  }

  private getMissingAddressRangeIndexForMac(mac: string): MissingAddressMacSummary {
    const cached = this.missingAddrByMac.get(mac);
    if (cached) return cached;
    const res = this.runMissingAddressForest(mac);
    const summary: MissingAddressMacSummary = { ipProfiles: res.ipProfiles, unknowns: res.unknowns };
    this.missingAddrByMac.set(mac, summary);
    return summary;
  }

  private getMissingAddressRangeIndex(): MissingAddressRangeIndex {
    if (this.missingAddrIndex) return this.missingAddrIndex;
    this.missingAddrIndex = this.runMissingAddressForest(null);
    return this.missingAddrIndex;
  }

  private ruleAdmitsCandidateIp(rule: CompiledProfileAdmission, ip: ParsedIp | null): boolean {
    if (ip === null) return !this.treatMissingAddressAsDenied && rule.kind === "all";
    if (rule.kind === "all") return true;
    return ip.family === 4
      ? v4PiecesContainPoint(rule.v4Pieces, ip.value)
      : v6PiecesContainPoint(rule.v6Pieces, ip.value);
  }

  private checkCandidateMacList(
    rule: CompiledProfileAdmission,
    macs: readonly string[],
    macPresenceUncertain: boolean | undefined,
  ): { status: "admitted" } | { status: "depends_on_mac"; reason: "partial_macs" | "mac_or_range" } | null {
    if (macs.length === 0) return null;
    const hits = macs.filter((m) => ruleHasMac(rule, m)).length;
    if (hits === 0) return null;
    if (macPresenceUncertain) return { status: "depends_on_mac", reason: "mac_or_range" };
    return hits === macs.length ? { status: "admitted" } : { status: "depends_on_mac", reason: "partial_macs" };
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
    if (this.ruleAdmitsCandidateIp(rule, ip)) return { status: "admitted" };
    const macHit = this.checkCandidateMacList(rule, macs, opts.macPresenceUncertain);
    if (macHit) return macHit;
    if (opts.allowUnconfiguredMac && this.hasUnconfiguredAdmittedMac(rule)) {
      return { status: "depends_on_mac", reason: "unconfigured_mac" };
    }
    return rule.hasUnknownNetworks ? { status: "unknown" } : { status: "denied" };
  }

  private getClientPiece(clientName: string): ParsedSourcePiece {
    const cached = this.clientPieceCache.get(clientName);
    if (cached) return cached;
    const member = this.compiled.membersByName.get(clientName);
    if (!member) {
      this.clientPieceCache.set(clientName, EMPTY_SOURCE_PIECE);
      return EMPTY_SOURCE_PIECE;
    }
    const rawV4: V4Interval[] = [];
    const rawV6: V6Interval[] = [];
    for (const r of member.ranges) {
      if (r.family === 4) rawV4.push(v4IntervalOf(r));
      else rawV6.push(v6IntervalOf(r));
    }
    const v4Intervals = rawV4.length > 0 ? mergeV4Intervals(rawV4) : EMPTY_V4_INTERVALS;
    const v6Intervals = rawV6.length > 0 ? excludeMappedV6(mergeV6Intervals(rawV6)) : EMPTY_V6_INTERVALS;
    const piece: ParsedSourcePiece = {
      v4Intervals,
      v4Count: countV4Intervals(v4Intervals),
      v6Intervals,
      v6Count: countV6Intervals(v6Intervals),
      macs: member.macs.size > 0 ? member.macs : EMPTY_MAC_SET,
    };
    this.clientPieceCache.set(clientName, piece);
    return piece;
  }

  private getNetworkPiece(networkId: string): ParsedSourcePiece | null {
    if (networkId === EVERYONE) return EVERYONE_SOURCE_PIECE;
    if (!this.networksById) return null;
    const cached = this.networkPieceCache.get(networkId);
    if (cached) return cached;
    const netDef = this.networksById.get(networkId);
    if (!netDef) {
      this.networkPieceCache.set(networkId, EMPTY_SOURCE_PIECE);
      return EMPTY_SOURCE_PIECE;
    }
    const piece = parseNetworkEntriesPiece(netDef.entries);
    this.networkPieceCache.set(networkId, piece);
    return piece;
  }

  private collectSourcesForRefs(canonicalRefs: readonly { key: string; ref: SourceRef }[]) {
    const v4Sources: { key: string; ivs: readonly V4Interval[]; count: number }[] = [];
    const v6Sources: { key: string; ivs: readonly V6Interval[]; count: bigint }[] = [];
    const macSources: { key: string; macs: ReadonlySet<string> }[] = [];
    let hasEveryone = false;
    let hasUnknownNetworks = false;
    let unknownNetSet: Set<string> | null = null;
    const pushPiece = (key: string, piece: ParsedSourcePiece) => {
      if (piece.v4Intervals.length > 0) v4Sources.push({ key, ivs: piece.v4Intervals, count: piece.v4Count });
      if (piece.v6Intervals.length > 0) v6Sources.push({ key, ivs: piece.v6Intervals, count: piece.v6Count });
      if (piece.macs.size > 0) macSources.push({ key, macs: piece.macs });
    };
    for (const { key, ref } of canonicalRefs) {
      if ("client" in ref) {
        pushPiece(key, this.getClientPiece(ref.client));
        continue;
      }
      if (ref.network === EVERYONE) {
        hasEveryone = true;
        continue;
      }
      const piece = this.getNetworkPiece(ref.network);
      if (piece === null) {
        hasUnknownNetworks = true;
        unknownNetSet ??= new Set<string>();
        unknownNetSet.add(ref.network);
        continue;
      }
      pushPiece(key, piece);
    }
    return { v4Sources, v6Sources, macSources, hasEveryone, hasUnknownNetworks, unknownNetSet };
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
      this.cache.set(profileId, DENY_ALL_RULE);
      return DENY_ALL_RULE;
    }

    // Deduplicate and canonicalize `admitted_sources` references so profiles sharing the same
    // admissions retain a single shared `CompiledProfileAdmission`, shared piece arrays, and shared MAC sets.
    const { refKeysSet, canonicalRefs } = canonicalizeSourceRefs(refs);
    const sourceKey = canonicalRefs.map((x) => x.key).join("\0");
    const shared = this.ruleBySourceKey.get(sourceKey);
    if (shared) {
      this.cache.set(profileId, shared);
      return shared;
    }

    const { v4Sources, v6Sources, macSources, hasEveryone, hasUnknownNetworks, unknownNetSet } =
      this.collectSourcesForRefs(canonicalRefs);
    const { v4Pieces, v4Key, admitsAllV4 } = compileV4RulePieces(hasEveryone, v4Sources, this.refGroupKeyByRef, this.smallV4ByRefKey);
    const { v6Pieces, v6Key, admitsAllV6 } = compileV6RulePieces(hasEveryone, v6Sources, this.refGroupKeyByRef, this.smallV6ByRefKey);
    const { macPieces, macKey, macUpperBound } = compileMacRulePieces(macSources, this.refGroupKeyByRef, this.smallMacsByRefKey);

    if (!admitsAllV4 && !admitsAllV6 && !hasUnknownNetworks && v4Pieces.length === 0 && v6Pieces.length === 0 && macPieces.length === 0) {
      this.ruleBySourceKey.set(sourceKey, DENY_ALL_RULE);
      this.cache.set(profileId, DENY_ALL_RULE);
      return DENY_ALL_RULE;
    }

    const v4Cache = this.v4IntervalsByRefKey;
    const v6Cache = this.v6IntervalsByRefKey;
    const macCache = this.macsByRefKey;
    const v4RefKey = admitsAllV4 ? "" : v4Key;
    const v6RefKey = admitsAllV6 ? "" : v6Key;
    const compiledRule: CompiledProfileAdmission = {
      kind: admitsAllV4 && admitsAllV6 ? "all" : "rules",
      v4Pieces,
      v6Pieces,
      macPieces,
      macUpperBound,
      get v4Intervals(): readonly V4Interval[] {
        return materializeIntervalPieces(v4Pieces, v4RefKey, v4Cache, EMPTY_V4_INTERVALS, mergeSortedV4Pieces);
      },
      get v6Intervals(): readonly V6Interval[] {
        return materializeIntervalPieces(v6Pieces, v6RefKey, v6Cache, EMPTY_V6_INTERVALS, mergeSortedV6Pieces);
      },
      get macs(): ReadonlySet<string> {
        return materializeMacPieces(macPieces, macKey, macCache);
      },
      admitsAllV4,
      admitsAllV6,
      hasUnknownNetworks,
      canonicalRefKeys: refKeysSet,
      unknownNetworkIds: unknownNetSet ?? EMPTY_MAC_SET,
    };
    this.ruleBySourceKey.set(sourceKey, compiledRule);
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
 * Incremental accumulator for earlier unknown profiles skipped along a single `(mac, ip)` path in
 * `evaluateAt(..., { skipUnknownExceptIndex })`, checking subsumption in O(1) amortized instead of
 * rebuilding union sets across O(R) prefixes.
 */
class UnknownPathUnion {
  private readonly admissions: CompiledAdmissions;
  private readonly profileIds = new Set<string>();
  private readonly rules = new Set<CompiledProfileAdmission>();
  private readonly coveredNets = new Set<string>();
  private readonly coveredMacPieceSet = new Set<ReadonlySet<string>>();
  private readonly coveredMacPieces: ReadonlySet<string>[] = [];
  private coveredMacUnion: Set<string> | null = null;
  private coveredKeys: Set<string> | null = null;
  private hasAll = false;

  constructor(admissions: CompiledAdmissions) {
    this.admissions = admissions;
  }

  private addRuleMacPieces(macPieces: readonly ReadonlySet<string>[]): void {
    for (const mp of macPieces) {
      if (this.coveredMacPieceSet.has(mp)) continue;
      this.coveredMacPieceSet.add(mp);
      this.coveredMacPieces.push(mp);
      if (this.coveredMacUnion) {
        for (const m of mp) this.coveredMacUnion.add(m);
      }
    }
  }

  add(profileId: string): void {
    if (this.profileIds.has(profileId)) return;
    this.profileIds.add(profileId);
    if (!this.admissions.hasProfiles()) return;
    const rule = this.admissions.getRuleInfo(profileId);
    if (!rule || rule.kind === "none" || this.rules.has(rule)) return;
    this.rules.add(rule);
    if (rule.kind === "all") {
      this.hasAll = true;
      return;
    }
    for (const n of rule.unknownNetworkIds) this.coveredNets.add(n);
    this.addRuleMacPieces(rule.macPieces);
    if (this.coveredKeys && rule.canonicalRefKeys) {
      for (const k of rule.canonicalRefKeys) this.coveredKeys.add(k);
    }
  }

  private ensureCoveredMacUnion(): Set<string> | null {
    if (this.coveredMacPieces.length <= 8) return null;
    if (!this.coveredMacUnion) {
      const union = new Set<string>();
      for (const cp of this.coveredMacPieces) {
        for (const m of cp) union.add(m);
      }
      this.coveredMacUnion = union;
    }
    return this.coveredMacUnion;
  }

  private subsumesMacTarget(targetRule: CompiledProfileAdmission): boolean {
    if (!setContainsAll(this.coveredNets, targetRule.unknownNetworkIds)) return false;
    const targetUnconfPieces = this.admissions.getUnconfiguredMacPieces(targetRule);
    if (targetUnconfPieces.length === 0) return true;
    const union = this.ensureCoveredMacUnion();
    if (!union) return allUnconfPiecesCovered(targetUnconfPieces, this.coveredMacPieceSet, this.coveredMacPieces);
    for (const tp of targetUnconfPieces) {
      if (this.coveredMacPieceSet.has(tp)) continue;
      if (!setContainsAll(union, tp)) return false;
    }
    return true;
  }

  private subsumesCanonicalKeys(targetRule: CompiledProfileAdmission): boolean {
    const targetKeys = targetRule.canonicalRefKeys;
    if (!targetKeys) return false;
    if (!this.coveredKeys) {
      const keys = new Set<string>();
      for (const r of this.rules) {
        for (const k of r.canonicalRefKeys ?? []) keys.add(k);
      }
      this.coveredKeys = keys;
    }
    return setContainsAll(this.coveredKeys, targetKeys);
  }

  subsumes(targetProfileId: string | null | undefined, cause: "profiles" | "networks" | "address" | "mac" | undefined): boolean {
    if (!targetProfileId) return true;
    if (this.profileIds.size === 0) return false;
    if (this.profileIds.has(targetProfileId) || this.hasAll) return true;
    if (!this.admissions.hasProfiles()) return false;
    const targetRule = this.admissions.getRuleInfo(targetProfileId);
    if (targetRule === null || targetRule.kind === "none") return true;
    if (this.rules.has(targetRule)) return true;
    if (cause === "networks") {
      return targetRule.unknownNetworkIds.size > 0 && setContainsAll(this.coveredNets, targetRule.unknownNetworkIds);
    }
    if (cause === "mac") return this.subsumesMacTarget(targetRule);
    return this.subsumesCanonicalKeys(targetRule);
  }
}

function resolveInitialNaming(
  compiled: CompiledClients,
  macIdx: number | undefined,
  macClient: ClientDef | undefined,
  rangeMatches: readonly RangeMatch[],
): SelectionOutcome["naming"] {
  if (macIdx !== undefined && macClient) {
    return { index: macIdx, entry: macClient, matchedBy: "mac" };
  }
  const first = rangeMatches[0];
  const firstClient = first ? compiled.clients[first.index] : undefined;
  return first && firstClient ? { index: first.index, entry: firstClient, matchedBy: "source_range" } : null;
}

function unknownClientOutcome(
  naming: SelectionOutcome["naming"],
  cause: UnknownCause | undefined,
  profile: string,
  clientIndex?: number,
): SelectionOutcome {
  return {
    naming,
    profileId: null,
    source: "unknown",
    profileClient: null,
    unknownCause: cause,
    unknownProfile: profile,
    ...(clientIndex !== undefined ? { unknownClientIndex: clientIndex } : {}),
  };
}

interface EvalCandidatesInput {
  compiled: CompiledClients;
  admissions: CompiledAdmissions;
  naming: SelectionOutcome["naming"];
  mac: string | null;
  ip: ParsedIp | null;
  rangeMatches: readonly RangeMatch[];
  allowUnconfiguredMac: boolean;
  skipOtherUnknown: number | undefined;
  skipped: { union: UnknownPathUnion | null };
}

function evaluateMacCandidate(
  macIdx: number | undefined,
  macClient: ClientDef | undefined,
  input: EvalCandidatesInput,
): SelectionOutcome | null {
  if (macIdx === undefined || !macClient?.profile) return null;
  const res = input.admissions.check(macClient.profile, input.mac, input.ip);
  if (res.status === "admitted") {
    return {
      naming: input.naming,
      profileId: macClient.profile,
      source: "client",
      profileClient: { index: macIdx, entry: macClient, matchedBy: "mac" },
    };
  }
  if (res.status !== "unknown") return null;
  if (input.skipOtherUnknown === undefined || macIdx === input.skipOtherUnknown) {
    return unknownClientOutcome(input.naming, res.cause, macClient.profile, macIdx);
  }
  input.skipped.union = new UnknownPathUnion(input.admissions);
  input.skipped.union.add(macClient.profile);
  return null;
}

function evaluateRangeCandidates(input: EvalCandidatesInput): SelectionOutcome | null {
  for (const { index } of input.rangeMatches) {
    const c = input.compiled.clients[index];
    if (!c?.profile) continue;
    const res = input.admissions.check(c.profile, input.mac, input.ip, { allowUnconfiguredMac: input.allowUnconfiguredMac });
    if (res.status === "admitted") {
      return {
        naming: input.naming,
        profileId: c.profile,
        source: "client",
        profileClient: { index, entry: c, matchedBy: "source_range" },
      };
    }
    if (res.status !== "unknown") continue;
    if (input.skipOtherUnknown === undefined || index === input.skipOtherUnknown) {
      if (input.skipped.union?.subsumes(c.profile, res.cause)) continue;
      return unknownClientOutcome(input.naming, res.cause, c.profile, index);
    }
    input.skipped.union ??= new UnknownPathUnion(input.admissions);
    input.skipped.union.add(c.profile);
  }
  return null;
}

function evaluateDefaultOutcome(
  admissions: CompiledAdmissions,
  naming: SelectionOutcome["naming"],
  mac: string | null,
  ip: ParsedIp | null,
  defaultProfile: string | null | undefined,
  allowUnconfiguredMac: boolean,
  skippedUnion: UnknownPathUnion | null,
): SelectionOutcome {
  if (defaultProfile === undefined) {
    return { naming, profileId: null, source: "unknown", profileClient: null, unknownCause: "settings" };
  }
  if (defaultProfile === null) {
    return { naming, profileId: null, source: "none", profileClient: null };
  }
  const res = admissions.check(defaultProfile, mac, ip, { allowUnconfiguredMac });
  if (res.status === "admitted") {
    return { naming, profileId: defaultProfile, source: "default", profileClient: null };
  }
  if (res.status === "unknown" && !skippedUnion?.subsumes(defaultProfile, res.cause)) {
    return unknownClientOutcome(naming, res.cause, defaultProfile);
  }
  return { naming, profileId: null, source: "none", profileClient: null };
}

function applyMissingAddressRangeFallback(
  admissions: CompiledAdmissions,
  naming: SelectionOutcome["naming"],
  mac: string | null,
  allowUnconfiguredMac: boolean,
  defaultOutcome: SelectionOutcome,
  skipOtherUnknown: number | undefined,
): SelectionOutcome {
  const defId = defaultOutcome.source === "default" ? defaultOutcome.profileId : null;
  const hit = admissions.checkMissingAddressRangeFallback(mac, allowUnconfiguredMac, defId, skipOtherUnknown);
  if (hit?.kind === "possible") {
    return { naming, profileId: null, source: "unknown", profileClient: null, unknownCause: "address" };
  }
  if (hit?.kind === "unknown") {
    return unknownClientOutcome(naming, hit.cause, hit.profile, hit.index);
  }
  return defaultOutcome;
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
  opts?: { skipUnknownExceptIndex?: number; allowUnconfiguredMac?: boolean; rangeMatches?: readonly RangeMatch[] },
): SelectionOutcome {
  const macIdx = mac !== null ? compiled.macOwner.get(mac) : undefined;
  const macClient = macIdx !== undefined ? compiled.clients[macIdx] : undefined;
  const rangeMatches = opts?.rangeMatches ?? (ip !== null ? rangeMatchesForIp(compiled, ip) : []);
  const skipOtherUnknown = opts?.skipUnknownExceptIndex;
  const allowUnconfiguredMac = opts?.allowUnconfiguredMac === true && mac === null;
  const naming = resolveInitialNaming(compiled, macIdx, macClient, rangeMatches);
  const input: EvalCandidatesInput = {
    compiled,
    admissions,
    naming,
    mac,
    ip,
    rangeMatches,
    allowUnconfiguredMac,
    skipOtherUnknown,
    skipped: { union: null },
  };

  const macHit = evaluateMacCandidate(macIdx, macClient, input);
  if (macHit) return macHit;
  const rangeHit = evaluateRangeCandidates(input);
  if (rangeHit) return rangeHit;

  const defaultOutcome = evaluateDefaultOutcome(admissions, naming, mac, ip, defaultProfile, allowUnconfiguredMac, input.skipped.union);
  if (ip === null && !admissions.isMissingAddressDenied() && defaultOutcome.source !== "unknown") {
    return applyMissingAddressRangeFallback(admissions, naming, mac, allowUnconfiguredMac, defaultOutcome, skipOtherUnknown);
  }
  return defaultOutcome;
}

function collectAncestorMatches(
  nodes: readonly { range: OwnedRange; parent: number }[],
  leafId: number,
): RangeMatch[] {
  if (leafId < 0) return [];
  const rangeMatches: RangeMatch[] = [];
  const seenClient = new Set<number>();
  let cur = leafId;
  while (cur >= 0) {
    const node = nodes[cur];
    if (!node) break;
    cur = node.parent;
    if (!seenClient.has(node.range.index)) {
      seenClient.add(node.range.index);
      rangeMatches.push({ index: node.range.index, prefixLen: node.range.net.prefixLen, range: node.range.raw });
    }
  }
  return rangeMatches;
}

function rulePartiallyAdmitsPiece<T>(
  profileId: string | null | undefined,
  piece: readonly T[],
  admissions: CompiledAdmissions,
  splitRule: (rem: readonly T[], rule: CompiledProfileAdmission) => { intersected: boolean; admitted: T[]; remaining: T[] },
): boolean {
  if (!profileId) return false;
  const rule = admissions.getRuleInfo(profileId);
  if (rule?.kind !== "rules") return false;
  const sp = splitRule(piece, rule);
  return sp.intersected && sp.remaining.length > 0;
}

function doesPieceSplitByAdmission<T>(
  piece: readonly T[],
  rangeMatches: readonly RangeMatch[],
  out: SelectionOutcome,
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  defaultProfile: string | null | undefined,
  splitRule: (rem: readonly T[], rule: CompiledProfileAdmission) => { intersected: boolean; admitted: T[]; remaining: T[] },
): boolean {
  if (!admissions.hasProfiles()) return false;
  for (const { index } of rangeMatches) {
    if (rulePartiallyAdmitsPiece(compiled.clients[index]?.profile, piece, admissions, splitRule)) return true;
    if (out.source === "client" && out.profileClient?.index === index) return false;
    if (out.source === "unknown" && out.unknownClientIndex === index) return false;
  }
  const reachedDefault = out.source !== "client" && !(out.source === "unknown" && out.unknownClientIndex !== undefined);
  return reachedDefault && rulePartiallyAdmitsPiece(defaultProfile, piece, admissions, splitRule);
}

interface AddresslessFamilyInput<T extends { lo: number | bigint; hi: number | bigint }> {
  nodes: readonly { range: OwnedRange; interval: T; parent: number }[];
  avail: readonly T[];
  family: 4 | 6;
  nativeOf: (iv: T) => T[];
  split: (rem: readonly T[], sub: readonly T[]) => { intersected: boolean; admitted: T[]; remaining: T[] };
  splitRule: (rem: readonly T[], rule: CompiledProfileAdmission) => { intersected: boolean; admitted: T[]; remaining: T[] };
  compiled: CompiledClients;
  admissions: CompiledAdmissions;
  defaultProfile: string | null | undefined;
  opts: { skipUnknownExceptIndex?: number } | undefined;
  outcomes: SelectionOutcome[];
}

function evalAddresslessPiece<T extends { lo: number | bigint; hi: number | bigint }>(
  leafId: number,
  piece: readonly T[],
  input: AddresslessFamilyInput<T>,
): void {
  const firstIv = piece[0];
  if (!firstIv) return;
  const repIp: ParsedIp =
    input.family === 4 ? { family: 4, value: firstIv.lo as number } : { family: 6, value: firstIv.lo as bigint };
  const rangeMatches = collectAncestorMatches(input.nodes, leafId);
  const out = evaluateAt(input.compiled, input.admissions, null, repIp, input.defaultProfile, {
    ...input.opts,
    allowUnconfiguredMac: true,
    rangeMatches,
  });
  const splitByIp = doesPieceSplitByAdmission(
    piece,
    rangeMatches,
    out,
    input.compiled,
    input.admissions,
    input.defaultProfile,
    input.splitRule,
  );
  input.outcomes.push(
    splitByIp
      ? { naming: out.naming, profileId: null, source: "unknown", profileClient: null, unknownCause: "address" }
      : out,
  );
}

function evalAddresslessFamily<T extends { lo: number | bigint; hi: number | bigint }>(
  input: AddresslessFamilyInput<T>,
): void {
  if (input.avail.length === 0) return;
  let rem: readonly T[] = input.avail;
  for (let i = input.nodes.length - 1; i >= 0 && rem.length > 0; i--) {
    const u = input.nodes[i];
    if (!u) continue;
    const uNative = input.nativeOf(u.interval);
    const uFirst = uNative[0];
    const uLast = uNative[uNative.length - 1];
    const rFirst = rem[0];
    const rLast = rem[rem.length - 1];
    if (!uFirst || !uLast || !rFirst || !rLast) continue;
    if (uFirst.lo > rLast.hi || uLast.hi < rFirst.lo) continue;
    const sp = input.split(rem, uNative);
    if (sp.intersected) {
      evalAddresslessPiece(i, sp.admitted, input);
      rem = sp.remaining;
    }
  }
  if (rem.length > 0) evalAddresslessPiece(-1, rem, input);
}

/**
 * Evaluates a MAC-less / unconfigured-MAC range-only slot when no observed IP is present (`ip === null`),
 * over the exact uncovered native IPv4/IPv6 intervals (`uncovered`) that could have named the device.
 * Returns a concrete outcome whenever every address in `uncovered` yields the same selection outcome,
 * or `unknown` (`cause: "address"`) when different sub-ranges yield different outcomes.
 */
export function evaluateAddresslessRangeOnly(
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  uncovered: { v4: readonly V4Interval[]; v6: readonly V6Interval[] },
  defaultProfile: string | null | undefined,
  opts?: { skipUnknownExceptIndex?: number },
): SelectionOutcome {
  const forest = getPrefixForest(compiled);
  const outcomes: SelectionOutcome[] = [];

  evalAddresslessFamily({
    nodes: forest.v4Nodes,
    avail: uncovered.v4,
    family: 4,
    nativeOf: (iv) => [iv],
    split: v4SplitIntervals,
    splitRule: (rem, rule) => v4SplitPieces(rem, rule.v4Pieces),
    compiled,
    admissions,
    defaultProfile,
    opts,
    outcomes,
  });
  evalAddresslessFamily({
    nodes: forest.v6Nodes,
    avail: uncovered.v6,
    family: 6,
    nativeOf: (iv) => excludeMappedV6([iv]),
    split: v6SplitIntervals,
    splitRule: (rem, rule) => v6SplitPieces(rem, rule.v6Pieces),
    compiled,
    admissions,
    defaultProfile,
    opts,
    outcomes,
  });

  const first = outcomes[0];
  if (!first) {
    return evaluateAt(compiled, admissions, null, null, defaultProfile, { ...opts, allowUnconfiguredMac: true });
  }
  const pieceKey = (o: SelectionOutcome) =>
    `${o.naming?.index ?? -1}\0${o.source}\0${o.profileId ?? ""}\0${o.profileClient?.index ?? -1}\0${o.unknownCause ?? ""}\0${o.unknownProfile ?? ""}\0${o.unknownClientIndex ?? -1}`;
  const firstKey = pieceKey(first);
  if (outcomes.every((o) => pieceKey(o) === firstKey)) return first;
  const sameNaming = outcomes.every((o) => (o.naming?.index ?? -1) === (first.naming?.index ?? -1));
  return {
    naming: sameNaming ? first.naming : null,
    profileId: null,
    source: "unknown",
    profileClient: null,
    unknownCause: "address",
  };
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
