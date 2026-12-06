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
  const indexByName = new Map<string, number>();
  const macOwner = new Map<string, number>();
  const seenPrefixes = new Set<string>();
  const ranges: OwnedRange[] = [];
  const ownedRangesByClient = new Map<number, ParsedRange[]>();
  const membersByName = new Map<string, { macs: Set<string>; ranges: ParsedRange[] }>();
  const v4Maps = new Map<number, Map<number, OwnedRange>>();
  const v6Maps = new Map<number, Map<bigint, OwnedRange>>();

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
          const ownedEntry: OwnedRange = { net, raw: r, index: i };
          ranges.push(ownedEntry);
          const owned = ownedRangesByClient.get(i);
          if (owned) owned.push(net);
          else ownedRangesByClient.set(i, [net]);
          if (net.family === 4) {
            let bucket = v4Maps.get(net.prefixLen);
            if (!bucket) {
              bucket = new Map<number, OwnedRange>();
              v4Maps.set(net.prefixLen, bucket);
            }
            bucket.set(typeof net.network === "number" ? net.network : Number(net.network), ownedEntry);
          } else {
            let bucket = v6Maps.get(net.prefixLen);
            if (!bucket) {
              bucket = new Map<bigint, OwnedRange>();
              v6Maps.set(net.prefixLen, bucket);
            }
            bucket.set(typeof net.network === "bigint" ? net.network : BigInt(net.network), ownedEntry);
          }
        }
        member.ranges.push(net);
      }
    }
  }

  const v4Buckets: V4PrefixBucket[] = [...v4Maps.entries()]
    .sort((a, b) => b[0] - a[0])
    .map(([prefixLen, map]) => ({
      prefixLen,
      mask: prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0,
      map,
    }));
  const v6Buckets: V6PrefixBucket[] = [...v6Maps.entries()]
    .sort((a, b) => b[0] - a[0])
    .map(([prefixLen, map]) => ({
      prefixLen,
      shift: BigInt(128 - prefixLen),
      map,
    }));

  return { clients, indexByName, macOwner, ranges, ownedRangesByClient, v4Buckets, v6Buckets, membersByName };
}

/** Lightweight prefix-length hash index for matching an IP against an arbitrary range list in O(<=33 / <=129). */
export interface RangePrefixIndex {
  bestPrefixLen(ip: ParsedIp): number;
}

export function buildRangePrefixIndex(ranges: readonly ParsedRange[]): RangePrefixIndex {
  const v4Maps = new Map<number, Set<number>>();
  const v6Maps = new Map<number, Set<bigint>>();
  for (const r of ranges) {
    if (r.family === 4) {
      let set = v4Maps.get(r.prefixLen);
      if (!set) {
        set = new Set<number>();
        v4Maps.set(r.prefixLen, set);
      }
      set.add(typeof r.network === "number" ? r.network : Number(r.network));
    } else {
      let set = v6Maps.get(r.prefixLen);
      if (!set) {
        set = new Set<bigint>();
        v6Maps.set(r.prefixLen, set);
      }
      set.add(typeof r.network === "bigint" ? r.network : BigInt(r.network));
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
    },
  };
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
  v6Raw.sort((a, b) =>
    a.interval.lo < b.interval.lo
      ? -1
      : a.interval.lo > b.interval.lo
        ? 1
        : a.range.net.prefixLen - b.range.net.prefixLen,
  );

  const v4Nodes: V4ForestNode[] = [];
  const v4Roots: number[] = [];
  const v4NodesByClient = new Map<number, number[]>();
  const v4Stack: number[] = [];
  for (let i = 0; i < v4Raw.length; i++) {
    const item = v4Raw[i];
    if (!item) continue;
    while (v4Stack.length > 0) {
      const topIdx = v4Stack[v4Stack.length - 1];
      const topNode = topIdx !== undefined ? v4Nodes[topIdx] : undefined;
      if (topNode && topNode.interval.hi < item.interval.hi) v4Stack.pop();
      else break;
    }
    const parent = v4Stack.length > 0 ? (v4Stack[v4Stack.length - 1] ?? -1) : -1;
    const node: V4ForestNode = { id: i, range: item.range, interval: item.interval, parent, children: [] };
    v4Nodes.push(node);
    if (parent >= 0) v4Nodes[parent]?.children.push(i);
    else v4Roots.push(i);
    const list = v4NodesByClient.get(item.range.index);
    if (list) list.push(i);
    else v4NodesByClient.set(item.range.index, [i]);
    v4Stack.push(i);
  }

  const v6Nodes: V6ForestNode[] = [];
  const v6Roots: number[] = [];
  const v6NodesByClient = new Map<number, number[]>();
  const v6Stack: number[] = [];
  for (let i = 0; i < v6Raw.length; i++) {
    const item = v6Raw[i];
    if (!item) continue;
    while (v6Stack.length > 0) {
      const topIdx = v6Stack[v6Stack.length - 1];
      const topNode = topIdx !== undefined ? v6Nodes[topIdx] : undefined;
      if (topNode && topNode.interval.hi < item.interval.hi) v6Stack.pop();
      else break;
    }
    const parent = v6Stack.length > 0 ? (v6Stack[v6Stack.length - 1] ?? -1) : -1;
    const node: V6ForestNode = { id: i, range: item.range, interval: item.interval, parent, children: [] };
    v6Nodes.push(node);
    if (parent >= 0) v6Nodes[parent]?.children.push(i);
    else v6Roots.push(i);
    const list = v6NodesByClient.get(item.range.index);
    if (list) list.push(i);
    else v6NodesByClient.set(item.range.index, [i]);
    v6Stack.push(i);
  }

  compiled.prefixForest = { v4Nodes, v6Nodes, v4Roots, v6Roots, v4NodesByClient, v6NodesByClient };
  return compiled.prefixForest;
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
  const rawV6: V6Interval[] = [];
  for (const nodeId of forest.v6NodesByClient.get(clientIndex) ?? []) {
    const node = forest.v6Nodes[nodeId];
    if (!node) continue;
    const uNative = excludeMappedV6([node.interval]);
    if (uNative.length === 0) continue;
    if (node.children.length === 0) {
      for (const iv of uNative) rawV6.push(iv);
      continue;
    }
    const childIvs: V6Interval[] = [];
    for (const cid of node.children) {
      const ch = forest.v6Nodes[cid];
      if (!ch) continue;
      for (const iv of excludeMappedV6([ch.interval])) childIvs.push(iv);
    }
    const rem = childIvs.length > 0 ? v6SplitIntervals(uNative, mergeV6Intervals(childIvs)).remaining : uNative;
    for (const iv of rem) rawV6.push(iv);
  }
  const res = {
    v4: rawV4.length > 1 ? mergeV4Intervals(rawV4) : rawV4,
    v6: rawV6.length > 1 ? mergeV6Intervals(rawV6) : rawV6,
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

/**
 * All authoritative known MACs of a seen device (normalized, deduplicated, in deterministic order).
 * Excludes "seen at its address" hints on address-keyed devices (`device.mac == null`).
 */
export function deviceKnownMacs(device: Pick<DeviceIdentity, "key" | "mac"> & { macs?: readonly string[] }): string[] {
  const out: string[] = [];
  const primary = deviceMac(device);
  if (primary) out.push(primary);
  if (device.mac !== null && device.mac !== undefined && device.macs) {
    for (const raw of device.macs) {
      const m = normalizeMac(raw);
      if (m && !out.includes(m)) out.push(m);
    }
  }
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
  const knownMacs = deviceKnownMacs(device);
  const canonicalIps = canonicalDeviceIps(device);
  const baseAllowUnconf = mayCarryUnconfiguredMac(device);

  const rangeOnlyIps: (CanonicalAddress | null)[] = [];
  let uncoveredRanges: { v4: readonly V4Interval[]; v6: readonly V6Interval[] } | undefined;
  if (compiled && knownMacs.length > 0) {
    const retainedKey = retainedLoggedClient(device.key);
    const namedIdx = retainedKey !== null ? compiled.indexByName.get(retainedKey) : undefined;
    if (namedIdx !== undefined && compiled.ownedRangesByClient.has(namedIdx)) {
      if (canonicalIps.length > 0) {
        for (const ipSlot of canonicalIps) {
          if (rangeMatchesForIp(compiled, ipSlot.ip)[0]?.index === namedIdx) {
            rangeOnlyIps.push(ipSlot);
          }
        }
      } else {
        const uncov = uncoveredOwnedRangesForClient(compiled, namedIdx);
        if (uncov.v4.length > 0 || uncov.v6.length > 0) {
          uncoveredRanges = uncov;
          rangeOnlyIps.push(null);
        }
      }
    }
  }

  const macs: (string | null)[] = knownMacs.length > 0 ? knownMacs : [null];
  const ips: (CanonicalAddress | null)[] = canonicalIps.length > 0 ? canonicalIps : [null];
  const multiMacAxis = knownMacs.length > 1 || rangeOnlyIps.length > 0;
  const multiIp = canonicalIps.length > 1;
  const slots: DeviceEvalSlot[] = [];
  for (const mac of macs) {
    for (const ipSlot of ips) {
      const ip = ipSlot?.ip ?? null;
      const ipLabel = ipSlot?.label ?? null;
      const slotLabel = multiMacAxis
        ? multiIp && ipLabel !== null
          ? `${mac} at ${ipLabel}`
          : mac
        : ipLabel;
      slots.push({
        mac,
        ip,
        ipLabel,
        slotLabel,
        allowUnconfiguredMac: mac === null ? baseAllowUnconf : false,
      });
    }
  }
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
      const stats = new Map<string, { count: number; xor: number; sum: number }>();
      for (let pIdx = 0; pIdx < ctx.profiles.length; pIdx++) {
        const refs = ctx.profiles[pIdx]?.admitted_sources ?? DEFAULT_SOURCES;
        if (refs.length === 0) continue;
        const mix = Math.imul(pIdx + 1, 0x9e3779b1) >>> 0;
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
      for (const [key, st] of stats) {
        this.refGroupKeyByRef.set(key, st.count === 1 ? "u" : `s:${st.count}:${st.xor}:${st.sum}`);
      }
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

    for (const p of earlierProfiles) {
      if (this.ruleSubsumes(p, targetProfileId)) return true;
    }

    if (cause === "networks") {
      if (targetRule.unknownNetworkIds.size === 0) return false;
      const coveredNets = new Set<string>();
      for (const p of earlierProfiles) {
        const r = this.getRule(p);
        if (!r) continue;
        if (r.kind === "all") return true;
        for (const n of r.unknownNetworkIds) coveredNets.add(n);
      }
      for (const n of targetRule.unknownNetworkIds) {
        if (!coveredNets.has(n)) return false;
      }
      return true;
    }

    if (cause === "mac") {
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
      for (const n of targetRule.unknownNetworkIds) {
        if (!coveredNets.has(n)) return false;
      }
      const targetUnconfPieces = this.getUnconfiguredMacPieces(targetRule);
      for (const tp of targetUnconfPieces) {
        if (coveredMacPieceSet.has(tp)) continue;
        for (const m of tp) {
          let hit = false;
          for (const cp of coveredMacPieces) {
            if (cp.has(m)) {
              hit = true;
              break;
            }
          }
          if (!hit) return false;
        }
      }
      return true;
    }

    const targetKeys = targetRule.canonicalRefKeys;
    if (!targetKeys) return false;
    const coveredKeys = new Set<string>();
    for (const p of earlierProfiles) {
      const r = this.getRule(p);
      if (!r) continue;
      if (r.kind === "all") return true;
      if (r.canonicalRefKeys) {
        for (const k of r.canonicalRefKeys) coveredKeys.add(k);
      }
    }
    for (const k of targetKeys) {
      if (!coveredKeys.has(k)) return false;
    }
    return true;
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
    if (ip !== null) {
      if (rule.kind === "all") return { status: "admitted" };
      if (
        ip.family === 4
          ? v4PiecesContainPoint(rule.v4Pieces, ip.value)
          : v6PiecesContainPoint(rule.v6Pieces, ip.value)
      ) {
        return { status: "admitted" };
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
    if (rule.v4Pieces.length > 0 || rule.v6Pieces.length > 0) return { status: "unknown", cause: "address" };
    if (mac === null && opts.allowUnconfiguredMac && this.hasUnconfiguredAdmittedMac(rule)) {
      return { status: "unknown", cause: "mac" };
    }
    if (rule.hasUnknownNetworks) return { status: "unknown", cause: "networks" };
    return { status: "denied" };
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
    if (rule.v4Pieces.length > 0) {
      const ownedV4: V4Interval[] = [];
      for (const o of ownedRanges) {
        if (o.family === 4) ownedV4.push(v4IntervalOf(o));
      }
      if (ownedV4.length > 0 && v4PiecesIntersect(rule.v4Pieces, mergeV4Intervals(ownedV4))) {
        return { status: "possible" };
      }
    }
    if (rule.v6Pieces.length > 0) {
      const ownedV6: V6Interval[] = [];
      for (const o of ownedRanges) {
        if (o.family === 6) {
          for (const iv of v6NativeIntervalsOf(o)) ownedV6.push(iv);
        }
      }
      if (ownedV6.length > 0 && v6PiecesIntersect(rule.v6Pieces, mergeV6Intervals(ownedV6))) {
        return { status: "possible" };
      }
    }
    if (rule.hasUnknownNetworks) return { status: "unknown", cause: "networks" };
    return { status: "no" };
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
      for (const u of macSummary.unknowns) {
        if (defaultProfileId !== null && u.profile === defaultProfileId) continue;
        if (skipOtherUnknown === undefined || u.index === skipOtherUnknown) {
          return { kind: "unknown", cause: u.cause, profile: u.profile, index: u.index };
        }
      }
      return null;
    }

    if (hasDifferent(idx.ipProfiles)) return { kind: "possible" };
    if (mac !== null && this.anyDifferentMacReachableProfileAdmits(idx, mac, defaultProfileId)) {
      return { kind: "possible" };
    }
    if (allowUnconfiguredMac && hasDifferent(idx.unconfMacProfiles)) return { kind: "possible" };
    for (const u of idx.unknowns) {
      if (defaultProfileId !== null && u.profile === defaultProfileId) continue;
      if (skipOtherUnknown === undefined || u.index === skipOtherUnknown) {
        return { kind: "unknown", cause: u.cause, profile: u.profile, index: u.index };
      }
    }
    return null;
  }

  /** Returns the lazily indexed missing-address range fallback metadata for this compilation. */
  missingAddressRangeIndex(): MissingAddressRangeIndex {
    return this.getMissingAddressRangeIndex();
  }

  private getMissingAddressMacMap(idx: MissingAddressRangeIndex): Map<string, string[]> {
    if (this.missingAddrMacMap) return this.missingAddrMacMap;
    const map = new Map<string, string[]>();
    const pushDistinct = (arr: string[], pid: string) => {
      if (arr.length < 2 && !arr.includes(pid)) arr.push(pid);
    };
    for (const pid of idx.macReachableProfiles) {
      const rule = this.getRule(pid);
      if (!rule || rule.macPieces.length === 0) continue;
      for (const piece of rule.macPieces) {
        for (const m of piece) {
          const list = map.get(m);
          if (list) pushDistinct(list, pid);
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

  private runMissingAddressForest(macFilter: string | null): {
    ipProfiles: string[];
    unconfMacProfiles: string[];
    macReachableProfiles: string[];
    hasMacNodeWithAncestors: boolean;
    unknowns: { index: number; profile: string; cause: "profiles" | "networks" }[];
  } {
    const ipProfiles: string[] = [];
    const unconfMacProfiles: string[] = [];
    const macProfileSet = new Set<string>();
    const unknowns: { index: number; profile: string; cause: "profiles" | "networks" }[] = [];
    let hasMacNodeWithAncestors = false;
    const pushDistinct = (arr: string[], pid: string) => {
      if (arr.length < 2 && !arr.includes(pid)) arr.push(pid);
    };

    const forest = getPrefixForest(this.compiled);
    const walk = <T,>(
      nodes: readonly { range: OwnedRange; interval: T; parent: number; children: number[] }[],
      nativeOf: (iv: T) => T[],
      appendDisjoint: (out: T[], src: readonly T[]) => void,
      split: (rem: readonly T[], sub: readonly T[]) => { intersected: boolean; admitted: T[]; remaining: T[] },
      splitRule: (rem: readonly T[], rule: CompiledProfileAdmission) => { intersected: boolean; admitted: T[]; remaining: T[] },
      union: (a: readonly T[], b: readonly T[]) => T[],
    ) => {
      if (nodes.length === 0) return;
      const consumed: T[][] = Array.from({ length: nodes.length }, () => []);
      for (let i = nodes.length - 1; i >= 0; i--) {
        const u = nodes[i];
        if (!u) continue;
        const uNative = nativeOf(u.interval);
        if (uNative.length === 0) continue;
        const descConsumed: T[] = [];
        for (const childId of u.children) {
          const cc = consumed[childId];
          if (cc && cc.length > 0) appendDisjoint(descConsumed, cc);
        }
        const avail = descConsumed.length > 0 ? split(uNative, descConsumed).remaining : uNative;
        if (avail.length === 0) {
          consumed[i] = uNative;
          continue;
        }
        const c = this.compiled.clients[u.range.index];
        if (!c?.profile) {
          consumed[i] = descConsumed;
          continue;
        }
        const pid = c.profile;
        if (!this.profilesById) {
          if (this.assumeWithoutProfiles) {
            pushDistinct(ipProfiles, pid);
            consumed[i] = uNative;
          } else {
            unknowns.push({ index: u.range.index, profile: pid, cause: "profiles" });
            consumed[i] = descConsumed;
          }
          continue;
        }
        const rule = this.getRule(pid);
        if (rule === null || rule.kind === "none") {
          consumed[i] = descConsumed;
          continue;
        }
        if (rule.kind === "all" || (macFilter !== null && ruleHasMac(rule, macFilter))) {
          pushDistinct(ipProfiles, pid);
          consumed[i] = uNative;
          continue;
        }
        const sp = splitRule(avail, rule);
        if (sp.intersected) {
          pushDistinct(ipProfiles, pid);
          consumed[i] = sp.remaining.length === 0 ? uNative : union(descConsumed, sp.admitted);
        } else {
          consumed[i] = descConsumed;
          if (rule.hasUnknownNetworks) {
            unknowns.push({ index: u.range.index, profile: pid, cause: "networks" });
          }
        }
        if (macFilter === null && sp.remaining.length > 0 && rule.macPieces.length > 0) {
          macProfileSet.add(pid);
          if (u.parent >= 0) hasMacNodeWithAncestors = true;
          if (this.hasUnconfiguredAdmittedMac(rule)) {
            pushDistinct(unconfMacProfiles, pid);
          }
        }
      }
    };

    walk(
      forest.v4Nodes,
      (iv) => [iv],
      appendDisjointV4Intervals,
      v4SplitIntervals,
      (rem, rule) => v4SplitPieces(rem, rule.v4Pieces),
      v4UnionSorted,
    );
    walk(
      forest.v6Nodes,
      (iv) => excludeMappedV6([iv]),
      appendDisjointV6Intervals,
      v6SplitIntervals,
      (rem, rule) => v6SplitPieces(rem, rule.v6Pieces),
      v6UnionSorted,
    );

    return {
      ipProfiles,
      unconfMacProfiles,
      macReachableProfiles: [...macProfileSet],
      hasMacNodeWithAncestors,
      unknowns,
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
      if (
        ip.family === 4
          ? v4PiecesContainPoint(rule.v4Pieces, ip.value)
          : v6PiecesContainPoint(rule.v6Pieces, ip.value)
      ) {
        return { status: "admitted" };
      }
    } else if (!this.treatMissingAddressAsDenied && rule.kind === "all") {
      return { status: "admitted" };
    }
    if (macs.length > 0) {
      const hits = macs.filter((m) => ruleHasMac(rule, m)).length;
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
    if (networkId === EVERYONE) {
      return EVERYONE_SOURCE_PIECE;
    }
    if (!this.networksById) return null;
    const cached = this.networkPieceCache.get(networkId);
    if (cached) return cached;
    const netDef = this.networksById.get(networkId);
    if (!netDef) {
      this.networkPieceCache.set(networkId, EMPTY_SOURCE_PIECE);
      return EMPTY_SOURCE_PIECE;
    }
    const rawV4: V4Interval[] = [];
    const rawV6: V6Interval[] = [];
    const macs = new Set<string>();
    for (const entry of netDef.entries) {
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
    const piece: ParsedSourcePiece = {
      v4Intervals,
      v4Count: countV4Intervals(v4Intervals),
      v6Intervals,
      v6Count: countV6Intervals(v6Intervals),
      macs: macs.size > 0 ? macs : EMPTY_MAC_SET,
    };
    this.networkPieceCache.set(networkId, piece);
    return piece;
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
    const refKeysSet = new Set<string>();
    const canonicalRefs: { key: string; ref: SourceRef }[] = [];
    for (const ref of refs) {
      const key = "client" in ref ? `c:${ref.client}` : `n:${ref.network}`;
      if (!refKeysSet.has(key)) {
        refKeysSet.add(key);
        canonicalRefs.push({ key, ref });
      }
    }
    canonicalRefs.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    const sourceKey = canonicalRefs.map((x) => x.key).join("\0");
    const shared = this.ruleBySourceKey.get(sourceKey);
    if (shared) {
      this.cache.set(profileId, shared);
      return shared;
    }

    const v4Sources: { key: string; ivs: readonly V4Interval[]; count: number }[] = [];
    const v6Sources: { key: string; ivs: readonly V6Interval[]; count: bigint }[] = [];
    const macSources: { key: string; macs: ReadonlySet<string> }[] = [];
    let hasEveryone = false;
    let hasUnknownNetworks = false;
    let unknownNetSet: Set<string> | null = null;

    for (const { key, ref } of canonicalRefs) {
      if ("client" in ref) {
        const piece = this.getClientPiece(ref.client);
        if (piece.v4Intervals.length > 0) v4Sources.push({ key, ivs: piece.v4Intervals, count: piece.v4Count });
        if (piece.v6Intervals.length > 0) v6Sources.push({ key, ivs: piece.v6Intervals, count: piece.v6Count });
        if (piece.macs.size > 0) macSources.push({ key, macs: piece.macs });
        continue;
      }
      if (ref.network === EVERYONE) {
        hasEveryone = true;
        continue;
      }
      const piece = this.getNetworkPiece(ref.network);
      if (piece === null) {
        hasUnknownNetworks = true;
        if (!unknownNetSet) unknownNetSet = new Set<string>();
        unknownNetSet.add(ref.network);
        continue;
      }
      if (piece.v4Intervals.length > 0) v4Sources.push({ key, ivs: piece.v4Intervals, count: piece.v4Count });
      if (piece.v6Intervals.length > 0) v6Sources.push({ key, ivs: piece.v6Intervals, count: piece.v6Count });
      if (piece.macs.size > 0) macSources.push({ key, macs: piece.macs });
    }

    const groupByCooccurrence = <T extends { key: string }>(items: readonly T[]): T[][] => {
      if (items.length <= 1) return items.length === 1 && items[0] ? [[items[0]]] : [];
      const byGroup = new Map<string, T[]>();
      for (const item of items) {
        const gKey = this.refGroupKeyByRef.get(item.key) ?? "u";
        const list = byGroup.get(gKey);
        if (list) list.push(item);
        else byGroup.set(gKey, [item]);
      }
      return [...byGroup.values()];
    };

    // Keep large shared source pieces by reference and coalesce small pieces ONLY within the same
    // cross-profile co-occurrence group (so 64 shared small banks + 1 per-profile extra share one
    // merged bank across all profiles instead of duplicating 64 banks per profile).
    let v4Pieces: readonly (readonly V4Interval[])[];
    let v4Key = "";
    let admitsAllV4 = false;
    if (hasEveryone) {
      v4Pieces = ALL_V4_PIECES;
      admitsAllV4 = true;
    } else if (v4Sources.length === 0) {
      v4Pieces = EMPTY_V4_PIECES;
    } else {
      v4Key = v4Sources.map((s) => s.key).join("\0");
      let anyFull = false;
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
        if (isAllV4Intervals(s.ivs)) {
          anyFull = true;
          break;
        }
        if (s.ivs.length >= SHARED_PIECE_THRESHOLD) large.push(s.ivs);
        else small.push(s);
      }
      if (anyFull) {
        v4Pieces = ALL_V4_PIECES;
        admitsAllV4 = true;
      } else {
        for (const group of groupByCooccurrence(small)) {
          if (group.length === 1) {
            const only = group[0];
            if (only) large.push(only.ivs);
          } else if (group.length > 1) {
            const smallKey = group.map((s) => s.key).join("\0");
            let mergedSmall = this.smallV4ByRefKey.get(smallKey);
            if (!mergedSmall) {
              const combined: V4Interval[] = [];
              for (const s of group) {
                for (const iv of s.ivs) combined.push(iv);
              }
              mergedSmall = mergeV4Intervals(combined);
              this.smallV4ByRefKey.set(smallKey, mergedSmall);
            }
            large.push(mergedSmall);
          }
        }
        v4Pieces = large;
        admitsAllV4 =
          v4Pieces.length === 1
            ? isAllV4Intervals(v4Pieces[0] ?? EMPTY_V4_INTERVALS)
            : totalCount >= ALL_V4_COUNT &&
              minLo === 0 &&
              maxHi === 0xffffffff &&
              v4SplitPieces(ALL_V4_INTERVALS, v4Pieces).remaining.length === 0;
        if (admitsAllV4) v4Pieces = ALL_V4_PIECES;
      }
    }

    let v6Pieces: readonly (readonly V6Interval[])[];
    let v6Key = "";
    let admitsAllV6 = false;
    if (hasEveryone) {
      v6Pieces = NATIVE_V6_PIECES;
      admitsAllV6 = true;
    } else if (v6Sources.length === 0) {
      v6Pieces = EMPTY_V6_PIECES;
    } else {
      v6Key = v6Sources.map((s) => s.key).join("\0");
      let anyFull = false;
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
        if (isAllNativeV6(s.ivs)) {
          anyFull = true;
          break;
        }
        if (s.ivs.length >= SHARED_PIECE_THRESHOLD) large.push(s.ivs);
        else small.push(s);
      }
      if (anyFull) {
        v6Pieces = NATIVE_V6_PIECES;
        admitsAllV6 = true;
      } else {
        for (const group of groupByCooccurrence(small)) {
          if (group.length === 1) {
            const only = group[0];
            if (only) large.push(only.ivs);
          } else if (group.length > 1) {
            const smallKey = group.map((s) => s.key).join("\0");
            let mergedSmall = this.smallV6ByRefKey.get(smallKey);
            if (!mergedSmall) {
              const combined: V6Interval[] = [];
              for (const s of group) {
                for (const iv of s.ivs) combined.push(iv);
              }
              mergedSmall = excludeMappedV6(mergeV6Intervals(combined));
              this.smallV6ByRefKey.set(smallKey, mergedSmall);
            }
            large.push(mergedSmall);
          }
        }
        v6Pieces = large;
        admitsAllV6 =
          v6Pieces.length === 1
            ? isAllNativeV6(v6Pieces[0] ?? EMPTY_V6_INTERVALS)
            : totalCount >= NATIVE_V6_COUNT &&
              minLo === 0n &&
              maxHi === MAX_V6_VALUE &&
              v6SplitPieces(NATIVE_V6_INTERVALS, v6Pieces).remaining.length === 0;
        if (admitsAllV6) v6Pieces = NATIVE_V6_PIECES;
      }
    }

    let macPieces: readonly ReadonlySet<string>[];
    let macKey = "";
    let macUpperBound = 0;
    if (macSources.length === 0) {
      macPieces = EMPTY_MAC_PIECES;
    } else if (macSources.length === 1) {
      const only = macSources[0]?.macs ?? EMPTY_MAC_SET;
      macPieces = only.size > 0 ? [only] : EMPTY_MAC_PIECES;
      macUpperBound = only.size;
    } else {
      macKey = macSources.map((s) => s.key).join("\0");
      const largeMacs: ReadonlySet<string>[] = [];
      const smallMacs: { key: string; macs: ReadonlySet<string> }[] = [];
      for (const s of macSources) {
        if (s.macs.size >= SHARED_PIECE_THRESHOLD) {
          largeMacs.push(s.macs);
          macUpperBound += s.macs.size;
        } else {
          smallMacs.push(s);
        }
      }
      for (const group of groupByCooccurrence(smallMacs)) {
        if (group.length === 1) {
          const only = group[0];
          if (only) {
            largeMacs.push(only.macs);
            macUpperBound += only.macs.size;
          }
        } else if (group.length > 1) {
          const smallKey = group.map((s) => s.key).join("\0");
          let mergedSmall = this.smallMacsByRefKey.get(smallKey);
          if (!mergedSmall) {
            const combined = new Set<string>();
            for (const s of group) {
              for (const m of s.macs) combined.add(m);
            }
            mergedSmall = combined;
            this.smallMacsByRefKey.set(smallKey, mergedSmall);
          }
          largeMacs.push(mergedSmall);
          macUpperBound += mergedSmall.size;
        }
      }
      macPieces = largeMacs;
    }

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
    const macRefKey = macKey;
    const compiledRule: CompiledProfileAdmission = {
      kind: admitsAllV4 && admitsAllV6 ? "all" : "rules",
      v4Pieces,
      v6Pieces,
      macPieces,
      macUpperBound,
      get v4Intervals(): readonly V4Interval[] {
        if (v4Pieces.length === 0) return EMPTY_V4_INTERVALS;
        if (v4Pieces.length === 1) return v4Pieces[0] ?? EMPTY_V4_INTERVALS;
        if (v4RefKey) {
          const hit = v4Cache.get(v4RefKey);
          if (hit) return hit;
        }
        const merged = mergeSortedV4Pieces(v4Pieces);
        if (v4RefKey) v4Cache.set(v4RefKey, merged);
        return merged;
      },
      get v6Intervals(): readonly V6Interval[] {
        if (v6Pieces.length === 0) return EMPTY_V6_INTERVALS;
        if (v6Pieces.length === 1) return v6Pieces[0] ?? EMPTY_V6_INTERVALS;
        if (v6RefKey) {
          const hit = v6Cache.get(v6RefKey);
          if (hit) return hit;
        }
        const merged = mergeSortedV6Pieces(v6Pieces);
        if (v6RefKey) v6Cache.set(v6RefKey, merged);
        return merged;
      },
      get macs(): ReadonlySet<string> {
        if (macPieces.length === 0) return EMPTY_MAC_SET;
        if (macPieces.length === 1) return macPieces[0] ?? EMPTY_MAC_SET;
        if (macRefKey) {
          const hit = macCache.get(macRefKey);
          if (hit) return hit;
        }
        const merged = new Set<string>();
        for (const piece of macPieces) {
          for (const m of piece) merged.add(m);
        }
        if (macRefKey) macCache.set(macRefKey, merged);
        return merged;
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
    for (const mp of rule.macPieces) {
      if (!this.coveredMacPieceSet.has(mp)) {
        this.coveredMacPieceSet.add(mp);
        this.coveredMacPieces.push(mp);
        if (this.coveredMacUnion) {
          for (const m of mp) this.coveredMacUnion.add(m);
        }
      }
    }
    if (this.coveredKeys && rule.canonicalRefKeys) {
      for (const k of rule.canonicalRefKeys) this.coveredKeys.add(k);
    }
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
      if (targetRule.unknownNetworkIds.size === 0) return false;
      for (const n of targetRule.unknownNetworkIds) {
        if (!this.coveredNets.has(n)) return false;
      }
      return true;
    }

    if (cause === "mac") {
      for (const n of targetRule.unknownNetworkIds) {
        if (!this.coveredNets.has(n)) return false;
      }
      const targetUnconfPieces = this.admissions.getUnconfiguredMacPieces(targetRule);
      if (targetUnconfPieces.length === 0) return true;
      if (this.coveredMacPieces.length > 8 && !this.coveredMacUnion) {
        this.coveredMacUnion = new Set<string>();
        for (const cp of this.coveredMacPieces) {
          for (const m of cp) this.coveredMacUnion.add(m);
        }
      }
      for (const tp of targetUnconfPieces) {
        if (this.coveredMacPieceSet.has(tp)) continue;
        if (this.coveredMacUnion) {
          for (const m of tp) {
            if (!this.coveredMacUnion.has(m)) return false;
          }
        } else {
          for (const m of tp) {
            let hit = false;
            for (const cp of this.coveredMacPieces) {
              if (cp.has(m)) {
                hit = true;
                break;
              }
            }
            if (!hit) return false;
          }
        }
      }
      return true;
    }

    const targetKeys = targetRule.canonicalRefKeys;
    if (!targetKeys) return false;
    if (!this.coveredKeys) {
      this.coveredKeys = new Set<string>();
      for (const r of this.rules) {
        if (r.canonicalRefKeys) {
          for (const k of r.canonicalRefKeys) this.coveredKeys.add(k);
        }
      }
    }
    for (const k of targetKeys) {
      if (!this.coveredKeys.has(k)) return false;
    }
    return true;
  }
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

  const skipped = { union: null as UnknownPathUnion | null };
  const recordSkippedUnknown = (profileId: string) => {
    if (!skipped.union) skipped.union = new UnknownPathUnion(admissions);
    skipped.union.add(profileId);
  };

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
    if (res.status === "unknown") {
      if (skipOtherUnknown === undefined || macIdx === skipOtherUnknown) {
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
      recordSkippedUnknown(macClient.profile);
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
    if (res.status === "unknown") {
      if (skipOtherUnknown === undefined || index === skipOtherUnknown) {
        // Conditioning on earlier unknown entries along this prefix path denying `(mac, ip)` also
        // implies any target entry whose unknown admission sources are covered by their union denies `(mac, ip)`.
        if (skipped.union?.subsumes(c.profile, res.cause)) {
          continue;
        }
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
      recordSkippedUnknown(c.profile);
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
    } else if (res.status === "unknown" && !skipped.union?.subsumes(defaultProfile, res.cause)) {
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
    const defId = defaultOutcome.source === "default" ? defaultOutcome.profileId : null;
    const hit = admissions.checkMissingAddressRangeFallback(mac, allowUnconfiguredMac, defId, skipOtherUnknown);
    if (hit?.kind === "possible") {
      return {
        naming,
        profileId: null,
        source: "unknown",
        profileClient: null,
        unknownCause: "address",
      };
    }
    if (hit?.kind === "unknown") {
      return {
        naming,
        profileId: null,
        source: "unknown",
        profileClient: null,
        unknownCause: hit.cause,
        unknownProfile: hit.profile,
        unknownClientIndex: hit.index,
      };
    }
  }

  return defaultOutcome;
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

  const evalFamily = <T extends { lo: number | bigint; hi: number | bigint }>(
    nodes: readonly { range: OwnedRange; interval: T; parent: number }[],
    avail: readonly T[],
    family: 4 | 6,
    nativeOf: (iv: T) => T[],
    split: (rem: readonly T[], sub: readonly T[]) => { intersected: boolean; admitted: T[]; remaining: T[] },
    splitRule: (rem: readonly T[], rule: CompiledProfileAdmission) => { intersected: boolean; admitted: T[]; remaining: T[] },
  ) => {
    if (avail.length === 0) return;

    const evalPiece = (leafId: number, piece: readonly T[]) => {
      const firstIv = piece[0];
      if (!firstIv) return;
      const repIp: ParsedIp =
        family === 4
          ? { family: 4, value: firstIv.lo as number }
          : { family: 6, value: firstIv.lo as bigint };
      const rangeMatches: RangeMatch[] = [];
      if (leafId >= 0) {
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
      }
      const out = evaluateAt(compiled, admissions, null, repIp, defaultProfile, {
        ...opts,
        allowUnconfiguredMac: true,
        rangeMatches,
      });
      let splitByIp = false;
      if (admissions.hasProfiles()) {
        for (const { index } of rangeMatches) {
          const c = compiled.clients[index];
          if (c?.profile) {
            const rule = admissions.getRuleInfo(c.profile);
            if (rule && rule.kind === "rules") {
              const sp = splitRule(piece, rule);
              if (sp.intersected && sp.remaining.length > 0) {
                splitByIp = true;
                break;
              }
            }
          }
          if (out.source === "client" && out.profileClient?.index === index) break;
          if (out.source === "unknown" && out.unknownClientIndex === index) break;
        }
        if (
          !splitByIp &&
          out.source !== "client" &&
          !(out.source === "unknown" && out.unknownClientIndex !== undefined) &&
          defaultProfile
        ) {
          const defRule = admissions.getRuleInfo(defaultProfile);
          if (defRule && defRule.kind === "rules") {
            const sp = splitRule(piece, defRule);
            if (sp.intersected && sp.remaining.length > 0) splitByIp = true;
          }
        }
      }
      if (splitByIp) {
        outcomes.push({
          naming: out.naming,
          profileId: null,
          source: "unknown",
          profileClient: null,
          unknownCause: "address",
        });
      } else {
        outcomes.push(out);
      }
    };

    let rem: readonly T[] = avail;
    for (let i = nodes.length - 1; i >= 0 && rem.length > 0; i--) {
      const u = nodes[i];
      if (!u) continue;
      const uNative = nativeOf(u.interval);
      const uFirst = uNative[0];
      const uLast = uNative[uNative.length - 1];
      const rFirst = rem[0];
      const rLast = rem[rem.length - 1];
      if (!uFirst || !uLast || !rFirst || !rLast) continue;
      if (uFirst.lo > rLast.hi || uLast.hi < rFirst.lo) continue;
      const sp = split(rem, uNative);
      if (sp.intersected) {
        evalPiece(i, sp.admitted);
        rem = sp.remaining;
      }
    }
    if (rem.length > 0) evalPiece(-1, rem);
  };

  evalFamily(
    forest.v4Nodes,
    uncovered.v4,
    4,
    (iv) => [iv],
    v4SplitIntervals,
    (rem, rule) => v4SplitPieces(rem, rule.v4Pieces),
  );
  evalFamily(
    forest.v6Nodes,
    uncovered.v6,
    6,
    (iv) => excludeMappedV6([iv]),
    v6SplitIntervals,
    (rem, rule) => v6SplitPieces(rem, rule.v6Pieces),
  );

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
