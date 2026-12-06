// Shared core-compatible IP, CIDR and MAC parsers (no JSX or path aliases so demo and app share one implementation).
// Matches core `net::parse_net` / `net::normalize_mac` / `logs::protection` and edge `dns::profiles::parse_range`.

export type ParsedIp = { family: 4; value: number } | { family: 6; value: bigint };

export interface ParsedRange {
  family: 4 | 6;
  /** Network address with host bits truncated (32-bit unsigned number for IPv4, 128-bit bigint for IPv6). */
  network: number | bigint;
  /** Canonical prefix length (0..32 for IPv4, 0..128 for IPv6, after IPv4-mapped IPv6 folding). */
  prefixLen: number;
  /** Canonical prefix key after truncating host bits and folding IPv4-mapped IPv6 (>= /96). */
  key: string;
}

// Six pairs of hex digits joined by `:` or `-` (core `net::normalize_mac` accepts both and mixed pair separators,
// and `client_name_problem` forbids this exact shape as a client name).
const PAIR_MAC = /^[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}$/i;
const CISCO_MAC = /^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$/i;
const COMPACT_MAC = /^[0-9a-f]{12}$/i;

/**
 * A MAC key in core's form (six hex pairs joined by `:` or `-`), normalized to lowercase `aa:bb:cc:dd:ee:ff`,
 * or null. Rejects IPv6 addresses, compact 12-hex strings, Cisco dot notation and client names so ambiguous
 * device keys and `admitted_sources` names keep their identity.
 */
export function normalizeMacKey(key: string): string | null {
  if (!PAIR_MAC.test(key)) return null;
  return key.toLowerCase().replaceAll("-", ":");
}

/**
 * A MAC address in an explicit MAC field (`MacListInput`, `client.macs`, `device.mac`), normalized to
 * core's lowercase `aa:bb:cc:dd:ee:ff` form, or null. Accepts colon/hyphen pairs (including mixed
 * separators supported by core), Cisco dot notation (`aabb.ccdd.eeff`) and compact 12-hex notation
 * (`aabbccddeeff`), while rejecting IPv6 addresses and non-MAC strings.
 */
export function normalizeMac(mac: string): string | null {
  const s = mac.trim();
  if (PAIR_MAC.test(s)) return s.toLowerCase().replaceAll("-", ":");
  if (CISCO_MAC.test(s)) {
    const hex = s.toLowerCase().replaceAll(".", "");
    return hex.match(/../g)?.join(":") ?? null;
  }
  if (COMPACT_MAC.test(s)) {
    return s.toLowerCase().match(/../g)?.join(":") ?? null;
  }
  return null;
}

function parseV4(a: string): number | null {
  const p = a.split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    // Disallow leading zeros in IPv4 octets, matching Rust `Ipv4Addr::from_str` and `ipnet`.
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
  // Optional embedded IPv4 is only valid in the final segment (never before `::`).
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

/**
 * Parses an exact IPv4 or IPv6 address (no surrounding whitespace) WITHOUT folding IPv4-mapped
 * IPv6 (`::ffff:a.b.c.d`) to IPv4, matching Rust `str::parse::<IpAddr>()` (used by core
 * `logs::query::devices` display matching).
 */
export function parseIpRaw(address: string): ParsedIp | null {
  const v4 = parseV4(address);
  if (v4 !== null) return { family: 4, value: v4 };
  const v6 = parseV6(address);
  if (v6 === null) return null;
  return { family: 6, value: v6 };
}

/** Parses an exact IPv4 or IPv6 address (no surrounding whitespace), folding IPv4-mapped IPv6 to IPv4. */
export function parseIpExact(address: string): ParsedIp | null {
  const raw = parseIpRaw(address);
  if (raw === null) return null;
  if (raw.family === 6 && raw.value >> 32n === 0xffffn) {
    return { family: 4, value: Number(raw.value & 0xffffffffn) };
  }
  return raw;
}

/** Parses an IPv4 or IPv6 address (trimmed), folding IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4. */
export function parseIp(address: string): ParsedIp | null {
  return parseIpExact(address.trim());
}

/**
 * Parses a CIDR prefix or bare IP address WITHOUT trimming or folding IPv4-mapped IPv6 to IPv4,
 * matching Rust `str::parse::<ipnet::IpNet>()` / `str::parse::<IpAddr>()` in core `logs::query::devices`.
 */
export function parseRangeRaw(range: string): ParsedRange | null {
  const parts = range.split("/");
  if (parts.length > 2) return null;
  const [addr = "", len] = parts;
  if (!addr) return null;
  const v4 = parseV4(addr);
  if (v4 !== null) {
    // Matches ipnet 2.12.3 `read_ipv4_net`: `read_number(10, 2, 33)` (accepts `/08`, `/00`; rejects `/024`, `/000`).
    if (len !== undefined && !/^\d{1,2}$/.test(len)) return null;
    const bits = len === undefined ? 32 : Number(len);
    if (bits > 32) return null;
    const network = bits === 0 ? 0 : (v4 & ((0xffffffff << (32 - bits)) >>> 0)) >>> 0;
    return { family: 4, network, prefixLen: bits, key: `4:${network}/${bits}` };
  }
  const v6 = parseV6(addr);
  if (v6 !== null) {
    // Matches ipnet 2.12.3 `read_ipv6_net`: `read_number(10, 3, 129)` (accepts `/064`, `/000`; rejects `/0064`, `/0000`).
    if (len !== undefined && !/^\d{1,3}$/.test(len)) return null;
    const bits = len === undefined ? 128 : Number(len);
    if (bits > 128) return null;
    const shift = BigInt(128 - bits);
    const network = bits === 0 ? 0n : (v6 >> shift) << shift;
    return { family: 6, network, prefixLen: bits, key: `6:${network}/${bits}` };
  }
  return null;
}

/**
 * Parses an address range (CIDR or bare address), truncating host bits and folding IPv4-mapped
 * IPv6 ranges (`>= /96`) to IPv4, matching core `net::parse_net` / `logs::protection::net_of`,
 * edge `dns::profiles::parse_range`, and pinned `ipnet 2.12.3` (`read_ipv4_net`: 1..=2 digits <= 32,
 * `read_ipv6_net`: 1..=3 digits <= 128). Rejects empty prefixes (`192.168.1.0/`), over-wide prefixes
 * (IPv4 `/024`, `/000`; IPv6 `/0064`, `/0000`), extra `/` components, and malformed/octal IPv4 octets.
 */
export function parseRange(range: string): ParsedRange | null {
  const raw = parseRangeRaw(range.trim());
  if (raw === null) return null;
  if (raw.family === 6 && raw.prefixLen >= 96 && typeof raw.network === "bigint" && raw.network >> 32n === 0xffffn) {
    const v4Net = Number(raw.network & 0xffffffffn);
    const v4Bits = raw.prefixLen - 96;
    return { family: 4, network: v4Net, prefixLen: v4Bits, key: `4:${v4Net}/${v4Bits}` };
  }
  return raw;
}

export function rangeContains(range: ParsedRange, ip: ParsedIp): boolean {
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

/** Whether an address is in a source range: one address, or a CIDR prefix, of the same canonical family. */
export function inRange(address: string, range: string): boolean {
  const ip = parseIp(address);
  const net = parseRange(range);
  return ip !== null && net !== null && rangeContains(net, ip);
}

/** Formats a canonical ParsedIp deterministically (IPv4 dotted quad or RFC 5952 lowercase IPv6). */
export function formatIp(ip: ParsedIp): string {
  if (ip.family === 4) {
    const n = ip.value;
    return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
  }
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(Number((ip.value >> BigInt(i * 16)) & 0xffffn));
  }
  // Find longest run of >= 2 zero groups (first wins ties, per RFC 5952 §4.2).
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    const len = j - i;
    if (len >= 2 && len > bestLen) {
      bestStart = i;
      bestLen = len;
    }
    i = j;
  }
  if (bestStart === -1) return groups.map((g) => g.toString(16)).join(":");
  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(":");
  return `${left}::${right}`;
}

export function compareParsedIp(a: ParsedIp, b: ParsedIp): number {
  if (a.family !== b.family) return a.family - b.family;
  if (a.family === 4) return a.value - (b.value as number);
  const bv = b.value as bigint;
  return a.value < bv ? -1 : a.value > bv ? 1 : 0;
}

export interface V4Interval {
  lo: number;
  hi: number;
}

export interface V6Interval {
  lo: bigint;
  hi: bigint;
}

export const ALL_V4_INTERVAL: V4Interval = { lo: 0, hi: 0xffffffff };
export const ALL_V4_COUNT = 0x1_0000_0000;
export const MAX_V6_VALUE = (1n << 128n) - 1n;
export const ALL_V6_INTERVAL: V6Interval = { lo: 0n, hi: MAX_V6_VALUE };
/** IPv4-mapped IPv6 prefix `::ffff:0:0/96`; edge/core fold these to IPv4 before IPv6 matching. */
export const IPV4_MAPPED_V6_INTERVAL: V6Interval = { lo: 0xffff00000000n, hi: 0xffffffffffffn };
/** Every canonical native IPv6 address (`::/0 \ ::ffff:0:0/96`). */
export const NATIVE_V6_INTERVALS: readonly V6Interval[] = [
  { lo: 0n, hi: 0xfffeffffffffn },
  { lo: 0x1000000000000n, hi: MAX_V6_VALUE },
];
export const NATIVE_V6_COUNT = (1n << 128n) - (1n << 32n);

/** Excludes unreachable IPv4-mapped `::ffff:0:0/96` from sorted IPv6 intervals without copying unaffected entries. */
export function excludeMappedV6(intervals: readonly V6Interval[]): V6Interval[] {
  if (intervals.length === 0) return [];
  const mLo = IPV4_MAPPED_V6_INTERVAL.lo;
  const mHi = IPV4_MAPPED_V6_INTERVAL.hi;
  let overlaps = false;
  for (const iv of intervals) {
    if (iv.lo <= mHi && iv.hi >= mLo) {
      overlaps = true;
      break;
    }
  }
  if (!overlaps) return intervals.slice();
  const out: V6Interval[] = [];
  for (const iv of intervals) {
    if (iv.hi < mLo || iv.lo > mHi) {
      out.push(iv);
      continue;
    }
    if (iv.lo < mLo) out.push({ lo: iv.lo, hi: mLo - 1n });
    if (iv.hi > mHi) out.push({ lo: mHi + 1n, hi: iv.hi });
  }
  return out;
}

/** Whether coalesced native IPv6 intervals cover all canonical IPv6 addresses (`::/0 \ ::ffff:0:0/96`). */
export function isAllNativeV6(intervals: readonly V6Interval[]): boolean {
  const a = intervals[0];
  const b = intervals[1];
  const n0 = NATIVE_V6_INTERVALS[0];
  const n1 = NATIVE_V6_INTERVALS[1];
  return (
    intervals.length === 2 &&
    a !== undefined &&
    b !== undefined &&
    n0 !== undefined &&
    n1 !== undefined &&
    a.lo === n0.lo &&
    a.hi === n0.hi &&
    b.lo === n1.lo &&
    b.hi === n1.hi
  );
}

/** Closed `[lo, hi]` interval for an IPv4 `ParsedRange`. */
export function v4IntervalOf(r: ParsedRange): V4Interval {
  const lo = typeof r.network === "number" ? r.network : Number(r.network);
  const hostMask = r.prefixLen === 0 ? 0xffffffff : r.prefixLen === 32 ? 0 : 0xffffffff >>> r.prefixLen;
  return { lo, hi: lo + hostMask };
}

/** Closed `[lo, hi]` interval for an IPv6 `ParsedRange`. */
export function v6IntervalOf(r: ParsedRange): V6Interval {
  const lo = typeof r.network === "bigint" ? r.network : BigInt(r.network);
  const hostMask = r.prefixLen === 128 ? 0n : (1n << BigInt(128 - r.prefixLen)) - 1n;
  return { lo, hi: lo + hostMask };
}

/** Canonical native IPv6 intervals for an IPv6 `ParsedRange`, excluding `::ffff:0:0/96`. */
export function v6NativeIntervalsOf(r: ParsedRange): V6Interval[] {
  return excludeMappedV6([v6IntervalOf(r)]);
}

/** Coalesces overlapping and adjacent IPv4 intervals into sorted, disjoint intervals, preserving object identity for unmerged entries. */
export function mergeV4Intervals(intervals: readonly V4Interval[]): V4Interval[] {
  if (intervals.length <= 1) return intervals.slice();
  const sorted = intervals.slice().sort((a, b) => a.lo - b.lo || a.hi - b.hi);
  const first = sorted[0];
  if (!first) return [];
  const out: V4Interval[] = [first];
  let lastOwned = false;
  for (let i = 1; i < sorted.length; i++) {
    const cur = sorted[i];
    const last = out[out.length - 1];
    if (!cur || !last) continue;
    if (cur.lo <= last.hi + 1) {
      if (cur.hi > last.hi) {
        if (lastOwned) {
          last.hi = cur.hi;
        } else {
          out[out.length - 1] = { lo: last.lo, hi: cur.hi };
          lastOwned = true;
        }
      }
    } else {
      out.push(cur);
      lastOwned = false;
    }
  }
  return out;
}

/** Coalesces overlapping and adjacent IPv6 intervals into sorted, disjoint intervals, preserving object identity for unmerged entries. */
export function mergeV6Intervals(intervals: readonly V6Interval[]): V6Interval[] {
  if (intervals.length <= 1) return intervals.slice();
  const sorted = intervals.slice().sort((a, b) => (a.lo < b.lo ? -1 : a.lo > b.lo ? 1 : a.hi < b.hi ? -1 : a.hi > b.hi ? 1 : 0));
  const first = sorted[0];
  if (!first) return [];
  const out: V6Interval[] = [first];
  let lastOwned = false;
  for (let i = 1; i < sorted.length; i++) {
    const cur = sorted[i];
    const last = out[out.length - 1];
    if (!cur || !last) continue;
    if (cur.lo <= last.hi + 1n) {
      if (cur.hi > last.hi) {
        if (lastOwned) {
          last.hi = cur.hi;
        } else {
          out[out.length - 1] = { lo: last.lo, hi: cur.hi };
          lastOwned = true;
        }
      }
    } else {
      out.push(cur);
      lastOwned = false;
    }
  }
  return out;
}

/** Binary search for the first interval with `hi >= targetLo`. */
function lowerBoundV4(sorted: readonly V4Interval[], targetLo: number): number {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    const item = sorted[mid];
    if (item && item.hi < targetLo) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** Binary search for the first IPv6 interval with `hi >= targetLo`. */
function lowerBoundV6(sorted: readonly V6Interval[], targetLo: bigint): number {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    const item = sorted[mid];
    if (item && item.hi < targetLo) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

export function v4IntervalsContainPoint(sorted: readonly V4Interval[], value: number): boolean {
  const idx = lowerBoundV4(sorted, value);
  const item = sorted[idx];
  return item !== undefined && item.lo <= value && value <= item.hi;
}

export function v6IntervalsContainPoint(sorted: readonly V6Interval[], value: bigint): boolean {
  const idx = lowerBoundV6(sorted, value);
  const item = sorted[idx];
  return item !== undefined && item.lo <= value && value <= item.hi;
}

export function v4IntervalsContainRange(sorted: readonly V4Interval[], target: V4Interval): boolean {
  const idx = lowerBoundV4(sorted, target.lo);
  const item = sorted[idx];
  return item !== undefined && item.lo <= target.lo && item.hi >= target.hi;
}

export function v6IntervalsContainRange(sorted: readonly V6Interval[], target: V6Interval): boolean {
  const idx = lowerBoundV6(sorted, target.lo);
  const item = sorted[idx];
  return item !== undefined && item.lo <= target.lo && item.hi >= target.hi;
}

export function v4IntervalsIntersect(a: readonly V4Interval[], b: readonly V4Interval[]): boolean {
  if (a.length === 0 || b.length === 0) return false;
  // When one side is much smaller, binary-search each element of the smaller side into the larger.
  if (a.length * 8 < b.length) {
    for (const x of a) {
      const idx = lowerBoundV4(b, x.lo);
      const y = b[idx];
      if (y && y.lo <= x.hi) return true;
    }
    return false;
  }
  if (b.length * 8 < a.length) {
    for (const y of b) {
      const idx = lowerBoundV4(a, y.lo);
      const x = a[idx];
      if (x && x.lo <= y.hi) return true;
    }
    return false;
  }
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const x = a[i];
    const y = b[j];
    if (!x || !y) break;
    if (x.hi < y.lo) i++;
    else if (y.hi < x.lo) j++;
    else return true;
  }
  return false;
}

export function v6IntervalsIntersect(a: readonly V6Interval[], b: readonly V6Interval[]): boolean {
  if (a.length === 0 || b.length === 0) return false;
  if (a.length * 8 < b.length) {
    for (const x of a) {
      const idx = lowerBoundV6(b, x.lo);
      const y = b[idx];
      if (y && y.lo <= x.hi) return true;
    }
    return false;
  }
  if (b.length * 8 < a.length) {
    for (const y of b) {
      const idx = lowerBoundV6(a, y.lo);
      const x = a[idx];
      if (x && x.lo <= y.hi) return true;
    }
    return false;
  }
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const x = a[i];
    const y = b[j];
    if (!x || !y) break;
    if (x.hi < y.lo) i++;
    else if (y.hi < x.lo) j++;
    else return true;
  }
  return false;
}

/**
 * Splits sorted disjoint `rem` against sorted disjoint `sub` into exact `admitted` (`rem ∩ sub`)
 * and `remaining` (`rem \ sub`) in `O(|rem| + k_overlap + log |sub|)`.
 */
export function v4SplitIntervals(
  rem: readonly V4Interval[],
  sub: readonly V4Interval[],
): { intersected: boolean; admitted: V4Interval[]; remaining: V4Interval[] } {
  const firstRem = rem[0];
  if (!firstRem || sub.length === 0) {
    return { intersected: false, admitted: [], remaining: rem.slice() };
  }
  const admitted: V4Interval[] = [];
  const remaining: V4Interval[] = [];
  let j = lowerBoundV4(sub, firstRem.lo);
  for (let i = 0; i < rem.length; i++) {
    const r = rem[i];
    if (!r) continue;
    let curLo = r.lo;
    const curHi = r.hi;
    let exhausted = false;
    while (j < sub.length) {
      const s = sub[j];
      if (!s) break;
      if (s.hi < curLo) {
        j++;
        continue;
      }
      if (s.lo > curHi) break;
      if (s.lo > curLo) {
        remaining.push({ lo: curLo, hi: s.lo - 1 });
      }
      const ovLo = s.lo > curLo ? s.lo : curLo;
      const ovHi = s.hi < curHi ? s.hi : curHi;
      admitted.push({ lo: ovLo, hi: ovHi });
      if (s.hi >= curHi) {
        exhausted = true;
        break;
      }
      curLo = s.hi + 1;
      j++;
    }
    if (!exhausted) {
      remaining.push({ lo: curLo, hi: curHi });
    }
  }
  return { intersected: admitted.length > 0, admitted, remaining };
}

/** IPv6 counterpart of `v4SplitIntervals`. */
export function v6SplitIntervals(
  rem: readonly V6Interval[],
  sub: readonly V6Interval[],
): { intersected: boolean; admitted: V6Interval[]; remaining: V6Interval[] } {
  const firstRem = rem[0];
  if (!firstRem || sub.length === 0) {
    return { intersected: false, admitted: [], remaining: rem.slice() };
  }
  const admitted: V6Interval[] = [];
  const remaining: V6Interval[] = [];
  let j = lowerBoundV6(sub, firstRem.lo);
  for (let i = 0; i < rem.length; i++) {
    const r = rem[i];
    if (!r) continue;
    let curLo = r.lo;
    const curHi = r.hi;
    let exhausted = false;
    while (j < sub.length) {
      const s = sub[j];
      if (!s) break;
      if (s.hi < curLo) {
        j++;
        continue;
      }
      if (s.lo > curHi) break;
      if (s.lo > curLo) {
        remaining.push({ lo: curLo, hi: s.lo - 1n });
      }
      const ovLo = s.lo > curLo ? s.lo : curLo;
      const ovHi = s.hi < curHi ? s.hi : curHi;
      admitted.push({ lo: ovLo, hi: ovHi });
      if (s.hi >= curHi) {
        exhausted = true;
        break;
      }
      curLo = s.hi + 1n;
      j++;
    }
    if (!exhausted) {
      remaining.push({ lo: curLo, hi: curHi });
    }
  }
  return { intersected: admitted.length > 0, admitted, remaining };
}

/** Merges and coalesces two already-sorted disjoint IPv4 interval lists in `O(|a| + |b|)`, preserving unmerged interval object identity. */
export function v4UnionSorted(a: readonly V4Interval[], b: readonly V4Interval[]): V4Interval[] {
  if (a.length === 0) return b.slice();
  if (b.length === 0) return a.slice();
  const out: V4Interval[] = [];
  let lastOwned = false;
  let i = 0;
  let j = 0;
  const push = (iv: V4Interval) => {
    const last = out[out.length - 1];
    if (last && iv.lo <= last.hi + 1) {
      if (iv.hi > last.hi) {
        if (lastOwned) {
          last.hi = iv.hi;
        } else {
          out[out.length - 1] = { lo: last.lo, hi: iv.hi };
          lastOwned = true;
        }
      }
    } else {
      out.push(iv);
      lastOwned = false;
    }
  };
  while (i < a.length && j < b.length) {
    const x = a[i];
    const y = b[j];
    if (!x || !y) break;
    if (x.lo <= y.lo) {
      push(x);
      i++;
    } else {
      push(y);
      j++;
    }
  }
  while (i < a.length) {
    const x = a[i++];
    if (x) push(x);
  }
  while (j < b.length) {
    const y = b[j++];
    if (y) push(y);
  }
  return out;
}

/** Merges and coalesces two already-sorted disjoint IPv6 interval lists in `O(|a| + |b|)`, preserving unmerged interval object identity. */
export function v6UnionSorted(a: readonly V6Interval[], b: readonly V6Interval[]): V6Interval[] {
  if (a.length === 0) return b.slice();
  if (b.length === 0) return a.slice();
  const out: V6Interval[] = [];
  let lastOwned = false;
  let i = 0;
  let j = 0;
  const push = (iv: V6Interval) => {
    const last = out[out.length - 1];
    if (last && iv.lo <= last.hi + 1n) {
      if (iv.hi > last.hi) {
        if (lastOwned) {
          last.hi = iv.hi;
        } else {
          out[out.length - 1] = { lo: last.lo, hi: iv.hi };
          lastOwned = true;
        }
      }
    } else {
      out.push(iv);
      lastOwned = false;
    }
  };
  while (i < a.length && j < b.length) {
    const x = a[i];
    const y = b[j];
    if (!x || !y) break;
    if (x.lo <= y.lo) {
      push(x);
      i++;
    } else {
      push(y);
      j++;
    }
  }
  while (i < a.length) {
    const x = a[i++];
    if (x) push(x);
  }
  while (j < b.length) {
    const y = b[j++];
    if (y) push(y);
  }
  return out;
}

/**
 * Appends sorted disjoint IPv4 intervals whose minimum `lo` is strictly greater than `out`'s last
 * `hi` (e.g., ordered prefix-tree children), coalescing adjacent endpoints in `O(|src|)` without
 * copying `out` or mutating shared interval objects.
 */
export function appendDisjointV4Intervals(out: V4Interval[], src: readonly V4Interval[]): void {
  for (const iv of src) {
    const last = out[out.length - 1];
    if (last && iv.lo <= last.hi + 1) {
      if (iv.hi > last.hi) out[out.length - 1] = { lo: last.lo, hi: iv.hi };
    } else {
      out.push(iv);
    }
  }
}

/** IPv6 counterpart of `appendDisjointV4Intervals`. */
export function appendDisjointV6Intervals(out: V6Interval[], src: readonly V6Interval[]): void {
  for (const iv of src) {
    const last = out[out.length - 1];
    if (last && iv.lo <= last.hi + 1n) {
      if (iv.hi > last.hi) out[out.length - 1] = { lo: last.lo, hi: iv.hi };
    } else {
      out.push(iv);
    }
  }
}

/** Whether any sorted piece in `pieces` contains IPv4 point `value`. */
export function v4PiecesContainPoint(pieces: readonly (readonly V4Interval[])[], value: number): boolean {
  for (const piece of pieces) {
    if (v4IntervalsContainPoint(piece, value)) return true;
  }
  return false;
}

/** Whether any sorted piece in `pieces` contains IPv6 point `value`. */
export function v6PiecesContainPoint(pieces: readonly (readonly V6Interval[])[], value: bigint): boolean {
  for (const piece of pieces) {
    if (v6IntervalsContainPoint(piece, value)) return true;
  }
  return false;
}

/** Whether any sorted piece in `pieces` intersects sorted disjoint `target`. */
export function v4PiecesIntersect(pieces: readonly (readonly V4Interval[])[], target: readonly V4Interval[]): boolean {
  for (const piece of pieces) {
    if (v4IntervalsIntersect(piece, target)) return true;
  }
  return false;
}

/** Whether any sorted piece in `pieces` intersects sorted disjoint `target`. */
export function v6PiecesIntersect(pieces: readonly (readonly V6Interval[])[], target: readonly V6Interval[]): boolean {
  for (const piece of pieces) {
    if (v6IntervalsIntersect(piece, target)) return true;
  }
  return false;
}

/** Splits sorted disjoint IPv4 `rem` against the union of shared sorted pieces without materializing a combined piece list. */
export function v4SplitPieces(
  rem: readonly V4Interval[],
  pieces: readonly (readonly V4Interval[])[],
): { intersected: boolean; admitted: V4Interval[]; remaining: V4Interval[] } {
  if (rem.length === 0 || pieces.length === 0) return { intersected: false, admitted: [], remaining: rem.slice() };
  if (pieces.length === 1) {
    const first = pieces[0];
    return first ? v4SplitIntervals(rem, first) : { intersected: false, admitted: [], remaining: rem.slice() };
  }
  let intersected = false;
  let admitted: V4Interval[] = [];
  let curRem: V4Interval[] = rem.slice();
  for (const piece of pieces) {
    if (curRem.length === 0) break;
    const sp = v4SplitIntervals(curRem, piece);
    if (sp.intersected) {
      intersected = true;
      admitted = admitted.length === 0 ? sp.admitted : v4UnionSorted(admitted, sp.admitted);
      curRem = sp.remaining;
    }
  }
  return { intersected, admitted, remaining: curRem };
}

/** Splits sorted disjoint IPv6 `rem` against the union of shared sorted pieces without materializing a combined piece list. */
export function v6SplitPieces(
  rem: readonly V6Interval[],
  pieces: readonly (readonly V6Interval[])[],
): { intersected: boolean; admitted: V6Interval[]; remaining: V6Interval[] } {
  if (rem.length === 0 || pieces.length === 0) return { intersected: false, admitted: [], remaining: rem.slice() };
  if (pieces.length === 1) {
    const first = pieces[0];
    return first ? v6SplitIntervals(rem, first) : { intersected: false, admitted: [], remaining: rem.slice() };
  }
  let intersected = false;
  let admitted: V6Interval[] = [];
  let curRem: V6Interval[] = rem.slice();
  for (const piece of pieces) {
    if (curRem.length === 0) break;
    const sp = v6SplitIntervals(curRem, piece);
    if (sp.intersected) {
      intersected = true;
      admitted = admitted.length === 0 ? sp.admitted : v6UnionSorted(admitted, sp.admitted);
      curRem = sp.remaining;
    }
  }
  return { intersected, admitted, remaining: curRem };
}

/** Whether the union of sorted IPv4 pieces covers every address in `target` (including cross-piece coalescing). */
export function v4PiecesContainRange(pieces: readonly (readonly V4Interval[])[], target: V4Interval): boolean {
  for (const piece of pieces) {
    if (v4IntervalsContainRange(piece, target)) return true;
  }
  return pieces.length > 1 && v4SplitPieces([target], pieces).remaining.length === 0;
}

/** Whether the union of sorted IPv6 pieces covers every address in `target` (including cross-piece coalescing). */
export function v6PiecesContainRange(pieces: readonly (readonly V6Interval[])[], target: V6Interval): boolean {
  for (const piece of pieces) {
    if (v6IntervalsContainRange(piece, target)) return true;
  }
  return pieces.length > 1 && v6SplitPieces([target], pieces).remaining.length === 0;
}

/** Coalesces sorted IPv4 pieces on demand while preserving object identity for unmerged intervals. */
export function mergeSortedV4Pieces(pieces: readonly (readonly V4Interval[])[]): readonly V4Interval[] {
  if (pieces.length === 0) return [];
  if (pieces.length === 1) return pieces[0] ?? [];
  if (pieces.length === 2) {
    const a = pieces[0];
    const b = pieces[1];
    return a && b ? v4UnionSorted(a, b) : (a ?? b ?? []);
  }
  const combined: V4Interval[] = [];
  for (const piece of pieces) {
    for (const iv of piece) combined.push(iv);
  }
  return mergeV4Intervals(combined);
}

/** Coalesces sorted native IPv6 pieces on demand while preserving object identity for unmerged intervals. */
export function mergeSortedV6Pieces(pieces: readonly (readonly V6Interval[])[]): readonly V6Interval[] {
  if (pieces.length === 0) return [];
  if (pieces.length === 1) return pieces[0] ?? [];
  if (pieces.length === 2) {
    const a = pieces[0];
    const b = pieces[1];
    return a && b ? v6UnionSorted(a, b) : (a ?? b ?? []);
  }
  const combined: V6Interval[] = [];
  for (const piece of pieces) {
    for (const iv of piece) combined.push(iv);
  }
  return mergeV6Intervals(combined);
}
