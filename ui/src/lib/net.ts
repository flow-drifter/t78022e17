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
