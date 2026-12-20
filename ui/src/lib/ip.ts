const CORE_MAX_ADVERTISED_ADDRESSES = 32;

function parseIpv4Octets(s: string): [number, number, number, number] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const parts = m.slice(1);
  if (!parts.every((o) => Number(o) <= 255 && (o === "0" || !o.startsWith("0")))) return null;
  return [Number(parts[0]), Number(parts[1]), Number(parts[2]), Number(parts[3])];
}

function parseHexGroup(part: string): number | null {
  if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
  return Number.parseInt(part, 16);
}

function parseIpv6SegmentList(parts: string[]): number[] | null {
  const out: number[] = [];
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i] ?? "";
    if (p.includes(".")) {
      if (i !== parts.length - 1) return null;
      const v4 = parseIpv4Octets(p);
      if (!v4) return null;
      out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      continue;
    }
    const g = parseHexGroup(p);
    if (g === null) return null;
    out.push(g);
  }
  return out;
}

function parseIpv6Groups(s: string): number[] | null {
  if (!s.includes(":") || /[^0-9a-fA-F:.]/.test(s)) return null;
  const halves = s.split("::");
  if (halves.length > 2) return null;
  if (halves.length === 1) {
    const groups = parseIpv6SegmentList(s.split(":"));
    return groups && groups.length === 8 ? groups : null;
  }
  const leftRaw = halves[0] ?? "";
  const rightRaw = halves[1] ?? "";
  if (leftRaw.includes(".")) return null;
  const left = leftRaw ? parseIpv6SegmentList(leftRaw.split(":")) : [];
  const right = rightRaw ? parseIpv6SegmentList(rightRaw.split(":")) : [];
  if (!left || !right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...Array<number>(missing).fill(0), ...right];
}

function formatIpv6(groups: readonly number[]): string {
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen += 1;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(":");
  }
  const head = groups
    .slice(0, bestStart)
    .map((g) => g.toString(16))
    .join(":");
  const tail = groups
    .slice(bestStart + bestLen)
    .map((g) => g.toString(16))
    .join(":");
  return `${head}::${tail}`;
}

function ipv4MappedOctets(groups: readonly number[]): [number, number, number, number] | null {
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const hi = groups[6] ?? 0;
    const lo = groups[7] ?? 0;
    return [hi >> 8, hi & 0xff, lo >> 8, lo & 0xff];
  }
  return null;
}

function isIpv4Unspecified(o: readonly [number, number, number, number]): boolean {
  return o[0] === 0 && o[1] === 0 && o[2] === 0 && o[3] === 0;
}

function isIpv4Multicast(o: readonly [number, number, number, number]): boolean {
  return (o[0] & 0xf0) === 224;
}

function isIpv4Broadcast(o: readonly [number, number, number, number]): boolean {
  return o[0] === 255 && o[1] === 255 && o[2] === 255 && o[3] === 255;
}

function isIpv6Unspecified(g: readonly number[]): boolean {
  return g.every((part) => part === 0);
}

function isIpv6Multicast(g: readonly number[]): boolean {
  return ((g[0] ?? 0) & 0xff00) === 0xff00;
}

function isIpv6LinkLocal(g: readonly number[]): boolean {
  return ((g[0] ?? 0) & 0xffc0) === 0xfe80;
}

function isIpv4(s: string): boolean {
  return parseIpv4Octets(s) !== null;
}

function isIpv6(s: string): boolean {
  return parseIpv6Groups(s) !== null;
}

/** An IPv4 or IPv6 address, written without brackets, zone or prefix. */
export function isIpAddress(s: string): boolean {
  return isIpv4(s) || isIpv6(s);
}

export const isIpv4Address = isIpv4;
export const isIpv6Address = isIpv6;

function normalizeOneAdvertisedAddress(raw: string): { ok: true; canonical: string } | { ok: false; error: string } {
  const v4 = parseIpv4Octets(raw);
  if (v4) {
    if (isIpv4Unspecified(v4) || isIpv4Multicast(v4) || isIpv4Broadcast(v4)) {
      return { ok: false, error: `"${raw}" is not a unicast IP address.` };
    }
    return { ok: true, canonical: v4.join(".") };
  }
  const v6 = parseIpv6Groups(raw);
  if (!v6) {
    return { ok: false, error: `"${raw}" is not an IP address literal (omit brackets, ports, zones, and prefixes).` };
  }
  const mapped = ipv4MappedOctets(v6);
  if (mapped) {
    if (isIpv4Unspecified(mapped) || isIpv4Multicast(mapped) || isIpv4Broadcast(mapped)) {
      return { ok: false, error: `"${raw}" is not a unicast IP address.` };
    }
    return { ok: true, canonical: mapped.join(".") };
  }
  if (isIpv6Unspecified(v6) || isIpv6Multicast(v6)) {
    return { ok: false, error: `"${raw}" is not a unicast IP address.` };
  }
  return { ok: true, canonical: formatIpv6(v6) };
}

/**
 * Validates and normalizes `web.addresses` to match Core's `normalize_web_addresses`
 * (`apps/picket-core/src/settings.rs`): at most 32 exact IP literals, canonicalizing
 * IPv4-mapped IPv6 to IPv4 before rejecting unspecified, multicast, and broadcast entries,
 * then deduplicating while preserving first-seen order.
 */
export function parseAndValidateWebAddresses(
  raw: string,
): { ok: true; addresses: string[] } | { ok: false; error: string } {
  const tokens = raw
    .split(/[\s,]+/)
    .map((part) => part.trim())
    .filter(Boolean);
  if (tokens.length > CORE_MAX_ADVERTISED_ADDRESSES) {
    return { ok: false, error: `Advertised addresses hold at most ${CORE_MAX_ADVERTISED_ADDRESSES} entries.` };
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const token of tokens) {
    const res = normalizeOneAdvertisedAddress(token);
    if (!res.ok) return res;
    if (!seen.has(res.canonical)) {
      seen.add(res.canonical);
      out.push(res.canonical);
    }
  }
  return { ok: true, addresses: out };
}

/**
 * Validates a Core listener bind address (`web.bind`, `downloads.bind`, `edge_api.bind`,
 * `metrics.bind`) to match Core's `check_bind` (`apps/picket-core/src/settings.rs`).
 */
export function validateBindAddress(
  raw: string,
): { ok: true; value: string | null } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, value: null };
  const v4 = parseIpv4Octets(trimmed);
  if (v4) {
    if (isIpv4Unspecified(v4)) {
      return { ok: false, error: `${trimmed} is every address: leave the bind address empty instead.` };
    }
    if (isIpv4Multicast(v4) || isIpv4Broadcast(v4)) {
      return { ok: false, error: `${trimmed} is not a unicast address.` };
    }
    return { ok: true, value: v4.join(".") };
  }
  const v6 = parseIpv6Groups(trimmed);
  if (!v6) {
    return { ok: false, error: `"${trimmed}" is not an IP address literal (omit brackets, ports, zones, and prefixes).` };
  }
  const mapped = ipv4MappedOctets(v6);
  if (isIpv6Unspecified(v6) || (mapped !== null && isIpv4Unspecified(mapped))) {
    return { ok: false, error: `${trimmed} is every address: leave the bind address empty instead.` };
  }
  if (mapped !== null) {
    if (isIpv4Multicast(mapped) || isIpv4Broadcast(mapped)) {
      return { ok: false, error: `${trimmed} is not a unicast address.` };
    }
    return { ok: false, error: `Write ${trimmed} as its IPv4 address (${mapped.join(".")}).` };
  }
  if (isIpv6Multicast(v6)) {
    return { ok: false, error: `${trimmed} is not a unicast address.` };
  }
  if (isIpv6LinkLocal(v6)) {
    return {
      ok: false,
      error: `${trimmed} is link-local, which needs an interface: use another of Core's addresses.`,
    };
  }
  return { ok: true, value: formatIpv6(v6) };
}
