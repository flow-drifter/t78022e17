// Addresses as core writes them: an upstream's IP, and a listener's `ip:port` with IPv6 in
// brackets. Core is the authority on what it accepts; these save a round trip and let a form show
// an address and a port as two fields.

function isIpv4(s: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  return m !== null && m.slice(1).every((o) => Number(o) <= 255 && (o === "0" || !o.startsWith("0")));
}

function isIpv6(s: string): boolean {
  if (!s.includes(":") || /[^0-9a-fA-F:.]/.test(s)) return false;
  try {
    // The URL parser knows every written form of an IPv6 address.
    return new URL(`http://[${s}]/`).hostname.length > 2;
  } catch {
    return false;
  }
}

/** An IPv4 or IPv6 address, written without brackets, zone or prefix. */
export function isIpAddress(s: string): boolean {
  return isIpv4(s) || isIpv6(s);
}

export const isIpv4Address = isIpv4;
export const isIpv6Address = isIpv6;

/** `0.0.0.0` or `::` in any spelling, `::ffff:0.0.0.0` included (core's `is_unspecified`): every address of the machine. */
export function isUnspecified(ip: string): boolean {
  const c = canonicalIp(ip);
  return c === "0.0.0.0" || c === "::";
}

/**
 * An IP address as core compares it (Rust's `to_canonical`): IPv6 in its shortest form, an
 * IPv4-mapped IPv6 address as its IPv4 address. Null when it is not an address.
 */
export function canonicalIp(ip: string): string | null {
  if (isIpv4(ip)) return ip;
  if (!isIpv6(ip)) return null;
  // The URL parser writes an IPv6 host in its shortest form; nothing is fetched.
  const host = new URL("https://[" + ip + "]/").hostname.slice(1, -1);
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
  if (!mapped?.[1] || !mapped[2]) return host;
  const hi = Number.parseInt(mapped[1], 16);
  const lo = Number.parseInt(mapped[2], 16);
  return [hi >> 8, hi & 255, lo >> 8, lo & 255].join(".");
}

/** Whether an address is one every machine holds, as core judges a bind: unspecified or loopback, in any spelling. */
export function isWildcardOrLoopback(ip: string): boolean {
  const c = canonicalIp(ip);
  return c !== null && (c === "0.0.0.0" || c === "::" || c === "::1" || c.startsWith("127."));
}

/** A port as typed: a whole number from 1 to 65535, or null. */
export function parsePort(text: string): number | null {
  if (!/^\d{1,5}$/.test(text.trim())) return null;
  const n = Number(text.trim());
  return n >= 1 && n <= 65535 ? n : null;
}

/** `192.168.1.1:853` or `[::]:53` into its address and port; null when it is neither. */
export function splitBind(bind: string): { ip: string; port: string } | null {
  const v6 = /^\[([^\]]*)\]:(\d+)$/.exec(bind);
  if (v6?.[1] !== undefined && v6[2] !== undefined) return { ip: v6[1], port: v6[2] };
  const v4 = /^([^:]+):(\d+)$/.exec(bind);
  return v4?.[1] !== undefined && v4[2] !== undefined ? { ip: v4[1], port: v4[2] } : null;
}

/** An address and a port as core's `ip:port`, IPv6 in brackets. */
export function joinBind(ip: string, port: string | number): string {
  return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
}

/**
 * What to add after `bound`, the bind of the listener core says is in the way of `bind`, as core
 * words it: how the two relate, or nothing when they are the same text.
 */
export function clashNote(bound: string, bind: string): string {
  if (bound === bind) return "";
  const ip = (b: string) => canonicalIp(splitBind(b)?.ip ?? "");
  return ip(bound) === ip(bind) ? ` (the same address as ${bind})` : ` (which overlaps ${bind})`;
}

/** A DNS name as core checks one: labels of letters, digits and hyphens, at most 253 characters. */
export function isDnsName(name: string): boolean {
  const n = name.replace(/\.$/, "");
  return n.length > 0 && n.length <= 253 && n.split(".").every((l) => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(l));
}

/** core's `name_under_zones`: the name is one of the zones or under one. */
export function nameInZones(name: string, zones: string[]): boolean {
  const n = name.replace(/\.$/, "").toLowerCase();
  return zones.some((z) => {
    const zone = z.replace(/\.$/, "").toLowerCase();
    return zone !== "" && (n === zone || n.endsWith(`.${zone}`));
  });
}

/** Whether `name` is one of `zones` itself (a managed listener name must sit under a zone, not be one). */
export function isZoneItself(name: string, zones: string[]): boolean {
  const n = name.replace(/\.$/, "").toLowerCase();
  return zones.some((z) => z.replace(/\.$/, "").toLowerCase() === n);
}
