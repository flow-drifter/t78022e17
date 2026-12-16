// Addresses as core writes them: an upstream's IP, and a listener's `ip:port` with IPv6 in
// brackets. Core is the authority on what it accepts; these save a round trip and let a form show
// an address and a port as two fields.

import { isIpv4Address as isIpv4, isIpv6Address as isIpv6 } from "../../lib/ip";
export { isIpAddress, isIpv4Address, isIpv6Address } from "../../lib/ip";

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

/** A port as typed: a whole number from 1 to 65535, or null. */
export function parsePort(text: string): number | null {
  if (!/^\d{1,5}$/.test(text.trim())) return null;
  const n = Number(text.trim());
  return n >= 1 && n <= 65535 ? n : null;
}

/** An address and a port as core's `ip:port`, IPv6 in brackets. */
export function joinBind(ip: string, port: string | number): string {
  return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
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
