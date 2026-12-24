// Addresses as core writes them: an upstream's IP, and a listener's `ip:port` with IPv6 in
// brackets. Core is the authority on what it accepts; these save a round trip and let a form show
// an address and a port as two fields.

import { isIpv4Address as isIpv4, isIpv6Address as isIpv6 } from "../../lib/ip";
export { isIpAddress, isIpv4Address, isIpv6Address } from "../../lib/ip";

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
