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
