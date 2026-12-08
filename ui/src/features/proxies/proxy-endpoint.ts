import type { ProxyDef } from "@/api/types";

type Protocol = NonNullable<ProxyDef["protocol"]>;

/** The protocols a proxy speaks, as the editor offers and the list shows them. */
export const PROTOCOLS: { value: Protocol; label: string }[] = [
  { value: "socks5", label: "SOCKS5" },
  { value: "http", label: "HTTP" },
  { value: "https", label: "HTTPS" },
  { value: "mtls_tunnel", label: "mTLS tunnel" },
];

export function isProtocol(v: string): v is Protocol {
  return PROTOCOLS.some((p) => p.value === v);
}

export function protocolLabel(protocol: ProxyDef["protocol"]): string {
  return PROTOCOLS.find((p) => p.value === (protocol ?? "socks5"))?.label ?? String(protocol);
}

export function proxyEndpoint(proxy: ProxyDef) {
  return (proxy.protocol ?? "socks5") + "://" + proxy.address;
}
