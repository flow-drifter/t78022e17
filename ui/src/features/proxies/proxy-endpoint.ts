import type { ProxyDef } from "@/api/types";

export function proxyEndpoint(proxy: ProxyDef) {
  return (proxy.protocol ?? "socks5") + "://" + proxy.address;
}
