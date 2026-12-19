import type { Settings } from "@/api/types";

/** How devices reach an edge's encrypted DNS: the same on every edge (core's `edge_dns` settings). */
export interface EncryptedDns {
  name: string;
  dotPort: number;
  dohPort: number;
}

/** The edges' encrypted DNS, or null while it is off (no name). */
export function encryptedDns(settings: Settings | undefined): EncryptedDns | null {
  const d = settings?.edge_dns;
  const name = d?.name?.trim().replace(/\.$/, "").toLowerCase();
  if (!d || !name) return null;
  return { name, dotPort: d.dot_port ?? 853, dohPort: d.doh_port ?? 9853 };
}

/** The extension uses the HTTPS listener directly. DNS clients also need its request path. */
export function edgeOrigin(d: EncryptedDns): string {
  const port = d.dohPort === 443 ? "" : `:${d.dohPort}`;
  return `https://${d.name}${port}`;
}

/** The DoH URL; with `profile`, the one that asks for that profile. */
export function dohUrl(d: EncryptedDns, profile?: string): string {
  const path = profile ? `/${profile}` : "";
  return `${edgeOrigin(d)}/dns-query${path}`;
}

/** The DoT server name; with `profile`, the one that asks for that profile. Devices use port 853 unless they can be told another. */
export function dotName(d: EncryptedDns, profile?: string): string {
  const host = profile ? `${profile}.${d.name}` : d.name;
  return d.dotPort === 853 ? host : `${host}:${d.dotPort}`;
}
