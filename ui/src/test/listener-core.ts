// Core's clash between listeners (config/validate.rs `bind_conflict`), for the tests and the
// demo. The page never works it out: it words core's answer (features/listeners/checks.ts).
import { canonicalIp, splitBind } from "../features/network/addresses";

interface Bound {
  id?: string;
  bind?: string;
  edges?: string[];
}

/** Core's `binds_overlap`: one port, and the same address or a wildcard that covers the other. */
function bindsOverlap(a: string, b: string): boolean {
  // `canonicalIp` reads no IPv6 zone, so the same text is compared first.
  if (a === b) return true;
  const [x, y] = [splitBind(a), splitBind(b)];
  const [p, q] = [canonicalIp(x?.ip ?? ""), canonicalIp(y?.ip ?? "")];
  if (p === null || q === null || Number(x?.port) !== Number(y?.port)) return false;
  const covers = (w: string, ip: string) => w === "::" || (w === "0.0.0.0" && !ip.includes(":"));
  return p === q || covers(p, q) || covers(q, p);
}

/** The other listener whose address on the edge overlaps the draft's. */
export function bindConflict<L extends Bound>(listeners: L[], draft: Bound, edge: string): L | undefined {
  return listeners.find((l) => l.id !== draft.id && (l.edges ?? []).includes(edge) && bindsOverlap(l.bind ?? "", draft.bind ?? ""));
}
