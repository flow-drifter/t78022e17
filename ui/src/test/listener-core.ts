// Core's clash between listeners (config/validate.rs `bind_conflict`), for the tests and the
// demo. The page never works it out: it words core's answer (features/listeners/checks.ts).
import { canonicalIp, joinBind, splitBind } from "../features/network/addresses";

interface Bound {
  id?: string;
  bind?: string;
  edges?: string[];
}

/** One text for every spelling of a bind's socket address. */
function bindAddr(bind: string): string {
  const at = splitBind(bind);
  const ip = at && canonicalIp(at.ip);
  return at && ip ? joinBind(ip, Number(at.port)) : bind;
}

/** The other listener that already binds the draft's address on the edge. */
export function bindConflict<L extends Bound>(listeners: L[], draft: Bound, edge: string): L | undefined {
  const addr = bindAddr(draft.bind ?? "");
  return listeners.find((l) => l.id !== draft.id && (l.edges ?? []).includes(edge) && bindAddr(l.bind ?? "") === addr);
}
