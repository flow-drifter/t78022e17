// Core's rollout items (`RolloutItem`, API-NEEDS A-3) for an edge status captured before core
// served them: the versions it `named`, applied once the edge reported them active. The mock API
// and the demo add them to such answers; a test that states its own `rollout` keeps it.

interface Named {
  kind: string;
  target: string;
  id: string;
  named_at: string;
  active_at?: string | null;
}

export function rolloutItem(n: Named, online: boolean) {
  const applied = !!n.active_at;
  let reason: string | null = null;
  if (!applied) reason = online ? "activating" : "offline";
  return {
    kind: n.kind,
    target: n.target,
    published: n.id,
    published_at: n.named_at,
    applied: applied ? n.id : null,
    applied_at: n.active_at ?? null,
    pending_since: applied ? null : n.named_at,
    state: applied ? "applied" : "pending",
    reason,
    detail: null,
    mixed: false,
  };
}

export function rolloutFromNamed(named: Named[], online: boolean) {
  const items = named.map((n) => rolloutItem(n, online));
  return {
    state: items.some((i) => i.state === "pending") ? "pending" : "applied",
    config: items.find((i) => i.kind === "config") ?? null,
    bundles: items.filter((i) => i.kind === "bundle"),
    verdict_sets: items.filter((i) => i.kind === "verdict_set"),
  };
}

/** An edge status answer with its rollout: the one it states, or one from what it names. */
export function withRollout(path: string, body: unknown): unknown {
  if (!/^\/edges\/[^/]+\/status$/.test(path) || body === null || typeof body !== "object") return body;
  const b = body as { rollout?: unknown; named?: Named[]; online?: boolean };
  if (b.rollout !== undefined || !Array.isArray(b.named)) return body;
  return { ...b, rollout: rolloutFromNamed(b.named, b.online ?? false) };
}
