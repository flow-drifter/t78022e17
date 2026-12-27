// `GET /attention`: what needs a person, worked out from the demo's own alerts, edges and secrets
// the way core does (web/attention.rs), so its counts are those of the pages it sums up.
import type { components } from "../src/api/schema";
import type { Alert, EdgeView } from "../src/api/types";
import { iso } from "./seed";

type Schemas = components["schemas"];

const RANK = { info: 0, warning: 1, critical: 2 } as const;
/** Core's default delay of `edge_offline`; the demo's edge conditions alert at once. */
const OFFLINE_AFTER_S = 300;

/** The subject an alert is about: open alerts of one kind and subject are one group. */
function subject(a: Alert): string {
  if (a.kind === "feed_added" && a.feed) return `provider:${a.feed_provider ?? ""}`;
  if (a.feed) return `feed:${a.feed}`;
  if (a.bundle) return `bundle:${a.bundle}`;
  if (a.feed_provider) return `provider:${a.feed_provider}`;
  return a.edge ? `edge:${a.edge}` : a.dedupe_key;
}

function groups(open: Alert[]): Schemas["AlertGroup"][] {
  const by = new Map<string, Schemas["AlertGroup"]>();
  for (const a of open) {
    // An informational alert is a record, but a new feed waits for a review.
    if (a.severity === "info" && a.kind !== "feed_added") continue;
    const key = `${a.kind}:${subject(a)}`;
    const g = by.get(key);
    if (!g) {
      by.set(key, { key, kind: a.kind, area: a.area, severity: a.severity, count: 1, since: a.first_seen, alert: a });
      continue;
    }
    g.count += 1;
    if (a.first_seen < g.since) g.since = a.first_seen;
    if (RANK[a.severity] > RANK[g.severity]) g.severity = a.severity;
    if (a.last_seen > g.alert.last_seen) g.alert = a;
  }
  return [...by.values()].sort((a, b) => RANK[b.severity] - RANK[a.severity] || b.since.localeCompare(a.since) || a.key.localeCompare(b.key));
}

function countsOf(open: Alert[]): Schemas["AlertCounts"] {
  const counts = { total: open.length, by_area: { traffic: 0, lists: 0, health: 0 } as Record<string, number>, by_severity: { info: 0, warning: 0, critical: 0 } as Record<string, number>, by_kind: {} as Record<string, number> };
  for (const a of open) {
    counts.by_area[a.area] = (counts.by_area[a.area] ?? 0) + 1;
    counts.by_severity[a.severity] = (counts.by_severity[a.severity] ?? 0) + 1;
    counts.by_kind[a.kind] = (counts.by_kind[a.kind] ?? 0) + 1;
  }
  return counts;
}

/** The offline edges whose alert has not opened yet. */
function watched(edges: EdgeView[], now: number): Schemas["WatchedCondition"][] {
  return edges.flatMap((e) => {
    const since = Date.parse(e.status?.last_seen ?? e.created_at ?? "");
    const at = since + OFFLINE_AFTER_S * 1000;
    if (e.status?.online || Number.isNaN(at) || at <= now) return [];
    const edge = e.id ?? "";
    return [{ key: `edge_offline:${edge}`, alert_kind: "edge_offline", edge, condition_key: null, since: iso(since), alert_after_s: OFFLINE_AFTER_S, alert_at: iso(at) }];
  });
}

/** `items` reads one of the demo's other collections. */
export function attention(alerts: Alert[], items: <T>(path: string) => T[], now: number): Schemas["Attention"] {
  const open = alerts.filter((a) => a.state === "open");
  const issues = items<Schemas["Issue"]>("/config/issues");
  const errors = issues.filter((i) => i.severity === "error").length;
  const pending = items<{ first_seen: string }>("/edges/pending");
  return {
    alerts: groups(open),
    waiting: {
      config_errors: errors,
      config_warnings: issues.length - errors,
      edges_pending: pending.length,
      edges_pending_since: pending.map((p) => p.first_seen).sort((a, b) => a.localeCompare(b))[0] ?? null,
      secrets_empty: items<{ has_value: boolean }>("/secrets").filter((x) => !x.has_value).length,
      clock_synced: true,
      write_fault: null,
    },
    watched: watched(items<EdgeView>("/edges"), now),
    counts: countsOf(open),
    state: "ok",
  };
}
