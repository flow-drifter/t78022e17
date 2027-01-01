// Alerts with their evidence, temporary allows, and the DNSSEC audit.
import type { Alert } from "../../src/api/types";
import type { Core } from "../core";
import { pageOf } from "../paging";
import type { Call, Routes, Schemas } from "../routes";
import { rangeOf, rangeUsed } from "../time";
import type { Device } from "../world";
import { alertKinds } from "./alerts/catalogue";
import { allowGrants, Allows, tempAllows } from "./alerts/allows";
import { DnssecAudit, dnssecResults } from "./alerts/dnssec";
import { Evidence, evidence, evidenceCopy, exportEvidence } from "./alerts/evidence";
import { AlertStore } from "./alerts/store";
import { deviceContext } from "./traffic/detail";

export type NewAlert = Pick<Alert, "kind" | "severity" | "title" | "dedupe_key"> & Partial<Alert>;

export interface AlertsArea {
  /** Every alert, in the order of Core's list. */
  all: () => Alert[];
  /** Raises an alert, or counts another occurrence of an open one with the same `dedupe_key`. */
  raise: (alert: NewAlert) => Alert;
  /** Resolves the open alert with this `dedupe_key`, as its cause is gone. */
  clear: (dedupeKey: string) => void;
  /** The temporary allow that lets a device reach a name at a moment. */
  allowFor: (device: Device, name: string, at: number) => string | undefined;
  /** What Core's check of the answers found, newest first. */
  dnssecResults: () => Schemas["DnssecResult"][];
  detail: (alert: Alert) => Schemas["AlertDetail"];
  store: AlertStore;
  evidence: Evidence;
  allows: Allows;
}

export function createAlerts(core: Core): AlertsArea {
  const store = new AlertStore(core);
  const allows = new Allows(core);
  const audit = new DnssecAudit(core);
  return {
    store,
    allows,
    evidence: new Evidence(core),
    all: () => store.all(),
    raise: (alert) => store.raise(alert),
    clear: (key) => store.clear(key),
    allowFor: (device, name, at) => allows.allowFor(device, name, at),
    dnssecResults: () => audit.results(),
    detail(alert) {
      const details: { record?: unknown; device?: unknown } = alert.details && typeof alert.details === "object" ? alert.details : {};
      const q = typeof details.record === "string" ? core.areas.traffic.query(details.record) : undefined;
      return {
        alert, ...store.history(alert.id),
        device_id: core.world.devices.find((d) => d.mac === details.device)?.id ?? null,
        device_context: q ? deviceContext(core, q) : null,
      };
    },
  };
}

/** The catalogue that a real Core gave, with the delays as they are set here. */
function alertsPage(core: Core, { query: q, now }: Call<"GET /alerts">): Schemas["RangedPage"] {
  const range = q.from ? rangeOf(q, now, core.startedAt - core.areas.system.installedMs()) : undefined;
  const items = core.areas.alerts.all().filter((a) =>
    (!q.state || a.state === q.state) && (!q.area || a.area === q.area) && (!q.type || a.type === q.type) && (!q.severity || a.severity === q.severity) &&
    (!q.kind || a.kind === q.kind) && (!q.edge || a.edge === q.edge) && (!q.bundle || a.bundle === q.bundle) &&
    (!range || (Date.parse(a.first_seen) < range.to && Date.parse(a.last_seen) >= range.from)));
  return { ...pageOf(items, q, (a) => a.id), range: range ? rangeUsed(range) : null };
}

function countsOf(alerts: readonly Alert[]): Schemas["AlertCounts"] {
  const by_area: Record<string, number> = { traffic: 0, lists: 0, health: 0 };
  const by_severity: Record<string, number> = { critical: 0, warning: 0, info: 0 };
  const by_kind: Record<string, number> = {};
  for (const { area, severity, kind } of alerts) {
    by_area[area] = (by_area[area] ?? 0) + 1;
    by_severity[severity] = (by_severity[severity] ?? 0) + 1;
    by_kind[kind] = (by_kind[kind] ?? 0) + 1;
  }
  return { total: alerts.length, by_area, by_severity, by_kind };
}

/** What an alert is about. New feeds wait for a review together, by provider. */
function subjectOf(a: Alert): string {
  if (a.kind === "feed_added" && a.feed) return `provider:${a.feed_provider ?? ""}`;
  const subject = [["feed", a.feed], ["bundle", a.bundle], ["provider", a.feed_provider], ["edge", a.edge]].find(([, id]) => id);
  return subject ? subject.join(":") : a.dedupe_key;
}

const RANK = { critical: 2, warning: 1, info: 0 };

/** Open alerts of one cause together (apps/picket-core/src/web/attention.rs). `open` has the most severe and newest first. */
function groupsOf(open: readonly Alert[]): Schemas["AlertGroup"][] {
  const groups = new Map<string, Schemas["AlertGroup"]>();
  for (const a of open) {
    if (a.severity === "info" && a.kind !== "feed_added") continue;
    const key = `${a.kind}:${subjectOf(a)}`;
    const known = groups.get(key);
    if (!known) groups.set(key, { key, kind: a.kind, area: a.area, severity: a.severity, count: 1, since: a.first_seen, alert: a });
    else Object.assign(known, { count: known.count + 1, since: a.first_seen < known.since ? a.first_seen : known.since, alert: a.last_seen > known.alert.last_seen ? a : known.alert });
  }
  return [...groups.values()].sort((a, b) => RANK[b.severity] - RANK[a.severity] || b.since.localeCompare(a.since) || a.key.localeCompare(b.key));
}

function attention(core: Core): Schemas["Attention"] {
  const open = core.areas.alerts.all().filter((a) => a.state === "open");
  const issues = core.areas.system.issues();
  const pending = core.areas.network.pending();
  return {
    alerts: groupsOf(open),
    counts: countsOf(open),
    state: "ok",
    watched: [],
    waiting: {
      config_errors: issues.filter((i) => i.severity === "error").length, config_warnings: issues.filter((i) => i.severity === "warning").length,
      edges_pending: pending.length, edges_pending_since: pending.map((p) => p.first_seen).sort((a, b) => a.localeCompare(b))[0] ?? null,
      secrets_empty: 0, clock_synced: true, write_fault: null,
    },
  };
}

export const alertsRoutes = {
  "GET /alert-kinds": alertKinds,
  "GET /alerts": alertsPage,
  "GET /alerts/counts": (core, { query }) => countsOf(core.areas.alerts.all().filter((a) => !query.state || a.state === query.state)),
  "GET /alerts/{id}": ({ areas: { alerts } }, { path }) => alerts.detail(alerts.store.get(path.id)),
  "DELETE /alerts/{id}": ({ areas: { alerts } }, { path }) => {
    alerts.store.delete(path.id);
    alerts.evidence.forget(Number(path.id));
    return undefined;
  },
  "POST /alerts/{id}/resolve": (core, { path }) => core.areas.alerts.store.resolveByHand(path.id),
  "POST /alerts/{id}/reopen": (core, { path }) => core.areas.alerts.store.reopen(path.id),
  "GET /alerts/{id}/evidence": evidence,
  "GET /alerts/{id}/evidence/export": exportEvidence,
  "GET /alerts/{id}/evidence/{record}": evidenceCopy,
  "GET /attention": attention,
  "GET /allow-grants": allowGrants,
  "GET /temp-allows": tempAllows,
  "POST /edges/{id}/allows": (core, { path, body }) => core.areas.alerts.allows.ask(path.id, body),
  "POST /edges/{id}/allows/{allow}/revoke": (core, { path }) => core.areas.alerts.allows.revoke(path.id, path.allow),
  "GET /dnssec/results": dnssecResults,
} satisfies Partial<Routes>;
