// Core's wave-5 answers (logs, attribution, trials, evidence, lookups, DNSSEC, extension builds,
// a LAN CA rotation and the UI events core sent meanwhile), captured by ui/scripts/capture-w5.mjs
// from a real picket-core with data: manual feeds in a block bundle and a trial bundle, a profile
// that alerts on security feeds, a lookup provider asking the `quad9` group, two edges posting
// records through the edge API, and the first edge's UniFi controller, which lists the tablet
// (`c-tablet`, 02:11:22:33:44:55) and the MACs ending in 01 and 02 (`c-01`, `c-02`). The script
// says what each capture is. Recaptured whole for #732, with nothing edited by hand: a capture
// core's OpenAPI document no longer describes fails test/w5-shapes.test.ts, and is captured again.
// The mock core answers these GETs from here when a test gives no route of its own.
import w5 from "./fixtures/w5.json";
import type { SettingsView, UiEventFrame } from "@/api/types";
import type { Route } from "./mock-api";

export const W5 = w5 as unknown as Record<string, unknown> & {
  "record ids": Record<string, string>;
  /** A few frames of each type core sent on the UI WebSocket while the capture ran. */
  events: Record<string, UiEventFrame[]>;
};

/**
 * A captured settings view: `/settings (fresh)`, `(rotating)` (the edge still serves the replaced
 * root), `(rotating, edge offline)`, `(rotated)` (the edge has re-issued).
 */
export function capturedSettings(key: string): SettingsView {
  const v = W5[key] as SettingsView | undefined;
  if (!v) throw new Error(`no capture ${key}`);
  return v;
}

/** The first captured UI event frame of a type. */
export function capturedEvent<T extends UiEventFrame["type"]>(type: T): Extract<UiEventFrame, { type: T }> {
  const f = W5.events[type]?.[0];
  if (!f) throw new Error(`no captured ${type} event`);
  return f as Extract<UiEventFrame, { type: T }>;
}

/** The captured `alert` event that listed only some of the burst's alerts: raised, or deleted. */
export function capturedTruncated(of: "raised" | "deleted"): Extract<UiEventFrame, { type: "alert" }> {
  const f = (W5.events.alert as Extract<UiEventFrame, { type: "alert" }>[]).find((e) => e.data.alerts_truncated && e.data.alerts.some((a) => a.deleted) === (of === "deleted"));
  if (!f) throw new Error(`no captured truncated alert event (${of})`);
  return f;
}

/**
 * `GET unifi/known-devices` as the captured core answers it: the first edge's controller lists the
 * tablet (`c-tablet`, named "tablet") and the MACs ending in 01 and 02. core.json's core lists
 * none, so a test that shows the tablet by its name serves this route.
 */
export const KNOWN_DEVICES: Route = { method: "GET", path: "/unifi/known-devices", body: W5["/unifi/known-devices"] };

/** The captured record id of the `q` record with this edge `seq`. */
export function recordId(seq: number): string {
  return W5["record ids"][String(seq)]!;
}

/** The captured detail of the record with this edge `seq`. */
export function recordDetail(seq: number): Record<string, unknown> {
  return W5[`/logs/{seq ${seq}}`] as Record<string, unknown>;
}

/** The captured body of a write (`POST …`, `PUT …`): status and body. */
export function captured(key: string): { status: number; body: unknown } {
  return W5[key] as { status: number; body: unknown };
}

/** Core's evidence of an alert that keeps none (captured for a bundle_guardrail). */
export const NO_EVIDENCE = W5["/alerts/{bundle_guardrail}/evidence"];

/** What the captured core answers a GET (path after /api/ui/v1), or undefined when it has no capture for it. */
export function w5Get(path: string, query: URLSearchParams): unknown {
  const seqOf = Object.entries(W5["record ids"]).find(([, id]) => `/logs/${encodeURIComponent(id)}` === path || `/logs/${id}` === path)?.[0];
  if (seqOf && W5[`/logs/{seq ${seqOf}}`]) return W5[`/logs/{seq ${seqOf}}`];
  switch (path) {
    case "/logs":
      return query.get("limit") === "3" ? W5["/logs?limit=3"] : W5["/logs"];
    // Nothing to count, so no chart: a test of it gives its own.
    case "/logs/totals":
      return { total: 0, by_decision: { allow: 0, block: 0, refused: 0, rewrite: 0, servfail: 0 }, complete: true, from: "2026-11-22T01:30:00Z", to: "2026-11-25T01:30:00Z", over_time: [], step_s: 3600, most: null };
    case "/top":
      return W5[`/top?kind=${query.get("kind")}`];
    case "/devices":
    case "/trial-results":
    case "/dnssec/queue":
    case "/browser-extension":
    case "/lookup-modules":
      return W5[path];
    case "/dnssec/results":
      return query.get("outcome") === "bogus" ? W5["/dnssec/results?outcome=bogus"] : W5["/dnssec/results"];
    case "/query-summary":
      return query.get("profile") ? W5["/query-summary?profile=p1"] : W5["/query-summary?device=tablet"];
    case "/temp-allows":
      return W5[`/temp-allows?state=${query.get("state") ?? "all"}`];
  }
  if (/^\/alerts\/\d+\/evidence$/.test(path)) return NO_EVIDENCE;
  if (/^\/lookup-providers\/[^/]+\/status$/.test(path)) return W5["/lookup-providers/q9/status"];
  return undefined;
}
