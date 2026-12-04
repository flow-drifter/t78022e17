// What each alert kind is called, and where an alert comes from (DESIGN §4: a finding about list
// content and an alert about a device's request are never shown without their origin). An alert
// carries its area (`Alert.area`), and core's catalogue (`GET alert-kinds`, API-NEEDS A-9) says
// for every kind its area, whether it is raised from query records and whether it keeps evidence.
// The words stay here: a kind's label is in `lib/terms.ts`, and a kind core adds later is shown
// with the catalogue's title, in the catalogue's area, until it gets words of its own.
import * as React from "react";
import { useAlertKinds } from "@/api/queries";
import type { Alert, AlertKindView } from "@/api/types";
import { ALERT_KIND, alertKindLabel, type AlertArea } from "@/lib/terms";

export { alertKindLabel as kindLabel } from "@/lib/terms";

/**
 * Where an alert comes from, as the paired badge `Origin | …` says it, and what that means for
 * devices: whether any device made a request.
 */
export const ORIGIN: Record<AlertArea, { label: string; request: string }> = {
  traffic: { label: "Traffic", request: "A device made a request that matched. The evidence below holds the requests." },
  lists: { label: "List check", request: "This comes from checking list content. No device request is involved, and it changes no reply by itself." },
  health: { label: "System health", request: "This is about Picket itself: an edge, core, a provider or storage. It is not about what a device asked for." },
};

/** An alert's area as core states it. An area this version has no tab for (a later core's) counts as System health. */
export function areaOfAlert(a: Pick<Alert, "area">): AlertArea {
  return Object.hasOwn(ORIGIN, a.area) ? a.area : "health";
}

export const originOf = (a: Pick<Alert, "area">) => ORIGIN[areaOfAlert(a)];

/** Core's catalogue of alert kinds as the pages read it. */
export interface KindCatalogue {
  /** Every kind core can raise, or undefined until the catalogue is read (and when it cannot be). */
  list: AlertKindView[] | undefined;
  /** True while the first attempt to read it is out. */
  pending: boolean;
  /** One kind's entry; undefined for a kind the catalogue does not list, and before it is read. */
  of: (kind: string) => AlertKindView | undefined;
  /** The kind in words: this version's label, else the catalogue's title, else the identifier as words. */
  label: (kind: string) => string;
  /** The area's tab a kind's alerts are on, when the catalogue says. */
  area: (kind: string) => AlertArea | undefined;
}

export function useKindCatalogue(): KindCatalogue {
  const q = useAlertKinds();
  return React.useMemo(() => {
    const byKind = new Map((q.data ?? []).map((k) => [k.kind, k]));
    const of = (kind: string) => byKind.get(kind);
    return {
      list: q.data,
      // Only the first attempt is waited for: while a failed read is tried again, the pages go on without the catalogue.
      pending: q.isPending && q.failureCount === 0,
      of,
      label: (kind) => (Object.hasOwn(ALERT_KIND, kind) ? ALERT_KIND[kind] : undefined) ?? of(kind)?.title ?? alertKindLabel(kind),
      area: (kind) => {
        const k = of(kind);
        return k ? areaOfAlert(k) : undefined;
      },
    };
  }, [q.data, q.isPending, q.failureCount]);
}

const named = (v: unknown) => typeof v === "string" && v !== "";

/**
 * Whether an alert was raised from records of several edges. A kind raised from query records
 * (`from_query_records`) names its records' edge, and core leaves `edge` null once records from
 * several edges raised the alert (alerts.rs `seen_on_edges`). Its details show whether a raise
 * came from records with an edge at all, so a null `edge` means several rather than none: the
 * latest record's `details.edge`, the checked names' or records' `details.edges` (empty when no
 * record had one), or a lookup provider's answer (`details.by` is `provider`: every such raise
 * has its newest answer's edge, lookups/answered.rs). Without the catalogue, the alerts about a
 * device's request (the Traffic area) are taken as raised from records.
 */
export function seenOnSeveralEdges(a: Pick<Alert, "edge" | "kind" | "details" | "area">, kind: AlertKindView | undefined): boolean {
  if (a.edge) return false;
  if (!(kind ? kind.from_query_records : a.area === "traffic")) return false;
  const d = detailsOf(a);
  return named(d.edge) || d.by === "provider" || (Array.isArray(d.edges) && d.edges.some(named));
}

/**
 * Whether core keeps copies of the related records for an alert of this kind (`keeps_evidence`).
 * A kind the catalogue does not list is asked for its evidence all the same: core answers none.
 */
export function keepsEvidence(kind: AlertKindView | undefined): boolean {
  return kind ? kind.keeps_evidence : true;
}

/** An alert's details as an object: core's JSON, read defensively everywhere. */
export function detailsOf(a: Pick<Alert, "details">): Record<string, unknown> {
  return a.details && typeof a.details === "object" && !Array.isArray(a.details) ? (a.details as Record<string, unknown>) : {};
}

export const text = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);
export const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
export const names = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
