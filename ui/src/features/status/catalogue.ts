import type { components } from "@/api/schema";
import type { AlertKindView, Chart } from "@/api/types";
import { formatSeconds } from "@/lib/format";

export type Boundary = components["schemas"]["Boundary"];

export interface AlertSummaryRef {
  id: number | string;
  kind: string;
  state: components["schemas"]["AlertState"];
  severity: components["schemas"]["Severity"];
  title?: string;
  name?: string;
}

export interface CatalogueDelayRow {
  kind: string;
  title: string;
  description: string;
  area: AlertKindView["area"];
  defaultS: number | null;
  effectiveS: number | null;
  overridden: boolean;
  minS: number | null;
  maxS: number | null;
  measures: string | null;
}

export interface DiskAlertSummary {
  kind: string;
  /** Low-free-space alert threshold in bytes (`core_disk_free` below this raises the alert), or null when unknown. */
  freeThresholdBytes: number | null;
  /** Equivalent disk-used alert threshold in bytes (`diskSizeBytes - freeThresholdBytes`), or null when unknown. */
  usedThresholdBytes: number | null;
  source: string | null;
  delay: {
    applicable: boolean;
    defaultS: number | null;
    effectiveS: number | null;
    overridden: boolean;
    measures: string | null;
  } | null;
  openAlert: AlertSummaryRef | undefined;
}

function formatDefaultLabel(defaultS: number | null): string {
  if (defaultS === null) return "";
  if (defaultS === 0) return "immediate";
  return formatSeconds(defaultS);
}

/** Human-readable delay timing sentence derived from the catalogue entry. */
export function describeDelayTiming(delay: {
  applicable: boolean;
  defaultS: number | null;
  effectiveS: number | null;
  overridden: boolean;
}): string | null {
  if (!delay.applicable || delay.effectiveS === null) return null;
  const timing =
    delay.effectiveS === 0
      ? "Alerts immediately when triggered"
      : `Alerts after ${formatSeconds(delay.effectiveS)}`;
  if (delay.overridden) {
    const def = formatDefaultLabel(delay.defaultS);
    return def ? `${timing} (overridden; default ${def})` : `${timing} (overridden)`;
  }
  return `${timing} (default)`;
}

/**
 * Maps every configurable alert delay directly from Core's `GET /api/ui/v1/alert-kinds`
 * catalogue. Kinds with `delay.applicable === false` are omitted, and no defaults or limits
 * are invented when Core omits them.
 */
export function delayRowsFromCatalogue(
  kinds: readonly AlertKindView[] | undefined,
): CatalogueDelayRow[] {
  if (!kinds) return [];
  const rows: CatalogueDelayRow[] = [];

  for (const entry of kinds) {
    if (!entry.delay.applicable) continue;
    const defaultS = entry.delay.default_s ?? null;
    rows.push({
      kind: entry.kind,
      title: entry.title,
      description: entry.description,
      area: entry.area,
      defaultS,
      effectiveS: entry.delay.effective_s ?? defaultS,
      overridden: entry.delay.overridden,
      minS: entry.delay.min_s ?? null,
      maxS: entry.delay.max_s ?? null,
      measures: entry.delay.measures ?? null,
    });
  }

  return rows;
}

/** Finds a `limit` boundary in a chart response for a given series (and optional edge). */
export function boundaryLimitBytes(
  chart: Partial<Pick<Chart, "boundaries">> | undefined,
  series: string,
  edge?: string | null,
): number | null {
  const hit = chart?.boundaries?.find(
    (b) =>
      b.kind === "limit" &&
      b.unit === "bytes" &&
      b.series === series &&
      (edge === undefined || b.edge === edge || b.edge === null),
  );
  return hit && Number.isFinite(hit.value) && hit.value > 0 ? hit.value : null;
}

/**
 * Resolves the `core_disk_low` threshold, delay (default vs override), and open alert
 * strictly from Core's `GET /api/ui/v1/alert-kinds` catalogue. Never invents a fallback
 * threshold when Core omits `boundary.value`.
 */
export function diskAlertSummary(
  kinds: readonly AlertKindView[] | undefined,
  alerts: readonly AlertSummaryRef[] | undefined,
  diskSizeBytes: number | null,
): DiskAlertSummary {
  const entry = kinds?.find((k) => k.kind === "core_disk_low");
  const rawFree =
    entry?.boundary?.value != null && Number.isFinite(entry.boundary.value) && entry.boundary.value >= 0
      ? entry.boundary.value
      : null;

  const usedThresholdBytes =
    rawFree !== null &&
    diskSizeBytes !== null &&
    Number.isFinite(diskSizeBytes) &&
    diskSizeBytes > 0 &&
    rawFree <= diskSizeBytes
      ? diskSizeBytes - rawFree
      : null;

  const delay = entry
    ? {
        applicable: entry.delay.applicable,
        defaultS: entry.delay.default_s ?? null,
        effectiveS: entry.delay.effective_s ?? null,
        overridden: entry.delay.overridden,
        measures: entry.delay.measures ?? null,
      }
    : null;

  const openAlert = alerts?.find((a) => a.kind === "core_disk_low" && a.state === "open");

  return {
    kind: "core_disk_low",
    freeThresholdBytes: rawFree,
    usedThresholdBytes,
    source: entry?.boundary?.source ?? null,
    delay,
    openAlert,
  };
}
