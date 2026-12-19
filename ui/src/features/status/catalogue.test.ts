import { describe, expect, it } from "vitest";
import type { AlertKindView } from "@/api/types";
import {
  boundaryLimitBytes,
  delayRowsFromCatalogue,
  describeDelayTiming,
  diskAlertSummary,
} from "./catalogue";

function makeKind(overrides: Partial<AlertKindView> & Pick<AlertKindView, "kind">): AlertKindView {
  return {
    kind: overrides.kind,
    title: overrides.title ?? overrides.kind,
    description: overrides.description ?? "desc",
    area: overrides.area ?? "health",
    type: overrides.type ?? "operational",
    from_query_records: overrides.from_query_records ?? false,
    keeps_evidence: overrides.keeps_evidence ?? false,
    resolves: overrides.resolves ?? { how: "condition", condition: null, when: "condition clears" },
    delay: overrides.delay ?? {
      applicable: false,
      default_s: null,
      effective_s: null,
      min_s: null,
      max_s: null,
      overridden: false,
      measures: null,
    },
    boundary: overrides.boundary ?? null,
  };
}

describe("alert catalogue helpers", () => {
  it("maps delays, defaults, overrides, and absent max limits directly from the catalogue", () => {
    const kinds: AlertKindView[] = [
      makeKind({
        kind: "edge_offline",
        title: "Edge offline",
        delay: {
          applicable: true,
          default_s: 300,
          effective_s: 600,
          min_s: 0,
          max_s: 86_400,
          overridden: true,
          measures: "consecutive minutes without heartbeat",
        },
      }),
      makeKind({
        kind: "core_disk_low",
        title: "Core disk low",
        delay: {
          applicable: true,
          default_s: null,
          effective_s: null,
          min_s: null,
          max_s: null,
          overridden: false,
          measures: "consecutive low-disk samples",
        },
      }),
      makeKind({
        kind: "edge_panic",
        title: "Edge panic",
        delay: {
          applicable: false,
          default_s: null,
          effective_s: null,
          min_s: null,
          max_s: null,
          overridden: false,
          measures: null,
        },
      }),
    ];

    const rows = delayRowsFromCatalogue(kinds);
    expect(rows.map((r) => r.kind)).toEqual(["edge_offline", "core_disk_low"]);
    expect(rows[0]).toMatchObject({
      defaultS: 300,
      effectiveS: 600,
      overridden: true,
      minS: 0,
      maxS: 86_400,
    });
    expect(rows[1]).toMatchObject({
      defaultS: null,
      effectiveS: null,
      overridden: false,
      minS: null,
      maxS: null,
    });
  });

  it("derives core_disk_low threshold, override timing, and linked open alert from catalogue", () => {
    const GIB = 1024 ** 3;
    const kinds: AlertKindView[] = [
      makeKind({
        kind: "core_disk_low",
        delay: {
          applicable: true,
          default_s: 0,
          effective_s: 300,
          min_s: 0,
          max_s: 86_400,
          overridden: true,
          measures: "low-disk samples",
        },
        boundary: {
          direction: "below",
          measures: "Free space on Core's data filesystem",
          series: "core_disk_free",
          unit: "bytes",
          value: 5 * GIB,
          source: "disk_size",
        },
      }),
    ];
    const alerts = [
      { id: 7, kind: "core_disk_low", state: "resolved" as const, severity: "warning" as const, title: "Old" },
      { id: 9, kind: "core_disk_low", state: "open" as const, severity: "critical" as const, title: "Disk nearly full" },
    ];

    const summary = diskAlertSummary(kinds, alerts, 50 * GIB);
    expect(summary.freeThresholdBytes).toBe(5 * GIB);
    expect(summary.usedThresholdBytes).toBe(45 * GIB);
    expect(summary.source).toBe("disk_size");
    expect(summary.openAlert?.id).toBe(9);
    expect(describeDelayTiming(summary.delay!)).toBe("Alerts after 5 min (overridden; default immediate)");
  });

  it("handles absent disk threshold without inventing fallback constants", () => {
    const GIB = 1024 ** 3;
    const kinds: AlertKindView[] = [
      makeKind({
        kind: "core_disk_low",
        delay: {
          applicable: true,
          default_s: 0,
          effective_s: 0,
          min_s: 0,
          max_s: 86_400,
          overridden: false,
          measures: null,
        },
        boundary: {
          direction: "below",
          measures: "Free space on Core's data filesystem",
          series: "core_disk_free",
          unit: "bytes",
          value: null,
          source: "disk_size",
        },
      }),
    ];

    const summary = diskAlertSummary(kinds, [], 50 * GIB);
    expect(summary.freeThresholdBytes).toBeNull();
    expect(summary.usedThresholdBytes).toBeNull();
    expect(summary.openAlert).toBeUndefined();
    expect(describeDelayTiming(summary.delay!)).toBe("Alerts immediately when triggered (default)");

    const missingEntry = diskAlertSummary([], [], 50 * GIB);
    expect(missingEntry.freeThresholdBytes).toBeNull();
    expect(missingEntry.usedThresholdBytes).toBeNull();
    expect(missingEntry.delay).toBeNull();
  });

  it("extracts chart limit boundaries for matching series and edge", () => {
    const chart = {
      boundaries: [
        {
          series: "rss",
          kind: "limit" as const,
          label: "Memory limit",
          direction: "above" as const,
          value: 768 * 1024 * 1024,
          unit: "bytes" as const,
          edge: "e-home",
          alert_kind: null,
          delay_s: null,
          recovers: null,
          source: "edge_report",
          as_of: "current",
        },
      ],
    };

    expect(boundaryLimitBytes(chart, "rss", "e-home")).toBe(768 * 1024 * 1024);
    expect(boundaryLimitBytes(chart, "rss", "e-office")).toBeNull();
    expect(boundaryLimitBytes(undefined, "rss", "e-home")).toBeNull();
  });
});
