import { describe, expect, it } from "vitest";
import {
  GUARD_CHECK_NAME,
  guardDisplay,
  partitionExternalHealth,
  summarizeGatewayGuard,
} from "./guard";

describe("gateway Guard consolidation (#1230)", () => {
  it("partitions picket-unifi-guard out of independent external health checks", () => {
    const { guardExternal, otherExternal } = partitionExternalHealth([
      { name: GUARD_CHECK_NAME, status: "ok", version: "0.4.0", summary: "all checks ok" },
      { name: "custom-bgp-check", status: "failed", version: "1.0.0", summary: "peer down" },
    ]);
    expect(guardExternal?.name).toBe(GUARD_CHECK_NAME);
    expect(otherExternal.map((e) => e.name)).toEqual(["custom-bgp-check"]);
  });

  it("merges overlapping guard and picket-unifi-guard reports and keeps repaired badge styling consistent", () => {
    const guard = {
      state: "repaired" as const,
      installed: true,
      mode: "enforce",
      version: "0.4.0",
      checked_at: "2026-12-20T01:00:00Z",
      summary: "repaired port-53 redirect",
      repair_count: 2,
      last_repair_at: "2026-12-20T00:58:00Z",
      repaired_issues: ["port53_redirect"],
      failures: [],
    };
    const ext = {
      name: GUARD_CHECK_NAME,
      status: "repaired" as const,
      version: "0.4.0",
      summary: "repaired port-53 redirect",
      checked_at_unix: 1797728400,
      max_age_secs: 1800,
    };
    const summary = summarizeGatewayGuard(guard, ext, true);
    expect(summary.badge).toEqual(guardDisplay(guard));
    expect(summary.badge).toEqual({ label: "Repaired", tone: "amber", attention: false });
    expect(summary.discrepancyNote).toBeNull();
    expect(summary.externalSummaryDiff).toBeNull();
    expect(summary.maxAgeLabel).toBe("30 minutes");
    expect(summary.installationEvidence).toContain("Confirmed installed");
  });

  it("never establishes absence from a missing, stale, or invalid report alone and keeps badge aligned with guardDisplay", () => {
    const staleGuard = { state: "unknown" as const, installed: true, repaired_issues: [], failures: [] };
    const staleInstalled = summarizeGatewayGuard(
      staleGuard,
      { name: GUARD_CHECK_NAME, status: "stale", checked_at_unix: 1797700000, max_age_secs: 900 },
      true,
    );
    expect(staleInstalled.confirmedNotInstalled).toBe(false);
    expect(staleInstalled.badge).toEqual(guardDisplay(staleGuard));
    expect(staleInstalled.badge.label).toBe("Unknown");
    expect(staleInstalled.discrepancyNote).toContain("stale");
    expect(staleInstalled.discrepancyNote).toContain("does not mean Guard is uninstalled");

    const unknownWithOkExternal = summarizeGatewayGuard(
      staleGuard,
      { name: GUARD_CHECK_NAME, status: "ok", version: "0.4.0", checked_at_unix: 1797728400, max_age_secs: 900 },
      true,
    );
    expect(unknownWithOkExternal.badge).toEqual(guardDisplay(staleGuard));
    expect(unknownWithOkExternal.discrepancyNote).toContain("status is unknown");
    expect(unknownWithOkExternal.discrepancyNote).toContain('reports "ok"');

    const externalOnly = summarizeGatewayGuard(
      null,
      { name: GUARD_CHECK_NAME, status: "failed", summary: "unit stopped", checked_at_unix: 1797728400 },
      true,
    );
    expect(externalOnly.badge).toEqual({ label: "Failed", tone: "red", attention: true });

    const missingBoth = summarizeGatewayGuard(null, null, true);
    expect(missingBoth.confirmedNotInstalled).toBe(false);
    expect(missingBoth.badge.label).toBe("Unknown");
    expect(missingBoth.emptyMessage).toContain("missing report alone does not mean Guard is uninstalled");

    const diffReports = summarizeGatewayGuard(
      {
        state: "ok",
        installed: true,
        mode: "enforce",
        version: "0.4.0",
        summary: "typed ok",
        repaired_issues: [],
        failures: [],
      },
      { name: GUARD_CHECK_NAME, status: "failed", version: "0.3.9", summary: "drop-in failed" },
      true,
    );
    expect(diffReports.discrepancyNote).toContain('reports "ok"');
    expect(diffReports.discrepancyNote).toContain('reports "failed"');
    expect(diffReports.externalVersionDiff).toBe("0.3.9");
    expect(diffReports.externalSummaryDiff).toBe("drop-in failed");
  });

  it("reports confirmed absence only when the independent host probe confirms not_installed", () => {
    const absent = summarizeGatewayGuard(
      { state: "not_installed", installed: false, repaired_issues: [], failures: [] },
      null,
      true,
    );
    expect(absent.confirmedNotInstalled).toBe(true);
    expect(absent.badge).toEqual({ label: "Not installed", tone: "amber", attention: true });
    expect(absent.installationEvidence).toContain("Confirmed not installed");
  });
});
