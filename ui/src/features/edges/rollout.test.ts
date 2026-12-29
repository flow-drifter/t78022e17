import { describe, expect, it } from "vitest";
import type { Alert, EdgeStatusView } from "@/api/types";
import {
  collectUnlinkedEdgeAlerts,
  findMatchingConditionAlert,
  summarizeEdgeRollout,
  summarizeReleaseGuidance,
} from "./rollout";

const byId = (_kind: string, id: string) => id;

const T0 = "2026-12-20T01:00:00Z";
const T1 = "2026-12-20T01:05:00Z";

function makeEdgeStatus(overrides: Partial<EdgeStatusView> = {}): EdgeStatusView {
  return {
    edge: "e1",
    name: "Home gateway",
    online: true,
    last_seen: T1,
    offline_since: null,
    alert_after_s: 300,
    session: null,
    hello: {
      edge_version: "1.2.0",
      arch: "arm64",
      firmware: "4.0.6",
      updates_enabled: true,
      boot: "b1",
      starts: 1,
      at: T0,
      addr: "192.0.2.10",
    },
    heartbeat: null,
    diag_log: null,
    guard: null,
    dns_endpoints: [],
    conditions: [],
    external_health: [],
    ap_guard: {},
    config: "cfg-served-00000001",
    config_revision: 12,
    config_held: null,
    config_published_at: T0,
    manifest: "man-1",
    manifest_published_at: T0,
    secrets: null,
    missing_heads: [],
    missing_verdict_sets: [],
    missing_secrets: [],
    unavailable_secrets: [],
    secrets_waiting_for_key: false,
    release: { version: "1.2.0" },
    release_state: {
      core_version: "1.2.0",
      offered: "1.2.0",
      running: "1.2.0",
      relation: "same",
      next: "none",
    },
    named: [],
    rollout: {
      state: "applied",
      config: {
        kind: "config",
        target: "",
        published: "cfg-served-00000001",
        published_at: T0,
        applied: "cfg-served-00000001",
        applied_at: T0,
        mixed: false,
        state: "applied",
        pending_since: null,
        reason: null,
        detail: null,
      },
      bundles: [],
      verdict_sets: [],
      secrets: null,
    },
    activation: {
      target: "cfg-served-00000001",
      state: "applied",
      since: T0,
      steps: null,
      failure: null,
      not_loaded: [],
    },
    have: {},
    versions: { config: "cfg-served-00000001", bundles: { ads: "head-ads-00000001" } },
    ready_version: "cfg-served-00000001",
    requests: [],
    update: null,
    interfaces: { state: "ok", reported_at: T1, items: [], truncated: false },
    events: [],
    ...overrides,
  };
}

describe("gateway release guidance (#1225)", () => {
  it("guides ordinary upgrades via CLI/API and downgrades only via explicit Core downgrade request", () => {
    const upgrade = summarizeReleaseGuidance(
      makeEdgeStatus({
        release_state: { core_version: "1.3.0", offered: "1.3.0", running: "1.2.0", relation: "edge_older", next: "update" },
      }),
      "e1",
    );
    expect(upgrade.nextText).toContain("CLI or Core API");
    expect(upgrade.guidanceDetail).toContain("`/data/picket/bin/current/picket-edge update`");
    expect(upgrade.guidanceDetail).not.toContain("--install");
    expect(upgrade.guidanceDetail).not.toContain("Install update");

    const downgrade = summarizeReleaseGuidance(
      makeEdgeStatus({
        release_state: { core_version: "1.1.0", offered: "1.1.0", running: "1.2.0", relation: "edge_newer", next: "downgrade" },
      }),
      "e1",
    );
    expect(downgrade.guidanceTitle).toBe("Explicit Core downgrade required");
    expect(downgrade.guidanceDetail).toContain('POST /api/ui/v1/edges/e1/update with {"downgrade": true}');
    expect(downgrade.guidanceDetail).toContain("no device-only downgrade");

    const automatic = summarizeReleaseGuidance(
      makeEdgeStatus({
        release_state: { core_version: "1.3.0", offered: "1.3.0", running: "1.2.0", relation: "edge_older", next: "automatic" },
      }),
      "e1",
    );
    expect(automatic.nextText).toContain("automatically");
    expect(automatic.guidanceTitle).toBeNull();
  });

  it("drops a failed update once its release runs", () => {
    const at = (running: string) =>
      summarizeReleaseGuidance(
        makeEdgeStatus({
          release_state: { core_version: "1.3.0", offered: "1.3.0", running, relation: "same", next: "none" },
          update: { version: "1.3.0", outcome: "failed", stage: "interrupted" },
        }),
        "e1",
      ).lastUpdate;
    expect(at("1.2.0")?.stage).toBe("interrupted");
    expect(at("1.3.0")).toBeNull();
  });

  it("reports disabled updates, unsupported releases, unavailable offers, and pending/retired/failed update states", () => {
    const disabled = summarizeReleaseGuidance(
      makeEdgeStatus({
        release_state: { core_version: "1.3.0", offered: "1.3.0", running: "1.2.0", relation: "edge_older", next: "updates_disabled" },
      }),
      "e1",
    );
    expect(disabled.guidanceTitle).toBe("Updates disabled on gateway");
    expect(disabled.guidanceDetail).toContain("updates_enabled");

    const unsupported = summarizeReleaseGuidance(
      makeEdgeStatus({
        config_held: { reason: "unsupported_release", message: "Edge 0.8.0 is below floor 1.0.0." },
        release: null,
        release_state: { core_version: "1.3.0", offered: null, running: "0.8.0", relation: "edge_older", next: "none" },
      }),
      "e1",
    );
    expect(unsupported.unsupportedRelease).toBe(true);
    expect(unsupported.guidanceTitle).toBe("Gateway release unsupported");
    expect(unsupported.guidanceDetail).toContain("below floor 1.0.0");

    const noOffer = summarizeReleaseGuidance(
      makeEdgeStatus({
        release: null,
        release_state: { core_version: "1.3.0", offered: null, running: "1.2.0", relation: "unknown", next: "none" },
      }),
      "e1",
    );
    expect(noOffer.guidanceTitle).toBe("No offered release available");

    const pendingAndFailed = summarizeReleaseGuidance(
      makeEdgeStatus({
        requests: [
          {
            kind: "install_now",
            provider: null,
            request_id: "req-upd-1",
            requested_at: T1,
            version: "1.3.0",
            pending: true,
            state: "pending",
            retired_reason: null,
            retired_at: null,
          },
        ],
        update: { result_id: "res-1", outcome: "failed", version: "1.3.0", at: T0, stage: "readiness" },
      }),
      "e1",
    );
    expect(pendingAndFailed.installRequest?.state).toBe("pending");
    expect(pendingAndFailed.lastUpdate?.outcome).toBe("failed");
    expect(pendingAndFailed.lastUpdate?.stage).toBe("readiness");

    const retired = summarizeReleaseGuidance(
      makeEdgeStatus({
        requests: [
          {
            kind: "install_now",
            provider: null,
            request_id: "req-upd-2",
            requested_at: T0,
            version: "1.3.0",
            pending: false,
            state: "retired",
            retired_reason: "release_not_offered",
            retired_at: T1,
          },
        ],
      }),
      "e1",
    );
    expect(retired.retiredInstallReason).toContain("no longer offered");
  });
});

describe("gateway held configuration, rollout exceptions, partial activation, and rollback (#1226)", () => {
  it("summarizes a healthy gateway vs held config, unloaded parts despite applied status, and missing dependencies", () => {
    const healthy = summarizeEdgeRollout(makeEdgeStatus(), true, [], byId);
    expect(healthy.isHealthy).toBe(true);
    expect(healthy.exceptions).toHaveLength(0);
    expect(healthy.activeBundles).toEqual([
      { bundle: "ads", active: "head-ads-0000000", mixed: false, previous: null, transition: [] },
    ]);

    const heldAndMissing = summarizeEdgeRollout(
      makeEdgeStatus({
        config: "cfg-old-000000000001",
        config_revision: 11,
        config_held: { reason: "over_budget", message: "Bundle ads needs 410 MiB, exceeding 384 MiB budget." },
        missing_heads: ["new-bundle"],
        missing_verdict_sets: ["threat-lp"],
        missing_secrets: ["api-secret-name"],
        unavailable_secrets: ["vault-secret-name"],
        secrets_waiting_for_key: true,
        activation: {
          target: "cfg-old-000000000001",
          state: "applied",
          since: T0,
          steps: null,
          failure: null,
          not_loaded: [{ component: "bundle", id: "ads", reason: "storage_unavailable" }],
        },
        versions: {
          config: "cfg-old-000000000001",
          bundles: { ads: "head-ads-old" },
          not_loaded: { cold: ["ads", "cold-extra"], verdict_sets: ["threat-lp"] },
        },
      }),
      true,
      [],
      byId,
    );
    expect(heldAndMissing.isHealthy).toBe(false);
    expect(heldAndMissing.configHeld?.reasonLabel).toBe("Memory budget exceeded");
    expect(heldAndMissing.notLoaded.map((p) => `${p.component}:${p.id}`)).toEqual([
      "bundle:ads",
      "bundle:cold-extra",
      "verdict_set:threat-lp",
    ]);
    expect(heldAndMissing.dependencyGaps.map((g) => g.kind)).toEqual([
      "missing_heads",
      "missing_verdict_sets",
      "missing_secrets",
      "unavailable_secrets",
      "secrets_waiting_for_key",
    ]);
  });

  it("extracts mixed active bundle versions, reverting cause, and recovery_unavailable reason and tries", () => {
    const alerts: Alert[] = [
      {
        id: 42,
        type: "operational",
        severity: "warning",
        kind: "recovery_unavailable",
        area: "health",
        dedupe_key: "recovery_unavailable:e1",
        title: "Edge Home gateway: a failed activation can't be undone",
        details: { edge: "e1", target: "man-failed-00000099", reason: "previous snapshot corrupt", tries: 3 },
        edge: "e1",
        feed_provider: null,
        feed: null,
        bundle: null,
        first_seen: T0,
        last_seen: T1,
        count: 1,
        state: "open",
        resolved_by_hand: false,
      },
    ];
    const reverting = summarizeEdgeRollout(
      makeEdgeStatus({
        activation: {
          target: "cfg-new-000000000002",
          state: "reverting",
          since: T0,
          steps: { done: 2, total: 4 },
          failure: {
            component: "bundle",
            id: "ads",
            head: "head-ads-new-0000002",
            part: "cold_shards/1",
            stage: "load",
            reason: "corrupt shard",
            attempts: 3,
            since: T0,
            at: T1,
            retry_at: null,
          },
          not_loaded: [],
        },
        versions: {
          config: "cfg-old-000000000001",
          bundles: {
            ads: {
              head: "head-ads-new-0000002",
              shards: { "0": "head-ads-new-0000002", "1": "head-ads-old-0000001" },
              previous: "head-ads-old-0000001",
              transition: ["head-ads-old-0000001"],
            },
          },
        },
        rollout: {
          state: "pending",
          config: null,
          bundles: [
            {
              kind: "bundle",
              target: "ads",
              published: "head-ads-new-0000002",
              published_at: T0,
              applied: null,
              applied_at: null,
              mixed: true,
              state: "pending",
              pending_since: T0,
              reason: "reverting",
              detail: "corrupt shard",
            },
          ],
          verdict_sets: [],
          secrets: null,
        },
      }),
      true,
      alerts,
      byId,
    );
    expect(reverting.revertingDetail).toEqual({ subject: "bundle ads", reason: "corrupt shard" });
    expect(reverting.activeBundles[0]?.mixed).toBe(true);
    expect(reverting.activeBundles[0]?.previous).toBe("head-ads-old-000");
    expect(reverting.recoveryUnavailable).toEqual({
      reason: "previous snapshot corrupt",
      tries: 3,
      target: "man-failed-00000",
      at: T1,
      alertId: 42,
    });

    // Once Core's recovery_unavailable alert resolves, old historical events do not revive the critical warning.
    const afterRecovery = summarizeEdgeRollout(
      makeEdgeStatus({
        events: [
          {
            at: T1,
            kind: "recovery_unavailable",
            detail: { target: "man-failed-00000099", reason: "previous snapshot corrupt", tries: 3 },
          },
        ],
      }),
      true,
      [],
      byId,
    );
    expect(afterRecovery.recoveryUnavailable).toBeNull();
    expect(afterRecovery.isHealthy).toBe(true);
  });

  it("matches keyed conditions strictly by details.key and excludes dedicated recovery/Guard alerts from unlinked alerts", () => {
    const alerts: Alert[] = [
      {
        id: 10,
        type: "operational",
        severity: "critical",
        kind: "edge_unifi_assignment",
        area: "health",
        dedupe_key: "edge_unifi_assignment:e1:other",
        title: "Home gateway assignment expired elsewhere",
        details: { key: "other_reason" },
        edge: "e1",
        feed_provider: null,
        feed: null,
        bundle: null,
        first_seen: T0,
        last_seen: T1,
        count: 1,
        state: "open",
        resolved_by_hand: false,
      },
      {
        id: 11,
        type: "operational",
        severity: "warning",
        kind: "recovery_unavailable",
        area: "health",
        dedupe_key: "recovery_unavailable:e1",
        title: "Recovery unavailable",
        details: { edge: "e1" },
        edge: "e1",
        feed_provider: null,
        feed: null,
        bundle: null,
        first_seen: T0,
        last_seen: T1,
        count: 1,
        state: "open",
        resolved_by_hand: false,
      },
      {
        id: 12,
        type: "operational",
        severity: "warning",
        kind: "guard_missing",
        area: "health",
        dedupe_key: "guard_missing:e1",
        title: "Guard missing",
        details: {},
        edge: "e1",
        feed_provider: null,
        feed: null,
        bundle: null,
        first_seen: T0,
        last_seen: T1,
        count: 1,
        state: "open",
        resolved_by_hand: false,
      },
      {
        id: 13,
        type: "operational",
        severity: "warning",
        kind: "edge_external_health_failed",
        area: "health",
        dedupe_key: "edge_external_health_failed:e1:picket-unifi-guard",
        title: "picket-unifi-guard failed",
        details: { key: "picket-unifi-guard" },
        edge: "e1",
        feed_provider: null,
        feed: null,
        bundle: null,
        first_seen: T0,
        last_seen: T1,
        count: 1,
        state: "open",
        resolved_by_hand: false,
      },
      {
        id: 14,
        type: "operational",
        severity: "warning",
        kind: "edge_external_health_failed",
        area: "health",
        dedupe_key: "edge_external_health_failed:e1:picket-unifi-guard-ap-020000000011",
        title: "picket-unifi-guard-ap-020000000011 failed",
        details: { key: "picket-unifi-guard-ap-020000000011" },
        edge: "e1",
        feed_provider: null,
        feed: null,
        bundle: null,
        first_seen: T0,
        last_seen: T1,
        count: 1,
        state: "open",
        resolved_by_hand: false,
      },
    ];

    const cond = { kind: "unifi_assignment", key: "expired", since: T0, detail: null, critical: true };
    const mismatch = findMatchingConditionAlert("e1", cond, alerts);
    expect(mismatch).toBeNull();

    const unlinked = collectUnlinkedEdgeAlerts("e1", [cond], alerts);
    expect(unlinked.map((a) => a.id)).toEqual([10, 14]);
  });
});
