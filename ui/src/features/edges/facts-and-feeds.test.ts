// Edge status facts, feed state precedence, import mismatch rules, lookup scope refusals, and path updates.
import { describe, expect, it } from "vitest";
import {
  conditionWords,
  conditionsOf,
  connectionWords,
  deleteEdgePath,
  detailText,
  diagLogWords,
  eventWords,
  isControllerGenerationChange,
  isControllerTrustChange,
  isNatCleanupDismissible,
  KEY_RE,
  nameReaderWords,
  normalizeEdgeKey,
  normalizeSha256Pin,
  offeredRelease,
  pendingRequest,
  readEdgePath,
  releaseNextWords,
  releaseOf,
  resolveControllerPin,
  summarizeDeviceProtection,
  summarizeEdgePoliciesForDelete,
  unavailableCapabilities,
  validateEdgeIntField,
  verdictTotal,
} from "./facts";
import { bundlesOf, declaredOption, disabledLabel, feedState, FEED_STATE, importMismatch, sum } from "@/features/feeds/state";
import { MAX_TTL_S, scopeRefusal } from "@/features/lookup-providers/policy";
import { withValueAt } from "@/features/lists/value";
import type { BundleDef, EdgeStatusView, FeedStatus, LookupProviderDef, PolicyRow, ProfileDef, UnifiDeviceView, UnifiEdgeStatus } from "@/api/types";

describe("edge facts and release wording", () => {
  it("validates edge key fingerprints and formats arbitrary detail payloads", () => {
    expect(KEY_RE.test("SHA256:" + "A".repeat(43))).toBe(true);
    expect(KEY_RE.test("SHA256:" + "A".repeat(43) + "=")).toBe(true);
    expect(KEY_RE.test("SHA256:short")).toBe(false);
    expect(normalizeEdgeKey(` SHA256:${"A".repeat(43)}= `)).toBe(`SHA256:${"A".repeat(43)}`);
    expect(normalizeEdgeKey(`SHA256:${"A".repeat(43)}`)).toBe(`SHA256:${"A".repeat(43)}`);

    expect(detailText(null)).toBeNull();
    expect(detailText("")).toBeNull();
    expect(detailText("port busy")).toBe("port busy");
    expect(detailText(42)).toBe("42");
    expect(detailText(["a", "b"])).toBe("a, b");
    expect(detailText({ listen_port: 53, empty: "" })).toBe("listen port: 53");
  });

  it("reads conditions, secrets_unavailable explanations, tones, diagnostics destination, and connection wording", () => {
    const conds = conditionsOf([
      { kind: "upstream_down", key: "cf", since: "2026-12-01T00:00:00Z", detail: "timeout", severity: "warning" },
      { kind: "secrets_unavailable", detail: { reason: "key_lost" } },
      { kind: "secrets_unavailable", detail: { reason: "key_unreadable" } },
      { kind: "" },
      { kind: "start_fallback", severity: "critical" },
    ]);
    expect(conds).toHaveLength(4);
    // How severe a condition is comes from Core.
    expect(conds.map((c) => c.critical)).toEqual([false, false, false, true]);
    expect(conditionWords(conds[0]!, (_, id) => id).title).toContain("cf");
    const [ahead] = conditionsOf([{ kind: "unifi_assignment", key: "clock_ahead", since: "2026-12-19T00:00:00Z" }]);
    expect(conditionWords(ahead!, (_, id) => id).title).toBe("Gateway refuses UniFi-assigned DNS: the gateway's clock is ahead");
    expect(conditionWords(conds[0]!, (_, id) => id).effect).toContain("The edge says: timeout");
    expect(conds[1]!.detail).toContain("Its secrets key was lost.");
    expect(conds[1]!.detail).toContain("The edge made a new key.");
    expect(conds[2]!.detail).toContain("Its secrets key cannot be read.");
    expect(conditionWords(conds[1]!, (_, id) => id).effect).toContain("Its secrets key was lost.");
    expect(conditionsOf("invalid")).toEqual([]);

    expect(diagLogWords(undefined)).toBeNull();
    expect(diagLogWords({ destination: "ssd", lost: 0 })).toEqual({ tone: "ok", text: "On its SSD" });
    const journalNote = diagLogWords({ destination: "journal", reason: "not_configured", lost: 0 });
    expect(journalNote?.tone).toBe("neutral");
    expect(journalNote?.text).toMatch(/^In the system journal:/);
    const journalLost = diagLogWords({ destination: "journal", reason: "full", lost: 2 });
    expect(journalLost?.tone).toBe("attention");
    expect(journalLost?.text).toContain("2 lines lost");

    const reader = (reason: string | null) => ({ status: { reason }, names: null, alerts: 0, max_alerts: 1000 });
    expect(nameReaderWords(reader(null), true)).toEqual({ tone: "green", word: "Working" });
    expect(nameReaderWords(reader("helper"), true).help).toContain("firewall helper");
    expect(nameReaderWords(reader("something new"), true).help).toBe("something new");
    expect(nameReaderWords(reader(null), false).tone).toBe("gray");
    expect(nameReaderWords({ ...reader(null), status: null }, true).word).toBe("Waiting for the gateway");

    expect(connectionWords(true, null)).toEqual({ tone: "ok", word: "Online" });
    expect(connectionWords(false, null)).toEqual({ tone: "attention", word: "Never connected" });
    expect(connectionWords(false, "2026-12-01T00:00:00Z")).toEqual({ tone: "critical", word: "Offline" });
  });

  it("reads release states, pending requests, history event sentences, and inline verdict cache RAM totals", () => {
    const status = {
      hello: { edge_version: "1.2.0" },
      release: { version: "1.3.0" },
      release_state: { running: "1.2.0", offered: "1.3.0", next: "update" },
      requests: [
        { request_id: "r1", kind: "flush_cache", pending: true },
        { request_id: "r2", kind: "update", pending: false },
      ],
    } as unknown as EdgeStatusView;

    expect(offeredRelease(status)).toBe("1.3.0");
    const rel = releaseOf(status);
    expect(rel).toEqual({
      running: "1.2.0",
      offered: "1.3.0",
      coreVersion: null,
      relation: "unknown",
      next: "update",
    });
    expect(releaseNextWords(rel)).toContain("CLI or Core API");
    expect(releaseNextWords({ ...rel, next: "automatic" })).toContain("automatically");
    expect(releaseNextWords({ ...rel, next: "downgrade" })).toContain("explicit Core downgrade");
    expect(releaseNextWords({ ...rel, next: "updates_disabled" })).toContain("updates_enabled");
    expect(releaseNextWords({ ...rel, next: "none" })).toBeNull();

    expect(pendingRequest(status, "flush_cache")?.request_id).toBe("r1");
    expect(pendingRequest(status, "update")).toBeUndefined();

    expect(eventWords("condition", { kind: "upstream_down", key: "cf", change: "cleared" }, (_, id) => id).title).toBe("Condition cleared");
    expect(eventWords("activated", { bundle: "block-common", head: "0123456789abcdef9999" }, (_, id) => id).text).toContain("bundle block-common");
    expect(eventWords("activation_failed", { head: "0123456789abcdef", stage: "apply", reason: "disk full" }, (_, id) => id).text).toContain("disk full");
    expect(eventWords("update_ok", { version: "1.3.0" }, (_, id) => id).text).toBe("Now running 1.3.0.");
    expect(eventWords("update_failed", { version: "1.3.0", stage: "verify", reason: "bad sig" }, (_, id) => id).text).toContain("bad sig");
    expect(eventWords("update_failed", { version: "1.3.0", stage: "interrupted" }, (_, id) => id).text).toContain("interrupted twice");

    const profiles: ProfileDef[] = [
      { id: "p1", lookup_providers: [{ provider: "q9", timing: "before_answer" }, { provider: "bg", timing: "after_answer" }] },
      { id: "p2", lookup_providers: [{ provider: "q9" }] },
    ];
    const providers: LookupProviderDef[] = [
      { id: "q9", module: "dns", cache: { max_mib: 4 } },
      { id: "bg", module: "http_json", cache: { max_mib: 16 } },
    ];
    expect(verdictTotal(undefined, providers)).toBeNull();
    expect(verdictTotal(profiles, providers)).toBe(4);
  });

  it("classifies dismissible NAT cleanup markers and summarises policy deletion risks by family", () => {
    const ownedPending = {
      state: "cleanup_pending" as const,
      family: "ipv4" as const,
      generation: "gen-1",
      marker: "m-owned",
      error: { code: "remove_pending", detail: "edge removes it" },
    };
    const unproven = {
      state: "cleanup_pending" as const,
      family: "ipv6" as const,
      generation: "gen-1",
      marker: "m-unproven",
      error: { code: "unproven", detail: "not found on current controller" },
    };
    const oldGen = {
      state: "cleanup_pending" as const,
      family: "ipv4" as const,
      generation: "gen-old",
      marker: "m-old",
      error: { code: "remove_pending", detail: "older controller" },
    };
    expect(isNatCleanupDismissible({ generation: "gen-1" }, ownedPending)).toBe(false);
    expect(isNatCleanupDismissible({ generation: "gen-1" }, unproven)).toBe(true);
    expect(isNatCleanupDismissible({ generation: "gen-1" }, oldGen)).toBe(true);
    expect(isNatCleanupDismissible({ generation: null }, ownedPending)).toBe(true);

    const policies: PolicyRow[] = [
      {
        edge: "e1",
        network: "lan",
        name: "Home LAN",
        generation: "gen-1",
        policy: { network: "lan", destination: "enforce" },
        redirect: true,
        suspended: null,
        status: {
          network: "lan",
          families: [
            { family: "ipv4", dns: "redirect" },
            { family: "ipv6", dns: "missing" },
          ],
        },
        nat: [
          { state: "verified", family: "ipv4", generation: "gen-1" },
          { state: "conflict", family: "ipv6", generation: "gen-1", error: { code: "conflict", detail: "admin rule" } },
          ownedPending,
          unproven,
        ],
        editable: true,
        off_only: false,
      },
    ];
    const summary = summarizeEdgePoliciesForDelete(policies);
    expect(summary.redirected).toEqual([
      {
        network: "lan",
        label: "Home LAN",
        suspended: null,
        familySummary: "IPV4 verified, IPV6 conflict",
      },
    ]);
    expect(summary.incompleteNat).toHaveLength(1);
    expect(summary.incompleteNat[0]).toMatchObject({ family: "IPV6", state: "conflict" });
    expect(summary.cleanupEntries).toHaveLength(2);
    expect(summary.cleanupEntries.find((c) => c.marker === "m-owned")?.dismissible).toBe(false);
    expect(summary.cleanupEntries.find((c) => c.marker === "m-unproven")?.dismissible).toBe(true);
  });

  it("validates integer edge settings, nested path pruning, PEM/SHA-256 pins, generation changes, and missing capabilities (#1217, #1218, #1224)", async () => {
    expect(validateEdgeIntField("", { label: "Wait", min: 0, max: 2000 })).toMatchObject({ ok: false });
    expect(validateEdgeIntField("   ", { label: "Wait", min: 0, max: 2000 })).toMatchObject({ ok: false });
    expect(validateEdgeIntField("12.5", { label: "Wait", min: 0, max: 2000 })).toMatchObject({ ok: false });
    expect(validateEdgeIntField("-1", { label: "Wait", min: 0, max: 2000 })).toMatchObject({ ok: false });
    expect(validateEdgeIntField("2001", { label: "Wait", min: 0, max: 2000 })).toMatchObject({ ok: false });
    expect(validateEdgeIntField("0", { label: "Wait", min: 0, max: 2000 })).toEqual({ ok: true, value: 0 });
    expect(validateEdgeIntField("2000", { label: "Wait", min: 0, max: 2000 })).toEqual({ ok: true, value: 2000 });
    expect(validateEdgeIntField("", { label: "SSD", min: 1, max: 1024, allowEmptyNull: true })).toEqual({
      ok: true,
      value: null,
    });

    const obj: Record<string, unknown> = { firewall: { ack_wait_ms: 20 }, logging: { ssd_spool_max_mib: null }, unifi: { networks: [] } };
    expect(readEdgePath(obj, "firewall.ack_wait_ms")).toEqual({ present: true, value: 20 });
    expect(readEdgePath(obj, "firewall.grace_s")).toEqual({ present: false, value: undefined });
    expect(readEdgePath(obj, "logging.ssd_spool_max_mib")).toEqual({ present: true, value: null });
    deleteEdgePath(obj, "firewall.ack_wait_ms");
    expect(obj.firewall).toBeUndefined();
    expect(obj.unifi).toEqual({ networks: [] });

    const hex = "a".repeat(64);
    expect(normalizeSha256Pin(`SHA256:${hex.toUpperCase()}`)).toBe(hex);
    expect(await resolveControllerPin("")).toEqual({ ok: true, pin: null, derivedFromPem: false });
    expect(await resolveControllerPin(hex)).toEqual({ ok: true, pin: hex, derivedFromPem: false });
    const der = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);
    const pem = `-----BEGIN CERTIFICATE-----\n${btoa(String.fromCharCode(...der))}\n-----END CERTIFICATE-----\n`;
    const derived = await resolveControllerPin(pem);
    expect(derived.ok).toBe(true);
    if (derived.ok) {
      expect(derived.derivedFromPem).toBe(true);
      expect(derived.pin).toMatch(/^[0-9a-f]{64}$/);
    }
    expect(await resolveControllerPin(`${pem}\n${pem}`)).toMatchObject({ ok: false });

    const current = { url: "https://198.51.100.1", api_key_secret: "k1", trust_store: null, pin_sha256: null };
    expect(isControllerGenerationChange({ ...current }, current)).toBe(false);
    expect(isControllerGenerationChange({ ...current, url: "https://198.51.100.2" }, current)).toBe(true);
    expect(isControllerTrustChange({ ...current }, current)).toBe(false);
    expect(isControllerTrustChange({ ...current, api_key_secret: "k2" }, current)).toBe(true);
    expect(isControllerGenerationChange({ ...current, api_key_secret: "k2" }, current)).toBe(true);
    expect(isControllerGenerationChange({ ...current, trust_store: "ca-1" }, current)).toBe(true);
    expect(isControllerGenerationChange({ ...current, pin_sha256: hex }, current)).toBe(true);

    expect(unavailableCapabilities({ adoption: true, groups: true, tags: false, nat: false, port_history: true })).toEqual([
      "device tags",
      "NAT rules",
    ]);
  });

  it("calls a device's assignment active only when the gateway runs it", () => {
    const device = (over: object = {}) =>
      ({
        edge: "e1",
        generation: "g1",
        adoption: "adopted",
        effective: [
          { edge: "e2", assignment: "a9", ordinary: { profile: "guests" }, named: { profiles: [] } },
          { edge: "e1", assignment: "a1", ordinary: { profile: "kids" }, named: { profiles: ["home"] } },
        ],
        ...over,
      }) as unknown as UnifiDeviceView;
    const status = (over: object = {}) =>
      ({
        edge: "e1",
        controller: { generation: "g1" },
        site: { freshness: "fresh" },
        state: "active",
        assignment: "a1",
        applied: "a1",
        waiting: null,
        ...over,
      }) as unknown as UnifiEdgeStatus;
    const profiles = [{ id: "kids", name: "Children" }] as ProfileDef[];
    const summary = (edgeUnifi: UnifiEdgeStatus | undefined, over: object = {}) => {
      const s = summarizeDeviceProtection({ device: device(), edgeUnifi, edgeOnline: true, profiles, ...over });
      return [s.statusLabel, s.isActiveOnGateway, s.warnings.map((w) => w.title)];
    };
    expect(summary(status())).toEqual(["Active on gateway", true, []]);
    const good = summarizeDeviceProtection({ device: device(), edgeUnifi: status(), profiles });
    expect([good.ordinaryLabel, good.namedLabels]).toEqual(["Children", ["home"]]);

    const stale = { site: { freshness: "stale" } };
    for (const [over, label, active, warnings] of [
      [{ state: "expired" }, "Expired", false, ["Assignment lease expired"]],
      [{ site: { freshness: "expired" } }, "Expired", false, ["Assignment lease expired"]],
      [{ controller: { generation: "g2" } }, "Inventory outdated", false, ["Controller replaced"]],
      [{ waiting: { reason: "A list is missing", profiles: ["kids"] } }, "Held", false, ["Assignment held back"]],
      [{ state: "missing" }, "No assignment", false, ["No active assignment"]],
      [{ site: { freshness: "missing" } }, "No assignment", false, ["No active assignment"]],
      [{ state: "pending" }, "Pending activation", false, ["Not yet active on gateway"]],
      [{ applied: "a0" }, "Pending activation", false, ["Not yet active on gateway"]],
      [{ applied: null }, "Pending activation", false, ["Not yet active on gateway"]],
      [stale, "Stale", true, ["Site inventory is stale"]],
    ] as const) {
      expect(summary(status(over)), JSON.stringify(over)).toEqual([label, active, warnings]);
    }
    expect(summary(status(), { edgeOnline: false })).toEqual(["Offline (last active)", false, ["Gateway offline"]]);
    expect(summary(status(stale), { edgeOnline: false }).slice(0, 2)).toEqual(["Offline (last active)", false]);
    expect(summary(status(), { device: device({ adoption: "pending" }) })).toEqual(["Pending adoption", false, ["Pending adoption"]]);
    expect(summary(status(), { device: device({ adoption: null }) })).toEqual(["Adoption unverified", false, ["Adoption unverified"]]);
    // Without the gateway's status nothing says that the assignment is active.
    expect(summary(undefined, { statusLoading: true })).toEqual(["Checking assignment", false, []]);
    expect(summary(undefined, { statusError: new Error("down") })).toEqual(["Status unavailable", false, ["Assignment status unavailable"]]);
    expect(summary(undefined)).toEqual(["Unverified", false, ["No controller status"]]);
  });

  it("names a guest network UniFi answers before sign-in in the deletion summary", () => {
    const guest = {
      edge: "e1",
      network: "guest",
      redirect: true,
      policy: { network: "guest" },
      nat: [{ family: "ipv4", state: "verified" }],
      status: { network: "guest", families: [{ family: "ipv4", dns: "redirect_after_sign_in" }] },
    } as unknown as PolicyRow;
    expect(summarizeEdgePoliciesForDelete([guest]).redirected[0]?.familySummary).toBe("IPV4 verified after sign-in");
  });
});

describe("feed state precedence, import mismatches, lookup scope refusals, and nested path writes", () => {
  const baseStatus: FeedStatus = {
    feed: "f1",
    failures: 0,
    busy: false,
    totals: { dns: 10, ip: 2, browser: 3 },
    original_signatures: 0,
  } as unknown as FeedStatus;

  it("computes totals and worst-first feed states", () => {
    expect(sum({ dns: 10, ip: 2, browser: 3 })).toBe(15);
    expect(sum(null)).toBe(0);
    expect(feedState({ enabled: false }, baseStatus)).toBe("off");
    expect(feedState({ enabled: true }, undefined)).toBeNull();
    expect(feedState({ enabled: true }, { ...baseStatus, failures: 1, busy: true })).toBe("failing");
    expect(feedState({ enabled: true }, { ...baseStatus, pending_update: { status: "held" } as FeedStatus["pending_update"] })).toBe("held");
    expect(feedState({ enabled: true }, { ...baseStatus, manual_retry_at: "2026-12-01T00:00:00Z" })).toBe("retry");
    expect(feedState({ enabled: true }, { ...baseStatus, busy: true })).toBe("busy");
    expect(feedState({ enabled: true }, { ...baseStatus, totals: { dns: 0, ip: 0, browser: 0 } })).toBe("empty");
    expect(
      feedState({ enabled: true }, { ...baseStatus, totals: { dns: 0, ip: 0, browser: 0 }, original_signatures: 5 }),
    ).toBe("ok");
    expect(feedState({ enabled: true }, baseStatus)).toBe("ok");
    // Nothing checks the feed of a disabled provider. What waits for somebody, or runs, comes before that.
    const of = { enabled: true, provider: "p" };
    const providers = [{ id: "other", enabled: false }, { id: "p", enabled: false }];
    expect(feedState(of, baseStatus, providers)).toBe("provider_off");
    expect(feedState(of, { ...baseStatus, totals: { dns: 0, ip: 0, browser: 0 } }, providers)).toBe("provider_off");
    expect(feedState(of, { ...baseStatus, failures: 1 }, providers)).toBe("failing");
    expect(feedState(of, { ...baseStatus, busy: true }, providers)).toBe("busy");
    expect(feedState({ ...of, enabled: false }, baseStatus, providers)).toBe("off");
    expect(feedState(of, undefined, providers)).toBeNull();
    for (const read of [undefined, [], [{ id: "p" }], [{ id: "p", enabled: true }]]) expect(feedState(of, baseStatus, read)).toBe("ok");
    expect([disabledLabel(of, providers), disabledLabel({ ...of, enabled: false }, providers), disabledLabel(of), disabledLabel(undefined, providers)])
      .toEqual(["Provider disabled", "Disabled", undefined, undefined]);
    expect(FEED_STATE.failing.tone).toBe("critical");

    // A change of how the file is read is told from a download, and comes after one in the same state.
    const reads = (state: string, extra: object = {}) =>
      feedState({ enabled: true }, { ...baseStatus, busy: true, parser: { state, settings: true }, ...extra });
    expect(reads("held")).toBe("change_held");
    expect(reads("rejected")).toBe("change_rejected");
    expect(reads("held", { pending_update: { status: "held" } })).toBe("held");
    expect(reads("rejected", { pending_update: { status: "held" } })).toBe("change_rejected");
    expect(reads("current", { busy: false })).toBe("ok");
  });

  it("matches bundle membership and detects export format or option mismatches safely", () => {
    const bundles: BundleDef[] = [
      { id: "b1", feeds: [{ feed: "f1" }] },
      { id: "b2", feeds: [{ feed: "f2" }] },
    ];
    expect(bundlesOf("f1", bundles).map((b) => b.id)).toEqual(["b1"]);

    expect(declaredOption({ format: "plain" }, "domains_as")).toBe("exact");
    expect(declaredOption({ format: "plain", format_options: { domains_as: "suffix" } }, "domains_as")).toBe("suffix");
    expect(declaredOption({ format: "plain", format_options: { domains_as: 42 as never } }, "domains_as")).toBe("42");
    expect(declaredOption({ format: "adblock" }, "domains_as")).toBe("exact");
    expect(declaredOption({ format: "hosts" }, "bare_ips")).toBeUndefined();
    expect(declaredOption({ format: "suricata" }, "domains_as")).toBeUndefined();

    expect(importMismatch(null, { format: "plain" })).toBeNull();
    expect(importMismatch({ format: "hosts" }, { format: "adblock" })).toMatch(/read as hosts and this feed reads adblock/);
    expect(importMismatch({ format: "adblock", format_options: { strict_hostnames: true } }, { format: "adblock" })).toMatch(/strict hostname/);
    expect(importMismatch({ format: "adblock", format_options: { all_as_dns: true } }, { format: "adblock" })).toMatch(/all_as_dns/);
    expect(importMismatch({ format: "adblock", format_options: { all_as_dns: false } }, { format: "adblock" })).toBeNull();
    expect(importMismatch({ format: "hosts" }, { format: "hosts", format_options: { literal_punycode: true } })).toMatch(/literal_punycode/);
    expect(importMismatch({ format: "plain", format_options: { domains_as: "suffix" } }, { format: "plain" })).toMatch(/format_options\.domains_as/);
    expect(importMismatch({ format: "plain" }, { format: "plain", format_options: { domains_as: "exact" } })).toBeNull();
  });

  it("enforces lookup scope bundle restrictions and immutable dot-path updates", () => {
    expect(MAX_TTL_S).toBe(30 * 86400);
    expect(scopeRefusal({ id: "ref", purpose: "reference" })).toMatch(/safety-check bundle/);
    expect(scopeRefusal({ id: "ids", purpose: "ids" })).toMatch(/IDS bundle/);
    expect(scopeRefusal({ id: "cold", purpose: "block", feeds: [{ feed: "f1", tier: "cold" }] })).toMatch(/part on disk/);
    expect(scopeRefusal({ id: "auto-cap", purpose: "block", hot_max_mib: 32, feeds: [{ feed: "f1", tier: "auto" }] })).toMatch(/part on disk/);
    expect(scopeRefusal({ id: "hot", purpose: "block", feeds: [{ feed: "f1", tier: "hot" }] })).toBeNull();

    const start = { a: { b: 1, c: 2 }, keep: true };
    expect(withValueAt(start, "a.b", 9)).toEqual({ a: { b: 9, c: 2 }, keep: true });
    expect(start.a.b).toBe(1);
    expect(withValueAt(start, "top", "v")).toEqual({ a: { b: 1, c: 2 }, keep: true, top: "v" });
  });
});
