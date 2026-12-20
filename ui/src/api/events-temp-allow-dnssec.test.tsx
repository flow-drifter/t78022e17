// Live events for temporary allows and DNSSEC, and what still polls.
import { describe, expect, it } from "vitest";
import { QueryClient } from "@tanstack/react-query";
import { W5 } from "@/test/core-w5";
import { checkSchema } from "@/test/contract";
import { allowGrantsChanged, applyEvent, logRecordTempAllowChanged, tempAllowsChanged } from "@/api/events";
import { qk } from "@/api/queries";

describe("live events (temp_allow, dnssec) and what still polls", () => {
  it("every frame core sent is one of its UiEventFrame variants, and so is a dnssec frame the UI handles", () => {
    const frame = { $ref: "#/components/schemas/UiEventFrame" };
    for (const [type, frames] of Object.entries(W5.events)) for (const f of frames) expect(checkSchema(frame, f), type).toEqual([]);
    expect(Object.keys(W5.events)).toEqual(expect.arrayContaining(["temp_allow", "edge_status", "alert", "job", "feed_run", "bundle_version", "lanca", "lanca_served", "dnssec_queued"]));
    expect(checkSchema(frame, { type: "dnssec", data: { results: 2, outcomes: { bogus: 1, secure: 1 } } })).toEqual([]);
  });

  it("reads again only the allows lists the event's edges concern, and the device and profile views (unit)", () => {
    const qc = new QueryClient();
    const keys = [
      [...qk.tempAllows, "active", "e-1", "c-tablet"],
      [...qk.tempAllows, "recent", "e-2", "c-tablet"],
      [...qk.querySummary, { device: "tablet" }, "24h", "all"],
      [...qk.dnssecResults, "bogus"],
    ];
    for (const k of keys) qc.setQueryData(k, { pages: [], pageParams: [] });
    const stale = () => keys.filter((k) => qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated).map((k) => k.slice(1).map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join("/"));
    const data = { edges: ["e-1"], edges_truncated: false, ingested: 1, expired: 0, revoke_requested: 0, revoke_acked: 0 };
    applyEvent(qc, { type: "temp_allow", data });
    expect(stale()).toEqual(["active/e-1/c-tablet", '{"device":"tablet"}/24h/all']);
    expect(tempAllowsChanged([...qk.tempAllows, "recent", "e-2", "c-tablet"], { ...data, edges_truncated: true })).toBe(true);
    expect(tempAllowsChanged([...qk.tempAllows, "recent", "e-2", "c-tablet"], data)).toBe(false);
    expect(tempAllowsChanged([...qk.tempAllows, "recent", "e-2", "c-tablet"], {})).toBe(true);
  });

  it("refreshes edge-scoped grants and blocked query eligibility on temp_allow without reloading unrelated query lists", () => {
    const qc = new QueryClient();
    const recordE1Block = qk.logRecord("r-e1-block");
    const recordE1Allow = qk.logRecord("r-e1-allow");
    const recordE2Block = qk.logRecord("r-e2-block");
    const grantE1 = qk.allowGrants({ edge: "e-1", record: "r-e1-block" });
    const grantE2 = qk.allowGrants({ edge: "e-2", record: "r-e2-block" });
    const edgeGrantE1 = qk.allowGrants({ edge: "e-1", state: "all" });
    const edgeGrantE2 = qk.allowGrants({ edge: "e-2", state: "all" });
    const logList = ["logs", "list", { window: "24h" }];
    const logTotals = ["logs", "totals", { window: "24h" }];

    qc.setQueryData(recordE1Block, { id: "r-e1-block", edge: "e-1", decision: "block" });
    qc.setQueryData(recordE1Allow, { id: "r-e1-allow", edge: "e-1", decision: "allow" });
    qc.setQueryData(recordE2Block, { id: "r-e2-block", edge: "e-2", decision: "block" });
    for (const k of [grantE1, grantE2, edgeGrantE1, edgeGrantE2, logList, logTotals]) {
      qc.setQueryData(k, []);
    }

    const isInvalid = (k: readonly unknown[]) =>
      Boolean(qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated);
    const evData = {
      edges: ["e-1"],
      edges_truncated: false,
      ingested: 0,
      expired: 1,
      revoke_requested: 0,
      revoke_acked: 0,
    };
    applyEvent(qc, { type: "temp_allow", data: evData });

    expect(isInvalid(recordE1Block)).toBe(true);
    expect(isInvalid(recordE1Allow)).toBe(false);
    expect(isInvalid(recordE2Block)).toBe(false);
    expect(isInvalid(grantE1)).toBe(true);
    expect(isInvalid(grantE2)).toBe(false);
    expect(isInvalid(edgeGrantE1)).toBe(true);
    expect(isInvalid(edgeGrantE2)).toBe(false);
    expect(isInvalid(logList)).toBe(false);
    expect(isInvalid(logTotals)).toBe(false);

    expect(allowGrantsChanged(grantE2, { ...evData, edges_truncated: true })).toBe(true);
    expect(logRecordTempAllowChanged({ edge: "e-2", decision: "block" }, { ...evData, edges_truncated: true })).toBe(
      true,
    );
  });

  it("refreshes both record-scoped and edge-scoped grant queries on alert changes without reloading query lists", () => {
    const qc = new QueryClient();
    const recordGrant = qk.allowGrants({ edge: "e-1", record: "r-1" });
    const edgeGrant = qk.allowGrants({ edge: "e-1", state: "all" });
    const logList = ["logs", "list", { window: "24h" }];
    for (const k of [recordGrant, edgeGrant, logList]) qc.setQueryData(k, []);

    const isInvalid = (k: readonly unknown[]) =>
      Boolean(qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated);
    applyEvent(qc, { type: "alert", data: { id: 42, kind: "temporary_allow_refused", deleted: true } });

    expect(isInvalid(recordGrant)).toBe(true);
    expect(isInvalid(edgeGrant)).toBe(true);
    expect(isInvalid(logList)).toBe(false);
  });

});
