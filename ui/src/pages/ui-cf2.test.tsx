// The UI on core 720be97's API (dev/briefs/ui-cf2.md; brought to c58ba80's in ui-c58.test.tsx),
// against answers captured from a real core
// (test/core-w5.ts, scripts/capture-w5.mjs): P3 live events (`temp_allow`, `dnssec`, `restore`;
// what still polls), P4 evidence paged with core's cursor, P5 temporary allows' `revoked` state
// and the per-profile allows, P6 devices' MACs and the trial graph per edge, P7 parameters typed
// by core's OpenAPI document. The LAN CA's (P2) are with the feature, in features/lan-ca/.
import { describe, expect, it } from "vitest";
import { act, renderHook, screen, waitFor } from "@testing-library/react";
import { QueryClient } from "@tanstack/react-query";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5, capturedEvent } from "@/test/core-w5";
import { checkSchema, contractViolations } from "@/test/contract";
import { applyEvent, tempAllowsChanged, useUiEvent, type UiEvent } from "@/api/events";
import { qk } from "@/api/queries";

const T = { timeout: 8000 };
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const q = (s = "") => new URLSearchParams(s);

interface FakeSocket {
  open(): void;
  emit(data: unknown): void;
}
const socket = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances.at(-1)!;

describe("P3: live events (temp_allow, dnssec, restore) and what still polls", () => {
  it("every frame core sent is one of its UiEventFrame variants, and so is a dnssec frame the UI handles", () => {
    const frame = { $ref: "#/components/schemas/UiEventFrame" };
    for (const [type, frames] of Object.entries(W5.events)) for (const f of frames) expect(checkSchema(frame, f), type).toEqual([]);
    expect(Object.keys(W5.events)).toEqual(expect.arrayContaining(["temp_allow", "restore", "edge_status", "alert", "job", "feed_run", "bundle_version", "lanca", "lanca_served", "dnssec_queued"]));
    expect(checkSchema(frame, { type: "dnssec", data: { results: 2, outcomes: { bogus: 1, secure: 1 } } })).toEqual([]);
  });

  it("reads again only the allows lists the event's edges concern, and the device and profile views (unit)", () => {
    const qc = new QueryClient();
    const keys = [
      [...qk.tempAllows, "active", "all"],
      [...qk.tempAllows, "active", "e-1"],
      [...qk.tempAllows, "recent", "e-2"],
      [...qk.querySummary, { device: "tablet" }, "24h", "all"],
      [...qk.dnssecResults, "bogus"],
    ];
    for (const k of keys) qc.setQueryData(k, { pages: [], pageParams: [] });
    const stale = () => keys.filter((k) => qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated).map((k) => k.slice(1).map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join("/"));
    const data = { edges: ["e-1"], edges_truncated: false, ingested: 1, expired: 0, revoke_requested: 0, revoke_acked: 0 };
    applyEvent(qc, { type: "temp_allow", data });
    expect(stale()).toEqual(["active/all", "active/e-1", '{"device":"tablet"}/24h/all']);
    expect(tempAllowsChanged([...qk.tempAllows, "recent", "e-2"], { ...data, edges_truncated: true })).toBe(true);
    expect(tempAllowsChanged([...qk.tempAllows, "recent", "e-2"], data)).toBe(false);
    expect(tempAllowsChanged([...qk.tempAllows, "recent", "e-2"], {})).toBe(true);
  });

  it("reads everything again on core's restore event (another tab's restore) and tells listeners to resync", async () => {
    let restored = false;
    const before = { items: [{ name: "old_secret", has_value: true, source: "local", writable: true, edges: [] }], next_cursor: null };
    const after = { items: [{ name: "aws_secret", has_value: false, source: "local", writable: true, edges: [] }], next_cursor: null };
    const { calls } = mockApi([{ method: "GET", path: "/secrets", body: () => (restored ? after : before) }]);
    renderApp("/settings?tab=secrets");
    expect(await screen.findByText("old_secret", undefined, T)).toBeInTheDocument();
    act(() => socket().open());
    const alerts = gets(calls, "/alerts").length;
    restored = true;
    act(() => socket().emit(capturedEvent("restore")));
    expect(await screen.findByText("aws_secret", undefined, T)).toBeInTheDocument();
    // Not only what's on screen: the sidebar's open alerts too.
    await waitFor(() => expect(gets(calls, "/alerts").length).toBeGreaterThan(alerts), T);
    const qc = new QueryClient();
    const seen: UiEvent[] = [];
    renderHook(() => useUiEvent((ev) => seen.push(ev)));
    act(() => applyEvent(qc, capturedEvent("restore")));
    expect(seen.map((e) => e.type)).toEqual(["resync"]);
  });
});

describe("P7: parameters typed by core's OpenAPI document", () => {
  it("checks every query value against the document's schema: enums, whole numbers, required ones (unit)", () => {
    // Enums the document carries now, also where the mocks never modelled one.
    expect(contractViolations("GET", "/feeds/x/entries", q("rule_type=cname"), undefined)).toEqual([expect.stringMatching(/rule_type=cname isn't one of dns, ip, browser/)]);
    expect(contractViolations("GET", "/alerts", q("kind=dnssec_bogus&limit=100&state=open"), undefined)).toEqual([]);
    expect(contractViolations("GET", "/alerts", q("kind=bogus"), undefined)).toEqual([expect.stringMatching(/kind=bogus isn't one of/)]);
    expect(contractViolations("GET", "/alerts", q("limit=-1"), undefined)).toEqual([expect.stringMatching(/400 limit: a whole number/)]);
    expect(contractViolations("PUT", "/lookup-providers/p", q("clear_cached_verdicts=yes"), {})).toContainEqual(expect.stringMatching(/400 clear_cached_verdicts: true or false/));
    expect(contractViolations("GET", "/metrics", q("window=1h"), undefined)).toEqual([expect.stringMatching(/400 series is required/)]);
    expect(contractViolations("GET", "/metrics", q("series=x&window=2h"), undefined)).toEqual([expect.stringMatching(/window=2h isn't one of/)]);
    // The evidence's bounds (the document's, core 07acc1c) and its cursor, beyond the document (logs/api.rs).
    expect(contractViolations("GET", `/alerts/1/evidence`, q(`limit=2&cursor=${(W5["evidence cursors"] as { first: string }).first}`), undefined)).toEqual([]);
    expect(contractViolations("GET", `/alerts/1/evidence`, q("limit=0"), undefined)).toEqual([expect.stringMatching(/400 limit: 1 to 500/)]);
    expect(contractViolations("GET", `/alerts/1/evidence`, q("limit=501"), undefined)).toEqual([expect.stringMatching(/400 limit: 1 to 500/)]);
    expect(contractViolations("GET", `/alerts/1/evidence`, q("cursor=YQ"), undefined)).toEqual([expect.stringMatching(/400 bad cursor/)]);
  });

});
