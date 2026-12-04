// The UI on core 07acc1c's API (dev/briefs/ui-cf3.md), against answers captured from a real core
// at 07acc1c (test/core-w5.ts, scripts/capture-w5.mjs): P4 the `dnssec_queued` event; P5 a
// restore's generation; P6 every `limit`, the backtest's `days` and `k` within core's bounds (400
// outside); P7 devices' MACs as core currently knows them; P8 decimal scores; P9 the contract the
// mocks check. The LAN CA's (P2, P3, P4's `lanca_served`) are with the feature, in
// features/lan-ca/.
import { describe, expect, it } from "vitest";
import { act, fireEvent, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient } from "@tanstack/react-query";
import { mockApi, reply, takeViolations, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5, captured, capturedEvent, capturedSettings } from "@/test/core-w5";
import { alertFrame, feedRunFrame, truncatedAlertFrame, truncatedRunFrame } from "@/test/events";
import { answerViolations, contractViolations, eventViolations, refusalViolations } from "@/test/contract";
import { applyEvent, resyncForRestore, useUiEvent } from "@/api/events";
import { queryRange, rangeProblem, rangeText } from "@/lib/openapi";
import { EVIDENCE_PAGE, EVIDENCE_PAGE_MAX } from "@/features/alerts/evidence-data";
import { BACKTEST_DAYS, BACKTEST_K } from "@/features/feed-providers/data";
import type { SeenDevice, SettingsView, UiEventFrame } from "@/api/types";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface FakeSocket {
  open(): void;
  emit(data: unknown): void;
}
const socket = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances.at(-1)!;

const FRESH = capturedSettings("/settings (fresh)");
const ROTATING = capturedSettings("/settings (rotating)");
const bodyOf = (key: string) => captured(key).body;
const lancaEvents = W5.events.lanca as Extract<UiEventFrame, { type: "lanca" }>[];
const lancaEvent = (event: string) => lancaEvents.find((f) => f.data.event === event)!;

describe("P5: the restoring tab knows its own restore event by the generation", () => {
  it("captured: the restore's answer and its event carry the same generation", () => {
    expect((bodyOf("PUT /config/export") as { generation: number }).generation).toBe(capturedEvent("restore").data.generation);
  });

  it("re-reads once per restore generation: the answer and then its event, or the event first; another restore again (unit)", () => {
    const qc = new QueryClient();
    const heard: string[] = [];
    renderHook(() => useUiEvent((ev) => heard.push(ev.type)));
    resyncForRestore(qc, 1);
    resyncForRestore(qc, 1);
    expect(heard).toEqual(["resync"]);
    applyEvent(qc, { type: "restore", data: { at: "2026-11-24T00:00:00Z", generation: 1 } });
    expect(heard).toHaveLength(1);
    applyEvent(qc, { type: "restore", data: { at: "2026-11-24T00:00:00Z", generation: 2 } });
    resyncForRestore(qc, 2);
    expect(heard).toHaveLength(2);
    // Another page (query client) keeps its own; a generation that isn't a number re-reads.
    resyncForRestore(new QueryClient(), 1);
    expect(heard).toHaveLength(3);
    resyncForRestore(qc, undefined);
    resyncForRestore(qc, "1");
    resyncForRestore(qc, "1");
    resyncForRestore(qc, 1.5);
    resyncForRestore(qc, 1.5);
    expect(heard).toHaveLength(8);
  });

  it("forgets those generations when the event socket closes and when it opens again (core may have restarted, counting again)", async () => {
    mockApi();
    const { queryClient } = renderApp("/lan-ca");
    await screen.findByLabelText("Zones", undefined, T);
    const heard: string[] = [];
    renderHook(() => useUiEvent((e) => e.type === "resync" && heard.push(e.type)));
    act(() => socket().open());
    act(() => resyncForRestore(queryClient, 1));
    expect(heard).toHaveLength(1);
    const first = socket() as FakeSocket & { onclose: () => void };
    act(() => first.onclose());
    // A restore's answer while the socket is down: core restarted and counts from 1 again.
    act(() => resyncForRestore(queryClient, 1));
    expect(heard).toHaveLength(2);
    // The reconnect re-reads everything; core's next restore of generation 1 is another one.
    await waitFor(() => expect(socket()).not.toBe(first), T);
    act(() => socket().open());
    expect(heard).toHaveLength(3);
    act(() => socket().emit({ type: "restore", data: { at: "2026-11-24T00:00:00Z", generation: 1 } }));
    expect(heard).toHaveLength(4);
  });

});

describe("P6: limits, days and k within core's bounds (400 outside since core 07acc1c)", () => {
  const limits = W5.limits as Record<string, { status: number; body: unknown }>;

  it("the contract refuses what the captured core refused, and passes what it answered", () => {
    expect(Object.keys(limits).length).toBeGreaterThan(15);
    for (const [url, got] of Object.entries(limits)) {
      const u = new URL(url, "https://core");
      const found = contractViolations("GET", u.pathname, u.searchParams, undefined);
      if (got.status === 200) expect(found, url).toEqual([]);
      else {
        expect(got.status, url).toBe(400);
        const name = [...u.searchParams.keys()].find((k) => ["limit", "days", "k"].includes(k))!;
        const r = queryRange(`/api/ui/v1${u.pathname.replace(/^\/feed-providers\/[^/]+/, "/feed-providers/{id}").replace(/^\/alerts\/\d+/, "/alerts/{id}").replace(/^\/feeds\/[^/]+/, "/feeds/{id}").replace(/^\/bundles\/[^/]+/, "/bundles/{id}")}`, name);
        expect(found, url).toEqual([expect.stringMatching(new RegExp(`: 400 ${name}: ${rangeText(r).replace(/\./g, "\\.")}$`))]);
        // Core says the same range in its own words.
        expect((got.body as { error: { message: string } }).error.message, url).toBe(`${name}: ${rangeText(r)}`);
      }
    }
    expect(contractViolations("GET", "/feed-providers/x/backtest", new URLSearchParams("k=0x10"), undefined)).toEqual([expect.stringMatching(/400 k: a number/)]);
    expect(contractViolations("GET", "/feed-providers/x/backtest", new URLSearchParams("days=7.5"), undefined)).toEqual([expect.stringMatching(/400 days: a whole number/)]);
  });

  it("reads core's bounds from its document; the limits the UI sends are inside them (unit)", () => {
    expect(queryRange("/api/ui/v1/top", "limit")).toEqual({ min: 1, max: 100, integer: true });
    expect(queryRange("/api/ui/v1/logs", "limit")).toEqual({ min: 1, max: 500, integer: true });
    expect(BACKTEST_DAYS).toEqual({ min: 1, max: 60, integer: true });
    expect(BACKTEST_K).toEqual({ min: 0.1, max: 50, integer: false });
    expect(() => queryRange("/api/ui/v1/logs", "nope")).toThrow(/no bounds/);
    const evidence = queryRange("/api/ui/v1/alerts/{id}/evidence", "limit");
    expect(EVIDENCE_PAGE_MAX).toBe(evidence.max);
    expect(EVIDENCE_PAGE).toBeGreaterThanOrEqual(evidence.min);
    expect(rangeProblem("61", BACKTEST_DAYS)).toBe("A whole number from 1 to 60.");
    expect(rangeProblem("7.5", BACKTEST_DAYS)).toBe("A whole number from 1 to 60.");
    expect(rangeProblem("", BACKTEST_DAYS)).toBe("Enter a whole number from 1 to 60.");
    expect(rangeProblem("60", BACKTEST_DAYS)).toBeNull();
    expect(rangeProblem("1", BACKTEST_DAYS)).toBeNull();
    expect(rangeProblem("0", BACKTEST_DAYS)).toBe("A whole number from 1 to 60.");
    expect(rangeProblem("", BACKTEST_K, true)).toBeNull();
    expect(rangeProblem("0.05", BACKTEST_K, true)).toBe("A number from 0.1 to 50.");
    expect(rangeProblem("50.5", BACKTEST_K, true)).toBe("A number from 0.1 to 50.");
    expect(rangeProblem("0.1", BACKTEST_K, true)).toBeNull();
    expect(rangeProblem("abc", BACKTEST_K, true)).toBe("A number from 0.1 to 50.");
  });

  it("the backtest refuses days and k outside core's range in the form, with the range, and sends what is inside", async () => {
    const user = userEvent.setup();
    const asked = limits["/feed-providers/hagezi/backtest?days=60&k=0.1"]!;
    expect(asked.status).toBe(200);
    const { calls, fixtures } = mockApi([
      { method: "GET", path: "/feed-providers/hagezi/backtest", body: (c: Call) => (c.query.has("days") ? asked.body : fixtures["/feed-providers/hagezi/backtest"]) },
    ]);
    renderApp("/feed-providers/hagezi?tab=backtest");
    const table = await screen.findByRole("table", { name: "Backtest" }, T);
    expect(within(table).getAllByRole("row")).toHaveLength(5);
    const sent = () => gets(calls, "/feed-providers/hagezi/backtest");
    // Core's defaults first (7 days, each of 1, 2, 3 and 5).
    expect(Object.fromEntries(sent()[0]!.query)).toEqual({});
    const days = screen.getByLabelText("Days");
    const k = screen.getByLabelText("k");
    const run = screen.getByRole("button", { name: "Run" });
    expect(screen.getByText("1 to 60: the history replayed.")).toBeInTheDocument();
    expect(screen.getByText("0.1 to 50; blank for each of 1, 2, 3 and 5.")).toBeInTheDocument();
    await user.clear(days);
    await user.type(days, "61");
    expect(screen.getByText("A whole number from 1 to 60.")).toBeInTheDocument();
    expect(days).toHaveAttribute("aria-invalid", "true");
    expect(run).toBeDisabled();
    await user.clear(days);
    await user.type(days, "60");
    await user.type(k, "0.05");
    expect(screen.getByText("A number from 0.1 to 50.")).toBeInTheDocument();
    expect(k).toHaveAttribute("aria-invalid", "true");
    expect(run).toBeDisabled();
    // Enter in the form sends nothing either, nor does a submit however it comes.
    await user.type(k, "{Enter}");
    fireEvent.submit(screen.getByRole("form", { name: "Backtest settings" }));
    await pause(100);
    expect(sent()).toHaveLength(1);
    await user.clear(k);
    await user.type(k, "0.1");
    expect(run).toBeEnabled();
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(2), T);
    expect(Object.fromEntries(sent()[1]!.query)).toEqual({ days: "60", k: "0.1" });
    await waitFor(() => expect(within(screen.getByRole("table", { name: "Backtest" })).getAllByRole("row")).toHaveLength(2), T);
    expect(within(screen.getByRole("table", { name: "Backtest" })).getByText("0.1")).toBeInTheDocument();
    // k left blank again: core's own set of k, for the days asked.
    await user.clear(k);
    await user.clear(days);
    await user.type(days, "30");
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(3), T);
    expect(Object.fromEntries(sent()[2]!.query)).toEqual({ days: "30" });
  });
});

describe("P7: devices' MACs as core currently knows them (nothing inferred)", () => {
  const devices = (W5["/devices"] as { items: SeenDevice[] }).items;

  it("captured: a device keyed by a client name no entry has, or whose entry lists no MACs, has no MAC", () => {
    const laptop = devices.find((d) => d.key === "laptop")!;
    const phone = devices.find((d) => d.key === "phone")!;
    expect([laptop.mac, laptop.macs, laptop.client]).toEqual([null, [], null]);
    expect([phone.mac, phone.macs, phone.client]).toEqual([null, [], "phone"]);
    const tablet = devices.find((d) => d.key === "tablet")!;
    expect([tablet.mac, tablet.macs]).toEqual(["02:11:22:33:44:55", ["02:11:22:33:44:55"]]);
  });
});

describe("P8: decimal scores", () => {
  it("shows a lookup's score in the query log as core sends it (0.97)", async () => {
    const user = userEvent.setup();
    const rec = W5["/logs/{seq 18}"] as Rec & { id: string; lookups: { score: number }[] };
    expect(rec.lookups[0]!.score).toBe(0.97);
    mockApi([
      { method: "GET", path: "/logs", body: { items: [rec], next_cursor: null } },
      { method: "GET", path: `/logs/${rec.id}`, body: rec },
    ]);
    renderApp("/queries");
    const table = await screen.findByRole("table", { name: "Queries" }, T);
    await user.click(await within(table).findByText("lookup-block.example", undefined, T));
    const sheet = await screen.findByRole("dialog", undefined, T);
    expect(await within(sheet).findByText("score 0.97", undefined, T)).toBeInTheDocument();
  });
});

describe("P9: the contract models core 07acc1c (unit)", () => {
  it("a mock must answer the 409 code core gives for the request's state", async () => {
    const at = (s: SettingsView) => (p: string) => (p === "/settings" ? s : undefined);
    const body = { lanca: { zones: ["home.arpa", "x.example"], rotate_from: FRESH.lanca.fingerprint } };
    const predicted = contractViolations("PUT", "/settings", new URLSearchParams(), body, at(ROTATING));
    expect(predicted).toEqual([expect.stringMatching(/409 lanca_root_changed: /)]);
    // The settings' other 409 (a stale base_version, API-NEEDS A-50), in core's words.
    const moved = { error: { code: "settings_changed", message: "the settings changed since they were read (version 0000000000000000, now 1111111111111111); load them again and make the change on the current values. Nothing changed" } };
    const changed = bodyOf("PUT /settings lanca.zones (replaced root)");
    expect(refusalViolations("PUT", "/settings", 409, moved, predicted)).toEqual([expect.stringMatching(/answers this request 409 lanca_root_changed, not "settings_changed"/)]);
    expect(refusalViolations("PUT", "/settings", 409, changed, predicted)).toEqual([]);
    // A listener still on the old root holds nothing up (#160): the same change from the current root passes.
    expect(contractViolations("PUT", "/settings", new URLSearchParams(), { lanca: { zones: ["home.arpa"], rotate_from: ROTATING.lanca.fingerprint } }, at(ROTATING))).toEqual([]);
    // A plain save from a version that is no longer the settings' is `settings_changed`, and only that.
    const stale = contractViolations("PUT", "/settings", new URLSearchParams("base_version=0000000000000000"), { retention: { metrics: "5d" } }, at(ROTATING));
    expect(stale).toEqual([expect.stringMatching(/409 settings_changed: /)]);
    expect(refusalViolations("PUT", "/settings", 409, changed, stale)).toEqual([expect.stringMatching(/answers this request 409 settings_changed/)]);
    expect(refusalViolations("PUT", "/settings", 409, moved, stale)).toEqual([]);
    expect(contractViolations("PUT", "/settings", new URLSearchParams(`base_version=${ROTATING.version}`), { retention: { metrics: "5d" } }, at(ROTATING))).toEqual([]);
    expect(contractViolations("PUT", "/settings", new URLSearchParams(), { retention: { metrics: "5d" } }, at(ROTATING))).toEqual([]);
    // Through the mock core.
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => ROTATING },
      { method: "PUT", path: "/settings", refuses: true, body: () => reply(409, moved) },
    ]);
    await fetch("/api/ui/v1/settings", { method: "PUT", headers: { "content-type": "application/json", "x-picket-ui": "1" }, body: JSON.stringify(body) });
    expect(takeViolations()).toEqual([expect.stringMatching(/answers this request 409 lanca_root_changed/)]);
  });

  it("checks the event frames a test emits for the new and changed events, and a restore's answer", () => {
    for (const t of ["lanca", "lanca_served", "dnssec_queued", "restore", "alert", "feed_run"]) for (const f of W5.events[t]!) expect(eventViolations(f), t).toEqual([]);
    const rotated = lancaEvent("rotated");
    const { previous: _drop, ...noPrevious } = rotated.data;
    expect(eventViolations({ ...rotated, data: noPrevious })).toEqual([expect.stringMatching(/matches no variant/)]);
    expect(eventViolations({ ...rotated, data: { ...rotated.data, event: "rotate" } })).toEqual([expect.stringMatching(/matches no variant/)]);
    expect(eventViolations({ type: "lanca_served", data: { edges: ["e"], reports: 1 } })).toEqual([expect.stringMatching(/matches no variant/)]);
    expect(eventViolations({ type: "dnssec_queued", data: { validation: "1", crosscheck: 0 } })).toEqual([expect.stringMatching(/matches no variant/)]);
    expect(eventViolations({ type: "restore", data: { at: "2026-11-24T00:00:00Z" } })).toEqual([expect.stringMatching(/matches no variant/)]);
    // Core a3eb6d5's coalesced alert and feed_run: a frame of one alert or one run, as core sent them before, is refused.
    expect(eventViolations({ type: "alert", data: { id: 1, kind: "x", state: "open", count: 1 } })).toEqual([expect.stringMatching(/matches no variant/)]);
    expect(eventViolations({ type: "feed_run", data: { feed: "f", run: 1, kind: "download", status: "accepted", version: null, saved_at: null, source_run: null } })).toEqual([expect.stringMatching(/matches no variant/)]);
    expect(eventViolations(truncatedAlertFrame([{ id: 1 }, { id: 2, deleted: true }]))).toEqual([]);
    expect(eventViolations(truncatedRunFrame([{ feed: "f", run: 1 }]))).toEqual([]);
    expect(eventViolations(alertFrame([{ id: 1 }, { id: 2, deleted: true }]))).toEqual([]);
    expect(eventViolations(feedRunFrame([{ feed: "f", run: 1 }]))).toEqual([]);
    // Partial frames of other types stay the tests' own.
    expect(eventViolations({ type: "edge_status", data: { edge: "e1" } })).toEqual([]);
    // The fake socket notes a frame core wouldn't send.
    (globalThis.WebSocket as unknown as { prototype: FakeSocket }).prototype.emit.call({ onmessage: null }, { ...rotated, data: noPrevious });
    expect(takeViolations()).toEqual([expect.stringMatching(/event lanca: matches no variant/)]);
    const restored = bodyOf("PUT /config/export") as Rec;
    expect(answerViolations("PUT", "/config/export", 200, restored)).toEqual([]);
    const { generation: _gen, ...old } = restored;
    expect(answerViolations("PUT", "/config/export", 200, old)).toEqual([expect.stringMatching(/answer\.generation: required/)]);
    expect(answerViolations("PUT", "/config/export", 409, { error: { code: "busy", message: "" } })).toEqual([]);
  });
});
