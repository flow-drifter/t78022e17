// Following an edge's report while a page is open (#7): its status is read again when core stops
// counting it current, and a listener draft's check is asked again when the report it may have
// been answered from changes.
import * as React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, renderHook } from "@testing-library/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { qk } from "@/api/queries";
import type { EdgeStatusView } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { edgeStatus } from "./testing";
import { useReadAgainWhenSilent, useRecheckOnInventoryChange } from "./freshness";

afterEach(() => vi.useRealTimers());

const REPORT = { state: "ok", reported_at: null, since: null, truncated: false, items: [{ name: "br0", index: 3, up: true, carrier: true, kind: "bridge", mac: null, addresses: ["192.168.1.1/24"] }] };

/** A query client the hook runs against, with what it invalidated. */
function client() {
  const qc = makeQueryClient({ retry: false });
  const spy = vi.spyOn(qc, "invalidateQueries");
  const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
  const statusReads = () => spy.mock.calls.map((c) => c[0]?.queryKey).filter((k) => k?.[0] === "edges");
  return { qc, spy, wrapper, statusReads };
}

describe("reading an edge's status again when core stops counting it current", () => {
  it("waits for each edge's moment in turn, and once more when core still called a last word current", () => {
    vi.useFakeTimers();
    const now = Date.now();
    const { wrapper, statusReads } = client();
    const a = edgeStatus({ last_seen: new Date(now - 85_000).toISOString() }, { edge: "e-a" });
    const b = edgeStatus({ last_seen: new Date(now - 60_000).toISOString() }, { edge: "e-b" });
    const of = (edge: string) => statusReads().filter((k) => k?.[1] === edge).length;
    // The statuses stay as they are: each read again finds the same (the browser's clock ahead of core's).
    renderHook(() => useReadAgainWhenSilent([a, b]), { wrapper });
    act(() => {
      vi.advanceTimersByTime(6_100);
    });
    expect(statusReads()).toEqual([qk.edgeStatus("e-a")]);
    // The later edge's own moment comes whatever the first's read found.
    act(() => {
      vi.advanceTimersByTime(25_000);
    });
    expect(of("e-b")).toBe(1);
    // 91 s after the page saw each last word core cannot call it current: each is read once more, then never.
    act(() => {
      vi.advanceTimersByTime(600_000);
    });
    expect([of("e-a"), of("e-b")]).toEqual([2, 2]);
  });

  it("a last word the browser's clock already calls past is read once, when core cannot call it current", () => {
    vi.useFakeTimers();
    const { wrapper, statusReads } = client();
    // Core says online, heard 11 days ago by the browser's clock: the clocks disagree.
    renderHook(() => useReadAgainWhenSilent([edgeStatus({ last_seen: "2026-11-23T10:41:30Z" }, { edge: "e-a" })]), { wrapper });
    act(() => {
      vi.advanceTimersByTime(90_000);
    });
    expect(statusReads()).toHaveLength(0);
    act(() => {
      vi.advanceTimersByTime(600_000);
    });
    expect(statusReads()).toHaveLength(1);
  });

  it("stops reading once core says the edge is no longer current", () => {
    vi.useFakeTimers();
    const { wrapper, statusReads } = client();
    const heard = new Date(Date.now() - 85_000).toISOString();
    const view = renderHook(({ s }) => useReadAgainWhenSilent([s]), { wrapper, initialProps: { s: edgeStatus({ last_seen: heard }, { edge: "e-a" }) } });
    act(() => {
      vi.advanceTimersByTime(6_100);
    });
    expect(statusReads()).toHaveLength(1);
    // The status read again says it is offline: nothing more is read.
    view.rerender({ s: edgeStatus({ online: false, last_seen: heard }, { edge: "e-a" }) });
    act(() => {
      vi.advanceTimersByTime(600_000);
    });
    expect(statusReads()).toHaveLength(1);
  });
});

describe("asking core again for a listener draft's check", () => {
  it("asks again for a check answered before the edge's first report was read, then only when the report changes", () => {
    const { qc, spy, wrapper } = client();
    const checks = () => spy.mock.calls.filter((c) => c[0]?.queryKey?.[0] === "listener-check").length;
    // Core answered a check before the status arrived.
    qc.setQueryData(["listener-check", "[::]:53", ["br0"], ["e-a"]], { edges: [] }, { updatedAt: 1_000 });
    const statuses = new Map<string, EdgeStatusView>();
    const view = renderHook(({ m }) => useRecheckOnInventoryChange(["e-a"], m), { wrapper, initialProps: { m: statuses } });
    expect(checks()).toBe(0);
    // The first report read: the older answer is asked for again.
    const first = edgeStatus({ interfaces: REPORT }, { edge: "e-a" });
    qc.setQueryData(qk.edgeStatus("e-a"), first, { updatedAt: 2_000 });
    view.rerender({ m: new Map([["e-a", first]]) });
    expect(checks()).toBe(1);
    const asked = spy.mock.calls.at(-1)![0]!;
    const query = qc.getQueryCache().find({ queryKey: ["listener-check", "[::]:53", ["br0"], ["e-a"]] })!;
    expect(asked.predicate?.(query)).toBe(true);
    // A heartbeat with the same report asks nothing; a changed one asks again.
    view.rerender({ m: new Map([["e-a", edgeStatus({ last_seen: "2026-11-23T10:42:30Z", interfaces: REPORT }, { edge: "e-a" })]]) });
    expect(checks()).toBe(1);
    view.rerender({ m: new Map([["e-a", edgeStatus({ interfaces: { ...REPORT, items: [] } }, { edge: "e-a" })]]) });
    expect(checks()).toBe(2);
  });

  it("asks again for a check still on its way when the first report is read, once it lands", async () => {
    const { qc, spy, wrapper } = client();
    const key = ["listener-check", "[::]:53", ["br0"], ["e-a"]];
    // Core is still answering a check sent before the status came.
    let answer: (v: unknown) => void = () => undefined;
    const pending = qc.query({ queryKey: key, queryFn: () => new Promise((r) => (answer = r)) });
    const first = edgeStatus({ interfaces: REPORT }, { edge: "e-a" });
    qc.setQueryData(qk.edgeStatus("e-a"), first);
    renderHook(() => useRecheckOnInventoryChange(["e-a"], new Map([["e-a", first]])), { wrapper });
    const query = qc.getQueryCache().find({ queryKey: key })!;
    const askedFor = () => spy.mock.calls.filter((c) => c[0]?.predicate?.(query) === true).length;
    expect(askedFor()).toBe(0);
    // The answer lands, judged maybe on the older report: it is asked for again.
    await act(async () => {
      answer({ edges: [] });
      await pending;
    });
    expect(askedFor()).toBe(1);
  });

  it("does not ask again for a check answered after the first report was read", () => {
    const { qc, spy, wrapper } = client();
    const first = edgeStatus({ interfaces: REPORT }, { edge: "e-a" });
    qc.setQueryData(qk.edgeStatus("e-a"), first, { updatedAt: 1_000 });
    qc.setQueryData(["listener-check", "[::]:53", ["br0"], ["e-a"]], { edges: [] }, { updatedAt: 2_000 });
    renderHook(() => useRecheckOnInventoryChange(["e-a"], new Map([["e-a", first]])), { wrapper });
    const asked = spy.mock.calls.find((c) => c[0]?.queryKey?.[0] === "listener-check")?.[0];
    const query = qc.getQueryCache().find({ queryKey: ["listener-check", "[::]:53", ["br0"], ["e-a"]] })!;
    expect(asked?.predicate?.(query) ?? false).toBe(false);
  });
});
