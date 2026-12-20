// Following an edge's report while a page is open (#7): its status is read again when core stops
// counting it current.
import * as React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, renderHook } from "@testing-library/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { qk } from "@/api/queries";
import { makeQueryClient } from "@/lib/query-client";
import { edgeStatus } from "./testing";
import { useReadAgainWhenSilent } from "./freshness";

afterEach(() => vi.useRealTimers());

/** A query client the hook runs against, with what it invalidated. */
function client() {
  const qc = makeQueryClient({ retry: false });
  const spy = vi.spyOn(qc, "invalidateQueries");
  const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
  const statusReads = () => spy.mock.calls.map((c) => c[0]?.queryKey).filter((k) => k?.[0] === "edges");
  return { wrapper, statusReads };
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

  it("also refreshes the gateway list when requested and re-arms after recovery on a fresh report (#1328 check #4)", () => {
    vi.useFakeTimers();
    const now = Date.now();
    const { wrapper, statusReads } = client();
    const heard1 = new Date(now - 85_000).toISOString();
    const view = renderHook(({ s }) => useReadAgainWhenSilent([s], { refreshList: true }), {
      wrapper,
      initialProps: { s: edgeStatus({ online: true, last_seen: heard1 }, { edge: "e-a" }) },
    });

    act(() => {
      vi.advanceTimersByTime(6_100);
    });
    expect(statusReads()).toEqual([qk.edgeStatus("e-a"), qk.edges]);

    // Gateway goes offline after Core answers false, then later reconnects with a fresh heartbeat.
    view.rerender({ s: edgeStatus({ online: false, last_seen: heard1 }, { edge: "e-a" }) });
    const heard2 = new Date(Date.now() - 80_000).toISOString();
    view.rerender({ s: edgeStatus({ online: true, last_seen: heard2 }, { edge: "e-a" }) });

    act(() => {
      vi.advanceTimersByTime(11_100);
    });
    expect(statusReads()).toEqual([qk.edgeStatus("e-a"), qk.edges, qk.edgeStatus("e-a"), qk.edges]);
  });
});
