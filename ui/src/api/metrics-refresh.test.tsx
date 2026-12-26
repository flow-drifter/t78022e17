// A failed refresh keeps the chart loaded before it, and a 501 is asked for once.
import * as React from "react";
import { describe, expect, it } from "vitest";
import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { mockApi, reply } from "@/test/mock-api";
import { useCoverage, useMetricsRange, useSaveSettings } from "@/api/queries";
import { isNotAvailable } from "@/api/errors";
import { makeQueryClient } from "@/lib/query-client";

const T = { timeout: 8000 };
const RANGE = { from: "2025-11-24T16:00:00Z", to: "2025-11-24T17:00:00Z" };

describe("failed metric refreshes keep loaded chart data", () => {
  it("retains the loaded series when a refresh fails and recovers on refetch", async () => {
    let fail = false;
    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: () =>
          fail
            ? reply(500, { error: { code: "internal", message: "metrics unreadable" } })
            : { step_s: 60, series: [{ name: "queries", edge: null, labels: {}, points: [[1764000000, 5], [1764000060, 7]] }] },
      },
    ]);
    const qc = makeQueryClient({ retry: false });
    qc.setQueryDefaults(["metrics"], { retryDelay: 0 });
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={qc}>{children}</QueryClientProvider>
    );

    const { result } = renderHook(
      () => {
        const q = useMetricsRange(["queries"], RANGE, "all");
        return { data: q.data, error: q.error, refetch: q.refetch };
      },
      { wrapper },
    );
    await waitFor(() => expect(result.current.data?.series).toHaveLength(1), T);

    fail = true;
    await act(async () => {
      await qc.refetchQueries({ queryKey: ["metrics"] });
    });
    await waitFor(() => expect(result.current.error?.message).toMatch(/metrics unreadable/), T);
    expect(result.current.data?.series[0]?.points).toEqual([
      [1764000000, 5],
      [1764000060, 7],
    ]);

    fail = false;
    await act(async () => {
      await result.current.refetch();
    });
    await waitFor(() => expect(result.current.error).toBeNull(), T);
    expect(result.current.data?.series).toHaveLength(1);
  });

  it("asks once for a chart core answers 501 for", async () => {
    const { calls } = mockApi([
      { method: "GET", path: "/metrics", status: 501, body: { error: { code: "not_implemented", message: "not implemented yet" } } },
    ]);
    const qc = makeQueryClient({ retry: true });
    qc.setQueryDefaults(["metrics"], { retryDelay: 0 });
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={qc}>{children}</QueryClientProvider>
    );
    const { result } = renderHook(() => useMetricsRange(["queries"], RANGE, "all"), { wrapper });
    await waitFor(() => expect(result.current.isError).toBe(true), T);
    expect(isNotAvailable(result.current.error)).toBe(true);
    expect(calls).toHaveLength(1);
  });

  it("fails the whole chart when core doesn't know one of its series", async () => {
    const { calls } = mockApi([
      { method: "GET", path: "/metrics", refuses: true, body: () => reply(422, { error: { code: "invalid", message: 'unknown series "queried"' } }) },
    ]);
    const qc = makeQueryClient({ retry: true });
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={qc}>{children}</QueryClientProvider>
    );
    const { result } = renderHook(() => useMetricsRange(["queries", "queried"], RANGE, "all"), { wrapper });
    await waitFor(() => expect(result.current.error?.message).toBe('unknown series "queried"'), T);
    expect(result.current.data).toBeUndefined();
    expect(calls.map((c) => c.query.get("series"))).toEqual(["queries,queried"]);
  });
});

describe("retention coverage after a settings save", () => {
  it("reads coverage again, so the time picker offers the new retention", async () => {
    let retention = 604_800;
    const store = () => ({ retained_from: null, retention_s: retention, sample_s: null });
    mockApi([
      {
        method: "GET",
        path: "/coverage",
        body: () => ({ query_logs: store(), dnssec_results: store(), metrics: store(), alerts: store() }),
      },
      {
        method: "PUT",
        path: "/settings",
        body: () => {
          retention = 86_400;
          return { version: "v2", settings: {} };
        },
      },
    ]);
    const qc = makeQueryClient({ retry: false });
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={qc}>{children}</QueryClientProvider>
    );

    const { result } = renderHook(
      () => ({ retention: useCoverage().data?.query_logs.retention_s, save: useSaveSettings() }),
      { wrapper },
    );
    await waitFor(() => expect(result.current.retention).toBe(604_800), T);

    await act(async () => {
      await result.current.save.mutateAsync({ patch: { "logs.retention": "1d" } });
    });
    await waitFor(() => expect(result.current.retention).toBe(86_400), T);
  });
});
