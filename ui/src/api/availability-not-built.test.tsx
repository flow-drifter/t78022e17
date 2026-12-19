// "Not available yet" applies only to endpoints and metric series explicitly registered as unbuilt,
// and failed metric refreshes preserve the previously loaded chart data.
import * as React from "react";
import { describe, expect, it } from "vitest";
import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { registerNotBuilt } from "@/test/registry";
import { fetchChart, useMetrics } from "@/api/queries";
import { isNotBuiltSeries } from "@/api/availability";
import { ApiError, isNotAvailable } from "@/api/errors";
import { makeQueryClient } from "@/lib/query-client";

const T = { timeout: 8000 };

describe("availability detection for unbuilt endpoints and metric series", () => {
  const notFound = (path: string) => new ApiError(404, "not_found", "no such UI API endpoint", [], null, path);

  it("distinguishes a registered unbuilt endpoint or series from a typo", () => {
    registerNotBuilt({ endpoints: ["/future", "/future-providers/{id}/flush"], series: ["future_series"] });
    expect(isNotAvailable(notFound("/future"))).toBe(true);
    expect(isNotAvailable(notFound("/future-providers/q9/flush"))).toBe(true);
    expect(isNotAvailable(notFound("/futures"))).toBe(false);
    expect(isNotAvailable(notFound(undefined as unknown as string))).toBe(false);
    expect(isNotAvailable(new ApiError(501, "not_implemented", "not implemented yet"))).toBe(true);
    expect(isNotAvailable(new ApiError(422, "invalid", 'unknown series "future_series"'))).toBe(true);
    expect(isNotAvailable(new ApiError(422, "invalid", 'unknown series "future_serie"'))).toBe(false);
  });

  it("treats every endpoint and series Core serves as a real error when missing", () => {
    for (const p of [
      "/top",
      "/logs",
      "/logs/x",
      "/devices",
      "/query-summary",
      "/trial-results",
      "/temp-allows",
      "/lookup-modules",
      "/lookup-modules/dns/resolve",
      "/lookup-providers/q9/flush",
      "/lookup-providers/q9/test",
      "/lookup-providers/q9/status",
      "/alerts/1/evidence",
      "/dnssec/queue",
      "/dnssec/results",
      "/browser-extension",
    ]) {
      expect(isNotAvailable(notFound(p)), p).toBe(false);
    }
    for (const s of [
      "feed_hits",
      "trial_would_block",
      "rechecks",
      "recheck_blocks",
      "core_rss",
      "core_cpu_ms",
      "core_disk_used",
      "core_disk_free",
      "db_bytes",
      "queue_depth",
      "job_ms.p50",
      "evidence_bytes",
      "dnssec_results",
      "dnssec_fallback",
      "dnssec_answers",
      "dnssec_coverage",
      "crosscheck",
      "retro_hits",
      "wire_mismatch",
    ]) {
      expect(isNotAvailable(new ApiError(422, "invalid", `unknown series ${JSON.stringify(s)}`)), s).toBe(false);
    }
  });

  it("drops registered unbuilt series while charting the rest, and rejects unknown series", async () => {
    registerNotBuilt({ series: ["future_series"] });
    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => {
          const asked = (c.query.get("series") ?? "").split(",");
          const unknown = asked.find((s) => !["log_records", "spool.bytes"].includes(s));
          if (unknown) return reply(422, { error: { code: "invalid", message: `unknown series ${JSON.stringify(unknown)}` } });
          return { step_s: 300, series: asked.map((name) => ({ name, labels: {}, edge: null, points: [[1_800_000_000, 1]] })) };
        },
      },
    ]);
    const chart = await fetchChart(["log_records", "future_series", "spool.bytes"], "24h", "all");
    expect(chart.unavailable).toEqual(["future_series"]);
    expect(chart.series.map((l) => l.name)).toEqual(["log_records", "spool.bytes"]);
    await expect(fetchChart(["log_records", "log_record"], "24h", "all")).rejects.toThrow(/unknown series "log_record"/);
    await expect(fetchChart(["future_series"], "24h", "all")).rejects.toSatisfy(isNotAvailable);
    await expect(fetchChart(["wire_mismatch"], "24h", "all")).rejects.toThrow(/unknown series "wire_mismatch"/);
  });

  it("reports unavailable series through useMetrics without retrying unbuilt responses", async () => {
    registerNotBuilt({ series: ["feed_hits"] });
    const { calls } = mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => {
          const asked = (c.query.get("series") ?? "").split(",");
          const unknown = asked.find((s) => isNotBuiltSeries(s));
          if (unknown) return reply(422, { error: { code: "invalid", message: `unknown series ${JSON.stringify(unknown)}` } });
          return { step_s: 300, series: asked.map((name) => ({ name, labels: {}, edge: null, points: [[1_800_000_000, 3]] })) };
        },
      },
    ]);
    const qc = makeQueryClient({ retry: true });
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={qc}>{children}</QueryClientProvider>
    );

    const partial = renderHook(() => useMetrics(["log_records", "feed_hits"], "24h", "all"), { wrapper });
    await waitFor(() => expect(partial.result.current.data?.unavailable).toEqual(["feed_hits"]), T);
    expect(partial.result.current.data?.series.map((l) => l.name)).toEqual(["log_records"]);

    const beforeOnly = calls.length;
    const onlyUnbuilt = renderHook(() => useMetrics(["feed_hits"], "24h", "all"), { wrapper });
    await waitFor(() => expect(onlyUnbuilt.result.current.isError).toBe(true), T);
    expect(isNotAvailable(onlyUnbuilt.result.current.error)).toBe(true);
    expect(calls.length - beforeOnly).toBe(1);
  });
});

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
        const q = useMetrics(["queries"], "1h", "all");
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
});
