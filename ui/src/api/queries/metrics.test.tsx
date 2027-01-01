import { QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi } from "@/test/mock-api";
import { useFirstReading } from "./metrics";

describe("the first reading", () => {
  it.each([
    ["is the oldest one of a new Core", "2026-11-24T00:31:10Z", "2026-11-24T00:31:10Z", "2026-11-24T00:31:10Z"],
    ["was earlier where those from before an outage have expired", "2026-11-24T00:30:10Z", "2026-10-01T09:00:00Z", "2026-10-01T09:00:00Z"],
    ["can be older than the query log", "2026-11-24T00:10:00Z", "2026-11-24T02:00:00Z", "2026-11-24T00:10:00Z"],
    ["is the oldest one while nobody knows when the log began", "2026-11-24T00:30:10Z", null, "2026-11-24T00:30:10Z"],
  ])("%s", async (_, oldest, began, first) => {
    mockApi([{ path: "/coverage", body: { query_logs: {}, metrics: { retained_from: oldest }, logs_began: began } }]);
    const client = makeQueryClient({ retry: false });
    const { result } = renderHook(useFirstReading, { wrapper: ({ children }) => <QueryClientProvider client={client}>{children}</QueryClientProvider> });
    await waitFor(() => expect(result.current).toBe(Date.parse(first)));
  });
});
