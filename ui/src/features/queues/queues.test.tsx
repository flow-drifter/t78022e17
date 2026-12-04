import { fireEvent, screen, within } from "@testing-library/react";
import { expect, it } from "vitest";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const base = {
  id: "lookup", name: "Async lookups", lane: "light", ready: 0, delayed: 2, in_flight: 0,
  oldest_ready_s: null, status: { state: "waiting", waiting_reason: "rate_limited" },
  dropped: { window_s: 21600, by_reason: { full: 3 } },
};

it("opens the selected queue and uses the same drop window in both requests", async () => {
  const { calls } = mockApi([
    { path: "/queues", body: [base] },
    { path: "/queues/lookup", body: { ...base, retries: 1, next_retry: null, wait_ms: 12, run_ms: 30, heavy: null } },
  ]);
  renderApp("/system/queues?window=6h");
  fireEvent.click(await screen.findByRole("link", { name: "Async lookups" }));
  const sheet = await screen.findByRole("dialog");
  expect(await within(sheet).findByText("Provider rate limited")).toBeInTheDocument();
  expect(within(sheet).getByText("Queue full")).toBeInTheDocument();
  expect(calls.filter(c => c.path.startsWith("/queues")).map(c => c.query.get("window"))).toEqual(["6h", "6h"]);
});

it("opens a heavy job detail directly and shows completed steps and current waiting order", async () => {
  const row = { ...base, id: "heavy", name: "Heavy lane", lane: "heavy", ready: 2, delayed: 0, in_flight: 1,
    oldest_ready_s: 1, status: { state: "running", waiting_reason: null }, dropped: { window_s: 86400, by_reason: {} } };
  const job = { kind: "bundle_build", name: "Bundle builds and compaction", target: "kids", priority: 1, base_priority: 3, phase: "Scrub feed store segments", completed_steps: 2, wait_ms: 5 };
  mockApi([{ path: "/queues", body: [row] }, { path: "/queues/heavy", body: {
    ...row, retries: 0, next_retry: null, run_ms: null, wait_ms: 5, heavy: {
      running: job, waiting: [{ ...job, priority: 0, target: "urgent" }, { ...job, kind: "unlisted_kind", name: null, priority: 3, target: "later" }],
      waiting_total: 140,
    },
  } }]);
  renderApp("/system/queues?record=heavy");
  const sheet = await screen.findByRole("dialog");
  const waiting = await within(sheet).findByRole("list", { name: "Waiting jobs by priority" });
  expect(within(waiting).getAllByRole("listitem").map(item => item.textContent)).toEqual([
    expect.stringContaining("P0 · Bundle builds and compaction · urgent"), expect.stringContaining("P3 · unlisted_kind · later"),
  ]);
  expect(within(sheet).getByText("Running job").nextElementSibling).toHaveTextContent("Bundle builds and compaction · kids");
  expect(within(sheet).getByText("and 138 more waiting")).toBeInTheDocument();
  expect(within(sheet).getByText("Scrub feed store segments")).toBeInTheDocument();
  expect(within(waiting).getByText(/base P3/)).toBeInTheDocument();
  expect(within(sheet).getByText("Effective priority").nextElementSibling).toHaveTextContent("P1");
  expect(within(sheet).getByText("Base priority").nextElementSibling).toHaveTextContent("P3");
  expect(within(sheet).getByText("Completed steps")).toBeInTheDocument();
});

it("distinguishes pending scan counts from a completed sample", async () => {
  const scan = { ...base, id: "attribution", name: "Log analysis", status: { state: "sampling", waiting_reason: null } };
  const sampled = { ...scan, id: "retro_match", name: "Retro-match", status: { state: "idle", waiting_reason: null },
    sampled_at: "2026-01-01T08:00:00Z" };
  mockApi([{ path: "/queues", body: [scan, sampled] }]);
  renderApp("/system/queues");
  expect(await screen.findByText("Awaiting first sample")).toBeInTheDocument();
  expect(screen.getByText(/Idle · sampled /)).toBeInTheDocument();
});
