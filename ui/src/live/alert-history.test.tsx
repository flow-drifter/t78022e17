import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { AlertDetail } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeAlertDetail(
  overrides: Partial<AlertDetail["alert"]>,
  history: AlertDetail["history"],
): AlertDetail {
  return {
    alert: {
      id: 71,
      dedupe_key: "edge_offline:e-home",
      kind: "edge_offline",
      title: "Gateway offline",
      summary: "Home gateway stopped reporting.",
      severity: "warning",
      type: "operational",
      area: "health",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-18T10:00:00Z",
      last_seen: "2026-12-18T10:25:00Z",
      count: 2,
      state: "open",
      resolved_by_hand: false,
      details: {},
      ...overrides,
    },
    history,
    history_dropped: 0,
  };
}

describe("Alert history parity (#1213)", () => {
  it("renders severity reclassifications and condition transitions with observed vs ingested times", async () => {
    const detail = makeAlertDetail(
      { id: 71, severity: "critical", state: "open" },
      [
        { at: "2026-12-18T10:00:00Z", change: "raised", detail: null },
        {
          at: "2026-12-18T10:08:00Z",
          change: "condition_appeared",
          detail: { time: "2026-12-18T10:02:00Z" },
        },
        {
          at: "2026-12-18T10:12:00Z",
          change: "reclassified",
          detail: { from: "warning", to: "critical" },
        },
        {
          at: "2026-12-18T10:20:00Z",
          change: "condition_cleared",
          detail: { time: "2026-12-18T10:15:00Z" },
        },
      ],
    );

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/71", body: detail },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-12-18T10:25:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/alerts/71/history");

    expect(await screen.findByText("Severity changed from Warning to Critical")).toBeInTheDocument();
    expect(screen.getByText("Condition appeared on gateway")).toBeInTheDocument();
    expect(screen.getByText("Condition cleared on gateway")).toBeInTheDocument();
    expect(
      screen.getByText(/Gateway reported the condition cleared; alert resolution follows snapshots\./i),
    ).toBeInTheDocument();

    // Observed times from the gateway are rendered distinctly from Core ingestion timestamps.
    const clearedItem = screen.getByText("Condition cleared on gateway").closest("li");
    expect(clearedItem).not.toBeNull();
    expect(within(clearedItem!).getByText(/Observed/i)).toBeInTheDocument();
    expect(within(clearedItem!).getByText(/Ingested/i)).toBeInTheDocument();
    const clearedTimes = clearedItem!.querySelectorAll("time");
    expect(Array.from(clearedTimes).map((el) => el.getAttribute("datetime"))).toEqual([
      "2026-12-18T10:15:00.000Z",
      "2026-12-18T10:20:00.000Z",
    ]);

    const appearedItem = screen.getByText("Condition appeared on gateway").closest("li");
    expect(appearedItem).not.toBeNull();
    const appearedTimes = appearedItem!.querySelectorAll("time");
    expect(Array.from(appearedTimes).map((el) => el.getAttribute("datetime"))).toEqual([
      "2026-12-18T10:02:00.000Z",
      "2026-12-18T10:08:00.000Z",
    ]);

    // Alert stays open even after condition_cleared; condition clearing is distinct from resolving.
    expect(screen.queryByText("Cleared automatically")).not.toBeInTheDocument();
    expect(screen.queryByText("Resolved by hand")).not.toBeInTheDocument();
  });

  it("handles incomplete details, unknown event kinds, manual resolution, and non-edge auto-clear reasons", async () => {
    const detail = makeAlertDetail(
      { id: 72, state: "resolved", resolved_by_hand: false, resolved_at: "2026-12-18T10:30:00Z" },
      [
        { at: "2026-12-18T10:00:00Z", change: "reclassified", detail: null },
        { at: "2026-12-18T10:01:00Z", change: "reclassified", detail: { to: "info" } },
        { at: "2026-12-18T10:02:00Z", change: "condition_appeared", detail: {} },
        { at: "2026-12-18T10:03:00Z", change: "future_transition\u0007", detail: null },
        { at: "2026-12-18T10:05:00Z", change: "resolved", detail: { by: "hand" } },
        { at: "2026-12-18T10:10:00Z", change: "resolved", detail: { bundle_deleted: true } },
        { at: "2026-12-18T10:15:00Z", change: "resolved", detail: { by: "complete_read" } },
        { at: "2026-12-18T10:20:00Z", change: "resolved", detail: null },
      ],
    );

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/72", body: detail },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/alerts/72/history");

    expect(await screen.findByText("Severity changed")).toBeInTheDocument();
    expect(screen.getByText("Prior and new severity were not recorded.")).toBeInTheDocument();
    expect(screen.getByText("Severity changed to Info")).toBeInTheDocument();
    expect(screen.getByText("Observed time not recorded")).toBeInTheDocument();
    expect(screen.getByText(String.raw`future_transition\x07`)).toBeInTheDocument();
    expect(screen.getByText("Resolved by hand")).toBeInTheDocument();
    expect(screen.getByText("Deleting the bundle cleared this alert automatically.")).toBeInTheDocument();
    expect(screen.getByText("Cleared after a complete UniFi inventory refresh.")).toBeInTheDocument();
    // Three auto-clear rows: bundle_deleted, complete_read, and plain null auto-clear.
    expect(screen.getAllByText("Cleared automatically")).toHaveLength(3);
  });

  it("explains edge_deleted clearance after the gateway is gone without broken gateway links", async () => {
    const detail = makeAlertDetail(
      {
        id: 73,
        kind: "edge_activation_failed",
        dedupe_key: "edge_activation_failed:e-gone:b-main",
        title: "Activation failed on deleted gateway",
        edge: "e-gone",
        bundle: "b-main",
        state: "resolved",
        resolved_by_hand: false,
        resolved_at: "2026-12-18T11:00:00Z",
        details: { stage: "verify", reason: "checksum mismatch", target: { bundle: "b-main" } },
      },
      [
        { at: "2026-12-18T10:50:00Z", change: "raised", detail: null },
        { at: "2026-12-18T11:00:00Z", change: "resolved", detail: { edge_deleted: true } },
      ],
    );

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/73", body: detail },
      // Gateway has already been deleted from Core.
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/alerts/73");

    // Overview explains gateway deletion cleared the alert instead of falsely claiming activation succeeded.
    expect(await screen.findByText("Deleting the gateway cleared this alert automatically.")).toBeInTheDocument();
    expect(screen.queryByText(/gateway confirmed activation/i)).not.toBeInTheDocument();
    expect(screen.getByText(/This gateway has been removed from Picket/i)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /e-gone/i })).not.toBeInTheDocument();

    // History tab preserves the edge_deleted explanation after the gateway is gone.
    fireEvent.click(screen.getByRole("tab", { name: "History" }));
    const historyList = await screen.findByRole("list");
    expect(within(historyList).getByText("Cleared automatically")).toBeInTheDocument();
    expect(
      within(historyList).getByText("Deleting the gateway cleared this alert automatically."),
    ).toBeInTheDocument();
  });
});
