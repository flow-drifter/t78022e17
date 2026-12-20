import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { Alert, CancellerItem } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { cancelledLabel } from "./alert-cancellations";
import { LiveApp } from "./app";

const T0 = "2026-12-19T10:00:00Z";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return render(<LiveApp queryClient={qc} />);
}

function canceller(rule: string, line: number, cancelled: number, overrides: Partial<CancellerItem> = {}): CancellerItem {
  return {
    id: `id-${line}`,
    feed: "adguard",
    rule,
    line,
    cancelled,
    proven: true,
    exhaustive: true,
    sample: [],
    ...overrides,
  };
}

describe("grouped cross-feed cancellation alerts (#1345)", () => {
  it("says what each rule was found to cancel, as a lower bound when the scan was cut", () => {
    expect(cancelledLabel({ cancelled: 1, proven: true, exhaustive: true })).toBe("Cancels 1 rule");
    expect(cancelledLabel({ cancelled: 1200, proven: true, exhaustive: false })).toBe("Cancels at least 1,200 rules");
    expect(cancelledLabel({ cancelled: 0, proven: false, exhaustive: false })).toBe(
      "May cancel rules of other feeds (not proven within the scan's limits)",
    );
  });

  it("lists every cancelling rule of the alert's feed with its line, count and sample, a page at a time, keeping them on a failed read", async () => {
    const alert: Alert = {
      id: 9,
      type: "operational",
      severity: "warning",
      kind: "bundle_guardrail",
      area: "lists",
      dedupe_key: "bundle_guardrail:b1:cross_feed_cancellation:adguard",
      title: "3 rules in feed adguard cancel rules of other feeds in bundle b1 (at least 1003 cancellations; the scan couldn't check them all)",
      details: {
        warning: "cross_feed_cancellation",
        bundle: "b1",
        feed: "adguard",
        cancellers: 3,
        cancellations: 1003,
        exhaustive: false,
        unproven: 0,
        preview: [],
        more: 0,
      },
      edge: null,
      feed_provider: null,
      feed: "adguard",
      bundle: "b1",
      first_seen: T0,
      last_seen: T0,
      count: 1,
      state: "open",
      resolved_by_hand: false,
    };
    const items = [
      canceller("@@||example.org^", 12, 1000, {
        exhaustive: false,
        sample: ["||a.example.org^ (hagezi)", "||b.example.org^ (oisd)"],
      }),
      canceller("@@||ads.example^", 40, 2),
      canceller("||tracker.example^$badfilter", 41, 1),
    ];
    const reads: Call[] = [];
    let failNext = true;
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      { method: "GET", path: "/alerts/9", body: { alert, history: [], history_dropped: 0 } },
      {
        method: "GET",
        path: "/bundles/b1/cancellations",
        refuses: true,
        body: (c: Call) => {
          reads.push(c);
          if (c.query.get("cursor") !== "page-2") return { total: 3, items: items.slice(0, 2), next_cursor: "page-2" };
          return failNext
            ? reply(503, { error: { code: "unavailable", message: "core busy" } })
            : { total: 3, items: items.slice(2), next_cursor: null };
        },
      },
    ]);

    renderLive("/alerts/9");
    expect(await screen.findByText("Cancelling rules (3)")).toBeInTheDocument();
    expect(reads[0]?.query.get("feed")).toBe("adguard");
    const first = screen.getByText("@@||example.org^").closest("li")!;
    expect(within(first).getByText(/Line 12 · Cancels at least 1,000 rules/)).toBeInTheDocument();
    expect(within(first).getByText("||a.example.org^ (hagezi)")).toBeInTheDocument();
    expect(within(first).getByText("||b.example.org^ (oisd)")).toBeInTheDocument();
    expect(screen.getByText(/Line 40 · Cancels 2 rules/)).toBeInTheDocument();
    expect(screen.queryByText("||tracker.example^$badfilter")).not.toBeInTheDocument();

    // A failed next page keeps what was loaded and offers Retry, which reads that page again.
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByText("Could not refresh or load more cancelling rules")).toBeInTheDocument();
    expect(screen.getByText("@@||example.org^")).toBeInTheDocument();
    failNext = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("||tracker.example^$badfilter")).toBeInTheDocument();
    expect(reads.at(-1)?.query.get("cursor")).toBe("page-2");
    expect(screen.queryByText("Could not refresh or load more cancelling rules")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();
  });
});
