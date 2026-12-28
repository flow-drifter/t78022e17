import { QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { applyEvent } from "@/api/events";
import { ALERT_PAGES_GAP_MS } from "@/api/queries";
import type { Alert, CancellerItem } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { alertFrame } from "@/test/events";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { BundleCancellations, cancelledLabel, leftOutLabel } from "./alert-cancellations";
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
    own_name: true,
    ...overrides,
  };
}

const ALERT: Alert = {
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

describe("grouped cross-feed cancellation alerts (#1345)", () => {
  it("says why an exception can't apply and which blocks stay", async () => {
    expect(leftOutLabel({ cancelled: 1, proven: true, exhaustive: true, own_name: true, cause: "pattern_block" })).toBe(
      "The block is a wildcard or a regular expression. 1 block of this feed stays in place",
    );
    expect(leftOutLabel({ cancelled: 2, proven: true, exhaustive: false, own_name: false, cause: "pattern_block" })).toBe(
      "The block is a wildcard or a regular expression. At least 2 blocks of this feed still block some names it exempts",
    );
    expect(leftOutLabel({ cancelled: 0, proven: false, exhaustive: false, own_name: false, cause: "regex" })).toBe(
      "It is a regular expression. Blocks may stay (not proven within the scan's limits)",
    );
    const alert: Alert = {
      ...ALERT,
      dedupe_key: "bundle_guardrail:b1:unsupported_exception:adguard",
      title: "1 exception in feed adguard can't fully apply in bundle b1: the blocks stay",
      details: { warning: "unsupported_exception", bundle: "b1", feed: "adguard", cancellers: 1, cancellations: 1, exhaustive: true },
    };
    const left = canceller("@@||proto2ad.durasite.net^|", 4, 1, {
      cause: "pattern_block",
      sample: ["*ad.durasite.net^ (adguard)"],
    });
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      { method: "GET", path: "/alerts/9", body: { alert, history: [], history_dropped: 0 } },
      {
        method: "GET",
        path: "/bundles/b1/cancellations",
        body: { total: 1, items: [left], next_cursor: null, scanned: true },
      },
    ]);
    renderLive("/alerts/9");
    expect(await screen.findByText("Unsupported exceptions (1)")).toBeInTheDocument();
    expect(await screen.findByText("@@||proto2ad.durasite.net^|")).toBeInTheDocument();
    expect(screen.getByText("*ad.durasite.net^ (adguard)")).toBeInTheDocument();
    expect(screen.getByText("Blocks left in place")).toBeInTheDocument();
  });

  it("lists for each of a feed's two warnings its own rules only", async () => {
    const rules = {
      cross_feed_cancellation: canceller("@@||mask.example^$dnsrewrite", 7, 1),
      unsupported_exception: canceller("@@||ads1.example^", 8, 1, { cause: "pattern_block" }),
    };
    mockApi([
      {
        method: "GET",
        path: "/bundles/b1/cancellations",
        body: (c: Call) => {
          const item = rules[c.query.get("warning") as keyof typeof rules];
          return { total: 1, items: [item], next_cursor: null, scanned: true };
        },
      },
    ]);
    // One cache for both, as in the console.
    const qc = makeQueryClient({ retry: false });
    render(
      <QueryClientProvider client={qc}>
        <div data-testid="across">
          <BundleCancellations alert={ALERT} />
        </div>
        <div data-testid="unsupported">
          <BundleCancellations alert={{ ...ALERT, id: 10 }} unsupported />
        </div>
      </QueryClientProvider>,
    );
    const across = within(screen.getByTestId("across"));
    const unsupported = within(screen.getByTestId("unsupported"));
    expect(await across.findByText("@@||mask.example^$dnsrewrite")).toBeInTheDocument();
    expect(across.getByText("Line 7 · Cancels 1 rule")).toBeInTheDocument();
    expect(across.queryByText("@@||ads1.example^")).not.toBeInTheDocument();
    expect(await unsupported.findByText("@@||ads1.example^")).toBeInTheDocument();
    expect(unsupported.queryByText("@@||mask.example^$dnsrewrite")).not.toBeInTheDocument();
  });

  it("says what each rule was found to cancel, as a lower bound when the scan was cut", () => {
    expect(cancelledLabel({ cancelled: 1, proven: true, exhaustive: true })).toBe("Cancels 1 rule");
    expect(cancelledLabel({ cancelled: 1200, proven: true, exhaustive: false })).toBe("Cancels at least 1,200 rules");
    expect(cancelledLabel({ cancelled: 0, proven: false, exhaustive: false })).toBe(
      "May cancel rules of other feeds (not proven within the scan's limits)",
    );
  });

  it("lists every cancelling rule of the alert's feed with its line, count and sample, a page at a time, keeping them on a failed read", async () => {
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
      { method: "GET", path: "/alerts", body: { items: [ALERT], next_cursor: null } },
      { method: "GET", path: "/alerts/9", body: { alert: ALERT, history: [], history_dropped: 0 } },
      {
        method: "GET",
        path: "/bundles/b1/cancellations",
        refuses: true,
        body: (c: Call) => {
          reads.push(c);
          if (c.query.get("cursor") !== "page-2") return { total: 3, items: items.slice(0, 2), next_cursor: "page-2", scanned: true };
          return failNext
            ? reply(503, { error: { code: "unavailable", message: "core busy" } })
            : { total: 3, items: items.slice(2), next_cursor: null, scanned: true };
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
    fireEvent.click(screen.getByRole("button", { name: "Next cancelling rules page" }));
    expect(await screen.findByText("Could not refresh or load more cancelling rules")).toBeInTheDocument();
    expect(screen.getByText("@@||example.org^")).toBeInTheDocument();
    failNext = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("||tracker.example^$badfilter")).toBeInTheDocument();
    expect(reads.at(-1)?.query.get("cursor")).toBe("page-2");
    expect(screen.queryByText("Could not refresh or load more cancelling rules")).not.toBeInTheDocument();
    expect(screen.queryByText("@@||example.org^")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Next cancelling rules page" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Previous cancelling rules page" }));
    expect(screen.getByText("@@||example.org^")).toBeInTheDocument();
  });

  it("reads every loaded page again after an event, once per ALERT_PAGES_GAP_MS, so removed rules and old counts go", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let rows = [canceller("@@||ads.example^", 40, 2), canceller("@@||a1.example^", 41, 1), canceller("@@||a2.example^", 42, 1)];
      const reads: Call[] = [];
      mockApi([
        {
          method: "GET",
          path: "/bundles/b1/cancellations",
          body: (c: Call) => {
            reads.push(c);
            const page2 = c.query.get("cursor") === "page-2";
            return {
              total: rows.length,
              items: page2 ? rows.slice(2) : rows.slice(0, 2),
              next_cursor: page2 ? null : "page-2",
              scanned: true,
            };
          },
        },
      ]);
      const qc = makeQueryClient({ retry: false });
      render(
        <QueryClientProvider client={qc}>
          <BundleCancellations alert={ALERT} />
        </QueryClientProvider>,
      );
      fireEvent.click(await screen.findByRole("button", { name: "Next cancelling rules page" }));
      expect(await screen.findByText("@@||a2.example^")).toBeInTheDocument();
      expect(reads).toHaveLength(2);

      // A build drops a2 and recounts ads: the event alone reads nothing of the two pages loaded.
      rows = [canceller("@@||ads.example^", 40, 1), canceller("@@||a1.example^", 41, 1)];
      act(() => applyEvent(qc, alertFrame([{ id: 9, kind: "bundle_guardrail" }])));
      await act(() => vi.advanceTimersByTimeAsync(1_000));
      expect(reads).toHaveLength(2);
      await act(() => vi.advanceTimersByTimeAsync(ALERT_PAGES_GAP_MS));
      await waitFor(() => expect(screen.queryByText("@@||a2.example^")).not.toBeInTheDocument());
      expect(screen.getByText(/Line 40 · Cancels 1 rule$/)).toBeInTheDocument();
      expect(screen.getByText("Cancelling rules (2)")).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it("says no build of a bundle created again has completed rather than that no cancelling rules are left (#1385)", async () => {
    let scanned = false;
    mockApi([
      {
        method: "GET",
        path: "/bundles/b1/cancellations",
        body: () => ({ total: 0, items: [], next_cursor: null, scanned }),
      },
    ]);
    const qc = makeQueryClient({ retry: false });
    const view = render(
      <QueryClientProvider client={qc}>
        <BundleCancellations alert={{ ...ALERT, state: "resolved" }} />
      </QueryClientProvider>,
    );
    expect(await screen.findByText(/has completed since it was created/)).toBeInTheDocument();
    expect(screen.getByText("Cancelling rules")).toBeInTheDocument();
    expect(screen.queryByText("Cancelling rules (0)")).not.toBeInTheDocument();
    expect(screen.queryByText("No cancelling rules are left.")).not.toBeInTheDocument();

    // Once a build of it has scanned it, an empty list is a clean scan.
    view.unmount();
    scanned = true;
    qc.clear();
    render(
      <QueryClientProvider client={qc}>
        <BundleCancellations alert={ALERT} />
      </QueryClientProvider>,
    );
    expect(await screen.findByText("No cancelling rules are left.")).toBeInTheDocument();
    expect(screen.getByText("Cancelling rules (0)")).toBeInTheDocument();
    expect(screen.queryByText(/has completed since it was created/)).not.toBeInTheDocument();
  });
});
