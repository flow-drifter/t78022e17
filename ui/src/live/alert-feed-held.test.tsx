import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { AlertDetail, FeedStatus } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

type PendingUpdate = NonNullable<FeedStatus["pending_update"]>;

const HELD_PENDING_53: PendingUpdate = {
  run: 53,
  status: "held",
  gate: "change_ratio",
  reason: "DNS changed by 150 (limit 100)",
  actions: ["accept", "discard", "check_now"],
  blob: "blob-53",
  changes: [{ rule_type: "dns", added: 150, removed: 0, previous: 100, limit: 100 }],
  in_use: { run: 52, at: "2026-12-19T10:00:00Z", total: { dns: 100, ip: 4, browser: 2 } },
  next: {
    kind: "judged_again",
    earliest: "2026-12-19T12:00:00Z",
    explanation: "A confirming check after 1h can apply this update.",
    ways: ["same_content"],
  },
  regate_queued: false,
  since: "2026-12-19T11:00:00Z",
  downloaded_at: "2026-12-19T11:00:00Z",
};

const REJECTED_PENDING_54: PendingUpdate = {
  run: 54,
  status: "rejected",
  gate: "parse_errors",
  reason: "12 of 100 rule lines unreadable",
  actions: ["discard", "check_now"],
  blob: null,
  changes: [],
  in_use: { run: 52, at: "2026-12-19T10:00:00Z", total: { dns: 100, ip: 4, browser: 2 } },
  next: { kind: "none", explanation: "Confirmation will not apply a rejected update.", ways: [] },
  parse: { rule_lines: 100, errors: 12, error_samples: [{ line_no: 5, text: "bad line", reason: "syntax" }] },
  regate_queued: false,
  since: null,
  downloaded_at: "2026-12-19T12:00:00Z",
};

function makeFeedStatus(pending: PendingUpdate | null): FeedStatus {
  return {
    feed: "adblock",
    name: "Adblock list",
    enabled: true,
    manual: false,
    provider: "gh-lists",
    file: "lists/adblock.txt",
    busy: false,
    failures: 0,
    failures_24h: 0,
    checks_24h: 4,
    changes_7d: 1,
    delay: { sample: { exact: 0, interval_only: 0 }, window_s: 604_800 },
    hits_24h: { decisive: 0, also_matched: 0 },
    pending_update: pending,
    totals: { dns: 100, ip: 4, browser: 2 },
    active_by_kind: {
      browser_cosmetic: 0,
      browser_network: 2,
      browser_other: 0,
      dns_exact: 100,
      dns_exception: 0,
      dns_pattern: 0,
      dns_regex: 0,
      dns_rewrite: 0,
      dns_subdomains: 0,
      ip_literal: 4,
      ip_range: 0,
    },
    original_signatures: 0,
    nothing_for_dns: false,
    includes: { files: 0, names: [] },
    applicable: {},
  };
}

function makeFeedHeldDetail(
  id: number,
  details: Record<string, unknown>,
  state: "open" | "resolved" = "open",
): AlertDetail {
  return {
    alert: {
      id,
      dedupe_key: "feed_held:adblock",
      kind: "feed_held",
      title: "Feed Adblock list: a run was held by an update gate",
      severity: "warning",
      type: "operational",
      area: "lists",
      edge: null,
      bundle: null,
      feed: "adblock",
      feed_provider: null,
      first_seen: "2026-12-19T11:00:00Z",
      last_seen: "2026-12-19T11:00:00Z",
      count: 1,
      state,
      resolved_by_hand: false,
      details,
    },
    history: [{ at: "2026-12-19T11:00:00Z", change: "raised", detail: null }],
    history_dropped: 0,
  };
}

describe("Held feed alert review (#1204)", () => {
  it("shows held update details, accepts the exact matching run, and refreshes feed and alert", async () => {
    let accepted = false;
    const api = mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: () => ({
          items: [
            makeFeedHeldDetail(
              81,
              {
                run: 53,
                status: "held",
                gate: "change_ratio",
                reason: HELD_PENDING_53.reason,
                pending_update: HELD_PENDING_53,
              },
              accepted ? "resolved" : "open",
            ).alert,
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/alerts/81",
        body: () =>
          makeFeedHeldDetail(
            81,
            {
              run: 53,
              status: "held",
              gate: "change_ratio",
              reason: HELD_PENDING_53.reason,
              pending_update: HELD_PENDING_53,
            },
            accepted ? "resolved" : "open",
          ),
      },
      {
        method: "GET",
        path: "/feeds/adblock/status",
        body: () => makeFeedStatus(accepted ? null : HELD_PENDING_53),
      },
      {
        method: "POST",
        path: "/feeds/adblock/runs/53/accept",
        body: () => {
          accepted = true;
          return { state: "accepted" };
        },
      },
    ]);

    renderLive("/alerts/81");

    expect(await screen.findByText("#53")).toBeInTheDocument();
    expect(screen.getAllByText(/DNS changed by 150/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/\+150 \/ -0/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Adblock list.*Feed/i })).toHaveAttribute("href", "/feeds/adblock");

    const actions = within(screen.getByRole("heading", { name: "Quick actions" }).parentElement!);
    expect(actions.getByRole("button", { name: "Resolve" })).toBeInTheDocument();
    fireEvent.click(actions.getByRole("button", { name: "Accept update" }));
    const confirmButtons = await screen.findAllByRole("button", { name: "Accept update" });
    fireEvent.click(confirmButtons[confirmButtons.length - 1]!);

    await waitFor(() => {
      const acceptCall = api.calls.find((c) => c.method === "POST" && c.path === "/feeds/adblock/runs/53/accept");
      expect(acceptCall?.body).toEqual({ blob: "blob-53" });
    });

    // Both feed status and alert detail refresh after accept.
    expect(await screen.findByText(/Run #53 is no longer pending/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Accept update" })).not.toBeInTheDocument();
    expect(api.calls.filter((c) => c.path === "/alerts/81").length).toBeGreaterThanOrEqual(2);
    expect(api.calls.filter((c) => c.path === "/feeds/adblock/status").length).toBeGreaterThanOrEqual(2);
  });

  it("hides Accept for a rejected update, allows Discard on the exact run, and refreshes", async () => {
    let discarded = false;
    const api = mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: () => ({
          items: [
            makeFeedHeldDetail(
              82,
              {
                run: 54,
                status: "rejected",
                gate: "parse_errors",
                reason: REJECTED_PENDING_54.reason,
                pending_update: REJECTED_PENDING_54,
              },
              discarded ? "resolved" : "open",
            ).alert,
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/alerts/82",
        body: () =>
          makeFeedHeldDetail(
            82,
            {
              run: 54,
              status: "rejected",
              gate: "parse_errors",
              reason: REJECTED_PENDING_54.reason,
              pending_update: REJECTED_PENDING_54,
            },
            discarded ? "resolved" : "open",
          ),
      },
      {
        method: "GET",
        path: "/feeds/adblock/status",
        body: () => makeFeedStatus(discarded ? null : REJECTED_PENDING_54),
      },
      {
        method: "POST",
        path: "/feeds/adblock/runs/54/discard",
        body: () => {
          discarded = true;
          return { discarded: true };
        },
      },
    ]);

    renderLive("/alerts/82");

    expect(await screen.findByText("Rejected feed update")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Accept update" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Discard update" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Change threshold" })).toHaveAttribute("href", "/feeds/adblock/settings/unreadable-lines");

    fireEvent.click(screen.getByRole("button", { name: "Discard update" }));
    fireEvent.click(await screen.findByRole("button", { name: "Discard" }));

    await waitFor(() => {
      expect(api.calls.some((c) => c.method === "POST" && c.path === "/feeds/adblock/runs/54/discard")).toBe(true);
    });
    expect(await screen.findByText(/Run #54 is no longer pending/i)).toBeInTheDocument();
  });

  it("blocks Accept and Discard when a newer run has superseded the recorded update", async () => {
    const newerPending: PendingUpdate = {
      ...HELD_PENDING_53,
      run: 60,
      blob: "blob-60",
    };

    const detail = makeFeedHeldDetail(83, {
      run: 53,
      status: "held",
      gate: "change_ratio",
      reason: HELD_PENDING_53.reason,
      pending_update: HELD_PENDING_53,
    });

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/83", body: detail },
      { method: "GET", path: "/feeds/adblock/status", body: makeFeedStatus(newerPending) },
    ]);

    renderLive("/alerts/83");

    expect(await screen.findByText("Update superseded")).toBeInTheDocument();
    expect(screen.getByText(/run #60 is currently held/i)).toBeInTheDocument();
    // Recorded change counts remain visible for historical inspection, without live actions.
    expect(screen.getByText(/\+150 \/ -0/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Accept update" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Discard update" })).not.toBeInTheDocument();
  });

  it("handles already-handled, deleted-feed, status-error retry, and failed accept outcomes", async () => {
    let statusCalls = 0;
    const detail = makeFeedHeldDetail(84, {
      run: 53,
      status: "held",
      gate: "change_ratio",
      reason: HELD_PENDING_53.reason,
      pending_update: HELD_PENDING_53,
    });

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/84", body: detail },
      {
        method: "GET",
        path: "/feeds/adblock/status",
        body: () => {
          statusCalls += 1;
          if (statusCalls === 1) return reply(500, { error: "core busy" });
          return makeFeedStatus(HELD_PENDING_53);
        },
      },
      {
        method: "POST",
        path: "/feeds/adblock/runs/53/accept",
        body: () => ({ state: "rejected", reason: "rejected by drop gate" }),
      },
    ]);

    renderLive("/alerts/84");

    expect(await screen.findByText("Could not check current feed status")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Accept update" })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("button", { name: "Accept update" })).toBeInTheDocument();

    const actions = within(screen.getByRole("heading", { name: "Quick actions" }).parentElement!);
    expect(actions.getByRole("button", { name: "Resolve" })).toBeInTheDocument();
    fireEvent.click(actions.getByRole("button", { name: "Accept update" }));
    const confirmButtons = await screen.findAllByRole("button", { name: "Accept update" });
    fireEvent.click(confirmButtons[confirmButtons.length - 1]!);

    expect((await screen.findAllByText(/Held update was rejected: rejected by drop gate/i)).length).toBeGreaterThan(0);
  });

  it("omits feed link and review actions when the feed has been deleted", async () => {
    const detail = makeFeedHeldDetail(85, {
      run: 53,
      status: "held",
      gate: "change_ratio",
      reason: HELD_PENDING_53.reason,
      pending_update: HELD_PENDING_53,
    });

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/85", body: detail },
      { method: "GET", path: "/feeds/adblock/status", body: () => reply(404, { error: "not found" }) },
    ]);

    renderLive("/alerts/85");

    expect(await screen.findByText("Feed no longer exists")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Accept update" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /adblock.*Feed/i })).not.toBeInTheDocument();
  });

  it("shows already-handled state without actions when pending_update is cleared", async () => {
    const detail = makeFeedHeldDetail(
      86,
      {
        run: 53,
        status: "held",
        gate: "change_ratio",
        reason: HELD_PENDING_53.reason,
        pending_update: HELD_PENDING_53,
      },
      "resolved",
    );

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/86", body: detail },
      { method: "GET", path: "/feeds/adblock/status", body: makeFeedStatus(null) },
    ]);

    renderLive("/alerts/86");

    expect(await screen.findByText("No longer pending")).toBeInTheDocument();
    expect(screen.getByText(/Run #53 is no longer pending/i)).toBeInTheDocument();
    expect(screen.getByText(/\+150 \/ -0/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Accept update" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Discard update" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Adblock list.*Feed/i })).toHaveAttribute("href", "/feeds/adblock");
  });

  it("keeps feed_held read-only when alert details lack pending_update or carry a different blob", async () => {
    const withoutSnapshot = makeFeedHeldDetail(87, {
      run: 53,
      status: "held",
      gate: "change_ratio",
      reason: HELD_PENDING_53.reason,
    });
    const differentBlob = makeFeedHeldDetail(88, {
      run: 53,
      status: "held",
      gate: "change_ratio",
      reason: HELD_PENDING_53.reason,
      pending_update: { ...HELD_PENDING_53, blob: "blob-old" },
    });

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [withoutSnapshot.alert, differentBlob.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/87", body: withoutSnapshot },
      { method: "GET", path: "/alerts/88", body: differentBlob },
      { method: "GET", path: "/feeds/adblock/status", body: makeFeedStatus(HELD_PENDING_53) },
    ]);

    const first = renderLive("/alerts/87");
    expect(await screen.findByText("Review on feed page")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Accept update" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Discard update" })).not.toBeInTheDocument();

    first.unmount();
    renderLive("/alerts/88");
    expect(await screen.findByText("Update superseded")).toBeInTheDocument();
    expect(screen.getByText(/a different content revision is now pending/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Accept update" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Discard update" })).not.toBeInTheDocument();
  });
});
