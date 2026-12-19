import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { QueueStatus, SqsQueueDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { LiveApp } from "./app";

const BASE_QUEUE: SqsQueueDef = {
  id: "feed-q",
  name: "Partner events",
  queue_url: "https://sqs.eu-west-1.amazonaws.com/123456789012/lists",
  access_key_id: "AKIAIOSFODNN7EXAMPLE",
  secret_access_key: "${secret:aws_secret}",
  proxy: "egress",
};

function queueStatus(overrides: Partial<QueueStatus> = {}): QueueStatus {
  return {
    queue: "feed-q",
    name: "Partner events",
    polled: true,
    subscribers: ["partner-feed"],
    received: 0,
    matched: 0,
    unmatched: 0,
    unreadable: 0,
    last_receive_at: null,
    last_message_at: null,
    last_unreadable: null,
    last_error: null,
    last_error_at: null,
    receive_failing_since: null,
    delete_failing_since: null,
    alert: false,
    skipped_reason: null,
    ...overrides,
  };
}

function baseRoutes(statusRoute: Route): Route[] {
  return [
    {
      method: "GET",
      path: "/proxies",
      pure: true,
      body: { items: [], next_cursor: null },
    },
    {
      method: "GET",
      path: "/sqs-queues",
      pure: true,
      body: { items: [BASE_QUEUE], next_cursor: null },
    },
    {
      method: "GET",
      path: "/references",
      pure: true,
      body: (c: Call) => ({
        kind: c.query.get("kind") ?? "sqs_queue",
        id: c.query.get("id") ?? "feed-q",
        complete: true,
        used_by: [],
        uses: [],
      }),
    },
    statusRoute,
  ];
}

function renderLiveQueue(path = "/queues/feed-q") {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function getHeaderState(): HTMLElement {
  const heading = screen.getByRole("heading", { level: 2, name: "Partner events" });
  const identity = heading.closest(".identity");
  if (!identity) throw new Error("Expected inspector identity header");
  const badge = identity.querySelector(".state");
  if (!(badge instanceof HTMLElement)) throw new Error("Expected header state badge");
  return badge;
}

function getActivitySection(): HTMLElement {
  const heading = screen.getByRole("heading", { level: 3, name: "Queue activity" });
  const section = heading.closest("section");
  if (!section) throw new Error("Expected Queue activity section");
  return section;
}

function factValue(section: HTMLElement, label: string): HTMLElement {
  const dt = within(section).getByText(label, { selector: "dt" });
  const dd = dt.nextElementSibling;
  if (!(dd instanceof HTMLElement) || dd.tagName !== "DD") {
    throw new Error(`Expected <dd> value for fact "${label}"`);
  }
  return dd;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("live SQS queue polling status (#1089)", () => {
  it("explains a skipped route for an enabled subscriber instead of showing green Polling, then recovers cleanly", async () => {
    let currentStatus = queueStatus({
      polled: true,
      subscribers: ["partner-feed"],
      skipped_reason: "No IPv4 route to the configured proxy.",
    });

    mockApi(
      baseRoutes({
        method: "GET",
        path: "/sqs-queues/feed-q/status",
        pure: true,
        body: () => currentStatus,
      }),
    );

    const { qc } = renderLiveQueue();

    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Polling skipped");
    });
    expect(getHeaderState()).toHaveClass("amber");
    expect(getHeaderState()).not.toHaveClass("green");

    const activity = getActivitySection();
    expect(within(activity).getByText("Polling skipped", { selector: "strong" })).toBeInTheDocument();
    expect(
      within(activity).getByText("Core is skipping receives because no usable route is available."),
    ).toBeInTheDocument();
    expect(within(activity).getByText("No IPv4 route to the configured proxy.")).toBeInTheDocument();
    expect(factValue(activity, "State")).toHaveTextContent("Polling skipped (no usable route)");
    expect(factValue(activity, "Last poll")).toHaveTextContent("None");

    // Once the route becomes available and Core completes a receive, skipped state clears to green Polling.
    currentStatus = queueStatus({
      polled: true,
      subscribers: ["partner-feed"],
      skipped_reason: null,
      last_receive_at: "2026-12-19T05:10:00Z",
      received: 3,
      matched: 2,
      unmatched: 1,
    });
    await qc.invalidateQueries({ queryKey: ["sqs-queues", "feed-q", "status"] });

    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Polling");
    });
    expect(getHeaderState()).toHaveClass("green");
    expect(within(activity).queryByText("Polling skipped", { selector: "strong" })).not.toBeInTheDocument();
    expect(factValue(activity, "State")).toHaveTextContent("Polling");
    expect(factValue(activity, "Received")).toHaveTextContent("3");
  });

  it("distinguishes active receive/delete failures from historical errors after recovery", async () => {
    let currentStatus = queueStatus({
      polled: true,
      subscribers: ["partner-feed"],
      receive_failing_since: "2026-12-19T04:30:00Z",
      last_error: "SQS answered HTTP 403 (AccessDenied)",
      last_error_at: "2026-12-19T05:00:00Z",
      alert: false,
    });

    mockApi(
      baseRoutes({
        method: "GET",
        path: "/sqs-queues/feed-q/status",
        pure: true,
        body: () => currentStatus,
      }),
    );

    const { qc } = renderLiveQueue();

    // 1. Active receive failure (below alert threshold -> amber warning, no attention icon).
    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Receive failing");
    });
    expect(getHeaderState()).toHaveClass("amber");
    expect(getHeaderState().querySelector("svg")).toBeNull();
    const activity = getActivitySection();
    expect(within(activity).getByText("Receive failing", { selector: "strong" })).toBeInTheDocument();
    expect(within(activity).getByText("SQS receive requests are currently failing.")).toBeInTheDocument();
    expect(within(activity).getByText(/Last error: SQS answered HTTP 403 \(AccessDenied\)/)).toBeInTheDocument();
    expect(factValue(activity, "State")).toHaveTextContent("Receive failing");
    expect(within(activity).getByText("Receive failing since", { selector: "dt" })).toBeInTheDocument();
    expect(within(activity).queryByText("Previous error", { selector: "dt" })).not.toBeInTheDocument();

    // 2. Active delete failure with sqs_queue_down alert open -> red critical with attention icon,
    // and last_error labelled neutrally so a prior receive error is not misattributed as the delete cause.
    currentStatus = queueStatus({
      polled: true,
      subscribers: ["partner-feed"],
      last_receive_at: "2026-12-19T05:02:00Z",
      receive_failing_since: null,
      delete_failing_since: "2026-12-19T03:55:00Z",
      last_error: "an entry of a delete failed (InternalError)",
      last_error_at: "2026-12-19T05:02:00Z",
      alert: true,
    });
    await qc.invalidateQueries({ queryKey: ["sqs-queues", "feed-q", "status"] });

    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Delete failing");
    });
    expect(getHeaderState()).toHaveClass("red");
    expect(getHeaderState().querySelector("svg")).not.toBeNull();
    expect(within(activity).getByText("Delete failing", { selector: "strong" })).toBeInTheDocument();
    expect(within(activity).getByText("SQS message deletes are currently failing.")).toBeInTheDocument();
    expect(
      within(activity).getByText(/Last error: an entry of a delete failed \(InternalError\)/),
    ).toBeInTheDocument();
    expect(factValue(activity, "State")).toHaveTextContent("Delete failing");
    expect(within(activity).getByText("Delete failing since", { selector: "dt" })).toBeInTheDocument();
    expect(within(activity).queryByText("Receive failing since", { selector: "dt" })).not.toBeInTheDocument();

    // 3. Both receive and delete failing at once.
    currentStatus = queueStatus({
      polled: true,
      subscribers: ["partner-feed"],
      receive_failing_since: "2026-12-19T04:50:00Z",
      delete_failing_since: "2026-12-19T04:55:00Z",
      last_error: "SQS answered HTTP 503",
      last_error_at: "2026-12-19T05:03:00Z",
      alert: false,
    });
    await qc.invalidateQueries({ queryKey: ["sqs-queues", "feed-q", "status"] });

    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Failing");
    });
    expect(getHeaderState()).toHaveClass("amber");
    expect(within(activity).getByText("Receive and delete failing", { selector: "strong" })).toBeInTheDocument();
    expect(factValue(activity, "State")).toHaveTextContent("Receive and delete failing");
    expect(within(activity).getByText("Receive failing since", { selector: "dt" })).toBeInTheDocument();
    expect(within(activity).getByText("Delete failing since", { selector: "dt" })).toBeInTheDocument();

    // 4. Open alert without failing_since timestamps (defensive fallback).
    currentStatus = queueStatus({
      polled: true,
      subscribers: ["partner-feed"],
      alert: true,
    });
    await qc.invalidateQueries({ queryKey: ["sqs-queues", "feed-q", "status"] });

    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Polling failing");
    });
    expect(getHeaderState()).toHaveClass("red");
    expect(getHeaderState().querySelector("svg")).not.toBeNull();
    expect(within(activity).getByText("An active SQS queue failure alert is open.")).toBeInTheDocument();
    expect(factValue(activity, "State")).toHaveTextContent("Polling failing");

    // 5. Successful recovery: failure streaks and alert clear while Core retains historical last_error.
    currentStatus = queueStatus({
      polled: true,
      subscribers: ["partner-feed"],
      last_receive_at: "2026-12-19T05:10:00Z",
      receive_failing_since: null,
      delete_failing_since: null,
      last_error: "SQS answered HTTP 503",
      last_error_at: "2026-12-19T05:03:00Z",
      alert: false,
      received: 12,
      matched: 10,
      unmatched: 2,
    });
    await qc.invalidateQueries({ queryKey: ["sqs-queues", "feed-q", "status"] });

    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Polling");
    });
    expect(getHeaderState()).toHaveClass("green");
    expect(factValue(activity, "State")).toHaveTextContent("Polling");
    expect(activity.querySelector(".note")).toBeNull();
    expect(within(activity).queryByText("Receive failing since", { selector: "dt" })).not.toBeInTheDocument();
    expect(within(activity).queryByText("Delete failing since", { selector: "dt" })).not.toBeInTheDocument();
    expect(factValue(activity, "Previous error")).toHaveTextContent(/SQS answered HTTP 503/);
  });

  it("shows both skipped route and unresolved failure when a route disappears during an alert", async () => {
    mockApi(
      baseRoutes({
        method: "GET",
        path: "/sqs-queues/feed-q/status",
        pure: true,
        body: queueStatus({
          polled: true,
          subscribers: ["partner-feed"],
          skipped_reason: "Proxy access is disabled for this sender.",
          delete_failing_since: "2026-12-19T04:40:00Z",
          last_error: "an entry of a delete failed (InternalError)",
          last_error_at: "2026-12-19T04:55:00Z",
          alert: true,
        }),
      }),
    );

    renderLiveQueue();

    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Polling skipped");
    });
    expect(getHeaderState()).toHaveClass("red");
    expect(getHeaderState().querySelector("svg")).not.toBeNull();

    const activity = getActivitySection();
    expect(within(activity).getByText("Polling skipped", { selector: "strong" })).toBeInTheDocument();
    expect(within(activity).getByText("Proxy access is disabled for this sender.")).toBeInTheDocument();
    expect(within(activity).getByText("Delete failing", { selector: "strong" })).toBeInTheDocument();
    expect(factValue(activity, "State")).toHaveTextContent("Polling skipped (no usable route; delete failing)");
    expect(within(activity).getByText("Delete failing since", { selector: "dt" })).toBeInTheDocument();
  });

  it("distinguishes confirmed idle queues with disabled subscribers or no subscribers from active errors", async () => {
    let currentStatus = queueStatus({
      polled: false,
      subscribers: ["partner-feed"],
      last_error: "SQS answered HTTP 503",
      last_error_at: "2026-12-19T04:00:00Z",
    });

    mockApi(
      baseRoutes({
        method: "GET",
        path: "/sqs-queues/feed-q/status",
        pure: true,
        body: () => currentStatus,
      }),
    );

    const { qc } = renderLiveQueue();

    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Idle");
    });
    expect(getHeaderState()).toHaveClass("gray");

    const activity = getActivitySection();
    expect(factValue(activity, "State")).toHaveTextContent("Idle (no enabled subscribers)");
    expect(factValue(activity, "Last poll")).toHaveTextContent("None");
    expect(activity.querySelector(".note")).toBeNull();
    expect(factValue(activity, "Previous error")).toHaveTextContent(/SQS answered HTTP 503/);

    // Removing the last subscriber switches the idle detail to "no subscribers".
    currentStatus = queueStatus({
      polled: false,
      subscribers: [],
    });
    await qc.invalidateQueries({ queryKey: ["sqs-queues", "feed-q", "status"] });

    await waitFor(() => {
      expect(factValue(activity, "State")).toHaveTextContent("Idle (no subscribers)");
    });
    expect(getHeaderState()).toHaveTextContent("Idle");
    expect(getHeaderState()).toHaveClass("gray");
  });

  it("distinguishes pending and failed status reads from confirmed idle, supports retry, and warns on refresh errors", async () => {
    let resolveInitial!: (value: unknown) => void;
    let attempt = 0;

    mockApi(
      baseRoutes({
        method: "GET",
        path: "/sqs-queues/feed-q/status",
        body: () => {
          attempt += 1;
          if (attempt === 1) {
            return new Promise((resolve) => {
              resolveInitial = resolve;
            });
          }
          if (attempt === 2) {
            return queueStatus({
              polled: true,
              subscribers: ["partner-feed"],
              last_receive_at: "2026-12-19T05:10:00Z",
              received: 7,
              matched: 5,
              unmatched: 2,
            });
          }
          return reply(503, { error: { code: "unavailable", message: "Core status backend temporarily busy" } });
        },
      }),
    );

    const { qc } = renderLiveQueue();

    // 1. Initial load pending: header and activity both report loading, never Idle.
    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Loading status…");
    });
    expect(getHeaderState()).toHaveClass("gray");
    const activity = getActivitySection();
    expect(within(activity).getByText("Loading queue status…")).toBeInTheDocument();
    expect(screen.queryByText("Idle")).not.toBeInTheDocument();

    // 2. Initial load fails: header shows Status unavailable (amber), never Idle.
    resolveInitial(reply(500, { error: { code: "internal", message: "status query failed" } }));

    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Status unavailable");
    });
    expect(getHeaderState()).toHaveClass("amber");
    expect(within(activity).getByText("Could not load queue activity")).toBeInTheDocument();
    expect(within(activity).getByText("status query failed")).toBeInTheDocument();
    expect(screen.queryByText("Idle")).not.toBeInTheDocument();

    // 3. Retry succeeds: transitions cleanly to confirmed Polling.
    fireEvent.click(within(activity).getByRole("button", { name: "Retry" }));

    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Polling");
    });
    expect(getHeaderState()).toHaveClass("green");
    expect(factValue(activity, "State")).toHaveTextContent("Polling");
    expect(factValue(activity, "Received")).toHaveTextContent("7");

    // 4. Subsequent refresh failure warns that the displayed status is stale.
    await qc.invalidateQueries({ queryKey: ["sqs-queues", "feed-q", "status"] });

    await waitFor(() => {
      expect(within(activity).getByText("Could not refresh queue activity")).toBeInTheDocument();
    });
    expect(within(activity).getByText("Core status backend temporarily busy")).toBeInTheDocument();
    expect(within(activity).getByText("Showing the last read status.")).toBeInTheDocument();
    expect(screen.getByText("Refresh failed", { selector: ".state" })).toHaveClass("amber");
    expect(factValue(activity, "Received")).toHaveTextContent("7");
  });
});
