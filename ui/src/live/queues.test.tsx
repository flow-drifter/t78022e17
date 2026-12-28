import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { FeedProviderDef, ProviderStatus, ProxyDef, QueueStatus, SecretView, SqsQueueDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { alertFrame } from "@/test/events";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { openSocket, socket } from "@/test/sockets";
import { LiveApp } from "./app";
import { chooseComboboxOption, makeProviderStatus, makeProxy, makeSecret } from "./provider-test-helpers";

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

function baseRoutes(statusRoute: Route, bulkStatusRoute?: Route): Route[] {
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
    bulkStatusRoute ?? {
      method: "GET",
      path: "/sqs-queue-status",
      pure: true,
      body: (c: Call) => {
        const single = typeof statusRoute.body === "function"
          ? (statusRoute.body as (call: Call) => unknown)(c)
          : statusRoute.body;
        return { items: single ? [single] : [], next_cursor: null };
      },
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

/** Core's routes for the one saved queue `feed-q`: reads, status, and saves through `save`. */
function savedQueueRoutes(get: () => SqsQueueDef, save: (queue: SqsQueueDef) => void): Route[] {
  return [
    { path: "/sqs-queues", body: () => ({ items: [get()], next_cursor: null }) },
    { method: "GET", path: "/sqs-queues/feed-q", body: get },
    {
      method: "PUT",
      path: "/sqs-queues/feed-q",
      body: (c: Call) => {
        save(c.body as SqsQueueDef);
        return { entity: get(), effects: { none: true } };
      },
    },
    { path: "/sqs-queues/feed-q/status", body: () => queueStatus() },
    { path: "/sqs-queue-status", body: () => ({ items: [queueStatus()], next_cursor: null }) },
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
    let resolveBulkInitial!: (value: unknown) => void;
    let attempt = 0;
    let bulkAttempt = 0;

    mockApi(
      baseRoutes(
        {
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
        },
        {
          method: "GET",
          path: "/sqs-queue-status",
          body: () => {
            bulkAttempt += 1;
            if (bulkAttempt === 1) {
              return new Promise((resolve) => {
                resolveBulkInitial = resolve;
              });
            }
            return reply(500, { error: { code: "internal", message: "bulk status failed" } });
          },
        },
      ),
    );

    const { qc } = renderLiveQueue();

    // 1. Initial load pending: header and activity both report loading, never Idle.
    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Loading status…");
    });
    expect(getHeaderState()).toHaveClass("gray");
    const activity = getActivitySection();
    const loading = within(activity).getByRole("status");
    expect(loading).toHaveTextContent("Loading queue status…");
    expect(loading).toHaveClass("loading-panel");
    expect(screen.queryByText("Idle")).not.toBeInTheDocument();

    // 2. Initial load fails: header shows Status unavailable (amber), never Idle.
    resolveInitial(reply(500, { error: { code: "internal", message: "status query failed" } }));
    resolveBulkInitial(reply(500, { error: { code: "internal", message: "bulk status failed" } }));

    await waitFor(() => {
      expect(getHeaderState()).toHaveTextContent("Status unavailable");
    });
    expect(getHeaderState()).toHaveClass("amber");
    expect(within(activity).getByText("Could not load queue activity")).toBeInTheDocument();
    expect(within(activity).getByText("status query failed")).toBeInTheDocument();
    expect(loading).not.toBeInTheDocument();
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

describe("SQS list parity, subscriber check separation, and WS alert refresh (#1270)", () => {
  it("reports real polling statuses in the list via one bulk endpoint, surfaces failed alert reads, and shows proxy name + separate subscriber check outcomes", async () => {
    const queues: SqsQueueDef[] = [
      { ...BASE_QUEUE, id: "q-skip", name: "Skipped Queue", proxy: "egress" },
      { ...BASE_QUEUE, id: "q-early", name: "Early Failing Queue", proxy: undefined },
      { ...BASE_QUEUE, id: "q-idle", name: "Idle Queue", proxy: undefined },
    ];
    const proxies: ProxyDef[] = [
      makeProxy({ id: "egress", name: "Core Egress Proxy" }),
    ];
    const providers: FeedProviderDef[] = [
      {
        id: "prov-ok",
        name: "Healthy Subscriber",
        module: "http",
        enabled: true,
        trigger: { kind: "sqs", queue: "q-skip" },
      },
      {
        id: "prov-fail",
        name: "Failing Subscriber",
        module: "http",
        enabled: true,
        trigger: { kind: "sqs", queue: "q-skip" },
      },
      {
        id: "prov-off",
        name: "Disabled Subscriber",
        module: "http",
        enabled: false,
        trigger: { kind: "sqs", queue: "q-skip" },
      },
    ];
    const providerStatuses: ProviderStatus[] = [
      makeProviderStatus({
        provider: "prov-ok",
        name: "Healthy Subscriber",
        last_check: "2026-12-19T14:50:00Z",
        last_ok: "2026-12-19T14:50:00Z",
      }),
      makeProviderStatus({
        provider: "prov-fail",
        name: "Failing Subscriber",
        last_check: "2026-12-19T14:55:00Z",
        failing_since: "2026-12-19T14:40:00Z",
        failures_24h: 3,
      }),
      makeProviderStatus({
        provider: "prov-off",
        name: "Disabled Subscriber",
        enabled: false,
        last_check: null,
        last_ok: null,
      }),
    ];
    const bulkStatuses: QueueStatus[] = [
      queueStatus({
        queue: "q-skip",
        name: "Skipped Queue",
        polled: true,
        subscribers: ["prov-ok", "prov-fail", "prov-off"],
        skipped_reason: "No proxy route",
      }),
      queueStatus({
        queue: "q-early",
        name: "Early Failing Queue",
        polled: true,
        subscribers: ["prov-ok"],
        receive_failing_since: "2026-12-19T14:59:00Z",
        alert: false,
      }),
      queueStatus({
        queue: "q-idle",
        name: "Idle Queue",
        polled: false,
        subscribers: [],
      }),
    ];

    let failAlerts = true;
    const api = mockApi([
      { path: "/sqs-queues", body: { items: queues, next_cursor: null } },
      { path: "/sqs-queue-status", body: () => ({ items: bulkStatuses, next_cursor: null }) },
      { path: "/sqs-queues/q-skip/status", body: () => bulkStatuses[0] },
      { path: "/proxies", body: { items: proxies, next_cursor: null } },
      { path: "/feed-providers", body: { items: providers, next_cursor: null } },
      { path: "/feed-provider-status", body: { items: providerStatuses, next_cursor: null } },
      {
        path: "/alerts",
        body: () =>
          failAlerts
            ? reply(503, { error: { code: "unavailable", message: "alerts backend busy" } })
            : { items: [], next_cursor: null },
      },
      {
        path: "/references",
        body: (c: Call) => ({
          kind: c.query.get("kind") ?? "sqs_queue",
          id: c.query.get("id") ?? "q-skip",
          complete: true,
          used_by: [{ kind: "feed_provider", id: "prov-ok", name: "Healthy Subscriber", via: "trigger.queue" }],
          uses: [],
        }),
      },
    ]);

    renderLiveQueue("/queues/q-skip");

    const table = await screen.findByRole("table", { name: "SQS queues" });
    await waitFor(() => {
      expect(within(table).getByText("Polling skipped")).toBeInTheDocument();
      expect(within(table).getByText("Receive failing")).toBeInTheDocument();
      expect(within(table).getByText("Idle")).toBeInTheDocument();
    });
    expect(within(table).queryByText("Configured")).toBeNull();

    // Bounded requests: list uses /sqs-queue-status, NOT per-row /status calls for unselected queues.
    expect(api.calls.filter((c) => c.path === "/sqs-queue-status").length).toBeGreaterThan(0);
    expect(api.calls.some((c) => c.path === "/sqs-queues/q-early/status")).toBe(false);
    expect(api.calls.some((c) => c.path === "/sqs-queues/q-idle/status")).toBe(false);

    // Failed alert read surfaced clearly in both list and inspector instead of pretending 0 alerts.
    expect(screen.getByText("Could not load SQS alerts")).toBeInTheDocument();
    expect(screen.getByText("Could not load queue alerts")).toBeInTheDocument();
    failAlerts = false;
    for (const btn of screen.getAllByRole("button", { name: "Retry" })) fireEvent.click(btn);
    await waitFor(() => {
      expect(screen.queryByText("Could not load SQS alerts")).toBeNull();
    });

    // Inspector shows proxy display name (not raw ID) and separate subscriber check outcomes.
    const detailsSection = screen.getByRole("heading", { level: 3, name: "Queue details" }).closest("section");
    expect(detailsSection).not.toBeNull();
    expect(factValue(detailsSection as HTMLElement, "Proxy")).toHaveTextContent("Core Egress Proxy");

    const subsList = screen.getByRole("list", { name: "Subscribed providers" });
    const items = within(subsList).getAllByRole("listitem");
    expect(items).toHaveLength(3);
    expect(within(subsList).getByText("Healthy Subscriber").closest("li")).toHaveTextContent("Last check succeeded");
    expect(within(subsList).getByText("Failing Subscriber").closest("li")).toHaveTextContent("Last check failed");
    const disabledRow = within(subsList).getByText("Disabled Subscriber").closest("li");
    expect(disabledRow).toHaveTextContent("Disabled");
    expect(disabledRow).toHaveTextContent("Not checked yet");
  });

  it("refreshes both list and open inspector on WebSocket alert events through failure and automatic recovery", async () => {
    let current = queueStatus({
      polled: true,
      subscribers: ["partner-feed"],
      last_receive_at: "2026-12-19T14:55:00Z",
      alert: false,
    });
    mockApi(
      baseRoutes({
        method: "GET",
        path: "/sqs-queues/feed-q/status",
        body: () => current,
      }),
    );

    renderLiveQueue("/queues/feed-q");
    openSocket();

    const table = await screen.findByRole("table", { name: "SQS queues" });
    await waitFor(() => {
      expect(within(table).getByText("Polling")).toBeInTheDocument();
      expect(getHeaderState()).toHaveTextContent("Polling");
    });

    // sqs_queue_down alert opens -> WS alert event refreshes both list and inspector immediately.
    current = queueStatus({
      polled: true,
      subscribers: ["partner-feed"],
      receive_failing_since: "2026-12-19T15:00:00Z",
      last_error: "SQS answered HTTP 503",
      last_error_at: "2026-12-19T15:02:00Z",
      alert: true,
    });
    await act(async () => {
      socket().emit(alertFrame([{ id: 1, kind: "sqs_queue_down" }]));
    });
    await waitFor(() => {
      expect(within(table).getByText("Receive failing")).toBeInTheDocument();
      expect(getHeaderState()).toHaveTextContent("Receive failing");
      expect(getHeaderState()).toHaveClass("red");
    });

    // Alert resolves -> automatic recovery to green Polling in both views.
    current = queueStatus({
      polled: true,
      subscribers: ["partner-feed"],
      last_receive_at: "2026-12-19T15:05:00Z",
      last_error: "SQS answered HTTP 503",
      last_error_at: "2026-12-19T15:02:00Z",
      alert: false,
    });
    await act(async () => {
      socket().emit(alertFrame([{ id: 1, kind: "sqs_queue_down" }]));
    });
    await waitFor(() => {
      expect(within(table).getByText("Polling")).toBeInTheDocument();
      expect(getHeaderState()).toHaveTextContent("Polling");
      expect(getHeaderState()).toHaveClass("green");
    });
  });
});

describe("SQS queue dependency failures, gateway-only proxies, and editor validation (#1271)", () => {
  it("preserves references and allows renaming during proxy/secret outages, then validates deleted & gateway-only proxies after recovery", async () => {
    let savedQueue: SqsQueueDef = {
      ...BASE_QUEUE,
      proxy: "core-proxy",
    };
    let failProxies = true;
    let failSecrets = true;
    let proxies: ProxyDef[] = [
      makeProxy({ id: "core-proxy", name: "Core Egress" }),
      makeProxy({
        id: "edge-only",
        name: "Gateway Only Proxy",
        address: "192.0.2.20:3128",
        reachable_from: { core: false, edges: "all" },
      }),
    ];
    let secrets: SecretView[] = [
      makeSecret({ name: "aws_secret", display_name: "AWS Secret Key" }),
      makeSecret({ name: "aws_secret_2", display_name: "Rotated AWS Secret" }),
    ];

    const api = mockApi([
      ...savedQueueRoutes(
        () => savedQueue,
        (q) => {
          savedQueue = q;
        },
      ),
      {
        path: "/proxies",
        body: () =>
          failProxies
            ? reply(503, { error: { code: "unavailable", message: "proxy list unavailable" } })
            : { items: proxies, next_cursor: null },
      },
      {
        path: "/secrets",
        body: () =>
          failSecrets
            ? reply(503, { error: { code: "unavailable", message: "secrets list unavailable" } })
            : { items: secrets, next_cursor: null },
      },
      {
        path: "/references",
        body: () => ({
          kind: "sqs_queue",
          id: "feed-q",
          complete: true,
          used_by: [{ kind: "feed_provider", id: "partner-feed", name: "Partner Feed", via: "trigger.queue" }],
          uses: [],
        }),
      },
    ]);

    renderLiveQueue("/queues/feed-q");

    // Deletion is blocked while queue is used by a provider.
    expect(await screen.findByRole("heading", { level: 3, name: "Used by" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Delete SQS queue" })).toHaveAttribute("aria-disabled", "true");

    // Switch to Settings during outage.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByText("Could not load proxies")).toBeInTheDocument();
    expect(screen.getByText("Could not load secrets")).toBeInTheDocument();
    // Must NOT misclaim the saved proxy is unreachable or the secret is missing during outage.
    expect(screen.queryByText(/not reachable from Core/i)).toBeNull();
    expect(screen.queryByText(/\(missing\)/)).toBeNull();
    // Must NOT expose ${secret:...} syntax in rendered DOM.
    expect(document.body.textContent).not.toContain("${secret:");

    // Rename succeeds while preserving saved proxy and secret references.
    const nameInput = screen.getByLabelText("Name");
    fireEvent.change(nameInput, { target: { value: "Renamed Partner Queue" } });
    expect(nameInput).toHaveAttribute("data-edited", "true");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("SQS queue saved")).toBeInTheDocument();
    const putBody = api.calls.find((c) => c.method === "PUT" && c.path === "/sqs-queues/feed-q")?.body as SqsQueueDef;
    expect(putBody.name).toBe("Renamed Partner Queue");
    expect(putBody.proxy).toBe("core-proxy");
    expect(putBody.secret_access_key).toBe("${secret:aws_secret}");

    // Recover proxy and secret reads.
    failProxies = false;
    failSecrets = false;
    for (const btn of screen.getAllByRole("button", { name: "Retry" })) fireEvent.click(btn);
    await waitFor(() => {
      expect(screen.queryByText("Could not load proxies")).toBeNull();
      expect(screen.queryByText("Could not load secrets")).toBeNull();
    });

    // Gateway-only proxy is shown as unavailable (disabled) with Core-reachability explanation.
    fireEvent.click(screen.getByRole("combobox", { name: "Proxy" }));
    const gwOption = await screen.findByRole("option", { name: /Gateway Only Proxy/ });
    expect(gwOption).toHaveAttribute("aria-disabled", "true");
    expect(gwOption).toHaveTextContent("Core must be able to reach this proxy");
    const directOpt = screen.getByRole("option", { name: "Direct HTTPS" });
    fireEvent.pointerDown(directOpt);
    fireEvent.mouseUp(directOpt);
    fireEvent.click(directOpt);

    // Edited-field feedback applies to credentials and proxy controls without exposing secret values.
    expect(screen.getByRole("combobox", { name: "Proxy" })).toHaveAttribute("data-edited", "true");
    await chooseComboboxOption("Secret access key", "Rotated AWS Secret");
    expect(screen.getByRole("combobox", { name: "Secret access key" })).toHaveAttribute("data-edited", "true");
    await chooseComboboxOption("Access key ID source", "Stored secret");
    expect(screen.getByRole("combobox", { name: "Access key ID source" })).toHaveAttribute("data-edited", "true");
    expect(document.body.textContent).not.toContain("${secret:");

    // Cancel discards edits cleanly without sending PUT.
    const putsBeforeCancel = api.calls.filter((c) => c.method === "PUT").length;
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(api.calls.filter((c) => c.method === "PUT")).toHaveLength(putsBeforeCancel);
    expect(screen.getByRole("combobox", { name: "Proxy" })).not.toHaveAttribute("data-edited");

    // Deleted proxy & deleted secret on confirmed successful read are reported and block invalid saves.
    proxies = [
      makeProxy({
        id: "edge-only",
        name: "Gateway Only Proxy",
        address: "192.0.2.20:3128",
        reachable_from: { core: false, edges: "all" },
      }),
    ];
    secrets = [];
    savedQueue = { ...savedQueue, proxy: "edge-only" };

    // Re-open on a fresh render with confirmed deleted secret + saved gateway-only proxy.
    renderLiveQueue("/queues/feed-q");
    fireEvent.click((await screen.findAllByRole("tab", { name: "Settings" })).at(-1) as HTMLElement);
    expect(await screen.findByText(/Core must be able to reach this proxy\. Choose a Core-reachable proxy/)).toBeInTheDocument();
    expect(screen.getByText(/Referenced secret was deleted/)).toBeInTheDocument();
  });

  it("detects concurrent edits and lets the operator reload or overwrite", async () => {
    let remoteQueue: SqsQueueDef = { ...BASE_QUEUE, proxy: undefined };
    const api = mockApi([
      { path: "/sqs-queues", body: () => ({ items: [remoteQueue], next_cursor: null }) },
      { method: "GET", path: "/sqs-queues/feed-q", body: () => remoteQueue },
      {
        method: "PUT",
        path: "/sqs-queues/feed-q",
        body: (c: Call) => {
          remoteQueue = c.body as SqsQueueDef;
          return { entity: remoteQueue, effects: { none: true } };
        },
      },
      { path: "/sqs-queues/feed-q/status", body: () => queueStatus() },
      { path: "/sqs-queue-status", body: () => ({ items: [queueStatus()], next_cursor: null }) },
      { path: "/proxies", body: { items: [], next_cursor: null } },
      {
        path: "/secrets",
        body: {
          items: [makeSecret({ name: "aws_secret", display_name: "AWS Secret Key" })],
        },
      },
      {
        path: "/references",
        body: () => ({ kind: "sqs_queue", id: "feed-q", complete: true, used_by: [], uses: [] }),
      },
    ]);

    renderLiveQueue("/queues/feed-q");
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    const nameInput = await screen.findByLabelText("Name");
    fireEvent.change(nameInput, { target: { value: "My Name" } });

    // Another operator modifies the queue remotely before save.
    remoteQueue = { ...remoteQueue, name: "Someone Else's Name", access_key_id: "AKIAI44QH8DHBEXAMPLE" };
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(await screen.findByText("SQS queue changed elsewhere")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "PUT")).toHaveLength(0);

    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    expect(await screen.findByText("SQS queue saved")).toBeInTheDocument();
    expect(remoteQueue).toMatchObject({ name: "My Name", access_key_id: "AKIAI44QH8DHBEXAMPLE" });
  });

  it("ignores delayed standalone New SQS queue and Settings edit replies after leaving or replacing the editor while keeping created queues discoverable and ordinary create intact (#1421)", async () => {
    let primaryQueue: SqsQueueDef = { ...BASE_QUEUE, proxy: undefined };
    const secondQueue: SqsQueueDef = {
      ...BASE_QUEUE,
      id: "other-q",
      name: "Other Queue",
      queue_url: "https://sqs.eu-west-1.amazonaws.com/123456789012/other",
      proxy: undefined,
    };
    const queues: SqsQueueDef[] = [primaryQueue, secondQueue];
    const secrets: SecretView[] = [makeSecret({ name: "aws_secret", display_name: "AWS Secret Key" })];
    let resolveOverview!: () => void;
    let resolveSwitch!: () => void;
    let resolveFailure!: (res: unknown) => void;
    let resolveEditOk!: () => void;
    let resolveEditFail!: (res: unknown) => void;
    let editAttempts = 0;

    const api = mockApi([
      { method: "GET", path: "/sqs-queues", pure: true, body: () => ({ items: queues, next_cursor: null }) },
      {
        method: "GET",
        path: /^\/sqs-queues\/[^/]+$/,
        pure: true,
        body: (c: Call) => {
          const id = c.path.slice("/sqs-queues/".length);
          return queues.find((q) => q.id === id) ?? reply(404, { error: { code: "not_found", message: "missing" } });
        },
      },
      {
        method: "GET",
        path: "/sqs-queue-status",
        pure: true,
        body: () => ({ items: queues.map((q) => queueStatus({ queue: q.id, name: q.name })), next_cursor: null }),
      },
      {
        method: "GET",
        path: /^\/sqs-queues\/[^/]+\/status$/,
        pure: true,
        body: (c: Call) => {
          const id = c.path.split("/")[2] ?? "feed-q";
          const q = queues.find((item) => item.id === id);
          return queueStatus({ queue: id, name: q?.name ?? id });
        },
      },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", pure: true, body: { items: secrets, next_cursor: null } },
      { method: "GET", path: "/feed-providers", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feed-provider-status", pure: true, body: { items: [] } },
      { method: "GET", path: "/alerts", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: () => ({ kind: "sqs_queue", id: "feed-q", complete: true, used_by: [], uses: [] }),
      },
      {
        method: "PUT",
        path: "/sqs-queues/feed-q",
        refuses: true,
        body: async (c: Call) => {
          const nextQueue = c.body as SqsQueueDef;
          editAttempts += 1;
          if (editAttempts === 1) {
            await new Promise<void>((done) => {
              resolveEditOk = done;
            });
            primaryQueue = nextQueue;
            queues[0] = nextQueue;
            return { id: nextQueue.id, entity: nextQueue, warnings: [] };
          }
          return await new Promise<unknown>((done) => {
            resolveEditFail = done;
          });
        },
      },
      {
        method: "POST",
        path: "/sqs-queues",
        refuses: true,
        body: async (c: Call) => {
          const body = c.body as SqsQueueDef;
          if (body.id === "late-overview-queue") {
            await new Promise<void>((res) => {
              resolveOverview = res;
            });
            queues.push(body);
            return reply(201, { id: body.id, entity: body, warnings: [] });
          }
          if (body.id === "late-switch-queue") {
            await new Promise<void>((res) => {
              resolveSwitch = res;
            });
            queues.push(body);
            return reply(201, { id: body.id, entity: body, warnings: [] });
          }
          if (body.id === "late-fail-queue") {
            return await new Promise<unknown>((res) => {
              resolveFailure = res;
            });
          }
          queues.push(body);
          return reply(201, { id: body.id, entity: body, warnings: [] });
        },
      },
    ]);

    async function fillQueueDraft(name: string, slug: string) {
      fireEvent.change(await screen.findByLabelText("Name"), { target: { value: name } });
      fireEvent.change(screen.getByLabelText("Queue URL"), {
        target: { value: `https://sqs.eu-west-1.amazonaws.com/123456789012/${slug}` },
      });
      fireEvent.change(screen.getByLabelText("Access key ID"), { target: { value: "AKIAIOSFODNN7EXAMPLE" } });
      await chooseComboboxOption("Secret access key", "AWS Secret Key");
    }

    renderLiveQueue("/queues");
    fireEvent.click(await screen.findByRole("link", { name: /New SQS queue/i }));
    await fillQueueDraft("Late Overview Queue", "late-overview");
    fireEvent.click(screen.getByRole("button", { name: "Create SQS queue" }));
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "POST" && c.path === "/sqs-queues")).toHaveLength(1),
    );

    // 1. Navigate to Overview before delayed 201 arrives -> stay on Overview, no stale toast.
    fireEvent.click(screen.getByRole("link", { name: "Overview" }));
    await screen.findByRole("heading", { name: "Overview" });
    expect(window.location.pathname).toBe("/overview");

    await act(async () => {
      resolveOverview();
      await Promise.resolve();
    });
    await waitFor(() => expect(queues.some((q) => q.id === "late-overview-queue")).toBe(true));
    await act(async () => {
      await Promise.resolve();
    });
    expect(window.location.pathname).toBe("/overview");
    expect(screen.getByRole("heading", { name: "Overview" })).toBeInTheDocument();
    expect(screen.queryByText(/SQS queue created/i)).not.toBeInTheDocument();

    // Navigating back to SQS queues discovers the created queue on list read.
    fireEvent.click(screen.getByRole("button", { name: "Manage" }));
    fireEvent.click(await screen.findByRole("link", { name: "SQS queues" }));
    expect(await screen.findByRole("link", { name: "Late Overview Queue" })).toBeInTheDocument();

    // 2. Leave New SQS queue for an existing queue before delayed 201 arrives -> stay on Partner events.
    fireEvent.click(screen.getByRole("link", { name: /New SQS queue/i }));
    await fillQueueDraft("Late Switch Queue", "late-switch");
    fireEvent.click(screen.getByRole("button", { name: "Create SQS queue" }));
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "POST" && c.path === "/sqs-queues")).toHaveLength(2),
    );

    fireEvent.click(screen.getByRole("link", { name: "Partner events" }));
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(inspector).findByRole("heading", { name: "Partner events" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/queues/feed-q");

    const getsBefore2 = api.calls.filter((c) => c.method === "GET" && c.path === "/sqs-queues").length;
    await act(async () => {
      resolveSwitch();
      await Promise.resolve();
    });
    await waitFor(() => expect(queues.some((q) => q.id === "late-switch-queue")).toBe(true));
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "GET" && c.path === "/sqs-queues").length).toBeGreaterThan(getsBefore2),
    );
    expect(window.location.pathname).toBe("/queues/feed-q");
    expect(within(inspector).getByRole("heading", { name: "Partner events" })).toBeInTheDocument();
    expect(screen.queryByText(/SQS queue created/i)).not.toBeInTheDocument();

    // 3. Existing Settings edit: delayed success and delayed failure after switching to Other Queue ignore stale toast and error.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    fireEvent.change(await within(inspector).findByLabelText("Name"), { target: { value: "Partner events Renamed" } });
    fireEvent.click(within(inspector).getByRole("button", { name: "Apply Changes" }));
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "PUT" && c.path === "/sqs-queues/feed-q")).toHaveLength(1),
    );

    fireEvent.click(screen.getByRole("link", { name: "Other Queue" }));
    expect(await within(inspector).findByRole("heading", { name: "Other Queue" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/queues/other-q");

    const getsBeforeEditOk = api.calls.filter((c) => c.method === "GET" && c.path === "/sqs-queues").length;
    await act(async () => {
      resolveEditOk();
      await Promise.resolve();
    });
    await waitFor(() => expect(primaryQueue.name).toBe("Partner events Renamed"));
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "GET" && c.path === "/sqs-queues").length).toBeGreaterThan(
        getsBeforeEditOk,
      ),
    );
    expect(window.location.pathname).toBe("/queues/other-q");
    expect(screen.queryByText(/SQS queue saved/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: "Partner events Renamed" }));
    fireEvent.click(await within(inspector).findByRole("tab", { name: "Settings" }));
    fireEvent.change(await within(inspector).findByLabelText("Name"), { target: { value: "Partner events Bad Edit" } });
    fireEvent.click(within(inspector).getByRole("button", { name: "Apply Changes" }));
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "PUT" && c.path === "/sqs-queues/feed-q")).toHaveLength(2),
    );

    fireEvent.click(screen.getByRole("link", { name: "Other Queue" }));
    expect(await within(inspector).findByRole("heading", { name: "Other Queue" })).toBeInTheDocument();
    const getsBeforeEditFail = api.calls.filter((c) => c.method === "GET" && c.path === "/sqs-queues").length;
    await act(async () => {
      resolveEditFail(reply(422, { error: { code: "invalid", message: "abandoned queue edit error" } }));
      await Promise.resolve();
    });
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "GET" && c.path === "/sqs-queues").length).toBeGreaterThan(
        getsBeforeEditFail,
      ),
    );
    expect(window.location.pathname).toBe("/queues/other-q");
    expect(screen.queryByText(/abandoned queue edit error/i)).not.toBeInTheDocument();

    // 4. Delayed failure after replacing New SQS queue with a fresh editor must not leak errors.
    fireEvent.click(screen.getByRole("link", { name: /New SQS queue/i }));
    await fillQueueDraft("Late Fail Queue", "late-fail");
    fireEvent.click(screen.getByRole("button", { name: "Create SQS queue" }));
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "POST" && c.path === "/sqs-queues")).toHaveLength(3),
    );

    fireEvent.click(screen.getByRole("button", { name: "Close details" }));
    await waitFor(() => expect(screen.queryByRole("complementary", { name: "Details" })).not.toBeInTheDocument());
    fireEvent.click(screen.getByRole("link", { name: /New SQS queue/i }));
    await fillQueueDraft("Ordinary Queue", "ordinary");

    const getsBefore3 = api.calls.filter((c) => c.method === "GET" && c.path === "/sqs-queues").length;
    await act(async () => {
      resolveFailure(reply(422, { error: { code: "invalid", message: "abandoned queue error" } }));
      await Promise.resolve();
    });
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "GET" && c.path === "/sqs-queues").length).toBeGreaterThan(getsBefore3),
    );
    expect(screen.queryByText(/abandoned queue error/i)).not.toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("Ordinary Queue");

    // 5. Ordinary create still selects the new SQS queue and shows creation notice.
    fireEvent.click(screen.getByRole("button", { name: "Create SQS queue" }));
    await waitFor(() => expect(window.location.pathname).toBe("/queues/ordinary-queue"));
    expect(await screen.findByText("SQS queue created")).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Ordinary Queue" })).toBeInTheDocument();
  });
});

/** What Core lists for a referenced secret name that no source provides now. */
function placeholderSecret(name: string, sourceUnavailable = false): SecretView {
  return makeSecret({
    name,
    display_name: null,
    source: "",
    has_value: false,
    writable: false,
    updated_at: null,
    source_unavailable: sourceUnavailable,
  });
}

describe("SQS queue credentials that Core lists only as missing-secret placeholders (#1511)", () => {
  function mockSecretQueue(secretsBody: () => unknown) {
    let savedQueue: SqsQueueDef = { ...BASE_QUEUE, access_key_id: "${secret:aws_key_id}", proxy: undefined };
    const api = mockApi([
      ...savedQueueRoutes(
        () => savedQueue,
        (q) => {
          savedQueue = q;
        },
      ),
      { path: "/proxies", body: { items: [], next_cursor: null } },
      { path: "/secrets", body: secretsBody },
      {
        path: "/references",
        body: () => ({ kind: "sqs_queue", id: "feed-q", complete: true, used_by: [], uses: [] }),
      },
    ]);
    const puts = () =>
      api.calls.filter((c) => c.method === "PUT" && c.path === "/sqs-queues/feed-q").map((c) => c.body as SqsQueueDef);
    return { puts };
  }

  async function renameKeepsCredentials(puts: () => SqsQueueDef[]) {
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Renamed Partner Queue" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("SQS queue saved")).toBeInTheDocument();
    expect(puts()).toHaveLength(1);
    expect(puts()[0]).toMatchObject({
      name: "Renamed Partner Queue",
      access_key_id: "${secret:aws_key_id}",
      secret_access_key: "${secret:aws_secret}",
    });
  }

  it("reports both placeholder credentials as deleted and blocks saving until each is replaced", async () => {
    const { puts } = mockSecretQueue(() => ({
      items: [
        placeholderSecret("aws_key_id"),
        placeholderSecret("aws_secret"),
        makeSecret({ name: "other_secret", display_name: "Other Secret" }),
      ],
      next_cursor: null,
    }));
    renderLiveQueue("/queues/feed-q");
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    expect(await screen.findAllByText("Referenced secret was deleted. Select or create a secret.")).toHaveLength(2);
    expect(screen.queryByText(/source is unavailable/)).toBeNull();

    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Renamed Partner Queue" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect((await screen.findAllByText(/Referenced access key ID secret was deleted/)).length).toBeGreaterThan(0);
    expect(puts()).toHaveLength(0);

    await chooseComboboxOption("Access key ID secret", "Other Secret");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect((await screen.findAllByText(/Referenced secret access key was deleted/)).length).toBeGreaterThan(0);
    expect(puts()).toHaveLength(0);

    await chooseComboboxOption("Secret access key", "Other Secret");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("SQS queue saved")).toBeInTheDocument();
    expect(puts()).toHaveLength(1);
    expect(puts()[0]).toMatchObject({
      name: "Renamed Partner Queue",
      access_key_id: "${secret:other_secret}",
      secret_access_key: "${secret:other_secret}",
    });
  });

  it("says the source is unavailable instead of deleted, and still saves a rename", async () => {
    const { puts } = mockSecretQueue(() => ({
      items: [placeholderSecret("aws_key_id", true), placeholderSecret("aws_secret", true)],
      next_cursor: null,
    }));
    renderLiveQueue("/queues/feed-q");
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    expect(await screen.findAllByText(/source is unavailable, so it could not be checked/)).toHaveLength(2);
    expect(screen.queryByText(/was deleted/)).toBeNull();
    expect(screen.queryByText(/\(missing\)/)).toBeNull();

    await renameKeepsCredentials(puts);
  });

  it("gives no missing-secret warning when the secrets read fails, and still saves a rename", async () => {
    const { puts } = mockSecretQueue(() =>
      reply(503, { error: { code: "unavailable", message: "secrets list unavailable" } }),
    );
    renderLiveQueue("/queues/feed-q");
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    expect(await screen.findByText("Could not load secrets")).toBeInTheDocument();
    expect(screen.queryByText(/was deleted/)).toBeNull();
    expect(screen.queryByText(/source is unavailable/)).toBeNull();
    expect(screen.queryByText(/\(missing\)/)).toBeNull();

    await renameKeepsCredentials(puts);
  });
});
