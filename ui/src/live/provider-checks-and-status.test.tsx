import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { FeedProviderDef, ProviderCheckView, ProviderFile, ProviderStatus } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply } from "@/test/mock-api";
import { LiveApp } from "./app";
import { makeProviderFile, makeProviderStatus } from "./provider-test-helpers";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function inspectorPanel(): HTMLElement {
  const el = document.querySelector(".panel-body");
  if (!(el instanceof HTMLElement)) throw new Error("Inspector panel not mounted");
  return el;
}

function makeProvider(overrides: Partial<FeedProviderDef> = {}): FeedProviderDef {
  return {
    id: "gh",
    name: "Threat Lists",
    module: "http",
    enabled: true,
    config: { url: "https://example.test/lists.tar.gz" },
    trigger: { kind: "dynamic", min_interval: "15m" },
    files: [],
    exclude: [],
    ...overrides,
  };
}

describe("provider background checks, unread/incomplete status, SQS details, and 24h history (#1282)", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("says that a provider waits for its plugin and shows its settings without letting them change", async () => {
    const waiting = 'the plugin "example_list" isn\'t there';
    const provider = makeProvider({ module: "example_list", config: { url: "https://lists.example/a", part: "every" } });
    const status = makeProviderStatus({ provider: "gh", name: "Threat Lists", module: "example_list", waiting });
    mockApi([
      { path: "/download-modules", body: [
        { id: "http", lists_files: true, formats: ["adblock"], plugin: false, waiting: null },
        { id: "example_list", lists_files: false, formats: ["plain"], plugin: true, waiting },
      ] },
      { path: "/feed-providers", body: { items: [provider] } },
      { path: "/feed-provider-status", body: { items: [status] } },
      { path: "/feed-providers/gh/status", body: status },
      { path: "/feed-providers/gh/checks", body: { items: [], next_cursor: null } },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
    ]);
    const view = renderLive("/feed-providers/gh/overview");
    const row = await screen.findByRole("row", { name: /Threat Lists/ });
    await waitFor(() => expect(row).toHaveTextContent("Waiting for plugin"));
    const panel = await waitFor(inspectorPanel);
    expect(await within(panel).findByText("Waiting for its plugin")).toBeVisible();
    expect(within(panel).getByText("The plugin \"example_list\" isn't there.")).toBeVisible();
    expect(within(panel).getByRole("button", { name: "Check now" })).toHaveAttribute("aria-disabled", "true");

    fireEvent.click(within(panel).getByRole("tab", { name: "Settings" }));
    expect(await screen.findByText("Plugin settings can't be changed now")).toBeVisible();
    expect(screen.getByText("https://lists.example/a")).toBeVisible();
    expect(screen.queryByRole("textbox", { name: "url" })).toBeNull();
    // Its name can still change.
    expect(screen.getByLabelText("Name")).toBeEnabled();
    view.unmount();
  });

  it("refreshes an observed first background check through completion without WS events and stops polling", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-19T15:05:00Z"));

    const provider = makeProvider();
    let status: ProviderStatus = makeProviderStatus({
      provider: "gh",
      name: "Threat Lists",
      module: "http",
      checking: true,
      last_check: null,
      last_ok: null,
      checks_24h: 0,
      listing: null,
    });
    let checks: ProviderCheckView[] = [];
    let files: ProviderFile[] = [];

    const api = mockApi([
      { path: "/feed-providers", body: { items: [provider] } },
      { path: "/feed-provider-status", body: () => ({ items: [status] }) },
      { path: "/feed-providers/gh/status", body: () => status },
      { path: "/feed-providers/gh/checks", body: () => ({ items: checks, next_cursor: null }) },
      { path: "/feed-providers/gh/listing", body: () => ({ items: files, total: files.length, next_cursor: null, source_version: "1" }) },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
      { path: "/sqs-queues", body: { items: [] } },
    ]);

    renderLive("/feed-providers/gh");

    expect(await screen.findByText("Check in progress")).toBeInTheDocument();
    expect(within(inspectorPanel()).getByText("Checking")).toBeInTheDocument();

    // First check finishes in Core with no WebSocket events.
    const doneAt = "2026-12-19T15:05:03.000Z";
    status = {
      ...status,
      checking: false,
      last_check: doneAt,
      last_ok: doneAt,
      checks_24h: 1,
      listing: { files: 1, whole: true },
    };
    checks = [{ id: 1, t: doneAt, cause: "first", duration_ms: 320, ok: true, error: null }];
    files = [makeProviderFile({ file: "domains/ads.txt", detect_outcome: "detected", detected_format: "domains" })];

    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });

    await waitFor(() => {
      const panel = inspectorPanel();
      expect(within(panel).queryByText("Check in progress")).toBeNull();
      expect(panel.querySelector(".state.green")?.textContent).toBe("Enabled");
      expect(within(panel).getByText("Successful")).toBeInTheDocument();
    });

    const readsAfterDone = api.calls.filter((c) => c.method === "GET" && c.path === "/feed-providers/gh/status").length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(9000);
    });
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/feed-providers/gh/status")).toHaveLength(
      readsAfterDone,
    );

    // Listing refreshed automatically for the newly completed first check.
    fireEvent.click(screen.getByRole("tab", { name: "Files" }));
    expect(await screen.findByText("domains/ads.txt")).toBeInTheDocument();
  });

  it("refreshes a failed observed background check with archive_refusal label and bounds consecutive poll errors", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-19T15:05:00Z"));

    const provider = makeProvider();
    let failStatus = false;
    let status: ProviderStatus = makeProviderStatus({
      provider: "gh",
      name: "Threat Lists",
      module: "http",
      checking: true,
      last_check: "2026-12-19T14:00:00Z",
      last_ok: "2026-12-19T14:00:00Z",
    });
    let checks: ProviderCheckView[] = [
      { id: 10, t: "2026-12-19T14:00:00Z", cause: "trigger", duration_ms: 200, ok: true, error: null },
    ];

    const api = mockApi([
      { path: "/feed-providers", body: { items: [provider] } },
      { path: "/feed-provider-status", body: () => ({ items: [status] }) },
      {
        path: "/feed-providers/gh/status",
        body: () =>
          failStatus
            ? reply(503, { error: { code: "unavailable", message: "Core status unavailable" } })
            : status,
      },
      { path: "/feed-providers/gh/checks", body: () => ({ items: checks, next_cursor: null }) },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
      { path: "/sqs-queues", body: { items: [] } },
    ]);

    renderLive("/feed-providers/gh");
    expect(await screen.findByText("Check in progress")).toBeInTheDocument();

    // Consecutive poll errors stop after 5 attempts rather than polling forever.
    failStatus = true;
    for (let i = 0; i < 8; i++) {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(3000);
      });
    }
    const callsWhenStopped = api.calls.filter(
      (c) => c.method === "GET" && c.path === "/feed-providers/gh/status",
    ).length;
    expect(callsWhenStopped).toBeLessThanOrEqual(7);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(12_000);
    });
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/feed-providers/gh/status")).toHaveLength(
      callsWhenStopped,
    );
    expect(screen.getByText("Could not refresh provider status")).toBeInTheDocument();

    // Recovery settles on a failed check with an archive_refusal label and error message.
    failStatus = false;
    const failedAt = "2026-12-19T15:05:40.000Z";
    status = {
      ...status,
      checking: false,
      last_check: failedAt,
      failing_since: failedAt,
      failures_24h: 1,
    };
    checks = [
      {
        id: 11,
        t: failedAt,
        cause: "trigger",
        duration_ms: 410,
        ok: false,
        error: "archive refused (expanded_too_large): expanded size exceeds 64 MiB limit",
        archive_refusal: "expanded_too_large",
      },
      ...checks,
    ];
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));

    await waitFor(() => {
      const panel = inspectorPanel();
      expect(within(panel).getByText("Failing")).toBeInTheDocument();
      expect(within(panel).getByText("Archive expands too far")).toBeInTheDocument();
      // In the note and in the history of checks.
      expect(within(panel).getAllByText(/expanded size exceeds 64 MiB limit/)).toHaveLength(2);
      expect(within(panel).getByText(/^A check last worked /)).toBeInTheDocument();
    });
  });

  it("says that the lists come from the backup source, and why", async () => {
    const provider = makeProvider();
    const status = makeProviderStatus({
      provider: "gh",
      name: "Threat Lists",
      backup: {
        module: "github",
        location: "https://github.com/example/lists/",
        since: "2026-12-19T10:00:00Z",
        first_error: "GitLab project example/lists not found",
        first_tried: "2026-12-19T14:00:00Z",
      },
    });
    mockApi([
      { path: "/feed-providers", body: { items: [provider] } },
      { path: "/feed-provider-status", body: { items: [status] } },
      { path: "/feed-providers/gh/status", body: status },
      { path: "/feed-providers/gh/checks", body: { items: [], next_cursor: null } },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
    ]);
    renderLive("/feed-providers/gh/overview");
    const panel = await waitFor(inspectorPanel);
    expect(await within(panel).findByText("Lists come from the backup source")).toBeVisible();
    expect(panel).toHaveTextContent("https://github.com/example/lists/");
    expect(panel).toHaveTextContent("GitLab project example/lists not found");
  });

  it("distinguishes failed status reads, recovery, partial listings, single-file providers, and SQS status details", async () => {
    const provider = makeProvider({
      id: "sqs-prov",
      name: "SQS Feed Source",
      trigger: { kind: "sqs", queue: "q-alerts", min_interval: "1m", backstop: "1d" },
    });
    const singleProvider = makeProvider({
      id: "single-http",
      name: "Single File Feed",
      config: { url: "https://example.test/single.txt" },
    });

    let failListStatus = true;
    let failDetailStatus = true;
    const sqsStatus = makeProviderStatus({
      provider: "sqs-prov",
      name: "SQS Feed Source",
      module: "http",
      trigger: "sqs",
      lists_files: true,
      listing: { files: 40, whole: false },
      listing_incomplete: true,
      failures_24h: 2,
      sqs: {
        queue: "q-alerts",
        last_nudge_at: "2026-12-19T14:58:00Z",
        last_nudge_message: "sqs-msg-42",
        queue_status: {
          queue: "q-alerts",
          name: "Threat Alerts Queue",
          polled: true,
          subscribers: ["sqs-prov"],
          alert: false,
          skipped_reason: "No proxy reachable from Core",
          last_error: null,
          last_error_at: null,
          receive_failing_since: null,
          delete_failing_since: null,
          received: 12,
          matched: 10,
          unmatched: 2,
          unreadable: 0,
        },
      },
    });
    const singleStatus = makeProviderStatus({
      provider: "single-http",
      name: "Single File Feed",
      module: "http",
      lists_files: false,
    });

    mockApi([
      { path: "/feed-providers", body: { items: [provider, singleProvider] } },
      {
        path: "/feed-provider-status",
        body: () =>
          failListStatus
            ? reply(503, { error: { code: "unavailable", message: "status list failed" } })
            : { items: [sqsStatus, singleStatus] },
      },
      {
        path: "/feed-providers/sqs-prov/status",
        body: () =>
          failDetailStatus
            ? reply(503, { error: { code: "unavailable", message: "provider status failed" } })
            : sqsStatus,
      },
      { path: "/feed-providers/single-http/status", body: singleStatus },
      { path: "/feed-providers/sqs-prov/checks", body: { items: [], next_cursor: null } },
      { path: "/feed-providers/single-http/checks", body: { items: [], next_cursor: null } },
      { path: "/feed-providers/sqs-prov/listing", body: { items: [], total: 0, next_cursor: null, source_version: "1" } },
      { path: "/feed-providers/single-http/listing", body: { items: [], total: 0, next_cursor: null, source_version: "1" } },
      {
        path: "/sqs-queues",
        body: {
          items: [
            {
              id: "q-alerts",
              name: "Threat Alerts Queue",
              url: "https://sqs.us-east-1.amazonaws.com/123456789012/alerts",
            },
          ],
        },
      },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
    ]);

    // 1) List and Overview during failed status reads must not show green Enabled or 0 failures.
    renderLive("/feed-providers/sqs-prov");
    const table = await screen.findByRole("table", { name: "Feed providers" });
    await waitFor(() => {
      expect(within(table).getAllByText("Status unavailable").length).toBeGreaterThan(0);
    });
    expect(within(table).queryByText("Enabled")).toBeNull();
    expect(screen.getAllByText("Could not load provider status").length).toBeGreaterThan(0);
    expect(screen.getByText("24h failures").closest("div")).toHaveTextContent("Unavailable");

    // 2) Files tab during failed status read must NOT misclaim a single-file provider.
    fireEvent.click(screen.getByRole("tab", { name: "Files" }));
    expect(await screen.findByText(/Whether this provider lists its files could not be verified/)).toBeInTheDocument();
    expect(screen.queryByText("Single-file provider")).toBeNull();

    // 3) Recover status reads -> partial listing warning + SQS status/nudge details appear.
    failListStatus = false;
    failDetailStatus = false;
    const retryButtons = screen.getAllByRole("button", { name: "Retry" });
    for (const btn of retryButtons) fireEvent.click(btn);

    await waitFor(() => {
      const row = within(table).getByText("SQS Feed Source").closest("tr")!;
      expect(within(row).getByText("Enabled")).toBeInTheDocument();
      expect(within(table).queryByText("Status unavailable")).not.toBeInTheDocument();
    });
    expect(await screen.findByText("Partial file listing")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    const panel = inspectorPanel();
    expect(await within(panel).findByText("SQS notifications")).toBeInTheDocument();
    expect(within(panel).getByRole("link", { name: /Threat Alerts Queue/ })).toBeInTheDocument();
    expect(within(panel).getByText("SQS polling skipped")).toBeInTheDocument();
    expect(within(panel).getByText("No proxy reachable from Core")).toBeInTheDocument();
    expect(within(panel).getByText("sqs-msg-42")).toBeInTheDocument();
    expect(within(panel).getByText("24h failures").closest("div")).toHaveTextContent("2");

    // 4) Switch to confirmed single-file provider -> explicitly shows single-file capability.
    fireEvent.click(screen.getByRole("link", { name: "Single File Feed" }));
    fireEvent.click(await screen.findByRole("tab", { name: "Files" }));
    expect(await screen.findByText("Single-file provider")).toBeInTheDocument();
  });

  it.each([
    { outcome: "success" as const },
    { outcome: "failure" as const },
  ])(
    "settles a scheduled Check now early after a source edit ($outcome) without settling on an unrelated earlier run",
    async ({ outcome }) => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      vi.setSystemTime(new Date("2026-12-19T15:05:00Z"));
      const scheduledAt = "2026-12-19T15:15:00.000Z";

      let stored = makeProvider();
      let status: ProviderStatus = makeProviderStatus({
        provider: "gh",
        name: "Threat Lists",
        module: "http",
        last_check: "2026-12-19T15:00:00Z",
        last_ok: "2026-12-19T15:00:00Z",
        next_check: "2026-12-19T16:00:00Z",
      });
      let checks: ProviderCheckView[] = [
        { id: 30, t: "2026-12-19T15:00:00Z", cause: "trigger", duration_ms: 210, ok: true, error: null },
      ];

      mockApi([
        { path: "/feed-providers", body: () => ({ items: [stored] }) },
        { path: "/feed-provider-status", body: () => ({ items: [status] }) },
        { path: "/feed-providers/gh/status", body: () => status },
        { path: "/feed-providers/gh/checks", body: () => ({ items: checks, next_cursor: null }) },
        { path: "/feed-providers/gh/resolved", body: () => ({ stored, effective: stored, revision: "rev-1" }) },
        {
          method: "POST",
          path: "/feed-providers/gh/check",
          status: 202,
          body: () => {
            status = { ...status, next_check: scheduledAt };
            return { result: "scheduled", at: scheduledAt };
          },
        },
        {
          method: "PUT",
          path: "/feed-providers/gh",
          body: (req: { body: unknown }) => {
            stored = req.body as FeedProviderDef;
            status = { ...status, checking: true, next_check: null };
            return stored;
          },
        },
        { path: "/feeds", body: { items: [] } },
        { path: "/bundles", body: { items: [] } },
        { path: "/sqs-queues", body: { items: [] } },
        { path: "/proxies", body: { items: [] } },
        { path: "/secrets", body: { items: [] } },
        { path: "/trust-stores", body: { items: [] } },
      ]);

      renderLive("/feed-providers/gh");
      fireEvent.click(await screen.findByRole("button", { name: "Check now" }));
      expect(await screen.findByRole("status", { name: "Provider check status" })).toHaveTextContent("Check scheduled");

      // An unrelated earlier run finishes before scheduledAt while next_check stays scheduledAt -> must NOT settle.
      status = { ...status, last_check: "2026-12-19T15:05:30.000Z", last_ok: "2026-12-19T15:05:30.000Z" };
      await act(async () => {
        await vi.advanceTimersByTimeAsync(30_000);
      });
      expect(screen.getByRole("status", { name: "Provider check status" })).toHaveTextContent("Check scheduled");
      expect(screen.getByRole("status", { name: "Provider check status" })).not.toHaveTextContent("Check finished");

      // Edit source in Settings -> Core triggers combined check early.
      fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
      const urlInput = await screen.findByLabelText("Download URL");
      fireEvent.change(urlInput, { target: { value: "https://example.test/updated.tar.gz" } });
      fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
      await screen.findByText("Provider saved");

      fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
      await waitFor(() => {
        expect(screen.getByRole("status", { name: "Provider check status" })).toHaveTextContent("Check in progress");
      });

      // Combined check finishes early (15:06:02 < 15:15:00) -> settles immediately without waiting for routine check.
      const earlyDone = "2026-12-19T15:06:02.000Z";
      if (outcome === "success") {
        status = {
          ...status,
          checking: false,
          last_check: earlyDone,
          last_ok: earlyDone,
          next_check: "2026-12-19T16:06:02.000Z",
        };
        checks = [
          { id: 31, t: earlyDone, cause: "check_now", duration_ms: 190, ok: true, error: null },
          ...checks,
        ];
      } else {
        status = {
          ...status,
          checking: false,
          last_check: earlyDone,
          failing_since: earlyDone,
          failures_24h: 1,
          next_check: "2026-12-19T15:07:02.000Z",
        };
        checks = [
          {
            id: 31,
            t: earlyDone,
            cause: "check_now",
            duration_ms: 210,
            ok: false,
            error: "archive refused (unsafe_path): member escapes root",
            archive_refusal: "unsafe_path",
          },
          ...checks,
        ];
      }

      await act(async () => {
        await vi.advanceTimersByTimeAsync(3000);
      });

      await waitFor(() => {
        const box = screen.getByRole("status", { name: "Provider check status" });
        if (outcome === "success") {
          expect(box).toHaveTextContent("Check finished");
        } else {
          expect(box).toHaveTextContent("Check failed");
          expect(box).toHaveTextContent("Unsafe path");
          expect(box).toHaveTextContent("member escapes root");
        }
      });
    },
  );

  it("shows collapsed 24h check history, enforces the 24h cutoff, and pages >10 checks 5 at a time without skips or duplicates", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const now = Date.parse("2026-12-19T15:00:00Z");
    vi.setSystemTime(now);

    const provider = makeProvider();
    const status = makeProviderStatus({
      provider: "gh",
      name: "Threat Lists",
      module: "http",
      last_check: new Date(now - 5 * 60_000).toISOString(),
      last_ok: new Date(now - 5 * 60_000).toISOString(),
    });

    // 15 checks total: id 15 (latest, 5m ago), ids 14..3 (12 earlier checks within 24h), ids 2..1 (past 24h cutoff).
    const allChecks: ProviderCheckView[] = [
      { id: 15, t: new Date(now - 5 * 60_000).toISOString(), cause: "trigger", duration_ms: 100, ok: true, error: null },
      ...Array.from({ length: 12 }, (_, idx) => {
        const id = 14 - idx;
        const hoursAgo = idx + 1;
        return {
          id,
          t: new Date(now - hoursAgo * 3_600_000).toISOString(),
          cause: "trigger",
          duration_ms: 100,
          ok: false,
          error: `check-err-${id}`,
          archive_refusal: id === 9 ? "too_many_members" : null,
        } satisfies ProviderCheckView;
      }),
      {
        id: 2,
        t: new Date(now - 25 * 3_600_000).toISOString(),
        cause: "trigger",
        duration_ms: 100,
        ok: false,
        error: "check-err-2-expired",
      },
      {
        id: 1,
        t: new Date(now - 26 * 3_600_000).toISOString(),
        cause: "trigger",
        duration_ms: 100,
        ok: false,
        error: "check-err-1-expired",
      },
    ];

    mockApi([
      { path: "/feed-providers", body: { items: [provider] } },
      { path: "/feed-provider-status", body: { items: [status] } },
      { path: "/feed-providers/gh/status", body: status },
      {
        path: "/feed-providers/gh/checks",
        body: (req: { query: URLSearchParams }) => {
          const cursor = req.query.get("cursor");
          const limit = Number(req.query.get("limit") ?? 10);
          const startIdx = cursor ? allChecks.findIndex((c) => c.id < Number(cursor)) : 0;
          const slice = startIdx >= 0 ? allChecks.slice(startIdx, startIdx + limit) : [];
          const hasMore = startIdx >= 0 && startIdx + slice.length < allChecks.length;
          return {
            items: slice,
            next_cursor: hasMore ? String(slice.at(-1)?.id) : null,
          };
        },
      },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
      { path: "/sqs-queues", body: { items: [] } },
    ]);

    renderLive("/feed-providers/gh");

    const latestBox = await screen.findByLabelText("Latest check");
    expect(within(latestBox).getByText("Successful")).toBeInTheDocument();

    const summary = screen.getByText("Previous checks");
    const details = summary.closest("details") as HTMLDetailsElement;
    expect(details.open).toBe(false);
    fireEvent.click(summary);

    // Page 1: ids 14, 13, 12, 11, 10
    const list1 = within(details).getByRole("list", { name: "24-hour check history" });
    const seenIds: string[] = [];
    const readPageErrors = (list: HTMLElement) =>
      within(list)
        .getAllByRole("listitem")
        .map((li) => /check-err-\d+/.exec(li.textContent)?.[0] ?? "");

    expect(readPageErrors(list1)).toEqual([
      "check-err-14",
      "check-err-13",
      "check-err-12",
      "check-err-11",
      "check-err-10",
    ]);
    seenIds.push(...readPageErrors(list1));
    expect(within(details).getByRole("button", { name: "Newer checks" })).toBeDisabled();

    // Page 2: crosses the 10-row initial page via cursor, shows ids 9, 8, 7, 6, 5 (and archive_refusal label on id 9).
    fireEvent.click(within(details).getByRole("button", { name: "Earlier checks" }));
    await waitFor(() => {
      expect(readPageErrors(within(details).getByRole("list", { name: "24-hour check history" }))).toEqual([
        "check-err-9",
        "check-err-8",
        "check-err-7",
        "check-err-6",
        "check-err-5",
      ]);
    });
    expect(within(details).getByText("Too many archive members")).toBeInTheDocument();
    seenIds.push(...readPageErrors(within(details).getByRole("list", { name: "24-hour check history" })));

    // Page 3: ids 4, 3 — ids 2 and 1 are excluded by the 24-hour cutoff, and Earlier checks is disabled.
    fireEvent.click(within(details).getByRole("button", { name: "Earlier checks" }));
    await waitFor(() => {
      expect(readPageErrors(within(details).getByRole("list", { name: "24-hour check history" }))).toEqual([
        "check-err-4",
        "check-err-3",
      ]);
    });
    seenIds.push(...readPageErrors(within(details).getByRole("list", { name: "24-hour check history" })));

    expect(seenIds).toEqual([
      "check-err-14",
      "check-err-13",
      "check-err-12",
      "check-err-11",
      "check-err-10",
      "check-err-9",
      "check-err-8",
      "check-err-7",
      "check-err-6",
      "check-err-5",
      "check-err-4",
      "check-err-3",
    ]);
    expect(within(details).queryByText(/check-err-2-expired/)).toBeNull();
    expect(within(details).queryByText(/check-err-1-expired/)).toBeNull();
    expect(within(details).getByRole("button", { name: "Earlier checks" })).toBeDisabled();

    // Navigating back to newer checks returns cleanly to page 2.
    fireEvent.click(within(details).getByRole("button", { name: "Newer checks" }));
    expect(readPageErrors(within(details).getByRole("list", { name: "24-hour check history" }))).toEqual([
      "check-err-9",
      "check-err-8",
      "check-err-7",
      "check-err-6",
      "check-err-5",
    ]);
  });
});
