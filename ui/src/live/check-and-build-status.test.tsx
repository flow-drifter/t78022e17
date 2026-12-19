import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import type { BundleDetail, ProviderCheckView, ProviderStatus } from "@/api/types";
import { jobFrame } from "@/test/events";
import { mockApi } from "@/test/mock-api";
import { openSocket, socket } from "@/test/sockets";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeProviderStatus(overrides: Partial<ProviderStatus> = {}): ProviderStatus {
  return {
    provider: "hagezi",
    name: "HaGeZi",
    module: "github",
    enabled: true,
    trigger: "dynamic",
    checking: false,
    next_check: "2026-12-19T16:00:00Z",
    last_check: "2026-12-19T15:00:00Z",
    last_ok: "2026-12-19T15:00:00Z",
    failing_since: null,
    paused_until: null,
    checks_24h: 3,
    failures_24h: 0,
    k: 1,
    k_choice: null,
    feeds: ["hagezi-pro"],
    lists_files: true,
    listing: { files: 1, whole: true },
    listing_incomplete: false,
    sqs: null,
    nudged_at: null,
    skipped: { provider_cap: 0, install_limit: 0, pending: 0, cap: 50, limit: 200 },
    ...overrides,
  };
}

function makeProviderFixtures(
  statusFn: () => ProviderStatus,
  checksFn: () => ProviderCheckView[],
  postRoute: { status?: number; body: unknown },
) {
  return [
    {
      method: "GET",
      path: "/feed-providers",
      body: {
        items: [
          {
            id: "hagezi",
            name: "HaGeZi",
            module: "github",
            enabled: true,
            config: { owner: "hagezi", repo: "dns-blocklists", branch: "main" },
            trigger: { kind: "dynamic", min_interval: "15m", max_interval: "1d" },
            files: [{ match: "adblock/pro.txt", feed: { format: "adblock" } }],
            exclude: [],
          },
        ],
        next_cursor: null,
      },
    },
    { method: "GET", path: "/feed-provider-status", body: () => ({ items: [statusFn()], next_cursor: null }) },
    { method: "GET", path: "/feed-providers/hagezi/status", body: () => statusFn() },
    { method: "GET", path: "/feed-providers/hagezi/checks", body: () => ({ items: checksFn(), next_cursor: null }) },
    { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
    { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
    {
      method: "POST",
      path: "/feed-providers/hagezi/check",
      status: postRoute.status ?? 202,
      body: postRoute.body,
    },
  ];
}

function makeBundleBase(overrides: Partial<BundleDetail> = {}): BundleDetail {
  return {
    bundle: "block-common",
    purpose: "block",
    status: "ok",
    error: null,
    failed_at: null,
    attempt: 4,
    building: false,
    head: "aaaa1111222233334444",
    built_at: "2026-12-19T14:00:00Z",
    feed_runs: {},
    behind_feeds: [],
    stats: { duration_ms: 900 },
    compiled_totals: {
      dns_keys: 120,
      hot_keys: 120,
      cold_keys: 0,
      wildcard_patterns: 0,
      regex_patterns: 0,
      rich_rules: 0,
      ip_runs: 0,
      browser_rules: 0,
      suricata_signatures: 0,
    },
    previous: "version",
    browser_list: null,
    rules_file: null,
    suricata_rules_file: null,
    suricata_rules_stats: null,
    open_alerts: 0,
    shards: [],
    ip_shards: [],
    edges: {},
    dry_run: null,
    safety_checks: [],
    ...overrides,
  };
}

describe("live provider check and bundle build status reporting (#1092)", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("reports a scheduled provider check with its scheduled time and shows the eventual result without manual refresh", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-19T15:05:00Z"));
    const scheduledAt = "2026-12-19T15:15:00.000Z";

    let status = makeProviderStatus({
      last_check: "2026-12-19T15:00:00Z",
      last_ok: "2026-12-19T15:00:00Z",
      next_check: "2026-12-19T16:00:00Z",
    });
    let checks: ProviderCheckView[] = [
      { id: 10, t: "2026-12-19T15:00:00Z", cause: "trigger", duration_ms: 420, ok: true, error: null },
    ];

    const api = mockApi(
      makeProviderFixtures(
        () => status,
        () => checks,
        {
          status: 202,
          body: () => {
            status = { ...status, next_check: scheduledAt };
            return { result: "scheduled", at: scheduledAt };
          },
        },
      ),
    );

    renderLive("/providers/hagezi");
    const checkBtn = await screen.findByRole("button", { name: "Check now" });
    await screen.findByText("Successful");

    fireEvent.click(checkBtn);

    const statusBox = await screen.findByRole("status", { name: "Provider check status" });
    expect(statusBox).toHaveTextContent("Check scheduled");
    expect(statusBox).not.toHaveTextContent("Check in progress");
    expect(statusBox).not.toHaveTextContent("Check finished");
    expect(statusBox.querySelector(`time[datetime="${scheduledAt}"]`)).not.toBeNull();
    expect(screen.queryByText("Provider check started")).toBeNull();
    expect(screen.getByText(/Provider check scheduled for/)).toBeInTheDocument();

    // Before the scheduled time arrives, no spurious background polling runs.
    const readsBeforeDue = api.calls.filter((c) => c.method === "GET" && c.path === "/feed-providers/hagezi/status").length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5 * 60_000);
    });
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/feed-providers/hagezi/status").length).toBe(
      readsBeforeDue,
    );
    expect(screen.getByRole("status", { name: "Provider check status" })).toHaveTextContent("Check scheduled");

    // When the scheduled time arrives, Core starts the check -> UI transitions to work in progress.
    status = { ...status, checking: true };
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5 * 60_000);
    });
    await waitFor(() => {
      expect(screen.getByRole("status", { name: "Provider check status" })).toHaveTextContent("Check in progress");
      expect(screen.getByRole("status", { name: "Provider check status" })).toHaveTextContent(
        "The scheduled check is running now.",
      );
    });

    // When the check fails, the failure and new check history appear without manual refresh and polling stops.
    const completedAt = "2026-12-19T15:15:02.000Z";
    status = {
      ...status,
      checking: false,
      last_check: completedAt,
      failing_since: completedAt,
      failures_24h: 1,
    };
    checks = [
      { id: 11, t: completedAt, cause: "check_now", duration_ms: 850, ok: false, error: "upstream 502 Bad Gateway" },
      ...checks,
    ];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    await waitFor(() => {
      const box = screen.getByRole("status", { name: "Provider check status" });
      expect(box).toHaveTextContent("Check failed");
      expect(box).toHaveTextContent("upstream 502 Bad Gateway");
    });
    expect(await screen.findByText("Failed")).toBeInTheDocument();

    const readsAfterDone = api.calls.filter((c) => c.method === "GET" && c.path === "/feed-providers/hagezi/status").length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(9000);
    });
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/feed-providers/hagezi/status").length).toBe(
      readsAfterDone,
    );
  });

  it("queues a provider check while one is running, keeps queued distinct from in progress, and shows completion automatically", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let status = makeProviderStatus({
      checking: true,
      last_check: "2026-12-19T15:00:00Z",
      last_ok: "2026-12-19T15:00:00Z",
    });
    let checks: ProviderCheckView[] = [
      { id: 20, t: "2026-12-19T15:00:00Z", cause: "trigger", duration_ms: 300, ok: true, error: null },
    ];

    const api = mockApi(
      makeProviderFixtures(
        () => status,
        () => checks,
        { status: 202, body: { result: "queued", at: null } },
      ),
    );

    renderLive("/providers/hagezi");
    const checkBtn = await screen.findByRole("button", { name: "Check now" });
    expect(checkBtn).not.toBeDisabled();
    await screen.findByText("Successful");

    fireEvent.click(checkBtn);

    const statusBox = await screen.findByRole("status", { name: "Provider check status" });
    expect(statusBox).toHaveTextContent("Check queued");
    expect(statusBox).toHaveTextContent("A check is already running. Another check is queued to run when it finishes.");
    expect(statusBox).not.toHaveTextContent("Check in progress");
    expect(statusBox).not.toHaveTextContent("Check finished");
    expect(screen.queryByText("Provider check started")).toBeNull();
    expect(screen.getByText("Provider check queued behind the running check")).toBeInTheDocument();

    // First running check completes and hands off atomically to the queued check (last_check advances while checking stays true).
    status = { ...status, checking: true, last_check: "2026-12-19T15:01:00Z", last_ok: "2026-12-19T15:01:00Z" };
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    await waitFor(() => {
      const box = screen.getByRole("status", { name: "Provider check status" });
      expect(box).toHaveTextContent("Check in progress");
      expect(box).toHaveTextContent("The queued check is running now.");
    });

    // Queued check finishes -> UI reflects completion and refreshes recent checks without manual refresh.
    const secondDone = "2026-12-19T15:02:00Z";
    status = { ...status, checking: false, last_check: secondDone, last_ok: secondDone, checks_24h: 5 };
    checks = [
      { id: 22, t: secondDone, cause: "check_now", duration_ms: 510, ok: true, error: null },
      { id: 21, t: "2026-12-19T15:01:00Z", cause: "trigger", duration_ms: 480, ok: true, error: null },
      ...checks,
    ];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    await waitFor(() => {
      expect(screen.getByRole("status", { name: "Provider check status" })).toHaveTextContent("Check finished");
    });
    await waitFor(() => {
      expect(screen.getAllByText("Successful")).toHaveLength(3);
    });

    const readsAfterDone = api.calls.filter((c) => c.method === "GET" && c.path === "/feed-providers/hagezi/status").length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(6000);
    });
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/feed-providers/hagezi/status").length).toBe(
      readsAfterDone,
    );
  });

  it("moves a queued check deferred by min_interval to scheduled instead of reporting the running check as finished", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-19T15:05:00Z"));
    const runningFinishedAt = "2026-12-19T15:05:05.000Z";
    const deferredUntil = "2026-12-19T15:20:05.000Z";

    let status = makeProviderStatus({
      checking: true,
      last_check: "2026-12-19T14:50:00Z",
      last_ok: "2026-12-19T14:50:00Z",
    });
    let checks: ProviderCheckView[] = [
      { id: 40, t: "2026-12-19T14:50:00Z", cause: "trigger", duration_ms: 300, ok: true, error: null },
    ];

    mockApi(
      makeProviderFixtures(
        () => status,
        () => checks,
        { status: 202, body: { result: "queued", at: null } },
      ),
    );

    renderLive("/providers/hagezi");
    const checkBtn = await screen.findByRole("button", { name: "Check now" });
    await screen.findByText("Successful");

    fireEvent.click(checkBtn);
    expect(await screen.findByRole("status", { name: "Provider check status" })).toHaveTextContent("Check queued");

    // Running check finishes and fails; Core defers the queued check to next_check = L1 + 15m.
    status = {
      ...status,
      checking: false,
      last_check: runningFinishedAt,
      failing_since: runningFinishedAt,
      next_check: deferredUntil,
    };
    checks = [
      { id: 41, t: runningFinishedAt, cause: "trigger", duration_ms: 400, ok: false, error: "transient error" },
      ...checks,
    ];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    await waitFor(() => {
      const box = screen.getByRole("status", { name: "Provider check status" });
      expect(box).toHaveTextContent("Check scheduled");
      expect(box).not.toHaveTextContent("Check finished");
      expect(box).not.toHaveTextContent("Check failed");
      expect(box.querySelector(`time[datetime="${deferredUntil}"]`)).not.toBeNull();
    });

    // At the deferred time, the queued check runs and succeeds -> settles with Check 2's ok result (not Check 1's error).
    const queuedDoneAt = "2026-12-19T15:20:06.000Z";
    status = {
      ...status,
      checking: false,
      last_check: queuedDoneAt,
      last_ok: queuedDoneAt,
      failing_since: null,
      next_check: "2026-12-19T16:20:06.000Z",
    };
    checks = [
      { id: 42, t: queuedDoneAt, cause: "check_now", duration_ms: 310, ok: true, error: null },
      ...checks,
    ];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15 * 60_000 + 5000);
    });
    await waitFor(() => {
      const box = screen.getByRole("status", { name: "Provider check status" });
      expect(box).toHaveTextContent("Check finished");
      expect(box).not.toHaveTextContent("transient error");
    });
  });

  it("ignores stale cached status when a check is scheduled or queued after an unobserved prior check", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-19T15:05:00Z"));
    const scheduledAt = "2026-12-19T15:17:00.000Z";

    // Initial cache has 14:45; Core silently ran a check at 15:02 before the user clicked Check now.
    let status = makeProviderStatus({
      checking: false,
      last_check: "2026-12-19T14:45:00Z",
      last_ok: "2026-12-19T14:45:00Z",
    });
    const checks: ProviderCheckView[] = [
      { id: 50, t: "2026-12-19T14:45:00Z", cause: "trigger", duration_ms: 200, ok: true, error: null },
    ];
    let postBody: unknown = { result: "scheduled", at: scheduledAt };

    mockApi(
      makeProviderFixtures(
        () => status,
        () => checks,
        {
          status: 202,
          body: () => postBody,
        },
      ),
    );

    renderLive("/providers/hagezi");
    const checkBtn = await screen.findByRole("button", { name: "Check now" });
    await screen.findByText("Successful");

    // Core already has last_check 15:02 (newer than cache 14:45) and schedules Check now for 15:17.
    status = { ...status, checking: false, last_check: "2026-12-19T15:02:00Z", last_ok: "2026-12-19T15:02:00Z", next_check: scheduledAt };
    fireEvent.click(checkBtn);

    await waitFor(() => {
      const box = screen.getByRole("status", { name: "Provider check status" });
      expect(box).toHaveTextContent("Check scheduled");
      expect(box).not.toHaveTextContent("Check finished");
    });

    // Now test queued with stale cache: Core already has last_check 15:10 while a check is running.
    status = { ...status, checking: true, last_check: "2026-12-19T15:10:00Z", last_ok: "2026-12-19T15:10:00Z" };
    postBody = { result: "queued", at: null };
    fireEvent.click(checkBtn);

    await waitFor(() => {
      const box = screen.getByRole("status", { name: "Provider check status" });
      expect(box).toHaveTextContent("Check queued");
      expect(box).not.toHaveTextContent("Check in progress");
    });
  });

  it("tracks a started provider check through deferral and completion without claiming completion before recording", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-19T15:05:00Z"));
    const retryAt = "2026-12-19T15:06:00.000Z";

    let status = makeProviderStatus({
      checking: false,
      last_check: "2026-12-19T14:00:00Z",
      last_ok: "2026-12-19T14:00:00Z",
    });
    let checks: ProviderCheckView[] = [
      { id: 60, t: "2026-12-19T14:00:00Z", cause: "trigger", duration_ms: 200, ok: true, error: null },
    ];

    mockApi(
      makeProviderFixtures(
        () => status,
        () => checks,
        {
          status: 202,
          body: () => {
            status = { ...status, checking: true };
            return { result: "started", at: null };
          },
        },
      ),
    );

    renderLive("/providers/hagezi");
    const checkBtn = await screen.findByRole("button", { name: "Check now" });
    await screen.findByText("Successful");

    fireEvent.click(checkBtn);
    await waitFor(() => {
      const box = screen.getByRole("status", { name: "Provider check status" });
      expect(box).toHaveTextContent("Check in progress");
      expect(box).toHaveTextContent("Checking this provider for new files and updates now.");
    });
    expect(screen.getByText("Provider check started")).toBeInTheDocument();

    // Core ends the started check early without recording (e.g. light lane full -> retry_at) and sets next_check.
    status = { ...status, checking: false, next_check: retryAt };
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    await waitFor(() => {
      const box = screen.getByRole("status", { name: "Provider check status" });
      expect(box).toHaveTextContent("Check scheduled");
      expect(box).not.toHaveTextContent("Check finished");
      expect(box.querySelector(`time[datetime="${retryAt}"]`)).not.toBeNull();
    });

    // At retry time, Core completes and records the check.
    const finishedAt = "2026-12-19T15:06:01.000Z";
    status = { ...status, checking: false, last_check: finishedAt, last_ok: finishedAt, next_check: "2026-12-19T16:06:01.000Z" };
    checks = [{ id: 61, t: finishedAt, cause: "check_now", duration_ms: 250, ok: true, error: null }, ...checks];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });
    await waitFor(() => {
      expect(screen.getByRole("status", { name: "Provider check status" })).toHaveTextContent("Check finished");
    });
  });

  it("keeps rejected provider check requests as errors without announcing acceptance", async () => {
    const status = makeProviderStatus();
    mockApi(
      makeProviderFixtures(
        () => status,
        () => [],
        { status: 409, body: { error: { code: "conflict", message: "the feed provider is disabled" } } },
      ),
    );

    renderLive("/providers/hagezi");
    const checkBtn = await screen.findByRole("button", { name: "Check now" });
    fireEvent.click(checkBtn);

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Could not start check");
    expect(alert).toHaveTextContent("the feed provider is disabled");
    expect(screen.queryByRole("status", { name: "Provider check status" })).toBeNull();
    expect(screen.queryByText(/Provider check (started|queued|scheduled)/)).toBeNull();
  });

  it("keeps a queued bundle build distinct from in progress and finished across delayed WebSocket events", async () => {
    let detail = makeBundleBase({ attempt: 4, building: false, head: "aaaa111122223333" });

    mockApi([
      {
        method: "GET",
        path: "/bundles",
        body: { items: [{ id: "block-common", name: "Common block", purpose: "block", feeds: [] }], next_cursor: null },
      },
      { method: "GET", path: "/bundle-status", body: () => [detail] },
      { method: "GET", path: "/bundles/block-common/status", body: () => detail },
      { method: "GET", path: "/bundles/block-common/safety-findings", body: { alerts: [], findings: { items: [], next_cursor: null }, counts: { warn: 0, allow: 0, complete: true } } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => {
          const attempt = detail.attempt;
          detail = { ...detail, building: true };
          return { bundle: "block-common", queued: true, attempt };
        },
      },
    ]);

    renderLive("/bundles/block-common");
    const buildBtn = await screen.findByRole("button", { name: "Build now" });
    await screen.findByText("aaaa111122223333");
    openSocket();

    fireEvent.click(buildBtn);

    const statusBox = await screen.findByRole("status", { name: "Bundle build status" });
    expect(statusBox).toHaveTextContent("Build queued");
    expect(statusBox).toHaveTextContent("Build request accepted and waiting for its turn.");
    expect(statusBox).not.toHaveTextContent("Build in progress");
    expect(statusBox).not.toHaveTextContent("Build finished");
    expect(screen.queryByText("Bundle build started")).toBeNull();
    expect(screen.getByText("Bundle build queued")).toBeInTheDocument();
    expect(screen.getByText("Queued")).toBeInTheDocument();

    // An earlier build ends and bumps attempt while Core keeps `building: true` for our queued follow-up.
    act(() => socket().emit(jobFrame("bundle_build", "block-common", "start")));
    await waitFor(() => {
      expect(screen.getByRole("status", { name: "Bundle build status" })).toHaveTextContent("Build in progress");
    });
    detail = { ...detail, building: true, attempt: 5 };
    act(() => socket().emit(jobFrame("bundle_build", "block-common", "end", { ms: 1200 })));
    await waitFor(() => {
      expect(screen.getByRole("status", { name: "Bundle build status" })).toHaveTextContent("Build queued");
    });

    // Our requested build starts and then finishes.
    act(() => socket().emit(jobFrame("bundle_build", "block-common", "start")));
    await waitFor(() => {
      expect(screen.getByRole("status", { name: "Bundle build status" })).toHaveTextContent("Build in progress");
    });

    detail = {
      ...detail,
      building: false,
      status: "ok",
      attempt: 6,
      head: "bbbb999988887777",
      built_at: "2026-12-19T15:20:00Z",
      stats: { duration_ms: 1500 },
    };
    act(() => socket().emit(jobFrame("bundle_build", "block-common", "end", { ms: 1500 })));

    await waitFor(() => {
      const box = screen.getByRole("status", { name: "Bundle build status" });
      expect(box).toHaveTextContent("Build finished");
      expect(box).toHaveTextContent("Bundle build completed in 2 s.");
    });
    expect(await screen.findByText("bbbb999988887777")).toBeInTheDocument();

    // A later unrelated build failing does not overwrite how our requested build ended.
    detail = { ...detail, building: false, status: "failed", attempt: 7, error: "disk full" };
    act(() => socket().emit(jobFrame("bundle_build", "block-common", "end", { outcome: "failed", ms: 400 })));
    await waitFor(() => {
      expect(screen.getByText("Last build error")).toBeInTheDocument();
    });
    expect(screen.getByRole("status", { name: "Bundle build status" })).toHaveTextContent("Build finished");
  });

  it("polls a delayed bundle build while the event socket is closed and stops polling after completion", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let detail = makeBundleBase({ attempt: 1, building: false, head: "1111222233334444" });
    const api = mockApi([
      {
        method: "GET",
        path: "/bundles",
        body: { items: [{ id: "block-common", name: "Common block", purpose: "block", feeds: [] }], next_cursor: null },
      },
      { method: "GET", path: "/bundle-status", body: () => [detail] },
      { method: "GET", path: "/bundles/block-common/status", body: () => detail },
      { method: "GET", path: "/bundles/block-common/safety-findings", body: { alerts: [], findings: { items: [], next_cursor: null }, counts: { warn: 0, allow: 0, complete: true } } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => {
          const attempt = detail.attempt;
          detail = { ...detail, building: true };
          return { bundle: "block-common", queued: true, attempt };
        },
      },
    ]);

    renderLive("/bundles/block-common");
    const buildBtn = await screen.findByRole("button", { name: "Build now" });
    await screen.findByText("1111222233334444");
    // Event socket intentionally left closed.
    fireEvent.click(buildBtn);

    const statusBox = await screen.findByRole("status", { name: "Bundle build status" });
    expect(statusBox).toHaveTextContent("Build queued");
    expect(screen.getByText("Queued")).toBeInTheDocument();

    detail = {
      ...detail,
      building: false,
      status: "ok",
      attempt: 2,
      head: "cccc555566667777",
      built_at: "2026-12-19T15:25:00Z",
      stats: { duration_ms: 1500 },
    };
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });

    await waitFor(() => {
      const box = screen.getByRole("status", { name: "Bundle build status" });
      expect(box).toHaveTextContent("Build finished");
      expect(box).toHaveTextContent("Bundle build completed in 2 s.");
    });
    expect(await screen.findByText("cccc555566667777")).toBeInTheDocument();

    const readsAfterDone = api.calls.filter((c) => c.method === "GET" && c.path === "/bundles/block-common/status").length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(9000);
    });
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/bundles/block-common/status").length).toBe(
      readsAfterDone,
    );
  });

  it("handles a scheduled check without a timestamp and a fast build that finishes before the response returns", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let providerStatus = makeProviderStatus({
      last_check: "2026-12-19T15:00:00Z",
      last_ok: "2026-12-19T15:00:00Z",
    });
    let checks: ProviderCheckView[] = [
      { id: 30, t: "2026-12-19T15:00:00Z", cause: "trigger", duration_ms: 200, ok: true, error: null },
    ];
    mockApi(
      makeProviderFixtures(
        () => providerStatus,
        () => checks,
        { status: 202, body: { result: "scheduled", at: null } },
      ),
    );

    const providerView = renderLive("/providers/hagezi");
    const checkBtn = await screen.findByRole("button", { name: "Check now" });
    await screen.findByText("Successful");

    fireEvent.click(checkBtn);
    const checkBox = await screen.findByRole("status", { name: "Provider check status" });
    expect(checkBox).toHaveTextContent("Check scheduled");
    expect(checkBox).toHaveTextContent("Scheduled to run once the minimum interval or provider cooldown ends.");
    expect(screen.getByText("Provider check scheduled")).toBeInTheDocument();

    // Check completes directly between polls without ever exposing checking=true.
    const nextAt = "2026-12-19T15:05:00Z";
    providerStatus = { ...providerStatus, checking: false, last_check: nextAt, last_ok: nextAt };
    checks = [{ id: 31, t: nextAt, cause: "check_now", duration_ms: 150, ok: true, error: null }, ...checks];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    await waitFor(() => {
      expect(screen.getByRole("status", { name: "Provider check status" })).toHaveTextContent("Check finished");
    });
    providerView.unmount();

    // Fast bundle build that finishes on Core before POST /build even answers.
    let detail = makeBundleBase({ attempt: 7, building: false, head: "dddd111122223333" });
    mockApi([
      {
        method: "GET",
        path: "/bundles",
        body: { items: [{ id: "block-common", name: "Common block", purpose: "block", feeds: [] }], next_cursor: null },
      },
      { method: "GET", path: "/bundle-status", body: () => [detail] },
      { method: "GET", path: "/bundles/block-common/status", body: () => detail },
      { method: "GET", path: "/bundles/block-common/safety-findings", body: { alerts: [], findings: { items: [], next_cursor: null }, counts: { warn: 0, allow: 0, complete: true } } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => {
          const priorAttempt = detail.attempt;
          detail = {
            ...detail,
            building: false,
            attempt: priorAttempt + 1,
            head: "eeee999988887777",
            stats: { duration_ms: 400 },
          };
          return { bundle: "block-common", queued: true, attempt: priorAttempt };
        },
      },
    ]);

    renderLive("/bundles/block-common");
    const buildBtn = await screen.findByRole("button", { name: "Build now" });
    await screen.findByText("dddd111122223333");
    openSocket();

    fireEvent.click(buildBtn);
    await waitFor(() => {
      const box = screen.getByRole("status", { name: "Bundle build status" });
      expect(box).toHaveTextContent("Build finished");
      expect(box).toHaveTextContent("Bundle build completed in 400 ms.");
    });
    expect(await screen.findByText("eeee999988887777")).toBeInTheDocument();
  });

  it("reports a failed bundle build without manual refresh even when repeating the same failure error", async () => {
    let detail = makeBundleBase({
      status: "failed",
      error: "out of memory",
      attempt: 2,
      building: false,
      previous: "version",
    });

    mockApi([
      {
        method: "GET",
        path: "/bundles",
        body: { items: [{ id: "block-common", name: "Common block", purpose: "block", feeds: [] }], next_cursor: null },
      },
      { method: "GET", path: "/bundle-status", body: () => [detail] },
      { method: "GET", path: "/bundles/block-common/status", body: () => detail },
      { method: "GET", path: "/bundles/block-common/safety-findings", body: { alerts: [], findings: { items: [], next_cursor: null }, counts: { warn: 0, allow: 0, complete: true } } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => {
          const attempt = detail.attempt;
          detail = { ...detail, building: true };
          return { bundle: "block-common", queued: true, attempt };
        },
      },
    ]);

    renderLive("/bundles/block-common");
    const buildBtn = await screen.findByRole("button", { name: "Build now" });
    await screen.findByText("Last build error");
    openSocket();

    fireEvent.click(buildBtn);
    expect(await screen.findByRole("status", { name: "Bundle build status" })).toHaveTextContent("Build queued");

    // Build fails again with the exact same error string; attempt increments from 2 to 3.
    detail = { ...detail, building: false, status: "failed", attempt: 3, error: "out of memory", previous: "version" };
    act(() => socket().emit(jobFrame("bundle_build", "block-common", "end", { outcome: "failed", ms: 600 })));

    await waitFor(() => {
      const box = screen.getByRole("status", { name: "Bundle build status" });
      expect(box).toHaveTextContent("Build failed");
      expect(box).toHaveTextContent("out of memory");
      expect(box).toHaveTextContent("The previous build is retained. Newer feed content is not delivered.");
    });
    expect(screen.queryByText("Last build error")).toBeNull();

    // Dismissing the build result restores the persistent "Last build error" note.
    fireEvent.click(within(screen.getByRole("status", { name: "Bundle build status" })).getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByRole("status", { name: "Bundle build status" })).toBeNull();
    expect(screen.getByText("Last build error")).toBeInTheDocument();
  });

  it("keeps rejected bundle build requests as errors without showing queued progress", async () => {
    const detail = makeBundleBase({ attempt: 1, building: false });
    mockApi([
      {
        method: "GET",
        path: "/bundles",
        body: { items: [{ id: "block-common", name: "Common block", purpose: "block", feeds: [] }], next_cursor: null },
      },
      { method: "GET", path: "/bundle-status", body: [detail] },
      { method: "GET", path: "/bundles/block-common/status", body: detail },
      { method: "GET", path: "/bundles/block-common/safety-findings", body: { alerts: [], findings: { items: [], next_cursor: null }, counts: { warn: 0, allow: 0, complete: true } } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 503,
        body: { error: { code: "busy", message: "the heavy lane is full" } },
      },
    ]);

    renderLive("/bundles/block-common");
    const buildBtn = await screen.findByRole("button", { name: "Build now" });
    openSocket();

    fireEvent.click(buildBtn);

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Could not start build");
    expect(alert).toHaveTextContent("the heavy lane is full");
    expect(screen.queryByRole("status", { name: "Bundle build status" })).toBeNull();
    expect(screen.queryByText(/Bundle build (started|queued)/)).toBeNull();

    // Unrelated job events after a rejected request do not resurrect a progress banner.
    act(() => socket().emit(jobFrame("bundle_build", "block-common", "start")));
    expect(screen.queryByRole("status", { name: "Bundle build status" })).toBeNull();
  });
});
