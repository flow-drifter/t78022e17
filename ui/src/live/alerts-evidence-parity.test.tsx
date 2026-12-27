import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as http from "@/api/http";
import { qk } from "@/api/queries/keys";
import type { EdgeView, EvidenceAnswer, EvidenceRecord, EvidenceView, KnownDevice } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { captureDownloads } from "@/test/downloads";
import { alertFrame, feedRunFrame } from "@/test/events";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { bundleStep, checkRoute, nameCheck } from "@/test/name-check";
import { openSocket, socket } from "@/test/sockets";
import { evidenceNeedsFullReconcile, joinEvidencePage } from "./alert-evidence";
import { LiveApp } from "./app";
import { makeEdgeStatus } from "./clients-test-fixtures";
import { resolveVerifiedDeviceTarget } from "./unifi-identity";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeEvidenceCopy(overrides: Partial<EvidenceRecord> & { id: string }): EvidenceRecord {
  return {
    ts: "2026-12-18T13:41:54Z",
    edge: "e-home",
    boot: "b-1",
    seq: 1,
    listener: "lan-dns",
    proto: "udp",
    source_addr: "192.0.2.21",
    device: "02:11:22:33:44:55",
    device_id: "dev-tablet",
    qname: "sub.malware.example",
    qtype: "A",
    rcode: "NXDOMAIN",
    decision: "block",
    answers: [],
    cname: [],
    targets: [],
    tc: false,
    do: false,
    truncated: false,
    answer_missing: false,
    incomplete: false,
    cold_unchecked: [],
    lookups: [],
    profile: "kids",
    selected: "group_profile",
    refusal: null,
    assignment: "asgn-1",
    response: "AAABAAABAAAAAAA=",
    response_decoded: {
      id: 1,
      rcode: "NXDOMAIN",
      flags: ["qr"],
      complete: true,
      question: [],
      answer: [],
      authority: [],
      additional: [],
    },
    ...overrides,
  };
}

function makeLogDetail(id: string, qname = "sub.malware.example") {
  return {
    id,
    ts: "2026-12-18T13:41:54Z",
    edge: "e-home",
    boot: "b-1",
    seq: 1,
    listener: "lan-dns",
    proto: "udp",
    source_addr: "192.0.2.21",
    device: "02:11:22:33:44:55",
    device_id: "dev-tablet",
    qname,
    qtype: "A",
    rcode: "NXDOMAIN",
    decision: "block",
    answers: [],
    cname: [],
    targets: [],
    tc: false,
    do: false,
    truncated: false,
    answer_missing: false,
    incomplete: false,
    cold_unchecked: [],
    lookups: [],
    context: {
      profile_selection: { reason: null, listener: "lan-dns" },
      policy: {},
    },
    response: { records: [], decoded: null },
    answer: { records: [], decoded: null },
  };
}

function makeEvidencePage(overrides: Partial<EvidenceView> = {}): EvidenceView {
  return {
    items: [],
    answers: [],
    counts: {},
    examples: [],
    incomplete: false,
    next_cursor: null,
    rule: null,
    total: 0,
    ...overrides,
  };
}

function makeAnswer(answerId: string, record: string): EvidenceAnswer {
  return {
    answer_id: answerId,
    source: "log",
    wire: "AAABAAABAAAAAAA=",
    records: [record],
    decoded: null,
  };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("alert replay links and verified retention (#1206)", () => {
  it("treats day-1 answer with day-2 retention and day-6 detection as expired, handles pending/failed coverage with retry, and verifies record retention", async () => {
    const retroAlert = {
      id: 601,
      kind: "category_answered",
      dedupe_key: "category_answered:retro:e-home:malware.example",
      title: "Retroactive match for sub.malware.example",
      type: "security",
      area: "traffic",
      severity: "critical",
      edge: "e-home",
      bundle: null,
      feed: "threat-feed",
      feed_provider: null,
      first_seen: "2026-12-06T10:00:00Z",
      last_seen: "2026-12-06T10:05:00Z",
      count: 1,
      state: "open",
      resolved_by_hand: false,
      details: {
        source: "feed",
        feed: "threat-feed",
        name: "sub.malware.example",
        domain: "malware.example",
        edge: "e-home",
        device: "02:11:22:33:44:55",
        answered_at: "2026-12-01T10:00:00Z",
        record: "rec-day1",
      },
    };

    let coverageAttempt = 0;
    let releasePendingCoverage: ((v: unknown) => void) | null = null;
    let recordStatus: "fail" | "expired" | "ok" = "fail";

    mockApi([
      {
        method: "GET",
        path: "/coverage",
        refuses: true,
        body: () => {
          coverageAttempt++;
          if (coverageAttempt === 1) {
            return new Promise((resolve) => {
              releasePendingCoverage = resolve;
            });
          }
          if (coverageAttempt === 2) {
            return reply(503, { error: { code: "unavailable", message: "coverage store busy" } });
          }
          return {
            query_logs: { retained_from: "2026-12-02T00:00:00Z", retention_s: 86400 * 5, sample_s: null },
            dnssec_results: { retained_from: "2026-12-02T00:00:00Z", retention_s: 86400 * 5, sample_s: null },
            metrics: { retained_from: "2026-12-01T00:00:00Z", retention_s: 86400 * 30, sample_s: 300 },
            alerts: { retained_from: null, retention_s: null, sample_s: null },
          };
        },
      },
      { method: "GET", path: "/alerts", body: { items: [retroAlert], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/601",
        body: {
          alert: retroAlert,
          device_id: "dev-tablet",
          device_context: null,
          history: [
            { at: "2026-12-06T10:00:00Z", change: "raised", detail: { record: "rec-day1" } },
          ],
          history_dropped: 0,
        },
      },
      {
        method: "GET",
        path: "/logs/rec-day1",
        refuses: true,
        body: () => {
          if (recordStatus === "fail") {
            return reply(503, { error: { code: "unavailable", message: "log reader temporarily unavailable" } });
          }
          if (recordStatus === "expired") {
            return reply(404, { error: { code: "not_found", message: "expired" } });
          }
          return makeLogDetail("rec-day1", "sub.malware.example");
        },
      },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [{ id: "e-home", name: "Home gateway", status: { edge: "e-home", online: true, last_seen: "2026-12-06T10:05:00Z", conditions: [] } }],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/alerts/601");

    // 1. Pending coverage does not fall through to "Exact interval replay".
    expect(await screen.findByText("Checking query log retention…")).toBeInTheDocument();
    expect(screen.queryByText("Exact interval replay")).not.toBeInTheDocument();
    // Failed record check warns with Retry and never claims Verified query record.
    expect(await screen.findByText("Could not verify recorded query")).toBeInTheDocument();
    expect(screen.queryByText("Verified query record")).not.toBeInTheDocument();

    // 2. Coverage failure shows warning + Retry and keeps unscoped searches available.
    act(() => {
      releasePendingCoverage?.(reply(503, { error: { code: "unavailable", message: "coverage store busy" } }));
    });
    expect(await screen.findByText("Could not check query log retention")).toBeInTheDocument();
    const unavailableLink = await screen.findByRole("link", { name: /Open in Queries · sub\[\.\]malware\[\.\]example/i });
    expect(unavailableLink.getAttribute("href")).not.toContain("from=");
    expect(unavailableLink.textContent).toContain("Retention unavailable");

    // 3. Retry coverage (attempt 2 fails, attempt 3 succeeds with day-2 retention) -> day-1 answer is EXPIRED.
    const coverageNote = screen.getByText("Could not check query log retention").closest(".note") as HTMLElement;
    fireEvent.click(within(coverageNote).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(coverageAttempt).toBe(2));
    fireEvent.click(within(coverageNote).getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Original query interval expired")).toBeInTheDocument();
    const expiredLink = screen.getByRole("link", { name: /Open in Queries · sub\[\.\]malware\[\.\]example/i });
    expect(expiredLink.getAttribute("href")).not.toContain("from=");
    expect(expiredLink.getAttribute("href")).not.toContain("to=");
    expect(expiredLink.textContent).toContain("Recent retained queries");

    // 4. Retry record verification when 404 -> explicit expired note + independent Recorded evidence link.
    recordStatus = "expired";
    const recordNote = screen.getByText("Could not verify recorded query").closest(".note") as HTMLElement;
    fireEvent.click(within(recordNote).getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Recorded query expired from query log")).toBeInTheDocument();
    const evLink = screen.getByRole("link", { name: /Open preserved copy in Recorded evidence/i });
    expect(evLink).toHaveAttribute("href", "/alerts/601/evidence/rec-day1");
    expect(screen.queryByRole("link", { name: /Recorded query ·/i })).not.toBeInTheDocument();
  });

  it("shows History tab query check failure with Retry and keeps verified record link when unrecorded_answers > 0", async () => {
    const alert = {
      id: 604,
      kind: "category_answered",
      dedupe_key: "category_answered:mixed:mixed.example",
      title: "Mixed recorded and unrecorded answers",
      type: "security",
      area: "traffic",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-06T10:00:00Z",
      last_seen: "2026-12-06T10:05:00Z",
      count: 3,
      state: "open",
      resolved_by_hand: false,
      details: {
        name: "mixed.example",
        edge: "e-home",
        source_addr: "192.0.2.21",
        answered_at: "2026-12-06T10:04:00Z",
        record: "rec-hist-retry",
        unrecorded_answers: 2,
      },
    };
    let failLog = true;
    mockApi([
      {
        method: "GET",
        path: "/coverage",
        body: {
          query_logs: { retained_from: "2026-12-02T00:00:00Z", retention_s: 86400 * 5, sample_s: null },
          dnssec_results: { retained_from: null, retention_s: 86400 * 5, sample_s: null },
          metrics: { retained_from: null, retention_s: 86400 * 30, sample_s: 300 },
          alerts: { retained_from: null, retention_s: null, sample_s: null },
        },
      },
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/604",
        body: {
          alert,
          device_id: null,
          device_context: null,
          history: [{ at: "2026-12-06T10:00:00Z", change: "raised", detail: { record: "rec-hist-retry" } }],
          history_dropped: 0,
        },
      },
      {
        method: "GET",
        path: "/logs/rec-hist-retry",
        refuses: true,
        body: () => {
          if (failLog) return reply(503, { error: { code: "unavailable", message: "log reader unavailable" } });
          return makeLogDetail("rec-hist-retry", "mixed.example");
        },
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/alerts/604");
    // Unrecorded answers note is visible, and initial failed log check is surfaced in History with Retry.
    expect(await screen.findByText("Answers without retained query records")).toBeInTheDocument();
    // Raised before the answer in the details: the link still covers only the time around that answer.
    const device = await screen.findByRole("link", { name: /Address queries/i });
    expect(device.getAttribute("href")).toContain("from=2026-12-06T10%3A03%3A00Z");
    expect(device.getAttribute("href")).toContain("to=2026-12-06T10%3A05%3A00Z");
    fireEvent.click(screen.getByRole("tab", { name: "History" }));
    expect(await screen.findByText("Query check failed")).toBeInTheDocument();

    failLog = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("link", { name: "View query" })).toHaveAttribute("href", "/queries/rec-hist-retry");

    // Returning to Overview confirms verified record link is shown alongside the unrecorded_answers note.
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    expect(await screen.findByText("Answers without retained query records")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /Recorded query · mixed\[\.\]example/i })).toHaveAttribute(
      "href",
      "/queries/rec-hist-retry",
    );
  });

  it("preserves full [first_seen, answered_at] interval for repeated live alerts", async () => {
    const repeatedLive = {
      id: 605,
      kind: "category_blocked",
      dedupe_key: "category_blocked:e-home:repeat.example",
      title: "Blocked repeat.example",
      type: "security",
      area: "traffic",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-06T08:00:00Z",
      last_seen: "2026-12-06T12:00:02Z",
      count: 4,
      state: "open",
      resolved_by_hand: false,
      details: {
        name: "repeat.example",
        edge: "e-home",
        answered_at: "2026-12-06T12:00:00Z",
      },
    };
    mockApi([
      {
        method: "GET",
        path: "/coverage",
        body: {
          query_logs: { retained_from: "2026-12-02T00:00:00Z", retention_s: 86400 * 5, sample_s: null },
          dnssec_results: { retained_from: null, retention_s: 86400 * 5, sample_s: null },
          metrics: { retained_from: null, retention_s: 86400 * 30, sample_s: 300 },
          alerts: { retained_from: null, retention_s: null, sample_s: null },
        },
      },
      { method: "GET", path: "/alerts", body: { items: [repeatedLive], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/605",
        body: { alert: repeatedLive, device_id: null, device_context: null, history: [], history_dropped: 0 },
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/alerts/605");
    const replay = await screen.findByRole("link", { name: /Open in Queries · repeat\[\.\]example/i });
    expect(replay.getAttribute("href")).toContain("from=2026-12-06T07%3A59%3A00Z");
    expect(replay.getAttribute("href")).toContain("to=2026-12-06T12%3A01%3A00Z");
  });

  it("searches the whole retained log up to a repeated answered alert, and handles refused-grant errors and expired grant logs", async () => {
    const partialAlert = {
      id: 602,
      kind: "category_answered",
      dedupe_key: "category_answered:partial:malware.example",
      title: "Partial interval answer",
      type: "security",
      area: "traffic",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-06T10:00:00Z",
      last_seen: "2026-12-06T10:05:00Z",
      count: 2,
      state: "open",
      resolved_by_hand: false,
      details: {
        name: "malware.example",
        domain: "grouped.example",
        edge: "e-home",
        source_addr: "192.0.2.21",
        answered_at: "2026-12-02T03:00:00Z",
        record: "rec-ok",
      },
    };
    const refusedAlert = {
      id: 603,
      kind: "temporary_allow_refused",
      dedupe_key: "temporary_allow_refused:e-home:grant-603",
      title: "Temporary allow refused",
      type: "operational",
      area: "health",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-06T10:00:00Z",
      last_seen: "2026-12-06T10:00:00Z",
      count: 1,
      state: "open",
      resolved_by_hand: false,
      details: {
        edge: "e-home",
        grant: "grant-603",
        record: "rec-expired-grant",
        device: "02:11:22:33:44:55",
        source_addr: "192.0.2.21",
        name: "ads.example",
        code: "max_active",
        reason: "Limit reached",
      },
    };

    let failGrants = true;
    mockApi([
      {
        method: "GET",
        path: "/coverage",
        body: {
          query_logs: { retained_from: "2026-12-02T00:00:00Z", retention_s: 86400 * 5, sample_s: null },
          dnssec_results: { retained_from: null, retention_s: 86400 * 5, sample_s: null },
          metrics: { retained_from: null, retention_s: 86400 * 30, sample_s: 300 },
          alerts: { retained_from: null, retention_s: null, sample_s: null },
        },
      },
      { method: "GET", path: "/alerts", body: { items: [partialAlert, refusedAlert], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/602",
        body: {
          alert: partialAlert,
          device_id: null,
          device_context: null,
          history: [{ at: "2026-12-06T10:00:00Z", change: "raised", detail: { record: "rec-ok" } }],
          history_dropped: 0,
        },
      },
      {
        method: "GET",
        path: "/alerts/603",
        body: { alert: refusedAlert, device_id: "dev-tablet", device_context: null, history: [], history_dropped: 0 },
      },
      { method: "GET", path: "/logs/rec-ok", body: makeLogDetail("rec-ok", "malware.example") },
      {
        method: "GET",
        path: "/logs/rec-expired-grant",
        refuses: true,
        body: () => reply(404, { error: { code: "not_found", message: "log expired" } }),
      },
      {
        method: "GET",
        path: "/allow-grants",
        refuses: true,
        body: () => {
          if (failGrants) return reply(503, { error: { code: "unavailable", message: "grants unavailable" } });
          return {
            items: [
              {
                id: "grant-603",
                edge: "e-home",
                record: "rec-expired-grant",
                device: "02:11:22:33:44:55",
                device_id: "dev-tablet",
                source_addr: "192.0.2.21",
                target: "ads.example",
                subdomains: false,
                state: "refused",
                refusal: "max_active",
                requested_at: "2026-12-06T09:59:00Z",
                expires_at: "2026-12-06T10:59:00Z",
                reported_at: "2026-12-06T10:00:00Z",
                alert_id: 603,
              },
            ],
            next_cursor: null,
          };
        },
      },
      {
        method: "GET",
        path: "/edges",
        body: { items: [{ id: "e-home", name: "Home gateway", status: { edge: "e-home", online: true, last_seen: "2026-12-06T10:05:00Z", conditions: [] } }], next_cursor: null },
      },
    ]);

    const first = renderLive("/alerts/602");
    const replay = await screen.findByRole("link", { name: /Open in Queries · malware\[\.\]example/i });
    expect(replay.getAttribute("href")).toContain("from=2026-12-02T00%3A00%3A00Z");
    // The answer in the details is one of two matches: the others can be anywhere before the alert's last one.
    expect(replay.getAttribute("href")).toContain("to=2026-12-06T10%3A05%3A00.001Z");
    expect(replay.getAttribute("href")).toContain("source_addr=192.0.2.21");
    expect(replay.textContent).toContain("Retained queries for this name; other matches may be for other names");
    const domain = screen.getByRole("link", { name: /Queries under domain · grouped/i });
    expect(domain.getAttribute("href")).toContain("from=2026-12-02T00%3A00%3A00Z");
    expect(domain.getAttribute("href")).toContain("to=2026-12-06T10%3A05%3A00.001Z");
    expect(domain.textContent).toContain("Retained queries under this domain up to the last alert");
    const device = screen.getByRole("link", { name: /Address queries/i });
    expect(device.getAttribute("href")).toContain("from=2026-12-02T02%3A59%3A00Z");
    expect(device.getAttribute("href")).toContain("to=2026-12-02T03%3A01%3A00Z");
    expect(device.textContent).toContain("Time around one match; other matches may be outside it");
    expect(screen.queryByText("Exact interval replay")).not.toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /Recorded query · malware\[\.\]example/i })).toHaveAttribute(
      "href",
      "/queries/rec-ok",
    );
    // History tab links available record.
    fireEvent.click(screen.getByRole("tab", { name: "History" }));
    expect(await screen.findByRole("link", { name: "View query" })).toHaveAttribute("href", "/queries/rec-ok");
    first.unmount();

    // Refused grant: failed grants read shows Retry; matching grant with expired log shows expiry note without dead query link.
    renderLive("/alerts/603");
    expect(await screen.findByText("Could not load refused allow grants")).toBeInTheDocument();
    failGrants = false;
    const grantsNote = screen.getByText("Could not load refused allow grants").closest(".note") as HTMLElement;
    fireEvent.click(within(grantsNote).getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Blocked query expired from query log")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Blocked query ·/i })).not.toBeInTheDocument();
  });
});

describe("paginated evidence reconciliation and answer preservation (#1207)", () => {
  it("preserves page-boundary answers on pure inserts and flags middle evictions for bounded reconciliation", () => {
    const a1 = makeAnswer("ans-1", "192.0.2.1");
    const a2 = makeAnswer("ans-2", "192.0.2.2");
    const a3 = makeAnswer("ans-3", "192.0.2.3");
    const r3 = makeEvidenceCopy({ id: "r3", answer_id: "ans-3" });
    const r2 = makeEvidenceCopy({ id: "r2", answer_id: "ans-2" });
    const r1 = makeEvidenceCopy({ id: "r1", answer_id: "ans-1" });

    const newestLast = makeEvidencePage({ items: [r3, r2], answers: [a3, a2], total: 3, next_cursor: "MTA" });
    const overlapped = makeEvidencePage({ items: [r2, r1], answers: [a2, a1], total: 2, next_cursor: null });
    const merged = joinEvidencePage(newestLast, overlapped, [r1]);
    expect(merged.answers?.map((a) => a.answer_id)).toEqual(["ans-3", "ans-2", "ans-1"]);

    // Insert without eviction: total grows by 1 for 1 added row -> no full reconcile needed.
    const prevNotCapped = {
      pages: [
        makeEvidencePage({ items: [r2], total: 2, next_cursor: "MTA" }),
        makeEvidencePage({ items: [r1], total: 2, next_cursor: null }),
      ],
      pageParams: [undefined, "MTA"],
    };
    const newestNotCapped = {
      pages: [makeEvidencePage({ items: [r3, r2], total: 3, next_cursor: "MTA" })],
      pageParams: [undefined],
    };
    const joinedNotCapped = {
      pages: [
        makeEvidencePage({ items: [r3, r2], total: 3, next_cursor: "MTA" }),
        makeEvidencePage({ items: [r1], total: 2, next_cursor: null }),
      ],
      pageParams: [undefined, "MTA"],
    };
    expect(evidenceNeedsFullReconcile(prevNotCapped, newestNotCapped, joinedNotCapped)).toBe(false);

    // Middle eviction at cap: 1 new row added at top while total stays at 3 -> full reconcile required.
    const r4 = makeEvidenceCopy({ id: "r4" });
    const prevCapped = {
      pages: [
        makeEvidencePage({ items: [r3], total: 3, next_cursor: "MjA" }),
        makeEvidencePage({ items: [r2], total: 3, next_cursor: "MTA" }),
        makeEvidencePage({ items: [r1], total: 3, next_cursor: null }),
      ],
      pageParams: [undefined, "MjA", "MTA"],
    };
    const newestCapped = {
      pages: [makeEvidencePage({ items: [r4, r3], total: 3, next_cursor: "MjA" })],
      pageParams: [undefined],
    };
    const joinedCapped = {
      pages: [
        makeEvidencePage({ items: [r4, r3], total: 3, next_cursor: "MjA" }),
        makeEvidencePage({ items: [r2], total: 3, next_cursor: "MTA" }),
        makeEvidencePage({ items: [r1], total: 3, next_cursor: null }),
      ],
      pageParams: [undefined, "MjA", "MTA"],
    };
    expect(evidenceNeedsFullReconcile(prevCapped, newestCapped, joinedCapped)).toBe(true);
  });

  it("reconciles >2 pages after a middle eviction, handles evicted selection explicitly, and preserves unique answers on non-evicting inserts", async () => {
    const alert = {
      id: 701,
      kind: "category_blocked",
      dedupe_key: "category_blocked:e-home:capped.example",
      title: "Blocked capped.example",
      type: "security",
      area: "traffic",
      severity: "critical",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-18T13:00:00Z",
      last_seen: "2026-12-18T13:45:00Z",
      count: 6,
      state: "open",
      resolved_by_hand: false,
      details: { name: "capped.example", edge: "e-home" },
    };

    const itemsById: Record<string, EvidenceRecord> = {
      "rec-6": makeEvidenceCopy({ id: "rec-6", seq: 6, qname: "six.capped.example", answer_id: "ans-6" }),
      "rec-5": makeEvidenceCopy({ id: "rec-5", seq: 5, qname: "five.capped.example", answer_id: "ans-5" }),
      "rec-4": makeEvidenceCopy({ id: "rec-4", seq: 4, qname: "four.capped.example", answer_id: "ans-4" }),
      "rec-3": makeEvidenceCopy({ id: "rec-3", seq: 3, qname: "three.capped.example", answer_id: "ans-3" }),
      "rec-2": makeEvidenceCopy({ id: "rec-2", seq: 2, qname: "two.capped.example", answer_id: "ans-2" }),
      "rec-1": makeEvidenceCopy({ id: "rec-1", seq: 1, qname: "one.capped.example", answer_id: "ans-1" }),
    };
    const answersById: Record<string, EvidenceAnswer> = {
      "ans-6": makeAnswer("ans-6", "six.capped.example 60 IN A 192.0.2.6"),
      "ans-5": makeAnswer("ans-5", "five.capped.example 60 IN A 192.0.2.5"),
      "ans-4": makeAnswer("ans-4", "four.capped.example 60 IN A 192.0.2.4"),
      "ans-3": makeAnswer("ans-3", "three.capped.example 60 IN A 192.0.2.3"),
      "ans-2": makeAnswer("ans-2", "two.capped.example 60 IN A 192.0.2.2"),
      "ans-1": makeAnswer("ans-1", "one.capped.example 60 IN A 192.0.2.1"),
    };

    // Start with 4 retained items (below cap=5), 2 per page -> 2 pages.
    let storeOrder = ["rec-4", "rec-3", "rec-2", "rec-1"];

    function slicePage(cursor: string | null): EvidenceView {
      let start = storeOrder.length;
      if (cursor === null) start = 0;
      else if (cursor === "MjA") start = 2;
      else if (cursor === "MTA") start = 4;
      const pageIds = storeOrder.slice(start, start + 2);
      let next: string | null = null;
      if (start + 2 < storeOrder.length) {
        next = start === 0 ? "MjA" : "MTA";
      }
      const items = pageIds.map((id) => itemsById[id]!);
      const answers = items
        .map((it) => (it.answer_id ? answersById[it.answer_id] : undefined))
        .filter((a): a is EvidenceAnswer => Boolean(a));
      return makeEvidencePage({ items, answers, total: storeOrder.length, next_cursor: next });
    }

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/701",
        body: { alert, device_id: null, device_context: null, history: [], history_dropped: 0 },
      },
      {
        method: "GET",
        path: "/alerts/701/evidence",
        body: (c: Call) => slicePage(c.query.get("cursor")),
      },
      {
        method: "GET",
        path: /^\/alerts\/701\/evidence\/([^/]+)$/,
        refuses: true,
        body: (c: Call) => {
          const recId = c.path.split("/").pop() ?? "";
          if (!storeOrder.includes(recId)) {
            return reply(404, { error: { code: "not_found", message: "evicted" } });
          }
          const item = itemsById[recId]!;
          const ans = item.answer_id ? answersById[item.answer_id] : undefined;
          return { item, answers: ans ? [ans] : [] };
        },
      },
      {
        method: "GET",
        path: /^\/logs\/rec-/,
        refuses: true,
        body: () => reply(404, { error: { code: "not_found", message: "expired" } }),
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/alerts/701/evidence");
    openSocket();

    // Load page 2 so both pages are loaded (4 of 4) and select rec-3 (middle copy).
    await screen.findByText("2 of 4");
    fireEvent.click(screen.getByRole("button", { name: "Load more copies" }));
    await screen.findByText("4 of 4");
    fireEvent.click(screen.getByRole("link", { name: /three\[\.\]capped\[\.\]example/i }));
    await screen.findByRole("heading", { name: /Evidence copy · rec-3/i });
    expect(await screen.findByText(/three\[\.\]capped\[\.\]example 60 IN A 192\.0\.2\.3/i)).toBeInTheDocument();

    // 1. Insert rec-5 WITHOUT eviction (total 4 -> 5, below cap=5): rec-3 stays selected and page-boundary answers remain intact.
    storeOrder = ["rec-5", "rec-4", "rec-3", "rec-2", "rec-1"];
    act(() => {
      socket().emit(alertFrame([{ id: 701, kind: "category_blocked", state: "open", count: 5 }]));
    });
    expect(await screen.findByText("5 of 5")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /Evidence copy · rec-3/i })).toBeInTheDocument();
    expect(screen.getByText(/three\[\.\]capped\[\.\]example 60 IN A 192\.0\.2\.3/i)).toBeInTheDocument();

    // 2. Insert rec-6 AT CAP=5 with MIDDLE EVICTION of rec-3 (total stays 5):
    // Wait past PAGED_EVENT_GAP_MS or trigger resync-free middle eviction via alert event.
    storeOrder = ["rec-6", "rec-5", "rec-4", "rec-2", "rec-1"];
    act(() => {
      socket().emit(alertFrame([{ id: 701, kind: "category_blocked", state: "open", count: 6 }]));
    });
    // Wait for throttled refresh to reconcile: rec-3 must disappear from the list and show explicit eviction notice.
    await waitFor(
      () => {
        expect(screen.queryByRole("link", { name: /three\[\.\]capped\[\.\]example/i })).not.toBeInTheDocument();
      },
      { timeout: 4_000 },
    );
    expect(await screen.findByText("Evidence copy no longer retained")).toBeInTheDocument();
    // Loaded copies never exceeds retained copies (5) and Load more copies continues cleanly to reach 5 of 5.
    expect(screen.queryByText("6 of 5")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Load more copies" }));
    expect(await screen.findByText("5 of 5")).toBeInTheDocument();
  });
});

describe("evidence breakdown overflow, DNS authority/additional, and wire comparison (#1208)", () => {
  it("shows preview expand, both overflow buckets under a small budget, authority records on empty answers, and both wire sides", async () => {
    const alert = {
      id: 801,
      kind: "wire_mismatch",
      dedupe_key: "wire_mismatch:e-home",
      title: "Wire mismatch on Home gateway",
      type: "operational",
      area: "health",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-18T13:00:00Z",
      last_seen: "2026-12-18T13:45:00Z",
      count: 42,
      state: "open",
      resolved_by_hand: false,
      details: { edge: "e-home", qname: "nodata.example" },
    };

    const copy = makeEvidenceCopy({
      id: "rec-auth-1",
      qname: "nodata.example",
      rcode: "NOERROR",
      response_decoded: {
        id: 2,
        rcode: "NOERROR",
        flags: ["qr", "rd", "ra"],
        complete: true,
        question: [],
        answer: [],
        authority: [{ name: "nodata.example", type: "SOA", class: "IN", ttl: 300, data: "ns1.nodata.example hostmaster.nodata.example 1 60 60 60 60" }],
        additional: [{ name: "ns1.nodata.example", type: "A", class: "IN", ttl: 300, data: "198.51.100.53" }],
      },
    });

    const nameCounts: Record<string, number> = {};
    for (let i = 1; i <= 12; i++) {
      nameCounts[`host${String(i).padStart(2, "0")}.example`] = 20 - i;
    }

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      { method: "GET", path: "/alerts/801", body: { alert, device_id: null, device_context: null, history: [], history_dropped: 0 } },
      {
        method: "GET",
        path: "/alerts/801/evidence",
        body: makeEvidencePage({
          items: [copy],
          total: 1,
          incomplete: true,
          counts: {
            name: nameCounts,
            name_other: { "": 17 },
            client: { "192.0.2.10": 15, "192.0.2.11": 10 },
            client_other: { "": 9 },
          },
          examples: [
            {
              kind: "answers",
              at: "2026-12-18T13:45:00Z",
              wire: "AAABAAABAAAAAAA=",
              record: {
                qname: "mismatch.example",
                qtype: "A",
                decision: "allow",
                answer_id: "ans-w1",
                answers: ["192.0.2.99"],
                cname: ["alias.example"],
                targets: [],
              },
              decoded: {
                decoded: {
                  qname: "decoded.mismatch.example",
                  qtype: 1,
                  addrs: ["198.51.100.88"],
                  hints: ["198.51.100.89"],
                  chain: ["alias.example"],
                  targets: ["target.example"],
                  records: [1, 2, 1],
                },
              },
            },
            {
              kind: "rejected",
              at: "2026-12-18T13:46:00Z",
              wire: null,
              record: null,
              decoded: { error: "short wire header" },
            },
            {
              kind: "cname",
              at: "2026-12-18T13:47:00Z",
              wire: null,
              record: { qname: "only-record.example", qtype: "CNAME", decision: "allow", cname: ["c.example"] },
              decoded: null,
            },
          ],
        }),
      },
      { method: "GET", path: "/alerts/801/evidence/rec-auth-1", body: { item: copy, answers: [] } },
      { method: "GET", path: "/logs/rec-auth-1", refuses: true, body: () => reply(404, { error: { code: "not_found", message: "expired" } }) },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    const downloads = captureDownloads();
    renderLive("/alerts/801/evidence");

    // Empty answer still renders authority records (expanded) and additional records.
    expect(await screen.findByText(/Authority records \(1\)/i)).toBeInTheDocument();
    expect(screen.getByText(/ns1\.nodata\.example hostmaster\.nodata\.example/i)).toBeInTheDocument();
    expect(screen.getByText(/Additional records \(1\)/i)).toBeInTheDocument();

    // Wire comparison shows both recorded and decoded sides plus missing-side fallbacks and wire download.
    expect(screen.getByText("decoded.mismatch.example (1)")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.99")).toBeInTheDocument();
    expect(screen.getByText("198.51.100.88")).toBeInTheDocument();
    expect(screen.getByText("198.51.100.89")).toBeInTheDocument();
    expect(screen.getByText("1 answer · 2 authority · 1 additional")).toBeInTheDocument();
    expect(screen.getByText("short wire header")).toBeInTheDocument();
    expect(screen.getAllByText("Not captured")).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: /Download wire bytes/i }));
    expect(downloads).toHaveLength(1);
    expect(downloads[0]?.name).toBe("picket-wire-mismatch-1.bin");

    // Breakdown exposes overflow buckets without hardcoding >1,000 distinct and lets user reveal entries past top 10.
    expect(screen.getByText("Breakdown grouped past Core limit")).toBeInTheDocument();
    expect(screen.queryByText(/More than 1,000 distinct/i)).not.toBeInTheDocument();
    expect(screen.getByText("Other names (grouped occurrences)")).toBeInTheDocument();
    expect(screen.getByText("17 occurrences")).toBeInTheDocument();
    expect(screen.getByText("Other clients (grouped occurrences)")).toBeInTheDocument();
    expect(screen.getByText("9 occurrences")).toBeInTheDocument();
    expect(screen.queryByText("host12.example")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Show all 12" }));
    expect(screen.getByText("host12.example")).toBeInTheDocument();
  });
});

describe("addressable evidence copy URL, log failure vs expiry, and copy refresh errors (#1211)", () => {
  it("loads a direct later-page copy URL, updates history on selection, clears on tab leave, and surfaces log/copy errors with retry", async () => {
    const alert = {
      id: 901,
      kind: "category_blocked",
      dedupe_key: "category_blocked:e-home:addr.example",
      title: "Blocked addr.example",
      type: "security",
      area: "traffic",
      severity: "critical",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-18T13:00:00Z",
      last_seen: "2026-12-18T13:05:00Z",
      count: 2,
      state: "open",
      resolved_by_hand: false,
      details: { name: "addr.example", edge: "e-home" },
    };

    const copy1 = makeEvidenceCopy({ id: "rec-page1", qname: "one.addr.example" });
    const copy2 = makeEvidenceCopy({ id: "rec-page2", qname: "two.addr.example" });
    let failCopy1Refresh = true;
    let failLog2 = true;

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      { method: "GET", path: "/alerts/901", body: { alert, device_id: null, device_context: null, history: [], history_dropped: 0 } },
      {
        method: "GET",
        path: "/alerts/901/evidence",
        body: makeEvidencePage({ items: [copy1], total: 2, next_cursor: "MTA" }),
      },
      {
        method: "GET",
        path: "/alerts/901/evidence/rec-page2",
        body: { item: copy2, answers: [] },
      },
      {
        method: "GET",
        path: "/alerts/901/evidence/rec-page1",
        refuses: true,
        body: () => {
          if (failCopy1Refresh) return reply(503, { error: { code: "unavailable", message: "copy fetch failed" } });
          return { item: copy1, answers: [] };
        },
      },
      {
        method: "GET",
        path: "/logs/rec-page2",
        refuses: true,
        body: () => {
          if (failLog2) return reply(500, { error: { code: "internal", message: "log backend down" } });
          return makeLogDetail("rec-page2", "two.addr.example");
        },
      },
      {
        method: "GET",
        path: "/logs/rec-page1",
        refuses: true,
        body: () => reply(404, { error: { code: "not_found", message: "expired" } }),
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    // 1. Direct URL to copy outside loaded page 1 loads rec-page2 directly.
    renderLive("/alerts/901/evidence/rec-page2");
    expect(await screen.findByRole("heading", { name: /Evidence copy · rec-page2/i })).toBeInTheDocument();
    // Non-404 log error is distinguished from 404 expiry and offers Retry while copy stays readable.
    expect(await screen.findByText("Could not check original query log")).toBeInTheDocument();
    expect(screen.queryByText("Original query expired from query log")).not.toBeInTheDocument();
    expect(screen.getByText(/two\[\.\]addr\[\.\]example/i)).toBeInTheDocument();

    failLog2 = false;
    const logErrNote = screen.getByText("Could not check original query log").closest(".note") as HTMLElement;
    fireEvent.click(within(logErrNote).getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("link", { name: /Open original query record/i })).toHaveAttribute("href", "/queries/rec-page2");

    // 2. Clicking rec-page1 navigates URL and surfaces copy refresh failure even while cached page data is displayed.
    const page1Link = screen.getByRole("link", { name: /one\[\.\]addr\[\.\]example/i });
    expect(page1Link).toHaveAttribute("href", "/alerts/901/evidence/rec-page1");
    fireEvent.click(page1Link);
    expect(window.location.pathname).toBe("/alerts/901/evidence/rec-page1");
    expect(await screen.findByText("Could not refresh evidence copy")).toBeInTheDocument();
    expect(screen.getByText(/Showing cached page data/i)).toBeInTheDocument();

    failCopy1Refresh = false;
    const copyErrNote = screen.getByText("Could not refresh evidence copy").closest(".note") as HTMLElement;
    fireEvent.click(within(copyErrNote).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.queryByText("Could not refresh evidence copy")).not.toBeInTheDocument());

    // 3. Browser Back restores rec-page2; Close -> Back -> Forward keeps the copy closed; leaving tab clears copy.
    act(() => {
      window.history.replaceState(null, "", "/alerts/901/evidence/rec-page2");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    expect(await screen.findByRole("heading", { name: /Evidence copy · rec-page2/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Close copy" }));
    expect(window.location.pathname).toBe("/alerts/901/evidence");
    const closedURL = window.location.href;
    expect(screen.queryByRole("heading", { name: /Evidence copy ·/i })).not.toBeInTheDocument();

    act(() => {
      window.history.replaceState(null, "", "/alerts/901/evidence/rec-page2");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    expect(await screen.findByRole("heading", { name: /Evidence copy · rec-page2/i })).toBeInTheDocument();

    act(() => {
      window.history.replaceState(null, "", closedURL);
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    await waitFor(() => expect(screen.queryByRole("heading", { name: /Evidence copy ·/i })).not.toBeInTheDocument());

    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    expect(window.location.pathname).toBe("/alerts/901");
  });
});

describe("current-feed check invalidation on list changes and metadata errors (#1212)", () => {
  it.each([
    ["/bundles", qk.config("bundles")],
    ["/feeds", qk.config("feeds")],
    ["/bundle-status", qk.bundleStatus],
    ["/feed-status", qk.feedStatus],
  ] as const)("keeps the %s baseline during a refresh and detects later changes without events", async (path, queryKey) => {
    const copy = makeEvidenceCopy({ id: "check-me", profile: "kids" });
    const alert = {
      id: 1002, kind: "category_blocked", title: "Blocked query", state: "open", count: 1,
      first_seen: copy.ts, last_seen: copy.ts, area: "traffic", severity: "warning", type: "security", details: {},
    };
    let version = 1;
    let hold = false;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const sources = [
      { path: "/bundles", read: () => ({ items: [{ id: "block", revision: String(version), feeds: [{ feed: "main" }] }] }) },
      { path: "/feeds", read: () => ({ items: [{ id: "main", enabled: version !== 2 }] }) },
      { path: "/bundle-status", read: () => [{ bundle: "block", head: `head-${version}` }] },
      { path: "/feed-status", read: () => ({ items: [{ feed: "main", enabled: true, last_change: `2026-12-18T13:0${version}:00Z` }] }) },
    ];
    mockApi([
      { path: "/alerts", body: { items: [alert], next_cursor: null } },
      { path: "/alerts/1002", body: { alert, history: [], history_dropped: 0 } },
      { path: "/alerts/1002/evidence", body: makeEvidencePage({ items: [copy], total: 1 }) },
      { path: "/alerts/1002/evidence/check-me", body: { item: copy, answers: [] } },
      { path: "/profiles", body: { items: [{ id: "kids", block: ["block"] }] } },
      ...sources.map((source) => ({
        path: source.path,
        body: async () => {
          if (hold && source.path === path) await gate;
          return source.read();
        },
      })),
      checkRoute("kids", (asked) =>
        nameCheck(asked, {
          decision: { kind: "block", bundle: "block" },
          steps: [bundleStep("block", "block", "decides", { outcome: "block", rule: ["main", "||malware.example^"] })],
        }),
      ),
    ]);
    const { qc } = renderLive("/alerts/1002/evidence");
    await screen.findByRole("button", { name: "Check current feeds" });
    const check = () => fireEvent.click(screen.getByRole("button", { name: "Check current feeds" }));
    await waitFor(() => expect(qc.getQueryState(queryKey)?.status).toBe("success"));
    const warning = "Referenced lists changed since this check";
    hold = true;
    const refresh = qc.refetchQueries({ queryKey });
    await waitFor(() => expect(qc.isFetching({ queryKey })).toBe(1));
    check();
    await screen.findByText("||malware.example^");
    expect(qc.isFetching({ queryKey })).toBe(1);
    await act(async () => {
      hold = false;
      release();
      await refresh;
      // Flush React Query's batched notification before starting the next read.
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(screen.queryByText(warning)).not.toBeInTheDocument();

    // The first run started during a refresh. The rerun starts with settled metadata.
    for (version of [2, 3]) {
      await act(async () => { await qc.refetchQueries({ queryKey }); });
      expect(await screen.findByText(warning)).toBeInTheDocument();
      check();
      await waitFor(() => expect(screen.queryByText(warning)).not.toBeInTheDocument());
      expect(screen.getByText("||malware.example^")).toBeInTheDocument();
      expect(screen.getByText("Recorded decision").nextElementSibling).toHaveTextContent("Blocked");
    }
  });

  it("invalidates on referenced bundle/feed edits and relevant WS runs, ignores unrelated edits, and keeps checks available on metadata failures", async () => {
    const alert = {
      id: 1001,
      kind: "category_blocked",
      dedupe_key: "category_blocked:e-home:stale.example",
      title: "Blocked stale.example",
      type: "security",
      area: "traffic",
      severity: "warning",
      edge: "e-home",
      bundle: "b-main",
      feed: "f-main",
      feed_provider: null,
      first_seen: "2026-12-18T13:00:00Z",
      last_seen: "2026-12-18T13:05:00Z",
      count: 1,
      state: "open",
      resolved_by_hand: false,
      details: { name: "stale.example", edge: "e-home" },
    };

    const copy = makeEvidenceCopy({ id: "rec-stale-1", qname: "stale.example", profile: "kids" });
    let bundlesRevision = "rev-1";
    let unrelatedRevision = "unrel-1";
    let failFeedsMeta = true;
    let feedRunId = 1;
    let feedRunStatus = "accepted";
    let feedFileVersion = "v1";
    let bundleBuildStatus = "ok";
    let bundleHead = "h1";

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      { method: "GET", path: "/alerts/1001", body: { alert, device_id: null, device_context: null, history: [], history_dropped: 0 } },
      { method: "GET", path: "/alerts/1001/evidence", body: makeEvidencePage({ items: [copy], total: 1 }) },
      { method: "GET", path: "/alerts/1001/evidence/rec-stale-1", body: { item: copy, answers: [] } },
      { method: "GET", path: "/logs/rec-stale-1", refuses: true, body: () => reply(404, { error: { code: "not_found", message: "expired" } }) },
      {
        method: "GET",
        path: "/profiles",
        body: { items: [{ id: "kids", name: "Kids", block: ["b-main"], allow: [], trial_bundles: [], forward_zones: [], lookup_providers: [] }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/bundles",
        body: () => ({
          items: [
            { id: "b-main", name: "Main block", purpose: "block", revision: bundlesRevision, feeds: [{ feed: "f-main" }] },
            { id: "b-other", name: "Other block", purpose: "block", revision: unrelatedRevision, feeds: [{ feed: "f-other" }] },
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/feeds",
        refuses: true,
        body: () => {
          if (failFeedsMeta) return reply(503, { error: { code: "unavailable", message: "feed metadata down" } });
          return { items: [{ id: "f-main", name: "Main feed", enabled: true }, { id: "f-other", name: "Other feed", enabled: true }], next_cursor: null };
        },
      },
      {
        method: "GET",
        path: "/bundle-status",
        body: () => [
          {
            bundle: "b-main",
            purpose: "block",
            status: bundleBuildStatus,
            attempt: 1,
            building: false,
            head: bundleHead,
            built_at: "2026-12-18T13:00:00Z",
            feed_runs: { "f-main": 1 },
            behind_feeds: [],
          },
        ],
      },
      {
        method: "GET",
        path: "/feed-status",
        body: () => ({
          items: [
            {
              feed: "f-main",
              enabled: true,
              version: feedFileVersion,
              saved_at: "2026-12-18T13:00:00Z",
              last_change: "2026-12-18T13:00:00Z",
              latest_run: { id: feedRunId, status: feedRunStatus, total: { dns: 1, ip: 0, browser: 0 } },
              totals: { dns: 1, ip: 0, browser: 0 },
              active_by_kind: {},
            },
          ],
          next_cursor: null,
        }),
      },
      checkRoute("kids", (asked) =>
        nameCheck(asked, {
          decision: { kind: "block", bundle: "b-main" },
          steps: [bundleStep("block", "b-main", "decides", { outcome: "block", rule: ["f-main", "||stale.example^"] })],
        }),
      ),
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    const { qc } = renderLive("/alerts/1001/evidence");
    openSocket();

    // Metadata error surfaces visibly with Retry, while Check current feeds stays available.
    expect(await screen.findByText("Some list metadata is unavailable")).toBeInTheDocument();
    const checkBtn = screen.getByRole("button", { name: /Check current feeds/i });
    expect(checkBtn).not.toBeDisabled();
    fireEvent.click(checkBtn);
    expect(await screen.findByText("||stale.example^")).toBeInTheDocument();

    // Retry feed metadata clears the metadata warning.
    failFeedsMeta = false;
    const metaNote = screen.getByText("Some list metadata is unavailable").closest(".note") as HTMLElement;
    fireEvent.click(within(metaNote).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.queryByText("Some list metadata is unavailable")).not.toBeInTheDocument());

    // Unrelated bundle edit, unrelated feed_run, no-op held/rejected save (even with new file version), and unpublished build must NOT mark check stale.
    unrelatedRevision = "unrel-2";
    feedRunId = 2;
    feedRunStatus = "rejected";
    feedFileVersion = "v2-rejected";
    bundleBuildStatus = "failed";
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["config", "bundles"] });
      await qc.invalidateQueries({ queryKey: ["feeds", "status"] });
      await qc.invalidateQueries({ queryKey: ["bundles", "status"] });
    });
    act(() => {
      socket().emit(feedRunFrame([{ feed: "f-other", run: 9, kind: "save", status: "accepted" }]));
      socket().emit(feedRunFrame([{ feed: "f-main", run: 2, kind: "download", status: "held" }]));
      socket().emit({ type: "bundle_version", data: { bundle: "b-main", head: "h1", published: false, stats: {} } });
    });
    expect(screen.queryByText("Referenced lists changed since this check")).not.toBeInTheDocument();

    // Referenced bundle edit with stable ID marks result stale; rerun clears it.
    bundlesRevision = "rev-2";
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["config", "bundles"] });
    });
    expect(await screen.findByText("Referenced lists changed since this check")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    await waitFor(() => expect(screen.queryByText("Referenced lists changed since this check")).not.toBeInTheDocument());

    // Published bundle_version WS event marks result stale; rerun clears it.
    bundleHead = "h2";
    act(() => {
      socket().emit({ type: "bundle_version", data: { bundle: "b-main", head: "h2", published: true, stats: {} } });
    });
    expect(await screen.findByText("Referenced lists changed since this check")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    await waitFor(() => expect(screen.queryByText("Referenced lists changed since this check")).not.toBeInTheDocument());

    // Relevant accepted feed_run WS event marks result stale immediately.
    act(() => {
      socket().emit(feedRunFrame([{ feed: "f-main", run: 3, kind: "save", status: "accepted" }]));
    });
    expect(await screen.findByText("Referenced lists changed since this check")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    await waitFor(() => expect(screen.queryByText("Referenced lists changed since this check")).not.toBeInTheDocument());
    expect(screen.getByText("||stale.example^")).toBeInTheDocument();
  });
});

describe("safe evidence snapshot export cancellation and stream interruption (#1214)", () => {
  it("supports user cancel, aborts on alert switch, surfaces 503 busy and interrupted stream errors, and allows clean retry", async () => {
    const alert1 = {
      id: 1101,
      kind: "category_blocked",
      dedupe_key: "category_blocked:e-home:exp1.example",
      title: "Blocked exp1.example",
      type: "security",
      area: "traffic",
      severity: "critical",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-18T13:00:00Z",
      last_seen: "2026-12-18T13:05:00Z",
      count: 2,
      state: "open",
      resolved_by_hand: false,
      details: { name: "exp1.example", edge: "e-home" },
    };
    const alert2 = {
      ...alert1,
      id: 1102,
      dedupe_key: "category_blocked:e-home:exp2.example",
      title: "Blocked exp2.example",
      details: { name: "exp2.example", edge: "e-home" },
    };
    const copy = makeEvidenceCopy({ id: "rec-exp-a", qname: "exp1.example" });

    let mode: "hang" | "busy" | "interrupt" | "network" | "ok" = "hang";
    const signals: AbortSignal[] = [];
    const saveSpy = vi.spyOn(http, "saveBlob").mockImplementation(() => undefined);

    const downloadSpy = vi.spyOn(http, "download").mockImplementation(async (_path, _q, _name, opts) => {
      if (opts?.signal) signals.push(opts.signal);
      if (mode === "hang") {
        opts?.onProgress?.(4096, null);
        return new Promise((_resolve, reject) => {
          opts?.signal?.addEventListener("abort", () => {
            reject(new http.ApiError(0, "aborted", "The download was cancelled."));
          });
        });
      }
      if (mode === "busy") {
        throw new http.ApiError(503, "busy", "too many evidence exports are running; try again in a moment");
      }
      if (mode === "interrupt") {
        throw new http.ApiError(0, "interrupted", "The download stream was interrupted before finishing.");
      }
      if (mode === "network") {
        throw new http.ApiError(0, "network", "Could not reach picket-core.");
      }
      opts?.onProgress?.(8192, 8192);
      http.saveBlob(new Blob(['{"evidence":{"total":2}}']), "picket-alert-1101.json");
    });

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert1, alert2], next_cursor: null } },
      { method: "GET", path: "/alerts/1101", body: { alert: alert1, device_id: null, device_context: null, history: [], history_dropped: 0 } },
      { method: "GET", path: "/alerts/1102", body: { alert: alert2, device_id: null, device_context: null, history: [], history_dropped: 0 } },
      { method: "GET", path: "/alerts/1101/evidence", body: makeEvidencePage({ items: [copy], total: 2, next_cursor: "MTA" }) },
      { method: "GET", path: "/alerts/1102/evidence", body: makeEvidencePage({ items: [], total: 0 }) },
      { method: "GET", path: "/alerts/1101/evidence/rec-exp-a", body: { item: copy, answers: [] } },
      { method: "GET", path: "/logs/rec-exp-a", refuses: true, body: () => reply(404, { error: { code: "not_found", message: "expired" } }) },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/alerts/1101/evidence");
    await screen.findByText("1 of 2");

    // 1. User cancellation aborts signal and saves no file.
    fireEvent.click(screen.getByRole("button", { name: /Export evidence/i }));
    expect(await screen.findByRole("button", { name: "Cancel export" })).toBeInTheDocument();
    expect(screen.getByText(/Downloading snapshot \(4\.0 KiB\)/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel export" }));
    expect(await screen.findByText(/Evidence export cancelled\. No partial file was saved\./i)).toBeInTheDocument();
    expect(signals[0]?.aborted).toBe(true);
    expect(saveSpy).not.toHaveBeenCalled();

    // 2. 503 busy response explains concurrency cap.
    mode = "busy";
    fireEvent.click(screen.getByRole("button", { name: /Export evidence/i }));
    expect(await screen.findByText(/Too many evidence exports are running on Core/i)).toBeInTheDocument();

    // 3. Interrupted stream reports clean error without saving partial file; pre-header network failure says unreachable.
    mode = "interrupt";
    fireEvent.click(screen.getByRole("button", { name: /Export evidence/i }));
    expect(await screen.findByText(/stream was interrupted before finishing/i)).toBeInTheDocument();
    expect(saveSpy).not.toHaveBeenCalled();

    mode = "network";
    fireEvent.click(screen.getByRole("button", { name: /Export evidence/i }));
    expect(await screen.findByText(/Could not reach picket-core\. No partial file was saved/i)).toBeInTheDocument();
    expect(saveSpy).not.toHaveBeenCalled();

    // 4. Successful retry completes.
    mode = "ok";
    fireEvent.click(screen.getByRole("button", { name: /Export evidence/i }));
    expect(await screen.findByText("Evidence snapshot downloaded.")).toBeInTheDocument();
    expect(saveSpy).toHaveBeenCalledTimes(1);

    // 5. Switching to another alert aborts in-flight export cleanly.
    mode = "hang";
    fireEvent.click(screen.getByRole("button", { name: /Export evidence/i }));
    await screen.findByRole("button", { name: "Cancel export" });
    const inFlightSignal = signals.at(-1);
    expect(inFlightSignal?.aborted).toBe(false);
    fireEvent.click(screen.getByRole("link", { name: /Blocked exp2\[\.\]example/i }));
    await waitFor(() => expect(inFlightSignal?.aborted).toBe(true));
    expect(downloadSpy).toHaveBeenCalledTimes(6);
  });

  it("wraps mid-stream download interruption and truncated bodies cleanly in http.download without calling saveBlob", async () => {
    const { fetchMock } = mockApi();
    const downloads = captureDownloads();
    const brokenStream = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array([123, 34]));
        controller.error(new TypeError("stream reset"));
      },
    });
    fetchMock.mockResolvedValueOnce(
      new Response(brokenStream, {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );
    const err = await http.download("/alerts/1/evidence/export", undefined, "export.json").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(http.ApiError);
    expect((err as http.ApiError).status).toBe(0);
    expect((err as http.ApiError).code).toBe("interrupted");
    expect(downloads).toHaveLength(0);

    const shortStream = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array([123, 34]));
        controller.close();
      },
    });
    fetchMock.mockResolvedValueOnce(
      new Response(shortStream, {
        status: 200,
        headers: { "content-type": "application/json", "content-length": "100" },
      }),
    );
    const shortErr = await http.download("/alerts/1/evidence/export", undefined, "export.json").catch((e: unknown) => e);
    expect(shortErr).toBeInstanceOf(http.ApiError);
    expect((shortErr as http.ApiError).code).toBe("interrupted");
    expect(downloads).toHaveLength(0);
  });
});

describe("verified device destination for retained evidence and alerts (#1332 check 6)", () => {
  const edges: EdgeView[] = [
    { id: "e-home", name: "Home gateway", gateway_id: "gw-home" },
    { id: "e-office", name: "Office gateway", gateway_id: "gw-office" },
  ];
  const knownDevices: KnownDevice[] = [
    { edge: "e-home", id: "dev-1", mac: "02:11:22:33:44:55", name: "Family tablet", unifi_device: false },
    { edge: "e-office", id: "dev-1", mac: "02:99:88:77:66:55", name: "Family tablet", unifi_device: false },
    { edge: "e-home", id: "sw-1", mac: "02:aa:bb:cc:dd:01", name: "Desk switch", unifi_device: true },
    { edge: "e-home", id: "gw-home", mac: "02:aa:bb:cc:dd:02", name: "UDM Home", unifi_device: true },
    { edge: "e-home", id: "dup-a", mac: "02:00:00:00:00:aa", name: "Shared MAC A", unifi_device: false },
    { edge: "e-home", id: "dup-b", mac: "02:00:00:00:00:aa", name: "Shared MAC B", unifi_device: false },
  ];

  it("checks gateway and device identity together and refuses deleted, ambiguous, or mismatched targets", () => {
    // Duplicate device name + ID across gateways resolves strictly to the matching gateway.
    expect(
      resolveVerifiedDeviceTarget({ edgeId: "e-home", deviceId: "dev-1", mac: "02:11:22:33:44:55", knownDevices, edges }),
    ).toEqual({ page: "clients", id: "e-home|dev-1", label: "Family tablet", meta: "Client device" });

    // MAC fallback when deviceId is absent stays strictly on the recorded gateway even with duplicate names elsewhere.
    expect(
      resolveVerifiedDeviceTarget({ edgeId: "e-office", mac: "02:99:88:77:66:55", knownDevices, edges }),
    ).toEqual({ page: "clients", id: "e-office|dev-1", label: "Family tablet", meta: "Client device" });
    expect(
      resolveVerifiedDeviceTarget({ edgeId: "e-home", mac: "02:99:88:77:66:55", knownDevices, edges }),
    ).toBeNull();

    // Non-gateway UniFi switch links to /unifi/dev:<edge>:<id>; primary gateway links to /unifi/<edge>.
    expect(
      resolveVerifiedDeviceTarget({ edgeId: "e-home", deviceId: "sw-1", mac: "02:aa:bb:cc:dd:01", knownDevices, edges }),
    ).toEqual({ page: "unifi", id: "dev:e-home:sw-1", label: "Desk switch", meta: "UniFi device" });
    expect(
      resolveVerifiedDeviceTarget({ edgeId: "e-home", deviceId: "gw-home", mac: "02:aa:bb:cc:dd:02", knownDevices, edges }),
    ).toEqual({ page: "unifi", id: "e-home", label: "Home gateway", meta: "Gateway" });

    // Deleted device returns null (caller keeps recorded label).
    expect(
      resolveVerifiedDeviceTarget({ edgeId: "e-home", deviceId: "dev-deleted", mac: "02:ff:ee:dd:cc:bb", knownDevices, edges }),
    ).toBeNull();

    // Ambiguous MAC with no deviceId returns null.
    expect(
      resolveVerifiedDeviceTarget({ edgeId: "e-home", mac: "02:00:00:00:00:aa", knownDevices, edges }),
    ).toBeNull();

    // Conflicting MAC for a deviceId returns null.
    expect(
      resolveVerifiedDeviceTarget({ edgeId: "e-home", deviceId: "dev-1", mac: "02:99:88:77:66:55", knownDevices, edges }),
    ).toBeNull();
  });

  it("links verified client devices in retained evidence and alerts while keeping plain labels for deleted devices", async () => {
    const alert = {
      id: 1201,
      kind: "category_blocked",
      dedupe_key: "category_blocked:e-home:devlink.example",
      title: "Blocked devlink.example",
      type: "security",
      area: "traffic",
      severity: "critical",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-18T13:00:00Z",
      last_seen: "2026-12-18T13:05:00Z",
      count: 2,
      state: "open",
      resolved_by_hand: false,
      details: { name: "devlink.example", edge: "e-home", device: "02:11:22:33:44:55" },
    };
    const verifiedCopy = makeEvidenceCopy({
      id: "rec-verified",
      edge: "e-home",
      device: "02:11:22:33:44:55",
      device_id: "dev-1",
      qname: "verified.devlink.example",
    });
    const deletedCopy = makeEvidenceCopy({
      id: "rec-deleted",
      edge: "e-home",
      device: "02:ff:ee:dd:cc:bb",
      device_id: "dev-gone",
      qname: "deleted.devlink.example",
    });

    const status = makeEdgeStatus({ edge: "e-home" });
    status.controller.edge = status.edge;
    status.last_complete_read!.edge = status.edge;
    let inventory = knownDevices;
    mockApi([
      { method: "GET", path: "/unifi/status", body: () => ({ edges: [status] }) },
      { method: "GET", path: "/unifi/known-devices", body: () => inventory },
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      { method: "GET", path: "/alerts/1201", body: { alert, device_id: "dev-1", device_context: null, history: [], history_dropped: 0 } },
      { method: "GET", path: "/alerts/1201/evidence", body: makeEvidencePage({ items: [verifiedCopy, deletedCopy], total: 2 }) },
      { method: "GET", path: "/alerts/1201/evidence/rec-verified", body: { item: verifiedCopy, answers: [] } },
      { method: "GET", path: "/alerts/1201/evidence/rec-deleted", body: { item: deletedCopy, answers: [] } },
      { method: "GET", path: /^\/logs\/rec-/, refuses: true, body: () => reply(404, { error: { code: "not_found", message: "expired" } }) },
      { method: "GET", path: "/edges", body: { items: edges, next_cursor: null } },
    ]);

    const { qc } = renderLive("/alerts/1201");
    // Overview links strictly to e-home|dev-1 (not e-office|dev-1).
    const overviewDeviceLink = await screen.findByRole("link", { name: /Family tablet/i });
    expect(overviewDeviceLink).toHaveAttribute("href", "/clients/e-home%7Cdev-1");
    openSocket();

    // Evidence copy 1 links to verified client and retains recorded MAC label.
    fireEvent.click(screen.getByRole("tab", { name: "Recorded evidence" }));
    const evLink = await screen.findByRole("link", { name: "Family tablet" });
    expect(evLink).toHaveAttribute("href", "/clients/e-home%7Cdev-1");
    expect(screen.getByText(/\(02:11:22:33:44:55\)/)).toBeInTheDocument();

    // The recorded identity survives inventory removal, but its live destination does not.
    await waitFor(() => expect(qc.isFetching()).toBe(0));
    inventory = knownDevices.filter((d) => d.edge !== "e-home" || d.id !== "dev-1");
    status.last_complete_read!.read_id = "r2";
    act(() => socket().emit({ type: "edge_status", data: { edge: "e-home", event: "heartbeat" } }));
    await waitFor(() => expect(screen.queryByRole("link", { name: "Family tablet" })).not.toBeInTheDocument());
    expect(screen.getByText(verifiedCopy.device!)).toBeInTheDocument();

    // Evidence copy 2 (deleted device) renders recorded MAC as plain text with no broken client link.
    fireEvent.click(screen.getByRole("link", { name: /deleted\[\.\]devlink\[\.\]example/i }));
    const copy2Section = (await screen.findByRole("heading", { name: /Evidence copy · rec-deleted/i })).closest(
      "section",
    )!;
    expect(within(copy2Section).getByText("02:ff:ee:dd:cc:bb")).toBeInTheDocument();
    expect(within(copy2Section).queryByRole("link", { name: /02:ff:ee:dd:cc:bb|dev-gone/i })).not.toBeInTheDocument();
  });
});

describe("Load more after a failed evidence refresh (#1519)", () => {
  it("reads the loaded copies again before the next page while a reconnect's refresh stands failed", async () => {
    const alert = {
      id: 703,
      kind: "category_blocked",
      dedupe_key: "category_blocked:e-home:paged.example",
      title: "Blocked paged.example",
      type: "security",
      area: "traffic",
      severity: "critical",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-18T13:00:00Z",
      last_seen: "2026-12-18T13:45:00Z",
      count: 7,
      state: "open",
      resolved_by_hand: false,
      details: { name: "paged.example", edge: "e-home" },
    };
    const copies: Record<string, EvidenceRecord> = {};
    for (const seq of [60, 50, 45, 40, 30, 20, 10]) {
      copies[`rec-${seq}`] = makeEvidenceCopy({ id: `rec-${seq}`, seq, qname: `copy${seq}.paged.example` });
    }
    // Core's evidence cursor: URL-safe base64 of the row id of the page's last copy.
    const cursorAfter: Record<string, string> = {
      "rec-60": "NjA",
      "rec-50": "NTA",
      "rec-45": "NDU",
      "rec-40": "NDA",
      "rec-30": "MzA",
      "rec-20": "MjA",
      "rec-10": "MTA",
    };
    let store = ["rec-60", "rec-50", "rec-40", "rec-30", "rec-20", "rec-10"];
    let failing = false;
    const cursors: Array<string | null> = [];

    // Two copies a page, starting after the copy the cursor names.
    function evidencePage(cursor: string | null): EvidenceView {
      const start = cursor === null ? 0 : store.findIndex((id) => cursorAfter[id] === cursor) + 1;
      const ids = store.slice(start, start + 2);
      const last = ids.at(-1);
      const next = start + 2 < store.length && last !== undefined ? (cursorAfter[last] ?? null) : null;
      return makeEvidencePage({ items: ids.map((id) => copies[id]!), total: store.length, next_cursor: next });
    }

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/703",
        body: { alert, device_id: null, device_context: null, history: [], history_dropped: 0 },
      },
      {
        method: "GET",
        path: "/alerts/703/evidence",
        body: (c: Call) => {
          const cursor = c.query.get("cursor");
          cursors.push(cursor);
          if (failing) return reply(503, { error: { code: "unavailable", message: "evidence store unavailable" } });
          return evidencePage(cursor);
        },
      },
      {
        method: "GET",
        path: /^\/alerts\/703\/evidence\/([^/]+)$/,
        refuses: true,
        body: (c: Call) => {
          const item = copies[c.path.split("/").pop() ?? ""];
          return item ? { item, answers: [] } : reply(404, { error: { code: "not_found", message: "evicted" } });
        },
      },
      {
        method: "GET",
        path: /^\/logs\/rec-/,
        refuses: true,
        body: () => reply(404, { error: { code: "not_found", message: "expired" } }),
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    const view = renderLive("/alerts/703/evidence");
    openSocket();
    const evidenceState = () =>
      view.qc.getQueryCache().find({ queryKey: qk.alertEvidence(703), exact: true })?.state;

    // Two pages loaded: 4 of 6.
    expect(await screen.findByText("2 of 6")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "Load more copies" }));
    expect(await screen.findByText("4 of 6")).toBeInTheDocument();

    // A copy lands inside the loaded range, and the read of every loaded page after the reconnect fails.
    store = ["rec-60", "rec-50", "rec-45", "rec-40", "rec-30", "rec-20", "rec-10"];
    failing = true;
    act(() => {
      socket().emit({ type: "resync", data: {} });
    });
    expect(await screen.findByText("Could not refresh or load more evidence")).toBeInTheDocument();
    expect(screen.getByText("4 of 6")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /copy45/ })).not.toBeInTheDocument();

    // While Core still fails, Load more reads the loaded pages again, not the next page on its own:
    // the error and the loaded copies stay.
    const errorsBefore = evidenceState()?.errorUpdateCount ?? 0;
    cursors.length = 0;
    fireEvent.click(await screen.findByRole("button", { name: "Load more copies" }));
    await waitFor(() => {
      expect(evidenceState()?.errorUpdateCount).toBe(errorsBefore + 1);
      expect(evidenceState()?.fetchStatus).toBe("idle");
    });
    expect(cursors).toEqual([null]);
    expect(screen.getByText("Could not refresh or load more evidence")).toBeInTheDocument();
    expect(screen.getByText("4 of 6")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /copy45/ })).not.toBeInTheDocument();

    // Once Core answers, Load more shows the inserted copy; the next Load more reads the page after
    // the reloaded ones.
    failing = false;
    cursors.length = 0;
    fireEvent.click(await screen.findByRole("button", { name: "Load more copies" }));
    expect(await screen.findByText("4 of 7")).toBeInTheDocument();
    expect(cursors).toEqual([null, "NTA"]);
    expect(screen.queryByText("Could not refresh or load more evidence")).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: /copy45/ })).toBeInTheDocument();
    await waitFor(() => expect(evidenceState()?.fetchStatus).toBe("idle"));
    cursors.length = 0;
    fireEvent.click(await screen.findByRole("button", { name: "Load more copies" }));
    expect(await screen.findByText("6 of 7")).toBeInTheDocument();
    expect(cursors).toEqual(["NDA"]);
    const list = screen.getByRole("link", { name: /copy45/ }).closest("ol")!;
    expect(within(list).getAllByRole("link").map((a) => /copy(\d+)/.exec(a.textContent)?.[1])).toEqual([
      "60",
      "50",
      "45",
      "40",
      "30",
      "20",
    ]);
  });
});
