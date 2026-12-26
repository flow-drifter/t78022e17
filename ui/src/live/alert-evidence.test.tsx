import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { openSocket, socket } from "@/test/sockets";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function factValue(container: HTMLElement, label: string): string | null {
  for (const dt of container.querySelectorAll("dt")) {
    if (dt.textContent.trim() === label) {
      return dt.nextElementSibling?.textContent.trim() ?? null;
    }
  }
  return null;
}

function makeEvidenceCopy(overrides: Record<string, unknown>) {
  return {
    id: "rec-default",
    ts: "2026-12-18T13:41:54Z",
    edge: "e-home",
    boot: "b-1",
    seq: 1,
    listener: "lan-dns",
    proto: "udp",
    source_addr: "192.0.2.21",
    device: "02:11:22:33:44:55",
    device_id: "c-tablet",
    device_key: "mac:02:11:22:33:44:55",
    mac: "02:11:22:33:44:55",
    network: "net-lan",
    profile: "kids",
    selected: "group_profile",
    refusal: null,
    assignment: "asgn-kids-42",
    ctag: "picket_kids",
    qname: "sub.malware.example",
    qtype: "AAAA",
    rcode: "NOERROR",
    decision: "block",
    reason: {
      step: 3,
      bundle: "block-common",
      key: "malware.example",
      kind: "subs",
      stage: "query",
    },
    answers: ["0.0.0.0"],
    cname: [],
    targets: [],
    tc: false,
    do: false,
    truncated: false,
    answer_missing: false,
    incomplete: false,
    cold_unchecked: [],
    lookups: [],
    versions: {
      bundles: { "block-common": "27184aadb4dd2894" },
      config: "184223b5cdd197dc",
    },
    response: "AAABAAABAAAAAAA=",
    response_decoded: {
      rcode: "NOERROR",
      flags: ["qr"],
      complete: true,
      answer: [],
      authority: [],
      additional: [],
    },
    ...overrides,
  };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("live alert evidence current feed checks and retained context (#1069)", () => {
  it.each([0, 1])("shows incomplete logging separately from the retained copy count (%i)", async (total) => {
    const alert = {
      id: 201,
      edge: "e-home",
      kind: "category_answered",
      title: "Answer flagged by a lookup provider",
      type: "security",
      area: "traffic",
      severity: "warning",
      state: "open",
      first_seen: "2026-12-18T13:41:54Z",
      last_seen: "2026-12-18T13:41:54Z",
      count: 1,
      details: {
        by: "provider",
        edge: "e-home",
        device: "02:11:22:33:44:55",
        record: "partial",
        provider: "watch",
        name: "late.example",
        profile: "kids",
        evidence_retained: false,
        unrecorded_answers: 0,
      },
    };
    const copy = makeEvidenceCopy({ id: "partial", qname: "late.example", decision: "rewrite", reason: null });
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      { method: "GET", path: "/alerts/201", body: { alert, history: [], history_dropped: 0 } },
      { method: "GET", path: "/alerts/201/evidence/partial", body: { item: copy, answers: [] } },
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/201/evidence",
        body: { items: total ? [copy] : [], total, next_cursor: null, answers: [], incomplete: false, examples: [], counts: {} },
      },
    ]);

    renderLive("/alerts/201");
    expect(await screen.findByText("Query evidence may be incomplete")).toBeInTheDocument();
    expect(screen.getByText(/some matching answers may still have copies/i)).toBeInTheDocument();
    expect(factValue(document.body, "Full query logging")).toBe("Unconfirmed");
    expect(screen.queryByText("Evidence retained")).not.toBeInTheDocument();
    expect(screen.queryByText("Answers without retained query records")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("link", { name: "Recorded evidence" }));
    if (total === 0) {
      expect(await screen.findByText("No evidence copies are retained for this alert.")).toBeInTheDocument();
      return;
    }
    expect(await screen.findByText("Retained copies (loaded 1 of 1)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /late.*example/i })).toHaveAttribute("href", expect.stringContaining("partial"));
    expect(screen.queryByText("No evidence copies are retained for this alert.")).not.toBeInTheDocument();
  });

  it("checks current feeds after log expiry, shows retained assignment/rule/feed context, keeps current result separate, and leaves export read-only and identical", async () => {
    const exportedBlobs: string[] = [];
    vi.spyOn(URL, "createObjectURL").mockImplementation((obj: Blob | MediaSource) => {
      if (obj instanceof Blob) {
        void obj.text().then((text) => exportedBlobs.push(text));
      }
      return "blob:test-export";
    });
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);

    const alert = {
      id: 501,
      kind: "category_blocked",
      dedupe_key: "category_blocked:02:11:22:33:44:55:malware.example",
      title: "Tablet was blocked from malware.example by a feed its profile alerts on",
      type: "security",
      area: "traffic",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-18T13:41:54Z",
      last_seen: "2026-12-18T13:41:54Z",
      count: 3,
      state: "open",
      resolved_by_hand: false,
      details: {
        answered_at: "2026-12-18T13:41:54Z",
        device: "02:11:22:33:44:55",
        source_addr: "192.0.2.21",
        domain: "malware.example",
        name: "sub.malware.example",
        edge: "e-home",
        profile: "kids",
        selected: "group_profile",
        assignment: "asgn-kids-42",
        record: "rec-exp-1",
        feeds: [{ feed: "hagezi-tif", category: "security" }],
      },
    };
    const copy = makeEvidenceCopy({ id: "rec-exp-1" });
    const snapshot = {
      exported_at: "2026-12-18T14:00:00Z",
      alert: {
        alert,
        history: [{ at: "2026-12-18T13:41:54Z", change: "raised", detail: { record: "rec-exp-1" } }],
        history_dropped: 0,
        device_context: null,
        device_id: "c-tablet",
      },
      evidence: {
        items: [copy],
        total: 1,
        examples: [],
        counts: { name: { "sub.malware.example": 3 } },
        incomplete: false,
        answers: [],
        rule: { domain: "malware.example", device: "02:11:22:33:44:55" },
      },
    };

    const api = mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      { method: "GET", path: "/alerts/501", body: snapshot.alert },
      {
        method: "GET",
        path: "/alerts/501/evidence",
        body: {
          items: [copy],
          next_cursor: null,
          total: 1,
          examples: [],
          counts: { name: { "sub.malware.example": 3 } },
          incomplete: false,
          answers: [],
          rule: { domain: "malware.example", device: "02:11:22:33:44:55" },
        },
      },
      { method: "GET", path: "/alerts/501/evidence/rec-exp-1", body: { item: copy, answers: [] } },
      { method: "GET", path: "/alerts/501/evidence/export", body: snapshot },
      {
        method: "GET",
        path: "/logs/rec-exp-1",
        refuses: true,
        body: () => reply(404, { error: { code: "not_found", message: "log expired" } }),
      },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-12-18T14:00:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [
            {
              id: "kids",
              name: "Kids",
              allow: ["allow-manual"],
              block: ["block-common"],
              trial_bundles: [],
              forward_zones: [],
              lookup_providers: [],
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "allow-manual", name: "Manual allow", purpose: "allow", feeds: [{ feed: "manual-allow" }] },
            { id: "block-common", name: "Block common", purpose: "block", feeds: [{ feed: "hagezi-tif" }] },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            { id: "manual-allow", name: "Manual allow feed", format: "adblock" },
            { id: "hagezi-tif", name: "HaGeZi Threat Intelligence", format: "adblock", category: "security" },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/bundles/allow-manual/explain",
        body: {
          bundle: "allow-manual",
          name: "sub.malware.example",
          outcome: "allow",
          step: "query",
          built: "same",
          feed_runs: { "manual-allow": 4 },
          represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
          matches: [{ feed: "manual-allow", line: 2, role: "decisive", rule: "@@||sub.malware.example^" }],
        },
      },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        body: {
          bundle: "block-common",
          name: "sub.malware.example",
          outcome: "block",
          step: "query",
          built: "same",
          feed_runs: { "hagezi-tif": 12 },
          represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
          matches: [{ feed: "hagezi-tif", line: 9, role: "decisive", rule: "||malware.example^" }],
        },
      },
    ]);

    renderLive("/alerts/501");
    await screen.findByRole("heading", { name: /Tablet was blocked from malware\[\.\]example/ });
    fireEvent.click(screen.getByRole("tab", { name: "Recorded evidence" }));

    // Expired log notice appears and no broken link to the expired query record is shown.
    expect(await screen.findByText("Original query expired from query log")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Open original query record/i })).not.toBeInTheDocument();

    // Retained profile, assignment, bundle version, defanged matched key and alerting feed context are anchored in fact rows.
    const copySection = screen.getByRole("heading", { name: /Evidence copy · rec-exp-1/i }).closest("section")!;
    expect(factValue(copySection, "Recorded decision")).toBe("Blocked");
    expect(factValue(copySection, "Profile")).toBe("Kids");
    expect(factValue(copySection, "Assignment")).toBe("Client group profile");
    expect(factValue(copySection, "Assignment ID")).toBe("asgn-kids-42");
    expect(factValue(copySection, "Block bundle")).toBe("Block common · version 27184aadb4dd");
    expect(factValue(copySection, "Matched key")).toBe("malware[.]example");
    expect(factValue(copySection, "Alerting feed")).toBe("HaGeZi Threat Intelligence (security)");

    // Lazy catalog: profile has no forward zones or lookup providers so those endpoints are not fetched.
    expect(api.calls.some((c) => c.path === "/forward-zones")).toBe(false);
    expect(api.calls.some((c) => c.path === "/lookup-providers")).toBe(false);

    // Export evidence BEFORE running current feed check.
    fireEvent.click(screen.getByRole("button", { name: /Export evidence/i }));
    await waitFor(() => expect(exportedBlobs).toHaveLength(1));
    const exportBefore = exportedBlobs[0]!;

    // Run live current feed check on the expired copy.
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    const checkSection = screen.getByRole("heading", { name: "Current feeds check" }).closest("section")!;
    expect(await within(checkSection).findByText("@@||sub.malware.example^")).toBeInTheDocument();
    expect(within(checkSection.querySelector("output.check-result")!).getByText("Allowed")).toBeInTheDocument();
    expect(
      within(checkSection).getByText(/The recorded decision and exported evidence stay unchanged/i),
    ).toBeInTheDocument();

    // Every explain call carried full retained query context against current feeds and NEVER sent `head`.
    const explainCalls = api.calls.filter((c) => c.path.endsWith("/explain"));
    expect(explainCalls).toHaveLength(2);
    for (const c of explainCalls) {
      expect(c.query.get("name")).toBe("sub.malware.example");
      expect(c.query.get("qtype")).toBe("AAAA");
      expect(c.query.get("client")).toBe("02:11:22:33:44:55");
      expect(c.query.get("source_addr")).toBe("192.0.2.21");
      expect(c.query.get("tags")).toBe("picket_kids");
      expect(c.query.get("head")).toBeNull();
    }

    // Recorded copy decision stayed Blocked (separate from current Allowed outcome).
    expect(factValue(copySection, "Recorded decision")).toBe("Blocked");
    expect(within(copySection).queryByText("@@||sub.malware.example^")).not.toBeInTheDocument();

    // Export evidence AFTER running current feed check -> exactly two GET export calls, zero writes, identical bytes.
    fireEvent.click(screen.getByRole("button", { name: /Export evidence/i }));
    await waitFor(() => expect(exportedBlobs).toHaveLength(2));
    expect(api.calls.filter((c) => c.path === "/alerts/501/evidence/export")).toHaveLength(2);
    expect(api.calls.filter((c) => c.method !== "GET")).toHaveLength(0);
    expect(exportedBlobs[1]).toBe(exportBefore);
    expect(JSON.parse(exportedBlobs[1]!) as unknown).toMatchObject({
      exported_at: "2026-12-18T14:00:00Z",
      evidence: { total: 1, items: [{ id: "rec-exp-1", decision: "block", response: "AAABAAABAAAAAAA=" }] },
    });
  });

  it("handles multiple copies across pages, category_answered value!=qname response check, trigger-only alert context, deleted/missing profiles, root names, and resync eviction", async () => {
    const alert = {
      id: 502,
      kind: "category_answered",
      dedupe_key: "category_answered:feed:hagezi-tif:e-home:mac:02:11:22:33:44:55:badcdn.example",
      title: "Kids console got an answer for badcdn.example, which feed hagezi-tif now blocks",
      type: "security",
      area: "traffic",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: "hagezi-tif",
      feed_provider: null,
      first_seen: "2026-12-18T10:00:00Z",
      last_seen: "2026-12-18T12:00:00Z",
      count: 4,
      state: "open",
      resolved_by_hand: false,
      details: {
        source: "feed",
        feed: "hagezi-tif",
        category: "security",
        domain: "badcdn.example",
        name: "www.site.example",
        stage: "cname",
        value: "tracker.badcdn.example",
        rule: "||tracker.badcdn.example^",
        line: 42,
        run: 7,
        profile: "kids",
        record: "rec-multi-1",
      },
    };

    const copy1 = makeEvidenceCopy({
      id: "rec-multi-1",
      seq: 10,
      qname: "www.site.example",
      qtype: "A",
      decision: "allow",
      reason: { step: 6 },
      cname: ["tracker.badcdn.example"],
      profile: "kids",
      selected: "network_profile",
      assignment: "asgn-net-1",
    });
    const copy2DeletedProfile = makeEvidenceCopy({
      id: "rec-multi-2",
      seq: 9,
      qname: "second.badcdn.example",
      qtype: "A",
      decision: "allow",
      reason: { step: 6 },
      profile: "retired-kids",
      selected: "device_tag",
      assignment: null,
    });
    const copy3RefusedNoProfile = makeEvidenceCopy({
      id: "rec-multi-3",
      seq: 8,
      qname: "third.badcdn.example",
      qtype: "A",
      decision: "refused",
      rcode: "REFUSED",
      reason: null,
      profile: null,
      selected: null,
      refusal: "network_unassigned",
      assignment: null,
    });
    const copy4RootName = makeEvidenceCopy({
      id: "rec-multi-4",
      seq: 7,
      qname: ".",
      qtype: "NS",
      decision: "allow",
      reason: { step: 6 },
      profile: "kids",
      selected: "network_profile",
      assignment: null,
    });

    const copyById = new Map<string, ReturnType<typeof makeEvidenceCopy>>([
      ["rec-multi-1", copy1],
      ["rec-multi-2", copy2DeletedProfile],
      ["rec-multi-3", copy3RefusedNoProfile],
      ["rec-multi-4", copy4RootName],
    ]);
    let copy1Evicted = false;

    const api = mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/502",
        body: {
          alert,
          history: [{ at: "2026-12-18T12:00:00Z", change: "raised", detail: { record: "rec-multi-1" } }],
          history_dropped: 0,
          device_context: null,
          device_id: "c-tablet",
        },
      },
      {
        method: "GET",
        path: "/alerts/502/evidence",
        body: (c: Call) => {
          if (c.query.get("cursor") === "MTA") {
            return {
              items: [copy3RefusedNoProfile, copy4RootName],
              next_cursor: null,
              total: 4,
              examples: [],
              counts: {},
              incomplete: false,
              answers: [],
              rule: null,
            };
          }
          return {
            items: [copy1, copy2DeletedProfile],
            next_cursor: "MTA",
            total: 4,
            examples: [],
            counts: { name: { "www.site.example": 2 } },
            incomplete: false,
            answers: [],
            rule: { domain: "badcdn.example", answers: true },
          };
        },
      },
      {
        method: "GET",
        path: /^\/alerts\/502\/evidence\/rec-multi-\d+$/,
        refuses: true,
        body: (c: Call) => {
          const recId = c.path.split("/").pop() ?? "";
          if (recId === "rec-multi-1" && copy1Evicted) {
            return reply(404, { error: { code: "not_found", message: "copy evicted" } });
          }
          const found = copyById.get(recId);
          return found
            ? { item: found, answers: [] }
            : reply(404, { error: { code: "not_found", message: "missing" } });
        },
      },
      {
        method: "GET",
        path: /^\/logs\/rec-multi-/,
        refuses: true,
        body: () => reply(404, { error: { code: "not_found", message: "expired" } }),
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [
            {
              id: "kids",
              name: "Kids",
              allow: [],
              block: ["block-sec"],
              trial_bundles: [],
              forward_zones: [],
              lookup_providers: [],
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [{ id: "block-sec", name: "Security blocks", purpose: "block", feeds: [{ feed: "hagezi-tif" }] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [{ id: "hagezi-tif", name: "HaGeZi Threat Intelligence", format: "adblock", category: "security" }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/bundles/block-sec/explain",
        body: (c: Call) => {
          if (c.query.get("name") === "tracker.badcdn.example") {
            return {
              bundle: "block-sec",
              name: "tracker.badcdn.example",
              outcome: "block",
              step: "query",
              built: "differs",
              feed_runs: { "hagezi-tif": 7 },
              represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
              matches: [{ feed: "hagezi-tif", line: 42, role: "decisive", rule: "||tracker.badcdn.example^" }],
            };
          }
          return {
            bundle: "block-sec",
            name: c.query.get("name") ?? "",
            outcome: "none",
            step: "query",
            built: "same",
            feed_runs: { "hagezi-tif": 7 },
            represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
            matches: [],
          };
        },
      },
    ]);

    renderLive("/alerts/502");
    openSocket();
    await screen.findByRole("heading", { name: /Kids console got an answer/i });
    fireEvent.click(screen.getByRole("tab", { name: "Recorded evidence" }));

    // Copy 1 (trigger copy): shows retained retro-match feed, value, rule, and assignment.
    const copy1Section = (await screen.findByRole("heading", { name: /Evidence copy · rec-multi-1/i })).closest(
      "section",
    )!;
    expect(within(copy1Section).getByText("Copy 1 of 2")).toBeInTheDocument();
    expect(factValue(copy1Section, "Recorded decision")).toBe("Allowed");
    expect(factValue(copy1Section, "Assignment")).toBe("Network profile");
    await waitFor(() =>
      expect(factValue(copy1Section, "Matching feed")).toBe("HaGeZi Threat Intelligence (security · run #7)"),
    );
    expect(factValue(copy1Section, "Matched value")).toBe("tracker[.]badcdn[.]example");
    expect(within(copy1Section).getByText("||tracker.badcdn.example^")).toBeInTheDocument();

    // Check current feeds on Copy 1: checks query name www.site.example first (Allowed), then CNAME answer target tracker.badcdn.example (Blocked).
    const callsBeforeCheck = api.calls.length;
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    const checkSection1 = screen.getByRole("heading", { name: "Current feeds check" }).closest("section")!;
    expect(
      await within(checkSection1).findByRole("heading", {
        name: /Response check · CNAME target tracker\[\.\]badcdn\[\.\]example \(CNAME\)/i,
      }),
    ).toBeInTheDocument();
    expect(within(checkSection1).getByText(/Published bundle builds may differ until rebuilt/i)).toBeInTheDocument();
    const explainCalls = api.calls.slice(callsBeforeCheck).filter((c) => c.path === "/bundles/block-sec/explain");
    expect(explainCalls.map((c) => [c.query.get("name"), c.query.get("qtype"), c.query.get("value_type")])).toEqual([
      ["www.site.example", "A", "name"],
      ["tracker.badcdn.example", "CNAME", "name"],
    ]);
    expect(factValue(copy1Section, "Recorded decision")).toBe("Allowed");

    const explainCountAfterCopy1 = api.calls.filter((c) => c.path.endsWith("/explain")).length;

    // Move to Copy 2 (non-trigger copy, deleted profile): alert's retro rule/feed must NOT leak onto Copy 2.
    fireEvent.click(within(copy1Section).getByRole("button", { name: "Next copy" }));
    const copy2Section = (await screen.findByRole("heading", { name: /Evidence copy · rec-multi-2/i })).closest(
      "section",
    )!;
    expect(factValue(copy2Section, "Profile")).toBe("retired-kids (deleted)");
    expect(factValue(copy2Section, "Assignment")).toBe("Device tag profile");
    expect(factValue(copy2Section, "Matching feed")).toBeNull();
    expect(within(copy2Section).queryByText("||tracker.badcdn.example^")).not.toBeInTheDocument();
    expect(await screen.findByText("Current feed check unavailable")).toBeInTheDocument();
    expect(screen.getByText(/Profile retired-kids no longer exists on Core/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Check current feeds/i })).toHaveAttribute("aria-disabled", "true");

    // Load page 2 and select Copy 3 (missing profile / refused).
    fireEvent.click(screen.getByRole("button", { name: "Load more copies" }));
    fireEvent.click(await screen.findByRole("link", { name: /third\[\.\]badcdn\[\.\]example/i }));
    const copy3Section = (await screen.findByRole("heading", { name: /Evidence copy · rec-multi-3/i })).closest(
      "section",
    )!;
    expect(factValue(copy3Section, "Profile")).toBe("None");
    expect(factValue(copy3Section, "Assignment")).toBe("Refused · No network profile");
    expect(screen.getByText(/No profile was applied to this query \(No network profile\)/i)).toBeInTheDocument();

    // Select Copy 4 (root name "."): unavailable check explains why without calling explain.
    fireEvent.click(screen.getByRole("link", { name: /^\s*\.\s*$/ }));
    await screen.findByRole("heading", { name: /Evidence copy · rec-multi-4/i });
    expect(screen.getByText(/The retained name \(\.\) cannot be checked against current feeds/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.path.endsWith("/explain"))).toHaveLength(explainCountAfterCopy1);

    // Return to Copy 1, simulate Core evicting it, emit WS resync -> shows "Evidence copy no longer retained".
    fireEvent.click(screen.getByRole("link", { name: /www\[\.\]site\[\.\]example/i }));
    await screen.findByRole("heading", { name: /Evidence copy · rec-multi-1/i });
    copy1Evicted = true;
    act(() => {
      socket().emit({ type: "resync", data: {} });
    });
    expect(await screen.findByText("Evidence copy no longer retained")).toBeInTheDocument();
  });

  it.each([
    { what: "an address hint", qtype: "HTTPS", stage: "svcb_hint", value: "198.51.100.9", noun: "SVCB/HTTPS address hint", checked: "HTTPS", type: "address" },
    { what: "a target that reads like the hint", qtype: "SVCB", stage: "svcb", value: "198.51.100.9", noun: "SVCB/HTTPS target", checked: "SVCB", type: "name" },
    { what: "an address", qtype: "A", stage: "answer_ip", value: "198.51.100.9", noun: "answer IP", checked: "A", type: "address" },
    { what: "an IPv4 address of an AAAA answer", qtype: "AAAA", stage: "answer_ip", value: "198.51.100.9", noun: "answer IP", checked: "AAAA", type: "address" },
    { what: "the query name", qtype: "HTTPS", stage: "query", value: "front.example", noun: null, checked: null, type: null },
    { what: "an address, with a query name that reads like it", qname: "198.51.100.9", qtype: "A", stage: "answer_ip", value: "198.51.100.9", noun: "answer IP", checked: "A", type: "address" },
  ])("checks a retro-match at the stage Core matched, on the triggering copy only: $what", async ({ qname = "front.example", qtype, stage, value, noun, checked, type }) => {
    const alert = {
      id: 510,
      kind: "category_answered",
      dedupe_key: "category_answered:feed:sec:e-home:tablet:front.example",
      title: "Tablet got an answer for front.example, which feed sec now blocks",
      type: "security",
      area: "traffic",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: "sec",
      feed_provider: null,
      first_seen: "2026-12-18T10:00:00Z",
      last_seen: "2026-12-18T10:00:00Z",
      count: 2,
      state: "open",
      resolved_by_hand: false,
      details: { source: "feed", feed: "sec", name: "front.example", domain: "front.example", stage, value, rule: "/retro/", run: 3, record: "rec-trigger" },
    };
    // Both copies hold the value at every stage: only Core's says which one the rule matched.
    const held = { qname, qtype, decision: "allow", reason: { step: 6 }, answers: ["198.51.100.9"], targets: ["198.51.100.9"] };
    const copies = [
      makeEvidenceCopy({ ...held, id: "rec-trigger", seq: 2 }),
      makeEvidenceCopy({ ...held, id: "rec-other", seq: 1 }),
    ];
    const profile = { id: "kids", name: "Kids", allow: [], block: ["block-sec"], trial_bundles: [], forward_zones: [], lookup_providers: [] };
    const api = mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      { method: "GET", path: "/alerts/510", body: { alert, history: [], history_dropped: 0, device_context: null, device_id: null } },
      {
        method: "GET",
        path: "/alerts/510/evidence",
        body: { items: copies, next_cursor: null, total: 2, examples: [], counts: {}, incomplete: false, answers: [], rule: null },
      },
      {
        method: "GET",
        path: /^\/alerts\/510\/evidence\/rec-/,
        body: (c: Call) => ({ item: copies.find((copy) => c.path.endsWith(copy.id)), answers: [] }),
      },
      { method: "GET", path: "/profiles", body: { items: [profile], next_cursor: null } },
      {
        method: "GET",
        path: "/bundles",
        body: { items: [{ id: "block-sec", name: "Security blocks", purpose: "block", feeds: [{ feed: "sec" }] }], next_cursor: null },
      },
      { method: "GET", path: "/feeds", body: { items: [{ id: "sec", name: "Sec", format: "adblock", category: "security" }], next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/block-sec/explain",
        body: (c: Call) => ({
          bundle: "block-sec",
          name: c.query.get("name") ?? "",
          step: "query",
          built: "same",
          feed_runs: { sec: 3 },
          represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
          // An address range, as Core applies it: to addresses only.
          ...(c.query.get("name") === "198.51.100.9" && c.query.get("value_type") !== "name"
            ? { outcome: "block", matches: [{ feed: "sec", line: 9, role: "decisive", rule: "198.51.100.0/24" }] }
            : { outcome: "none", matches: [] }),
        }),
      },
    ]);
    const explained = () =>
      api.calls.filter((c) => c.path === "/bundles/block-sec/explain").map((c) => ["name", "qtype", "value_type"].map((k) => c.query.get(k)));
    const check = async (id: string) => {
      const copy = (await screen.findByRole("heading", { name: `Evidence copy · ${id}` })).closest("section")!;
      await waitFor(() =>
        expect(screen.getByRole("button", { name: /Check current feeds/i })).not.toHaveAttribute("aria-disabled", "true"),
      );
      fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
      await screen.findByText(/Evaluated against current feeds/i);
      await waitFor(() => expect(screen.queryByText(/^Checking current feeds for/i)).not.toBeInTheDocument());
      return copy;
    };

    renderLive("/alerts/510/evidence/rec-trigger");
    openSocket();
    const trigger = await check("rec-trigger");
    // The retro-match is shown beside the recorded decision, never as its reason.
    expect(factValue(trigger, "Recorded decision")).toBe("Allowed");
    expect(factValue(trigger, "Matched stage")).toBeNull();
    expect(factValue(trigger, "Matched value")).toBe(noun ? value : null);
    const headings = screen.queryAllByRole("heading", { name: /^Response check/ }).map((h) => h.textContent);
    expect(headings).toEqual(noun ? [`Response check · ${noun} ${value} (${checked})`] : []);
    expect(screen.queryAllByText("198.51.100.0/24")).toHaveLength(type === "address" ? 1 : 0);
    const query = [qname, qtype, "name"];
    expect(explained()).toEqual(noun ? [query, [value, checked, type]] : [query]);

    const before = explained().length;
    fireEvent.click(within(trigger).getByRole("button", { name: "Next copy" }));
    const other = await check("rec-other");
    expect(factValue(other, "Matched value")).toBeNull();
    expect(screen.queryByRole("heading", { name: /^Response check/ })).not.toBeInTheDocument();
    expect(explained().slice(before)).toEqual([query]);
  });

  it.each([
    { outcome: "exception", response_checks: "skip_after_allow", checked: true },
    { outcome: "exception", response_checks: "all", checked: true },
    { outcome: "allow", response_checks: "skip_after_allow", checked: false },
    { outcome: "allow", response_checks: "all", checked: true },
  ])("checks the answer after $outcome on the query name under $response_checks: $checked", async ({ outcome, response_checks, checked }) => {
    const alert = {
      id: 511,
      kind: "category_blocked",
      dedupe_key: "category_blocked:02:11:22:33:44:55:shop.example",
      title: "Tablet was blocked from shop.example",
      type: "security",
      area: "traffic",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-18T10:00:00Z",
      last_seen: "2026-12-18T10:00:00Z",
      count: 1,
      state: "open",
      resolved_by_hand: false,
      details: { name: "shop.example", domain: "shop.example", edge: "e-home", profile: "kids" },
    };
    const copy = makeEvidenceCopy({
      id: "rec-answer",
      qname: "shop.example",
      qtype: "A",
      profile: "kids",
      reason: { step: 5, bundle: "lists", key: "tracker.example", kind: "subs", stage: "cname", value: "cdn.tracker.example" },
    });
    const allows = outcome === "allow";
    const profile = {
      id: "kids", name: "Kids", allow: ["ok"], block: ["lists"], trial_bundles: [], forward_zones: [], lookup_providers: [], response_checks,
    };
    const explain = (bundle: string, rules: Record<string, [string, string]>) => ({
      method: "GET",
      path: `/bundles/${bundle}/explain`,
      body: (c: Call) => {
        const name = c.query.get("name") ?? "";
        const [result, rule] = rules[name] ?? ["none", ""];
        return {
          bundle, name, outcome: result, step: "query", built: "same", feed_runs: {},
          represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
          matches: rule ? [{ feed: bundle, line: 1, role: "decisive", rule }] : [],
        };
      },
    });
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      { method: "GET", path: "/alerts/511", body: { alert, history: [], history_dropped: 0, device_context: null, device_id: null } },
      {
        method: "GET",
        path: "/alerts/511/evidence",
        body: { items: [copy], next_cursor: null, total: 1, examples: [], counts: {}, incomplete: false, answers: [], rule: null },
      },
      { method: "GET", path: "/alerts/511/evidence/rec-answer", body: { item: copy, answers: [] } },
      { method: "GET", path: "/logs/rec-answer", refuses: true, body: () => reply(404, { error: { code: "not_found", message: "expired" } }) },
      { method: "GET", path: "/profiles", body: { items: [profile], next_cursor: null } },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "ok", name: "Allowed", purpose: "allow", feeds: [{ feed: "ok" }] },
            { id: "lists", name: "Lists", purpose: "block", feeds: [{ feed: "lists" }] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feeds", body: { items: [{ id: "ok", name: "Ok", format: "adblock" }, { id: "lists", name: "Lists", format: "adblock" }], next_cursor: null } },
      explain("ok", allows ? { "shop.example": ["allow", "||shop.example^"] } : {}),
      explain("lists", {
        "shop.example": ["exception", "@@||shop.example^"],
        "cdn.tracker.example": ["block", "||tracker.example^"],
      }),
    ]);

    renderLive("/alerts/511/evidence/rec-answer");
    await screen.findByRole("heading", { name: "Evidence copy · rec-answer" });
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Check current feeds/i })).not.toHaveAttribute("aria-disabled", "true"),
    );
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    const section = screen.getByRole("heading", { name: "Current feeds check" }).closest("section")!;
    if (checked) {
      expect(await within(section).findByRole("heading", { name: /^Response check · CNAME target/ })).toBeInTheDocument();
      expect(within(section).getByText("||tracker.example^")).toBeInTheDocument();
      expect(within(section).queryByText(/Response checks are skipped/)).not.toBeInTheDocument();
    } else {
      expect(await within(section).findByText(/Response checks are skipped after an allow bundle matched/)).toBeInTheDocument();
      expect(within(section).queryByRole("heading", { name: /^Response check/ })).not.toBeInTheDocument();
    }
    expect(within(section).queryAllByText(/its addresses are still checked against the block lists/)).toHaveLength(checked ? 1 : 0);
  });

  it("evaluates query-name ladder before answer checks (forwarded skips answer check; response_checks=all checks .local CNAME without local-name false positive; svcb 500 yields Unknown; wire_mismatch has no noise)", async () => {
    const forwardedAlert = {
      id: 503,
      kind: "category_blocked",
      dedupe_key: "category_blocked:02:11:22:33:44:55:cdn-hop.example",
      title: "Tablet was blocked from cdn-hop.example",
      type: "security",
      area: "traffic",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-18T13:00:00Z",
      last_seen: "2026-12-18T13:00:00Z",
      count: 3,
      state: "open",
      resolved_by_hand: false,
      details: { name: "www.cdn-hop.example", domain: "cdn-hop.example", edge: "e-home", profile: "strict" },
    };

    const copyForwarded = makeEvidenceCopy({
      id: "rec-fwd",
      qname: "www.cdn-hop.example",
      qtype: "AAAA",
      profile: "strict",
      ctag: "picket_strict",
      reason: { step: 5, bundle: "block-ip", key: "198.51.100.7", kind: "ip", stage: "answer_ip", value: "198.51.100.7" },
    });
    const copyLocalCname = makeEvidenceCopy({
      id: "rec-cname-local",
      seq: 2,
      qname: "app.allowed.example",
      qtype: "A",
      profile: "strict",
      ctag: "picket_strict",
      reason: { step: 5, bundle: "block-ip", key: "tracker.local", kind: "subs", stage: "cname", value: "tracker.local" },
    });
    const copySvcbError = makeEvidenceCopy({
      id: "rec-svcb",
      seq: 3,
      qname: "svc.example",
      qtype: "HTTPS",
      profile: "strict",
      ctag: "picket_strict",
      reason: { step: 5, bundle: "block-ip", key: "bad.svc.example", kind: "subs", stage: "svcb", value: "bad.svc.example" },
    });
    // A service target spelled like an address, and an address hint with the same text.
    const copyNumericTarget = makeEvidenceCopy({
      id: "rec-num-target",
      seq: 5,
      qname: "num-target.example",
      qtype: "HTTPS",
      profile: "strict",
      ctag: "picket_strict",
      reason: { step: 5, bundle: "block-ip", key: "100.77", kind: "subs", stage: "svcb", value: "198.51.100.77" },
    });
    const copyNumericHint = makeEvidenceCopy({
      id: "rec-num-hint",
      seq: 6,
      qname: "num-hint.example",
      qtype: "HTTPS",
      profile: "strict",
      ctag: "picket_strict",
      reason: { step: 5, bundle: "block-ip", key: "198.51.100.77", kind: "ip", stage: "svcb_hint", value: "198.51.100.77" },
    });
    const copyQueryUnknown = makeEvidenceCopy({
      id: "rec-qerr",
      seq: 4,
      qname: "broken-q.example",
      qtype: "A",
      profile: "strict",
      ctag: "picket_strict",
      reason: { step: 5, bundle: "block-ip", key: "198.51.100.9", kind: "ip", stage: "answer_ip", value: "198.51.100.9" },
    });
    const copyMap = new Map([
      ["rec-fwd", copyForwarded],
      ["rec-cname-local", copyLocalCname],
      ["rec-svcb", copySvcbError],
      ["rec-num-target", copyNumericTarget],
      ["rec-num-hint", copyNumericHint],
      ["rec-qerr", copyQueryUnknown],
    ]);

    const wireAlert = {
      id: 504,
      kind: "wire_mismatch",
      dedupe_key: "wire_mismatch:e-home:0.1.0",
      title: "Edge e-home: core decode disagreed",
      type: "operational",
      area: "health",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-18T13:00:00Z",
      last_seen: "2026-12-18T13:00:00Z",
      count: 1,
      state: "open",
      resolved_by_hand: false,
      details: { edge: "e-home", qname: "www.example.com", kinds: ["answers"] },
    };

    const emptyBlockAlert = {
      id: 505,
      kind: "category_blocked",
      dedupe_key: "category_blocked:02:11:22:33:44:55:budget.example",
      title: "Tablet was blocked from budget.example",
      type: "security",
      area: "traffic",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-18T13:00:00Z",
      last_seen: "2026-12-18T13:00:00Z",
      count: 1,
      state: "open",
      resolved_by_hand: false,
      details: { name: "budget.example", edge: "e-home", profile: "strict" },
    };

    const api = mockApi([
      { method: "GET", path: "/alerts", body: { items: [forwardedAlert, wireAlert, emptyBlockAlert], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/503",
        body: { alert: forwardedAlert, history: [], history_dropped: 0, device_context: null, device_id: null },
      },
      {
        method: "GET",
        path: "/alerts/503/evidence",
        body: {
          items: [copyForwarded, copyLocalCname, copySvcbError, copyNumericTarget, copyNumericHint, copyQueryUnknown],
          next_cursor: null,
          total: 6,
          examples: [],
          counts: {},
          incomplete: false,
          answers: [],
          rule: { domain: "cdn-hop.example" },
        },
      },
      {
        method: "GET",
        path: /^\/alerts\/503\/evidence\/rec-/,
        body: (c: Call) => ({ item: copyMap.get(c.path.split("/").pop() ?? ""), answers: [] }),
      },
      {
        method: "GET",
        path: "/logs/rec-fwd",
        body: {
          ...copyForwarded,
          context: {
            profile_selection: { listener: "lan-dns", reason: "group_profile" },
            policy: { edge_config: null, edge_config_recorded: null, bundles: {} },
            since: { profile_changed: false, bundle_changed: [], complete: true },
          },
          response: { incomplete: false, approximate: false, records: [], decoded: null },
          answer: null,
          attribution: null,
          would_blocks: [],
          lookups: [],
        },
      },
      {
        method: "GET",
        path: /^\/logs\/rec-(cname-local|svcb|num-target|num-hint|qerr)$/,
        refuses: true,
        body: () => reply(404, { error: { code: "not_found", message: "expired" } }),
      },
      {
        method: "GET",
        path: "/alerts/504",
        body: { alert: wireAlert, history: [], history_dropped: 0, device_context: null, device_id: null },
      },
      {
        method: "GET",
        path: "/alerts/504/evidence",
        body: { items: [], next_cursor: null, total: 0, examples: [], counts: {}, incomplete: false, answers: [], rule: null },
      },
      {
        method: "GET",
        path: "/alerts/505",
        body: { alert: emptyBlockAlert, history: [], history_dropped: 0, device_context: null, device_id: null },
      },
      {
        method: "GET",
        path: "/alerts/505/evidence",
        body: { items: [], next_cursor: null, total: 0, examples: [], counts: {}, incomplete: false, answers: [], rule: null },
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [
            {
              id: "strict",
              name: "Strict",
              allow: ["allow-ok"],
              block: ["block-ip"],
              trial_bundles: [],
              forward_zones: ["z-lab"],
              lookup_providers: [],
              response_checks: "all",
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "allow-ok", name: "Allow OK", purpose: "allow", feeds: [{ feed: "allow-feed" }] },
            { id: "block-ip", name: "Response blocklist", purpose: "block", feeds: [{ feed: "ip-feed" }] },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            { id: "allow-feed", name: "Allow feed", format: "adblock" },
            { id: "ip-feed", name: "Bad targets", format: "adblock", category: "security" },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/forward-zones",
        body: { items: [{ id: "z-lab", zone: "cdn-hop.example", group: "g-local", fallback: "none" }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/upstream-groups",
        body: { items: [{ id: "g-local", name: "Local Router", upstreams: ["u-lan"], strategy: "fastest" }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/bundles/allow-ok/explain",
        body: (c: Call) => {
          if (c.query.get("name") === "app.allowed.example") {
            return {
              bundle: "allow-ok",
              name: "app.allowed.example",
              outcome: "allow",
              step: "query",
              built: "same",
              feed_runs: {},
              represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
              matches: [{ feed: "allow-feed", line: 1, role: "decisive", rule: "@@||app.allowed.example^" }],
            };
          }
          return {
            bundle: "allow-ok",
            name: c.query.get("name") ?? "",
            outcome: "none",
            step: "query",
            built: "same",
            feed_runs: {},
            represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
            matches: [],
          };
        },
      },
      {
        method: "GET",
        path: "/bundles/block-ip/explain",
        refuses: true,
        body: (c: Call) => {
          const name = c.query.get("name") ?? "";
          if (name === "tracker.local") {
            return {
              bundle: "block-ip",
              name: "tracker.local",
              outcome: "block",
              step: "query",
              built: "same",
              feed_runs: {},
              represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
              matches: [{ feed: "ip-feed", line: 5, role: "decisive", rule: "||tracker.local^" }],
            };
          }
          // An address range, as Core applies it: to addresses only.
          if (name === "198.51.100.77" && c.query.get("value_type") !== "name") {
            return {
              bundle: "block-ip",
              name,
              outcome: "block",
              step: "query",
              built: "same",
              feed_runs: {},
              represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
              matches: [{ feed: "ip-feed", line: 9, role: "decisive", rule: "198.51.100.0/24" }],
            };
          }
          if (name === "bad.svc.example" || name === "broken-q.example") {
            return reply(500, { error: { code: "internal", message: "explain unavailable" } });
          }
          return {
            bundle: "block-ip",
            name,
            outcome: "none",
            step: "query",
            built: "same",
            feed_runs: {},
            represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
            matches: [],
          };
        },
      },
    ]);

    // 1. Copy A: query name matches forward zone z-lab -> Forwarded, skips answer check (0 explain calls).
    const first = renderLive("/alerts/503");
    await screen.findByRole("heading", { name: /Tablet was blocked from cdn-hop\[\.\]example/i });
    fireEvent.click(screen.getByRole("tab", { name: "Recorded evidence" }));
    expect(await screen.findByRole("link", { name: /Open original query record/i })).toBeInTheDocument();

    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Check current feeds/i })).not.toHaveAttribute("aria-disabled", "true"),
    );
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    const fwdCheck = screen.getByRole("heading", { name: "Current feeds check" }).closest("section")!;
    expect(await within(fwdCheck).findByText("Forwarded")).toBeInTheDocument();
    expect(within(fwdCheck).getByText(/Response checks do not run because the query-name step already decided/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.path.endsWith("/explain"))).toHaveLength(0);

    // 2. Copy B: query name allowed, response_checks=all -> checks CNAME target tracker.local with qtype=CNAME (NOT misreported as Local answer).
    fireEvent.click(screen.getByRole("button", { name: "Next copy" }));
    await screen.findByRole("heading", { name: /Evidence copy · rec-cname-local/i });
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    const cnameCheck = screen.getByRole("heading", { name: "Current feeds check" }).closest("section")!;
    expect(
      await within(cnameCheck).findByRole("heading", { name: /Response check · CNAME target tracker\.local \(CNAME\)/i }),
    ).toBeInTheDocument();
    expect(within(cnameCheck).getByText("||tracker.local^")).toBeInTheDocument();
    expect(within(cnameCheck).queryByText("Local answer")).not.toBeInTheDocument();
    expect(
      api.calls.some(
        (c) =>
          c.path === "/bundles/block-ip/explain" &&
          c.query.get("name") === "tracker.local" &&
          c.query.get("qtype") === "CNAME",
      ),
    ).toBe(true);

    // 3. Copy C: SVCB target explain 500 -> Unknown (never guesses Allowed), with qtype=HTTPS.
    fireEvent.click(screen.getByRole("button", { name: "Next copy" }));
    await screen.findByRole("heading", { name: /Evidence copy · rec-svcb/i });
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    const svcbCheck = screen.getByRole("heading", { name: "Current feeds check" }).closest("section")!;
    expect(await within(svcbCheck).findByText("Unknown")).toBeInTheDocument();
    expect(within(svcbCheck).getByText(/Could not check Response blocklist: explain unavailable/i)).toBeInTheDocument();
    expect(
      api.calls.some(
        (c) =>
          c.path === "/bundles/block-ip/explain" &&
          c.query.get("name") === "bad.svc.example" &&
          c.query.get("qtype") === "HTTPS",
      ),
    ).toBe(true);
    // Copies with the same text as a service target and as an address hint: a name is not an address.
    fireEvent.click(screen.getByRole("button", { name: "Next copy" }));
    await screen.findByRole("heading", { name: /Evidence copy · rec-num-target/i });
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    const targetCheck = screen.getByRole("heading", { name: "Current feeds check" }).closest("section")!;
    expect(
      await within(targetCheck).findByRole("heading", { name: /Response check · SVCB\/HTTPS target .+ \(HTTPS\)/i }),
    ).toBeInTheDocument();
    expect(within(targetCheck).queryByText("Blocked")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Next copy" }));
    await screen.findByRole("heading", { name: /Evidence copy · rec-num-hint/i });
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    const hintCheck = screen.getByRole("heading", { name: "Current feeds check" }).closest("section")!;
    expect(await within(hintCheck).findByText("198.51.100.0/24")).toBeInTheDocument();
    const numericCalls = api.calls.filter(
      (c) => c.path === "/bundles/block-ip/explain" && c.query.get("name") === "198.51.100.77",
    );
    expect(numericCalls.map((c) => [c.query.get("qtype"), c.query.get("value_type")])).toEqual([
      ["HTTPS", "name"],
      ["HTTPS", "address"],
    ]);

    // 3b. Copy D: query-name explain 500 -> Unknown and response-skip text explains the query check could not complete.
    fireEvent.click(screen.getByRole("button", { name: "Next copy" }));
    await screen.findByRole("heading", { name: /Evidence copy · rec-qerr/i });
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    const qerrCheck = screen.getByRole("heading", { name: "Current feeds check" }).closest("section")!;
    expect(await within(qerrCheck).findByText("Unknown")).toBeInTheDocument();
    expect(
      within(qerrCheck).getByText(
        /Response checks did not run because the query-name check could not be completed against current feeds\./i,
      ),
    ).toBeInTheDocument();
    expect(api.calls.some((c) => c.query.get("name") === "198.51.100.9")).toBe(false);
    first.unmount();

    // 4. wire_mismatch with 0 copies has no noisy "Current feed check unavailable" notice.
    const second = renderLive("/alerts/504");
    await screen.findByRole("heading", { name: /Edge e-home: core decode disagreed/i });
    fireEvent.click(screen.getByRole("tab", { name: "Recorded evidence" }));
    expect(await screen.findByText("Evidence summary")).toBeInTheDocument();
    expect(screen.queryByText("Current feed check unavailable")).not.toBeInTheDocument();
    second.unmount();

    // 5. Security alert with 0 copies shows concise unavailable explanation (no fabricated alert-level check).
    renderLive("/alerts/505");
    await screen.findByRole("heading", { name: /Tablet was blocked from budget\[\.\]example/i });
    fireEvent.click(screen.getByRole("tab", { name: "Recorded evidence" }));
    expect(await screen.findByText("Current feed check unavailable")).toBeInTheDocument();
    expect(
      screen.getByText(/No retained query copy is available to check against current feeds for this alert/i),
    ).toBeInTheDocument();
  });

  it("prevents stale in-flight race across copy switches, aborts on Hide, flags stale profile edits, omits invalid source_addr, and retries failed profiles/prerequisites", async () => {
    const alert = {
      id: 506,
      kind: "category_blocked",
      dedupe_key: "category_blocked:02:11:22:33:44:55:race.example",
      title: "Tablet was blocked from race.example",
      type: "security",
      area: "traffic",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-18T13:00:00Z",
      last_seen: "2026-12-18T13:00:00Z",
      count: 2,
      state: "open",
      resolved_by_hand: false,
      details: { name: "one.race.example", domain: "race.example", edge: "e-home", profile: "kids" },
    };
    const copy1 = makeEvidenceCopy({
      id: "rec-race-1",
      qname: "one.race.example",
      qtype: "A",
      source_addr: "not-an-ip",
      profile: "kids",
    });
    const copy2 = makeEvidenceCopy({
      id: "rec-race-2",
      seq: 2,
      qname: "two.race.example",
      qtype: "A",
      profile: "empty-profile",
    });

    let failProfiles = true;
    let failZones = true;
    let profileBlockList = ["block-a"];
    let failScopes = true;
    let resolveSlowExplain: ((value: unknown) => void) | null = null;

    const api = mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/506",
        body: { alert, history: [], history_dropped: 0, device_context: null, device_id: null },
      },
      {
        method: "GET",
        path: "/alerts/506/evidence",
        body: {
          items: [copy1, copy2],
          next_cursor: null,
          total: 2,
          examples: [],
          counts: {},
          incomplete: false,
          answers: [],
          rule: { domain: "race.example" },
        },
      },
      { method: "GET", path: "/alerts/506/evidence/rec-race-1", body: { item: copy1, answers: [] } },
      { method: "GET", path: "/alerts/506/evidence/rec-race-2", body: { item: copy2, answers: [] } },
      {
        method: "GET",
        path: /^\/logs\/rec-race-/,
        refuses: true,
        body: () => reply(404, { error: { code: "not_found", message: "expired" } }),
      },
      {
        method: "GET",
        path: "/profiles",
        refuses: true,
        body: () => {
          if (failProfiles) return reply(503, { error: { code: "starting", message: "profiles busy" } });
          return {
            items: [
              {
                id: "kids",
                name: "Kids",
                allow: [],
                block: profileBlockList,
                trial_bundles: [],
                forward_zones: ["z-1"],
                lookup_providers: [{ provider: "lp-1", timing: "before_answer" }],
              },
              {
                id: "empty-profile",
                name: "Empty profile",
                allow: [],
                block: [],
                trial_bundles: [],
                forward_zones: [],
                lookup_providers: [],
              },
            ],
            next_cursor: null,
          };
        },
      },
      {
        method: "GET",
        path: "/forward-zones",
        refuses: true,
        body: () => {
          if (failZones) return reply(500, { error: { code: "internal", message: "zones down" } });
          return { items: [{ id: "z-1", zone: "internal.lan", group: "g-1", fallback: "none" }], next_cursor: null };
        },
      },
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/profiles/kids/lookup-scopes",
        refuses: true,
        body: () => (failScopes ? reply(500, { error: { code: "internal", message: "scopes down" } }) : { items: [] }),
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [{ id: "block-a", name: "Block A", purpose: "block", feeds: [{ feed: "f-a" }] }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feeds", body: { items: [{ id: "f-a", name: "Feed A", format: "adblock" }], next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/block-a/explain",
        body: () =>
          new Promise((resolve) => {
            resolveSlowExplain = resolve;
          }),
      },
    ]);

    const { qc, unmount } = renderLive("/alerts/506");
    await screen.findByRole("heading", { name: /Tablet was blocked from race\[\.\]example/i });
    fireEvent.click(screen.getByRole("tab", { name: "Recorded evidence" }));

    // 1. Profiles load error -> Retry refetches /profiles.
    expect(await screen.findByText(/Could not load current profiles: profiles busy/i)).toBeInTheDocument();
    failProfiles = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));

    // 2. Forward zones prerequisite error -> Retry refetches /forward-zones.
    expect(await screen.findByText(/Could not load forward zones: zones down/i)).toBeInTheDocument();
    failZones = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));

    // Lookup scopes prerequisite error alone -> Retry refetches them.
    expect(await screen.findByText(/scopes down/i)).toBeInTheDocument();
    failScopes = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));

    // 3. Start slow check on Copy 1, verify invalid source_addr is omitted, then switch to Copy 2 mid-flight.
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Check current feeds/i })).not.toHaveAttribute("aria-disabled", "true"),
    );
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    await waitFor(() => expect(resolveSlowExplain).not.toBeNull());
    const slowCall = api.calls.find((c) => c.path === "/bundles/block-a/explain");
    expect(slowCall?.query.get("source_addr")).toBeNull();

    // Switch to Copy 2 BEFORE Copy 1's explain resolves, then resolve Copy 1's stale response.
    fireEvent.click(screen.getByRole("button", { name: "Next copy" }));
    await screen.findByRole("heading", { name: /Evidence copy · rec-race-2/i });
    act(() => {
      resolveSlowExplain?.({
        bundle: "block-a",
        name: "one.race.example",
        outcome: "block",
        step: "query",
        built: "same",
        feed_runs: {},
        represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
        matches: [{ feed: "f-a", line: 1, role: "decisive", rule: "||one.race.example^" }],
      });
    });
    // Copy 1's result must NEVER appear on Copy 2.
    expect(screen.queryByText("||one.race.example^")).not.toBeInTheDocument();

    // Empty-bundle profile on Copy 2 succeeds without calling explain.
    const explainsBeforeCopy2 = api.calls.filter((c) => c.path.endsWith("/explain")).length;
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    expect(
      await screen.findByText(/No allow, block, or trial bundles are assigned to this profile\./i),
    ).toBeInTheDocument();
    expect(api.calls.filter((c) => c.path.endsWith("/explain"))).toHaveLength(explainsBeforeCopy2);

    // 4. Switch back to Copy 1, start check, Hide mid-check -> resolving late does not reopen result.
    resolveSlowExplain = null;
    fireEvent.click(screen.getByRole("button", { name: "Previous copy" }));
    await screen.findByRole("heading", { name: /Evidence copy · rec-race-1/i });
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    await waitFor(() => expect(resolveSlowExplain).not.toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "Hide" }));
    act(() => {
      resolveSlowExplain?.({
        bundle: "block-a",
        name: "one.race.example",
        outcome: "block",
        step: "query",
        built: "same",
        feed_runs: {},
        represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
        matches: [{ feed: "f-a", line: 1, role: "decisive", rule: "||one.race.example^" }],
      });
    });
    expect(screen.queryByText("||one.race.example^")).not.toBeInTheDocument();

    // 5. Run check to completion on Copy 1, then change profile's block list -> stale configuration warning appears.
    resolveSlowExplain = null;
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    await waitFor(() => expect(resolveSlowExplain).not.toBeNull());
    act(() => {
      resolveSlowExplain?.({
        bundle: "block-a",
        name: "one.race.example",
        outcome: "block",
        step: "query",
        built: "same",
        feed_runs: {},
        represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
        matches: [{ feed: "f-a", line: 1, role: "decisive", rule: "||one.race.example^" }],
      });
    });
    expect(await screen.findByText("||one.race.example^")).toBeInTheDocument();

    profileBlockList = [];
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["config", "profiles"] });
    });
    expect(await screen.findByText("Profile configuration changed since this check")).toBeInTheDocument();

    // 6. Start a check and unmount mid-flight -> late explain settlement causes no errors or leaks.
    profileBlockList = ["block-a"];
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["config", "profiles"] });
    });
    await waitFor(() =>
      expect(screen.queryByText("Profile configuration changed since this check")).not.toBeInTheDocument(),
    );
    resolveSlowExplain = null;
    fireEvent.click(screen.getByRole("button", { name: /Check current feeds/i }));
    await waitFor(() => expect(resolveSlowExplain).not.toBeNull());
    unmount();
    act(() => {
      resolveSlowExplain?.({
        bundle: "block-a",
        name: "one.race.example",
        outcome: "block",
        step: "query",
        built: "same",
        feed_runs: {},
        represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
        matches: [{ feed: "f-a", line: 1, role: "decisive", rule: "||one.race.example^" }],
      });
    });
  });
});
