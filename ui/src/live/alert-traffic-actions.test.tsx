import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { AlertDetail } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import { chooseComboboxOption } from "./provider-test-helpers";

afterEach(cleanup);

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeTrafficDetail(overrides: Partial<AlertDetail["alert"]>): AlertDetail {
  const alert: AlertDetail["alert"] = {
    id: 201,
    dedupe_key: `${overrides.kind ?? "category_answered"}:test`,
    kind: "category_answered",
    title: "Device got an answer for sub.malware.example",
    severity: "critical",
    type: "security",
    area: "traffic",
    edge: "e-home",
    bundle: null,
    feed: null,
    feed_provider: null,
    first_seen: "2026-12-19T10:00:00Z",
    last_seen: "2026-12-19T10:05:00Z",
    count: 2,
    state: "open",
    resolved_by_hand: false,
    details: {},
    ...overrides,
  };
  return {
    alert,
    history: [{ at: "2026-12-19T10:00:00Z", change: "raised", detail: null }],
    history_dropped: 0,
  };
}

const SHARED_FEEDS = [
  { id: "manual-block", name: "Manual Block", format: "adblock", enabled: true },
  { id: "custom-block", name: "Custom Security Block", format: "adblock", enabled: true },
  { id: "manual-allow", name: "Manual Allow", format: "adblock", enabled: true },
  { id: "orphan-manual", name: "Unused Manual Feed", format: "adblock", enabled: true },
  { id: "ads-list", name: "Ads Feed", provider: "p-ads", format: "adblock", enabled: true },
];

const SHARED_BUNDLES = [
  {
    id: "b-block",
    name: "Main Block",
    purpose: "block",
    feeds: [{ feed: "manual-block" }, { feed: "custom-block" }, { feed: "ads-list" }],
  },
  {
    id: "b-allow",
    name: "Main Allow",
    purpose: "allow",
    feeds: [{ feed: "manual-allow" }],
  },
];

const SHARED_PROFILES = [
  { id: "kids", name: "Kids Profile", block: ["b-block"], allow: ["b-allow"] },
];

describe("Scoped allow/block actions and missing evidence explanations (#1205)", () => {
  it("offers scoped block on category_answered, prefers suggested feed, supports scope choice, cancel, and write", async () => {
    const detail = makeTrafficDetail({
      id: 201,
      kind: "category_answered",
      details: {
        name: "sub.malware.example",
        domain: "malware.example",
        profile: "kids",
        device: "02:11:22:33:44:55",
        source_addr: "192.0.2.21",
        qtype: "A",
        decision: "allow",
        evidence_retained: true,
        unrecorded_answers: 0,
        add_to_manual_block: { feed: "custom-block", line: "||malware.example^" },
      },
    });

    const api = mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/201", body: detail },
      { method: "GET", path: "/feeds", body: { items: SHARED_FEEDS, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: SHARED_BUNDLES, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: SHARED_PROFILES, next_cursor: null } },
      { method: "GET", path: "/feeds/custom-block/file", body: { content: "||other.example^\n", version: "v1" } },
      {
        method: "GET",
        path: "/bundles/b-block/explain",
        body: {
          bundle: "b-block",
          name: "malware.example",
          outcome: "none",
          step: null,
          built: "same",
          feed_runs: {},
          represents: { kind: "current_feeds", head: null, built_at: null },
          matches: [],
          block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
        },
      },
      {
        method: "POST",
        path: "/feeds/custom-block/file/lines",
        body: { saved_at: "2026-12-19T10:10:00Z", version: "v2", changed: true, warnings: [] },
      },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [{ id: "e-home", name: "Home gateway", status: { edge: "e-home", online: true, last_seen: "2026-12-19T10:05:00Z", conditions: [] } }],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/alerts/201");

    // Profile link is exposed cleanly.
    expect(await screen.findByRole("link", { name: /Kids Profile.*Profile/i })).toHaveAttribute("href", "/profiles/kids");

    // Open block dialog once rewrite precedence check settles -> suggested feed "Custom Security Block" and grouped domain line are selected by default.
    let blockBtn!: HTMLElement;
    await waitFor(() => {
      const btn = screen.getByRole("button", { name: /Block domain/i });
      expect(btn).toHaveAttribute("aria-haspopup", "dialog");
      blockBtn = btn;
    });
    fireEvent.click(blockBtn);
    expect(await screen.findByText("Custom Security Block")).toBeInTheDocument();
    // What counts is whether the domain's line blocks the name that was asked for.
    const explained = api.calls.find((c) => c.path === "/bundles/b-block/explain")!.query;
    expect([explained.get("name"), explained.get("block")]).toEqual(["sub.malware.example", "malware.example"]);
    expect(screen.getByText("||malware.example^")).toBeInTheDocument();
    expect(screen.getByText("Main Block")).toBeInTheDocument();
    expect(screen.getAllByText("Kids Profile").length).toBeGreaterThan(0);

    // Cancelling writes nothing.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    // All that can be done stands in one group right under the name.
    const actions = screen.getByRole("heading", { name: "Quick actions" });
    expect(within(actions.parentElement!).getAllByRole("button").map((b) => b.textContent.trim())).toEqual(["Block domain", "Resolve"]);
    expect(actions.compareDocumentPosition(screen.getByRole("heading", { name: "Security finding" }))).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);

    // Reopen, confirm, and verify write targets suggested feed with expected scope without changing historical alert.
    fireEvent.click(screen.getByRole("button", { name: /Block domain/i }));
    await screen.findByText("||malware.example^");
    const submitBtn = screen.getByRole("button", { name: "Add block rule" });
    await waitFor(() => expect(submitBtn).not.toBeDisabled());
    fireEvent.click(submitBtn);

    await waitFor(() => {
      const post = api.calls.find((c) => c.method === "POST" && c.path === "/feeds/custom-block/file/lines");
      expect(post?.body).toEqual({ lines: ["||malware.example^"] });
      expect(Object.fromEntries(post!.query.entries())).toMatchObject({
        expect_action: "block",
        expect_rule_type: "dns",
        expect_bundles: "b-block",
        expect_profiles: "kids",
      });
    });
    // Historical alert remains intact (and security domain stays defanged).
    expect(screen.getAllByText(/sub\[\.\]malware\[\.\]example/).length).toBeGreaterThan(0);
    expect(api.calls.some((c) => c.method !== "GET" && c.path.startsWith("/alerts"))).toBe(false);
  });

  it("judges a block of a CNAME target's domain by the target that was answered (#1768)", async () => {
    const detail = makeTrafficDetail({
      id: 203,
      kind: "category_answered",
      details: {
        name: "www.shop.example",
        domain: "badcdn.example",
        stage: "cname",
        value: "tracker.badcdn.example",
        profile: "kids",
        add_to_manual_block: { feed: "custom-block", line: "||badcdn.example^" },
      },
    });
    const api = mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/203", body: detail },
      { method: "GET", path: "/feeds", body: { items: SHARED_FEEDS.filter((f) => f.id === "custom-block"), next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: SHARED_BUNDLES, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: SHARED_PROFILES, next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/b-block/explain",
        // The feed holds `@@||tracker.badcdn.example^`.
        body: (c: Call) => ({
          bundle: "b-block",
          name: c.query.get("name"),
          outcome: "none",
          step: null,
          built: "same",
          feed_runs: {},
          represents: { kind: "current_feeds", head: null, built_at: null },
          matches: [],
          block_cancelled_in: c.query.get("name") === "tracker.badcdn.example" ? ["custom-block"] : [], allow_cancelled_by: [], allow_leaves_answer: false,
        }),
      },
    ]);
    renderLive("/alerts/203");
    await waitFor(() => expect(api.calls.some((c) => c.path === "/bundles/b-block/explain")).toBe(true));
    await waitFor(() => {
      const button = screen.getByRole("button", { name: /Block domain/i });
      act(() => button.focus());
      expect(screen.getByRole("tooltip")).toHaveTextContent(/Custom Security Block has an exception/);
    });
    expect(screen.getByRole("button", { name: /Block domain/i })).toHaveAttribute("aria-disabled", "true");
  });

  it("judges a block of the domain by the name that was asked for when an address matched", async () => {
    const detail = makeTrafficDetail({
      id: 204,
      kind: "category_answered",
      details: {
        name: "www.example.com",
        domain: "example.com",
        stage: "answer_ip",
        value: "192.0.2.7",
        profile: "kids",
        add_to_manual_block: { feed: "custom-block", line: "||example.com^" },
      },
    });
    const api = mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/204", body: detail },
      { method: "GET", path: "/feeds", body: { items: SHARED_FEEDS, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: SHARED_BUNDLES, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: SHARED_PROFILES, next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/b-block/explain",
        body: {
          bundle: "b-block", name: "www.example.com", outcome: "none", step: null, built: "same", feed_runs: {},
          represents: { kind: "current_feeds", head: null, built_at: null }, matches: [], block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
        },
      },
    ]);
    renderLive("/alerts/204");
    await waitFor(() => {
      const query = api.calls.find((c) => c.path === "/bundles/b-block/explain")?.query;
      expect([query?.get("name"), query?.get("block")]).toEqual(["www.example.com", "example.com"]);
    });
  });

  it("explains evidence_retained=false separately from unrecorded_answers and expired logs while keeping Recorded evidence accessible", async () => {
    const detail = makeTrafficDetail({
      id: 202,
      kind: "category_answered",
      edge: null,
      details: {
        name: "beacon.malware.example",
        domain: "malware.example",
        evidence_retained: false,
        unrecorded_answers: 4,
        add_to_manual_block: { feed: "manual-block", line: "||malware.example^" },
      },
    });

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/202", body: detail },
      { method: "GET", path: "/feeds", body: { items: SHARED_FEEDS, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: SHARED_BUNDLES, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: SHARED_PROFILES, next_cursor: null } },
      { method: "GET", path: "/feeds/manual-block/file", body: () => reply(404, { error: "not found" }) },
      {
        method: "GET",
        path: "/coverage",
        body: {
          query_logs: { retained_from: "2026-12-19T12:00:00Z", retention_s: 86400 * 3, sample_s: null },
          dnssec_results: { retained_from: "2026-12-19T12:00:00Z", retention_s: 86400 * 3, sample_s: null },
          metrics: { retained_from: "2026-12-19T00:00:00Z", retention_s: 86400 * 30, sample_s: null },
          alerts: { retained_from: null, retention_s: null, sample_s: null },
        },
      },
    ]);

    renderLive("/alerts/202");

    // All three missing-evidence explanations are rendered distinctly.
    expect(await screen.findByText("Query logging did not retain evidence")).toBeInTheDocument();
    expect(screen.getByText(/There are no query copies for these answers/)).toBeInTheDocument();
    expect(screen.queryByText(/some matching answers may still have copies/i)).not.toBeInTheDocument();
    expect(screen.getByText("Answers without retained query records")).toBeInTheDocument();
    expect(screen.getByText("Original query interval expired")).toBeInTheDocument();
    // The evidence tab remains available even when the alert has no copies.
    expect(screen.getByRole("link", { name: /Recorded evidence/i })).toBeInTheDocument();

    // Unrecorded traffic without a profile still offers Block domain using active manual feeds and warns about missing profile context.
    fireEvent.click(await screen.findByRole("button", { name: /Block domain/i }));
    expect(await screen.findByText(/No specific profile was recorded on this alert/i)).toBeInTheDocument();
    // Unused manual feed is NOT offered as an active destination.
    expect(screen.queryByText("Unused Manual Feed")).not.toBeInTheDocument();
  });

  it("offers allow on category_blocked, links blocking feeds, detects existing rules, and handles unavailable destinations", async () => {
    const blockedDetail = makeTrafficDetail({
      id: 203,
      kind: "category_blocked",
      severity: "warning",
      title: "Tablet was blocked from sub.shop.example",
      details: {
        name: "sub.shop.example",
        domain: "shop.example",
        profile: "kids",
        device: "02:11:22:33:44:55",
        source_addr: "192.0.2.21",
        feeds: [{ feed: "ads-list", category: "security" }],
        value: "tracker.example",
        stage: "cname",
      },
    });

    const api = mockApi([
      {
        method: "GET",
        path: /^\/bundles\/[^/]+\/explain$/,
        body: {
          bundle: "b", name: "sub.shop.example", outcome: "none", step: null, built: "same", feed_runs: {},
          represents: { kind: "current_feeds", head: null, built_at: null }, matches: [], partial: false,
          rewrite_order_unknown: false, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: true,
        },
      },
      { method: "GET", path: "/alerts", body: { items: [blockedDetail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/203", body: blockedDetail },
      { method: "GET", path: "/feeds", body: { items: SHARED_FEEDS, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: SHARED_BUNDLES, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: SHARED_PROFILES, next_cursor: null } },
      {
        method: "GET",
        path: "/feed-status",
        body: { items: [{ feed: "manual-allow", name: "Manual Allow", manual: true, version: "v1" }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/feeds/manual-allow/file",
        body: { content: "@@||sub.shop.example^\n", version: "v1" },
      },
      { method: "GET", path: "/edges", body: { items: [{ id: "e-home", name: "Home gateway" }], next_cursor: null } },
    ]);

    renderLive("/alerts/203");

    // Blocking feed and profile links are exposed.
    expect(await screen.findByRole("link", { name: /Ads Feed.*Feed/i })).toHaveAttribute("href", "/feeds/ads-list");
    expect(screen.getByRole("link", { name: /Kids Profile.*Profile/i })).toHaveAttribute("href", "/profiles/kids");

    // Existing rule is detected and disables duplicate submission.
    fireEvent.click(await screen.findByRole("button", { name: /Allow permanently/i }));
    expect(await screen.findByText("Rule already in this feed")).toBeInTheDocument();
    // Core is asked about the part of the answer that the query was blocked for.
    expect(await screen.findByText(/blocked for tracker\.example, a name the answer pointed to/)).toBeInTheDocument();
    const asked = api.calls.find((c) => c.path.endsWith("/explain"));
    expect(asked?.query.get("name")).toBe("sub.shop.example");
    expect(asked?.query.get("profile")).toBe("kids");
    expect(asked?.query.get("answer")).toBe("tracker.example");
    expect(screen.getByRole("button", { name: "Add allow rule" })).toBeDisabled();

    // A manual feed beside the blocking one in the same block bundle is no fix: its exception lifts
    // only its own blocks. Without an allow bundle the profile has no destination.
    cleanup();
    const blockBundleOnlyFeeds = [
      { id: "manual-block", name: "Manual Block", format: "adblock", enabled: true },
      { id: "ads-list", name: "Ads Feed", provider: "p-ads", format: "adblock", enabled: true },
    ];
    const blockBundleOnlyBundles = [
      {
        id: "b-block",
        name: "Main Block",
        purpose: "block",
        feeds: [{ feed: "manual-block" }, { feed: "ads-list" }],
      },
    ];
    const blockBundleOnlyProfiles = [{ id: "kids", name: "Kids Profile", block: ["b-block"], allow: [] }];
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [blockedDetail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/203", body: blockedDetail },
      { method: "GET", path: "/feeds", body: { items: blockBundleOnlyFeeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: blockBundleOnlyBundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: blockBundleOnlyProfiles, next_cursor: null } },
      { method: "GET", path: "/feeds/manual-block/file", body: { content: "", version: "v1" } },
      { method: "GET", path: "/edges", body: { items: [{ id: "e-home", name: "Home gateway" }], next_cursor: null } },
    ]);

    renderLive("/alerts/203");
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Allow permanently/i })).toHaveAttribute("aria-disabled", "true"),
    );

    // Unavailable destinations render UnavailableAction instead of failing or hiding silently.
    cleanup();
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [blockedDetail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/203", body: blockedDetail },
      { method: "GET", path: "/feeds", body: { items: [{ id: "orphan-manual", name: "Unused", format: "adblock", enabled: true }], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: SHARED_PROFILES, next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [{ id: "e-home", name: "Home gateway" }], next_cursor: null } },
    ]);

    renderLive("/alerts/203");
    const unavailableBtn = await screen.findByRole("button", { name: /Allow permanently/i });
    expect(unavailableBtn).toHaveAttribute("aria-disabled", "true");
  });

  it("offers only the name asked for when the matched target reads like an address", async () => {
    const detail = makeTrafficDetail({
      id: 205,
      details: { name: "front.example", domain: "10.9.8.7", stage: "svcb", value: "10.9.8.7", profile: "kids" },
    });
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/205", body: detail },
      { method: "GET", path: "/feeds", body: { items: SHARED_FEEDS, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: SHARED_BUNDLES, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: SHARED_PROFILES, next_cursor: null } },
      { method: "GET", path: "/feeds/manual-block/file", body: { content: "", version: "v1" } },
      { method: "GET", path: "/edges", body: { items: [{ id: "e-home", name: "Home gateway" }], next_cursor: null } },
    ]);

    renderLive("/alerts/205");
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Block domain/i })).toHaveAttribute("aria-haspopup", "dialog"),
    );
    fireEvent.click(screen.getByRole("button", { name: /Block domain/i }));
    expect(await screen.findByText("||front.example^")).toBeInTheDocument();
    expect(screen.queryByText("Rule scope")).not.toBeInTheDocument();
  });

  describe("on a block that the feed's own exception would prevent", () => {
    const names = ["shop.example", "www.shop.example"];
    function open(details: Record<string, unknown>, responseChecks: "skip_after_allow" | "all") {
      const detail = makeTrafficDetail({
        id: 206,
        kind: "possible_overblock",
        type: "operational",
        area: "lists",
        bundle: "b-block",
        feed: "ads-list",
        details: {
          profile: "kids",
          bundle: "b-block",
          feed: "ads-list",
          exception: { text: "@@||shop.example^", line: 2, id: "0123456789abcdef" },
          block: { text: "||tracker.example^", line: 1 },
          answers: 2,
          queries: 0,
          examples: names.map((name, i) => ({ record: `r-${i}`, at: "2026-12-19T09:00:00Z", name, qtype: "A" })),
          ...details,
        },
      });
      const api = mockApi([
        { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
        { method: "GET", path: "/alerts/206", pure: true, body: () => structuredClone(detail) },
        { method: "GET", path: "/feeds", body: { items: SHARED_FEEDS, next_cursor: null } },
        { method: "GET", path: "/bundles", body: { items: SHARED_BUNDLES, next_cursor: null } },
        { method: "GET", path: "/profiles", body: { items: [{ ...SHARED_PROFILES[0], response_checks: responseChecks }], next_cursor: null } },
        { method: "GET", path: "/feeds/manual-allow/file", body: { content: "", version: "v1" } },
        {
          method: "GET",
          path: "/bundles/b-allow/explain",
          body: {
            bundle: "b-allow", name: "x.example", outcome: "none", step: null, built: "same", feed_runs: {},
            represents: { kind: "current_feeds", head: null, built_at: null }, matches: [], partial: false,
            rewrite_order_unknown: false, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
          },
        },
      ]);
      const { qc } = renderLive("/alerts/206");
      return { ...api, qc, detail };
    }
    const alias = { stage: "cname", value: "tracker.example" };
    const address = { stage: "answer_ip", value: "192.0.2.7" };

    async function openDialog() {
      const button = await screen.findByRole("button", { name: "Allow permanently" });
      await waitFor(() => expect(button).toHaveAttribute("aria-haspopup", "dialog"));
      fireEvent.click(button);
      return within(await screen.findByRole("dialog"));
    }

    it.each([
      ["answer_policy", alias],
      ["unsupported_exception", alias],
      ["answer_policy", address],
      ["unsupported_exception", { stage: "query", value: "shop.example" }],
    ])("allows the name asked for, which ends the checks of its answer: %s, %o", async (cause, hop) => {
      const api = open({ cause, hop }, "skip_after_allow");
      const dialog = await openDialog();
      expect(await dialog.findByText("@@||shop.example^")).toBeInTheDocument();
      fireEvent.click(dialog.getByRole("combobox", { name: "Rule scope" }));
      expect((await screen.findAllByRole("option")).map((o) => o.textContent)).toEqual(names.map((name) => `Exact name · ${name}`));
      expect(screen.queryByText(/This profile checks every answer/)).toBeNull();
      // Core is asked whether the rest of the answer stays blocked.
      await waitFor(() => expect(api.calls.some((c) => c.path.endsWith("/explain"))).toBe(true));
      const asked = api.calls.find((c) => c.path.endsWith("/explain"));
      expect(asked?.query.get("answer")).toBe(hop.stage === "query" ? null : hop.value);
    });

    it.each(["answer_policy", "unsupported_exception"])("allows the blocked values where every answer is checked: %s", async (cause) => {
      const examples = ["a.ads.example", "192.0.2.7", "a.ads.example"].map((value, i) => ({ record: `r-${i}`, at: "2026-12-19T09:00:00Z", name: `${i}.example`, qtype: "A", value }));
      // The latest hit, which the first queries don't hold.
      const api = open({ cause, hop: { stage: "cname", value: "b.ads.example" }, examples }, "all");
      const dialog = await openDialog();
      expect(await dialog.findByText("@@||a.ads.example^")).toBeInTheDocument();
      expect(dialog.getByText("This profile checks every answer. The rest of the answer can still be blocked.")).toBeInTheDocument();
      fireEvent.click(dialog.getByRole("combobox", { name: "Rule scope" }));
      expect((await screen.findAllByRole("option")).map((o) => o.textContent)).toEqual(["Exact name · a.ads.example", "Exact name · b.ads.example"]);
      await waitFor(() => expect(api.calls.some((c) => c.path.endsWith("/explain"))).toBe(true));
      expect(api.calls.find((c) => c.path.endsWith("/explain"))?.query.get("answer")).toBeNull();
    });

    it("keeps the name that was chosen when a new hit takes it off the list", async () => {
      const { qc, detail } = open({ cause: "answer_policy", hop: alias }, "skip_after_allow");
      const dialog = await openDialog();
      expect(await dialog.findByText("@@||shop.example^")).toBeInTheDocument();
      const hits = (...now: string[]) => {
        const examples = now.map((name, i) => ({ record: `r-${i}`, at: "2026-12-19T09:30:00Z", name, qtype: "A" }));
        detail.alert.details = { ...(detail.alert.details as object), examples };
        return act(() => qc.invalidateQueries());
      };
      // The one that was offered stays as well: it is what the person reads.
      await hits("www.shop.example", "other.example");
      const scope = await dialog.findByRole("combobox", { name: "Rule scope" });
      expect(dialog.getByText("@@||shop.example^")).toBeInTheDocument();
      await chooseComboboxOption("Rule scope", "Exact name · other.example");
      expect(await dialog.findByText("@@||other.example^")).toBeInTheDocument();
      await hits("www.shop.example", "last.example");
      expect(dialog.getByText("@@||other.example^")).toBeInTheDocument();
      expect(scope).toHaveTextContent("other.example");
    });

    it("passes over a name that no rule can be written for", async () => {
      const examples = [".", "*.shop.example", "www.shop.example"].map((name, i) => ({ record: `r-${i}`, at: "2026-12-19T09:00:00Z", name, qtype: "A" }));
      open({ cause: "answer_policy", hop: alias, examples }, "skip_after_allow");
      const dialog = await openDialog();
      expect(await dialog.findByText("@@||www.shop.example^")).toBeInTheDocument();
    });

    it.each(["answer_policy", "unsupported_exception"])("offers nothing for an address while every answer is checked: %s", async (cause) => {
      open({ cause, hop: address }, "all");
      expect(await screen.findByRole("button", { name: "Resolve" })).toBeInTheDocument();
      expect(await screen.findByRole("link", { name: /Kids Profile.*Profile/i })).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Allow permanently" })).toBeNull();
    });
  });

  it("never offers the root zone '.' as a block or allow target", async () => {
    const rootDetail = makeTrafficDetail({
      id: 204,
      kind: "category_answered",
      title: "Device got an answer for .",
      details: {
        name: ".",
        domain: ".",
        profile: "kids",
      },
    });
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [rootDetail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/204", body: rootDetail },
      { method: "GET", path: "/feeds", body: { items: SHARED_FEEDS, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: SHARED_BUNDLES, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: SHARED_PROFILES, next_cursor: null } },
    ]);

    renderLive("/alerts/204");
    expect(await screen.findByRole("link", { name: /Kids Profile.*Profile/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Block domain/i })).not.toBeInTheDocument();
  });

  it("says on one of a device's alerts that further ones are left out", async () => {
    const detail = makeTrafficDetail({
      id: 206,
      kind: "category_blocked",
      omitted_since: "2026-12-19T10:04:00Z",
      details: { name: "a.example" },
    });
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/206", body: detail },
      { method: "GET", path: "/feeds", body: { items: SHARED_FEEDS, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: SHARED_BUNDLES, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: SHARED_PROFILES, next_cursor: null } },
    ]);

    renderLive("/alerts/206");
    expect(await screen.findByText("Some alerts were left out")).toBeInTheDocument();
    expect(screen.getByText(/some new alerts were left out since/)).toBeInTheDocument();
  });
});
