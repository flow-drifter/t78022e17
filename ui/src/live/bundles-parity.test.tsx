import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { BundleDef, BundleDetail, FeedDef, VersionView } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function baseBundleDetail(overrides: Partial<BundleDetail> = {}): BundleDetail {
  return {
    bundle: "blk-1",
    purpose: "block",
    status: "ok",
    attempt: 2,
    building: false,
    built_at: "2026-12-19T12:00:00Z",
    head: "abcdef1234567890abcdef",
    behind_feeds: [],
    compiled_totals: {
      dns_keys: 1200,
      hot_keys: 800,
      cold_keys: 400,
      wildcard_patterns: 10,
      regex_patterns: 2,
      rich_rules: 5,
      ip_runs: 15,
      browser_rules: 30,
      suricata_signatures: 0,
    },
    feed_runs: {},
    open_alerts: 0,
    previous: "none",
    edges: {},
    shards: [
      { part: "hot", shard: 0, keys: 800, deltas: 0, overlay_entries: 0, mem_bytes: 2 * 1024 * 1024, disk_bytes: 0 },
      { part: "cold", shard: 0, keys: 400, deltas: 0, overlay_entries: 0, mem_bytes: 64 * 1024, disk_bytes: 4 * 1024 * 1024 },
    ],
    ip_shards: [{ ip_shard: "v4", runs: 15, deltas: 0, overlay_entries: 0, mem_bytes: 32 * 1024 }],
    stats: { edge_mem_bytes: 5 * 1024 * 1024 },
    safety_checks: [],
    dry_run: {
      status: "done",
      definition_hash: "h1",
      proposed: { hot_max_mib: 16 },
      started_at: "2026-12-19T11:50:00Z",
      finished_at: "2026-12-19T11:51:00Z",
      blocks: 100,
      cold_blocks: 12,
    },
    ...overrides,
  };
}

describe("bundles parity (#1322, #1323, #1324, #1336 checklists #1/#5)", () => {
  it("says what uses the bundle, in one row each, and what for", async () => {
    const use = (kind: string, id: string, field: string, name: string | null = null) => ({ kind, id, field, role: "", name, exists: true });
    let used_by = [
      use("lookup_provider", "q9", "scope.exclude_bundles", "Quad9"),
      use("profile", "kids", "lookup_providers.exclude_bundles", "Kids"),
      use("profile", "kids", "block", "Kids"),
      use("settings", "settings", "safety_checks.security"),
    ];
    const bundle = { id: "blk-1", name: "Main Block", purpose: "block", feeds: [] };
    mockApi([
      { method: "GET", path: "/bundles", body: { items: [bundle], next_cursor: null } },
      { method: "GET", path: "/bundle-status", body: [baseBundleDetail()] },
      { method: "GET", path: "/bundles/blk-1/status", body: baseBundleDetail() },
      { method: "GET", path: "/references", body: () => ({ kind: "bundle", id: "blk-1", used_by, uses: [], complete: true }) },
    ]);
    const related = async () => within((await screen.findByRole("heading", { name: "Related" })).closest("section")!);
    const view = renderLive("/bundles/blk-1");
    const card = await related();
    await card.findByText("Blocks");
    expect(card.getAllByRole("link").map((a) => [a.getAttribute("href"), a.textContent])).toEqual([
      ["/profiles/kids", "KidsLookups skip theseBlocks"],
      ["/lookup-providers/q9", "Quad9Skips these"],
      [expect.stringMatching(/^\/settings/), "Safety checksChecks security feeds against it"],
    ]);
    view.unmount();

    used_by = [];
    renderLive("/bundles/blk-1");
    expect(await (await related()).findByText("Nothing uses this bundle.")).toBeVisible();
  });

  it("keeps admission details in Alerts and applies the suggested budget only to this bundle", async () => {
    const bundle = { id: "blk-1", name: "Main Block", purpose: "block", pattern_budget_mib: 32, revision: "rev-1", feeds: [] };
    const detail = baseBundleDetail({
      pattern_alert_id: 17,
      pattern_notice: { dropped: 3, budget_mib: 32, used_percent: 97, recommended_mib: 48 },
    });
    const api = mockApi([
      { method: "GET", path: "/bundles", body: { items: [bundle], next_cursor: null } },
      { method: "GET", path: "/bundles/blk-1", body: bundle },
      { method: "GET", path: "/bundle-status", body: [detail] },
      { method: "GET", path: "/bundles/blk-1/status", body: detail },
      { method: "GET", path: "/bundles/blk-1/safety-findings", body: { counts: { warn: 0, allow: 0 }, alerts: [], items: [], next_cursor: null } },
      { method: "PUT", path: "/bundles/blk-1", body: { entity: { ...bundle, pattern_budget_mib: 48 }, warnings: [] } },
    ]);
    const overview = renderLive("/bundles/blk-1");
    expect(await screen.findByText("3 patterns left out of the build")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /View alert/ })).toHaveAttribute("href", "/alerts/17");
    expect(screen.queryByText("Pattern admission")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Use 48 MiB and rebuild" }));
    await waitFor(() => expect(api.calls.find(c => c.method === "PUT")?.body).toMatchObject({
      pattern_budget_mib: 48, name: bundle.name, feeds: [],
    }));
    overview.unmount();

    renderLive("/bundles/blk-1/settings");
    fireEvent.click(await screen.findByText("Pattern budget"));
    const budget = screen.getByLabelText<HTMLInputElement>(/Pattern budget \(MiB\)/);
    expect(budget.value).toBe("32");
    fireEvent.change(budget, { target: { value: "64" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(api.calls.filter(c => c.method === "PUT").at(-1)?.body).toMatchObject({
      pattern_budget_mib: 64,
    }));
  });

  it("shows the broad blocks a new member makes effective before saving it", async () => {
    const bundle = { id: "blk-1", name: "Main Block", purpose: "block", pattern_budget_mib: 32, revision: "rev-1", feeds: [] };
    const review = {
      total: 3,
      rules: [
        { feed: "ads", rule: "||pl.ua^", line: 7, breadth: "public_suffix" },
        { feed: "ads", rule: "||com^", line: null, breadth: "broad" },
      ],
    };
    const detail = baseBundleDetail();
    const api = mockApi([
      { method: "GET", path: "/bundles", body: { items: [bundle], next_cursor: null } },
      { method: "GET", path: "/bundles/blk-1", body: bundle },
      { method: "GET", path: "/bundle-status", body: [detail] },
      { method: "GET", path: "/bundles/blk-1/status", body: detail },
      { method: "GET", path: "/feeds", body: { items: [{ id: "ads", name: "Ad list", format: "adblock" }], next_cursor: null } },
      {
        method: "PUT",
        path: "/bundles/blk-1",
        body: (call: Call) =>
          call.query.get("review_broad") === "true"
            ? reply(409, { error: { code: "broad_blocks_review", message: "review", details: review } })
            : { entity: call.body as BundleDef, warnings: [] },
      },
    ]);
    const puts = () => api.calls.filter((c) => c.method === "PUT");

    renderLive("/bundles/blk-1/feeds");
    // Feeds and Settings both show the one draft's buttons: look at the open tab.
    const shown = () => within(screen.getByRole("tabpanel"));
    fireEvent.click(await screen.findByRole("button", { name: "Add Ad list" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(await shown().findByText("This change makes 3 broad blocks effective")).toBeInTheDocument();
    expect(shown().getByText("||pl.ua^").closest("li")).toHaveTextContent("||pl.ua^ in Ad list, line 7 (public suffix)");
    expect(shown().getByText("||com^")).toBeInTheDocument();
    expect(shown().getByText("And 1 more.")).toBeInTheDocument();
    expect(shown().queryByText(/changed elsewhere/)).not.toBeInTheDocument();

    // Another edit asks for a new review, and the edit undone shows this one again. Settings edits the same draft.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Renamed" } });
    expect(shown().queryByText("||pl.ua^")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save anyway" })).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Main Block" } });
    expect(shown().getByText("||pl.ua^")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Renamed" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    fireEvent.click(await screen.findByRole("button", { name: "Save anyway" }));
    expect(await screen.findByText("Bundle saved")).toBeInTheDocument();
    expect(puts().map((c) => c.query.get("review_broad"))).toEqual(["true", "true", null]);
    expect(puts().at(-1)?.body).toMatchObject({ name: "Renamed", feeds: [{ feed: "ads" }] });
  });

  it.each([
    ["a block bundle not built yet", "block", { status: "never", built_at: null, stats: null }],
    ["a built reference bundle, which edges don't hold", "reference", { stats: { edge_mem_bytes: 0 } }],
  ])("shows no memory figure for %s (#2009)", async (_, purpose, build) => {
    const bundle = { id: "blk-1", name: "Main Block", purpose, revision: "rev-1", feeds: [] };
    const detail = baseBundleDetail({ purpose, head: null, shards: [], ip_shards: [], ...build });
    mockApi([
      { method: "GET", path: "/bundles", body: { items: [bundle], next_cursor: null } },
      { method: "GET", path: "/bundles/blk-1", body: bundle },
      { method: "GET", path: "/bundle-status", body: [detail] },
      { method: "GET", path: "/bundles/blk-1/status", body: detail },
      { method: "GET", path: "/bundles/blk-1/safety-findings", body: { counts: { warn: 0, allow: 0 }, alerts: [], items: [], next_cursor: null } },
    ]);
    renderLive("/bundles/blk-1");
    // Only the bundle's own status has the dry run and the sizes: wait for it.
    expect(await screen.findByText("Tiering dry run complete")).toBeInTheDocument();
    expect(screen.queryByText("Memory per gateway")).not.toBeInTheDocument();
    expect(screen.queryByText(/RAM/)).not.toBeInTheDocument();
  });

  it("supports per-feed storage tiers, preserves options on reselect, and renders Overview memory/storage/dry-run (#1322)", async () => {
    let savedBundle: BundleDef = {
      id: "blk-1",
      name: "Main Block",
      description: "Preserved backend description",
      purpose: "block",
      hot_max_mib: 16,
      revision: "rev-1",
      feeds: [{ feed: "f-ads", tier: "cold", rule_types: ["dns"] }],
    };

    const api = mockApi([
      { method: "GET", path: "/bundles", body: () => ({ items: [savedBundle], next_cursor: null }) },
      { method: "GET", path: "/bundles/blk-1", body: () => savedBundle },
      { method: "GET", path: "/bundle-status", body: () => [baseBundleDetail()] },
      { method: "GET", path: "/bundles/blk-1/status", body: () => baseBundleDetail() },
      { method: "GET", path: "/bundles/blk-1/versions", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles/blk-1/safety-findings", body: { counts: { warn: 0, allow: 0 }, alerts: [], items: [], next_cursor: null } },
      { method: "GET", path: "/references", body: { uses: [], used_by: [] } },
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            { id: "f-ads", name: "Ads Feed", format: "adblock", category: "privacy", enabled: true },
            { id: "f-sec", name: "Sec Feed", format: "plain", category: "security", enabled: true },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "PUT",
        path: "/bundles/blk-1",
        body: (call: Call) => {
          savedBundle = { ...(call.body as BundleDef), revision: "rev-2" };
          return { id: "blk-1", entity: savedBundle, warnings: [] };
        },
      },
    ]);

    // 1. Overview surfaces memory per gateway, storage breakdown, memory cap, and dry run (no shard table).
    const ov = renderLive("/bundles/blk-1");
    // The memory is Core's figure for the build, which counts more than the shards' own; the breakdown adds up to it.
    expect((await screen.findByText("Memory per gateway")).parentElement).toHaveTextContent("5.0 MiB");
    expect(screen.getByText("800 hot (2.0 MiB RAM) · 400 cold (4.0 MiB disk) · 3.0 MiB other RAM")).toBeInTheDocument();
    expect(screen.getByText("Tiering dry run complete")).toBeInTheDocument();
    expect(screen.getByText(/12 of 100 recent blocked queries/i)).toBeInTheDocument();
    ov.unmount();

    // 2. Settings: no Description field, Name maxLength=128, tier-only edit dirty, remove and reselect preserves tier & rule_types.
    renderLive("/bundles/blk-1/settings");
    const nameInput = await screen.findByLabelText<HTMLInputElement>("Name");
    expect(nameInput.maxLength).toBe(128);
    expect(screen.queryByLabelText("Description")).not.toBeInTheDocument();
    expect(screen.getByText(/For feeds whose storage is/i)).toBeInTheDocument();

    // The feeds have a tab of their own. One search finds those in the bundle and those to add.
    fireEvent.click(screen.getByRole("tab", { name: "Feeds" }));
    const ads = () => screen.getByRole("button", { name: /^Ads Feed/ });
    const unsaved = () => screen.queryByRole("button", { name: "Apply Changes" });
    expect(ads().closest("tr")).toHaveTextContent(/^Ads FeedDNSOn disk/);
    expect(screen.getByRole("button", { name: "Add Sec Feed" })).toBeInTheDocument();
    const search = screen.getByRole("searchbox", { name: "Find or add feeds…" });
    fireEvent.change(search, { target: { value: "ads" } });
    expect(screen.queryByText("Sec Feed")).not.toBeInTheDocument();
    // It stands in the bundle's form: Enter must not save that.
    expect(fireEvent.keyDown(search, { key: "Enter" })).toBe(false);

    // A feed that is removed stays in sight, and comes back with its storage and rule types.
    fireEvent.click(ads());
    fireEvent.click(screen.getByRole("button", { name: "Remove from bundle" }));
    expect(screen.queryByLabelText("Ads Feed: dns")).not.toBeInTheDocument();
    expect(unsaved()).toBeInTheDocument();
    const undo = screen.getByRole("button", { name: "Undo removing Ads Feed" });
    expect(undo).toHaveFocus();
    expect(undo.closest("tr")).toHaveAttribute("data-edited");
    fireEvent.click(undo);
    expect(ads()).toHaveFocus();
    expect(unsaved()).not.toBeInTheDocument();

    fireEvent.click(ads());
    // Inherited Core default for modes.browser is drop, so the Browser toggle is hidden until enabled.
    expect(screen.queryByLabelText("Ads Feed: browser")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Ads Feed: dns", pressed: true })).toHaveAttribute("aria-disabled", "true");
    const ip = screen.getByRole("button", { name: "Ads Feed: ip", pressed: false });
    fireEvent.click(ip);
    expect(ip).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(ip);
    expect(ip).toHaveAttribute("aria-pressed", "false");
    expect(screen.getByRole("combobox", { name: "Ads Feed: storage tier" })).toHaveTextContent("On disk");

    // Switch tier from cold -> auto (tier-only edit enables Apply Changes).
    fireEvent.click(screen.getByRole("combobox", { name: "Ads Feed: storage tier" }));
    const autoOpt = await screen.findByRole("option", { name: "Automatic" });
    fireEvent.pointerDown(autoOpt);
    fireEvent.mouseUp(autoOpt);
    fireEvent.click(autoOpt);

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const put = api.calls.find((c) => c.method === "PUT" && c.path === "/bundles/blk-1");
      expect(put).toBeDefined();
      const body = put?.body as BundleDef;
      expect(body.description).toBe("Preserved backend description");
      expect(body.feeds).toEqual([{ feed: "f-ads", tier: "auto", rule_types: ["dns"] }]);
    });
  });

  it("recovers bundle edit conflicts preserving unrelated edits, scopes effective rule types, and shows Core save warnings (#1323)", async () => {
    let serverBundle: BundleDef = {
      id: "scope-1",
      name: "Lookup Scope",
      purpose: "lookup_scope",
      revision: "rev-1",
      feeds: [{ feed: "f-adblock" }, { feed: "f-disabled" }],
    };
    let putCount = 0;

    const api = mockApi([
      { method: "GET", path: "/bundles", body: () => ({ items: [serverBundle], next_cursor: null }) },
      { method: "GET", path: "/bundles/scope-1", body: () => serverBundle },
      { method: "GET", path: "/bundle-status", body: () => [baseBundleDetail({ bundle: "scope-1", purpose: "lookup_scope" })] },
      { method: "GET", path: "/bundles/scope-1/status", body: () => baseBundleDetail({ bundle: "scope-1", purpose: "lookup_scope" }) },
      { method: "GET", path: "/bundles/scope-1/versions", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles/scope-1/safety-findings", body: { counts: { warn: 0, allow: 0 }, alerts: [], items: [], next_cursor: null } },
      { method: "GET", path: "/references", body: { uses: [], used_by: [] } },
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            {
              id: "f-adblock",
              name: "Adblock Dropped Browser",
              format: "adblock",
              category: "privacy",
              enabled: true,
              modes: { dns: { mode: "replace" }, ip: { mode: "replace" }, browser: { mode: "drop" } },
            },
            {
              id: "f-disabled",
              name: "Paused Feed",
              format: "plain",
              category: "mixed",
              enabled: false,
              modes: { dns: { mode: "drop" }, ip: { mode: "drop" } },
            },
          ] as FeedDef[],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "PUT",
        path: "/bundles/scope-1",
        refuses: true,
        body: (call: Call) => {
          putCount += 1;
          if (putCount === 1) {
            // Simulate another session updating feeds right before our save.
            serverBundle = { ...serverBundle, revision: "rev-2", feeds: [{ feed: "f-adblock" }] };
            return reply(409, { error: { code: "intent_changed", message: "bundle changed elsewhere" } });
          }
          if (putCount === 2) {
            // Simulate a second concurrent edit landing while operator was reviewing.
            serverBundle = { ...serverBundle, revision: "rev-3", feeds: [{ feed: "f-adblock" }] };
            return reply(409, { error: { code: "intent_changed", message: "bundle changed again" } });
          }
          serverBundle = { ...(call.body as BundleDef), revision: "rev-4" };
          return {
            id: "scope-1",
            entity: serverBundle,
            warnings: [{ severity: "warning", entity: "bundle", id: "scope-1", code: "scope_dns_only", message: "Lookup scopes evaluate DNS rules only." }],
          };
        },
      },
    ]);

    renderLive("/bundles/scope-1/feeds");

    // Lookup scope has no storage and exposes DNS only (hides IP and dropped Browser).
    fireEvent.click(await screen.findByRole("button", { name: /^Adblock Dropped Browser/ }));
    expect(screen.getByLabelText("Adblock Dropped Browser: dns")).toBeInTheDocument();
    expect(screen.queryByLabelText("Adblock Dropped Browser: ip")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Adblock Dropped Browser: browser")).not.toBeInTheDocument();
    expect(screen.queryByRole("columnheader", { name: "Storage" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));

    // Cancel reverts a draft Name edit cleanly without sending PUT.
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Temporary Draft" } });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("Lookup Scope");
    expect(api.calls.filter((c) => c.method === "PUT" && c.path === "/bundles/scope-1")).toHaveLength(0);

    // Edit Name -> 1st conflict keeps draft & disables Apply Changes -> Save mine over it hits 2nd conflict -> 2nd reviewed save succeeds with Core warning!
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Renamed Scope" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(await within(screen.getByRole("tabpanel")).findByText("Bundle changed elsewhere")).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("Renamed Scope");
    expect(screen.getByRole("button", { name: "Apply Changes" })).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    expect(await within(screen.getByRole("tabpanel")).findByText("Bundle changed again elsewhere")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    expect(await screen.findByText("Lookup scopes evaluate DNS rules only.")).toBeInTheDocument();

    const puts = api.calls.filter((c) => c.method === "PUT" && c.path === "/bundles/scope-1");
    expect(puts.map((c) => c.query.get("base_revision"))).toEqual(["rev-1", "rev-2", "rev-3"]);
    const lastPut = puts.at(-1);
    // Remote unrelated feed removal on rev-3 was preserved while keeping our Name edit!
    expect((lastPut?.body as BundleDef).name).toBe("Renamed Scope");
    expect((lastPut?.body as BundleDef).feeds).toEqual([{ feed: "f-adblock" }]);
  });

  it("distinguishes reference matches from blocks and DNS refusals from record rewrites in Check a name (#1324)", async () => {
    let explainResponse: Record<string, unknown> = {
      outcome: "block",
      built: "matches",
      matches: [{ feed: "f-ref", rule: "example.com", role: "decisive" }],
    };

    mockApi([
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "ref-1", name: "Common Warninglist", purpose: "reference", feeds: [{ feed: "f-ref" }] },
            { id: "blk-check", name: "Block Check", purpose: "block", feeds: [{ feed: "f-blk" }] },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/bundle-status",
        body: [
          baseBundleDetail({ bundle: "ref-1", purpose: "reference", head: null, shards: [], ip_shards: [], dry_run: null }),
          baseBundleDetail({ bundle: "blk-check", purpose: "block" }),
        ],
      },
      {
        method: "GET",
        path: "/bundles/ref-1/status",
        body: baseBundleDetail({ bundle: "ref-1", purpose: "reference", head: null, shards: [], ip_shards: [], dry_run: null }),
      },
      {
        method: "GET",
        path: "/bundles/blk-check/status",
        body: baseBundleDetail({ bundle: "blk-check", purpose: "block" }),
      },
      { method: "GET", path: /^\/bundles\/[^/]+\/versions$/, body: { items: [], next_cursor: null } },
      { method: "GET", path: /^\/bundles\/[^/]+\/safety-findings$/, body: { counts: { warn: 0, allow: 0 }, alerts: [], items: [], next_cursor: null } },
      { method: "GET", path: "/safety-findings", body: [] },
      {
        method: "GET",
        path: /^\/bundles\/[^/]+\/explain$/,
        body: () => explainResponse,
      },
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            { id: "f-ref", name: "MISP Common", format: "misp-warninglist", category: "security", enabled: true },
            { id: "f-blk", name: "Block Rules", format: "adblock", category: "privacy", enabled: true },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    ]);

    // 1. Reference bundle: "Not published (reference bundle)" in Version row, and Check a name renders Match (never Blocked).
    const refView = renderLive("/bundles/ref-1");
    expect(await screen.findByText("Not published (reference bundle)")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Check a name"));
    fireEvent.change(screen.getByLabelText("Domain name"), { target: { value: "example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));

    expect(await screen.findByText("Match")).toBeInTheDocument();
    expect(screen.queryByText("Blocked")).not.toBeInTheDocument();
    expect(screen.getByText(/Matched reference rule from MISP Common/i)).toBeInTheDocument();

    // Reference miss renders "No match" (not "Allowed").
    explainResponse = { outcome: "none", built: "matches", matches: [] };
    fireEvent.change(screen.getByLabelText("Domain name"), { target: { value: "unlisted.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("No match")).toBeInTheDocument();
    expect(screen.queryByText("Allowed")).not.toBeInTheDocument();
    expect(screen.queryByText(/too many wildcard and regular expression rules/)).not.toBeInTheDocument();

    // A bundle whose patterns Core didn't read says so beside the miss.
    explainResponse = { outcome: "none", built: "matches", matches: [], partial: true };
    fireEvent.change(screen.getByLabelText("Domain name"), { target: { value: "other.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText(/too many wildcard and regular expression rules/)).toBeInTheDocument();
    refView.unmount();

    // 2. Block bundle: Core sends numeric rcode and [rrtype, value] record tuples.
    const blkView = renderLive("/bundles/blk-check");
    fireEvent.click(await screen.findByText("Check a name"));

    explainResponse = {
      outcome: { rewrite: { rcode: 5 } },
      built: "differs",
      matches: [{ feed: "f-blk", rule: "||refused.example^$dnsrewrite=REFUSED", role: "decisive" }],
    };
    fireEvent.change(screen.getByLabelText("Domain name"), { target: { value: "refused.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("Refused")).toBeInTheDocument();
    expect(screen.queryByText(/Several rewrite rules match/)).not.toBeInTheDocument();

    // Core can't tell which of several rewrites answers.
    explainResponse = { ...explainResponse, rewrite_order_unknown: true };
    fireEvent.change(screen.getByLabelText("Domain name"), { target: { value: "either.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText(/Several rewrite rules match/)).toBeInTheDocument();
    expect(screen.getByText(/· REFUSED/)).toBeInTheDocument();
    expect(screen.getByText(/The published build differs/i)).toBeInTheDocument();

    explainResponse = {
      outcome: { rewrite: { rcode: 3 } },
      built: "matches",
      matches: [{ feed: "f-blk", rule: "||nx.example^$dnsrewrite=NXDOMAIN", role: "decisive" }],
    };
    fireEvent.change(screen.getByLabelText("Domain name"), { target: { value: "nx.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("Refused")).toBeInTheDocument();
    expect(screen.getByText(/· NXDOMAIN/)).toBeInTheDocument();

    explainResponse = {
      outcome: { rewrite: { records: [] } },
      built: "matches",
      matches: [{ feed: "f-blk", rule: "||nodata.example^$dnsrewrite=NOERROR", role: "decisive" }],
    };
    fireEvent.change(screen.getByLabelText("Domain name"), { target: { value: "nodata.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("Refused")).toBeInTheDocument();
    expect(screen.getByText(/· NOERROR \(NODATA\)/)).toBeInTheDocument();

    explainResponse = {
      outcome: { rewrite: { records: [[1, { ip: "192.0.2.1" }]] } },
      built: "matches",
      matches: [{ feed: "f-blk", rule: "||addr.example^$dnsrewrite=NOERROR;A;192.0.2.1", role: "decisive" }],
    };
    fireEvent.change(screen.getByLabelText("Domain name"), { target: { value: "addr.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("Rewritten")).toBeInTheDocument();
    expect(screen.getByText(/· A 192\.0\.2\.1/)).toBeInTheDocument();

    explainResponse = {
      outcome: { rewrite: { cname: "safe.example" } },
      built: "matches",
      matches: [{ feed: "f-blk", rule: "||cname.example^$dnsrewrite=NOERROR;CNAME;safe.example", role: "decisive" }],
    };
    fireEvent.change(screen.getByLabelText("Domain name"), { target: { value: "cname.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("Rewritten")).toBeInTheDocument();
    expect(screen.getByText(/· CNAME safe\.example/)).toBeInTheDocument();

    explainResponse = {
      outcome: { host_mapping: ["192.0.2.10"] },
      built: "matches",
      matches: [{ feed: "f-blk", rule: "192.0.2.10 mapped.example", role: "decisive" }],
    };
    fireEvent.change(screen.getByLabelText("Domain name"), { target: { value: "mapped.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("Host mapping")).toBeInTheDocument();
    expect(screen.getByText(/· 192\.0\.2\.10/)).toBeInTheDocument();
    blkView.unmount();
  });

  it("pages through 31+ retained bundle versions preserving page 1 on page 2 failure, shows stats, no-current-head, and failed_at (#1336 #1/#5)", async () => {
    const page1: VersionView[] = Array.from({ length: 30 }, (_, i) => ({
      head: `head-${String(i + 1).padStart(2, "0")}-abcdef123456`,
      current: false,
      definition_hash: "d1",
      feed_runs: {},
      published_at: `2026-12-${String(19 - Math.floor(i / 2)).padStart(2, "0")}T10:00:00Z`,
      last_used_at: i === 0 ? "2026-12-19T11:30:00Z" : null,
      stats: i === 0 ? { keys_added: 12, keys_deleted: 3, duration_ms: 2000 } : undefined,
    }));
    const page2: VersionView[] = [
      {
        head: "head-31-olderversion",
        current: false,
        definition_hash: "d0",
        feed_runs: {},
        published_at: "2026-12-01T08:00:00Z",
        last_used_at: null,
        stats: { keys_added: 5, keys_deleted: 0, duration_ms: 500 },
      },
    ];
    let failPage2 = true;

    mockApi([
      {
        method: "GET",
        path: "/bundles",
        body: { items: [{ id: "blk-hist", name: "Paged Bundle", purpose: "block", feeds: [] }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/bundle-status",
        body: [
          baseBundleDetail({
            bundle: "blk-hist",
            status: "failed",
            head: null,
            error: "compiler limit hit",
            failed_at: "2026-12-19T12:15:00Z",
          }),
        ],
      },
      {
        method: "GET",
        path: "/bundles/blk-hist/status",
        body: baseBundleDetail({
          bundle: "blk-hist",
          status: "failed",
          head: null,
          error: "compiler limit hit",
          failed_at: "2026-12-19T12:15:00Z",
        }),
      },
      {
        method: "GET",
        path: "/bundles/blk-hist/versions",
        refuses: true,
        body: (call: Call) => {
          if (call.query.get("cursor") === "cur-2") {
            if (failPage2) {
              return reply(503, { error: { code: "unavailable", message: "history store busy" } });
            }
            return { items: page2, next_cursor: null };
          }
          return { items: page1, next_cursor: "cur-2" };
        },
      },
      { method: "GET", path: "/bundles/blk-hist/safety-findings", body: { counts: { warn: 0, allow: 0 }, alerts: [], items: [], next_cursor: null } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/bundles/blk-hist/history");

    // Page 1 renders 30 versions, stats, last_used_at, failed_at, and no-active-head notice.
    expect(await screen.findByText("head-01-abcdef12")).toBeInTheDocument();
    expect(screen.getByText(/\+12 \/ −3 keys · 2 s/i)).toBeInTheDocument();
    expect(screen.getByText(/Last used/i)).toBeInTheDocument();
    expect(screen.getByText("No active head")).toBeInTheDocument();
    expect(screen.getByText(/compiler limit hit/i)).toBeInTheDocument();

    // Load more fails on page 2: page 1 stays visible and Retry recovers page 2 (version #31).
    fireEvent.click(screen.getByRole("button", { name: "Next builds page" }));
    expect(await screen.findByText("Could not load more build history")).toBeInTheDocument();
    expect(screen.getByText("head-01-abcdef12")).toBeInTheDocument();

    failPage2 = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("head-31-olderver")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Next builds page" })).toBeDisabled();
  });

  it("blocks bundle deletion on failed references with Retry recovery and blocks built-in system bundles (#1302)", async () => {
    let failRefs = true;
    mockApi([
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "blk-del", name: "Deletable Block", purpose: "block", feeds: [] },
            { id: "blk-sys", name: "System Block", purpose: "block", system: true, feeds: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/bundle-status", body: [] },
      { method: "GET", path: /^\/bundles\/[^/]+\/status$/, body: baseBundleDetail() },
      { method: "GET", path: /^\/bundles\/[^/]+\/versions$/, body: { items: [], next_cursor: null } },
      { method: "GET", path: /^\/bundles\/[^/]+\/safety-findings$/, body: { counts: { warn: 0, allow: 0 }, alerts: [], items: [], next_cursor: null } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/references",
        refuses: true,
        body: () =>
          failRefs
            ? reply(503, { error: { code: "unavailable", message: "references store busy" } })
            : { uses: [], used_by: [] },
      },
    ]);

    const delView = renderLive("/bundles/blk-del/settings");
    const retryBtn = await screen.findByRole("button", { name: "Retry" });
    expect(screen.getByRole("button", { name: "Delete bundle" })).toHaveAttribute("aria-disabled", "true");

    failRefs = false;
    fireEvent.click(retryBtn);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Delete bundle" })).not.toHaveAttribute("aria-disabled", "true");
    });
    delView.unmount();

    const sysView = renderLive("/bundles/blk-sys/settings");
    expect(await screen.findByLabelText("Name")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Delete bundle" })).toHaveAttribute("aria-disabled", "true");
    expect(screen.queryByRole("button", { name: "Retry" })).not.toBeInTheDocument();
    sysView.unmount();
  });
});
