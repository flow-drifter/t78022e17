import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { applyEvent } from "@/api/events";
import type { ProfileUsage } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { presetRange } from "../../console/time-span";
import { LiveApp } from "./app";
import { trialRangeForSpan } from "./trials";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeProfile(id: string, name: string, overrides: Record<string, unknown> = {}) {
  return {
    id,
    name,
    dns_name: id,
    colour: "indigo",
    upstream_group: "cf",
    block: [],
    allow: [],
    trial_bundles: [],
    forward_zones: [],
    lookup_providers: [],
    query_log: "all",
    block_response: { type: "null_ip", ttl: 60 },
    temporary_allows: { self_service: false, ips: false, max_duration: "1d" },
    ...overrides,
  };
}

function makeResolved(profile: Record<string, unknown>, revision = "rev-1") {
  return {
    stored: {
      id: profile.id,
      name: profile.name,
      dns_name: profile.dns_name,
      colour: profile.colour,
      upstream_group: profile.upstream_group,
      block: profile.block,
      allow: profile.allow,
      trial_bundles: profile.trial_bundles,
      forward_zones: profile.forward_zones,
      lookup_providers: profile.lookup_providers,
      query_log: profile.query_log,
    },
    effective: profile,
    inherited: {},
    revision,
  };
}

describe("explicit bundle trial enrollment, overview trial range & counts, and observed reach/policy (#1287, #1288, #1312, #1334)", () => {
  it("enrolls existing multi-feed block bundles explicitly, guards generated/block/scope/cap conflicts, and opts in explicitly on duplicate (#1287, #1334)", async () => {
    let rev = "rev-1";
    let family = makeProfile("family", "Family", {
      block: ["b-enforced"],
      trial_bundles: ["b-gen-family"],
      lookup_providers: [
        { provider: "lp-sync", timing: "before_answer", include_bundles: ["b-scoped"], exclude_bundles: [] },
      ],
      query_log: "none",
    });
    const profiles = () => [family];
    const putCalls: { body: Record<string, unknown>; baseRevision: string | null }[] = [];
    const postCalls: Record<string, unknown>[] = [];

    const bundles = [
      { id: "b-enforced", name: "Core Block", purpose: "block", feeds: [{ feed: "f1" }] },
      { id: "b-multi", name: "Multi-feed Ads", purpose: "block", feeds: [{ feed: "f2" }, { feed: "f3" }] },
      { id: "b-scoped", name: "Lookup Scope Block", purpose: "block", feeds: [{ feed: "f4" }] },
      {
        id: "b-gen-family",
        name: "Generated Social Trial",
        purpose: "block",
        trial_profile: "family",
        feeds: [{ feed: "f-social" }],
      },
      {
        id: "b-gen-other",
        name: "Other Profile Trial",
        purpose: "block",
        trial_profile: "guest",
        feeds: [{ feed: "f-other" }],
      },
    ];

    mockApi([
      { method: "GET", path: "/profiles", body: () => ({ items: profiles(), next_cursor: null }) },
      { method: "GET", path: "/profiles/family/resolved", body: () => makeResolved(family, rev) },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/lookup-providers",
        body: { items: [{ id: "lp-sync", name: "Sync Lookup", scope: { include_bundles: [], exclude_bundles: [] } }], next_cursor: null },
      },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
      { method: "GET", path: "/unifi/known-devices", body: [] },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles/family/reach", body: { profile: "family", devices: [], by_reason: {}, devices_total: 0, complete: true } },
      { method: "GET", path: "/logs/totals", body: { total: 0, by_decision: {}, complete: true, over_time: [], most: { names: [], blocked_names: [], devices: [], profiles: [] } } },
      {
        method: "GET",
        path: "/trial-results",
        body: {
          complete: true,
          partial: [],
          total: 0,
          unattributed: 0,
          names_total: 0,
          devices_total: 0,
          names: [],
          devices: [],
          coverage: { state: "complete", records_pending: 0, query_log: "none" },
          limits: [],
          observing_since: "2026-12-19T12:00:00Z",
          range: { from: "2026-12-19T00:00:00Z", to: "2026-12-20T00:00:00Z", clipped: false, complete: true },
        },
      },
      {
        method: "PUT",
        path: "/profiles/family",
        refuses: true,
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          putCalls.push({ body, baseRevision: c.query.get("base_revision") });
          family = makeProfile("family", typeof body.name === "string" ? body.name : "Family", body);
          rev = "rev-2";
          return { id: "family", entity: family, warnings: [] };
        },
      },
      {
        method: "POST",
        path: "/profiles",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          postCalls.push(body);
          return reply(201, { id: body.id, entity: makeProfile(String(body.id), String(body.name), body), warnings: [] });
        },
      },
    ]);

    const first = renderLive("/profiles/family/settings");
    await screen.findByLabelText("Profile name");

    // Generated trial bundles are NOT offered as ordinary Block bundle choices.
    const blockFieldset = screen.getByRole("group", { name: /Block bundles/i });
    expect(within(blockFieldset).queryByText("Generated Social Trial")).not.toBeInTheDocument();
    expect(within(blockFieldset).queryByText("Other Profile Trial")).not.toBeInTheDocument();

    // Trial bundles fieldset shows mutual exclusion, lookup-scope exclusion, and protected generated trial.
    const trialFieldset = screen.getByRole("group", { name: /Trial bundles/i });
    expect(within(trialFieldset).getByRole("checkbox", { name: "Trial bundle: Core Block" })).toBeDisabled();
    expect(within(trialFieldset).getByText(/Blocks for this profile/i)).toBeInTheDocument();
    expect(within(trialFieldset).getByRole("checkbox", { name: "Trial bundle: Lookup Scope Block" })).toBeDisabled();
    expect(within(trialFieldset).getByText(/In scope of before-answering lookup lp-sync/i)).toBeInTheDocument();
    const genBox = within(trialFieldset).getByRole("checkbox", { name: "Trial bundle: Generated Social Trial" });
    expect(genBox).toBeChecked();
    expect(genBox).toBeDisabled();
    expect(within(trialFieldset).getByText(/Generated single-feed trial \(use Enforce or Stop on Overview\)/i)).toBeInTheDocument();
    expect(within(trialFieldset).queryByText("Other Profile Trial")).not.toBeInTheDocument();

    // Selecting Multi-feed Ads then Cancel resets the draft cleanly.
    const multiTrialBox = within(trialFieldset).getByRole("checkbox", { name: "Trial bundle: Multi-feed Ads" });
    fireEvent.click(multiTrialBox);
    expect(multiTrialBox).toBeChecked();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(within(trialFieldset).getByRole("checkbox", { name: "Trial bundle: Multi-feed Ads" })).not.toBeChecked();
    expect(putCalls).toHaveLength(0);

    // Re-select Multi-feed Ads: concurrent revision change elsewhere surfaces conflict banner without overwriting blindly;
    // saving mine over it then sends the latest revision and preserves the enrolled trial.
    fireEvent.click(within(trialFieldset).getByRole("checkbox", { name: "Trial bundle: Multi-feed Ads" }));
    rev = "rev-remote";
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile changed elsewhere")).toBeInTheDocument();
    expect(putCalls).toHaveLength(0);

    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    expect(await screen.findByText("Profile saved")).toBeInTheDocument();
    expect(putCalls).toHaveLength(1);
    expect(putCalls[0]?.baseRevision).toBe("rev-remote");
    expect(putCalls[0]?.body.trial_bundles).toEqual(["b-gen-family", "b-multi"]);

    // Switching to Overview immediately reflects the enrolled trial in Filtering bundles and active trial cards (#1334).
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    expect(await screen.findByRole("heading", { name: "Trial · Multi-feed Ads" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Trial · Generated Social Trial" })).toBeInTheDocument();

    // Duplicate profile: active trials are NOT copied invisibly; requires explicit opt-in and excludes source's generated trial.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    await screen.findByLabelText("Profile name");
    fireEvent.click(screen.getByRole("button", { name: /Duplicate profile/i }));

    expect(await screen.findByText("Active trials are not copied automatically")).toBeInTheDocument();
    expect(screen.getByText(/Existing block bundle from source: Multi-feed Ads/i)).toBeInTheDocument();
    expect(screen.getByText(/Generated single-feed trial owned by source: Generated Social Trial/i)).toBeInTheDocument();
    const dupTrialFieldset = screen.getByRole("group", { name: /Trial bundles/i });
    const dupMultiBox = within(dupTrialFieldset).getByRole("checkbox", { name: "Trial bundle: Multi-feed Ads" });
    expect(dupMultiBox).not.toBeChecked();
    expect(within(dupTrialFieldset).queryByText("Generated Social Trial")).not.toBeInTheDocument();

    // Submitting without opting in sends trial_bundles: [].
    fireEvent.click(screen.getByRole("button", { name: "Create profile" }));
    await waitFor(() => expect(postCalls).toHaveLength(1));
    expect(postCalls[0]?.trial_bundles).toEqual([]);
    first.unmount();

    // Verify 64-bundle trial cap disables adding a 65th trial bundle.
    const capProfile = makeProfile("capped", "Capped", {
      trial_bundles: Array.from({ length: 64 }, (_, i) => `t-${i}`),
    });
    mockApi([
      { method: "GET", path: "/profiles", body: { items: [capProfile], next_cursor: null } },
      { method: "GET", path: "/profiles/capped/resolved", body: makeResolved(capProfile, "rev-cap") },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            ...Array.from({ length: 64 }, (_, i) => ({ id: `t-${i}`, name: `Trial ${i}`, purpose: "block" })),
            { id: "b-extra-65", name: "Bundle 65", purpose: "block" },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
    ]);
    renderLive("/profiles/capped/settings");
    const capTrialFieldset = await screen.findByRole("group", { name: /Trial bundles/i });
    expect(within(capTrialFieldset).getByRole("checkbox", { name: "Trial bundle: Bundle 65" })).toBeDisabled();
    expect(within(capTrialFieldset).getByText(/Trial limit reached \(64\)/i)).toBeInTheDocument();
  });

  it("identifies multiple trials on Profile Overview, follows selected range & observation period, marks partial/unknown counts, avoids polling 422, and chains sequential Stop safely (#1288)", async () => {
    let rev = "rev-1";
    let family = makeProfile("family", "Family", {
      trial_bundles: ["b-alpha", "b-beta", "b-gamma"],
      query_log: "none",
    });
    const stopRevisions: { bundle: string; baseRev: string | null }[] = [];
    const trialRequests: { bundle: string | null; window: string | null; from: string | null; to: string | null }[] = [];
    let betaErrorMode: "503" | "ok" = "503";
    let simulateRemoteEditAfterBeta = false;

    const bundles = [
      { id: "b-alpha", name: "Alpha Bundle", purpose: "block", revision: "ba-1", feeds: [{ feed: "f1" }] },
      { id: "b-beta", name: "Beta Bundle", purpose: "block", revision: "bb-1", trial_profile: "family", feeds: [{ feed: "f2" }] },
      { id: "b-gamma", name: "Gamma Bundle", purpose: "block", revision: "bg-1", feeds: [{ feed: "f3" }] },
    ];

    mockApi([
      { method: "GET", path: "/profiles", body: () => ({ items: [family], next_cursor: null }) },
      { method: "GET", path: "/profiles/family/resolved", body: () => makeResolved(family, rev) },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
      { method: "GET", path: "/unifi/known-devices", body: [] },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles/family/reach", body: { profile: "family", devices: [], by_reason: {}, devices_total: 0, complete: true } },
      { method: "GET", path: "/logs/totals", body: { total: 0, by_decision: {}, complete: true, over_time: [], most: { names: [], blocked_names: [], devices: [], profiles: [] } } },
      {
        method: "GET",
        path: "/trial-results",
        refuses: true,
        body: (c: Call) => {
          const bid = c.query.get("bundle");
          trialRequests.push({
            bundle: bid,
            window: c.query.get("window"),
            from: c.query.get("from"),
            to: c.query.get("to"),
          });
          if (bid === "b-beta" && betaErrorMode === "503") {
            return reply(503, { error: { code: "unavailable", message: "trial reader busy" } });
          }
          if (bid === "b-alpha") {
            return {
              complete: false,
              partial: [{ what: "devices", reason: "device_cap", limit: 5000 }],
              total: 42,
              unattributed: 3,
              names_total: null,
              devices_total: null,
              names: [],
              devices: [
                { key: "aa:bb:cc:dd:ee:01", count: 25 },
                { key: "aa:bb:cc:dd:ee:02", count: 14 },
              ],
              coverage: { state: "complete", records_pending: 0, query_log: "none" },
              limits: ["Query log is none; trial-only matches are still captured while running."],
              observing_since: "2026-12-19T15:00:00Z",
              range: { from: "2026-12-19T12:00:00Z", to: "2026-12-19T18:00:00Z", clipped: false, complete: true },
            };
          }
          return {
            complete: true,
            partial: [],
            total: 0,
            unattributed: 0,
            names_total: 0,
            devices_total: 0,
            names: [],
            devices: [],
            coverage: { state: "complete", records_pending: 0, query_log: "none" },
            limits: [],
            observing_since: "2026-12-19T19:00:00Z",
            range: { from: "2026-12-19T12:00:00Z", to: "2026-12-19T18:00:00Z", clipped: false, complete: true },
          };
        },
      },
      {
        method: "DELETE",
        path: "/profiles/family/trials/b-alpha",
        body: (c: Call) => {
          const baseRev = c.query.get("base_revision");
          stopRevisions.push({ bundle: "b-alpha", baseRev });
          family = makeProfile("family", "Family", {
            trial_bundles: (family.trial_bundles as string[]).filter((x) => x !== "b-alpha"),
            query_log: "none",
          });
          rev = "rev-2";
          return { profile: "family", bundle: "b-alpha", deleted: false, revision: "rev-2", bundle_revision: "ba-1" };
        },
      },
      {
        method: "DELETE",
        path: "/profiles/family/trials/b-beta",
        body: (c: Call) => {
          const baseRev = c.query.get("base_revision");
          stopRevisions.push({ bundle: "b-beta", baseRev });
          family = makeProfile("family", "Family", {
            trial_bundles: (family.trial_bundles as string[]).filter((x) => x !== "b-beta"),
            query_log: "none",
          });
          rev = simulateRemoteEditAfterBeta ? "rev-remote" : "rev-3";
          return { profile: "family", bundle: "b-beta", deleted: true, revision: "rev-3", bundle_revision: null };
        },
      },
      {
        method: "DELETE",
        path: "/profiles/family/trials/b-gamma",
        refuses: true,
        body: (c: Call) => {
          const baseRev = c.query.get("base_revision");
          stopRevisions.push({ bundle: "b-gamma", baseRev });
          if (baseRev !== rev) {
            return reply(409, { error: { code: "intent_changed", message: "profile changed elsewhere" } });
          }
          return { profile: "family", bundle: "b-gamma", deleted: false, revision: "rev-4", bundle_revision: "bg-1" };
        },
      },
    ]);

    const customFrom = "2026-12-19T12:00:00.000Z";
    const customTo = "2026-12-19T18:00:00.000Z";
    renderLive(`/profiles/family?from=${encodeURIComponent(customFrom)}&to=${encodeURIComponent(customTo)}`);

    // Each card names its own bundle and follows Profile Overview's selected custom range (from/to, never window).
    const alphaSection = (await screen.findByRole("heading", { name: "Trial · Alpha Bundle" })).closest("section")!;
    const betaSection = screen.getByRole("heading", { name: "Trial · Beta Bundle" }).closest("section")!;
    const gammaSection = screen.getByRole("heading", { name: "Trial · Gamma Bundle" }).closest("section")!;

    // Alpha: straddles observing_since, shows lower bound "2+" for devices, "Unknown" for domains, and unattributed count.
    expect(await within(alphaSection).findByText(/earlier queries in this range are excluded/i)).toBeInTheDocument();
    expect(within(alphaSection).getByText("2+")).toBeInTheDocument();
    expect(within(alphaSection).getByText("Unknown")).toBeInTheDocument();
    expect(within(alphaSection).getByText(/3 matches had no device attribution/i)).toBeInTheDocument();
    const alphaMatchesHref = within(alphaSection).getByRole("link", { name: /View matches/i }).getAttribute("href") ?? "";
    expect(new URL(alphaMatchesHref, window.location.origin).searchParams.get("from")).toBe("2026-12-19T15:00:00Z");

    // Gamma: trial started after selected range.
    expect(await within(gammaSection).findByText(/Trial started after this range/i)).toBeInTheDocument();

    // Beta: failed trial read offers Retry and recovers cleanly when retried.
    expect(await within(betaSection).findByText(/trial reader busy/i)).toBeInTheDocument();
    const betaRequestsBefore = trialRequests.filter((r) => r.bundle === "b-beta").length;
    expect(trialRequests.every((r) => r.window === null && r.from === customFrom && r.to === customTo)).toBe(true);

    betaErrorMode = "ok";
    fireEvent.click(within(betaSection).getByRole("button", { name: "Retry" }));
    await waitFor(() =>
      expect(within(betaSection).queryByText(/trial reader busy/i)).not.toBeInTheDocument(),
    );
    expect(trialRequests.filter((r) => r.bundle === "b-beta").length).toBe(betaRequestsBefore + 1);

    // Stopping Alpha advances sibling Beta's pinned revision from rev-1 -> rev-2 so sequential Stop succeeds.
    fireEvent.click(within(alphaSection).getByRole("button", { name: "Stop trial" }));
    const stopAlphaDialog = await screen.findByRole("dialog");
    fireEvent.click(within(stopAlphaDialog).getByRole("button", { name: "Stop trial" }));
    expect(await screen.findByText("Stopped trial of Alpha Bundle")).toBeInTheDocument();
    expect(stopRevisions[0]).toEqual({ bundle: "b-alpha", baseRev: "rev-1" });

    // Stopping Beta sends rev-2 (not stale rev-1), and simulate an unrelated concurrent edit (rev-remote) on server!
    simulateRemoteEditAfterBeta = true;
    fireEvent.click(within(betaSection).getByRole("button", { name: "Stop trial" }));
    const stopBetaDialog = await screen.findByRole("dialog");
    fireEvent.click(within(stopBetaDialog).getByRole("button", { name: "Stop trial" }));
    expect(await screen.findByText("Stopped trial of Beta Bundle")).toBeInTheDocument();
    expect(stopRevisions[1]).toEqual({ bundle: "b-beta", baseRev: "rev-2" });

    // Stopping Gamma sends rev-3, which Core rejects with 409 because of the unrelated rev-remote edit.
    fireEvent.click(within(gammaSection).getByRole("button", { name: "Stop trial" }));
    const stopGammaDialog = await screen.findByRole("dialog");
    fireEvent.click(within(stopGammaDialog).getByRole("button", { name: "Stop trial" }));
    expect(await within(stopGammaDialog).findByText(/changed since you opened it/i)).toBeInTheDocument();
    expect(stopRevisions[2]).toEqual({ bundle: "b-gamma", baseRev: "rev-3" });
  });

  it("shows observed devices & reasons separately from assignments, surfaces non-ready controller objects, preserves stale access context, identifies colour/links, and refreshes usage on external events (#1312, #1334)", async () => {
    let failReach = false;
    let failUsage = false;
    let usageReads = 0;

    let currentUsage: ProfileUsage[] = [
      {
        profile: "kids",
        edges: ["e-home"],
        bindings: [],
        members: [],
        objects: [
          { edge: "e-home", kind: "client_group", role: "profile", state: "missing" },
          { edge: "e-home", kind: "device_tag", role: "allow", state: "duplicated" },
          { edge: "e-branch", kind: "device_tag", role: "profile", state: "unsupported" },
        ],
      },
    ];

    const kidsProfile = makeProfile("kids", "Kids", {
      colour: "orange",
      upstream_group: "grp-quad9",
      allow: ["a-school"],
      block: ["b-social", "b-absent"],
      trial_bundles: ["b-trial-gen"],
    });

    mockApi([
      { method: "GET", path: "/profiles", body: { items: [kidsProfile], next_cursor: null } },
      { method: "GET", path: "/profiles/kids/resolved", body: makeResolved(kidsProfile, "rev-k1") },
      {
        method: "GET",
        path: "/upstream-groups",
        body: { items: [{ id: "grp-quad9", name: "Quad9 Encrypted" }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "a-school", name: "School Allow", purpose: "allow" },
            { id: "b-social", name: "Social Block", purpose: "block" },
            { id: "b-trial-gen", name: "Gaming Trial", purpose: "block", trial_profile: "kids" },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/settings",
        body: {
          version: "s-1",
          stored: [],
          release_keys: [],
          settings: {
            edge_dns: { name: "dns.example.test", port: 5335, doh_port: 443, dot_port: 853 },
          },
          lanca: { zones: [], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
        },
      },
      {
        method: "GET",
        path: "/unifi/profile-usage",
        refuses: true,
        body: () => {
          usageReads += 1;
          if (failUsage) {
            return reply(503, { error: { code: "unavailable", message: "controller offline" } });
          }
          return currentUsage;
        },
      },
      {
        method: "GET",
        path: "/unifi/known-devices",
        body: [
          { edge: "e-home", id: "cli-tablet", mac: "aa:bb:cc:dd:ee:10", name: "Kids Tablet", unifi_device: false },
          { edge: "e-home", id: "cli-dup-1", mac: "aa:bb:cc:dd:ee:20", name: "Phone Home", unifi_device: false },
          { edge: "e-branch", id: "cli-dup-2", mac: "aa:bb:cc:dd:ee:20", name: "Phone Branch", unifi_device: false },
        ],
      },
      {
        method: "GET",
        path: "/edges",
        body: { items: [{ id: "e-home", name: "Home GW" }, { id: "e-branch", name: "Branch GW" }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/profiles/kids/reach",
        refuses: true,
        body: () => {
          if (failReach) {
            return reply(503, { error: { code: "unavailable", message: "reach query busy" } });
          }
          return {
            profile: "kids",
            devices_total: 4,
            complete: false,
            by_reason: {
              network_profile: 2,
              groups_include_network: 1,
              not_recorded: 1,
            },
            devices: [
              { device: "aa:bb:cc:dd:ee:10", selected: "network_profile", queries: 120, last_seen: "2026-12-19T18:00:00Z" },
              { device: "aa:bb:cc:dd:ee:10", selected: "named_network", queries: 15, last_seen: "2026-12-19T18:05:00Z" },
              { device: "aa:bb:cc:dd:ee:20", selected: "groups_include_network", queries: 40, last_seen: "2026-12-19T17:50:00Z" },
              { device: "192.0.2.88", selected: null, queries: 7, last_seen: "2026-12-19T17:40:00Z" },
            ],
            range: { from: "2026-12-19T00:00:00Z", to: "2026-12-20T00:00:00Z", clipped: false, complete: false },
          };
        },
      },
      { method: "GET", path: "/logs/totals", body: { total: 182, by_decision: { block: 12 }, complete: true, over_time: [], most: { names: [], blocked_names: [], devices: [], profiles: [] } } },
      {
        method: "GET",
        path: "/trial-results",
        body: {
          complete: true,
          partial: [],
          total: 0,
          unattributed: 0,
          names_total: 0,
          devices_total: 0,
          names: [],
          devices: [],
          coverage: { state: "complete", records_pending: 0, query_log: "all" },
          limits: [],
          observing_since: "2026-12-19T12:00:00Z",
          range: { from: "2026-12-19T00:00:00Z", to: "2026-12-20T00:00:00Z", clipped: false, complete: true },
        },
      },
    ]);

    const { qc } = renderLive("/profiles/kids");

    // Table and Overview identify profile by colour swatch/pill AND text name ("Orange"), and link named upstream group + ordered bundles.
    const table = await screen.findByRole("table", { name: "Profiles" });
    expect(await within(table).findByText("Orange")).toBeInTheDocument();
    expect(within(table).getByText("Quad9 Encrypted")).toBeInTheDocument();

    const inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(within(inspector).getByRole("link", { name: "Quad9 Encrypted" }).getAttribute("href")).toContain("/groups/grp-quad9");
    const filteringSection = within(inspector).getByRole("heading", { name: "Filtering bundles" }).closest("section")!;
    expect(within(filteringSection).getByRole("link", { name: /School Allow/i }).getAttribute("href")).toContain("/bundles/a-school");
    expect(within(filteringSection).getByRole("link", { name: /Social Block/i }).getAttribute("href")).toContain("/bundles/b-social");
    expect(within(filteringSection).getByRole("link", { name: /Gaming Trial/i }).getAttribute("href")).toContain("/bundles/b-trial-gen");
    expect(within(filteringSection).getByText("b-absent")).toBeInTheDocument();
    expect(within(filteringSection).getByText(/2 · Block · Unavailable/i)).toBeInTheDocument();

    // Observed devices & reasons appear separately from current assignments, with + for incomplete reach, repeated device rows,
    // unique MAC link, ambiguous cross-gateway MAC unlinked, and plain IP with "Selection reason not recorded".
    expect(await within(inspector).findByText("4+")).toBeInTheDocument();
    expect(within(inspector).getByText("Group policy (network included)")).toBeInTheDocument();
    expect(within(inspector).getByText("Selection reason not recorded")).toBeInTheDocument();
    const tabletLinks = within(inspector).getAllByRole("link", { name: /Kids Tablet/i });
    expect(tabletLinks).toHaveLength(2);
    expect(tabletLinks[0]?.getAttribute("href")).toContain("/clients/");
    expect(within(inspector).getByText("aa:bb:cc:dd:ee:20")).toBeInTheDocument();
    expect(within(inspector).getByText(/Matches 2 gateways \(unlinked\)/i)).toBeInTheDocument();
    expect(within(inspector).queryByRole("link", { name: /Phone Home/i })).not.toBeInTheDocument();
    expect(within(inspector).getByText("192.0.2.88")).toBeInTheDocument();

    // Background reach refresh failure preserves last-loaded observed devices alongside Retry.
    failReach = true;
    await qc.refetchQueries({ queryKey: ["profiles", "kids", "reach"] });
    expect(await within(inspector).findByText("Could not refresh profile reach")).toBeInTheDocument();
    expect(within(inspector).getByText("192.0.2.88")).toBeInTheDocument();

    // Background usage refresh failure preserves stale named access context alongside Retry.
    failUsage = true;
    await qc.refetchQueries({ queryKey: ["unifi", "profile-usage"] });
    expect((await within(inspector).findAllByText("Could not refresh named access permissions")).length).toBeGreaterThan(0);
    expect(
      within(inspector).getAllByText(/No networks, clients, or UniFi devices were assigned in the last loaded check/i).length,
    ).toBeGreaterThan(0);

    // Assignments tab surfaces missing, duplicated, and unsupported controller objects even with 0 bindings/members.
    failUsage = false;
    fireEvent.click(within(inspector).getByRole("tab", { name: "Assignments" }));
    expect(await within(inspector).findByText("Controller objects")).toBeInTheDocument();
    expect(within(inspector).getByText("Missing")).toBeInTheDocument();
    expect(within(inspector).getByText("Duplicated")).toBeInTheDocument();
    expect(within(inspector).getByText("Unsupported")).toBeInTheDocument();

    // External inventory change (edge_status event) automatically refreshes profile usage (#1334).
    const readsBeforeEvent = usageReads;
    currentUsage = [
      {
        profile: "kids",
        edges: ["e-home"],
        bindings: [
          {
            id: "b1",
            edge: "e-home",
            object: "net-kids",
            name: "Kids Wi-Fi",
            name_at_bind: "Kids Wi-Fi",
            additional: false,
            state: "active",
            profile: "kids",
            renamed: false,
            created_at: "2026-12-19T00:00:00Z",
            updated_at: "2026-12-19T00:00:00Z",
          },
        ],
        members: [],
        objects: [],
      },
    ];
    act(() => {
      applyEvent(qc, { type: "edge_status", data: { edge: "e-home", event: "heartbeat" } });
    });
    expect(await within(inspector).findByText("Kids Wi-Fi")).toBeInTheDocument();
    expect(usageReads).toBeGreaterThan(readsBeforeEvent);
  });

  it("stops 10s polling on 422 trial-results errors so rejected ranges are never repeatedly requested (#1288)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let trialHits = 0;
      mockApi([
        { method: "GET", path: "/profiles", body: { items: [makeProfile("home", "Home", { trial_bundles: ["b1"] })], next_cursor: null } },
        { method: "GET", path: "/profiles/home/resolved", body: makeResolved(makeProfile("home", "Home", { trial_bundles: ["b1"] }), "r1") },
        { method: "GET", path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
        { method: "GET", path: "/bundles", body: { items: [{ id: "b1", name: "Block One", purpose: "block" }], next_cursor: null } },
        { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
        { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
        { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
        { method: "GET", path: "/unifi/profile-usage", body: [] },
        { method: "GET", path: "/unifi/known-devices", body: [] },
        { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
        { method: "GET", path: "/profiles/home/reach", body: { profile: "home", devices: [], by_reason: {}, devices_total: 0, complete: true } },
        { method: "GET", path: "/logs/totals", body: { total: 0, by_decision: {}, complete: true, over_time: [], most: { names: [], blocked_names: [], devices: [], profiles: [] } } },
        {
          method: "GET",
          path: "/trial-results",
          refuses: true,
          body: () => {
            trialHits += 1;
            return reply(422, { error: { code: "range_not_retained", message: "past retention" } });
          },
        },
      ]);

      renderLive("/profiles/home?window=72h");
      expect(await screen.findByText(/past retention/i)).toBeInTheDocument();
      expect(trialHits).toBe(1);

      await vi.advanceTimersByTimeAsync(25_000);
      expect(trialHits).toBe(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps 48h preset trial cards polling with sliding bounds, disambiguates duplicate reason/object keys, and refreshes profile usage on controller status changes", async () => {
    expect(trialRangeForSpan(presetRange(48))).toEqual({ hours: 48 });

    vi.useFakeTimers({ shouldAdvanceTime: true });
    const consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      let trialHits = 0;
      let statusReadId = "read-1";
      let usageBindings: ProfileUsage["bindings"] = [];
      let usageReads = 0;

      mockApi([
        { method: "GET", path: "/profiles", body: { items: [makeProfile("home", "Home", { trial_bundles: ["b1"] })], next_cursor: null } },
        { method: "GET", path: "/profiles/home/resolved", body: makeResolved(makeProfile("home", "Home", { trial_bundles: ["b1"] }), "r1") },
        { method: "GET", path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
        { method: "GET", path: "/bundles", body: { items: [{ id: "b1", name: "Block One", purpose: "block" }], next_cursor: null } },
        { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
        { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
        { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
        {
          method: "GET",
          path: "/unifi/status",
          body: () => ({
            edges: [
              {
                edge: "e-home",
                controller: { generation: "gen-1", enabled: true, configured: true },
                last_complete_read: { read_id: statusReadId, at: "2026-12-20T00:00:00Z" },
                assignment: "a1",
                applied: "a1",
              },
            ],
          }),
        },
        {
          method: "GET",
          path: "/unifi/profile-usage",
          body: () => {
            usageReads += 1;
            return [
              {
                profile: "home",
                edges: ["e-home"],
                bindings: usageBindings,
                members: [],
                objects: [
                  { edge: "e-home", kind: "client_group", role: "default", state: "missing" },
                  { edge: "e-home", kind: "client_group", role: "allow", state: "missing" },
                ],
              },
            ];
          },
        },
        {
          method: "GET",
          path: "/unifi/known-devices",
          body: [
            { edge: "e-home", id: "cli-1", mac: "aa:bb:cc:dd:ee:33", name: "Laptop 1", unifi_device: false },
            { edge: "e-home", id: "cli-2", mac: "aa:bb:cc:dd:ee:33", name: "Laptop 2", unifi_device: false },
          ],
        },
        { method: "GET", path: "/edges", body: { items: [{ id: "e-home", name: "Home GW" }], next_cursor: null } },
        {
          method: "GET",
          path: "/profiles/home/reach",
          body: {
            profile: "home",
            devices_total: 2,
            complete: true,
            by_reason: { group_profile: 1, device_tag: 1 },
            devices: [
              { device: "aa:bb:cc:dd:ee:33", selected: "group_profile", queries: 5, last_seen: "2026-12-20T00:00:00Z" },
            ],
          },
        },
        { method: "GET", path: "/logs/totals", body: { total: 5, by_decision: {}, complete: true, over_time: [], most: { names: [], blocked_names: [], devices: [], profiles: [] } } },
        {
          method: "GET",
          path: "/trial-results",
          body: () => {
            trialHits += 1;
            return {
              complete: true,
              partial: [],
              total: trialHits,
              unattributed: 0,
              names_total: 1,
              devices_total: 1,
              names: [{ name: "ads.example", count: trialHits }],
              devices: [],
              coverage: { state: "complete", records_pending: 0, query_log: "all" },
              limits: [],
              observing_since: "2026-12-18T00:00:00Z",
              range: { from: "2026-12-18T00:00:00Z", to: "2026-12-20T00:00:00Z", clipped: false, complete: true },
            };
          },
        },
      ]);

      const { qc } = renderLive("/profiles/home?window=48h");
      const inspector = await screen.findByRole("complementary", { name: "Details" });

      // Duplicate-label reasons are disambiguated and same-gateway ambiguous MAC reports known devices (not gateways).
      expect(await within(inspector).findByText("Its own profile (client group)")).toBeInTheDocument();
      expect(within(inspector).getByText("Its own profile (device tag)")).toBeInTheDocument();
      expect(within(inspector).getByText(/Matches 2 known devices \(unlinked\)/i)).toBeInTheDocument();

      // Assignments renders both Default and Allow missing client groups on the same gateway without duplicate React keys.
      fireEvent.click(within(inspector).getByRole("tab", { name: "Assignments" }));
      const objectsSection = (await within(inspector).findByRole("heading", { name: "Controller objects" })).closest("section")!;
      expect(within(objectsSection).getByText("Picket:Default:home")).toBeInTheDocument();
      expect(within(objectsSection).getByText("Picket:Allow:home")).toBeInTheDocument();

      // Advance >70s on the 48h preset window: trial results keep polling instead of freezing after 60s.
      fireEvent.click(within(inspector).getByRole("tab", { name: "Overview" }));
      await waitFor(() => expect(trialHits).toBeGreaterThanOrEqual(1));
      const beforeAdvance = trialHits;
      await vi.advanceTimersByTimeAsync(75_000);
      await waitFor(() => expect(trialHits).toBeGreaterThan(beforeAdvance + 2));

      // Controller status read_id change triggers reconcileControllerStatus -> refreshes profile-usage.
      const readsBeforeStatus = usageReads;
      statusReadId = "read-2";
      usageBindings = [
        {
          id: "b-new",
          edge: "e-home",
          object: "net-main",
          name: "Main LAN",
          name_at_bind: "Main LAN",
          additional: false,
          state: "active",
          profile: "home",
          renamed: false,
          created_at: "2026-12-20T00:00:00Z",
          updated_at: "2026-12-20T00:00:00Z",
        },
      ];
      await qc.refetchQueries({ queryKey: ["unifi", "status"] });
      await waitFor(() => expect(usageReads).toBeGreaterThan(readsBeforeStatus));

      // No duplicate React key warnings were logged.
      const duplicateKeyLogs = consoleErrorSpy.mock.calls.filter((args) =>
        args.some((a) => typeof a === "string" && a.includes("same key")),
      );
      expect(duplicateKeyLogs).toEqual([]);
    } finally {
      consoleErrorSpy.mockRestore();
      vi.useRealTimers();
    }
  });
});
