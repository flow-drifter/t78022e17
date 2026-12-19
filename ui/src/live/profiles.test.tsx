import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type {
  BundleDef,
  FeedDef,
  ForwardZoneDef,
  LookupProviderDef,
  ProfileDef,
  UpstreamGroupDef,
} from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

async function pickChoice(label: string | RegExp, optionName: string | RegExp) {
  const combo = await screen.findByRole("combobox", { name: label });
  fireEvent.click(combo);
  const option = await screen.findByRole("option", { name: optionName });
  fireEvent.pointerDown(option);
  fireEvent.mouseUp(option);
  fireEvent.click(option);
}

const DEFAULT_INHERITED = {
  query_log: "all",
  before_answer_budget_ms: 150,
  block_response: { type: "null_ip", ttl: 10 },
  temporary_allows: { self_service: false, ips: false, max_duration: "1d" },
  traffic_alerts: { feed_categories: ["security"], lookup_providers: null },
  private_reverse: "nxdomain",
  response_checks: "skip_after_allow",
  ttl: { min: 0, max: 300 },
};

function mergeEffective(stored: Record<string, unknown>): ProfileDef {
  return {
    ...DEFAULT_INHERITED,
    ...stored,
    temporary_allows: {
      ...DEFAULT_INHERITED.temporary_allows,
      ...(typeof stored.temporary_allows === "object" && stored.temporary_allows !== null
        ? stored.temporary_allows
        : {}),
    },
    traffic_alerts: {
      ...DEFAULT_INHERITED.traffic_alerts,
      ...(typeof stored.traffic_alerts === "object" && stored.traffic_alerts !== null
        ? stored.traffic_alerts
        : {}),
    },
  } as ProfileDef;
}

describe("live profile DNS controls, duplication, and saved-profile name checks (#1058)", () => {
  it("edits all DNS controls on a non-default profile, validates invalid input, preserves unrelated fields, reloads, and resets overrides", async () => {
    let revision = "rev-kids-1";
    let stored: Record<string, unknown> = {
      id: "kids",
      name: "Kids",
      dns_name: "kids",
      colour: "orange",
      upstream_group: "g-cf",
      block: ["b-common", "b-extra"],
      allow: ["a-safe"],
      trial_bundles: ["b-trial"],
      forward_zones: [],
      lookup_providers: [],
      ttl: { min: 15, max: 120 },
    };

    const groups: UpstreamGroupDef[] = [
      { id: "g-cf", name: "Cloudflare", upstreams: ["u-cf"], strategy: "fastest" },
      { id: "g-local", name: "Local Router", upstreams: ["u-lan"], strategy: "fastest" },
    ];
    const zones: ForwardZoneDef[] = [
      { id: "lab-zone", zone: "lab.internal", group: "g-local", fallback: "none" },
    ];
    const bundles: BundleDef[] = [
      { id: "b-common", name: "Common blocks", purpose: "block", feeds: [] },
      { id: "b-extra", name: "Extra blocks", purpose: "block", feeds: [] },
      { id: "b-trial", name: "Trial list", purpose: "block", feeds: [] },
      { id: "a-safe", name: "Manual allow", purpose: "allow", feeds: [] },
      { id: "s-watch", name: "Watch scope", purpose: "lookup_scope", feeds: [] },
    ];
    const providers: LookupProviderDef[] = [
      { id: "q9", name: "Quad9 Threat", module: "dns", category: "security", before_answer_timeout_ms: 100 },
      { id: "cf-sec", name: "Cloudflare Security", module: "dns", category: "privacy", before_answer_timeout_ms: 100 },
    ];
    const putCalls: { body: Record<string, unknown>; baseRevision: string | null }[] = [];

    const routes: Route[] = [
      {
        method: "GET",
        path: "/profiles",
        pure: true,
        body: () => ({ items: [mergeEffective(stored)], next_cursor: null }),
      },
      {
        method: "GET",
        path: "/profiles/kids/resolved",
        pure: true,
        body: () => ({
          stored,
          effective: mergeEffective(stored),
          inherited: DEFAULT_INHERITED,
          revision,
        }),
      },
      {
        method: "PUT",
        path: "/profiles/kids",
        refuses: true,
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          putCalls.push({ body, baseRevision: c.query.get("base_revision") });
          stored = body;
          revision = `rev-kids-${putCalls.length + 1}`;
          return { ok: true };
        },
      },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: groups, next_cursor: null }) },
      { method: "GET", path: "/forward-zones", pure: true, body: () => ({ items: zones, next_cursor: null }) },
      { method: "GET", path: "/bundles", pure: true, body: () => ({ items: bundles, next_cursor: null }) },
      { method: "GET", path: "/feeds", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", pure: true, body: () => ({ items: providers, next_cursor: null }) },
      { method: "GET", path: "/unifi/profile-usage", pure: true, body: [] },
    ];

    mockApi(routes);
    const first = renderLive("/profiles/kids/settings");
    await screen.findByLabelText("Profile name");

    // Trial bundle is disabled in Block bundles; reorder Extra blocks before Common blocks.
    expect(screen.getByRole("checkbox", { name: /Trial list.*On trial/i })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Move Extra blocks up" }));

    // Assign forward zone.
    fireEvent.click(await screen.findByLabelText(/lab\.internal.*Local Router/i));

    // Attach two lookup providers, reorder so Cloudflare Security is first, set Quad9 Threat to After answering,
    // configure per-profile scope, and set before_answer_budget_ms.
    await pickChoice("Add lookup provider", "Quad9 Threat");
    await pickChoice("Add lookup provider", "Cloudflare Security");
    fireEvent.click(screen.getByRole("button", { name: "Move Cloudflare Security up" }));
    await pickChoice("Phase for Quad9 Threat", "After answering");
    fireEvent.click(screen.getByLabelText("Cloudflare Security include only bundles: Watch scope"));
    fireEvent.change(screen.getByLabelText("Lookup time budget (ms)"), { target: { value: "250" } });

    // Query logging -> Blocked and problem queries.
    await pickChoice("Query log", "Blocked and problem queries");

    // Block response -> Custom address: validate missing IP and bad IPv4 before entering valid IPs.
    await pickChoice("Block response", "Custom address");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/needs an IPv4 address, an IPv6 address, or both/i)).toBeInTheDocument();
    expect(putCalls).toHaveLength(0);

    fireEvent.change(screen.getByLabelText("Custom block IPv4 address"), { target: { value: "999.0.0.1" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/Not an IPv4 address/i)).toBeInTheDocument();
    expect(putCalls).toHaveLength(0);

    fireEvent.change(screen.getByLabelText("Custom block IPv4 address"), { target: { value: "192.0.2.53" } });
    fireEvent.change(screen.getByLabelText("Custom block IPv6 address"), { target: { value: "2001:db8::53" } });
    fireEvent.change(screen.getByLabelText("Blocked reply lifetime (seconds)"), { target: { value: "45" } });

    // TTL clamp: validate min > max rejected and clears when fixing ttl.min.
    fireEvent.change(screen.getByLabelText("Minimum answer TTL (seconds)"), { target: { value: "600" } });
    fireEvent.change(screen.getByLabelText("Maximum answer TTL (seconds)"), { target: { value: "300" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/cannot be shorter than the shortest/i)).toBeInTheDocument();
    expect(putCalls).toHaveLength(0);

    fireEvent.change(screen.getByLabelText("Minimum answer TTL (seconds)"), { target: { value: "60" } });
    expect(screen.queryByText(/cannot be shorter than the shortest/i)).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Maximum answer TTL (seconds)"), { target: { value: "900" } });

    // Response checks & private reverse lookups.
    await pickChoice("Answer checks", "Check every answer");
    await pickChoice("Private reverse lookups", "Send to the upstream group");

    // Traffic alerts: toggle feed categories & select specific lookup providers.
    fireEvent.click(screen.getByRole("checkbox", { name: "Alert on Privacy feeds" }));
    await pickChoice("Lookup alert scope", "Selected lookup providers");
    expect(screen.getByRole("checkbox", { name: "Alert for lookup provider Quad9 Threat" })).toBeChecked();
    fireEvent.click(screen.getByRole("checkbox", { name: "Alert for lookup provider Cloudflare Security" }));

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile saved")).toBeInTheDocument();
    expect(putCalls).toHaveLength(1);
    expect(putCalls[0]?.baseRevision).toBe("rev-kids-1");

    const sent = putCalls[0]?.body;
    expect(sent?.block).toEqual(["b-extra", "b-common"]);
    expect(sent?.allow).toEqual(["a-safe"]);
    expect(sent?.trial_bundles).toEqual(["b-trial"]);
    expect(sent?.forward_zones).toEqual(["lab-zone"]);
    expect(sent?.lookup_providers).toEqual([
      { provider: "cf-sec", timing: "before_answer", include_bundles: ["s-watch"], exclude_bundles: [] },
      { provider: "q9", timing: "after_answer", include_bundles: [], exclude_bundles: [] },
    ]);
    expect(sent?.before_answer_budget_ms).toBe(250);
    expect(sent?.query_log).toBe("blocked_and_problems");
    expect(sent?.block_response).toEqual({
      type: "custom_ip",
      ttl: 45,
      ipv4: "192.0.2.53",
      ipv6: "2001:db8::53",
    });
    expect(sent?.ttl).toEqual({ min: 60, max: 900 });
    expect(sent?.response_checks).toBe("all");
    expect(sent?.private_reverse).toBe("upstream");
    expect(sent?.traffic_alerts).toEqual({
      feed_categories: ["security", "privacy"],
      lookup_providers: ["q9", "cf-sec"],
    });
    // Preserves unrelated stored fields (trial_bundles, allow) and leaves untouched inherited temporary_allows out of stored intent.
    expect(sent?.temporary_allows).toBeUndefined();

    // Reload on Overview & verify saved policy summary + ordered lookup links.
    first.unmount();
    mockApi(routes);
    const reloaded = renderLive("/profiles/kids");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    const overviewPanel = await within(inspector).findByRole("tabpanel");
    expect(await within(overviewPanel).findByText("Blocked and problem queries")).toBeInTheDocument();
    expect(within(overviewPanel).getByText(/Custom address \(192\.0\.2\.53, 2001:db8::53\) · 45s/)).toBeInTheDocument();
    expect(within(overviewPanel).getByText("60–900 s")).toBeInTheDocument();
    expect(within(overviewPanel).getByText("Check every answer")).toBeInTheDocument();
    expect(within(overviewPanel).getByText("Send to the upstream group")).toBeInTheDocument();
    expect(within(overviewPanel).getByRole("link", { name: /Cloudflare Security.*1 · Before answering/i })).toHaveAttribute(
      "href",
      "/lookups/cf-sec",
    );
    expect(within(overviewPanel).getByRole("link", { name: /Quad9 Threat.*2 · After answering/i })).toHaveAttribute(
      "href",
      "/lookups/q9",
    );

    // Switch back to Settings: Reset Query log to default & switch Block response away from custom_ip (strips custom IPs).
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    fireEvent.click(await screen.findByRole("button", { name: "Reset Query log to default" }));
    await pickChoice("Block response", "No such name (NXDOMAIN)");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile saved")).toBeInTheDocument();
    expect(putCalls).toHaveLength(2);
    expect(putCalls[1]?.body.query_log).toBeUndefined();
    expect(putCalls[1]?.body.block_response).toEqual({ type: "nxdomain", ttl: 45 });
    reloaded.unmount();
  });

  it("duplicates a profile with a fresh unique ID, preserving overrides and relationships without mutating the source", async () => {
    const kidsStored: Record<string, unknown> = {
      id: "kids",
      name: "Kids",
      dns_name: "kids",
      colour: "orange",
      upstream_group: "g-cf",
      block: ["b-common"],
      allow: [],
      trial_bundles: [],
      forward_zones: ["lab-zone"],
      lookup_providers: [{ provider: "q9", timing: "after_answer", include_bundles: [], exclude_bundles: [] }],
      query_log: "none",
      ttl: { min: 30, max: 600 },
    };
    const existingCopyStored: Record<string, unknown> = {
      id: "kids-copy",
      name: "Kids copy",
      dns_name: "kids-copy",
      colour: "teal",
      upstream_group: "g-cf",
      block: [],
      allow: [],
      trial_bundles: [],
      forward_zones: [],
      lookup_providers: [],
    };
    let profiles: Record<string, unknown>[] = [kidsStored, existingCopyStored];
    const postCalls: Record<string, unknown>[] = [];

    mockApi([
      {
        method: "GET",
        path: "/profiles",
        pure: true,
        body: () => ({ items: profiles.map(mergeEffective), next_cursor: null }),
      },
      {
        method: "GET",
        path: /^\/profiles\/([^/]+)\/resolved$/,
        pure: true,
        body: (c: Call) => {
          const id = decodeURIComponent(c.path.slice("/profiles/".length, -"/resolved".length));
          const found = profiles.find((p) => p.id === id);
          if (!found) return reply(404, { error: { code: "not_found", message: "not found" } });
          return {
            stored: found,
            effective: mergeEffective(found),
            inherited: DEFAULT_INHERITED,
            revision: `rev-${id}`,
          };
        },
      },
      {
        method: "POST",
        path: "/profiles",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          postCalls.push(body);
          profiles = [...profiles, body];
          return reply(201, { id: body.id, entity: mergeEffective(body), warnings: [] });
        },
      },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "g-cf", name: "Cloudflare" }], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [{ id: "lab-zone", zone: "lab.internal", group: "g-cf" }], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [{ id: "b-common", name: "Common blocks", purpose: "block" }], next_cursor: null } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: [{ id: "q9", name: "Quad9 Threat", module: "dns", category: "security" }], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
    ]);

    renderLive("/profiles/kids/settings");
    const nameInput = await screen.findByLabelText("Profile name");

    // Duplicate is disabled while dirty and re-enabled after Cancel.
    fireEvent.change(nameInput, { target: { value: "Kids edited" } });
    expect(screen.getByRole("button", { name: /Duplicate profile/i })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("button", { name: /Duplicate profile/i })).toBeEnabled();

    fireEvent.click(screen.getByRole("button", { name: /Duplicate profile/i }));
    const idInput = await screen.findByLabelText<HTMLInputElement>("Profile ID");
    expect(idInput.value).toBe("kids-copy-2");
    expect(screen.getByLabelText<HTMLInputElement>("DNS name").value).toBe("kids-copy-2");

    fireEvent.click(screen.getByRole("button", { name: "Create profile" }));
    expect(await screen.findByText("Profile duplicated")).toBeInTheDocument();
    await waitFor(() => expect(window.location.pathname).toBe("/profiles/kids-copy-2"));

    expect(postCalls).toHaveLength(1);
    expect(postCalls[0]?.id).toBe("kids-copy-2");
    expect(postCalls[0]?.dns_name).toBe("kids-copy-2");
    expect(postCalls[0]?.forward_zones).toEqual(["lab-zone"]);
    expect(postCalls[0]?.lookup_providers).toEqual([
      { provider: "q9", timing: "after_answer", include_bundles: [], exclude_bundles: [] },
    ]);
    expect(postCalls[0]?.query_log).toBe("none");
    expect(postCalls[0]?.ttl).toEqual({ min: 30, max: 600 });
    // Inherited defaults on the source stay inherited on the duplicate.
    expect(postCalls[0]?.block_response).toBeUndefined();
    expect(postCalls[0]?.response_checks).toBeUndefined();
  });

  it("runs Check a name against the saved profile for forward zones, allow/block/rewrite/refuse/error, and rejects malformed input", async () => {
    const profile: ProfileDef = mergeEffective({
      id: "kids",
      name: "Kids",
      dns_name: "kids",
      colour: "orange",
      upstream_group: "g-cf",
      allow: ["a-safe"],
      block: ["b-common"],
      trial_bundles: [],
      forward_zones: ["lab-zone"],
      response_checks: "all",
      lookup_providers: [
        { provider: "q9", timing: "before_answer", include_bundles: [], exclude_bundles: [] },
        { provider: "scoped-lp", timing: "before_answer", include_bundles: ["s-err"], exclude_bundles: [] },
      ],
    });
    const groups: UpstreamGroupDef[] = [
      { id: "g-cf", name: "Cloudflare", upstreams: ["u-cf"], strategy: "fastest" },
      { id: "g-local", name: "Local Router", upstreams: ["u-lan"], strategy: "fastest" },
    ];
    const zones: ForwardZoneDef[] = [
      { id: "lab-zone", zone: "lab.internal", group: "g-local", fallback: "none" },
    ];
    const bundles: BundleDef[] = [
      { id: "a-safe", name: "Manual allow", purpose: "allow", feeds: [] },
      { id: "b-common", name: "Common blocks", purpose: "block", feeds: [] },
      { id: "s-err", name: "Broken scope", purpose: "lookup_scope", feeds: [] },
    ];
    const feeds: FeedDef[] = [
      { id: "f-allow", name: "Trusted allow", format: "adblock" },
      { id: "f-block", name: "Ad block feed", format: "adblock" },
    ];
    const providers: LookupProviderDef[] = [
      { id: "q9", name: "Quad9 Threat", module: "dns", category: "security" },
      { id: "scoped-lp", name: "Scoped Lookup", module: "dns", category: "security" },
    ];

    const api = mockApi([
      { method: "GET", path: "/profiles", body: { items: [profile], next_cursor: null } },
      {
        method: "GET",
        path: "/profiles/kids/resolved",
        body: { stored: profile, effective: profile, inherited: DEFAULT_INHERITED, revision: "rev-1" },
      },
      { method: "GET", path: "/upstream-groups", body: { items: groups, next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: zones, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/feeds", body: { items: feeds, next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: providers, next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
      {
        method: "GET",
        path: "/bundles/a-safe/explain",
        body: (c: Call) => {
          const name = c.query.get("name");
          if (name === "allowed.example") {
            return {
              outcome: "allow",
              built: "same",
              feed_runs: {},
              matches: [{ role: "decisive", feed: "f-allow", rule: "allowed.example" }],
            };
          }
          return { outcome: "none", built: "same", feed_runs: {}, matches: [] };
        },
      },
      {
        method: "GET",
        path: "/bundles/b-common/explain",
        refuses: true,
        body: (c: Call) => {
          const name = c.query.get("name");
          if (name === "blocked.example") {
            return {
              outcome: "block",
              built: "differs",
              feed_runs: {},
              matches: [{ role: "decisive", feed: "f-block", rule: "||blocked.example^" }],
            };
          }
          if (name === "rewrite.example") {
            return {
              outcome: { rewrite: { cname: "safe.example" } },
              built: "same",
              feed_runs: {},
              matches: [{ role: "decisive", feed: "f-block", rule: "||rewrite.example^$dnsrewrite=safe.example" }],
            };
          }
          if (name === "refuse.example") {
            return {
              outcome: { rewrite: { rcode: 3 } },
              built: "same",
              feed_runs: {},
              matches: [{ role: "decisive", feed: "f-block", rule: "||refuse.example^$dnsrewrite=NXDOMAIN" }],
            };
          }
          if (name === "boom.example") {
            return reply(500, { error: { code: "internal", message: "explain failed" } });
          }
          return { outcome: "none", built: "same", feed_runs: {}, matches: [] };
        },
      },
      {
        method: "GET",
        path: "/bundles/s-err/explain",
        refuses: true,
        body: () => reply(500, { error: { code: "internal", message: "scope bundle failed" } }),
      },
    ]);

    renderLive("/profiles/kids");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    const domainInput = await within(inspector).findByLabelText("Domain name");
    const checkBtn = within(inspector).getByRole("button", { name: "Check" });

    // Malformed domain & IP literal are rejected without calling Explain.
    for (const bad of ["www..example.net", "192.0.2.1", "http://ads.example.net"]) {
      fireEvent.change(domainInput, { target: { value: bad } });
      fireEvent.click(checkBtn);
      expect(await within(inspector).findByText(/Enter a valid domain name/i)).toBeInTheDocument();
    }
    expect(api.calls.some((c) => c.path.endsWith("/explain"))).toBe(false);

    // Forward zone routes matching name to expected group without calling Explain.
    fireEvent.change(domainInput, { target: { value: "printer.lab.internal" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText("Forwarded")).toBeInTheDocument();
    expect(within(inspector).getByText(/Matches forward zone lab\.internal and routes to Local Router\./)).toBeInTheDocument();
    expect(api.calls.some((c) => c.path.endsWith("/explain"))).toBe(false);

    // Local special name.
    fireEvent.change(domainInput, { target: { value: "nas.local" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText("Local answer")).toBeInTheDocument();

    // Allow bundle wins before block bundle, and surfaces response_checks: "all" caveat.
    fireEvent.change(domainInput, { target: { value: "allowed.example" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText("Allowed")).toBeInTheDocument();
    expect(within(inspector).getByText(/Matched Trusted allow in Manual allow \(allowed\.example\)\./)).toBeInTheDocument();
    expect(within(inspector).getByText(/checks every answer/i)).toBeInTheDocument();

    // Block bundle decisive match with stale build notice.
    fireEvent.change(domainInput, { target: { value: "blocked.example" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText("Blocked")).toBeInTheDocument();
    expect(within(inspector).getByText(/Matched Ad block feed in Common blocks \(\|\|blocked\.example\^\)\./)).toBeInTheDocument();
    expect(within(inspector).getByText(/Published bundle builds may differ until rebuilt/i)).toBeInTheDocument();

    // Rewrite vs refusal rewrite.
    fireEvent.change(domainInput, { target: { value: "rewrite.example" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText("Rewritten")).toBeInTheDocument();

    fireEvent.change(domainInput, { target: { value: "refuse.example" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText("Refused")).toBeInTheDocument();

    // No rule matched: mentions before-answer lookup asked, unknown lookup scope warning, and private reverse caveat.
    fireEvent.change(domainInput, { target: { value: "1.2.0.192.in-addr.arpa" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText("Allowed")).toBeInTheDocument();
    expect(within(inspector).getByText(/No blocking rule matched in this profile's saved lists\./)).toBeInTheDocument();
    expect(within(inspector).getByText(/Before-answer lookup provider Quad9 Threat will also be asked/i)).toBeInTheDocument();
    expect(within(inspector).getByText(/Scope bundles for before-answer lookup provider Scoped Lookup could not be checked/i)).toBeInTheDocument();
    expect(within(inspector).getByText(/reverse name of a private-range address/i)).toBeInTheDocument();

    // Explain 500 -> Unknown (never guesses Allowed).
    fireEvent.change(domainInput, { target: { value: "boom.example" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText("Unknown")).toBeInTheDocument();
    expect(within(inspector).getByText(/Could not check Common blocks/i)).toBeInTheDocument();

    // Unsaved draft change in Settings does not alter saved-profile Check a name.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    fireEvent.click(await within(inspector).findByLabelText(/lab\.internal.*Local Router/i));
    fireEvent.click(within(inspector).getByRole("tab", { name: "Overview" }));
    fireEvent.change(within(inspector).getByLabelText("Domain name"), { target: { value: "printer.lab.internal" } });
    fireEvent.click(within(inspector).getByRole("button", { name: "Check" }));
    expect(await within(inspector).findByText("Forwarded")).toBeInTheDocument();
  });

  it("rejects malformed domains and malformed IPs in live bundle Check a name before calling Explain", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/bundles",
        body: { items: [{ id: "b-main", name: "Main block", purpose: "block", feeds: [{ feed: "f1" }] }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/bundles/b-main/status",
        body: {
          bundle: "b-main",
          status: "ok",
          building: false,
          behind_feeds: [],
          head: "abcd1234abcd1234",
          previous: "none",
          compiled_totals: {
            dns_keys: 1,
            hot_keys: 1,
            cold_keys: 0,
            wildcard_patterns: 0,
            regex_patterns: 0,
            rich_rules: 0,
            ip_runs: 0,
            browser_rules: 0,
            suricata_signatures: 0,
          },
        },
      },
      { method: "GET", path: "/bundle-status", body: [] },
      { method: "GET", path: "/feeds", body: { items: [{ id: "f1", name: "Manual block", format: "adblock" }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/b-main/explain",
        body: (c: Call) => {
          const name = c.query.get("name");
          return {
            built: "same",
            outcome: "block",
            matches: [{ role: "decisive", feed: "f1", rule: `||${name}^` }],
          };
        },
      },
    ]);

    renderLive("/bundles/b-main");
    fireEvent.click(await screen.findByText("Check a name"));
    const input = screen.getByLabelText("Domain name");
    const submit = screen.getByRole("button", { name: "Check" });

    for (const bad of ["www..example.net", "foo/bar", "999.999.999.999", `${"a".repeat(64)}.example.net`]) {
      fireEvent.change(input, { target: { value: bad } });
      fireEvent.click(submit);
      expect(await screen.findByText(/Enter a valid domain name/i)).toBeInTheDocument();
    }
    expect(api.calls.some((c) => c.path === "/bundles/b-main/explain")).toBe(false);

    // Valid IP literal and valid domain both call Explain.
    fireEvent.change(input, { target: { value: "192.0.2.7" } });
    fireEvent.click(submit);
    expect(await screen.findByText("Blocked")).toBeInTheDocument();

    fireEvent.change(input, { target: { value: "ads.example.net" } });
    fireEvent.click(submit);
    expect(await screen.findByText(/\|\|ads\.example\.net\^/)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.path === "/bundles/b-main/explain")).toHaveLength(2);
  });
});
