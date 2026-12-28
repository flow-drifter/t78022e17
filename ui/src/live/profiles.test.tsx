import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type {
  BundleDef,
  FeedDef,
  ForwardZoneDef,
  LookupProviderDef,
  NameCheck,
  ProfileDef,
  UpstreamGroupDef,
} from "@/api/types";
import { qk } from "@/api/queries/keys";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { bundleStep, checkRoute, checksAsked, lookupStep, nameCheck, undecided } from "@/test/name-check";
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
    fireEvent.click(screen.getByRole("combobox", { name: "Block bundles" }));
    const onTrial = await screen.findByRole("option", { name: /Trial list.*On trial/i });
    expect(onTrial).toHaveAttribute("aria-disabled", "true");
    fireEvent.keyDown(onTrial, { key: "Escape" });
    fireEvent.click(screen.getByRole("button", { name: "Move Extra blocks up" }));
    expect(screen.getByRole("button", { name: "Move Extra blocks down" })).toHaveFocus();

    // Assign forward zone.
    fireEvent.click(await screen.findByRole("combobox", { name: "Forward zones" }));
    fireEvent.click(await screen.findByRole("option", { name: /lab\.internal.*Local Router/i }));
    fireEvent.click(screen.getByRole("button", { name: "Done" }));

    // Attach two lookup providers, reorder so Cloudflare Security is first, set Quad9 Threat to After answering,
    // configure per-profile scope, and set before_answer_budget_ms.
    await pickChoice("Add lookup provider", "Quad9 Threat");
    await pickChoice("Add lookup provider", "Cloudflare Security");
    expect(screen.getByRole("button", { name: "Remove Cloudflare Security" })).toHaveFocus();
    fireEvent.click(screen.getByRole("button", { name: "Move Cloudflare Security up" }));
    expect(screen.getByRole("button", { name: "Move Cloudflare Security down" })).toHaveFocus();
    await pickChoice("Phase for Quad9 Threat", "After answering");
    await pickChoice("Cloudflare Security include only bundles", "Watch scope");
    fireEvent.keyDown(screen.getByRole("option", { name: "Watch scope" }), { key: "Escape" });
    fireEvent.change(screen.getByLabelText("Lookup time budget (ms)"), { target: { value: "250" } });

    // Query logging -> Blocked and problem queries.
    expect(screen.queryByText(/DNSSEC audit and the comparison/)).not.toBeInTheDocument();
    await pickChoice("Query log", "Blocked and problem queries");
    expect(screen.getByText(/a feed lists later raises almost no alert.*DNSSEC audit/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox", { name: "Alert on Security feeds" }));
    expect(screen.queryByText(/a feed lists later raises almost no alert/)).not.toBeInTheDocument();
    expect(screen.getByText(/DNSSEC audit and the comparison/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox", { name: "Alert on Security feeds" }));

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
    fireEvent.click(screen.getByRole("combobox", { name: "Alert for lookup providers" }));
    expect(await screen.findByRole("option", { name: /Quad9 Threat/ })).toHaveAttribute("aria-selected", "true");
    fireEvent.click(screen.getByRole("option", { name: /Cloudflare Security/ }));
    fireEvent.click(screen.getByRole("button", { name: "Done" }));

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

    // Reload on Overview & verify ordered lookup links.
    first.unmount();
    mockApi(routes);
    const reloaded = renderLive("/profiles/kids");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    const overviewPanel = await within(inspector).findByRole("tabpanel");
    // Overview links what the profile uses. Its settings are on Settings only.
    expect(await within(overviewPanel).findByRole("link", { name: /Upstream group/ })).toBeInTheDocument();
    expect(within(overviewPanel).queryByText("Blocked and problem queries")).toBeNull();
    expect(within(overviewPanel).getByRole("link", { name: /Cloudflare Security.*1 · Before answering/i })).toHaveAttribute(
      "href",
      "/lookup-providers/cf-sec",
    );
    expect(within(overviewPanel).getByRole("link", { name: /Quad9 Threat.*2 · After answering/i })).toHaveAttribute(
      "href",
      "/lookup-providers/q9",
    );

    // Switch back to Settings: Reset Query log to default & switch Block response away from custom_ip (strips custom IPs).
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    const reset = await screen.findByRole("button", { name: "Reset Query log to default" });
    expect(screen.getByText(/DNSSEC audit and the comparison/)).toBeInTheDocument();
    fireEvent.click(reset);
    expect(screen.queryByText(/DNSSEC audit and the comparison/)).not.toBeInTheDocument();
    await pickChoice("Block response", "No such name (NXDOMAIN)");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile saved")).toBeInTheDocument();
    expect(putCalls).toHaveLength(2);
    expect(putCalls[1]?.body.query_log).toBeUndefined();
    expect(putCalls[1]?.body.block_response).toEqual({ type: "nxdomain", ttl: 45 });
    reloaded.unmount();
  });

  it("shows and resets the block response and its lifetime on their own", async () => {
    let stored: Record<string, unknown> = {
      id: "kids",
      name: "Kids",
      dns_name: "kids",
      colour: "orange",
      upstream_group: "g-cf",
      block_response: { type: "nxdomain", ttl: 45 },
    };
    const sent: Record<string, unknown>[] = [];
    mockApi([
      { method: "GET", path: "/profiles", pure: true, body: () => ({ items: [mergeEffective(stored)], next_cursor: null }) },
      {
        method: "GET",
        path: "/profiles/kids/resolved",
        pure: true,
        body: () => ({ stored, effective: mergeEffective(stored), inherited: DEFAULT_INHERITED, revision: `rev-${sent.length}` }),
      },
      {
        method: "PUT",
        path: "/profiles/kids",
        refuses: true,
        body: (c: Call) => {
          stored = c.body as Record<string, unknown>;
          sent.push(stored);
          return { ok: true };
        },
      },
    ]);
    renderLive("/profiles/kids/settings");
    const response = (status: string) => screen.findByRole("group", { name: `Block response · ${status}` });
    const lifetime = (status: string) =>
      screen.findByRole("group", { name: `Blocked reply lifetime (seconds) · ${status}` });

    await response("Overridden");
    await lifetime("Overridden");

    // Resetting the lifetime leaves the response.
    fireEvent.click(screen.getByRole("button", { name: "Reset Blocked reply lifetime (seconds) to default" }));
    await lifetime("Picket default");
    await response("Overridden");
    expect(screen.getByLabelText("Blocked reply lifetime (seconds)")).toHaveValue(10);
    expect(screen.getByRole("combobox", { name: "Block response" })).toHaveTextContent("No such name (NXDOMAIN)");

    // Resetting the response leaves the lifetime.
    fireEvent.change(screen.getByLabelText("Blocked reply lifetime (seconds)"), { target: { value: "60" } });
    fireEvent.click(screen.getByRole("button", { name: "Reset Block response to default" }));
    await response("Picket default");
    await lifetime("Overridden");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]?.block_response).toEqual({ type: "null_ip", ttl: 60 });

    // With both reset the profile inherits the whole again.
    await waitFor(() => expect(screen.getByRole("group", { name: "Block response · Picket default" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Reset Blocked reply lifetime (seconds) to default" }));
    await lifetime("Picket default");
    fireEvent.click(await screen.findByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[1]?.block_response).toBeUndefined();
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
      query_log: "blocked_and_problems",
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
    expect(postCalls[0]?.query_log).toBe("blocked_and_problems");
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
      checkRoute("kids", (asked) => {
        const allows = asked.name === "allowed.example";
        const allow = bundleStep("allow", "a-safe", allows ? "decides" : "passes", allows ? { outcome: "allow", rule: ["f-allow", "allowed.example"] } : {});
        const answer = (decision: NameCheck["decision"], block: ReturnType<typeof bundleStep>, more: Partial<NameCheck> = {}) =>
          nameCheck(asked, {
            decision,
            ...more,
            steps: [allow, block, lookupStep("q9", decision.kind === "none" ? "asked" : "skipped"), lookupStep("scoped-lp", decision.kind === "none" ? "unknown" : "skipped")],
          });
        switch (asked.name) {
          case "printer.lab.internal":
            return nameCheck(asked, { decision: { kind: "forward", zone: "lab-zone", group: "g-local" } });
          case "nas.local":
            return nameCheck(asked, { decision: { kind: "local", rcode: "NXDOMAIN", addresses: [] } });
          case "app.localhost":
            return nameCheck(asked, { decision: { kind: "local", rcode: "NOERROR", addresses: ["127.0.0.1"] }, edge_names_first: false });
          case "allowed.example":
            return answer({ kind: "allow", bundle: "a-safe" }, bundleStep("block", "b-common", "skipped"), { checks_answer: true });
          case "blocked.example":
            return answer(
              { kind: "block", bundle: "b-common" },
              bundleStep("block", "b-common", "decides", { outcome: "block", built: "differs", rule: ["f-block", "||blocked.example^"] }),
            );
          case "rewrite.example":
          case "refuse.example": {
            const records = asked.name === "rewrite.example";
            return answer(
              { kind: "replace", bundle: "b-common", records },
              bundleStep("block", "b-common", "decides", {
                outcome: { rewrite: records ? { cname: "safe.example" } : { rcode: 3 } },
                rewrite_order_unknown: !records,
                rule: ["f-block", `||${asked.name}^$dnsrewrite`],
              }),
            );
          }
          case "boom.example":
          case "partial.example": {
            const reason = asked.name === "boom.example" ? "unreadable" : "too_many_patterns";
            return answer({ kind: "unknown", bundle: "b-common" }, bundleStep("block", "b-common", "unknown", { reason }));
          }
          case "down.example":
            return reply(500, { error: { code: "internal", message: "check failed" } });
          default:
            return answer(undecided, bundleStep("block", "b-common", "passes"));
        }
      }),
    ]);

    renderLive("/profiles/kids");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    const domainInput = await within(inspector).findByLabelText("Domain name");
    const checkBtn = within(inspector).getByRole("button", { name: "Check" });

    // Malformed domain & IP literal are rejected without asking Core.
    for (const bad of ["www..example.net", "192.0.2.1", "http://ads.example.net"]) {
      fireEvent.change(domainInput, { target: { value: bad } });
      fireEvent.click(checkBtn);
      expect(await within(inspector).findByText(/Enter a valid domain name/i)).toBeInTheDocument();
    }
    expect(checksAsked(api.calls)).toEqual([]);

    // Forward zone routes matching name to expected group.
    fireEvent.change(domainInput, { target: { value: "printer.lab.internal" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText("Forwarded")).toBeInTheDocument();
    expect(within(inspector).getByText(/Matches forward zone lab\.internal and routes to Local Router\./)).toBeInTheDocument();
    expect(within(inspector).getByText(/The edge answers its own name/)).toBeInTheDocument();
    expect(checksAsked(api.calls)).toEqual([{ name: "printer.lab.internal", qtype: "A", answers: [] }]);

    // Local special name.
    fireEvent.change(domainInput, { target: { value: "nas.local" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText("Local answer")).toBeInTheDocument();
    expect(within(inspector).getByText(/The edge answers nas\.local locally with “no such name” \(NXDOMAIN\)\./)).toBeInTheDocument();
    fireEvent.change(domainInput, { target: { value: "app.localhost" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText(/locally with 127\.0\.0\.1\./)).toBeInTheDocument();
    expect(within(inspector).queryByText(/The edge answers its own name/)).not.toBeInTheDocument();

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
    expect(within(inspector).getByText(/Several rewrite rules match/)).toBeInTheDocument();

    // No rule matched: mentions before-answer lookup asked, and unknown lookup scope warning.
    fireEvent.change(domainInput, { target: { value: "plain.example" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText("Allowed")).toBeInTheDocument();
    expect(within(inspector).getByText(/No blocking rule matched in this profile's saved lists\./)).toBeInTheDocument();
    expect(within(inspector).getByText(/Before-answer lookup provider Quad9 Threat will also be asked/i)).toBeInTheDocument();
    expect(within(inspector).getByText(/Scope bundles for before-answer lookup provider Scoped Lookup could not be checked/i)).toBeInTheDocument();

    // A bundle that Core can't read -> Unknown (never guesses Allowed).
    fireEvent.change(domainInput, { target: { value: "boom.example" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText("Unknown")).toBeInTheDocument();
    expect(within(inspector).getByText(/Could not check Common blocks: Core could not read its rules\./)).toBeInTheDocument();

    // A bundle whose patterns Core didn't read -> Unknown too.
    fireEvent.change(domainInput, { target: { value: "partial.example" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText(/Common blocks: This bundle has too many wildcard/)).toBeInTheDocument();
    expect(within(inspector).getByText("Unknown")).toBeInTheDocument();

    // A check that fails says so, and shows no result.
    fireEvent.change(domainInput, { target: { value: "down.example" } });
    fireEvent.click(checkBtn);
    expect(await within(inspector).findByText(/check failed/)).toBeInTheDocument();
    expect(within(inspector).queryByText("Unknown")).not.toBeInTheDocument();

    // Unsaved draft change in Settings does not alter saved-profile Check a name.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    fireEvent.click(await within(inspector).findByRole("combobox", { name: "Forward zones" }));
    fireEvent.click(await screen.findByRole("option", { name: /lab\.internal.*Local Router/i }));
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(within(inspector).getByRole("combobox", { name: "Forward zones" })).toHaveTextContent("None");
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

function makeSettingsResponse(edgeDns: Record<string, unknown> | undefined) {
  return {
    version: "s-1",
    stored: [],
    release_keys: [],
    settings: {
      web: { port: 8443, names: ["picket.home.arpa"] },
      downloads: { port: 8444 },
      edge_api: { port: 7443 },
      ...(edgeDns === undefined ? {} : { edge_dns: edgeDns }),
    },
    lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
  };
}

describe("live profile named encrypted DNS endpoints (#1068)", () => {
  const originalClipboard = Object.getOwnPropertyDescriptor(navigator, "clipboard");

  function stubClipboard() {
    const writeText = vi.fn<(_text: string) => Promise<void>>(() => Promise.resolve());
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });
    return writeText;
  }

  afterEach(() => {
    if (originalClipboard) {
      Object.defineProperty(navigator, "clipboard", originalClipboard);
    } else {
      Reflect.deleteProperty(navigator, "clipboard");
    }
    vi.restoreAllMocks();
  });

  it("shows enabled named DoH and DoT endpoints using configured hostname, ports, saved DNS name, deduplicated named permissions, and exact copy targets", async () => {
    const writeText = stubClipboard();
    const kids: ProfileDef = mergeEffective({
      id: "kids",
      name: "Kids",
      dns_name: "children",
      colour: "orange",
      upstream_group: "g-cf",
    });

    mockApi([
      { method: "GET", path: "/profiles", body: { items: [kids], next_cursor: null } },
      {
        method: "GET",
        path: "/profiles/kids/resolved",
        body: { stored: kids, effective: kids, inherited: DEFAULT_INHERITED, revision: "rev-kids-1" },
      },
      {
        method: "GET",
        path: "/settings",
        body: makeSettingsResponse({ name: "Resolver.Home.Arpa.", port: 5335, dot_port: 8853, doh_port: 443 }),
      },
      {
        method: "GET",
        path: "/unifi/profile-usage",
        body: [
          {
            profile: "kids",
            name: "Kids",
            edges: ["e-home", "e-cabin"],
            objects: [],
            bindings: [
              { id: "b1", edge: "e-home", object: "net-1", name: "Kids Wi-Fi", name_at_bind: "Kids Wi-Fi", profile: "kids", additional: false, created_at: "2026-12-19T00:00:00Z" },
              { id: "b2", edge: "e-home", object: "net-2", name: "Home LAN", name_at_bind: "Home LAN", profile: "kids", additional: true, created_at: "2026-12-19T00:00:00Z" },
            ],
            members: [
              { edge: "e-home", kind: "client_group", mac: "aa:bb:cc:dd:ee:01", name: "Tablet", role: "profile" },
              // Same roaming client seen on a second gateway must not be double-counted.
              { edge: "e-cabin", kind: "client_group", mac: "AA:BB:CC:DD:EE:01", name: "Tablet", role: "profile" },
              { edge: "e-home", kind: "client_group", mac: "aa:bb:cc:dd:ee:02", name: "Laptop", role: "allow" },
              { edge: "e-home", kind: "device_tag", mac: "aa:bb:cc:dd:ee:03", name: "TV", role: "allow" },
            ],
          },
        ],
      },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "g-cf", name: "Cloudflare" }], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/profiles/kids");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    const overviewPanel = await within(inspector).findByRole("tabpanel");

    const expectedDoh = "https://resolver.home.arpa/dns-query/children";
    const expectedDot = "children.resolver.home.arpa:8853";
    expect(await within(overviewPanel).findByText(expectedDoh)).toBeInTheDocument();
    expect(within(overviewPanel).getByText(expectedDot)).toBeInTheDocument();

    // Exact copy targets and clipboard feedback.
    fireEvent.click(within(overviewPanel).getByRole("button", { name: "Copy DoH URL" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(expectedDoh));
    expect(await within(overviewPanel).findByText("Copied")).toBeInTheDocument();

    fireEvent.click(within(overviewPanel).getByRole("button", { name: "Copy DoT server" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(expectedDot));

    // Keeps extension setup distinct from the profile DoH URL (#1012).
    const browserLink = within(overviewPanel).getByRole("link", { name: "Browser integration" });
    expect(browserLink).toHaveAttribute("href", "/browser");
    expect(within(overviewPanel).getByText(/browser extension is set up separately in/i)).toBeInTheDocument();

    // Named permissions breakdown deduplicates roaming MACs and reports default/additional bindings and Default/Allow roles.
    expect(
      within(overviewPanel).getByText(
        /1 default network · 1 additional network · 1 device with Picket:Default:kids · 2 devices with Picket:Allow:kids/,
      ),
    ).toBeInTheDocument();
  });

  it("shows named endpoints for the default profile (including omitted dns_name), warns when unassigned, and updates after saving a DNS name change", async () => {
    const writeText = stubClipboard();
    let revision = "rev-def-1";
    let stored: Record<string, unknown> = {
      id: "default",
      name: "Default",
      colour: "teal",
      upstream_group: "g-cf",
    };

    mockApi([
      {
        method: "GET",
        path: "/profiles",
        pure: true,
        body: () => ({ items: [mergeEffective(stored)], next_cursor: null }),
      },
      {
        method: "GET",
        path: "/profiles/default/resolved",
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
        path: "/profiles/default",
        refuses: true,
        body: (c: Call) => {
          stored = c.body as Record<string, unknown>;
          revision = "rev-def-2";
          return { ok: true };
        },
      },
      {
        method: "GET",
        path: "/settings",
        body: makeSettingsResponse({ name: "dns.home.arpa", port: 5335, dot_port: 853, doh_port: 9853 }),
      },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "g-cf", name: "Cloudflare" }], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/profiles/default");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    const overviewPanel = await within(inspector).findByRole("tabpanel");

    // Default profile uses its named endpoints (/dns-query/default and default.dns.home.arpa) and flags missing permissions.
    expect(await within(overviewPanel).findByText("https://dns.home.arpa:9853/dns-query/default")).toBeInTheDocument();
    expect(within(overviewPanel).getByText("default.dns.home.arpa")).toBeInTheDocument();
    const unassignedHeading = within(overviewPanel).getByText("No devices permitted yet");
    const unassignedNote = unassignedHeading.closest(".note")!;
    expect(unassignedNote).toHaveTextContent(
      /No networks, clients, or UniFi devices currently assign this profile\..*Picket:Default:default.*Picket:Allow:default/,
    );

    fireEvent.click(within(overviewPanel).getByRole("button", { name: "Copy DoH URL" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("https://dns.home.arpa:9853/dns-query/default"));
    fireEvent.click(within(overviewPanel).getByRole("button", { name: "Copy DoT server" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("default.dns.home.arpa"));

    // Open Settings, copy current DoH URL, and edit DNS name to an unsaved draft.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    const settingsPanel = within(inspector).getByRole("tabpanel", { name: "Settings" });
    const dnsInput = await within(settingsPanel).findByLabelText("DNS name");
    expect(within(settingsPanel).getByText("https://dns.home.arpa:9853/dns-query/default")).toBeInTheDocument();

    fireEvent.click(within(settingsPanel).getByRole("button", { name: "Copy DoH URL" }));
    expect(await within(settingsPanel).findByText("Copied")).toBeInTheDocument();

    fireEvent.change(dnsInput, { target: { value: "home" } });
    // Rename warning previews saved -> draft endpoints as separate code targets while saved Encrypted DNS stays on the saved name.
    const renameNote = within(settingsPanel).getByText("Update clients that use this DNS name").closest(".note")!;
    expect(renameNote).toHaveTextContent(
      /https:\/\/dns\.home\.arpa:9853\/dns-query\/default to https:\/\/dns\.home\.arpa:9853\/dns-query\/home/,
    );
    expect(renameNote).toHaveTextContent(/default\.dns\.home\.arpa to home\.dns\.home\.arpa/);
    const encryptedSection = within(settingsPanel).getByRole("heading", { name: "Encrypted DNS" }).closest("section")!;
    expect(within(encryptedSection).getByText("https://dns.home.arpa:9853/dns-query/default")).toBeInTheDocument();
    expect(within(encryptedSection).queryByText("https://dns.home.arpa:9853/dns-query/home")).not.toBeInTheDocument();

    // Save the renamed DNS name: saved endpoints update immediately and stale Copied feedback clears.
    fireEvent.click(within(settingsPanel).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile saved")).toBeInTheDocument();
    expect(await within(encryptedSection).findByText("https://dns.home.arpa:9853/dns-query/home")).toBeInTheDocument();
    expect(within(encryptedSection).getByText("home.dns.home.arpa")).toBeInTheDocument();
    expect(within(encryptedSection).queryByText("Copied")).not.toBeInTheDocument();

    fireEvent.click(within(encryptedSection).getByRole("button", { name: "Copy DoH URL" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("https://dns.home.arpa:9853/dns-query/home"));
    fireEvent.click(within(encryptedSection).getByRole("button", { name: "Copy DoT server" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("home.dns.home.arpa"));

    // Overview reflects the newly saved DNS name and endpoints as well.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Overview" }));
    const updatedOverview = await within(inspector).findByRole("tabpanel", { name: "Overview" });
    expect(within(updatedOverview).getByText("https://dns.home.arpa:9853/dns-query/home")).toBeInTheDocument();
    expect(within(updatedOverview).getByText("home.dns.home.arpa")).toBeInTheDocument();

    // Duplicate draft does not show a saved Encrypted DNS section before creation.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    fireEvent.click(within(inspector).getByRole("button", { name: /Duplicate profile/i }));
    await screen.findByLabelText("Profile ID");
    expect(screen.queryByRole("heading", { name: "Encrypted DNS" })).not.toBeInTheDocument();
  });

  it("handles disabled encrypted DNS listeners, initial and background settings failures, and permission read failures", async () => {
    const writeText = stubClipboard();
    const kids: ProfileDef = mergeEffective({
      id: "kids",
      name: "Kids",
      dns_name: "kids",
      colour: "orange",
      upstream_group: "g-cf",
    });

    let settingsMode: "off" | "error" | "ok" = "off";
    let failUsage = false;

    mockApi([
      { method: "GET", path: "/profiles", body: { items: [kids], next_cursor: null } },
      {
        method: "GET",
        path: "/profiles/kids/resolved",
        body: { stored: kids, effective: kids, inherited: DEFAULT_INHERITED, revision: "rev-kids-1" },
      },
      {
        method: "GET",
        path: "/settings",
        refuses: true,
        body: () => {
          if (settingsMode === "error") {
            return reply(503, { error: { code: "unavailable", message: "settings store unavailable" } });
          }
          if (settingsMode === "off") {
            return makeSettingsResponse({ name: "", port: 5335, dot_port: 853, doh_port: 9853 });
          }
          return makeSettingsResponse({ name: "dns.home.arpa", port: 5335, dot_port: 853, doh_port: 9853 });
        },
      },
      {
        method: "GET",
        path: "/unifi/profile-usage",
        refuses: true,
        body: () =>
          failUsage
            ? reply(503, { error: { code: "unavailable", message: "unifi cache busy" } })
            : [],
      },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "g-cf", name: "Cloudflare" }], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
    ]);

    // 1. Blank edge_dns.name disables both DoH and DoT and links to Administration.
    const viewOff = renderLive("/profiles/kids");
    let inspector = await screen.findByRole("complementary", { name: "Details" });
    let panel = await within(inspector).findByRole("tabpanel");
    expect(await within(panel).findByText(/Encrypted DNS is off\./)).toBeInTheDocument();
    expect(within(panel).getByRole("link", { name: "Administration" })).toHaveAttribute("href", "/admin");
    expect(within(panel).queryByRole("button", { name: "Copy DoH URL" })).not.toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: "Copy DoT server" })).not.toBeInTheDocument();

    // Renaming DNS name while encrypted DNS is off shows the warning without endpoint transitions.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    const settingsPanel = within(inspector).getByRole("tabpanel", { name: "Settings" });
    fireEvent.change(await within(settingsPanel).findByLabelText("DNS name"), { target: { value: "teens" } });
    const offRenameNote = within(settingsPanel).getByText("Update clients that use this DNS name").closest<HTMLElement>(".note")!;
    expect(offRenameNote.querySelectorAll("code")).toHaveLength(0);
    expect(within(offRenameNote).queryByText("DoT server")).not.toBeInTheDocument();
    viewOff.unmount();

    // 2. Settings initial read failure does not claim Encrypted DNS is off and recovers on Retry;
    //    usage read failure keeps endpoints copyable and does not claim No devices permitted yet.
    settingsMode = "error";
    failUsage = true;
    const viewErr = renderLive("/profiles/kids");
    inspector = await screen.findByRole("complementary", { name: "Details" });
    panel = await within(inspector).findByRole("tabpanel");
    expect(await within(panel).findByText("Could not load encrypted DNS settings")).toBeInTheDocument();
    expect(within(panel).queryByText(/Encrypted DNS is off/)).not.toBeInTheDocument();

    settingsMode = "ok";
    fireEvent.click(within(panel).getByRole("button", { name: "Retry loading encrypted DNS settings" }));
    expect(await within(panel).findByText("https://dns.home.arpa:9853/dns-query/kids")).toBeInTheDocument();
    expect(within(panel).getByText("kids.dns.home.arpa")).toBeInTheDocument();
    expect(within(panel).getByText("Could not check named access permissions")).toBeInTheDocument();
    expect(within(panel).queryByText("No devices permitted yet")).not.toBeInTheDocument();

    // 3. Background settings refresh failure keeps cached endpoints visible and copyable alongside refresh warning.
    settingsMode = "error";
    await viewErr.qc.refetchQueries({ queryKey: ["settings"], exact: true });
    expect(await within(panel).findByText("Could not refresh encrypted DNS settings")).toBeInTheDocument();
    expect(within(panel).getByText("https://dns.home.arpa:9853/dns-query/kids")).toBeInTheDocument();
    fireEvent.click(within(panel).getByRole("button", { name: "Copy DoH URL" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("https://dns.home.arpa:9853/dns-query/kids"));

    // Distinct Retry buttons let settings and permissions recover independently.
    settingsMode = "ok";
    failUsage = false;
    fireEvent.click(within(panel).getByRole("button", { name: "Retry loading encrypted DNS settings" }));
    await waitFor(() =>
      expect(within(panel).queryByText("Could not refresh encrypted DNS settings")).not.toBeInTheDocument(),
    );
    fireEvent.click(within(panel).getByRole("button", { name: "Retry loading named access permissions" }));
    expect(await within(panel).findByText("No devices permitted yet")).toBeInTheDocument();
    viewErr.unmount();
  });
});

describe("live profile creation routes and legal ID 'new' (#1064)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("creates, opens, edits, reloads, and navigates Back with profile ID 'new' without colliding with /new/profiles", async () => {
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);
    const defaultStored: Record<string, unknown> = {
      id: "default",
      name: "Default",
      dns_name: "default",
      colour: "teal",
      upstream_group: "g-cf",
    };
    const storedById = new Map<string, Record<string, unknown>>([["default", defaultStored]]);
    const revisionById = new Map<string, string>([["default", "rev-default-1"]]);
    const postCalls: Record<string, unknown>[] = [];
    const putCalls: { id: string; body: Record<string, unknown>; baseRevision: string | null }[] = [];

    const routes: Route[] = [
      {
        method: "GET",
        path: "/profiles",
        pure: true,
        body: () => ({
          items: Array.from(storedById.values(), mergeEffective),
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: /^\/profiles\/([^/]+)\/resolved$/,
        pure: true,
        body: (c: Call) => {
          const id = decodeURIComponent(c.path.slice("/profiles/".length, -"/resolved".length));
          const stored = storedById.get(id);
          if (!stored) return reply(404, { error: { code: "not_found", message: "not found" } });
          return {
            stored,
            effective: mergeEffective(stored),
            inherited: DEFAULT_INHERITED,
            revision: revisionById.get(id) ?? `rev-${id}-1`,
          };
        },
      },
      {
        method: "POST",
        path: "/profiles",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          const id = typeof body.id === "string" ? body.id : "";
          postCalls.push(body);
          storedById.set(id, body);
          revisionById.set(id, `rev-${id}-1`);
          return reply(201, { id, entity: mergeEffective(body), warnings: [] });
        },
      },
      {
        method: "PUT",
        path: /^\/profiles\/([^/]+)$/,
        body: (c: Call) => {
          const id = decodeURIComponent(c.path.slice("/profiles/".length));
          const body = c.body as Record<string, unknown>;
          putCalls.push({ id, body, baseRevision: c.query.get("base_revision") });
          storedById.set(id, body);
          revisionById.set(id, `rev-${id}-${putCalls.length + 1}`);
          return { ok: true };
        },
      },
      { method: "GET", path: "/settings", pure: true, body: makeSettingsResponse({ name: "dns.home.arpa", port: 5335, dot_port: 853, doh_port: 443 }) },
      { method: "GET", path: "/upstream-groups", pure: true, body: { items: [{ id: "g-cf", name: "Cloudflare" }], next_cursor: null } },
      { method: "GET", path: "/forward-zones", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", pure: true, body: [] },
    ];

    // Before creation, /profiles/new is not a creation route; it reports Profile not found.
    mockApi(routes);
    const missingView = renderLive("/profiles/new");
    const missingInspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(missingInspector).findByText("Core has no profile named new.")).toBeInTheDocument();
    expect(within(missingInspector).queryByLabelText("Profile ID")).not.toBeInTheDocument();
    missingView.unmount();

    // 1. Start on /profiles, click New profile -> /new/profiles, create profile named "New" (ID "new").
    mockApi(routes);
    const first = renderLive("/profiles");
    expect(await screen.findByRole("link", { name: /Default/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: /New profile/i }));
    await waitFor(() => expect(window.location.pathname).toBe("/new/profiles"));
    let inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(within(inspector).getByText("New profile", { selector: "strong" })).toBeInTheDocument();

    fireEvent.change(within(inspector).getByLabelText("Profile name"), { target: { value: "New" } });
    expect(within(inspector).getByLabelText<HTMLInputElement>("Profile ID").value).toBe("new");
    expect(within(inspector).getByLabelText<HTMLInputElement>("DNS name").value).toBe("new");

    fireEvent.click(within(inspector).getByRole("button", { name: "Create profile" }));
    expect(await screen.findByText("Profile created")).toBeInTheDocument();
    await waitFor(() => expect(window.location.pathname).toBe("/profiles/new"));
    expect(postCalls).toHaveLength(1);
    expect(postCalls[0]?.id).toBe("new");

    // Creating navigates to the saved profile "new" (Overview tab), NOT another creation form.
    inspector = await screen.findByRole("complementary", { name: "Details" });
    const overviewPanel = await within(inspector).findByRole("tabpanel", { name: "Overview" });
    expect(within(overviewPanel).getByRole("heading", { name: "New" })).toBeInTheDocument();
    expect(within(overviewPanel).getByText("new", { selector: ".identity code" })).toBeInTheDocument();
    expect(within(inspector).queryByRole("button", { name: "Create profile" })).not.toBeInTheDocument();

    // The saved row links to /profiles/new and is selected.
    const table = screen.getByRole("table", { name: "Profiles" });
    const newRowLink = await within(table).findByRole("link", { name: "New" });
    expect(newRowLink).toHaveAttribute("href", "/profiles/new");
    expect(newRowLink.closest("tr")).toHaveAttribute("aria-selected", "true");

    // 2. Edit the saved profile "new" on Settings tab.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    await waitFor(() => expect(window.location.pathname).toBe("/profiles/new/settings"));
    const settingsPanel = within(inspector).getByRole("tabpanel", { name: "Settings" });
    const nameInput = await within(settingsPanel).findByLabelText<HTMLInputElement>("Profile name");
    expect(nameInput.value).toBe("New");
    expect(within(settingsPanel).queryByLabelText("Profile ID")).not.toBeInTheDocument();
    expect(within(settingsPanel).getByText("Immutable ID").nextElementSibling).toHaveTextContent(
      "Picket:Default:new",
    );

    fireEvent.change(nameInput, { target: { value: "New Renamed" } });
    fireEvent.click(within(settingsPanel).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile saved")).toBeInTheDocument();
    expect(putCalls).toHaveLength(1);
    expect(putCalls[0]?.id).toBe("new");
    expect(putCalls[0]?.baseRevision).toBe("rev-new-1");
    expect(putCalls[0]?.body.name).toBe("New Renamed");

    // 3. Navigate Back right after creation/edit: /profiles/new/settings -> /new/profiles (create form) -> /profiles (closed),
    // without triggering a false discard prompt on an untouched creation form.
    window.history.back();
    await waitFor(() => expect(window.location.pathname).toBe("/new/profiles"));
    inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(inspector).findByText("New profile", { selector: "strong" })).toBeInTheDocument();
    expect(within(inspector).getByLabelText<HTMLInputElement>("Profile ID").value).toBe("");
    // While /new/profiles is open, the existing profile row with ID "new" must not be marked selected.
    expect(within(table).getByRole("link", { name: "New Renamed" }).closest("tr")).not.toHaveAttribute(
      "aria-selected",
      "true",
    );

    window.history.back();
    await waitFor(() => expect(window.location.pathname).toBe("/profiles"));
    await waitFor(() => expect(screen.queryByRole("complementary", { name: "Details" })).not.toBeInTheDocument());
    expect(confirmSpy).not.toHaveBeenCalled();

    // 4. Open saved profile "new" from list, navigate to Default, then press Back to return to saved profile "new" and Back to /profiles.
    fireEvent.click(within(table).getByRole("link", { name: "New Renamed" }));
    await waitFor(() => expect(window.location.pathname).toBe("/profiles/new"));
    inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(inspector).findByRole("heading", { name: "New Renamed" })).toBeInTheDocument();
    expect(within(inspector).queryByRole("button", { name: "Create profile" })).not.toBeInTheDocument();

    fireEvent.click(within(table).getByRole("link", { name: "Default" }));
    await waitFor(() => expect(window.location.pathname).toBe("/profiles/default"));
    expect(await within(inspector).findByRole("heading", { name: "Default" })).toBeInTheDocument();

    window.history.back();
    await waitFor(() => expect(window.location.pathname).toBe("/profiles/new"));
    inspector = await screen.findByRole("complementary", { name: "Details" });
    const backOverview = await within(inspector).findByRole("tabpanel", { name: "Overview" });
    expect(within(backOverview).getByRole("heading", { name: "New Renamed" })).toBeInTheDocument();
    expect(within(backOverview).getByText("new", { selector: ".identity code" })).toBeInTheDocument();
    expect(within(inspector).queryByLabelText("Profile ID")).not.toBeInTheDocument();

    window.history.back();
    await waitFor(() => expect(window.location.pathname).toBe("/profiles"));
    await waitFor(() => expect(screen.queryByRole("complementary", { name: "Details" })).not.toBeInTheDocument());
    first.unmount();

    // 5. Full reload at /profiles/new and /profiles/new/settings reopens the saved profile, not creation.
    mockApi(routes);
    const reloadedOverview = renderLive("/profiles/new");
    inspector = await screen.findByRole("complementary", { name: "Details" });
    const reloadedOverviewPanel = await within(inspector).findByRole("tabpanel", { name: "Overview" });
    expect(within(reloadedOverviewPanel).getByRole("heading", { name: "New Renamed" })).toBeInTheDocument();
    expect(within(reloadedOverviewPanel).getByText("new", { selector: ".identity code" })).toBeInTheDocument();
    expect(within(inspector).queryByRole("button", { name: "Create profile" })).not.toBeInTheDocument();
    reloadedOverview.unmount();

    mockApi(routes);
    const reloadedSettings = renderLive("/profiles/new/settings");
    inspector = await screen.findByRole("complementary", { name: "Details" });
    const reloadedPanel = await within(inspector).findByRole("tabpanel", { name: "Settings" });
    expect((await within(reloadedPanel).findByLabelText<HTMLInputElement>("Profile name")).value).toBe("New Renamed");
    expect(within(reloadedPanel).queryByLabelText("Profile ID")).not.toBeInTheDocument();
    reloadedSettings.unmount();

    // Direct load/reload of /new/profiles opens the creation form even when a profile with ID "new" exists.
    mockApi(routes);
    const reloadedCreate = renderLive("/new/profiles");
    inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(inspector).findByText("New profile", { selector: "strong" })).toBeInTheDocument();
    expect(within(inspector).getByLabelText<HTMLInputElement>("Profile ID").value).toBe("");
    reloadedCreate.unmount();
  });
});

describe("effective profile lookup scopes (#1188)", () => {
  it("renders Core effective scopes, shared-profile warnings, missing providers, retry recovery, local Check a name, draft distinction, and attachment preservation", async () => {
    let scopesFail = true;
    let providerExtraExclude = false;
    const savedPutBodies: Record<string, unknown>[] = [];

    const bundles = [
      { id: "b-prov-inc", name: "Provider Include", purpose: "lookup_scope" },
      { id: "b-prof-inc", name: "Work Include", purpose: "lookup_scope" },
      { id: "b-prov-exc", name: "Provider Skip", purpose: "lookup_scope" },
      { id: "b-prof-exc", name: "Work Skip", purpose: "lookup_scope" },
      { id: "b-new-exc", name: "Extra Provider Skip", purpose: "lookup_scope" },
    ];
    const providers = [
      {
        id: "prov-shared",
        name: "Shared Intel",
        module: "http_json",
        category: "security",
        scope: {
          include_bundles: ["b-prov-inc"],
          exclude_bundles: ["b-prov-exc"],
          qtypes: ["A", "AAAA"],
        },
      },
    ];
    const workProfile = {
      id: "work",
      name: "Work",
      colour: "teal",
      upstream_group: "cloudflare",
      allow: [],
      block: [],
      forward_zones: [],
      lookup_providers: [
        {
          provider: "prov-shared",
          timing: "before_answer",
          include_bundles: ["b-prof-inc"],
          exclude_bundles: ["b-prof-exc"],
        },
        {
          provider: "prov-missing",
          timing: "before_answer",
          include_bundles: [],
          exclude_bundles: [],
        },
      ],
    };
    const guestProfile = {
      id: "guest",
      name: "Guest",
      colour: "orange",
      upstream_group: "cloudflare",
      allow: [],
      block: [],
      forward_zones: [],
      lookup_providers: [
        {
          provider: "prov-shared",
          timing: "after_answer",
          include_bundles: [],
          exclude_bundles: [],
        },
      ],
    };

    const api = mockApi([
      { method: "GET", path: "/profiles", pure: true, body: () => ({ items: [workProfile, guestProfile], next_cursor: null }) },
      {
        method: "GET",
        path: "/profiles/work/resolved",
        pure: true,
        body: () => ({
          stored: workProfile,
          inherited: {
            query_log: "full",
            block_response: "zero_ip",
            ttl: { min: 0, max: 86400 },
            response_checks: "all",
            private_reverse: "nxdomain",
            before_answer_budget_ms: 150,
            traffic_alerts: { lookup_providers: "all_security" },
          },
          effective: workProfile,
          provenance: {},
          layers: [],
          revision: "rev-w1",
        }),
      },
      {
        method: "PUT",
        path: "/profiles/work",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          savedPutBodies.push(body);
          return { id: "work", entity: body, warnings: [] };
        },
      },
      {
        method: "GET",
        path: "/lookup-providers",
        pure: true,
        body: () => {
          const scope = { ...providers[0]!.scope, exclude_bundles: providerExtraExclude ? ["b-prov-exc", "b-new-exc"] : ["b-prov-exc"] };
          return { items: [{ ...providers[0]!, scope }], next_cursor: null };
        },
      },
      { method: "GET", path: "/bundles", pure: true, body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/feeds", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/upstream-groups",
        pure: true,
        body: { items: [{ id: "cloudflare", name: "Cloudflare", upstreams: [], strategy: "fastest", optimistic: true, exclude: [], members: [] }], next_cursor: null },
      },
      { method: "GET", path: "/upstreams", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profiles/work/usage", pure: true, body: [] },
      { method: "GET", path: "/unifi/profiles/guest/usage", pure: true, body: [] },
      {
        method: "GET",
        path: "/profiles/work/lookup-scopes",
        refuses: true,
        body: () => {
          if (scopesFail) {
            return reply(503, { error: { code: "unavailable", message: "scope resolver busy" } });
          }
          return {
            profile: "work",
            items: [
              {
                provider: "prov-shared",
                timing: "before_answer",
                exists: true,
                shared_profiles: ["guest"],
                provider_exclude_bundles: providerExtraExclude ? ["b-prov-exc", "b-new-exc"] : ["b-prov-exc"],
                attachment_include_bundles: ["b-prof-inc"],
                attachment_exclude_bundles: ["b-prof-exc"],
                effective_scope: {
                  exclude_bundles: providerExtraExclude ? ["b-prov-exc", "b-new-exc", "b-prof-exc"] : ["b-prov-exc", "b-prof-exc"],
                  include_all_of: [
                    { from: "provider", bundles: ["b-prov-inc"] },
                    { from: "attachment", bundles: ["b-prof-inc"] },
                  ],
                  qtypes: ["A", "AAAA"],
                },
              },
              {
                provider: "prov-missing",
                timing: "before_answer",
                exists: false,
                shared_profiles: [],
                provider_exclude_bundles: [],
                attachment_include_bundles: [],
                attachment_exclude_bundles: [],
                effective_scope: null,
              },
            ],
          };
        },
      },
      {
        method: "GET",
        path: "/profiles/guest/lookup-scopes",
        pure: true,
        body: {
          profile: "guest",
          items: [
            {
              provider: "prov-shared",
              timing: "after_answer",
              exists: true,
              shared_profiles: ["work"],
              provider_exclude_bundles: ["b-prov-exc"],
              attachment_include_bundles: [],
              attachment_exclude_bundles: [],
              effective_scope: {
                exclude_bundles: ["b-prov-exc"],
                include_all_of: [{ from: "provider", bundles: ["b-prov-inc"] }],
                qtypes: ["A", "AAAA"],
              },
            },
          ],
        },
      },
      checkRoute("work", (asked) =>
        nameCheck(asked, {
          steps: [lookupStep("prov-shared", providerExtraExclude ? "skipped" : "asked", providerExtraExclude ? "out_of_scope" : null), lookupStep("prov-missing", "skipped", "missing")],
        }),
      ),
    ]);

    const { qc } = renderLive("/profiles/work");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    const overviewPanel = await within(inspector).findByRole("tabpanel", { name: "Overview" });

    // 1. Failed /lookup-scopes read shows warning with Retry in Overview. Core judges the scope of a check itself.
    expect(await within(overviewPanel).findByText("Could not load effective lookup scopes")).toBeInTheDocument();
    const domainInput = within(overviewPanel).getByLabelText("Domain name");
    fireEvent.change(domainInput, { target: { value: "test.example" } });
    fireEvent.click(within(overviewPanel).getByRole("button", { name: "Check" }));
    expect(await within(overviewPanel).findByText(/Before-answer lookup provider Shared Intel will also be asked/i)).toBeInTheDocument();

    // 2. Retry succeeds: Overview displays Core's combined include/exclude, source attribution, shared-profile link, and missing provider warning.
    scopesFail = false;
    fireEvent.click(within(overviewPanel).getAllByRole("button", { name: "Retry" })[0]!);
    expect(await within(overviewPanel).findByText(/Must match both — Provider scope: Provider Include and This profile: Work Include/i)).toBeInTheDocument();
    expect(within(overviewPanel).getByText(/Provider Skip \(provider\), Work Skip \(profile\)/i)).toBeInTheDocument();
    expect(within(overviewPanel).getByRole("link", { name: "Guest" })).toHaveAttribute("href", "/profiles/guest");
    expect(within(overviewPanel).getByText(/Changing provider-wide scope affects those shared profiles too/i)).toBeInTheDocument();
    expect(within(overviewPanel).getByText("Lookup provider missing")).toBeInTheDocument();
    expect(within(overviewPanel).queryByRole("link", { name: /prov-missing/i })).not.toBeInTheDocument();

    // 3. Check a name uses Core's effective scope locally without contacting external lookup endpoints.
    fireEvent.click(within(overviewPanel).getByRole("button", { name: "Check" }));
    expect(await within(overviewPanel).findByText(/Before-answer lookup provider Shared Intel will also be asked/i)).toBeInTheDocument();
    expect(within(overviewPanel).getByText(/prov-missing could not be found in Core and will not be asked/i)).toBeInTheDocument();
    expect(api.calls.some((c) => c.path.includes("/test"))).toBe(false);

    // 4. Updating the shared provider's scope on Core invalidates the stale check result and excludes test.example.
    providerExtraExclude = true;
    await act(async () => {
      await qc.invalidateQueries({ queryKey: qk.config("lookup-providers") });
      await qc.invalidateQueries({ queryKey: ["profiles", "work", "lookup-scopes"] });
    });
    expect(await within(overviewPanel).findByText(/Extra Provider Skip \(provider\)/i)).toBeInTheDocument();
    // Stale check result cleared automatically when Core effective scope changed!
    expect(within(overviewPanel).queryByText(/Before-answer lookup provider Shared Intel will also be asked/i)).not.toBeInTheDocument();
    fireEvent.click(within(overviewPanel).getByRole("button", { name: "Check" }));
    await waitFor(() =>
      expect(within(overviewPanel).getByText(/No blocking rule matched in this profile's saved lists/i)).toBeInTheDocument(),
    );
    expect(within(overviewPanel).queryByText(/Shared Intel will also be asked/i)).not.toBeInTheDocument();

    // 5. Settings tab shows persisted Core effective scope, warns when draft edits diverge, and preserves attachment scopes across unrelated edits.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    const settingsPanel = await within(inspector).findByRole("tabpanel", { name: "Settings" });
    const nameInput = await within(settingsPanel).findByLabelText("Profile name");
    expect(within(settingsPanel).getByText(/Must match both — Provider scope: Provider Include and This profile: Work Include/i)).toBeInTheDocument();
    expect(within(settingsPanel).queryByText("Unsaved scope changes")).not.toBeInTheDocument();

    // Edit attachment scope -> shows Unsaved scope changes warning distinguishing saved Core scope from draft.
    await pickChoice("Shared Intel include only bundles", "Work Include");
    const includeToggle = screen.getByRole("option", { name: "Work Include", selected: false });
    expect(await within(settingsPanel).findByText("Unsaved scope changes")).toBeInTheDocument();

    // Revert attachment edit and make an unrelated rename -> saved include/exclude bundles are preserved on PUT.
    fireEvent.pointerDown(includeToggle);
    fireEvent.click(includeToggle);
    fireEvent.keyDown(includeToggle, { key: "Escape" });
    expect(within(settingsPanel).queryByText("Unsaved scope changes")).not.toBeInTheDocument();
    fireEvent.change(nameInput, { target: { value: "Work Renamed" } });
    fireEvent.click(within(settingsPanel).getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(savedPutBodies).toHaveLength(1));
    expect(savedPutBodies[0]).toMatchObject({
      name: "Work Renamed",
      lookup_providers: [
        {
          provider: "prov-shared",
          timing: "before_answer",
          include_bundles: ["b-prof-inc"],
          exclude_bundles: ["b-prof-exc"],
        },
        {
          provider: "prov-missing",
          timing: "before_answer",
        },
      ],
    });

    // 6. Navigate to Guest profile via shared-profile link: shows inherited provider-only scope and links back to Work.
    fireEvent.click(within(settingsPanel).getByRole("link", { name: "Guest" }));
    const guestOverview = await within(inspector).findByRole("tabpanel", { name: "Overview" });
    expect(await within(guestOverview).findByText("Provider scope: Provider Include")).toBeInTheDocument();
    expect(within(guestOverview).getByText("Provider Skip (provider)")).toBeInTheDocument();
    expect(within(guestOverview).getByRole("link", { name: "Work" })).toHaveAttribute("href", "/profiles/work");
  });
});
