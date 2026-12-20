import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";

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
    colour: "teal",
    upstream_group: "cf",
    block: [],
    allow: [],
    trial_bundles: [],
    forward_zones: [],
    lookup_providers: [],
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
      block_response: profile.block_response,
    },
    effective: profile,
    inherited: {},
    revision,
  };
}

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

async function chooseOption(comboboxName: RegExp | string, optionName: RegExp | string, container?: HTMLElement) {
  const scope = container ? within(container) : screen;
  const trigger = scope.getByRole("combobox", { name: comboboxName });
  fireEvent.click(trigger);
  const opt = await screen.findByRole("option", { name: optionName });
  fireEvent.pointerMove(opt);
  fireEvent.mouseEnter(opt);
  fireEvent.pointerDown(opt);
  fireEvent.mouseDown(opt);
  fireEvent.pointerUp(opt);
  fireEvent.mouseUp(opt);
  fireEvent.click(opt);
}

describe("profile routing dependencies, nested upstream group create, and warnings (#1310, #1311, #1334)", () => {
  it("applies default upstream group when groups arrive late, and preserves saved IDs across failed dependency reads (#1310)", async () => {
    const groupsGate = deferred();
    const createdBodies: Record<string, unknown>[] = [];
    const savedBodies: Record<string, unknown>[] = [];
    let failDeps = true;

    const existing = makeProfile("home", "Home", {
      upstream_group: "cf",
      allow: ["allow-lan"],
      block: ["ads", "ghost-bundle"],
    });

    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: () => ({ items: [existing], next_cursor: null }),
      },
      {
        method: "GET",
        path: "/profiles/home/resolved",
        body: () => makeResolved(existing, "rev-1"),
      },
      {
        method: "GET",
        path: "/upstream-groups",
        refuses: true,
        body: async () => {
          await groupsGate.promise;
          if (failDeps) {
            return reply(503, { error: { code: "unavailable", message: "groups store offline" } });
          }
          return {
            items: [
              { id: "quad9", name: "Quad9", upstreams: ["u-q9"] },
              { id: "cf", name: "Cloudflare", upstreams: ["u-cf"] },
            ],
            next_cursor: null,
          };
        },
      },
      {
        method: "GET",
        path: "/bundles",
        refuses: true,
        body: () => {
          if (failDeps) {
            return reply(503, { error: { code: "unavailable", message: "bundles store offline" } });
          }
          return {
            items: [
              { id: "allow-lan", name: "LAN Allow", purpose: "allow" },
              { id: "ads", name: "Ads Block", purpose: "block" },
            ],
            next_cursor: null,
          };
        },
      },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
      {
        method: "POST",
        path: "/profiles",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          createdBodies.push(body);
          return reply(201, { id: body.id, entity: makeProfile(String(body.id), String(body.name), body), warnings: [] });
        },
      },
      {
        method: "PUT",
        path: "/profiles/home",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          savedBodies.push(body);
          return { id: "home", entity: makeProfile("home", String(body.name), body), warnings: [] };
        },
      },
    ]);

    // 1) Create flow: user types name BEFORE delayed upstream-groups response arrives.
    failDeps = false;
    const { unmount } = renderLive("/new/profiles");
    const nameInput = await screen.findByLabelText("Profile name");
    fireEvent.change(nameInput, { target: { value: "IoT" } });
    expect(screen.getByText(/Loading upstream groups/i)).toBeInTheDocument();

    groupsGate.resolve();
    await waitFor(() =>
      expect(screen.getByRole("combobox", { name: "Upstream group" })).toHaveTextContent("Quad9"),
    );

    fireEvent.click(screen.getByRole("button", { name: "Create profile" }));
    await waitFor(() => expect(createdBodies).toHaveLength(1));
    expect(createdBodies[0]?.upstream_group).toBe("quad9");
    unmount();

    // 2) Edit flow: upstream-groups & bundles fail on initial read -> selectors stay usable, saved IDs preserved, never falsely labeled Unavailable.
    failDeps = true;
    renderLive("/profiles/home/settings");
    expect(await screen.findByText("Could not load upstream groups")).toBeInTheDocument();
    expect(screen.getByText("Could not load block bundles")).toBeInTheDocument();
    expect(screen.queryByText(/No block bundles configured/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Unavailable/i)).not.toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Upstream group" })).toHaveTextContent("cf");
    expect(screen.getByLabelText("ads")).toBeChecked();
    expect(screen.getByLabelText("ghost-bundle")).toBeChecked();

    // Saving while dependencies are failed still submits the saved upstream_group and bundle IDs in order.
    fireEvent.change(screen.getByLabelText("Profile name"), { target: { value: "Home Updated" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(savedBodies).toHaveLength(1));
    expect(savedBodies[0]?.upstream_group).toBe("cf");
    expect(savedBodies[0]?.allow).toEqual(["allow-lan"]);
    expect(savedBodies[0]?.block).toEqual(["ads", "ghost-bundle"]);

    // Retrying once dependencies recover resolves known names and marks only confirmed-missing IDs as Unavailable.
    failDeps = false;
    const retryButtons = screen.getAllByRole("button", { name: "Retry" });
    for (const btn of retryButtons) {
      fireEvent.click(btn);
    }
    await waitFor(() =>
      expect(screen.getByRole("combobox", { name: "Upstream group" })).toHaveTextContent("Cloudflare"),
    );
    expect((await screen.findAllByText("Ads Block")).length).toBeGreaterThan(0);
    expect((await screen.findAllByText(/Unavailable/i)).length).toBeGreaterThan(0);
  });

  it("allows nested upstream group creation from a profile even when upstream groups are empty (#1334)", async () => {
    const groups: Record<string, unknown>[] = [];
    const createdProfiles: Record<string, unknown>[] = [];
    let groupPostAttempts = 0;

    mockApi([
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstream-groups", body: () => ({ items: groups, next_cursor: null }) },
      {
        method: "GET",
        path: "/upstreams",
        body: {
          items: [
            {
              id: "u-cf",
              name: "Cloudflare DoT",
              protocol: "dot",
              ip: "198.51.100.1",
              port: 853,
              tls_host: "one.one.one.one",
              operator: "cloudflare",
              block_page_ips: [],
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
      {
        method: "POST",
        path: "/upstream-groups",
        refuses: true,
        body: (c: Call) => {
          groupPostAttempts += 1;
          if (groupPostAttempts === 1) {
            return reply(500, { error: { code: "internal", message: "group save failed" } });
          }
          const body = c.body as Record<string, unknown>;
          groups.push(body);
          return reply(201, { id: body.id, entity: body, warnings: [] });
        },
      },
      {
        method: "POST",
        path: "/profiles",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          createdProfiles.push(body);
          return reply(201, { id: body.id, entity: makeProfile(String(body.id), String(body.name), body), warnings: [] });
        },
      },
    ]);

    renderLive("/new/profiles");
    expect(await screen.findByText(/No upstream groups configured yet/i)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Profile name"), { target: { value: "Guest" } });

    // Open nested upstream group dialog and cancel: parent draft stays intact.
    await chooseOption("Upstream group", /\+ Create upstream group/i);
    const firstDialog = await screen.findByRole("dialog", { name: /Create upstream group/i });
    fireEvent.click(within(firstDialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: /Create upstream group/i })).not.toBeInTheDocument());
    expect(screen.getByLabelText<HTMLInputElement>("Profile name").value).toBe("Guest");

    // Open again, fail once, then retry and succeed: newly created group is selected automatically.
    await chooseOption("Upstream group", /\+ Create upstream group/i);
    const dialog = await screen.findByRole("dialog", { name: /Create upstream group/i });
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Edge DNS" } });
    await chooseOption("Add upstream", /Cloudflare DoT/i, dialog);
    const submitGroupBtn = within(dialog).getByRole("button", { name: /Create (upstream )?group/i });
    fireEvent.click(submitGroupBtn);
    expect(await within(dialog).findByText(/group save failed/i)).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Profile name").value).toBe("Guest");

    fireEvent.click(submitGroupBtn);
    await waitFor(() => expect(screen.queryByRole("dialog", { name: /Create upstream group/i })).not.toBeInTheDocument());
    expect(screen.getByRole("combobox", { name: "Upstream group" })).toHaveTextContent("Edge DNS");

    fireEvent.click(screen.getByRole("button", { name: "Create profile" }));
    await waitFor(() => expect(createdProfiles).toHaveLength(1));
    expect(createdProfiles[0]?.upstream_group).toBe("edge-dns");
  });

  it("shows independent blocked-reply warnings inline and surfaces Core Outcome.warnings across create redirect and updates (#1311)", async () => {
    let profiles: Record<string, unknown>[] = [];
    let updateReturnsWarnings = true;

    mockApi([
      { method: "GET", path: "/profiles", body: () => ({ items: profiles, next_cursor: null }) },
      {
        method: "GET",
        path: "/profiles/blocktest/resolved",
        body: () => {
          const p = profiles[0] ?? makeProfile("blocktest", "Blocktest");
          return makeResolved(p, "rev-1");
        },
      },
      {
        method: "GET",
        path: "/upstream-groups",
        body: { items: [{ id: "cf", name: "Cloudflare", upstreams: [] }], next_cursor: null },
      },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
      {
        method: "POST",
        path: "/profiles",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          const created = makeProfile(String(body.id), String(body.name), body);
          profiles = [created];
          return reply(201, {
            id: created.id,
            entity: created,
            warnings: [
              {
                severity: "warning",
                entity: "profile",
                id: created.id,
                code: "timeout_exceeds_budget",
                message: "Lookup timeout exceeds before_answer_budget_ms (150ms).",
                field: "lookup_providers.0",
              },
              {
                severity: "warning",
                entity: "profile",
                id: created.id,
                code: "timeout_exceeds_budget",
                message: "Lookup timeout exceeds before_answer_budget_ms (150ms).",
                field: "lookup_providers.0",
              },
              {
                severity: "warning",
                entity: "profile",
                id: created.id,
                code: "shared_scope_restrictions",
                message: "Two before-answer lookups share overlapping bundle restrictions.",
                field: "lookup_providers",
              },
            ],
          });
        },
      },
      {
        method: "PUT",
        path: "/profiles/blocktest",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          const updated = makeProfile("blocktest", String(body.name), body);
          profiles = [updated];
          return {
            id: "blocktest",
            entity: updated,
            warnings: updateReturnsWarnings
              ? [
                  {
                    severity: "warning",
                    entity: "profile",
                    id: "blocktest",
                    code: "block_response_ttl_capped",
                    message: "Blocked reply TTL 1200s exceeds the 890s edge cap.",
                    field: "block_response.ttl",
                  },
                ]
              : [],
          };
        },
      },
    ]);

    renderLive("/new/profiles");
    const groupCombo = await screen.findByRole("combobox", { name: "Upstream group" });
    await waitFor(() => expect(groupCombo).toHaveTextContent("Cloudflare"));

    fireEvent.change(screen.getByLabelText("Profile name"), { target: { value: "Blocktest" } });

    // Open Block response settings and set custom_ip + TTL > 890: BOTH inline warnings must appear.
    await chooseOption("Block response", /Custom address/i);
    fireEvent.change(screen.getByLabelText("Custom block IPv4 address"), { target: { value: "192.0.2.5" } });
    fireEvent.change(screen.getByLabelText("Blocked reply lifetime (seconds)"), { target: { value: "1200" } });

    expect(screen.getByText(/open no firewall entry/i)).toBeInTheDocument();
    expect(screen.getByText(/at most 890 seconds/i)).toBeInTheDocument();

    // Creating redirects to Overview and shows deduplicated Core Outcome.warnings in a non-error <output>.
    fireEvent.click(screen.getByRole("button", { name: "Create profile" }));
    const warningNotice = await screen.findByText(/Profile created with 2 warnings/i);
    expect(warningNotice.closest("output")).not.toBeNull();
    expect(screen.getAllByText(/Lookup timeout exceeds before_answer_budget_ms/i)).toHaveLength(1);
    expect(screen.getByText(/Two before-answer lookups share overlapping bundle restrictions/i)).toBeInTheDocument();

    // Switch to Settings tab, update with 1 warning, then save cleanly and verify warnings clear.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const editName = await screen.findByLabelText("Profile name");
    fireEvent.change(editName, { target: { value: "Blocktest 2" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile saved")).toBeInTheDocument();
    expect(await screen.findByText(/Profile saved with 1 warning/i)).toBeInTheDocument();
    expect(screen.getByText(/Blocked reply TTL 1200s exceeds the 890s edge cap/i)).toBeInTheDocument();

    updateReturnsWarnings = false;
    fireEvent.change(screen.getByLabelText("Profile name"), { target: { value: "Blocktest Clean" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(screen.queryByText(/Profile saved with 1 warning/i)).not.toBeInTheDocument());
  });
});
