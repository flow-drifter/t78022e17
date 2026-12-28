import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { EdgeView, ForwardZoneDef, ProfileDef, ProxyDef, UpstreamDef, UpstreamGroupDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { checkRoute, nameCheck } from "@/test/name-check";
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

describe("live Forward zones and profile routing (#1057)", () => {
  it("lists, filters, creates, inspects, edits, handles conflicts, and deletes forward zones against Core", async () => {
    let zones: ForwardZoneDef[] = [
      { id: "corp-lan", zone: "corp.internal", group: "g-local", fallback: "none" },
    ];
    const groups: UpstreamGroupDef[] = [
      { id: "g-local", name: "Local Router", upstreams: ["u-router"], strategy: "fastest", optimistic: false },
      { id: "g-cf", name: "Cloudflare", upstreams: ["u-cf"], strategy: "fastest", optimistic: true },
    ];
    const profiles: ProfileDef[] = [
      { id: "default", name: "Default", upstream_group: "g-cf", forward_zones: ["corp-lan"] },
    ];

    const api = mockApi([
      { method: "GET", path: "/forward-zones", pure: true, body: () => ({ items: zones, next_cursor: null }) },
      {
        method: "GET",
        path: /^\/forward-zones\/([^/]+)$/,
        body: (c: Call) => {
          const id = decodeURIComponent(c.path.slice("/forward-zones/".length));
          const found = zones.find((z) => z.id === id);
          return found ?? reply(404, { error: { code: "not_found", message: "not found" } });
        },
      },
      {
        method: "POST",
        path: "/forward-zones",
        body: (c: Call) => {
          const next = c.body as ForwardZoneDef;
          zones = [...zones, next];
          return reply(201, { id: next.id, entity: next, warnings: [] });
        },
      },
      {
        method: "PUT",
        path: /^\/forward-zones\/([^/]+)$/,
        body: (c: Call) => {
          const id = decodeURIComponent(c.path.slice("/forward-zones/".length));
          const next = c.body as ForwardZoneDef;
          zones = zones.map((z) => (z.id === id ? next : z));
          return { id, entity: next, warnings: [] };
        },
      },
      {
        method: "DELETE",
        path: /^\/forward-zones\/([^/]+)$/,
        body: (c: Call) => {
          const id = decodeURIComponent(c.path.slice("/forward-zones/".length));
          zones = zones.filter((z) => z.id !== id);
          return { id, entity: null, warnings: [] };
        },
      },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: groups, next_cursor: null }) },
      {
        method: "GET",
        path: "/upstreams",
        pure: true,
        body: {
          items: [
            { id: "u-router", name: "Router DNS", protocol: "udp", ip: "192.0.2.53", port: 53, operator: "lan" },
            { id: "u-cf", name: "Cloudflare 1", protocol: "dot", ip: "1.1.1.1", port: 853, tls_host: "one.one.one.one", operator: "cloudflare" },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: () => ({ items: profiles, next_cursor: null }) },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: (c: Call) => {
          const id = c.query.get("id") ?? "";
          const z = zones.find((item) => item.id === id);
          const usedBy = profiles
            .filter((p) => (p.forward_zones ?? []).includes(id))
            .map((p) => ({
              kind: "profile",
              id: p.id ?? "",
              name: p.name ?? p.id ?? "",
              field: "forward_zones",
              role: "forward_zone",
              exists: true,
            }));
          const g = z ? groups.find((item) => item.id === z.group) : undefined;
          const uses = z?.group
            ? [
                {
                  kind: "upstream_group",
                  id: z.group,
                  name: g?.name ?? z.group,
                  field: "group",
                  role: "upstream_group",
                  exists: Boolean(g),
                },
              ]
            : [];
          return { used_by: usedBy, uses };
        },
      },
    ]);

    renderLive("/forward-zones");
    expect(await screen.findByRole("heading", { name: "Forward zones", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("corp.internal")).toBeInTheDocument();
    expect(screen.getByText("Local Router")).toBeInTheDocument();
    expect(screen.getByText("1 profile")).toBeInTheDocument();

    // Filter narrows list and clearing restores it.
    const search = screen.getByRole("searchbox", { name: "Search forward zones" });
    fireEvent.change(search, { target: { value: "nomatch" } });
    expect(await screen.findByText("No forward zones match this filter.")).toBeInTheDocument();
    fireEvent.change(search, { target: { value: "" } });
    expect(await screen.findByText("corp.internal")).toBeInTheDocument();

    // Click New forward zone -> /new/zones; invalid uppercase zone & missing group are caught inline.
    fireEvent.click(screen.getByRole("link", { name: /New forward zone/i }));
    await waitFor(() => expect(window.location.pathname).toBe("/new/forward-zones"));

    const zoneInput = await screen.findByLabelText("DNS zone");
    fireEvent.change(zoneInput, { target: { value: "Home.Arpa" } });
    fireEvent.click(screen.getByRole("button", { name: "Create forward zone" }));
    expect(await screen.findByText(/Use lowercase letters/i)).toBeInTheDocument();
    expect(screen.getByText(/Choose the upstream group/i)).toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "POST" && c.path === "/forward-zones")).toBe(false);

    // Trailing dot is normalized to match Core's decode behavior; ID auto-derives cleanly.
    fireEvent.change(zoneInput, { target: { value: "home.arpa." } });
    expect(screen.getByLabelText<HTMLInputElement>("ID").value).toBe("home-arpa");
    await pickChoice("Upstream group", "Local Router");

    fireEvent.click(screen.getByRole("button", { name: "Create forward zone" }));
    expect(await screen.findByText("Forward zone created")).toBeInTheDocument();
    await waitFor(() => expect(window.location.pathname).toBe("/forward-zones/home-arpa"));
    expect(zones.find((z) => z.id === "home-arpa")).toEqual({
      id: "home-arpa",
      zone: "home.arpa",
      group: "g-local",
      fallback: "none",
    });

    // Overview shows the Uses link and the unused Used by. The zone's settings are on Settings only.
    const inspector = screen.getByRole("complementary", { name: "Details" });
    const overviewPanel = within(inspector).getByRole("tabpanel");
    expect(await within(overviewPanel).findByText(/No profile lists this forward zone/i)).toBeInTheDocument();
    expect(within(overviewPanel).queryByText("Fail the query")).toBeNull();
    expect(within(overviewPanel).getByRole("link", { name: /Local Router.*Upstream group/i })).toHaveAttribute(
      "href",
      "/upstream-groups/g-local",
    );

    // Edit zone in Settings tab: switching fallback to default warns about private names, and concurrent edit triggers conflict banner.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    await pickChoice("While the group is down", "Use the profile's upstream group");
    expect(await within(inspector).findByText(/Private names may reach the profile's usual upstreams/i)).toBeInTheDocument();

    // A draft on the other tab must prevent deletion.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Overview" }));
    fireEvent.click(await within(inspector).findByRole("tab", { name: "Settings" }));
    const remove = await within(inspector).findByRole("button", { name: "Delete forward zone" });
    expect(remove).toHaveClass("danger");
    expect(remove.closest(".delete-row")).not.toBeNull();
    fireEvent.click(remove);
    const blocked = await screen.findByRole("dialog", { name: "Unsaved changes" });
    expect(within(blocked).queryByRole("button", { name: "Confirm delete" })).toBeNull();
    fireEvent.click(within(blocked).getByRole("button", { name: "Close dialog" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));

    // Simulate concurrent edit elsewhere before saving.
    zones = zones.map((z) => (z.id === "home-arpa" ? { ...z, zone: "lan.home.arpa" } : z));
    fireEvent.click(within(inspector).getByRole("button", { name: "Apply Changes" }));
    expect(await within(inspector).findByText("Forward zone changed elsewhere")).toBeInTheDocument();

    // Overwrite saves cleanly.
    fireEvent.click(within(inspector).getByRole("button", { name: "Save mine over it" }));
    expect(await screen.findByText("Forward zone saved")).toBeInTheDocument();
    expect(zones.find((z) => z.id === "home-arpa")).toMatchObject({ fallback: "default", zone: "lan.home.arpa" });

    // Delete unused forward zone succeeds and returns to /zones.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Overview" }));
    fireEvent.click(await within(inspector).findByRole("tab", { name: "Settings" }));
    fireEvent.click(await within(inspector).findByRole("button", { name: /Delete forward zone/i }));
    const dialog = await screen.findByRole("dialog", { name: "Delete this forward zone?" });
    expect(within(dialog).getByText("lan.home.arpa")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm delete" }));
    expect(await screen.findByText("Forward zone deleted")).toBeInTheDocument();
    await waitFor(() => expect(window.location.pathname).toBe("/forward-zones"));
    expect(zones.some((z) => z.id === "home-arpa")).toBe(false);
  });

  it("handles invalid destination 422s, blocks in-use deletion, and surfaces Core 422 delete rejection", async () => {
    const zones: ForwardZoneDef[] = [
      { id: "in-use", zone: "home.arpa", group: "g-missing", fallback: "none" },
      { id: "race-zone", zone: "lab.internal", group: "g-local", fallback: "none" },
    ];
    const groups: UpstreamGroupDef[] = [
      { id: "g-local", name: "Local Router", upstreams: ["u-router"], strategy: "fastest" },
      { id: "g-deleted", name: "Recently Deleted Group", upstreams: ["u-router"], strategy: "fastest" },
    ];
    const profiles: ProfileDef[] = [
      { id: "kids", name: "Kids", upstream_group: "g-local", forward_zones: ["in-use"] },
    ];

    const api = mockApi([
      { method: "GET", path: "/forward-zones", body: { items: zones, next_cursor: null } },
      { method: "GET", path: "/upstream-groups", body: { items: groups, next_cursor: null } },
      {
        method: "GET",
        path: "/upstreams",
        body: {
          items: [{ id: "u-router", name: "Router DNS", protocol: "udp", ip: "192.0.2.53", port: 53, operator: "lan" }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/proxies", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: profiles, next_cursor: null } },
      {
        method: "POST",
        path: "/forward-zones",
        refuses: true,
        body: () =>
          reply(422, {
            error: {
              code: "invalid",
              message: "invalid forward zone",
              issues: [
                {
                  severity: "error",
                  entity: "forward_zone",
                  id: "bad-dest",
                  field: "group",
                  code: "unknown_group",
                  message: 'no upstream group "g-deleted"',
                },
              ],
            },
          }),
      },
      {
        method: "GET",
        path: "/references",
        body: (c: Call) => {
          const id = c.query.get("id");
          if (id === "in-use") {
            return {
              used_by: [
                {
                  kind: "profile",
                  id: "kids",
                  name: "Kids",
                  field: "forward_zones",
                  role: "forward_zone",
                  exists: true,
                },
              ],
              uses: [
                {
                  kind: "upstream_group",
                  id: "g-missing",
                  name: "g-missing",
                  field: "group",
                  role: "upstream_group",
                  exists: false,
                },
              ],
            };
          }
          return { used_by: [], uses: [] };
        },
      },
      {
        method: "DELETE",
        path: "/forward-zones/race-zone",
        refuses: true,
        body: () =>
          reply(422, {
            error: {
              code: "invalid",
              message: "profile kids still references forward zone race-zone",
              issues: [
                {
                  severity: "error",
                  entity: "profile",
                  id: "kids",
                  field: "forward_zones",
                  code: "unknown_zone",
                  message: 'no forward zone "race-zone"',
                },
              ],
            },
          }),
      },
    ]);

    // 1. Core 422 unknown_group when submitting a stale/deleted upstream group maps inline to the Upstream group field.
    renderLive("/new/forward-zones");
    fireEvent.change(await screen.findByLabelText("DNS zone"), { target: { value: "bad.internal" } });
    await pickChoice("Upstream group", "Recently Deleted Group");
    fireEvent.click(screen.getByRole("button", { name: "Create forward zone" }));
    expect(
      await screen.findByText('no upstream group "g-deleted"', { selector: ".field-error" }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(window.location.pathname).toBe("/forward-zones"));

    // 2. Open an in-use zone whose referenced group is missing in Core's /references response.
    fireEvent.click(screen.getByRole("link", { name: /home\.arpa/i }));
    await waitFor(() => expect(window.location.pathname).toBe("/forward-zones/in-use"));
    const inspector = screen.getByRole("complementary", { name: "Details" });
    expect(await within(inspector).findByText("Missing referenced resource")).toBeInTheDocument();
    expect(within(inspector).getByRole("link", { name: /Kids/i })).toHaveAttribute("href", "/profiles/kids");

    // In-use forward zone disables delete and does not send DELETE.
    fireEvent.click(await within(inspector).findByRole("tab", { name: "Settings" }));
    const deleteBtn = within(inspector).getByRole("button", { name: /Delete forward zone/i });
    expect(deleteBtn).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(deleteBtn);
    expect(api.calls.some((c) => c.method === "DELETE")).toBe(false);

    // 3. Concurrent server-side 422 delete refusal surfaces error cleanly without closing inspector.
    fireEvent.click(screen.getByRole("link", { name: /lab\.internal/i }));
    await waitFor(() => expect(window.location.pathname).toBe("/forward-zones/race-zone"));
    fireEvent.click(await within(inspector).findByRole("tab", { name: "Settings" }));
    await waitFor(() => {
      const btn = within(inspector).getByRole("button", { name: /Delete forward zone/i });
      expect(btn).not.toHaveAttribute("aria-disabled", "true");
    });
    fireEvent.click(within(inspector).getByRole("button", { name: /Delete forward zone/i }));
    fireEvent.click(await screen.findByRole("button", { name: "Confirm delete" }));
    expect(await within(inspector).findByText("Could not delete forward zone")).toBeInTheDocument();
    expect(within(inspector).getByText(/no forward zone "race-zone"/i)).toBeInTheDocument();
    expect(window.location.pathname).toBe("/forward-zones/race-zone/settings");
  });

  it("restores profile forward-zone selection, surfaces Core 422 duplicate_zone, persists across reload, and links bidirectionally", async () => {
    let profileRevision = "p-rev-1";
    let profileStored: Record<string, unknown> = {
      id: "home",
      name: "Home",
      dns_name: "home",
      colour: "teal",
      upstream_group: "g-cf",
      block: [],
      allow: [],
      forward_zones: ["removed-zone"],
      ttl: { min: 30, max: 600 },
    };
    const zones: ForwardZoneDef[] = [
      { id: "home-a", zone: "home.arpa", group: "g-local", fallback: "none" },
      { id: "home-b", zone: "home.arpa", group: "g-cf", fallback: "default" },
      { id: "new", zone: "new.internal", group: "g-local", fallback: "none" },
    ];
    const groups: UpstreamGroupDef[] = [
      { id: "g-cf", name: "Cloudflare", upstreams: ["u-cf"], strategy: "fastest" },
      { id: "g-local", name: "Local Router", upstreams: ["u-router"], strategy: "fastest" },
    ];
    const putProfileBodies: Record<string, unknown>[] = [];

    const routes = [
      {
        method: "GET",
        path: "/profiles",
        pure: true,
        body: () => ({
          items: [
            {
              ...profileStored,
              temporary_allows: { self_service: false, ips: false, max_duration: "1d" },
            },
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/profiles/home/resolved",
        pure: true,
        body: () => ({
          stored: profileStored,
          effective: {
            ...profileStored,
            temporary_allows: { self_service: false, ips: false, max_duration: "1d" },
          },
          inherited: {},
          revision: profileRevision,
        }),
      },
      {
        method: "PUT",
        path: "/profiles/home",
        refuses: true,
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          const fz = Array.isArray(body.forward_zones) ? (body.forward_zones as string[]) : [];
          if (fz.includes("home-a") && fz.includes("home-b")) {
            return reply(422, {
              error: {
                code: "invalid",
                message: "invalid profile",
                issues: [
                  {
                    severity: "error",
                    entity: "profile",
                    id: "home",
                    field: "forward_zones",
                    code: "duplicate_zone",
                    message: 'forward zones "home-a" and "home-b" both route "home.arpa"',
                  },
                ],
              },
            });
          }
          putProfileBodies.push(body);
          profileStored = body;
          profileRevision = "p-rev-2";
          return { ok: true };
        },
      },
      { method: "GET", path: "/forward-zones", pure: true, body: () => ({ items: zones, next_cursor: null }) },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: groups, next_cursor: null }) },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: (c: Call) => {
          const id = c.query.get("id") ?? "";
          const fz = Array.isArray(profileStored.forward_zones) ? (profileStored.forward_zones as string[]) : [];
          return {
            used_by: fz.includes(id)
              ? [
                  {
                    kind: "profile",
                    id: "home",
                    name: "Home",
                    field: "forward_zones",
                    role: "forward_zone",
                    exists: true,
                  },
                ]
              : [],
            uses: [],
          };
        },
      },
    ];

    mockApi(routes);
    const firstRender = renderLive("/profiles/home/settings");

    // An unavailable forward-zone ID stays listed so operators can clear it.
    await screen.findByLabelText("Profile name");
    const picker = await screen.findByRole("combobox", { name: "Forward zones" });
    await waitFor(() => expect(picker).toHaveTextContent("removed-zone (unavailable)"));
    const toggleZones = async (...names: RegExp[]) => {
      fireEvent.click(picker);
      for (const name of names) fireEvent.click(await screen.findByRole("option", { name }));
      fireEvent.click(screen.getByRole("button", { name: "Done" }));
    };
    const zoneB = /home\.arpa.*home-b.*Cloudflare/i;
    await toggleZones(/removed-zone/, /home\.arpa.*home-a.*Local Router/i, zoneB);
    expect(picker).not.toHaveTextContent("removed-zone");

    // Selecting two zones that route the same DNS domain surfaces Core's 422 duplicate_zone inline.
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(
      await screen.findByText('forward zones "home-a" and "home-b" both route "home.arpa"', {
        selector: ".field-error",
      }),
    ).toBeInTheDocument();
    expect(putProfileBodies).toHaveLength(0);

    // Deselecting the duplicate saves cleanly and preserves unrelated stored fields (ttl).
    await toggleZones(zoneB);
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile saved")).toBeInTheDocument();
    expect(putProfileBodies).toHaveLength(1);
    expect(putProfileBodies[0]?.forward_zones).toEqual(["home-a"]);
    expect(putProfileBodies[0]?.ttl).toEqual({ min: 30, max: 600 });

    // Simulate full browser reload at /profiles/home: saved zone is visible and clickable.
    firstRender.unmount();
    mockApi(routes);
    const reloaded = renderLive("/profiles/home");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    const zoneLink = await within(inspector).findByRole("link", { name: /home\.arpa/i });
    expect(zoneLink).toHaveAttribute("href", "/forward-zones/home-a");

    // Navigate Profile -> Forward zone -> Profile, and verify zone ID "new" opens the saved zone (not creation).
    fireEvent.click(zoneLink);
    await waitFor(() => expect(window.location.pathname).toBe("/forward-zones/home-a"));
    const backToProfile = await within(screen.getByRole("complementary", { name: "Details" })).findByRole("link", {
      name: /Home/i,
    });
    expect(backToProfile).toHaveAttribute("href", "/profiles/home");
    fireEvent.click(backToProfile);
    await waitFor(() => expect(window.location.pathname).toBe("/profiles/home"));

    reloaded.unmount();
    mockApi(routes);
    renderLive("/forward-zones/new");
    const newIdInspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(newIdInspector).findByRole("heading", { name: "new.internal" })).toBeInTheDocument();
    expect(within(newIdInspector).queryByText("New forward zone")).not.toBeInTheDocument();
  });

  it("supports inline upstream group creation without losing the forward zone draft and Finder search for zones", async () => {
    let groups: UpstreamGroupDef[] = [];
    const upstreams: UpstreamDef[] = [
      { id: "u-router", name: "Router DNS", protocol: "udp", ip: "192.0.2.53", port: 53 },
    ];
    let zones: ForwardZoneDef[] = [
      { id: "office-lan", zone: "office.internal", group: "g-office", fallback: "none" },
    ];

    mockApi([
      { method: "GET", path: "/forward-zones", pure: true, body: () => ({ items: zones, next_cursor: null }) },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: groups, next_cursor: null }) },
      { method: "GET", path: "/upstreams", body: { items: upstreams, next_cursor: null } },
      { method: "GET", path: "/proxies", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstream-group-presets", body: [] },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/upstream-groups",
        body: (c: Call) => {
          const next = c.body as UpstreamGroupDef;
          groups = [...groups, next];
          return reply(201, { id: next.id, entity: next, warnings: [] });
        },
      },
      {
        method: "POST",
        path: "/forward-zones",
        body: (c: Call) => {
          const next = c.body as ForwardZoneDef;
          zones = [...zones, next];
          return reply(201, { id: next.id, entity: next, warnings: [] });
        },
      },
      { method: "GET", path: "/references", body: { used_by: [], uses: [] } },
    ]);

    renderLive("/new/forward-zones");
    const zoneInput = await screen.findByLabelText("DNS zone");
    fireEvent.change(zoneInput, { target: { value: "home.arpa" } });

    // Open inline Create upstream group from the Upstream group picker.
    await pickChoice("Upstream group", /\+ Create upstream group/i);
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Home DNS" } });
    // Add standalone upstream u-router inside the dialog (upstreams query loads lazily when opened).
    const addUpstream = await within(dialog).findByRole("combobox", { name: "Add upstream" });
    fireEvent.click(addUpstream);
    const opt = await screen.findByRole("option", { name: /Router DNS/i });
    fireEvent.pointerDown(opt);
    fireEvent.mouseUp(opt);
    fireEvent.click(opt);
    fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream group" }));

    expect(await screen.findByText("Upstream group created")).toBeInTheDocument();
    // Zone draft was preserved and new group is selected!
    expect(screen.getByLabelText<HTMLInputElement>("DNS zone").value).toBe("home.arpa");
    fireEvent.click(screen.getByRole("button", { name: "Create forward zone" }));
    expect(await screen.findByText("Forward zone created")).toBeInTheDocument();
    expect(zones.find((z) => z.id === "home-arpa")?.group).toBe("home-dns");

    // Live Finder locates forward zones and navigates directly.
    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const finderInput = await screen.findByLabelText("Search everywhere");
    fireEvent.change(finderInput, { target: { value: "office.internal" } });
    const match = await screen.findByRole("link", { name: /^office\.internal/i });
    expect(match).toHaveAttribute("href", "/forward-zones/office-lan");
    fireEvent.click(match);
    await waitFor(() => expect(window.location.pathname).toBe("/forward-zones/office-lan"));
  });
});

describe("live Forward zones #1333 parity (group preservation, reachability, warnings, late nested create, local caveats)", () => {
  it("preserves saved group ID on load failure or omission, supports retry and replacement, maps proxy errors to group picker, and surfaces save warnings", async () => {
    let zones: ForwardZoneDef[] = [
      { id: "corp-lan", zone: "corp.internal", group: "g-saved", fallback: "none" },
    ];
    let failGroups = true;
    let rejectNextSaveWithProxyErr = false;
    let putCount = 0;
    const groups: UpstreamGroupDef[] = [
      { id: "g-cf", name: "Cloudflare", upstreams: ["u-cf"], strategy: "fastest" },
      { id: "g-core-proxy", name: "Core Proxied", upstreams: ["u-cf"], proxy: "px-core", strategy: "fastest" },
    ];
    const upstreams: UpstreamDef[] = [
      { id: "u-cf", name: "Cloudflare 1", protocol: "dot", ip: "1.1.1.1", port: 853, tls_host: "one.one.one.one", operator: "cloudflare" },
    ];
    const proxies: ProxyDef[] = [
      { id: "px-core", name: "Core proxy", protocol: "https", address: "192.0.2.10:443", reachable_from: { core: true, edges: [] } },
    ];

    mockApi([
      { method: "GET", path: "/forward-zones", pure: true, body: () => ({ items: zones, next_cursor: null }) },
      {
        method: "GET",
        path: "/forward-zones/corp-lan",
        pure: true,
        body: () => zones.find((z) => z.id === "corp-lan"),
      },
      {
        method: "GET",
        path: "/upstream-groups",
        pure: true,
        body: () => (failGroups ? reply(500, { error: { code: "internal", message: "groups unavailable" } }) : { items: groups, next_cursor: null }),
      },
      { method: "GET", path: "/upstreams", pure: true, body: { items: upstreams, next_cursor: null } },
      { method: "GET", path: "/proxies", pure: true, body: { items: proxies, next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      {
        method: "PUT",
        path: "/forward-zones/corp-lan",
        refuses: true,
        body: (c: Call) => {
          putCount += 1;
          if (rejectNextSaveWithProxyErr) {
            return reply(422, {
              error: {
                code: "invalid",
                message: "proxy unreachable from edge",
                issues: [
                  {
                    severity: "error",
                    entity: "upstream_group",
                    id: "g-core-proxy",
                    field: "proxy",
                    code: "proxy_unreachable_from",
                    message: 'edge "e-home" runs it, and proxy "px-core" is not reachable from that edge',
                  },
                ],
              },
            });
          }
          const next = c.body as ForwardZoneDef;
          zones = zones.map((z) => (z.id === "corp-lan" ? next : z));
          return {
            id: "corp-lan",
            entity: next,
            warnings: [
              {
                severity: "warning",
                entity: "forward_zone",
                id: "corp-lan",
                code: "fallback_private",
                message: "Private names may fall back to the profile default group.",
              },
            ],
          };
        },
      },
      {
        method: "POST",
        path: "/forward-zones",
        body: (c: Call) => {
          const created = c.body as ForwardZoneDef;
          zones = [...zones, created];
          return reply(201, {
            id: created.id,
            entity: created,
            warnings: [
              {
                severity: "warning",
                entity: "forward_zone",
                id: created.id,
                code: "fallback_private",
                message: "Created private zone falls back to default upstream when down.",
              },
            ],
          });
        },
      },
    ]);

    renderLive("/forward-zones/corp-lan/settings");
    const groupCombo = await screen.findByRole("combobox", { name: "Upstream group" });
    expect(await screen.findByText("Could not load upstream groups")).toBeInTheDocument();
    expect(groupCombo).toHaveTextContent("g-saved (unavailable — choices failed to load)");

    // Unrelated edit preserves the saved group ID and surfaces Core's returned warning.
    await pickChoice("While the group is down", "Use the profile's upstream group");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putCount).toBe(1));
    expect(zones[0]).toMatchObject({ id: "corp-lan", group: "g-saved", fallback: "default" });
    expect(await screen.findByText(/^Forward zone ".*" saved with a warning$/)).toBeInTheDocument();
    expect(screen.getAllByText(/Private names may fall back to the profile default group/i).length).toBeGreaterThan(0);

    // Retry loads groups (omitting g-saved -> shows missing), then allows explicit replacement.
    failGroups = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(groupCombo).toHaveTextContent("g-saved (missing)"));

    // Proxy validation error from Core on upstream_group maps inline to the Upstream group picker.
    rejectNextSaveWithProxyErr = true;
    await pickChoice("Upstream group", "Core Proxied");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(
      await screen.findByText('edge "e-home" runs it, and proxy "px-core" is not reachable from that edge', {
        selector: ".field-error",
      }),
    ).toBeInTheDocument();

    // Replacing with a valid group clears the error and saves cleanly.
    rejectNextSaveWithProxyErr = false;
    await pickChoice("Upstream group", "Cloudflare");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(zones[0]?.group).toBe("g-cf"));

    // Creating a new forward zone with Core warnings preserves the warning banner across inspector remount.
    fireEvent.click(screen.getByRole("link", { name: /New forward zone/i }));
    await waitFor(() => expect(window.location.pathname).toBe("/new/forward-zones"));
    fireEvent.change(await screen.findByLabelText("DNS zone"), { target: { value: "warn.internal" } });
    await pickChoice("Upstream group", "Cloudflare");
    await pickChoice("While the group is down", "Use the profile's upstream group");
    fireEvent.click(screen.getByRole("button", { name: "Create forward zone" }));
    await waitFor(() => expect(window.location.pathname).toBe("/forward-zones/warn-internal"));
    expect(await screen.findByText('Forward zone "warn.internal" saved with a warning')).toBeInTheDocument();
    expect(screen.getByText("Created private zone falls back to default upstream when down.")).toBeInTheDocument();
    // The zone saved before keeps its own warning.
    const created = screen.getByText('Forward zone "warn.internal" saved with a warning').closest(".note") as HTMLElement;
    fireEvent.click(within(created).getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText('Forward zone "warn.internal" saved with a warning')).not.toBeInTheDocument();
    expect(screen.getByText(/^Forward zone ".*" saved with a warning$/)).toBeInTheDocument();
  });

  it("enforces edge reachability on profile-assigned zones only, ignores late nested group creation after switching drafts, and shows Check a name local caveats", async () => {
    let resolveLateGroup!: (val: unknown) => void;
    const lateGroupPromise = new Promise((resolve) => {
      resolveLateGroup = resolve;
    });

    const edges: EdgeView[] = [
      {
        id: "e-home",
        name: "Home gateway",
        status: { edge: "e-home", online: true, last_seen: "2026-12-20T00:00:00Z", alert_after_s: 300, dns_endpoints: [], conditions: [] },
      },
    ];
    const upstreams: UpstreamDef[] = [
      { id: "u-cf", name: "Cloudflare 1", protocol: "dot", ip: "1.1.1.1", port: 853, tls_host: "one.one.one.one", operator: "cloudflare" },
      { id: "u-lan", name: "Router DNS", protocol: "udp", ip: "192.168.1.53", port: 53, operator: "lan" },
    ];
    const proxies: ProxyDef[] = [
      { id: "px-core", name: "Core only", protocol: "https", address: "192.0.2.10:443", reachable_from: { core: true, edges: [] } },
      { id: "px-all", name: "All gateways", protocol: "https", address: "192.0.2.11:443", reachable_from: { core: true, edges: "all" } },
    ];
    let groups: UpstreamGroupDef[] = [
      { id: "g-core-only", name: "Core Only Group", upstreams: ["u-cf"], proxy: "px-core", strategy: "fastest" },
      { id: "g-all", name: "Gateway Reachable Group", upstreams: ["u-cf"], proxy: "px-all", strategy: "fastest" },
      { id: "g-lan", name: "Local Router", upstreams: ["u-lan"], strategy: "fastest" },
    ];
    const zones: ForwardZoneDef[] = [
      { id: "assigned-zone", zone: "home.arpa", group: "g-all", fallback: "none" },
      { id: "unused-zone", zone: "lab.internal", group: "g-all", fallback: "none" },
    ];
    const profiles: ProfileDef[] = [
      { id: "home", name: "Home", dns_name: "home", colour: "teal", upstream_group: "g-all", forward_zones: ["assigned-zone"], block: [], allow: [] },
    ];

    const api = mockApi([
      { method: "GET", path: "/forward-zones", pure: true, body: () => ({ items: zones, next_cursor: null }) },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: groups, next_cursor: null }) },
      { method: "GET", path: "/upstreams", pure: true, body: { items: upstreams, next_cursor: null } },
      { method: "GET", path: "/proxies", pure: true, body: { items: proxies, next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: edges, next_cursor: null } },
      checkRoute("home", (asked) => {
        const local = (rcode: string, ...addresses: string[]) => ({ kind: "local", rcode, addresses }) as const;
        if (asked.name === "nas.home.arpa") return nameCheck(asked, { decision: { kind: "forward", zone: "assigned-zone", group: "g-all" } });
        if (asked.name === "app.localhost") return nameCheck(asked, { decision: local("NOERROR", "127.0.0.1"), edge_names_first: false });
        return nameCheck(asked, { decision: local("NXDOMAIN") });
      }),
      { method: "GET", path: "/profiles", pure: true, body: { items: profiles, next_cursor: null } },
      {
        method: "GET",
        path: "/profiles/home/resolved",
        pure: true,
        body: { stored: profiles[0], effective: profiles[0], inherited: {}, revision: "rev-1" },
      },
      { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstream-group-presets", pure: true, body: [] },
      { method: "GET", path: "/unifi/profile-usage", pure: true, body: [] },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      {
        method: "POST",
        path: "/upstream-groups",
        body: async (c: Call) => {
          const next = c.body as UpstreamGroupDef;
          await lateGroupPromise;
          groups = [...groups, next];
          return reply(201, { id: next.id, entity: next, warnings: [] });
        },
      },
    ]);

    // 1. Assigned zone requires edge reachability: Core-only proxied group is disabled.
    renderLive("/forward-zones/assigned-zone/settings");
    const assignedCombo = await screen.findByRole("combobox", { name: "Upstream group" });
    fireEvent.click(assignedCombo);
    expect(
      await screen.findByRole("option", { name: /Core Only Group.*Proxy unavailable to gateway \(Home gateway\)/ }),
    ).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByRole("option", { name: "Gateway Reachable Group" })).not.toHaveAttribute("aria-disabled", "true");
    fireEvent.click(assignedCombo);

    // 2. Unused zone does NOT require edge reachability: Core-only proxied group stays selectable.
    fireEvent.click(screen.getByRole("link", { name: /lab\.internal/i }));
    await waitFor(() => expect(window.location.pathname).toBe("/forward-zones/unused-zone"));
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const unusedCombo = await screen.findByRole("combobox", { name: "Upstream group" });
    fireEvent.click(unusedCombo);
    expect(await screen.findByRole("option", { name: "Core Only Group" })).not.toHaveAttribute("aria-disabled", "true");
    fireEvent.click(unusedCombo);

    // 3. Start nested group creation in /new/zones, switch to /zones/unused-zone before POST settles: late response does not mutate newer draft.
    fireEvent.click(screen.getByRole("link", { name: /New forward zone/i }));
    await waitFor(() => expect(window.location.pathname).toBe("/new/forward-zones"));
    await pickChoice("Upstream group", /\+ Create upstream group/i);
    const dialog = await screen.findByRole("dialog", { name: "New upstream group" });
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Late Group" } });
    const addCombo = await within(dialog).findByRole("combobox", { name: "Add upstream" });
    fireEvent.click(addCombo);
    const lanOpt = await screen.findByRole("option", { name: /Router DNS/i });
    fireEvent.pointerDown(lanOpt);
    fireEvent.mouseUp(lanOpt);
    fireEvent.click(lanOpt);
    fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream group" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "/upstream-groups")).toBe(true));

    // Close dialog & switch to unused-zone while POST /upstream-groups is still in flight.
    fireEvent.click(within(dialog).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New upstream group" })).not.toBeInTheDocument());
    fireEvent.click(screen.getByRole("link", { name: /lab\.internal/i }));
    await waitFor(() => expect(window.location.pathname).toBe("/forward-zones/unused-zone"));
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const newerCombo = await screen.findByRole("combobox", { name: "Upstream group" });
    expect(newerCombo).toHaveTextContent("Gateway Reachable Group");

    // Resolve the late nested creation response; newer draft must remain Gateway Reachable Group!
    resolveLateGroup(undefined);
    await waitFor(() => expect(groups.some((g) => g.id === "late-group")).toBe(true));
    expect(newerCombo).toHaveTextContent("Gateway Reachable Group");

    // 4. Profile Check a name includes edge-own-name caveat for forwarded and local-default names, not localhost.
    fireEvent.click(screen.getByRole("link", { name: "Profiles" }));
    fireEvent.click(await screen.findByRole("link", { name: /Home/i }));
    const checkInput = await screen.findByLabelText("Domain name");
    fireEvent.change(checkInput, { target: { value: "nas.home.arpa" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("Forwarded")).toBeInTheDocument();
    expect(
      screen.getByText(/The edge answers its own name and its direct children, and core's names, before forward zones, local defaults or lists\./i),
    ).toBeInTheDocument();

    fireEvent.change(checkInput, { target: { value: "printer.local" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("Local answer")).toBeInTheDocument();
    expect(
      screen.getByText(/The edge answers its own name and its direct children, and core's names, before forward zones, local defaults or lists\./i),
    ).toBeInTheDocument();

    fireEvent.change(checkInput, { target: { value: "app.localhost" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText(/locally with 127\.0\.0\.1/i)).toBeInTheDocument();
    expect(
      screen.queryByText(/The edge answers its own name and its direct children/i),
    ).not.toBeInTheDocument();
  });
});
