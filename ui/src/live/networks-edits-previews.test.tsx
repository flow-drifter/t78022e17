import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

async function selectChoice(label: RegExp | string, optionName: RegExp | string) {
  const combo = screen.getByRole("combobox", { name: label });
  fireEvent.click(combo);
  const option = await screen.findByRole("option", { name: optionName });
  fireEvent.pointerDown(option);
  fireEvent.mouseUp(option);
  fireEvent.click(option);
}

function makeBinding(overrides: {
  id: string;
  profile: string;
  additional?: boolean;
  state?: string;
}) {
  return {
    id: overrides.id,
    edge: "e1",
    object: "lan",
    profile: overrides.profile,
    additional: overrides.additional ?? false,
    name: "Home LAN",
    name_at_bind: "Home LAN",
    renamed: false,
    state: overrides.state ?? "active",
    created_at: "2026-12-19T04:00:00Z",
    updated_at: "2026-12-19T04:00:00Z",
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function baseNetworkRoutes(overrides: {
  networks?: () => unknown;
  bindings?: () => unknown;
  policies?: () => unknown;
  status?: () => unknown;
  profiles?: () => unknown;
  extra?: Route[];
}): Route[] {
  return [
    {
      method: "GET",
      path: "/unifi/networks",
      pure: true,
      body:
        overrides.networks ??
        (() => [
          {
            edge: "e1",
            generation: "g1",
            id: "lan",
            name: "Home LAN",
            purpose: "corporate",
            enabled: true,
            vlan: 10,
            subnets: ["192.168.10.0/24"],
            ipv6_pd: false,
            bindings: [],
          },
        ]),
    },
    { method: "GET", path: "/unifi/bindings", pure: true, body: overrides.bindings ?? (() => []) },
    {
      method: "GET",
      path: "/unifi/network-policies",
      pure: true,
      body:
        overrides.policies ??
        (() => [
          {
            edge: "e1",
            network: "lan",
            name: "Home LAN",
            generation: "g1",
            policy: {
              network: "lan",
              ipv6: "reject",
              destination: "off",
              add_entries: true,
              granularity: "per_device",
              on_full: "reply_anyway",
              confirm_before_answer: false,
            },
            redirect: false,
            nat: [],
            editable: true,
            off_only: false,
          },
        ]),
    },
    {
      method: "GET",
      path: "/unifi/status",
      pure: true,
      body: overrides.status ?? (() => ({ edges: [] })),
    },
    {
      method: "GET",
      path: "/edges",
      pure: true,
      body: { items: [{ id: "e1", name: "Home gateway" }], next_cursor: null },
    },
    {
      method: "GET",
      path: "/profiles",
      pure: true,
      body:
        overrides.profiles ??
        (() => ({
          items: [
            { id: "home", name: "Home Safe", upstream_group: "cf" },
            { id: "kids", name: "Kids Strict", upstream_group: "cf" },
            { id: "work", name: "Work DNS", upstream_group: "cf" },
          ],
          next_cursor: null,
        })),
    },
    {
      method: "GET",
      path: "/settings",
      pure: true,
      body: {
        version: "s1",
        stored: [],
        release_keys: [],
        settings: { firewall: { grace_s: 120 } },
        lanca: { zones: [], fingerprint: "", clock_synced: true, listeners: [] },
      },
    },
    ...(overrides.extra ?? []),
  ];
}

describe("live Networks unsafe edits, previews, firewall scope and pending confirmation (#1167-#1170)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("keeps both drafts through failed refreshes and requires a fresh preview after retry (#1423)", async () => {
    const routes = baseNetworkRoutes({
      bindings: () => [makeBinding({ id: "b1", profile: "home" })],
      extra: [{
        method: "POST",
        path: "/unifi/preview",
        body: { bindings: [], edges: [{ edge: "e1", token: "e1:lan:token", changes: [] }] },
      }],
    });
    mockApi(routes);
    const { qc } = renderLive("/networks/e1%3Alan/settings");
    const panel = within(await screen.findByRole("tabpanel", { name: "Settings" }));
    await panel.findByText("Home Safe");
    await selectChoice("Default profile", "Kids Strict");
    await selectChoice("Destination firewall", "Monitor");
    fireEvent.click(panel.getByRole("button", { name: "Preview changes" }));
    await panel.findByText(/Preview ready/);

    routes.unshift({
      method: "GET",
      path: /^\/(profiles|unifi\/(networks|bindings|network-policies))$/,
      status: 503,
      body: { error: { code: "unavailable", message: "Unavailable" } },
    });
    await qc.invalidateQueries({ queryKey: ["config", "profiles"] });
    await panel.findByText("Showing last loaded profiles");
    expect(panel.getByRole("button", { name: "Preview changes" })).toBeDisabled();
    expect(panel.getByRole("button", { name: "Apply assignment" })).toBeDisabled();
    expect(panel.getByRole("button", { name: "Save policy" })).toBeEnabled();

    await qc.invalidateQueries({ queryKey: ["unifi"] });
    await waitFor(() => expect(panel.getAllByRole("button", { name: "Retry" })).toHaveLength(4));
    expect(panel.getByRole("combobox", { name: "Default profile" })).toHaveTextContent("Kids Strict");
    expect(panel.getByRole("combobox", { name: "Destination firewall" })).toHaveTextContent("Monitor");
    expect(document.querySelectorAll("[data-unsaved]")).toHaveLength(2);
    expect(panel.getByRole("button", { name: "Save policy" })).toBeDisabled();
    expect(panel.getByRole("button", { name: "Preview changes" })).toBeDisabled();
    expect(panel.getByRole("button", { name: "Apply assignment" })).toBeDisabled();

    routes.shift();
    for (const button of panel.getAllByRole("button", { name: "Retry" })) fireEvent.click(button);
    await waitFor(() => expect(panel.queryByRole("button", { name: /Retry/ })).not.toBeInTheDocument());
    expect(panel.getByRole("combobox", { name: "Default profile" })).toHaveTextContent("Kids Strict");
    expect(panel.getByRole("combobox", { name: "Destination firewall" })).toHaveTextContent("Monitor");
    expect(panel.getByRole("button", { name: "Save policy" })).toBeEnabled();
    expect(panel.queryByText(/Preview ready/)).not.toBeInTheDocument();
    expect(panel.getByRole("button", { name: "Apply assignment" })).toBeDisabled();
    fireEvent.click(panel.getByRole("button", { name: "Preview changes" }));
    await panel.findByText(/Preview ready/);
    expect(panel.getByRole("button", { name: "Apply assignment" })).toBeEnabled();
  });

  it("only reports missing related profiles after a successful read (#1423)", async () => {
    let failed = true;
    mockApi(baseNetworkRoutes({
      bindings: () => [
        makeBinding({ id: "b1", profile: "home" }),
        makeBinding({ id: "b2", profile: "kids", additional: true }),
      ],
      profiles: () => failed
        ? reply(503, { error: { code: "unavailable", message: "Unavailable" } })
        : { items: [], next_cursor: null },
    }));
    renderLive("/networks/e1%3Alan");
    const panel = within(await screen.findByRole("tabpanel", { name: "Overview" }));
    await panel.findByText("Could not load profiles");
    expect(panel.getByText("Related").closest("section")).toHaveTextContent(/profiles unavailable/i);
    expect(panel.queryByText(/no longer present in Core/)).not.toBeInTheDocument();
    failed = false;
    fireEvent.click(panel.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(panel.getAllByText(/no longer present in Core/)).toHaveLength(2));
  });

  it.each(["active", "controller_changed"])("removes only the selected binding during a profile outage with %s assignments", async (state) => {
    const routes = baseNetworkRoutes({
      profiles: () => ({
        items: [
          { id: "home", name: "Home Safe" },
          { id: "kids", name: "Kids Strict" },
          { id: "office", name: "Office" },
          { id: "work", name: "Work DNS" },
        ],
        next_cursor: null,
      }),
      bindings: () => [
        makeBinding({ id: "b1", profile: "home", state }),
        makeBinding({ id: "b2", profile: "kids", additional: true, state }),
        makeBinding({ id: "b3", profile: "office", additional: true, state }),
      ],
      extra: [{
        method: "POST",
        path: "/unifi/preview",
        body: { bindings: [], edges: [{ edge: "e1", token: "e1:lan:token", changes: [] }] },
      }],
    });
    const api = mockApi(routes);
    const { qc } = renderLive("/networks/e1%3Alan/settings");
    await screen.findByRole("checkbox", { name: "Kids Strict" });
    routes.unshift({ method: "GET", path: "/profiles", status: 503, body: { error: { code: "unavailable", message: "Unavailable" } } });
    await qc.invalidateQueries({ queryKey: ["config", "profiles"] });
    await screen.findByText("Showing last loaded profiles");
    expect(screen.queryByRole("checkbox", { name: "Work DNS" })).not.toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: "Office" })).toBeChecked();
    fireEvent.click(screen.getByRole("checkbox", { name: "Kids Strict" }));
    expect(screen.getByRole("combobox", { name: "Default profile" })).toHaveTextContent("Home Safe");
    expect(screen.getByRole("button", { name: "Preview changes" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    await screen.findByText(/Preview ready/);
    expect(api.calls.find((c) => c.path === "/unifi/preview")?.body).toEqual({ upsert: [], delete: ["b2"] });
    expect(screen.getByRole("button", { name: "Apply assignment" })).toBeEnabled();
    if (state === "controller_changed") {
      // Recovery would also reconfirm retained assignments. The removal token cannot cover those.
      routes.shift();
      await qc.invalidateQueries({ queryKey: ["config", "profiles"] });
      await waitFor(() => expect(screen.queryByText("Showing last loaded profiles")).not.toBeInTheDocument());
      expect(screen.queryByText(/Preview ready/)).not.toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Apply assignment" })).toBeDisabled();
      fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
      await screen.findByText(/Preview ready/);
      expect(api.calls.filter((c) => c.path === "/unifi/preview").at(-1)?.body).toEqual({
        upsert: [expect.objectContaining({ id: "b1" }), expect.objectContaining({ id: "b3" })],
        delete: ["b2"],
      });
    }
  });

  it("can remove just a missing additional profile and reconfirm the default after a refresh failure", async () => {
    const routes = baseNetworkRoutes({
      bindings: () => [
        makeBinding({ id: "b1", profile: "home", state: "controller_changed" }),
        makeBinding({ id: "b2", profile: "gone", state: "controller_changed", additional: true }),
      ],
      extra: [{
        method: "POST",
        path: "/unifi/preview",
        body: { bindings: [], edges: [{ edge: "e1", token: "e1:lan:token", changes: [] }] },
      }],
    });
    const api = mockApi(routes);
    const { qc } = renderLive("/networks/e1%3Alan");
    const overview = within(await screen.findByRole("tabpanel", { name: "Overview" }));
    await overview.findByText(/no longer present in Core/);
    routes.unshift({ method: "GET", path: "/profiles", status: 503, body: { error: { code: "unavailable", message: "Unavailable" } } });
    await qc.invalidateQueries({ queryKey: ["config", "profiles"] });
    await overview.findByText("Showing last loaded profiles");
    expect(overview.getByRole("link", { name: /Home Safe/ })).toHaveAttribute("href", "/profiles/home");
    expect(overview.queryByText(/no longer present in Core/)).not.toBeInTheDocument();
    routes.shift();
    fireEvent.click(overview.getByRole("button", { name: "Retry" }));
    await overview.findByText(/no longer present in Core/);
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(screen.getByRole("button", { name: "Preview confirmation" })).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: "gone (missing profile)" }));
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    await screen.findByText(/Preview ready/);
    expect(api.calls.find((c) => c.path === "/unifi/preview")?.body).toEqual({
      upsert: [expect.objectContaining({ id: "b1", profile: "home", additional: false })],
      delete: ["b2"],
    });
  });

  it.each(["missing", "unavailable"])("waits for profiles and allows explicit removal when %s (#1423)", async (state) => {
    const profiles = deferred<unknown>();
    const api = mockApi(baseNetworkRoutes({
      bindings: () => [
        makeBinding({ id: "b1", profile: "home", state: "controller_changed" }),
        makeBinding({ id: "b2", profile: "kids", additional: true }),
      ],
      profiles: () => profiles.promise,
      extra: [{
        method: "POST",
        path: "/unifi/preview",
        body: { bindings: [], edges: [{ edge: "e1", token: "e1:lan:token", changes: [] }] },
      }],
    }));
    renderLive("/networks/e1%3Alan/settings");
    const combo = await screen.findByRole("combobox", { name: "Default profile" });
    expect(combo).toBeDisabled();
    expect(combo).not.toHaveTextContent("missing profile");
    expect(screen.getByText("Loading profiles…")).toBeInTheDocument();
    if (state === "missing") {
      profiles.resolve({ items: [], next_cursor: null });
      await waitFor(() => expect(combo).toHaveTextContent("home (missing profile)"));
    } else {
      profiles.resolve(reply(503, { error: { code: "unavailable", message: "Unavailable" } }));
      await screen.findByText("Could not load profiles");
      expect(combo).not.toHaveTextContent("missing profile");
    }
    expect(screen.getByRole("button", { name: /Preview/ })).toBeDisabled();
    await selectChoice("Default profile", "Unmanaged (no network profile)");
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    await screen.findByText(/Preview ready/);
    expect(api.calls.find((c) => c.path === "/unifi/preview")?.body).toEqual({
      upsert: [],
      delete: ["b2", "b1"],
    });
  });

  it("sends typed global firewall scope, hides inapplicable controls, and displays existing global policies (#1167)", async () => {
    let savedPolicy: Record<string, unknown> = {
      network: "lan",
      ipv6: "reject",
      destination: "enforce",
      add_entries: true,
      granularity: "global",
      on_full: "reply_anyway",
      confirm_before_answer: false,
    };
    const putBodies: Record<string, unknown>[] = [];

    mockApi(
      baseNetworkRoutes({
        policies: () => [
          {
            edge: "e1",
            network: "lan",
            name: "Home LAN",
            generation: "g1",
            policy: savedPolicy,
            redirect: true,
            nat: [],
            editable: true,
            off_only: false,
          },
        ],
        extra: [
          {
            method: "PUT",
            path: "/unifi/network-policies",
            body: (c: Call) => {
              const body = c.body as { policy: Record<string, unknown> };
              putBodies.push(body.policy);
              savedPolicy = body.policy;
              return {
                edge: "e1",
                network: "lan",
                name: "Home LAN",
                generation: "g1",
                policy: savedPolicy,
                redirect: true,
                nat: [],
                editable: true,
                off_only: false,
              };
            },
          },
        ],
      }),
    );

    const first = renderLive("/networks/e1%3Alan");
    // Overview displays existing gateway-wide global policy accurately.
    expect(await screen.findByText(/Enforce · All devices on this gateway/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByRole("combobox", { name: "Firewall scope" })).toHaveTextContent(
      "All devices on this gateway",
    );
    expect(screen.getByText(/Shared across all devices on this gateway/i)).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "When set is full" })).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Confirm before answering (Enforce)" })).toBeInTheDocument();

    // Enabling Confirm before answering hides When set is full because confirmation overrides it.
    fireEvent.click(screen.getByRole("switch", { name: "Confirm before answering (Enforce)" }));
    expect(screen.queryByRole("combobox", { name: "When set is full" })).not.toBeInTheDocument();
    expect(screen.getByText(/Returns SERVFAIL if any address cannot be confirmed/i)).toBeInTheDocument();

    // Switching to Monitor hides both confirmation and set-full controls while keeping scope.
    await selectChoice("Destination firewall", "Monitor");
    expect(screen.getByRole("combobox", { name: "Firewall scope" })).toBeInTheDocument();
    expect(screen.queryByRole("switch", { name: "Confirm before answering (Enforce)" })).not.toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: "When set is full" })).not.toBeInTheDocument();

    // Save Monitor + global scope and verify typed wire value "global" (never "whole_network").
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    expect(await screen.findByText("Network policy saved")).toBeInTheDocument();
    expect(putBodies[0]).toMatchObject({
      destination: "monitor",
      add_entries: true,
      granularity: "global",
      confirm_before_answer: false,
    });

    // Disabling DNS entries hides scope, confirmation and set-full controls.
    await selectChoice("Destination firewall", "Enforce");
    fireEvent.click(screen.getByRole("switch", { name: "Admit entries from DNS answers" }));
    expect(screen.queryByRole("combobox", { name: "Firewall scope" })).not.toBeInTheDocument();
    expect(screen.queryByRole("switch", { name: "Confirm before answering (Enforce)" })).not.toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: "When set is full" })).not.toBeInTheDocument();
    expect(screen.getByText(/will not open destination firewall access/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    expect(await screen.findByText("Network policy saved")).toBeInTheDocument();
    expect(putBodies[1]).toMatchObject({
      destination: "enforce",
      add_entries: false,
      granularity: "per_device",
      confirm_before_answer: false,
    });

    // Reload preserves disabled-entry state and stays clean.
    first.unmount();
    renderLive("/networks/e1%3Alan/settings");
    expect(await screen.findByText(/will not open destination firewall access/i)).toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: "Firewall scope" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save policy" })).not.toBeInTheDocument();
  });

  it("explains DNS loss impact before removing a network default profile and supports Cancel (#1168)", async () => {
    let bindings = [
      makeBinding({ id: "b1", profile: "home" }),
      makeBinding({ id: "b2", profile: "kids", additional: true }),
    ];
    const api = mockApi(
      baseNetworkRoutes({
        bindings: () => bindings,
        extra: [
          {
            method: "POST",
            path: "/unifi/preview",
            body: () => ({
              bindings: [],
              edges: [
                {
                  edge: "e1",
                  read_id: "r1",
                  token: "e1:lan:rm-tok",
                  before: "l1",
                  after: "l2",
                  changes: [
                    {
                      kind: "network",
                      id: "lan",
                      name: "Home LAN",
                      before: { ordinary: { profile: "home" }, named: { profiles: ["home", "kids"] } },
                      after: { ordinary: { profile: null, refusal: "network_unassigned" }, named: { profiles: [] } },
                    },
                  ],
                  truncated: false,
                },
              ],
            }),
          },
          {
            method: "POST",
            path: "/unifi/bindings",
            body: () => {
              bindings = [];
              return [];
            },
          },
        ],
      }),
    );

    renderLive("/networks/e1%3Alan/settings");
    expect(await screen.findByText("Network profile assignment")).toBeInTheDocument();

    // Option never promises "leave DNS to UniFi".
    const combo = screen.getByRole("combobox", { name: "Default profile" });
    fireEvent.click(combo);
    expect(screen.queryByRole("option", { name: /leave DNS to UniFi/i })).not.toBeInTheDocument();
    const unmanagedOpt = await screen.findByRole("option", { name: "Unmanaged (no network profile)" });
    fireEvent.pointerDown(unmanagedOpt);
    fireEvent.mouseUp(unmanagedOpt);
    fireEvent.click(unmanagedOpt);

    // Warning appears before preview and apply, naming removed profiles and DNS loss risk.
    expect(screen.getByText("Removing network profile assignment")).toBeInTheDocument();
    expect(screen.getByText(/Removes the default profile/i)).toHaveTextContent("Home Safe");
    expect(screen.getByText(/Removes the default profile/i)).toHaveTextContent("Kids Strict");
    expect(screen.getByText(/may lose DNS resolution/i)).toBeInTheDocument();
    expect(screen.queryByText(/leave DNS to UniFi|returns DNS to UniFi/i)).not.toBeInTheDocument();
    // Removing the saved default removes every additional profile, so none can be kept (#1509).
    expect(screen.queryByText("Saved additional profiles (inactive without default profile)")).not.toBeInTheDocument();
    expect(screen.queryByRole("checkbox", { name: /Kids Strict/i })).not.toBeInTheDocument();

    // Cancel discards removal without calling preview or save.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText("Removing network profile assignment")).not.toBeInTheDocument();
    expect(
      api.calls.filter((c) => c.method === "POST" && (c.path === "/unifi/preview" || c.path === "/unifi/bindings")),
    ).toHaveLength(0);

    // Selecting Unmanaged again, previewing and applying deletes both bindings cleanly.
    await selectChoice("Default profile", "Unmanaged (no network profile)");
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    expect(await screen.findByText(/Preview ready · 1 affected/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply assignment" }));
    expect(await screen.findByText("Network assignment saved")).toBeInTheDocument();
    const saveCall = api.calls.find((c) => c.method === "POST" && c.path === "/unifi/bindings");
    expect((saveCall?.body as { delete: string[] }).delete).toEqual(["b2", "b1"]);
  });

  it("ignores delayed preview responses/failures after draft edits, cancellation and controller replacement (#1169)", async () => {
    const firstPreview = deferred<unknown>();
    const secondPreview = deferred<unknown>();
    let previewCalls = 0;
    let currentGen = "g1";
    const api = mockApi(
      baseNetworkRoutes({
        networks: () => [
          {
            edge: "e1",
            generation: currentGen,
            id: "lan",
            name: "Home LAN",
            purpose: "corporate",
            enabled: true,
            vlan: 10,
            subnets: ["192.168.10.0/24"],
            ipv6_pd: false,
            bindings: [],
          },
        ],
        extra: [
          {
            method: "POST",
            path: "/unifi/preview",
            body: () => {
              previewCalls += 1;
              if (previewCalls === 1) return firstPreview.promise;
              if (previewCalls === 2) return secondPreview.promise;
              return {
                bindings: [],
                edges: [
                  {
                    edge: "e1",
                    read_id: "r3",
                    token: "e1:lan:tok-work",
                    before: null,
                    after: "l3",
                    changes: [],
                    truncated: false,
                  },
                ],
              };
            },
          },
          {
            method: "POST",
            path: "/unifi/bindings",
            body: () => [],
          },
        ],
      }),
    );

    const { qc } = renderLive("/networks/e1%3Alan/settings");
    expect(await screen.findByText("Network profile assignment")).toBeInTheDocument();

    // Start preview for "Home Safe", then edit draft to "Kids Strict" before first preview finishes.
    await selectChoice("Default profile", "Home Safe");
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    await waitFor(() => expect(previewCalls).toBe(1));

    await selectChoice("Default profile", "Kids Strict");
    // Late response from the first preview must NOT install or enable Apply.
    firstPreview.resolve({
      bindings: [],
      edges: [
        {
          edge: "e1",
          read_id: "r1",
          token: "e1:lan:stale-tok",
          before: null,
          after: "l1",
          changes: [],
          truncated: false,
        },
      ],
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByText(/Preview ready/i)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Apply assignment" })).toBeDisabled();

    // Start preview #2 for "Kids Strict", then click Cancel before it fails late.
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    await waitFor(() => expect(previewCalls).toBe(2));
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    secondPreview.resolve(reply(500, { error: { code: "internal", message: "Late preview boom" } }));
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByText(/Late preview boom/i)).not.toBeInTheDocument();
    expect(screen.queryByText("Assignment failed")).not.toBeInTheDocument();

    // Preview #3 for "Work DNS", then simulate controller replacement (generation g1 -> g2) with same network ID.
    await selectChoice("Default profile", "Work DNS");
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    expect(await screen.findByText(/Preview ready/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Apply assignment" })).toBeEnabled();

    currentGen = "g2";
    await qc.invalidateQueries({ queryKey: ["unifi", "networks"] });
    await waitFor(() => {
      expect(screen.queryByText(/Preview ready/i)).not.toBeInTheDocument();
    });
    // Draft and preview were NOT carried over to the replaced controller.
    expect(screen.getByRole("combobox", { name: "Default profile" })).toHaveTextContent(
      "Unmanaged (no network profile)",
    );
    expect(screen.getByRole("button", { name: "Apply assignment" })).toBeDisabled();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/unifi/bindings")).toHaveLength(0);
  });

  it("renders named-only changes with readable names, local >10 overflow and Core truncated notice (#1169)", async () => {
    let bindings = [makeBinding({ id: "b1", profile: "home" })];
    const twelveChanges = Array.from({ length: 12 }, (_, i) => ({
      kind: "client",
      id: `aa:bb:cc:dd:ee:${String(i + 1).padStart(2, "0")}`,
      name: `Device ${i + 1}`,
      before: {
        ordinary: { profile: "home" },
        named: { profiles: ["home"], refusal: null },
      },
      after: {
        ordinary: { profile: "home" },
        named: { profiles: ["home", "kids"], refusal: null },
      },
    }));

    mockApi(
      baseNetworkRoutes({
        bindings: () => bindings,
        extra: [
          {
            method: "POST",
            path: "/unifi/preview",
            body: () => ({
              bindings: [],
              edges: [
                {
                  edge: "e1",
                  read_id: "r1",
                  token: "e1:lan:tok-named",
                  before: "l1",
                  after: "l2",
                  changes: twelveChanges,
                  truncated: true,
                },
              ],
            }),
          },
          {
            method: "POST",
            path: "/unifi/bindings",
            body: () => {
              bindings = [
                ...bindings,
                {
                  id: "b2",
                  edge: "e1",
                  object: "lan",
                  profile: "kids",
                  additional: true,
                  name: "Home LAN",
                  name_at_bind: "Home LAN",
                  renamed: false,
                  state: "active",
                  created_at: "2026-12-19T04:05:00Z",
                  updated_at: "2026-12-19T04:05:00Z",
                },
              ];
              return bindings;
            },
          },
        ],
      }),
    );

    const view = renderLive("/networks/e1%3Alan/settings");
    expect(await screen.findByText("Network profile assignment")).toBeInTheDocument();

    // Add only additional profile "Kids Strict" (no ordinary change).
    fireEvent.click(screen.getByRole("checkbox", { name: "Kids Strict" }));
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));

    expect(await screen.findByText("Preview ready · 12+ affected")).toBeInTheDocument();
    // Named-only change does NOT show redundant "Ordinary DNS: Home Safe → Home Safe".
    expect(screen.queryByText(/Ordinary DNS:/i)).not.toBeInTheDocument();
    expect(screen.getAllByText(/Named DoH \/ DoT: Home Safe → Home Safe, Kids Strict/i)).toHaveLength(10);
    // Local display limit is clearly distinguished from Core truncation.
    expect(screen.getByText(/Showing 10 of 12 returned items/i)).toBeInTheDocument();
    expect(screen.getByText(/Core truncated this preview at 12 items/i)).toBeInTheDocument();
    expect(screen.queryByText("Device 11")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Show all 12" }));
    expect(screen.getByText("Device 12")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Apply assignment" }));
    expect(await screen.findByText("Network assignment saved")).toBeInTheDocument();

    // Reload shows persisted additional profile.
    view.unmount();
    renderLive("/networks/e1%3Alan/settings");
    expect(await screen.findByRole("checkbox", { name: "Kids Strict" })).toBeChecked();
  });

  it("separates pending confirmation from unsaved edits, guards real edits, and shows held configuration (#1170)", async () => {
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(false);
    let bindings = [
      makeBinding({ id: "b1", profile: "home", state: "controller_changed" }),
      makeBinding({ id: "b2", profile: "kids", additional: true, state: "controller_changed" }),
    ];
    let policySuspended: string | null = "Controller changed since this policy was confirmed.";
    const api = mockApi(
      baseNetworkRoutes({
        bindings: () => bindings,
        policies: () => [
          {
            edge: "e1",
            network: "lan",
            name: "Home LAN",
            generation: "g2",
            policy: {
              network: "lan",
              ipv6: "redirect",
              destination: "monitor",
              add_entries: true,
              granularity: "per_device",
              on_full: "reply_anyway",
              confirm_before_answer: false,
            },
            redirect: false,
            suspended: policySuspended,
            nat: [],
            editable: true,
            off_only: false,
          },
        ],
        networks: () => [
          {
            edge: "e1",
            generation: "g2",
            id: "lan",
            name: "Home LAN",
            purpose: "corporate",
            enabled: true,
            vlan: 10,
            subnets: ["192.168.10.0/24"],
            ipv6_pd: false,
            bindings: [],
          },
        ],
        status: () => ({
          edges: [
            {
              edge: "e1",
              name: "Home gateway",
              controller: { edge: "e1", url: "https://192.168.1.1", generation: "g2" },
              ready: true,
              state: "pending",
              waiting: {
                profiles: ["home"],
                reason: "Configuration exceeds the gateway memory budget.",
                previous_until: "2026-12-20T00:00:00Z",
              },
            },
          ],
        }),
        extra: [
          {
            method: "POST",
            path: "/unifi/preview",
            body: () => ({
              bindings: [],
              edges: [
                {
                  edge: "e1",
                  read_id: "r2",
                  token: "e1:lan:tok-reconfirm",
                  before: null,
                  after: "l2",
                  changes: [],
                  truncated: false,
                },
              ],
            }),
          },
          {
            method: "POST",
            path: "/unifi/bindings",
            body: () => {
              bindings = bindings.map((b) => ({ ...b, state: "active" }));
              return bindings;
            },
          },
          {
            method: "PUT",
            path: "/unifi/network-policies",
            body: (c: Call) => {
              policySuspended = null;
              const body = c.body as { policy: Record<string, unknown> };
              return {
                edge: "e1",
                network: "lan",
                name: "Home LAN",
                generation: "g2",
                policy: body.policy,
                redirect: true,
                suspended: null,
                nat: [],
                editable: true,
                off_only: false,
              };
            },
          },
        ],
      }),
    );

    renderLive("/networks/e1%3Alan");
    // Overview explains pending confirmation, suspended policy and held configuration with previous_until.
    expect(await screen.findByText("Assignment confirmation required")).toBeInTheDocument();
    expect(screen.getByText("Network policy suspended")).toBeInTheDocument();
    expect(screen.getByText("Assignment activation waiting")).toBeInTheDocument();
    expect(screen.getByText(/Configuration exceeds the gateway memory budget/i)).toBeInTheDocument();
    expect(screen.getByText(/Previous assignment remains in effect until/i)).toBeInTheDocument();
    expect(screen.getByText(/Kids Strict \(Confirmation required\)/i)).toBeInTheDocument();

    // Open Settings: untouched controller_changed + suspended policy MUST NOT set data-unsaved or show Cancel.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByText("Controller changed — confirmation required")).toBeInTheDocument();
    expect(document.querySelector("[data-unsaved]")).toBeNull();
    expect(screen.queryByRole("button", { name: "Cancel" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Preview confirmation" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Confirm policy" })).toBeEnabled();

    // Making a local edit sets data-unsaved and triggers navigation guard; Cancel clears it cleanly.
    await selectChoice("Default profile", "Work DNS");
    expect(document.querySelector("[data-unsaved]")).not.toBeNull();
    fireEvent.click(screen.getByRole("link", { name: /^Alerts/ }));
    expect(await screen.findByText("Discard unsaved changes?")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Keep editing" }));
    expect(screen.queryByText("Discard unsaved changes?")).not.toBeInTheDocument();

    const cancelBtn = screen.getByRole("button", { name: "Cancel" });
    fireEvent.click(cancelBtn);
    expect(document.querySelector("[data-unsaved]")).toBeNull();
    expect(screen.queryByRole("button", { name: "Cancel" })).not.toBeInTheDocument();
    expect(confirmSpy).not.toHaveBeenCalled();
    // Explicit reconfirmation stays available without edits.
    fireEvent.click(screen.getByRole("button", { name: "Preview confirmation" }));
    expect(await screen.findByText(/Preview ready/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Confirm assignment" }));
    expect(await screen.findByText("Network assignment saved")).toBeInTheDocument();

    // Confirm suspended policy without edits.
    fireEvent.click(screen.getByRole("button", { name: "Confirm policy" }));
    expect(await screen.findByText("Network policy confirmed")).toBeInTheDocument();
    const policyPut = api.calls.find((c) => c.method === "PUT" && c.path === "/unifi/network-policies");
    expect(policyPut?.body).toMatchObject({
      edge: "e1",
      generation: "g2",
      policy: { network: "lan", ipv6: "redirect", destination: "monitor" },
    });

    // Overview after confirmation still does not present held assignment as active prematurely.
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    const waitingNote = await screen.findByText("Assignment activation waiting");
    expect(waitingNote).toBeInTheDocument();
    const facts = within(screen.getByText("Network details").closest("section") as HTMLElement);
    expect(facts.getByText("Waiting")).toBeInTheDocument();
  });

  it("waits for bindings before enabling assignment edits and never silently deletes orphaned additional bindings", async () => {
    let releaseBindings!: (value: unknown) => void;
    const bindingsPromise = new Promise((resolve) => {
      releaseBindings = resolve;
    });
    const api = mockApi(
      baseNetworkRoutes({
        bindings: () => bindingsPromise,
        extra: [
          {
            method: "POST",
            path: "/unifi/preview",
            body: () => ({
              bindings: [],
              edges: [
                {
                  edge: "e1",
                  read_id: "r1",
                  token: "e1:lan:tok-orphan",
                  before: null,
                  after: "l1",
                  changes: [],
                  truncated: false,
                },
              ],
            }),
          },
        ],
      }),
    );

    renderLive("/networks/e1%3Alan/settings");
    // While bindings are pending, editor must show loading instead of an editable Unmanaged form.
    expect(await screen.findByText("Loading network assignments…")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Preview changes" })).not.toBeInTheDocument();

    // Resolve bindings with an orphaned additional binding and no primary.
    releaseBindings([
      makeBinding({ id: "b-orphan", profile: "kids", additional: true, state: "needs_network_profile" }),
    ]);

    const orphanCheckbox = await screen.findByRole("checkbox", { name: /Kids Strict/i });
    expect(orphanCheckbox).toBeChecked();
    expect(document.querySelector("[data-unsaved]")).toBeNull();
    expect(screen.getByRole("button", { name: "Preview changes" })).toBeDisabled();

    // Explicitly unchecking the orphaned binding marks unsaved and previews deleting only b-orphan.
    fireEvent.click(orphanCheckbox);
    expect(document.querySelector("[data-unsaved]")).not.toBeNull();
    const previewBtn = screen.getByRole("button", { name: "Preview changes" });
    expect(previewBtn).toBeEnabled();
    fireEvent.click(previewBtn);
    expect(await screen.findByText(/Preview ready/i)).toBeInTheDocument();
    const previewCall = api.calls.find((c) => c.method === "POST" && c.path === "/unifi/preview");
    expect(previewCall?.body).toMatchObject({
      upsert: [],
      delete: ["b-orphan"],
    });
  });

  it("deletes every additional binding when a stale orphan selection meets a saved default profile (#1509)", async () => {
    let bindings = [makeBinding({ id: "b-orphan", profile: "kids", additional: true, state: "needs_network_profile" })];
    const api = mockApi(
      baseNetworkRoutes({
        bindings: () => bindings,
        extra: [{
          method: "POST",
          path: "/unifi/preview",
          body: { bindings: [], edges: [{ edge: "e1", token: "e1:lan:token", changes: [] }] },
        }],
      }),
    );
    const { qc } = renderLive("/networks/e1%3Alan/settings");

    // Uncheck and re-check the orphaned profile, leaving a draft that keeps it.
    const orphanCheckbox = await screen.findByRole("checkbox", { name: /Kids Strict/i });
    fireEvent.click(orphanCheckbox);
    fireEvent.click(orphanCheckbox);
    expect(orphanCheckbox).toBeChecked();

    // A default profile is assigned elsewhere; the draft now removes it.
    bindings = [
      makeBinding({ id: "b1", profile: "home" }),
      makeBinding({ id: "b-orphan", profile: "kids", additional: true }),
    ];
    await qc.invalidateQueries({ queryKey: ["unifi"] });
    expect(await screen.findByText("Removing network profile assignment")).toBeInTheDocument();
    expect(screen.queryByText("Saved additional profiles (inactive without default profile)")).not.toBeInTheDocument();
    expect(screen.queryByRole("checkbox", { name: /Kids Strict/i })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    await screen.findByText(/Preview ready/);
    expect(api.calls.find((c) => c.path === "/unifi/preview")?.body).toEqual({
      upsert: [],
      delete: ["b-orphan", "b1"],
    });
  });

  it("keeps removal of orphaned additional profiles when profiles cannot be read (#1509)", async () => {
    const api = mockApi(
      baseNetworkRoutes({
        bindings: () => [
          makeBinding({ id: "b-orphan", profile: "kids", additional: true, state: "needs_network_profile" }),
          makeBinding({ id: "b-work", profile: "work", additional: true, state: "needs_network_profile" }),
        ],
        profiles: () => reply(503, { error: { code: "unavailable", message: "Unavailable" } }),
        extra: [{
          method: "POST",
          path: "/unifi/preview",
          body: { bindings: [], edges: [{ edge: "e1", token: "e1:lan:token", changes: [] }] },
        }],
      }),
    );
    renderLive("/networks/e1%3Alan/settings");
    await screen.findByText("Could not load profiles");
    expect(screen.getByText("Saved additional profiles (inactive without default profile)")).toBeInTheDocument();
    const orphanCheckbox = screen.getByRole("checkbox", { name: /kids/i });
    expect(orphanCheckbox).toBeChecked();

    expect(screen.getByRole("checkbox", { name: /work/i })).toBeChecked();

    // Unchecking one orphaned profile removes only that one.
    fireEvent.click(orphanCheckbox);
    expect(screen.getByRole("checkbox", { name: /work/i })).toBeChecked();
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    await screen.findByText(/Preview ready/);
    expect(api.calls.find((c) => c.path === "/unifi/preview")?.body).toEqual({
      upsert: [],
      delete: ["b-orphan"],
    });
  });
});
