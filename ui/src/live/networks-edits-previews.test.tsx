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

const additionalLabel = "Additional profiles (named DoH / DoT)";
const inactiveLabel = "Saved additional profiles (inactive without default profile)";

function additionalPicker() {
  return screen.getByRole("combobox", { name: additionalLabel });
}

async function openAdditional(label = additionalLabel) {
  fireEvent.click(await screen.findByRole("combobox", { name: label }));
  return screen.findByLabelText("Search profiles");
}

async function toggleAdditional(...names: string[]) {
  await openAdditional();
  for (const name of names) fireEvent.click(await screen.findByRole("option", { name }));
  fireEvent.click(screen.getByRole("button", { name: "Done" }));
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

  it("keeps network placeholders until all row sources have answered", async () => {
    const bindings = deferred<unknown[]>();
    mockApi(baseNetworkRoutes({
      networks: () => [],
      policies: () => [],
      bindings: () => bindings.promise,
    }));
    const { qc } = renderLive("/networks");
    await waitFor(() => {
      expect(qc.getQueryData(["unifi", "networks", "all"])).toEqual([]);
      expect(qc.getQueryData(["unifi", "network-policies", "all"])).toEqual([]);
    });
    expect(screen.getByText("Loading networks…").closest("output")).toHaveClass("loading-list");
    expect(screen.queryByText(/No UniFi networks reported yet/)).not.toBeInTheDocument();
    bindings.resolve([]);
    expect(await screen.findByText(/No UniFi networks reported yet/)).toBeInTheDocument();
    expect(screen.queryByText("Loading networks…")).not.toBeInTheDocument();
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

  it("says that offline clients Picket doesn't list may be affected too", async () => {
    let leftOut = 12;
    const routes = baseNetworkRoutes({
      bindings: () => [makeBinding({ id: "b1", profile: "home" })],
      status: () => ({
        edges: [{
          edge: "e1",
          name: "Home gateway",
          controller: { edge: "e1", url: "https://unifi.example", generation: "g1" },
          ready: true,
          state: "active",
          site: { freshness: "fresh", clients_left_out: leftOut },
        }],
      }),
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
    fireEvent.click(panel.getByRole("button", { name: "Preview changes" }));
    expect(await panel.findByText(/Offline clients that Picket doesn't list may be affected too/)).toBeInTheDocument();
    leftOut = 0;
    await qc.invalidateQueries({ queryKey: ["unifi", "status"] });
    await waitFor(() => expect(panel.queryByText(/Offline clients that Picket/)).not.toBeInTheDocument());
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
    await waitFor(() => expect(additionalPicker()).toHaveTextContent("Kids Strict"));
    routes.unshift({ method: "GET", path: "/profiles", status: 503, body: { error: { code: "unavailable", message: "Unavailable" } } });
    await qc.invalidateQueries({ queryKey: ["config", "profiles"] });
    await screen.findByText("Showing last loaded profiles");
    await openAdditional();
    expect(screen.queryByRole("option", { name: "Work DNS" })).not.toBeInTheDocument();
    expect(screen.getByRole("option", { name: "Office", selected: true })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("option", { name: "Kids Strict", selected: true }));
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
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
    await toggleAdditional("gone (missing profile)");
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
    expect(await screen.findByText(/Enforce · Everyone on the gateway/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByRole("combobox", { name: "Firewall scope" })).toHaveTextContent(
      "Everyone on the gateway",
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

  it("names the networks whose gateway-wide scope still opens access when entries are off (#2575)", async () => {
    const row = (network: string, name: string, policy: Record<string, unknown>, more: Record<string, unknown> = {}) => ({
      edge: "e1",
      network,
      name,
      generation: "g1",
      policy: { network, destination: "enforce", add_entries: true, granularity: "global", ...policy },
      redirect: true,
      nat: [],
      editable: true,
      off_only: false,
      ...more,
    });
    const lan = row("lan", "Home LAN", { granularity: "per_device" });
    const uncounted = [
      row("off", "No firewall", { destination: "off" }),
      row("closed", "Entries off", { add_entries: false }),
      row("own", "Per device", { granularity: "per_device" }),
      row("held", "Suspended", {}, { suspended: "not confirmed" }),
      row("far", "Other gateway", {}, { edge: "e2" }),
    ];
    let policies = [lan, ...uncounted];
    mockApi(baseNetworkRoutes({ policies: () => policies }));
    const turnEntriesOff = async () => {
      fireEvent.click(await screen.findByRole("switch", { name: "Admit entries from DNS answers" }));
    };

    const first = renderLive("/networks/e1%3Alan/settings");
    await turnEntriesOff();
    expect(
      screen.getByText("DNS answers will not open destination firewall access for devices on this network."),
    ).toBeInTheDocument();
    first.unmount();

    // A Monitor network's answers fill the gateway-wide entries too.
    policies = [lan, ...uncounted, row("iot", "IoT", {}), row("lab", "Lab", { destination: "monitor" })];
    renderLive("/networks/e1%3Alan/settings");
    await turnEntriesOff();
    expect(
      screen.getByText(
        "Answers given on this network will not open destination firewall access. Answers given on IoT and Lab still " +
          "open it for devices on this network, because the scope there is “Everyone on the gateway”.",
      ),
    ).toBeInTheDocument();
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
    expect(screen.queryByRole("combobox", { name: inactiveLabel })).not.toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: additionalLabel })).not.toBeInTheDocument();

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

  it("filters named profiles without losing selections or offering the network default", async () => {
    mockApi(baseNetworkRoutes({
      bindings: () => [makeBinding({ id: "b1", profile: "home" })],
    }));
    renderLive("/networks/e1%3Alan/settings");
    const search = await openAdditional();
    expect(screen.queryByRole("option", { name: "Home Safe" })).not.toBeInTheDocument();
    const kids = await screen.findByRole("option", { name: "Kids Strict" });
    expect(within(kids).getByText("Kids Strict")).toHaveClass("profile");
    fireEvent.click(kids);
    fireEvent.change(search, { target: { value: "work" } });
    await waitFor(() => expect(screen.queryByRole("option", { name: "Kids Strict" })).not.toBeInTheDocument());
    fireEvent.click(screen.getByRole("option", { name: "Work DNS" }));
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(additionalPicker()).toHaveTextContent("Kids Strict");
    expect(additionalPicker()).toHaveTextContent("Work DNS");
    await openAdditional();
    expect(screen.getByRole("option", { name: "Kids Strict", selected: true })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "Work DNS", selected: true })).toBeInTheDocument();
  });

  it("keeps additional profiles and their edits when Unmanaged is undone (#2032)", async () => {
    const bindings = [
      makeBinding({ id: "b1", profile: "home" }),
      makeBinding({ id: "b2", profile: "kids", additional: true }),
    ];
    mockApi(baseNetworkRoutes({ bindings: () => [...bindings] }));
    const { qc } = renderLive("/networks/e1%3Alan/settings");
    await waitFor(() => expect(additionalPicker()).toHaveTextContent("Kids Strict"));

    // There and back leaves nothing to save.
    await selectChoice("Default profile", "Unmanaged (no network profile)");
    expect(screen.getByRole("button", { name: "Preview changes" })).toBeEnabled();
    await selectChoice("Default profile", "Home Safe");
    expect(additionalPicker()).toHaveTextContent("Kids Strict");
    expect(document.querySelector("[data-unsaved]")).toBeNull();
    expect(screen.getByRole("button", { name: "Preview changes" })).toBeDisabled();

    // Nothing is left of the draft: a profile removed elsewhere is not offered for adding again.
    const extra = bindings.pop()!;
    await qc.refetchQueries({ queryKey: ["unifi"] });
    await waitFor(() => expect(additionalPicker()).not.toHaveTextContent("Kids Strict"));
    expect(document.querySelector("[data-unsaved]")).toBeNull();
    bindings.push(extra);
    await qc.refetchQueries({ queryKey: ["unifi"] });
    await waitFor(() => expect(additionalPicker()).toHaveTextContent("Kids Strict"));

    // Selections made before the detour stay as the user left them.
    await toggleAdditional("Kids Strict", "Work DNS");
    await selectChoice("Default profile", "Unmanaged (no network profile)");
    await selectChoice("Default profile", "Home Safe");
    expect(additionalPicker()).not.toHaveTextContent("Kids Strict");
    expect(additionalPicker()).toHaveTextContent("Work DNS");
  });

  describe("an assignment changed elsewhere under a draft (#2138)", () => {
    async function openDraft(bindings: ReturnType<typeof makeBinding>[]) {
      const held = { bindings };
      const api = mockApi(
        baseNetworkRoutes({
          bindings: () => held.bindings,
          extra: [{
            method: "POST",
            path: "/unifi/preview",
            body: { bindings: [], edges: [{ edge: "e1", token: "e1:lan:token", changes: [] }] },
          }],
        }),
      );
      const { qc } = renderLive("/networks/e1%3Alan/settings");
      await screen.findByRole("combobox", { name: additionalLabel });
      return {
        saveUnseen: (next: ReturnType<typeof makeBinding>[]) => {
          held.bindings = next;
        },
        saveElsewhere: async (next: ReturnType<typeof makeBinding>[]) => {
          held.bindings = next;
          await qc.refetchQueries({ queryKey: ["unifi"] });
        },
        preview: async () => {
          fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
          await screen.findByText(/Preview ready/);
          return api.calls.findLast((c) => c.path === "/unifi/preview")?.body;
        },
      };
    }
    const defaultProfile = () => screen.getByRole("combobox", { name: "Default profile" });

    it("adds a profile here without undoing a default and an additional profile saved there", async () => {
      const { saveElsewhere, preview } = await openDraft([makeBinding({ id: "b1", profile: "home" })]);
      await toggleAdditional("Work DNS");
      await saveElsewhere([
        makeBinding({ id: "b1", profile: "none" }),
        makeBinding({ id: "b2", profile: "kids", additional: true }),
      ]);
      await waitFor(() => expect(defaultProfile()).toHaveTextContent("None"));
      expect(additionalPicker()).toHaveTextContent("Kids Strict");
      expect(screen.queryByText("Default profile changed elsewhere")).not.toBeInTheDocument();
      expect(await preview()).toEqual({
        upsert: [{ id: null, generation: "g1", edge: "e1", object: "lan", profile: "work", additional: true }],
        delete: [],
      });
    });

    it("removes a profile here and changes the default without undoing profiles added and removed there", async () => {
      const { saveElsewhere, preview } = await openDraft([
        makeBinding({ id: "b1", profile: "home" }),
        makeBinding({ id: "b2", profile: "kids", additional: true }),
      ]);
      await toggleAdditional("Kids Strict");
      await selectChoice("Default profile", /^None \(/);
      await saveElsewhere([
        makeBinding({ id: "b1", profile: "home" }),
        makeBinding({ id: "b2", profile: "kids", additional: true }),
        makeBinding({ id: "b3", profile: "work", additional: true }),
      ]);
      await waitFor(() => expect(additionalPicker()).toHaveTextContent("Work DNS"));
      expect(await preview()).toEqual({
        upsert: [{ id: "b1", generation: "g1", edge: "e1", object: "lan", profile: "none", additional: false }],
        delete: ["b2"],
      });
    });

    it("takes a default chosen again under the conflict, the original one too", async () => {
      const { saveElsewhere, preview } = await openDraft([makeBinding({ id: "b1", profile: "home" })]);
      await selectChoice("Default profile", /^None \(/);
      await saveElsewhere([makeBinding({ id: "b1", profile: "kids" })]);
      await screen.findByText("Default profile changed elsewhere");
      await selectChoice("Default profile", "Home Safe");
      expect(defaultProfile()).toHaveTextContent("Home Safe");
      expect(await preview()).toEqual({
        upsert: [{ id: "b1", generation: "g1", edge: "e1", object: "lan", profile: "home", additional: false }],
        delete: [],
      });
    });

    it("finds a default saved elsewhere before this page read it when previewing", async () => {
      const { saveUnseen } = await openDraft([makeBinding({ id: "b1", profile: "home" })]);
      await selectChoice("Default profile", /^None \(/);
      saveUnseen([makeBinding({ id: "b1", profile: "kids" })]);
      fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
      expect(await screen.findByText("Default profile changed elsewhere")).toBeInTheDocument();
      expect(screen.getByText(/Someone changed this network’s assignment/)).toBeInTheDocument();
      expect(screen.queryByText(/Preview ready/)).not.toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Apply assignment" })).toBeDisabled();
    });

    it("adds the old default as an additional profile beside a new default", async () => {
      const { preview } = await openDraft([makeBinding({ id: "b1", profile: "home" })]);
      await selectChoice("Default profile", "Kids Strict");
      await toggleAdditional("Home Safe");
      expect(additionalPicker()).toHaveTextContent("Home Safe");
      expect(await preview()).toEqual({
        upsert: [
          { id: "b1", generation: "g1", edge: "e1", object: "lan", profile: "kids", additional: false },
          { id: null, generation: "g1", edge: "e1", object: "lan", profile: "home", additional: true },
        ],
        delete: [],
      });
    });

    it("has nothing left to save once a profile added here became the default elsewhere", async () => {
      const { saveElsewhere } = await openDraft([makeBinding({ id: "b1", profile: "home" })]);
      await toggleAdditional("Work DNS");
      await saveElsewhere([makeBinding({ id: "b1", profile: "work" })]);
      await waitFor(() => expect(defaultProfile()).toHaveTextContent("Work DNS"));
      expect(document.querySelector("[data-unsaved]")).toBeNull();
    });

    it("says why a profile added here can't be saved once the network has no default", async () => {
      const { saveElsewhere } = await openDraft([makeBinding({ id: "b1", profile: "home" })]);
      await toggleAdditional("Work DNS");
      await saveElsewhere([]);
      expect(await screen.findByText(/no longer has a default profile/)).toBeInTheDocument();
      await selectChoice("Default profile", "Kids Strict");
      expect(additionalPicker()).toHaveTextContent("Work DNS");
    });

    it.each([
      { keep: "Use Kids Strict", shown: "Kids Strict", upsert: [] },
      {
        keep: "Keep None",
        shown: "None",
        upsert: [{ id: "b1", generation: "g1", edge: "e1", object: "lan", profile: "none", additional: false }],
      },
    ])("asks which default to keep when both changed it: $keep", async ({ keep, shown, upsert }) => {
      const { saveElsewhere, preview } = await openDraft([makeBinding({ id: "b1", profile: "home" })]);
      await selectChoice("Default profile", /^None \(/);
      await saveElsewhere([makeBinding({ id: "b1", profile: "kids" })]);
      expect(await screen.findByText("Default profile changed elsewhere")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Preview changes" })).toBeDisabled();
      // Another edit doesn't settle it.
      await toggleAdditional("Work DNS");
      expect(screen.getByText("Default profile changed elsewhere")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Preview changes" })).toBeDisabled();

      fireEvent.click(screen.getByRole("button", { name: keep }));
      expect(screen.queryByText("Default profile changed elsewhere")).not.toBeInTheDocument();
      expect(defaultProfile()).toHaveTextContent(shown);
      expect(await preview()).toEqual({
        upsert: [...upsert, { id: null, generation: "g1", edge: "e1", object: "lan", profile: "work", additional: true }],
        delete: [],
      });
    });
  });

  it("takes no edit of an assignment while it is applied (#2055)", async () => {
    const applying = deferred<unknown>();
    mockApi(
      baseNetworkRoutes({
        bindings: () => [makeBinding({ id: "b1", profile: "home" })],
        extra: [
          {
            method: "POST",
            path: "/unifi/preview",
            body: { bindings: [], edges: [{ edge: "e1", token: "e1:lan:token", changes: [] }] },
          },
          { method: "POST", path: "/unifi/bindings", body: () => applying.promise },
        ],
      }),
    );
    renderLive("/networks/e1%3Alan/settings");
    await toggleAdditional("Work DNS");
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    await screen.findByText(/Preview ready/);
    fireEvent.click(screen.getByRole("button", { name: "Apply assignment" }));
    await waitFor(() => expect(additionalPicker()).toBeDisabled());
    expect(screen.getByRole("combobox", { name: "Default profile" })).toBeDisabled();
    applying.resolve([]);
    expect(await screen.findByText("Network assignment saved")).toBeInTheDocument();
    expect(additionalPicker()).toBeEnabled();
  });

  describe("a network policy saved elsewhere (#2032)", () => {
    const off = {
      network: "lan",
      destination: "off",
      add_entries: true,
      granularity: "per_device",
      on_full: "reply_anyway",
      confirm_before_answer: false,
    };
    const monitored = { ...off, destination: "monitor" };
    const perDevice = { ...off, destination: "enforce" };
    const enforced = { ...perDevice, granularity: "global" };

    /** Core with one policy, refusing a save whose `base` isn't the stored one. */
    function policyCore(extra: Record<string, unknown> = {}) {
      const core = { stored: off as Record<string, unknown>, readFails: false, read: undefined as Promise<undefined> | undefined };
      const view = () => ({
        edge: "e1",
        network: "lan",
        name: "Home LAN",
        generation: "g1",
        policy: core.stored,
        redirect: true,
        nat: [],
        editable: true,
        off_only: false,
        ...extra,
      });
      const api = mockApi(
        baseNetworkRoutes({
          policies: async () => {
            await core.read;
            return core.readFails ? reply(503, { error: { code: "unavailable", message: "Unavailable" } }) : [view()];
          },
          extra: [
            {
              method: "PUT",
              path: "/unifi/network-policies",
              body: (c: Call) => {
                const body = c.body as { base: unknown; policy: Record<string, unknown> };
                if (JSON.stringify(body.base) !== JSON.stringify(core.stored)) {
                  return reply(409, { error: { code: "intent_changed", message: "This network's policy changed." } });
                }
                core.stored = body.policy;
                return view();
              },
            },
          ],
        }),
      );
      const puts = () => api.calls.filter((c) => c.method === "PUT").map((c) => c.body);
      return { core, puts };
    }

    /** Edits the firewall scope of a Monitor policy, which another save replaces with `newer` first. */
    async function editScopeThenSaveOver(core: { stored: unknown }, newer: Record<string, unknown> = perDevice) {
      core.stored = monitored;
      const view = renderLive("/networks/e1%3Alan/settings");
      await screen.findByRole("combobox", { name: "Firewall scope" });
      await selectChoice("Firewall scope", "Everyone on the gateway");
      core.stored = newer;
      // The draft keeps its base through a refresh.
      await view.qc.refetchQueries({ queryKey: ["unifi"] });
      fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
      expect(await screen.findByText("Network policy changed elsewhere")).toBeInTheDocument();
      return view;
    }

    it("shows core's warning about Enforce next to the choice, whatever is chosen", async () => {
      const { core } = policyCore({ enforce_warning: "Enforce can't work here. Use Monitor or Off." });
      core.stored = monitored;
      renderLive("/networks/e1%3Alan/settings");
      const choice = await screen.findByRole("combobox", { name: "Destination firewall" });
      expect(within(choice.closest(".field") as HTMLElement).getByText(/Enforce can't work here/)).toBeInTheDocument();
    });

    it("refuses an outdated draft, keeps it, and saves only its edits over the newer policy", async () => {
      const { core, puts } = policyCore();
      await editScopeThenSaveOver(core);
      expect(core.stored).toEqual(perDevice);
      expect(puts()).toEqual([
        { edge: "e1", generation: "g1", base: monitored, policy: { ...monitored, granularity: "global" } },
      ]);
      expect(screen.getByRole("combobox", { name: "Firewall scope" })).toHaveTextContent("Everyone on the gateway");
      expect(
        await screen.findByText(
          /Now saved: Firewall: Enforce · Per device \(its known addresses\)\. With your edits over it: Firewall: Enforce · Everyone on the gateway\./,
        ),
      ).toBeInTheDocument();

      const overwrite = screen.getByRole("button", { name: "Save mine over it" });
      await waitFor(() => expect(overwrite).toBeEnabled());
      fireEvent.click(overwrite);
      expect(await screen.findByText("Network policy saved")).toBeInTheDocument();
      expect(core.stored).toEqual(enforced);
      expect(screen.queryByText("Network policy changed elsewhere")).not.toBeInTheDocument();
      expect(document.querySelector("[data-unsaved]")).toBeNull();
    });

    it("leaves out a setting the draft no longer uses when it saves over the newer policy", async () => {
      const { core } = policyCore();
      core.stored = monitored;
      renderLive("/networks/e1%3Alan/settings");
      await screen.findByRole("combobox", { name: "Destination firewall" });
      await selectChoice("Destination firewall", "Enforce");
      await selectChoice("When set is full", "Return SERVFAIL");
      await selectChoice("Destination firewall", "Monitor");
      await selectChoice("Firewall scope", "Everyone on the gateway");
      core.stored = perDevice;
      fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
      const overwrite = await screen.findByRole("button", { name: "Save mine over it" });
      await waitFor(() => expect(overwrite).toBeEnabled());
      fireEvent.click(overwrite);
      expect(await screen.findByText("Network policy saved")).toBeInTheDocument();
      expect(core.stored).toEqual(enforced);
    });

    const confirmSwitch = () => screen.getByRole("switch", { name: "Confirm before answering (Enforce)" });
    const admitSwitch = () => screen.getByRole("switch", { name: "Admit entries from DNS answers" });

    it.each([
      ["Off", { ...monitored, destination: "off" }],
      ["Monitor", monitored],
      ["Enforce", enforced],
    ])("keeps the choice to confirm before answering through other modes, saved as %s", async (mode, stored) => {
      const { core } = policyCore();
      core.stored = stored;
      renderLive("/networks/e1%3Alan/settings");
      await screen.findByRole("combobox", { name: "Destination firewall" });
      if (mode !== "Enforce") await selectChoice("Destination firewall", "Enforce");
      fireEvent.click(confirmSwitch());

      await selectChoice("Destination firewall", mode === "Off" ? "Off" : "Monitor");
      expect(screen.queryByRole("switch", { name: "Confirm before answering (Enforce)" })).not.toBeInTheDocument();
      // Only a hidden choice differs from a policy saved in this mode: there is nothing to save.
      if (mode !== "Enforce") expect(document.querySelector("[data-unsaved]")).toBeNull();
      await selectChoice("Destination firewall", "Enforce");
      expect(confirmSwitch()).toBeChecked();

      fireEvent.click(admitSwitch());
      fireEvent.click(admitSwitch());
      expect(confirmSwitch()).toBeChecked();
      fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
      expect(await screen.findByText("Network policy saved")).toBeInTheDocument();
      expect(core.stored).toEqual({ ...stored, destination: "enforce", confirm_before_answer: true });
    });

    it.each([
      ["Monitor", () => selectChoice("Destination firewall", "Monitor"), { ...enforced, destination: "monitor" }],
      ["without DNS entries", () => Promise.resolve(fireEvent.click(admitSwitch())), { ...perDevice, add_entries: false }],
    ])("saves no confirmation for a policy that is %s", async (_name, change, expected) => {
      const { core } = policyCore();
      core.stored = { ...enforced, confirm_before_answer: true };
      renderLive("/networks/e1%3Alan/settings");
      await screen.findByRole("combobox", { name: "Destination firewall" });
      await change();
      expect(screen.queryByRole("switch", { name: "Confirm before answering (Enforce)" })).not.toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
      expect(await screen.findByText("Network policy saved")).toBeInTheDocument();
      expect(core.stored).toEqual(expected);
    });

    it("shows a newer saved policy over choices that left nothing to save", async () => {
      const { core } = policyCore();
      core.stored = monitored;
      const { qc } = renderLive("/networks/e1%3Alan/settings");
      await screen.findByRole("combobox", { name: "Destination firewall" });
      await selectChoice("Destination firewall", "Enforce");
      fireEvent.click(confirmSwitch());
      await selectChoice("Destination firewall", "Monitor");

      core.stored = perDevice;
      await qc.refetchQueries({ queryKey: ["unifi"] });
      await waitFor(() =>
        expect(screen.getByRole("combobox", { name: "Destination firewall" })).toHaveTextContent("Enforce"),
      );
      expect(confirmSwitch()).not.toBeChecked();
      expect(document.querySelector("[data-unsaved]")).toBeNull();
    });

    it("keeps firewall settings nobody edited as they were saved, and names them", async () => {
      const { core } = policyCore();
      const newer = { ...monitored, on_full: "servfail" };
      await editScopeThenSaveOver(core, newer);
      expect(await screen.findByText(/Now saved: .*Monitor · Per device \(its known addresses\) · SERVFAIL when set is full/)).toBeInTheDocument();
      const overwrite = screen.getByRole("button", { name: "Save mine over it" });
      await waitFor(() => expect(overwrite).toBeEnabled());
      fireEvent.click(overwrite);
      expect(await screen.findByText("Network policy saved")).toBeInTheDocument();
      expect(core.stored).toEqual({ ...newer, granularity: "global" });
    });

    it("saves a scope chosen after DNS entries are turned on, whatever the policy held unseen", async () => {
      const { core } = policyCore();
      core.stored = { ...enforced, add_entries: false };
      renderLive("/networks/e1%3Alan/settings");
      fireEvent.click(await screen.findByRole("switch", { name: "Admit entries from DNS answers" }));
      expect(screen.getByRole("combobox", { name: "Firewall scope" })).toHaveTextContent("Everyone on the gateway");
      await selectChoice("Firewall scope", "Per device (its known addresses)");
      fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
      expect(await screen.findByText("Network policy saved")).toBeInTheDocument();
      expect(core.stored).toEqual({ ...enforced, granularity: "per_device" });
    });

    it("keeps a firewall setting saved elsewhere next to an edit of another one", async () => {
      const { core } = policyCore();
      core.stored = monitored;
      renderLive("/networks/e1%3Alan/settings");
      await screen.findByRole("combobox", { name: "Firewall scope" });
      await selectChoice("Firewall scope", "Everyone on the gateway");
      core.stored = { ...monitored, on_full: "servfail" };
      fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
      const overwrite = await screen.findByRole("button", { name: "Save mine over it" });
      await waitFor(() => expect(overwrite).toBeEnabled());
      fireEvent.click(overwrite);
      expect(await screen.findByText("Network policy saved")).toBeInTheDocument();
      expect(core.stored).toEqual({ ...monitored, granularity: "global", on_full: "servfail" });
    });

    it("takes no edit while Reload is reading, as it would be dropped", async () => {
      const { core } = policyCore();
      await editScopeThenSaveOver(core);
      const reload = screen.getByRole("button", { name: "Reload" });
      await waitFor(() => expect(reload).toBeEnabled());
      const read = deferred<undefined>();
      core.read = read.promise;
      fireEvent.click(reload);
      await waitFor(() => expect(screen.getByRole("combobox", { name: "Destination firewall" })).toBeDisabled());
      read.resolve(undefined);
      await waitFor(() => expect(screen.getByRole("combobox", { name: "Destination firewall" })).toBeEnabled());
      expect(screen.getByRole("combobox", { name: "Firewall scope" })).toHaveTextContent("Per device (its known addresses)");
    });

    it("shows the saved policy at once, before the next read", async () => {
      const { core } = policyCore();
      core.stored = monitored;
      renderLive("/networks/e1%3Alan/settings");
      await screen.findByRole("combobox", { name: "Firewall scope" });
      await selectChoice("Firewall scope", "Everyone on the gateway");
      core.readFails = true;
      fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
      expect(await screen.findByText("Network policy saved")).toBeInTheDocument();
      expect(screen.getByRole("combobox", { name: "Firewall scope" })).toHaveTextContent("Everyone on the gateway");
    });

    it("drops the draft on Reload, and only once the newer policy is read", async () => {
      const { core, puts } = policyCore();
      await editScopeThenSaveOver(core);
      const reload = screen.getByRole("button", { name: "Reload" });
      await waitFor(() => expect(reload).toBeEnabled());

      core.readFails = true;
      fireEvent.click(reload);
      expect(await screen.findByText(/Could not reload/)).toBeInTheDocument();
      expect(screen.getByRole("combobox", { name: "Firewall scope" })).toHaveTextContent("Everyone on the gateway");
      expect(screen.getByRole("button", { name: "Save mine over it" })).toBeDisabled();

      core.readFails = false;
      fireEvent.click(screen.getByRole("button", { name: "Reload" }));
      await waitFor(() => expect(screen.queryByText("Network policy changed elsewhere")).not.toBeInTheDocument());
      expect(screen.getByRole("combobox", { name: "Firewall scope" })).toHaveTextContent("Per device (its known addresses)");
      expect(screen.getByRole("combobox", { name: "Destination firewall" })).toHaveTextContent("Enforce");
      expect(puts()).toHaveLength(1);
    });

    it("drops a draft that was changed back, so the next edit starts from the policy saved now", async () => {
      const { core, puts } = policyCore();
      core.stored = monitored;
      const { qc } = renderLive("/networks/e1%3Alan/settings");
      await screen.findByRole("combobox", { name: "Firewall scope" });
      await selectChoice("Firewall scope", "Everyone on the gateway");
      await selectChoice("Firewall scope", "Per device (its known addresses)");
      expect(document.querySelector("[data-unsaved]")).toBeNull();

      core.stored = perDevice;
      await qc.refetchQueries({ queryKey: ["unifi"] });
      await waitFor(() =>
        expect(screen.getByRole("combobox", { name: "Destination firewall" })).toHaveTextContent("Enforce"),
      );
      await selectChoice("Firewall scope", "Everyone on the gateway");
      fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
      expect(await screen.findByText("Network policy saved")).toBeInTheDocument();
      expect(puts()).toEqual([
        { edge: "e1", generation: "g1", base: perDevice, policy: enforced },
      ]);
    });

    it("refuses to confirm a suspended policy that is no longer the one shown", async () => {
      const { core } = policyCore({ suspended: "Confirmed under another controller." });
      core.stored = enforced;
      renderLive("/networks/e1%3Alan/settings");
      const confirm = await screen.findByRole("button", { name: "Confirm policy" });
      const newer = { ...enforced, on_full: "servfail" };
      core.stored = newer;
      fireEvent.click(confirm);
      expect(await screen.findByText("This network's policy changed.")).toBeInTheDocument();
      expect(core.stored).toEqual(newer);
      expect(screen.queryByText("Network policy changed elsewhere")).not.toBeInTheDocument();
      await waitFor(() =>
        expect(screen.getByRole("combobox", { name: "When set is full" })).toHaveTextContent("Return SERVFAIL"),
      );
    });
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
    await toggleAdditional("Kids Strict");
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
    await waitFor(() => expect(additionalPicker()).toHaveTextContent("Kids Strict"));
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
              site: { freshness: "fresh", clients_left_out: 0 },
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
    expect(
      screen.getAllByText("Kids Strict").map((el) => el.closest(".profile-names")?.parentElement?.textContent),
    ).toContain("Kids Strict (Confirmation required)");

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
      policy: { network: "lan", destination: "monitor" },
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
    const waiting = (await screen.findByText("Loading network assignments…")).closest("output");
    expect(waiting).toHaveClass("loading-fields");
    expect(waiting).toHaveAttribute("data-settings-loading", "true");
    expect(screen.queryByRole("button", { name: "Preview changes" })).not.toBeInTheDocument();

    // Resolve bindings with an orphaned additional binding and no primary.
    releaseBindings([
      makeBinding({ id: "b-orphan", profile: "kids", additional: true, state: "needs_network_profile" }),
    ]);

    await openAdditional(inactiveLabel);
    const saved = await screen.findByRole("option", { name: /Kids Strict/i, selected: true });
    expect(saved).toHaveTextContent("Needs default profile");
    expect(document.querySelector("[data-unsaved]")).toBeNull();
    expect(screen.getByRole("button", { name: "Preview changes" })).toBeDisabled();

    // Explicit removal marks unsaved and previews deleting only b-orphan.
    fireEvent.click(saved);
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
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
    let bindings = [
      makeBinding({ id: "b-orphan", profile: "kids", additional: true, state: "needs_network_profile" }),
      makeBinding({ id: "b-work", profile: "work", additional: true, state: "needs_network_profile" }),
    ];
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

    // Remove one orphaned profile, leaving a draft that keeps the other.
    await openAdditional(inactiveLabel);
    fireEvent.click(await screen.findByRole("option", { name: /Work DNS/i, selected: true }));
    expect(screen.getByRole("option", { name: /Kids Strict/i, selected: true })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Done" }));

    // A default profile is assigned elsewhere: the draft keeps it and still removes only the unchecked profile.
    bindings = [
      makeBinding({ id: "b1", profile: "home" }),
      makeBinding({ id: "b-orphan", profile: "kids", additional: true }),
      makeBinding({ id: "b-work", profile: "work", additional: true }),
    ];
    await qc.invalidateQueries({ queryKey: ["unifi"] });
    await waitFor(() => expect(screen.getByRole("combobox", { name: "Default profile" })).toHaveTextContent("Home Safe"));
    expect(additionalPicker()).toHaveTextContent("Kids Strict");
    expect(additionalPicker()).not.toHaveTextContent("Work DNS");
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    await screen.findByText(/Preview ready/);
    expect(api.calls.findLast((c) => c.path === "/unifi/preview")?.body).toEqual({ upsert: [], delete: ["b-work"] });

    // Unmanaged removes every additional profile with the default, whichever were unchecked.
    await selectChoice("Default profile", "Unmanaged (no network profile)");
    expect(await screen.findByText("Removing network profile assignment")).toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: inactiveLabel })).not.toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: additionalLabel })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    await screen.findByText(/Preview ready/);
    expect(api.calls.findLast((c) => c.path === "/unifi/preview")?.body).toEqual({
      upsert: [],
      delete: ["b-orphan", "b-work", "b1"],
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
    await openAdditional(inactiveLabel);
    const saved = await screen.findByRole("option", { name: /kids/i, selected: true });
    expect(saved).not.toHaveTextContent("missing profile");
    expect(screen.getByRole("option", { name: /work/i, selected: true })).toBeInTheDocument();

    // Removing one orphaned profile leaves the other selected.
    fireEvent.click(saved);
    expect(screen.getByRole("option", { name: /work/i, selected: true })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    await screen.findByText(/Preview ready/);
    expect(api.calls.find((c) => c.path === "/unifi/preview")?.body).toEqual({
      upsert: [],
      delete: ["b-orphan"],
    });
  });
});
