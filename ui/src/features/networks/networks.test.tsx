// Networks (decision record 0220, "Networks"): the list with the built-in networks marked and
// what uses each, a network's page and its form, and the network picker where a list of networks
// is asked for: chips with ×, a searchable dialog with the built-in networks, the admin's, client
// entries where the field takes them, and a network made in place that is then chosen.
import { afterEach, describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import fixtures from "@/test/fixtures/core.json";
import { T, entityStore, page, type Rec } from "@/test/helpers";
import { mockApi, mutations } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { clearFollows } from "@/features/rollout/follow";
import type { EdgeView, NetworkDef, ProfileDef, Settings } from "@/api/types";
import { clientSummary, entrySummary, expandSources, isEveryone, networkUsers, networksWithMacs, normalizeEntry, orderNetworks } from "./model";

afterEach(() => clearFollows());

const fx = fixtures as unknown as Record<string, Rec & { items: Rec[] }>;
const BUILT_IN = fx["/networks"]!.items as unknown as NetworkDef[];
const HOME: NetworkDef = { id: "home-lan", name: "Home LAN", entries: ["192.168.1.0/24", "fd00:1::/64"], system: false };
const IOT: NetworkDef = { id: "iot", name: "IoT devices", entries: ["192.168.40.0/24", "a4:83:e7:01:02:03", "d2:5f:11:aa:bb:cc"], system: false };
const DEFAULT = fx["/profiles"]!.items[0]!;
const KIDS: Rec = { ...DEFAULT, id: "kids", name: "Kids", admitted_sources: [{ network: "home-lan" }] };
const CLIENTS = [{ name: "emma-tablet", macs: ["3c:22:fb:10:20:30"], source_ips: ["192.168.1.140"], profile: "kids", tags: [], position: 0 }];

/** Core with the built-in networks, Home LAN and IoT devices, and a Kids profile that admits Home LAN. */
function core(profiles: Rec[] = [DEFAULT, KIDS]) {
  const networks = entityStore("networks", [...BUILT_IN, HOME, IOT]);
  const store = entityStore("profiles", profiles);
  const api = mockApi([...networks.routes, ...store.routes, { method: "GET", path: "/clients", body: page(CLIENTS) }]);
  return { ...api, networks, profiles: store };
}

describe("networks (unit)", () => {
  const nets = [...BUILT_IN, HOME, IOT];
  it("expands references as core does for the edge: entries and client names in order, each once, nothing for a name of nothing", () => {
    const clients = [{ name: "emma-tablet" }];
    expect(expandSources([{ network: "home-lan" }, { client: "emma-tablet" }, { network: "home-lan" }, { client: "gone" }, { network: "gone" }], nets, clients)).toEqual(["192.168.1.0/24", "fd00:1::/64", "emma-tablet"]);
    expect(expandSources([{ network: "everyone" }], nets, [])).toEqual(["0.0.0.0/0", "::/0"]);
  });

  it("says a network's entries in a few words, and a client entry's", () => {
    expect(entrySummary(HOME.entries)).toBe("192.168.1.0/24, fd00:1::/64");
    expect(entrySummary(IOT.entries)).toBe("192.168.40.0/24, 2 MAC addresses");
    expect(entrySummary(["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"])).toBe("10.0.0.1, 10.0.0.2, 2 more ranges");
    expect(clientSummary({ name: "x", macs: ["aa:bb:cc:dd:ee:ff"], source_ips: ["10.0.0.1", "10.0.0.2"] })).toBe("Client entry · 2 addresses, 1 MAC");
    expect(normalizeEntry(" AA-BB-CC-DD-EE-01 ")).toBe("aa:bb:cc:dd:ee:01");
    expect(orderNetworks([IOT, ...BUILT_IN, HOME]).map((n) => n.id)).toEqual(["everyone", "private", "this-machine", "home-lan", "iot"]);
    expect(isEveryone([{ network: "everyone" }])).toBe(true);
    expect(isEveryone([{ network: "everyone" }, { client: "x" }])).toBe(false);
    expect(networksWithMacs([{ network: "iot" }, { network: "home-lan" }], nets).map((n) => n.id)).toEqual(["iot"]);
  });

  it("names what uses a network: profiles, edges' firewalls and Settings' allow lists", () => {
    const profiles = [{ id: "kids", name: "Kids", admitted_sources: [{ network: "iot" }] }] as ProfileDef[];
    const edges = [{ id: "e1", name: "Home gateway", firewall: { interfaces: [], always_reachable: [], exempt_sources: [{ network: "iot" }], ack_wait_ms: 20 } }] as unknown as EdgeView[];
    const settings = { metrics: { allow_networks: [{ network: "iot" }] } } as Settings;
    expect(networkUsers("iot", profiles, edges, settings).map((u) => [u.kind, u.label, u.effect])).toEqual([
      ["Profile", "Kids", "admits it"],
      ["Edge", "Home gateway", "its firewall does not check its devices"],
      ["Setting", "Who may read the metrics export", "allows it"],
    ]);
    expect(networkUsers("home-lan", profiles, edges, settings)).toEqual([]);
  });
});

describe("the Networks page", () => {
  it("lists every network with its entries in brief and what uses it, the built-in ones marked", async () => {
    core();
    renderApp("/networks");
    const table = await screen.findByRole("table", { name: "Networks" }, T);
    const row = (name: string) => within(table).getByRole("link", { name }).closest("tr") as HTMLElement;
    expect(within(row("Everyone")).getByText("Built in")).toBeInTheDocument();
    expect(within(row("Everyone")).getByText("0.0.0.0/0, ::/0")).toBeInTheDocument();
    expect(within(row("Home LAN")).queryByText("Built in")).toBeNull();
    expect(within(row("IoT devices")).getByText("192.168.40.0/24, 2 MAC addresses")).toBeInTheDocument();
    expect(within(row("IoT devices")).getByText("3")).toBeInTheDocument();
    // Home LAN is admitted by Kids; the default profile admits Everyone.
    await waitFor(() => expect(within(row("Home LAN")).getByRole("link", { name: /Kids/ })).toHaveAttribute("href", "/profiles/kids"), T);
    expect(within(row("Everyone")).getByRole("link", { name: /Default/ })).toHaveAttribute("href", "/profiles/default");
    // The web port's lists name Everyone by default.
    expect(within(row("Everyone")).getByRole("link", { name: /who may open this page/ })).toBeInTheDocument();
    expect(within(row("IoT devices")).getByText("Not used")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "New network" })).toHaveAttribute("href", "/new/network");
  });

  it("a built-in network is shown read-only, with nothing to save or delete", async () => {
    core();
    renderApp("/networks/private");
    const panel = await screen.findByRole("list", { name: "Addresses of Private networks" }, T);
    for (const e of ["10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "fe80::/10"]) expect(within(panel).getByText(e)).toBeInTheDocument();
    expect(screen.queryByRole("form")).toBeNull();
    expect(screen.queryByRole("button", { name: /Delete network/ })).toBeNull();
  });

  it("makes a network with MAC addresses in core's form, and names its problems before sending anything", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    const { router } = renderApp("/new/network");
    const form = await screen.findByRole("form", { name: "New network" }, T);
    await user.click(within(form).getByRole("button", { name: "Create network" }));
    expect(await within(form).findByText("Give the network a name: pickers list it by this.")).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.type(within(form).getByLabelText("Name"), "Guest Wi-Fi");
    expect(within(form).getByLabelText("Id")).toHaveValue("guest-wi-fi");
    await user.type(within(form).getByLabelText("Addresses"), "192.168.20.0/24,A4-83-E7-12-9B-01,nope,");
    expect(within(form).getByText(/Not an address, an address range or a MAC address: nope/)).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Remove nope" }));
    await user.click(within(form).getByRole("button", { name: "Create network" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "POST", path: "/networks", body: { id: "guest-wi-fi", name: "Guest Wi-Fi", entries: ["192.168.20.0/24", "a4:83:e7:12:9b:01"] } });
    await waitFor(() => expect(router.state.location.pathname).toBe("/networks/guest-wi-fi"), T);
  });

  it("keeps a saved network on screen while its read is late, and a second edit is not taken for a change made elsewhere (#146)", async () => {
    const user = userEvent.setup();
    const networks = entityStore("networks", [...BUILT_IN, HOME, IOT]);
    const store = entityStore("profiles", [DEFAULT, KIDS]);
    // After the save, the network's read is held back until the test lets it through.
    let release: () => void = () => undefined;
    const late = new Promise<void>((r) => (release = r));
    const saved = () => mutations(api.calls).length > 0;
    const api = mockApi([
      { method: "GET", path: "/networks/home-lan", pure: true, body: async () => (saved() ? late.then(() => networks.get("home-lan")) : networks.get("home-lan")) },
      ...networks.routes,
      ...store.routes,
      { method: "GET", path: "/clients", body: page(CLIENTS) },
    ]);
    renderApp("/networks/home-lan");
    const form = await screen.findByRole("form", { name: "Edit network" }, T);
    const name = within(form).getByLabelText("Name");
    await user.clear(name);
    await user.type(name, "Home");
    await user.click(within(form).getByRole("button", { name: "Save network" }));
    await waitFor(() => expect(mutations(api.calls)).toHaveLength(1), T);
    expect(name).toHaveValue("Home");
    // The save ends once the network is read again: a save of a second edit is checked against what this one saved.
    expect(within(form).getByRole("button", { name: "Saving…" })).toBeDisabled();
    await user.type(name, " net");
    release();
    await waitFor(() => expect(within(form).getByRole("button", { name: "Save network" })).toBeEnabled(), T);
    expect(name).toHaveValue("Home net");
    expect(within(form).queryByText(/changed elsewhere/)).toBeNull();
    await user.click(within(form).getByRole("button", { name: "Save network" }));
    await waitFor(() => expect(mutations(api.calls)).toHaveLength(2), T);
    expect(mutations(api.calls)[1]).toMatchObject({ method: "PUT", body: { name: "Home net" } });
    expect(within(form).queryByText(/changed elsewhere/)).toBeNull();
  });

  it("takes the saved network as core stores it when its read arrives during the save, so the next save is not refused (#146)", async () => {
    const user = userEvent.setup();
    const networks = entityStore("networks", [...BUILT_IN, HOME, IOT]);
    const store = entityStore("profiles", [DEFAULT, KIDS]);
    // After the save, the list of networks is held back; the network's own read is not.
    let release: () => void = () => undefined;
    const late = new Promise<void>((r) => (release = r));
    const api = mockApi([
      { method: "GET", path: "/networks", pure: true, body: async () => (mutations(api.calls).length === 1 ? late.then(() => page(networks.list())) : page(networks.list())) },
      ...networks.routes,
      ...store.routes,
      { method: "GET", path: "/clients", body: page(CLIENTS) },
    ]);
    renderApp("/networks/home-lan");
    const form = await screen.findByRole("form", { name: "Edit network" }, T);
    const name = within(form).getByLabelText("Name");
    await user.clear(name);
    await user.type(name, "Home ");
    await user.click(within(form).getByRole("button", { name: "Save network" }));
    await waitFor(() => expect(mutations(api.calls)).toHaveLength(1), T);
    await waitFor(() => expect(api.calls.filter((c) => c.method === "GET" && c.path === "/networks/home-lan").length).toBeGreaterThan(2), T);
    await new Promise((r) => setTimeout(r, 50));
    release();
    await waitFor(() => expect(within(form).getByRole("button", { name: "Save network" })).toBeEnabled(), T);
    await waitFor(() => expect(name).toHaveValue("Home"), T);
    await user.type(name, " net");
    await user.click(within(form).getByRole("button", { name: "Save network" }));
    await waitFor(() => expect(mutations(api.calls)).toHaveLength(2), T);
    expect(mutations(api.calls)[1]).toMatchObject({ method: "PUT", body: { name: "Home net" } });
    expect(within(form).queryByText(/changed elsewhere/)).toBeNull();
  });

  it("a network in use says what uses it and is not deleted", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/networks/home-lan");
    const used = await screen.findByRole("list", { name: "What uses it" }, T);
    expect(within(used).getByRole("link", { name: "Kids" })).toHaveAttribute("href", "/profiles/kids");
    await user.click(screen.getByRole("button", { name: "Delete network" }));
    expect(await screen.findByText(/The network Home LAN is in use and cannot be deleted yet/)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
  });
});

describe("the network picker", () => {
  const open = async (user: ReturnType<typeof userEvent.setup>) => {
    renderApp("/profiles/default?tab=settings");
    await screen.findByLabelText("Name", undefined, T);
    await user.click(screen.getByRole("button", { name: /^Admitted sources/, expanded: false }));
    return screen.getByRole("button", { name: "Add to Admitted sources" }).closest("[data-slot=field]") as HTMLElement;
  };

  it("shows the profile's admitted sources as chips, Everyone by default, and saves references", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    const field = await open(user);
    const chosen = within(field).getByRole("list", { name: "Chosen" });
    expect(within(chosen).getByText("Everyone")).toBeInTheDocument();
    await user.click(within(field).getByRole("button", { name: "Add to Admitted sources" }));
    const dialog = await screen.findByRole("dialog", { name: "Admit networks and clients" }, T);
    // Three lists: the built-in networks, the admin's and the client entries.
    for (const g of ["Built-in networks", "Your networks", "Clients"]) expect(within(dialog).getByRole("list", { name: g })).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: /Everyone/, pressed: true })).toBeInTheDocument();
    expect(within(within(dialog).getByRole("list", { name: "Clients" })).getByText("Client entry · 1 address, 1 MAC")).toBeInTheDocument();
    // A search narrows every group.
    await user.type(within(dialog).getByRole("textbox", { name: "Search networks and clients" }), "192.168.40");
    expect(within(dialog).queryByRole("list", { name: "Built-in networks" })).toBeNull();
    await user.click(within(dialog).getByRole("button", { name: /IoT devices/ }));
    await user.clear(within(dialog).getByRole("textbox", { name: "Search networks and clients" }));
    await user.click(within(dialog).getByRole("button", { name: /emma-tablet/ }));
    await user.click(within(dialog).getByRole("button", { name: /Everyone/ }));
    await user.click(within(dialog).getByRole("button", { name: "Done" }));
    expect(within(chosen).queryByText("Everyone")).toBeNull();
    expect(within(chosen).getByText("IoT devices")).toBeInTheDocument();
    await user.click(within(chosen).getByRole("button", { name: "Remove emma-tablet" }));
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/profiles/default", body: { admitted_sources: [{ network: "iot" }] } });
  });

  it("makes a new network in place, and it is chosen", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    const field = await open(user);
    await user.click(within(field).getByRole("button", { name: "Add to Admitted sources" }));
    const dialog = await screen.findByRole("dialog", { name: "Admit networks and clients" }, T);
    await user.click(within(dialog).getByRole("button", { name: /New network/ }));
    const made = await screen.findByRole("dialog", { name: "New network" }, T);
    await user.type(within(made).getByLabelText("Name"), "Guest Wi-Fi");
    await user.type(within(made).getByLabelText("Addresses"), "192.168.20.0/24,");
    await user.click(within(made).getByRole("button", { name: "Create and add" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "POST", path: "/networks", body: { id: "guest-wi-fi", entries: ["192.168.20.0/24"] } });
    const back = await screen.findByRole("dialog", { name: "Admit networks and clients" }, T);
    await waitFor(() => expect(within(back).getByRole("button", { name: /Guest Wi-Fi/, pressed: true })).toBeInTheDocument(), T);
    await user.click(within(back).getByRole("button", { name: "Done" }));
    expect(within(within(field).getByRole("list", { name: "Chosen" })).getByText("Guest Wi-Fi")).toBeInTheDocument();
  });

  it("an empty metrics allow list reads that the export is off", async () => {
    core();
    renderApp("/settings?tab=web");
    const other = await screen.findByRole("button", { name: /^Other services/, expanded: false }, T);
    await userEvent.setup().click(other);
    const field = (label: string) => screen.getByRole("button", { name: `Add to ${label}` }).closest("[data-slot=field]") as HTMLElement;
    expect(within(field("Who may read the metrics export")).getByText("Nobody: the export is off")).toBeInTheDocument();
    expect(within(field("Who may open this page")).getByText("Everyone")).toBeInTheDocument();
  });
});
