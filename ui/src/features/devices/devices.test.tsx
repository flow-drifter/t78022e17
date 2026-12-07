// Devices (DESIGN §9 journey 2: "a device's effective protection, and changing it with the impact
// shown"): the seen devices with the profile each gets and why, the device page, the client entry
// form with who it reaches, the default profile, a profile's devices, and the change's way to the
// edges. Against core's captured answers (test/core-w5.ts) with a small client list of its own.
import { afterEach, describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import fixtures from "@/test/fixtures/core.json";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { protectionAnswer } from "@/test/devices";
import { W5 } from "@/test/core-w5";
import { clearFollows, startFollow, useFollow } from "@/features/rollout/follow";
import { fetchAllSeenDevices, isDeviceListPartial } from "./devices-page";

const T = { timeout: 8000 };
// A followed change is kept across pages: not across tests.
afterEach(() => clearFollows());
type Rec = Record<string, unknown>;
const fx = fixtures as unknown as Record<string, Rec & { items: Rec[] }>;
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const mutations = (calls: Call[]) => calls.filter((c) => c.method !== "GET");

const DEFAULT = fx["/profiles"]!.items[0];
const P1 = { ...DEFAULT, id: "p1", name: "Kids", block: ["block-common"], trial_bundles: ["warn-common"], query_log: "blocked_and_problems" };
const EDGE = "e-cacc845b";
const STATUS = fx[`/edges/${EDGE}/status`] as unknown as Rec & { named: Rec[] };

/** A core with two client entries: `tablet` (by MAC, profile p1) and `lan` (one address, no profile). */
function core(extra: Route[] = []) {
  let clients: Rec[] = [
    { name: "tablet", macs: ["02:11:22:33:44:55"], source_ips: [], profile: "p1", tags: ["kids"], position: 0 },
    { name: "lan", macs: [], source_ips: ["192.0.2.12/32"], profile: null, tags: [], position: 1 },
  ];
  let config = "config-1";
  const page = (items: unknown[]) => ({ items, next_cursor: null });
  return mockApi([
    ...extra,
    { method: "GET", path: "/clients", pure: true, body: () => page(clients) },
    { method: "GET", path: /^\/clients\/[^/]+$/, body: (c: Call) => clients.find((x) => x.name === decodeURIComponent(c.path.split("/")[2] ?? "")) },
    {
      method: "PUT",
      path: /^\/clients\/(tablet|lan)$/,
      body: (c: Call) => {
        clients = clients.map((x) => (x.name === c.path.split("/")[2] ? (c.body as Rec) : x));
        config = "config-2";
        return { id: (c.body as Rec).name, entity: c.body, warnings: [] };
      },
    },
    {
      method: "POST",
      path: "/clients",
      body: (c: Call) => {
        clients = [...clients, { ...(c.body as Rec), position: clients.length }];
        config = "config-2";
        return { id: (c.body as Rec).name, entity: c.body, warnings: [] };
      },
    },
    { method: "PUT", path: "/clients/order", body: { id: "", entity: null, warnings: [] } },
    { method: "GET", path: "/profiles", body: page([DEFAULT, P1]) },
    { method: "GET", path: "/profiles/p1", body: P1 },
    // The edge is offline: core names a new configuration after a change, the edge has not applied it.
    { method: "GET", path: `/edges/${EDGE}/status`, body: () => ({ ...STATUS, named: STATUS.named.map((n) => (n.kind === "config" ? { ...n, id: config, active_at: null } : n)) }) },
  ]);
}

const row = (table: HTMLElement, device: string) => within(table).getByRole("link", { name: device }).closest("tr")!;

describe("seen devices", () => {
  it("shows the previous range profile when an edit might start naming a device by MAC", async () => {
    const user = userEvent.setup();
    const edited = { name: "edited", macs: ["02:00:01:00:00:01"], source_ips: [], profile: "default", tags: [], position: 0 };
    const lan = { name: "lan", macs: [], source_ips: ["10.1.2.0/24"], profile: "p1", tags: [], position: 1 };
    const seen = {
      key: "lan", name: "lan", client: "lan", mac: null, macs: [], addresses: ["10.1.2.3"], dhcp_name: null,
      edge: EDGE, queries: 1, blocked: 0, last_seen: "2026-11-25T01:18:20Z",
      configured: { profile: "p1", reason: "client_range", client: "lan" },
    };
    core([
      { method: "GET", path: "/clients", pure: true, body: { items: [edited, lan], next_cursor: null } },
      { method: "GET", path: "/clients/edited", body: edited },
      { method: "GET", path: "/devices", body: { items: [seen], total: 1, complete: true, next_cursor: null } },
    ]);
    renderApp("/clients/edited");
    const macs = await screen.findByLabelText("MAC addresses", undefined, T);
    const form = macs.closest("form")!;
    await user.type(macs, "02:00:01:00:00:00{Enter}");
    await user.click(within(form).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }));
    const impact = form.querySelector("[data-slot=impact]");
    await waitFor(() => expect(impact).toHaveTextContent("lan gets profile p1 either way"), T);
    expect(impact).toHaveTextContent("Before this change: p1 (from lan)");
  });

  it("lists each device with the profile it gets and how: a client entry, or the default", async () => {
    core();
    renderApp("/devices");
    const table = await screen.findByRole("table", { name: "Seen devices" }, T);
    const tablet = within(table)
      .getAllByRole("link", { name: "tablet" })
      .find((a) => a.getAttribute("href") === "/devices/tablet")!
      .closest("tr")!;
    await waitFor(() => expect(within(tablet).getByRole("link", { name: "Profile: p1" })).toHaveAttribute("href", "/profiles/p1"), T);
    expect(tablet).toHaveTextContent("from the client entry tablet");
    expect(within(tablet).getByText("client")).toBeInTheDocument();
    expect(within(tablet).getByText("8")).toBeInTheDocument();
    // A client-named device shows its entry's MAC, with the private-MAC mark.
    expect(within(tablet).getByText("02:11:22:33:44:55")).toBeInTheDocument();
    expect(within(tablet).getByText("private MAC")).toBeInTheDocument();
    expect(within(tablet).queryByRole("link", { name: /as a client/ })).toBeNull();
    // An entry that only names its devices leaves them on the default profile; `laptop` was keyed
    // by client name "laptop" in the retained log, which differs from its current range owner `lan`.
    const laptop = row(table, "laptop");
    expect(within(laptop).getByRole("link", { name: "Profile: default" })).toBeInTheDocument();
    expect(laptop).toHaveTextContent("the default profile");
    expect(laptop).toHaveTextContent("its last queries were logged as client laptop");
    expect(within(laptop).getByText("client")).toBeInTheDocument();
    // MAC-keyed device `02:aa:bb:cc:dd:01`: its retained key is a MAC (not client "tablet"), so
    // even when core's derived `Device.client` carried "tablet", the UI must NOT falsely claim
    // its queries were logged as client tablet.
    const second = within(table)
      .getAllByRole("link", { name: "tablet" })
      .find((a) => a.getAttribute("href") !== "/devices/tablet")!
      .closest("tr")!;
    expect(within(second).getByRole("link", { name: "Profile: default" })).toBeInTheDocument();
    expect(second.textContent).not.toContain("its last queries were logged as client tablet");
    // No entry: the default profile, and the device can be added.
    const byAddress = row(table, "192.0.2.11");
    expect(within(byAddress).getByRole("link", { name: "Profile: default" })).toBeInTheDocument();
    expect(within(byAddress).getByRole("link", { name: "Add 192.0.2.11 as a client" })).toHaveAttribute("href", "/new/client?device=192.0.2.11");
    // A MAC logged at an address-keyed device's address may be another device's: shown as such.
    expect(within(byAddress).getByText("seen at its address")).toBeInTheDocument();
  });

  it("says the profile is not known while the client list is unread, never a guess", async () => {
    core([{ method: "GET", path: "/clients", status: 500, body: { error: { code: "internal", message: "boom" } } }]);
    renderApp("/devices");
    const table = await screen.findByRole("table", { name: "Seen devices" }, T);
    expect(within(row(table, "laptop")).getByText("Not known yet")).toBeInTheDocument();
  });

  it("sends an old clients link to Devices", async () => {
    core();
    const { router } = renderApp("/clients");
    expect(await screen.findByRole("heading", { level: 1, name: "Devices" }, T)).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/devices");
  });
});

describe("a new client from a seen device", () => {
  it("starts from an address-keyed device by its addresses, never the MAC logged there, and says who it reaches", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    const { router } = renderApp("/new/client?device=192.0.2.11");
    const form = await screen.findByRole("form", { name: "New client" }, T);
    expect(within(form).getAllByText("192.0.2.11").length).toBeGreaterThan(0);
    // By its address: never the MAC logged there, which may be another device's (core c58ba80).
    expect(within(form).queryByText("02:aa:bb:cc:dd:02")).toBeNull();
    expect(screen.getByText(/pinned by its source addresses, because the edges did not identify it by a MAC address of its own/)).toBeInTheDocument();
    // Who the entry reaches, before it is saved: both devices seen at that address.
    await waitFor(() => expect(form.querySelector("[data-slot=impact]")).not.toBeNull(), T);
    const impact = form.querySelector("[data-slot=impact]") as HTMLElement;
    expect(impact).toHaveTextContent("It names 2 seen devices: 02:aa:bb:cc:dd:02, 192.0.2.11.");
    expect(impact).toHaveTextContent("It assigns no profile, so they get the default profile (default).");
    await user.type(within(form).getByLabelText("Name"), "printer");
    await user.click(within(form).getByRole("button", { name: "Create client" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/clients/printer"), T);
    const post = mutations(calls).find((c) => c.method === "POST")!;
    expect(post.body).toMatchObject({ name: "printer", macs: [], source_ips: ["192.0.2.11"] });
    // The change's way to the edges, on the entry's page: saved, published to the offline edge, not applied.
    const rollout = await screen.findByRole("list", { name: "Delivery to edges" }, T);
    expect(within(rollout).getByText("Saved").closest("li")).toHaveAttribute("data-state", "done");
    await waitFor(() => expect(within(rollout).getByText("Published").closest("li")).toHaveAttribute("data-state", "done"), T);
    expect(within(rollout).getByText("Applied").closest("li")).toHaveAttribute("data-state", "waiting");
    const edges = screen.getByRole("list", { name: "Edges" });
    expect(within(edges).getByText("Offline, not applied yet")).toBeInTheDocument();
    expect(edges).toHaveTextContent(/Offline.*It applies this when it connects/);
  });

  it("does not send a name core reserves, and puts core's own reserved_id refusal on the name", async () => {
    const user = userEvent.setup();
    const reserved = { error: { code: "validation", message: "validation failed", issues: [{ severity: "error", entity: "client", id: "sequence", field: "name", code: "reserved_id", message: '"sequence" can\'t be used as the name of a client: the API uses /clients/sequence for something else' }] } };
    const { calls } = core([{ method: "POST", path: "/clients", refuses: true, body: (c: Call) => ((c.body as Rec).name === "sequence" ? reply(422, reserved) : { id: (c.body as Rec).name, entity: c.body, warnings: [] }) }]);
    renderApp("/new/client?device=192.0.2.11");
    const form = await screen.findByRole("form", { name: "New client" }, T);
    // "order" is the list's own address (PUT /clients/order): the form says so and asks core nothing.
    await user.type(within(form).getByLabelText("Name"), "order");
    await user.click(within(form).getByRole("button", { name: "Create client" }));
    expect(await within(form).findByText("An entry cannot be named order: core keeps that name for the order of the list. Choose another.", { selector: "p[role=alert]" }, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    // A name a later core reserves is refused by core, and its reason lands on the same field.
    await user.clear(within(form).getByLabelText("Name"));
    await user.type(within(form).getByLabelText("Name"), "sequence");
    await user.click(within(form).getByRole("button", { name: "Create client" }));
    expect(await within(form).findByText(/"sequence" can't be used as the name of a client/, { selector: "p[role=alert]" }, T)).toBeInTheDocument();
    expect(within(form).getByLabelText("Name")).toHaveValue("sequence");
  });

  it("starts from a MAC-keyed device by its MAC alone", async () => {
    core();
    renderApp("/new/client?device=02%3Aaa%3Abb%3Acc%3Add%3A02");
    const form = await screen.findByRole("form", { name: "New client" }, T);
    expect(within(form).getAllByText("02:aa:bb:cc:dd:02").length).toBeGreaterThan(0);
    // Its MAC alone: the address it was seen at stays out (another device may use it).
    expect(within(form).queryByText("192.0.2.11")).toBeNull();
    expect(screen.getByText(/pinned by its MAC address, which follows the device when its address changes/)).toBeInTheDocument();
  });

  it("offers a former client's device under its name, by its addresses", async () => {
    core([{ method: "GET", path: "/clients", body: { items: [], next_cursor: null } }]);
    renderApp("/new/client?device=laptop");
    const form = await screen.findByRole("form", { name: "New client" }, T);
    expect(within(form).getByLabelText("Name")).toHaveValue("laptop");
    expect(within(form).getAllByText("192.0.2.12").length).toBeGreaterThan(0);
  });

  it("asks before a link drops unsaved changes, and counts a tag typed but not added", async () => {
    const user = userEvent.setup();
    core();
    const { router } = renderApp("/new/client");
    const form = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(form).getByLabelText("Tags"), "kids");
    await user.click(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: "Feeds" }));
    await user.click(within(await screen.findByRole("alertdialog", { name: "Discard your changes?" }, T)).getByRole("button", { name: "Keep editing" }));
    expect(router.state.location.pathname).toBe("/new/client");
    // The question took the focus, so leaving the input added the tag.
    expect(within(screen.getByRole("form", { name: "New client" })).getByRole("button", { name: "Remove kids" })).toBeInTheDocument();
    await user.click(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: "Feeds" }));
    await user.click(within(await screen.findByRole("alertdialog", { name: "Discard your changes?" }, T)).getByRole("button", { name: "Discard" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/feeds"), T);
  });
});

describe("a device", () => {
  it("previews a pending client profile assignment without saving it", async () => {
    const user = userEvent.setup();
    const { calls } = core([{ method: "POST", path: "/preview", body: { name: "example.org", qtype: "A", source: { address: null, address_from: "unknown", mac_from: "unknown" }, before: {
      policy: { kind: "serving", configuration: "a", serving_configuration: "a", serving_heads: {}, applied_heads: {}, evaluated_heads: {}, confirmation: "unconfirmed", online: false, proposed_feed_runs: {} },
      selection: { profile: "p1", reason: "client_mac", client: "tablet" }, outcome: "unknown", response: {}, winning_rule: null,
      stages: [], providers: [], sample_returned: null, host_mapping_rewrites: false, grants: [], unknowns: [], notes: [],
    }, after: null } }]);
    renderApp("/devices/tablet");
    await user.click(await screen.findByLabelText("Profile assigned by the client entry tablet", undefined, T));
    await user.click(await screen.findByRole("option", { name: "Default (default)" }));
    const impact = document.querySelector("[data-slot=impact]") as HTMLElement;
    await user.click(within(impact).getByRole("button", { name: "Preview a query" }));
    const dialog = await screen.findByRole("dialog", { name: "Preview a query" });
    expect(within(dialog).getByLabelText("Compare with")).toHaveTextContent("Pending change");
    await user.click(within(dialog).getByRole("combobox", { name: "Edge" }));
    await user.click(await screen.findByRole("option", { name: /^gw / }));
    await user.type(within(dialog).getByLabelText("Name"), "example.org");
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    await waitFor(() => expect(calls.filter((c) => c.path === "/preview")).toHaveLength(1), T);
    const body = calls.find((c) => c.path === "/preview")!.body;
    expect(body).toMatchObject({ device: "tablet", edge: EDGE, after: "proposed", proposed_change: { kind: "client", op: "put", id: "tablet", body: { name: "tablet", profile: "default" } } });
    expect(body).not.toHaveProperty("profile");
    expect(mutations(calls).map((c) => c.path)).toEqual(["/preview"]);
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    expect(screen.getByRole("button", { name: "Save change" })).toBeVisible();
  });

  it("starts a fresh query preview after navigating to another device", async () => {
    const user = userEvent.setup();
    const { calls } = core([{ method: "POST", path: "/preview", body: {
      name: "first.example", qtype: "A", source: { address: "192.0.2.10", address_from: "last_seen", mac_from: "unknown" }, after: null, before: {
        policy: { kind: "serving", configuration: "a".repeat(64), serving_configuration: "a".repeat(64), serving_heads: {}, applied_heads: {}, evaluated_heads: {}, confirmation: "unconfirmed", online: false, proposed_feed_runs: {} },
        selection: { profile: "p1", reason: "default", client: null }, outcome: "answer", response: {}, winning_rule: null,
        stages: [], providers: [], sample_returned: null, host_mapping_rewrites: false, grants: [], unknowns: ["First device result"], notes: [],
      },
    } }]);
    const { router } = renderApp("/devices/tablet");
    await user.click(await screen.findByRole("button", { name: "Preview a query" }, T));
    let dialog = await screen.findByRole("dialog", { name: "Preview a query" });
    await user.click(within(dialog).getByRole("combobox", { name: "Edge" }));
    await user.click(await screen.findByRole("option", { name: /^gw / }));
    await user.type(within(dialog).getByLabelText("Name"), "first.example");
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    await within(dialog).findByText("First device result");
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    await act(() => router.navigate({ to: "/devices/$deviceKey", params: { deviceKey: "192.0.2.11" } }));
    await screen.findByRole("heading", { level: 1, name: "192.0.2.11" }, T);
    await user.click(screen.getByRole("button", { name: "Preview a query" }));
    dialog = await screen.findByRole("dialog", { name: "Preview a query" });
    expect(within(dialog).getByLabelText("Device")).toHaveValue("192.0.2.11");
    expect(within(dialog).getByLabelText("Name")).toHaveValue("");
    expect(within(dialog).queryByText("First device result")).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("combobox", { name: "Edge" }));
    await user.click(await screen.findByRole("option", { name: /^gw / }));
    await user.type(within(dialog).getByLabelText("Name"), "second.example");
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    await waitFor(() => expect(calls.filter((c) => c.path === "/preview")).toHaveLength(2), T);
    expect(calls.filter((c) => c.path === "/preview")[1]!.body).toMatchObject({ device: "192.0.2.11", name: "second.example" });
  });

  it("says which profile it gets and why, what the profile does, and what it asked for", async () => {
    const { calls } = core();
    renderApp("/devices/tablet");
    const protection = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(protection).toHaveTextContent("By the current configuration it gets the profile p1 because the client entry tablet, which lists its MAC address, assigns it."), T);
    // What its queries got and how the edge chose (core's records, A-4), beside what the configuration says.
    await waitFor(() => expect(protection.querySelector("[data-slot=observed]")).toHaveTextContent(/p1: \d+ quer(y|ies), last .* How: a client assigns it by mac\./), T);
    expect(within(protection).getByRole("link", { name: "Blocks: block-common" })).toHaveAttribute("href", "/bundles/block-common");
    expect(within(protection).getByText("Blocked and problem queries")).toBeInTheDocument();
    // A trial observes: marked so beside the bundle. Its link says which device the reader came from.
    expect(within(protection).getByText("Observing")).toBeInTheDocument();
    expect(within(protection).getByRole("link", { name: "Trial: warn-common" })).toHaveAttribute("href", "/profiles/p1/trials/warn-common?device=tablet");
    expect(protection).toHaveTextContent(/A listener endpoint that names a profile .* takes precedence/);
    // Its activity: 4 of 8 blocked, over one range for every panel.
    expect(await screen.findByText("50.0 %", undefined, T)).toBeInTheDocument();
    expect(Object.fromEntries(gets(calls, "/query-summary")[0]!.query)).toEqual({ device: "tablet", window: "24h", edge: "all" });
    const blocked = screen.getByRole("heading", { name: "Most blocked names" }).closest("section") as HTMLElement;
    const link = within(blocked).getByRole("link", { name: "ads.example" });
    expect(link.getAttribute("href")).toContain("/queries?");
    for (const part of ["range=24h", "device=tablet", "name=ads.example", "match=exact", "decision=block"]) expect(link.getAttribute("href")).toContain(part);
    expect(within(blocked).getAllByText("b1").length).toBeGreaterThan(0);
    const allows = screen.getByRole("list", { name: "Temporary allows" });
    expect(within(allows).getByText("ads.example")).toBeInTheDocument();
    expect(within(allows).getByText("dns")).toBeInTheDocument();
    expect(allows.closest("section")).toHaveTextContent(/as of each edge's last report/);
  });

  it("shows what a profile change does before it is saved, saves it on the entry, and follows it to the edges", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/devices/tablet");
    const select = await screen.findByLabelText("Profile assigned by the client entry tablet", undefined, T);
    await user.click(select);
    await user.click(await screen.findByRole("option", { name: "Default (default)" }));
    const impact = document.querySelector("[data-slot=impact]") as HTMLElement;
    expect(impact).toHaveTextContent("This device goes from profile p1 to profile default.");
    // The entry names another seen device (the tablet's second MAC), which changes with it.
    expect(impact).toHaveTextContent("The entry tablet names no other seen device.");
    expect(impact).toHaveTextContent(/an offline edge keeps the old one until it reconnects/);
    expect(mutations(calls)).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Save change" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/clients/tablet", body: { name: "tablet", profile: "default", macs: ["02:11:22:33:44:55"] } });
    const rollout = await screen.findByRole("list", { name: "Delivery to edges" }, T);
    await waitFor(() => expect(within(rollout).getByText("Published").closest("li")).toHaveAttribute("data-state", "done"), T);
    // The edge is offline: that is waited for and said, not shown as in progress.
    expect(within(rollout).getByText("Applied").closest("li")).toHaveAttribute("data-state", "waiting");
    expect(within(rollout).getByText("On 0 of 1 edge; waiting for 1 offline edge")).toBeInTheDocument();
    expect(screen.getByText("Offline, not applied yet")).toBeInTheDocument();
    // The outcome stays on the page.
    expect(document.querySelector("[data-slot=outcome]")).toHaveTextContent("Profile default assigned to the client entry tablet");
    await waitFor(() => expect(screen.getByRole("heading", { name: "Protection" }).closest("section")).toHaveTextContent("it gets the profile default because the client entry tablet"), T);
  });

  it("with no client entry follows the default profile, and offers an entry rather than a silent one", async () => {
    const observed = { profile: "p1", selected: "listener_endpoint", edge: EDGE, listener: "doh-lan", queries: 3, last_seen: "2026-11-23T10:00:00Z" };
    const fromRange = { ...observed, selected: "client_range", listener: "plain-53", queries: 1 };
    core([{ method: "GET", path: "/devices/192.0.2.11/protection", body: () => ({ ...(protectionAnswer("/devices/192.0.2.11/protection", () => undefined) as Rec), configured: { profile: "default", reason: "default", client: null }, observed: [observed, fromRange] }) }]);
    renderApp("/devices/192.0.2.11");
    const protection = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(protection).toHaveTextContent("By the current configuration it gets the profile default because it is the default profile: no client entry names this device."), T);
    // Its queries were answered under another profile: the difference is said, with the cause the records give.
    await waitFor(() => expect(protection.querySelector("[data-slot=observed]")).toHaveTextContent(/p1: 3 queries.* How: the listener's endpoint names it\.\s*That differs from the configuration because the device sent these queries to a listener endpoint that names its own profile\./), T);
    expect(within(protection).getByRole("link", { name: /Add a client entry for this device/ })).toHaveAttribute("href", "/new/client?device=192.0.2.11");
    expect(protection).toHaveTextContent("Selection can vary by source address or MAC.");
    expect(protection).not.toHaveTextContent("it changed after these queries");
    expect(screen.queryByLabelText(/Profile assigned by/)).toBeNull();
  });

  it("says when no profile applies, and when the device is not in the retained log", async () => {
    core([{ method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } }]);
    renderApp("/devices/10.9.9.9");
    expect(await screen.findByText("Not in the retained query log", undefined, T)).toBeInTheDocument();
    const protection = screen.getByRole("heading", { name: "Protection" }).closest("section") as HTMLElement;
    await waitFor(() => expect(protection).toHaveTextContent("No profile applies: no client entry names this device and no default profile is set. Its queries are refused."), T);
  });

  it("lists its temporary allows with their state, without repeating whose they are", async () => {
    core([{ method: "GET", path: "/query-summary", body: W5["/query-summary?device=tablet (revoked)"] }]);
    renderApp("/devices/tablet");
    const own = await screen.findByRole("list", { name: "Temporary allows" }, T);
    const item = within(own).getByText("ads.example").closest("li")!;
    expect(within(item).getByText("Revoked", { selector: "[data-slot=badge]" })).toBeInTheDocument();
    expect(item).not.toHaveTextContent("for tablet");
  });
});

describe("clients and the default profile", () => {
  it("opens a client entry on its own page, with who it reaches", async () => {
    core();
    renderApp("/clients/tablet");
    const form = await screen.findByRole("form", { name: "Edit client" }, T);
    expect(await screen.findByRole("heading", { level: 1, name: /Client tablet/ }, T)).toBeInTheDocument();
    await waitFor(() => expect(form.querySelector("[data-slot=impact]")).toHaveTextContent("It names 1 seen device: tablet."), T);
    expect(form.querySelector("[data-slot=impact]")).toHaveTextContent("Their queries get the profile p1.");
  });

  it("matches client impact previews to edge specificity, MAC precedence, fallthrough and strict prefix/MAC parsing", async () => {
    const user = userEvent.setup();
    const seen = [
      { key: "192.168.1.20", mac: null, macs: [], addresses: ["192.168.1.20"], name: null, ptr: null, dhcp_name: null, client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 4, blocked: 0 },
      { key: "02:aa:bb:cc:dd:02", mac: "02:aa:bb:cc:dd:02", macs: ["02:aa:bb:cc:dd:02"], addresses: ["192.168.1.25"], name: null, ptr: null, dhcp_name: null, client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 2, blocked: 0 },
      { key: "2001:db8::ab:cd:e", mac: null, macs: [], addresses: ["2001:db8::ab:cd:e"], name: null, ptr: null, dhcp_name: null, client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 1, blocked: 0 },
    ];
    const clientsList = [
      { name: "broad", macs: [], source_ips: ["192.168.0.0/16"], profile: "p1", tags: [], position: 0 },
    ];
    core([
      { method: "GET", path: "/devices", body: { items: seen, next_cursor: null } },
      { method: "GET", path: "/clients", pure: true, body: { items: clientsList, next_cursor: null } },
    ]);
    renderApp("/new/client");
    const form = await screen.findByRole("form", { name: "New client" }, T);
    const impact = () => form.querySelector("[data-slot=impact]") as HTMLElement;

    // Incomplete or malformed prefixes must not match every IPv4 device as /0.
    const rangesInput = within(form).getByLabelText("Source ranges");
    await user.type(rangesInput, "192.168.1.0/{Enter}");
    await waitFor(() => expect(impact()).toHaveTextContent("None of its MAC addresses or source ranges is complete and valid yet, so it names no device."), T);
    await user.click(within(form).getByRole("button", { name: "Remove 192.168.1.0/" }));

    // A more specific /24 draft beats the earlier /16 broad subnet.
    await user.type(rangesInput, "192.168.1.0/24{Enter}");
    await waitFor(() => expect(impact()).toHaveTextContent("It names 2 seen devices: 192.168.1.20, 02:aa:bb:cc:dd:02."), T);
    // Names-only /24 falls through to broad (p1), not the default profile.
    expect(impact()).toHaveTextContent("It assigns no profile, so their queries fall through: 192.168.1.20, 02:aa:bb:cc:dd:02 get profile p1 (from broad).");
    expect(impact()).not.toHaveTextContent(/already named|already matched|higher in the list/);

    // Clear range and verify a MAC that collides with the 12 hex digits of 2001:db8::ab:cd:e does not match the IPv6 device.
    await user.click(within(form).getByRole("button", { name: "Remove 192.168.1.0/24" }));
    const macsInput = within(form).getByLabelText("MAC addresses");
    await user.type(macsInput, "20:01:db:8a:bc:de{Enter}");
    await waitFor(() => expect(impact()).toHaveTextContent("It names no device seen in the retained query log."), T);
    await user.click(within(form).getByRole("button", { name: "Remove 20:01:db:8a:bc:de" }));

    // A new names-only MAC entry beats broad for naming and reports fallthrough to broad's profile (p1).
    await user.type(macsInput, "02:aa:bb:cc:dd:02{Enter}");
    await waitFor(() => expect(impact()).toHaveTextContent("It names 1 seen device: 02:aa:bb:cc:dd:02."), T);
    expect(impact()).toHaveTextContent("It assigns no profile, so their queries fall through: 02:aa:bb:cc:dd:02 gets profile p1 (from broad).");
  });

  it("shows fallthrough reach when a range draft gives a profile to a device named by a names-only MAC entry", async () => {
    const user = userEvent.setup();
    const seen = [
      { key: "named-tablet", mac: "02:aa:bb:cc:dd:02", macs: ["02:aa:bb:cc:dd:02"], addresses: ["192.168.1.25"], name: "named-tablet", ptr: null, dhcp_name: null, client: "named-tablet", edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 2, blocked: 0 },
    ];
    const clientsList = [
      { name: "named-tablet", macs: ["02:aa:bb:cc:dd:02"], source_ips: [], profile: null, tags: [], position: 0 },
    ];
    core([
      { method: "GET", path: "/devices", body: { items: seen, next_cursor: null } },
      { method: "GET", path: "/clients", pure: true, body: { items: clientsList, next_cursor: null } },
    ]);
    renderApp("/new/client");
    const form = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(form).getByLabelText("Source ranges"), "192.168.1.0/24{Enter}");
    await user.click(within(form).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }));
    const impact = form.querySelector("[data-slot=impact]") as HTMLElement;
    await waitFor(() => expect(impact).toHaveTextContent("It gives profile p1 to 1 seen device named by another entry with no usable profile: named-tablet."), T);
  });

  it("shows a narrower later subnet taking precedence when editing a broad entry, and keeps device-page affected devices accurate", async () => {
    const user = userEvent.setup();
    const broad = { name: "broad", macs: [], source_ips: ["192.168.0.0/16"], profile: "p1", tags: [], position: 0 };
    const narrow = { name: "narrow", macs: [], source_ips: ["192.168.1.0/24"], profile: "default", tags: [], position: 1 };
    const namedMac = { name: "named-mac", macs: ["02:aa:bb:cc:dd:02"], source_ips: [], profile: null, tags: [], position: 2 };
    const seen = [
      { key: "192.168.1.20", mac: null, macs: [], addresses: ["192.168.1.20"], name: null, ptr: null, dhcp_name: "office-pc", client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 4, blocked: 0 },
      { key: "192.168.2.20", mac: null, macs: [], addresses: ["192.168.2.20"], name: null, ptr: null, dhcp_name: "desk", client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 3, blocked: 0 },
      { key: "named-mac", mac: "02:aa:bb:cc:dd:02", macs: ["02:aa:bb:cc:dd:02"], addresses: ["192.168.2.30"], name: "named-mac", ptr: null, dhcp_name: null, client: "named-mac", edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 2, blocked: 0 },
    ];
    core([
      { method: "GET", path: "/devices", body: { items: seen, next_cursor: null } },
      { method: "GET", path: "/clients", pure: true, body: { items: [broad, narrow, namedMac], next_cursor: null } },
      { method: "GET", path: "/clients/broad", body: broad },
    ]);
    const { router } = renderApp("/clients/broad");
    const form = await screen.findByRole("form", { name: "Edit client" }, T);
    await waitFor(() => expect(form.querySelector("[data-slot=impact]")).toHaveTextContent("It names 1 seen device: desk."), T);
    expect(form.querySelector("[data-slot=impact]")).toHaveTextContent("It also gives profile p1 to 1 seen device named by another entry with no usable profile: named-mac.");
    expect(form.querySelector("[data-slot=impact]")).toHaveTextContent("1 matching device is matched by another entry's more specific source range, which takes precedence: office-pc.");

    // On 192.168.2.20's device page, changing broad's profile lists named-mac (fallthrough) and excludes narrow's device.
    await act(() => router.navigate({ to: "/devices/$deviceKey", params: { deviceKey: "192.168.2.20" } }));
    const select = await screen.findByLabelText("Profile assigned by the client entry broad", undefined, T);
    await user.click(select);
    await user.click(await screen.findByRole("option", { name: "Default (default)" }));
    const devImpact = document.querySelector("[data-slot=impact]") as HTMLElement;
    expect(devImpact).toHaveTextContent("The entry broad also affects 1 other seen device, which change with it: named-mac.");
    expect(devImpact).not.toHaveTextContent("office-pc");

    // An IPv6 device key with 12 hex digits keeps its identity on its device page (no private-MAC badge).
    await act(() => router.navigate({ to: "/devices/$deviceKey", params: { deviceKey: "2201:db8::ab:cd:e" } }));
    expect(await screen.findByRole("heading", { level: 1, name: "2201:db8::ab:cd:e" }, T)).toBeInTheDocument();
    expect(screen.queryByText("private MAC")).toBeNull();
  });

  it("reports unknown settings/networks without false refusal or admission, and treats empty admitted_sources as denies-all", async () => {
    const user = userEvent.setup();
    const seen = [
      { key: "192.168.1.20", mac: null, macs: [], addresses: ["192.168.1.20"], name: null, ptr: null, dhcp_name: "desk", client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 4, blocked: 0, configured: { profile: "default", reason: "default", client: null } },
    ];
    const restricted = { ...DEFAULT, id: "restricted", name: "Restricted", admitted_sources: [{ network: "office" }] };
    const denyAll = { ...DEFAULT, id: "deny-all", name: "DenyAll", admitted_sources: [] };
    core([
      { method: "GET", path: "/devices", body: { items: seen, next_cursor: null } },
      { method: "GET", path: "/clients", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, restricted, denyAll], next_cursor: null } },
      { method: "GET", path: "/settings", status: 500, body: { error: { code: "internal", message: "boom" } } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    renderApp("/new/client");
    const form = await screen.findByRole("form", { name: "New client" }, T);
    const impact = () => form.querySelector("[data-slot=impact]") as HTMLElement;
    await user.type(within(form).getByLabelText("Source ranges"), "192.168.1.0/24{Enter}");
    // Unread settings: must report unknown fallback rather than falsely claiming queries are refused.
    await waitFor(() => expect(impact()).toHaveTextContent(/fallback protection is not known yet/i), T);
    expect(impact()).not.toHaveTextContent(/no default profile is set/);

    // Restricted profile with unread networks: must report unknown rather than claiming profile applies.
    await user.click(within(form).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Restricted (restricted)" }));
    await waitFor(() => expect(impact()).toHaveTextContent(/Whether profile restricted applies is not known yet/), T);
    expect(impact()).not.toHaveTextContent("Their queries get the profile restricted.");

    // Empty admitted_sources: [] denies all even while networks are unread, falling through to unknown default (settings failed).
    await user.click(within(form).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "DenyAll (deny-all)" }));
    await waitFor(
      () =>
        expect(impact()).toHaveTextContent(
          "Profile deny-all does not apply to desk, so it falls through: desk gets an unknown fallback profile (the default profile is not known yet).",
        ),
      T,
    );
    expect(impact()).not.toHaveTextContent("Their queries get the profile deny-all.");
  });

  it("reports per-address dual-stack fallthrough identically regardless of address order", async () => {
    const user = userEvent.setup();
    const broad = { name: "broad", macs: [], source_ips: ["192.168.0.0/16"], profile: "p1", tags: [], position: 0 };
    const lan6 = { name: "lan6", macs: [], source_ips: ["fd00::/64"], profile: "default", tags: [], position: 1 };
    const runWithOrder = async (addresses: string[]) => {
      const seen = [
        { key: "dual", mac: "02:aa:bb:cc:dd:09", macs: ["02:aa:bb:cc:dd:09"], addresses, name: null, ptr: null, dhcp_name: "dual-box", client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 4, blocked: 0, configured: { profile: "default", reason: "client_range", client: "lan6" } },
      ];
      core([
        { method: "GET", path: "/devices", body: { items: seen, next_cursor: null } },
        { method: "GET", path: "/clients", pure: true, body: { items: [broad, lan6], next_cursor: null } },
      ]);
      const { unmount } = renderApp("/new/client");
      const form = await screen.findByRole("form", { name: "New client" }, T);
      await user.type(within(form).getByLabelText("MAC addresses"), "02:aa:bb:cc:dd:09{Enter}");
      const expected = "It assigns no profile, so their queries fall through: dual-box (192.168.1.20) gets profile p1 (from broad); dual-box (fd00::1) gets profile default (from lan6).";
      await waitFor(() => expect(form.querySelector("[data-slot=impact]")).toHaveTextContent(expected), T);
      const text = (form.querySelector("[data-slot=impact]") as HTMLElement).textContent;
      unmount();
      return text;
    };
    const v6First = await runWithOrder(["fd00::1", "192.168.1.20"]);
    const v4First = await runWithOrder(["192.168.1.20", "fd00::1"]);
    expect(v6First).toBe(v4First);
  });

  it("shows narrowing loss on edit and lazy delete-impact in the confirmation dialog", async () => {
    const user = userEvent.setup();
    const broad = { name: "broad", macs: [], source_ips: ["192.168.0.0/16"], profile: "p1", tags: [], position: 0 };
    const namedMac = { name: "named-mac", macs: ["02:aa:bb:cc:dd:02"], source_ips: [], profile: null, tags: [], position: 1 };
    const seen = [
      { key: "192.168.2.20", mac: null, macs: [], addresses: ["192.168.2.20"], name: null, ptr: null, dhcp_name: "desk", client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 3, blocked: 0, configured: { profile: "p1", reason: "client_range", client: "broad" } },
      { key: "named-mac", mac: "02:aa:bb:cc:dd:02", macs: ["02:aa:bb:cc:dd:02"], addresses: ["192.168.2.30"], name: "named-mac", ptr: null, dhcp_name: null, client: "named-mac", edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 2, blocked: 0, configured: { profile: "p1", reason: "client_range", client: "broad" } },
    ];
    core([
      { method: "GET", path: "/devices", body: { items: seen, next_cursor: null } },
      { method: "GET", path: "/clients", pure: true, body: { items: [broad, namedMac], next_cursor: null } },
      { method: "GET", path: "/clients/broad", body: broad },
    ]);
    renderApp("/clients/broad");
    const form = await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(within(form).getByRole("button", { name: "Remove 192.168.0.0/16" }));
    await user.type(within(form).getByLabelText("Source ranges"), "192.168.1.0/24{Enter}");
    await waitFor(
      () =>
        expect(form.querySelector("[data-slot=impact]")).toHaveTextContent(
          "2 seen devices leave this entry: desk, named-mac go from profile p1 to the default profile (default).",
        ),
      T,
    );

    // Opening the delete confirmation evaluates affected devices (including fallthrough consumers).
    await user.click(within(form).getByRole("button", { name: "Delete client" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Delete the client entry broad?" }, T);
    expect(dialog).toHaveTextContent("desk");
    expect(dialog).toHaveTextContent("named-mac");
    expect(dialog).toHaveTextContent("goes from profile p1 to the default profile (default)");
  });

  it("keeps valid colon client names on Add as client and preserves naming entry when configured.client is null", async () => {
    const namedOnly = { name: "named-only", macs: ["02:aa:bb:cc:dd:02"], source_ips: [], profile: null, tags: [], position: 0 };
    const seen = [
      { key: "dead:beef:cafe", mac: null, macs: [], addresses: ["192.0.2.55"], name: null, ptr: null, dhcp_name: null, client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 1, blocked: 0, configured: { profile: "default", reason: "default", client: null } },
      { key: "named-only", mac: "02:aa:bb:cc:dd:02", macs: ["02:aa:bb:cc:dd:02"], addresses: ["192.0.2.66"], name: "named-only", ptr: null, dhcp_name: null, client: "named-only", edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 2, blocked: 0, configured: { profile: "default", reason: "default", client: null } },
    ];
    core([
      { method: "GET", path: "/devices", body: { items: seen, next_cursor: null } },
      { method: "GET", path: "/clients", pure: true, body: { items: [namedOnly], next_cursor: null } },
      {
        method: "GET",
        path: "/devices/named-only/protection",
        body: {
          device: "named-only",
          client: "named-only",
          configured: { profile: "default", reason: "default", client: null },
          observed: [],
          complete: true,
          range: { from: "2026-11-24T00:00:00Z", to: "2026-11-25T00:00:00Z", step_s: 86400, retained_from: null, clipped: false, complete: true, incomplete_reason: null },
        },
      },
    ]);
    const { router } = renderApp("/new/client?device=dead:beef:cafe");
    const form = await screen.findByRole("form", { name: "New client" }, T);
    await waitFor(() => expect(within(form).getByLabelText("Name")).toHaveValue("dead:beef:cafe"), T);
    expect(within(form).getAllByText("192.0.2.55").length).toBeGreaterThan(0);

    // Core sends configured: { profile: "default", reason: "default", client: null } alongside Protection.client = "named-only".
    await act(() => router.navigate({ to: "/devices/$deviceKey", params: { deviceKey: "named-only" } }));
    expect(await screen.findByRole("heading", { level: 1, name: "named-only" }, T)).toBeInTheDocument();
    const protection = screen.getByRole("heading", { name: "Protection" }).closest("section") as HTMLElement;
    expect(protection).toHaveTextContent(
      "By the current configuration it gets the profile default because it is the default profile: the client entry named-only names this device but assigns no profile.",
    );
    expect(within(protection).getByRole("link", { name: "named-only" })).toHaveAttribute("href", "/clients/named-only");
    expect(within(protection).getByLabelText("Profile assigned by the client entry named-only")).toBeInTheDocument();
  });

  it("resolves the actual current owner on device-page when Protection.client is a retained name whose range moved", async () => {
    const movedOffice = { name: "office", macs: [], source_ips: ["10.0.0.0/24"], profile: null, tags: [], position: 0 };
    const actualLan = { name: "lan-now", macs: [], source_ips: ["192.168.1.0/24"], profile: null, tags: [], position: 1 };
    const seen = [
      { key: "office", mac: null, macs: [], addresses: ["192.168.1.20"], name: "office", ptr: null, dhcp_name: null, client: "office", edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 4, blocked: 0, configured: { profile: "default", reason: "default", client: null } },
    ];
    const staleProt = {
      device: "office",
      client: "office",
      configured: { profile: "default", reason: "default", client: null },
      observed: [],
      complete: true,
      range: { from: "2026-11-24T00:00:00Z", to: "2026-11-25T00:00:00Z", step_s: 86400, retained_from: null, clipped: false, complete: true, incomplete_reason: null },
    };

    // Case 1: office's range moved away and no entry covers 192.168.1.20 -> must offer Add as client, NOT mutate moved office.
    core([
      { method: "GET", path: "/devices", body: { items: seen, next_cursor: null } },
      { method: "GET", path: "/clients", pure: true, body: { items: [movedOffice], next_cursor: null } },
      { method: "GET", path: "/devices/office/protection", body: staleProt },
    ]);
    const first = renderApp("/devices/office");
    const prot1 = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(prot1).toHaveTextContent("no client entry names this device."), T);
    expect(within(prot1).queryByLabelText(/Profile assigned by the client entry office/)).toBeNull();
    expect(within(prot1).getByRole("link", { name: /Add a client entry for this device/ })).toBeInTheDocument();
    first.unmount();

    // Case 2: lan-now covers 192.168.1.20 while office moved to 10.0.0.0/24 -> resolves lan-now, NOT stale office.
    core([
      { method: "GET", path: "/devices", body: { items: seen, next_cursor: null } },
      { method: "GET", path: "/clients", pure: true, body: { items: [movedOffice, actualLan], next_cursor: null } },
      { method: "GET", path: "/devices/office/protection", body: staleProt },
    ]);
    renderApp("/devices/office");
    const prot2 = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(within(prot2).getByLabelText("Profile assigned by the client entry lan-now")).toBeInTheDocument(), T);
    expect(within(prot2).queryByLabelText(/Profile assigned by the client entry office/)).toBeNull();
  });

  it("shows indirect admission loss when narrowing a referenced client, blocks deleting it with referencing profiles, and shows accurate broader-range delete copy", async () => {
    const user = userEvent.setup();
    const vip = { ...DEFAULT, id: "vip", name: "VIP", admitted_sources: [{ client: "staff-net" }] };
    const staffNet = { name: "staff-net", macs: [], source_ips: ["192.168.0.0/16"], profile: null, tags: [], position: 0 };
    const aliceLaptop = { name: "alice-laptop", macs: ["02:aa:bb:cc:dd:01"], source_ips: [], profile: "vip", tags: [], position: 1 };
    const narrow = { name: "narrow", macs: [], source_ips: ["10.1.2.0/24"], profile: "p1", tags: [], position: 2 };
    const broad = { name: "broad", macs: [], source_ips: ["10.0.0.0/8"], profile: "default", tags: [], position: 3 };
    const seen = [
      { key: "alice-laptop", mac: "02:aa:bb:cc:dd:01", macs: ["02:aa:bb:cc:dd:01"], addresses: ["192.168.2.50"], name: "alice-laptop", ptr: null, dhcp_name: null, client: "alice-laptop", edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 4, blocked: 0, configured: { profile: "vip", reason: "client_mac", client: "alice-laptop" } },
      { key: "10.1.2.3", mac: null, macs: [], addresses: ["10.1.2.3"], name: null, ptr: null, dhcp_name: "kiosk", client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 2, blocked: 0, configured: { profile: "p1", reason: "client_range", client: "narrow" } },
    ];
    core([
      { method: "GET", path: "/devices", body: { items: seen, next_cursor: null } },
      { method: "GET", path: "/clients", pure: true, body: { items: [staffNet, aliceLaptop, narrow, broad], next_cursor: null } },
      { method: "GET", path: "/clients/staff-net", body: staffNet },
      { method: "GET", path: "/clients/narrow", body: narrow },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, vip], next_cursor: null } },
    ]);
    const view1 = renderApp("/clients/staff-net");
    const form = await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(within(form).getByRole("button", { name: "Remove 192.168.0.0/16" }));
    await user.type(within(form).getByLabelText("Source ranges"), "192.168.1.0/24{Enter}");
    await waitFor(
      () =>
        expect(form.querySelector("[data-slot=impact]")).toHaveTextContent(
          "1 other seen device changes protection through profile admission: alice-laptop goes from profile vip (from alice-laptop) to the default profile (default).",
        ),
      T,
    );
    // Deleting a client named in a profile's admitted_sources is refused by core (unknown_client):
    // show the referencing profile(s) and do not promise a rollout or offer a destructive confirm button.
    await user.click(within(form).getByRole("button", { name: "Delete client" }));
    const staffDialog = await screen.findByRole("alertdialog", { name: "The client entry staff-net is in use and cannot be deleted yet" }, T);
    expect(staffDialog).toHaveTextContent("Core refuses to delete a client entry that profiles still name in their admitted sources.");
    expect(within(staffDialog).getByRole("link", { name: "VIP" })).toHaveAttribute("href", "/profiles/vip");
    expect(within(staffDialog).queryByRole("button", { name: "Delete client" })).toBeNull();
    expect(staffDialog).not.toHaveTextContent(/Once edges apply the change/);
    view1.unmount();

    // Deleting narrow with a broader eligible range (broad) says affected devices move to another matching client entry.
    renderApp("/clients/narrow");
    const narrowForm = await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(within(narrowForm).getByRole("button", { name: "Delete client" }));
    const narrowDialog = await screen.findByRole("alertdialog", { name: "Delete the client entry narrow?" }, T);
    expect(narrowDialog).toHaveTextContent("Once edges apply the change, affected devices move to another matching client entry.");
    expect(narrowDialog).toHaveTextContent("kiosk");
    expect(narrowDialog).toHaveTextContent("goes from profile p1 to profile default (from broad)");
  });

  it("renders unchanged own-device outcomes on device-page for admitted_sources:[] and both addresses on dual-stack partial admission", async () => {
    const user = userEvent.setup();
    const denyAll = { ...DEFAULT, id: "deny-all", name: "DenyAll", admitted_sources: [] };
    const v4Only = { ...DEFAULT, id: "v4-only", name: "V4Only", admitted_sources: [{ network: "lan4" }] };
    const namedOnly = { name: "dual-entry", macs: ["02:aa:bb:cc:dd:02"], source_ips: [], profile: null, tags: [], position: 0 };
    const seen = [
      { key: "dual-entry", mac: "02:aa:bb:cc:dd:02", macs: ["02:aa:bb:cc:dd:02"], addresses: ["fd00::1", "192.168.1.20"], name: "dual-entry", ptr: null, dhcp_name: null, client: "dual-entry", edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 4, blocked: 0, configured: { profile: "default", reason: "default", client: null } },
    ];
    core([
      { method: "GET", path: "/devices", body: { items: seen, next_cursor: null } },
      { method: "GET", path: "/clients", pure: true, body: { items: [namedOnly], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, denyAll, v4Only], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: [{ id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true }, { id: "lan4", name: "LAN v4", entries: ["192.168.1.0/24"], system: false }], next_cursor: null } },
      {
        method: "GET",
        path: "/devices/dual-entry/protection",
        body: {
          device: "dual-entry",
          client: "dual-entry",
          configured: { profile: "default", reason: "default", client: null },
          observed: [],
          complete: true,
          range: { from: "2026-11-24T00:00:00Z", to: "2026-11-25T00:00:00Z", step_s: 86400, retained_from: null, clipped: false, complete: true, incomplete_reason: null },
        },
      },
    ]);
    renderApp("/devices/dual-entry");
    const select = await screen.findByLabelText("Profile assigned by the client entry dual-entry", undefined, T);
    await user.click(select);
    await user.click(await screen.findByRole("option", { name: "DenyAll (deny-all)" }));
    const impact = () => document.querySelector("[data-slot=impact]") as HTMLElement;
    await waitFor(
      () =>
        expect(impact()).toHaveTextContent(
          "Profile deny-all does not apply to this device, so its protection does not change: it stays on the default profile (default).",
        ),
      T,
    );
    expect(impact()).not.toHaveTextContent("to profile deny-all");

    // Partial dual-stack admission shows both IPv4 (changed to v4-only) and IPv6 (unchanged default).
    await user.click(select);
    await user.click(await screen.findByRole("option", { name: "V4Only (v4-only)" }));
    await waitFor(
      () =>
        expect(impact()).toHaveTextContent(
          "This device goes from the default profile (default) to 192.168.1.20 → profile v4-only; fd00::1 → the default profile (default).",
        ),
      T,
    );
  });

  it("follows /devices cursors and qualifies partial counts, no-match and delete confirmation when core returns incomplete", async () => {
    const user = userEvent.setup();
    const page1 = [
      { key: "192.168.1.10", mac: null, macs: [], addresses: ["192.168.1.10"], name: null, ptr: null, dhcp_name: "box-1", client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 4, blocked: 0, configured: { profile: "default", reason: "default", client: null } },
    ];
    const page2 = [
      { key: "192.168.1.20", mac: null, macs: [], addresses: ["192.168.1.20"], name: null, ptr: null, dhcp_name: "box-2", client: null, edge: EDGE, last_seen: "2026-11-25T01:17:20Z", queries: 3, blocked: 0, configured: { profile: "default", reason: "default", client: null } },
    ];
    // Multi-page complete list: cursor is followed and devices from page 2 appear in client impact.
    const { calls } = core([
      {
        method: "GET",
        path: "/devices",
        body: (c: Call) =>
          c.query.get("cursor") === "o1"
            ? { items: page2, next_cursor: null, total: 2, complete: true }
            : { items: page1, next_cursor: "o1", total: 2, complete: true },
      },
      { method: "GET", path: "/clients", pure: true, body: { items: [], next_cursor: null } },
    ]);
    const paged = renderApp("/new/client");
    const form1 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(form1).getByLabelText("Source ranges"), "192.168.1.0/24{Enter}");
    await waitFor(() => expect(form1.querySelector("[data-slot=impact]")).toHaveTextContent("It names at least 2 seen devices: box-1, box-2."), T);
    expect(gets(calls, "/devices").map((c) => c.query.get("cursor"))).toEqual([null, "o1"]);
    paged.unmount();

    // Incomplete list (core hit its 5,000-device cap): qualifies counts, no-match copy, and delete confirmation.
    const existing = { name: "lan", macs: [], source_ips: ["192.168.1.0/24"], profile: "p1", tags: [], position: 0 };
    core([
      { method: "GET", path: "/devices", body: { items: page1, next_cursor: null, total: 5000, complete: false } },
      { method: "GET", path: "/clients", pure: true, body: { items: [existing], next_cursor: null } },
      { method: "GET", path: "/clients/lan", body: existing },
    ]);
    renderApp("/clients/lan");
    const form2 = await screen.findByRole("form", { name: "Edit client" }, T);
    await waitFor(() => expect(form2.querySelector("[data-slot=impact]")).toHaveTextContent("It names at least 1 seen device: box-1."), T);
    expect(form2.querySelector("[data-slot=impact]")).toHaveTextContent(/Only the first 1 seen devices were loaded from core/);

    // Removing matcher shows qualified no-match copy (never claiming none exist in the retained log).
    await user.click(within(form2).getByRole("button", { name: "Remove 192.168.1.0/24" }));
    await user.type(within(form2).getByLabelText("Source ranges"), "10.9.9.0/24{Enter}");
    await waitFor(
      () => expect(form2.querySelector("[data-slot=impact]")).toHaveTextContent("It names none of the first 1 seen devices loaded (more exist in the retained query log)."),
      T,
    );

    // Delete confirmation qualifies affected count as "at least" and shows the incomplete notice.
    await user.click(within(form2).getByRole("button", { name: "Delete client" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Delete the client entry lan?" }, T);
    expect(dialog).toHaveTextContent("This affects at least 1 other object:");
    expect(dialog).toHaveTextContent("Only the first 1 seen devices were loaded from core, so more devices in the retained log may also be affected.");
  });

  it("derives shadowed draft, previous assignment, and partial dual-stack copy from effective outcomes", async () => {
    const user = userEvent.setup();
    const denyAll = { ...DEFAULT, id: "deny-all", name: "DenyAll", admitted_sources: [] };
    const narrow = { name: "narrow", macs: [], source_ips: ["192.168.1.0/24"], profile: "default", tags: [], position: 0 };
    const entry = { name: "dual-lan", macs: [], source_ips: ["192.168.2.0/24"], profile: "deny-all", tags: [], position: 1 };
    const seen = [
      { key: "192.168.1.20", mac: null, macs: [], addresses: ["192.168.1.20"], name: null, ptr: null, dhcp_name: "office-pc", client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 4, blocked: 0, configured: { profile: "default", reason: "client_range", client: "narrow" } },
      { key: "dual-sub", mac: null, macs: [], addresses: ["fd00::1", "192.168.2.20"], name: null, ptr: null, dhcp_name: "dual-sub", client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 2, blocked: 0, configured: { profile: "default", reason: "default", client: null } },
    ];
    core([
      { method: "GET", path: "/devices", body: { items: seen, next_cursor: null } },
      { method: "GET", path: "/clients", pure: true, body: { items: [narrow, entry], next_cursor: null } },
      { method: "GET", path: "/clients/dual-lan", body: entry },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, denyAll], next_cursor: null } },
    ]);
    // 1) Partial dual-stack match qualifies the device label with the matched IP, and changing from deny-all -> p1
    //    reports the actual previous effective outcome ("Before this change: the default (default)."), not "deny-all".
    const edit = renderApp("/clients/dual-lan");
    const editForm = await screen.findByRole("form", { name: "Edit client" }, T);
    await waitFor(() => expect(editForm.querySelector("[data-slot=impact]")).toHaveTextContent("It names 1 seen device: dual-sub (192.168.2.20)."), T);
    await user.click(within(editForm).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }));
    await waitFor(
      () => expect(editForm.querySelector("[data-slot=impact]")).toHaveTextContent("Their queries get the profile p1. Before this change: the default (default)."),
      T,
    );
    edit.unmount();

    // 2) Shadowed-only draft: a sole duplicate prefix (192.168.1.0/24) is permanently shadowed, whereas a broader
    //    prefix (192.168.0.0/16) shows shadowed effective protection on office-pc and applies to other future devices.
    renderApp("/new/client");
    const newForm = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(newForm).getByLabelText("Source ranges"), "192.168.1.0/24{Enter}");
    await user.click(within(newForm).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }));
    await waitFor(
      () =>
        expect(newForm.querySelector("[data-slot=impact]")).toHaveTextContent(
          "1 matching device is already matched earlier in the list, which wins: office-pc. Shadowed effective protection: office-pc gets profile default (from narrow).",
        ),
      T,
    );
    expect(newForm.querySelector("[data-slot=impact]")).toHaveTextContent(
      "Because earlier entries own all of its MACs and source ranges, its own profile assignment does not take effect directly, and no profile currently references this client in admitted sources.",
    );
    expect(newForm.querySelector("[data-slot=impact]")).not.toHaveTextContent("Their queries get the profile p1.");

    await user.click(within(newForm).getByRole("button", { name: "Remove 192.168.1.0/24" }));
    await user.type(within(newForm).getByLabelText("Source ranges"), "192.168.0.0/16{Enter}");
    await waitFor(
      () =>
        expect(newForm.querySelector("[data-slot=impact]")).toHaveTextContent(
          "1 matching device is matched by another entry's more specific source range, which takes precedence: office-pc. Shadowed effective protection: office-pc gets profile default (from narrow).",
        ),
      T,
    );
    expect(newForm.querySelector("[data-slot=impact]")).toHaveTextContent("Other devices this entry reaches get the profile p1.");
    expect(newForm.querySelector("[data-slot=impact]")).not.toHaveTextContent("Their queries get the profile p1.");
  });

  it("carries core's first configured MAC for an unseen named device, marks overlapping offset pages incomplete, and distinguishes shadowed sole prefix, unchanged siblings, and unread default-change networks", async () => {
    const user = userEvent.setup();
    const mac = "02:aa:bb:cc:dd:01";
    const macVip = { ...DEFAULT, id: "vip", name: "VIP", admitted_sources: [{ network: "onlymac" }] };
    const subnetVip = { ...DEFAULT, id: "office-vip", name: "OfficeVIP", admitted_sources: [{ network: "office" }] };
    const denyAll = { ...DEFAULT, id: "deny-all", name: "DenyAll", admitted_sources: [] };
    const nets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "onlymac", name: "OnlyMAC", entries: [mac], system: false },
      { id: "office", name: "Office", entries: ["10.0.0.0/8"], system: false },
    ];

    // 1) Named device with no retained log rows receives core's first configured MAC as subject identity:
    //    assigning mac-admitting VIP applies cleanly, while subnet-restricted OfficeVIP reports missing-IP uncertainty.
    const laptop = { name: "laptop", macs: [mac], source_ips: [], profile: null, tags: [], position: 0 };
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [laptop], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macVip, subnetVip], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: nets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/laptop/protection",
        body: {
          device: "laptop",
          client: "laptop",
          configured: { profile: "default", reason: "default", client: null },
          observed: [],
          complete: true,
          range: { from: "2026-11-24T00:00:00Z", to: "2026-11-25T00:00:00Z", step_s: 86400, retained_from: null, clipped: false, complete: true, incomplete_reason: null },
        },
      },
    ]);
    const v1 = renderApp("/devices/laptop");
    const laptopSelect = await screen.findByLabelText("Profile assigned by the client entry laptop", undefined, T);
    await user.click(laptopSelect);
    await user.click(await screen.findByRole("option", { name: "VIP (vip)" }));
    await waitFor(() => expect(document.querySelector("[data-slot=impact]")).toHaveTextContent("This device goes from the default profile (default) to profile vip."), T);
    await user.click(laptopSelect);
    await user.click(await screen.findByRole("option", { name: "OfficeVIP (office-vip)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "whether office-vip admits this device depends on its source address, which is not known yet",
        ),
      T,
    );
    v1.unmount();

    // 2) Overlapping offset pages with live last-seen reorder mark the combined list incomplete,
    //    and device-page qualifies absence rather than claiming "Not in the retained query log".
    const h = (key: string) => ({ key, mac: null, macs: [], addresses: [key], name: null, ptr: null, dhcp_name: null, client: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 1, blocked: 0, configured: { profile: "default", reason: "default", client: null } });
    const [a, b] = ["10.0.0.1", "10.0.0.2"].map(h);
    core([
      {
        method: "GET",
        path: "/devices",
        body: (c: Call) =>
          c.query.get("cursor")
            ? { items: [b], total: 3, next_cursor: null, complete: true }
            : { items: [a, b], total: 3, next_cursor: "o2", complete: true },
      },
      { method: "GET", path: "/clients", pure: true, body: { items: [], next_cursor: null } },
    ]);
    const reordered = await fetchAllSeenDevices();
    expect(reordered.items.map((d) => d.key)).toEqual(["10.0.0.1", "10.0.0.2"]);
    expect(isDeviceListPartial(reordered)).toBe(true);
    // Single-page duplicate case with total=2 and complete=true so duplicate detection alone marks partial.
    core([
      {
        method: "GET",
        path: "/devices",
        body: { items: [a, b, b], total: 2, next_cursor: null, complete: true },
      },
      { method: "GET", path: "/clients", pure: true, body: { items: [], next_cursor: null } },
    ]);
    const singlePageDup = await fetchAllSeenDevices();
    expect(singlePageDup.items.map((d) => d.key)).toEqual(["10.0.0.1", "10.0.0.2"]);
    expect(singlePageDup.complete).toBe(false);
    expect(isDeviceListPartial(singlePageDup)).toBe(true);
    // Two-page pagination scenario renders partial-list banner for an unlisted device on DevicePage.
    core([
      {
        method: "GET",
        path: "/devices",
        body: (c: Call) =>
          c.query.get("cursor")
            ? { items: [b], total: 2, next_cursor: null, complete: true }
            : { items: [a], total: 2, next_cursor: "o2", complete: true },
      },
      { method: "GET", path: "/clients", pure: true, body: { items: [], next_cursor: null } },
    ]);
    const v2 = renderApp("/devices/10.0.0.3");
    expect(await screen.findByText("Not in the loaded seen-device list", undefined, T)).toBeInTheDocument();
    expect(screen.queryByText("Not in the retained query log")).toBeNull();
    v2.unmount();

    // 3) Permanently shadowed sole prefix does not claim future applicability or "Before this change: old";
    //    unchanged named sibling on ChangeProfile says "No other seen device changes protection" instead of "names no other seen device".
    const first = { name: "first", position: 0, macs: [], source_ips: ["10.0.0.0/8"], profile: "default", tags: [] };
    const second = { name: "second", position: 1, macs: [], source_ips: ["10.0.0.0/8"], profile: "p1", tags: [] };
    core([
      { method: "GET", path: "/devices", body: { items: [a, b], next_cursor: null, total: 2, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [first, second], next_cursor: null } },
      { method: "GET", path: "/clients/second", body: second },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, denyAll], next_cursor: null } },
    ]);
    const v3 = renderApp("/clients/second");
    const secForm = await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(within(secForm).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Default (default)" }));
    await waitFor(
      () =>
        expect(secForm.querySelector("[data-slot=impact]")).toHaveTextContent(
          "Every MAC address and source range on this entry is already owned earlier in the list, so it cannot name devices directly unless the list order or earlier entries change.",
        ),
      T,
    );
    expect(secForm.querySelector("[data-slot=impact]")).not.toHaveTextContent("It still applies to a device that matches later");
    expect(secForm.querySelector("[data-slot=impact]")).not.toHaveTextContent("Before this change: p1");
    v3.unmount();

    const shared = { name: "lan", position: 0, macs: [], source_ips: ["10.0.0.0/8"], profile: null, tags: [] };
    core([
      { method: "GET", path: "/devices", body: { items: [a, b], next_cursor: null, total: 2, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [shared], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, denyAll], next_cursor: null } },
      {
        method: "GET",
        path: "/devices/10.0.0.1/protection",
        body: {
          device: "10.0.0.1",
          client: "lan",
          configured: { profile: "default", reason: "default", client: null },
          observed: [],
          complete: true,
          range: { from: "2026-11-24T00:00:00Z", to: "2026-11-25T00:00:00Z", step_s: 86400, retained_from: null, clipped: false, complete: true, incomplete_reason: null },
        },
      },
    ]);
    const v4 = renderApp("/devices/10.0.0.1");
    await user.click(await screen.findByLabelText("Profile assigned by the client entry lan", undefined, T));
    await user.click(await screen.findByRole("option", { name: "DenyAll (deny-all)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "No other seen device changes protection (the entry lan also names 1 other seen device, whose protection stays the same).",
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")).not.toHaveTextContent("The entry lan names no other seen device.");
    v4.unmount();

    // 4) Unread admission networks on DefaultProfile change report uncertainty instead of 0 affected devices.
    const lanVip = { name: "lan", position: 0, macs: [], source_ips: ["10.0.0.0/8"], profile: "vip", tags: [] };
    core([
      { method: "GET", path: "/devices", body: { items: [a], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [lanVip], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macVip], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "None (refuse)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "Whether this changes the profile of 1 seen device is not known yet (networks are not known yet).",
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")).not.toHaveTextContent("0 seen devices");
  });

  it("disables client name on edit for all clients, preserves missing-IP range fallback and unread /24 siblings, preserves unavailable settings and per-address default clearing, and corrects shadowed/empty-inventory claims", async () => {
    const user = userEvent.setup();
    const mac = "02:aa:bb:cc:dd:01";
    const h = (key: string, addresses: string[] = [key]) => ({
      key,
      mac: null,
      macs: [],
      addresses,
      name: null,
      ptr: null,
      dhcp_name: null,
      client: null,
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 2,
      blocked: 0,
      configured: { profile: "default", reason: "default", client: null },
    });

    // 1) Edit mode makes Name immutable for ALL clients (including unreferenced ones) matching core `take_id`.
    core();
    const vEdit = renderApp("/clients/tablet");
    const editForm = await screen.findByRole("form", { name: "Edit client" }, T);
    const nameInput = within(editForm).getByLabelText("Name");
    expect(nameInput).toBeDisabled();
    expect(nameInput).toHaveValue("tablet");
    expect(editForm).toHaveTextContent("A client's name cannot be changed after it is created; create a new entry instead.");
    vEdit.unmount();

    // 2) Named device with no activity/IP: clearing its MAC-assigned profile preserves possible 10/8 range fallback,
    //    and `Why` distinguishes core's missing-address `none` from an unassigned/no-default refusal.
    const laptop = { name: "laptop", position: 0, macs: [mac], source_ips: [], profile: "p1", tags: [] };
    const office = { name: "office", position: 1, macs: [], source_ips: ["10.0.0.0/8"], profile: "p2", tags: [] };
    const P2 = { ...DEFAULT, id: "p2", name: "Office" };
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [laptop, office], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, P2], next_cursor: null } },
      {
        method: "GET",
        path: "/devices/laptop/protection",
        body: {
          device: "laptop",
          client: "laptop",
          configured: { profile: null, reason: "none", client: null },
          observed: [],
          complete: true,
          range: { from: "2026-11-24T00:00:00Z", to: "2026-11-25T00:00:00Z", step_s: 86400, retained_from: null, clipped: false, complete: true, incomplete_reason: null },
        },
      },
    ]);
    const vUnseen = renderApp("/devices/laptop");
    expect(await screen.findByText(/No profile is confirmed by the current configuration without a seen source address/, undefined, T)).toBeInTheDocument();
    await user.click(await screen.findByLabelText("Profile assigned by the client entry laptop", undefined, T));
    await user.click(await screen.findByRole("option", { name: /None: use the default profile/ }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "This device may change from profile p1 to an unknown fallback profile (the device's source address is not known yet, so a matching source range may apply).",
        ),
      T,
    );
    vUnseen.unmount();

    // 3) Unread more-specific /24 may fall through to edited /8: ChangeProfile reports sibling 10.1.2.5 instead of zero.
    const customVip = { ...DEFAULT, id: "custom-vip", name: "CustomVIP", admitted_sources: [{ network: "custom" }] };
    const narrow = { name: "narrow", position: 0, macs: [], source_ips: ["10.1.2.0/24"], profile: "custom-vip", tags: [] };
    const broad = { name: "broad", position: 1, macs: [], source_ips: ["10.0.0.0/8"], profile: "p1", tags: [] };
    const dev24 = h("10.1.2.5");
    const dev8 = { ...h("10.2.0.5"), configured: { profile: "p1", reason: "client_range", client: "broad" } };
    core([
      { method: "GET", path: "/devices", body: { items: [dev24, dev8], next_cursor: null, total: 2, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [narrow, broad], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, P2, customVip], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/devices/10.2.0.5/protection",
        body: {
          device: "10.2.0.5",
          client: null,
          configured: { profile: "p1", reason: "client_range", client: "broad" },
          observed: [],
          complete: true,
          range: { from: "2026-11-24T00:00:00Z", to: "2026-11-25T00:00:00Z", step_s: 86400, retained_from: null, clipped: false, complete: true, incomplete_reason: null },
        },
      },
    ]);
    const vFallthrough = renderApp("/devices/10.2.0.5");
    await user.click(await screen.findByLabelText("Profile assigned by the client entry broad", undefined, T));
    await user.click(await screen.findByRole("option", { name: "Office (p2)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "The entry broad may also affect 1 other seen device (admission is not fully known yet): 10.1.2.5.",
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")).not.toHaveTextContent("names no other seen device");
    vFallthrough.unmount();

    // 4a) Unavailable settings on DefaultProfile shows an error instead of collapsing to explicit null ("None (refuse)").
    core([{ method: "GET", path: "/settings", status: 500, body: { error: { code: "internal", message: "settings down" } } }]);
    const vSettingsErr = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    const defaultPanel = screen.getByRole("heading", { name: "Default profile" }).closest("section") as HTMLElement;
    expect(within(defaultPanel).queryByRole("combobox", { name: "Default profile" })).toBeNull();
    expect(within(defaultPanel).getByRole("button", { name: "Retry" })).toBeInTheDocument();
    vSettingsErr.unmount();

    // 4b) Clearing default expresses per-address outcomes when IPv6 loses default while IPv4 keeps its client profile.
    const lan4 = { name: "lan4", position: 0, macs: [], source_ips: ["192.168.1.0/24"], profile: "p1", tags: [] };
    const dual = { ...h("dual-box", ["fd00::1", "192.168.1.20"]), dhcp_name: "dual-box" };
    core([
      { method: "GET", path: "/devices", body: { items: [dual], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [lan4], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1], next_cursor: null } },
    ]);
    const vDualDef = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "None (refuse)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "Per-address effect: dual-box: 192.168.1.20 keeps profile p1 (from lan4); fd00::1 loses the default profile (default): queries will be refused.",
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")).not.toHaveTextContent("1 seen device that no client entry gives one: their queries will be refused");
    vDualDef.unmount();

    // 5a) Wholly shadowed names-only entry referenced by a profile still influences admission through client references.
    const vipRef = { ...DEFAULT, id: "vip", name: "VIP", admitted_sources: [{ client: "shadowed-group" }] };
    const earlier = { name: "earlier", position: 0, macs: [], source_ips: ["10.0.0.0/8"], profile: "default", tags: [] };
    const shadowedGroup = { name: "shadowed-group", position: 1, macs: [], source_ips: ["10.0.0.0/8"], profile: null, tags: [] };
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [earlier, shadowedGroup], next_cursor: null } },
      { method: "GET", path: "/clients/shadowed-group", body: shadowedGroup },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, vipRef], next_cursor: null } },
    ]);
    const vShadowRef = renderApp("/clients/shadowed-group");
    const shadowForm = await screen.findByRole("form", { name: "Edit client" }, T);
    await waitFor(
      () =>
        expect(shadowForm.querySelector("[data-slot=impact]")).toHaveTextContent(
          "Because earlier entries own all of its MACs and source ranges, it cannot name devices directly, but its MACs and source ranges still affect profile admission because VIP references this client in admitted sources.",
        ),
      T,
    );
    expect(shadowForm.querySelector("[data-slot=impact]")).not.toHaveTextContent("cannot name devices or affect their profile");
    vShadowRef.unmount();

    // 5b) Empty-inventory names-only /16 under profiled /8 with no default profile explains fallthrough instead of unconditional refusal.
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [broad], next_cursor: null } },
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } },
    ]);
    const vEmptyFall = renderApp("/new/client");
    const newForm = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(newForm).getByLabelText("Source ranges"), "10.1.0.0/16{Enter}");
    await waitFor(
      () =>
        expect(newForm.querySelector("[data-slot=impact]")).toHaveTextContent(
          "It assigns no profile; matching queries fall through to another matching source range (such as broad) or, if none applies, are refused because no default profile is set.",
        ),
      T,
    );
    expect(newForm.querySelector("[data-slot=impact]")).not.toHaveTextContent("no default profile is set, so their queries are refused");
    vEmptyFall.unmount();
  });

  it("qualifies add-as-client and profile-device empty states when the retained device inventory is partial or unavailable", async () => {
    const partialDev = {
      key: "192.168.1.10",
      mac: null,
      macs: [],
      addresses: ["192.168.1.10"],
      name: null,
      ptr: null,
      dhcp_name: null,
      client: null,
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 1,
      blocked: 0,
      configured: { profile: "default", reason: "default", client: null },
    };

    // 1) Partial inventory on add-as-client (`/new/client?device=missing`) qualifies absence rather than claiming not retained.
    core([{ method: "GET", path: "/devices", body: { items: [partialDev], next_cursor: null, total: 5000, complete: false } }]);
    const vAddPartial = renderApp("/new/client?device=10.9.9.9");
    expect(
      await screen.findByText(
        /The device 10\.9\.9\.9 was not in the first 1 seen devices loaded from core \(more exist in the retained query log\), so the form starts empty\./,
        undefined,
        T,
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(/is not in the retained query log any more/)).toBeNull();
    vAddPartial.unmount();

    // 2) Unavailable inventory on add-as-client (`/new/client?device=10.9.9.9`) explains that seen devices could not be read.
    core([{ method: "GET", path: "/devices", status: 500, body: { error: { code: "internal", message: "boom" } } }]);
    const vAddErr = renderApp("/new/client?device=10.9.9.9");
    expect(
      await screen.findByText(/The seen devices could not be read from core, so details for 10\.9\.9\.9 could not be prefilled and the form starts empty\./, undefined, T),
    ).toBeInTheDocument();
    vAddErr.unmount();

    // 3) Partial inventory on profile-devices empty state qualifies that only the first N loaded devices were checked.
    core([{ method: "GET", path: "/devices", body: { items: [partialDev], next_cursor: null, total: 5000, complete: false } }]);
    const vProfPartial = renderApp("/profiles/p1/devices");
    expect(
      await screen.findByText(/None of the first 1 seen devices loaded from core gets it \(more exist in the retained query log\)\./, undefined, T),
    ).toBeInTheDocument();
    expect(screen.queryByText("No device seen in the retained query log gets it.")).toBeNull();
    vProfPartial.unmount();

    // 4) Unavailable inventory on profile-devices explains that seen devices could not be read.
    core([{ method: "GET", path: "/devices", status: 500, body: { error: { code: "internal", message: "boom" } } }]);
    const vProfErr = renderApp("/profiles/p1/devices");
    expect(
      await screen.findByText("Seen devices could not be read from core, so which devices get this profile is not known.", undefined, T),
    ).toBeInTheDocument();
    vProfErr.unmount();
  });

  it("handles unconfigured-MAC /8 fallthrough, addressless names-only range fallback, unconditional /16 shadowing, dual-stack all-changed default counts, and unknown previous defaults", async () => {
    const user = userEvent.setup();
    const mac = "02:aa:bb:cc:dd:01";
    const unconfMac = "02:aa:bb:cc:dd:99";
    const P2 = { ...DEFAULT, id: "p2", name: "Office" };
    const h = (key: string, addresses: string[] = [key]) => ({
      key,
      mac: null,
      macs: [],
      addresses,
      name: null,
      ptr: null,
      dhcp_name: null,
      client: null,
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 2,
      blocked: 0,
      configured: { profile: "default", reason: "default", client: null },
    });

    // 1) Empty-inventory names-only /16 under /8 admitted by an unconfigured MAC stays possible instead of promising refusal.
    const unconfVip = { ...DEFAULT, id: "vip", name: "VIP", admitted_sources: [{ network: "onlymac" }] };
    const broadVip = { name: "broad-vip", position: 0, macs: [], source_ips: ["10.0.0.0/8"], profile: "vip", tags: [] };
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [broadVip], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, unconfVip], next_cursor: null } },
      {
        method: "GET",
        path: "/networks",
        body: {
          items: [
            { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
            { id: "onlymac", name: "OnlyMAC", entries: [unconfMac], system: false },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } },
    ]);
    const v1 = renderApp("/new/client");
    const f1 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f1).getByLabelText("Source ranges"), "10.1.0.0/16{Enter}");
    await waitFor(
      () =>
        expect(f1.querySelector("[data-slot=impact]")).toHaveTextContent(
          "It assigns no profile; matching queries fall through to another matching source range (such as broad-vip) or, if none applies, are refused because no default profile is set.",
        ),
      T,
    );
    expect(f1.querySelector("[data-slot=impact]")).not.toHaveTextContent("no default profile is set, so their queries are refused");
    v1.unmount();

    // 2) Addressless names-only device cannot be promised future refusal on device-page when a range client could supply a profile.
    const namedOnly = { name: "laptop", position: 0, macs: [mac], source_ips: [], profile: null, tags: [] };
    const officeRange = { name: "office", position: 1, macs: [], source_ips: ["10.0.0.0/8"], profile: "p2", tags: [] };
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [namedOnly, officeRange], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, P2], next_cursor: null } },
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } },
      {
        method: "GET",
        path: "/devices/laptop/protection",
        body: {
          device: "laptop",
          client: "laptop",
          configured: { profile: null, reason: "none", client: null },
          observed: [],
          complete: true,
          range: { from: "2026-11-24T00:00:00Z", to: "2026-11-25T00:00:00Z", step_s: 86400, retained_from: null, clipped: false, complete: true, incomplete_reason: null },
        },
      },
    ]);
    const v2 = renderApp("/devices/laptop");
    expect(await screen.findByText(/No profile is confirmed by the current configuration without a seen source address/, undefined, T)).toBeInTheDocument();
    expect(screen.queryByText(/Its queries are refused\./)).toBeNull();
    v2.unmount();

    // 3) Client draft evaluator editing /8 below unread /24 and unconditional /16 classifies 10.1.2.5 as shadowed, not unknown reach.
    const customVip = { ...DEFAULT, id: "custom-vip", name: "CustomVIP", admitted_sources: [{ network: "custom" }] };
    const narrow = { name: "narrow", position: 0, macs: [], source_ips: ["10.1.2.0/24"], profile: "custom-vip", tags: [] };
    const mid = { name: "mid", position: 1, macs: [], source_ips: ["10.1.0.0/16"], profile: "default", tags: [] };
    const broad = { name: "broad", position: 2, macs: [], source_ips: ["10.0.0.0/8"], profile: "p1", tags: [] };
    core([
      { method: "GET", path: "/devices", body: { items: [h("10.1.2.5"), h("10.2.0.5")], next_cursor: null, total: 2, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [narrow, mid, broad], next_cursor: null } },
      { method: "GET", path: "/clients/broad", body: broad },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, P2, customVip], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    const v3 = renderApp("/clients/broad");
    const f3 = await screen.findByRole("form", { name: "Edit client" }, T);
    await waitFor(
      () =>
        expect(f3.querySelector("[data-slot=impact]")).toHaveTextContent(
          "1 matching device is matched by another entry's more specific source range, which takes precedence: 10.1.2.5.",
        ),
      T,
    );
    expect(f3.querySelector("[data-slot=impact]")).not.toHaveTextContent("Whether this entry reaches 1 matching device is not known yet");
    v3.unmount();

    // 5) DefaultProfile counts changed addresses independently of destination: dual-stack device with IPv4 -> v4-only
    //    and IPv6 -> refused counts as 1 seen device changed (not "on some observed addresses"), with per-address detail.
    const v4Only = { ...DEFAULT, id: "v4-only", name: "V4Only", admitted_sources: [{ network: "lan4" }] };
    const dual = { ...h("dual-box", ["fd00::1", "192.168.1.20"]), dhcp_name: "dual-box" };
    core([
      { method: "GET", path: "/devices", body: { items: [dual], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, v4Only], next_cursor: null } },
      {
        method: "GET",
        path: "/networks",
        body: {
          items: [
            { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
            { id: "lan4", name: "LAN v4", entries: ["192.168.1.0/24"], system: false },
          ],
          next_cursor: null,
        },
      },
    ]);
    const v5 = renderApp("/devices?tab=clients");
    await screen.findByText("No clients yet.", undefined, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "V4Only (v4-only)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "This changes the profile of 1 seen device that no client entry gives one.",
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
      "Future queries that reach the default will use the selected profile only if it admits their source.",
    );
    expect(document.querySelector("[data-slot=impact]")).not.toHaveTextContent("on some observed addresses");
    expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
      "Per-address effect: dual-box: 192.168.1.20 goes from the default profile (default) to the default profile (v4-only); fd00::1 loses the default profile (default): queries will be refused.",
    );
    v5.unmount();

    // 6) Client-page previous-assignment copy preserves an unknown previous default (settings failed), including with range fallthrough.
    const sub16 = { name: "sub16", position: 0, macs: [], source_ips: ["10.1.0.0/16"], profile: null, tags: [] };
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [sub16, broad], next_cursor: null } },
      { method: "GET", path: "/clients/sub16", body: sub16 },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, P2], next_cursor: null } },
      { method: "GET", path: "/settings", status: 500, body: { error: { code: "internal", message: "settings down" } } },
    ]);
    const v6 = renderApp("/clients/sub16");
    const f6 = await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(within(f6).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Office (p2)" }));
    await waitFor(
      () =>
        expect(f6.querySelector("[data-slot=impact]")).toHaveTextContent(
          "Before this change: fell through to another matching source range (such as broad) or an unknown default fallback (the default profile is not known yet).",
        ),
      T,
    );
    expect(f6.querySelector("[data-slot=impact]")).not.toHaveTextContent("or no profile.");
    v6.unmount();
  });

  it("stops fallthrough at intervening unconditional ranges, preserves addressless MAC-default uncertainty, keeps before-edit default status, and qualifies MAC-restricted default reach", async () => {
    const user = userEvent.setup();

    // 7) Names-only /24 under intervening unconditional /16 above MAC-restricted /8 stops fallthrough at /16.
    const unconfMac = "02:aa:bb:cc:dd:77";
    const unconfVip = { ...DEFAULT, id: "unconf-vip", name: "UnconfVIP", admitted_sources: [{ network: "unconf-only" }] };
    const mid16 = { name: "mid", position: 0, macs: [], source_ips: ["10.1.0.0/16"], profile: "p1", tags: [] };
    const broadVip = { name: "broad-vip", position: 1, macs: [], source_ips: ["10.0.0.0/8"], profile: "unconf-vip", tags: [] };
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [mid16, broadVip], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, unconfVip], next_cursor: null } },
      {
        method: "GET",
        path: "/networks",
        body: {
          items: [
            { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
            { id: "unconf-only", name: "UnconfOnly", entries: [unconfMac], system: false },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } },
    ]);
    const v7 = renderApp("/new/client");
    const f7 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f7).getByLabelText(/Name/), "sub24");
    const rangeInput = within(f7).getByLabelText("Source ranges");
    await user.type(rangeInput, "10.1.2.0/24{Enter}");
    await waitFor(
      () =>
        expect(f7.querySelector("[data-slot=impact]")).toHaveTextContent(
          "It assigns no profile; matching queries fall through to another matching source range (such as mid) or, if none applies, are refused because no default profile is set.",
        ),
      T,
    );
    expect(f7.querySelector("[data-slot=impact]")).not.toHaveTextContent("broad-vip");
    v7.unmount();

    // 7b) Empty-inventory remaining-reachability routed checks:
    //     - /24 below /16 admitting two /25 halves never reaches /8;
    //     - /24 below /16 and /8 both admitting only the same /25 half excludes /8;
    //     - names-only MAC client below /16 admitting its MAC excludes /8 admitting only 10.1.0.0/16.
    const bothHalvesProf = { ...DEFAULT, id: "both-halves", name: "BothHalves", admitted_sources: [{ network: "halves-net" }] };
    const firstHalfProf = { ...DEFAULT, id: "first-half", name: "FirstHalf", admitted_sources: [{ network: "first-half-net" }] };
    const macOnlyProf = { ...DEFAULT, id: "mac-only", name: "MacOnly", admitted_sources: [{ network: "mac-net" }] };
    const only10_1Prof = { ...DEFAULT, id: "only-10-1", name: "Only10_1", admitted_sources: [{ network: "only-10-1-net" }] };
    const ownedMac = "02:aa:bb:cc:dd:33";
    const reachNets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "halves-net", name: "HalvesNet", entries: ["10.1.2.0/25", "10.1.2.128/25"], system: false },
      { id: "first-half-net", name: "FirstHalfNet", entries: ["10.1.2.0/25"], system: false },
      { id: "mac-net", name: "MacNet", entries: [ownedMac], system: false },
      { id: "only-10-1-net", name: "Only10_1Net", entries: ["10.1.0.0/16"], system: false },
    ];
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "mid-halves", position: 0, macs: [], source_ips: ["10.1.0.0/16"], profile: "both-halves", tags: [] },
            { name: "broad-all", position: 1, macs: [], source_ips: ["10.0.0.0/8"], profile: "p1", tags: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, bothHalvesProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: reachNets, next_cursor: null } },
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } },
    ]);
    const v7b1 = renderApp("/new/client");
    const f7b1 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f7b1).getByLabelText(/Name/), "sub24-halves");
    await user.type(within(f7b1).getByLabelText("Source ranges"), "10.1.2.0/24{Enter}");
    await waitFor(
      () => expect(f7b1.querySelector("[data-slot=impact]")).toHaveTextContent("such as mid-halves"),
      T,
    );
    expect(f7b1.querySelector("[data-slot=impact]")).not.toHaveTextContent("broad-all");
    v7b1.unmount();

    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "mid-half", position: 0, macs: [], source_ips: ["10.1.0.0/16"], profile: "first-half", tags: [] },
            { name: "broad-same-half", position: 1, macs: [], source_ips: ["10.0.0.0/8"], profile: "first-half", tags: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, firstHalfProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: reachNets, next_cursor: null } },
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } },
    ]);
    const v7b2 = renderApp("/new/client");
    const f7b2 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f7b2).getByLabelText(/Name/), "sub24-same-half");
    await user.type(within(f7b2).getByLabelText("Source ranges"), "10.1.2.0/24{Enter}");
    await waitFor(
      () => expect(f7b2.querySelector("[data-slot=impact]")).toHaveTextContent("such as mid-half"),
      T,
    );
    expect(f7b2.querySelector("[data-slot=impact]")).not.toHaveTextContent("broad-same-half");
    v7b2.unmount();

    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "mid-mac", position: 0, macs: [], source_ips: ["10.1.0.0/16"], profile: "mac-only", tags: [] },
            { name: "broad-10-1", position: 1, macs: [], source_ips: ["10.0.0.0/8"], profile: "only-10-1", tags: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macOnlyProf, only10_1Prof], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: reachNets, next_cursor: null } },
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } },
    ]);
    const v7b3 = renderApp("/new/client");
    const f7b3 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f7b3).getByLabelText(/Name/), "mac-only-client");
    await user.type(within(f7b3).getByLabelText("MAC addresses"), `${ownedMac}{Enter}`);
    await waitFor(
      () => expect(f7b3.querySelector("[data-slot=impact]")).toHaveTextContent("such as mid-mac"),
      T,
    );
    expect(f7b3.querySelector("[data-slot=impact]")).not.toHaveTextContent("broad-10-1");
    v7b3.unmount();

    // 7c) Adding a formerly unknown MAC owner carries hidden-MAC alternatives for a range-named seen device
    //     rather than claiming it drops to refusal, and ::fffe:0:0/95 excludes mapped ::ffff:0:0/96 from IPv6 fallthrough.
    const seenRangeLan = {
      key: "lan",
      name: "lan",
      client: "lan",
      mac: null,
      macs: [],
      addresses: ["10.0.0.10"],
      dhcp_name: null,
      edge: EDGE,
      queries: 1,
      blocked: 0,
      last_seen: "2026-11-25T01:18:20Z",
      configured: { profile: null, reason: "none", client: null },
    };
    core([
      { method: "GET", path: "/devices", body: { items: [seenRangeLan], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [{ name: "lan", position: 0, macs: [], source_ips: ["10.0.0.0/24"], profile: "unconf-vip", tags: [] }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, unconfVip], next_cursor: null } },
      {
        method: "GET",
        path: "/networks",
        body: {
          items: [
            { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
            { id: "unconf-only", name: "UnconfOnly", entries: [unconfMac], system: false },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } },
    ]);
    const v7c1 = renderApp("/new/client");
    const f7c1 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f7c1).getByLabelText(/Name/), "new-owner");
    await user.type(within(f7c1).getByLabelText("MAC addresses"), `${unconfMac}{Enter}`);
    await user.click(within(f7c1).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }));
    await waitFor(
      () =>
        expect(f7c1.querySelector("[data-slot=impact]")).toHaveTextContent(
          "Whether this entry reaches 1 matching device is not known yet: lan gets an unknown profile (the device's MAC address is not known yet; could get p1).",
        ),
      T,
    );
    expect(f7c1.querySelector("[data-slot=impact]")).not.toHaveTextContent("no profile (queries refused)");
    v7c1.unmount();

    const fffe96Prof = { ...DEFAULT, id: "p-fffe96", name: "FFFE96", admitted_sources: [{ network: "fffe96-net" }] };
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "mid-v6", position: 0, macs: [], source_ips: ["::fffc:0:0/94"], profile: "p-fffe96", tags: [] },
            { name: "broad-v6", position: 1, macs: [], source_ips: ["::/0"], profile: "p1", tags: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, fffe96Prof], next_cursor: null } },
      {
        method: "GET",
        path: "/networks",
        body: {
          items: [
            { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
            { id: "fffe96-net", name: "FFFE96", entries: ["::fffe:0:0/96"], system: false },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } },
    ]);
    const v7c2 = renderApp("/new/client");
    const f7c2 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f7c2).getByLabelText(/Name/), "v6-95");
    await user.type(within(f7c2).getByLabelText("Source ranges"), "::fffe:0:0/95{Enter}");
    await waitFor(
      () => expect(f7c2.querySelector("[data-slot=impact]")).toHaveTextContent("such as mid-v6"),
      T,
    );
    expect(f7c2.querySelector("[data-slot=impact]")).not.toHaveTextContent("broad-v6");
    v7c2.unmount();

    // 7d) Guaranteed same profile (`p1`) on both MAC and range paths keeps `p1` known and explains only naming uncertainty (no self-contradiction).
    const lanNamesOnly = { name: "lan", position: 0, macs: [], source_ips: ["10.0.0.0/24"], profile: null, tags: [] };
    const seenLanDefault = {
      key: "lan",
      name: "lan",
      client: "lan",
      mac: null,
      macs: [],
      addresses: ["10.0.0.10"],
      dhcp_name: null,
      edge: EDGE,
      queries: 1,
      blocked: 0,
      last_seen: "2026-11-25T01:18:20Z",
      configured: { profile: "default", reason: "default", client: null },
    };
    core([
      { method: "GET", path: "/clients", pure: true, body: { items: [lanNamesOnly], next_cursor: null } },
      { method: "GET", path: "/devices", body: { items: [seenLanDefault], next_cursor: null, total: 1, complete: true } },
    ]);
    const v7d1 = renderApp("/new/client");
    const f7d1 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f7d1).getByLabelText(/Name/), "owner");
    await user.type(within(f7d1).getByLabelText("MAC addresses"), "02:00:00:00:00:01{Enter}");
    await user.type(within(f7d1).getByLabelText("Source ranges"), "10.0.0.0/8{Enter}");
    await user.click(within(f7d1).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }));
    const impact7d1 = f7d1.querySelector("[data-slot=impact]");
    await waitFor(() => expect(impact7d1).toHaveTextContent("Their queries get the profile p1"), T);
    expect(impact7d1).toHaveTextContent("lan gets profile p1 from this entry either way");
    expect(impact7d1).not.toHaveTextContent("an unknown profile");
    expect(impact7d1).not.toHaveTextContent("It names no device seen");
    v7d1.unmount();

    for (const same of [true, false]) {
      core([
        {
          method: "GET",
          path: "/clients",
          pure: true,
          body: { items: [{ name: "lan", position: 0, macs: [], source_ips: ["10.0.0.0/24"], profile: same ? "p1" : "default", tags: [] }], next_cursor: null },
        },
        {
          method: "GET",
          path: "/devices",
          body: {
            items: [
              {
                ...seenLanDefault,
                configured: { profile: same ? "p1" : "default", reason: "client_range", client: "lan" },
              },
            ],
            next_cursor: null,
            total: 1,
            complete: true,
          },
        },
      ]);
      const v7d2 = renderApp("/new/client");
      const f7d2 = await screen.findByRole("form", { name: "New client" }, T);
      await user.type(within(f7d2).getByLabelText(/Name/), "owner");
      await user.type(within(f7d2).getByLabelText("MAC addresses"), "02:00:00:00:00:01{Enter}");
      await user.click(within(f7d2).getByLabelText("Profile"));
      await user.click(await screen.findByRole("option", { name: "Kids (p1)" }));
      const impact7d2 = f7d2.querySelector("[data-slot=impact]");
      await waitFor(() => expect(impact7d2).toHaveTextContent("Whether this entry reaches 1"), T);
      expect(impact7d2).not.toHaveTextContent("It names no device seen");
      if (same) {
        expect(impact7d2).toHaveTextContent("lan gets profile p1 either way");
        expect(impact7d2).not.toHaveTextContent("an unknown profile");
      } else {
        expect(impact7d2).toHaveTextContent("an unknown profile (the device's MAC address is not known yet; could get p1)");
        expect(impact7d2).not.toHaveTextContent("Their queries get the profile p1.");
        expect(impact7d2).toHaveTextContent("Devices this entry reaches get the profile p1.");
      }
      v7d2.unmount();
    }

    // 8) Addressless range-only /devices/lan with no client profile and a default admitting an unconfigured MAC
    //    does not falsely promise refusal.
    const rangeOnlyLan = { name: "lan", position: 0, macs: [], source_ips: ["10.0.0.0/24"], profile: null, tags: [] };
    const seenLan: Rec[] = [];
    core([
      { method: "GET", path: "/devices", body: () => ({ items: seenLan, next_cursor: null, total: seenLan.length, complete: true }) },
      { method: "GET", path: "/clients", pure: true, body: { items: [rangeOnlyLan], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, unconfVip], next_cursor: null } },
      {
        method: "GET",
        path: "/networks",
        body: {
          items: [
            { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
            { id: "unconf-only", name: "UnconfOnly", entries: [unconfMac], system: false },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: "unconf-vip" } } },
      {
        method: "GET",
        path: "/devices/lan/protection",
        body: {
          device: "lan",
          client: "lan",
          configured: { profile: null, reason: "none", client: null },
          observed: [],
          complete: true,
          range: { from: "2026-11-24T00:00:00Z", to: "2026-11-25T00:00:00Z", step_s: 86400, retained_from: null, clipped: false, complete: true, incomplete_reason: null },
        },
      },
    ]);
    const v8 = renderApp("/devices/lan");
    const prot8 = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(prot8).toHaveTextContent(
          "No profile is confirmed by the current configuration without a seen source address or MAC.",
        ),
      T,
    );
    expect(prot8).not.toHaveTextContent("Its queries are refused.");
    v8.unmount();

    seenLan.push({
      key: "lan", name: "lan", client: "lan", mac: null, macs: [], addresses: ["10.0.0.10"],
      edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 1, blocked: 0,
      configured: { profile: null, reason: "none", client: null },
    });
    const seenView = renderApp("/devices/lan");
    const explanation = await screen.findByText(/profile for this address depends on the device's MAC address/i, {}, T);
    expect(explanation.closest("section")).not.toHaveTextContent("Its queries are refused.");
    seenView.unmount();

    // 9) Removing both /0 ranges from a client referenced by the default (alongside an unread network) and assigning
    //    a profile preserves the before-edit universally admitted default in "Before this change".
    const wideClient = { name: "wide", position: 0, macs: [], source_ips: ["0.0.0.0/0", "::/0"], profile: null, tags: [] };
    const defRefClient = { ...DEFAULT, id: "def", name: "Def", admitted_sources: [{ client: "wide" }, { network: "custom" }] };
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [wideClient], next_cursor: null } },
      { method: "GET", path: "/clients/wide", body: wideClient },
      { method: "GET", path: "/profiles", body: { items: [defRefClient, P1], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "networks down" } } },
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: "def" } } },
    ]);
    const v9 = renderApp("/clients/wide");
    const f9 = await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(within(f9).getByRole("button", { name: "Remove 0.0.0.0/0" }));
    await user.click(within(f9).getByRole("button", { name: "Remove ::/0" }));
    await user.type(within(f9).getByLabelText("Source ranges"), "10.0.0.0/24{Enter}");
    await user.click(within(f9).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }));
    await waitFor(
      () => expect(f9.querySelector("[data-slot=impact]")).toHaveTextContent("Before this change: the default (def)."),
      T,
    );
    expect(f9.querySelector("[data-slot=impact]")).not.toHaveTextContent("unknown default fallback");
    v9.unmount();

    // 10) DefaultProfile `none -> MAC-restricted default`: qualifies future default reach by source admission
    //     both when seen devices are loaded (0 address-only devices change) and when `/devices` is unavailable.
    const addrOnlySeen = {
      key: "10.0.0.5",
      mac: null,
      macs: [],
      addresses: ["10.0.0.5"],
      name: null,
      client: null,
      dhcp_name: null,
      edge: EDGE,
      queries: 2,
      blocked: 0,
      last_seen: "2026-11-23T10:00:00Z",
      configured: { profile: null, reason: "none", client: null },
    };
    core([
      { method: "GET", path: "/devices", body: { items: [addrOnlySeen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, unconfVip], next_cursor: null } },
      {
        method: "GET",
        path: "/networks",
        body: {
          items: [
            { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
            { id: "unconf-only", name: "UnconfOnly", entries: [unconfMac], system: false },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } },
    ]);
    const v10a = renderApp("/devices?tab=clients");
    await screen.findByText("No clients yet.", undefined, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "UnconfVIP (unconf-vip)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "This changes the profile of 0 seen devices that no client entry gives one.",
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
      "Future queries that reach the default will use the selected profile only if it admits their source.",
    );
    expect(document.querySelector("[data-slot=impact]")).not.toHaveTextContent("of every device");
    v10a.unmount();

    core([
      { method: "GET", path: "/devices", status: 500, body: { error: { code: "internal", message: "devices down" } } },
      { method: "GET", path: "/clients", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, unconfVip], next_cursor: null } },
      {
        method: "GET",
        path: "/networks",
        body: {
          items: [
            { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
            { id: "unconf-only", name: "UnconfOnly", entries: [unconfMac], system: false },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } },
    ]);
    const v10b = renderApp("/devices?tab=clients");
    await screen.findByText("No clients yet.", undefined, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "UnconfVIP (unconf-vip)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "The number of affected devices is not known yet. Future queries that reach the default will use the selected profile only if it admits their source.",
        ),
      T,
    );
    v10b.unmount();
  });

  it("uses actual range reachability on the client form for split coverage, narrower fallthrough, and reachable gaps", async () => {
    const user = userEvent.setup();
    const office = { ...P1, id: "office", name: "Office", admitted_sources: [{ network: "office" }] };

    // 1) New /8 -> p1 draft completely covered by two /9 clients admitting everyone must not promise p1 or future naming.
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "left", position: 0, macs: [], source_ips: ["10.0.0.0/9"], profile: "default", tags: [] },
            { name: "right", position: 1, macs: [], source_ips: ["10.128.0.0/9"], profile: "default", tags: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1, office], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "unavailable" } } },
    ]);
    const v1 = renderApp("/new/client");
    const f1 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f1).getByLabelText(/Name/), "broad8");
    await user.type(within(f1).getByLabelText("Source ranges"), "10.0.0.0/8{Enter}");
    await user.click(within(f1).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }));
    const impact1 = () => f1.querySelector("[data-slot=impact]") as HTMLElement;
    await waitFor(
      () =>
        expect(impact1()).toHaveTextContent(
          "More specific source ranges already cover every address on this entry, so it cannot name devices directly unless those entries change.",
        ),
      T,
    );
    expect(impact1()).toHaveTextContent(
      "More specific entries already handle every address it covers, so profile p1 cannot take effect through this entry unless those entries change.",
    );
    expect(impact1()).not.toHaveTextContent("It still applies to a device that matches later");
    expect(impact1()).not.toHaveTextContent("Their queries get the profile p1.");
    await user.click(within(f1).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Office (office)" }));
    expect(impact1()).toHaveTextContent("profile office cannot take effect through this entry");
    v1.unmount();

    // 2) Narrower fallthrough control (left /9 names-only, right /9 default): cannot name directly, CAN supply p1 by fallthrough.
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "left", position: 0, macs: [], source_ips: ["10.0.0.0/9"], profile: null, tags: [] },
            { name: "right", position: 1, macs: [], source_ips: ["10.128.0.0/9"], profile: "default", tags: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1], next_cursor: null } },
    ]);
    const v2 = renderApp("/new/client");
    const f2 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f2).getByLabelText(/Name/), "broad8-ft");
    await user.type(within(f2).getByLabelText("Source ranges"), "10.0.0.0/8{Enter}");
    await user.click(within(f2).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }));
    const impact2 = () => f2.querySelector("[data-slot=impact]") as HTMLElement;
    await waitFor(
      () =>
        expect(impact2()).toHaveTextContent(
          "More specific source ranges already cover every address on this entry, so it cannot name devices directly; it can still supply its profile by fallthrough.",
        ),
      T,
    );
    expect(impact2()).toHaveTextContent("Queries that fall through narrower entries get the profile p1.");
    expect(impact2()).not.toHaveTextContent("cannot take effect");
    v2.unmount();

    // 3) Genuinely reachable gap control (/9 + /10 leaving 10.192.0.0/10 uncovered): both naming and p1 remain reachable.
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "left", position: 0, macs: [], source_ips: ["10.0.0.0/9"], profile: "default", tags: [] },
            { name: "quarter", position: 1, macs: [], source_ips: ["10.128.0.0/10"], profile: "default", tags: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, P1], next_cursor: null } },
    ]);
    const v3 = renderApp("/new/client");
    const f3 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f3).getByLabelText(/Name/), "broad8-gap");
    await user.type(within(f3).getByLabelText("Source ranges"), "10.0.0.0/8{Enter}");
    await user.click(within(f3).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }));
    const impact3 = () => f3.querySelector("[data-slot=impact]") as HTMLElement;
    await waitFor(() => expect(impact3()).toHaveTextContent("It still applies to a device that matches later."), T);
    expect(impact3()).toHaveTextContent("Their queries get the profile p1.");
    v3.unmount();

    // 4) Correlated identical-admission unread-network shadowing: two /9 -> office covering /8 -> office
    //    when /networks fails is still proven unreachable, whereas differing unread admission stays unknown.
    const officeProf = { ...P1, id: "office", name: "Office", admitted_sources: [{ network: "office-net" }] };
    const otherUnreadProf = { ...P1, id: "other-unread", name: "OtherUnread", admitted_sources: [{ network: "other-net" }] };
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "left", position: 0, macs: [], source_ips: ["10.0.0.0/9"], profile: "office", tags: [] },
            { name: "right", position: 1, macs: [], source_ips: ["10.128.0.0/9"], profile: "office", tags: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, officeProf, otherUnreadProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    const v4 = renderApp("/new/client");
    const f4 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f4).getByLabelText(/Name/), "broad8-office");
    await user.type(within(f4).getByLabelText("Source ranges"), "10.0.0.0/8{Enter}");
    await user.click(within(f4).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Office (office)" }));
    const impact4 = () => f4.querySelector("[data-slot=impact]") as HTMLElement;
    await waitFor(
      () =>
        expect(impact4()).toHaveTextContent(
          "More specific entries already handle every address it covers, so profile office cannot take effect through this entry unless those entries change.",
        ),
      T,
    );
    expect(impact4()).not.toHaveTextContent("is not known yet");
    v4.unmount();

    // Control: differing unread admission on `left` keeps fallthrough unknown.
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "left", position: 0, macs: [], source_ips: ["10.0.0.0/9"], profile: "other-unread", tags: [] },
            { name: "right", position: 1, macs: [], source_ips: ["10.128.0.0/9"], profile: "office", tags: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, officeProf, otherUnreadProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    const v5 = renderApp("/new/client");
    const f5 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f5).getByLabelText(/Name/), "broad8-office-ctrl");
    await user.type(within(f5).getByLabelText("Source ranges"), "10.0.0.0/8{Enter}");
    await user.click(within(f5).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "Office (office)" }));
    const impact5 = () => f5.querySelector("[data-slot=impact]") as HTMLElement;
    await waitFor(() => expect(impact5()).toHaveTextContent("is not known yet"), T);
    expect(impact5()).not.toHaveTextContent("cannot take effect");
    v5.unmount();

    // 5) Combined prefix-path unread-network shadowing: /8 -> ab (net-a ∨ net-b) covered by two /9 -> only-a
    //    and four /10 -> only-b with /networks failing proves both draft and seen device unreachable/shadowed,
    //    while dropping one /10 child keeps both unknown.
    const onlyAProf = { ...P1, id: "only-a", name: "OnlyA", admitted_sources: [{ network: "net-a" }] };
    const onlyBProf = { ...P1, id: "only-b", name: "OnlyB", admitted_sources: [{ network: "net-b" }] };
    const abProf = { ...P1, id: "ab", name: "AB", admitted_sources: [{ network: "net-a" }, { network: "net-b" }] };
    const combinedClients = [
      { name: "a0", position: 0, macs: [], source_ips: ["10.0.0.0/9"], profile: "only-a", tags: [] },
      { name: "a1", position: 1, macs: [], source_ips: ["10.128.0.0/9"], profile: "only-a", tags: [] },
      { name: "b0", position: 2, macs: [], source_ips: ["10.0.0.0/10"], profile: "only-b", tags: [] },
      { name: "b1", position: 3, macs: [], source_ips: ["10.64.0.0/10"], profile: "only-b", tags: [] },
      { name: "b2", position: 4, macs: [], source_ips: ["10.128.0.0/10"], profile: "only-b", tags: [] },
      { name: "b3", position: 5, macs: [], source_ips: ["10.192.0.0/10"], profile: "only-b", tags: [] },
    ];
    const seenQ0 = {
      key: "10.0.0.5",
      mac: null,
      macs: [],
      addresses: ["10.0.0.5"],
      name: null,
      ptr: null,
      dhcp_name: null,
      client: "b0",
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 1,
      blocked: 0,
      configured: { profile: null, reason: "none" as const, client: null },
    };
    core([
      { method: "GET", path: "/devices", body: { items: [seenQ0], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: combinedClients, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, onlyAProf, onlyBProf, abProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    const v6 = renderApp("/new/client");
    const f6 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f6).getByLabelText(/Name/), "broad8-ab");
    await user.type(within(f6).getByLabelText("Source ranges"), "10.0.0.0/8{Enter}");
    await user.click(within(f6).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "AB (ab)" }));
    const impact6 = () => f6.querySelector("[data-slot=impact]") as HTMLElement;
    await waitFor(
      () =>
        expect(impact6()).toHaveTextContent(
          "More specific entries already handle every address it covers, so profile ab cannot take effect through this entry unless those entries change.",
        ),
      T,
    );
    expect(impact6()).toHaveTextContent("1 matching device is matched by another entry's more specific source range, which takes precedence: b0.");
    expect(impact6()).not.toHaveTextContent("Whether this entry reaches");
    expect(impact6()).not.toHaveTextContent("Whether profile ab");
    v6.unmount();

    // Missing child control: drop `b3` (10.192.0.0/10) with seen device at 10.192.0.5 -> stays unknown.
    const seenQ3 = { ...seenQ0, key: "10.192.0.5", addresses: ["10.192.0.5"], client: "a1" };
    core([
      { method: "GET", path: "/devices", body: { items: [seenQ3], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: combinedClients.slice(0, 5), next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, onlyAProf, onlyBProf, abProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    const v7 = renderApp("/new/client");
    const f7 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f7).getByLabelText(/Name/), "broad8-ab-gap");
    await user.type(within(f7).getByLabelText("Source ranges"), "10.0.0.0/8{Enter}");
    await user.click(within(f7).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "AB (ab)" }));
    const impact7 = () => f7.querySelector("[data-slot=impact]") as HTMLElement;
    await waitFor(() => expect(impact7()).toHaveTextContent("Whether this entry reaches 1 matching device is not known yet"), T);
    expect(impact7()).not.toHaveTextContent("cannot take effect");
    v7.unmount();

    // 6) MAC-only profileless draft with wide /29 (A∨B) covered by two /30 (A) + four /31 (B) when /networks fails:
    //    must exclude impossible `wide29` from fallthrough suppliers, and include `wide29` when one /31 is removed.
    const mac29Clients = [
      { name: "wide29", position: 0, macs: [], source_ips: ["10.0.0.0/29"], profile: "ab", tags: [] },
      { name: "a0", position: 1, macs: [], source_ips: ["10.0.0.0/30"], profile: "only-a", tags: [] },
      { name: "a1", position: 2, macs: [], source_ips: ["10.0.0.4/30"], profile: "only-a", tags: [] },
      { name: "b0", position: 3, macs: [], source_ips: ["10.0.0.0/31"], profile: "only-b", tags: [] },
      { name: "b1", position: 4, macs: [], source_ips: ["10.0.0.2/31"], profile: "only-b", tags: [] },
      { name: "b2", position: 5, macs: [], source_ips: ["10.0.0.4/31"], profile: "only-b", tags: [] },
      { name: "b3", position: 6, macs: [], source_ips: ["10.0.0.6/31"], profile: "only-b", tags: [] },
    ];
    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: mac29Clients, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, onlyAProf, onlyBProf, abProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    const v8 = renderApp("/new/client");
    const f8 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f8).getByLabelText(/Name/), "mac-no-prof");
    await user.type(within(f8).getByLabelText("MAC addresses"), "02:aa:bb:cc:dd:01{Enter}");
    const impact8 = () => f8.querySelector("[data-slot=impact]") as HTMLElement;
    await waitFor(() => expect(impact8()).toHaveTextContent("matching queries fall through to another matching source range (such as a0, a1, b0, b1 and 2 more)"), T);
    expect(impact8().textContent).not.toContain("wide29");
    v8.unmount();

    core([
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: mac29Clients.slice(0, 6), next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, onlyAProf, onlyBProf, abProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    const v9 = renderApp("/new/client");
    const f9 = await screen.findByRole("form", { name: "New client" }, T);
    await user.type(within(f9).getByLabelText(/Name/), "mac-no-prof-gap");
    await user.type(within(f9).getByLabelText("MAC addresses"), "02:aa:bb:cc:dd:01{Enter}");
    const impact9 = () => f9.querySelector("[data-slot=impact]") as HTMLElement;
    await waitFor(() => expect(impact9()).toHaveTextContent("wide29"), T);
    v9.unmount();

    // 7) Default-profile editor with addressless seen device: unset -> AB with full IPv4+IPv6 coverage of A & B
    //    gives zero affected/unknown, whereas dropping one IPv6 quarter (`c000::/2`) reports unknown.
    const fullSpaceClients = [
      { name: "v4-a0", position: 0, macs: [], source_ips: ["0.0.0.0/1"], profile: "only-a", tags: [] },
      { name: "v4-a1", position: 1, macs: [], source_ips: ["128.0.0.0/1"], profile: "only-a", tags: [] },
      { name: "v4-b0", position: 2, macs: [], source_ips: ["0.0.0.0/2"], profile: "only-b", tags: [] },
      { name: "v4-b1", position: 3, macs: [], source_ips: ["64.0.0.0/2"], profile: "only-b", tags: [] },
      { name: "v4-b2", position: 4, macs: [], source_ips: ["128.0.0.0/2"], profile: "only-b", tags: [] },
      { name: "v4-b3", position: 5, macs: [], source_ips: ["192.0.0.0/2"], profile: "only-b", tags: [] },
      { name: "v6-a0", position: 6, macs: [], source_ips: ["::/1"], profile: "only-a", tags: [] },
      { name: "v6-a1", position: 7, macs: [], source_ips: ["8000::/1"], profile: "only-a", tags: [] },
      { name: "v6-b0", position: 8, macs: [], source_ips: ["::/2"], profile: "only-b", tags: [] },
      { name: "v6-b1", position: 9, macs: [], source_ips: ["4000::/2"], profile: "only-b", tags: [] },
      { name: "v6-b2", position: 10, macs: [], source_ips: ["8000::/2"], profile: "only-b", tags: [] },
      { name: "v6-b3", position: 11, macs: [], source_ips: ["c000::/2"], profile: "only-b", tags: [] },
    ];
    const addrlessSeen = {
      key: "no-ip-seen",
      mac: null,
      macs: [],
      addresses: [],
      name: null,
      ptr: null,
      dhcp_name: null,
      client: null,
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 1,
      blocked: 0,
      configured: { profile: null, reason: "none" as const, client: null },
    };
    const noDefaultSettings = { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } };
    core([
      { method: "GET", path: "/settings", body: noDefaultSettings },
      { method: "GET", path: "/devices", body: { items: [addrlessSeen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: fullSpaceClients, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, onlyAProf, onlyBProf, abProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    const v10 = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "AB (ab)" }));
    await waitFor(
      () => expect(document.querySelector("[data-slot=impact]")).toHaveTextContent("This changes the profile of 0 seen devices that no client entry gives one."),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")).not.toHaveTextContent("is not known yet");
    v10.unmount();

    core([
      { method: "GET", path: "/settings", body: noDefaultSettings },
      { method: "GET", path: "/devices", body: { items: [addrlessSeen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: fullSpaceClients.slice(0, 11), next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, onlyAProf, onlyBProf, abProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    const v11 = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "AB (ab)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "Whether this changes the profile of 1 seen device is not known yet",
        ),
      T,
    );
    v11.unmount();
  });

  it("reorders the list, which decides which entry wins", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/devices?tab=clients");
    const table = await screen.findByRole("table", { name: "Clients" }, T);
    expect(screen.getByText(/The first entry that names the device wins/)).toBeInTheDocument();
    expect(within(table).getByRole("link", { name: "tablet" })).toHaveAttribute("href", "/clients/tablet");
    await user.click(within(table).getByRole("button", { name: "Move lan up" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/clients/order", body: { names: ["lan", "tablet"] } });
    await waitFor(() => expect(document.querySelector("[data-slot=outcome]")).toHaveTextContent("Order saved: lan is now number 1"), T);
  });

  it("changes the default profile only on Save, after saying who it reaches", async () => {
    const user = userEvent.setup();
    const { calls } = core([{ method: "PUT", path: "/settings", body: {} }]);
    renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "None (refuse)" }));
    // Five seen devices have no entry that gives them a profile: phone, laptop (names only) and three no entry names.
    expect(await screen.findByText(/This changes the profile of 5 seen devices that no client entry gives one: their queries will be refused/, undefined, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Save default profile" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/settings", body: { default_profile: null } });
    await waitFor(() => expect(document.querySelector("[data-slot=outcome]")).toHaveTextContent("Default profile saved"), T);
  });
});

describe("a profile's devices", () => {
  it("says who gets the profile and what its devices asked for", async () => {
    const { calls } = core();
    renderApp("/profiles/p1/devices");
    expect(await screen.findByText("8 queries, 4 blocked", undefined, T)).toBeInTheDocument();
    expect(screen.getByText("2 queries, 1 blocked")).toBeInTheDocument();
    expect(gets(calls, "/query-summary")[0]!.query.get("profile")).toBe("p1");
    const who = screen.getByRole("heading", { name: "Who gets this profile" }).closest("section") as HTMLElement;
    expect(who).toHaveTextContent("It is not the default profile. 1 client entry assigns it: tablet.");
    expect(within(who).getByRole("list", { name: "Seen devices that get this profile" }).querySelectorAll("li")).toHaveLength(1);
    expect(within(screen.getByRole("list", { name: "Temporary allows" })).getByText("ads.example")).toBeInTheDocument();
    // A device of the range links to its page, keeping the range.
    expect(screen.getByRole("link", { name: "192.0.2.11" })).toHaveAttribute("href", "/devices/192.0.2.11?range=24h");
  });

  it("qualifies default-profile reach by source admission on the default profile's devices page", async () => {
    core();
    renderApp("/profiles/default/devices");
    const who = (await screen.findByRole("heading", { name: "Who gets this profile" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(who).toHaveTextContent(
          "It is the default profile: devices no client entry gives a profile get it when its admitted sources allow them.",
        ),
      T,
    );
  });

  it("lists its devices' temporary allows with whose each is and its state", async () => {
    core([{ method: "GET", path: "/query-summary", body: W5["/query-summary?profile=p1 (revoked)"] }]);
    renderApp("/profiles/p1/devices");
    const allows = await screen.findByRole("list", { name: "Temporary allows" }, T);
    const revoked = within(allows).getByText("ads.example").closest("li")!;
    expect(within(revoked).getByText("Revoked", { selector: "[data-slot=badge]" })).toBeInTheDocument();
    expect(revoked).toHaveTextContent("for tablet");
    expect(revoked).toHaveTextContent(/confirmed .*ago|confirmed in/);
    const expired = within(allows).getByText("198.51.100.7").closest("li")!;
    expect(within(expired).getByText("Expired")).toBeInTheDocument();
    expect(expired).toHaveTextContent("for 192.0.2.11");
    expect(within(allows.closest("section") as HTMLElement).getByRole("link", { name: "Temporary allows" })).toHaveAttribute("href", "/temporary-allows");
  });
});

describe("device identity naming vs protection supplier and default-fallback reasons", () => {
  const closedProf = { ...DEFAULT, id: "closed", name: "Closed", admitted_sources: [] };
  const otherNetOnlyProf = { ...DEFAULT, id: "other-only", name: "OtherOnly", admitted_sources: [{ network: "other-net" }] };
  const familyProf = { ...DEFAULT, id: "family", name: "Family", admitted_sources: [{ network: "everyone" }] };
  const nets = [
    { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
    { id: "other-net", name: "OtherNet", entries: ["198.51.100.0/24"], system: false },
  ];
  const protRange = {
    from: "2026-11-24T00:00:00Z",
    to: "2026-11-25T00:00:00Z",
    step_s: 86400,
    retained_from: null,
    clipped: false,
    complete: true,
    incomplete_reason: null,
  };

  it("links the naming owner in Identity while preserving the range supplier in Protection across MAC, multi-address, and ambiguous-MAC cases", async () => {
    const mac1 = "02:aa:bb:cc:dd:01";
    const mac2 = "02:aa:bb:cc:dd:02";
    const nursery = { name: "nursery", position: 0, macs: [mac1], source_ips: [], profile: null, tags: [] };
    const house = { name: "house", position: 1, macs: [], source_ips: ["10.0.0.0/24"], profile: "family", tags: [] };
    const seenNursery = {
      key: "nursery",
      mac: mac1,
      macs: [mac1],
      addresses: ["10.0.0.5"],
      name: "nursery",
      ptr: null,
      dhcp_name: null,
      client: "nursery",
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 5,
      blocked: 0,
      configured: { profile: "family", reason: "client_range" as const, client: "house" },
    };

    // 1) MAC client `nursery` names the device while range client `house` supplies `family`:
    //    Identity links `nursery` (NOT `house`), while Protection preserves supplier `house`.
    core([
      { method: "GET", path: "/devices", body: { items: [seenNursery], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [nursery, house], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, familyProf, closedProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: nets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/nursery/protection",
        body: { device: "nursery", client: "nursery", configured: seenNursery.configured, observed: [], complete: true, range: protRange },
      },
    ]);
    const v1 = renderApp("/devices/nursery");
    const prot1 = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    const id1 = (await screen.findByRole("heading", { name: "Identity" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(prot1).toHaveTextContent(
          "By the current configuration it gets the profile family because the client entry house, whose source range contains its address, assigns it.",
        ),
      T,
    );
    expect(within(prot1).getByRole("link", { name: "house" })).toHaveAttribute("href", "/clients/house");
    expect(within(prot1).getByLabelText("Profile assigned by the client entry house")).toBeInTheDocument();
    const idClient1 = within(id1).getByText("Client entry", { selector: "dt" }).nextElementSibling as HTMLElement;
    expect(within(idClient1).getByRole("link", { name: "nursery" })).toHaveAttribute("href", "/clients/nursery");
    expect(within(idClient1).queryByRole("link", { name: "house" })).toBeNull();
    v1.unmount();

    // 2) Multi-address split without MAC (`10.0.0.5` -> `nursery-sub`, `10.0.0.200` -> `house`, `192.168.1.5` -> none):
    //    Identity lists and links every naming owner with its address while Protection preserves supplier `house`.
    const nurserySub = { name: "nursery-sub", position: 0, macs: [], source_ips: ["10.0.0.0/25"], profile: null, tags: [] };
    const multiAddrSeen = {
      key: "multi-box",
      mac: null,
      macs: [],
      addresses: ["10.0.0.5", "10.0.0.200", "192.168.1.5"],
      name: null,
      ptr: null,
      dhcp_name: "multi-box",
      client: null,
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 4,
      blocked: 0,
      configured: { profile: "family", reason: "client_range" as const, client: "house" },
    };
    core([
      { method: "GET", path: "/devices", body: { items: [multiAddrSeen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [nurserySub, house], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, familyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: nets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/multi-box/protection",
        body: { device: "multi-box", client: null, configured: multiAddrSeen.configured, observed: [], complete: true, range: protRange },
      },
    ]);
    const v2 = renderApp("/devices/multi-box");
    const prot2 = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    const id2 = (await screen.findByRole("heading", { name: "Identity" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(prot2).toHaveTextContent("because the client entry house, whose source range contains its address, assigns it."), T);
    const idClient2 = within(id2).getByText("Client entry", { selector: "dt" }).nextElementSibling as HTMLElement;
    expect(idClient2).toHaveTextContent("Depends on source address: nursery-sub (10.0.0.5); house (10.0.0.200); none (192.168.1.5)");
    expect(within(idClient2).getByRole("link", { name: "nursery-sub" })).toHaveAttribute("href", "/clients/nursery-sub");
    expect(within(idClient2).getByRole("link", { name: "house" })).toHaveAttribute("href", "/clients/house");
    v2.unmount();

    // 3) Ambiguous multi-MAC device (`mac1` owned by `nursery`, `mac2` owned by `guest`, `house` supplies `family`):
    //    Identity links both `nursery` and `guest` while Protection preserves supplier `house`.
    const guest = { name: "guest", position: 0, macs: [mac2], source_ips: [], profile: null, tags: [] };
    const nurseryMultiMac = { name: "nursery", position: 1, macs: [mac1, mac2], source_ips: [], profile: null, tags: [] };
    const ambigMacSeen = {
      ...seenNursery,
      macs: [mac1, mac2],
    };
    core([
      { method: "GET", path: "/devices", body: { items: [ambigMacSeen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [guest, nurseryMultiMac, house], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, familyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: nets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/nursery/protection",
        body: { device: "nursery", client: "nursery", configured: ambigMacSeen.configured, observed: [], complete: true, range: protRange },
      },
    ]);
    const v3 = renderApp("/devices/nursery");
    const prot3 = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    const id3 = (await screen.findByRole("heading", { name: "Identity" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(prot3).toHaveTextContent("because the client entry house, whose source range contains its address, assigns it."), T);
    const idClient3 = within(id3).getByText("Client entry", { selector: "dt" }).nextElementSibling as HTMLElement;
    expect(idClient3).toHaveTextContent(`Depends on MAC address: nursery (${mac1}); guest (${mac2})`);
    expect(within(idClient3).getByRole("link", { name: "nursery" })).toHaveAttribute("href", "/clients/nursery");
    expect(within(idClient3).getByRole("link", { name: "guest" })).toHaveAttribute("href", "/clients/guest");
    v3.unmount();
  });

  it("renders the actual assigned profile and reason on default fallback and refusal (profileless, missing, and ineligible)", async () => {
    const mac = "02:aa:bb:cc:dd:11";
    const mkSeen = (configured: { profile: string | null; reason: "default" | "none"; client: null }) => ({
      key: "nursery",
      mac,
      macs: [mac],
      addresses: ["10.0.0.5"],
      name: "nursery",
      ptr: null,
      dhcp_name: null,
      client: "nursery",
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 3,
      blocked: 0,
      configured,
    });

    // 1) Ineligible profile `'closed'` (`admitted_sources: []`) on default fallback:
    const seenDef = mkSeen({ profile: "default", reason: "default", client: null });
    core([
      { method: "GET", path: "/devices", body: { items: [seenDef], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "nursery", position: 0, macs: [mac], source_ips: [], profile: "closed", tags: [] }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, closedProf, otherNetOnlyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: nets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/nursery/protection",
        body: { device: "nursery", client: "nursery", configured: seenDef.configured, observed: [], complete: true, range: protRange },
      },
    ]);
    const vClosed = renderApp("/devices/nursery");
    const protClosed = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protClosed).toHaveTextContent(
          "By the current configuration it gets the profile default because it is the default profile: the client entry nursery names this device and assigns the profile closed, which does not admit this device.",
        ),
      T,
    );
    expect(protClosed.textContent).not.toContain("assigns no profile");
    expect(within(protClosed).getByRole("link", { name: "closed" })).toHaveAttribute("href", "/profiles/closed");
    vClosed.unmount();

    // 2) Non-matching network profile `'other-only'` on default fallback:
    core([
      { method: "GET", path: "/devices", body: { items: [seenDef], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "nursery", position: 0, macs: [mac], source_ips: [], profile: "other-only", tags: [] }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, otherNetOnlyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: nets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/nursery/protection",
        body: { device: "nursery", client: "nursery", configured: seenDef.configured, observed: [], complete: true, range: protRange },
      },
    ]);
    const vOtherNet = renderApp("/devices/nursery");
    const protOtherNet = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protOtherNet).toHaveTextContent(
          "the client entry nursery names this device and assigns the profile other-only, which does not admit this device.",
        ),
      T,
    );
    expect(protOtherNet.textContent).not.toContain("assigns no profile");
    vOtherNet.unmount();

    // 3) Missing profile `'ghost'` on default fallback:
    core([
      { method: "GET", path: "/devices", body: { items: [seenDef], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "nursery", position: 0, macs: [mac], source_ips: [], profile: "ghost", tags: [] }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: nets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/nursery/protection",
        body: { device: "nursery", client: "nursery", configured: seenDef.configured, observed: [], complete: true, range: protRange },
      },
    ]);
    const vGhost = renderApp("/devices/nursery");
    const protGhost = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protGhost).toHaveTextContent(
          "By the current configuration it gets the profile default because it is the default profile: the client entry nursery names this device and assigns the profile ghost, which does not exist.",
        ),
      T,
    );
    expect(protGhost.textContent).not.toContain("assigns no profile");
    expect(within(protGhost).queryByRole("link", { name: "ghost" })).toBeNull();
    vGhost.unmount();

    // 4) Truly profileless client (`profile: null`) on default fallback:
    core([
      { method: "GET", path: "/devices", body: { items: [seenDef], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "nursery", position: 0, macs: [mac], source_ips: [], profile: null, tags: [] }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: nets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/nursery/protection",
        body: { device: "nursery", client: "nursery", configured: seenDef.configured, observed: [], complete: true, range: protRange },
      },
    ]);
    const vProfileless = renderApp("/devices/nursery");
    const protProfileless = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protProfileless).toHaveTextContent(
          "By the current configuration it gets the profile default because it is the default profile: the client entry nursery names this device but assigns no profile.",
        ),
      T,
    );
    vProfileless.unmount();

    // 5) Truly profileless MAC entry + passed-over ineligible matching range (`house` -> `closed`) on default fallback:
    core([
      { method: "GET", path: "/devices", body: { items: [seenDef], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "nursery", position: 0, macs: [mac], source_ips: [], profile: null, tags: [] },
            { name: "house", position: 1, macs: [], source_ips: ["10.0.0.0/24"], profile: "closed", tags: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, closedProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: nets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/nursery/protection",
        body: { device: "nursery", client: "nursery", configured: seenDef.configured, observed: [], complete: true, range: protRange },
      },
    ]);
    const vRangeClosed = renderApp("/devices/nursery");
    const protRangeClosed = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protRangeClosed).toHaveTextContent(
          "the client entry nursery names this device but assigns no profile, and matching source range house assigns closed, which does not admit this device.",
        ),
      T,
    );
    vRangeClosed.unmount();

    // 6) Refusal (`default_profile: null`) with ineligible `'closed'`: renders actual assignment and reason.
    const noDefaultSettings = { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } };
    const seenNone = mkSeen({ profile: null, reason: "none", client: null });
    core([
      { method: "GET", path: "/settings", body: noDefaultSettings },
      { method: "GET", path: "/devices", body: { items: [seenNone], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "nursery", position: 0, macs: [mac], source_ips: [], profile: "closed", tags: [] }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, closedProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: nets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/nursery/protection",
        body: { device: "nursery", client: "nursery", configured: seenNone.configured, observed: [], complete: true, range: protRange },
      },
    ]);
    const vRefuseClosed = renderApp("/devices/nursery");
    const protRefuseClosed = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protRefuseClosed).toHaveTextContent(
          "No profile applies by the current configuration: the client entry nursery names this device and assigns the profile closed, which does not admit this device, and no default profile is set. Its queries are refused.",
        ),
      T,
    );
    vRefuseClosed.unmount();
  });

  it("keeps the refused MAC visible in a seen row with four outcomes", async () => {
    const macs = ["02:aa:bb:cc:dd:41", "02:aa:bb:cc:dd:42", "02:aa:bb:cc:dd:43", "02:aa:bb:cc:dd:44"];
    const seen = {
      key: "radio", mac: macs[0], macs, addresses: ["192.0.2.5"], name: "radio", client: "radio",
      ptr: null, dhcp_name: null, edge: EDGE, last_seen: "2026-11-25T01:18:20Z", queries: 4, blocked: 0,
      configured: { profile: "p1", reason: "client_mac", client: "radio" },
    };
    const client = { name: "radio", position: 0, macs, source_ips: [], profile: "p1", tags: [] };
    core([
      { method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } },
      { method: "GET", path: "/devices", body: { items: [seen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [client], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [{ ...P1, admitted_sources: [{ network: "radios" }] }], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: [{ id: "radios", name: "Radios", entries: macs.slice(0, 3), system: false }], next_cursor: null } },
    ]);
    renderApp("/devices");
    const table = await screen.findByRole("table", { name: "Seen devices" }, T);
    const device = row(table, "radio");
    await waitFor(() => expect(device).toHaveTextContent("Depends on MAC"), T);
    expect(device).toHaveTextContent(`${macs[0]}: p1 (radio); ${macs[1]}: p1 (radio); ${macs[3]}: refused; and 1 more`);
  });

  it("evaluates every known MAC of multi-MAC device `radio` across client form, device page, seen-device list, and default change (IPv4/IPv6, loaded/unread)", async () => {
    const user = userEvent.setup();
    const mac1 = "02:aa:bb:cc:dd:41";
    const mac2 = "02:aa:bb:cc:dd:42";
    const secondOnlyProf = { ...DEFAULT, id: "second-only", name: "SecondOnly", admitted_sources: [{ network: "net-mac2" }] };
    const radioNets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "net-mac2", name: "NetMac2", entries: [mac2], system: false },
    ];
    const radioClient = { name: "radio", position: 0, macs: [mac1, mac2], source_ips: [], profile: null, tags: [] };
    const radioSeen = {
      key: "radio",
      mac: mac1,
      macs: [mac1, mac2],
      addresses: ["10.0.0.5"],
      name: "radio",
      ptr: null,
      dhcp_name: null,
      client: "radio",
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 4,
      blocked: 0,
      configured: { profile: "default", reason: "default" as const, client: null },
    };

    // 1) Client edit form `/clients/radio`: assigning `second-only` shows per-MAC split (NOT unchanged default).
    core([
      { method: "GET", path: "/devices", body: { items: [radioSeen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [radioClient], next_cursor: null } },
      { method: "GET", path: "/clients/radio", body: radioClient },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, secondOnlyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: radioNets, next_cursor: null } },
    ]);
    const vClient = renderApp("/clients/radio");
    const form = await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(within(form).getByLabelText("Profile"));
    await user.click(await screen.findByRole("option", { name: "SecondOnly (second-only)" }));
    const impactClient = () => form.querySelector("[data-slot=impact]") as HTMLElement;
    await waitFor(
      () =>
        expect(impactClient()).toHaveTextContent(
          `Effective protection for named devices: radio (${mac1}) gets the default profile (default); radio (${mac2}) gets profile second-only (from radio).`,
        ),
      T,
    );
    expect(impactClient().textContent).not.toContain("does not apply to radio");
    vClient.unmount();

    // 2) Device page `/devices/radio`: changing profile to `second-only` shows transition on `mac2` (NOT unchanged default).
    core([
      { method: "GET", path: "/devices", body: { items: [radioSeen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [radioClient], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, secondOnlyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: radioNets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/radio/protection",
        body: { device: "radio", client: "radio", configured: radioSeen.configured, observed: [], complete: true, range: protRange },
      },
    ]);
    const vDevChange = renderApp("/devices/radio");
    await user.click(await screen.findByLabelText("Profile assigned by the client entry radio", undefined, T));
    await user.click(await screen.findByRole("option", { name: "SecondOnly (second-only)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          `This device goes from the default profile (default) to ${mac1} → the default profile (default); ${mac2} → profile second-only.`,
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")?.textContent).not.toContain("does not change");
    vDevChange.unmount();

    // 3) Seen-device list `/devices` AND `/devices/radio` when `radio` assigns `second-only` (and when default = `second-only`):
    //    surfaces per-MAC uncertainty instead of claiming sole default or refusal.
    const radioAssignedClient = { ...radioClient, profile: "second-only" };
    core([
      { method: "GET", path: "/devices", body: { items: [radioSeen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [radioAssignedClient], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, secondOnlyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: radioNets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/radio/protection",
        body: { device: "radio", client: "radio", configured: radioSeen.configured, observed: [], complete: true, range: protRange },
      },
    ]);
    const vList = renderApp("/devices");
    const table = await screen.findByRole("table", { name: "Seen devices" }, T);
    const radioRow = row(table, "radio");
    await waitFor(() => expect(radioRow).toHaveTextContent("Depends on MAC"), T);
    expect(radioRow).toHaveTextContent(`${mac1}: default (default); ${mac2}: second-only (radio)`);
    vList.unmount();

    const vDevWhy = renderApp("/devices/radio");
    const protWhy = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protWhy).toHaveTextContent(
          `Protection depends on the device's MAC address: ${mac1} gets the default profile (default); ${mac2} gets profile second-only (from radio).`,
        ),
      T,
    );
    vDevWhy.unmount();

    // 4) Default profile change `/devices?tab=clients`: setting default from None to `second-only` reports 1 device (NOT 0),
    //    including IPv6 seen addresses and unread-network uncertainty control.
    const noDefaultSettings = { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } };
    const radioV6Seen = { ...radioSeen, addresses: ["2001:db8::5"], configured: { profile: null, reason: "none" as const, client: null } };
    core([
      { method: "GET", path: "/settings", body: noDefaultSettings },
      { method: "GET", path: "/devices", body: { items: [radioV6Seen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [radioClient], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, secondOnlyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: radioNets, next_cursor: null } },
    ]);
    const vDef = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "SecondOnly (second-only)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "This changes the profile on some MAC addresses of 1 seen device.",
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
      `Per-MAC effect: radio: ${mac1} keeps no profile (queries refused); ${mac2} goes from no profile (queries refused) to the default profile (second-only).`,
    );
    vDef.unmount();

    // Unread networks control on default change: reports unknown rather than 0.
    core([
      { method: "GET", path: "/settings", body: noDefaultSettings },
      { method: "GET", path: "/devices", body: { items: [radioV6Seen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [radioClient], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, secondOnlyProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    const vDefUnread = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "SecondOnly (second-only)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "Whether this changes the profile of 1 seen device is not known yet (networks are not known yet).",
        ),
      T,
    );
    vDefUnread.unmount();
  });

  it("never infers historical logged client identity from core's derived Device.client on IP-keyed /24+/8 devices (IPv4 and IPv6)", async () => {
    const broad4 = { name: "broad4", position: 0, macs: [], source_ips: ["10.0.0.0/8"], profile: "family", tags: [] };
    const narrow4 = { name: "narrow4", position: 1, macs: [], source_ips: ["10.1.2.0/24"], profile: null, tags: [] };
    const broad6 = { name: "broad6", position: 2, macs: [], source_ips: ["2001:db8::/32"], profile: "family", tags: [] };
    const narrow6 = { name: "narrow6", position: 3, macs: [], source_ips: ["2001:db8:1:2::/64"], profile: null, tags: [] };
    const ip4Seen = {
      key: "10.1.2.5",
      mac: null,
      macs: [],
      addresses: ["10.1.2.5"],
      name: "broad4",
      ptr: null,
      dhcp_name: null,
      // Core logs/query.rs derives Device.client in list order (`broad4` is position 0).
      client: "broad4",
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 5,
      blocked: 0,
      configured: { profile: "family", reason: "client_range" as const, client: "broad4" },
    };
    const ip6Seen = {
      key: "2001:db8:1:2::5",
      mac: null,
      macs: [],
      addresses: ["2001:db8:1:2::5"],
      name: "broad6",
      ptr: null,
      dhcp_name: null,
      client: "broad6",
      edge: EDGE,
      last_seen: "2026-11-25T01:18:19Z",
      queries: 3,
      blocked: 0,
      configured: { profile: "family", reason: "client_range" as const, client: "broad6" },
    };
    const retainedDrifted = {
      key: "former-client",
      mac: null,
      macs: [],
      addresses: ["10.1.2.9"],
      name: "broad4",
      ptr: null,
      dhcp_name: null,
      client: "broad4",
      edge: EDGE,
      last_seen: "2026-11-25T01:18:18Z",
      queries: 2,
      blocked: 0,
      configured: { profile: "family", reason: "client_range" as const, client: "broad4" },
    };

    core([
      { method: "GET", path: "/devices", body: { items: [ip4Seen, ip6Seen, retainedDrifted], next_cursor: null, total: 3, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [broad4, narrow4, broad6, narrow6], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, familyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: nets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/10.1.2.5/protection",
        body: { device: "10.1.2.5", client: "broad4", configured: ip4Seen.configured, observed: [], complete: true, range: protRange },
      },
    ]);
    const vTable = renderApp("/devices");
    const table = await screen.findByRole("table", { name: "Seen devices" }, T);
    const row4 = within(table).getAllByRole("link", { name: "broad4" }).find((a) => a.getAttribute("href") === "/devices/10.1.2.5")!.closest("tr")!;
    const row6 = within(table).getAllByRole("link", { name: "broad6" }).find((a) => a.getAttribute("href") === "/devices/2001%3Adb8%3A1%3A2%3A%3A5")!.closest("tr")!;
    const rowFormer = within(table).getAllByRole("link", { name: "broad4" }).find((a) => a.getAttribute("href") === "/devices/former-client")!.closest("tr")!;
    await waitFor(() => expect(row4).toHaveTextContent("from the client entry broad4"), T);
    expect(row4.textContent).not.toContain("its last queries were logged as client");
    expect(row6).toHaveTextContent("from the client entry broad6");
    expect(row6.textContent).not.toContain("its last queries were logged as client");
    // A genuinely client-name-keyed device whose retained key differs from its current owner `narrow4` DOES show its retained key.
    expect(rowFormer).toHaveTextContent("its last queries were logged as client former-client");
    expect(rowFormer.textContent).not.toContain("logged as client broad4");
    vTable.unmount();

    // On `/devices/10.1.2.5`, Identity links naming owner `narrow4` while Protection preserves supplier `broad4`.
    const vDetail = renderApp("/devices/10.1.2.5");
    const prot = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    const id = (await screen.findByRole("heading", { name: "Identity" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(prot).toHaveTextContent("because the client entry broad4, whose source range contains its address, assigns it."), T);
    const idClient = within(id).getByText("Client entry", { selector: "dt" }).nextElementSibling as HTMLElement;
    expect(within(idClient).getByRole("link", { name: "narrow4" })).toHaveAttribute("href", "/clients/narrow4");
    expect(within(idClient).queryByRole("link", { name: "broad4" })).toBeNull();
    vDetail.unmount();
  });

  it("represents conditional admission truthfully for unseen MACs and unread networks on MAC-admitted default fallback, while keeping denied/missing/names-only controls", async () => {
    const mac = "02:aa:bb:cc:dd:55";
    const macDefProf = { ...DEFAULT, id: "mac-def", name: "MacDef", admitted_sources: [{ network: "net-mac55" }] };
    const ipV4LimitedProf = { ...DEFAULT, id: "ip4-limited", name: "Ip4Limited", admitted_sources: [{ network: "net-lan4" }] };
    const ipV6LimitedProf = { ...DEFAULT, id: "ip6-limited", name: "Ip6Limited", admitted_sources: [{ network: "net-lan6" }] };
    const condNets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "net-mac55", name: "NetMac55", entries: [mac], system: false },
      { id: "net-lan4", name: "NetLan4", entries: ["10.50.0.0/24"], system: false },
      { id: "net-lan6", name: "NetLan6", entries: ["2001:db8:50::/48"], system: false },
    ];
    const macDefSettings = { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: "mac-def" } };
    const defaultFallbackProt = {
      device: "nursery",
      client: "nursery",
      configured: { profile: "mac-def", reason: "default" as const, client: null },
      observed: [],
      complete: true,
      range: protRange,
    };

    // 1) Unseen MAC (`addresses: []`, networks loaded) with IPv4-limited assigned profile -> conditional on source address (NOT "does not admit").
    core([
      { method: "GET", path: "/settings", body: macDefSettings },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "nursery", position: 0, macs: [mac], source_ips: [], profile: "ip4-limited", tags: [] }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macDefProf, ipV4LimitedProf, ipV6LimitedProf, closedProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: condNets, next_cursor: null } },
      { method: "GET", path: "/devices/nursery/protection", body: defaultFallbackProt },
    ]);
    const vUnseenV4 = renderApp("/devices/nursery");
    const protUnseenV4 = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protUnseenV4).toHaveTextContent(
          "Without a seen source address, this device currently falls back to the default profile mac-def: the client entry nursery names this device and assigns the profile ip4-limited, whose admission depends on the device's source address (not yet seen).",
        ),
      T,
    );
    expect(protUnseenV4.textContent).not.toContain("does not admit this device");
    vUnseenV4.unmount();

    // 2) Unseen MAC with IPv6-limited assigned profile -> conditional on source address.
    core([
      { method: "GET", path: "/settings", body: macDefSettings },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "nursery", position: 0, macs: [mac], source_ips: [], profile: "ip6-limited", tags: [] }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macDefProf, ipV6LimitedProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: condNets, next_cursor: null } },
      { method: "GET", path: "/devices/nursery/protection", body: defaultFallbackProt },
    ]);
    const vUnseenV6 = renderApp("/devices/nursery");
    const protUnseenV6 = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protUnseenV6).toHaveTextContent(
          "Without a seen source address, this device currently falls back to the default profile mac-def: the client entry nursery names this device and assigns the profile ip6-limited, whose admission depends on the device's source address (not yet seen).",
        ),
      T,
    );
    expect(protUnseenV6.textContent).not.toContain("does not admit this device");
    vUnseenV6.unmount();

    // 3) Unread `/networks` (500) -> conditional on unread network definitions (NOT "does not admit").
    core([
      { method: "GET", path: "/settings", body: macDefSettings },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "nursery", position: 0, macs: [mac], source_ips: [], profile: "ip4-limited", tags: [] }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macDefProf, ipV4LimitedProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      { method: "GET", path: "/devices/nursery/protection", body: defaultFallbackProt },
    ]);
    const vUnread = renderApp("/devices/nursery");
    const protUnread = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protUnread).toHaveTextContent(
          "By the current configuration preview it falls back to the default profile mac-def, though whether that applies is not fully known yet: the client entry nursery names this device and assigns the profile ip4-limited, whose admission is not known yet because network definitions could not be read.",
        ),
      T,
    );
    expect(protUnread.textContent).not.toContain("does not admit this device");
    vUnread.unmount();

    // 4) Controls on the SAME unseen MAC + MAC-admitted default:
    //    4a) Actually denied (`closed` with `admitted_sources: []`): stays definitive "does not admit this device".
    core([
      { method: "GET", path: "/settings", body: macDefSettings },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "nursery", position: 0, macs: [mac], source_ips: [], profile: "closed", tags: [] }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macDefProf, closedProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: condNets, next_cursor: null } },
      { method: "GET", path: "/devices/nursery/protection", body: defaultFallbackProt },
    ]);
    const vDeniedCtrl = renderApp("/devices/nursery");
    const protDeniedCtrl = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protDeniedCtrl).toHaveTextContent(
          "By the current configuration it gets the profile mac-def because it is the default profile: the client entry nursery names this device and assigns the profile closed, which does not admit this device.",
        ),
      T,
    );
    vDeniedCtrl.unmount();

    //    4b) Missing profile (`ghost`): stays definitive "does not exist".
    core([
      { method: "GET", path: "/settings", body: macDefSettings },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "nursery", position: 0, macs: [mac], source_ips: [], profile: "ghost", tags: [] }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macDefProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: condNets, next_cursor: null } },
      { method: "GET", path: "/devices/nursery/protection", body: defaultFallbackProt },
    ]);
    const vMissingCtrl = renderApp("/devices/nursery");
    const protMissingCtrl = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protMissingCtrl).toHaveTextContent(
          "By the current configuration it gets the profile mac-def because it is the default profile: the client entry nursery names this device and assigns the profile ghost, which does not exist.",
        ),
      T,
    );
    vMissingCtrl.unmount();

    //    4c) Names-only (`profile: null`): stays "assigns no profile".
    core([
      { method: "GET", path: "/settings", body: macDefSettings },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "nursery", position: 0, macs: [mac], source_ips: [], profile: null, tags: [] }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macDefProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: condNets, next_cursor: null } },
      { method: "GET", path: "/devices/nursery/protection", body: defaultFallbackProt },
    ]);
    const vNamesOnlyCtrl = renderApp("/devices/nursery");
    const protNamesOnlyCtrl = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protNamesOnlyCtrl).toHaveTextContent(
          "By the current configuration it gets the profile mac-def because it is the default profile: the client entry nursery names this device but assigns no profile.",
        ),
      T,
    );
    vNamesOnlyCtrl.unmount();
  });

  it("explains observed multi-address profile differences without claiming configuration changed (durable multi-address fixture)", async () => {
    const lan4 = { name: "lan4", position: 0, macs: [], source_ips: ["10.0.0.0/24"], profile: "family", tags: [] };
    const dualSeen = {
      key: "dual-box",
      mac: null,
      macs: [],
      addresses: ["2001:db8::5", "10.0.0.5"],
      name: null,
      ptr: null,
      dhcp_name: "dual-box",
      client: null,
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 6,
      blocked: 0,
      configured: { profile: "default", reason: "default" as const, client: null },
    };
    const observedRange = { profile: "family", selected: "client_range", edge: EDGE, listener: "plain-53", queries: 4, last_seen: "2026-11-25T01:18:10Z" };
    core([
      { method: "GET", path: "/devices", body: { items: [dualSeen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [lan4], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, familyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: nets, next_cursor: null } },
      {
        method: "GET",
        path: "/devices/dual-box/protection",
        body: { device: "dual-box", client: null, configured: dualSeen.configured, observed: [observedRange], complete: true, range: protRange },
      },
    ]);
    const vDual = renderApp("/devices/dual-box");
    const protDual = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protDual).toHaveTextContent(
          "Protection depends on the device's source address: 10.0.0.5 gets profile family (from lan4); 2001:db8::5 gets the default profile (default).",
        ),
      T,
    );
    expect(protDual.querySelector("[data-slot=observed]")).toHaveTextContent(
      "These queries used a different profile from the current preview. Selection can vary by source address or MAC.",
    );
    expect(protDual).not.toHaveTextContent("it changed after these queries");
    vDual.unmount();
  });

  it("includes feasible range-only paths for named MAC+range clients across all editors while keeping MAC-only, IP-only, and more-specific-range controls", async () => {
    const user = userEvent.setup();
    const mac1 = "02:aa:bb:cc:dd:31";
    const mac2 = "02:aa:bb:cc:dd:32";
    const macsOnlyProf = { ...DEFAULT, id: "macs-only", name: "MacsOnly", admitted_sources: [{ network: "net-m12" }] };
    const allOpenProf = { ...DEFAULT, id: "all-open", name: "AllOpen", admitted_sources: [{ network: "everyone" }] };
    const macRangeNets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "net-m12", name: "NetM12", entries: [mac1, mac2], system: false },
    ];
    const noDefaultSettings = { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } };
    const radioMacRange = {
      name: "radio",
      position: 0,
      macs: [mac1, mac2],
      source_ips: ["192.0.2.0/24"],
      profile: "macs-only",
      tags: [],
    };
    const radioSeen = {
      key: "radio",
      mac: mac1,
      macs: [mac1, mac2],
      addresses: ["192.0.2.10"],
      name: "radio",
      ptr: null,
      dhcp_name: null,
      client: "radio",
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 8,
      blocked: 0,
      configured: { profile: "macs-only", reason: "client_mac" as const, client: "radio" },
    };
    const radioProt = {
      device: "radio",
      client: "radio",
      configured: radioSeen.configured,
      observed: [],
      complete: true,
      range: protRange,
    };

    // 1) Named MAC+range client owning the winning prefix at 192.0.2.10:
    //    all four routed views surface the feasible `without MAC` path (refused -> admitted).
    core([
      { method: "GET", path: "/settings", body: noDefaultSettings },
      { method: "GET", path: "/devices", body: { items: [radioSeen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [radioMacRange], next_cursor: null } },
      { method: "GET", path: "/clients/radio", body: radioMacRange },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macsOnlyProf, allOpenProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: macRangeNets, next_cursor: null } },
      { method: "GET", path: "/devices/radio/protection", body: radioProt },
    ]);

    // 1a) `/clients/radio`: does not overpromise `macs-only` for the range-only path; switching to `all-open` shows before-change difference.
    const vClient = renderApp("/clients/radio");
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          `Effective protection for named devices: radio (${mac1}), radio (${mac2}) get profile macs-only (from radio); radio (without MAC) gets no profile (queries refused).`,
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")?.textContent).not.toContain("Their queries get the profile macs-only.");
    await user.click(screen.getByRole("combobox", { name: "Profile" }));
    await user.click(await screen.findByRole("option", { name: "AllOpen (all-open)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          `Their queries get the profile all-open. Before this change: radio (${mac1}), radio (${mac2}) had macs-only (from radio); radio (without MAC) had no profile.`,
        ),
      T,
    );
    vClient.unmount();

    // 1b) `/devices/radio`: Protection Why and ChangeProfile both show `without MAC` refused -> admitted.
    const vDev = renderApp("/devices/radio");
    const protSection = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protSection).toHaveTextContent(
          `Selection varies by MAC address: ${mac1}, ${mac2} get profile macs-only (from radio); without MAC gets no profile (refused).`,
        ),
      T,
    );
    await user.click(screen.getByRole("combobox", { name: "Profile assigned by the client entry radio" }));
    await user.click(await screen.findByRole("option", { name: "AllOpen (all-open)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          `This device goes from ${mac1} → profile macs-only; ${mac2} → profile macs-only; without MAC → no profile (its queries are refused) to profile all-open.`,
        ),
      T,
    );
    vDev.unmount();

    // 1c) `/devices`: seen row shows `Depends on MAC` with `without MAC: refused` visible.
    const vSeen = renderApp("/devices");
    const seenTable = await screen.findByRole("table", { name: "Seen devices" }, T);
    const seenRow = row(seenTable, "radio");
    await waitFor(() => expect(seenRow).toHaveTextContent("Depends on MAC"), T);
    expect(seenRow).toHaveTextContent(`${mac1}: macs-only (radio); ${mac2}: macs-only (radio); without MAC: refused`);
    vSeen.unmount();

    // 1d) `/devices?tab=clients`: setting default `null -> default` reports 1 seen device (NOT 0!) on `without MAC`.
    const vDef = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "Default (default)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "This changes the profile on some MAC addresses of 1 seen device.",
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
      `Per-MAC effect: radio: ${mac1} keeps profile macs-only (from radio); ${mac2} keeps profile macs-only (from radio); without MAC goes from no profile (queries refused) to the default profile (default).`,
    );
    vDef.unmount();

    // 2) Controls:
    // 2a) MAC-only control (`source_ips: []`): no `without MAC` path; default change reports 0 seen devices.
    const radioMacOnly = { ...radioMacRange, source_ips: [] };
    core([
      { method: "GET", path: "/settings", body: noDefaultSettings },
      { method: "GET", path: "/devices", body: { items: [radioSeen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [radioMacOnly], next_cursor: null } },
      { method: "GET", path: "/clients/radio", body: radioMacOnly },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macsOnlyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: macRangeNets, next_cursor: null } },
    ]);
    const vMacOnlyClient = renderApp("/clients/radio");
    await waitFor(
      () => expect(document.querySelector("[data-slot=impact]")).toHaveTextContent("Their queries get the profile macs-only."),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")?.textContent).not.toContain("without MAC");
    vMacOnlyClient.unmount();

    const vMacOnlyDef = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "Default (default)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "This changes the profile of 0 seen devices that no client entry gives one.",
        ),
      T,
    );
    vMacOnlyDef.unmount();

    // 2b) IP-only control (`macs: []`): single range path without MAC-axis labels.
    const lanOnly = { name: "lan-only", position: 0, macs: [], source_ips: ["192.0.2.0/24"], profile: null, tags: [] };
    const lanSeen = {
      ...radioSeen,
      key: "lan-only",
      mac: null,
      macs: [],
      name: "lan-only",
      client: "lan-only",
      configured: { profile: null, reason: "none" as const, client: null },
    };
    core([
      { method: "GET", path: "/settings", body: noDefaultSettings },
      { method: "GET", path: "/devices", body: { items: [lanSeen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [lanOnly], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: macRangeNets, next_cursor: null } },
    ]);
    const vIpOnlyDef = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "Default (default)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "This changes the profile of 1 seen device that no client entry gives one.",
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")?.textContent).not.toContain("without MAC");
    vIpOnlyDef.unmount();

    // 2c) More-specific-range control: `narrow` owns `192.0.2.0/25` over `radio`'s `/24`, so at `192.0.2.10`
    //     a range-only query would be named `narrow`, not `radio` -> no `without MAC` path on `radio`.
    const narrow = { name: "narrow", position: 1, macs: [], source_ips: ["192.0.2.0/25"], profile: null, tags: [] };
    core([
      { method: "GET", path: "/settings", body: noDefaultSettings },
      { method: "GET", path: "/devices", body: { items: [radioSeen], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [radioMacRange, narrow], next_cursor: null } },
      { method: "GET", path: "/clients/radio", body: radioMacRange },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macsOnlyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: macRangeNets, next_cursor: null } },
    ]);
    const vShadowClient = renderApp("/clients/radio");
    await waitFor(
      () => expect(document.querySelector("[data-slot=impact]")).toHaveTextContent("Their queries get the profile macs-only."),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")?.textContent).not.toContain("without MAC");
    vShadowClient.unmount();

    const vShadowSeen = renderApp("/devices");
    const shadowTable = await screen.findByRole("table", { name: "Seen devices" }, T);
    const shadowRow = row(shadowTable, "radio");
    await waitFor(() => expect(shadowRow).toHaveTextContent("from the client entry radio"), T);
    expect(shadowRow.textContent).not.toContain("Depends on MAC");
    expect(shadowRow.textContent).not.toContain("without MAC");
    vShadowSeen.unmount();

    const vShadowDef = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "Default (default)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "This changes the profile of 0 seen devices that no client entry gives one.",
        ),
      T,
    );
    vShadowDef.unmount();
  });

  it("keeps core-verified primary refusal distinct from unresolved sibling MACs when /networks is unread, while all-refused controls stay refused", async () => {
    const mac1 = "02:aa:bb:cc:dd:41";
    const mac2 = "02:aa:bb:cc:dd:42";
    const netOnlyProf = { ...DEFAULT, id: "net-only", name: "NetOnly", admitted_sources: [{ network: "net-m2" }] };
    const noDefaultSettings = { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } };
    const radioSeen = {
      key: "radio",
      mac: mac1,
      macs: [mac1, mac2],
      addresses: ["192.0.2.10"],
      name: "radio",
      ptr: null,
      dhcp_name: null,
      client: "radio",
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 4,
      blocked: 0,
      configured: { profile: null, reason: "none" as const, client: null },
    };

    // 1) Unread `/networks` (500): primary `mac1` is core-verified refused, sibling `mac2` is unresolved ->
    //    must NOT collapse to definite "No profile: queries refused" on `/devices` or `/devices/radio`.
    core([
      { method: "GET", path: "/settings", body: noDefaultSettings },
      { method: "GET", path: "/devices", body: { items: [radioSeen], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: { items: [{ name: "radio", position: 0, macs: [mac1, mac2], source_ips: [], profile: "net-only", tags: [] }], next_cursor: null },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, netOnlyProf, closedProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/devices/radio/protection",
        body: { device: "radio", client: "radio", configured: radioSeen.configured, observed: [], complete: true, range: protRange },
      },
    ]);
    const vUnreadList = renderApp("/devices");
    const table = await screen.findByRole("table", { name: "Seen devices" }, T);
    const radioRow = row(table, "radio");
    await waitFor(() => expect(radioRow).toHaveTextContent("Depends on MAC"), T);
    expect(radioRow).toHaveTextContent(`${mac1}: refused; ${mac2}: not known yet`);
    expect(radioRow.textContent).not.toContain("No profile: queries refused");
    vUnreadList.unmount();

    const vUnreadDev = renderApp("/devices/radio");
    const protSection = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protSection).toHaveTextContent(
          `Protection depends on the device's MAC address: ${mac1} gets no profile (refused); ${mac2} gets not known yet (networks unread).`,
        ),
      T,
    );
    vUnreadDev.unmount();

    // 2) Control: all slots truly refused even with unread `/networks` (`closed` has `admitted_sources: []`, default `null`).
    core([
      { method: "GET", path: "/settings", body: noDefaultSettings },
      { method: "GET", path: "/devices", body: { items: [radioSeen], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: { items: [{ name: "radio", position: 0, macs: [mac1, mac2], source_ips: [], profile: "closed", tags: [] }], next_cursor: null },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, closedProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    const vClosedList = renderApp("/devices");
    const closedTable = await screen.findByRole("table", { name: "Seen devices" }, T);
    const closedRow = row(closedTable, "radio");
    await waitFor(() => expect(closedRow).toHaveTextContent("No profile: queries refused"), T);
    expect(closedRow.textContent).not.toContain("Depends on MAC");
    expect(closedRow.textContent).not.toContain("not known yet");
    vClosedList.unmount();
  });

  it("classifies default-editor summary and detail headings by actual MAC vs address dependence on a multi-MAC dual-stack device", async () => {
    const user = userEvent.setup();
    const mac1 = "02:aa:bb:cc:dd:61";
    const mac2 = "02:aa:bb:cc:dd:62";
    const secondOnlyProf = { ...DEFAULT, id: "second-only", name: "SecondOnly", admitted_sources: [{ network: "net-m2" }] };
    const dualNets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "net-m2", name: "NetM2", entries: [mac2], system: false },
    ];
    const dualRadio = {
      key: "dual-radio",
      mac: mac1,
      macs: [mac1, mac2],
      addresses: ["192.0.2.10", "2001:db8::5"],
      name: "dual-radio",
      ptr: null,
      dhcp_name: null,
      client: "dual-radio",
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 10,
      blocked: 0,
      configured: { profile: "default", reason: "default" as const, client: null },
    };
    const dualClient = { name: "dual-radio", position: 0, macs: [mac1, mac2], source_ips: [], profile: null, tags: [] };
    const lan6Client = { name: "lan6", position: 1, macs: [], source_ips: ["2001:db8::/32"], profile: "family", tags: [] };
    const noDefaultSettings = { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } };

    // 1) Address-only change on a 2-MAC dual-stack device: both MACs change on IPv4 and neither changes on IPv6 ->
    //    must say "some observed addresses" and "Per-address effect" (collapsing redundant MACs).
    core([
      { method: "GET", path: "/devices", body: { items: [dualRadio], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [dualClient, lan6Client], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, familyProf, secondOnlyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: dualNets, next_cursor: null } },
    ]);
    const vAddrOnly = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "None (refuse)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "This changes the profile on some observed addresses of 1 seen device.",
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
      "Per-address effect: dual-radio: 192.0.2.10 loses the default profile (default): queries will be refused; 2001:db8::5 keeps profile family (from lan6).",
    );
    expect(document.querySelector("[data-slot=impact]")?.textContent).not.toContain("some MAC addresses");
    expect(document.querySelector("[data-slot=impact]")?.textContent).not.toContain("Per-MAC");
    vAddrOnly.unmount();

    // 2) MAC-only change on the same 2-MAC dual-stack device: `mac2` changes on both IPv4 & IPv6, `mac1` keeps refusal on both ->
    //    says "some MAC addresses" and "Per-MAC effect" (collapsing redundant IPs).
    core([
      { method: "GET", path: "/settings", body: noDefaultSettings },
      { method: "GET", path: "/devices", body: { items: [{ ...dualRadio, configured: { profile: null, reason: "none" as const, client: null } }], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [dualClient], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, secondOnlyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: dualNets, next_cursor: null } },
    ]);
    const vMacOnly = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "SecondOnly (second-only)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "This changes the profile on some MAC addresses of 1 seen device.",
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
      `Per-MAC effect: dual-radio: ${mac1} keeps no profile (queries refused); ${mac2} goes from no profile (queries refused) to the default profile (second-only).`,
    );
    vMacOnly.unmount();

    // 3) Joint (MAC + address) change: only `(mac2, 192.0.2.10)` changes while `(mac1, 192.0.2.10)` stays refused and IPv6 keeps `family` ->
    //    says "some MACs and observed addresses" and "Per-MAC and address effect" with full `(mac at ip)` detail.
    core([
      { method: "GET", path: "/settings", body: noDefaultSettings },
      { method: "GET", path: "/devices", body: { items: [{ ...dualRadio, configured: { profile: null, reason: "none" as const, client: null } }], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [dualClient, lan6Client], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, familyProf, secondOnlyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: dualNets, next_cursor: null } },
    ]);
    const vJoint = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "SecondOnly (second-only)" }));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "This changes the profile on some MACs and observed addresses of 1 seen device.",
        ),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
      `Per-MAC and address effect: dual-radio: ${mac1} at 192.0.2.10 keeps no profile (queries refused); ${mac1} at 2001:db8::5 keeps profile family (from lan6); ${mac2} at 192.0.2.10 goes from no profile (queries refused) to the default profile (second-only); ${mac2} at 2001:db8::5 keeps profile family (from lan6).`,
    );
    vJoint.unmount();
  });

  it("qualifies MAC-admitted default fallback on an unseen MAC when a source range can supply another profile (loaded and unread), while impossible-range controls stay unqualified", async () => {
    const mac = "02:aa:bb:cc:dd:77";
    const macDefProf = { ...DEFAULT, id: "mac-def", name: "MacDef", admitted_sources: [{ network: "net-mac77" }] };
    const netRangeProf = { ...DEFAULT, id: "net-range", name: "NetRange", admitted_sources: [{ network: "net-lan4" }] };
    const disjointProf = { ...DEFAULT, id: "disjoint-sub", name: "DisjointSub", admitted_sources: [{ network: "net-other" }] };
    const rangeNets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "net-mac77", name: "NetMac77", entries: [mac], system: false },
      { id: "net-lan4", name: "NetLan4", entries: ["10.50.0.0/24"], system: false },
      { id: "net-other", name: "NetOther", entries: ["198.51.100.0/24"], system: false },
    ];
    const macDefSettings = { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: "mac-def" } };
    const defaultProt = {
      device: mac,
      client: null,
      configured: { profile: "mac-def", reason: "default" as const, client: null },
      observed: [],
      complete: true,
      range: protRange,
    };

    // 1) Loaded reachable range supplier (`lan4`: 10.50.0.0/24 -> family) qualifies the default fallback.
    core([
      { method: "GET", path: "/settings", body: macDefSettings },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "lan4", position: 0, macs: [], source_ips: ["10.50.0.0/24"], profile: "family", tags: [] }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macDefProf, familyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: rangeNets, next_cursor: null } },
      { method: "GET", path: `/devices/${encodeURIComponent(mac)}/protection`, body: defaultProt },
    ]);
    const vLoaded = renderApp(`/devices/${mac}`);
    const protLoaded = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protLoaded).toHaveTextContent(
          "Without a seen source address, this device currently falls back to the default profile mac-def: no client entry names this device; once it sends queries from an IP address, a matching source range may supply another profile.",
        ),
      T,
    );
    vLoaded.unmount();

    // 2) Unread `/networks` (500) with a range supplier referencing an unread network qualifies uncertainty.
    core([
      { method: "GET", path: "/settings", body: macDefSettings },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "lan4", position: 0, macs: [], source_ips: ["10.50.0.0/24"], profile: "net-range", tags: [] }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, macDefProf, netRangeProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      { method: "GET", path: `/devices/${encodeURIComponent(mac)}/protection`, body: defaultProt },
    ]);
    const vUnread = renderApp(`/devices/${mac}`);
    const protUnread = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protUnread).toHaveTextContent(
          "Without a seen source address, this device currently falls back to the default profile mac-def: no client entry names this device; once it sends queries from an IP address, whether a matching source range supplies another profile is not known yet (because network definitions could not be read).",
        ),
      T,
    );
    vUnread.unmount();

    // 3) Impossible-range controls: all stay unqualified ("By the current configuration it gets the profile mac-def because it is the default profile: no client entry names this device.").
    const controls: { name: string; clients: Rec[]; networksStatus?: number }[] = [
      {
        name: "closed range profile (even with unread networks)",
        clients: [{ name: "lan4", position: 0, macs: [], source_ips: ["10.50.0.0/24"], profile: "closed", tags: [] }],
        networksStatus: 500,
      },
      {
        name: "disjoint subnet admission",
        clients: [{ name: "lan4", position: 0, macs: [], source_ips: ["10.50.0.0/24"], profile: "disjoint-sub", tags: [] }],
      },
      {
        name: "same profile as default",
        clients: [{ name: "lan4", position: 0, macs: [], source_ips: ["10.50.0.0/24"], profile: "mac-def", tags: [] }],
      },
      {
        name: "range completely shadowed by two narrower halves giving mac-def",
        clients: [
          { name: "broad", position: 0, macs: [], source_ips: ["10.50.0.0/24"], profile: "family", tags: [] },
          { name: "half-lo", position: 1, macs: [], source_ips: ["10.50.0.0/25"], profile: "mac-def", tags: [] },
          { name: "half-hi", position: 2, macs: [], source_ips: ["10.50.0.128/25"], profile: "mac-def", tags: [] },
        ],
      },
    ];
    for (const ctrl of controls) {
      core([
        { method: "GET", path: "/settings", body: macDefSettings },
        { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
        { method: "GET", path: "/clients", pure: true, body: { items: ctrl.clients, next_cursor: null } },
        { method: "GET", path: "/profiles", body: { items: [DEFAULT, macDefProf, familyProf, closedProf, disjointProf], next_cursor: null } },
        ctrl.networksStatus
          ? { method: "GET", path: "/networks", status: ctrl.networksStatus, body: { error: { code: "internal", message: "boom" } } }
          : { method: "GET", path: "/networks", body: { items: rangeNets, next_cursor: null } },
        { method: "GET", path: `/devices/${encodeURIComponent(mac)}/protection`, body: defaultProt },
      ]);
      const vCtrl = renderApp(`/devices/${mac}`);
      const protCtrl = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
      await waitFor(
        () =>
          expect(protCtrl, ctrl.name).toHaveTextContent(
            "By the current configuration it gets the profile mac-def because it is the default profile: no client entry names this device.",
          ),
        T,
      );
      expect(protCtrl.textContent, ctrl.name).not.toContain("matching source range");
      vCtrl.unmount();
    }
  });

  it("covers CodeRabbit review fixes across edit/delete previews, device page, seen-device pagination, profile refresh, test adapter identity, and client-in-use refresh", async () => {
    const user = userEvent.setup();
    const protRange = {
      from: "2026-11-24T00:00:00Z",
      to: "2026-11-25T00:00:00Z",
      step_s: 86400,
      retained_from: null,
      clipped: false,
      complete: true,
      incomplete_reason: null,
    };
    const mkSeen = (key: string, overrides: Rec = {}) => ({
      key,
      mac: null,
      macs: [],
      addresses: [key],
      name: null,
      ptr: null,
      dhcp_name: null,
      client: null,
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 2,
      blocked: 0,
      configured: { profile: "default", reason: "default", client: null },
      ...overrides,
    });

    // 1) Dual-stack edit losing only IPv6 reports partial path loss with slot label rather than whole-device leave.
    const dualClient = { name: "dual", macs: [], source_ips: ["10.0.0.0/24", "2001:db8::/64"], profile: "p1", tags: [], position: 0 };
    const dualDev = mkSeen("dual", {
      name: "dual",
      client: "dual",
      addresses: ["10.0.0.5", "2001:db8::5"],
      configured: { profile: "p1", reason: "client_range", client: "dual" },
    });
    core([
      { method: "GET", path: "/devices", body: { items: [dualDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [dualClient], next_cursor: null } },
      { method: "GET", path: "/clients/dual", body: dualClient },
    ]);
    const vDual = renderApp("/clients/dual");
    const dualForm = await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(within(dualForm).getByRole("button", { name: /Remove 2001:db8::\/64/ }));
    await waitFor(
      () => {
        const impact = dualForm.querySelector("[data-slot=impact]");
        expect(impact).toHaveTextContent("1 seen device loses a path on this entry");
        expect(impact).toHaveTextContent("2001:db8::5");
        expect(impact?.textContent ?? "").not.toContain("1 seen device leaves this entry");
      },
      T,
    );
    vDual.unmount();

    // 2) Delete preview separates possibly-affected unread range consumers from confirmed consumers.
    const macNames = { name: "mac-box", macs: ["02:aa:bb:cc:dd:81"], source_ips: [], profile: null, tags: [], position: 0 };
    const unreadRangeClient = { name: "corp-range", macs: [], source_ips: ["10.9.0.0/24"], profile: "corp-prof", tags: [], position: 1 };
    const corpProf = { ...DEFAULT, id: "corp-prof", name: "Corp", admitted_sources: [{ network: "corp-net" }] };
    const macBoxDev = mkSeen("mac-box", {
      mac: "02:aa:bb:cc:dd:81",
      macs: ["02:aa:bb:cc:dd:81"],
      addresses: ["10.9.0.5"],
      name: "mac-box",
      client: "mac-box",
    });
    core([
      { method: "GET", path: "/devices", body: { items: [macBoxDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [macNames, unreadRangeClient], next_cursor: null } },
      { method: "GET", path: "/clients/corp-range", body: unreadRangeClient },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, corpProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    const vDel = renderApp("/clients/corp-range");
    await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(screen.getByRole("button", { name: "Delete client" }));
    const delDialog = await screen.findByRole("alertdialog", undefined, T);
    await waitFor(
      () => {
        expect(delDialog).toHaveTextContent("May affect 1 other object");
        expect(delDialog).toHaveTextContent("mac-box");
        expect(delDialog.textContent).not.toContain("This affects 1 other object");
      },
      T,
    );
    vDel.unmount();

    // 3) DevicePage reports mismatch (not denial) when stale protection says default while refreshed entry admits.
    const boxEntry = { name: "box", macs: ["02:aa:bb:cc:dd:82"], source_ips: [], profile: "p1", tags: [], position: 0 };
    const boxDev = mkSeen("box", {
      mac: "02:aa:bb:cc:dd:82",
      macs: ["02:aa:bb:cc:dd:82"],
      addresses: ["10.0.0.8"],
      name: "box",
      client: "box",
    });
    core([
      { method: "GET", path: "/devices", body: { items: [boxDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [boxEntry], next_cursor: null } },
      {
        method: "GET",
        path: "/devices/box/protection",
        body: {
          device: "box",
          client: "box",
          configured: { profile: "default", reason: "default", client: null },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vMismatch = renderApp("/devices/box");
    const mismatchProt = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(mismatchProt).toHaveTextContent(
          "admits this device by the current configuration preview, which differs from core's last protection snapshot",
        ),
      T,
    );
    expect(mismatchProt.textContent).not.toContain("does not admit this device");
    vMismatch.unmount();

    // 4) ChangeProfile resets unsaved draft if the device's naming entry changes on refresh.
    let currentClients: Rec[] = [{ name: "broad-lan", macs: [], source_ips: ["10.0.0.0/24"], profile: null, tags: [], position: 0 }];
    const ipDev = mkSeen("10.0.0.9", { addresses: ["10.0.0.9"] });
    core([
      { method: "GET", path: "/devices", body: { items: [ipDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: () => ({ items: currentClients, next_cursor: null }) },
      {
        method: "GET",
        path: "/devices/10.0.0.9/protection",
        body: {
          device: "10.0.0.9",
          client: null,
          configured: { profile: "default", reason: "default", client: null },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vDraft = renderApp("/devices/10.0.0.9");
    const broadSel = await screen.findByLabelText("Profile assigned by the client entry broad-lan", undefined, T);
    await user.click(broadSel);
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }));
    expect(await screen.findByRole("button", { name: "Save change" }, T)).toBeInTheDocument();
    // Simulate another admin adding a more-specific names-only /32 entry and triggering a window focus refetch.
    currentClients = [
      { name: "broad-lan", macs: [], source_ips: ["10.0.0.0/24"], profile: null, tags: [], position: 0 },
      { name: "specific-host", macs: [], source_ips: ["10.0.0.9/32"], profile: null, tags: [], position: 1 },
    ];
    await act(async () => {
      await vDraft.queryClient.invalidateQueries();
    });
    await screen.findByLabelText("Profile assigned by the client entry specific-host", undefined, T);
    expect(screen.queryByRole("button", { name: "Save change" })).toBeNull();
    vDraft.unmount();

    // 5) fetchAllSeenDevices keeps page 1 on later-page error, throws on page 1 error, propagates AbortError, and DevicesPage shows Retry.
    const d1 = mkSeen("10.1.0.1");
    core([
      {
        method: "GET",
        path: "/devices",
        body: (c: Call) =>
          c.query.get("cursor")
            ? reply(500, { error: { code: "internal", message: "page2 boom" } })
            : { items: [d1], total: 2, next_cursor: "c2", complete: true },
      },
      { method: "GET", path: "/clients", pure: true, body: { items: [], next_cursor: null } },
    ]);
    const partialAfterErr = await fetchAllSeenDevices();
    expect(partialAfterErr.items.map((x) => x.key)).toEqual(["10.1.0.1"]);
    expect(partialAfterErr.complete).toBe(false);
    expect(partialAfterErr.pageError).toBeDefined();
    const vPageErr = renderApp("/devices");
    expect(await screen.findByRole("link", { name: "10.1.0.1" }, T)).toBeInTheDocument();
    expect(await screen.findByText(/loading a later page failed, so the list is incomplete/, undefined, T)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry loading all pages" })).toBeInTheDocument();
    vPageErr.unmount();

    // Initial-page error still rejects.
    core([{ method: "GET", path: "/devices", status: 500, body: { error: { code: "internal", message: "page1 boom" } } }]);
    await expect(fetchAllSeenDevices()).rejects.toBeDefined();

    // Abort on later page forwards Request.signal to cursor=c2 and rejects rather than returning partial data.
    const abortCtrl = new AbortController();
    let page1Succeeded = false;
    let c2SawSignal = false;
    let c2Aborted = false;
    core([
      {
        method: "GET",
        path: "/devices",
        body: (c: Call) => {
          if (!c.query.get("cursor")) {
            page1Succeeded = true;
            return { items: [d1], total: 2, next_cursor: "c2", complete: true };
          }
          return { items: [], total: 2, next_cursor: null, complete: true };
        },
      },
    ]);
    const baseFetch = globalThis.fetch;
    globalThis.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      const sig = input instanceof Request ? input.signal : init?.signal;
      if (url.includes("/devices") && url.includes("cursor=c2")) {
        c2SawSignal = Boolean(sig);
        return new Promise((_resolve, reject) => {
          const onAbort = () => {
            c2Aborted = true;
            reject(new DOMException("aborted", "AbortError"));
          };
          sig?.addEventListener("abort", onAbort, { once: true });
          abortCtrl.abort();
          if (!c2Aborted) {
            reject(new Error("second page fetch did not receive caller AbortSignal"));
          }
        });
      }
      return baseFetch(input, init);
    };
    try {
      await expect(fetchAllSeenDevices(abortCtrl.signal)).rejects.toMatchObject({ code: "aborted" });
    } finally {
      globalThis.fetch = baseFetch;
    }
    expect(page1Succeeded).toBe(true);
    expect(c2SawSignal).toBe(true);
    expect(c2Aborted).toBe(true);

    // 6) Cross-page default drift triggers restart once and qualifies multi-page reads on DevicesPage.
    const dDefaultA = mkSeen("10.2.0.1", { configured: { profile: "default", reason: "default", client: null } });
    const dDefaultB = mkSeen("10.2.0.2", { configured: { profile: "p1", reason: "default", client: null } });
    let driftAttempt = 0;
    core([
      {
        method: "GET",
        path: "/devices",
        body: (c: Call) => {
          if (!c.query.get("cursor")) {
            driftAttempt += 1;
            return { items: [dDefaultA], total: 2, next_cursor: "p2", complete: true };
          }
          return {
            items: [driftAttempt === 1 ? dDefaultB : mkSeen("10.2.0.2", { configured: { profile: "default", reason: "default", client: null } })],
            total: 2,
            next_cursor: null,
            complete: true,
          };
        },
      },
      { method: "GET", path: "/clients", pure: true, body: { items: [], next_cursor: null } },
    ]);
    const retried = await fetchAllSeenDevices();
    expect(driftAttempt).toBe(2);
    expect(retried.configDrifted).toBeUndefined();
    expect(retried.multiPage).toBe(true);

    // Persistent drift marks configDrifted and surfaces the warning on DevicesPage.
    core([
      {
        method: "GET",
        path: "/devices",
        body: (c: Call) =>
          c.query.get("cursor")
            ? { items: [dDefaultB], total: 2, next_cursor: null, complete: true }
            : { items: [dDefaultA], total: 2, next_cursor: "p2", complete: true },
      },
      { method: "GET", path: "/clients", pure: true, body: { items: [], next_cursor: null } },
    ]);
    const vDrift = renderApp("/devices");
    expect(
      await screen.findByText(/Configuration changed while loading pages from core, so rows may reflect different snapshots/, undefined, T),
    ).toBeInTheDocument();
    vDrift.unmount();

    // 7) Retained per-IP profile differences on MAC 1 do not make a MAC-2-only default change say "some MACs and observed addresses".
    const mac1 = "02:aa:bb:cc:dd:91";
    const mac2 = "02:aa:bb:cc:dd:92";
    const mac1OnlyNet = { id: "m1-net", name: "M1", entries: [mac1], system: false };
    const everyoneNet = { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true };
    const pV4 = { ...DEFAULT, id: "p-v4", name: "PV4", admitted_sources: [{ network: "m1-net" }] };
    const pV6 = { ...DEFAULT, id: "p-v6", name: "PV6", admitted_sources: [{ network: "m1-net" }] };
    const scopeDev = mkSeen("host-dual", {
      name: "host-dual",
      client: "host-dual",
      mac: mac1,
      macs: [mac1, mac2],
      addresses: ["10.5.0.1", "2001:db8:5::1"],
      configured: { profile: "p-v4", reason: "client_range", client: "r-v4" },
    });
    core([
      { method: "GET", path: "/devices", body: { items: [scopeDev], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "host-dual", macs: [mac1, mac2], source_ips: [], profile: null, tags: [], position: 0 },
            { name: "r-v4", macs: [], source_ips: ["10.5.0.0/24"], profile: "p-v4", tags: [], position: 1 },
            { name: "r-v6", macs: [], source_ips: ["2001:db8:5::/64"], profile: "p-v6", tags: [], position: 2 },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [DEFAULT, pV4, pV6], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: [everyoneNet, mac1OnlyNet], next_cursor: null } },
    ]);
    const vScope = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "None (refuse)" }));
    await waitFor(
      () => {
        const impact = document.querySelector("[data-slot=impact]");
        expect(impact).toHaveTextContent("on some MAC addresses of 1 seen device");
        expect(impact?.textContent ?? "").not.toContain("some MACs and observed addresses");
      },
      T,
    );
    vScope.unmount();

    // 8) ProfileDevicesPage labels cached client/default/seen-devices as last-known when background refresh fails.
    let failRefresh = false;
    const p1Client = { name: "kids-tab", macs: ["02:aa:bb:cc:dd:93"], source_ips: [], profile: "p1", tags: [], position: 0 };
    const p1Dev = mkSeen("kids-tab", {
      name: "kids-tab",
      client: "kids-tab",
      mac: "02:aa:bb:cc:dd:93",
      macs: ["02:aa:bb:cc:dd:93"],
      addresses: ["10.6.0.1"],
      configured: { profile: "p1", reason: "client_mac", client: "kids-tab" },
    });
    core([
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: () =>
          failRefresh
            ? reply(500, { error: { code: "internal", message: "clients boom" } })
            : { items: [p1Client], next_cursor: null },
      },
      {
        method: "GET",
        path: "/settings",
        body: () =>
          failRefresh ? reply(500, { error: { code: "internal", message: "settings boom" } }) : fx["/settings"],
      },
      {
        method: "GET",
        path: "/devices",
        body: () =>
          failRefresh
            ? reply(500, { error: { code: "internal", message: "devices boom" } })
            : { items: [p1Dev], next_cursor: null, total: 1, complete: true },
      },
    ]);
    const vProf = renderApp("/profiles/p1/devices");
    expect(await screen.findByText(/1 client entry assigns it:/, undefined, T)).toBeInTheDocument();
    failRefresh = true;
    await act(async () => {
      await vProf.queryClient.invalidateQueries();
    });
    await waitFor(
      () => {
        expect(screen.getByText(/Whether this is the default profile could not be refreshed \(last known: it is not the default profile\)/)).toBeInTheDocument();
        expect(screen.getByText(/Client entries could not be refreshed \(last known: 1 client entry assigned it:/)).toBeInTheDocument();
        expect(screen.getByText("Refresh failed; showing last-known seen devices from an earlier read.")).toBeInTheDocument();
      },
      T,
    );
    vProf.unmount();

    // 9) protectionAnswer resolves top-level client only by exact name or MAC ownership, never source range.
    const rangeOnlyClient = { name: "lan-only", macs: [], source_ips: ["10.7.0.0/24"], profile: null, tags: [], position: 0 };
    const macClient = { name: "mac-owner", macs: ["02:aa:bb:cc:dd:94"], source_ips: [], profile: "p1", tags: [], position: 1 };
    const lookup = (path: string) => {
      if (path === "/clients") return { items: [rangeOnlyClient, macClient] };
      if (path === "/settings") return { settings: { default_profile: "default" } };
      if (path === "/profiles") return { items: [DEFAULT, P1] };
      if (path === "/devices") return { items: [] };
      return undefined;
    };
    const ipAns = protectionAnswer("/devices/10.7.0.5/protection", lookup) as { client: string | null; configured: { reason: string } };
    expect(ipAns.client).toBeNull();
    expect(ipAns.configured.reason).toBe("default");
    const macAns = protectionAnswer("/devices/02%3Aaa%3Abb%3Acc%3Add%3A94/protection", lookup) as { client: string | null };
    expect(macAns.client).toBe("mac-owner");

    // 10) ClientInUseDialog provides Refresh to re-read profiles and unblock deletion once the reference is removed.
    const defaultProf = DEFAULT ?? {};
    let refProfs: Rec[] = [defaultProf, { ...P1, admitted_sources: [{ client: "tablet" }] }];
    const inUseApi = core([
      { method: "GET", path: "/profiles", body: () => ({ items: refProfs, next_cursor: null }) },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "DELETE", path: "/clients/tablet", body: { id: "tablet", entity: null, warnings: [] } },
    ]);
    const vInUse = renderApp("/clients/tablet");
    await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(screen.getByRole("button", { name: "Delete client" }));
    const inUseDlg = await screen.findByRole("alertdialog", undefined, T);
    expect(inUseDlg).toHaveTextContent("is in use and cannot be deleted yet");
    refProfs = [defaultProf, P1];
    await user.click(within(inUseDlg).getByRole("button", { name: "Refresh" }));
    let confirmInUseDlg!: HTMLElement;
    await waitFor(
      () => {
        expect(screen.queryByText(/is in use and cannot be deleted yet/)).toBeNull();
        confirmInUseDlg = screen.getByRole("alertdialog");
        expect(confirmInUseDlg).toHaveTextContent("Delete the client entry tablet?");
      },
      T,
    );
    await user.click(within(confirmInUseDlg).getByRole("button", { name: "Delete client" }));
    await waitFor(
      () => expect(inUseApi.calls.some((c) => c.method === "DELETE" && c.path === "/clients/tablet")).toBe(true),
      T,
    );
    vInUse.unmount();
  });

  it("covers round-2 review fixes across path-scoped naming loss, unread fallback change, /profiles failure resilience, multi-page turnover/restart fallback, mixed unknown default scope, default footnote count, and in-use continue-to-delete", async () => {
    const user = userEvent.setup();
    const protRange = {
      from: "2026-11-24T00:00:00Z",
      to: "2026-11-25T00:00:00Z",
      step_s: 86400,
      retained_from: null,
      clipped: false,
      complete: true,
      incomplete_reason: null,
    };
    const mkSeen = (key: string, overrides: Rec = {}) => ({
      key,
      mac: null,
      macs: [],
      addresses: [key],
      name: null,
      ptr: null,
      dhcp_name: null,
      client: null,
      edge: EDGE,
      last_seen: "2026-11-25T01:18:20Z",
      queries: 2,
      blocked: 0,
      configured: { profile: "default", reason: "default", client: null },
      ...overrides,
    });
    const defaultProf = DEFAULT ?? {};

    // 1) Dual-stack naming loss on IPv4 only while IPv6 stays named & both stay profiled keeps naming-loss copy path-scoped.
    const macA = "02:aa:bb:cc:dd:f1";
    const editedDual = { name: "dual-a", macs: [macA], source_ips: ["10.8.0.0/16", "2001:db8:8::/64"], profile: "p1", tags: [], position: 0 };
    const narrowV4 = { name: "narrow-v4", macs: [], source_ips: ["10.8.1.0/24"], profile: null, tags: [], position: 1 };
    const dualNamingDev = mkSeen("dual-a", {
      name: "dual-a",
      client: "dual-a",
      mac: macA,
      macs: [macA],
      addresses: ["10.8.1.5", "2001:db8:8::5"],
      configured: { profile: "p1", reason: "client_mac", client: "dual-a" },
    });
    core([
      { method: "GET", path: "/devices", body: { items: [dualNamingDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [editedDual, narrowV4], next_cursor: null } },
      { method: "GET", path: "/clients/dual-a", body: editedDual },
    ]);
    const vNaming = renderApp("/clients/dual-a");
    const namingForm = await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(within(namingForm).getByRole("button", { name: new RegExp(`Remove ${macA}`) }));
    await waitFor(
      () => {
        const impact = namingForm.querySelector("[data-slot=impact]");
        expect(impact).toHaveTextContent("1 seen device is no longer named on a path by this entry");
        expect(impact).toHaveTextContent("10.8.1.5");
        expect(impact?.textContent ?? "").not.toContain("1 seen device is no longer named by this entry");
      },
      T,
    );
    vNaming.unmount();

    // 2) DevicePage ChangeProfile reports a possible change when an unread higher-precedence /24 hides the edited /8 fallback.
    const unreadProf = { ...defaultProf, id: "p-unread", name: "Unread", admitted_sources: [{ network: "corp-net" }] };
    const narrowUnread = { name: "narrow-24", macs: [], source_ips: ["10.9.1.0/24"], profile: "p-unread", tags: [], position: 0 };
    const broad8 = { name: "broad-8", macs: [], source_ips: ["10.0.0.0/8"], profile: null, tags: [], position: 1 };
    const subDev = mkSeen("10.9.1.5", {
      addresses: ["10.9.1.5"],
      configured: { profile: "default", reason: "default", client: null },
    });
    core([
      { method: "GET", path: "/devices", body: { items: [subDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [narrowUnread, broad8], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1, unreadProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/devices/10.9.1.5/protection",
        body: {
          device: "10.9.1.5",
          client: null,
          configured: { profile: "p1", reason: "client_range", client: "broad-8" },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vUnreadEdit = renderApp("/devices/10.9.1.5");
    const editSel = await screen.findByLabelText("Profile assigned by the client entry broad-8", undefined, T);
    await user.click(editSel);
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }));
    await waitFor(
      () => {
        const impact = document.querySelector("[data-slot=impact]");
        expect(impact).toHaveTextContent("This may change this device's protection if an earlier entry's unread profile does not admit it");
        expect(impact?.textContent ?? "").not.toContain("does not apply to this device");
      },
      T,
    );
    vUnreadEdit.unmount();

    // 3) DevicePage keeps core-verified protection visible when /profiles fails (500) and gates ChangeProfile separately.
    const mac1 = "02:aa:bb:cc:dd:f2";
    const mac2 = "02:aa:bb:cc:dd:f3";
    const radioTwoMac = mkSeen("radio-p", {
      name: "radio-p",
      client: "radio-p",
      mac: mac1,
      macs: [mac1, mac2],
      addresses: ["10.10.0.5"],
      configured: { profile: null, reason: "none", client: null },
    });
    const noDefSettings = { ...fx["/settings"], settings: { ...(fx["/settings"]?.settings as Rec), default_profile: null } };
    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [radioTwoMac], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: { items: [{ name: "radio-p", macs: [mac1, mac2], source_ips: [], profile: "p1", tags: [], position: 0 }], next_cursor: null },
      },
      { method: "GET", path: "/profiles", status: 500, body: { error: { code: "internal", message: "profiles down" } } },
      {
        method: "GET",
        path: "/devices/radio-p/protection",
        body: {
          device: "radio-p",
          client: "radio-p",
          configured: { profile: null, reason: "none", client: null },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vProfFail = renderApp("/devices/radio-p");
    const protPanel = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(protPanel).toHaveTextContent(
          `Protection depends on the device's MAC address: ${mac1} gets no profile (refused); ${mac2} gets not known yet (profiles unread).`,
        ),
      T,
    );
    expect(within(protPanel).getByRole("button", { name: "Retry" })).toBeInTheDocument();
    vProfFail.unmount();

    // 4) DevicesPage profile column shows "Not known yet" when /profiles fails (never "No profile: queries refused").
    core([
      { method: "GET", path: "/devices", body: { items: [mkSeen("10.11.0.5", { configured: { profile: null, reason: "none", client: null } })], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", status: 500, body: { error: { code: "internal", message: "profiles down" } } },
    ]);
    const vListProfFail = renderApp("/devices");
    const listTable = await screen.findByRole("table", { name: "Seen devices" }, T);
    const ipRow = row(listTable, "10.11.0.5");
    expect(ipRow).toHaveTextContent("Not known yet");
    expect(ipRow.textContent).not.toContain("No profile: queries refused");
    vListProfFail.unmount();

    // 5) Multi-page merge is marked incomplete on turnover/multi-page, and failed drift restart preserves first pass's rows with pageError.
    const pA = mkSeen("10.12.0.1", { configured: { profile: "default", reason: "default", client: null } });
    const pB = mkSeen("10.12.0.2", { configured: { profile: "p1", reason: "default", client: null } });
    let restartCount = 0;
    core([
      {
        method: "GET",
        path: "/devices",
        body: (c: Call) => {
          if (!c.query.get("cursor")) {
            restartCount += 1;
            if (restartCount === 2) return reply(500, { error: { code: "internal", message: "restart boom" } });
            return { items: [pA], total: 2, next_cursor: "c2", complete: true };
          }
          return { items: [pB], total: 2, next_cursor: null, complete: true };
        },
      },
    ]);
    const fallbackFirst = await fetchAllSeenDevices();
    expect(restartCount).toBe(2);
    expect(fallbackFirst.items.map((x) => x.key)).toEqual(["10.12.0.1", "10.12.0.2"]);
    expect(fallbackFirst.complete).toBe(false);
    expect(fallbackFirst.pageError).toBeDefined();
    expect(isDeviceListPartial(fallbackFirst)).toBe(true);

    // 6) Mixed unknown default-change devices report full vs partial scopes separately, and client-table footnote counts only reason === "default".
    const macU1 = "02:aa:bb:cc:dd:f4";
    const macU2 = "02:aa:bb:cc:dd:f5";
    const customDefault = { ...defaultProf, id: "p-custom", name: "Custom", admitted_sources: [{ network: "corp-net" }] };
    const devFullUnk = mkSeen("10.13.0.1", { addresses: ["10.13.0.1"], configured: { profile: null, reason: "none", client: null } });
    const devPartUnk = mkSeen("part-u", {
      name: "part-u",
      client: "part-u",
      mac: macU1,
      macs: [macU1, macU2],
      addresses: ["10.13.0.2"],
      configured: { profile: "p1", reason: "client_mac", client: "keep-m1" },
    });
    const explicitDefaultDev = mkSeen("10.13.0.3", {
      addresses: ["10.13.0.3"],
      configured: { profile: "default", reason: "client_range", client: "explicit-def" },
    });
    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [devFullUnk, devPartUnk], next_cursor: null, total: 2, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "keep-m1", macs: [macU1], source_ips: [], profile: "p1", tags: [], position: 0 },
            { name: "part-u", macs: [macU1, macU2], source_ips: [], profile: null, tags: [], position: 1 },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1, customDefault], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
    ]);
    const vMixUnk = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "Custom (p-custom)" }));
    await waitFor(
      () => {
        const impact = document.querySelector("[data-slot=impact]");
        expect(impact).toHaveTextContent("of 2 seen devices (1 on all observed addresses; 1 on some MAC addresses only)");
      },
      T,
    );
    vMixUnk.unmount();

    // Footnote counts only rows with configured.reason === "default".
    core([
      { method: "GET", path: "/devices", body: { items: [explicitDefaultDev], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: { items: [{ name: "explicit-def", macs: [], source_ips: ["10.13.0.3/32"], profile: "default", tags: [], position: 0 }], next_cursor: null },
      },
    ]);
    const vFoot = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    expect(await screen.findByText(/0 seen devices get the default profile\./, undefined, T)).toBeInTheDocument();
    vFoot.unmount();

    // 7) ClientInUseDialog lets the operator continue to delete for core verification when /profiles refresh fails.
    let failProfRefetch = false;
    const staleApi = core([
      {
        method: "GET",
        path: "/profiles",
        body: () =>
          failProfRefetch
            ? reply(500, { error: { code: "internal", message: "profiles down" } })
            : { items: [defaultProf, { ...P1, admitted_sources: [{ client: "tablet" }] }], next_cursor: null },
      },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "DELETE", path: "/clients/tablet", body: { id: "tablet", entity: null, warnings: [] } },
    ]);
    const vStaleInUse = renderApp("/clients/tablet");
    await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(screen.getByRole("button", { name: "Delete client" }));
    const staleDlg = await screen.findByRole("alertdialog", undefined, T);
    failProfRefetch = true;
    await user.click(within(staleDlg).getByRole("button", { name: "Refresh" }));
    const contBtn = await within(staleDlg).findByRole("button", { name: "Continue to delete" }, T);
    await user.click(contBtn);
    let confirmStaleDlg!: HTMLElement;
    await waitFor(
      () => {
        confirmStaleDlg = screen.getByRole("alertdialog");
        expect(confirmStaleDlg).toHaveTextContent("Delete the client entry tablet?");
      },
      T,
    );
    await user.click(within(confirmStaleDlg).getByRole("button", { name: "Delete client" }));
    await waitFor(
      () => expect(staleApi.calls.some((c) => c.method === "DELETE" && c.path === "/clients/tablet")).toBe(true),
      T,
    );
    vStaleInUse.unmount();
  });

  it("covers round-3 review fixes across disjoint-slot partial naming loss, out-of-inventory focus unread change, single-slot /profiles refusal, and unresolved supplier display", async () => {
    const user = userEvent.setup();
    const defaultProf = DEFAULT ?? {};
    const noDefSettings = { ...fx["/settings"], settings: { ...(fx["/settings"]?.settings as Rec), default_profile: null } };
    const protRange = { from: "2026-04-16T00:00:00Z", to: "2026-04-17T00:00:00Z" };
    const mkSeen = (key: string, over: Rec = {}): Rec => ({
      key,
      name: null,
      client: null,
      mac: null,
      macs: [],
      addresses: [key],
      edge: EDGE,
      last_seen: "2026-04-17T08:00:00Z",
      queries: 5,
      blocked: 0,
      configured: { profile: "p1", reason: "client_range", client: "broad" },
      ...over,
    });

    // 1) Partial naming loss with disjoint slot sets (range moves from A to B while MAC moves away) stays partial.
    const macM = "02:aa:bb:cc:dd:e1";
    const radioDisjoint = mkSeen("radio-d", {
      name: "radio-d",
      client: "radio-d",
      mac: macM,
      macs: [macM],
      addresses: ["10.14.0.1", "10.14.0.2"],
      configured: { profile: null, reason: "none", client: null },
    });
    const radioClient = { name: "radio-d", macs: [macM], source_ips: ["10.14.0.1/32"], profile: null, tags: [], position: 0 };
    const laterMacClient = { name: "other-mac", macs: [macM], source_ips: [], profile: null, tags: [], position: 1 };
    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [radioDisjoint], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [radioClient, laterMacClient],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/clients/radio-d", body: radioClient },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1], next_cursor: null } },
    ]);
    const vDisjoint = renderApp("/clients/radio-d");
    const disjointForm = await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(within(disjointForm).getByRole("button", { name: `Remove ${macM}` }));
    await user.click(within(disjointForm).getByRole("button", { name: "Remove 10.14.0.1/32" }));
    const rangeInput = within(disjointForm).getByLabelText("Source ranges");
    await user.type(rangeInput, "10.14.0.2/32{Enter}");
    await waitFor(
      () => {
        const impact = disjointForm.querySelector("[data-slot=impact]");
        expect(impact).toHaveTextContent("1 seen device loses a path on this entry:");
      },
      T,
    );
    vDisjoint.unmount();

    // 2) Focus device outside loaded /devices still reports possible change under an unread /24 profile.
    const pUnread = { ...defaultProf, id: "p-unread", name: "Unread", admitted_sources: [{ network: "corp-net" }] };
    const pB = { ...P1, id: "p-b", name: "Alt" };
    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "narrow-u", macs: [], source_ips: ["10.15.0.0/24"], profile: "p-unread", tags: [], position: 0 },
            { name: "broad-u", macs: [], source_ips: ["10.15.0.0/16"], profile: "p1", tags: [], position: 1 },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1, pB, pUnread], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/devices/10.15.0.5/protection",
        body: {
          device: "10.15.0.5",
          client: "broad-u",
          configured: { profile: "p1", reason: "client_range", client: "broad-u" },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vOoi = renderApp("/devices/10.15.0.5");
    await screen.findByRole("heading", { name: "Protection" }, T);
    await user.click(await screen.findByRole("combobox", { name: "Profile assigned by the client entry broad-u" }, T));
    await user.click(await screen.findByRole("option", { name: "Alt (p-b)" }, T));
    await waitFor(
      () => {
        const impact = document.querySelector("[data-slot=impact]");
        expect(impact).toHaveTextContent("This may change this device's protection if an earlier entry's unread profile does not admit it");
      },
      T,
    );
    vOoi.unmount();

    // 3) Single-slot device with core-confirmed refusal while /profiles fails states the refusal first, then unread admission details.
    const macS = "02:aa:bb:cc:dd:e2";
    const singleDev = mkSeen("radio-s", {
      name: "radio-s",
      client: "radio-s",
      mac: macS,
      macs: [macS],
      addresses: ["10.16.0.5"],
      configured: { profile: null, reason: "none", client: null },
    });
    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [singleDev], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: { items: [{ name: "radio-s", macs: [macS], source_ips: [], profile: "p1", tags: [], position: 0 }], next_cursor: null },
      },
      { method: "GET", path: "/profiles", status: 500, body: { error: { code: "internal", message: "profiles down" } } },
      {
        method: "GET",
        path: "/devices/radio-s/protection",
        body: {
          device: "radio-s",
          client: "radio-s",
          configured: { profile: null, reason: "none", client: null },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vSingleRef = renderApp("/devices/radio-s");
    const singleProtPanel = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(singleProtPanel).toHaveTextContent(
          "No profile applies to the evaluated request (its queries are refused); admission details could not be read: the client entry radio-s names this device and assigns the profile p1, whose admission is not known yet because profiles could not be read, and no default profile is set.",
        ),
      T,
    );
    vSingleRef.unmount();

    // 4) Unresolved configured supplier keeps the configured profile and supplier name visible without editing the names-only MAC owner.
    const macOwner = "02:aa:bb:cc:dd:e3";
    const unresolvedDev = mkSeen("owner-a", {
      name: "owner-a",
      client: "owner-a",
      mac: macOwner,
      macs: [macOwner],
      addresses: ["10.17.0.5"],
      configured: { profile: "p1", reason: "client_range", client: "missing-range-b" },
    });
    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [unresolvedDev], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: { items: [{ name: "owner-a", macs: [macOwner], source_ips: [], profile: null, tags: [], position: 0 }], next_cursor: null },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1], next_cursor: null } },
      {
        method: "GET",
        path: "/devices/owner-a/protection",
        body: {
          device: "owner-a",
          client: "owner-a",
          configured: { profile: "p1", reason: "client_range", client: "missing-range-b" },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vUnres = renderApp("/devices/owner-a");
    const unresProtPanel = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(unresProtPanel).toHaveTextContent(
          "By the current configuration it gets the profile p1 because the client entry missing-range-b (not in the loaded client list), whose source range contains its address, assigns it.",
        ),
      T,
    );
    expect(unresProtPanel).toHaveTextContent(
      "The client entry missing-range-b that assigns this device's profile is not in the loaded client list, so its profile cannot be edited here.",
    );
    expect(unresProtPanel.textContent).not.toContain("No client entry names this device");
    vUnres.unmount();

    // 5) Multi-slot variation renders core's verified client profile even when its supplier is missing from /clients.
    const macV1 = "02:aa:bb:cc:dd:e4";
    const macV2 = "02:aa:bb:cc:dd:e5";
    const multiUnresDev = mkSeen("radio-v", {
      name: "radio-v",
      client: "radio-v",
      mac: macV1,
      macs: [macV1, macV2],
      addresses: ["10.18.0.5"],
      configured: { profile: "p1", reason: "client_range", client: "missing-sup" },
    });
    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [multiUnresDev], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: { items: [{ name: "radio-v", macs: [macV1, macV2], source_ips: [], profile: "p-unread", tags: [], position: 0 }], next_cursor: null },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1, pUnread], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/devices/radio-v/protection",
        body: {
          device: "radio-v",
          client: "radio-v",
          configured: { profile: "p1", reason: "client_range", client: "missing-sup" },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vMultiUnres = renderApp("/devices/radio-v");
    const multiUnresPanel = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(multiUnresPanel).toHaveTextContent(
          `Selection varies by MAC address: ${macV1} gets profile p1; ${macV2} gets not known yet (networks unread).`,
        ),
      T,
    );
    expect(multiUnresPanel.textContent).not.toContain(`${macV1} gets no profile (refused)`);
    vMultiUnres.unmount();

    // 6) Names-only DevicePage edit re-verifies ownership before commit so a concurrent client reassignment blocks PUT to the old entry.
    const macStaleOwner = "02:aa:bb:cc:dd:e6";
    let currentClients: Rec[] = [
      { name: "old-owner", macs: [macStaleOwner], source_ips: [], profile: null, tags: [], position: 0 },
    ];
    const staleOwnerDev = mkSeen("old-owner", {
      name: "old-owner",
      client: "old-owner",
      mac: macStaleOwner,
      macs: [macStaleOwner],
      addresses: ["10.19.0.5"],
      configured: { profile: null, reason: "none", client: null },
    });
    const staleOwnerApi = core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [staleOwnerDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: () => ({ items: currentClients, next_cursor: null }) },
      { method: "GET", path: "/clients/old-owner", body: () => currentClients.find((x) => x.name === "old-owner") },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1], next_cursor: null } },
      {
        method: "GET",
        path: "/devices/old-owner/protection",
        body: {
          device: "old-owner",
          client: "old-owner",
          configured: { profile: null, reason: "none", client: null },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vStaleOwner = renderApp("/devices/old-owner");
    await screen.findByRole("heading", { name: "Protection" }, T);
    await user.click(await screen.findByRole("combobox", { name: "Profile assigned by the client entry old-owner" }, T));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }, T));
    // Simulate a concurrent edit moving the MAC away from `old-owner` before Save is clicked.
    currentClients = [
      { name: "new-owner", macs: [macStaleOwner], source_ips: [], profile: null, tags: [], position: 0 },
      { name: "old-owner", macs: [], source_ips: ["10.99.0.0/24"], profile: null, tags: [], position: 1 },
    ];
    await user.click(await screen.findByRole("button", { name: "Save change" }, T));
    await waitFor(
      () =>
        expect(document.body).toHaveTextContent(
          "This device is no longer matched by the client entry old-owner; review the updated client list before saving.",
        ),
      T,
    );
    expect(staleOwnerApi.calls.some((c) => c.method === "PUT" && c.path === "/clients/old-owner")).toBe(false);
    vStaleOwner.unmount();

    // 7) Unseen client-name device whose configured MAC was replaced on the SAME entry rebuilds identity
    //    from the fresh client list and still saves with `?for_device=<key>`.
    let unseenClients: Rec[] = [
      { name: "unseen-tab", macs: ["02:aa:bb:cc:dd:01"], source_ips: [], profile: null, tags: [], position: 0 },
    ];
    const unseenApi = core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: () => ({ items: unseenClients, next_cursor: null }) },
      { method: "GET", path: "/clients/unseen-tab", body: () => unseenClients[0] },
      {
        method: "PUT",
        path: "/clients/unseen-tab",
        body: (c: Call) => {
          unseenClients = [c.body as Rec];
          return { id: "unseen-tab", entity: c.body, warnings: [] };
        },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1], next_cursor: null } },
      {
        method: "GET",
        path: "/devices/unseen-tab/protection",
        body: () => ({
          device: "unseen-tab",
          client: "unseen-tab",
          configured: unseenClients[0]?.profile
            ? { profile: unseenClients[0].profile, reason: "client_mac", client: "unseen-tab" }
            : { profile: null, reason: "none", client: null },
          observed: [],
          complete: true,
          range: protRange,
        }),
      },
    ]);
    const vUnseen = renderApp("/devices/unseen-tab");
    await screen.findByRole("heading", { name: "Protection" }, T);
    await user.click(await screen.findByRole("combobox", { name: "Profile assigned by the client entry unseen-tab" }, T));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }, T));
    // Replace the MAC on the same entry before Save.
    unseenClients = [
      { name: "unseen-tab", macs: ["02:aa:bb:cc:dd:02"], source_ips: [], profile: null, tags: [], position: 0 },
    ];
    await user.click(await screen.findByRole("button", { name: "Save change" }, T));
    await waitFor(
      () => expect(unseenApi.calls.some((c) => c.method === "PUT" && c.path === "/clients/unseen-tab")).toBe(true),
      T,
    );
    const unseenPut = unseenApi.calls.find((c) => c.method === "PUT" && c.path === "/clients/unseen-tab")!;
    expect(unseenPut.query.get("for_device")).toBe("unseen-tab");
    expect(unseenPut.query.get("for_mac")).toBeNull();
    expect(unseenPut.query.get("for_ip")).toBeNull();
    vUnseen.unmount();

    // 8) Bidi control characters in the client name are escaped in both the Field label and stale-owner
    //    error, the error stays visible when refresh leaves no matching entry, and an earlier rollout
    //    tracker for the client entry is preserved across the refused attempt.
    const bidiName = "bad\u202ename";
    const escapedBidiName = "bad\\u{202e}name";
    const macBidi = "02:aa:bb:cc:dd:e8";
    let bidiClients: Rec[] = [
      { name: bidiName, macs: [macBidi], source_ips: [], profile: null, tags: [], position: 0 },
    ];
    const bidiDev = mkSeen(bidiName, {
      name: bidiName,
      client: bidiName,
      mac: macBidi,
      macs: [macBidi],
      addresses: ["10.22.0.5"],
      configured: { profile: null, reason: "none", client: null },
    });
    startFollow(`client:${bidiName}`, { what: "Earlier committed save", since: Date.now() - 5_000 });
    function FollowProbe({ followKey }: { followKey: string }) {
      const f = useFollow(followKey);
      return <div data-testid="follow-probe">{f ? f.what : "none"}</div>;
    }
    const bidiApi = core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [bidiDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: () => ({ items: bidiClients, next_cursor: null }) },
      { method: "GET", path: `/clients/${encodeURIComponent(bidiName)}`, body: () => bidiClients[0] },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1], next_cursor: null } },
      {
        method: "GET",
        path: `/devices/${encodeURIComponent(bidiName)}/protection`,
        body: {
          device: bidiName,
          client: bidiName,
          configured: { profile: null, reason: "none", client: null },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vBidi = renderApp(`/devices/${encodeURIComponent(bidiName)}`);
    await screen.findByRole("heading", { name: "Protection" }, T);
    const bidiCombo = await screen.findByRole(
      "combobox",
      { name: `Profile assigned by the client entry ${escapedBidiName}` },
      T,
    );
    expect(document.body.textContent).not.toContain(bidiName);
    await user.click(bidiCombo);
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }, T));
    // Remove the MAC with no replacement owner so ownership refresh leaves no entry (`p.entry === null`).
    bidiClients = [
      { name: bidiName, macs: [], source_ips: [], profile: null, tags: [], position: 0 },
    ];
    await user.click(await screen.findByRole("button", { name: "Save change" }, T));
    await waitFor(
      () => {
        expect(document.body).toHaveTextContent(
          `This device is no longer matched by the client entry ${escapedBidiName}; review the updated client list before saving.`,
        );
        expect(document.body).toHaveTextContent("Add a client entry for this device");
      },
      T,
    );
    expect(screen.queryByRole("combobox", { name: /Profile assigned by the client entry/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "Save change" })).toBeNull();
    expect(document.body.textContent).not.toContain(bidiName);
    expect(bidiApi.calls.some((c) => c.method === "PUT")).toBe(false);
    vBidi.unmount();

    // Verify the earlier rollout tracker was preserved rather than overwritten or cleared.
    const { render } = await import("@testing-library/react");
    const probe = render(<FollowProbe followKey={`client:${bidiName}`} />);
    expect(probe.getByTestId("follow-probe")).toHaveTextContent("Earlier committed save");
    probe.unmount();
    clearFollows();

    // 9) Intervening `/24` added after preflight read triggers Core's atomic 409 owner_changed on PUT,
    //    surfaces the bidi-escaped conflict error, passes `profile_only=true`, and preserves any earlier rollout tracker.
    const bidiNewOwner = "subnet\u202e24";
    const escapedNewOwner = "subnet\\u{202e}24";
    let raceClients: Rec[] = [
      { name: "lan16", macs: [], source_ips: ["192.168.0.0/16"], profile: null, tags: [], position: 0 },
    ];
    const raceDev = mkSeen("192.168.1.9", {
      name: null,
      client: null,
      mac: null,
      macs: [],
      addresses: ["192.168.1.9"],
      configured: { profile: null, reason: "none", client: null },
    });
    startFollow("client:lan16", { what: "Prior lan16 rollout", since: Date.now() - 5_000 });
    const raceApi = core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [raceDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: () => ({ items: raceClients, next_cursor: null }) },
      { method: "GET", path: "/clients/lan16", body: () => raceClients[0] },
      {
        method: "PUT",
        path: "/clients/lan16",
        refuses: true,
        body: () => {
          raceClients = [
            raceClients[0]!,
            { name: bidiNewOwner, macs: [], source_ips: ["192.168.1.0/24"], profile: null, tags: [], position: 1 },
          ];
          return reply(409, {
            error: {
              code: "owner_changed",
              message: `this device is no longer matched by client "lan16" (matched by "${bidiNewOwner}" now); review the updated client list before saving. Nothing changed.`,
            },
          });
        },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1], next_cursor: null } },
      {
        method: "GET",
        path: "/devices/192.168.1.9/protection",
        body: {
          device: "192.168.1.9",
          client: null,
          last_ip: "192.168.1.9",
          configured: { profile: null, reason: "none", client: null },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vRace = renderApp("/devices/192.168.1.9");
    await screen.findByRole("heading", { name: "Protection" }, T);
    await user.click(await screen.findByRole("combobox", { name: "Profile assigned by the client entry lan16" }, T));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }, T));
    await user.click(await screen.findByRole("button", { name: "Save change" }, T));
    await waitFor(
      () =>
        expect(document.body).toHaveTextContent(
          `this device is no longer matched by client "lan16" (matched by "${escapedNewOwner}" now); review the updated client list before saving. Nothing changed.`,
        ),
      T,
    );
    expect(document.body.textContent).not.toContain(bidiNewOwner);
    const racePut = raceApi.calls.find((c) => c.method === "PUT" && c.path === "/clients/lan16")!;
    expect(racePut.query.get("for_ip")).toBe("192.168.1.9");
    expect(racePut.query.get("for_device")).toBeNull();
    expect(racePut.query.get("profile_only")).toBe("true");
    vRace.unmount();

    const probe2 = render(<FollowProbe followKey="client:lan16" />);
    expect(probe2.getByTestId("follow-probe")).toHaveTextContent("Prior lan16 rollout");
    probe2.unmount();

    // 10) Retained device missing from a partial `/devices` list with observed queries uses `/protection`'s
    //     `last_mac` (even if `/clients` reordered MACs) for Core-verified variation attribution alongside an
    //     unresolved sibling slot, and passes `last_ip` as `for_ip` with `for_device` and `profile_only=true`.
    const macPrinter1 = "02:aa:bb:cc:dd:98";
    const macPrinter2 = "02:aa:bb:cc:dd:99";
    let partialRangeClients: Rec[] = [
      // `/clients` lists `macPrinter2` first, while `/protection` evaluated `macPrinter1` (`last_mac`).
      { name: "office-printer", macs: [macPrinter2, macPrinter1], source_ips: ["192.168.50.0/24"], profile: "p-unread", tags: [], position: 0 },
    ];
    const partialRangeApi = core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: "more", total: 100, complete: false } },
      { method: "GET", path: "/clients", pure: true, body: () => ({ items: partialRangeClients, next_cursor: null }) },
      { method: "GET", path: "/clients/office-printer", body: () => partialRangeClients[0] },
      {
        method: "PUT",
        path: "/clients/office-printer",
        body: (c: Call) => {
          partialRangeClients = [c.body as Rec];
          return { id: "office-printer", entity: c.body, warnings: [] };
        },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1, pUnread], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/devices/office-printer/protection",
        body: () => ({
          device: "office-printer",
          client: "office-printer",
          last_mac: macPrinter1,
          last_ip: "192.168.50.12",
          configured: { profile: "default", reason: "client_range", client: "office-printer" },
          observed: [
            {
              profile: "default",
              selected: "client_range",
              edge: EDGE,
              listener: "plain-53",
              queries: 4,
              last_seen: "2026-11-25T01:18:20Z",
            },
          ],
          complete: true,
          range: protRange,
        }),
      },
    ]);
    const vPartialRange = renderApp("/devices/office-printer");
    const partialProtPanel = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () => {
        expect(partialProtPanel).toHaveTextContent(`${macPrinter1} gets profile default`);
        expect(partialProtPanel).toHaveTextContent(macPrinter2);
        expect(partialProtPanel).toHaveTextContent("not known yet (networks unread)");
      },
      T,
    );
    expect(partialProtPanel.textContent).not.toContain(`${macPrinter2} gets profile default`);
    await user.click(await screen.findByRole("combobox", { name: "Profile assigned by the client entry office-printer" }, T));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }, T));
    await user.click(await screen.findByRole("button", { name: "Save change" }, T));
    await waitFor(
      () => expect(partialRangeApi.calls.some((c) => c.method === "PUT" && c.path === "/clients/office-printer")).toBe(true),
      T,
    );
    const partialRangePut = partialRangeApi.calls.find((c) => c.method === "PUT" && c.path === "/clients/office-printer")!;
    expect(partialRangePut.query.get("for_device")).toBe("office-printer");
    expect(partialRangePut.query.get("for_ip")).toBe("192.168.50.12");
    expect(partialRangePut.query.get("for_mac")).toBeNull();
    expect(partialRangePut.query.get("profile_only")).toBe("true");
    vPartialRange.unmount();

    // 11) Seen client-name device does not pin its configured MAC in `for_mac` (sends `for_device` + `for_ip` + `profile_only=true`).
    const seenNamedMac = "02:aa:bb:cc:dd:91";
    let seenNamedClients: Rec[] = [
      { name: "named-dev", macs: [seenNamedMac], source_ips: [], profile: "default", tags: [], position: 0 },
    ];
    const seenNamedDev = mkSeen("named-dev", {
      name: "named-dev",
      client: "named-dev",
      mac: seenNamedMac,
      macs: [seenNamedMac],
      addresses: ["10.77.0.5"],
      configured: { profile: "default", reason: "client_mac", client: "named-dev" },
    });
    const seenNamedApi = core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [seenNamedDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: () => ({ items: seenNamedClients, next_cursor: null }) },
      { method: "GET", path: "/clients/named-dev", body: () => seenNamedClients[0] },
      {
        method: "PUT",
        path: "/clients/named-dev",
        body: (c: Call) => {
          seenNamedClients = [c.body as Rec];
          return { id: "named-dev", entity: c.body, warnings: [] };
        },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1], next_cursor: null } },
      {
        method: "GET",
        path: "/devices/named-dev/protection",
        body: {
          device: "named-dev",
          client: "named-dev",
          last_ip: "10.77.0.5",
          configured: { profile: "default", reason: "client_mac", client: "named-dev" },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vSeenNamed = renderApp("/devices/named-dev");
    await screen.findByRole("heading", { name: "Protection" }, T);
    await user.click(await screen.findByRole("combobox", { name: "Profile assigned by the client entry named-dev" }, T));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }, T));
    await user.click(await screen.findByRole("button", { name: "Save change" }, T));
    await waitFor(
      () => expect(seenNamedApi.calls.some((c) => c.method === "PUT" && c.path === "/clients/named-dev")).toBe(true),
      T,
    );
    const seenNamedPut = seenNamedApi.calls.find((c) => c.method === "PUT" && c.path === "/clients/named-dev")!;
    expect(seenNamedPut.query.get("for_device")).toBe("named-dev");
    expect(seenNamedPut.query.get("for_ip")).toBe("10.77.0.5");
    expect(seenNamedPut.query.get("for_mac")).toBeNull();
    expect(seenNamedPut.query.get("profile_only")).toBe("true");
    vSeenNamed.unmount();

    // 12) MAC-admitted profile with no observed IP reports a snapshot mismatch (not unknown_address),
    //     and ChangeProfile separates confirmed vs possible sibling device counts & escapes bidi entry names in ImpactNote.
    const macSnap = "02:aa:bb:cc:dd:92";
    const snapEveryoneNet = { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true };
    const macNet = { id: "mac-only-net", name: "MacOnly", entries: [macSnap], system: false };
    const macAdmittedProf = { ...DEFAULT, id: "mac-admitted", name: "MacAdmitted", admitted_sources: [{ network: "mac-only-net" }] };
    core([
      { method: "GET", path: "/settings", body: { ...noDefSettings, settings: { ...noDefSettings.settings, default_profile: "default" } } },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null, total: 0, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: [{ name: "snap-mac", macs: [macSnap], source_ips: [], profile: "mac-admitted", tags: [], position: 0 }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, macAdmittedProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: [snapEveryoneNet, macNet], next_cursor: null } },
      {
        method: "GET",
        path: "/devices/snap-mac/protection",
        body: {
          device: "snap-mac",
          client: "snap-mac",
          configured: { profile: "default", reason: "default", client: null },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vSnap = renderApp("/devices/snap-mac");
    const snapPanel = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () =>
        expect(snapPanel).toHaveTextContent(
          "admits this device by the current configuration preview, which differs from core's last protection snapshot",
        ),
      T,
    );
    expect(snapPanel.textContent).not.toContain("depends on the device's source address");
    vSnap.unmount();

    // 13) Mixed confirmed + possible sibling impacts separate the counts and escape bidi entry names in ImpactNote.
    const bidiBroadName = "broad\u202e8";
    const escapedBroadName = "broad\\u{202e}8";
    const unreadCustomProf = { ...DEFAULT, id: "unread-custom", name: "UnreadCustom", admitted_sources: [{ network: "missing-net" }] };
    const focusBroad = mkSeen("10.80.1.1", { addresses: ["10.80.1.1"], configured: { profile: "default", reason: "client_range", client: bidiBroadName } });
    const sibConfirmed = mkSeen("10.80.1.2", { addresses: ["10.80.1.2"], configured: { profile: "default", reason: "client_range", client: bidiBroadName } });
    const sibPossible = mkSeen("10.80.2.2", { addresses: ["10.80.2.2"], configured: { profile: "default", reason: "client_range", client: bidiBroadName } });
    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [focusBroad, sibConfirmed, sibPossible], next_cursor: null, total: 3, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "narrow-unread", macs: [], source_ips: ["10.80.2.0/24"], profile: "unread-custom", tags: [], position: 0 },
            { name: bidiBroadName, macs: [], source_ips: ["10.80.0.0/16"], profile: "default", tags: [], position: 1 },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1, unreadCustomProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/devices/10.80.1.1/protection",
        body: {
          device: "10.80.1.1",
          client: null,
          last_ip: "10.80.1.1",
          configured: { profile: "default", reason: "client_range", client: bidiBroadName },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vMixedSib = renderApp("/devices/10.80.1.1");
    await user.click(
      await screen.findByRole("combobox", { name: `Profile assigned by the client entry ${escapedBroadName}` }, T),
    );
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }, T));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          `The entry ${escapedBroadName} also names 1 other seen device, which change with it: 10.80.1.2; and may also affect 1 other seen device (admission is not fully known yet): 10.80.2.2.`,
        ),
      T,
    );
    expect(document.body.textContent).not.toContain(bidiBroadName);
    vMixedSib.unmount();

    // 14) For a seen non-IP device whose `/devices` addresses[0] lags `/protection.last_ip`, Save prefers
    //     `/protection.last_ip`; and a 2-address focus device with a confirmed /16 transition on address 1
    //     plus an affected unknown /24 fallthrough on address 2 qualifies the uncertain slot without
    //     qualifying an unaffected unknown slot.
    let newerIpClients: Rec[] = [
      { name: "narrow-u", macs: [], source_ips: ["10.90.2.0/24"], profile: "unread-custom", tags: [], position: 0 },
      { name: "broad-16", macs: [], source_ips: ["10.90.0.0/16"], profile: "default", tags: [], position: 1 },
    ];
    const dualFocusDev = mkSeen("dual-focus", {
      name: "dual-focus",
      client: "dual-focus",
      mac: null,
      macs: [],
      addresses: ["10.90.1.1", "10.90.2.2"],
      configured: { profile: "default", reason: "client_range", client: "broad-16" },
    });
    const newerIpApi = core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [dualFocusDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: () => ({ items: newerIpClients, next_cursor: null }) },
      { method: "GET", path: "/clients/broad-16", body: () => newerIpClients[1] },
      {
        method: "PUT",
        path: "/clients/broad-16",
        body: (c: Call) => {
          newerIpClients = [newerIpClients[0]!, c.body as Rec];
          return { id: "broad-16", entity: c.body, warnings: [] };
        },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1, unreadCustomProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/devices/dual-focus/protection",
        body: {
          device: "dual-focus",
          client: null,
          last_ip: "10.90.1.99",
          configured: { profile: "default", reason: "client_range", client: "broad-16" },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vDualFocus = renderApp("/devices/dual-focus");
    await user.click(await screen.findByRole("combobox", { name: "Profile assigned by the client entry broad-16" }, T));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }, T));
    await waitFor(
      () =>
        expect(document.querySelector("[data-slot=impact]")).toHaveTextContent(
          "(changes on slots with unknown admission are not confirmed yet).",
        ),
      T,
    );
    await user.click(await screen.findByRole("button", { name: "Save change" }, T));
    await waitFor(
      () => expect(newerIpApi.calls.some((c) => c.method === "PUT" && c.path === "/clients/broad-16")).toBe(true),
      T,
    );
    const newerIpPut = newerIpApi.calls.find((c) => c.method === "PUT" && c.path === "/clients/broad-16")!;
    expect(newerIpPut.query.get("for_device")).toBe("dual-focus");
    expect(newerIpPut.query.get("for_ip")).toBe("10.90.1.99");
    expect(newerIpPut.query.get("profile_only")).toBe("true");
    vDualFocus.unmount();

    // Control: when an intervening admitted /20 stops fallthrough to the edited /16 on address 2,
    // address 2 is an unaffected unknown slot and must NOT trigger the uncertainty qualifier.
    const shieldedClients: Rec[] = [
      { name: "narrow-u", macs: [], source_ips: ["10.90.2.0/24"], profile: "unread-custom", tags: [], position: 0 },
      { name: "mid-stop", macs: [], source_ips: ["10.90.0.0/20"], profile: "default", tags: [], position: 1 },
      { name: "broad-16", macs: [], source_ips: ["10.90.0.0/16"], profile: "default", tags: [], position: 2 },
    ];
    const shieldedFocusDev = mkSeen("shielded-focus", {
      name: "shielded-focus",
      client: "shielded-focus",
      mac: null,
      macs: [],
      addresses: ["10.90.20.1", "10.90.2.2"],
      configured: { profile: "default", reason: "client_range", client: "broad-16" },
    });
    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [shieldedFocusDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: shieldedClients, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1, unreadCustomProf], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/devices/shielded-focus/protection",
        body: {
          device: "shielded-focus",
          client: null,
          last_ip: "10.90.20.1",
          configured: { profile: "default", reason: "client_range", client: "broad-16" },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vShielded = renderApp("/devices/shielded-focus");
    await user.click(await screen.findByRole("combobox", { name: "Profile assigned by the client entry broad-16" }, T));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }, T));
    await waitFor(
      () => expect(document.querySelector("[data-slot=impact]")).toHaveTextContent("10.90.20.1 → profile p1"),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")?.textContent).not.toContain(
      "changes on slots with unknown admission are not confirmed yet",
    );
    vShielded.unmount();

    // 15) ChangeProfile preview includes `/protection.last_ip` for seen devices in both directions:
    //     (a) when only `last_ip` matches the edited range client, preview shows the change at `last_ip`
    //         and scopes range-match help to the previously observed address;
    //     (b) when an inventory IP is admitted by the new profile but `last_ip` is refused, preview
    //         reports both addresses instead of promising an unconditional change.
    const evalOnlyMac = "02:aa:bb:cc:dd:95";
    const evalOnlyDev = mkSeen(evalOnlyMac, {
      mac: evalOnlyMac,
      macs: [evalOnlyMac],
      addresses: ["10.96.0.5"],
      configured: { profile: "default", reason: "client_range", client: "office-96" },
    });
    const office96Clients: Rec[] = [
      { name: "office-96", macs: [], source_ips: ["192.168.96.0/24"], profile: "default", tags: [], position: 0 },
    ];
    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [evalOnlyDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: office96Clients, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: [snapEveryoneNet], next_cursor: null } },
      {
        method: "GET",
        path: `/devices/${encodeURIComponent(evalOnlyMac)}/protection`,
        body: {
          device: evalOnlyMac,
          client: null,
          last_mac: evalOnlyMac,
          last_ip: "192.168.96.9",
          configured: { profile: "default", reason: "client_range", client: "office-96" },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vEvalOnly = renderApp(`/devices/${encodeURIComponent(evalOnlyMac)}`);
    const evalOnlyProt = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    const evalOnlyCombo = await screen.findByRole("combobox", { name: "Profile assigned by the client entry office-96" }, T);
    expect(evalOnlyProt).toHaveTextContent("Matched via this device's previously observed address 192.168.96.9.");
    await user.click(evalOnlyCombo);
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }, T));
    await waitFor(
      () => expect(document.querySelector("[data-slot=impact]")).toHaveTextContent("192.168.96.9 → profile p1"),
      T,
    );
    expect(document.querySelector("[data-slot=impact]")?.textContent).not.toContain("does not apply to this device");
    vEvalOnly.unmount();

    const lan96Net = { id: "lan96-net", name: "Lan96", entries: ["10.96.0.0/24"], system: false };
    const lan96OnlyProf = { ...DEFAULT, id: "lan96-only", name: "Lan96Only", admitted_sources: [{ network: "lan96-net" }] };
    const refusedEvalDev = mkSeen(evalOnlyMac, {
      mac: evalOnlyMac,
      macs: [evalOnlyMac],
      addresses: ["10.96.0.5"],
      configured: { profile: "default", reason: "client_mac", client: "mac-96" },
    });
    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [refusedEvalDev], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: { items: [{ name: "mac-96", macs: [evalOnlyMac], source_ips: [], profile: "default", tags: [], position: 0 }], next_cursor: null },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, lan96OnlyProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: [snapEveryoneNet, lan96Net], next_cursor: null } },
      {
        method: "GET",
        path: `/devices/${encodeURIComponent(evalOnlyMac)}/protection`,
        body: {
          device: evalOnlyMac,
          client: "mac-96",
          last_mac: evalOnlyMac,
          last_ip: "192.168.96.9",
          configured: { profile: "default", reason: "client_mac", client: "mac-96" },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vRefusedEval = renderApp(`/devices/${encodeURIComponent(evalOnlyMac)}`);
    await user.click(await screen.findByRole("combobox", { name: "Profile assigned by the client entry mac-96" }, T));
    await user.click(await screen.findByRole("option", { name: "Lan96Only (lan96-only)" }, T));
    await waitFor(
      () => {
        const impact = document.querySelector("[data-slot=impact]");
        expect(impact).toHaveTextContent("10.96.0.5 → profile lan96-only");
        expect(impact).toHaveTextContent("192.168.96.9 → no profile: its queries will be refused");
      },
      T,
    );
    vRefusedEval.unmount();

    // 16) Loaded 32-address client-name device matches Core's reported `(last_mac, last_ip)` tuple
    //     (where `last_mac` differs from the inventory primary MAC) against the grid when `/networks`
    //     is unread, and leaves all inventory slots unresolved when the reported tuple is not in the grid.
    const cappedMac1 = "02:aa:bb:cc:dd:97";
    const cappedMac2 = "02:aa:bb:cc:dd:9b";
    const cappedMac3 = "02:aa:bb:cc:dd:9c";
    const thirtyTwoAddrs = Array.from({ length: 32 }, (_, idx) => `10.97.0.${idx + 1}`);
    const cappedDev = mkSeen("capped-client", {
      name: "capped-client",
      client: "capped-client",
      mac: cappedMac1,
      macs: [cappedMac1, cappedMac2, cappedMac3],
      addresses: thirtyTwoAddrs,
      configured: { profile: "p-unread", reason: "client_mac", client: "capped-client" },
    });
    const cappedClients: Rec[] = [
      { name: "capped-client", macs: [cappedMac1, cappedMac2], source_ips: [], profile: "p-unread", tags: [], position: 0 },
      { name: "known-mac-client", macs: [cappedMac3], source_ips: [], profile: "default", tags: [], position: 1 },
    ];
    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [cappedDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: cappedClients, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, pUnread], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/devices/capped-client/protection",
        body: {
          device: "capped-client",
          client: "capped-client",
          last_mac: cappedMac2,
          last_ip: "10.97.0.17",
          configured: { profile: "p-unread", reason: "client_mac", client: "capped-client" },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vCappedHit = renderApp("/devices/capped-client");
    const cappedHitPanel = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () => {
        expect(cappedHitPanel).toHaveTextContent(`${cappedMac2} at 10.97.0.17 gets profile p-unread`);
        expect(cappedHitPanel).toHaveTextContent("not known yet (networks unread)");
        expect(cappedHitPanel).toHaveTextContent("profile default");
      },
      T,
    );
    const hitWhyText =
      [...cappedHitPanel.querySelectorAll("p")].find((el) => el.textContent.includes("By the current configuration"))?.textContent ?? "";
    const hitVariationText = hitWhyText.split("Selection varies by")[1] ?? "";
    expect(hitVariationText).toContain(`${cappedMac2} at 10.97.0.17 gets profile p-unread`);
    expect(hitVariationText).toContain(`${cappedMac1} at 10.97.0.1`);
    expect(hitVariationText).not.toContain(`${cappedMac1} at 10.97.0.17 gets profile p-unread`);
    vCappedHit.unmount();

    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [cappedDev], next_cursor: null, total: 1, complete: true } },
      { method: "GET", path: "/clients", pure: true, body: { items: cappedClients, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, pUnread], next_cursor: null } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/devices/capped-client/protection",
        body: {
          device: "capped-client",
          client: "capped-client",
          last_mac: cappedMac2,
          last_ip: "10.97.9.99",
          configured: { profile: "p-unread", reason: "client_mac", client: "capped-client" },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vCappedMiss = renderApp("/devices/capped-client");
    const cappedMissPanel = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () => {
        expect(cappedMissPanel).toHaveTextContent("Selection varies by");
        expect(cappedMissPanel).toHaveTextContent("not known yet (networks unread)");
        expect(cappedMissPanel).toHaveTextContent("profile default");
      },
      T,
    );
    const missWhyText =
      [...cappedMissPanel.querySelectorAll("p")].find((el) => el.textContent.includes("By the current configuration"))?.textContent ?? "";
    const [missLeadText = "", missVariationText = ""] = missWhyText.split("Selection varies by");
    expect(missLeadText).toContain("p-unread");
    expect(missVariationText).toContain("not known yet (networks unread)");
    expect(missVariationText).not.toContain("p-unread");
    vCappedMiss.unmount();

    // 17) `protectionAnswer` evaluates an unseen named client's `configured` with that client's first MAC,
    //     matching the `last_mac` it reports.
    const unseenNamedMac = "02:aa:bb:cc:dd:9a";
    const unseenNamedLookup = (p: string): unknown => {
      if (p === "/devices") return { items: [] };
      if (p === "/clients") {
        return {
          items: [{ name: "unseen-mac-client", macs: [unseenNamedMac.toUpperCase()], source_ips: [], profile: "mac-only-9a", tags: [], position: 0 }],
        };
      }
      if (p === "/settings") return { settings: { default_profile: null } };
      if (p === "/profiles") {
        return { items: [{ ...DEFAULT, id: "mac-only-9a", name: "MacOnly9a", admitted_sources: [{ network: "mac-net-9a" }] }] };
      }
      if (p === "/networks") {
        return { items: [{ id: "mac-net-9a", name: "MacNet9a", entries: [unseenNamedMac], system: false }] };
      }
      return undefined;
    };
    const unseenNamedAns = protectionAnswer("/devices/unseen-mac-client/protection", unseenNamedLookup) as {
      last_mac?: string;
      configured: { profile: string | null; reason: string; client: string | null };
    };
    expect(unseenNamedAns.last_mac).toBe(unseenNamedMac);
    expect(unseenNamedAns.configured).toEqual({
      profile: "mac-only-9a",
      reason: "client_mac",
      client: "unseen-mac-client",
    });

    // 18) ChangeProfile help cites the address that actually produced `p.matchedBy` (inventory address when
    //     `p.source !== "client"`, not a different `/protection.last_ip`).
    const mismatchHelpMac = "02:aa:bb:cc:dd:9d";
    const mismatchHelpDev = mkSeen(mismatchHelpMac, {
      mac: mismatchHelpMac,
      macs: [mismatchHelpMac],
      addresses: ["10.98.1.5"],
      configured: { profile: "default", reason: "default", client: null },
    });
    core([
      { method: "GET", path: "/settings", body: { ...noDefSettings, settings: { ...noDefSettings.settings, default_profile: "default" } } },
      { method: "GET", path: "/devices", body: { items: [mismatchHelpDev], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "inv-range", macs: [], source_ips: ["10.98.1.0/24"], profile: null, tags: [], position: 0 },
            { name: "prot-range", macs: [], source_ips: ["10.98.2.0/24"], profile: null, tags: [], position: 1 },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: [snapEveryoneNet], next_cursor: null } },
      {
        method: "GET",
        path: `/devices/${encodeURIComponent(mismatchHelpMac)}/protection`,
        body: {
          device: mismatchHelpMac,
          client: null,
          last_mac: mismatchHelpMac,
          last_ip: "10.98.2.9",
          configured: { profile: "default", reason: "default", client: null },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vMismatchHelp = renderApp(`/devices/${encodeURIComponent(mismatchHelpMac)}`);
    await screen.findByRole("combobox", { name: "Profile assigned by the client entry inv-range" }, T);
    const mismatchHelpPanel = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    expect(mismatchHelpPanel).toHaveTextContent("Matched via this device's previously observed address 10.98.1.5.");
    expect(mismatchHelpPanel.textContent).not.toContain("previously observed address 10.98.2.9");
    vMismatchHelp.unmount();

    // 19) Seen client-name device names-only preflight resolves the client's current MAC from the fresh
    //     client list so a MAC rotation from M1 to M2 still saves when another client owns its IP range.
    const rotMac1 = "02:aa:bb:cc:dd:9e";
    const rotMac2 = "02:aa:bb:cc:dd:9f";
    let rotClientReads = 0;
    let rotClients: Rec[] = [
      { name: "rot-client", macs: [rotMac1], source_ips: [], profile: null, tags: [], position: 0 },
      { name: "other-range", macs: [], source_ips: ["10.98.5.0/24"], profile: null, tags: [], position: 1 },
    ];
    const rotDev = mkSeen("rot-client", {
      name: "rot-client",
      client: "rot-client",
      mac: rotMac1,
      macs: [rotMac1],
      addresses: ["10.98.5.10"],
      configured: { profile: "default", reason: "default", client: null },
    });
    const rotApi = core([
      { method: "GET", path: "/settings", body: { ...noDefSettings, settings: { ...noDefSettings.settings, default_profile: "default" } } },
      { method: "GET", path: "/devices", body: { items: [rotDev], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: () => {
          rotClientReads += 1;
          if (rotClientReads >= 2) {
            rotClients = [
              { name: "rot-client", macs: [rotMac2], source_ips: [], profile: null, tags: [], position: 0 },
              { name: "other-range", macs: [], source_ips: ["10.98.5.0/24"], profile: null, tags: [], position: 1 },
            ];
          }
          return { items: rotClients, next_cursor: null };
        },
      },
      { method: "GET", path: "/clients/rot-client", body: () => rotClients[0] },
      {
        method: "PUT",
        path: "/clients/rot-client",
        body: (c: Call) => {
          rotClients = [c.body as Rec, rotClients[1]!];
          return { id: "rot-client", entity: c.body, warnings: [] };
        },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, P1], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: [snapEveryoneNet], next_cursor: null } },
      {
        method: "GET",
        path: "/devices/rot-client/protection",
        body: {
          device: "rot-client",
          client: "rot-client",
          last_mac: rotMac1,
          last_ip: "10.98.5.10",
          configured: { profile: "default", reason: "default", client: null },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vRot = renderApp("/devices/rot-client");
    await user.click(await screen.findByRole("combobox", { name: "Profile assigned by the client entry rot-client" }, T));
    await user.click(await screen.findByRole("option", { name: "Kids (p1)" }, T));
    await user.click(await screen.findByRole("button", { name: "Save change" }, T));
    await waitFor(
      () => expect(rotApi.calls.some((c) => c.method === "PUT" && c.path === "/clients/rot-client")).toBe(true),
      T,
    );
    const rotPut = rotApi.calls.find((c) => c.method === "PUT" && c.path === "/clients/rot-client")!;
    expect(rotPut.query.get("for_device")).toBe("rot-client");
    expect(rotPut.query.get("for_ip")).toBe("10.98.5.10");
    expect(rotPut.query.get("for_mac")).toBeNull();
    expect(rotPut.query.get("profile_only")).toBe("true");
    vRot.unmount();

    // 20) Range-named device with no configured MAC keeps its unrecorded-MAC slot unresolved even when
    //     `/protection` reports a no-MAC refusal at `last_ip`, and shows Core's no-MAC result separately.
    const unconfVipMac = "02:aa:bb:cc:dd:f1";
    const vipMacNet = { id: "vip-mac-98", name: "VipMac98", entries: [unconfVipMac], system: false };
    const vipMacProf = { ...DEFAULT, id: "vip-mac-98", name: "VipMac98", admitted_sources: [{ network: "vip-mac-98" }] };
    const rangeNoMacDev = mkSeen("office-vip-98", {
      name: "office-vip-98",
      client: "office-vip-98",
      mac: null,
      macs: [],
      addresses: ["10.98.3.5", "10.98.4.5"],
      configured: { profile: null, reason: "none", client: null },
    });
    core([
      { method: "GET", path: "/settings", body: noDefSettings },
      { method: "GET", path: "/devices", body: { items: [rangeNoMacDev], next_cursor: null, total: 1, complete: true } },
      {
        method: "GET",
        path: "/clients",
        pure: true,
        body: {
          items: [
            { name: "office-vip-98", macs: [], source_ips: ["10.98.3.0/24"], profile: "vip-mac-98", tags: [], position: 0 },
            { name: "office-lan-98", macs: [], source_ips: ["10.98.4.0/24"], profile: "default", tags: [], position: 1 },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/profiles", body: { items: [defaultProf, vipMacProf], next_cursor: null } },
      { method: "GET", path: "/networks", body: { items: [snapEveryoneNet, vipMacNet], next_cursor: null } },
      {
        method: "GET",
        path: "/devices/office-vip-98/protection",
        body: {
          device: "office-vip-98",
          client: "office-vip-98",
          last_ip: "10.98.3.5",
          configured: { profile: null, reason: "none", client: null },
          observed: [],
          complete: true,
          range: protRange,
        },
      },
    ]);
    const vRangeNoMac = renderApp("/devices/office-vip-98");
    const rangeNoMacPanel = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(
      () => {
        expect(rangeNoMacPanel).toHaveTextContent("10.98.3.5 gets depends on MAC address");
        expect(rangeNoMacPanel).toHaveTextContent("10.98.4.5 gets profile default");
        expect(rangeNoMacPanel).toHaveTextContent("Without a MAC at 10.98.3.5, no profile applies (refused).");
      },
      T,
    );
    expect(rangeNoMacPanel.textContent).not.toContain("10.98.3.5 gets no profile (refused)");
    vRangeNoMac.unmount();
  });
});
