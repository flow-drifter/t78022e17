// Devices (DESIGN §9 journey 2: "a device's effective protection, and changing it with the impact
// shown"): the seen devices with the profile each gets and why, the device page, the client entry
// form with who it reaches, the default profile, a profile's devices, and the change's way to the
// edges. Against core's captured answers (test/core-w5.ts) with a small client list of its own.
import { afterEach, describe, expect, it } from "vitest";
import { act, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import fixtures from "@/test/fixtures/core.json";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { protectionAnswer } from "@/test/devices";
import { W5 } from "@/test/core-w5";
import { clearFollows, startFollow, useFollow } from "@/features/rollout/follow";
import { qk } from "@/api/queries";

const T = { timeout: 8000 };
// A followed change is kept across pages: not across tests.
afterEach(() => clearFollows());
type Rec = Record<string, unknown>;
const fx = fixtures as unknown as Record<string, Rec & { items: Rec[] }>;
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
// A preview (`POST /config/impact`) changes nothing.
const mutations = (calls: Call[]) => calls.filter((c) => c.method !== "GET" && c.path !== "/config/impact");
const previews = (calls: Call[]) => calls.filter((c) => c.path === "/config/impact");
/** Core's impact answer, with the seen devices whose configured profile the change alters. */
const impactWith = (items: { key: string; before: Rec; after: Rec }[]) => ({
  accepted: true,
  refusal: null,
  issues: [],
  affected: { profiles: [], clients: [], devices_seen: null, devices_changed: { items, window_s: 259_200, complete: true }, edges: [], builds: [] },
  feeds_added: [],
  feeds_deleted: [],
  notes: [],
});

const DEFAULT = fx["/profiles"]!.items[0];
const P1 = { ...DEFAULT, id: "p1", name: "Kids", block: ["block-common"], trial_bundles: ["warn-common"], query_log: "blocked_and_problems" };
const EDGE = "e-cacc845b";
const STATUS = fx[`/edges/${EDGE}/status`] as unknown as Rec & { named: Rec[] };

/**
 * A core with two client entries: `tablet` (by MAC, profile p1) and `lan` (one address, no
 * profile). Each entry's `revision` moves on every write, and a save sent with an older
 * `base_revision` is refused as core refuses it (#266). `edit` is another writer's save.
 * Each configuration write moves the configuration revision on and publishes the edge's new
 * configuration (`publish`, which answers the write's `effects`); `serve` has the edge apply it.
 */
function core(extra: Route[] = []) {
  let writes = 0;
  const revised = (x: Rec): Rec => ({ ...x, revision: `r${++writes}` });
  let clients: Rec[] = [
    revised({ name: "tablet", macs: ["02:11:22:33:44:55"], source_ips: [], profile: "p1", tags: ["kids"], position: 0 }),
    revised({ name: "lan", macs: [], source_ips: ["192.0.2.12/32"], profile: null, tags: [], position: 1 }),
  ];
  let revision = 1;
  let config = "config-1";
  let active = false;
  let saved = 1;
  /** A write's effects at the next revision: its configuration is not published yet. */
  const save = () => {
    saved += 1;
    return { builds: [], edges: [EDGE], edge_configs: { [EDGE]: `config-${saved}` }, blocked: {}, revision: saved, none: false };
  };
  /** Publishes a write's configuration to the edge, which has not applied it yet. */
  const publish = (effects = save()) => {
    revision = effects.revision;
    config = effects.edge_configs[EDGE]!;
    active = false;
    return effects;
  };
  const serve = () => (active = true);
  const page = (items: unknown[]) => ({ items, next_cursor: null });
  const edit = (name: string, change: Rec) => {
    clients = clients.map((x) => (x.name === name ? revised({ ...x, ...change }) : x));
  };
  const api = mockApi([
    ...extra,
    { method: "GET", path: "/clients", pure: true, body: () => page(clients) },
    { method: "GET", path: /^\/clients\/[^/]+$/, body: (c: Call) => clients.find((x) => x.name === decodeURIComponent(c.path.split("/")[2] ?? "")) },
    {
      method: "PUT",
      path: /^\/clients\/(tablet|lan)$/,
      body: (c: Call) => {
        const name = c.path.split("/")[2];
        const base = c.query.get("base_revision");
        if (base !== null && base !== clients.find((x) => x.name === name)?.revision) return reply(409, { error: { code: "intent_changed", message: "this client changed since its settings were read" } });
        const entity = revised(c.body as Rec);
        clients = clients.map((x) => (x.name === name ? entity : x));
        return { id: entity.name, entity, warnings: [], effects: publish() };
      },
    },
    {
      method: "POST",
      path: "/clients",
      body: (c: Call) => {
        clients = [...clients, revised({ ...(c.body as Rec), position: clients.length })];
        return { id: (c.body as Rec).name, entity: c.body, warnings: [], effects: publish() };
      },
    },
    { method: "PUT", path: "/clients/order", body: () => ({ effects: publish() }) },
    { method: "PUT", path: "/settings", body: () => ({ ...fx["/settings"], effects: publish() }) },
    { method: "POST", path: "/config/impact", body: impactWith([]) },
    { method: "GET", path: "/profiles", body: page([DEFAULT, P1]) },
    { method: "GET", path: "/profiles/p1", body: P1 },
    // The edge is offline: core names a new configuration after a change, the edge has not applied it.
    { method: "GET", path: `/edges/${EDGE}/status`, body: () => ({ ...STATUS, config_revision: revision, named: STATUS.named.map((n) => (n.kind === "config" ? { ...n, id: config, active_at: active ? new Date().toISOString() : null } : n)) }) },
  ]);
  return { ...api, edit, save, publish, serve };
}

const row = (table: HTMLElement, device: string) => within(table).getByRole("link", { name: device }).closest("tr")!;

describe("seen devices", () => {
  it("keeps standalone defaults and manual profile changes off integrated devices", async () => {
    const edge = (W5["/devices"] as { items: { edge: string; key: string }[] }).items.find((d) => d.key === "tablet")!.edge;
    // The edge has its own UniFi controller: it is integrated.
    core([
      { method: "GET", path: "/edges", body: { items: [{ ...fx["/edges"]!.items[0], id: edge }], next_cursor: null } },
      { method: "GET", path: "/unifi/status", body: { edges: [{ edge, controller: { generation: "g1" }, site: { freshness: "fresh" } }] } },
    ]);
    const { router } = renderApp("/devices");
    const table = await screen.findByRole("table", { name: "Seen devices" }, T);
    const tablet = table.querySelector<HTMLAnchorElement>('a[href="/devices/tablet"]')!.closest("tr")!;
    expect(await within(tablet).findByRole("link", { name: "UniFi assignments" })).toHaveAttribute("href", "/networks?edge=" + edge);
    expect(within(tablet).queryByText(/from the client entry/)).toBeNull();
    await act(() => router.navigate({ to: "/devices/$deviceKey", params: { deviceKey: "tablet" } }));
    expect(await screen.findByText(/UniFi manages this edge/, {}, T)).toBeVisible();
    expect(screen.queryByRole("heading", { name: "Change the profile" })).toBeNull();
    expect(await screen.findByText("What its queries got")).toBeVisible();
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
    // An entry that only names its devices leaves them on the default profile.
    const laptop = row(table, "laptop");
    expect(within(laptop).getByRole("link", { name: "Profile: default" })).toBeInTheDocument();
    expect(laptop).toHaveTextContent("the default profile");
    expect(within(laptop).getByText("client")).toBeInTheDocument();
    // By the configuration as it is now, not by what the log last called the device: the tablet's
    // second MAC is in no entry, so it gets the default, and the log's name for it is shown as such.
    const second = within(table)
      .getAllByRole("link", { name: "tablet" })
      .find((a) => a.getAttribute("href") !== "/devices/tablet")!
      .closest("tr")!;
    expect(within(second).getByRole("link", { name: "Profile: default" })).toBeInTheDocument();
    expect(second).toHaveTextContent("its last queries were logged as client tablet");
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
    // What the entry changes, before it is saved, is core's answer for the named draft.
    const note = form.querySelector("[data-slot=impact]") as HTMLElement;
    expect(note).toHaveTextContent("Name the entry to see which seen devices it changes.");
    await user.type(within(form).getByLabelText("Name"), "printer");
    await waitFor(() => expect(note).toHaveTextContent("No device seen in the last 3 days changes protection."), T);
    expect(note).toHaveTextContent("It also applies to devices not seen yet that it names.");
    expect(previews(calls).at(-1)?.body).toMatchObject({ kind: "client", op: "create", body: { name: "printer", macs: [], source_ips: ["192.0.2.11"] } });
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
    const own = { key: "tablet", before: { profile: "p1", reason: "client_mac", client: "tablet" }, after: { profile: "default", reason: "client_mac", client: "tablet" } };
    const other = { key: "192.0.2.11", before: { profile: "p1", reason: "client_range", client: "tablet" }, after: { profile: "default", reason: "default", client: null } };
    const { calls } = core([{ method: "POST", path: "/config/impact", body: impactWith([own, other]) }]);
    renderApp("/devices/tablet");
    const select = await screen.findByLabelText("Profile assigned by the client entry tablet", undefined, T);
    await user.click(select);
    await user.click(await screen.findByRole("option", { name: "Default (default)" }));
    const impact = document.querySelector("[data-slot=impact]") as HTMLElement;
    expect(impact).toHaveTextContent("This device goes from profile p1 to profile default.");
    // The other seen devices the change moves are core's answer, the device itself left out.
    await waitFor(() => expect(impact).toHaveTextContent("1 other seen device changes protection: 192.0.2.11 from profile p1 (client entry tablet) to the default profile (default)."), T);
    expect(previews(calls).at(-1)?.body).toMatchObject({ kind: "client", op: "put", id: "tablet", body: { name: "tablet", profile: "default" } });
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

  it("refuses a profile change once the entry changed since its preview, previews it again, and saves only on a new confirmation", async () => {
    const user = userEvent.setup();
    const { calls, edit } = core();
    renderApp("/devices/tablet");
    await user.click(await screen.findByLabelText("Profile assigned by the client entry tablet", undefined, T));
    await user.click(await screen.findByRole("option", { name: "Default (default)" }));
    // Nothing to confirm until the change is previewed.
    expect(screen.getByRole("button", { name: "Save change" })).toBeDisabled();
    await waitFor(() => expect(previews(calls).at(-1)?.body).toMatchObject({ body: { name: "tablet", source_ips: [], profile: "default" } }), T);
    await waitFor(() => expect(screen.getByRole("button", { name: "Save change" })).toBeEnabled(), T);
    // Another writer widens the entry's selectors after the preview.
    edit("tablet", { source_ips: ["192.0.2.0/24"] });
    await user.click(screen.getByRole("button", { name: "Save change" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/clients/tablet", body: { source_ips: [], profile: "default" } });
    expect(Object.fromEntries(mutations(calls)[0]!.query)).toEqual({ base_revision: "r1" });
    const outcome = await screen.findByRole("alert", undefined, T);
    expect(outcome).toHaveTextContent("The profile was not changed");
    expect(outcome).toHaveTextContent("The client entry changed since this preview.");
    // The entry is read again and previewed as it is now; the change is still pending.
    await waitFor(() => expect(previews(calls).at(-1)?.body).toMatchObject({ body: { name: "tablet", source_ips: ["192.0.2.0/24"], profile: "default" } }), T);
    expect(mutations(calls)).toHaveLength(1);
    // Confirmed again once that preview is shown, it saves on the entry as previewed now.
    await waitFor(() => expect(screen.getByRole("button", { name: "Save change" })).toBeEnabled(), T);
    await user.click(screen.getByRole("button", { name: "Save change" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    expect(mutations(calls)[1]).toMatchObject({ method: "PUT", path: "/clients/tablet", body: { source_ips: ["192.0.2.0/24"], profile: "default" } });
    expect(Object.fromEntries(mutations(calls)[1]!.query)).toEqual({ base_revision: "r3" });
    await waitFor(() => expect(document.querySelector("[data-slot=outcome]")).toHaveTextContent("Profile default assigned to the client entry tablet"), T);
  });

  it("with no client entry follows the default profile, and offers an entry rather than a silent one", async () => {
    const observed = { profile: "p1", selected: "listener_endpoint", edge: EDGE, listener: "doh-lan", queries: 3, last_seen: "2026-11-23T10:00:00Z" };
    core([{ method: "GET", path: "/devices/192.0.2.11/protection", body: () => ({ ...(protectionAnswer("/devices/192.0.2.11/protection", () => undefined) as Rec), observed: [observed] }) }]);
    renderApp("/devices/192.0.2.11");
    const protection = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(protection).toHaveTextContent("By the current configuration it gets the profile default because it is the default profile: no client entry names this device."), T);
    // Its queries were answered under another profile: the difference is said, with the cause the records give.
    await waitFor(() => expect(protection.querySelector("[data-slot=observed]")).toHaveTextContent(/p1: 3 queries.* How: the listener's endpoint names it\.\s*That differs from the configuration because the device sent these queries to a listener endpoint that names its own profile\./), T);
    expect(within(protection).getByRole("link", { name: /Add a client entry for this device/ })).toHaveAttribute("href", "/new/client?device=192.0.2.11");
    expect(screen.queryByLabelText(/Profile assigned by/)).toBeNull();
  });

  it("says when no profile applies, and when the device is not in the retained log", async () => {
    core([{ method: "GET", path: "/settings", body: { ...fx["/settings"], settings: { ...(fx["/settings"]!.settings as Rec), default_profile: null } } }]);
    renderApp("/devices/10.9.9.9");
    expect(await screen.findByText("Not in the retained query log", undefined, T)).toBeInTheDocument();
    const protection = screen.getByRole("heading", { name: "Protection" }).closest("section") as HTMLElement;
    await waitFor(() => expect(protection).toHaveTextContent("No profile applies: no client entry names this device and no default profile is set. Its queries are refused."), T);
  });

  it("shows a device that isn't on the first page of devices, last seen days ago, without reading that page", async () => {
    const old = {
      key: "attic", mac: null, macs: [], addresses: ["192.0.2.12", "192.0.2.99"], name: "lan", ptr: null, dhcp_name: null, client: "lan", edge: EDGE,
      last_seen: new Date(Date.now() - 2 * 86_400_000).toISOString(), queries: 41, blocked: 7, configured: { profile: "p1", reason: "client_range", client: "lan" },
    };
    // `/protection` reads the last day only: no record, so no address to match the entry's range with.
    const protection = protectionAnswer("/devices/attic/protection", () => undefined) as Rec;
    const { calls } = core([
      { method: "GET", path: "/devices/attic", body: old },
      { method: "GET", path: "/devices/attic/protection", body: { ...protection, configured: { profile: "default", reason: "default", client: null } } },
    ]);
    renderApp("/devices/attic");
    const identity = (await screen.findByRole("heading", { name: "Identity" }, T)).closest("section") as HTMLElement;
    expect(identity).toHaveTextContent("192.0.2.12, 192.0.2.99");
    expect(identity).toHaveTextContent(EDGE);
    expect(screen.getByText(/2\.0 d ago/)).toBeInTheDocument();
    expect(screen.queryByText("Not in the retained query log")).toBeNull();
    const panel = screen.getByRole("heading", { name: "Protection" }).closest("section") as HTMLElement;
    await waitFor(() => expect(panel).toHaveTextContent("it gets the profile p1 because the client entry lan, whose source range contains its address, assigns it."), T);
    await screen.findByLabelText("Profile assigned by the client entry lan", undefined, T);
    expect(gets(calls, "/devices")).toHaveLength(0);
  });

  it("reads the other devices' names only once a profile change is being previewed", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/devices/tablet");
    const select = await screen.findByLabelText("Profile assigned by the client entry tablet", undefined, T);
    await screen.findByText("50.0 %", undefined, T);
    expect(gets(calls, "/devices")).toHaveLength(0);
    await user.click(select);
    await user.click(await screen.findByRole("option", { name: "Default (default)" }));
    await waitFor(() => expect(gets(calls, "/devices")).toHaveLength(1), T);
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
    const user = userEvent.setup();
    const gone = { key: "tablet", before: { profile: "p1", reason: "client_mac", client: "tablet" }, after: { profile: "default", reason: "default", client: null } };
    const { calls } = core([{ method: "POST", path: "/config/impact", body: (c: Call) => impactWith((c.body as Rec).op === "delete" ? [gone] : []) }]);
    renderApp("/clients/tablet");
    const form = await screen.findByRole("form", { name: "Edit client" }, T);
    expect(await screen.findByRole("heading", { level: 1, name: /Client tablet/ }, T)).toBeInTheDocument();
    await waitFor(() => expect(form.querySelector("[data-slot=impact]")).toHaveTextContent("No device seen in the last 3 days changes protection."), T);
    // A delete lists the devices core says it moves.
    await user.click(within(form).getByRole("button", { name: "Delete client" }));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    await waitFor(() => expect(dialog).toHaveTextContent("goes from profile p1 (client entry tablet) to the default profile (default)"), T);
    expect(previews(calls).at(-1)?.body).toMatchObject({ kind: "client", op: "delete", id: "tablet" });
  });

  it("saves a client entry conditional on the revision it was edited from, and offers the changed-elsewhere choice once core refuses it (#459)", async () => {
    const user = userEvent.setup();
    const { calls, edit } = core();
    renderApp("/clients/tablet");
    const form = await screen.findByRole("form", { name: "Edit client" }, T);
    await user.type(within(form).getByRole("textbox", { name: "Name" }), "-2");
    // Another writer changes the entry after the form loaded it.
    edit("tablet", { source_ips: ["192.0.2.0/24"] });
    await user.click(within(form).getByRole("button", { name: "Save client" }));
    const conflict = await within(form).findByRole("alert", undefined, T);
    expect(conflict).toHaveTextContent("Not saved: this was changed elsewhere after you opened it.");
    expect(mutations(calls)).toHaveLength(1);
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/clients/tablet", body: { name: "tablet-2" } });
    expect(Object.fromEntries(mutations(calls)[0]!.query)).toEqual({ base_revision: "r1" });
    // Saving over it is unconditional.
    await user.click(within(conflict).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    expect(mutations(calls)[1]).toMatchObject({ method: "PUT", path: "/clients/tablet", body: { name: "tablet-2" } });
    expect(Object.fromEntries(mutations(calls)[1]!.query)).toEqual({});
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

  /**
   * Moves lan up with the order's answer held back, then, while it is outstanding, deletes the
   * tablet's entry from its own page, answered by `deletion` (given core's `publish`). `answer`
   * lets the order answer.
   */
  async function orderThenDelete(deletion: (publish: () => unknown) => Pick<Route, "body" | "refuses">) {
    const user = userEvent.setup();
    let answer!: () => void;
    const gate = new Promise<void>((r) => (answer = r));
    const order: { effects?: unknown } = {};
    const c = core([
      {
        method: "PUT",
        path: "/clients/order",
        body: async () => {
          await gate;
          order.effects = c.publish();
          return { effects: order.effects };
        },
      },
      { method: "DELETE", path: "/clients/tablet", ...deletion(() => c.publish()) },
    ]);
    const { router } = renderApp("/devices?tab=clients");
    const table = await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(within(table).getByRole("button", { name: "Move lan up" }));
    await waitFor(() => expect(mutations(c.calls)).toHaveLength(1), T);
    await act(() => router.navigate({ to: "/clients/$clientName", params: { clientName: "tablet" } }));
    const form = await screen.findByRole("form", { name: "Edit client" }, T);
    await user.click(within(form).getByRole("button", { name: "Delete client" }));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    const confirm = within(dialog).getByRole("button", { name: "Delete client" });
    await waitFor(() => expect(confirm).toBeEnabled(), T);
    await user.click(confirm);
    return { calls: c.calls, order, answer };
  }
  const listFollow = () => renderHook(() => useFollow("clients:list")).result.current;

  it("keeps a client's deletion its own rollout when the order saved before it answers after it (#251)", async () => {
    let deleted: unknown;
    const { calls, order, answer } = await orderThenDelete((publish) => ({ body: () => ((deleted = publish()), { id: "tablet", entity: null, warnings: [], effects: deleted }) }));
    await waitFor(() => expect(deleted).toBeDefined(), T);
    await waitFor(() => expect(listFollow()).toMatchObject({ what: "Client entry tablet deleted", effects: deleted }), T);
    // The order answers last: the deletion's follow keeps its label and its own confirmation.
    const reads = gets(calls, "/clients").length;
    await act(async () => answer());
    await waitFor(() => expect(order.effects).toBeDefined(), T);
    // The list is read again once the order's answer is handled.
    await waitFor(() => expect(gets(calls, "/clients").length).toBeGreaterThan(reads), T);
    expect(listFollow()).toMatchObject({ what: "Client entry tablet deleted", effects: deleted });
  });

  it("follows the order's rollout when a client's deletion sent after it fails before it answers (#500)", async () => {
    let refused = false;
    const { order, answer } = await orderThenDelete(() => ({ refuses: true, body: () => ((refused = true), reply(503, { error: { code: "unavailable", message: "delete failed" } })) }));
    // The deletion fails while the order is outstanding, which ends its follow.
    await waitFor(() => expect(refused).toBe(true), T);
    await waitFor(() => expect(listFollow()).toBeNull(), T);
    // The order answers last: its rollout is followed, with its answer's effects.
    await act(async () => answer());
    await waitFor(() => expect(listFollow()).toMatchObject({ what: "Order saved", effects: order.effects }), T);
  });

  it("changes the default profile only on Save, after saying who it reaches", async () => {
    const user = userEvent.setup();
    const refused = { key: "192.0.2.11", before: { profile: "default", reason: "default", client: null }, after: { profile: null, reason: "none", client: null } };
    const { calls } = core([
      { method: "PUT", path: "/settings", body: {} },
      { method: "POST", path: "/config/impact", body: impactWith([refused]) },
    ]);
    renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "None (refuse)" }));
    // Who it moves is core's answer.
    expect(await screen.findByText("1 seen device changes protection: 192.0.2.11 from the default profile (default) to no profile.", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/It also changes any device no client entry gives a profile that connects later: its queries will be refused/)).toBeInTheDocument();
    expect(previews(calls).at(-1)?.body).toEqual({ kind: "settings", op: "put", body: { default_profile: null } });
    expect(mutations(calls)).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Save default profile" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/settings", body: { default_profile: null } });
    await waitFor(() => expect(document.querySelector("[data-slot=outcome]")).toHaveTextContent("Default profile saved"), T);
    expect(await screen.findByRole("region", { name: "The default profile's way to the edges" }, T)).toHaveTextContent("Default profile saved");
  });

  it.each([
    { what: "default-profile", path: "/settings", key: "settings:default-profile", running: "Saving the default profile…", failed: "The default profile was not saved" },
    { what: "client-order", path: "/clients/order", key: "clients:list", running: "Saving the order…", failed: "The order was not saved, and is shown as it was" },
  ])("follows a $what write to the edges only once it succeeded (#148)", async ({ path, key, running, failed }) => {
    const user = userEvent.setup();
    let rejectWrite!: () => void;
    const gate = new Promise<void>((r) => (rejectWrite = r));
    core([
      {
        method: "PUT",
        path,
        refuses: true,
        body: async () => {
          await gate;
          return reply(503, { error: { code: "unavailable", message: "core is busy" } });
        },
      },
    ]);
    renderApp("/devices?tab=clients");
    const table = await screen.findByRole("table", { name: "Clients" }, T);
    if (path === "/settings") {
      await user.click(screen.getByRole("combobox", { name: "Default profile" }));
      await user.click(await screen.findByRole("option", { name: "None (refuse)" }));
      await user.click(screen.getByRole("button", { name: "Save default profile" }));
    } else {
      await user.click(within(table).getByRole("button", { name: "Move lan up" }));
    }
    // While the write is in flight, nothing is followed; a failed one starts nothing.
    await waitFor(() => expect(document.querySelector("[data-slot=outcome][data-state=running]")).toHaveTextContent(running), T);
    expect(renderHook(() => useFollow(key)).result.current).toBeNull();
    await act(async () => rejectWrite());
    expect(await screen.findByRole("alert", undefined, T)).toHaveTextContent(failed);
    expect(renderHook(() => useFollow(key)).result.current).toBeNull();
  });

  it.each([
    { what: "default profile", path: "/settings", key: "settings:default-profile", region: "The default profile's way to the edges", url: "/devices?tab=clients" },
    { what: "client order", path: "/clients/order", key: "clients:list", region: "The client list's way to the edges", url: "/devices?tab=clients" },
    { what: "device's profile", path: "/clients/tablet", key: "client:tablet", region: "The change's way to the edges", url: "/devices/tablet" },
  ])("never confirms the $what save from a configuration published before it but read after it (#251)", async ({ path, key, region, url }) => {
    const user = userEvent.setup();
    let answer!: () => void;
    const gate = new Promise<void>((r) => (answer = r));
    let own: ReturnType<typeof c.save> | undefined;
    const c = core([
      {
        method: "PUT",
        path,
        body: async (call: Call) => {
          await gate;
          own = c.save();
          return path === "/clients/order" ? { effects: own } : path === "/settings" ? { ...fx["/settings"], effects: own } : { id: "tablet", entity: call.body, warnings: [], effects: own };
        },
      },
    ]);
    const { queryClient } = renderApp(url);
    const readStatus = () => act(() => queryClient.refetchQueries({ queryKey: qk.edgeStatus(EDGE) }));
    if (path === "/clients/tablet") {
      await user.click(await screen.findByLabelText("Profile assigned by the client entry tablet", undefined, T));
      await user.click(await screen.findByRole("option", { name: "Default (default)" }));
      await waitFor(() => expect(screen.getByRole("button", { name: "Save change" })).toBeEnabled(), T);
      await waitFor(() => expect(gets(c.calls, `/edges/${EDGE}/status`).length).toBeGreaterThan(0), T);
    } else {
      await screen.findByRole("table", { name: "Clients" }, T);
      await waitFor(() => expect(gets(c.calls, `/edges/${EDGE}/status`).length).toBeGreaterThan(0), T);
    }
    // Another change's configuration, published (and applied) before this save: the page has not read it.
    c.publish();
    c.serve();
    if (path === "/settings") {
      await user.click(screen.getByRole("combobox", { name: "Default profile" }));
      await user.click(await screen.findByRole("option", { name: "None (refuse)" }));
      await user.click(screen.getByRole("button", { name: "Save default profile" }));
    } else if (path === "/clients/order") {
      await user.click(within(screen.getByRole("table", { name: "Clients" })).getByRole("button", { name: "Move lan up" }));
    } else {
      await user.click(screen.getByRole("button", { name: "Save change" }));
    }
    const edgeState = () => document.querySelector(`[aria-label="${region}"] li[data-edge="${EDGE}"]`)?.getAttribute("data-state") ?? null;
    // Read while the save is pending: not the save's.
    await readStatus();
    expect(edgeState()).not.toBe("applied");
    await act(async () => answer());
    await waitFor(() => expect(renderHook(() => useFollow(key)).result.current?.effects).toEqual(own), T);
    await screen.findByRole("region", { name: region }, T);
    // Answered, the save's configuration not published yet: the edge still serves the earlier
    // one, rendered before the save's revision.
    await readStatus();
    expect(edgeState()).toBe("unconfirmed");
    // The save's own configuration, published and applied.
    c.publish(own);
    c.serve();
    await readStatus();
    await waitFor(() => expect(edgeState()).toBe("applied"), T);
  });

  it("keeps an earlier change's rollout when a default-profile or client-order write fails (#148)", async () => {
    const user = userEvent.setup();
    core([
      { method: "PUT", path: "/settings", refuses: true, body: () => reply(503, { error: { code: "unavailable", message: "write failed" } }) },
      { method: "PUT", path: "/clients/order", refuses: true, body: () => reply(503, { error: { code: "unavailable", message: "order failed" } }) },
    ]);
    startFollow("settings:default-profile", { what: "Earlier default profile saved" });
    startFollow("clients:list", { what: "Client entry phone deleted" });
    renderApp("/devices?tab=clients");
    await screen.findByRole("region", { name: "The default profile's way to the edges" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "None (refuse)" }));
    await user.click(screen.getByRole("button", { name: "Save default profile" }));
    expect(await screen.findByText("The default profile was not saved", undefined, T)).toBeInTheDocument();
    expect(renderHook(() => useFollow("settings:default-profile")).result.current).toMatchObject({ what: "Earlier default profile saved" });
    const table = await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(within(table).getByRole("button", { name: "Move lan up" }));
    expect(await screen.findByText("The order was not saved, and is shown as it was", undefined, T)).toBeInTheDocument();
    expect(renderHook(() => useFollow("clients:list")).result.current).toMatchObject({ what: "Client entry phone deleted" });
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
