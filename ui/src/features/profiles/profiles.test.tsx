// Profiles (DESIGN §9 journeys 2 and 5, §11 area 2): the collection, a profile's page with its
// tabs over one draft, creating one, the impact of a protection change before it is saved, what
// happens when the profile changed elsewhere, and the change's way to the edges. Against core's
// captured answers with a small stateful profile list of its own.
import { afterEach, describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mutations, reply } from "@/test/mock-api";
import { page } from "@/test/helpers";
import { profileIntentView } from "@/test/local-core";
import { renderApp } from "@/test/render";
import { clearFollows } from "@/features/rollout/follow";
import { DEFAULT, KIDS, T, VALIDATOR, card, core, impact, puts, tab } from "./testing";

// A followed change is kept across pages: not across tests.
afterEach(() => clearFollows());


const activeBinding = {
  profile: "kids", additional: false, state: "active", renamed: false,
  created_at: "2026-03-10T12:00:00Z", updated_at: "2026-03-10T12:00:00Z",
};

describe("the profiles collection", () => {
  it("lists each profile with who gets it, what it blocks with and what is on trial", async () => {
    core(undefined, [{ path: "/unifi/profile-usage", body: [
      { profile: "kids", edges: ["north", "south"], bindings: [
        { ...activeBinding, id: "b-north", name_at_bind: "Classroom", edge: "north", object: "n1", name: "Classroom" },
      ], objects: [], members: [{ edge: "south", kind: "client_group", role: "profile", mac: "02:00:00:00:00:01", name: "Tablet" }] },
    ] }]);
    renderApp("/profiles");
    const table = await screen.findByRole("table", { name: "Profiles" }, T);
    const kids = within(table).getByRole("link", { name: "Kids" }).closest("tr")!;
    await waitFor(() => expect(kids).toHaveTextContent("1 network · 1 device"), T);
    expect(kids).toHaveTextContent("2 edges");
    expect(within(kids).getByRole("link", { name: "Kids" })).toHaveAttribute("href", "/profiles/kids");
    await userEvent.setup().click(within(kids).getByRole("button", { name: "More about Kids" }));
    const detail = kids.nextElementSibling as HTMLElement;
    expect(detail).toHaveTextContent("north · Classroom, south · Tablet");
    expect(within(detail).getByRole("link", { name: "block-common" })).toHaveAttribute("href", "/bundles/block-common");
    // A trial observes: its link leads to what it would have blocked.
    expect(within(detail).getByRole("link", { name: "block-new" })).toHaveAttribute("href", "/profiles/kids/trials/block-new");
    expect(detail).toHaveTextContent("Observing");
    const def = within(table).getByRole("link", { name: "Default" }).closest("tr")!;
    expect(def).toHaveTextContent("Unassigned");
    expect(screen.getByRole("link", { name: "New profile" })).toHaveAttribute("href", "/new/profile");
    expect(within(kids).getByRole("link", { name: "Duplicate Kids" })).toHaveAttribute("href", "/new/profile?from=kids");
  });
});

describe("shared assignments", () => {
  it("says in a line what an edit reaches, and which edges' groups and tags are not ready", async () => {
    core(undefined, [{ path: "/unifi/profile-usage", body: [
      { profile: "kids", edges: ["east", "west"], bindings: [
        { ...activeBinding, id: "b-east", name_at_bind: "Classes", edge: "east", object: "room-a", name: "Classes" },
        { ...activeBinding, id: "b-west", name_at_bind: "Classes", edge: "west", object: "room-b", name: "Classes" },
      ], objects: [
        { edge: "west", kind: "client_group", role: "profile", state: "missing" },
        { edge: "west", kind: "client_group", role: "allow", state: "ready" },
        { edge: "east", kind: "client_group", role: "profile", state: "duplicated" },
      ], members: [{ edge: "west", kind: "device_tag", role: "allow", mac: "02:00:00:00:00:02", name: "Switch" }] },
    ] }]);
    renderApp("/profiles/kids");
    const use = (await screen.findByText(/^Used by/, undefined, T)).closest<HTMLElement>("[data-slot=profile-use]")!;
    expect(use).toHaveTextContent("Used by 2 networks and 1 device, on 2 edges. A change here reaches all of them.");
    expect(use).toHaveTextContent("west · UniFi groups and tags: 1 of 2 not in UniFi yet. Picket creates them.");
    expect(use).toHaveTextContent("east · UniFi groups and tags: Duplicates in UniFi. Picket merges them.");
  });
});

describe("a profile's colour", () => {
  const coloured = [{ ...DEFAULT, colour: "teal" }, { ...KIDS, colour: "indigo" }];

  it("is chosen in Basics, said before it is saved, and shown where the profile is named", async () => {
    const user = userEvent.setup();
    const { calls } = core(coloured);
    renderApp("/profiles/kids/settings");
    await user.click(await screen.findByRole("button", { name: "Colour: Indigo" }, T));
    const colours = await screen.findByRole("radiogroup", { name: "Colour" }, T);
    expect(within(colours).getAllByRole("radio")).toHaveLength(8);
    expect(within(colours).getByRole("radio", { name: "Indigo" })).toBeChecked();
    await user.click(within(colours).getByRole("radio", { name: "Olive" }));
    expect(screen.getByRole("button", { name: "Colour: Olive" })).toBeInTheDocument();
    expect(impact()).toHaveTextContent("Shown in Olive instead of Indigo. No reply changes.");
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.body).toMatchObject({ id: "kids", colour: "olive" });
    await user.click(within(screen.getByRole("navigation", { name: "Breadcrumb" })).getByRole("link", { name: "Profiles" }));
    const row = (await screen.findByRole("link", { name: "Kids" }, T)).closest("tr, li") as HTMLElement;
    await waitFor(() => expect(row.querySelector("[data-profile-colour]")).toHaveAttribute("data-profile-colour", "olive"), T);
  });

  it("starts, for a new profile or a copy, as one no other profile has", async () => {
    core(coloured);
    const made = renderApp("/new/profile");
    expect(await screen.findByRole("button", { name: "Colour: Orange" }, T)).toBeInTheDocument();
    made.unmount();
    renderApp("/new/profile?from=kids");
    expect(await screen.findByRole("button", { name: "Colour: Orange" }, T)).toBeInTheDocument();
  });
});

describe("creating a profile", () => {
  it("derives the id from the name until the id is typed, creates it and opens it", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    const { router } = renderApp("/new/profile");
    const name = await screen.findByLabelText("Name", undefined, T);
    const id = screen.getByLabelText("Id");
    const dnsName = screen.getByLabelText("DNS name");
    await user.type(name, "Kids' Tablet");
    expect(id).toHaveValue("kids-tablet");
    expect(dnsName).toHaveValue("kids-tablet");
    // Emptied, the field shows the derived id as its placeholder; the next change to the name fills it in again.
    await user.clear(id);
    expect(id).toHaveValue("");
    expect(id).toHaveAttribute("placeholder", "kids-tablet");
    await user.type(name, "s");
    expect(id).toHaveValue("kids-tablets");
    expect(dnsName).toHaveValue("kids-tablets");
    // Typed, it stays; DNS name follows id until edited independently.
    await user.clear(id);
    await user.type(id, "tablets");
    await user.type(name, "!");
    expect(id).toHaveValue("tablets");
    expect(dnsName).toHaveValue("tablets");
    await user.clear(dnsName);
    await user.type(dnsName, "kids-all");
    expect(document.querySelector("[data-slot=impact]")).toHaveTextContent("Give it to a network, client or UniFi device to use it");
    await user.click(screen.getByRole("button", { name: "Create profile" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/profiles/tablets"), T);
    const post = mutations(calls).find((c) => c.path === "/profiles")!;
    expect(post.headers.get("x-picket-ui")).toBe("1");
    expect(post.headers.get("content-type")).toMatch(/application\/json/);
    // Its intent (#71): what it is and uses, the common bundles as the starter profile; every behaviour it does not set inherits.
    expect(post.body).toMatchObject({ id: "tablets", dns_name: "kids-all", name: "Kids' Tablets!", upstream_group: "cloudflare", allow: ["allow-common"], block: ["block-common"], trial_bundles: [] });
    expect(post.body).not.toHaveProperty("query_log");
    // The new profile's page follows the change to the edges.
    expect(await screen.findByRole("region", { name: "This profile's way to the edges" }, T)).toHaveTextContent("Profile created");
  });

  it("resets id and DNS-name derivation when a new profile draft is discarded", async () => {
    const user = userEvent.setup();
    core();
    renderApp("/new/profile");
    const name = await screen.findByLabelText("Name", undefined, T);
    const id = screen.getByLabelText("Id");
    const dnsName = screen.getByLabelText("DNS name");
    await user.type(dnsName, "custom-dns");
    await user.click(screen.getByRole("button", { name: "Discard changes" }));
    expect(id).toHaveValue("");
    expect(dnsName).toHaveValue("");
    await user.type(name, "Guests");
    expect(id).toHaveValue("guests");
    expect(dnsName).toHaveValue("guests");
  });

  it("starts as a copy of another profile, without its identity", async () => {
    core();
    renderApp("/new/profile?from=kids");
    expect(await screen.findByText(/Started as a copy of/, undefined, T)).toHaveTextContent("Kids");
    expect(await screen.findByLabelText("Name", undefined, T)).toHaveValue("Kids copy");
    expect(screen.getByLabelText("Id")).toHaveValue("kids-copy");
    const blocks = screen.getByRole("group", { name: "Block bundles" });
    expect(within(blocks).getByRole("link", { name: "block-common" })).toBeInTheDocument();
    // A copied trial has not started: it starts when the copy is saved.
    expect(screen.getByRole("group", { name: "Bundles on trial" })).toHaveTextContent("Starts when the profile is saved");
  });

  it("waits for the source overrides before offering to create a copy", async () => {
    const user = userEvent.setup();
    const source = { ...KIDS, query_log: "none" };
    let available = false;
    const { calls } = core([source], [{
      method: "GET", path: "/profiles/kids/resolved", refuses: true,
      body: () => available ? profileIntentView(source) : reply(503, { error: { code: "unavailable", message: "Source settings unavailable" } }),
    }]);
    renderApp("/new/profile?from=kids");
    const retry = await screen.findByRole("button", { name: "Retry" }, T);
    expect(screen.queryByRole("button", { name: "Create profile" })).toBeNull();
    available = true;
    await user.click(retry);
    await user.click(await screen.findByRole("button", { name: "Create profile" }, T));
    await waitFor(() => expect(mutations(calls).find((c) => c.path === "/profiles")?.body).toHaveProperty("query_log", "none"), T);
  });

  it("copies from core's view alone, not from an older read of the profile (#71)", async () => {
    const user = userEvent.setup();
    // Core's view: the query log set here to none; older reads of the profile, its own and the
    // list's, say all.
    const older = { ...KIDS, query_log: "all" };
    const { calls } = core([{ ...KIDS, query_log: "none" }], [{ method: "GET", path: "/profiles/kids", body: older }, { method: "GET", path: "/profiles", body: page([older]) }]);
    renderApp("/new/profile?from=kids");
    await user.click(await screen.findByRole("button", { name: "Create profile" }, T));
    await waitFor(() => expect(mutations(calls).find((c) => c.path === "/profiles")?.body).toHaveProperty("query_log", "none"), T);
  });

  it("reads the original again when the copy opens, rather than a view read for another page (#71)", async () => {
    let refuse = false;
    core([{ ...KIDS, query_log: "none" }], [
      { method: "GET", path: "/profiles/kids/resolved", refuses: true, body: () => (refuse ? reply(409, { error: { code: "intent_unreadable", message: "this profile's stored settings can't be read" } }) : profileIntentView({ ...KIDS, query_log: "none" })) },
    ]);
    const { router } = renderApp("/profiles/kids/settings");
    await screen.findByLabelText("Name", undefined, T);
    refuse = true;
    await act(() => router.navigate({ to: "/new/profile", search: { from: "kids" } }));
    expect(await screen.findByRole("button", { name: "Retry" }, T)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Create profile" })).toBeNull();
  });

  it("copies a profile that sets nothing here as one that sets nothing, and keeps the reader's edits", async () => {
    const user = userEvent.setup();
    const { calls, queryClient } = { ...core([KIDS]), ...renderApp("/new/profile?from=kids") };
    const name = await screen.findByLabelText("Name", undefined, T);
    await user.clear(name);
    await user.type(name, "Copy two");
    // Whatever is read again meanwhile, the copy keeps the reader's edits.
    await act(() => queryClient.invalidateQueries());
    expect(screen.getByLabelText("Name")).toHaveValue("Copy two");
    await user.click(screen.getByRole("button", { name: "Create profile" }));
    const post = await waitFor(() => {
      const c = mutations(calls).find((x) => x.path === "/profiles");
      expect(c).toBeDefined();
      return c!;
    }, T);
    expect(post.body).toMatchObject({ name: "Copy two", block: ["block-common"] });
    // The original sets none of its behaviour here: the copy inherits it all.
    expect(post.body).not.toHaveProperty("query_log");
    expect(post.body).not.toHaveProperty("firewall");
  });

  it("keeps the copy's source and the reader's edits when a later read of the original fails (#71)", async () => {
    const user = userEvent.setup();
    let refuse = false;
    const { calls } = core([{ ...KIDS, query_log: "none" }], [
      { method: "GET", path: "/profiles/kids/resolved", refuses: true, body: () => (refuse ? reply(409, { error: { code: "intent_unreadable", message: "this profile's stored settings can't be read" } }) : profileIntentView({ ...KIDS, query_log: "none" })) },
    ]);
    const { queryClient } = renderApp("/new/profile?from=kids");
    const name = await screen.findByLabelText("Name", undefined, T);
    await user.clear(name);
    await user.type(name, "Copy two");
    // A reconnect reads the original again, and core refuses it now: the draft stays.
    refuse = true;
    await act(() => queryClient.refetchQueries({ queryKey: ["profile-copy", "kids"] }));
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
    expect(screen.getByLabelText("Name")).toHaveValue("Copy two");
    await user.click(screen.getByRole("button", { name: "Create profile" }));
    await waitFor(() => expect(mutations(calls).find((c) => c.path === "/profiles")?.body).toMatchObject({ name: "Copy two", query_log: "none" }), T);
  });

  it("starts over from another original when the copy's source changes (#71)", async () => {
    core([{ ...KIDS, query_log: "none" }, { ...KIDS, id: "teens", name: "Teens", query_log: "blocked_and_problems" }]);
    const { router } = renderApp("/new/profile?from=kids");
    expect(await screen.findByLabelText("Name", undefined, T)).toHaveValue("Kids copy");
    await act(() => router.navigate({ to: "/new/profile", search: { from: "teens" } }));
    await waitFor(() => expect(screen.getByLabelText("Name")).toHaveValue("Teens copy"), T);
  });

  it("reads the source again when the copy comes back to it after leaving it (#71)", async () => {
    const c = core([{ ...KIDS, query_log: "none" }]);
    const { router } = renderApp("/new/profile?from=kids");
    expect(await screen.findByLabelText("Name", undefined, T)).toHaveValue("Kids copy");
    await act(() => router.navigate({ to: "/new/profile", search: {} }));
    await waitFor(() => expect(screen.getByLabelText("Name")).toHaveValue(""), T);
    c.elsewhere("kids", (p) => ({ ...p, name: "Kiddos" }));
    await act(() => router.navigate({ to: "/new/profile", search: { from: "kids" } }));
    await waitFor(() => expect(screen.getByLabelText("Name")).toHaveValue("Kiddos copy"), T);
  });

  it("offers no copy while core cannot read what the source sets here (#71)", async () => {
    core([{ ...KIDS, query_log: "none" }], [
      { method: "GET", path: "/profiles/kids/resolved", refuses: true, body: () => reply(409, { error: { code: "intent_unreadable", message: "this profile's stored settings can't be read" } }) },
    ]);
    renderApp("/new/profile?from=kids");
    expect(await screen.findByRole("button", { name: "Retry" }, T)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Create profile" })).toBeNull();
  });

  it("puts core's problem on its field, in the summary, and marks the field", async () => {
    const user = userEvent.setup();
    core(undefined, [
      {
        method: "POST",
        path: "/profiles",
        status: 422,
        refuses: true,
        body: { error: { code: "validation", message: "the change was refused", issues: [{ severity: "error", entity: "profile", id: "bad", field: "id", code: "bad_profile_id", message: '"bad" is not a profile id' }] } },
      },
    ]);
    renderApp("/new/profile");
    await user.type(await screen.findByLabelText("Name", undefined, T), "Bad");
    await user.click(screen.getByRole("button", { name: "Create profile" }));
    const summary = await waitFor(() => {
      const el = document.querySelector("[data-slot=error-summary]");
      expect(el).not.toBeNull();
      return el as HTMLElement;
    }, T);
    expect(summary).toHaveTextContent('Id: "bad" is not a profile id');
    expect(screen.getByLabelText("Id")).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByLabelText("Id")).toHaveAccessibleDescription(/"bad" is not a profile id/);
    // The name typed is still there.
    expect(screen.getByLabelText("Name")).toHaveValue("Bad");
  });

  it("checks the id before sending, as core would", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/new/profile");
    await user.type(await screen.findByLabelText("Name", undefined, T), "Default");
    await user.click(screen.getByRole("button", { name: "Create profile" }));
    expect(await screen.findByText("Another profile has this id.", { selector: "p" }, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
  });
});

describe("a profile's page: one draft across its tabs", () => {
  it("shows who gets the profile, how it is reached and what it does", async () => {
    core();
    renderApp("/profiles/kids");
    expect(await screen.findByRole("heading", { name: "Kids", level: 1 }, T)).toBeInTheDocument();
    expect(tab(/^Overview/)).toHaveAttribute("aria-selected", "true");
    // Addresses clients can use to request the named profile.
    const addresses = await screen.findByRole("list", { name: "Addresses that select this profile" }, T);
    expect(addresses).toHaveTextContent("https://dns.home.arpa:9853/dns-query/kids");
    expect(within(addresses).getByRole("button", { name: "Copy the DoH URL" })).toBeInTheDocument();
    expect(addresses).toHaveTextContent("kids.dns.home.arpa");
    // Who got it is core's count from the records (API-NEEDS A-4).
    expect(await screen.findByText(/No logged query got it in the last 24 hours/, undefined, T)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "See their queries" })).toHaveAttribute("href", "/queries?profile=kids");
    expect(screen.getByRole("link", { name: /block-new/ })).toHaveAttribute("href", "/profiles/kids/trials/block-new");
    // A tab that only reads, with nothing unsaved, has no Save button under it.
    expect(screen.queryByRole("button", { name: "Save profile" })).toBeNull();
  });

  it("shows a separate DNS name in the header, overview addresses, and profiles list", async () => {
    core([DEFAULT, VALIDATOR, { ...KIDS, dns_name: "children" }]);
    const first = renderApp("/profiles/kids");
    expect(await screen.findByRole("heading", { name: "Kids", level: 1 }, T)).toBeInTheDocument();
    expect(screen.getByText(/DNS name/).closest("[data-slot=pair-badge]")).toHaveTextContent("DNS name: children");
    const addresses = await screen.findByRole("list", { name: "Addresses that select this profile" }, T);
    expect(addresses).toHaveTextContent("https://dns.home.arpa:9853/dns-query/children");
    expect(addresses).toHaveTextContent("children.dns.home.arpa");
    expect(addresses).not.toHaveTextContent("https://dns.home.arpa:9853/dns-query/kids");
    first.unmount();

    renderApp("/profiles");
    const table = await screen.findByRole("table", { name: "Profiles" }, T);
    const kids = within(table).getByRole("link", { name: "Kids" }).closest("tr")!;
    await userEvent.setup().click(within(kids).getByRole("button", { name: "More about Kids" }));
    const detail = kids.nextElementSibling as HTMLElement;
    expect(detail).toHaveTextContent("DNS name");
    expect(detail).toHaveTextContent("children");
  });

  it("warns on the overview when the profile blocks nothing and no device gets it", async () => {
    core([DEFAULT, VALIDATOR, { ...KIDS, id: "spare", name: "Spare", block: [], trial_bundles: [] }]);
    renderApp("/profiles/spare");
    expect(await screen.findByText("This profile blocks nothing", undefined, T)).toBeInTheDocument();
    expect(await screen.findByText("No assignments use this profile", undefined, T)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Assign it in Networks" })).toHaveAttribute("href", "/networks");
    expect(screen.getAllByRole("link", { name: "Choose its block bundles" })[0]).toHaveAttribute("href", "/profiles/spare/settings/block");
  });

  it("keeps a draft when the tab changes, marks the tab, and says what saving does on every tab", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/profiles/kids/settings/trial");
    await user.click(await screen.findByRole("button", { name: "Enforce block-new" }, T));
    expect(screen.getByRole("group", { name: "Bundles on trial" })).toHaveTextContent("No bundle is on trial.");
    expect(card(/^Block bundles/)).toHaveTextContent("Unsaved");
    await user.click(card(/^Block bundles/));
    // Staged, not saved: the row says what Save will do, and nothing was written.
    const blocks = screen.getByRole("group", { name: "Block bundles" });
    expect(within(blocks).getByRole("link", { name: "block-new" }).closest("li")).toHaveTextContent("Will block after Save (enforced from its trial)");
    expect(puts(calls)).toHaveLength(0);
    expect(impact()).toHaveTextContent("block-new: from trial to enforcing. Names it matches are blocked for every device that gets this profile.");
    await waitFor(() => expect(impact()).toHaveTextContent("No logged query got it in the last 24 hours."), T);
    expect(tab(/^Settings/)).toHaveAccessibleName("Settings · unsaved");

    // Another part or tab of the same page is not leaving: no question, the draft and its impact stay.
    await user.click(card(/^Basics/));
    expect(await screen.findByLabelText("Name", undefined, T)).toHaveValue("Kids");
    expect(screen.queryByText("Discard your changes?")).toBeNull();
    expect(impact()).toHaveTextContent("block-new: from trial to enforcing.");
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
    await user.click(tab(/^Overview/));
    expect(await screen.findByText(/This tab shows the profile as it is saved/, undefined, T)).toBeInTheDocument();
    expect(impact()).toHaveTextContent("block-new: from trial to enforcing.");

    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.body).toMatchObject({ id: "kids", block: ["block-common", "block-new"], trial_bundles: [] });
    expect(await screen.findByRole("region", { name: "This profile's way to the edges" }, T)).toHaveTextContent("Profile saved");
    await waitFor(() => expect(tab(/^Settings/)).toHaveAccessibleName("Settings"), T);
    expect(document.querySelector("[data-slot=impact]")).toBeNull();
  });

  it("asks before leaving the page with unsaved changes", async () => {
    const user = userEvent.setup();
    core();
    const { router } = renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    await user.click(within(screen.getByRole("navigation", { name: "Breadcrumb" })).getByRole("link", { name: "Profiles" }));
    expect(await screen.findByText("Discard your changes?", undefined, T)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Keep editing" }));
    expect(router.state.location.pathname).toBe("/profiles/kids");
    expect(screen.getByLabelText("Name")).toHaveValue("Kids two");
  });

  it("takes a problem's link in the summary to its field on another tab", async () => {
    const user = userEvent.setup();
    core(undefined, [
      {
        method: "PUT",
        path: "/profiles/kids",
        status: 422,
        refuses: true,
        body: { error: { code: "validation", message: "the change was refused", issues: [{ severity: "error", entity: "profile", id: "kids", field: "block_response.ttl", code: "bad_ttl", message: "block_response.ttl is at most 86400" }] } },
      },
    ]);
    renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    const summary = await waitFor(() => {
      const el = document.querySelector("[data-slot=error-summary]");
      expect(el).not.toBeNull();
      return el as HTMLElement;
    }, T);
    // Core's path is named by the field's label, and the tab that holds it says so.
    expect(summary).toHaveTextContent("Blocked reply lifetime: block_response.ttl is at most 86400");
    expect(tab(/^Settings/)).toHaveAccessibleName("Settings · 1 problem");
    await user.click(tab(/^Overview/));
    await waitFor(() => expect(screen.queryByLabelText("Name")).toBeNull(), T);
    await user.click(within(document.querySelector("[data-slot=error-summary]") as HTMLElement).getByRole("link", { name: "Blocked reply lifetime" }));
    // The tab opens with focus on the invalid field.
    const field = await screen.findByLabelText("Blocked reply lifetime", undefined, T);
    await waitFor(() => expect(field).toHaveFocus(), T);
    expect(field).toHaveAttribute("aria-invalid", "true");
    await user.clear(field);
    await user.type(field, "60");
    expect(document.querySelector("[data-slot=error-summary]")).toBeNull();
    expect(tab(/^Settings/)).toHaveAccessibleName("Settings · unsaved");
  });

  it("keeps the draft when a refresh of the profile fails, says so, and Retry keeps it", async () => {
    const user = userEvent.setup();
    let fail = false;
    core(undefined, [{ method: "GET", path: "/profiles/kids", refuses: true, body: () => (fail ? reply(500, { error: { code: "internal", message: "core is busy" } }) : KIDS) }]);
    const { queryClient } = renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    fail = true;
    await queryClient.invalidateQueries({ queryKey: ["config", "profiles"] });
    expect(await screen.findByTestId("refetch-error", undefined, T)).toHaveTextContent("core is busy");
    expect(screen.queryByTestId("error-state")).toBeNull();
    expect(screen.getByLabelText("Name")).toHaveValue("Kids two");
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
    fail = false;
    await user.click(within(screen.getByTestId("refetch-error")).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.queryByTestId("refetch-error")).toBeNull(), T);
    expect(screen.getByLabelText("Name")).toHaveValue("Kids two");
  });
});
