// A profile's Settings and History tabs, and what happens around a save (DESIGN §6.3, §6.8, §9
// journey 2): where each value comes from, what a closed section says, what Picket holds fixed,
// a change made elsewhere, deleting, and the profile's saved changes.
import { afterEach, describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import fixtures from "@/test/fixtures/core.json";
import { mutations, reply, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { clearFollows } from "@/features/rollout/follow";
import { DEFAULT, KIDS, Q9, T, VALIDATOR, card, core, optionsOf, page, profileChange, puts, tab, type Rec } from "./testing";

afterEach(() => clearFollows());

const fieldOf = (label: string) => screen.getByLabelText(label).closest("[data-slot=field]") as HTMLElement;
const section = (name: RegExp) => screen.getByRole("button", { name, expanded: false });
const PROFILES = ["config", "profiles"];

describe("a profile's settings", () => {

  it("shows where each value comes from, and Reset writes the default back", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/profiles/kids/settings");
    await screen.findByLabelText("Name", undefined, T);
    // Name and the upstream group are choices, not settings with a default: no provenance, no Reset.
    expect(fieldOf("Name").querySelector("[data-provenance]")).toBeNull();
    expect(fieldOf("Upstream group").querySelector("[data-provenance]")).toBeNull();
    expect(fieldOf("Query log").querySelector("[data-provenance]")).toHaveTextContent("Picket default");
    // The id is shown, not offered for editing.
    expect(fieldOf("Id")).toHaveTextContent("kids");
    expect(fieldOf("Id")).toHaveTextContent("Managed by Picket");
    expect(fieldOf("Id")).toHaveTextContent("A profile's internal id never changes");
    expect(screen.queryByRole("textbox", { name: "Id" })).toBeNull();

    expect(card(/^Blocked replies/)).not.toHaveTextContent("overridden");
    await user.click(card(/^Blocked replies/));
    const ttl = screen.getByLabelText("Blocked reply lifetime");
    expect(ttl).toHaveValue(10);
    expect(fieldOf("Blocked reply lifetime").querySelector("[data-provenance]")).toHaveTextContent("Picket default");
    expect(screen.queryByRole("button", { name: /^Inherit Blocked reply lifetime/ })).toBeNull();
    await user.clear(ttl);
    await user.type(ttl, "60");
    expect(fieldOf("Blocked reply lifetime").querySelector("[data-provenance]")).toHaveTextContent("Overridden");
    expect(fieldOf("Blocked reply lifetime")).toHaveTextContent("10 seconds, Picket default");
    // The card says what is in effect. A blocked reply is set here whole (#71): its type with its lifetime.
    expect(card(/^Blocked replies/)).toHaveTextContent("kept 60 secondsUnsaved1 overridden");
    await user.click(screen.getByRole("button", { name: /^Inherit Blocked reply lifetime/ }));
    expect(screen.getByLabelText("Blocked reply lifetime")).toHaveValue(10);
    expect(fieldOf("Blocked reply lifetime").querySelector("[data-provenance]")).toHaveTextContent("Picket default");
    // Back at what is saved: nothing to save.
    expect(screen.queryByText("Unsaved changes")).toBeNull();
    expect(mutations(calls)).toHaveLength(0);
  });

  it("names a profile's forward zones on its closed section, even when nothing else there is set (#149)", async () => {
    core([DEFAULT, VALIDATOR, { ...KIDS, forward_zones: ["lan"] }]);
    renderApp("/new/profile?from=kids");
    await screen.findByLabelText("Name", undefined, T);
    expect(section(/^Answers and resolution/)).toHaveTextContent("Changed from default: Forward zones lan");
  });

  it("says in a closed section of a new profile that nothing in it is set", async () => {
    core();
    renderApp("/new/profile");
    await screen.findByLabelText("Name", undefined, T);
    expect(section(/^Edge firewall/)).toHaveTextContent("Everything here is at its default.");
  });

  it("renders only the settings that apply, and marks a card about what is in it", async () => {
    const user = userEvent.setup();
    core([DEFAULT, VALIDATOR, { ...KIDS, block_response: { type: "custom_ip", ipv4: "192.168.1.2", ttl: 10 } }]);
    renderApp("/profiles/kids/settings");
    await screen.findByLabelText("Name", undefined, T);
    expect(card(/^Blocked replies/)).toHaveTextContent("Custom address, kept 10 seconds Warning1 overridden");
    await user.click(card(/^Blocked replies/));
    expect(await screen.findByText("Blocked answers open no firewall entry. Check that clients can reach the block page locally or through a permanent exception in the network firewall.", undefined, T)).toBeInTheDocument();
    expect(screen.getByLabelText("IPv4 address")).toHaveValue("192.168.1.2");
    // Another kind of reply has no addresses to set.
    await user.click(within(await optionsOf(user, "Blocked reply")).getByRole("option", { name: "Null address" }));
    expect(screen.queryByLabelText("IPv4 address")).toBeNull();
    expect(screen.queryByText(/Blocked answers open no firewall entry/)).toBeNull();
    expect(card(/^Blocked replies/)).not.toHaveTextContent("Warning");

    // Limits apply only when devices may add their own temporary allows.
    await user.click(card(/^Temporary allows/));
    expect(screen.queryByLabelText("Active allows per device")).toBeNull();
    await user.click(screen.getByRole("switch", { name: "Temporary allows" }));
    expect(screen.getByLabelText("Active allows per device")).toHaveValue(50);
  });

  it("chooses its upstream group in the searchable dialog, plain or encrypted, never a dropdown", async () => {
    const user = userEvent.setup();
    const fx = fixtures as unknown as Record<string, { items: Rec[] }>;
    const router = { id: "router", name: "Router", protocol: "udp", ip: "192.168.1.1", port: 53, tls_host: null, path: null, operator: "lan", trust_store: null };
    const groups = [...fx["/upstream-groups"]!.items, { id: "lan-dns", name: "LAN DNS", strategy: "fastest", upstreams: ["router"] }, { id: "empty", name: "Empty", strategy: "fastest", upstreams: [] }];
    const { calls } = core(undefined, [
      { method: "GET", path: "/upstream-groups", body: page(groups) },
      { method: "GET", path: "/upstreams", body: page([...fx["/upstreams"]!.items, router]) },
    ]);
    renderApp("/profiles/kids/settings");
    await screen.findByLabelText("Name", undefined, T);
    expect(screen.queryByRole("combobox", { name: "Upstream group" })).toBeNull();
    // The chosen group is shown read-only, with Change.
    const picker = () => screen.getByRole("button", { name: "Upstream group" });
    await waitFor(() => expect(picker()).toHaveAccessibleDescription(/^Cloudflare cloudflare\s*5 upstreams, encrypted/), T);
    expect(picker()).toHaveTextContent("Change");
    expect(picker()).toHaveAttribute("aria-required", "true");
    await user.click(picker());
    const dialog = within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T));
    expect(dialog.getByRole("button", { name: "New upstream group" })).toBeEnabled();
    expect(dialog.getByRole("button", { name: /^Empty empty/ })).toBeDisabled();
    expect(dialog.getByRole("button", { name: /^Empty empty/ })).toHaveTextContent("not taken: it has no upstreams");
    await user.click(dialog.getByRole("button", { name: /^LAN DNS lan-dns\s*1 upstream, plain DNS/ }));
    await waitFor(() => expect(picker()).toHaveAccessibleDescription(/^LAN DNS lan-dns\s*1 upstream, plain DNS/), T);
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect((puts(calls)[0]!.body as Rec).upstream_group).toBe("lan-dns");
  });

  it("offers confirming the firewall before answering as an enforcing setting, says what it does not cover, and warns about a short grace (#133)", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/profiles/kids/settings");
    await screen.findByLabelText("Name", undefined, T);
    await user.click(card(/^Edge firewall/));
    const field = fieldOf("Confirm the firewall before answering");
    expect(field).toHaveTextContent("the device gets a failed query (SERVFAIL), whatever is chosen above.");
    expect(field).toHaveTextContent("Enforcing");
    expect(field).toHaveTextContent("An answer leaves after the edge's short wait, whether or not the firewall is confirmed open.");
    expect(screen.queryByText(/not which name or app uses the address afterwards/)).toBeNull();
    expect(screen.queryByText(/A grace of 300 seconds or more avoids the wait/)).toBeNull();

    await user.click(screen.getByRole("switch", { name: "Confirm the firewall before answering" }));
    expect(field).toHaveTextContent("An answer leaves only once the edge's firewall is confirmed open for every address in it; otherwise the query fails.");
    // What it is not: said where it is turned on.
    expect(screen.getByText(/This confirms the firewall entry, not that the connection will work, and not which name or app uses the address afterwards/)).toHaveTextContent(
      "It does not stop DNS sent another way, such as encrypted DNS straight to a resolver's address.",
    );
    // The saved grace (120 seconds) is shorter than the longest answer lifetime (300).
    expect(screen.getByText(/A grace of 300 seconds or more avoids the wait/)).toBeInTheDocument();
    await user.clear(screen.getByLabelText("Grace after an answer expires"));
    await user.type(screen.getByLabelText("Grace after an answer expires"), "300");
    expect(screen.queryByText(/A grace of 300 seconds or more avoids the wait/)).toBeNull();

    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    // What is set here (#71): the answers opening the firewall are inherited, so not sent.
    expect((puts(calls)[0]!.body as Rec).firewall).toMatchObject({ grace_s: 300, confirm_before_answer: true });
    expect((puts(calls)[0]!.body as Rec).firewall).not.toHaveProperty("add_entries");
  });

  it("says which lookup providers alert now when the setting means every security provider", async () => {
    const user = userEvent.setup();
    core(undefined, [{ method: "GET", path: "/lookup-providers", body: page([Q9]) }]);
    renderApp("/profiles/kids/settings");
    await user.click(await screen.findByRole("link", { name: /^Traffic alert rules/ }, T));
    const field = fieldOf("Lookup providers that alert");
    await waitFor(() => expect(field).toHaveTextContent("Now: q9. A security lookup provider added later is included."), T);
    expect(field.querySelector("[data-provenance]")).toHaveTextContent("Picket default");
    await user.click(within(await optionsOf(user, "Lookup providers that alert")).getByRole("option", { name: "Only the providers listed here" }));
    // The list starts from what applied until now.
    expect(within(field).getByRole("button", { name: "Remove q9 from Lookup providers that alert" })).toBeInTheDocument();
    expect(field.querySelector("[data-provenance]")).toHaveTextContent("Overridden");
    expect(field).toHaveTextContent("every security lookup provider, Picket default");
  });

  it("shows what core warned about on a save that went through", async () => {
    const user = userEvent.setup();
    core(undefined, [
      {
        method: "PUT",
        path: "/profiles/kids",
        body: (c: Call) => ({ id: "kids", entity: c.body, warnings: [{ severity: "warning", entity: "profile", id: "kids", field: "block.0", code: "empty_bundle", message: "block-common has no feeds" }] }),
      },
    ]);
    renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    expect(await screen.findByText("Saved, with a warning from core", undefined, T)).toBeInTheDocument();
    expect(screen.getByText("Block bundles: block-common has no feeds")).toBeInTheDocument();
  });

  it("edits a profile's DNS name separately from its id and warns about clients using the old address", async () => {
    const user = userEvent.setup();
    const { calls } = core(undefined, [
      {
        method: "GET",
        path: "/profiles/kids/reach",
        body: {
          profile: "kids",
          window: "24h",
          complete: true,
          devices_total: 2,
          devices: [
            { device: "mac:02:00:00:00:00:01", selected: "named_group", queries: 12 },
            { device: "mac:02:00:00:00:00:02", selected: "group_profile", queries: 8 },
          ],
        },
      },
    ]);
    renderApp("/profiles/kids/settings");
    const dnsInput = await screen.findByLabelText("DNS name", undefined, T);
    expect(dnsInput).toHaveValue("kids");
    expect(screen.queryByText("Clients still using the old DNS name will be refused")).toBeNull();
    expect(card(/^Basics/)).not.toHaveTextContent("Warning");

    await user.clear(dnsInput);
    await user.type(dnsInput, "children");
    expect(card(/^Basics/)).toHaveTextContent("Warning");
    const warning = await screen.findByText("Clients still using the old DNS name will be refused", undefined, T);
    const callout = warning.closest("div")!.parentElement!;
    expect(callout).toHaveTextContent("https://dns.home.arpa:9853/dns-query/kids");
    expect(callout).toHaveTextContent("kids.dns.home.arpa");
    expect(callout).toHaveTextContent("https://dns.home.arpa:9853/dns-query/children");
    expect(callout).toHaveTextContent("children.dns.home.arpa");
    expect(callout).toHaveTextContent("Plain DNS and UniFi groups and tags use the internal id (kids) and do not change.");
    await waitFor(() => expect(callout).toHaveTextContent("1 device used it by name in the last 24 hours of logged queries"), T);
    expect(screen.getByText(/DNS name changes from kids to children/)).toBeInTheDocument();

    // Colliding with another profile's DNS name is refused before sending.
    await user.clear(dnsInput);
    await user.type(dnsInput, "default");
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    expect(await screen.findByText("Another profile uses this DNS name.", { selector: "p" }, T)).toBeInTheDocument();
    expect(puts(calls)).toHaveLength(0);

    // A unique label saves while leaving internal id untouched.
    await user.clear(dnsInput);
    await user.type(dnsInput, "children");
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.body).toMatchObject({ id: "kids", dns_name: "children" });
  });

  it("does not report zero named devices when the 24h reach response is incomplete", async () => {
    const user = userEvent.setup();
    core(undefined, [
      {
        method: "GET",
        path: "/profiles/kids/reach",
        body: {
          profile: "kids",
          window: "24h",
          complete: false,
          devices_total: 1000,
          devices: [{ device: "mac:02:00:00:00:00:01", selected: "group_profile", queries: 12 }],
        },
      },
    ]);
    renderApp("/profiles/kids/settings");
    const dnsInput = await screen.findByLabelText("DNS name", undefined, T);
    await user.clear(dnsInput);
    await user.type(dnsInput, "children");
    const warning = await screen.findByText("Clients still using the old DNS name will be refused", undefined, T);
    const callout = warning.closest("div")!.parentElement!;
    await waitFor(() => expect(callout).toHaveTextContent("Which devices have the old address configured is not known here."), T);
    expect(callout).not.toHaveTextContent("No device used it by name");
  });
});

describe("the limits core checks on every save", () => {
  const summaryOf = () =>
    waitFor(() => {
      const el = document.querySelector("[data-slot=error-summary]");
      expect(el).not.toBeNull();
      return el as HTMLElement;
    }, T);

  it("sends the saved number, not an empty one, for a limit whose field was emptied and then hidden", async () => {
    const user = userEvent.setup();
    const { calls } = core([DEFAULT, VALIDATOR, { ...KIDS, temporary_allows: { self_service: false, ips: false, max_active: 7, max_duration: "2h", rate_per_hour: 3 } }]);
    renderApp("/profiles/kids/settings");
    await screen.findByLabelText("Name", undefined, T);
    // Temporary allows: shown with Self-service, emptied, then hidden again by Off.
    await user.click(card(/^Temporary allows/));
    await user.click(screen.getByRole("switch", { name: "Temporary allows" }));
    await user.clear(screen.getByLabelText("Active allows per device"));
    await user.clear(screen.getByLabelText("New allows per hour"));
    // While its field is shown, an empty limit is a problem said on the field, and nothing is sent.
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    expect(await summaryOf()).toHaveTextContent("Active allows per device: A whole number from 0 to 10,000.");
    expect(puts(calls)).toHaveLength(0);
    await user.click(screen.getByRole("switch", { name: "Temporary allows" }));
    expect(screen.queryByLabelText("Active allows per device")).toBeNull();
    // Hidden, it is nobody's problem: the summary goes with the field.
    expect(document.querySelector("[data-slot=error-summary]")).toBeNull();
    // The edge firewall's grace: emptied, then hidden by turning the firewall entries off.
    await user.click(card(/^Edge firewall/));
    await user.clear(screen.getByLabelText("Grace after an answer expires"));
    await user.click(screen.getByRole("switch", { name: "Open the firewall for answers" }));
    expect(screen.queryByLabelText("Grace after an answer expires")).toBeNull();

    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    const body = puts(calls)[0]!.body as Rec;
    // The saved profile's limits, and core's default grace is what the saved profile had.
    // What the profile sets here (#71): its own limits and the switch just turned; addresses inherit.
    expect(body.temporary_allows).toEqual({ self_service: false, max_active: 7, max_duration: "2h", rate_per_hour: 3 });
    expect(body.firewall).toMatchObject({ add_entries: false, grace_s: 120 });
    expect(JSON.stringify(body)).not.toMatch(/"(max_active|rate_per_hour|grace_s)":null/);
    expect(await screen.findByText("Profile saved", undefined, T)).toBeInTheDocument();
    expect(document.querySelector("[data-slot=error-summary]")).toBeNull();
  });

  it("checks the lifetimes before sending: an empty one is said on its field", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/profiles/kids/settings");
    await screen.findByLabelText("Name", undefined, T);
    await user.click(card(/^Answers and resolution/));
    const longest = screen.getByLabelText("Longest answer lifetime");
    await user.clear(longest);
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    const summary = await summaryOf();
    expect(summary).toHaveTextContent("Longest answer lifetime: A whole number of seconds from 0 to 604,800 (one week).");
    expect(within(summary).getByRole("link", { name: "Longest answer lifetime" })).toBeInTheDocument();
    expect(screen.getByLabelText("Longest answer lifetime")).toHaveAttribute("aria-invalid", "true");
    expect(puts(calls)).toHaveLength(0);
    // Shorter than the shortest is refused here as for any other profile.
    await user.clear(screen.getByLabelText("Shortest answer lifetime"));
    await user.type(screen.getByLabelText("Shortest answer lifetime"), "600");
    await user.type(screen.getByLabelText("Longest answer lifetime"), "300");
    expect(document.querySelector("[data-slot=error-summary]")).toHaveTextContent("The longest lifetime cannot be shorter than the shortest.");
    await user.clear(screen.getByLabelText("Longest answer lifetime"));
    await user.type(screen.getByLabelText("Longest answer lifetime"), "900");
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect((puts(calls)[0]!.body as Rec).ttl).toEqual({ min: 600, max: 900 });
  });

  it("says a problem core found in a field the form does not show at the top, by the field's name and why it is not there", async () => {
    const user = userEvent.setup();
    core(
      [DEFAULT, VALIDATOR, { ...KIDS, firewall: { add_entries: false, grace_s: 120, granularity: "per_device", on_full: "reply_anyway" } }],
      [
        {
          method: "PUT",
          path: "/profiles/kids",
          status: 422,
          refuses: true,
          body: {
            error: {
              code: "validation",
              message: "the change was refused",
              issues: [
                { severity: "error", entity: "profile", id: "kids", field: "firewall.grace_s", code: "out_of_range", message: "firewall.grace_s must be at most 86400" },
                { severity: "error", entity: "profile", id: "kids", field: "system", code: "system_profile", message: "system cannot be set" },
              ],
            },
          },
        },
      ],
    );
    renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    const summary = await summaryOf();
    expect(summary).toHaveTextContent("2 problems keep this from being saved");
    expect(summary).toHaveTextContent("Grace after an answer expires (not shown while Open the firewall for answers is off): firewall.grace_s must be at most 86400");
    // A problem no field of the form holds is said under core's own name for it.
    expect(summary).toHaveTextContent("system: system cannot be set");
    // Neither is a link: there is no control to go to, and no tab or section counts it.
    expect(within(summary).queryByRole("link")).toBeNull();
    expect(tab(/^Settings/)).toHaveAccessibleName("Settings · unsaved");
    expect(card(/^Edge firewall/)).not.toHaveTextContent(/problem/);
  });
});

describe("a profile changed elsewhere", () => {
  const enforcedElsewhere = (p: Rec) => ({ ...p, block: ["block-common", "block-new"], trial_bundles: [] });

  it("follows core while nothing is unsaved, so a later save keeps what was changed elsewhere", async () => {
    const user = userEvent.setup();
    const c = core();
    const { queryClient } = renderApp("/profiles/kids/settings/trial");
    await screen.findByRole("button", { name: "Enforce block-new" }, T);
    c.elsewhere("kids", enforcedElsewhere);
    await act(() => queryClient.invalidateQueries({ queryKey: PROFILES }));
    await waitFor(() => expect(screen.getByRole("group", { name: "Bundles on trial" })).toHaveTextContent("No bundle is on trial."), T);
    expect(screen.queryByText(/changed elsewhere/)).toBeNull();
    await user.click(card(/^Basics/));
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).toMatchObject({ name: "Kids two", block: ["block-common", "block-new"], trial_bundles: [] });
  });

  it("keeps the draft and says so when the profile changes under it; Load the latest drops the draft", async () => {
    const user = userEvent.setup();
    const c = core();
    const { queryClient } = renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    c.elsewhere("kids", (p) => ({ ...p, name: "Children" }));
    await act(() => queryClient.invalidateQueries({ queryKey: PROFILES }));
    expect(await screen.findByText("This was changed elsewhere while you were editing.", undefined, T)).toBeInTheDocument();
    expect(screen.getByLabelText("Name")).toHaveValue("Kids two");
    await user.click(screen.getByRole("button", { name: "Load the latest" }));
    expect(screen.getByLabelText("Name")).toHaveValue("Children");
    expect(screen.queryByText(/changed elsewhere/)).toBeNull();
    expect(puts(c.calls)).toHaveLength(0);
  });

  it("keeps the reader's changes on top of an enforcement that arrived under the draft", async () => {
    const user = userEvent.setup();
    const c = core();
    const { queryClient } = renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    c.elsewhere("kids", enforcedElsewhere);
    await act(() => queryClient.invalidateQueries({ queryKey: PROFILES }));
    await screen.findByText("This was changed elsewhere while you were editing.", undefined, T);
    await user.click(screen.getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).toMatchObject({ name: "Kids two", block: ["block-common", "block-new"], trial_bundles: [] });
    await waitFor(() => expect(screen.queryByText(/changed elsewhere/)).toBeNull(), T);
  });

  it("does not save over a change it has not seen; saving mine keeps the other change where the two do not meet", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    c.elsewhere("kids", enforcedElsewhere);
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    expect(await screen.findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T)).toBeInTheDocument();
    expect(puts(c.calls)).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    // The name from here, the enforcement from there: nothing to ask about.
    expect(document.querySelector("[data-slot=replace-confirm]")).toBeNull();
    expect(puts(c.calls)[0]!.body).toMatchObject({ name: "Kids two", block: ["block-common", "block-new"], trial_bundles: [] });
  });

  it("says in words what saving mine replaces when both sides changed the lists core checks together", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp("/profiles/kids/settings/trial");
    await screen.findByRole("combobox", { name: "Start a trial of a block bundle (Bundles on trial)" }, T);
    await user.click(within(await optionsOf(user, "Start a trial of a block bundle (Bundles on trial)")).getByRole("option", { name: "block-extra" }));
    c.elsewhere("kids", enforcedElsewhere);
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    expect(await screen.findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save mine over it" }));
    // Mine would put block-new back on trial: undoing the enforcement is said before it happens.
    const dialog = await screen.findByRole("alertdialog", { name: "Saving yours replaces a change made elsewhere" }, T);
    expect(dialog).toHaveTextContent("Stops blocking with block-new: names only it matched are answered again.");
    expect(dialog).toHaveTextContent("Starts a trial of block-new, block-extra");
    expect(dialog).toHaveTextContent("To keep the other change, go back and choose Load the latest");
    await user.click(within(dialog).getByRole("button", { name: "Go back" }));
    expect(await screen.findByText(/Nothing was saved\. Your changes are still in the form/, undefined, T)).toBeInTheDocument();
    expect(puts(c.calls)).toHaveLength(0);
    expect(c.profile("kids")).toMatchObject({ block: ["block-common", "block-new"], trial_bundles: [] });

    await user.click(screen.getByRole("button", { name: "Save mine over it" }));
    await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).toMatchObject({ block: ["block-common"], trial_bundles: ["block-new", "block-extra"] });
  });
});

describe("a profile's intent changed elsewhere (#71)", () => {
  it("does not drop a value set elsewhere that equals its default: a rename asks first, and saving mine keeps it", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    // Elsewhere, the query log is set here to what it inherits: nothing a read of the profile shows.
    c.elsewhereIntent("kids", (i) => ({ ...i, query_log: "all" }));
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    expect(await screen.findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T)).toBeInTheDocument();
    expect(puts(c.calls)).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(document.querySelector("[data-slot=replace-confirm]")).toBeNull();
    expect(puts(c.calls)[0]!.body).toMatchObject({ name: "Kids two", query_log: "all" });
  });

  it("does not bring back a value reset elsewhere when saving mine over it", async () => {
    const user = userEvent.setup();
    const c = core([DEFAULT, VALIDATOR, { ...KIDS, query_log: "none" }]);
    renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    // Elsewhere, the query log is reset: it inherits again.
    c.elsewhereIntent("kids", (i) => Object.fromEntries(Object.entries(i).filter(([k]) => k !== "query_log")));
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await user.click(await screen.findByRole("button", { name: "Save mine over it" }, T));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).toMatchObject({ name: "Kids two" });
    expect(puts(c.calls)[0]!.body).not.toHaveProperty("query_log");
  });

  it("does not write over a change that lands between the read a save composes from and its write", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    // Another editor's write lands after the save read core's view: core refuses the save sent on that read.
    c.beforeNextWrite(() => c.elsewhereIntent("kids", (i) => ({ ...i, query_log: "all" })));
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    expect(await screen.findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T)).toBeInTheDocument();
    expect(puts(c.calls)).toHaveLength(1);
    expect(puts(c.calls)[0]!.query.get("base_revision")).toMatch(/^r/);
    expect(c.intent("kids")).toMatchObject({ query_log: "all" });
    expect(c.profile("kids")).toMatchObject({ name: "Kids" });
  });

  it("composes again on what core has when a write lands under a save of mine over it", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    c.elsewhereIntent("kids", (i) => ({ ...i, query_log: "all" }));
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    // Between the read of "Save mine over it" and its write, another setting is set elsewhere.
    c.beforeNextWrite(() => c.elsewhereIntent("kids", (i) => ({ ...i, response_checks: "skip_after_allow" })));
    await user.click(await screen.findByRole("button", { name: "Save mine over it" }, T));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(2), T);
    expect(c.intent("kids")).toMatchObject({ name: "Kids two", query_log: "all", response_checks: "skip_after_allow" });
  });

  it("takes its values and where they come from from one read of core's view, not from an older read of the profile", async () => {
    const user = userEvent.setup();
    // Core's view holds the query log set here to none; the profile's own read is older.
    const c = core([DEFAULT, VALIDATOR, { ...KIDS, query_log: "none" }], [{ method: "GET", path: "/profiles/kids", body: { ...KIDS, query_log: "all" } }]);
    renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).toMatchObject({ name: "Kids two", query_log: "none" });
  });

  it("asks again, on what core has then, when a change lands elsewhere while the question is open", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp("/profiles/kids/settings");
    await screen.findByLabelText("Name", undefined, T);
    await user.click(within(await optionsOf(user, "Query log")).getByRole("option", { name: "No queries" }));
    c.elsewhereIntent("kids", (i) => ({ ...i, query_log: "blocked_and_problems" }));
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await user.click(await screen.findByRole("button", { name: "Save mine over it" }, T));
    const dialog = await screen.findByRole("alertdialog", { name: "Saving yours replaces a change made elsewhere" }, T);
    // While the question is open, nothing holds the profile: another editor sets a value equal
    // to its default, and resets... nothing: the answer reads the profile again.
    c.elsewhereIntent("kids", (i) => ({ ...i, response_checks: "skip_after_allow" }));
    await user.click(within(dialog).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).toMatchObject({ query_log: "none", response_checks: "skip_after_allow" });
  });

  it("asks again when the other side's value at a confirmed setting moved meanwhile", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp("/profiles/kids/settings");
    await screen.findByLabelText("Name", undefined, T);
    await user.click(within(await optionsOf(user, "Query log")).getByRole("option", { name: "No queries" }));
    c.elsewhereIntent("kids", (i) => ({ ...i, query_log: "blocked_and_problems" }));
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await user.click(await screen.findByRole("button", { name: "Save mine over it" }, T));
    const first = await screen.findByRole("alertdialog", undefined, T);
    c.elsewhereIntent("kids", (i) => ({ ...i, query_log: "all" }));
    await user.click(within(first).getByRole("button", { name: "Save mine over it" }));
    const again = await screen.findByRole("alertdialog", undefined, T);
    expect(again).toHaveTextContent("Query log: yours, No queries, replaces All queries, set elsewhere.");
    expect(puts(c.calls)).toHaveLength(0);
    await user.click(within(again).getByRole("button", { name: "Go back" }));
    expect(await screen.findByText(/Nothing was saved\. Your changes are still in the form/, undefined, T)).toBeInTheDocument();
    expect(puts(c.calls)).toHaveLength(0);
  });

  it("leaves nothing waiting when the page goes while the question is open", async () => {
    const user = userEvent.setup();
    const c = core();
    const first = renderApp("/profiles/kids/settings");
    await screen.findByLabelText("Name", undefined, T);
    await user.click(within(await optionsOf(user, "Query log")).getByRole("option", { name: "No queries" }));
    c.elsewhereIntent("kids", (i) => ({ ...i, query_log: "blocked_and_problems" }));
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await user.click(await screen.findByRole("button", { name: "Save mine over it" }, T));
    await screen.findByRole("alertdialog", undefined, T);
    // The page goes with the question unanswered; the profile's next write is not held up by it.
    first.unmount();
    renderApp("/profiles/kids/trials/block-new");
    await user.click(await screen.findByRole("button", { name: "Enforce…" }, T));
    await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Enforce for the whole profile" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).toMatchObject({ block: ["block-common", "block-new"], query_log: "blocked_and_problems" });
  });

  it("keeps a system profile system through a save (#71)", async () => {
    const user = userEvent.setup();
    const c = core([DEFAULT, { ...KIDS, system: true }]);
    renderApp("/profiles/kids/settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).not.toHaveProperty("system");
    expect(c.profile("kids")).toMatchObject({ name: "Kids two", system: true });
  });

  it("says before saving where both sides set the same setting differently", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp("/profiles/kids/settings");
    await screen.findByLabelText("Name", undefined, T);
    await user.click(within(await optionsOf(user, "Query log")).getByRole("option", { name: "No queries" }));
    c.elsewhereIntent("kids", (i) => ({ ...i, query_log: "blocked_and_problems" }));
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await user.click(await screen.findByRole("button", { name: "Save mine over it" }, T));
    const dialog = await screen.findByRole("alertdialog", { name: "Saving yours replaces a change made elsewhere" }, T);
    expect(dialog).toHaveTextContent("Query log: yours, No queries, replaces Blocked and problem queries, set elsewhere.");
    await user.click(within(dialog).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).toMatchObject({ query_log: "none" });
  });

  it("never merges firewall entries off from one side with confirmation on from the other: it says so and takes both from mine (#71)", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp("/profiles/kids/settings");
    await screen.findByLabelText("Name", undefined, T);
    await user.click(card(/^Edge firewall/));
    await user.click(screen.getByRole("switch", { name: "Open the firewall for answers" }));
    c.elsewhereIntent("kids", (i) => ({ ...i, firewall: { ...((i.firewall) ?? {}), confirm_before_answer: true } }));
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await user.click(await screen.findByRole("button", { name: "Save mine over it" }, T));
    const dialog = await screen.findByRole("alertdialog", { name: "Saving yours replaces a change made elsewhere" }, T);
    expect(dialog).toHaveTextContent("Confirm the firewall before answering: yours follows the default again (Answer without waiting), replacing Wait for the firewall, set elsewhere.");
    expect(dialog).not.toHaveTextContent("Open the firewall for answers");
    expect(puts(c.calls)).toHaveLength(0);
    await user.click(within(dialog).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    const fw = (puts(c.calls)[0]!.body as { firewall?: Record<string, unknown> }).firewall;
    expect(fw?.add_entries).toBe(false);
    expect(fw?.confirm_before_answer).not.toBe(true);
  });

  it("says when mine resets a setting the other side set: saving it follows the default again (#71)", async () => {
    const user = userEvent.setup();
    const c = core([DEFAULT, VALIDATOR, { ...KIDS, query_log: "none" }]);
    renderApp("/profiles/kids/settings");
    const field = (await screen.findByText("Query log", { selector: "label" }, T)).closest("[data-slot=field]") as HTMLElement;
    await user.click(within(field).getByRole("button", { name: /^Inherit / }));
    c.elsewhereIntent("kids", (i) => ({ ...i, query_log: "all" }));
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await user.click(await screen.findByRole("button", { name: "Save mine over it" }, T));
    const dialog = await screen.findByRole("alertdialog", { name: "Saving yours replaces a change made elsewhere" }, T);
    expect(dialog).toHaveTextContent("Query log: yours follows the default again (All queries), replacing All queries, set elsewhere.");
  });

  it("says a value the other side reset is inherited, not set elsewhere (#71)", async () => {
    const user = userEvent.setup();
    const c = core([DEFAULT, VALIDATOR, { ...KIDS, query_log: "none" }]);
    renderApp("/profiles/kids/settings");
    await screen.findByLabelText("Name", undefined, T);
    await user.click(within(await optionsOf(user, "Query log")).getByRole("option", { name: "Blocked and problem queries" }));
    // Elsewhere, the query log is reset: it inherits again.
    c.elsewhereIntent("kids", (i) => Object.fromEntries(Object.entries(i).filter(([k]) => k !== "query_log")));
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await user.click(await screen.findByRole("button", { name: "Save mine over it" }, T));
    const dialog = await screen.findByRole("alertdialog", { name: "Saving yours replaces a change made elsewhere" }, T);
    expect(dialog).toHaveTextContent("Query log: yours, Blocked and problem queries, replaces All queries, which it inherits since a reset elsewhere.");
  });
});

describe("deleting a profile", () => {
  it("deletes a profile nothing names, after saying what it does, and follows the change", async () => {
    const user = userEvent.setup();
    const c = core([DEFAULT, VALIDATOR, { ...KIDS, id: "spare", name: "Spare" }]);
    const { router } = renderApp("/profiles/spare/settings");
    await user.click(await screen.findByRole("button", { name: /Delete profile/ }, T));
    const dialog = await screen.findByRole("alertdialog", { name: "Delete the profile Spare?" }, T);
    expect(dialog).toHaveTextContent("A device set up with this profile's DoH URL or DoT name is refused at that address afterwards");
    expect(dialog).toHaveTextContent("No client or UniFi device has it as its own.");
    expect(dialog).toHaveTextContent("Its groups and tags are deleted in UniFi on every edge");
    await user.click(within(dialog).getByRole("button", { name: "Delete profile" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/profiles"), T);
    expect(mutations(c.calls).map((m) => `${m.method} ${m.path}`)).toEqual(["DELETE /profiles/spare"]);
    expect(await screen.findByRole("region", { name: "The profile list's way to the edges" }, T)).toHaveTextContent("Profile spare deleted");
  });

  it("lists who loses a profile, which a network's use alone holds back", async () => {
    const user = userEvent.setup();
    const at = { edge: "north", mac: "02:00:00:00:00:01" };
    core([DEFAULT, VALIDATOR, { ...KIDS, id: "spare", name: "Spare" }], [{ path: "/unifi/profile-usage", body: [{
      profile: "spare", edges: ["north"], bindings: [], objects: [], members: [
        { ...at, kind: "client_group", role: "profile", name: "Tablet" },
        { ...at, kind: "client_group", role: "allow", name: "Laptop" },
        { ...at, kind: "device_tag", role: "profile", name: "Switch" },
      ],
    }] }]);
    renderApp("/profiles/spare/settings");
    await user.click(await screen.findByRole("button", { name: /Delete profile/ }, T));
    const dialog = await screen.findByRole("alertdialog", { name: "Delete the profile Spare?" }, T);
    const row = (name: string) => within(dialog).getByText(name).closest("li");
    expect(row("Tablet")).toHaveTextContent("goes back to its network’s profile unless another Profile group gives it one, or is blocked without either");
    expect(row("Laptop")).toHaveTextContent("can no longer ask for it over DoH or DoT");
    expect(row("Switch")).toHaveTextContent("has its DNS blocked");
  });
});

describe("a profile whose settings core can't read (#71)", () => {
  it("still shows its overview and history, and deletes it", async () => {
    const user = userEvent.setup();
    const c = core([DEFAULT, VALIDATOR, { ...KIDS, id: "spare", name: "Spare" }], [
      { method: "GET", path: "/profiles/spare/resolved", refuses: true, body: () => reply(409, { error: { code: "intent_unreadable", message: "this profile's stored settings can't be read" } }) },
    ]);
    const { router } = renderApp("/profiles/spare");
    expect((await screen.findAllByRole("button", { name: "Retry" }, T)).length).toBeGreaterThan(0);
    // The overview and the history read the profile alone.
    expect(await screen.findByText("Who gets this profile", undefined, T)).toBeInTheDocument();
    expect(await screen.findByText("Changes to this profile", undefined, T)).toBeInTheDocument();
    await user.click(await screen.findByRole("button", { name: /Delete profile/ }, T));
    const dialog = await screen.findByRole("alertdialog", { name: "Delete the profile Spare?" }, T);
    await user.click(within(dialog).getByRole("button", { name: "Delete profile" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/profiles"), T);
    expect(mutations(c.calls).map((m) => `${m.method} ${m.path}`)).toEqual(["DELETE /profiles/spare"]);
  });
});

describe("a profile's history", () => {
  it("reads the profile's own changes from the journal (A-32), in words, and says when it holds them all", async () => {
    const sent: Call[] = [];
    const rows = [
      // Set here at what it inherits: nothing that runs changed, the journal still says so (#71).
      profileChange(34, "2026-11-22T09:00:00Z", "kids", { intent: { before: {}, after: { query_log: "all" } } }),
      profileChange(33, "2026-11-21T09:00:00Z", "kids", { block_response: { before: { type: "null_ip", ttl: 10 }, after: { type: "null_ip", ttl: 60 } }, dns_name: { before: "kids", after: "children" }, name: { before: "Kid", after: "Kids" } }),
      profileChange(32, "2026-11-20T09:00:00Z", "default", { query_log: { before: "all", after: "blocked_and_problems" } }),
      profileChange(31, "2026-11-20T08:15:00Z", "kids", { trial_bundles: { before: [], after: ["block-new"] } }),
    ];
    core(undefined, [
      {
        method: "GET",
        path: "/config-changes",
        // Core's filter by object.
        body: (c: Call) => {
          sent.push(c);
          return page(rows.filter((r) => (r as { entity_id?: string }).entity_id === c.query.get("entity_id")));
        },
      },
    ]);
    renderApp("/profiles/kids/history");
    const table = await screen.findByRole("table", { name: "Changes to this profile" }, T);
    const shown = within(table).getAllByRole("row").slice(1);
    expect(shown).toHaveLength(3);
    expect(shown[0]).toHaveTextContent("Changed which settings follow the defaults");
    expect(shown[1]).toHaveTextContent("Changed blocked replies, DNS name, name");
    expect(shown[2]).toHaveTextContent("Changed bundles on trial");
    expect(Object.fromEntries(sent[0]!.query)).toMatchObject({ entity: "profile", entity_id: "kids" });
    expect(screen.getByText(/These are all the changes to this profile the journal holds\./)).toBeInTheDocument();
    expect(within(screen.getByRole("tabpanel")).getByRole("link", { name: "History" })).toHaveAttribute("href", "/history");
  });

  it("says where older changes are when the profile has more than were read", async () => {
    core(undefined, [{ method: "GET", path: "/config-changes", body: { items: [profileChange(32, "2026-11-20T09:00:00Z", "kids", { query_log: { before: "all", after: "blocked_and_problems" } })], next_cursor: "31" } }]);
    renderApp("/profiles/kids/history");
    expect(await screen.findByText(/These are its newest 200 changes; older ones are on the History page\./, undefined, T)).toBeInTheDocument();
  });
});
