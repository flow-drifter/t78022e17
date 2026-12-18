// Bundles and Safety checks as rebuilt (DESIGN §11 area 3): the collection says state and use,
// the object page keeps old addresses working, settings show only what applies, outcomes stay on
// the page, and the safety-check page says what is and is not checked.
import { afterEach, describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearFollows } from "@/features/rollout/follow";
import { T, entityStore, optionsOf, tab, type Rec } from "@/test/helpers";
import { mockApi, mutations, reply, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { coverage, inOrder } from "@/features/safety-checks/safety-checks-page";
import type { BundleDef, FeedDef, SafetyCheck, ReferenceSafetyFindings } from "@/api/types";

afterEach(() => clearFollows());

/** Core with the captured bundles and profiles kept as lists, and one more block bundle no profile uses. */
function core(extra: Route[] = []) {
  const base = mockApi().fixtures;
  const items = (base["/bundles"] as { items: Rec[] }).items;
  const status = base["/bundles/block-common/status"] as Rec;
  const spare = { ...items.find((b) => b.id === "block-common"), id: "spare", name: "Spare blocks", description: "Blocks kept for a later trial", system: false, feeds: [{ feed: "manual-block" }] };
  const bundles = entityStore("bundles", [...items, spare]);
  const profiles = entityStore("profiles", (base["/profiles"] as { items: Rec[] }).items);
  const api = mockApi([
    ...extra,
    ...bundles.routes,
    ...profiles.routes,
    { path: "/bundles/spare/status", body: { ...status, bundle: "spare", edges: {}, feed_runs: { "manual-block": 7 }, behind_feeds: [] } },
    { path: "/bundles/spare/versions", body: base["/bundles/block-common/versions"] },
    { path: "/bundles/spare/safety-findings", body: base["/bundles/block-common/safety-findings"] },
    { path: "/bundles/allow-common/status", body: { ...status, bundle: "allow-common", purpose: "allow" } },
    { path: "/bundles/allow-common/safety-findings", body: base["/bundles/block-common/safety-findings"] },
  ]);
  return { ...api, bundles, profiles };
}

describe("the bundle collection", () => {
  it("says what each bundle is for, whether it is built, and who uses it", async () => {
    core();
    renderApp("/bundles");
    const table = await screen.findByRole("table", { name: "Bundles" }, T);
    const row = (name: string) => within(table).getByRole("link", { name }).closest("tr")!;
    await waitFor(() => expect(row("Common blocks")).toHaveTextContent("Built"), T);
    expect(row("Common blocks")).toHaveTextContent("Block");
    await waitFor(() => expect(within(row("Common blocks")).getAllByRole("link", { name: "default" })[0]).toHaveAttribute("href", "/profiles/default"), T);
    expect(row("Spare blocks")).toHaveTextContent("No profile: changes no reply");
    expect(row("Spare blocks")).toHaveTextContent("Blocks kept for a later trial");
    expect(row("Lookup exclusions")).toHaveTextContent("Lookup providers' scope");
    expect(row("Common warninglist")).toHaveTextContent("Safety checks");
    expect(row("Common IDS rules")).toHaveTextContent("IDS");
    expect(row("Common IDS rules")).toHaveTextContent("A firewall's IDS");
    expect(screen.getByRole("link", { name: /New bundle/ })).toHaveAttribute("href", "/new/bundle");
  });
});

describe("a bundle's page", () => {
  it("opens the tab an old address named, where that tab's content is now", async () => {
    core();
    const first = renderApp("/bundles/block-common?tab=warnings");
    await waitFor(() => expect(tab(/Safety findings/)).toHaveAttribute("aria-selected", "true"), T);
    first.unmount();
    renderApp("/bundles/block-common?tab=cold");
    await waitFor(() => expect(tab(/Advanced/)).toHaveAttribute("aria-selected", "true"), T);
    expect(await screen.findByText("Blocks an edge missed", undefined, T)).toBeInTheDocument();
  });

  it("keeps a refused Build now on the page with core's reason", async () => {
    const user = userEvent.setup();
    core([{ method: "POST", path: "/bundles/block-common/build", body: () => reply(409, { error: { code: "busy", message: "another build is running" } }) }]);
    renderApp("/bundles/block-common");
    await user.click(await screen.findByRole("button", { name: /Build now/ }, T));
    const refusal = await screen.findByRole("alert", undefined, T);
    expect(refusal).toHaveTextContent("The build was not started.");
    expect(refusal).toHaveTextContent("another build is running");
    await user.click(within(refusal).getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText("The build was not started.")).toBeNull();
  });

  it("offers no build for a reference bundle: core reads it where it is used", async () => {
    core([{ path: "/bundles/warn-common/status", body: { ...(mockApi().fixtures["/bundles/block-common/status"] as Rec), bundle: "warn-common", purpose: "reference" } }]);
    renderApp("/bundles/warn-common");
    await screen.findByRole("tablist", { name: "Bundle" }, T);
    expect(screen.queryByRole("button", { name: /Build now/ })).toBeNull();
  });

  it("says in words how the bundle decides a name, and which rule of which feed decides", async () => {
    const user = userEvent.setup();
    const { calls } = core([
      {
        path: "/bundles/block-common/explain",
        body: { bundle: "block-common", name: "ads.example", outcome: "block", step: null, feed_runs: { "manual-block": 7 }, built: "same", matches: [{ feed: "manual-block", rule: "||ads.example^", line: 3, role: "decisive", level: null }] },
      },
    ]);
    renderApp("/bundles/block-common");
    const form = await screen.findByRole("form", { name: "Find a name in this bundle" }, T);
    await user.type(within(form).getByLabelText("Name or address"), "ads.example");
    await user.type(within(form).getByLabelText("Device address (optional)"), "192.168.1.20");
    await user.click(within(form).getByRole("button", { name: /Find/ }));
    expect(await screen.findByText("This bundle's rules block it", undefined, T)).toBeInTheDocument();
    const matches = screen.getByRole("list", { name: "Matching rules" });
    expect(matches).toHaveTextContent("Decides");
    expect(matches).toHaveTextContent("||ads.example^");
    expect(within(matches).getByRole("link", { name: "manual-block" })).toHaveAttribute("href", "/feeds/manual-block");
    expect(calls.find((c) => c.path === "/bundles/block-common/explain")?.query.get("name")).toBe("ads.example");
    expect(calls.find((c) => c.path === "/bundles/block-common/explain")?.query.get("source_addr")).toBe("192.168.1.20");
  });

  it("starts a trial of a block bundle on a profile, keeps the outcome, and links to the trial", async () => {
    const user = userEvent.setup();
    const { calls, profiles } = core();
    renderApp("/bundles/spare");
    await screen.findByRole("combobox", { name: "Profile" }, T);
    const list = await optionsOf(user, "Profile");
    await user.click(within(list).getByRole("option", { name: /default/ }));
    await user.click(screen.getByRole("button", { name: "Start a trial" }));
    expect(await screen.findByText(/Trial started on default/, undefined, T)).toBeInTheDocument();
    expect(profiles.get("default")?.trial_bundles).toEqual(["spare"]);
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["PUT /profiles/default"]);
    expect(screen.getByRole("link", { name: /Open the trial's results on default/ })).toHaveAttribute("href", "/profiles/default/trials/spare");
  });

  it("offers no trial for a bundle that does not block", async () => {
    core();
    renderApp("/bundles/allow-common");
    await screen.findByText("Find a name in this bundle", undefined, T);
    expect(screen.queryByText("Try it on a profile first")).toBeNull();
  });
});

describe("a bundle's settings", () => {
  it("shows the bundle's description on its page and saves a new one with its name (#315)", async () => {
    const user = userEvent.setup();
    const { calls, bundles } = core();
    renderApp("/bundles/spare/settings");
    await screen.findByRole("form", { name: "Edit bundle" }, T);
    expect(screen.getAllByText("Blocks kept for a later trial").length).toBeGreaterThan(0);
    const box = screen.getByLabelText("Description");
    expect(box).toHaveValue("Blocks kept for a later trial");
    await user.clear(box);
    await user.type(box, "Ads seen on the TV");
    await user.click(screen.getByRole("button", { name: "Save bundle" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(bundles.get("spare")).toMatchObject({ name: "Spare blocks", description: "Ads seen on the TV" });
  });

  it("shows only what applies to the bundle's purpose", async () => {
    core();
    const first = renderApp("/bundles/allow-common/settings");
    await screen.findByRole("form", { name: "Edit bundle" }, T);
    expect(screen.getByText("How each feed is taken")).toBeInTheDocument();
    expect(screen.queryByText(/entries live on an edge/)).toBeNull();
    expect(screen.getByRole("switch", { name: "Generated Suricata ruleset" })).toBeInTheDocument();
    first.unmount();
    const second = renderApp("/bundles/warn-common/settings");
    await screen.findByRole("form", { name: "Edit bundle" }, T);
    expect(screen.queryByRole("switch", { name: "Generated Suricata ruleset" })).toBeNull();
    second.unmount();
    renderApp("/bundles/block-common/settings");
    await screen.findByRole("form", { name: "Edit bundle" }, T);
    expect(screen.getByLabelText("Where manual-block's entries live on an edge")).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Generated Suricata ruleset" })).toBeInTheDocument();
  });

  it("saves the generated Suricata ruleset toggle and shows its archive link and counts on Overview", async () => {
    const user = userEvent.setup();
    const baseStatus = mockApi().fixtures["/bundles/block-common/status"] as Rec;
    const { calls, bundles } = core([
      {
        path: "/bundles/spare/status",
        body: {
          ...baseStatus,
          bundle: "spare",
          edges: {},
          feed_runs: { "manual-block": 7 },
          suricata_rules_file: "/lists/spare.suricata.tar.gz",
          suricata_rules_stats: {
            exact_domains: 2,
            subs_domains: 10,
            subs_only_domains: 1,
            ipv4_cidrs: 4,
            ipv6_cidrs: 1,
            rules: 14,
            base_sid: 1_000_000,
            end_sid: 1_000_999,
            narrowed_subtrees: 0,
            omitted_rich: 0,
            omitted_rich_ips: 0,
            omitted_patterns: 0,
            omitted_by_pattern: 0,
            omitted_ip_runs: 0,
            omitted_ip_cidrs: 0,
          },
        },
      },
    ]);
    const first = renderApp("/bundles/spare/settings");
    await screen.findByRole("form", { name: "Edit bundle" }, T);
    const toggle = screen.getByRole("switch", { name: "Generated Suricata ruleset" });
    expect(toggle).toHaveAttribute("aria-checked", "false");
    await user.click(toggle);
    await user.click(screen.getByRole("button", { name: "Save bundle" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(bundles.get("spare")).toMatchObject({ suricata_rules: true });
    first.unmount();

    // Switching purpose away from block/allow clears `suricata_rules` so the hidden field does not
    // cause a core validation refusal.
    const second = renderApp("/bundles/spare/settings");
    await screen.findByRole("form", { name: "Edit bundle" }, T);
    const purposes = await optionsOf(user, "Purpose");
    await user.click(within(purposes).getByRole("option", { name: /Reference/i }));
    expect(screen.queryByRole("switch", { name: "Generated Suricata ruleset" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Save bundle" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    expect(bundles.get("spare")).toMatchObject({ purpose: "reference", suricata_rules: false });
    second.unmount();

    // Restore block purpose for overview rendering check.
    bundles.elsewhere("spare", (b) => ({ ...b, purpose: "block", suricata_rules: true }));
    renderApp("/bundles/spare");
    expect(await screen.findByRole("button", { name: "Copy the generated Suricata ruleset address of spare" }, T)).toBeInTheDocument();
    expect(screen.getByText(/\/lists\/spare\.suricata\.tar\.gz/)).toBeInTheDocument();
    expect(screen.getByText(/14 rules \(13 domains, 5 IP CIDRs; SIDs 1000000–1000999\)/)).toBeInTheDocument();
  });

  it("submits the consuming profile's DNS name in the bundle query preview", async () => {
    const user = userEvent.setup();
    const { calls, profiles } = core([
      { method: "POST", path: "/preview", body: { name: "ads.example", qtype: "A", source: { address: "192.0.2.20", address_from: "input", mac: null, mac_from: "unknown", last_seen_at: null }, before: { outcome: "allow", policy: { kind: "serving", confirmation: "confirmed", online: true, serving_configuration: "c1", applied_configuration: "c1", evaluated_heads: {}, applied_heads: {}, proposed_feed_runs: {} }, selection: { profile: "default", reason: "named_network" }, winning_rule: null, stages: [], providers: [], response: {}, sample_returned: null, host_mapping_rewrites: false, grants: [], notes: [], unknowns: [] }, after: null } },
    ]);
    profiles.elsewhere("default", (p) => ({ ...p, dns_name: "home-dns" }));
    renderApp("/bundles/block-common/settings");
    await screen.findByRole("form", { name: "Edit bundle" }, T);
    await user.type(screen.getByLabelText("Description"), " updated");
    await user.click(await screen.findByRole("button", { name: "Preview a query" }, T));
    const dialog = await screen.findByRole("dialog", { name: "Preview a query" }, T);
    expect(dialog).toHaveTextContent("Through profile home-dns's own DoH or DoT address");
    const edgeList = await optionsOf(user, "Edge");
    await user.click(within(edgeList).getAllByRole("option")[1]!);
    await user.type(within(dialog).getByLabelText("Device"), "192.0.2.20");
    await user.type(within(dialog).getByLabelText("Name"), "ads.example");
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    await waitFor(() => expect(calls.filter((c) => c.path === "/preview")).toHaveLength(1), T);
    expect(calls.find((c) => c.path === "/preview")?.body).toMatchObject({ profile: "home-dns" });
  });

  it("saves where a feed's entries live, saying who the change reaches first, and marks the tab while unsaved", async () => {
    const user = userEvent.setup();
    const { calls, bundles } = core();
    renderApp("/bundles/block-common/settings");
    await screen.findByRole("form", { name: "Edit bundle" }, T);
    const list = await optionsOf(user, "Where manual-block's entries live on an edge");
    await user.click(within(list).getByRole("option", { name: "On disk" }));
    expect(tab(/Settings/)).toHaveTextContent("Settings · unsaved");
    await waitFor(() => expect(document.querySelector("[data-slot=impact]")).toHaveTextContent("Used by Default: their devices get the change."), T);
    await user.click(screen.getByRole("button", { name: "Save bundle" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect((bundles.get("block-common")?.feeds as Rec[])[0]).toMatchObject({ feed: "manual-block", tier: "cold" });
    await waitFor(() => expect(tab(/Settings/)).toHaveTextContent(/^Settings$/), T);
  });

  it("keeps another tab's own form out of the settings form: a search there saves nothing, and a save from there keeps what the tab shows", async () => {
    const user = userEvent.setup();
    const { calls } = core([
      {
        path: "/bundles/block-common/explain",
        body: { bundle: "block-common", name: "ads.example", outcome: "block", step: null, feed_runs: { "manual-block": 7 }, built: "same", matches: [{ feed: "manual-block", rule: "||ads.example^", line: 3, role: "decisive", level: null }] },
      },
    ]);
    renderApp("/bundles/block-common/settings");
    await screen.findByRole("form", { name: "Edit bundle" }, T);
    const list = await optionsOf(user, "Where manual-block's entries live on an edge");
    await user.click(within(list).getByRole("option", { name: "On disk" }));
    await user.click(tab(/Overview/));
    const find = await screen.findByRole("form", { name: "Find a name in this bundle" }, T);
    // The draft's save bar shows on this tab too; the tab's form is beside it, not inside it.
    expect(screen.getByRole("form", { name: "Edit bundle" })).not.toContainElement(find);
    await user.type(within(find).getByLabelText("Name or address"), "ads.example{Enter}");
    expect(await screen.findByText("This bundle's rules block it", undefined, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    expect(tab(/Settings/)).toHaveTextContent("Settings · unsaved");
    await user.click(screen.getByRole("button", { name: "Save bundle" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    await waitFor(() => expect(tab(/Settings/)).toHaveTextContent(/^Settings$/), T);
    // The tab was not mounted again when the save bar left: its result is still there.
    expect(screen.getByText("This bundle's rules block it")).toBeInTheDocument();
    expect(within(screen.getByRole("form", { name: "Find a name in this bundle" })).getByLabelText("Name or address")).toHaveValue("ads.example");
  });

  it("does not change the bundle's feeds from the Overview while the settings hold a draft, and says why", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/bundles/spare/settings");
    await screen.findByRole("form", { name: "Edit bundle" }, T);
    const list = await optionsOf(user, "Where manual-block's entries live on an edge");
    await user.click(within(list).getByRole("option", { name: "On disk" }));
    await user.click(tab(/^Overview/));
    const feeds = await screen.findByRole("table", { name: "Bundle feeds" }, T);
    expect(document.querySelector("[data-slot=locked-note]")).toHaveTextContent("Save or discard your settings changes first: adding or removing a feed here changes this bundle too.");
    expect(within(feeds).getByRole("button", { name: /^Remove / })).toBeDisabled();
    for (const add of screen.getAllByRole("button", { name: /^Add / })) expect(add).toBeDisabled();
    // Without the draft they work again.
    await user.click(screen.getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(document.querySelector("[data-slot=locked-note]")).toBeNull(), T);
    expect(within(screen.getByRole("table", { name: "Bundle feeds" })).getByRole("button", { name: /^Remove / })).toBeEnabled();
    expect(mutations(calls)).toHaveLength(0);
  });

  it("lets a number that must be set be cleared and typed again: the empty box says so and nothing is put in it", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/bundles/block-common/settings");
    const form = await screen.findByRole("form", { name: "Edit bundle" }, T);
    await user.click(within(form).getByRole("button", { name: /^Size and memory/ }));
    const box = within(form).getByRole("textbox", { name: /^Entries per shard/ });
    await user.clear(box);
    expect(box).toHaveValue("");
    expect(within(form).getByText("Type a number.")).toBeInTheDocument();
    expect(tab(/Settings/)).toHaveTextContent("Settings · unsaved");
    await user.click(screen.getByRole("button", { name: "Save bundle" }));
    expect(await screen.findByText(/Nothing was saved: a field holds text that is not part of the form yet/, undefined, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.type(box, "90");
    expect(box).toHaveValue("90");
    expect(within(form).queryByText("Type a number.")).toBeNull();
  });

  it("counts a number field's text that is not a number as unsaved work, does not save past it, and Discard changes drops it", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/bundles/block-common/settings");
    const form = await screen.findByRole("form", { name: "Edit bundle" }, T);
    await user.click(within(form).getByRole("button", { name: /^Size and memory/ }));
    await user.type(within(form).getByRole("textbox", { name: /^Entries per shard/ }), "x");
    // The value is still the number it was; the text is not, and counts.
    expect(tab(/Settings/)).toHaveTextContent("Settings · unsaved");
    await user.click(screen.getByRole("button", { name: "Save bundle" }));
    expect(await screen.findByText(/Nothing was saved: a field holds text that is not part of the form yet/, undefined, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(tab(/Settings/)).toHaveTextContent(/^Settings$/), T);
  });

  it("takes only the chosen rule types of a feed", async () => {
    const user = userEvent.setup();
    const { bundles } = core();
    renderApp("/bundles/spare/settings");
    await screen.findByRole("form", { name: "Edit bundle" }, T);
    const feed = screen.getByRole("group", { name: "Rule types taken from manual-block" });
    expect(feed).toHaveTextContent("Every type the feed stores.");
    await user.click(within(feed).getByRole("checkbox", { name: "Browser rules" }));
    await user.click(screen.getByRole("button", { name: "Save bundle" }));
    await waitFor(() => expect((bundles.get("spare")?.feeds as Rec[])[0]!.rule_types).toEqual(["dns", "ip"]), T);
  });

  it("sends base_revision when saving bundle settings and keeps editing across an in-flight save", async () => {
    const user = userEvent.setup();
    const rev1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const rev2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const rev3 = "cccccccccccccccccccccccccccccccc";
    let releaseFirst!: () => void;
    const firstGate = new Promise<void>((r) => (releaseFirst = r));
    let firstHeld = false;
    let putCount = 0;
    const { calls, bundles } = core([
      {
        method: "PUT",
        path: "/bundles/spare",
        body: async (c: Call) => {
          putCount++;
          if (putCount === 1) {
            firstHeld = true;
            await firstGate;
          }
          const nextRev = putCount === 1 ? rev2 : rev3;
          const entity = { ...(c.body as Rec), revision: nextRev };
          bundles.elsewhere("spare", () => entity);
          return { id: "spare", entity, warnings: [] };
        },
      },
    ]);
    bundles.elsewhere("spare", (b) => ({ ...b, revision: rev1 }));
    renderApp("/bundles/spare/settings");
    const form = await screen.findByRole("form", { name: "Edit bundle" }, T);
    const name = within(form).getByRole("textbox", { name: /^Name/ });
    await user.clear(name);
    await user.type(name, "Spare 1");
    await user.click(screen.getByRole("button", { name: "Save bundle" }));
    await waitFor(() => expect(firstHeld).toBe(true), T);

    // Type more while the first save is in flight; when it lands with a new revision,
    // the form must not report a false "changed elsewhere" conflict.
    await user.type(name, "2");
    releaseFirst();
    await waitFor(() => expect(bundles.get("spare")?.revision).toBe(rev2), T);
    // Let the post-save refetch settle.
    await waitFor(() => expect(screen.getByRole("button", { name: "Save bundle" })).toBeEnabled(), T);
    expect(screen.queryByText(/changed elsewhere/i)).toBeNull();

    // The follow-up save uses the revision from the first save's refetch.
    await user.click(screen.getByRole("button", { name: "Save bundle" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    expect(mutations(calls)[0]!.query.get("base_revision")).toBe(rev1);
    expect(mutations(calls)[1]!.query.get("base_revision")).toBe(rev2);
    expect(mutations(calls)[1]!.body).toMatchObject({ name: "Spare 12" });
  });

  it("does not offer to delete a system bundle, nor one a profile still names, and says where to change that", async () => {
    const { calls, profiles } = core();
    profiles.elsewhere("default", (p) => ({ ...p, block: ["block-common", "spare"] }));
    const first = renderApp("/bundles/block-common/settings");
    expect(await screen.findByText(/a system bundle cannot be deleted/, undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Delete bundle/ })).toBeNull();
    first.unmount();
    renderApp("/bundles/spare/settings");
    // Core validates the whole configuration after a delete: a profile naming a bundle that is gone is refused.
    const why = await screen.findByText(/Core refuses to delete a bundle that something still names/, undefined, T);
    const panel = why.closest("section") ?? why.parentElement!.parentElement!;
    expect(within(panel).getByRole("link", { name: "Default" })).toHaveAttribute("href", "/profiles/default/settings/block");
    expect(panel).toHaveTextContent("Profile Default blocks with it.");
    expect(screen.queryByRole("button", { name: /Delete bundle/ })).toBeNull();
    expect(mutations(calls)).toHaveLength(0);
  });

  it("deletes a bundle nothing names after a confirmation that says what is removed, and returns to the collection", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/bundles/spare/settings");
    expect(await screen.findByText(/Nothing names this bundle, so core accepts deleting it/, undefined, T)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Delete bundle/ }));
    const dialog = await screen.findByRole("alertdialog");
    await user.click(within(dialog).getByRole("button", { name: "Delete bundle" }));
    await waitFor(() => expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /bundles/spare"]), T);
    expect(await screen.findByRole("heading", { name: "Bundles" }, T)).toBeInTheDocument();
  });
});

describe("a new bundle", () => {
  it("takes its id from the name, starts with the purpose the link named, and opens its page", async () => {
    const user = userEvent.setup();
    const { calls, bundles } = core([
      { path: "/bundles/kids-allow/status", body: { ...(mockApi().fixtures["/bundles/block-common/status"] as Rec), bundle: "kids-allow", purpose: "allow", status: "never", built_at: null, head: null } },
      { path: "/bundles/kids-allow/safety-findings", body: mockApi().fixtures["/bundles/block-common/safety-findings"] },
    ]);
    renderApp("/new/bundle?purpose=allow");
    const form = await screen.findByRole("form", { name: "New bundle" }, T);
    expect(within(form).getByRole("combobox", { name: "Purpose" })).toHaveTextContent("Allow");
    await user.type(within(form).getByLabelText("Name"), "Kids allow");
    expect(within(form).getByLabelText("Id")).toHaveValue("kids-allow");
    await user.click(within(form).getByRole("button", { name: "Create bundle" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(bundles.get("kids-allow")).toMatchObject({ id: "kids-allow", name: "Kids allow", purpose: "allow", feeds: [] });
    expect(await screen.findByRole("tablist", { name: "Bundle" }, T)).toBeInTheDocument();
  });

  it("asks before leaving with a draft: Keep editing keeps it, Discard leaves; a clean form leaves at once", async () => {
    const user = userEvent.setup();
    core();
    const { router } = renderApp("/new/bundle");
    const name = async () => within(await screen.findByRole("form", { name: "New bundle" }, T)).getByLabelText("Name");
    await user.type(await name(), "Mine");
    const crumb = () => within(screen.getByRole("navigation", { name: "Breadcrumb" })).getByRole("link", { name: "Bundles" });
    await user.click(crumb());
    const ask = await screen.findByRole("alertdialog", { name: "Discard your changes?" }, T);
    await user.click(within(ask).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull(), T);
    expect(await name()).toHaveValue("Mine");
    await user.click(crumb());
    await user.click(within(await screen.findByRole("alertdialog", { name: "Discard your changes?" }, T)).getByRole("button", { name: "Discard" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/bundles"), T);
    // Clean: no question.
    await user.click(await screen.findByRole("link", { name: /New bundle/ }, T));
    expect(await name()).toHaveValue("");
    await user.click(crumb());
    await waitFor(() => expect(router.state.location.pathname).toBe("/bundles"), T);
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("refuses an id another bundle has before sending", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/new/bundle");
    const form = await screen.findByRole("form", { name: "New bundle" }, T);
    await user.type(within(form).getByLabelText("Name"), "Spare");
    await user.click(within(form).getByRole("button", { name: "Create bundle" }));
    expect(await screen.findByText("Another bundle already has this id.", undefined, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
  });
});

describe("safety checks", () => {
  const w = (over: Partial<ReferenceSafetyFindings>): ReferenceSafetyFindings => ({ bundle: "warn-common", name: "Common warninglist", feeds: ["manual-warn"], checked_feeds: [], open_findings: 0, ...over });
  const feed = (id: string) => ({ id }) as FeedDef;
  const bundle = (id: string, purpose: string, feeds: string[]) => ({ id, purpose, feeds: feeds.map((f) => ({ feed: f })) }) as BundleDef;

  it("works out which feeds are left unchecked from the configuration", () => {
    const c = coverage([w({ checked_feeds: ["sec", "idle"] })], [feed("sec"), feed("ads"), feed("idle"), feed("allowed")], [bundle("b", "block", ["sec", "ads"]), bundle("a", "allow", ["allowed"])]);
    // "ads" blocks and names no reference bundle; "idle" names one but blocks nowhere.
    expect(c).toEqual({ unchecked: ["ads"], idle: ["idle"] });
    expect(inOrder([w({ bundle: "b-ref" }), w({ bundle: "a-ref" }), w({})]).map((x) => x.bundle)).toEqual(["warn-common", "a-ref", "b-ref"]);
  });

  const check = (over: Partial<SafetyCheck>): SafetyCheck => ({ bundle: "block-common", reference: "warn-common", kind: "warn", state: "checked", feeds: ["manual-block"], limit: 2_000_000, names: 120, checked_at: "2026-11-23T00:00:00Z", pending: null, reason: null, over: null, ...over });

  it("lists findings with what each means, whether each check ran, and what is not checked", async () => {
    const finding = { id: 1, kind: "warn", value: "login.example", raw: "||login.example^", feed: "manual-block", bundle: "block-common", by_feed: "manual-warn", by_bundle: "warn-common", first_seen: "2026-11-23T00:00:00Z", last_seen: "2026-11-23T00:00:00Z", status: "open" };
    const status = mockApi().fixtures["/bundles/block-common/status"] as Rec;
    core([
      { path: "/safety-findings", body: [w({ open_findings: 1 })] },
      { path: "/bundles/warn-common/safety-findings", body: { alerts: [], counts: { warn: 1, allow: 0, complete: true }, findings: { items: [finding], next_cursor: null } } },
      {
        path: "/bundles/warn-common/status",
        body: {
          ...status,
          bundle: "warn-common",
          purpose: "reference",
          edges: {},
          safety_checks: [check({}), check({ bundle: "spare", state: "skipped", reason: "reference_too_large", over: "names", names: 2_000_001, checked_at: "2026-11-23T01:00:00Z" }), check({ bundle: "kids", state: "pending", pending: "build_waiting", names: null, checked_at: null })],
        },
      },
    ]);
    renderApp("/safety-checks");
    expect(await screen.findByRole("heading", { name: "Safety checks" }, T)).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Findings against warn-common" }, T);
    expect(table).toHaveTextContent("login.example");
    expect(table).toHaveTextContent("Also on a reference list: still blocks");
    expect(within(table).getAllByRole("link", { name: "block-common" })[0]).toHaveAttribute("href", "/bundles/block-common");
    expect(screen.getByText(/No feed names it for its safety check, so it finds nothing/)).toBeInTheDocument();
    const cover = (await screen.findByText("These feeds block, and are compared with no reference bundle:", undefined, T)).closest("[data-slot=panel], section, div.space-y-3")!;
    expect(within(cover as HTMLElement).getByRole("link", { name: /manual-block/ })).toHaveAttribute("href", "/feeds/manual-block");
    // Whether each check ran, so "no findings" reads beside "checked" (A-42).
    const checks = await screen.findByText("Compared with the 120 names the reference bundle held.", undefined, T);
    const list = checks.closest("[data-slot=safety-checks]") as HTMLElement;
    const row = (bundle: string) => within(list).getByRole("link", { name: bundle }).closest("li")!;
    expect(row("block-common")).toHaveTextContent("Checked");
    expect(row("spare")).toHaveTextContent("Not compared");
    expect(row("spare")).toHaveTextContent("Skipped: the reference bundle held more than 2,000,000 names (2,000,001 read when it passed the limit), so it was not loaded. No finding is recorded for this pair.");
    expect(row("kids")).toHaveTextContent("Waiting");
    expect(row("kids")).toHaveTextContent("The block bundle's build, which checks what it changes, runs or waits; nothing from this check is recorded yet.");
    expect(screen.queryByText(/API-NEEDS/)).toBeNull();
    expect(screen.getByRole("link", { name: /Overrides of.*allow-common/ })).toHaveAttribute("href", "/bundles/allow-common/findings");
  });

  it("counts a block bundle's findings by kind and narrows them by kind on core's side", async () => {
    const finding = (id: number, kind: string) => ({ id, kind, value: `${kind}.example`, raw: `||${kind}.example^`, feed: "manual-block", bundle: "block-common", by_feed: "x", by_bundle: kind === "warn" ? "warn-common" : "allow-common", first_seen: "2026-11-23T00:00:00Z", last_seen: "2026-11-23T00:00:00Z", status: "open" });
    const { calls } = core([
      {
        path: "/bundles/block-common/safety-findings",
        body: (c: Call) => {
          const kind = c.query.get("kind");
          return { alerts: [], counts: { warn: 3, allow: 2, complete: true }, findings: { items: kind ? [finding(kind === "warn" ? 1 : 2, kind)] : [finding(1, "warn"), finding(2, "allow")], next_cursor: null } };
        },
      },
    ]);
    const user = userEvent.setup();
    renderApp("/bundles/block-common/findings");
    const all = await screen.findByRole("button", { name: "All (5)" }, T);
    expect(all).toHaveAttribute("aria-pressed", "true");
    await user.click(screen.getByRole("button", { name: "Overridden by an allow bundle (2)" }));
    const table = await screen.findByRole("table", { name: "Entries of this bundle with a safety finding" }, T);
    await waitFor(() => expect(table).not.toHaveTextContent("warn.example"), T);
    expect(table).toHaveTextContent("allow.example");
    expect(calls.some((c) => c.path === "/bundles/block-common/safety-findings" && c.query.get("kind") === "allow")).toBe(true);
    await user.click(screen.getByRole("button", { name: "Also on a reference list (3)" }));
    await waitFor(() => expect(screen.getByRole("table", { name: "Entries of this bundle with a safety finding" })).toHaveTextContent("warn.example"), T);
    const referenceTable = screen.getByRole("table", { name: "Entries of this bundle with a safety finding" });
    expect(within(referenceTable).getByRole("link", { name: "warn-common" })).toHaveAttribute("href", "/bundles/warn-common");
    expect(calls.some((c) => c.path === "/bundles/block-common/safety-findings" && c.query.get("kind") === "warn")).toBe(true);
    // The block bundle in no safety check says so beside its findings.
    expect(await screen.findByText("No reference or allow bundle concerns this bundle's feeds, so no check compares them.", undefined, T)).toBeInTheDocument();
  });

  it("says on an allow bundle that its findings mean entries that do not block, and where they come from", async () => {
    const finding = { id: 2, kind: "allow", value: "cdn.example", raw: "||cdn.example^", feed: "manual-block", bundle: "block-common", by_feed: "allow-feed", by_bundle: "allow-common", first_seen: "2026-11-23T00:00:00Z", last_seen: "2026-11-23T00:00:00Z", status: "open" };
    core([{ path: "/bundles/allow-common/safety-findings", body: { alerts: [], findings: { items: [finding], next_cursor: null } } }]);
    renderApp("/bundles/allow-common/findings");
    const table = await screen.findByRole("table", { name: "Block entries this bundle overrides" }, T);
    expect(table).toHaveTextContent("Overridden by an allow bundle: does not block where both are used");
    expect(screen.getByText(/Only this bundle's feeds that come from a feed provider are compared/)).toBeInTheDocument();
  });
});
