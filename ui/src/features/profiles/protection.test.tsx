// A profile's Protection tab (DESIGN §9 journey 5): the lists a profile blocks and allows with,
// its trials and its lookup providers, each change staged in the draft and said in words before
// Save.
import { afterEach, describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderApp } from "@/test/render";
import { clearFollows } from "@/features/rollout/follow";
import { BUNDLE_STATUS, KIDS, Q9, T, core, impact, optionsOf, page, profileChange, puts, trialMetric } from "./testing";

afterEach(() => clearFollows());

const group = (name: string) => screen.getByRole("group", { name });

describe("protection lists", () => {
  it("names each list's controls by the list and the row they act on", async () => {
    core();
    renderApp("/profiles/kids?tab=protection");
    expect(await screen.findByRole("combobox", { name: "Add a block bundle (Block bundles)" }, T)).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Start a trial of a block bundle (Bundles on trial)" })).toBeInTheDocument();
    expect(within(group("Block bundles")).getByRole("button", { name: "Remove block-common from Block bundles" })).toBeInTheDocument();
    expect(within(group("Allow bundles")).getByRole("button", { name: "Remove allow-common from Allow bundles" })).toBeInTheDocument();
    // Removing a trial is stopping it.
    expect(within(group("Bundles on trial")).getByRole("button", { name: "Stop trial of block-new" })).toBeInTheDocument();
    // A bundle on trial is not offered as a block bundle: Enforce is the way.
    const options = await optionsOf(userEvent.setup(), "Add a block bundle (Block bundles)");
    expect(within(options).getByRole("option", { name: "block-new (on trial here: use Enforce)" })).toHaveAttribute("aria-disabled", "true");
    expect(within(options).queryByRole("option", { name: /allow-common|warn-common/ })).toBeNull();
  });

  it("keeps the focus on a moved row, announces its place once, and says what the order changes", async () => {
    const user = userEvent.setup();
    core([{ ...KIDS, block: ["block-common", "block-extra", "block-new"], trial_bundles: [] }]);
    renderApp("/profiles/kids?tab=protection");
    const up = await screen.findByRole("button", { name: "Move block-new up" }, T);
    up.focus();
    await user.keyboard("{Enter}");
    expect(within(group("Block bundles")).getByRole("status")).toHaveTextContent("block-new is now 2 of 3.");
    expect(screen.getByRole("button", { name: "Move block-new up" })).toHaveFocus();
    await user.keyboard("{Enter}");
    expect(within(group("Block bundles")).getByRole("status")).toHaveTextContent("block-new is now 1 of 3.");
    // At the top its Up button is off: the row keeps the focus on its other button.
    expect(screen.getByRole("button", { name: "Move block-new up" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Move block-new down" })).toHaveFocus();
    expect(within(group("Block bundles")).getAllByRole("listitem").map((li) => within(li).getAllByRole("link")[0]!.textContent)).toEqual(["block-new", "block-common", "block-extra"]);
    expect(impact()).toHaveTextContent("Block bundles are checked in a new order. The first that blocks or rewrites a name decides the reply, so this matters only for names several of them match.");
  });

  it("after a row is removed puts the focus on the next row, else the previous one, else the add control", async () => {
    const user = userEvent.setup();
    core([{ ...KIDS, block: ["block-common", "block-extra", "block-new"], trial_bundles: [] }]);
    renderApp("/profiles/kids?tab=protection");
    const remove = (id: string) => screen.getByRole("button", { name: `Remove ${id} from Block bundles` });
    (await screen.findByRole("button", { name: "Remove block-extra from Block bundles" }, T)).focus();
    await user.keyboard("{Enter}");
    // The row went, and the focus with it: the next row's Remove has it, so Enter removes on.
    expect(remove("block-new")).toHaveFocus();
    expect(within(group("Block bundles")).getByRole("status")).toHaveTextContent("block-extra is no longer in Block bundles.");
    await user.keyboard("{Enter}");
    // Nothing follows the last row: the one before it.
    expect(remove("block-common")).toHaveFocus();
    await user.keyboard("{Enter}");
    // The list is empty: the control that adds to it.
    expect(within(group("Block bundles")).queryAllByRole("listitem")).toHaveLength(0);
    expect(screen.getByRole("combobox", { name: "Add a block bundle (Block bundles)" })).toHaveFocus();
  });

  it("keeps the focus in the trial list after Enforce and after Stop trial", async () => {
    const user = userEvent.setup();
    core([{ ...KIDS, block: ["block-common"], trial_bundles: ["block-new", "block-extra"] }]);
    renderApp("/profiles/kids?tab=protection");
    (await screen.findByRole("button", { name: "Enforce block-new" }, T)).focus();
    await user.keyboard("{Enter}");
    // The bundle left the trial list for the block list: the next trial's Enforce has the focus.
    expect(within(group("Block bundles")).getByRole("link", { name: "block-new" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Enforce block-extra" })).toHaveFocus();
    screen.getByRole("button", { name: "Stop trial of block-extra" }).focus();
    await user.keyboard("{Enter}");
    expect(within(group("Bundles on trial")).queryAllByRole("listitem")).toHaveLength(0);
    expect(screen.getByRole("combobox", { name: "Start a trial of a block bundle (Bundles on trial)" })).toHaveFocus();
    // Adding makes the add control anew: the new one has the focus, for the next entry.
    await user.click(within(await optionsOf(user, "Start a trial of a block bundle (Bundles on trial)")).getByRole("option", { name: "block-extra" }));
    expect(within(group("Bundles on trial")).getAllByRole("listitem")).toHaveLength(1);
    await waitFor(() => expect(screen.getByRole("combobox", { name: "Start a trial of a block bundle (Bundles on trial)" })).toHaveFocus(), T);
  });

  it("offers a trial only of bundles core accepts, with the reason for the others", async () => {
    const user = userEvent.setup();
    core();
    renderApp("/profiles/kids?tab=protection");
    await screen.findByRole("combobox", { name: "Start a trial of a block bundle (Bundles on trial)" }, T);
    const options = await optionsOf(user, "Start a trial of a block bundle (Bundles on trial)");
    expect(within(options).getByRole("option", { name: "block-common (already blocks for this profile)" })).toHaveAttribute("aria-disabled", "true");
    // Only block bundles can be tried.
    expect(within(options).queryByRole("option", { name: /allow-common|warn-common|lookup-exclude/ })).toBeNull();
    await user.click(within(options).getByRole("option", { name: "block-extra" }));
    const row = within(group("Bundles on trial")).getByRole("link", { name: "block-extra" }).closest("li")!;
    expect(row).toHaveTextContent("Observing");
    expect(row).toHaveTextContent("Starts when the profile is saved. Queries from before then are not checked.");
    // The findings that need no traffic are one step away before the trial starts (#129).
    expect(within(row).getByRole("link", { name: "List safety check findings" })).toHaveAttribute("href", "/bundles/block-extra?tab=findings");
    expect(within(row).queryByRole("link", { name: "Trial results" })).toBeNull();
    expect(impact()).toHaveTextContent("Starts a trial of block-extra: core counts what it would have blocked from then on. No reply changes.");
  });

  it("says when a trial started and what it has counted, with the way to its results", async () => {
    core(undefined, [
      { method: "GET", path: "/config-changes", body: page([profileChange(31, "2026-11-20T08:15:00Z", "kids", { trial_bundles: { before: [], after: ["block-new"] } })]) },
      { method: "GET", path: "/metrics", body: trialMetric("kids", "block-new", [3, 4]) },
      { method: "GET", path: "/bundle-status", body: [...BUNDLE_STATUS, { ...BUNDLE_STATUS[1], bundle: "block-new" }] },
    ]);
    renderApp("/profiles/kids?tab=protection");
    const row = (await screen.findByRole("button", { name: "Enforce block-new" }, T)).closest("li")!;
    await waitFor(() => expect(row).toHaveTextContent(/On trial since .*2026.*\. Would have blocked 7 queries in the last 24 hours\./), T);
    expect(within(row).getByRole("link", { name: "Trial results" })).toHaveAttribute("href", "/profiles/kids/trials/block-new");
  });

  it("does not show a count for a trial whose bundle has no built version, nor a start the journal does not hold", async () => {
    core(undefined, [{ method: "GET", path: "/bundle-status", body: [...BUNDLE_STATUS, { ...BUNDLE_STATUS[1], bundle: "block-new", head: null, built_at: null }] }]);
    renderApp("/profiles/kids?tab=protection");
    const row = (await screen.findByRole("button", { name: "Enforce block-new" }, T)).closest("li")!;
    await waitFor(() => expect(row).toHaveTextContent("Waiting for the bundle's first build: nothing is checked against it until it has one."), T);
    await waitFor(() => expect(row).toHaveTextContent("Start not known (it is not among the profile's last 200 recorded changes)"), T);
    expect(row).not.toHaveTextContent(/Would have blocked|Nothing counted/);
  });

  it("warns that a trial sees only what the profile logs", async () => {
    core([{ ...KIDS, query_log: "blocked_and_problems" }]);
    renderApp("/profiles/kids?tab=protection");
    await screen.findByRole("button", { name: "Enforce block-new" }, T);
    expect(screen.getByText(/This profile now logs only blocked and problem queries/)).toBeInTheDocument();
  });

  it("attaches a lookup provider, says whether it can block, and saves it as core reads it", async () => {
    const user = userEvent.setup();
    const { calls } = core(undefined, [{ method: "GET", path: "/lookup-providers", body: page([Q9]) }]);
    renderApp("/profiles/kids?tab=protection");
    await screen.findByRole("combobox", { name: "Attach a lookup provider (Lookup providers)" }, T);
    // With no lookup asked before answering, its time budget has nothing to apply to.
    expect(screen.queryByLabelText("Lookup time budget")).toBeNull();
    await user.click(within(await optionsOf(user, "Attach a lookup provider (Lookup providers)")).getByRole("option", { name: "q9" }));
    const row = document.querySelector("[data-slot=attachment]") as HTMLElement;
    expect(row).toHaveTextContent("Enforcing");
    expect(row).toHaveTextContent("Asked about A, AAAA, HTTPS, CNAME queries, for every name, except names in lookup-exclude, allow-common.");
    expect(impact()).toHaveTextContent("Asks q9 before answering: it can block.");

    // The budget shows where its value comes from, and Reset writes the default back.
    const budget = screen.getByLabelText("Lookup time budget");
    expect(budget).toHaveValue(150);
    const setting = budget.closest("[data-slot=field]") as HTMLElement;
    expect(within(setting).getByText("Default")).toBeInTheDocument();
    await user.clear(budget);
    await user.type(budget, "250");
    expect(within(setting).getByText("Set here")).toBeInTheDocument();
    expect(setting).toHaveTextContent("Default would be 150 ms.");

    // Asked after answering it only observes, and the budget no longer applies.
    await user.click(within(await optionsOf(user, "When q9 is asked")).getByRole("option", { name: "After answering: alerts only" }));
    expect(row).toHaveTextContent("Observing");
    expect(screen.queryByLabelText("Lookup time budget")).toBeNull();
    expect(impact()).toHaveTextContent("Asks q9 after answering: it can raise an alert, not block.");
    await user.click(within(await optionsOf(user, "When q9 is asked")).getByRole("option", { name: "Before answering: can block" }));
    expect(screen.getByLabelText("Lookup time budget")).toHaveValue(250);

    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    const body = puts(calls)[0]!.body as Record<string, unknown>;
    expect(body).toMatchObject({ before_answer_budget_ms: 250, lookup_providers: [{ provider: "q9", timing: "before_answer", include_bundles: [], exclude_bundles: [] }] });
    // Core's current fields, none of the names an older UI wrote.
    for (const legacy of ["lookups", "lookup_budget_ms", "alert_providers"]) expect(body).not.toHaveProperty(legacy);
  });

  it("shows the DNSSEC validator's profile as filtering nothing by design, with nothing to add", async () => {
    core();
    renderApp("/profiles/dnssec-validator?tab=protection");
    expect(await screen.findByText(/It has to see answers as the upstream gives them/, undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: /Add a block bundle/ })).toBeNull();
  });
});
