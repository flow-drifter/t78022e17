// Feeds as rebuilt (DESIGN §11 area 3, journey 4): the collection says each feed's state and
// use; a feed's page leads with what its kind is for; a held or rejected update says what the
// feed uses meanwhile, what Picket does next and what the reader can do, without promising a
// time core does not report; settings show only what applies; a change that replaces entries
// asks first; a feed leaves its bundles when deleted; importing into a new list is a page.
// The editor's own behaviour stays covered where it was (pages/core-followups, review-fixes*).
import { afterEach, describe, expect, it } from "vitest";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearFollows } from "@/features/rollout/follow";
import { contractViolations } from "@/test/contract";
import { T, entityStore, optionsOf, page, tab, type Rec } from "@/test/helpers";
import { mockApi, mutations, reply, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import type { BundleDef, FeedDef, FeedStatus, RunRow } from "@/api/types";
import { withFeeds } from "@/features/lists/add-to-bundle";
import { feedUses } from "@/features/lists/delete";
import { changeAllowance, checkedAgainst, effectivePolicy, feedState, gateKind, importIntoQuery, importMismatch, importNewQuery, policyDefault, replacesEntries, resolveUpdate } from "./data";
import { gateSpecs } from "./settings";

afterEach(() => clearFollows());

const base = () => mockApi().fixtures;
const run = (over: Partial<RunRow>): RunRow => ({ ...((base()["/feeds/manual-block/status"] as { latest_run: RunRow }).latest_run), feed_id: "pro", ...over });

/** Core with the captured manual lists and one provider's feed, `pro`, whose status and updates the test sets. */
function core(opts: { status?: Partial<FeedStatus>; runs?: RunRow[]; extra?: Route[] } = {}) {
  const b = base();
  const items = (b["/feeds"] as { items: Rec[] }).items;
  const manual = items.find((f) => f.id === "manual-block")!;
  const pro = { ...manual, id: "pro", name: "HaGeZi PRO", provider: "hagezi", file: "pro.txt", system: false, category: "security", rule_policy: {} };
  const feeds = entityStore("feeds", [...items, pro]);
  const bundles = entityStore("bundles", (b["/bundles"] as { items: Rec[] }).items);
  const runs = opts.runs ?? [];
  const st = { ...(b["/feeds/manual-block/status"] as Rec), feed: "pro", name: "HaGeZi PRO", provider: "hagezi", file: "pro.txt", manual: false, version: null, latest_run: runs[0] ?? null, ...opts.status };
  const api = mockApi([
    ...(opts.extra ?? []),
    ...feeds.routes,
    ...bundles.routes,
    { path: "/feed-status", body: () => page([...(b["/feed-status"] as { items: Rec[] }).items, st]) },
    { path: "/feeds/pro/status", body: () => st },
    { path: "/feeds/pro/runs", body: () => page(runs) },
    {
      path: /^\/feeds\/pro\/runs\/\d+$/,
      refuses: true,
      body: (c: Call) => {
        const r = runs.find((x) => String(x.id) === c.path.split("/").pop());
        return r ? { run: r, policy_drops: [] } : reply(404, { error: { code: "not_found", message: "no such run" } });
      },
    },
    { path: "/feeds/pro/entries", body: b["/feeds/manual-block/entries"] },
    { path: "/feeds/pro/export-size", body: b["/feeds/manual-block/export-size"] },
    { path: "/feeds/pro/schedule", body: b["/feeds/manual-block/schedule"] },
    { path: "/feeds/pro/checks", body: page([]) },
  ]);
  return { ...api, feeds, bundles };
}

const HELD = run({ id: 7, status: "held", gate: "change_ratio", error: "1200 dns changes (+1000 −200) against 1500 entries, over the limit of 750", confirmed_at: null });
const sheet = () => screen.findByRole("dialog", undefined, T);
/** Core's account of held update 7 (`FeedStatus.pending_update`, API-NEEDS A-7). */
const PENDING = {
  run: 7,
  status: "held",
  gate: "change_ratio",
  reason: "1200 dns changes (+1000 −200) against 1500 entries, over the limit of 750",
  since: "2026-11-24T09:00:00Z",
  blob: "b".repeat(64),
  changes: [{ rule_type: "dns", added: 1000, removed: 200, previous: 1500, limit: 750 }],
  next: { kind: "judged_again", ways: ["same_content", "close_download"], earliest: "2026-11-24T10:00:00Z", explanation: "" },
  actions: ["accept", "discard", "check_now"],
  accept: null,
  regate_queued: false,
} as NonNullable<FeedStatus["pending_update"]>;

describe("the feed collection", () => {
  it("saves an edit made as the previous filter reaches the router", async () => {
    core();
    const { router } = renderApp("/feeds");
    const input = await screen.findByRole("textbox", { name: "Filter feeds by name, id or provider" });
    const stop = router.subscribe("onBeforeNavigate", ({ toLocation }) => {
      if (toLocation.href !== "/feeds?q=ha") return;
      stop();
      // The URL now has "ha", while the mounted input can still have the preceding render's handler.
      fireEvent.change(input, { target: { value: "" } });
    });
    fireEvent.change(input, { target: { value: "ha" } });
    await waitFor(() => expect(input).toHaveValue(""));
    await waitFor(() => expect(router.latestLocation.search.q).toBeUndefined());
    expect(await screen.findByRole("link", { name: "HaGeZi PRO" })).toBeInTheDocument();
  });

  it("ignores blur from an abandoned filter when Back restores another view", async () => {
    core();
    const { router } = renderApp("/feeds");
    const input = await screen.findByRole("textbox", { name: "Filter feeds by name, id or provider" });
    await act(() => router.navigate({ to: "/feeds", search: { show: "manual" } }));
    fireEvent.change(input, { target: { value: "ha" } });
    const stop = router.subscribe("onBeforeNavigate", () => {
      stop();
      fireEvent.blur(input);
    });
    await act(async () => { router.history.back(); });
    await waitFor(() => expect(input).toHaveValue(""));
    expect(router.latestLocation.href).toBe("/feeds");
  });

  it.each(["during", "after"] as const)("discards an IME completion %s Back and accepts a new composition", async timing => {
    core();
    const { router } = renderApp("/feeds?q=pro");
    const filter = () => screen.getByRole("textbox", { name: "Filter feeds by name, id or provider" });
    await screen.findByRole("link", { name: "HaGeZi PRO" });
    await act(() => router.navigate({ to: "/feeds", search: { show: "manual" } }));
    const abandoned = filter();
    fireEvent.compositionStart(abandoned);
    fireEvent.input(abandoned, { target: { value: "に" }, isComposing: true });
    const finish = () => {
      fireEvent.compositionEnd(abandoned, { data: "日本", target: { value: "日本" } });
      fireEvent.input(abandoned, { inputType: "insertFromComposition", target: { value: "日本" } });
      fireEvent.blur(abandoned);
    };
    if (timing === "during") {
      const stop = router.subscribe("onBeforeNavigate", () => { stop(); finish(); });
    }
    await act(async () => { router.history.back(); });
    if (timing === "after") finish();
    expect(filter()).toHaveValue("pro");
    expect(router.latestLocation.href).toBe("/feeds?q=pro");
    expect(screen.getByRole("link", { name: "HaGeZi PRO" })).toBeInTheDocument();

    const restored = filter();
    fireEvent.compositionStart(restored);
    fireEvent.input(restored, { target: { value: "東京" }, isComposing: true });
    fireEvent.compositionEnd(restored, { data: "東京" });
    await waitFor(() => expect(router.latestLocation.search.q).toBe("東京"));
    expect(restored).toHaveValue("東京");
  });

  it("says where each feed comes from, its state and which bundles use it; an unused feed says so", async () => {
    core({ status: { failures: 3, failing_since: "2026-11-23T09:00:00Z" } });
    renderApp("/feeds");
    const table = await screen.findByRole("table", { name: "Feeds" }, T);
    const pro = within(table).getByRole("link", { name: "HaGeZi PRO" }).closest("tr")!;
    await waitFor(() => expect(pro).toHaveTextContent("Checks failing"), T);
    expect(pro).toHaveTextContent("3 checks in a row");
    expect(within(pro).getByRole("link", { name: "hagezi" })).toHaveAttribute("href", "/feed-providers/hagezi");
    await waitFor(() => expect(pro).toHaveTextContent("No bundle: unused"), T);
    const block = within(table).getByRole("link", { name: /manual-block|Manual block/i }).closest("tr")!;
    expect(block).toHaveTextContent("Manual list");
    expect(within(block).getByRole("link", { name: "block-common" })).toHaveAttribute("href", "/bundles/block-common");
    // Creating is a page, with the way to start in the address.
    expect(screen.getByRole("link", { name: /New manual list/ })).toHaveAttribute("href", "/new/feed");
    expect(screen.getByRole("link", { name: /Import a list/ })).toHaveAttribute("href", "/new/feed?start=import");
  });

  it("filters to the feeds no bundle takes", async () => {
    const user = userEvent.setup();
    core();
    renderApp("/feeds");
    const table = await screen.findByRole("table", { name: "Feeds" }, T);
    await waitFor(() => expect(table).toHaveTextContent("No bundle: unused"), T);
    await user.click(screen.getByRole("combobox", { name: "Which feeds to show" }));
    await user.click(await screen.findByRole("option", { name: "In no bundle" }));
    await waitFor(() => expect(within(screen.getByRole("table", { name: "Feeds" })).getAllByRole("row")).toHaveLength(2), T);
    expect(screen.getByText("1 of 6 feeds")).toBeInTheDocument();
  });

  it("puts a feed's state in one word, worst first (unit)", () => {
    const st = (over: Partial<FeedStatus>) => ({ failures: 0, pending_update: null, manual_retry_at: null, busy: false, totals: { dns: 1, ip: 0, browser: 0 }, ...over }) as FeedStatus;
    expect(feedState({ enabled: false }, st({ failures: 2 }))).toBe("off");
    expect(feedState({ enabled: true }, st({ failures: 2, pending_update: PENDING }))).toBe("failing");
    expect(feedState({ enabled: true }, st({ pending_update: PENDING, busy: true }))).toBe("held");
    expect(feedState({ enabled: true }, st({ busy: true }))).toBe("busy");
    expect(feedState({ enabled: true }, st({ totals: { dns: 0, ip: 0, browser: 0 } }))).toBe("empty");
    expect(feedState({ enabled: true }, st({}))).toBe("ok");
    expect(feedState({ enabled: true }, undefined)).toBeNull();
  });
});

describe("a feed's page", () => {
  it("leads a manual list with its file and a provider's feed with its overview; settings come before the history tabs", async () => {
    core();
    const first = renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    expect(within(screen.getByRole("tablist", { name: "Feed" })).getAllByRole("tab").map((t) => t.textContent)).toEqual(["File", "Overview", "Entries", "Settings", "Updates", "Advanced"]);
    expect(tab(/^File/)).toHaveAttribute("aria-selected", "true");
    first.unmount();
    renderApp("/feeds/pro");
    expect(await screen.findByRole("heading", { name: "Source and checks" }, T)).toBeInTheDocument();
    expect(within(screen.getByRole("tablist", { name: "Feed" })).getAllByRole("tab").map((t) => t.textContent)).toEqual(["Overview", "Entries", "Settings", "Updates", "Advanced"]);
  });

  it("keeps old addresses working: Runs is Updates, Check history is under Advanced", async () => {
    core({ runs: [run({ id: 3 })] });
    const first = renderApp("/feeds/pro?tab=runs");
    expect(await screen.findByRole("table", { name: "Updates" }, T)).toBeInTheDocument();
    first.unmount();
    renderApp("/feeds/pro?tab=checks");
    expect(await screen.findByRole("heading", { name: "Check history" }, T)).toBeInTheDocument();
    expect(tab(/^Advanced/)).toHaveAttribute("aria-selected", "true");
  });

  it("says a feed in no bundle is used nowhere, and adds it to a bundle with one save and the outcome on the page", async () => {
    const user = userEvent.setup();
    const { calls, bundles } = core();
    renderApp("/feeds/pro");
    expect(await screen.findByText("In no bundle", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/they block nothing, allow nothing, and no safety check runs for them/)).toBeInTheDocument();
    await user.click(screen.getAllByRole("button", { name: /Add to a bundle/ })[0]!);
    const dialog = await sheet();
    await user.click(within(dialog).getByRole("combobox", { name: "Bundle" }));
    await user.click(await screen.findByRole("option", { name: /^Common blocks/ }));
    expect(dialog).toHaveTextContent("This is one change to the bundle.");
    await user.click(within(dialog).getByRole("button", { name: "Add to the bundle" }));
    await waitFor(() => expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["PUT /bundles/block-common"]), T);
    expect((bundles.get("block-common")?.feeds as Rec[]).map((f) => f.feed)).toContain("pro");
    expect(await screen.findByText(/Added 1 feed to the bundle/, undefined, T)).toBeInTheDocument();
  });
});

describe("a held update (journey 4)", () => {
  it("is said on the overview with what the feed uses meanwhile, and opens with why, what happens next and what can be done", async () => {
    const user = userEvent.setup();
    core({ status: { pending_update: PENDING }, runs: [HELD, run({ id: 6 })] });
    renderApp("/feeds/pro");
    const callout = (await screen.findByText("Update 7 is held", undefined, T)).closest("[data-slot=attention]") as HTMLElement;
    expect(callout).toHaveTextContent("The feed keeps the content it had before");
    await user.click(within(callout).getByRole("link", { name: /Why, what happens next and what you can do/ }));
    const detail = await sheet();
    await within(detail).findByText(/Held by the update gate “Change limit”/, undefined, T);
    expect(detail).toHaveTextContent("Core's reason: 1200 dns changes (+1000 −200) against 1500 entries, over the limit of 750.");
    // What happens next by itself: both ways, with the times core reports.
    expect(detail).toHaveTextContent("A check finds the same content at the source about 60 min or more after the update was held");
    expect(detail).toHaveTextContent("A check that only compares the start of the file does not count");
    expect(detail).toHaveTextContent("A newer download that differs from this one by no more than the change limit");
    expect(detail).toHaveTextContent(/Held since .*; it can be confirmed from /);
    // Confirmation is a second judgement, not an acceptance.
    expect(detail).toHaveTextContent("judges this update again by itself, without the change limit");
    expect(detail).toHaveTextContent("It can still be rejected then, by one of the other gates.");
    // What the reader can do.
    expect(within(detail).getByRole("link", { name: "Change the update gates" })).toHaveAttribute("href", "/feeds/pro?tab=settings&step=gates#update-gates");
    expect(within(detail).getByRole("button", { name: "Accept this update" })).toBeEnabled();
    expect(within(detail).getByRole("button", { name: "Discard it" })).toBeEnabled();
    // The times it has are named for what they are.
    expect(detail).toHaveTextContent("Downloaded");
    expect(detail).not.toHaveTextContent(/accepted at/i);
  });

  it("accepts the update reviewed by its content after asking, and says where the accept stands; a rejection says why (A-7)", async () => {
    const user = userEvent.setup();
    const sent: Call[] = [];
    let state = "queued";
    core({
      status: { pending_update: PENDING },
      runs: [HELD],
      extra: [
        {
          method: "POST",
          path: "/feeds/pro/runs/7/accept",
          body: (c: Call) => {
            sent.push(c);
            return { run: 7, state, gate: state === "rejected" ? "entries" : null, reason: state === "rejected" ? "more entries than the feed allows" : null };
          },
        },
      ],
    });
    renderApp("/feeds/pro?tab=updates&update=7");
    const detail = await sheet();
    await user.click(await within(detail).findByRole("button", { name: "Accept this update" }, T));
    const ask = await screen.findByRole("alertdialog", undefined, T);
    expect(ask).toHaveTextContent("Core applies exactly this download, without the change limit. The other update gates still judge it");
    state = "rejected";
    await user.click(within(ask).getByRole("button", { name: "Accept this update" }));
    await waitFor(() => expect(sent).toHaveLength(1), T);
    // The content reviewed, by its hash: a newer download is never accepted unseen.
    expect(sent[0]!.body).toEqual({ blob: PENDING.blob });
    expect(await within(detail).findByText(/The accept ended in a rejection by the update gate/, undefined, T)).toHaveTextContent("more entries than the feed allows");
  });

  it("follows the feed's status once an accept is queued, so an update another gate then rejects can be discarded", async () => {
    const user = userEvent.setup();
    const status = { ...(base()["/feeds/manual-block/status"] as Rec), feed: "pro" };
    let pending: unknown = PENDING;
    core({
      runs: [HELD],
      extra: [
        { path: "/feeds/pro/status", body: () => ({ ...status, pending_update: pending }) },
        {
          method: "POST",
          path: "/feeds/pro/runs/7/accept",
          body: () => {
            pending = { ...PENDING, accept: "running" };
            return { run: 7, state: "queued" };
          },
        },
      ],
    });
    renderApp("/feeds/pro?tab=updates&update=7");
    const detail = await sheet();
    await user.click(await within(detail).findByRole("button", { name: "Accept this update" }, T));
    await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Accept this update" }));
    expect(await within(detail).findByText(/core is applying it now/, undefined, T)).toBeInTheDocument();
    expect(within(detail).getByRole("button", { name: "Discard it" })).toBeDisabled();
    // The accept ends in a rejection that keeps the run's number; no event says core has freed the feed.
    pending = { ...PENDING, status: "rejected", gate: "entries", since: null, actions: ["discard"], last_judged: { how: "rejected", by: "admin", run: 7, gate: "entries", at: "2026-11-24T11:00:00Z" } };
    await waitFor(() => expect(within(detail).getByRole("button", { name: "Discard it" })).toBeEnabled(), T);
    expect(within(detail).queryByText(/core is applying it now/)).toBeNull();
    expect(detail).toHaveTextContent("Last time it was judged again: Judged again (an admin) and rejected by the update gate");
  });

  it("says how a wait ended on the run's row, and that a rejected update is not accepted by hand (A-7)", async () => {
    core({
      status: { pending_update: { ...PENDING, status: "rejected", since: null, actions: ["discard"], next: { kind: "none", ways: [], explanation: "" } } },
      runs: [run({ id: 7, status: "rejected", gate: "entries", error: "too many entries" }), run({ id: 5, status: "held", gate: "change_ratio", resolution: { how: "discarded", by: "admin", run: 5, at: "2026-11-20T10:00:00Z" } })],
    });
    const { router } = renderApp("/feeds/pro?tab=updates&update=7");
    const detail = await sheet();
    expect(await within(detail).findByText(/A rejected update cannot be accepted by hand/, undefined, T)).toBeInTheDocument();
    expect(within(detail).queryByRole("button", { name: "Accept this update" })).toBeNull();
    expect(within(detail).getByRole("button", { name: "Discard it" })).toBeEnabled();
    router.history.push("/feeds/pro?tab=updates&update=5");
    expect(await screen.findByText(/Discarded by an admin; the feed kept the content it had/, undefined, T)).toBeInTheDocument();
  });

  it("follows an old number to the update that came of it (an alert or a link names the number it had while it waited)", async () => {
    core({ runs: [run({ id: 9, status: "accepted", source_run: 7, confirmed_at: "2026-11-23T12:00:00Z" }), run({ id: 6 })] });
    renderApp("/feeds/pro?tab=updates&update=7");
    const detail = await sheet();
    expect(await within(detail).findByText("Update 7 was judged again and is now update 9, shown here.", undefined, T)).toBeInTheDocument();
    expect(detail).toHaveTextContent("Source update");
    expect(detail).toHaveTextContent("Last seen unchanged at the source");
    expect(resolveUpdate([run({ id: 9, source_run: 7 }), run({ id: 6 })], 7)).toMatchObject({ run: { id: 9 }, from: 7 });
    expect(resolveUpdate([run({ id: 6 })], 6)).toMatchObject({ run: { id: 6 }, from: null });
    expect(resolveUpdate([run({ id: 6 })], 5)).toBeNull();
  });

  it("says a number that is no longer kept is gone, and where to look", async () => {
    core({ runs: [run({ id: 6 })] });
    renderApp("/feeds/pro?tab=updates&update=2");
    expect(await screen.findByText("Update 2 is not kept under this number.", undefined, T)).toBeInTheDocument();
  });

  it("does not call an update gone when it could not be read: the failure shows, with Retry", async () => {
    core({ runs: [run({ id: 6 })], extra: [{ path: "/feeds/pro/runs/2", refuses: true, body: () => reply(500, { error: { code: "internal", message: "the store is busy" } }) }] });
    renderApp("/feeds/pro?tab=updates&update=2");
    const detail = await sheet();
    expect(await within(detail).findByText(/the store is busy/, undefined, T)).toBeInTheDocument();
    expect(within(detail).getByRole("button", { name: /Retry|Try again/ })).toBeInTheDocument();
    expect(screen.queryByText("Update 2 is not kept under this number.")).toBeNull();
  });

  it("says the update is being judged again after its gates are changed, as a job that ends accepted, held or rejected", async () => {
    const user = userEvent.setup();
    const { calls } = core({ status: { pending_update: PENDING }, runs: [HELD] });
    renderApp("/feeds/pro?tab=settings&step=gates");
    const form = await screen.findByRole("form", { name: "Edit feed" }, T);
    const limit = within(form).getByLabelText(/^Change limit/);
    await user.clear(limit);
    await user.type(limit, "90");
    expect(form).toHaveTextContent("Core judges the feed's newest held or rejected update again with the new gates");
    await user.click(within(form).getByRole("button", { name: "Save feed" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect((mutations(calls)[0]!.body as FeedDef).update_gates?.max_change_ratio).toBe(0.9);
    await user.click(tab(/^Overview/));
    expect(await screen.findByText("The update that waited is being judged again", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/It ends accepted, held or rejected/)).toBeInTheDocument();
  });
});

describe("a rebuild of a feed's stored entries", () => {
  it("says what the damaged files still gave and how many downloads were read again", async () => {
    const parse = { ...run({}).parse, rebuild: { why: "segment 3: a block's checksum differs", records_expected: 1500, records_read: 1380, entries_before: 1400, entries_read: 1290, downloads: 2, downloads_skipped: 1 } };
    core({ runs: [run({ id: 14, status: "accepted", kind: "rebuild", parse })] });
    renderApp("/feeds/pro?tab=updates&update=14");
    const detail = await sheet();
    await within(detail).findByText("What the rebuild read back", undefined, T);
    expect(detail).toHaveTextContent("Rebuild: The stored entries were damaged on disk");
    expect(detail).toHaveTextContent("1,290 of the feed's 1,400 entries were read back from the damaged files (1,380 of 1,500 stored records), and 2 kept downloads were read again.");
    expect(detail).toHaveTextContent("1 kept download was left out: gone, damaged, or failing a hash check.");
    expect(detail).toHaveTextContent("What was wrong: segment 3: a block's checksum differs");
  });
});

describe("a rejected update, and an update no gate judged", () => {
  it("says a rejected update is not tried again by itself, and offers the gates", async () => {
    core({ runs: [run({ id: 8, status: "rejected", gate: "drop", error: "dns entries down from 1500 to 3 (−99.80 %, at least 99.00 %)" })] });
    renderApp("/feeds/pro?tab=updates&update=8");
    const detail = await sheet();
    await within(detail).findByText(/Rejected by the update gate “Large drop”/, undefined, T);
    expect(detail).toHaveTextContent("A rejected update is not tried again by itself. The next download that differs from it is judged afresh.");
    expect(within(detail).getByRole("link", { name: "Change the update gates" })).toBeInTheDocument();
    expect(detail).toHaveTextContent("which ends accepted, held or rejected");
    expect(detail).not.toHaveTextContent("Accepting or discarding");
  });

  it("words a download a newer one replaced, and an import that went stale, as what they are: no gate, no gate action", async () => {
    core({
      runs: [
        run({ id: 12, status: "rejected", gate: "import_stale", kind: "import", error: "the feed's format or format_options changed after the import was accepted" }),
        run({ id: 11, status: "rejected", gate: "superseded", error: null }),
      ],
    });
    const first = renderApp("/feeds/pro?tab=updates&update=11");
    let detail = await sheet();
    await within(detail).findByText("Replaced by a newer download", undefined, T);
    expect(detail).toHaveTextContent("No gate rejected it, and there is nothing to do.");
    expect(within(detail).queryByRole("link", { name: "Change the update gates" })).toBeNull();
    first.unmount();
    renderApp("/feeds/pro?tab=updates&update=12");
    detail = await sheet();
    await within(detail).findByText("Import out of date", undefined, T);
    expect(detail).toHaveTextContent("This is not one of the feed's update gates");
    expect(within(detail).queryByRole("link", { name: "Change the update gates" })).toBeNull();
    expect([gateKind("superseded"), gateKind("import_dropped"), gateKind("entries"), gateKind(null)]).toEqual(["superseded", "import", "gate", null]);
  });

  it("works out the change limit as core does (unit)", () => {
    expect(changeAllowance({ max_change_ratio: 0.5, min_change_allowance: 100 }, 1500)).toBe(750);
    expect(changeAllowance({ max_change_ratio: 0.5, min_change_allowance: 100 }, 50)).toBe(100);
  });
});

const BACK =
  "Import only merges an export made with the same format and options, so the export can't go back into this feed under the new settings. To use the history again, either change the settings back and merge the export with Import…, or import the export as a new manual feed (Feeds → Import…) and add that feed to the same bundles.";

describe("a feed's settings", () => {
  it("explains how to recover aggregate history before saving only a hostname policy change", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/feeds/pro?tab=settings");
    const form = await screen.findByRole("form", { name: "Edit feed" }, T);
    await user.click(within(form).getByRole("switch", { name: /^Strict hostnames/ }));
    await user.click(within(form).getByRole("button", { name: "Save feed" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Save settings that can replace entries?" }, T);
    expect(dialog).toHaveTextContent("even rules that satisfy the new settings");
    expect(dialog).toHaveTextContent(BACK);
    expect(mutations(calls)).toHaveLength(0);
  });

  it("shows a manual list only the gate that judges a save; a provider's feed has them all", async () => {
    core();
    const first = renderApp("/feeds/manual-block?tab=settings");
    let form = await screen.findByRole("form", { name: "Edit feed" }, T);
    expect(within(form).getByLabelText(/^Unreadable lines/)).toBeInTheDocument();
    expect(within(form).queryByLabelText(/^Change limit/)).toBeNull();
    expect(within(form).queryByLabelText(/^Fewest entries/)).toBeNull();
    first.unmount();
    renderApp("/feeds/pro?tab=settings");
    form = await screen.findByRole("form", { name: "Edit feed" }, T);
    for (const name of [/^Unreadable lines/, /^Change limit/, /^Wait before confirming/, /^Large drop$/, /^Fewest entries/, /^Most entries/]) expect(within(form).getAllByLabelText(name).length).toBeGreaterThan(0);
    const live = (f: Partial<FeedDef>) => gateSpecs(f as FeedDef).filter((s) => !s.applies || s.applies.applies).map((s) => s.path);
    expect(live({ provider: null })).toEqual(["update_gates.max_parse_error_ratio"]);
    expect(live({ provider: "hagezi" })).toHaveLength(8);
  });

  it("offers each kind of rule beyond a plain block with its default, saves a choice, and leaves out what cannot apply", async () => {
    const user = userEvent.setup();
    const { calls, feeds } = core();
    renderApp("/feeds/pro?tab=settings&step=rules");
    const form = await screen.findByRole("form", { name: "Edit feed" }, T);
    // Browser rules are not stored for this feed, so what it would do with browser changes is not asked.
    expect(within(form).getByRole("combobox", { name: /^Browser rules/ })).toHaveTextContent("Not stored");
    expect(within(form).queryByRole("combobox", { name: /^Browser changes/ })).toBeNull();
    const redirects = within(form).getByRole("combobox", { name: /^Redirects/ });
    // Inherited: the default's value, marked Default (#70).
    expect(redirects).toHaveTextContent("Drop");
    await user.click(redirects);
    await user.click(await screen.findByRole("option", { name: "Keep" }));
    expect(form).toHaveTextContent("Core reads the feed's current file again with the new rule handling");
    await user.click(within(form).getByRole("button", { name: "Save feed" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect((feeds.get("pro")?.rule_policy as Rec).redirects).toBe("keep");
  });

  it("asks before a format change replaces the feed's entries, and sends nothing when the answer is no", async () => {
    const user = userEvent.setup();
    const { calls, feeds } = core();
    renderApp("/feeds/pro?tab=settings");
    const form = await screen.findByRole("form", { name: "Edit feed" }, T);
    await user.click(within(form).getByRole("combobox", { name: /^Format/ }));
    await user.click(await screen.findByRole("option", { name: "Hosts" }));
    expect(form).toHaveTextContent("that update's entries replace all the feed has");
    // An export keeps the entries, but cannot be merged back under the new format (#195): the
    // two ways that work are named instead.
    expect(form).toHaveTextContent("Export the feed first to keep them. Export is on the Overview tab.");
    expect(form).toHaveTextContent(BACK);
    expect(form).not.toHaveTextContent("merge them back");
    await user.click(within(form).getByRole("button", { name: "Save feed" }));
    let ask = await screen.findByRole("alertdialog", { name: "Save settings that can replace entries?" }, T);
    expect(ask).toHaveTextContent(BACK);
    expect(ask).toHaveTextContent("If the feed has only accepted imports, saving these settings leaves its imported rules active.");
    await user.click(within(ask).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull(), T);
    expect(mutations(calls)).toHaveLength(0);
    await user.click(within(form).getByRole("button", { name: "Save feed" }));
    ask = await screen.findByRole("alertdialog", { name: "Save settings that can replace entries?" }, T);
    await user.click(within(ask).getByRole("button", { name: "Save format settings" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(feeds.get("pro")?.format).toBe("hosts");
  });

  it("shows the way a plain list's names match when it says none (the name itself), and warns and asks only for another way", async () => {
    const user = userEvent.setup();
    const { calls, feeds } = core();
    feeds.elsewhere("pro", (f) => ({ ...f, format: "plain", format_options: {} }));
    renderApp("/feeds/pro?tab=settings");
    const form = await screen.findByRole("form", { name: "Edit feed" }, T);
    // Names matching exactly is what a plain list does when it does not say: the select shows
    // that, not an empty choice, and choosing it is no change.
    const match = within(form).getByRole("combobox", { name: /^Names match/ });
    expect(match).toHaveTextContent("The name itself");
    expect(match).not.toHaveTextContent("Choose");
    await user.click(match);
    await user.click(await screen.findByRole("option", { name: "The name itself (default)" }));
    expect(form).not.toHaveTextContent("that update's entries replace all the feed has");
    expect(feeds.get("pro")?.format_options).toEqual({});
    // Another way of matching reads the file as other entries.
    await user.click(within(form).getByRole("combobox", { name: /^Names match/ }));
    await user.click(await screen.findByRole("option", { name: "The name and its subdomains" }));
    expect(form).toHaveTextContent("that update's entries replace all the feed has");
    await user.click(within(form).getByRole("button", { name: "Save feed" }));
    expect(await screen.findByRole("alertdialog", { name: "Save settings that can replace entries?" }, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    // Back to the name itself: spelt out now, which reads the file the same way as before, so nothing is asked.
    await user.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull(), T);
    await user.click(within(form).getByRole("combobox", { name: /^Names match/ }));
    await user.click(await screen.findByRole("option", { name: "The name itself (default)" }));
    expect(form).not.toHaveTextContent("that update's entries replace all the feed has");
  });

  it("compares what a format reads with, not what is written down (unit)", () => {
    const feed = (f: Partial<FeedDef>) => f as FeedDef;
    expect(replacesEntries(feed({ format: "plain", format_options: { domains_as: "exact" } }), feed({ format: "plain" }))).toBe(false);
    expect(replacesEntries(feed({ format: "plain", format_options: {} }), feed({ format: "plain", format_options: { domains_as: null } }))).toBe(false);
    expect(replacesEntries(feed({ format: "plain", format_options: { domains_as: "subdomains" } }), feed({ format: "plain" }))).toBe(true);
    // No other format takes the option: one left behind changes nothing.
    expect(replacesEntries(feed({ format: "adblock", format_options: { domains_as: "subdomains" } }), feed({ format: "adblock" }))).toBe(false);
    expect(replacesEntries(feed({ format: "hosts" }), feed({ format: "adblock" }))).toBe(true);
  });

  it("offers a provider's feed only the formats its provider's module writes, says why, and shows core's refusal at the format", async () => {
    const user = userEvent.setup();
    const modules = (base()["/download-modules"] as Rec[]).map((m) => (m.id === "github" ? { ...m, formats: ["adblock", "hosts"] } : m));
    const refused = { severity: "error", entity: "feed", id: "pro", field: "format", code: "format_not_supported", message: "a github feed's format must be adblock or hosts" };
    let refuse = true;
    const { calls, feeds } = core({
      extra: [
        { path: "/download-modules", body: () => modules },
        { method: "PUT", path: "/feeds/pro", refuses: true, body: (c: Call) => (refuse ? reply(422, { error: { code: "validation", message: refused.message, issues: [refused] } }) : { id: "pro", entity: c.body, warnings: [] }) },
      ],
    });
    renderApp("/feeds/pro?tab=settings");
    const form = await screen.findByRole("form", { name: "Edit feed" }, T);
    const format = within(form).getByRole("combobox", { name: /^Format/ });
    await waitFor(() => expect(format).toHaveAccessibleDescription(/github writes adblock or hosts files, so its feeds read them as one of those\./), T);
    const list = await optionsOf(user, /^Format/);
    expect(within(list).getAllByRole("option").map((o) => o.textContent)).toEqual(["Adblock", "Hosts"]);
    await user.click(within(list).getByRole("option", { name: "Hosts" }));
    await user.click(within(form).getByRole("button", { name: "Save feed" }));
    await user.click(within(await screen.findByRole("alertdialog", { name: "Save settings that can replace entries?" }, T)).getByRole("button", { name: "Save format settings" }));
    // Core's word on the format is shown at the format.
    await waitFor(() => expect(format).toHaveAccessibleDescription(/a github feed's format must be adblock or hosts/), T);
    expect(format).toHaveAttribute("aria-invalid", "true");
    expect(feeds.get("pro")?.format).toBe("adblock");
    refuse = false;
    expect(mutations(calls)).toHaveLength(1);
  });

  it("offers a manual list every format, with no word about a module", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/feeds/manual-block?tab=settings");
    await screen.findByRole("form", { name: "Edit feed" }, T);
    const list = await optionsOf(user, /^Format/);
    expect(within(list).getAllByRole("option").map((o) => o.textContent)).toEqual(["Adblock", "Hosts", "Plain domains", "Suricata rules", "MISP warninglist"]);
    // A manual list has no provider: neither it nor the modules are read for it.
    expect(calls.some((c) => c.path === "/download-modules" || c.path.startsWith("/feed-providers/"))).toBe(false);
  });

  it("says which reference bundles the feed is checked against, and that no check runs for a feed in no block bundle", async () => {
    const user = userEvent.setup();
    core();
    renderApp("/feeds/pro?tab=settings&step=safety");
    const form = await screen.findByRole("form", { name: "Edit feed" }, T);
    expect(await within(form).findByText("Follows the category: checked against warn-common.", undefined, T)).toBeInTheDocument();
    expect(await within(form).findByText(/This feed is in no block bundle, so no safety check runs for it/, undefined, T)).toBeInTheDocument();
    await user.click(within(form).getByRole("switch", { name: "Choose the reference bundles for this feed" }));
    // Choosing starts from what the category gave.
    expect(within(form).getByRole("checkbox", { name: /warn-common/ })).toBeChecked();
    expect(checkedAgainst({ safety_check_against: null, category: "privacy" })).toEqual([]);
    expect(checkedAgainst({ safety_check_against: ["x"], category: "security" })).toEqual(["x"]);
  });
});

describe("a feed's live defaults (#70)", () => {
  it("marks each gate Default or Set here by core's view, and a Reset sends the feed without it", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/feeds/pro?tab=settings&step=gates");
    const form = await screen.findByRole("form", { name: "Edit feed" }, T);
    // The change limit and the fewest entries are set on this feed; the large-drop gate follows
    // the release's default.
    expect(await within(form).findByRole("button", { name: /^Inherit Change limit/ }, T)).toBeInTheDocument();
    expect(within(form).getByRole("button", { name: /^Inherit Fewest entries/ })).toBeInTheDocument();
    expect(within(form).queryByRole("button", { name: /^Inherit Large drop/ })).toBeNull();
    await user.click(within(form).getByRole("button", { name: /^Inherit Change limit/ }));
    await waitFor(() => expect(within(form).getByLabelText(/^Change limit/)).toHaveValue("50"), T);
    await user.click(within(form).getByRole("button", { name: "Save feed" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    const body = mutations(calls)[0]!.body as Rec;
    // Only what is set here: no gate, mode or option the feed inherits.
    expect(body.update_gates).toEqual({ min_entries: null });
    expect(body).not.toHaveProperty("modes");
    expect(body).not.toHaveProperty("provider");
  });
});

describe("a rule type's mode and expiry, one setting (#70)", () => {
  it("drops the expiry with a mode that does not keep adding, and sends the mode whole", async () => {
    const user = userEvent.setup();
    const { calls, feeds } = core();
    feeds.elsewhere("pro", (f) => ({ ...f, modes: { ...(f.modes as Rec), dns: { mode: "aggregate", expire_after: "7d" } } }));
    renderApp("/feeds/pro?tab=settings&step=rules");
    const form = await screen.findByRole("form", { name: "Edit feed" }, T);
    expect(await within(form).findByText("DNS entries are removed after", undefined, T)).toBeInTheDocument();
    await user.click(within(form).getByRole("combobox", { name: /^DNS rules/ }));
    await user.click(await screen.findByRole("option", { name: "Replace" }));
    expect(within(form).queryByText("DNS entries are removed after")).toBeNull();
    await user.click(within(form).getByRole("button", { name: "Save feed" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect((mutations(calls)[0]!.body as Rec).modes).toEqual({ dns: { mode: "replace" } });
  });
});

describe("rule handling defaults (feeds.md §8)", () => {
  it("knows each option's default: a downloaded feed drops redirects and client rules, a manual list keeps them (unit)", () => {
    expect(policyDefault("redirects", false)).toBe("drop");
    expect(policyDefault("client_rules", false)).toBe("drop");
    expect(policyDefault("browser_changes", false)).toBe("keep");
    expect(policyDefault("redirects", true)).toBe("keep");
  });

  it("reads an option left unset and the same option set to its default as one policy (unit)", () => {
    // Core keeps the policy resolved, so a saved feed states the defaults too.
    const resolved = { provider: "hagezi", rule_policy: { redirects: "drop", client_rules: "drop", browser_changes: "keep" } };
    expect(effectivePolicy({ provider: "hagezi", rule_policy: null })).toEqual(resolved.rule_policy);
    expect(effectivePolicy({ provider: "hagezi", rule_policy: { redirects: null } })).toEqual(effectivePolicy(resolved));
    expect(effectivePolicy({ provider: "hagezi", rule_policy: { redirects: "keep" } })).not.toEqual(effectivePolicy(resolved));
    expect(effectivePolicy({ provider: null, rule_policy: {} }).redirects).toBe("keep");
  });

  it("calls a rule option that states its default the default, not a value set here", async () => {
    const { feeds } = core();
    feeds.elsewhere("pro", (f) => ({ ...f, rule_policy: { redirects: "drop", client_rules: "keep", browser_changes: "keep" } }));
    renderApp("/feeds/pro?tab=settings&step=rules");
    const form = await screen.findByRole("form", { name: "Edit feed" }, T);
    // Rules for single devices are kept here though a provider's feed drops them: set here. The
    // other two state their defaults.
    expect(await within(form).findByRole("button", { name: /^Inherit Rules for single devices/ }, T)).toBeInTheDocument();
    expect(within(form).queryByRole("button", { name: /^Inherit Redirects/ })).toBeNull();
    expect(within(form).queryByRole("button", { name: /^Inherit Browser changes/ })).toBeNull();
  });
});

describe("deleting a feed", () => {
  it("names the bundles it leaves, deletes it after the confirmation, and returns to the collection", async () => {
    const user = userEvent.setup();
    const { calls, bundles } = core();
    bundles.elsewhere("block-common", (b) => ({ ...b, feeds: [...(b.feeds as Rec[]), { feed: "pro", rule_types: null }] }));
    renderApp("/feeds/pro?tab=settings");
    await screen.findByText(/Deleting this feed also takes it out of what uses it/, undefined, T);
    await user.click(screen.getByRole("button", { name: /Delete feed/ }));
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog).toHaveTextContent("is no longer built from it");
    expect(dialog).toHaveTextContent("Its file is added to the provider's exclusions, so discovery does not add it back");
    await user.click(within(dialog).getByRole("button", { name: "Delete feed" }));
    await waitFor(() => expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /feeds/pro"]), T);
    expect(await screen.findByRole("heading", { name: "Feeds" }, T)).toBeInTheDocument();
  });

  it("does not offer to delete a system feed, and finds the bundles a feed is in (unit)", async () => {
    core();
    renderApp("/feeds/manual-block?tab=settings");
    expect(await screen.findByText(/a system feed cannot be deleted/, undefined, T)).toBeInTheDocument();
    const bundle = (id: string, feeds: string[]) => ({ id, name: id, feeds: feeds.map((feed) => ({ feed })) }) as BundleDef;
    expect(feedUses("a", [bundle("one", ["a", "b"]), bundle("two", ["b"])]).map((u) => u.label)).toEqual(["one"]);
    expect(withFeeds(bundle("one", ["a"]), ["a", "b", "c"])?.feeds?.map((f) => f.feed)).toEqual(["a", "b", "c"]);
    expect(withFeeds(bundle("one", ["a"]), ["a"])).toBeNull();
  });
});

// ---------------------------------------------------------------------------------------------
// Importing into a new list (ported from pages/core-followups F1, F2)

/** core's refusal of an import as `issues`: what test/contract.ts says core refuses. */
function refusal(feed: string, violations: string[]) {
  const issues = violations.map((v) => ({ severity: "error", entity: "feed", id: feed, field: /field (\w+)/.exec(v)?.[1] ?? null, code: "import_setting_conflict", message: v.replace(/^POST \S+: 422( \(field \w+\))?: /, "") }));
  return reply(422, { error: { code: "validation", message: issues.map((i) => i.message).join("; "), issues } });
}

/** `POST feeds/import` as core answers it: 422 with issues for what core refuses, else the new feed. */
function coreImportNew(sent: Call[], refuse?: () => string[] | null): Route {
  return {
    method: "POST",
    path: "/feeds/import",
    refuses: true,
    body: (c: Call) => {
      sent.push(c);
      const refused = refuse?.() ?? contractViolations("POST", "/feeds/import", c.query, c.body, (p) => (p === "/bundles" ? { items: [{ id: "warn-common", purpose: "reference" }, { id: "block-common", purpose: "block" }] } : undefined));
      if (refused.length) return refusal(c.query.get("id") ?? "", refused);
      return reply(201, { feed: "manual-block", created: true, version: "0123456789abcdef", saved_at: "2026-11-24T00:00:00.000000Z", changed: true, entries: 1 });
    },
  };
}

async function openImportNew(user: ReturnType<typeof userEvent.setup>, file: File) {
  renderApp("/new/feed?start=import");
  const form = await screen.findByRole("form", { name: "Import a list" }, T);
  await user.upload(within(form).getByLabelText("File"), file);
  return form;
}
const PLAIN = () => new File(["ads.example\n"], "list.txt", { type: "text/plain" });

describe("importing a file into a new list", () => {
  it("offers a plain list its rule handling and reference bundles, and sends only what is set", async () => {
    const user = userEvent.setup();
    const sent: Call[] = [];
    mockApi([coreImportNew(sent)]);
    const form = await openImportNew(user, PLAIN());
    await within(form).findByText(/a plain list file/, undefined, T);
    // A manual list keeps all three by default.
    const single = within(form).getByRole("combobox", { name: "Rules for single devices" });
    expect(single).toHaveTextContent("Keep (the default for a manual list)");
    await user.click(single);
    await user.click(await screen.findByRole("option", { name: "Drop" }));
    await user.click(within(form).getByRole("switch", { name: "Choose the reference bundles for this feed" }));
    await user.click(await within(form).findByRole("checkbox", { name: /warn-common/ }, T));
    await user.click(within(form).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(sent).toHaveLength(1), T);
    expect(Object.fromEntries(sent[0]!.query)).toEqual({ id: "list", format: "plain", category: "mixed", domains_as: "exact", client_rules: "drop", safety_check_against: "warn-common" });
    // The new list's page opens on its overview, where the update the import made is shown.
    expect(await screen.findByRole("tablist", { name: "Feed" }, T)).toBeInTheDocument();
    expect(tab(/^Overview/)).toHaveAttribute("aria-selected", "true");
  });

  it("starts the chosen reference bundles from what the category gives", async () => {
    const user = userEvent.setup();
    const sent: Call[] = [];
    mockApi([coreImportNew(sent)]);
    const form = await openImportNew(user, PLAIN());
    await within(form).findByText(/a plain list file/, undefined, T);
    await optionsOf(user, "Category");
    await user.click(await screen.findByRole("option", { name: "Security" }));
    expect(within(form).getByText("Follows the category: checked against warn-common.")).toBeInTheDocument();
    await user.click(within(form).getByRole("switch", { name: "Choose the reference bundles for this feed" }));
    expect(await within(form).findByRole("checkbox", { name: /warn-common/ }, T)).toBeChecked();
    await user.click(within(form).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(sent).toHaveLength(1), T);
    expect(sent[0]!.query.get("safety_check_against")).toBe("warn-common");
    expect(sent[0]!.query.get("category")).toBe("security");
  });

  it("sends selected hostname, category and reference settings for raw MISP and preserves export settings", async () => {
    const user = userEvent.setup();
    const sent: Call[] = [];
    mockApi([coreImportNew(sent)]);
    const form = await openImportNew(user, new File([JSON.stringify({ name: "x", type: "hostname", list: ["a.example"] })], "misp.json", { type: "application/json" }));
    await within(form).findByText(/a MISP warninglist,/, undefined, T);
    expect(within(form).queryByRole("group", { name: "Rules kept beyond plain blocks" })).toBeNull();
    expect(within(form).queryByLabelText("Format")).toBeNull();
    await user.click(within(form).getByRole("switch", { name: "Strict hostnames" }));
    await user.click(within(form).getByRole("switch", { name: "Choose the reference bundles for this feed" }));
    await user.click(within(form).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(sent).toHaveLength(1), T);
    expect(Object.fromEntries(sent[0]!.query)).toEqual({ id: "misp", category: "mixed", strict_hostnames: "true", safety_check_against: "" });
    const v = { id: "x", name: "", format: "plain", category: "security", domainsAs: "subdomains", rulePolicy: { redirects: "drop" as const }, warnOn: ["warn-common"] };
    for (const kind of ["file-export", "json-export", "misp-export"] as const) expect(importNewQuery(kind, v)).toEqual({ id: "x", name: undefined });
    expect(importNewQuery("json", v)).toEqual({ id: "x", name: undefined, format: "plain", category: "security", domains_as: "subdomains", redirects: "drop", safety_check_against: "warn-common" });
    expect(importNewQuery("list", { ...v, warnOn: null, rulePolicy: { redirects: null } })).toEqual({ id: "x", name: undefined, format: "plain", category: "security", domains_as: "subdomains" });
  });

  it("keeps core's refusal, with its problems, in the form; another file clears it and the import goes through", async () => {
    const user = userEvent.setup();
    const sent: Call[] = [];
    let refuse: string[] | null = ["POST /feeds/import: 422 (field category): category: the export declares security and the query says mixed"];
    mockApi([coreImportNew(sent, () => refuse)]);
    const form = await openImportNew(user, PLAIN());
    await within(form).findByText(/a plain list file/, undefined, T);
    await user.click(within(form).getByRole("button", { name: "Import" }));
    const issues = await within(form).findByRole("list", { name: "Import issues" }, T);
    expect(within(form).getByText("Core refused the import")).toBeInTheDocument();
    expect(within(issues).getByText(/^category: the export declares security/)).toBeInTheDocument();
    // Said once, in the form.
    expect(screen.getAllByText(/the export declares security/)).toHaveLength(1);
    expect(screen.getByRole("form", { name: "Import a list" })).toBeInTheDocument();
    await user.upload(within(form).getByLabelText("File"), new File(["more.example\n"], "list.txt", { type: "text/plain" }));
    await waitFor(() => expect(within(form).queryByRole("list", { name: "Import issues" })).toBeNull(), T);
    refuse = null;
    await user.click(within(form).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(screen.queryByRole("form", { name: "Import a list" })).toBeNull(), T);
    expect(sent).toHaveLength(2);
  });
});

// ---------------------------------------------------------------------------------------------
// Importing an export into a feed that exists (#185, #195)

const exportFile = (lines: string[]) => new File([["! picket-feed-export: 1", "! feed: other", ...lines, "! picket-first-seen: 2026-11-23", "ads.example", ""].join("\n")], "other.txt", { type: "text/plain" });

async function openImportInto(user: ReturnType<typeof userEvent.setup>, feed: string, file: File) {
  renderApp(`/feeds/${feed}?tab=overview`);
  await user.click(await screen.findByRole("button", { name: /Import…/ }, T));
  const dialog = await screen.findByRole("dialog", undefined, T);
  await user.upload(within(dialog).getByLabelText("File"), file);
  await within(dialog).findByText(/a file export/i, undefined, T);
  return dialog;
}

describe("importing an export into a feed", () => {
  it("shows the format the export's entries were read in, and sends an export that reads as the feed does", async () => {
    const user = userEvent.setup();
    const { calls, feeds } = core({ extra: [{ method: "POST", path: "/feeds/pro/import", body: { feed: "pro", created: false, version: null, changed: true, run_queued: true, entries: null } }] });
    // The feed spells the default out; the export leaves it out: the same reading (#195).
    feeds.elsewhere("pro", (f) => ({ ...f, format: "plain", format_options: { domains_as: "exact" } }));
    const dialog = await openImportInto(user, "pro", exportFile(["! format: plain", "! format_options: {}"]));
    const declared = dialog.querySelector("[data-slot=import-declared]");
    expect(declared).toHaveTextContent("The export's entries were read as plain with names matching exact, as this feed reads its file.");
    expect(dialog.querySelector("[data-slot=import-mismatch]")).toBeNull();
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds/pro/import")).toBe(true), T);
    // An export brings its own format: none is sent for it.
    expect(Object.fromEntries(mutations(calls).find((c) => c.path === "/feeds/pro/import")!.query)).toEqual({ mode: "merge" });
  });

  it("does not send an export read in another format, and says which two", async () => {
    const user = userEvent.setup();
    // The export declares the format its entries were read in, which is not always the feed's own (#185).
    const { calls } = core();
    const dialog = await openImportInto(user, "pro", exportFile(["! format: hosts", "! format_options: {}"]));
    expect(dialog.querySelector("[data-slot=import-declared]")).toHaveTextContent("The export's entries were read as hosts.");
    const mismatch = within(dialog).getByRole("alert");
    expect(mismatch).toHaveTextContent("The export's entries were read as hosts and this feed reads adblock: replacing and merging need the same format.");
    expect(mismatch).toHaveTextContent("or become a new manual feed (Feeds → Import…)");
    expect(within(dialog).getByRole("button", { name: "Import" })).toBeDisabled();
    expect(mutations(calls)).toHaveLength(0);
  });

  it("names both ways of matching names when a plain export and a plain feed differ in it", async () => {
    const user = userEvent.setup();
    const { feeds } = core();
    feeds.elsewhere("pro", (f) => ({ ...f, format: "plain", format_options: {} }));
    const dialog = await openImportInto(user, "pro", exportFile(["! format: plain", '! format_options: {"domains_as":"subdomains"}']));
    expect(within(dialog).getByRole("alert")).toHaveTextContent("The export's names match subdomains and this feed's exact (format_options.domains_as): replacing and merging need the same.");
    expect(within(dialog).getByRole("button", { name: "Import" })).toBeDisabled();
  });

  it("renders non-string declared domains_as safely and refuses the import", async () => {
    const user = userEvent.setup();
    const { feeds } = core();
    feeds.elsewhere("pro", (f) => ({ ...f, format: "plain", format_options: {} }));
    const dialog = await openImportInto(user, "pro", exportFile(["! format: plain", '! format_options: {"domains_as":42}']));
    expect(dialog.querySelector("[data-slot=import-declared]")).toHaveTextContent("The export's entries were read as plain with names matching 42.");
    expect(within(dialog).getByRole("alert")).toHaveTextContent("The export's names match 42 and this feed's exact (format_options.domains_as): replacing and merging need the same.");
    expect(within(dialog).getByRole("button", { name: "Import" })).toBeDisabled();
  });

  it("compares an export with a feed as core does (unit)", () => {
    const plain = (domains_as?: "exact" | "subdomains") => ({ format: "plain" as const, format_options: domains_as ? { domains_as } : {} });
    expect(importMismatch({ format: "plain" }, plain("exact"))).toBeNull();
    expect(importMismatch({ format: "plain", format_options: { domains_as: "exact" } }, plain())).toBeNull();
    expect(importMismatch({ format: "plain", format_options: { domains_as: "subdomains" } }, plain("subdomains"))).toBeNull();
    expect(importMismatch({ format: "plain" }, plain("subdomains"))).toMatch(/names match exact and this feed's subdomains/);
    // No other format takes the option.
    expect(importMismatch({ format: "hosts", format_options: { domains_as: "subdomains" } }, { format: "hosts" })).toBeNull();
    expect(importMismatch({ format: "adblock" }, {})).toBeNull();
    // A file that does not say its format is core's to judge.
    expect(importMismatch({}, plain())).toBeNull();
    expect(importMismatch(null, plain())).toBeNull();
    // A plain list sent into a plain feed is pinned to the way the feed's names match.
    expect(importIntoQuery("list", plain())).toEqual({ format: "plain", domains_as: "exact", strict_hostnames: false });
    expect(importIntoQuery("list", { format: "adblock", format_options: { domains_as: "subdomains" } })).toEqual({ format: "adblock", domains_as: undefined, strict_hostnames: false });
  });
});
