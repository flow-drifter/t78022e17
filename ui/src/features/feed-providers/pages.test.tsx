// Feed providers as rebuilt (DESIGN §11 area 3, journey 9): the collection says which providers
// found feeds to review; a provider's Files tab lists what waits, read from the configuration
// (on, in no bundle) and not from alerts; several feeds are added to a bundle with one save of
// the bundle and deleted with one save of the provider, after a preview; files that got no feed
// stay listed with why; a settings save that would delete feeds names them and asks; a provider
// with feeds is not deleted. The file browser is covered in listing.test.tsx, creation in
// new-provider.test.tsx and presets.test.tsx, Check now and the backtest where they were
// (pages/core-followups, review-fixes-r4, ui-cf4, review-fixes-95e, review-fixes-b3c, ui-cf3).
import { afterEach, describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearFollows } from "@/features/rollout/follow";
import { T, card, entityStore, page, presetItem, tab, type Rec } from "@/test/helpers";
import { mockApi, mutations, reply, type Call, type Route } from "@/test/mock-api";
import { areaOfKind } from "@/test/alerts";
import { renderApp } from "@/test/render";
import type { Alert, BundleDef, FeedDef, FeedProviderDef, ProviderStatus } from "@/api/types";
import type { ResolvedView } from "@/api/types";
import { EXCLUDE_CAP, checksPerHour, excludeFiles, globEscape, pendingByProvider, pendingReview, providerState, skippedFiles } from "./data";
import { keptOnRemove } from "./inherits";
import { providerIntentView } from "@/test/feed-core";
import { withoutUnset } from "./settings";

afterEach(() => clearFollows());

const base = () => mockApi().fixtures;
const FILES = { tif: "adblock/tif.txt", ult: "adblock/ultimate.txt", pro: "adblock/pro.txt", old: "adblock/old.txt" };

const alert = (over: Partial<Alert>): Alert => ({
  id: 1,
  type: "operational",
  severity: "info",
  kind: "feed_added",
  area: areaOfKind(over.kind ?? "feed_added"),
  dedupe_key: "k",
  title: "t",
  state: "open", resolved_by_hand: false,
  count: 1,
  first_seen: "2026-11-23T08:00:00Z",
  last_seen: "2026-11-23T08:00:00Z",
  details: {},
  feed: null,
  feed_provider: "hagezi",
  bundle: null,
  edge: null,
  ...over,
});

/**
 * Core with the provider `hagezi` and four feeds of it: TIF and ULTIMATE are new (on, in no
 * bundle), PRO is in block-common, and "old" is off. A provider save answers as core does: one
 * that stops selecting feeds is refused (409) unless `delete_unselected=true`, and then deletes them.
 */
function core(opts: { alerts?: Alert[]; review?: Rec[]; status?: Partial<ProviderStatus>; checks?: Rec[]; extra?: Route[]; noNew?: boolean; /** The files the provider takes (default: every feed's). */ takes?: string[]; /** Core refuses a save that deletes feeds only once this resolves. */ held?: Promise<void> } = {}) {
  const b = base();
  const manual = (b["/feeds"] as { items: Rec[] }).items.find((f) => f.id === "manual-block")!;
  const feed = (id: string, name: string, file: string, over: Rec = {}) => ({ ...manual, id, name, provider: "hagezi", file, system: false, category: "security", enabled: true, ...over });
  const feeds = entityStore("feeds", [
    ...(b["/feeds"] as { items: Rec[] }).items,
    ...(opts.noNew ? [] : [feed("hagezi-tif", "HaGeZi TIF", FILES.tif), feed("hagezi-ult", "HaGeZi ULTIMATE", FILES.ult)]),
    feed("hagezi-pro", "HaGeZi PRO", FILES.pro),
    feed("hagezi-old", "HaGeZi old", FILES.old, { enabled: false }),
  ]);
  const bundles = entityStore(
    "bundles",
    (b["/bundles"] as { items: Rec[] }).items.map((x) => (x.id === "block-common" ? { ...x, feeds: [...(x.feeds as Rec[]), { feed: "hagezi-pro", rule_types: null }] } : x)),
  );
  const providers = entityStore("feed-providers", [
    { ...(b["/feed-providers/hagezi"] as Rec), enabled: true, files: (opts.takes ?? Object.values(FILES)).map((match) => ({ match, feed: { format: "adblock" } })), exclude: [] },
  ]);
  const mine = () => feeds.list().filter((f) => f.provider === "hagezi");
  const status = () => ({ ...(b["/feed-providers/hagezi/status"] as Rec), enabled: true, feeds: mine().map((f) => f.id), listing: { files: 40, whole: true }, checks_24h: 12, ...opts.status });
  const feedStatus = b["/feeds/manual-block/status"] as Rec;
  const api = mockApi([
    ...(opts.extra ?? []),
    {
      method: "PUT",
      path: "/feed-providers/hagezi",
      refuses: true,
      body: (c: Call) => {
        const next = c.body as FeedProviderDef;
        const taken = new Set((next.files ?? []).map((f) => f.match));
        const out = new Set(next.exclude ?? []);
        const gone = mine().filter((f) => !taken.has(f.file as string) || out.has(f.file as string));
        if (gone.length > 0 && c.query.get("delete_unselected") !== "true") {
          const refused = reply(409, { error: { code: "conflict", message: `this edit stops selecting feeds ${gone.map((f) => f.id).join(", ")}; they will be deleted: save again with delete_unselected=true to confirm` } });
          return opts.held ? opts.held.then(() => refused) : refused;
        }
        for (const f of gone) feeds.remove(f.id as string);
        providers.elsewhere("hagezi", () => next);
        return { id: "hagezi", entity: next, warnings: [], feeds_deleted: gone.map((f) => f.id) };
      },
    },
    ...feeds.routes,
    ...bundles.routes,
    ...providers.routes,
    { path: "/feed-provider-status", body: () => page([status()]) },
    { path: "/feed-providers/hagezi/status", body: status },
    { path: "/feed-status", body: () => page([...(b["/feed-status"] as { items: Rec[] }).items, ...mine().map((f) => ({ ...feedStatus, feed: f.id, name: f.name, provider: "hagezi", file: f.file, manual: false, enabled: f.enabled }))]) },
    { path: "/feed-providers-review", body: () => opts.review ?? [] },
    { path: "/alerts", body: () => page(opts.alerts ?? []) },
    { path: "/feed-providers/hagezi/checks", body: () => page(opts.checks ?? []) },
  ]);
  return { ...api, feeds, bundles, providers };
}

const note = () => document.querySelector("[data-slot=review-note]") as HTMLElement;
const review = () => screen.findByRole("table", { name: "Feeds to review" }, T);
const select = (user: ReturnType<typeof userEvent.setup>, name: string) => user.click(screen.getByRole("checkbox", { name: `Select ${name}` }));

describe("the provider collection", () => {
  it("says each provider's state and how many of its feeds wait for a review, with one link per provider to review them", async () => {
    core();
    renderApp("/feed-providers");
    const table = await screen.findByRole("table", { name: "Feed providers" }, T);
    const row = within(table).getByRole("link", { name: "HaGeZi" }).closest("tr")!;
    await waitFor(() => expect(row).toHaveTextContent("Checks working"), T);
    await waitFor(() => expect(within(row).getByRole("link", { name: "2 new feeds" })).toHaveAttribute("href", "/feed-providers/hagezi?tab=files&show=review"), T);
    expect(screen.getByText("2 new feeds to review")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Review HaGeZi (2)" })).toHaveAttribute("href", "/feed-providers/hagezi?tab=files&show=review");
    // Adding one is a page, with the way to start in the address.
    expect(screen.getByRole("link", { name: "Presets" })).toHaveAttribute("href", "/feed-providers?presets=all");
    expect(screen.getByRole("link", { name: /Add a list by URL/ })).toHaveAttribute("href", "/new/feed-provider?start=url");
    expect(screen.getByRole("link", { name: /New provider/ })).toHaveAttribute("href", "/new/feed-provider?start=module");
  });

  it("shows the sidebar's count of new feeds from core's review queue", async () => {
    core({ review: [{ feed: "hagezi-tif", name: "HaGeZi TIF", alert: 3, provider: "hagezi", file: FILES.tif, since: "2026-11-23T10:00:00Z" }] });
    renderApp("/feed-providers");
    expect(await screen.findByLabelText("1 new feed to review", undefined, T)).toBeInTheDocument();
  });
});

describe("a provider's page", () => {
  it("leads with what needs attention, and keeps the addresses of the old tabs", async () => {
    core({ alerts: [alert({ id: 9, details: { skipped: ["adblock/a.txt"], count: 1 } })] });
    const first = renderApp("/feed-providers/hagezi");
    expect(await screen.findByText("2 new feeds to review", undefined, T)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Review them" })).toHaveAttribute("href", "/feed-providers/hagezi?tab=files&show=review");
    expect(await screen.findByText("1 selected file got no feed", undefined, T)).toBeInTheDocument();
    expect(screen.getByText("When it is checked")).toBeInTheDocument();
    expect(tab(/^Files/)).toHaveTextContent("2");
    first.unmount();
    for (const [old, heading] of [
      ["feeds", /^Feeds of this provider/],
      ["review", /^Feeds to review/],
      ["checks", "Check history"],
      ["backtest", "Backtest"],
    ] as const) {
      const r = renderApp(`/feed-providers/hagezi?tab=${old}`);
      expect(await screen.findByRole("heading", { name: heading }, T)).toBeInTheDocument();
      r.unmount();
    }
  });

  it("exposes HTTP archive members after detection and immediately for explicit tar", async () => {
    const { moduleFacts } = await import("./data");
    const modules = [{ id: "http", lists_files: false, fixed_file: "response" }] as Parameters<typeof moduleFacts>[1];
    const facts = (archive: string, listed = false) => moduleFacts({ module: "http", config: { archive } }, modules, listed);
    expect(facts("auto")).toMatchObject({ oneFile: true, listsFiles: false });
    expect(facts("auto", true)).toMatchObject({ oneFile: false, listsFiles: true });
    expect(facts("tar")).toMatchObject({ oneFile: false, listsFiles: true });
    expect(facts("none", true)).toMatchObject({ oneFile: true, listsFiles: false });
  });

  it("keeps the Files tab a link opened while the modules are still being read, and leaves it only for a module that lists no files", async () => {
    const modules = base()["/download-modules"] as Rec[];
    let answer: (v: unknown) => void = () => {};
    const held = new Promise((resolve) => (answer = resolve));
    core({ extra: [{ path: "/download-modules", body: () => held }] });
    const first = renderApp("/feed-providers/hagezi?tab=files&show=review");
    expect(await review()).toBeInTheDocument();
    await act(async () => {
      answer(modules);
      await new Promise((r) => setTimeout(r, 50));
    });
    expect(screen.getByRole("table", { name: "Feeds to review" })).toBeInTheDocument();
    first.unmount();
    // The same address for a provider whose module has one file shows its overview: there is no Files tab.
    core({ extra: [{ path: "/download-modules", body: () => modules.map((m) => (m.id === "github" ? { ...m, lists_files: false } : m)) }] });
    renderApp("/feed-providers/hagezi?tab=files&show=review");
    expect(await screen.findByText("When it is checked", undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Feeds to review" })).toBeNull();
    expect(screen.queryByRole("tab", { name: /^Files/ })).toBeNull();
  });

  it("says a provider that is off, failing or paused, with what its feeds do meanwhile", async () => {
    core({ status: { failing_since: "2026-11-23T09:00:00Z", paused_until: "2026-11-24T09:00:00Z", listing_incomplete: true } });
    renderApp("/feed-providers/hagezi");
    expect(await screen.findByText("Its checks are failing", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/Its feeds keep the content they had/)).toBeInTheDocument();
    expect(screen.getByText("Not every file could be listed")).toBeInTheDocument();
    expect(screen.getByText(/^Paused by the server's rate limit until/)).toBeInTheDocument();
  });
});

describe("reviewing what a provider discovered (journey 9)", () => {
  it("lists the feeds that are on and in no bundle, whatever the alerts say, with when each was found if core says", async () => {
    core({ review: [{ feed: "hagezi-tif", name: "HaGeZi TIF", alert: 3, provider: "hagezi", file: FILES.tif, since: "2026-11-23T10:00:00Z" }] });
    renderApp("/feed-providers/hagezi?tab=files&show=review");
    const table = await review();
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows.map((r) => within(r).getAllByRole("link")[0]!.textContent)).toEqual(["HaGeZi TIF", "HaGeZi ULTIMATE"]);
    // ULTIMATE has no open alert (dismissed, or never raised): it still waits.
    expect(rows[1]).toHaveTextContent("Not known");
    expect(screen.getByRole("link", { name: "To review (2)" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "Its feeds (4)" })).toHaveAttribute("href", "/feed-providers/hagezi?tab=files");
    expect(screen.getByText(/Nothing is dismissed without one of those/)).toBeInTheDocument();
  });

  it("adds several feeds to a bundle with one save of the bundle, says what happened, and moves focus to it", async () => {
    const user = userEvent.setup();
    const { calls, bundles } = core();
    renderApp("/feed-providers/hagezi?tab=files&show=review");
    await review();
    await select(user, "HaGeZi TIF");
    await select(user, "HaGeZi ULTIMATE");
    expect(screen.getByText("2 selected")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Add to a bundle$/ }));
    const dialog = await screen.findByRole("dialog", undefined, T);
    expect(dialog).toHaveTextContent("Add 2 feeds to a bundle");
    await user.click(within(dialog).getByRole("combobox", { name: "Bundle" }));
    await user.click(await screen.findByRole("option", { name: /^Common blocks/ }));
    expect(dialog).toHaveTextContent("This is one change to the bundle.");
    await user.click(within(dialog).getByRole("button", { name: "Add 2 feeds" }));
    await waitFor(() => expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["PUT /bundles/block-common"]), T);
    expect((bundles.get("block-common")?.feeds as Rec[]).map((f) => f.feed)).toEqual(expect.arrayContaining(["hagezi-tif", "hagezi-ult", "hagezi-pro"]));
    await waitFor(() => expect(note()).toHaveTextContent("Added 2 feeds to the bundle Common blocks. The bundle is being built again. They no longer wait for a review."), T);
    await waitFor(() => expect(document.activeElement).toBe(note()), T);
    expect(note()).toHaveRole("status");
    expect(await screen.findByText("No feed waits for a review.", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/Of this provider's 4 feeds, 3 are in a bundle and 1 is off/)).toBeInTheDocument();
  });

  it("deletes several feeds with one save of the provider, after showing which and what else changes", async () => {
    const user = userEvent.setup();
    const { calls, providers, feeds } = core();
    renderApp("/feed-providers/hagezi?tab=files");
    const table = await screen.findByRole("table", { name: "Feeds of this provider" }, T);
    expect(within(table).getAllByRole("row")).toHaveLength(5);
    await select(user, "HaGeZi TIF");
    await select(user, "HaGeZi PRO");
    await user.click(screen.getByRole("button", { name: /Delete…/ }));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    // Core was asked which feeds the save deletes: sent without its confirmation, and refused.
    expect(mutations(calls).map((c) => [c.path, c.query.get("delete_unselected")])).toEqual([["/feed-providers/hagezi", null]]);
    expect(dialog).toHaveTextContent("Delete 2 feeds?");
    expect(dialog).toHaveTextContent("This is one change to the provider.");
    const list = within(dialog).getByRole("list", { name: "Feeds to delete" });
    expect(within(list).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["HaGeZi TIF · file adblock/tif.txt", "HaGeZi PRO · file adblock/pro.txt · taken out of block-common"]);
    expect(dialog).toHaveTextContent("1 feed is in a bundle: the bundle is built again without it.");
    expect(dialog).toHaveTextContent(`The provider will have 2 of at most ${EXCLUDE_CAP} excluded files.`);
    // Nothing is changed before the confirmation.
    expect(providers.get("hagezi")?.exclude).toEqual([]);
    expect(feeds.list().map((f) => f.id)).toContain("hagezi-tif");
    await user.click(within(dialog).getByRole("button", { name: "Delete 2 feeds" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    const sent = mutations(calls)[1]!;
    expect(`${sent.method} ${sent.path}`).toBe("PUT /feed-providers/hagezi");
    expect(sent.query.get("delete_unselected")).toBe("true");
    expect(providers.get("hagezi")?.exclude).toEqual([FILES.tif, FILES.pro]);
    expect(feeds.list().map((f) => f.id)).not.toContain("hagezi-tif");
    await waitFor(() => expect(note()).toHaveTextContent("Deleted 2 feeds with one change to the provider. Their files are excluded now, so they do not come back."), T);
    await waitFor(() => expect(within(screen.getByRole("table", { name: "Feeds of this provider" })).getAllByRole("row")).toHaveLength(3), T);
  });

  it("shows every feed the delete takes, the ones not chosen too, and says how many went", async () => {
    const user = userEvent.setup();
    // The provider no longer takes the old feed's file: a confirmed save deletes that feed as well.
    const { feeds } = core({ takes: [FILES.tif, FILES.ult, FILES.pro] });
    renderApp("/feed-providers/hagezi?tab=files&show=review");
    await review();
    await user.click(screen.getByRole("button", { name: "Delete HaGeZi TIF" }));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    expect(dialog).toHaveTextContent("Delete 2 feeds?");
    expect(within(within(dialog).getByRole("list", { name: "Feeds to delete" })).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "HaGeZi TIF · file adblock/tif.txt",
      "HaGeZi old · file adblock/old.txt · not chosen: no longer selected",
    ]);
    expect(within(dialog).getByRole("alert")).toHaveTextContent("1 feed you did not choose is deleted with it");
    expect(dialog).toHaveTextContent(`The provider will have 1 of at most ${EXCLUDE_CAP} excluded files.`);
    await user.click(within(dialog).getByRole("button", { name: "Delete 2 feeds" }));
    await waitFor(() => expect(note()).toHaveTextContent("Deleted 2 feeds with one change to the provider. The chosen feed's file is excluded now, so it does not come back. 1 feed the provider no longer selected was deleted too."), T);
    expect(feeds.list().map((f) => f.id)).not.toContain("hagezi-old");
  });

  it("does not say feeds were deleted when nothing was sent, and returns the focus to the button after Cancel", async () => {
    const user = userEvent.setup();
    let answer!: () => void;
    const { calls, providers, feeds } = core({ held: new Promise<void>((resolve) => (answer = resolve)) });
    renderApp("/feed-providers/hagezi?tab=files&show=review");
    await review();
    const button = () => screen.getByRole("button", { name: "Delete HaGeZi TIF" });
    await user.click(button());
    // The button is disabled while core is asked, and a disabled button loses the focus at the next frame.
    await waitFor(() => expect(document.body).toHaveFocus(), T);
    answer();
    await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull(), T);
    await waitFor(() => expect(button()).toHaveFocus(), T);
    await user.click(button());
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    // Meanwhile the provider's excluded files filled up elsewhere: there is no room for one more.
    providers.elsewhere("hagezi", (p) => ({ ...p, exclude: Array.from({ length: EXCLUDE_CAP }, (_, i) => `other/${i}.txt`) }));
    const before = mutations(calls).length;
    await user.click(within(dialog).getByRole("button", { name: "Delete the feed" }));
    await waitFor(() => expect(note()).toHaveTextContent("Nothing was deleted: the provider has no room for more excluded files."), T);
    expect(note()).toHaveRole("alert");
    expect(mutations(calls)).toHaveLength(before);
    expect(feeds.get("hagezi-tif")).toBeDefined();
  });

  it("acts on the rows that are listed only: a selection made under Its feeds is not carried into To review", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/feed-providers/hagezi?tab=files");
    await screen.findByRole("table", { name: "Feeds of this provider" }, T);
    await select(user, "HaGeZi PRO");
    await select(user, "HaGeZi TIF");
    expect(screen.getByText("2 selected")).toBeInTheDocument();
    await user.click(within(screen.getByRole("navigation", { name: "What to show" })).getByRole("link", { name: /^To review/ }));
    await review();
    // PRO is in a bundle and is not listed here: nothing is selected, and no bulk action shows.
    expect(screen.queryByText(/selected$/)).toBeNull();
    expect(screen.queryByRole("region", { name: "Selected rows" })).toBeNull();
    expect(screen.getByRole("checkbox", { name: "Select HaGeZi TIF" })).not.toBeChecked();
    expect(mutations(calls)).toHaveLength(0);
  });

  it("says a feed that could not be turned off, with core's reason, where the outcome is said", async () => {
    const user = userEvent.setup();
    core({ extra: [{ method: "PUT", path: "/feeds/hagezi-tif", refuses: true, body: () => reply(500, { error: { code: "internal", message: "disk full" } }) }] });
    renderApp("/feed-providers/hagezi?tab=files&show=review");
    await review();
    await user.click(screen.getByRole("button", { name: "Turn off HaGeZi TIF" }));
    await waitFor(() => expect(note()).toHaveTextContent(/Turned off 0 of 1 feed\. Not turned off: hagezi-tif: .*disk full/), T);
    expect(note()).toHaveRole("alert");
    expect(screen.getByRole("button", { name: "Turn off HaGeZi TIF" })).toBeInTheDocument();
  });

  it("turns one feed off from its row, and says what happened where the row was", async () => {
    const user = userEvent.setup();
    const { calls, feeds } = core();
    renderApp("/feed-providers/hagezi?tab=files&show=review");
    await review();
    await user.click(screen.getByRole("button", { name: "Turn off HaGeZi TIF" }));
    await waitFor(() => expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["PUT /feeds/hagezi-tif"]), T);
    expect(feeds.get("hagezi-tif")?.enabled).toBe(false);
    // From its stored intent (#70): the gates it inherits are not sent as set here.
    const sent = mutations(calls)[0]!.body as Rec;
    expect((sent.update_gates as Rec | undefined)?.reject_drop_ratio).toBeUndefined();
    expect(sent).not.toHaveProperty("modes");
    await waitFor(() => expect(note()).toHaveTextContent("Turned off 1 feed. It is no longer checked, and it no longer waits for a review."), T);
    await waitFor(() => expect(screen.queryByRole("button", { name: "Turn off HaGeZi TIF" })).toBeNull(), T);
  });

  it("keeps the files that got no feed in view, with why, how many, and that core names only the first of them", async () => {
    core({
      noNew: true,
      alerts: [
        alert({ id: 5, details: { skipped: ["adblock/a.txt", "adblock/b.txt"], count: 130 } }),
        alert({ id: 6, kind: "feed_limit_reached", severity: "warning", details: { provider: "hagezi", limit: 2000, feeds: 2000, skipped: 45, files: ["adblock/c.txt"] } }),
        // Another provider's, and a per-feed one: neither is this provider's skipped files.
        alert({ id: 7, feed_provider: "other", details: { skipped: ["x"], count: 1 } }),
        alert({ id: 8, feed: "hagezi-tif", details: {} }),
      ],
    });
    renderApp("/feed-providers/hagezi?tab=files&show=review");
    // A finished review hides nothing: no feed waits, and the skipped files are still listed.
    expect(await screen.findByText("No feed waits for a review.", undefined, T)).toBeInTheDocument();
    const cap = await screen.findByRole("region", { name: "Skipped past the provider's feed cap" }, T);
    expect(cap).toHaveTextContent("130 files past the most feeds one provider may have");
    expect(within(cap).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["adblock/a.txt", "adblock/b.txt"]);
    expect(cap).toHaveTextContent("The first 2 of 130: core keeps only these names with its alert (API need A-41).");
    expect(cap).toHaveTextContent("a skipped file can get a feed right after");
    const limit = screen.getByRole("region", { name: "Skipped at the installation's feed limit" });
    expect(limit).toHaveTextContent("45 files because the installation has as many feeds as it may (2,000 of 2,000)");
    expect(limit).toHaveTextContent("The first 1 of 45");
  });
});

describe("a provider's live defaults (#70)", () => {
  it("shows where its settings come from, sends only what is set here, and keeps the preset's source when the preset is removed", async () => {
    const user = userEvent.setup();
    const { calls, providers } = core();
    providers.elsewhere("hagezi", (p) => ({ ...p, preset: { id: "hagezi" } }));
    renderApp("/feed-providers/hagezi?tab=settings");
    const form = await screen.findByRole("form", { name: "Edit feed provider" }, T);
    const panel = within(form).getByRole("region", { name: "Inherits from" });
    expect(panel).toHaveTextContent("Picket's defaults");
    expect(panel).toHaveTextContent(/Preset: HaGeZi .* \(hagezi\)/);
    // The preset names the repository; the branch is the provider's own; the trigger is the default.
    expect(panel).toHaveTextContent("This provider (1 overridden)");
    const origin = (path: string) => form.querySelector(`[data-slot=origin][data-path="${path}"]`) as HTMLElement;
    expect(origin("config.repo")).toHaveTextContent(/Inherited from preset HaGeZi/);
    expect(origin("config.branch")).toHaveTextContent("Overridden");
    expect(origin("trigger")).toHaveTextContent("Picket default");
    // Removed, the preset's values stay as they were, set here: the provider reads the same files.
    await user.click(await presetItem(user, /^Remove preset/));
    const remove = within(await screen.findByRole("dialog", { name: "Remove the preset?" }, T));
    await remove.findByText(/What it gives is kept, set here/, undefined, T);
    await user.click(remove.getByRole("button", { name: "Remove preset" }));
    await user.click(within(form).getByRole("button", { name: "Save feed provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    const body = mutations(calls)[0]!.body as Rec;
    expect(body.preset).toBeNull();
    expect(body.config).toEqual({ owner: "hagezi", repo: "dns-blocklists", branch: "main" });
    expect(body).not.toHaveProperty("trigger");
  });

  it("does not remove a preset chosen in the draft before core says what it gives, nor when core cannot say", async () => {
    for (const fails of [false, true]) {
      const user = userEvent.setup();
      // Core answers the dialog's previews, then holds (or refuses) the page's read of the draft.
      let hold = false;
      let refused = false;
      const draft: Route = {
        method: "POST",
        path: "/download-modules/github/resolve",
        refuses: true,
        body: (c: Call) => {
          if (!hold) return providerIntentView({ ...(c.body as Rec), module: "github" });
          if (!fails) return new Promise(() => {});
          refused = true;
          return reply(503, { error: { code: "busy", message: "try again" } });
        },
      };
      const { providers } = core({ extra: [draft] });
      providers.elsewhere("hagezi", (p) => ({ ...p, preset: { id: "hagezi" } }));
      const app = renderApp("/feed-providers/hagezi?tab=settings");
      const form = await screen.findByRole("form", { name: "Edit feed provider" }, T);
      expect(within(form).getByRole("region", { name: "Inherits from" })).toBeInTheDocument();
      await user.click(await presetItem(user, /^Change preset/));
      const change = within(await screen.findByRole("dialog", { name: "Change preset" }, T));
      await user.click(change.getByRole("radio", { name: /OISD big/ }));
      await waitFor(() => expect(change.getByRole("button", { name: "Use this preset" })).toBeEnabled(), T);
      hold = true;
      await user.click(change.getByRole("button", { name: "Use this preset" }));
      // What the chosen preset gives isn't known: nothing can be kept from it yet. Refused, it
      // stays unknown once the refusal has come back (the read is not tried again).
      if (fails) {
        await waitFor(() => expect(refused).toBe(true), T);
        await waitFor(() => expect(app.queryClient.getQueryCache().findAll({ queryKey: ["feed-provider-resolve", "github"] }).some((q) => q.state.status === "error")).toBe(true), T);
      }
      const remove = await presetItem(user, /^Remove preset/);
      expect(remove).toHaveAttribute("aria-disabled", "true");
      expect(remove).toHaveTextContent("Core has not said yet what the chosen preset gives.");
      app.unmount();
    }
  });

  it("sets the trigger here as one value, and Reset gives it back to the default", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/feed-providers/hagezi?tab=settings&step=trigger");
    const form = await screen.findByRole("form", { name: "Edit feed provider" }, T);
    const trigger = form.querySelector(`[data-slot=origin][data-path="trigger"]`)!.parentElement!;
    await user.clear(within(trigger).getByLabelText(/^Min interval/));
    await user.type(within(trigger).getByLabelText(/^Min interval/), "10m");
    await waitFor(() => expect(form.querySelector(`[data-slot=origin][data-path="trigger"]`)).toHaveTextContent("Overridden"), T);
    await user.click(within(form).getByRole("button", { name: "Save feed provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    // The whole trigger is sent: its kind with the interval, never one field of it.
    expect((mutations(calls)[0]!.body as Rec).trigger).toEqual({ kind: "dynamic", min_interval: "10m" });
    // Reset gives the whole trigger back: the next save sends none.
    const origin = () => form.querySelector(`[data-slot=origin][data-path="trigger"]`) as HTMLElement;
    await waitFor(() => expect(origin()).toHaveTextContent("Overridden"), T);
    await user.click(within(origin()).getByRole("button", { name: /^Inherit When it is checked/ }));
    await waitFor(() => expect(origin()).toHaveTextContent("Picket default"), T);
    await user.click(within(form).getByRole("button", { name: "Save feed provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    expect(mutations(calls)[1]!.body as Rec).not.toHaveProperty("trigger");
  });
});

describe("a provider's settings", () => {
  it("names the feeds a save would delete and asks; nothing more is sent on no, and the confirmed save deletes them", async () => {
    const user = userEvent.setup();
    const { calls, feeds } = core();
    renderApp("/feed-providers/hagezi?tab=settings&step=files");
    const form = await screen.findByRole("form", { name: "Edit feed provider" }, T);
    await user.click(within(form).getByRole("button", { name: "Remove entry 1" }));
    expect(form).toHaveTextContent("If feeds would be deleted, the form names them and asks first.");
    await user.click(within(form).getByRole("button", { name: "Save feed provider" }));
    let ask = await screen.findByRole("alertdialog", undefined, T);
    expect(ask).toHaveTextContent("Delete the feeds this edit stops selecting?");
    expect(ask).toHaveTextContent("this edit stops selecting feeds hagezi-tif; they will be deleted.");
    await user.click(within(ask).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull(), T);
    expect(mutations(calls)).toHaveLength(1);
    expect(feeds.get("hagezi-tif")).toBeDefined();
    await user.click(within(form).getByRole("button", { name: "Save feed provider" }));
    ask = await screen.findByRole("alertdialog", undefined, T);
    const reads = (path: string) => calls.filter((c) => c.method === "GET" && c.path === path).length;
    const before = { feeds: reads("/feeds"), bundles: reads("/bundles") };
    await user.click(within(ask).getByRole("button", { name: "Save and delete them" }));
    await waitFor(() => expect(feeds.get("hagezi-tif")).toBeUndefined(), T);
    expect(mutations(calls).at(-1)?.query.get("delete_unselected")).toBe("true");
    // The save deleted a feed: the feeds and the bundles are read again, so the page counts
    // and names what is left.
    await waitFor(() => expect(reads("/feeds")).toBeGreaterThan(before.feeds), T);
    await waitFor(() => expect(reads("/bundles")).toBeGreaterThan(before.bundles), T);
    expect(await screen.findByText(/A provider cannot be deleted while it has feeds \(hagezi-ult, hagezi-pro, hagezi-old\)/, undefined, T)).toBeInTheDocument();
  });

  it("does not take or delete files from the Files tab while the settings hold a draft, and says why; other decisions stay", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/feed-providers/hagezi?tab=settings");
    const form = await screen.findByRole("form", { name: "Edit feed provider" }, T);
    await user.type(within(form).getByRole("textbox", { name: /^Name/ }), " lists");
    await user.click(tab(/^Files/));
    await user.click(within(await screen.findByRole("navigation", { name: "What to show" }, T)).getByRole("link", { name: /^To review/ }));
    await review();
    expect(document.querySelector("[data-slot=locked-note]")).toHaveTextContent("Save or discard your settings changes first: deleting a feed changes which files this provider takes.");
    expect(screen.getByRole("button", { name: "Delete HaGeZi TIF" })).toBeDisabled();
    // Turning a feed off or adding it to a bundle writes the feed or the bundle, not the provider.
    expect(screen.getByRole("button", { name: "Turn off HaGeZi TIF" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Add HaGeZi TIF to a bundle" })).toBeEnabled();
    await select(user, "HaGeZi TIF");
    expect(screen.getByRole("button", { name: /Delete…/ })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Delete HaGeZi TIF" })).toBeEnabled(), T);
    expect(mutations(calls)).toHaveLength(0);
  });

  it("links a problem to its field, and says one no control holds by name, without a link to nothing", async () => {
    const user = userEvent.setup();
    const issue = (field: string, message: string) => ({ field, message, severity: "error", code: "invalid" });
    core({
      extra: [
        {
          method: "PUT",
          path: "/feed-providers/hagezi",
          refuses: true,
          body: () => reply(422, { error: { code: "validation_failed", message: "the provider is not valid", issues: [issue("name", "is too long"), issue("config.owner", "no such owner"), issue("files[1].feed.format", "isn't a format"), issue("files[2]", "\"adblock/pro.txt\" is listed twice")] } }),
        },
      ],
    });
    renderApp("/feed-providers/hagezi?tab=settings");
    const form = await screen.findByRole("form", { name: "Edit feed provider" }, T);
    await user.type(within(form).getByRole("textbox", { name: /^Name/ }), " lists");
    await user.click(within(form).getByRole("button", { name: "Save feed provider" }));
    const summary = await waitFor(() => {
      const el = form.querySelector<HTMLElement>("[data-slot=error-summary]");
      expect(el).not.toBeNull();
      return el!;
    }, T);
    expect(within(summary).getByRole("link", { name: "Name" })).toBeInTheDocument();
    const unshown = summary.querySelector("[data-slot=unshown-problem]");
    expect(unshown).toHaveTextContent("The module's settings: no such owner");
    expect(within(unshown as HTMLElement).queryByRole("link")).toBeNull();
    // A problem core names inside a files entry is said at that entry, and its link leads there.
    expect(card(/^Which files become feeds/)).toHaveTextContent("2 problems");
    const second = within(form).getByRole("textbox", { name: /^Files to take \(entry 2\)/, hidden: true });
    expect(second).not.toBeVisible();
    await user.click(within(summary).getByRole("link", { name: "Files taken, entry 2" }));
    await waitFor(() => expect(second).toHaveFocus(), T);
    expect(second).toHaveAccessibleDescription(/the feed settings \(format\): isn't a format/);
    expect(within(form).getByRole("textbox", { name: /^Files to take \(entry 3\)/ })).toHaveAccessibleDescription(/is listed twice/);
    expect(within(form).getByRole("textbox", { name: /^Files to take \(entry 1\)/ })).not.toHaveAccessibleDescription(/format/);
  });

  it("keeps an entry's format in view when the module does not write it, and does not send what core would refuse", async () => {
    const user = userEvent.setup();
    const modules = (base()["/download-modules"] as Rec[]).map((m) => (m.id === "github" ? { ...m, formats: ["hosts", "plain"] } : m));
    const { calls } = core({ takes: [FILES.tif], extra: [{ path: "/download-modules", body: () => modules }] });
    renderApp("/feed-providers/hagezi?tab=settings&step=files");
    const form = await screen.findByRole("form", { name: "Edit feed provider" }, T);
    const entry = within(form).getByRole("textbox", { name: /^Files to take \(entry 1\)/ });
    await user.click(card(/^Basics/));
    await user.type(within(form).getByRole("textbox", { name: /^Name/ }), " lists");
    await user.click(card(/^Which files become feeds/));
    await user.click(within(form).getByRole("button", { name: "Save feed provider" }));
    await waitFor(() => expect(entry).toHaveAccessibleDescription(/the feed settings \(format\): a github feed's format must be hosts or plain/), T);
    expect(mutations(calls)).toHaveLength(0);
    // The saved format stays visible among the ones offered, marked as not the module's.
    const format = within(form).getByRole("combobox", { name: /^Format(?! options)/ });
    expect(format).toHaveTextContent("adblock (github does not write it)");
    await user.click(format);
    await user.click(await screen.findByRole("option", { name: "hosts" }));
    await user.click(within(form).getByRole("button", { name: "Save feed provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect((mutations(calls)[0]!.body as FeedProviderDef).files).toEqual([{ match: FILES.tif, feed: { format: "hosts" } }]);
  });

  it("does not offer to delete a provider that has feeds, and deletes one that has none", async () => {
    const user = userEvent.setup();
    const { calls, feeds } = core();
    const first = renderApp("/feed-providers/hagezi?tab=settings");
    expect(await screen.findByText(/A provider cannot be deleted while it has feeds \(hagezi-tif, hagezi-ult, hagezi-pro, hagezi-old\)/, undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Delete feed provider/ })).toBeNull();
    first.unmount();
    for (const id of ["hagezi-tif", "hagezi-ult", "hagezi-pro", "hagezi-old"]) feeds.remove(id);
    renderApp("/feed-providers/hagezi?tab=settings");
    await user.click(await screen.findByRole("button", { name: /Delete feed provider/ }, T));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    await user.click(within(dialog).getByRole("button", { name: /Delete/ }));
    await waitFor(() => expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /feed-providers/hagezi"]), T);
  });
});

describe("a provider's activity", () => {
  it("draws the checks read so far and says how far back they reach", async () => {
    core({
      checks: [
        { id: 3, t: "2026-11-23T10:20:00Z", cause: "trigger", ok: true, duration_ms: 420, error: null },
        { id: 2, t: "2026-11-23T10:05:00Z", cause: "check_now", ok: false, duration_ms: 90, error: "connection refused" },
        { id: 1, t: "2026-11-23T08:30:00Z", cause: "first", ok: true, duration_ms: null, error: null },
      ],
    });
    renderApp("/feed-providers/hagezi?tab=activity");
    const table = await screen.findByRole("table", { name: "Provider checks" }, T);
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(3);
    expect(rows[1]).toHaveTextContent("Failed");
    expect(rows[1]).toHaveTextContent("Check now");
    expect(rows[1]).toHaveTextContent("connection refused");
    expect(rows[2]).toHaveTextContent("Not recorded");
    expect(screen.getByText(/^From the 3 newest checks, back to .*: 1 failed\. That is every check kept\.$/)).toBeInTheDocument();
    expect(screen.getByText(/neither are its feeds' updates over time\. A feed's own updates are on the feed's page\./)).toBeInTheDocument();
  });

  it("labels an archive refusal and keeps core's words, which name the member", async () => {
    core({
      checks: [
        { id: 2, t: "2026-11-23T10:05:00Z", cause: "trigger", ok: false, duration_ms: 90, error: 'nested archive: "lists/ads.gz" is itself a gzip archive', archive_refusal: "nested" },
        { id: 1, t: "2026-11-23T08:30:00Z", cause: "first", ok: false, duration_ms: 80, error: "connection refused", archive_refusal: null },
      ],
    });
    renderApp("/feed-providers/hagezi?tab=activity");
    const table = await screen.findByRole("table", { name: "Provider checks" }, T);
    const [refused, other] = within(table).getAllByRole("row").slice(1);
    expect(refused).toHaveTextContent("Nested archive");
    expect(refused).toHaveTextContent('"lists/ads.gz" is itself a gzip archive');
    expect(within(refused!).getByText("Nested archive").closest("[data-tone]")).toHaveAttribute("data-tone", "critical");
    expect(other).toHaveTextContent("connection refused");
    expect(within(other!).queryByText("Nested archive")).toBeNull();
  });
});

describe("what the pages work out", () => {
  it("keeps, on Remove preset, every leaf the preset gives, nested ones too, or a broken preset's last definition (#70, unit)", () => {
    const view = {
      stored: {},
      inherited: {},
      effective: { config: { url: "https://x.example/l", headers: { A: "1", B: "2" }, archive: "auto" }, trigger: { kind: "dynamic" } },
      provenance: { "config.url": { source: "preset", preset: "p" }, "config.headers.A": { source: "preset", preset: "p" }, "config.headers.B": { source: "override" }, "config.archive": { source: "default" }, trigger: { source: "default" } },
      chain: [],
    } as unknown as ResolvedView;
    const set = (p: string) => p === "config.headers.B";
    expect(keptOnRemove(view, null, set)).toEqual(["config.url", "config.headers.A"]);
    // A preset core cannot build: the definition core keeps running, whatever it says of sources.
    expect(keptOnRemove(view, { ...view, preset_problem: "gone" }, set)).toEqual(["config.url", "config.headers.A", "config.archive", "trigger"]);
  });

  it("leaves a files entry's unset rule options and format options out instead of sending null (#70, unit)", () => {
    expect(withoutUnset({ format: "plain", rule_policy: { redirects: null, client_rules: "keep" }, format_options: { domains_as: null } })).toEqual({ format: "plain", rule_policy: { client_rules: "keep" } });
  });

  const feed = (id: string, over: Partial<FeedDef> = {}): FeedDef => ({ id, provider: "p", enabled: true, ...over });
  const bundle = (feeds: string[]): BundleDef => ({ id: "b", feeds: feeds.map((f) => ({ feed: f })) });

  it("counts a feed as waiting while it is on and in no bundle", () => {
    const feeds = [feed("a"), feed("b"), feed("c", { enabled: false }), feed("d", { provider: "q" }), feed("m", { provider: null })];
    expect(pendingReview("p", feeds, [bundle(["b"])]).map((f) => f.id)).toEqual(["a"]);
    expect([...pendingByProvider(feeds, [bundle(["b"])])]).toEqual([
      ["p", 1],
      ["q", 1],
    ]);
  });

  it("excludes a deleted feed's file as a pattern that matches only it, once, and not past the cap", () => {
    expect(globEscape("adblock/pro.txt")).toBe("adblock/pro.txt");
    expect(globEscape("a*b\\c")).toBe("a\\*b\\\\c");
    const p = { id: "p", exclude: ["x"] } as FeedProviderDef;
    expect(excludeFiles(p, ["a", "a", "x", "b*"])).toEqual({ next: { id: "p", exclude: ["x", "a", "b\\*"] }, adds: ["a", "b\\*"], total: 3 });
    const full = { id: "p", exclude: Array.from({ length: EXCLUDE_CAP }, (_, i) => `f${i}`) } as FeedProviderDef;
    expect(excludeFiles(full, ["one-more"]).next).toBeNull();
  });

  it("reads the skipped files from the two alerts that hold them, and a provider's state from its status", () => {
    const got = skippedFiles([alert({ details: { skipped: ["a", "b"], count: 9 } }), alert({ kind: "feed_limit_reached", details: { skipped: 4, files: ["c"], limit: 10, feeds: 10 } }), alert({ state: "resolved", details: { skipped: ["z"], count: 1 } })], "hagezi");
    expect(got.map((s) => [s.reason, s.count, s.files])).toEqual([
      ["cap", 9, ["a", "b"]],
      ["limit", 4, ["c"]],
    ]);
    const st = { failing_since: null, listing_incomplete: false, paused_until: null, checking: false } as ProviderStatus;
    expect(providerState({ enabled: false }, st)).toBe("off");
    expect(providerState({ enabled: true }, undefined)).toBeNull();
    expect(providerState({ enabled: true }, { ...st, failing_since: "2026-11-23T00:00:00Z", checking: true })).toBe("failing");
    expect(providerState({ enabled: true }, { ...st, checking: true })).toBe("checking");
    expect(providerState({ enabled: true }, st)).toBe("ok");
  });

  it("turns the checks read into a line of those that worked and one of those that failed, an hour a point", () => {
    const lines = checksPerHour([
      { t: "2026-11-23T10:20:00Z", ok: true },
      { t: "2026-11-23T10:05:00Z", ok: false },
      { t: "2026-11-23T08:30:00Z", ok: true },
    ]);
    const h = (iso: string) => Date.parse(iso) / 1000;
    expect(lines.map((l) => [l.name, l.points])).toEqual([
      ["worked", [[h("2026-11-23T08:00:00Z"), 1], [h("2026-11-23T09:00:00Z"), 0], [h("2026-11-23T10:00:00Z"), 1]]],
      ["failed", [[h("2026-11-23T08:00:00Z"), 0], [h("2026-11-23T09:00:00Z"), 0], [h("2026-11-23T10:00:00Z"), 1]]],
    ]);
    expect(checksPerHour([])).toEqual([]);
  });
});
