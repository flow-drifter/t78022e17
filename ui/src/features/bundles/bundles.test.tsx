// Bundles (DESIGN §9 journeys 3 and 9: add lists to a bundle and follow them to the edges): several
// feeds picked and added together, what the change does said before it is saved, the outcome
// kept on the page, and the change followed.
import { afterEach, describe, expect, it } from "vitest";
import { renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearFollows, useFollow } from "@/features/rollout/follow";
import { mockApi, mutations, reply, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import type { BundleDef, BundleDetail } from "@/api/types";
import { builtStage } from "./delivery";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;

afterEach(() => clearFollows());

function core(extra: Route[] = []) {
  let bundle: Rec = { purpose: "block", feeds: [{ feed: "manual-block" }], hot_max_mib: null, id: "b-ads", max_shard_keys: 1_000_000, name: "Ads" };
  const base = mockApi().fixtures;
  const feeds = (base["/feeds"] as { items: Rec[] }).items;
  const profiles = (base["/profiles"] as { items: Rec[] }).items;
  const status = base["/bundles/block-common/status"] as Rec;
  const more = [
    { ...feeds[0], id: "oisd-small", name: "OISD small", provider: "oisd" },
    { ...feeds[0], id: "hagezi-light", name: "Hagezi light", provider: "hagezi" },
    { ...feeds[0], id: "hagezi-pro", name: "Hagezi pro", provider: "hagezi" },
  ];
  return mockApi([
    ...extra,
    { method: "GET", path: "/bundles", pure: true, body: () => ({ items: [bundle], next_cursor: null }) },
    { method: "GET", path: "/bundles/b-ads", pure: true, body: () => bundle },
    {
      method: "PUT",
      path: "/bundles/b-ads",
      body: (c: Call) => {
        bundle = c.body as Rec;
        return { id: "b-ads", entity: bundle, warnings: [] };
      },
    },
    { path: "/bundles/b-ads/status", body: { ...status, bundle: "b-ads", feed_runs: { "manual-block": 7 }, behind_feeds: [] } },
    { path: "/bundles/b-ads/versions", body: base["/bundles/block-common/versions"] },
    { path: "/bundles/b-ads/safety-findings", body: base["/bundles/block-common/safety-findings"] },
    { path: "/feeds", body: { items: [...feeds, ...more], next_cursor: null } },
    { path: "/profiles", body: { items: profiles.map((p) => (p.id === "default" ? { ...p, block: ["block-common", "b-ads"] } : p)), next_cursor: null } },
  ]);
}

describe("adding feeds to a bundle", () => {
  it("adds several picked feeds together, says what the change does before saving, and follows it after", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/bundles/b-ads");
    const candidates = await screen.findByRole("table", { name: "Feeds that can be added" }, T);
    // Nothing is selected: no bulk bar.
    expect(screen.queryByRole("region", { name: "Selected rows" })).toBeNull();
    await user.click(within(candidates).getByRole("checkbox", { name: "Select OISD small" }));
    await user.click(within(candidates).getByRole("checkbox", { name: "Select Hagezi light" }));
    const bar = screen.getByRole("region", { name: "Selected rows" });
    expect(bar).toHaveTextContent("2 selected");
    await user.click(within(bar).getByRole("button", { name: "Add 2 feeds" }));

    // Staged, not saved: both are in the bundle's table as additions, and out of the candidates.
    const table = screen.getByRole("table", { name: "Bundle feeds" });
    expect(within(table).getAllByText("Will be added")).toHaveLength(2);
    expect(within(screen.getByRole("table", { name: "Feeds that can be added" })).queryByRole("link", { name: "OISD small" })).toBeNull();
    expect(screen.queryByRole("region", { name: "Selected rows" })).toBeNull();
    expect(mutations(calls)).toHaveLength(0);

    // What it does, before saving: who is reached, and that edges keep the current version until the new one is applied.
    const impact = document.querySelector<HTMLElement>("[data-slot=impact]")!;
    expect(impact).toHaveTextContent("What this change does");
    expect(impact).toHaveTextContent("Names listed by OISD small, Hagezi light become blocked for the profiles that use this bundle.");
    await waitFor(() => expect(impact).toHaveTextContent(/Used by default\./), T);
    expect(impact).toHaveTextContent("Edges keep the current version until the new one is built, published and applied");

    // One of them is taken back before saving.
    await user.click(within(table).getByRole("button", { name: "Undo the change to Hagezi light" }));
    expect(within(table).getAllByText("Will be added")).toHaveLength(1);
    await user.click(within(screen.getByRole("table", { name: "Feeds that can be added" })).getByRole("button", { name: "Add Hagezi pro" }));

    await user.click(screen.getByRole("button", { name: "Save feeds" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/bundles/b-ads", body: { id: "b-ads", feeds: [{ feed: "manual-block" }, { feed: "oisd-small" }, { feed: "hagezi-pro" }] } });
    // The outcome stays on the page, not in a toast that is gone in a second.
    const outcome = await waitFor(() => {
      const el = document.querySelector<HTMLElement>("[data-slot=outcome][data-state=done]");
      expect(el).not.toBeNull();
      return el!;
    }, T);
    expect(outcome).toHaveTextContent("Feeds saved. The bundle is being rebuilt; its way to the edges is shown above.");
    expect(document.querySelector("[data-slot=impact]")).toBeNull();
    // The delivery chain says the saved feeds are not built yet, and the change is followed.
    await waitFor(() => expect(within(screen.getByRole("list", { name: "Delivery to edges" })).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);
    const chain = screen.getByRole("list", { name: "Delivery to edges" });
    expect(within(chain).getByText("The saved feeds are not in a built version yet")).toBeInTheDocument();
    expect(within(chain).getByText("Applied").closest("li")).toHaveAttribute("data-state", "waiting");
    // From the build attempt read before the save: a failure up to it is not this change's outcome.
    expect(renderHook(() => useFollow("bundle:b-ads")).result.current).toMatchObject({ what: "Feeds saved", attempt: 1 });
  });

  it("keeps a refused save on the page with core's reasons, and the staged change with it", async () => {
    const user = userEvent.setup();
    const refusal = { error: { code: "validation_failed", message: "the bundle is not valid", issues: [{ severity: "error", code: "feed_disabled", message: "feed oisd-small is disabled", field: "feeds" }] } };
    const { calls } = core([{ method: "PUT", path: "/bundles/b-ads", refuses: true, body: () => reply(422, refusal) }]);
    renderApp("/bundles/b-ads");
    const candidates = await screen.findByRole("table", { name: "Feeds that can be added" }, T);
    await user.click(within(candidates).getByRole("button", { name: "Add OISD small" }));
    await user.click(screen.getByRole("button", { name: "Save feeds" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    const failed = await screen.findByRole("alert", undefined, T);
    expect(failed).toHaveAttribute("data-slot", "outcome");
    expect(failed).toHaveTextContent("The feeds were not saved");
    expect(failed).toHaveTextContent("feed oisd-small is disabled");
    // Still staged, still unsaved: nothing is followed.
    expect(within(screen.getByRole("table", { name: "Bundle feeds" })).getByText("Will be added")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save feeds" })).toBeEnabled();
    expect(renderHook(() => useFollow("bundle:b-ads")).result.current).toBeNull();
    // It stays until dismissed.
    await user.click(within(failed).getByRole("button", { name: "Dismiss" }));
    expect(document.querySelector("[data-slot=outcome]")).toBeNull();
  });

  it("removes a feed only on Save, and says what stops", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/bundles/b-ads");
    const table = await screen.findByRole("table", { name: "Bundle feeds" }, T);
    await user.click(await within(table).findByRole("button", { name: "Remove Manual block" }, T));
    expect(within(table).getByText("Will be removed")).toBeInTheDocument();
    expect(document.querySelector("[data-slot=impact]")).toHaveTextContent("Names listed only by Manual block stop being blocked by this bundle.");
    expect(mutations(calls)).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Discard changes" }));
    expect(within(table).queryByText("Will be removed")).toBeNull();
    expect(document.querySelector("[data-slot=impact]")).toBeNull();
  });

  it("shows a feed named like an Object.prototype property as not yet built when feed_runs is empty", async () => {
    const base = mockApi().fixtures;
    const feeds = (base["/feeds"] as { items: Rec[] }).items;
    const status = base["/bundles/block-common/status"] as Rec;
    const bundle: Rec = { purpose: "block", feeds: [{ feed: "constructor" }], hot_max_mib: null, id: "b-proto", max_shard_keys: 1_000_000, name: "Proto" };
    const protoFeed: Rec = { ...feeds[0], id: "constructor", name: "Constructor feed" };
    core([
      { method: "GET", path: "/bundles", pure: true, body: () => ({ items: [bundle], next_cursor: null }) },
      { method: "GET", path: "/bundles/b-proto", pure: true, body: () => bundle },
      { path: "/bundles/b-proto/status", body: { ...status, bundle: "b-proto", feed_runs: {}, behind_feeds: ["constructor"] } },
      { path: "/bundles/b-proto/versions", body: base["/bundles/block-common/versions"] },
      { path: "/bundles/b-proto/safety-findings", body: base["/bundles/block-common/safety-findings"] },
      { path: "/feeds", body: { items: [...feeds, protoFeed], next_cursor: null } },
    ]);
    renderApp("/bundles/b-proto");
    const table = await screen.findByRole("table", { name: "Bundle feeds" }, T);
    await waitFor(() => expect(within(table).getByText("Not in a built version yet")).toBeInTheDocument(), T);
    expect(within(table).queryByText("Built with its current content")).toBeNull();
  });

  it("shows feed freshness from core's behind_feeds rather than comparing latest_run.id in the UI", async () => {
    const base = mockApi().fixtures;
    const status = base["/bundles/block-common/status"] as Rec;
    const feedStatusBody = base["/feed-status"] as { items: Rec[] };
    const feedStatuses = {
      ...feedStatusBody,
      items: feedStatusBody.items.map((f) =>
        f.feed === "manual-block" ? { ...f, latest_run: { ...(f.latest_run as Rec), id: 99, status: "accepted" } } : f,
      ),
    };
    core([
      { path: "/feed-status", body: feedStatuses },
      { path: "/bundles/b-ads/status", body: { ...status, bundle: "b-ads", feed_runs: { "manual-block": 7 }, behind_feeds: [] } },
    ]);
    const first = renderApp("/bundles/b-ads");
    const table = await screen.findByRole("table", { name: "Bundle feeds" }, T);
    await waitFor(() => expect(within(table).getByText("Built with its current content")).toBeInTheDocument(), T);
    first.unmount();

    core([
      { path: "/feed-status", body: feedStatuses },
      { path: "/bundles/b-ads/status", body: { ...status, bundle: "b-ads", feed_runs: { "manual-block": 7 }, behind_feeds: ["manual-block"] } },
    ]);
    renderApp("/bundles/b-ads");
    const table2 = await screen.findByRole("table", { name: "Bundle feeds" }, T);
    await waitFor(() => expect(within(table2).getByText("Newer content waits for the next build")).toBeInTheDocument(), T);
  });

  it("sends base_revision on bundle feed edits and retries on 409 intent_changed without losing a concurrent edit", async () => {
    const user = userEvent.setup();
    const rev1 = "11111111111111111111111111111111";
    const rev2 = "22222222222222222222222222222222";
    const rev3 = "33333333333333333333333333333333";
    let bundle: Rec = { purpose: "block", feeds: [{ feed: "manual-block" }], hot_max_mib: null, id: "b-ads", max_shard_keys: 1_000_000, name: "Ads", revision: rev1 };
    let putCount = 0;
    const { calls } = core([
      { method: "GET", path: "/bundles", pure: true, body: () => ({ items: [bundle], next_cursor: null }) },
      { method: "GET", path: "/bundles/b-ads", pure: true, body: () => bundle },
      {
        method: "PUT",
        path: "/bundles/b-ads",
        body: (c: Call) => {
          putCount++;
          if (putCount === 1) {
            // Another operator added hagezi-light between our GET and PUT.
            bundle = { ...bundle, feeds: [{ feed: "manual-block" }, { feed: "hagezi-light" }], revision: rev2 };
            return reply(409, { error: { code: "intent_changed", message: "this bundle changed since its settings were read" } });
          }
          expect(c.query.get("base_revision")).toBe(rev2);
          bundle = { ...(c.body as Rec), revision: rev3 };
          return { id: "b-ads", entity: bundle, warnings: [] };
        },
      },
    ]);
    renderApp("/bundles/b-ads");
    const candidates = await screen.findByRole("table", { name: "Feeds that can be added" }, T);
    await user.click(within(candidates).getByRole("button", { name: "Add OISD small" }));
    await user.click(screen.getByRole("button", { name: "Save feeds" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    expect(mutations(calls)[0]!.query.get("base_revision")).toBe(rev1);
    expect(mutations(calls)[1]!.query.get("base_revision")).toBe(rev2);
    expect(mutations(calls)[1]!.body).toMatchObject({
      id: "b-ads",
      feeds: [{ feed: "manual-block" }, { feed: "hagezi-light" }, { feed: "oisd-small" }],
    });
  });
});

describe("the built stage of a followed change (#148)", () => {
  const bundle = { id: "b", feeds: [] } as BundleDef;
  const failed = { building: false, status: "failed", previous: "version", attempt: 3, error: "out of memory", built_at: "2026-11-23T10:40:34Z", feed_runs: {} } as unknown as BundleDetail;
  const follow = { what: "Feeds saved", since: 0, attempt: 3 };

  it("doesn't take the failure of a build from before the change for its outcome", () => {
    expect(builtStage(bundle, failed, follow)).toMatchObject({ state: "waiting", detail: "Waiting for the build of this change" });
  });

  it("takes a later attempt's failure as the change's, and any failure as such without a followed change", () => {
    expect(builtStage(bundle, { ...failed, attempt: 4 }, follow)).toMatchObject({ state: "failed" });
    expect(builtStage(bundle, failed)).toMatchObject({ state: "failed" });
    expect(builtStage(bundle, { ...failed, building: true }, follow)).toMatchObject({ state: "active" });
  });

  it("says what a failed build left: a retained build, or none after a failed first build (#261)", () => {
    expect(builtStage(bundle, failed).detail).toBe("The last build failed; the previous build is retained");
    expect(builtStage(bundle, { ...failed, previous: "none", built_at: null }).detail).toBe("The last build failed; no build has succeeded yet");
  });
});
