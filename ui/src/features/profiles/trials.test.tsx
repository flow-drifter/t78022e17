// A trial's page (DESIGN §9 journey 5, §11 area 2): what a block bundle would have blocked in a
// profile, how far those figures go, and the decision to stop or enforce it, against core's
// captured trial results (test/core-w5.ts).
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryHistory } from "@tanstack/react-router";
import { App } from "@/app";
import { createAppRouter } from "@/router";
import { nextOrder } from "@/api/order";
import { latestEntityReadOrder, qk } from "@/api/queries";
import { clearProfileConflictIfSatisfied, setProfileConflict } from "./trial-page";
import { W5 } from "@/test/core-w5";
import { reply, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { clearFollows } from "@/features/rollout/follow";
import { TRIAL_DEVICE_ROWS, TRIAL_FACTS } from "./model";
import { BUNDLE_STATUS, DEFAULT, KIDS, T, VALIDATOR, core, page, profileChange, puts, trialMetric, type Rec } from "./testing";

afterEach(() => clearFollows());

const EDGE = W5["trial edge"] as string;
const RESULTS = W5["/trial-results"] as { total: number; names: Rec[]; devices: Rec[]; limits: string[] };
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const figure = (label: string) => screen.getByText(label, { selector: "div.text-caption" }).parentElement as HTMLElement;
const results = (body: unknown) => ({ method: "GET", path: "/trial-results", body });
const TRIAL = "/profiles/kids/trials/block-new";

describe("a trial's results", () => {
  it("shows what the bundle would have blocked by name with the matching rules, the devices, and what a trial checks", async () => {
    const { calls } = core();
    renderApp(TRIAL);
    expect(await screen.findByRole("heading", { name: "Trial of block-new", level: 1 }, T)).toBeInTheDocument();
    const names = await screen.findByRole("table", { name: "Names it would have blocked" }, T);
    expect(Object.fromEntries(gets(calls, "/trial-results")[0]!.query)).toEqual({ profile: "kids", bundle: "block-new", window: "24h", edge: "all" });
    expect(within(names).getAllByText("||trial.example^")).toHaveLength(2);
    expect(within(names).getAllByText("(Would have blocked)")).toHaveLength(2);
    // The query list has no filter for "would have been blocked by this bundle": the link says what it opens.
    const name = new URL(within(names).getByRole("link", { name: "All queries for sub.trial.example under this profile" }).getAttribute("href")!, "http://x");
    expect(name.pathname).toBe("/queries");
    expect(Object.fromEntries(name.searchParams)).toMatchObject({ name: "sub.trial.example", match: "exact", profile: "kids", range: "24h" });
    const devices = screen.getByRole("table", { name: "Devices it would have affected" });
    const all = new URL(within(devices).getByRole("link", { name: "All queries of tablet under this profile" }).getAttribute("href")!, "http://x");
    expect(Object.fromEntries(all.searchParams)).toMatchObject({ device: "tablet", profile: "kids" });
    expect(all.searchParams.has("source")).toBe(false);
    expect(screen.getByText(/All its queries opens every query of the device under this profile, not only the matches/)).toBeInTheDocument();
    // Core keys a match the edges tied to no device by its source address. That key is a device's
    // too (core lists the device under it), so its page opens; the row says what the key is, and
    // its queries are asked by that key, which core's device filter matches (A-60).
    const address = within(devices).getByRole("link", { name: "192.0.2.11" });
    expect(address).toHaveAttribute("href", expect.stringMatching(/^\/devices\/192\.0\.2\.11\?/));
    expect(address.closest("td")).toHaveTextContent("Source address: the edges did not identify the device");
    expect(within(devices).getByRole("link", { name: "tablet" }).closest("td")).not.toHaveTextContent("Source address");
    const from = new URL(within(devices).getByRole("link", { name: "All queries of 192.0.2.11 under this profile" }).getAttribute("href")!, "http://x");
    expect(from.pathname).toBe("/queries");
    expect(Object.fromEntries(from.searchParams)).toMatchObject({ device: "192.0.2.11", profile: "kids", range: "24h" });
    expect(from.searchParams.has("source")).toBe(false);

    expect(figure("Would have blocked")).toHaveTextContent("2");
    expect(figure("Checked now")).toHaveTextContent("All queries");
    // Below core's limits both lists are whole, and say so; the devices' note says what a row is.
    expect(screen.getByText("Every name it would have blocked in this time range: 2 names.")).toBeInTheDocument();
    expect(screen.getByText(`2 devices would have been affected in this time range. ${TRIAL_DEVICE_ROWS}`)).toBeInTheDocument();
    expect(screen.queryByText(/in no row here/)).toBeNull();

    const facts = screen.getByRole("list", { name: "What a trial checks" });
    for (const f of TRIAL_FACTS) expect(within(facts).getByText(f)).toBeInTheDocument();
    expect(within(facts).getByText(/How many queries are still waiting to be checked is not reported by core/)).toBeInTheDocument();
    // Core's own limit sentences are said in the UI's words already: none is repeated.
    expect(within(facts).queryByText(/Core adds/)).toBeNull();

    expect(screen.getByRole("button", { name: "Enforce…" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Stop trial…" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "The bundle's list safety check findings" })).toHaveAttribute("href", "/bundles/block-new?tab=findings");
    expect(screen.getByRole("link", { name: "The profile's protection" })).toHaveAttribute("href", "/profiles/kids?tab=protection");
  });

  it("shows a limit core states that the UI does not already say", async () => {
    core(undefined, [results({ ...RESULTS, limits: [...RESULTS.limits, "Names longer than 200 bytes are skipped."] })]);
    renderApp(TRIAL);
    const facts = await screen.findByRole("list", { name: "What a trial checks" }, T);
    expect(await within(facts).findByText("Names longer than 200 bytes are skipped.", undefined, T)).toBeInTheDocument();
    expect(within(facts).getAllByText(/Core adds/)).toHaveLength(1);
  });

  it("keeps what a trial checks on the page, and counts from the metric, while the results cannot be read", async () => {
    core(undefined, [results(() => reply(503, { error: { code: "unavailable", message: "core is busy" } })), { method: "GET", path: "/metrics", body: trialMetric("kids", "block-new", [3, 4]) }]);
    renderApp(TRIAL);
    const facts = await screen.findByRole("list", { name: "What a trial checks" }, T);
    for (const f of TRIAL_FACTS) expect(within(facts).getByText(f)).toBeInTheDocument();
    await waitFor(() => expect(figure("Would have blocked")).toHaveTextContent("7"), T);
    expect(figure("Would have blocked")).toHaveTextContent("from the metric, because the detailed results could not be read");
  });

  it("counts from the chosen edge's metric as core records it (per edge, profile and bundle)", async () => {
    const chart = (W5["/metrics?series=trial_would_block&edge={edge}"] as { body: { series: { points: [number, number | null][] }[] } }).body;
    const sum = chart.series[0]!.points.reduce((n, [, v]) => n + (v ?? 0), 0);
    expect(sum).toBeGreaterThan(0);
    core([DEFAULT, VALIDATOR, { ...KIDS, id: "p1", trial_bundles: ["trial-b"] }], [
      results(() => reply(503, { error: { code: "unavailable", message: "core is busy" } })),
      { method: "GET", path: "/metrics", body: (c: Call) => (c.query.get("edge") === EDGE ? chart : { step_s: 300, series: [] }) },
    ]);
    renderApp(`/profiles/p1/trials/trial-b?edge=${EDGE}`);
    await waitFor(() => expect(figure("Would have blocked")).toHaveTextContent(String(sum)), T);
  });

  it("asks core for the chosen edge's results and the chosen edge's metric", async () => {
    const { calls } = core(undefined, [{ method: "GET", path: "/metrics", body: (c: Call) => (c.query.get("edge") === EDGE ? trialMetric("kids", "block-new", [1], EDGE) : { step_s: 300, series: [] }) }]);
    renderApp(`${TRIAL}?edge=${EDGE}`);
    await screen.findByRole("table", { name: "Names it would have blocked" }, T);
    await waitFor(() => expect(gets(calls, "/metrics").some((c) => c.query.get("series") === "trial_would_block")).toBe(true), T);
    expect(gets(calls, "/metrics").filter((c) => c.query.get("series") === "trial_would_block").every((c) => c.query.get("edge") === EDGE)).toBe(true);
    expect(gets(calls, "/trial-results").every((c) => c.query.get("edge") === EDGE)).toBe(true);
    expect(figure("Would have blocked")).toHaveTextContent("one edge");
  });

  it("states the total and the lists only as far as core's limits allow", async () => {
    const many = Array.from({ length: 100 }, (_, i) => ({ name: `n${i}.example`, count: 100 - i, stage: "query", matches: [] }));
    core(undefined, [results({ ...RESULTS, total: 200_000, names: many })]);
    renderApp(TRIAL);
    await screen.findByRole("table", { name: "Names it would have blocked" }, T);
    // At the per-hour read limit the total is a lower bound.
    expect(figure("Would have blocked")).toHaveTextContent("at least 200,000");
    // Matches may be unread, so names and devices can be missing: no device count is stated.
    expect(screen.getByText(/^With 200,000 matches or more, core may not have read them all.* Names can be missing from this list/)).toBeInTheDocument();
    expect(screen.getByText(/^With 200,000 matches or more, core may not have read them all.* Devices can be missing.*How many devices are affected is not known\./)).toBeInTheDocument();
    expect(screen.queryByText(/devices would have been affected/)).toBeNull();
  });

  it("counts the devices of a short list whatever the number of matches: core's limits are on different names and devices", async () => {
    core(undefined, [results({ ...RESULTS, total: 60_000 })]);
    renderApp(TRIAL);
    await screen.findByRole("table", { name: "Devices it would have affected" }, T);
    expect(figure("Would have blocked")).toHaveTextContent("60,000");
    expect(screen.getByText("Every name it would have blocked in this time range: 2 names.")).toBeInTheDocument();
    expect(screen.getByText(`2 devices would have been affected in this time range. ${TRIAL_DEVICE_ROWS}`)).toBeInTheDocument();
  });

  it("shows a seen device's name for an address key, with the address, and nothing to open for a record without either", async () => {
    core(undefined, [
      results({ ...RESULTS, total: 3, devices: [{ key: "192.0.2.11", count: 1 }, { key: "02:aa:bb:cc:dd:02", count: 1 }, { key: "", count: 1 }] }),
      { method: "GET", path: "/devices", body: { items: [{ key: "192.0.2.11", addresses: ["192.0.2.11"], macs: [], queries: 4, ptr: "printer.lan" }], truncated: false } },
    ]);
    renderApp(TRIAL);
    const devices = await screen.findByRole("table", { name: "Devices it would have affected" }, T);
    const named = await within(devices).findByRole("link", { name: "printer.lan" }, T);
    expect(named).toHaveAttribute("href", expect.stringMatching(/^\/devices\/192\.0\.2\.11\?/));
    expect(named.closest("td")).toHaveTextContent("Source address 192.0.2.11: the edges did not identify the device");
    // A MAC address has an address's letters: it is a device's key, asked for as the device.
    const mac = within(devices).getByRole("link", { name: "02:aa:bb:cc:dd:02" });
    expect(mac.closest("td")).not.toHaveTextContent("Source address");
    expect(new URL(within(devices).getByRole("link", { name: "All queries of 02:aa:bb:cc:dd:02 under this profile" }).getAttribute("href")!, "http://x").searchParams.get("device")).toBe("02:aa:bb:cc:dd:02");
    const none = within(devices).getByText("No device or source address recorded").closest("tr") as HTMLElement;
    expect(within(none).queryByRole("link")).toBeNull();
  });

  it("says that a full list holds 100 or more, not how many there are", async () => {
    const many = Array.from({ length: 100 }, (_, i) => ({ name: `n${i}.example`, count: 2, stage: "query", matches: [] }));
    core(undefined, [results({ ...RESULTS, total: 900, names: many })]);
    renderApp(TRIAL);
    await screen.findByRole("table", { name: "Names it would have blocked" }, T);
    expect(screen.getByText("The 100 names with the most matches. There are 100 or more.")).toBeInTheDocument();
    expect(figure("Would have blocked")).toHaveTextContent(/^Would have blocked900/);
  });

  it("reads only the ranges core's trial results take, and says so for a link that asked for another", async () => {
    const { calls } = core();
    renderApp(`${TRIAL}?from=2026-11-20T00:00:00Z&to=2026-11-21T00:00:00Z`);
    expect(await screen.findByText(/Trial results can only be read for the last hour, 6 hours, 24 hours or 3 days, ending now/, undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(gets(calls, "/trial-results").length).toBeGreaterThan(0), T);
    expect(gets(calls, "/trial-results").every((c) => c.query.get("window") === "24h")).toBe(true);
  });

  it("says when the trial started, or that the journal's newest rows do not hold its start", async () => {
    core();
    const first = renderApp(TRIAL);
    await waitFor(() => expect(figure("On trial since")).toHaveTextContent("Not known: its start is not among the profile's last 200 recorded changes"), T);
    expect(figure("On trial since")).toHaveTextContent("Queries from before the start are not checked.");
    first.unmount();
    core(undefined, [{ method: "GET", path: "/config-changes", body: page([profileChange(31, "2026-11-20T08:15:00Z", "kids", { trial_bundles: { before: [], after: ["block-new"] } })]) }]);
    renderApp(TRIAL);
    await waitFor(() => expect(figure("On trial since")).toHaveTextContent(/Nov.*2026/), T);
  });

  it("shows waiting, not zero, for a bundle that has no built version", async () => {
    core(undefined, [{ method: "GET", path: "/bundle-status", body: [...BUNDLE_STATUS, { ...BUNDLE_STATUS[1], bundle: "block-new", head: null, built_at: null }] }, results({ ...RESULTS, total: 0, names: [], devices: [] })]);
    renderApp(TRIAL);
    expect((await screen.findAllByText("Waiting for the bundle's first build", undefined, T)).length).toBeGreaterThan(0);
    await waitFor(() => expect(figure("Would have blocked")).toHaveTextContent("No data yet"), T);
    expect(figure("Would have blocked")).not.toHaveTextContent(/^Would have blocked0/);
    expect(screen.getAllByText("Nothing checked yet.").length).toBeGreaterThan(0);
  });

  it("warns that the trial sees only what the profile logs now", async () => {
    core([DEFAULT, VALIDATOR, { ...KIDS, query_log: "blocked_and_problems" }]);
    renderApp(TRIAL);
    expect(await screen.findByText("Query log is Blocked and problem queries", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/Ordinary allowed queries, the ones a trial is about, are not logged/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open the profile's settings" })).toHaveAttribute("href", "/profiles/kids?tab=settings");
    expect(figure("Checked now")).toHaveTextContent("Only what the profile logs can be checked.");
  });

  it("marks the device the reader came from, and says the trial is the whole profile's", async () => {
    core();
    renderApp(`${TRIAL}?device=tablet`);
    expect(await screen.findByText("You came here from the device tablet", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/A trial, and enforcing it, cover the whole profile, not this device alone\./)).toBeInTheDocument();
    const devices = await screen.findByRole("table", { name: "Devices it would have affected" }, T);
    expect(within(devices).getByText("The device you came from").closest("tr")).toHaveTextContent("tablet");
    expect(screen.getByText("It is marked in the list of devices below.")).toBeInTheDocument();
  });

  it("says that a bundle no longer on trial is enforced, and offers nothing to decide", async () => {
    core();
    renderApp("/profiles/kids/trials/block-common");
    expect(await screen.findByText("This bundle is enforced in this profile now", undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Enforce…" })).toBeNull();
    expect(figure("On trial since")).toHaveTextContent("Not on trial now");
    // The page's badge says what the bundle does here now, not that it once observed.
    expect(screen.queryByText("Observing")).toBeNull();
    expect(screen.getByText("Enforcing")).toBeInTheDocument();
  });
});

describe("deciding a trial", () => {
  it("enforces for the whole profile after saying who that reaches, and follows the change to the edges", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp(TRIAL);
    await user.click(await screen.findByRole("button", { name: "Enforce…" }, T));
    const dialog = await screen.findByRole("alertdialog", { name: "Enforce block-new for the whole profile Kids?" }, T);
    expect(dialog).toHaveTextContent("Names it matches are blocked for every device that gets this profile, once the edges apply the change.");
    expect(dialog).toHaveTextContent("No device chose it by its DoH URL or DoT name in the last 24 hours of logged queries.");
    const affected = await within(dialog).findByRole("list", { name: "Affected objects" }, T);
    // The client entry that assigns the profile, and the seen devices that get it.
    expect(within(affected).getAllByRole("link", { name: /tablet/ }).length).toBeGreaterThan(1);
    expect(puts(c.calls)).toHaveLength(0);
    await user.click(within(dialog).getByRole("button", { name: "Enforce for the whole profile" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).toMatchObject({ id: "kids", name: "Kids", block: ["block-common", "block-new"], trial_bundles: [] });
    expect(await screen.findByRole("region", { name: "This profile's way to the edges" }, T)).toHaveTextContent("block-new enforced");
    expect(await screen.findByText("This bundle is enforced in this profile now", undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Enforce…" })).toBeNull();
  });

  it("enforces on the profile's intent as core has it then, keeping what was set elsewhere (#71)", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp(TRIAL);
    await user.click(await screen.findByRole("button", { name: "Enforce…" }, T));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    // Set elsewhere to what it inherits: nothing the page shows changes.
    c.elsewhereIntent("kids", (i) => ({ ...i, query_log: "all" }));
    await user.click(within(dialog).getByRole("button", { name: "Enforce for the whole profile" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).toMatchObject({ block: ["block-common", "block-new"], trial_bundles: [], query_log: "all" });
    expect(puts(c.calls)[0]!.body).not.toHaveProperty("before_answer_budget_ms");
  });

  it("stops nothing while core cannot read what the profile sets here, so nothing it sets is dropped (#71)", async () => {
    const user = userEvent.setup();
    const c = core([DEFAULT, VALIDATOR, { ...KIDS, query_log: "none" }], [
      { method: "GET", path: "/profiles/kids/resolved", refuses: true, body: () => reply(409, { error: { code: "intent_unreadable", message: "this profile's stored settings can't be read" } }) },
    ]);
    renderApp(TRIAL);
    await user.click(await screen.findByRole("button", { name: "Stop trial…" }, T));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    await user.click(within(dialog).getByRole("button", { name: "Stop trial" }));
    expect(await screen.findByText(/The trial was not stopped/, undefined, T)).toBeInTheDocument();
    expect(puts(c.calls)).toHaveLength(0);
  });

  it("saves nothing over a profile changed elsewhere: it reads it again and asks again", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp(TRIAL);
    await user.click(await screen.findByRole("button", { name: "Enforce…" }, T));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    c.elsewhere("kids", (p) => ({ ...p, name: "Children", block: ["block-extra", "block-common"] }));
    await user.click(within(dialog).getByRole("button", { name: "Enforce for the whole profile" }));
    // Nothing was written; the question comes back for the profile as it is now.
    const again = await screen.findByRole("alertdialog", { name: "Enforce block-new for the whole profile Children?" }, T);
    expect(again).toHaveTextContent("The profile was changed elsewhere after this page read it, so nothing was saved.");
    expect(puts(c.calls)).toHaveLength(0);
    await user.click(within(again).getByRole("button", { name: "Enforce for the whole profile" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    // Enforced on top of what the other change left, never merged from the page's old copy.
    expect(puts(c.calls)[0]!.body).toMatchObject({ name: "Children", block: ["block-extra", "block-common", "block-new"], trial_bundles: [] });
  });

  it("does not ask again when the other change already ended the trial", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp(TRIAL);
    await user.click(await screen.findByRole("button", { name: "Enforce…" }, T));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    c.elsewhere("kids", (p) => ({ ...p, block: ["block-common", "block-new"], trial_bundles: [] }));
    await user.click(within(dialog).getByRole("button", { name: "Enforce for the whole profile" }));
    expect(await screen.findByText("This bundle is enforced in this profile now", undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(puts(c.calls)).toHaveLength(0);
  });

  it("stops a trial after saying that no reply changes and its results stay until retention removes them", async () => {
    const user = userEvent.setup();
    const c = core();
    renderApp(TRIAL);
    await user.click(await screen.findByRole("button", { name: "Stop trial…" }, T));
    const dialog = await screen.findByRole("alertdialog", { name: "Stop the trial of block-new in Kids?" }, T);
    expect(dialog).toHaveTextContent("The results counted so far stay until the query log's retention removes them.");
    expect(dialog).toHaveTextContent("No device is affected: a trial changes no reply, and neither does stopping it.");
    await user.click(within(dialog).getByRole("button", { name: "Stop trial" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).toMatchObject({ block: ["block-common"], trial_bundles: [] });
    expect(await screen.findByText("This bundle is not on trial in this profile now", undefined, T)).toBeInTheDocument();
  });

  it("resets outcome banners and open confirmations when navigating between cached trials", async () => {
    const user = userEvent.setup();
    const kids = { ...KIDS, trial_bundles: ["block-new", "block-extra"] };
    const def = { ...DEFAULT, trial_bundles: ["block-new", "block-extra"] };
    core([def, VALIDATOR, kids], [{ method: "PUT", path: "/profiles/kids", refuses: true, body: () => reply(503, { error: { code: "unavailable", message: "core is busy" } }) }]);
    // Preload `default` so the cross-profile navigation below tests Decide's reset key rather than a cold mount.
    const { router } = renderApp("/profiles/default/trials/block-extra");
    await screen.findByRole("button", { name: "Enforce…" }, T);
    await act(() => router.navigate({ to: "/profiles/$profileId/trials/$bundleId", params: { profileId: "kids", bundleId: "block-new" } }));
    await waitFor(() => expect(screen.getByRole("link", { name: "Profile: kids" })).toBeInTheDocument(), T);

    await user.click(await screen.findByRole("button", { name: "Enforce…" }, T));
    await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Enforce for the whole profile" }));
    const failed = await screen.findByText("Not enforced", undefined, T);
    expect(failed.closest("[data-slot=outcome]")).toHaveTextContent("core is busy");
    // Also open a confirmation dialog before navigating to another bundle on the same cached profile.
    await user.click(screen.getByRole("button", { name: "Stop trial…" }));
    expect(await screen.findByRole("alertdialog", { name: "Stop the trial of block-new in Kids?" }, T)).toBeInTheDocument();

    await act(() => router.navigate({ to: "/profiles/$profileId/trials/$bundleId", params: { profileId: "kids", bundleId: "block-extra" } }));
    expect(await screen.findByRole("heading", { name: "Trial of block-extra", level: 1 }, T)).toBeInTheDocument();
    expect(document.querySelector("[data-slot=outcome]")).toBeNull();
    expect(screen.queryByRole("alertdialog")).toBeNull();

    // Navigating to the SAME bundle (`block-extra`) on another preloaded profile (`default`)
    // changes only `profileId` and must clear both the failure banner and open confirmation dialog.
    await user.click(screen.getByRole("button", { name: "Enforce…" }));
    await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Enforce for the whole profile" }));
    expect(await screen.findByText("Not enforced", undefined, T)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Stop trial…" }));
    expect(await screen.findByRole("alertdialog", { name: "Stop the trial of block-extra in Kids?" }, T)).toBeInTheDocument();
    await act(() => router.navigate({ to: "/profiles/$profileId/trials/$bundleId", params: { profileId: "default", bundleId: "block-extra" } }));
    await waitFor(() => expect(screen.getByRole("link", { name: "Profile: default" })).toBeInTheDocument(), T);
    expect(screen.getByRole("heading", { name: "Trial of block-extra", level: 1 })).toBeInTheDocument();
    expect(document.querySelector("[data-slot=outcome]")).toBeNull();
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  function setupKidsConflictCore(
    kidsInit: Rec = { ...KIDS, trial_bundles: ["block-new", "block-extra"] },
    defInit: Rec = { ...DEFAULT, trial_bundles: ["block-new"] },
  ) {
    let failRefetch = false;
    const c = core([defInit, VALIDATOR, kidsInit], [
      {
        method: "GET",
        path: "/profiles/kids",
        body: () => {
          if (failRefetch) {
            return reply(503, { error: { code: "unavailable", message: "core is busy" } });
          }
          return c.profile("kids");
        },
      },
    ]);
    return {
      c,
      setFailRefetch: (v: boolean) => {
        failRefetch = v;
      },
      mutateKidsElsewhere: (patch: Rec) => {
        c.elsewhere("kids", (p) => ({ ...p, ...patch }));
      },
    };
  }

  it("does not reopen confirmation using stale data when refetch fails after a trial conflict, and requires a successful fresh read", async () => {
    const user = userEvent.setup();
    const { c, setFailRefetch, mutateKidsElsewhere } = setupKidsConflictCore(KIDS, DEFAULT);
    renderApp(TRIAL);
    await user.click(await screen.findByRole("button", { name: "Enforce…" }, T));
    const dialog = await screen.findByRole("alertdialog", { name: "Enforce block-new for the whole profile Kids?" }, T);

    // Profile changed elsewhere and refetching it for the page then fails.
    mutateKidsElsewhere({ name: "Children", block: ["block-extra", "block-common"] });
    setFailRefetch(true);
    await user.click(within(dialog).getByRole("button", { name: "Enforce for the whole profile" }));

    const alert = await screen.findByRole("alert", undefined, T);
    expect(alert).toHaveTextContent("The profile was changed elsewhere after this page read it, so nothing was saved. It could not be read again, so this decision waits until a fresh read succeeds.");
    expect(alert).toHaveTextContent("core is busy");
    expect(screen.queryByText(/It has been read again/)).toBeNull();
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(screen.getByRole("button", { name: "Enforce…" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Stop trial…" })).toBeDisabled();
    expect(puts(c.calls)).toHaveLength(0);

    // Once the fresh read succeeds, confirmation can open again using the refreshed profile.
    setFailRefetch(false);
    await user.click(screen.getByRole("button", { name: "Read profile again" }));
    expect(await screen.findByText(/It has been read again: check the page, then decide again\./, undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "Enforce…" })).toBeEnabled(), T);
    await user.click(screen.getByRole("button", { name: "Enforce…" }));
    const again = await screen.findByRole("alertdialog", { name: "Enforce block-new for the whole profile Children?" }, T);
    expect(again).toHaveTextContent("The profile was changed elsewhere after this page read it, so nothing was saved. It has been read again");
    await user.click(within(again).getByRole("button", { name: "Enforce for the whole profile" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).toMatchObject({ name: "Children", block: ["block-extra", "block-common", "block-new"], trial_bundles: [] });
  });

  it("keeps a trial conflict fresh-read guard across cached navigation away and back while reads fail, while resetting action UI", async () => {
    const user = userEvent.setup();
    const { c, setFailRefetch, mutateKidsElsewhere } = setupKidsConflictCore();
    // Pre-cache default's trial view, then open kids/block-new.
    const { router } = renderApp("/profiles/default/trials/block-new");
    await screen.findByRole("button", { name: "Enforce…" }, T);
    await act(() => router.navigate({ to: "/profiles/$profileId/trials/$bundleId", params: { profileId: "kids", bundleId: "block-new" } }));
    await waitFor(() => expect(screen.getByRole("link", { name: "Profile: kids" })).toBeInTheDocument(), T);

    await user.click(screen.getByRole("button", { name: "Enforce…" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Enforce block-new for the whole profile Kids?" }, T);

    // Conflict occurs and refetching kids fails.
    mutateKidsElsewhere({ name: "Children", block: ["block-extra", "block-common"] });
    setFailRefetch(true);
    await user.click(within(dialog).getByRole("button", { name: "Enforce for the whole profile" }));
    expect(await screen.findByRole("alert", undefined, T)).toHaveTextContent(/It could not be read again, so this decision waits until a fresh read succeeds\./);
    expect(screen.getByRole("button", { name: "Enforce…" })).toBeDisabled();

    // Navigate away to another cached profile's trial: that profile is unaffected and action UI is clean.
    await act(() => router.navigate({ to: "/profiles/$profileId/trials/$bundleId", params: { profileId: "default", bundleId: "block-new" } }));
    await waitFor(() => expect(screen.getByRole("link", { name: "Profile: default" })).toBeInTheDocument(), T);
    expect(screen.getByRole("button", { name: "Enforce…" })).toBeEnabled();
    expect(screen.queryByText(/It could not be read again/)).toBeNull();
    expect(screen.queryByRole("alertdialog")).toBeNull();

    // Navigate to a different trial on the conflicted profile while reads still fail: guard still blocks confirmation.
    await act(() => router.navigate({ to: "/profiles/$profileId/trials/$bundleId", params: { profileId: "kids", bundleId: "block-extra" } }));
    expect(await screen.findByRole("heading", { name: "Trial of block-extra", level: 1 }, T)).toBeInTheDocument();
    expect(await screen.findByRole("alert", undefined, T)).toHaveTextContent(/It could not be read again, so this decision waits until a fresh read succeeds\./);
    expect(screen.getByRole("button", { name: "Enforce…" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Stop trial…" })).toBeDisabled();

    // Return to the original conflicted trial while reads still fail: guard survives cached navigation.
    await act(() => router.navigate({ to: "/profiles/$profileId/trials/$bundleId", params: { profileId: "kids", bundleId: "block-new" } }));
    expect(await screen.findByRole("heading", { name: "Trial of block-new", level: 1 }, T)).toBeInTheDocument();
    expect(await screen.findByRole("alert", undefined, T)).toHaveTextContent(/It could not be read again, so this decision waits until a fresh read succeeds\./);
    expect(screen.getByRole("button", { name: "Enforce…" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Stop trial…" })).toBeDisabled();
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(puts(c.calls)).toHaveLength(0);

    // Once GET /profiles/kids recovers and succeeds, confirmation reopens against the fresh profile.
    setFailRefetch(false);
    await user.click(screen.getByRole("button", { name: "Read profile again" }));
    expect(await screen.findByText(/It has been read again: check the page, then decide again\./, undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "Enforce…" })).toBeEnabled(), T);
    await user.click(screen.getByRole("button", { name: "Enforce…" }));
    const again = await screen.findByRole("alertdialog", { name: "Enforce block-new for the whole profile Children?" }, T);
    await user.click(within(again).getByRole("button", { name: "Enforce for the whole profile" }));
    await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
    expect(puts(c.calls)[0]!.body).toMatchObject({ name: "Children", block: ["block-extra", "block-common", "block-new"], trial_bundles: ["block-extra"] });
  });

  it("does not release a trial conflict guard on a pre-conflict read, and releases cleanly after cache GC", async () => {
    const user = userEvent.setup();
    let holdPreConflict = false;
    let preConflictStarted = false;
    let releasePreConflict!: () => void;
    const preConflictGate = new Promise<void>((r) => (releasePreConflict = r));
    const { c, setFailRefetch, mutateKidsElsewhere } = setupKidsConflictCore();
    vi.stubGlobal("fetch", async (req: Request) => {
      if (holdPreConflict && req.method === "GET" && new URL(req.url).pathname.endsWith("/profiles/kids")) {
        holdPreConflict = false;
        preConflictStarted = true;
        const staleSnapshot = { ...KIDS, name: "Kids pre-conflict", trial_bundles: ["block-new", "block-extra"] };
        await preConflictGate;
        return new Response(JSON.stringify(staleSnapshot), { status: 200, headers: { "content-type": "application/json" } });
      }
      return c.fetchMock(req);
    });
    try {
      const { router, queryClient } = renderApp(TRIAL);
      await screen.findByRole("button", { name: "Enforce…" }, T);
      // Perform an extra read before the conflict so TanStack Query's dataUpdateCount reaches 2
      // (verifying that GC resetting dataUpdateCount back to 1 will not wedge the guard later).
      await act(async () => {
        await queryClient.refetchQueries({ queryKey: qk.entity("profiles", "kids") });
      });

      // Start an in-flight GET /profiles/kids strictly BEFORE the conflict occurs.
      holdPreConflict = true;
      void queryClient.refetchQueries({ queryKey: qk.entity("profiles", "kids") });
      await waitFor(() => expect(preConflictStarted).toBe(true), T);

      // Record a conflict strictly AFTER that GET started (without calling fresh.refetch(), which
      // would cancel the in-flight GET), wait for the conflict banner to render, and only then
      // release the pre-conflict GET so it genuinely publishes to QueryCache after the conflict.
      mutateKidsElsewhere({ name: "Children", block: ["block-extra", "block-common"] });
      setFailRefetch(true);
      act(() => {
        setProfileConflict(queryClient, "kids", { conflictAt: nextOrder(), error: new Error("core is busy") });
      });
      expect(await screen.findByText(/The profile was changed elsewhere after this page read it, so nothing was saved\. Reading it again…/, undefined, T)).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Enforce…" })).toBeDisabled();
      expect(screen.getByRole("button", { name: "Stop trial…" })).toBeDisabled();

      await act(async () => releasePreConflict());
      await waitFor(
        () => expect(queryClient.getQueryData<Record<string, unknown>>(qk.entity("profiles", "kids"))?.name).toBe("Kids pre-conflict"),
        T,
      );
      expect(await screen.findByRole("alert", undefined, T)).toHaveTextContent(/It could not be read again, so this decision waits until a fresh read succeeds\./);
      expect(screen.getByRole("button", { name: "Enforce…" })).toBeDisabled();
      expect(screen.getByRole("button", { name: "Stop trial…" })).toBeDisabled();
      expect(puts(c.calls)).toHaveLength(0);

      // Navigate away and simulate TanStack Query cache GC removing the cached profile query.
      await act(() => router.navigate({ to: "/profiles/$profileId/trials/$bundleId", params: { profileId: "default", bundleId: "block-new" } }));
      await waitFor(() => expect(screen.getByRole("link", { name: "Profile: default" })).toBeInTheDocument(), T);
      act(() => {
        queryClient.removeQueries({ queryKey: qk.entity("profiles", "kids") });
      });

      // Once core recovers and we navigate back after cache GC, the single fresh post-conflict GET
      // (dataUpdateCount === 1) must cleanly release the guard instead of staying wedged.
      setFailRefetch(false);
      await act(() => router.navigate({ to: "/profiles/$profileId/trials/$bundleId", params: { profileId: "kids", bundleId: "block-new" } }));
      await waitFor(() => expect(screen.getByRole("link", { name: "Profile: kids" })).toBeInTheDocument(), T);
      await waitFor(() => expect(screen.getByRole("button", { name: "Enforce…" })).toBeEnabled(), T);
      await user.click(screen.getByRole("button", { name: "Enforce…" }));
      const again = await screen.findByRole("alertdialog", { name: "Enforce block-new for the whole profile Children?" }, T);
      await user.click(within(again).getByRole("button", { name: "Enforce for the whole profile" }));
      await waitFor(() => expect(puts(c.calls)).toHaveLength(1), T);
      expect(puts(c.calls)[0]!.body).toMatchObject({ name: "Children", block: ["block-extra", "block-common", "block-new"], trial_bundles: ["block-extra"] });
    } finally {
      vi.stubGlobal("fetch", c.fetchMock);
    }
  });

  it("binds entity read ordering to the live QueryCache lifecycle and clears resolved conflicts even while unmounted", async () => {
    const user = userEvent.setup();
    const { c, setFailRefetch, mutateKidsElsewhere } = setupKidsConflictCore();
    let holdReturnGet = false;
    let releaseReturnGet!: () => void;
    const returnGetGate = new Promise<void>((r) => (releaseReturnGet = r));
    vi.stubGlobal("fetch", async (req: Request) => {
      if (holdReturnGet && req.method === "GET" && new URL(req.url).pathname.endsWith("/profiles/kids")) {
        await returnGetGate;
      }
      return c.fetchMock(req);
    });
    try {
      const { router, queryClient } = renderApp(TRIAL);
      await screen.findByRole("button", { name: "Enforce…" }, T);
      expect(latestEntityReadOrder(queryClient, "profiles", "kids")).toBeGreaterThan(0);

      // Trigger a conflict whose immediate refetch fails.
      await user.click(screen.getByRole("button", { name: "Enforce…" }));
      const dialog = await screen.findByRole("alertdialog", { name: "Enforce block-new for the whole profile Kids?" }, T);
      mutateKidsElsewhere({ name: "Children", block: ["block-extra", "block-common"] });
      setFailRefetch(true);
      await user.click(within(dialog).getByRole("button", { name: "Enforce for the whole profile" }));
      expect(await screen.findByRole("alert", undefined, T)).toHaveTextContent(/It could not be read again/);

      // Navigate away from TrialPage to the profile's own page (Decide is unmounted) and let a fresh GET succeed.
      setFailRefetch(false);
      await act(() => router.navigate({ to: "/profiles/$profileId", params: { profileId: "kids" } }));
      await screen.findByRole("heading", { name: "Children", level: 1 }, T);
      const offPageProfile = queryClient.getQueryData(qk.entity("profiles", "kids"));
      expect(offPageProfile).toBeDefined();

      // Navigate away and GC the cached query: read order is tied strictly to the live QueryCache entry (drops to 0 on removal).
      await act(() => router.navigate({ to: "/profiles/$profileId/trials/$bundleId", params: { profileId: "default", bundleId: "block-new" } }));
      await waitFor(() => expect(screen.getByRole("link", { name: "Profile: default" })).toBeInTheDocument(), T);
      act(() => {
        queryClient.removeQueries({ queryKey: qk.entity("profiles", "kids") });
      });
      expect(latestEntityReadOrder(queryClient, "profiles", "kids")).toBe(0);

      // Seed the cache with the off-page profile WITHOUT a read order, and hold any return GET so
      // Enforce can only be enabled if the off-page watcher cleared the guard while unmounted.
      holdReturnGet = true;
      act(() => {
        queryClient.setQueryData(qk.entity("profiles", "kids"), offPageProfile);
      });
      await act(() => router.navigate({ to: "/profiles/$profileId/trials/$bundleId", params: { profileId: "kids", bundleId: "block-new" } }));
      await waitFor(() => expect(screen.getByRole("link", { name: "Profile: kids" })).toBeInTheDocument(), T);
      await waitFor(() => expect(screen.getByRole("button", { name: "Enforce…" })).toBeEnabled(), T);
      expect(screen.queryByText(/It could not be read again/)).toBeNull();
      releaseReturnGet();
    } finally {
      releaseReturnGet();
      vi.stubGlobal("fetch", c.fetchMock);
    }
  });

  it("does not let an older reread clear or overwrite a newer profile conflict", async () => {
    for (const olderFails of [false, true]) {
      const user = userEvent.setup();
      let getCount = 0;
      let resolvedCount = 0;
      let releaseCheck1!: () => void;
      const check1Gate = new Promise<void>((r) => (releaseCheck1 = r));
      let check1Started = false;
      let releaseCheck2!: () => void;
      const check2Gate = new Promise<void>((r) => (releaseCheck2 = r));
      let check2Started = false;
      let releaseReread1!: () => void;
      const reread1Gate = new Promise<void>((r) => (releaseReread1 = r));
      let reread1Started = false;
      let allowRecover = false;
      const initialKids: Rec = { ...KIDS, trial_bundles: ["block-new", "block-extra"] };
      let currentKids: Rec = { ...initialKids };

      const c = core([DEFAULT, VALIDATOR, initialKids], [
        {
          method: "GET",
          path: "/profiles/kids",
          body: async () => {
            getCount += 1;
            if (getCount === 1) return currentKids;
            if (allowRecover) return currentKids;
            if (getCount === 2) {
              // Action 1's reread1 (`r1 > t1`): hold until Action 2 records `t2 > r1` and its reread fails.
              reread1Started = true;
              await reread1Gate;
              if (olderFails) {
                return reply(503, { error: { code: "unavailable", message: "older reread1 failed" } });
              }
              return currentKids;
            }
            // Action 2's reread2 fails with its own error.
            return reply(503, { error: { code: "unavailable", message: "newer conflict2 error" } });
          },
        },
      ]);
      vi.stubGlobal("fetch", async (req: Request) => {
        if (req.method === "GET" && new URL(req.url).pathname.endsWith("/profiles/kids/resolved")) {
          resolvedCount += 1;
          if (resolvedCount === 1) {
            // Action 1's compose freshness check: hold so Action 2 can submit concurrently.
            check1Started = true;
            await check1Gate;
          } else if (resolvedCount === 2) {
            // Action 2's compose freshness check (starts right after Action 1 throws StaleEntity):
            // hold until Action 1's reread1 has started (`r1`), so Action 2's StaleEntity gets `t2 > r1`.
            check2Started = true;
            await check2Gate;
          }
        }
        return c.fetchMock(req);
      });

      // Mount two trial views of the same profile sharing one QueryClient and open both dialogs before the change.
      const app1 = renderApp(TRIAL);
      const router2 = createAppRouter(app1.queryClient, createMemoryHistory({ initialEntries: ["/profiles/kids/trials/block-extra"] }));
      const app2 = render(<App queryClient={app1.queryClient} router={router2} />);
      try {
        await within(app1.container).findByRole("button", { name: "Enforce…" }, T);
        await within(app2.container).findByRole("button", { name: "Enforce…" }, T);

        await user.click(within(app1.container).getByRole("button", { name: "Enforce…" }));
        const dialog1 = await screen.findByRole("alertdialog", { name: "Enforce block-new for the whole profile Kids?" }, T);
        fireEvent.click(within(app2.container).getByRole("button", { name: "Enforce…", hidden: true }));
        const dialog2 = await screen.findByRole("alertdialog", { name: "Enforce block-extra for the whole profile Kids?" }, T);

        // Profile changes elsewhere; submit both actions before either conflict resolves.
        currentKids = { ...initialKids, name: "Children", block: ["block-common"] };
        c.elsewhere("kids", () => currentKids);
        fireEvent.click(within(dialog1).getByRole("button", { name: "Enforce for the whole profile", hidden: true }));
        await waitFor(() => expect(check1Started).toBe(true), T);
        fireEvent.click(within(dialog2).getByRole("button", { name: "Enforce for the whole profile", hidden: true }));

        // Let Action 1 hit StaleEntity(t1) and start reread1 (`r1`), while Action 2 pauses in check2.
        await act(async () => releaseCheck1());
        await waitFor(() => expect(check2Started && reread1Started).toBe(true), T);

        // Let Action 2 hit a newer StaleEntity(t2 > r1) and fail reread2 with its own error,
        // then let the older reread1 settle (succeeding or failing).
        await act(async () => releaseCheck2());
        await waitFor(
          () => expect(within(app2.container).getByRole("alert")).toHaveTextContent(/newer conflict2 error/i),
          T,
        );
        await act(async () => releaseReread1());

        // Newer conflict2 MUST remain active with its own error; older reread1 must neither clear it
        // nor overwrite its error, nor reopen any confirmation dialog.
        expect(within(app2.container).getByRole("alert")).toHaveTextContent(/newer conflict2 error/i);
        expect(within(app2.container).getByRole("alert")).not.toHaveTextContent(/older reread1 failed/i);
        expect(within(app1.container).getByRole("button", { name: "Enforce…" })).toBeDisabled();
        expect(within(app2.container).getByRole("button", { name: "Enforce…" })).toBeDisabled();
        expect(screen.queryByRole("alertdialog")).toBeNull();

        // Directly verify the conflict helper itself rejects an older read order (`r1 <= t2`) and
        // ignores an older conflict overwrite (`t1 < t2`) without query invalidation cancelling it.
        const t1 = 100;
        const r1 = 101;
        const t2 = 102;
        act(() => {
          setProfileConflict(app1.queryClient, "kids-order-unit", { conflictAt: t1, error: new Error("older") });
          setProfileConflict(app1.queryClient, "kids-order-unit", { conflictAt: t2, error: new Error("newer") });
          setProfileConflict(app1.queryClient, "kids-order-unit", { conflictAt: t1, error: new Error("stale overwrite") });
        });
        expect(clearProfileConflictIfSatisfied(app1.queryClient, "kids-order-unit", r1)).toBe(false);
        expect(clearProfileConflictIfSatisfied(app1.queryClient, "kids-order-unit", t2)).toBe(false);
        expect(clearProfileConflictIfSatisfied(app1.queryClient, "kids-order-unit", t2 + 1)).toBe(true);

        // A subsequent read started strictly after conflict2 cleanly releases the guard.
        allowRecover = true;
        await user.click(within(app2.container).getByRole("button", { name: "Read profile again" }));
        await waitFor(() => expect(within(app2.container).getByRole("button", { name: "Enforce…" })).toBeEnabled(), T);
      } finally {
        releaseCheck1();
        releaseCheck2();
        releaseReread1();
        vi.stubGlobal("fetch", c.fetchMock);
        app2.unmount();
        app1.unmount();
      }
    }
  });

  it("requires a fresh read after terminal 409 intent_changed and clears a blocked Stop confirmation", async () => {
    const user = userEvent.setup();
    let failGet = false;
    const kidsInit: Rec = { ...KIDS, trial_bundles: ["block-new", "block-extra"] };
    const c = core([DEFAULT, VALIDATOR, kidsInit], [
      {
        method: "GET",
        path: "/profiles/kids",
        body: () => (failGet ? reply(503, { error: { code: "unavailable", message: "core is busy" } }) : c.profile("kids")),
      },
      {
        method: "PUT",
        path: "/profiles/kids",
        refuses: true,
        body: () => reply(409, { error: { code: "intent_changed", message: "profile changed concurrently" } }),
      },
    ]);
    const { queryClient } = renderApp(TRIAL);
    await user.click(await screen.findByRole("button", { name: "Stop trial…" }, T));
    const stopDialog = await screen.findByRole("alertdialog", { name: "Stop the trial of block-new in Kids?" }, T);

    // Terminal 409 intent_changed (after composedWrite exhausts retries) with failing reread must
    // engage the same fresh-read conflict guard and never leave Stop open when the conflict clears.
    failGet = true;
    await user.click(within(stopDialog).getByRole("button", { name: "Stop trial" }));
    expect(await screen.findByRole("alert", undefined, T)).toHaveTextContent(
      /It could not be read again, so this decision waits until a fresh read succeeds\./,
    );
    expect(screen.getByRole("button", { name: "Enforce…" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Stop trial…" })).toBeDisabled();

    // Even if a fresh read later removes the bundle from trial, no stale Stop dialog reopens.
    c.elsewhere("kids", (p) => ({ ...p, trial_bundles: ["block-extra"] }));
    failGet = false;
    await user.click(screen.getByRole("button", { name: "Read profile again" }));
    await waitFor(
      () => expect(screen.getByText(/This bundle is not on trial in this profile now\. What is shown above/i)).toBeInTheDocument(),
      T,
    );
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(queryClient.getQueryData(qk.entity("profiles", "kids"))).toBeDefined();
  });
});
