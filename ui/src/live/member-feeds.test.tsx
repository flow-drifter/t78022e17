// The Feeds tab of a bundle, and the one draft that it shares with Settings.
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { qk } from "@/api/queries/keys";
import type { BundleDef, FeedDef } from "@/api/types";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { hasDraft } from "../../console/drafts";
import { renderLive } from "./clients-test-fixtures";

afterEach(cleanup);

const list = (items: unknown[]) => ({ items, next_cursor: null });
const TOTALS = { dns_keys: 9, hot_keys: 9, cold_keys: 0, wildcard_patterns: 0, regex_patterns: 0, rich_rules: 0, ip_runs: 0, browser_rules: 0, suricata_signatures: 0 };
const plain = (id: string): FeedDef => ({ id, name: id, format: "plain", category: "mixed" });
const counts = (feed: string, dns: number, original_signatures = 0) => ({
  feed, name: feed, enabled: true, manual: true, busy: false, failures: 0, failures_24h: 0, checks_24h: 0, changes_7d: 0, original_signatures,
  delay: { sample: { exact: 0, interval_only: 0 }, window_s: 604_800 }, hits_24h: { decisive: 0, also_matched: 0 }, totals: { dns, ip: 0, browser: 0 },
  nothing_for_dns: false, includes: { files: 0, names: [] }, applicable: {},
  active_by_kind: {
    dns_exact: dns, dns_subdomains: 0, dns_pattern: 0, dns_regex: 0, dns_rewrite: 0, dns_exception: 0, ip_literal: 0, ip_range: 0, browser_network: 0,
    browser_cosmetic: 0, browser_other: 0,
  },
});

async function open(path: string, { bundle: more = {}, feeds = ["alpha", "bravo", "charlie"].map(plain), status = {}, put }: {
  bundle?: Partial<BundleDef>;
  feeds?: FeedDef[];
  status?: object;
  put?: () => unknown;
} = {}) {
  let bundle: BundleDef = { id: "main", name: "Main", purpose: "block", pattern_budget_mib: 32, revision: "1", feeds: [{ feed: "alpha" }], ...more };
  const detail = {
    bundle: "main", purpose: bundle.purpose, status: "ok", attempt: 1, building: false, built_at: "2026-12-01T10:00:00Z", head: "abc", behind_feeds: [], feed_runs: {},
    open_alerts: 0, previous: "none", compiled_totals: TOTALS, stats: {}, edges: {}, shards: [], ip_shards: [], safety_checks: [], dry_run: null, ...status,
  };
  const listed = { feeds };
  const api = mockApi([
    { method: "GET", path: "/bundles", pure: true, body: () => list([bundle]) },
    { method: "GET", path: "/bundles/main", pure: true, body: () => bundle },
    { method: "GET", path: "/bundle-status", body: [detail] },
    { method: "GET", path: "/bundles/main/status", body: detail },
    { method: "GET", path: "/feeds", pure: true, body: () => list(listed.feeds) },
    { method: "GET", path: "/feed-status", body: list([counts("alpha", 900), counts("bravo", 90), counts("charlie", 1000), counts("ids", 20, 45_000), counts("ids-off", 30, 45_000)]) },
    {
      method: "PUT",
      path: "/bundles/main",
      body: async (call: Call) => {
        const refused = await put?.();
        if (refused) return refused;
        bundle = { ...(call.body as BundleDef), revision: "2" };
        return { entity: bundle };
      },
    },
  ]);
  const { qc } = renderLive(path);
  const sent = () => api.calls.filter((c) => c.method === "PUT").map((c) => (c.body as BundleDef).feeds);
  /** Somebody else changes the bundle. */
  const elsewhere = (change: Partial<BundleDef>) => void (bundle = { ...bundle, ...change });
  return { qc, listed, sent, elsewhere };
}

const shown = () => within(screen.getByRole("tabpanel"));
const click = (name: string | RegExp) => fireEvent.click(shown().getByRole("button", { name }));
const goTo = (name: string) => fireEvent.click(screen.getByRole("tab", { name }));
const order = () => [...document.querySelectorAll("[data-feed], .member-others")].map((row) => row.querySelector("strong")?.textContent ?? row.textContent);
const row = (id: string) => within(document.querySelector<HTMLElement>(`[data-feed="${id}"]`)!);
const records = (id: string) => row(id).getAllByRole("cell").at(-2)?.textContent;

describe("the draft that Feeds and Settings share", () => {
  it("isn't unsaved while either tab saves it, and is again when the save fails", async () => {
    let answer!: (refusal: unknown) => void;
    await open("/bundles/main/feeds", { put: () => new Promise((resolve) => (answer = resolve)) });
    fireEvent.click(await screen.findByRole("button", { name: "Add bravo" }));
    expect(hasDraft()).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(answer).toBeDefined());
    expect(hasDraft()).toBe(false);
    answer(reply(500, { error: { code: "internal", message: "disk full" } }));
    expect(await shown().findByText(/disk full/)).toBeVisible();
    expect(hasDraft()).toBe(true);
  });

  it("says what stops a save in both tabs, until the next edit or Cancel", async () => {
    await open("/bundles/main/settings");
    const cap = await screen.findByLabelText("Memory cap (MiB)");
    const problem = "Memory cap must be a whole number between 1 and 65536 MiB.";
    fireEvent.change(cap, { target: { value: "99999" } });
    goTo("Feeds");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await shown().findByText(problem)).toBeVisible();
    goTo("Settings");
    expect(shown().getByText(problem)).toBeVisible();
    fireEvent.change(cap, { target: { value: "64" } });
    expect(screen.queryByText(problem)).not.toBeInTheDocument();

    fireEvent.change(cap, { target: { value: "99999" } });
    goTo("Feeds");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await shown().findByText(problem);
    goTo("Settings");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(cap).toHaveValue(null));
    goTo("Feeds");
    fireEvent.click(await shown().findByRole("button", { name: "Add bravo" }));
    expect(screen.queryByText(problem)).not.toBeInTheDocument();
  });

  it("keeps and saves the edits of a tab that isn't open, which draws no rows", async () => {
    const { sent } = await open("/bundles/main/feeds");
    fireEvent.click(await screen.findByRole("button", { name: "Add bravo" }));
    goTo("Settings");
    expect(order()).toEqual([]);
    expect(hasDraft()).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(sent()).toEqual([[{ feed: "alpha" }, { feed: "bravo" }]]));
  });
});

it("leads to the feeds without losing the filter and the order of the list", async () => {
  const notice = { budget_mib: 32, used_percent: 99, dropped: 0, recommended_mib: null };
  await open("/bundles/main?purpose=block&sort=-records", { status: { pattern_notice: notice } });
  for (const name of ["1 feed", "bundle’s feeds"]) {
    expect(await screen.findByRole("link", { name })).toHaveAttribute("href", "/bundles/main/feeds?purpose=block&sort=-records");
  }
});

describe("a feed of the bundle", () => {
  it("can be removed when it was deleted elsewhere, whether it was saved or just added", async () => {
    const { qc, listed, sent } = await open("/bundles/main/feeds", { bundle: { feeds: [{ feed: "alpha" }, { feed: "lost" }] } });
    fireEvent.click(await screen.findByRole("button", { name: "Add bravo" }));
    listed.feeds = ["alpha", "charlie"].map(plain);
    await qc.invalidateQueries({ queryKey: qk.config("feeds") });
    await waitFor(() => expect(order()).toEqual(["alpha", "lost", "Not in this bundle", "bravo", "charlie"]));
    expect(records("lost")).toBe("—");

    click("lost");
    expect(shown().queryByText("Rule types")).not.toBeInTheDocument();
    expect(shown().queryByRole("link", { name: "Open feed" })).not.toBeInTheDocument();
    click("Remove from bundle");
    click("bravo");
    click("Undo adding bravo");
    expect(order()).toEqual(["alpha", "lost", "Not in this bundle", "charlie"]);
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(sent()).toEqual([[{ feed: "alpha" }]]));
  });

  it("stays where it is when it is added, marked as not saved, until the save", async () => {
    await open("/bundles/main/feeds");
    fireEvent.click(await screen.findByRole("button", { name: "Add charlie" }));
    const before = ["alpha", "Not in this bundle", "bravo", "charlie"];
    expect(order()).toEqual(before);
    expect(document.querySelector('[data-feed="charlie"]')).toHaveAttribute("aria-description", "Unsaved change");
    expect(row("charlie").getByRole("button")).toHaveFocus();
    click(/^charlie/);
    expect(shown().getByRole("combobox", { name: "charlie: storage tier" })).toBeVisible();
    expect(shown().queryByText("Remove from bundle")).not.toBeInTheDocument();
    click("Undo adding charlie");
    expect(order()).toEqual(before);
    expect(screen.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument();

    click("Add charlie");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(order()).toEqual(["alpha", "charlie", "Not in this bundle", "bravo"]));
  });

  it("leaves no draft behind when it is added and taken away again", async () => {
    const { qc, elsewhere } = await open("/bundles/main/feeds");
    fireEvent.click(await screen.findByRole("button", { name: "Add charlie" }));
    click(/^charlie/);
    click("Undo adding charlie");
    elsewhere({ feeds: [{ feed: "alpha" }, { feed: "bravo" }], revision: "2" });
    await qc.invalidateQueries({ queryKey: qk.config("bundles") });
    await waitFor(() => expect(order()).toEqual(["alpha", "bravo", "Not in this bundle", "charlie"]));
  });

  it("can have an id that every object has as a property", async () => {
    const { sent } = await open("/bundles/main/feeds", { feeds: ["alpha", "constructor"].map(plain) });
    fireEvent.click(await screen.findByRole("button", { name: "Add constructor" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(sent()).toEqual([[{ feed: "alpha" }, { feed: "constructor" }]]));
  });

  it.each([
    ["block", "45,020", "30"], ["allow", "45,020", "30"], ["ids", "45,000", "0"], ["reference", "20", "30"], ["lookup_scope", "20", "30"],
  ] as const)("counts the signatures that a bundle takes from it: %s", async (purpose, ids, off) => {
    const suricata = (id: string, mode: "replace" | "drop"): FeedDef => ({ id, name: id, format: "suricata", category: "security", modes: { suricata: { mode } } });
    await open("/bundles/main/feeds", { bundle: { purpose, feeds: [{ feed: "ids" }] }, feeds: [suricata("ids", "replace"), suricata("ids-off", "drop")] });
    await waitFor(() => expect(records("ids")).toBe(ids));
    expect(records("ids-off")).toBe(off);
  });
});
