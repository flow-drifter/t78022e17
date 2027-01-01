// Something disabled is marked "Disabled", in the same words wherever it is listed or linked; something enabled has no mark.
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { BundleDef, FeedDef, FeedProviderDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import core from "@/test/fixtures/core.json";
import w5 from "@/test/fixtures/w5.json";
import { mockApi } from "@/test/mock-api";
import { LiveApp } from "./app";

const feed = (id: string, name: string, enabled: boolean, over: Partial<FeedDef> = {}): FeedDef =>
  ({ id, name, format: "adblock", category: "mixed", enabled, provider: "lists", file: `${id}.txt`, ...over });
const FEEDS = [
  feed("ads", "Ads", false),
  feed("malware", "Malware", true, { provider: "mirror" }),
  feed("spare", "Spare rules", false),
  feed("extra", "Extra rules", true, { provider: "mirror" }),
  feed("late", "Late rules", true),
  feed("f-sec", "Sec rules", false),
];
/** Checked and up to date, but for one that fails. */
const STATUSES = FEEDS.map(({ id, name, enabled }) => ({ ...core["/feed-status"].items[0], feed: id, name, enabled, busy: false, failures: id === "extra" ? 2 : 0, totals: { dns: 4, ip: 0, browser: 0 } }));
const TOTALS = { dns_keys: 4, hot_keys: 4, cold_keys: 0, wildcard_patterns: 0, regex_patterns: 0, rich_rules: 0, ip_runs: 0, browser_rules: 0, suricata_signatures: 0 };
const provider = (id: string, name: string, enabled: boolean): FeedProviderDef => ({ id, name, module: "http", enabled, files: [] });
const PROVIDERS = [provider("lists", "List house", false), provider("mirror", "Mirror", true)];
const BUNDLE: BundleDef = { id: "base", name: "Base", purpose: "block", feeds: [{ feed: "ads" }, { feed: "malware" }] };
const file = (id: string) => ({
  file: `${id}.txt`, feed: id, selected: true, excluded: false, excluded_by: [], no_feed: null, confirmed_format: "adblock", previews: [],
  detected_format: null, detect_outcome: null, detect_candidates: [],
});
const network = (id: string, name: string, enabled: boolean, more = {}) => ({ edge: "gw", generation: "g1", id, name, enabled, bindings: [], ...more });
const binding = {
  id: "b1", edge: "gw", object: "guest", profile: "kids", additional: false, name: "Guest LAN", name_at_bind: "Guest LAN",
  renamed: false, state: "object_disabled", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z",
};
/** The state of an assignment says less than the network: a WAN counts as disabled, and a replaced controller comes first. */
const BINDINGS = [binding, { ...binding, id: "b2", object: "lab", name: "Lab", state: "controller_changed" }, { ...binding, id: "b3", object: "wan", name: "Uplink" }];
const FINDING = {
  id: 1, kind: "warn", value: "bad.example", raw: "||bad.example^", bundle: "base", feed: "ads", by_bundle: "base", by_feed: "malware",
  first_seen: "2026-12-19T00:00:00Z", last_seen: "2026-12-19T00:00:00Z",
};
const ALERT = {
  id: 7, type: "operational", area: "lists", severity: "warning", kind: "feed_added", title: "New feed", state: "open",
  dedupe_key: "feed_added:ads", details: { provider: "lists", file: "ads.txt" }, edge: null, bundle: null, feed: "ads", feed_provider: "lists",
  first_seen: "2026-12-19T00:00:00Z", last_seen: "2026-12-19T00:00:00Z", count: 1,
};

function open(path: string) {
  mockApi([
    { method: "GET", path: "/feeds", body: { items: FEEDS, next_cursor: null } },
    { method: "GET", path: "/feed-status", body: { items: STATUSES, next_cursor: null } },
    { method: "GET", path: "/feed-providers", body: { items: PROVIDERS, next_cursor: null } },
    { method: "GET", path: "/bundles", body: { items: [BUNDLE], next_cursor: null } },
    { method: "GET", path: "/profiles", body: { items: [{ id: "kids", name: "Kids" }], next_cursor: null } },
    { method: "GET", path: "/edges", body: { items: [{ id: "gw", name: "Home" }], next_cursor: null } },
    { method: "GET", path: "/unifi/networks", body: [network("guest", "Guest LAN", false), network("lab", "Lab", false), network("home", "Home LAN", true, { vlan: 30 }), network("wan", "Uplink", true, { purpose: "wan" })] },
    { method: "GET", path: "/unifi/bindings", body: [binding] },
    { method: "GET", path: "/unifi/profile-usage", body: [{ profile: "kids", bindings: BINDINGS, members: [], objects: [] }] },
    { method: "GET", path: "/bundles/base/safety-findings", body: { counts: { warn: 1, allow: 0, complete: true }, alerts: [], findings: { items: [FINDING], next_cursor: null } } },
    { method: "GET", path: "/bundles/base/status", body: { ...core["/bundles/block-common/status"], bundle: "base", compiled_totals: TOTALS, earlier_parser_feeds: ["ads", "late", "malware"] } },
    { method: "GET", path: "/alerts/7", body: { alert: ALERT, history: [] } },
    { method: "GET", path: "/feed-providers/lists/listing", body: { items: [file("ads"), file("late")], total: 2, prefixes: [], next_cursor: null, listing: null } },
    { method: "GET", path: "/references", body: { uses: [], used_by: ["lists", "mirror"].map((id) => ({ kind: "feed_provider", id, name: id, exists: true, field: "proxy", role: "proxy" })) } },
    { method: "GET", path: "/proxies", body: { items: [{ id: "out", name: "Out", address: "192.0.2.9:1080" }], next_cursor: null } },
  ]);
  window.history.replaceState(null, "", path);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
}

const link = (name: RegExp) => screen.findByRole("link", { name });

afterEach(() => window.history.replaceState(null, "", "/"));

describe("the mark of something disabled", () => {
  it("stands beside a bundle's disabled feeds and those it can take, without any other state", async () => {
    open("/bundles/base/feeds");
    expect(await screen.findByRole("button", { name: /^Ads Disabled/ })).toBeInTheDocument();
    const table = screen.getByRole("table", { name: "Feeds" });
    const row = (name: string) => within(table).getByText(name).closest("tr");
    expect(row("Spare rules")).toHaveTextContent(/^Spare rules Disabled/);
    expect(row("Malware")).not.toHaveTextContent("Disabled");
    expect(row("Extra rules")).not.toHaveTextContent("Disabled");
    expect(row("Late rules")).toHaveTextContent(/^Late rules Provider disabled/);
    expect(table).not.toHaveTextContent("Enabled");
  });

  it("is a disabled feed's status in the list and on its page, which marks its provider too", async () => {
    open("/feeds/ads");
    const related = (await screen.findByRole("heading", { name: "Related" })).closest("section")!;
    expect(await within(related).findByRole("link", { name: /List house.*Feed provider · Disabled/ })).toBeInTheDocument();
    expect(screen.getByText("· Adblock").parentElement).toHaveTextContent(/^Disabled/);
    const row = within(screen.getByRole("table", { name: "Feeds" })).getByRole("link", { name: "Ads" }).closest("tr");
    expect(row).toHaveTextContent("Disabled");
    expect(row).not.toHaveTextContent("Off");
  });

  it("says in the list which enabled feeds have a disabled provider, unless there is something to do", async () => {
    open("/feeds?sort=status");
    const table = await screen.findByRole("table", { name: "Feeds" });
    const status = (name: string) => within(table).getByRole("link", { name }).closest("tr")?.cells[1];
    await waitFor(() => expect(status("Late rules")).toHaveTextContent(/^Provider disabled$/));
    expect(status("Malware")).toHaveTextContent("Up to date");
    expect(status("Ads")).toHaveTextContent(/^Disabled$/);
    const names = within(table).getAllByRole("link").map((a) => a.textContent);
    expect(names).toEqual(["Extra rules", "Malware", "Ads", "Sec rules", "Spare rules", "Late rules"]);
  });

  it("is on the feeds of a provider, whose own state stands above them", async () => {
    open("/feed-providers/lists");
    expect(await link(/^Ads.*· Disabled$/)).toBeInTheDocument();
    expect(await link(/^Late rules/)).not.toHaveAccessibleName(/disabled/i);
  });

  it("is on the files of a provider that a disabled feed reads", async () => {
    open("/feed-providers/lists/files");
    expect((await link(/^Ads$/)).closest("tr")).toHaveTextContent("Disabled");
    expect((await link(/^Late rules$/)).closest("tr")).not.toHaveTextContent(/disabled/i);
  });

  it("is on the feed that decided a query", async () => {
    open(`/queries/${w5["record ids"]["2"]}`);
    expect(await link(/^Sec rules.*Deciding feed · Disabled/)).toBeInTheDocument();
  });

  it("is on the feed and the provider of an alert", async () => {
    open("/alerts/7");
    expect(await link(/^Ads.*Feed · Disabled/)).toBeInTheDocument();
    expect(await link(/^List house.*Feed provider · Disabled/)).toBeInTheDocument();
  });

  it("is on the feed providers that use a proxy", async () => {
    open("/proxies/out");
    expect(await link(/^lists.*Used by feed provider · Disabled/)).toBeInTheDocument();
    expect(await link(/^mirror/)).not.toHaveAccessibleName(/Disabled/);
  });

  it("is beside a network, once, whether or not it has a profile", async () => {
    open("/networks");
    const table = await screen.findByRole("table", { name: "Networks" });
    const row = async (name: RegExp) => (await within(table).findByRole("link", { name })).closest("tr")!;
    await waitFor(async () => expect(await row(/^Guest LAN Disabled$/)).toHaveTextContent("Kids"));
    expect((await row(/^Guest LAN/)).textContent.match(/disabled/gi)).toHaveLength(1);
    expect(await row(/^Lab Disabled$/)).toBeInTheDocument();
    expect(await row(/^Home LAN · VLAN 30$/)).toBeInTheDocument();
  });

  it("is on a profile's disabled network, whatever keeps the assignment from working", async () => {
    open("/profiles/kids/assignments");
    expect(await link(/^Guest LAN.*Default · Disabled$/)).toBeInTheDocument();
    expect(await link(/^Lab.*Default · Disabled$/)).toBeInTheDocument();
    expect(await link(/^Uplink/)).not.toHaveAccessibleName(/Disabled/);
  });

  it("is on a network's page, which says nothing of an enabled one", async () => {
    open("/networks/gw%3Aguest");
    const title = await screen.findByRole("heading", { name: "Guest LAN", level: 2 });
    await waitFor(() => expect(title.nextElementSibling?.textContent.trim()).toBe("Disabled"));
    fireEvent.click(await link(/^Home LAN/));
    const other = await screen.findByRole("heading", { name: "Home LAN", level: 2 });
    await waitFor(() => expect(other.nextElementSibling).toHaveTextContent(/^VLAN 30$/));
  });

  it("is on the feeds that a bundle has from an earlier parser", async () => {
    open("/bundles/base");
    const note = (await screen.findByText("Some feeds are as an earlier Picket version read them")).closest(".note");
    await waitFor(() => expect(note).toHaveTextContent("Ads Disabled, Late rules Provider disabled, Malware. Each feed's page"));
  });

  it("is on the feeds that a safety finding names", async () => {
    open("/bundles/base/safety");
    fireEvent.click(await screen.findByRole("button", { name: /bad\.example/ }));
    expect((await link(/^Ads$/)).parentElement).toHaveTextContent(/^Ads Disabled$/);
    expect((await link(/^Malware$/)).parentElement).toHaveTextContent(/^Malware$/);
  });

  it("is in the search", async () => {
    open("/networks");
    await screen.findByRole("link", { name: /^Lab/ });
    fireEvent.click(screen.getByRole("button", { name: /Search Picket/ }));
    const dialog = await screen.findByRole("dialog", { name: "Search Picket" });
    const find = (term: string) => fireEvent.change(within(dialog).getByRole("textbox"), { target: { value: term } });
    find("list house");
    expect(await within(dialog).findByRole("link", { name: /^List house.*Feed providers · Disabled$/ })).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: /^Ads.*List house · Disabled$/ })).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: /^Late rules.*List house · Provider disabled$/ })).toBeInTheDocument();
    find("malware");
    expect(await within(dialog).findByRole("link", { name: /^Malware/ })).not.toHaveAccessibleName(/disabled/i);
    find("lab");
    expect(await within(dialog).findByRole("link", { name: /^Lab.*Network · Home · Disabled$/ })).toBeInTheDocument();
    // The records that have a setting, too.
    find("default profile");
    fireEvent.click(await within(dialog).findByRole("button", { name: /^Default profile.*Networks/ }));
    expect(await within(dialog).findByRole("link", { name: /^Guest LAN.*Networks · Home · Disabled$/ })).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: /^Home LAN/ })).not.toHaveAccessibleName(/disabled/i);
    fireEvent.click(within(dialog).getByRole("button", { name: "Back to search" }));
    find("check schedule");
    fireEvent.click(await within(dialog).findByRole("button", { name: /^Check schedule.*Feed providers/ }));
    expect(await within(dialog).findByRole("link", { name: /^List house.*Feed providers · Disabled$/ })).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: /^Mirror/ })).not.toHaveAccessibleName(/disabled/i);
    fireEvent.click(within(dialog).getByRole("button", { name: "Back to search" }));
    find("category");
    fireEvent.click(await within(dialog).findByRole("button", { name: /^Category.*Feeds/ }));
    expect(await within(dialog).findByRole("link", { name: /^Ads.*Feeds · Disabled$/ })).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: /^Late rules.*Feeds · Provider disabled$/ })).toBeInTheDocument();
  });
});
