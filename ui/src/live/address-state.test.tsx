// What a person chooses on a page is in its address: a reload, a link and Back show it again.
// A new filter gets a row in this table.
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Alert } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply } from "@/test/mock-api";
import { livePathOf, readLiveRoute, viewKeys, type Page } from "../../console/routes";
import { alertLogRange } from "./alert-findings";
import { LiveApp } from "./app";
import { chooseFilter } from "./provider-test-helpers";
import { makeClient, makeClientRoutes, T0, T1 } from "./clients-test-fixtures";

afterEach(cleanup);

function open(path?: string) {
  if (path) window.history.replaceState(null, "", path);
  return render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
}

const address = () => window.location.pathname + window.location.search;

/** A control: how a person uses it, and what it shows then. */
interface Control {
  use: () => Promise<void>;
  shown: () => Promise<unknown>;
}

const choice = (label: string, option: string): Control => ({
  async use() {
    fireEvent.click(await screen.findByRole("combobox", { name: label }));
    const found = await screen.findByRole("option", { name: option });
    fireEvent.pointerDown(found);
    fireEvent.mouseUp(found);
    fireEvent.click(found);
  },
  shown: () => waitFor(() => expect(screen.getByRole("combobox", { name: label })).toHaveTextContent(option)),
});
/** A list's filter: chosen in its panel, and shown as a chip. */
const filter = (kind: string, option: string, group?: string): Control => ({
  use: () => chooseFilter(option, group),
  shown: () => screen.findByRole("button", { name: `Clear ${kind} filter ${option}` }),
});
const search = (label: RegExp, term: string): Control => ({
  use: async () => void fireEvent.change(await screen.findByRole("searchbox", { name: label }), { target: { value: term } }),
  shown: () => waitFor(() => expect(screen.getByRole("searchbox", { name: label })).toHaveValue(term)),
});
const pressed = (name: string | RegExp): Control => ({
  use: async () => void fireEvent.click(await screen.findByRole("button", { name })),
  shown: () => waitFor(() => expect(screen.getByRole("button", { name })).toHaveAttribute("aria-pressed", "true")),
});
/** One decision of a chart. Without a choice all of them are pressed. */
const decision = (name: string): Control => {
  const button = (label: string) => screen.getByRole("button", { name: (name) => name.startsWith(label) && /^ ?\d+$/.test(name.slice(label.length)) });
  return {
    use: async () => {
      await waitFor(() => button(name));
      fireEvent.click(button(name));
    },
    shown: () => waitFor(() => {
      expect(button(name)).toHaveAttribute("aria-pressed", "true");
      expect(button("Allowed")).toHaveAttribute("aria-pressed", "false");
    }),
  };
};
const expanded = (name: string): Control => ({
  use: async () => void fireEvent.click(await screen.findByRole("button", { name })),
  shown: () => waitFor(() => expect(screen.getByRole("button", { name })).toHaveAttribute("aria-expanded", "true")),
});
const sorted = (column: string, order: "ascending" | "descending"): Control => ({
  use: async () => void fireEvent.click(within(await screen.findByRole("columnheader", { name: column })).getByRole("button")),
  shown: () => waitFor(() => expect(screen.getByRole("columnheader", { name: column })).toHaveAttribute("aria-sort", order)),
});

const STATES: [path: string, control: Control, address: string][] = [
  ["/client-devices", filter("state", "Online"), "/client-devices?state=online"],
  ["/client-devices", filter("connection", "Wired", "Connection"), "/client-devices?connection=wired"],
  ["/client-devices", filter("access", "Active allows", "Access"), "/client-devices?temporary=active"],
  ["/client-devices", filter("profile", "Kids", "Profiles"), "/client-devices?profile=kids"],
  ["/client-devices", filter("gateway", "Cabin", "Gateways"), "/client-devices?gateway=e2"],
  ["/client-devices", sorted("Queries", "descending"), "/client-devices?sort=-queries"],
  ["/client-devices?state=online", sorted("Client", "descending"), "/client-devices?state=online&sort=-name"],
  ["/networks", sorted("Gateway", "ascending"), "/networks?sort=gateway"],
  ["/networks", filter("state", "Unassigned"), "/networks?state=unassigned"],
  ["/networks?state=unassigned", filter("profile", "Kids", "Profiles"), "/networks?state=unassigned&profile=kids"],
  ["/alerts", filter("state", "Resolved"), "/alerts?state=resolved"],
  ["/alerts", filter("severity", "Warning", "Severity"), "/alerts?severity=warning"],
  ["/feeds", filter("status", "Held / rejected"), "/feeds?show=held"],
  ["/feeds?show=held", filter("category", "Security", "Category"), "/feeds?show=held&category=security"],
  ["/bundles", filter("purpose", "Allow"), "/bundles?purpose=allow"],
  ["/feed-providers", filter("status", "Disabled"), "/feed-providers?state=disabled"],
  ["/diagnostics", choice("Minimum severity", "Error only"), "/diagnostics?severity=error"],
  ["/diagnostics", choice("Log range", "Last hour"), "/diagnostics?window=1h"],
  ["/feeds/manual-block/records", search(/^Search records/, "example"), "/feeds/manual-block/records?find=example"],
  ["/feeds/manual-block/records", choice("Record type", "IP"), "/feeds/manual-block/records?kind=ip"],
  ["/feeds/manual-block/history", expanded("Details for run #2"), "/feeds/manual-block/history?update=2"],
  ["/feed-providers/hagezi/files", search(/^Search files/, "light"), "/feed-providers/hagezi/files?find=light"],
  ["/feed-providers/hagezi/files", choice("Filter file status", "Excluded"), "/feed-providers/hagezi/files?status=excluded"],
  ["/bundles/block-common/safety", choice("Finding type", "Overridden by an allow (3)"), "/bundles/block-common/safety?finding=allow"],
  ["/upstreams/cloudflare--dot-v4a", choice("Health source", "Office gateway"), "/upstreams/cloudflare--dot-v4a?gateway=e1"],
  ["/upstream-groups/cloudflare", choice("Health source", "Office gateway"), "/upstream-groups/cloudflare?gateway=e1"],
  ["/unifi-devices/e1/activity", pressed("Client requests"), "/unifi-devices/e1/activity?traffic=clients"],
  ["/unifi-devices/e1/activity?traffic=clients", decision("Blocked"), "/unifi-devices/e1/activity?traffic=clients&decision=block"],
  ["/client-devices/c1/activity", decision("Blocked"), "/client-devices/c1/activity?decision=block"],
  ["/profiles/kids", decision("Blocked"), "/profiles/kids?decision=block"],
  ["/browser-integration", choice("Profile", "Kids"), "/browser-integration?profile=kids"],
];

function api() {
  mockApi([
    ...makeClientRoutes({
      clients: () => [makeClient()],
      edges: [{ id: "e1", name: "Office gateway", gateway_id: "gw-1" }, { id: "e2", name: "Cabin", gateway_id: "gw-2" }],
    }),
    { method: "GET", path: "/edges/e1/status", body: { edge: "e1", name: "Office gateway", online: true, conditions: [] } },
    { method: "GET", path: "/edges/e1/resolved", body: { revision: "r1", stored: { id: "e1" }, inherited: {}, effective: { id: "e1", name: "Office gateway" } } },
    {
      method: "GET",
      path: "/logs/totals",
      body: { total: 5, by_decision: { allow: 3, block: 2 }, over_time: [], step_s: 300, complete: true, from: T0, to: T1, most: { names: [], blocked_names: [], profiles: [] } },
    },
    { method: "GET", path: "/feeds/manual-block/entries", body: { items: [], next_cursor: null } },
    {
      method: "GET",
      path: "/bundles/block-common/safety-findings",
      body: { alerts: [], counts: { allow: 3, complete: true, warn: 1 }, findings: { items: [], next_cursor: null } },
    },
  ]);
}

describe("the state of a page in its address", () => {
  it.each(STATES)("%s %#", async (path, control, expected) => {
    api();
    const first = open(path);
    await control.use();
    await waitFor(() => expect(address()).toBe(expected));
    await control.shown();

    first.unmount();
    open();
    await control.shown();
    expect(address()).toBe(expected);

    // Another page takes nothing along, and Back shows the same again.
    fireEvent.click(screen.getByRole("link", { name: "Feeds" }));
    await waitFor(() => expect(address()).toBe("/feeds"));
    window.history.back();
    await waitFor(() => expect(address()).toBe(expected));
    await control.shown();
  });

  it("forgets what a tab shows with its record, and keeps it from other pages and tabs", () => {
    const at = (path: string) => readLiveRoute(new URL(path, "http://picket.test"));
    const records = at("/feeds/manual-block/records?q=block&find=example&update=4&temporary=any");
    expect(records).toMatchObject({ search: "", view: { find: "example" } });
    expect(records.filters).toBeUndefined();
    expect(livePathOf({ ...records, tab: "History" })).toBe("/feeds/manual-block/history");
    expect(livePathOf({ ...records, id: undefined, tab: undefined })).toBe("/feeds");
    expect(at("/profiles?connection=wired&temporary=any").filters).toBeUndefined();
    // The list's own filter of the same name isn't the inspector's.
    expect(at("/browser-integration?profile=kids")).toEqual({ page: "browser", id: undefined, tab: undefined, search: "", view: { profile: "kids" } });
  });

  it("shows no list's filters under a key that its inspector uses", () => {
    const taken: [Page, string][] = [["clients", "Activity"], ["unifi", "Activity"], ["profiles", "Overview"], ["feeds", "Records"], ["feeds", "History"], ["providers", "Files"], ["bundles", "Feeds"], ["bundles", "Safety"]];
    const lists = ["state", "category", "purpose", "type", "severity", "area", "connection", "temporary", "sort", "edge", "network", "feed"];
    for (const [page, tab] of taken) for (const key of viewKeys(page, "id", tab)) expect(lists).not.toContain(key);
  });

});

describe("links that keep a list", () => {
  it.each([
    ["/unifi-devices", "New gateway", "/unifi-devices/new"],
    ["/profiles", "New profile", "/profiles/new"],
    ["/forward-zones", "New forward zone", "/forward-zones/new"],
    ["/proxies", "New proxy", "/proxies/new"],
    ["/sqs-queues", "New SQS queue", "/sqs-queues/new"],
    ["/secrets", "New secret", "/secrets/new"],
    ["/trust-stores", "New trust store", "/trust-stores/new"],
  ])("%s: %s", async (list, name, path) => {
    api();
    // A search that the list had in an older release is left out.
    open(`${list}?q=kid`);
    fireEvent.click(await screen.findByRole("link", { name }));
    await waitFor(() => expect(address()).toBe(path));
    fireEvent.click(await screen.findByRole("button", { name: "Close details" }));
    await waitFor(() => expect(window.location.pathname).toBe(list));
    await waitFor(() => expect(screen.getByRole("link", { name })).toHaveFocus());
  });

  it("shows every record at an old address with a search, and applies its filters", async () => {
    mockApi([{
      path: "/feeds",
      body: { items: [{ id: "a", name: "Ads", category: "privacy" }, { id: "b", name: "Phishing", category: "security" }, { id: "c", name: "Malware", category: "security" }], next_cursor: null },
    }]);
    open("/feeds?q=phish&category=security");
    expect(await screen.findByRole("link", { name: "Phishing" })).toHaveAttribute("href", "/feeds/b?category=security");
    expect(screen.getByRole("link", { name: "Malware" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Ads" })).toBeNull();
    expect(screen.queryByRole("searchbox")).toBeNull();
  });

  it("goes back to the list after a delete, and Back doesn't open the record again", async () => {
    let deleted = false;
    const zone = { id: "lan", zone: "home.lan", group: "cloudflare" };
    mockApi([
      { method: "GET", path: "/forward-zones", body: () => ({ items: deleted ? [] : [zone], next_cursor: null }) },
      { method: "GET", path: "/references", body: { uses: [], used_by: [] } },
      { method: "DELETE", path: "/forward-zones/lan", body: () => { deleted = true; return { id: "lan", entity: null, warnings: [] }; } },
    ]);
    open("/forward-zones");
    fireEvent.click(await screen.findByRole("link", { name: /home\.lan/ }));
    await waitFor(() => expect(address()).toBe("/forward-zones/lan"));
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    fireEvent.click(await screen.findByRole("button", { name: "Delete forward zone" }));
    const dialog = await screen.findByRole("dialog", { name: "Delete this forward zone?" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm delete" }));
    await waitFor(() => expect(address()).toBe("/forward-zones"));
    // The list has taken the record's place in the history.
    expect(window.history.state).toMatchObject({ picketIndex: 1 });
    expect(screen.queryByRole("complementary", { name: "Details" })).toBeNull();
  });

  it("keeps the form for a copy of a profile through a reload, and leaves it by Back", async () => {
    const kids = { id: "kids", name: "Kids", upstream_group: "cloudflare" };
    mockApi([
      { method: "GET", path: "/profiles", body: { items: [kids], next_cursor: null } },
      { method: "GET", path: "/profiles/kids/resolved", body: { revision: "r1", stored: kids, inherited: {}, effective: kids } },
    ]);
    const first = open("/profiles/kids/settings");
    fireEvent.click(await screen.findByRole("button", { name: "Duplicate profile" }));
    await waitFor(() => expect(address()).toBe("/profiles/kids/duplicate"));
    first.unmount();
    open();
    expect(await screen.findByText("Duplicate profile", { selector: "strong" })).toBeInTheDocument();
    expect(await screen.findByLabelText("Profile name")).toHaveValue("Kids copy");
    window.history.back();
    await waitFor(() => expect(address()).toBe("/profiles/kids/settings"));
    expect(await screen.findByLabelText("Profile name")).toHaveValue("Kids");
  });

  it("copies no profile whose stored settings can't be read", async () => {
    const kids = { id: "kids", name: "Kids", upstream_group: "cloudflare" };
    let fails = true;
    mockApi([
      { method: "GET", path: "/profiles", body: { items: [kids], next_cursor: null } },
      {
        method: "GET",
        path: "/profiles/kids/resolved",
        body: () => (fails ? reply(503, { error: { code: "unavailable", message: "busy" } }) : { revision: "r1", stored: kids, inherited: {}, effective: kids }),
      },
    ]);
    open("/profiles/kids/duplicate");
    expect(await screen.findByText("Could not load profile settings")).toBeInTheDocument();
    expect(screen.queryByLabelText("Profile name")).toBeNull();
    fails = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByLabelText("Profile name")).toHaveValue("Kids copy");
  });

  it("asks before Forward to the form for a copy drops a draft", async () => {
    const kids = { id: "kids", name: "Kids", upstream_group: "cloudflare" };
    mockApi([
      { method: "GET", path: "/profiles", body: { items: [kids], next_cursor: null } },
      { method: "GET", path: "/profiles/kids/resolved", body: { revision: "r1", stored: kids, inherited: {}, effective: kids } },
    ]);
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    open("/profiles/kids/settings");
    fireEvent.click(await screen.findByRole("button", { name: "Duplicate profile" }));
    await waitFor(() => expect(address()).toBe("/profiles/kids/duplicate"));
    window.history.back();
    await waitFor(() => expect(address()).toBe("/profiles/kids/settings"));
    fireEvent.change(await screen.findByLabelText("Profile name"), { target: { value: "Changed" } });
    window.history.forward();
    await waitFor(() => expect(confirm).toHaveBeenCalled());
    await waitFor(() => expect(address()).toBe("/profiles/kids/settings"));
    expect(screen.getByLabelText("Profile name")).toHaveValue("Changed");
    confirm.mockRestore();
  });

  it("keeps what a tab shows when its own row is clicked again", async () => {
    api();
    open("/feeds/manual-block/records?find=example");
    fireEvent.click(await screen.findByRole("link", { name: "Manual block" }));
    expect(address()).toBe("/feeds/manual-block/records?find=example");
    expect(window.history.state).toMatchObject({ picketIndex: 0 });
  });

  it.each([
    [2, undefined],
    [30, "72h"],
    [24 * 9, "all"],
  ])("shows the logs since an alert that began %i hours ago", (hours, window) => {
    const first_seen = new Date(Date.now() - hours * 3_600_000).toISOString(); // flaky-ok: hours from every limit
    expect(alertLogRange({ first_seen } as Alert)?.window).toBe(window);
  });
});
