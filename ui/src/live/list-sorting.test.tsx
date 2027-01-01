import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type Call, mockApi } from "@/test/mock-api";
import { CLIENT_COLUMNS, type ClientRowContext } from "./client-model";
import { renderLive } from "./clients-test-fixtures";
import { chooseComboboxOption, chooseFilter } from "./provider-test-helpers";
import { sortedList, stateValue, timeValue, type SortableColumn } from "./sorting";

afterEach(cleanup);

const address = () => window.location.pathname + window.location.search;
const list = (items: unknown) => ({ items, next_cursor: null });
const heading = (name: string | RegExp) => screen.getByRole("columnheader", { name });
const sortBy = (name: string) => fireEvent.click(within(heading(name)).getByRole("button", { name }));
const rowNames = () => screen.getAllByRole("row").slice(1).map((row) => row.querySelector(".row-link span[title]")?.textContent);
const cells = (name: string) => {
  const at = screen.getAllByRole("columnheader").indexOf(heading(name));
  return screen.getAllByRole("row").slice(1).map((row) => within(row).getAllByRole("cell")[at]?.textContent);
};

describe("sortedList", () => {
  interface Item { name: string; size?: number | null; version?: string; state?: { tone?: string; label: string } }
  const COLUMNS: [SortableColumn<Item>, ...SortableColumn<Item>[]] = [
    { column: "name", name: "Name", value: (i) => i.name },
    { column: "size", name: "Size", value: (i) => i.size, desc: true },
    { column: "version", name: "Version", value: (i) => i.version },
    { column: "state", name: "State", value: (i) => i.state && stateValue(i.state) },
  ];
  const sorted = (items: Item[], sort?: string) =>
    sortedList(items, COLUMNS, { filters: { sort }, onRouteChange: () => undefined }).rows.map((i) => i.name);

  it("sorts numbers by value, and keeps equal rows by name and missing values last in both directions", () => {
    const items: Item[] = [
      { name: "unread" }, { name: "b", size: 9 }, { name: "none", size: null }, { name: "a", size: 9 },
      { name: "large", size: 1000 }, { name: "zero", size: 0 }, { name: "broken", size: Number.NaN },
    ];
    expect(sorted(items, "size")).toEqual(["zero", "a", "b", "large", "broken", "none", "unread"]);
    expect(sorted(items, "-size")).toEqual(["large", "a", "b", "zero", "broken", "none", "unread"]);
  });

  it("sorts the numbers in words by value, without regard to case", () => {
    const items: Item[] = [{ name: "feed 10", version: "1.10.0" }, { name: "Feed 2", version: "1.9.0" }, { name: "alpha", version: "—" }];
    expect(sorted(items)).toEqual(["alpha", "Feed 2", "feed 10"]);
    expect(sorted(items, "version")).toEqual(["Feed 2", "feed 10", "alpha"]);
    expect(sorted(items, "-version")).toEqual(["feed 10", "Feed 2", "alpha"]);
  });

  it("puts the most urgent state first", () => {
    const items: Item[] = [
      { name: "off", state: { label: "Off" } }, { name: "unread", state: { tone: "gray", label: "—" } }, { name: "ok", state: { tone: "green", label: "Up to date" } },
      { name: "held", state: { tone: "amber", label: "Update held" } }, { name: "failing", state: { tone: "red", label: "Checks failing" } },
    ];
    expect(sorted(items, "state")).toEqual(["failing", "held", "ok", "off", "unread"]);
  });

  it("compares a time in seconds with one in words", () => {
    expect(timeValue(1_764_590_400)).toBe(timeValue("2025-12-01T12:00:00Z"));
    expect([timeValue(null), timeValue(undefined), timeValue(0)]).toEqual([null, null, null]);
  });

  it.each(["", "cost", "-", "-cost", "--name"])("ignores the unknown order %j", (sort) => {
    expect(sorted([{ name: "b" }, { name: "a" }], sort)).toEqual(["a", "b"]);
  });

  it("starts a column as it asks, turns it round, and leaves the usual order out of the address", () => {
    const onRouteChange = vi.fn();
    const click = (sort: string, column: number) => {
      sortedList([], COLUMNS, { filters: { sort, state: "online" }, onRouteChange }).columns[column]?.sort.toggle();
      return (onRouteChange.mock.lastCall as [{ filters?: object }])[0].filters;
    };
    expect(click("", 1)).toEqual({ state: "online", sort: "-size" });
    expect(click("-size", 1)).toEqual({ state: "online", sort: "size" });
    expect(click("", 0)).toEqual({ state: "online", sort: "-name" });
    expect(click("-name", 0)).toEqual({ state: "online" });
  });
});

describe("every list that Core gives whole", () => {
  it.each([
    ["client-devices", "Client"], ["unifi-devices", "Type"], ["networks", "Network"], ["profiles", "Profile"], ["feeds", "Feed"],
    ["bundles", "Bundle"], ["feed-providers", "Provider"], ["lookup-providers", "Provider"], ["upstreams", "Upstream"],
    ["upstream-groups", "Group"], ["forward-zones", "Zone"], ["trust-stores", "Trust store"], ["proxies", "Proxy"],
    ["secrets", "Secret"], ["sqs-queues", "Queue"], ["plugins", "Plugin"],
  ])("%s starts sorted by %s, and a heading changes that", async (path, usual) => {
    mockApi([{ path: "/plugins", body: { items: [], max_size: 1 } }]);
    renderLive(`/${path}?sort=unknown`);
    await screen.findByRole("table");
    expect(heading(usual)).toHaveAttribute("aria-sort", "ascending");
    const headings = screen.getAllByRole("columnheader");
    expect(headings.filter((th) => th.getAttribute("aria-sort") === "none")).toHaveLength(headings.length - 1);
    const other = headings.find((th) => th.getAttribute("aria-sort") === "none");
    const button = other && within(other).getAllByRole("button")[0];
    if (button) fireEvent.click(button);
    expect(other).not.toHaveAttribute("aria-sort", "none");
    expect(heading(usual)).toHaveAttribute("aria-sort", "none");
    expect(address()).toMatch(new RegExp(String.raw`^/${path}\?sort=-?[a-z]+$`));
  });
});

it("has clients without temporary access last in both directions", () => {
  const client = (name: string, total: number) => ({ row: { name }, allows: { total } }) as ClientRowContext;
  const rows = [client("none", 0), client("one", 1), client("two", 2)];
  const sorted = (sort: string) => sortedList(rows, CLIENT_COLUMNS, { filters: { sort }, onRouteChange: () => undefined }).rows.map(({ row }) => row.name);
  expect(sorted("allows")).toEqual(["one", "two", "none"]);
  expect(sorted("-allows")).toEqual(["two", "one", "none"]);
});

it.each([
  ["with a controller", [{ edge: "e1" }], ["Barn", "Attic", "Office gateway"]],
  ["without one, which refuses every query", [], ["Barn", "Office gateway", "Attic"]],
])("puts the gateways first on UniFi Devices, and sorts both kinds together by another column: %s", async (_, controllers, byStatus) => {
  const device = (id: string, name: string, connected: boolean, last_seen: number) => ({
    edge: "e1", id, mac: `02:00:00:00:00:0${id}`, name, model: "U7PRO", type: "uap", connected, adoption: "adopted", last_seen, is_gateway: false,
    profiles: [], effective: [],
  });
  mockApi([
    { path: "/edges", body: list([{ id: "e1", name: "Office gateway", status: { edge: "e1", online: true, last_seen: "2026-12-01T10:00:00Z", conditions: [] } }]) },
    { path: "/unifi/controllers", body: controllers },
    { path: "/unifi/devices", body: [device("1", "Attic", true, Date.parse("2026-12-01T11:00:00Z") / 1000), device("2", "Barn", false, Date.parse("2026-12-01T09:00:00Z") / 1000)] },
  ]);
  renderLive("/unifi-devices");
  await screen.findByRole("link", { name: "Barn" });
  expect(rowNames()).toEqual(["Office gateway", "Attic", "Barn"]);
  sortBy("Last seen");
  expect(rowNames()).toEqual(["Attic", "Office gateway", "Barn"]);
  sortBy("Status");
  await waitFor(() => expect(rowNames()).toEqual(byStatus));
  expect(screen.queryAllByText("No controller")).toHaveLength(controllers.length ? 0 : 1);
});

it("shows and sorts the profiles of UniFi devices, and of a gateway's own queries", async () => {
  const device = (id: string, name: string, groups: string[], ordinary: Record<string, unknown>, more: Record<string, unknown> = {}) => ({
    edge: "e1", id, mac: `02:00:00:00:00:0${id}`, name, model: "U7PRO", type: "uap", connected: true, adoption: "adopted", last_seen: 1, is_gateway: false,
    profiles: groups, effective: [{ edge: "e1", ordinary, named: { profiles: groups, refusal: null } }], ...more,
  });
  mockApi([
    { path: "/edges", body: list([{ id: "e1", name: "Office gateway", gateway_id: "9" }, { id: "e2", name: "New gateway", gateway_id: null }]) },
    { path: "/profiles", body: list([{ id: "kids", name: "Kids" }, { id: "work", name: "Work" }]) },
    {
      path: "/unifi/devices",
      body: [
        device("9", "Dream Machine", ["work"], { profile: "work" }, { is_gateway: true }),
        device("1", "Attic", ["kids", "work"], { refusal: "group_conflict" }),
        device("2", "Barn", ["kids"], { profile: "kids" }),
        device("3", "Cellar", [], {}),
        device("4", "Den", [], { refusal: "pending_adoption" }, { adoption: "pending" }),
      ],
    },
  ]);
  renderLive("/unifi-devices");
  await screen.findByRole("link", { name: "Barn" });
  const index = screen.getAllByRole("columnheader").findIndex((heading) => heading.textContent === "Profiles");
  const shown = () => screen.getAllByRole("row").slice(1).map((row) => within(row).getAllByRole("cell")[index]?.textContent);
  sortBy("Profiles");
  await waitFor(() => expect(shown()).toEqual(["Kids", "KidsWork", "Unassigned", "Work", "—", "—"]));
  expect(rowNames()).toEqual(["Barn", "Attic", "Cellar", "Office gateway", "Den", "New gateway"]);
  expect(screen.getByRole("button", { name: /Conflicting default profiles\. Ordinary DNS is refused\./ })).toBeInTheDocument();
});

const TOTALS = { dns_keys: 0, hot_keys: 0, cold_keys: 0, wildcard_patterns: 0, regex_patterns: 0, rich_rules: 0, ip_runs: 0, browser_rules: 0, suricata_signatures: 0 };
const buildStatus = (bundle: string, keys: number, memory: number, built_at: string | null, head: string | null = `head-${bundle}`) => ({
  bundle, purpose: "block", status: built_at ? "ok" : "never", attempt: 1, building: false, built_at, head, behind_feeds: [], feed_runs: {}, open_alerts: 0,
  previous: "none", compiled_totals: { ...TOTALS, dns_keys: keys, hot_keys: keys }, stats: built_at && { edge_mem_bytes: memory },
});

function bundleRoutes() {
  return [
    {
      path: "/bundles",
      body: list([
        { id: "a", name: "Ads", purpose: "block", feeds: [{ feed: "big" }, { feed: "small" }] },
        { id: "b", name: "Malware", purpose: "block", feeds: [{ feed: "big" }] },
        { id: "c", name: "Reference list", purpose: "reference", feeds: [{ feed: "small" }] },
        { id: "d", name: "New", purpose: "allow", feeds: [] },
      ]),
    },
    {
      path: "/bundle-status",
      body: [
        buildStatus("a", 9000, 2_097_152, "2026-12-01T10:00:00Z"),
        buildStatus("b", 10_000, 1_048_576, "2026-12-02T10:00:00Z"),
        // Core counts only the patterns of these.
        { ...buildStatus("c", 0, 0, "2026-12-03T10:00:00Z", null), compiled_totals: { ...TOTALS, wildcard_patterns: 3 } },
        buildStatus("d", 0, 0, null, null),
      ],
    },
    { path: "/feeds", body: list([{ id: "big", name: "Big list", format: "domains" }, { id: "small", name: "Small list", format: "domains" }]) },
  ];
}

it("shows a bundle's records, memory and last build, and sorts by them", async () => {
  mockApi(bundleRoutes());
  renderLive("/bundles");
  await waitFor(() => expect(cells("Records")).toEqual(["9,000", "10,000", "—", "—"]));
  expect(rowNames()).toEqual(["Ads", "Malware", "New", "Reference list"]);
  expect(cells("Memory")).toEqual(["2.0 MiB", "1.0 MiB", "—", "—"]);
  expect(cells("Last built")[2]).toBe("—");
  sortBy("Records");
  expect(address()).toBe("/bundles?sort=-records");
  expect(rowNames()).toEqual(["Malware", "Ads", "New", "Reference list"]);
  sortBy("Records");
  expect(rowNames()).toEqual(["Ads", "Malware", "New", "Reference list"]);
  sortBy("Last built");
  expect(rowNames()).toEqual(["Reference list", "Malware", "Ads", "New"]);
});

it("keeps the filters and the open bundle when the order changes", async () => {
  mockApi([...bundleRoutes(), { path: "/bundles/a/status", body: detailOf(buildStatus("a", 9000, 2_097_152, "2026-12-01T10:00:00Z")) }]);
  renderLive("/bundles/a?sort=-records");
  await screen.findByRole("row", { selected: true });
  await chooseFilter("Big list", "Feeds");
  expect(rowNames()).toEqual(["Malware", "Ads"]);
  expect(address()).toBe("/bundles/a?feed=big&sort=-records");
  sortBy("Memory");
  expect(address()).toBe("/bundles/a?feed=big&sort=-memory");
  expect(rowNames()).toEqual(["Ads", "Malware"]);
  expect(screen.getByRole("row", { selected: true })).toHaveTextContent("Ads");
  expect(screen.getByRole("button", { name: "Clear feed filter Big list" })).toBeVisible();
});

const detailOf = (status: object) => ({ ...status, edges: {}, shards: [], ip_shards: [], safety_checks: [], dry_run: null });

it("has no counts in the details of a reference bundle, as Core has none", async () => {
  const [bundles, statuses, ...rest] = bundleRoutes();
  const reference = (statuses?.body as object[])[2] as object;
  mockApi([...[bundles, statuses].filter((r) => r !== undefined), ...rest, { path: "/bundles/c/status", body: detailOf(reference) }]);
  renderLive("/bundles/c");
  expect(await screen.findByText("Not published (reference bundle)")).toBeInTheDocument();
  await waitFor(() => expect(cells("Last built")[3]).not.toBe("—"));
  expect(screen.queryByText("DNS keys")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("link", { name: "Ads" }));
  expect(await screen.findByText("DNS keys")).toBeInTheDocument();
});

it("explains the records of a bundle beside the heading without sorting by them", async () => {
  mockApi(bundleRoutes());
  renderLive("/bundles");
  await screen.findByRole("link", { name: "Ads" });
  const records = heading("Records");
  expect(records).toHaveAccessibleName("Records");
  fireEvent.click(within(records).getByRole("button", { name: "Help for Records" }));
  expect(await screen.findByText(/^Counted after merging the bundle’s feeds/)).toBeVisible();
  expect(records).toHaveAttribute("aria-sort", "none");
  expect(address()).toBe("/bundles");
});

const KINDS = { dns_exact: 100, dns_subdomains: 0, dns_pattern: 0, dns_regex: 0, dns_rewrite: 0, dns_exception: 0, ip_literal: 0, ip_range: 0, browser_network: 0, browser_cosmetic: 0, browser_other: 0 };
const feedStatus = (feed: string, decisive: number) => ({
  feed, name: feed, enabled: true, manual: true, busy: false, failures: 0, failures_24h: 0, checks_24h: 0, changes_7d: 0, original_signatures: 0,
  delay: { sample: { exact: 0, interval_only: 0 }, window_s: 604_800 }, hits_24h: { decisive, also_matched: 0 }, totals: { dns: 100, ip: 0, browser: 0 },
  nothing_for_dns: false, includes: { files: 0, names: [] }, active_by_kind: KINDS, applicable: {},
});
it("shows the queries that each feed decided, and nothing where Core can't read them or the statuses can't be read", async () => {
  const feeds = { path: "/feeds", body: list(["busy", "quiet", "unknown"].map((id) => ({ id, name: id, format: "adblock", category: "mixed" }))) };
  mockApi([feeds, { path: "/feed-status", body: list([feedStatus("busy", 1284), feedStatus("quiet", 0), { ...feedStatus("unknown", 0), hits_24h: null }]) }]);
  const { unmount } = renderLive("/feeds?sort=decided");
  await waitFor(() => expect(cells("Decided · 24h")).toEqual(["0", "1,284", "—"]));
  sortBy("Decided · 24h");
  expect(cells("Decided · 24h")).toEqual(["1,284", "0", "—"]);
  unmount();
  mockApi([feeds, { path: "/feed-status", status: 500, body: { error: { code: "internal", message: "no" } } }]);
  renderLive("/feeds");
  await screen.findByText("Could not load feed statuses");
  expect(cells("Decided · 24h")).toEqual(["—", "—", "—"]);
});

it("sorts feeds with equal records by the signatures shown after them", async () => {
  const ids = (id: string, dns: number, original_signatures: number) => ({ ...feedStatus(id, 0), totals: { dns, ip: 0, browser: 0 }, original_signatures });
  mockApi([
    { path: "/feeds", body: list(["few", "many", "names"].map((id) => ({ id, name: id, format: "suricata", category: "security" }))) },
    { path: "/feed-status", body: list([ids("few", 0, 20), ids("many", 0, 45_000), ids("names", 1, 0)]) },
  ]);
  renderLive("/feeds?sort=-records");
  await waitFor(() => expect(cells("Records")).toEqual(["1", "0 (+45,000 IDS)", "0 (+20 IDS)"]));
});

describe("the feeds of a bundle", () => {
  const total = (id: string, dns: number, ip = 0) => ({ ...feedStatus(id, 0), totals: { dns, ip, browser: 0 } });
  const open = async (path: string) => {
    const detail = detailOf(buildStatus("main", 10, 1024, "2026-12-01T10:00:00Z"));
    let bundle: object = {
      id: "main", name: "Main", purpose: "block", revision: "1", feeds: [{ feed: "alpha", tier: "cold" }, { feed: "bravo" }, { feed: "charlie", tier: "auto" }],
    };
    mockApi([
      { path: "/bundles", pure: true, body: () => list([bundle]) },
      { method: "GET", path: "/bundles/main", pure: true, body: () => bundle },
      { path: "/bundle-status", body: [detail] },
      { path: "/bundles/main/status", body: detail },
      { path: "/feeds", body: list(["alpha", "bravo", "charlie", "delta", "echo"].map((id) => ({ id, name: id, format: "plain", category: "mixed" }))) },
      { path: "/feed-status", body: list([total("alpha", 900), total("bravo", 9), total("charlie", 1000, 500), total("delta", 20), total("echo", 100)]) },
      {
        method: "PUT",
        path: "/bundles/main",
        body: (call: Call) => {
          bundle = { ...(call.body as object), revision: "2" };
          return { entity: bundle };
        },
      },
    ]);
    renderLive(path);
    await screen.findByText("900");
  };
  const table = () => within(screen.getByRole("tabpanel")).getByRole("table", { name: "Feeds" });
  const names = () => [...table().querySelectorAll("[data-feed]")].map((row) => row.querySelector("strong")?.textContent);
  const sort = (name: string) => fireEvent.click(within(table()).getByRole("button", { name }));
  const tier = (name: string, value: string) => {
    fireEvent.click(within(table()).getByRole("button", { name: new RegExp(`^${name}`) }));
    return chooseComboboxOption(`${name}: storage tier`, value);
  };

  it("sort by name, storage and records, those not in the bundle below them in the same order", async () => {
    await open("/bundles/main/feeds");
    expect(names()).toEqual(["alpha", "bravo", "charlie", "delta", "echo"]);
    sort("Records");
    expect(names()).toEqual(["charlie", "alpha", "bravo", "echo", "delta"]);
    expect(address()).toBe("/bundles/main/feeds?order=-records");
    expect(within(table()).getByRole("columnheader", { name: "Records" })).toHaveAttribute("aria-sort", "descending");
    sort("Storage");
    expect(names()).toEqual(["bravo", "charlie", "alpha", "delta", "echo"]);
    sort("Feed");
    expect(address()).toBe("/bundles/main/feeds");
  });

  it("go up to the others of the bundle at the next click on a heading, once added", async () => {
    await open("/bundles/main/feeds?order=-records");
    fireEvent.click(within(table()).getByRole("button", { name: "Add echo" }));
    expect(names()).toEqual(["charlie", "alpha", "bravo", "echo", "delta"]);
    sort("Records");
    expect(names()).toEqual(["bravo", "echo", "alpha", "charlie", "delta"]);
  });

  it("stay where they are while they are edited, until the next click on a heading or the save", async () => {
    await open("/bundles/main/feeds?order=storage");
    const before = ["bravo", "charlie", "alpha", "delta", "echo"];
    expect(names()).toEqual(before);
    await tier("alpha", "In memory");
    expect(names()).toEqual(before);
    fireEvent.click(within(table()).getByRole("button", { name: "Remove from bundle" }));
    expect(names()).toEqual(before);
    fireEvent.click(within(table()).getByRole("button", { name: "Undo removing alpha" }));
    await tier("bravo", "On disk");
    expect(names()).toEqual(before);

    sort("Storage");
    sort("Storage");
    expect(names()).toEqual(["alpha", "charlie", "bravo", "delta", "echo"]);
    await tier("charlie", "In memory");
    expect(names()).toEqual(["alpha", "charlie", "bravo", "delta", "echo"]);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(names()).toEqual(before));

    await tier("bravo", "On disk");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(names()).toEqual(["charlie", "alpha", "bravo", "delta", "echo"]));
  });

  it("sort in the form of a copy too", async () => {
    await open("/bundles/main/duplicate");
    fireEvent.click(within(screen.getByRole("table", { name: "Feeds" })).getByRole("button", { name: "Records" }));
    const copy = screen.getByRole("table", { name: "Feeds" });
    expect([...copy.querySelectorAll("[data-feed] strong")].map((el) => el.textContent)).toEqual(["charlie", "alpha", "bravo", "echo", "delta"]);
  });
});

it("has nothing of a build for an ignore bundle, last in every order, also while the statuses are read", async () => {
  let answer!: (body: unknown) => void;
  const [bundles, statuses] = bundleRoutes();
  const ignore = { id: "e", name: "Aside", purpose: "ignore", feeds: [] };
  mockApi([
    { path: "/bundles", body: list([ignore, ...(bundles?.body as { items: object[] }).items.slice(0, 2)]) },
    { path: "/bundle-status", body: () => new Promise((resolve) => (answer = resolve)) },
  ]);
  renderLive("/bundles?sort=status");
  await screen.findByRole("link", { name: "Aside" });
  const row = () => within(screen.getByRole("link", { name: "Aside" }).closest("tr")!).getAllByRole("cell").slice(1).map((cell) => cell.textContent);
  expect(row()).toEqual(["Ignore", "—", "—", "—", "0", "—"]);
  answer(statuses?.body);
  await waitFor(() => expect(rowNames()).toEqual(["Ads", "Malware", "Aside"]));
  for (const column of ["Records", "Memory", "Last built"]) {
    sortBy(column);
    expect(rowNames().at(-1)).toBe("Aside");
    sortBy(column);
    expect(rowNames().at(-1)).toBe("Aside");
  }
  expect(row()).toEqual(["Ignore", "—", "—", "—", "0", "—"]);
});
