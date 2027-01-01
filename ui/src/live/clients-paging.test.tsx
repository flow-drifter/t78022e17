import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { deferred, makeClient, makeClientRoutes, makeSeen, renderLive, T0, T1 } from "./clients-test-fixtures";

const LAPTOP = "02:00:00:00:00:01";
const PRINTER = "02:00:00:00:00:02";
const clients = () => [
  makeClient({ id: "c-laptop", mac: LAPTOP, name: "Office laptop" }),
  makeClient({ id: "c-printer", mac: PRINTER, name: "Office printer" }),
];
const first = makeSeen({ key: LAPTOP, mac: LAPTOP, queries: 7, blocked: 0 });
const second = makeSeen({ key: PRINTER, mac: PRINTER, queries: 4, blocked: 0 });
const rowOf = (name: string) => within(screen.getByRole("link", { name }).closest("tr")!);

afterEach(() => {
  vi.useRealTimers();
});

it("counts queries from every page, retries only the page that failed, and lists no device that UniFi doesn't", async () => {
  let fail = true;
  const api = mockApi(
    makeClientRoutes({
      clients,
      seen: ({ query }) => {
        if (!query.has("cursor")) {
          const unlisted = makeSeen({ key: "192.0.2.77", dhcp_name: "Doorbell", queries: 9 });
          return { items: [first, unlisted], next_cursor: "devices-2", total: 3, complete: true };
        }
        if (fail) return reply(503, { error: { code: "unavailable", message: "Devices unavailable" } });
        return { items: [second], next_cursor: null, total: 3, complete: true };
      },
    }),
  );
  renderLive("/client-devices");
  await screen.findByText("Could not load query counts");
  expect(rowOf("Office laptop").getByText("7 (0 blocked)")).toBeInTheDocument();
  expect(rowOf("Office printer").getByText("—", { selector: "td:nth-child(7)" })).toBeInTheDocument();
  expect(screen.getByText(/Showing 2 clients \(1\+ active in/)).toBeInTheDocument();

  fail = false;
  const beforeRetry = api.calls.length;
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("4 (0 blocked)")).toBeInTheDocument();
  const retries = api.calls.slice(beforeRetry).filter((c) => c.path === "/devices");
  expect(retries.map(({ query }) => query.get("cursor"))).toEqual(["devices-2"]);
  expect(screen.getByText(/Showing 2 clients \(2 active in/)).toBeInTheDocument();
  expect(screen.queryByText("Could not load query counts")).not.toBeInTheDocument();
  expect(screen.queryByText(/Doorbell|192\.0\.2\.77/)).not.toBeInTheDocument();
});

it("says that counts are missing when Core's scan stopped at its limit", async () => {
  mockApi(makeClientRoutes({ clients, seen: () => ({ items: [first], next_cursor: null, total: 1, complete: false }) }));
  renderLive("/client-devices");
  expect(await screen.findByText("Query counts incomplete")).toBeInTheDocument();
  expect(screen.getByText(/\(1\+ active in/)).toBeInTheDocument();
});

it("keeps the clients when the range is outside the retained history, and resets it", async () => {
  mockApi(
    makeClientRoutes({
      clients,
      seen: ({ query }) =>
        query.get("from")?.startsWith("2025-01-01")
          ? reply(422, { error: { code: "range_not_retained", message: "Range before retained history." } })
          : { items: [first], next_cursor: null, total: 1, complete: true },
    }),
  );
  renderLive("/client-devices?from=2025-01-01T00:00:00Z&to=2025-01-02T00:00:00Z");
  await screen.findByText("Outside retained history");
  expect(screen.getByRole("link", { name: "Office laptop" })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Reset to last 24 hours" }));
  expect(await screen.findByText("7 (0 blocked)")).toBeInTheDocument();
  expect(screen.queryByText("Outside retained history")).not.toBeInTheDocument();
});

function queryRecord(qname: string) {
  return {
    id: `rec-${qname}`,
    ts: T0,
    edge: "e1",
    boot: "b1",
    seq: 1,
    listener: "lan",
    proto: "udp",
    source_addr: "192.0.2.20",
    qname,
    qtype: "A",
    rcode: "NOERROR",
    decision: "allow",
    answers: [],
    targets: [],
    cname: [],
    truncated: false,
    tc: false,
    answer_missing: false,
    do: false,
    cold_unchecked: [],
    incomplete: false,
  };
}

it.each([
  { view: "client", path: "/client-devices/e1%7Cc1/activity" },
  { view: "gateway", path: "/unifi-devices/e1/activity" },
])("a $view's recent queries are the five newest, follow the range, and leave the rest to Queries", async ({ path }) => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  let newest = "first.example";
  // A window's own rows don't change; a later window starts at the newest query.
  const newestAt = new Map<string, string>();
  const api = mockApi(
    makeClientRoutes({
      clients: () => [makeClient()],
      extra: [
        {
          method: "GET",
          path: "/edges/e1/status",
          body: { edge: "e1", name: "Office gateway", online: true, last_seen: T1, alert_after_s: 120, conditions: [], requests: [], named: [] },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: {
            from: T0,
            to: T1,
            total: 2,
            by_decision: { allow: 2, block: 0, refused: 0, rewrite: 0, servfail: 0 },
            complete: true,
            step_s: 300,
            over_time: [],
            most: { names: [], blocked_names: [], devices: [], profiles: [] },
          },
        },
        {
          method: "GET",
          path: "/logs",
          body: ({ query }: Call) => {
            const to = query.get("to") ?? "";
            const qname = newestAt.get(to) ?? newest;
            newestAt.set(to, qname);
            return { items: [queryRecord(qname)], next_cursor: "page-2" };
          },
        },
        {
          method: "GET",
          path: "/devices/c1/protection",
          body: { device: "02:00:00:00:01:01", complete: true, range: { from: T0, to: T1, clipped: false }, observed: [] },
        },
      ],
    }),
  );
  const nextRefresh = async () => {
    const windows = () => new Set(api.calls.filter((c) => c.path === "/logs/totals").map((c) => c.query.get("to"))).size;
    const before = windows();
    await act(async () => {
      vi.advanceTimersByTime(31_000);
    });
    await waitFor(() => expect(windows()).toBeGreaterThan(before));
  };

  renderLive(path);
  await screen.findByText("first.example");
  newest = "second.example";
  await nextRefresh();
  await screen.findByText("second.example");
  const read = api.calls.findLast((call) => call.path === "/logs")!;
  expect(read.query.get("limit")).toBe("5");

  // The rest is on Queries, with the same scope.
  expect(screen.queryByRole("button", { name: /Load more/ })).not.toBeInTheDocument();
  const section = within(screen.getByRole("heading", { name: "DNS activity" }).closest("section")!);
  const all = new URL(section.getByRole("link", { name: "View in Queries" }).getAttribute("href")!, window.location.href);
  expect(all.pathname).toBe("/queries");
  expect(all.searchParams.get("gateway")).toBe(read.query.get("edge"));
  expect(all.searchParams.get("device")).toBe(read.query.get("device"));

  // A decision chosen in the chart above applies to both.
  fireEvent.click(within(screen.getByRole("group", { name: "Filter by decision" })).getByRole("button", { name: /Allowed/ }));
  await waitFor(() => expect(api.calls.findLast((call) => call.path === "/logs")!.query.get("decision")).toBe("allow"));
  expect(section.getByRole("link", { name: "View in Queries" }).getAttribute("href")).toContain("decision=allow");
});

it("keeps a client's counts while the next window is read", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const slow: { until?: Promise<void> } = {};
  const api = mockApi(
    makeClientRoutes({
      clients,
      seen: async () => {
        await slow.until;
        return { items: [first], next_cursor: null, total: 1, complete: true };
      },
    }),
  );
  renderLive("/client-devices");
  await screen.findByText("7 (0 blocked)");
  const windows = () => new Set(api.calls.filter((c) => c.path === "/devices").map((c) => c.query.get("to"))).size;
  const before = windows();
  const next = deferred();
  slow.until = next.promise;
  await act(async () => {
    await vi.advanceTimersByTimeAsync(31_000);
  });
  await waitFor(() => expect(windows()).toBeGreaterThan(before));
  expect(screen.getByText("7 (0 blocked)")).toBeInTheDocument();
  next.resolve();
});
