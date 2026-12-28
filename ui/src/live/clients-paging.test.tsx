import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { deferred, makeClient, makeClientRoutes, makeSeen, renderLive, T0, T1 } from "./clients-test-fixtures";

const first = makeSeen({ key: "192.0.2.1", dhcp_name: "Office laptop" });
const second = makeSeen({ key: "192.0.2.2", dhcp_name: "Office printer" });

afterEach(() => {
  vi.useRealTimers();
});

it.each([
  { view: "ordinary", search: null, cursor: "devices-2" },
  { view: "off-page search", search: "Office", cursor: "search-2" },
])("retries only the failed $view cursor and appends to the loaded clients", async ({ search, cursor }) => {
  let fail = true;
  const api = mockApi(
    makeClientRoutes({
      seen: ({ query }) => {
        if (!query.has("cursor")) {
          if (search && !query.has("q")) {
            const tablet = makeSeen({ key: "192.0.2.3", dhcp_name: "Tablet" });
            return { items: [tablet], next_cursor: "devices-2", total: 3, complete: true };
          }
          return { items: [first], next_cursor: cursor, total: 2, complete: true };
        }
        if (fail) return reply(503, { error: { code: "unavailable", message: "Devices unavailable" } });
        return { items: [second], next_cursor: null, total: 2, complete: true };
      },
    }),
  );
  renderLive(search ? `/clients?q=${search}` : "/clients");
  await screen.findByRole("link", { name: "Office laptop" });
  fireEvent.click(screen.getByRole("button", { name: "Load more devices" }));
  await screen.findByText("Could not load observed DNS clients");
  expect(screen.getByRole("link", { name: "Office laptop" })).toBeInTheDocument();

  fail = false;
  const beforeRetry = api.calls.length;
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByRole("link", { name: "Office printer" })).toBeInTheDocument();
  const retries = api.calls.slice(beforeRetry).filter((c) => c.path === "/devices");
  expect(retries.map(({ query }) => [query.get("q"), query.get("cursor")])).toEqual([[search, cursor]]);
  expect(screen.getByRole("link", { name: "Office laptop" })).toBeInTheDocument();
  expect(screen.queryByText("Could not load observed DNS clients")).not.toBeInTheDocument();
});

it("retries both failed reads when the list and off-page search fail together", async () => {
  let offline = false;
  const api = mockApi(makeClientRoutes({
    seen: ({ query }) => {
      if (offline) return reply(503, { error: { code: "unavailable", message: "Devices unavailable" } });
      if (query.has("q")) return { items: [second], next_cursor: null, total: 1, complete: true };
      return { items: [first], next_cursor: "devices-2", total: 2, complete: true };
    },
  }));
  const { qc } = renderLive("/clients?q=printer");
  await screen.findByRole("link", { name: "Office printer" });
  offline = true;
  await qc.invalidateQueries({ queryKey: ["devices"] });
  const retry = await screen.findByRole("button", { name: "Retry" });
  const before = api.calls.length;
  offline = false;
  fireEvent.click(retry);
  await waitFor(() => expect(screen.queryByText("Could not load observed DNS clients")).not.toBeInTheDocument());
  const retries = api.calls.slice(before).filter((c) => c.path === "/devices");
  expect(retries.map((c) => c.query.get("q"))).toEqual([null, "printer"]);
});

it("keeps earlier clients when a page expires and resets to a fresh range", async () => {
  mockApi(
    makeClientRoutes({
      seen: ({ query }) => {
        if (query.has("cursor")) {
          return reply(422, { error: { code: "range_not_retained", message: "Range before retained history." } });
        }
        if (query.get("from")?.startsWith("2025-01-01")) {
          return { items: [first], next_cursor: "devices-2", total: 2, complete: true };
        }
        return { items: [second], next_cursor: null, total: 1, complete: true };
      },
    }),
  );
  renderLive("/clients?from=2025-01-01T00:00:00Z&to=2025-01-02T00:00:00Z");
  fireEvent.click(await screen.findByRole("button", { name: "Load more devices" }));
  await screen.findByText("Outside retained history");
  expect(screen.getByRole("link", { name: "Office laptop" })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Reset to last 24 hours" }));
  expect(await screen.findByRole("link", { name: "Office printer" })).toBeInTheDocument();
  expect(screen.queryByText("Outside retained history")).not.toBeInTheDocument();
});

it("counts active clients from Core's client-only total while pages remain, as a lower bound when its scan is capped, and as approximate with unread inventory", async () => {
  let capped = false;
  let unread = false;
  const api = mockApi(
    makeClientRoutes({
      seen: ({ query }) => {
        if (query.has("cursor")) return { items: [second], next_cursor: null, total: 3, complete: !capped, inventory_complete: !unread };
        return { items: [first], next_cursor: "devices-2", total: 3, complete: !capped, inventory_complete: !unread };
      },
    }),
  );
  const { qc } = renderLive("/clients");
  await screen.findByRole("link", { name: "Office laptop" });
  expect(screen.getByText(/Showing 1 of 1\+ clients \(3 active in/)).toBeInTheDocument();
  expect(api.calls.filter((c) => c.path === "/devices").every((c) => c.query.get("clients_only") === "true")).toBe(true);

  capped = true;
  await qc.invalidateQueries({ queryKey: ["devices"] });
  expect(await screen.findByText(/\(3\+ active in/)).toBeInTheDocument();

  unread = true;
  await qc.invalidateQueries({ queryKey: ["devices"] });
  expect(await screen.findByText(/\(about 3\+ active in/)).toBeInTheDocument();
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
  { view: "client", path: "/clients/e1%7Cc1/activity" },
  { view: "gateway", path: "/unifi/e1/activity" },
])("a $view's recent queries follow the range until more are loaded, then stay until the newest are asked for", async ({ path }) => {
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
            if (query.has("cursor")) return { items: [queryRecord("older.example")], next_cursor: null };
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
  expect(screen.queryByRole("button", { name: "Show newest queries" })).not.toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "Load more queries" }));
  await screen.findByText("older.example");
  newest = "third.example";
  await nextRefresh();
  expect(screen.getByText("second.example")).toBeInTheDocument();
  const older = screen.getByRole("link", { name: /older\.example/ });
  expect(older.lastElementChild).toHaveClass("lucide-chevron-right");
  const target = new URL(older.getAttribute("href")!, window.location.href);
  expect(target.pathname).toBe("/queries/rec-older.example");
  const read = api.calls.find((call) => call.path === "/logs" && call.query.has("cursor"))!;
  for (const key of ["edge", "device", "from", "to"]) {
    expect(target.searchParams.get(key)).toBe(read.query.get(key));
  }

  fireEvent.click(screen.getByRole("button", { name: "Show newest queries" }));
  await screen.findByText("third.example");
  expect(screen.queryByText("older.example")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Show newest queries" })).not.toBeInTheDocument();
});

/** Moves the preset range on, and waits until the device list was asked for the new window. */
async function nextWindow(api: { calls: Call[] }, read: (c: Call) => boolean = (c) => !c.query.has("q")) {
  const windows = () => new Set(api.calls.filter((c) => c.path === "/devices" && read(c)).map((c) => c.query.get("to"))).size;
  const before = windows();
  await act(async () => {
    await vi.advanceTimersByTimeAsync(31_000);
  });
  await waitFor(() => expect(windows()).toBeGreaterThan(before));
}

const tablet = makeSeen({ key: "192.0.2.3", dhcp_name: "Tablet" });

it.each([
  { view: "list", path: "/clients" },
  { view: "off-page search", path: "/clients?q=Office" },
])("holds the $view at its window once more devices are loaded, until the newest are asked for", async ({ view, path }) => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const api = mockApi(
    makeClientRoutes({
      seen: ({ query }) => {
        if (view !== "list" && !query.has("q")) return { items: [tablet], next_cursor: "devices-2", total: 3, complete: true };
        if (query.has("cursor")) return { items: [second], next_cursor: null, total: 2, complete: true };
        return { items: [first], next_cursor: "more-2", total: 2, complete: true };
      },
    }),
  );
  renderLive(path);
  await screen.findByRole("link", { name: "Office laptop" });
  expect(screen.queryByRole("button", { name: "Show newest devices" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Load more devices" }));
  await screen.findByRole("link", { name: "Office printer" });

  const before = api.calls.length;
  await act(async () => {
    await vi.advanceTimersByTimeAsync(62_000);
  });
  expect(api.calls.slice(before).filter((c) => c.path === "/devices")).toEqual([]);
  expect(screen.getByRole("link", { name: "Office laptop" })).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Office printer" })).toBeInTheDocument();
  expect(screen.getByText(/DNS activity up to/)).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "Show newest devices" }));
  await waitFor(() => expect(screen.queryByRole("link", { name: "Office printer" })).not.toBeInTheDocument());
  expect(screen.getByRole("link", { name: "Office laptop" })).toBeInTheDocument();
  expect(screen.queryByText(/DNS activity up to/)).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Show newest devices" })).not.toBeInTheDocument();
});

it("keeps a device found beyond the first page, and says that the list is incomplete, while the next window is read", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const slow: { until?: Promise<void> } = {};
  const api = mockApi(
    makeClientRoutes({
      seen: async ({ query }) => {
        if (query.has("q")) return { items: [second], next_cursor: null, total: 1, complete: true };
        await slow.until;
        return { items: [first], next_cursor: "devices-2", total: 2, complete: true };
      },
    }),
  );
  renderLive("/clients?q=printer");
  const row = await screen.findByRole("link", { name: "Office printer" });

  const next = deferred();
  slow.until = next.promise;
  await nextWindow(api);
  expect(screen.getByRole("link", { name: "Office printer" })).toBe(row);
  next.resolve();
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1_000);
  });
  expect(screen.getByRole("link", { name: "Office printer" })).toBe(row);
});

it("counts the devices as a lower bound while the next window is read", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const slow: { until?: Promise<void> } = {};
  const api = mockApi(
    makeClientRoutes({
      seen: async () => {
        await slow.until;
        return { items: [first], next_cursor: "devices-2", total: 2, complete: true };
      },
    }),
  );
  renderLive("/clients");
  await screen.findByText(/Showing 1 of 1\+ clients/);
  slow.until = new Promise(() => {});
  await nextWindow(api);
  expect(screen.getByText(/Showing 1 of 1\+ clients/)).toBeInTheDocument();
});

it("lets go of a held window that expired when its range is reset to the same preset", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const api = mockApi(
    makeClientRoutes({
      seen: ({ query }) => {
        if (query.has("cursor")) return reply(422, { error: { code: "range_not_retained", message: "Range before retained history." } });
        return { items: [first], next_cursor: "devices-2", total: 2, complete: true };
      },
    }),
  );
  renderLive("/clients");
  fireEvent.click(await screen.findByRole("button", { name: "Load more devices" }));
  await screen.findByText("Outside retained history");
  await act(async () => {
    await vi.advanceTimersByTimeAsync(31_000);
  });
  const before = api.calls.length;
  fireEvent.click(screen.getByRole("button", { name: "Reset to last 24 hours" }));
  await waitFor(() => expect(api.calls.slice(before).some((c) => c.path === "/devices")).toBe(true));
  expect(screen.queryByText("Outside retained history")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Show newest devices" })).not.toBeInTheDocument();
});

it.each([
  { slow: "the first page", held: (q: URLSearchParams) => !q.has("q") },
  { slow: "the search for the client", held: (q: URLSearchParams) => q.has("q") },
])("keeps an open client found beyond the first page while $slow of the next window is read", async ({ held }) => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const slow: { until?: Promise<void> } = {};
  const api = mockApi(
    makeClientRoutes({
      seen: async ({ query }) => {
        if (held(query)) await slow.until;
        if (query.has("q")) return { items: [second], next_cursor: null, total: 1, complete: true };
        return { items: [first], next_cursor: "devices-2", total: 2, complete: true };
      },
    }),
  );
  renderLive("/clients/e1%7C192.0.2.2");
  const heading = await screen.findByRole("heading", { name: "Office printer" });

  const next = deferred();
  slow.until = next.promise;
  await nextWindow(api, (c) => held(c.query));
  // The same element: a panel that went away for a moment would have lost what was chosen in it.
  expect(screen.getByRole("heading", { name: "Office printer" })).toBe(heading);
  next.resolve();
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1_000);
  });
  expect(screen.getByRole("heading", { name: "Office printer" })).toBe(heading);
  // The client was in the range all the time, so the whole retained history was never searched.
  expect(api.calls.filter((c) => c.path === "/devices" && !c.query.has("to"))).toEqual([]);
});

it("keeps an open client from the list's second page when the next window starts at the first", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const next = deferred();
  const api = mockApi(
    makeClientRoutes({
      seen: async ({ query }) => {
        if (query.has("q")) {
          await next.promise;
          return { items: [second], next_cursor: null, total: 1, complete: true };
        }
        if (query.has("cursor")) return { items: [second], next_cursor: null, total: 2, complete: true };
        return { items: [first], next_cursor: "devices-2", total: 2, complete: true };
      },
    }),
  );
  renderLive("/clients");
  fireEvent.click(await screen.findByRole("button", { name: "Load more devices" }));
  fireEvent.click(await screen.findByRole("link", { name: "Office printer" }));
  const heading = await screen.findByRole("heading", { name: "Office printer" });

  await nextWindow(api);
  await waitFor(() => expect(api.calls.some((c) => c.path === "/devices" && c.query.has("q"))).toBe(true));
  expect(screen.getByRole("heading", { name: "Office printer" })).toBe(heading);
  next.resolve();
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1_000);
  });
  expect(screen.getByRole("heading", { name: "Office printer" })).toBe(heading);
});

it("doesn't bring back a client that is gone each time the next window is read", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const slow: { until?: Promise<void> } = {};
  let gone = false;
  const api = mockApi(
    makeClientRoutes({
      seen: async ({ query }) => {
        if (!query.has("q")) return { items: [first], next_cursor: "devices-2", total: 2, complete: true };
        await slow.until;
        return { items: gone ? [] : [second], next_cursor: null, total: gone ? 0 : 1, complete: true };
      },
    }),
  );
  renderLive("/clients/e1%7C192.0.2.2");
  await screen.findByRole("heading", { name: "Office printer" });

  gone = true;
  await nextWindow(api, (c) => c.query.has("q"));
  await waitFor(() => expect(screen.queryByRole("heading", { name: "Office printer" })).not.toBeInTheDocument());
  slow.until = new Promise(() => {});
  await nextWindow(api, (c) => c.query.has("q"));
  expect(screen.queryByRole("heading", { name: "Office printer" })).not.toBeInTheDocument();
});

it("waits for the next window's first page when the search for an open client fails before it", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const slow: { until?: Promise<void> } = {};
  let moved = false;
  const api = mockApi(
    makeClientRoutes({
      refuses: { seen: true },
      seen: async ({ query }) => {
        if (query.has("q")) {
          if (moved) return reply(503, { error: { code: "unavailable", message: "Devices unavailable" } });
          return { items: [second], next_cursor: null, total: 1, complete: true };
        }
        await slow.until;
        return { items: [moved ? second : first], next_cursor: "devices-2", total: 2, complete: true };
      },
    }),
  );
  renderLive("/clients/e1%7C192.0.2.2");
  const heading = await screen.findByRole("heading", { name: "Office printer" });

  const next = deferred();
  slow.until = next.promise;
  moved = true;
  await nextWindow(api);
  await act(async () => {
    await vi.advanceTimersByTimeAsync(5_000);
  });
  expect(screen.getByRole("heading", { name: "Office printer" })).toBe(heading);
  expect(api.calls.filter((c) => c.path === "/devices" && !c.query.has("to"))).toEqual([]);
  next.resolve();
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1_000);
  });
  expect(screen.getByRole("heading", { name: "Office printer" })).toBe(heading);
});
