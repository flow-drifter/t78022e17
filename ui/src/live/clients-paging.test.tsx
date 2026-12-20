import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, it } from "vitest";
import { mockApi, reply } from "@/test/mock-api";
import { makeClientRoutes, makeSeen, renderLive } from "./clients-test-fixtures";

const first = makeSeen({ key: "192.0.2.1", dhcp_name: "Office laptop" });
const second = makeSeen({ key: "192.0.2.2", dhcp_name: "Office printer" });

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
