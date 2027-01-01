import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi } from "@/test/mock-api";
import { LiveApp } from "./app";
import { makeClient, makeClientRoutes } from "./clients-test-fixtures";

afterEach(cleanup);

const address = () => window.location.pathname + window.location.search;

function open(path: string, edges = [{ id: "e1", name: "Office gateway" }, { id: "e2", name: "Cabin" }]) {
  mockApi(makeClientRoutes({ clients: () => [makeClient()], edges }));
  window.history.replaceState(null, "", path);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
}

async function panel() {
  fireEvent.click(await screen.findByRole("button", { name: "Filter" }));
  return within(await screen.findByRole("dialog", { name: "Filter" }));
}

const chips = () => screen.queryAllByRole("button", { name: /^Clear (?!all)/ }).map((chip) => chip.getAttribute("aria-label"));

it("opens on the state, which takes one value", async () => {
  open("/networks");
  const filter = await panel();
  expect(filter.getByRole("button", { name: "State" })).toHaveAttribute("aria-pressed", "true");
  expect(filter.getByText("Choose one")).toBeVisible();
  expect(within(filter.getByRole("group", { name: "Filter by state" })).getAllByRole("button").map((b) => b.textContent.trim())).toEqual([
    "All states", "Needs attention", "Assigned", "Unassigned",
  ]);
  fireEvent.click(filter.getByRole("button", { name: "Assigned" }));
  fireEvent.click(filter.getByRole("button", { name: "Unassigned" }));
  expect(address()).toBe("/networks?state=unassigned");
  expect(chips()).toEqual(["Clear state filter Unassigned"]);
});

it("clears one filter with its chip, and all of them without the order", async () => {
  open("/client-devices?state=online&connection=wired&profile=kids&sort=-name");
  await waitFor(() => expect(chips()).toEqual(["Clear state filter Online", "Clear connection filter Wired", "Clear profile filter Kids"]));
  fireEvent.click(screen.getByRole("button", { name: "Clear connection filter Wired" }));
  expect(address()).toBe("/client-devices?state=online&profile=kids&sort=-name");

  const filter = await panel();
  fireEvent.change(filter.getByRole("searchbox", { name: "Search client devices" }), { target: { value: "laptop" } });
  expect(chips()).toContain("Clear search laptop");
  fireEvent.click(filter.getByText("Clear all"));
  await waitFor(() => expect(address()).toBe("/client-devices?sort=-name"));
  expect(chips()).toEqual([]);
});

it("says that Alerts shows open alerts only, and shows all states without that filter", async () => {
  open("/alerts?area=health");
  await waitFor(() => expect(chips()).toEqual(["Clear state filter Open", "Clear area filter System health"]));
  fireEvent.click((await panel()).getByText("Clear all"));
  await waitFor(() => expect(address()).toBe("/alerts?state=all"));
  expect(chips()).toEqual([]);
});

it("shows a filter of an old link that is no longer a choice, so that it can be cleared", async () => {
  open("/networks?gateway=gone&state=unknown", [{ id: "e1", name: "Office gateway" }]);
  await waitFor(() => expect(chips()).toEqual(["Clear gateway filter gone"]));
  fireEvent.click(screen.getByRole("button", { name: "Clear gateway filter gone" }));
  await waitFor(() => expect(chips()).toEqual([]));
  // With one gateway there is nothing to choose.
  expect((await panel()).queryByRole("button", { name: "Gateways" })).not.toBeInTheDocument();
});
