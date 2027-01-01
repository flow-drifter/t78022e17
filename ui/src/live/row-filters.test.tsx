import { render } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { LiveFilters } from "../../console/routes";
import { filteredRows, proxyRoute } from "./row-filters";

const rows = [
  { name: "a", status: "Breaker open", users: ["kids", "guests"] },
  { name: "b", status: "Active", users: [] },
  { name: "c", status: "Active", users: ["kids"] },
];
const shownWith = (filters: LiveFilters | undefined, status: { data: unknown; isPending: boolean } = { data: [], isPending: false }, read = { isPending: false, error: null as unknown }) =>
  filteredRows(read, rows, ["provider", "providers"], [
    { kind: "status", param: "state", of: (row) => ({ label: row.status }), needs: [{ query: { data: [], isPending: false }, noun: "alerts" }, { query: status, noun: "polling status" }] },
    { kind: "profile", param: "profile", of: (row) => row.users.map((id) => ({ value: id, label: id.toUpperCase() })) },
  ], { filters, onRouteChange: vi.fn() });
const names = (shown: ReturnType<typeof shownWith>) => shown.rows.map(({ name }) => name);

describe("the filters of a short list", () => {
  it("takes rows by what they show, by any of several values, and by all filters at once", () => {
    expect(names(shownWith(undefined))).toEqual(["a", "b", "c"]);
    expect(names(shownWith({ state: "breaker-open" }))).toEqual(["a"]);
    expect(names(shownWith({ profile: "kids" }))).toEqual(["a", "c"]);
    expect(names(shownWith({ profile: "kids", state: "active" }))).toEqual(["c"]);
    expect(names(shownWith({ profile: "gone" }))).toEqual([]);
  });

  it("counts what is shown, and names the filter that is set", () => {
    expect(shownWith(undefined).count).toBe("Showing 3 providers");
    const shown = shownWith({ state: "breaker-open" });
    expect(shown.count).toBe("Showing 1 of 3 providers");
    const { container } = render(shown.tools);
    expect(container).toHaveTextContent("Status: Breaker open");
  });

  it("waits for what a set filter needs, and says when it couldn't be read", () => {
    const waiting = { data: undefined, isPending: true };
    expect(shownWith({ profile: "kids" }, waiting).query.isPending).toBe(false);
    expect(shownWith({ state: "active" }, waiting).query.isPending).toBe(true);
    // The list's own failure is said at once.
    expect(shownWith({ state: "active" }, waiting, { isPending: false, error: new Error("busy") }).query.isPending).toBe(false);
    const failed = shownWith({ state: "active" }, { data: undefined, isPending: false });
    expect(failed.rows).toEqual([]);
    expect(failed.noMatch).toBe("Polling status could not be loaded. Retry above to use this filter.");
  });

  it("calls a route by its proxy, also one that is gone", () => {
    expect(proxyRoute(null, [])).toEqual({ value: "-", label: "Direct" });
    expect(proxyRoute("p1", [{ id: "p1", name: "Branch" }])).toEqual({ value: "p1", label: "Branch" });
    expect(proxyRoute("p2", [])).toEqual({ value: "p2", label: "p2" });
  });
});
