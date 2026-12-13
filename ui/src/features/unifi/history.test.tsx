import { screen, within } from "@testing-library/react";
import { expect, it } from "vitest";
import { recordDetail, recordId } from "@/test/core-w5";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const at = "2026-03-10T12:00:00Z";
const context = {
  edge: "north", site: "campus", at, record: recordId(2), source_addr: "192.0.2.42",
  mac: "02:00:00:00:00:01", network: "classroom", assignment: "revision-at-query",
  profile: "students", selected: "group_profile", ctags: ["library"], identity: "observed",
  location: "observed", confidence: "observed", name: "Bridged guest", wired: true,
  switch_mac: "02:00:00:00:00:02", port: 7, port_name: "Bench outlet", located_at: at,
  membership: ["group-at-query"], membership_at: at,
  parents: [{ mac: "02:00:00:00:00:02", name: "Classroom switch", port: 7 }],
  neighbours: [{ mac: "02:00:00:00:00:03", name: "Other guest", device: false }],
  flags: ["neighbours_truncated"], resolved_at: at,
};

it("uses the saved first query context after the individual query has expired", async () => {
  const alert = {
    id: 5, type: "security", severity: "warning", kind: "category_blocked", area: "traffic",
    dedupe_key: "blocked", title: "Blocked request", details: {}, first_seen: at, last_seen: at, count: 2, state: "open",
  };
  const { calls } = mockApi([{ path: "/alerts/5", body: { alert, history: [], device_context: context } }]);
  renderApp("/alerts/5");
  const panel = (await screen.findByRole("heading", { name: "Device at the first matching query" })).closest("section")!;
  for (const value of ["Bridged guest", "Classroom switch", "Port 7", "Bench outlet", "group-at-query", "Other guest", "Only some devices", "revision-at-query", "Client group", "library"]) {
    expect(panel).toHaveTextContent(value);
  }
  expect(calls.some((c) => c.path.startsWith("/logs/") || c.path.startsWith("/unifi/"))).toBe(false);
});

it("distinguishes a stale wireless observation from a proven location", async () => {
  const wireless = {
    ...context, location: "stale", confidence: "stale", gap: "not_observed", flags: ["clock_ambiguous", "disconnected"],
    wired: false, switch_mac: null, port: null, port_name: null, membership: [], membership_at: null, ap_mac: "02:00:00:00:00:04", essid: "Guest Wi-Fi", parents: [], neighbours: [],
  };
  const body = { ...recordDetail(2), assignment: context.assignment, selected: context.selected, ctags: context.ctags, device_context: wireless };
  mockApi([{ path: `/logs/${recordId(2)}`, body }]);
  renderApp(`/queries/${recordId(2)}`);
  const panel = (await screen.findByRole("heading", { name: "Device location at query time" })).closest("section")!;
  expect(panel).toHaveTextContent("Guest Wi-Fi");
  expect(panel).toHaveTextContent("Membership IDsUnknown");
  expect(panel).toHaveTextContent("stale");
  expect(panel).toHaveTextContent("No observation covers the query time");
  expect(panel).toHaveTextContent("clocks cannot establish");
  expect(panel).toHaveTextContent("disconnected");
  expect(within(panel).queryByText("Switch and port")).toBeNull();
  expect(screen.getByText("library")).toBeVisible();
});
