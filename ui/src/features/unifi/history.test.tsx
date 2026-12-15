import userEvent from "@testing-library/user-event";
import { screen, within } from "@testing-library/react";
import { expect, it } from "vitest";
import { formatTime } from "@/lib/format";
import { recordDetail, recordId } from "@/test/core-w5";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const at = "2026-03-10T12:00:00Z";
const context = {
  edge: "north", site: "campus", at, record: recordId(2), source_addr: "192.0.2.42",
  mac: "02:00:00:00:00:01", network: "classroom", assignment: "revision-at-query",
  profile: "students", selected: "group_profile", ctags: ["library"], identity: "observed",
  location: "observed", confidence: "observed", name: "Bridged guest", icon: "a".repeat(64), wired: true,
  switch_mac: "02:00:00:00:00:02", port: 7, port_name: "Bench outlet", located_at: at,
  membership: ["group-at-query"], membership_at: at,
  parents: [{ mac: "02:00:00:00:00:02", name: "Classroom switch", port: 7 }],
  neighbours: [{ mac: "02:00:00:00:00:03", name: "Other guest", device: false }],
  flags: ["neighbours_truncated"], resolved_at: at,
};

it("marks the retained tags as incomplete when the original assignment cannot confirm them", async () => {
  const body = { ...recordDetail(2), assignment: context.assignment, ctags: context.ctags, ctags_complete: false,
    device_context: { ...context, flags: ["ctags_truncated"] } };
  mockApi([{ path: `/logs/${recordId(2)}`, body }]);
  renderApp(`/queries/${recordId(2)}`);
  expect(await screen.findByText(/Some policy tags may be missing/)).toBeVisible();
  expect(screen.getByText("library").parentElement).toHaveTextContent("library (incomplete)");
});

it.each([
  { source: "block", seen: at, details: {} },
  { source: "feed replay", seen: "2026-03-11T12:00:00Z", details: { source: "feed", feed: "risk" } },
  { source: "provider replay", seen: "2026-03-12T12:00:00Z", details: { by: "provider", provider: "risk" } },
])("shows the original query time and saved device after log expiry for a $source", async ({ source, seen, details }) => {
  const alert = {
    id: 5, edge: "north", type: "security", severity: "warning", kind: source === "block" ? "category_blocked" : "category_answered", area: "traffic",
    dedupe_key: "match", title: "Category match", details, first_seen: seen, last_seen: seen, count: 2, state: "open",
  };
  const { calls } = mockApi([{ path: "/alerts/5", body: { alert, history: [], device_context: context } }]);
  renderApp("/alerts/5");
  const panel = (await screen.findByRole("heading", { name: "Device at the first matching query" })).closest("section")!;
  expect(panel.querySelector("img")).toHaveAttribute("src", "/api/ui/v1/unifi/icons/" + context.icon);
  for (const value of [formatTime(at), context.mac, "Bridged guest", "Classroom switch", "Port 7", "Bench outlet", "group-at-query", "Other guest", "Only some devices", "revision-at-query", "students", "Client group", "library"]) {
    expect(panel).toHaveTextContent(value);
  }
  expect(calls.some((c) => c.path.startsWith("/logs/") || c.path.startsWith("/unifi/"))).toBe(false);
});

it("leaves a device-free provider match anonymous", async () => {
  const alert = {
    id: 5, edge: "north", type: "security", severity: "warning", kind: "category_answered", area: "traffic",
    dedupe_key: "match", title: "Provider match", first_seen: at, last_seen: at, count: 1, state: "open",
    details: { by: "provider", provider: "risk", evidence_retained: false, unrecorded_answers: 1 },
  };
  const { calls } = mockApi([{ path: "/alerts/5", body: { alert, history: [], device_context: null } }]);
  renderApp("/alerts/5");
  expect(await screen.findByText("Evidence not retained.")).toBeVisible();
  expect(screen.queryByRole("heading", { name: "Device at the first matching query" })).toBeNull();
  expect(calls.some((c) => c.path.startsWith("/logs/") || c.path.startsWith("/unifi/"))).toBe(false);
});

it("distinguishes a stale wireless observation from a proven location", async () => {
  const wireless = {
    ...context, location: "stale", confidence: "stale", gap: "not_observed", flags: ["clock_ambiguous", "disconnected"],
    wired: false, switch_mac: null, port: null, port_name: null, membership: [], membership_at: null, ap_mac: "02:00:00:00:00:04", essid: "Guest Wi-Fi", parents: [], neighbours: [],
  };
  const body = { ...recordDetail(2), assignment: context.assignment, selected: context.selected, ctags: context.ctags, ctags_complete: true, device_context: wireless };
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

it.each([
  ["ports_unsupported", "does not provide a wired port timeline"],
  ["ports_forbidden", "denied access to wired port history"],
  ["ports_unrecognised", "could not verify the format or completeness"],
])("explains a wired history gap (%s) using only the record", async (gap, reason) => {
  const body = { ...recordDetail(2), device_context: { ...context, gap, confidence: "stale", location: "stale" } };
  const { calls } = mockApi([{ path: `/logs/${recordId(2)}`, body }]);
  renderApp(`/queries/${recordId(2)}`);
  expect(await screen.findByText(new RegExp(reason))).toBeVisible();
  expect(calls.some((c) => c.path.startsWith("/unifi/"))).toBe(false);
});

it("compares the saved port only with a report for this edge and site from the configured controller", async () => {
  const user = userEvent.setup();
  const { edge, site, mac } = context;
  const generation = "current";
  const report = { generation, edge, mac, id: "665f1c2ab7e4d90012ab34cd", effective: [{ edge }], active: false };
  mockApi([
    { path: `/logs/${recordId(2)}`, body: { ...recordDetail(2), device_context: context } },
    { path: "/unifi/status", body: { edges: [{ edge, controller: { generation }, site: { id: site, freshness: "stale", observed_at: at } }] } },
    { path: "/unifi/clients", body: [
      { ...report, id: "old", name: "Old controller", generation: "retired" },
      { ...report, name: "Other edge", edge: "south", effective: [{ edge: "south" }] },
      { ...report, name: "Latest guest", uplink: { port: 4 } },
    ] },
    { path: "/unifi/devices", body: [] },
    { path: "/unifi/networks", body: [] },
  ]);
  renderApp(`/queries/${recordId(2)}`);
  await user.click(await screen.findByRole("button", { name: "Compare current location" }));
  const saved = screen.getByRole("region", { name: "Device location at query time" });
  expect(await within(saved).findByRole("link", { name: "Latest guest" })).toHaveAttribute("href", `/client-devices/${edge}/${report.id}?edge=${edge}`);
  expect(saved).toHaveTextContent("Offline · Inventory stale");
  expect(saved).toHaveTextContent("Port 4");
  expect(saved).toHaveTextContent("Port 7");
  expect(saved).toHaveTextContent("Bridged guest");
});

it("names the current device without a link while the controller gives it no ID", async () => {
  const user = userEvent.setup();
  const { edge, site, mac } = context;
  const generation = "current";
  mockApi([
    { path: `/logs/${recordId(2)}`, body: { ...recordDetail(2), device_context: context } },
    { path: "/unifi/status", body: { edges: [{ edge, controller: { generation }, site: { id: site, freshness: "fresh", observed_at: at } }] } },
    { path: "/unifi/clients", body: [{ generation, edge, mac, name: "Latest guest", effective: [{ edge }], active: true }] },
    { path: "/unifi/devices", body: [] },
    { path: "/unifi/networks", body: [] },
  ]);
  renderApp(`/queries/${recordId(2)}`);
  await user.click(await screen.findByRole("button", { name: "Compare current location" }));
  const saved = screen.getByRole("region", { name: "Device location at query time" });
  expect(await within(saved).findByText("Latest guest")).toBeVisible();
  expect(within(saved).queryByRole("link", { name: "Latest guest" })).toBeNull();
});
