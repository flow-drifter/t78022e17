import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it } from "vitest";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const sources = [
  {
    kind: "core",
    id: "core",
    name: "picket-core",
    available: true,
    online: true,
    last_seen: null,
  },
  {
    kind: "edge",
    id: "e1",
    name: "Garage",
    available: false,
    online: false,
    last_seen: "2026-01-01T08:00:00Z",
  },
  {
    kind: "edge",
    id: "core",
    name: "An edge called core",
    available: false,
    online: true,
    last_seen: "2026-01-01T09:00:00Z",
  },
];

const line = (n: number, severity = "info") => ({
  id: `r.${n}`,
  at: `2026-01-01T08:00:0${n}Z`,
  severity,
  target: "picket_core::web",
  text: `line ${n}`,
});

/** Core's lines: the newest page, then older ones by cursor (`r.<n>`: lines below n). */
function corePage(c: Call) {
  const cursor = c.query.get("cursor");
  if (!cursor)
    return {
      items: [line(3, "error"), line(2)],
      next_cursor: "r.2",
      gap: null,
    };
  return { items: [line(1, "warn")], next_cursor: null, gap: "dropped" };
}

it("shows core's lines newest first, loads older ones by cursor and says when older lines were dropped", async () => {
  const user = userEvent.setup();
  const { calls } = mockApi([
    { path: "/diagnostics/sources", body: sources },
    { path: "/diagnostics/core", body: corePage },
  ]);
  renderApp("/system/diagnostics?follow=false");
  const list = await screen.findByRole("list", { name: "Diagnostic lines" });
  expect(
    within(list)
      .getAllByRole("listitem")
      .map((li) => li.textContent),
  ).toEqual([expect.stringContaining("line 3"), expect.stringContaining("line 2")]);
  expect(within(list).getByText("Error")).toBeInTheDocument();
  expect(screen.queryByText(/Older lines were dropped/)).toBeNull();
  await user.click(screen.getByRole("button", { name: "Load older" }));
  await waitFor(() => expect(within(list).getAllByRole("listitem")).toHaveLength(3));
  expect(within(list).getByText("Warning")).toBeInTheDocument();
  expect(screen.getByText(/Older lines were dropped/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Load older" })).toBeNull();
  expect(calls.filter((c) => c.path === "/diagnostics/core").map((c) => c.query.get("cursor"))).toEqual([null, "r.2"]);
});

it("sends the severity, time and text filters to core", async () => {
  const user = userEvent.setup();
  const { calls } = mockApi([
    { path: "/diagnostics/sources", body: sources },
    {
      path: "/diagnostics/core",
      body: { items: [], next_cursor: null, gap: null },
    },
  ]);
  renderApp("/system/diagnostics?follow=false&severity=warn&window=1h");
  expect(await screen.findByText("No lines match")).toBeInTheDocument();
  const first = calls.find((c) => c.path === "/diagnostics/core");
  expect(first?.query.get("severity")).toBe("warn");
  const from = Date.parse(first?.query.get("from") ?? "");
  expect(Math.abs(Date.now() - 3_600_000 - from)).toBeLessThan(60_000);
  await user.type(screen.getByRole("textbox", { name: "Text" }), "timeout");
  await user.click(screen.getByRole("button", { name: "Search lines" }));
  await waitFor(() =>
    expect(
      calls
        .filter((c) => c.path === "/diagnostics/core")
        .at(-1)
        ?.query.get("q"),
    ).toBe("timeout"),
  );
});

it("an edge's source says its lines aren't available yet, with its connection and a link to the edge", async () => {
  mockApi([{ path: "/diagnostics/sources", body: sources }]);
  renderApp("/system/diagnostics?edge=e1");
  expect(await screen.findByText("Diagnostics from edges aren't available here yet.")).toBeInTheDocument();
  expect(screen.getByText(/^Offline · last seen /)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "open the edge" })).toHaveAttribute("href", "/edges/e1");
  expect(screen.queryByRole("list", { name: "Diagnostic lines" })).toBeNull();
});

it("an edge whose id is core is still the edge, not core", async () => {
  mockApi([{ path: "/diagnostics/sources", body: sources }]);
  renderApp("/system/diagnostics?edge=core");
  expect(await screen.findByText("An edge called core")).toBeInTheDocument();
  expect(screen.getByText("Diagnostics from edges aren't available here yet.")).toBeInTheDocument();
});

it("Load older after core restarted adds no lines and says the older ones are gone", async () => {
  const user = userEvent.setup();
  mockApi([
    { path: "/diagnostics/sources", body: sources },
    { path: "/diagnostics/core", body: (c: Call) => (c.query.get("cursor") ? { items: [], next_cursor: null, gap: "restarted" } : { items: [line(3), line(2)], next_cursor: "r.2", gap: null }) },
  ]);
  renderApp("/system/diagnostics?follow=false");
  const list = await screen.findByRole("list", { name: "Diagnostic lines" });
  await user.click(screen.getByRole("button", { name: "Load older" }));
  expect(await screen.findByText(/Core restarted since these lines were read/)).toBeInTheDocument();
  expect(within(list).getAllByRole("listitem")).toHaveLength(2);
  expect(screen.queryByRole("button", { name: "Load older" })).toBeNull();
});

it("exports core's lines with the page's filters and says to review the file before sharing it", async () => {
  const user = userEvent.setup();
  const { calls } = mockApi([
    { path: "/diagnostics/sources", body: sources },
    { path: "/diagnostics/core", body: { items: [line(1)], next_cursor: null, gap: null } },
    { path: "/diagnostics/core/export", body: "2026-01-01T08:00:01Z INFO  picket_core::web: line 1\n", headers: { "content-type": "text/plain; charset=utf-8" } },
  ]);
  renderApp("/system/diagnostics?follow=false&severity=warn&q=timeout&window=6h");
  expect(await screen.findByText(/review the file before sharing it/)).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Export" }));
  expect(await screen.findByText("The export was downloaded")).toBeInTheDocument();
  const exp = calls.find((c) => c.path === "/diagnostics/core/export");
  expect(exp?.query.get("severity")).toBe("warn");
  expect(exp?.query.get("q")).toBe("timeout");
  expect(Math.abs(Date.now() - 6 * 3_600_000 - Date.parse(exp?.query.get("from") ?? ""))).toBeLessThan(60_000);
});
