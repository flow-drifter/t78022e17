import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { NEWEST_PAGES_MAX } from "@/api/queries";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { FOLLOW_MS } from "./diagnostics-page";

afterEach(() => vi.useRealTimers());

const sources = [
  {
    kind: "core",
    id: "core",
    name: "picket-core",
    available: true,
    online: true,
    last_seen: null,
    diag_log: null,
  },
  {
    kind: "edge",
    id: "e1",
    name: "Garage",
    available: false,
    online: false,
    last_seen: "2026-01-01T08:00:00Z",
    diag_log: { destination: "ssd", reason: null, lost: 0 },
  },
  {
    kind: "edge",
    id: "core",
    name: "An edge called core",
    available: false,
    online: false,
    last_seen: "2026-01-01T09:00:00Z",
    diag_log: null,
  },
  {
    kind: "edge",
    id: "e2",
    name: "Attic",
    available: true,
    online: true,
    last_seen: "2026-01-01T09:00:00Z",
    diag_log: { destination: "journal", reason: "unmounted", lost: 3 },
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

it("an offline edge says its lines can be read only while it is connected, with when it was last seen and a link to the edge", async () => {
  const { calls } = mockApi([{ path: "/diagnostics/sources", body: sources }]);
  renderApp("/system/diagnostics?edge=e1");
  expect(await screen.findByText("This edge isn't connected: its lines can be read only while it is.")).toBeInTheDocument();
  expect(screen.getByText(/^Offline · last seen /)).toBeInTheDocument();
  expect(screen.getByText("On its SSD")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "open the edge" })).toHaveAttribute("href", "/new/edge/e1");
  expect(screen.queryByRole("list", { name: "Diagnostic lines" })).toBeNull();
  expect(screen.queryByText("No lines match")).toBeNull();
  expect(calls.some((c) => c.path.startsWith("/diagnostics/edges/"))).toBe(false);
});

it("an edge whose id is core is still the edge, not core", async () => {
  mockApi([{ path: "/diagnostics/sources", body: sources }]);
  renderApp("/system/diagnostics?edge=core");
  expect(await screen.findByText("An edge called core")).toBeInTheDocument();
  expect(screen.getByText("This edge isn't connected: its lines can be read only while it is.")).toBeInTheDocument();
});

const edgeLine = (n: number, severity = "info") => ({ id: `f.${n}`, at: `2026-01-01T09:00:0${n}Z`, severity, text: `edge line ${n}` });

it("a connected edge's lines come from it: by process, with older pages, gaps and where it stores them", async () => {
  const user = userEvent.setup();
  const { calls } = mockApi([
    { path: "/diagnostics/sources", body: sources },
    {
      path: "/diagnostics/edges/e2",
      body: (c: Call) =>
        c.query.get("cursor") ? { items: [edgeLine(1, "warn")], next_cursor: null, gap: "removed" } : { items: [edgeLine(3, "error"), edgeLine(2)], next_cursor: "c2", gap: null },
    },
  ]);
  renderApp("/system/diagnostics?edge=e2&follow=false&process=helper&severity=warn");
  const list = await screen.findByRole("list", { name: "Diagnostic lines" });
  expect(within(list).getAllByRole("listitem")).toHaveLength(2);
  expect(screen.getByText(/In the system journal: the SSD is not mounted · 3 lines lost/)).toBeInTheDocument();
  const first = calls.find((c) => c.path === "/diagnostics/edges/e2");
  expect(first?.query.get("process")).toBe("helper");
  expect(first?.query.get("severity")).toBe("warn");
  await user.click(screen.getByRole("button", { name: "Load older" }));
  await waitFor(() => expect(within(list).getAllByRole("listitem")).toHaveLength(3));
  expect(screen.getByText(/deleted by its retention/)).toBeInTheDocument();
  expect(calls.filter((c) => c.path === "/diagnostics/edges/e2").map((c) => c.query.get("cursor"))).toEqual([null, "c2"]);
});

it("a connected edge with no matching lines says so, unlike an offline one", async () => {
  mockApi([
    { path: "/diagnostics/sources", body: sources },
    { path: "/diagnostics/edges/e2", body: { items: [], next_cursor: null, gap: null } },
  ]);
  renderApp("/system/diagnostics?edge=e2&follow=false");
  expect(await screen.findByText("No lines match")).toBeInTheDocument();
  expect(screen.getByText(/The edge is connected, but none of the lines picket-edge wrote/)).toBeInTheDocument();
  expect(screen.queryByText(/isn't connected/)).toBeNull();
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

it("keeps an edge's gap note when an older page loads after it", async () => {
  const user = userEvent.setup();
  mockApi([
    { path: "/diagnostics/sources", body: sources },
    {
      path: "/diagnostics/edges/e2",
      body: (c: Call) => (c.query.get("cursor") ? { items: [edgeLine(1)], next_cursor: null, gap: null } : { items: [edgeLine(3)], next_cursor: "c2", gap: "dropped" }),
    },
  ]);
  renderApp("/system/diagnostics?edge=e2&follow=false");
  expect(await screen.findByText(/Older lines were dropped: the edge keeps/)).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Load older" }));
  await waitFor(() => expect(within(screen.getByRole("list", { name: "Diagnostic lines" })).getAllByRole("listitem")).toHaveLength(2));
  expect(screen.getByText(/Older lines were dropped: the edge keeps/)).toBeInTheDocument();
});

it("exports a connected edge's lines with the page's process and filters", async () => {
  const user = userEvent.setup();
  const { calls } = mockApi([
    { path: "/diagnostics/sources", body: sources },
    { path: "/diagnostics/edges/e2", body: { items: [edgeLine(1)], next_cursor: null, gap: null } },
    { path: "/diagnostics/edges/e2/export", body: "2026-01-01T09:00:01Z INFO  picket-edge-helper: edge line 1\n", headers: { "content-type": "text/plain; charset=utf-8" } },
  ]);
  renderApp("/system/diagnostics?edge=e2&follow=false&process=helper&q=lock");
  expect(await screen.findByText(/review the file before sharing it/)).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Export" }));
  expect(await screen.findByText("The export was downloaded")).toBeInTheDocument();
  const exp = calls.find((c) => c.path === "/diagnostics/edges/e2/export");
  expect(exp?.query.get("process")).toBe("helper");
  expect(exp?.query.get("q")).toBe("lock");
});

/** Follow's next refresh, on fake timers. */
const followRefresh = () => act(() => vi.advanceTimersByTimeAsync(FOLLOW_MS));
const edgeLines = () => within(screen.getByRole("list", { name: "Diagnostic lines" })).getAllByRole("listitem");

it("keeps an edge's gap note when Follow joins newer lines to the page that has it", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
  let newer = false;
  mockApi([
    { path: "/diagnostics/sources", body: sources },
    {
      path: "/diagnostics/edges/e2",
      body: (c: Call) => {
        if (c.query.get("cursor")) return { items: [edgeLine(1)], next_cursor: "c1", gap: null };
        if (newer) return { items: [edgeLine(4), edgeLine(3)], next_cursor: "c3", gap: null };
        return { items: [edgeLine(3), edgeLine(2)], next_cursor: "c2", gap: "dropped" };
      },
    },
  ]);
  renderApp("/system/diagnostics?edge=e2");
  await user.click(await screen.findByRole("button", { name: "Load older" }));
  await waitFor(() => expect(edgeLines()).toHaveLength(3));
  newer = true;
  await followRefresh();
  await waitFor(() => expect(edgeLines()).toHaveLength(4));
  expect(screen.getByText(/Older lines were dropped: the edge keeps/)).toBeInTheDocument();
});

it("keeps a sparse search's match while Follow reads only empty pages, and clears it once the log ends without one", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
  // Pages e0, e1, … hold no match; the match is on the page after the first until `far`, then further back than Follow reads.
  let state: "near" | "far" | "gone" = "near";
  const { calls } = mockApi([
    { path: "/diagnostics/sources", body: sources },
    {
      path: "/diagnostics/edges/e2",
      body: (c: Call) => {
        const n = Number(c.query.get("cursor")?.slice(1) ?? 0);
        if (state === "near" && n === 1) return { items: [edgeLine(1)], next_cursor: "e90", gap: null };
        return { items: [], next_cursor: state === "gone" ? null : `e${n + 1}`, gap: state === "far" && n === 0 ? "dropped" : null };
      },
    },
  ]);
  const reads = () => calls.filter((c) => c.path === "/diagnostics/edges/e2").map((c) => c.query.get("cursor"));
  renderApp("/system/diagnostics?edge=e2&q=rare");
  await user.click(await screen.findByRole("button", { name: "Load older" }));
  await waitFor(() => expect(edgeLines()).toHaveLength(1));
  state = "far";
  const before = reads().length;
  await followRefresh();
  await waitFor(() => expect(reads().length - before).toBeGreaterThanOrEqual(NEWEST_PAGES_MAX));
  expect(reads().slice(before, before + NEWEST_PAGES_MAX)).toEqual([null, "e1", "e2", "e3", "e4"]);
  // The edge's buffer overflowed since the match was loaded: that shows beside it.
  expect(await screen.findByText(/Older lines were dropped: the edge keeps/)).toBeInTheDocument();
  expect(edgeLines()).toHaveLength(1);
  await user.click(screen.getByRole("button", { name: "Load older" }));
  await waitFor(() => expect(reads()).toContain("e90"));
  expect(edgeLines()).toHaveLength(1);
  state = "gone";
  await followRefresh();
  expect(await screen.findByText("No lines match")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Load older" })).toBeNull();
});

it.each(["", "&window=1h"])("with one page loaded (%s), keeps a sparse search's match while Follow reads only empty pages, and clears it once the log ends without one", async (filter) => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  // The match is on the first page until `far`, then further back than Follow reads.
  let state: "near" | "far" | "gone" = "near";
  const { calls } = mockApi([
    { path: "/diagnostics/sources", body: sources },
    {
      path: "/diagnostics/edges/e2",
      body: (c: Call) => {
        const n = Number(c.query.get("cursor")?.slice(1) ?? 0);
        if (state === "near") return { items: [{ ...edgeLine(1), at: new Date().toISOString() }], next_cursor: "e90", gap: null };
        return { items: [], next_cursor: state === "gone" ? null : `e${n + 1}`, gap: state === "far" && n === 0 ? "dropped" : null };
      },
    },
  ]);
  const reads = () => calls.filter((c) => c.path === "/diagnostics/edges/e2").map((c) => c.query.get("cursor"));
  renderApp(`/system/diagnostics?edge=e2&q=rare${filter}`);
  expect(await screen.findByRole("list", { name: "Diagnostic lines" })).toBeInTheDocument();
  state = "far";
  const before = reads().length;
  await followRefresh();
  // The edge's buffer overflowed since the match was loaded: that shows beside it.
  expect(await screen.findByText(/Older lines were dropped: the edge keeps/)).toBeInTheDocument();
  expect(reads().slice(before, before + NEWEST_PAGES_MAX)).toEqual([null, "e1", "e2", "e3", "e4"]);
  expect(edgeLines()).toHaveLength(1);
  state = "gone";
  await followRefresh();
  expect(await screen.findByText("No lines match")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Load older" })).toBeNull();
});
