// Queries (DESIGN §9 journey 1: "why was this query blocked?") against core's captured answers
// (test/core-w5.ts): the list and its filters, the record view with the decision first, what was
// true at the time against what today's lists say, and the evidence sections.
import { describe, expect, it, vi } from "vitest";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { focusManager, type InfiniteData } from "@tanstack/react-query";
import { resync } from "@/api/events";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { makeQueryClient } from "@/lib/query-client";
import { renderApp } from "@/test/render";
import { inWindow } from "./query-log";
import { W5, recordDetail, recordId } from "@/test/core-w5";
import { b64bytes, captureDownloads } from "@/test/downloads";

const T = { timeout: 8000 };
// Just after the captured records (2026-11-25 01:18 UTC).
const CAPTURED = new Date("2026-11-25T01:30:00Z");
type Rec = Record<string, unknown>;
const detailOf = (seq: number) => structuredClone(recordDetail(seq)) as Rec;
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

const LOG_TEMPLATE = (W5["/logs"] as { items: Rec[] }).items[0]!;

function makeLogRow(id: string, ts: string, opts: { qname?: string; seq?: number } = {}): Rec {
  return { ...LOG_TEMPLATE, id, qname: opts.qname ?? `${id}.example`, ts, ...(opts.seq !== undefined ? { seq: opts.seq } : {}) };
}

async function withFakeClock<R>(now: Date | number | string, run: () => Promise<R>, tz?: string): Promise<R> {
  const prevTz = process.env.TZ;
  if (tz !== undefined) {
    process.env.TZ = tz;
    window.localStorage.removeItem("picket.tz");
  }
  vi.useFakeTimers({ shouldAdvanceTime: true, now: typeof now === "string" ? Date.parse(now) : now });
  try {
    return await run();
  } finally {
    vi.useRealTimers();
    if (tz !== undefined) {
      window.localStorage.removeItem("picket.tz");
      if (prevTz === undefined) delete process.env.TZ;
      else process.env.TZ = prevTz;
    }
  }
}

function mockPagedLogs(
  getRows: () => Rec[],
  opts: { pageSize?: () => number; upperBound?: "now" | "none"; fail?: (c: Call) => unknown } = {},
) {
  const { calls } = mockApi([
    {
      method: "GET",
      path: "/logs",
      body: (c: Call) => {
        const failure = opts.fail?.(c);
        if (failure) return failure;
        const fromMs = c.query.get("from") ? Date.parse(c.query.get("from")!) : 0;
        const rawTo = c.query.get("to");
        const defaultTo = opts.upperBound === "now" ? Date.now() : Number.POSITIVE_INFINITY;
        const toMs = rawTo ? Date.parse(rawTo) : defaultTo;
        const inRange = [...getRows()]
          .filter((r) => {
            const t = Date.parse(String(r.ts));
            return t >= fromMs && t < toMs;
          })
          .sort((a, b) => Date.parse(String(b.ts)) - Date.parse(String(a.ts)));
        const size = opts.pageSize ? opts.pageSize() : inRange.length + 1;
        const cursor = c.query.get("cursor");
        const start = cursor ? inRange.findIndex((r) => r.id === cursor) + 1 : 0;
        const slice = inRange.slice(start, start + size);
        const hasMore = start + size < inRange.length;
        return { items: slice, next_cursor: hasMore ? String(slice.at(-1)!.id) : null };
      },
    },
  ]);
  return { calls, reads: () => gets(calls, "/logs") };
}

function wakeLogs(qc: ReturnType<typeof renderApp>["queryClient"], trigger: "focus" | "refetch") {
  if (trigger === "focus") {
    act(() => void qc.invalidateQueries({ queryKey: ["logs"], refetchType: "none" }));
    act(() => {
      focusManager.setFocused(false);
      focusManager.setFocused(true);
    });
    focusManager.setFocused(undefined);
  } else {
    act(() => void qc.invalidateQueries({ queryKey: ["logs"] }));
  }
}

function cachedLogNames(qc: ReturnType<typeof renderApp>["queryClient"], rangeKey: string): string[] {
  const entry = qc
    .getQueryCache()
    .findAll({ queryKey: ["logs"] })
    .find((q) => q.queryKey[2] === rangeKey);
  return (entry?.state.data as InfiniteData<{ items: { qname: string }[] }> | undefined)?.pages.flatMap((p) => p.items.map((r) => r.qname)) ?? [];
}

function cachedLogPages(qc: ReturnType<typeof renderApp>["queryClient"]) {
  const entry = qc.getQueriesData<InfiniteData<{ items: { id: string }[]; next_cursor: string | null }>>({ queryKey: ["logs"] })[0]?.[1];
  return {
    ids: entry?.pages.flatMap((p) => p.items.map((r) => r.id)) ?? [],
    pages: entry?.pages.length ?? 0,
    pageParams: entry?.pageParams ?? [],
    next: entry?.pages.at(-1)?.next_cursor ?? null,
  };
}

async function openRecord(user: ReturnType<typeof userEvent.setup>, name: string, nth = 0) {
  const table = await screen.findByRole("table", { name: "Queries" }, T);
  const links = await within(table).findAllByRole("link", { name }, T);
  await user.click(links[nth]!);
  return screen.findByRole("dialog", undefined, T);
}

describe("the list (GET logs)", () => {
  it("lists core's records newest first with the decision in words, why, and the checks' findings", async () => {
    mockApi();
    renderApp("/queries");
    const table = await screen.findByRole("table", { name: "Queries" }, T);
    const rows = within(table).getAllByRole("row").slice(1);
    // Captured: seq 9 (lookup.example) is newest, seq 2 (ads.example) oldest.
    expect(within(rows[0]!).getByText("lookup.example")).toBeInTheDocument();
    const oldest = rows.at(-1)!;
    expect(within(oldest).getByText("ads.example")).toBeInTheDocument();
    expect(within(oldest).getByText("Blocked")).toBeInTheDocument();
    // Why, as a paired badge: the kind of reason and the object that decided.
    expect(within(oldest).getByText("Block bundle")).toBeInTheDocument();
    expect(within(oldest).getByText("b1")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("Allowed")).toBeInTheDocument();
    // Seq 4's logged fields disagree with its answer's wire: core's wire check says so; seq 3 checked ok.
    const named = rows.filter((r) => within(r).queryByText("www.example.com"));
    expect(named).toHaveLength(2);
    expect(within(named[0]!).getByText("wire mismatch")).toBeInTheDocument();
    expect(within(named[1]!).queryByText("wire mismatch")).toBeNull();
  });

  it("reads the last 24 hours by default, with no upper bound, and says which interval that is", async () => {
    const { calls } = mockApi();
    renderApp("/queries");
    await screen.findByRole("table", { name: "Queries" }, T);
    const q = gets(calls, "/logs")[0]!.query;
    expect(q.get("to")).toBeNull();
    const from = Date.parse(q.get("from")!);
    expect(Math.abs(Date.now() - 86_400_000 - from)).toBeLessThan(60_000);
    expect(screen.getByRole("button", { name: "Time range: Last 24 hours" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Live" })).toHaveAttribute("aria-pressed", "true");
  });

  it("sends an exact interval from the URL as core reads it, and shows it as pinned", async () => {
    const { calls } = mockApi();
    renderApp("/queries?from=2026-11-25T01:00:00Z&to=2026-11-25T02:00:00Z");
    await screen.findByRole("table", { name: "Queries" }, T);
    const q = gets(calls, "/logs")[0]!.query;
    expect(q.get("from")).toBe("2026-11-25T01:00:00Z");
    expect(q.get("to")).toBe("2026-11-25T02:00:00Z");
    expect(screen.getByText("Pinned")).toBeInTheDocument();
  });

  it("sends the filters as core reads them, and pages with core's cursor", async () => {
    const user = userEvent.setup();
    const first = W5["/logs?limit=3"] as { items: Rec[]; next_cursor: string };
    const older = { items: [(W5["/logs"] as { items: Rec[] }).items.at(-1)], next_cursor: null };
    const { calls } = mockApi([{ method: "GET", path: "/logs", body: (c: Call) => (c.query.get("cursor") === first.next_cursor ? older : first) }]);
    const { router } = renderApp("/queries");
    await screen.findByText("lookup.example", undefined, T);
    await user.click(screen.getByRole("button", { name: "Load older records" }));
    expect(await screen.findByText("ads.example", undefined, T)).toBeInTheDocument();
    expect(gets(calls, "/logs").at(-1)!.query.get("cursor")).toBe(first.next_cursor);
    expect(screen.queryByRole("button", { name: "Load older records" })).toBeNull();
    // A name, how it matches, and the decision: the options are in words, the request in core's values.
    await user.type(screen.getByLabelText("Name"), "ads.example");
    await user.click(screen.getByLabelText("Name match"));
    await user.click(await screen.findByRole("option", { name: "Exactly this name" }));
    await user.click(screen.getByLabelText("Decision"));
    await user.click(await screen.findByRole("option", { name: "Blocked" }));
    await user.click(screen.getByRole("button", { name: /Search/ }));
    await waitFor(() => expect(gets(calls, "/logs").some((c) => c.query.get("qname") === "ads.example")).toBe(true), T);
    const q = Object.fromEntries(gets(calls, "/logs").find((c) => c.query.get("qname") === "ads.example")!.query);
    expect(q).toMatchObject({ qname: "ads.example", match: "exact", decision: "block", limit: "100" });
    // The filters are the page's address: reload and Back restore them.
    expect(router.state.location.search).toMatchObject({ name: "ads.example", match: "exact", decision: "block" });
  });

  it("searches the range the bar shows now, not the one the form opened with", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi();
    const { router } = renderApp("/queries?range=24h");
    await screen.findByRole("table", { name: "Queries" }, T);
    await user.type(screen.getByLabelText("Name"), "ads.example");
    // The bar moves the range by navigating; the form is keyed by the filters, so it stays mounted with its draft.
    await act(() => router.navigate({ to: "/queries", search: (s: Rec) => ({ ...s, range: "6h" }) }));
    expect(screen.getByLabelText("Name")).toHaveValue("ads.example");
    await user.click(screen.getByRole("button", { name: /Search/ }));
    await waitFor(() => expect(gets(calls, "/logs").some((c) => c.query.get("qname") === "ads.example")).toBe(true), T);
    expect(router.state.location.search).toMatchObject({ range: "6h", name: "ads.example" });
  });

  it("searches a device keyed by its address by its key, says what the list then holds, and offers every query from the address", async () => {
    const { calls } = mockApi();
    renderApp("/queries?device=192.0.2.10");
    await screen.findByRole("table", { name: "Queries" }, T);
    // Core's device filter matches the key `/devices` lists, an address key included (A-60).
    const q = gets(calls, "/logs")[0]!.query;
    expect(q.get("device")).toBe("192.0.2.10");
    expect(q.get("client")).toBeNull();
    const note = screen.getByText(/Queries of the device known by its address/);
    expect(note).toHaveTextContent("Queries of the device known by its address 192.0.2.10: the ones the edges attributed to no named device. All queries from this address also shows those of a named device that used it.");
    const all = new URL(within(note).getByRole("link", { name: "All queries from this address" }).getAttribute("href")!, "http://x");
    expect(all.searchParams.get("source")).toBe("192.0.2.10");
    expect(all.searchParams.has("device")).toBe(false);
  });

  it("a source address is sent as the source: every query from it, a named device's included", async () => {
    const { calls } = mockApi();
    renderApp("/queries?source=192.0.2.10");
    await screen.findByRole("table", { name: "Queries" }, T);
    expect(gets(calls, "/logs")[0]!.query.get("source_addr")).toBe("192.0.2.10");
    expect(gets(calls, "/logs")[0]!.query.get("device")).toBeNull();
    expect(screen.getByText(/All queries from the address/)).toHaveTextContent("All queries from the address 192.0.2.10, including any attributed to a named device.");
  });

  it("a source address and a device keyed by another address match no record: core is asked with both, and the page says why its list is empty", async () => {
    // Core's answer to the two filters together: no record has both.
    const { calls, fetchMock } = mockApi([{ method: "GET", path: "/logs", body: { items: [], next_cursor: null } }]);
    const first = renderApp("/queries?device=192.0.2.10&source=192.0.2.99");
    expect(await screen.findByText("No records match.", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/The filters name two source addresses/)).toHaveTextContent("The filters name two source addresses: 192.0.2.99 as the source address, and the device 192.0.2.10, which is known by its address.");
    expect(screen.queryByText(/All queries from the address/)).toBeNull();
    expect(Object.fromEntries(gets(calls, "/logs")[0]!.query)).toMatchObject({ device: "192.0.2.10", source_addr: "192.0.2.99" });
    first.unmount();
    fetchMock.mockClear();
    // The same address twice names one address: no such note.
    const again = mockApi();
    renderApp("/queries?device=192.0.2.10&source=192.0.2.10");
    await screen.findByRole("table", { name: "Queries" }, T);
    await waitFor(() => expect(gets(again.calls, "/logs").length).toBeGreaterThan(0), T);
    expect(Object.fromEntries(gets(again.calls, "/logs")[0]!.query)).toMatchObject({ device: "192.0.2.10", source_addr: "192.0.2.10" });
    expect(screen.queryByText(/The filters name two source addresses/)).toBeNull();
  });

  it("a named device or a MAC is searched as the device, with no note about addresses", async () => {
    const { calls } = mockApi();
    renderApp("/queries?device=tablet");
    await screen.findByRole("table", { name: "Queries" }, T);
    expect(gets(calls, "/logs")[0]!.query.get("device")).toBe("tablet");
    expect(gets(calls, "/logs")[0]!.query.get("source_addr")).toBeNull();
    expect(screen.queryByText(/All queries from the address/)).toBeNull();
  });

  it("says why nothing is listed: no match with filters, nothing logged without", async () => {
    mockApi([{ method: "GET", path: "/logs", body: { items: [], next_cursor: null } }]);
    const app = renderApp("/queries?decision=block");
    expect(await screen.findByText("No records match.", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/No query in this time range matches the filters/)).toBeInTheDocument();
    app.unmount();
    renderApp("/queries");
    expect(await screen.findByText(/No query was logged in this time range/, undefined, T)).toBeInTheDocument();
  });

  it("reads an old query-log link's window and name with the current source filter", async () => {
    const { calls } = mockApi();
    const { router } = renderApp("/query-log?window=6h&qname=ads.example&match=exact&source=192.0.2.10&edge=e-5fe9fbe4");
    await screen.findByRole("heading", { level: 1, name: "Queries" }, T);
    expect(router.state.location.pathname).toBe("/queries");
    expect(router.state.location.search).toMatchObject({ range: "6h", name: "ads.example", match: "exact", source: "192.0.2.10", edge: "e-5fe9fbe4" });
    await waitFor(() => expect(gets(calls, "/logs").length).toBeGreaterThan(0), T);
    expect(Object.fromEntries(gets(calls, "/logs")[0]!.query)).toMatchObject({ qname: "ads.example", match: "exact", source_addr: "192.0.2.10", edge: "e-5fe9fbe4" });
    // The less common filters are folded away unless one is in use.
    expect(screen.getByText(/More filters \(2 in use\)/)).toBeInTheDocument();
  });
});

describe("live and paused", () => {
  it("reads the list again as time passes while live, and holds the interval with an upper bound once paused", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      const { calls } = mockApi();
      renderApp("/queries");
      await screen.findByRole("table", { name: "Queries" }, T);
      const reads = () => gets(calls, "/logs");
      const first = reads().length;
      // Live: the window ends now, so the list is read again without anyone asking.
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await waitFor(() => expect(reads().length).toBeGreaterThan(first), T);
      expect(reads().at(-1)!.query.get("to")).toBeNull();

      await user.click(screen.getByRole("button", { name: "Live" }));
      const paused = await screen.findByRole("button", { name: "Paused" }, T);
      expect(paused).toHaveAttribute("aria-pressed", "false");
      // Paused: the interval is read once with both bounds, so nothing newer arrives…
      await waitFor(() => expect(reads().at(-1)!.query.get("to")).not.toBeNull(), T);
      const held = reads().at(-1)!.query;
      expect(Date.parse(held.get("to")!) - Date.parse(held.get("from")!)).toBe(86_400_000);
      const after = reads().length;
      // …and it is not read again while time passes.
      await act(() => vi.advanceTimersByTimeAsync(65_000));
      expect(reads()).toHaveLength(after);

      // Live again: the upper bound is gone.
      await user.click(paused);
      await waitFor(() => expect(reads().at(-1)!.query.get("to")).toBeNull(), T);
      expect(reads().length).toBeGreaterThan(after);
    } finally {
      vi.useRealTimers();
    }
  });

  it("leaves out loaded records the followed window has moved past", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, now: CAPTURED });
    try {
      mockApi();
      renderApp("/queries?range=24h");
      const table = await screen.findByRole("table", { name: "Queries" }, T);
      expect(within(table).getByText("ads.example")).toBeInTheDocument();
      // A day later the window starts at 01:18:12: ads.example (01:18:08) has aged out, lookup.example (01:18:15) has not.
      // The mock sends every captured record whatever `from` is, as loaded older pages would still hold them.
      // The live tick (30 s) moves the window: set the clock 30 s before that.
      vi.setSystemTime(new Date("2026-11-26T01:17:42Z"));
      await act(() => vi.advanceTimersByTimeAsync(30_000));
      const rows = () => within(screen.getByRole("table", { name: "Queries" }));
      await waitFor(() => expect(rows().queryByText("ads.example")).toBeNull(), T);
      expect(rows().getByText("lookup.example")).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it("an exact interval has nothing to follow: it is read once, with both bounds", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const { calls } = mockApi();
      renderApp("/queries?from=2026-11-25T01:00:00Z&to=2026-11-25T02:00:00Z");
      await screen.findByRole("table", { name: "Queries" }, T);
      const n = gets(calls, "/logs").length;
      await act(() => vi.advanceTimersByTimeAsync(65_000));
      expect(gets(calls, "/logs")).toHaveLength(n);
      expect(gets(calls, "/logs").at(-1)!.query.get("to")).toBe("2026-11-25T02:00:00Z");
    } finally {
      vi.useRealTimers();
    }
  });

  it("preserves the exact-interval editor draft and focus across live ticks", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, now: CAPTURED });
    try {
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      mockApi();
      const { router } = renderApp("/queries?range=24h&tz=utc");
      await screen.findByRole("table", { name: "Queries" }, T);
      await user.click(screen.getByRole("button", { name: "Time range: Last 24 hours" }));
      const fromInput = await screen.findByLabelText("From", undefined, T);
      fromInput.focus();
      fireEvent.change(fromInput, { target: { value: "2026-11-24T12:34:56" } });
      expect(fromInput).toHaveValue("2026-11-24T12:34:56");
      expect(fromInput).toHaveFocus();
      // Advance past the 30-second live tick: the resolved bounds move, but the editor keeps its draft and focus.
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      expect(screen.getByLabelText("From")).toBe(fromInput);
      expect(fromInput).toHaveValue("2026-11-24T12:34:56");
      expect(fromInput).toHaveFocus();
      await user.click(screen.getByRole("button", { name: "Apply interval" }));
      await waitFor(() => expect(router.state.location.search).toMatchObject({ from: "2026-11-24T12:34:56Z" }), T);
    } finally {
      vi.useRealTimers();
    }
  });

  it("converts a dirty exact-interval draft when switching timezone while the picker stays open", () =>
    withFakeClock(
      "2026-11-29T10:30:00Z",
      async () => {
        const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
        mockApi();
        renderApp("/queries?range=today");
        await screen.findByRole("table", { name: "Queries" }, T);
        await user.click(screen.getByRole("button", { name: "Time range: Today" }));
        const fromInput = await screen.findByLabelText("From", undefined, T);
        const toInput = screen.getByLabelText("To");
        // Untouched Today in Berlin (UTC+1) is 00:00–11:30; switching to UTC updates to 00:00–10:30.
        expect(fromInput).toHaveValue("2026-11-29T00:00");
        expect(toInput).toHaveValue("2026-11-29T11:30");
        await user.click(screen.getByRole("button", { name: "UTC" }));
        expect(fromInput).toHaveValue("2026-11-29T00:00");
        expect(toInput).toHaveValue("2026-11-29T10:30");
        // Editing From marks the draft dirty; switching back to browser time converts the typed UTC instant (+1 h).
        fireEvent.change(fromInput, { target: { value: "2026-11-29T08:15:30" } });
        await user.click(screen.getByRole("button", { name: /Europe\/Berlin/ }));
        expect(fromInput).toHaveValue("2026-11-29T09:15:30");
      },
      "Europe/Berlin",
    ));

  it("preserves the explicit draft instant across an ambiguous DST hour until that field changes", () =>
    // 2026-10-25 in Europe/Berlin: clocks fall back so 02:30 occurs at both 00:30Z (CEST) and 01:30Z (CET).
    withFakeClock(
      "2026-10-25T10:00:00Z",
      async () => {
        const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
        mockApi();
        const { router } = renderApp("/queries?range=24h&tz=utc");
        await screen.findByRole("table", { name: "Queries" }, T);
        await user.click(screen.getByRole("button", { name: "Time range: Last 24 hours" }));
        const fromInput = await screen.findByLabelText("From", undefined, T);
        const toInput = screen.getByLabelText("To");

        // Enter the second occurrence (01:30Z) in UTC.
        fireEvent.change(fromInput, { target: { value: "2026-10-25T01:30:00" } });
        fireEvent.change(toInput, { target: { value: "2026-10-25T03:00:00" } });

        // Converting to Berlin shows 02:30 without claiming the first occurrence is used or losing 01:30Z.
        await user.click(screen.getByRole("button", { name: /Europe\/Berlin/ }));
        expect(fromInput).toHaveValue("2026-10-25T02:30");
        expect(toInput).toHaveValue("2026-10-25T04:00");
        expect(screen.queryByText(/happened twice in this zone/)).toBeNull();

        // Converting back to UTC without editing From preserves 01:30Z (does not shift to 00:30Z).
        await user.click(screen.getByRole("button", { name: "UTC" }));
        expect(fromInput).toHaveValue("2026-10-25T01:30");

        // Switching back to Berlin and applying submits the preserved second occurrence 01:30:00Z.
        await user.click(screen.getByRole("button", { name: /Europe\/Berlin/ }));
        await user.click(screen.getByRole("button", { name: "Apply interval" }));
        await waitFor(
          () => expect(router.state.location.search).toMatchObject({ from: "2026-10-25T01:30:00Z", to: "2026-10-25T03:00:00Z" }),
          T,
        );

        // Once the user edits From directly in Berlin, local wall-clock parsing and ambiguity warning take over.
        await user.click(screen.getByRole("button", { name: /Time range:/ }));
        const editedFrom = await screen.findByLabelText("From", undefined, T);
        fireEvent.change(editedFrom, { target: { value: "2026-10-25T02:45:00" } });
        expect(screen.getByText(/happened twice in this zone/)).toBeInTheDocument();
        await user.click(screen.getByRole("button", { name: "UTC" }));
        expect(editedFrom).toHaveValue("2026-10-25T00:45");
      },
      "Europe/Berlin",
    ));

  it("updates browser-time fields on focus after a live tick rendered a different timezone", () =>
    withFakeClock(
      "2026-11-25T14:00:00Z",
      async () => {
        mockApi();
        const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
        const { router } = renderApp("/queries?range=24h");
        await screen.findByRole("table", { name: "Queries" }, T);
        await user.click(screen.getByRole("button", { name: /Time range:/ }));
        const from = await screen.findByLabelText("From", undefined, T);
        fireEvent.change(from, { target: { value: "2026-11-24T09:30" } });
        process.env.TZ = "America/Los_Angeles";
        await act(() => vi.advanceTimersByTimeAsync(31_000));
        expect(from).toHaveValue("2026-11-24T06:30");
        process.env.TZ = "America/New_York";
        act(() => void window.dispatchEvent(new Event("focus")));
        expect(from).toHaveValue("2026-11-24T09:30");
        await user.click(screen.getByRole("button", { name: "Apply interval" }));
        await waitFor(() => expect(router.state.location.search.from).toBe("2026-11-24T14:30:00Z"), T);
      },
      "America/New_York",
    ));

  it("preserves exact-interval draft instants, DST warnings, and incomplete edits across browser timezone changes", () =>
    withFakeClock(
      "2026-11-25T14:00:00Z",
      async () => {
        mockApi();
        const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
        const { router } = renderApp("/queries?range=24h");
        await screen.findByRole("table", { name: "Queries" }, T);

        // Pause first so no live tick runs while checking focus-driven and direct-submit behavior.
        await user.click(screen.getByRole("button", { name: "Live" }));
        await screen.findByRole("button", { name: "Paused" }, T);

        const openInputs = async () => {
          await user.click(screen.getByRole("button", { name: /Time range:/ }));
          return [await screen.findByLabelText("From", undefined, T), screen.getByLabelText("To")] as const;
        };

        // 1. Edit in New York (EST, UTC-5), switch OS TZ to Los Angeles (PST, UTC-8), focus picker ->
        // displayed values convert from 09:00..11:00 EST to 06:00..08:00 PST and submit 14:00Z..16:00Z.
        const [fromInput, toInput] = await openInputs();
        fireEvent.change(fromInput, { target: { value: "2026-11-25T09:00:00" } });
        fireEvent.change(toInput, { target: { value: "2026-11-25T11:00:00" } });
        process.env.TZ = "America/Los_Angeles";
        act(() => void window.dispatchEvent(new Event("focus")));
        await waitFor(() => expect(fromInput).toHaveValue("2026-11-25T06:00"), T);
        expect(toInput).toHaveValue("2026-11-25T08:00");
        await user.click(screen.getByRole("button", { name: "Apply interval" }));
        await waitFor(
          () => expect(router.state.location.search).toMatchObject({ from: "2026-11-25T14:00:00Z", to: "2026-11-25T16:00:00Z" }),
          T,
        );

        // 2. Direct submit after OS TZ changes (before any focus or tick) still applies the captured NY instant.
        process.env.TZ = "America/New_York";
        const [directFrom] = await openInputs();
        fireEvent.change(directFrom, { target: { value: "2026-11-25T09:30:00" } });
        process.env.TZ = "America/Los_Angeles";
        await user.click(screen.getByRole("button", { name: "Apply interval" }));
        await waitFor(
          () => expect(router.state.location.search).toMatchObject({ from: "2026-11-25T14:30:00Z", to: "2026-11-25T16:00:00Z" }),
          T,
        );

        // 3. Incomplete edit (empty From) survives OS TZ change without resetting while valid To converts.
        process.env.TZ = "America/New_York";
        const [partialFrom, validTo] = await openInputs();
        fireEvent.change(partialFrom, { target: { value: "" } });
        fireEvent.change(validTo, { target: { value: "2026-11-25T12:00:00" } });
        expect(screen.getByRole("alert")).toHaveTextContent("From is not a date and time.");
        expect(screen.getByRole("button", { name: "Apply interval" })).toBeDisabled();
        process.env.TZ = "America/Los_Angeles";
        act(() => void window.dispatchEvent(new Event("focus")));
        await waitFor(() => expect(validTo).toHaveValue("2026-11-25T09:00"), T);
        expect(partialFrom).toHaveValue("");
        expect(screen.getByRole("alert")).toHaveTextContent("From is not a date and time.");
        fireEvent.change(partialFrom, { target: { value: "2026-11-25T08:00:00" } });
        await user.click(screen.getByRole("button", { name: "Apply interval" }));
        await waitFor(
          () => expect(router.state.location.search).toMatchObject({ from: "2026-11-25T16:00:00Z", to: "2026-11-25T17:00:00Z" }),
          T,
        );

        // 4. Ambiguous and skipped DST times keep their warnings in-zone and convert accurately on OS TZ change.
        process.env.TZ = "America/New_York";
        const [dstFrom, dstTo] = await openInputs();
        fireEvent.change(dstFrom, { target: { value: "2026-03-08T02:30:00" } });
        fireEvent.change(dstTo, { target: { value: "2026-03-08T04:00:00" } });
        expect(screen.getByText(/clocks skipped in this zone/)).toBeInTheDocument();
        fireEvent.change(dstFrom, { target: { value: "2026-11-01T01:30:00" } });
        fireEvent.change(dstTo, { target: { value: "2026-11-01T03:00:00" } });
        expect(screen.getByText(/happened twice in this zone/)).toBeInTheDocument();
        process.env.TZ = "America/Los_Angeles";
        act(() => void window.dispatchEvent(new Event("focus")));
        // 01:30 EDT = 05:30Z -> 22:30 PDT (Oct 31); 03:00 EST = 08:00Z -> 01:00 PDT (before LA falls back at 09:00Z).
        await waitFor(() => expect(dstFrom).toHaveValue("2026-10-31T22:30"), T);
        expect(dstTo).toHaveValue("2026-11-01T01:00");
        await user.click(screen.getByRole("button", { name: "Apply interval" }));
        await waitFor(
          () => expect(router.state.location.search).toMatchObject({ from: "2026-11-01T05:30:00Z", to: "2026-11-01T08:00:00Z" }),
          T,
        );
      },
      "America/New_York",
    ));

  it("bounds pre-midnight Today reads to the captured day end even when core handles them after midnight", () =>
    withFakeClock("2026-11-29T23:59:55Z", async () => {
      let releaseDelayed: (() => void) | undefined;
      let holdFirst = true;
      let rowsOnCore: Rec[] = [makeLogRow("nov29-early", "2026-11-29T12:00:00Z")];
      const { calls } = mockApi([
        {
          method: "GET",
          path: "/logs",
          body: (c: Call) => {
            const evalAtCore = () => {
              const fromMs = Date.parse(c.query.get("from")!);
              // Core defaults an absent `to` to its own current clock at execution time.
              const toMs = c.query.get("to") ? Date.parse(c.query.get("to")!) : Date.now();
              const items = rowsOnCore.filter((r) => {
                const t = Date.parse(String(r.ts));
                return t >= fromMs && t < toMs;
              });
              return { items, next_cursor: null };
            };
            if (!holdFirst) return evalAtCore();
            holdFirst = false;
            return new Promise((resolve) => {
              releaseDelayed = () => resolve(evalAtCore());
            });
          },
        },
      ]);

      const app = renderApp("/queries?range=today&tz=utc");
      await waitFor(() => expect(releaseDelayed).toBeDefined(), T);
      const preMidnightCall = gets(calls, "/logs")[0]!;
      expect(preMidnightCall.query.get("from")).toBe("2026-11-29T00:00:00Z");
      expect(preMidnightCall.query.get("to")).toBe("2026-11-30T00:00:00Z");

      // Core receives/evaluates the request after midnight with both late Nov 29 and new Nov 30 rows present.
      vi.setSystemTime(new Date("2026-11-30T00:00:05Z"));
      rowsOnCore = [
        makeLogRow("nov30-after", "2026-11-30T00:00:02Z"),
        makeLogRow("nov30-midnight", "2026-11-30T00:00:00Z"),
        makeLogRow("nov29-last-sec", "2026-11-29T23:59:59Z"),
        ...rowsOnCore,
      ];
      act(() => releaseDelayed?.());
      await screen.findByText("nov29-last-sec.example", undefined, T);
      expect(cachedLogNames(app.queryClient, "today:utc:2026-11-29T00:00:00Z/2026-11-30T00:00:00Z")).toEqual([
        "nov29-last-sec.example",
        "nov29-early.example",
      ]);
      app.unmount();
    }));

  it("refreshes bounds before the first resumed fetch after being paused", () =>
    withFakeClock(CAPTURED, async () => {
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      const { calls } = mockApi();
      renderApp("/queries?range=15m&tz=utc");
      await screen.findByRole("table", { name: "Queries" }, T);
      const reads = () => gets(calls, "/logs");

      const displayedFrom = reads().at(-1)!.query.get("from");
      await act(() => vi.advanceTimersByTimeAsync(20_000));
      await user.click(screen.getByRole("button", { name: "Live" }));
      const paused = await screen.findByRole("button", { name: "Paused" }, T);
      await waitFor(() => expect(reads().at(-1)!.query.get("to")).not.toBeNull(), T);
      const frozenFrom = Date.parse(reads().at(-1)!.query.get("from")!);
      expect(reads().at(-1)!.query.get("from")).toBe(displayedFrom);
      const beforeResume = reads().length;

      // Wait five minutes while paused: nothing is fetched.
      await act(() => vi.advanceTimersByTimeAsync(300_000));
      expect(reads()).toHaveLength(beforeResume);

      // Resuming refreshes bounds before issuing the first resumed request.
      await user.click(paused);
      await waitFor(() => expect(reads().length).toBeGreaterThan(beforeResume), T);
      const firstResumed = reads()[beforeResume]!.query;
      expect(firstResumed.get("to")).toBeNull();
      const resumedFrom = Date.parse(firstResumed.get("from")!);
      expect(resumedFrom - frozenFrom).toBeGreaterThanOrEqual(299_000);
      expect(Math.abs(Date.now() - 900_000 - resumedFrom)).toBeLessThan(2000);
    }));

  it("refetches a followed calendar window when its effective timezone changes", () =>
    withFakeClock(
      "2026-11-29T10:30:00Z",
      async () => {
        const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
        const { calls } = mockApi();
        renderApp("/queries?range=today");
        await screen.findByRole("table", { name: "Queries" }, T);
        const reads = () => gets(calls, "/logs");
        // 10:30 UTC is 11:30 in Europe/Berlin (UTC+1), so local Today is [2026-11-28T23:00:00Z, 2026-11-29T23:00:00Z).
        expect(reads().at(-1)!.query.get("from")).toBe("2026-11-28T23:00:00Z");
        expect(reads().at(-1)!.query.get("to")).toBe("2026-11-29T23:00:00Z");

        const beforeSwitch = reads().length;
        await user.click(screen.getByRole("button", { name: "Time range: Today" }));
        await user.click(await screen.findByRole("button", { name: "UTC" }, T));
        await waitFor(() => expect(reads().length).toBeGreaterThan(beforeSwitch), T);
        expect(reads().at(-1)!.query.get("from")).toBe("2026-11-29T00:00:00Z");
        expect(reads().at(-1)!.query.get("to")).toBe("2026-11-30T00:00:00Z");

        // Yesterday also depends on the effective timezone: switching back to browser time refetches local midnight-to-midnight.
        await user.click(screen.getByRole("button", { name: "Yesterday" }));
        await waitFor(() => expect(reads().at(-1)!.query.get("from")).toBe("2026-11-28T00:00:00Z"), T);
        expect(reads().at(-1)!.query.get("to")).toBe("2026-11-29T00:00:00Z");
        const beforeLocalYesterday = reads().length;
        await user.click(screen.getByRole("button", { name: "Time range: Yesterday" }));
        await user.click(await screen.findByRole("button", { name: /Europe\/Berlin/ }, T));
        await waitFor(() => expect(reads().length).toBeGreaterThan(beforeLocalYesterday), T);
        expect(reads().at(-1)!.query.get("from")).toBe("2026-11-27T23:00:00Z");
        expect(reads().at(-1)!.query.get("to")).toBe("2026-11-28T23:00:00Z");

        // A rolling window's UTC bounds do not depend on timezone, so switching timezone does not refetch it.
        await user.click(screen.getByRole("button", { name: "Last 24 hours" }));
        await waitFor(() => expect(reads().at(-1)!.query.get("to")).toBeNull(), T);
        const beforeRollingTz = reads().length;
        await user.click(screen.getByRole("button", { name: "Time range: Last 24 hours" }));
        await user.click(await screen.findByRole("button", { name: "UTC" }, T));
        await act(() => vi.advanceTimersByTimeAsync(1000));
        expect(reads()).toHaveLength(beforeRollingTz);
      },
      "Europe/Berlin",
    ));

  it("keys followed Today and Yesterday windows by calendar day and zone across midnight", () =>
    // 22:59:50Z is 23:59:50 in Europe/Berlin (10 s before local midnight on 2026-11-30).
    withFakeClock(
      "2026-11-29T22:59:50Z",
      async () => {
        const { calls } = mockApi();
        const first = renderApp("/queries?range=today");
        await screen.findByRole("table", { name: "Queries" }, T);
        const reads = () => gets(calls, "/logs");
        expect(reads().at(-1)!.query.get("from")).toBe("2026-11-28T23:00:00Z");
        const todayKeys = () => first.queryClient.getQueryCache().findAll({ queryKey: ["logs"] }).map((q) => String(q.queryKey[2]));
        expect(todayKeys()).toContain("today:local:2026-11-28T23:00:00Z/2026-11-29T23:00:00Z");

        // Cross Berlin midnight (11 s, before the 30 s live tick): a separate cache key is created and fetched for the new local day.
        await act(() => vi.advanceTimersByTimeAsync(11_000));
        await waitFor(() => expect(reads().at(-1)!.query.get("from")).toBe("2026-11-29T23:00:00Z"), T);
        expect(reads().at(-1)!.query.get("to")).toBe("2026-11-30T23:00:00Z");
        expect(todayKeys()).toContain("today:local:2026-11-29T23:00:00Z/2026-11-30T23:00:00Z");
        first.unmount();

        // Yesterday in UTC across UTC midnight (23:59:50Z -> 00:00:21Z) also switches key and bounds.
        vi.setSystemTime(new Date("2026-11-29T23:59:50Z"));
        const beforeYesterday = reads().length;
        const second = renderApp("/queries?range=yesterday&tz=utc");
        await waitFor(() => expect(reads().length).toBeGreaterThan(beforeYesterday), T);
        expect(reads().at(-1)!.query.get("from")).toBe("2026-11-28T00:00:00Z");
        expect(reads().at(-1)!.query.get("to")).toBe("2026-11-29T00:00:00Z");
        const yKeys = () => second.queryClient.getQueryCache().findAll({ queryKey: ["logs"] }).map((q) => String(q.queryKey[2]));
        expect(yKeys()).toContain("yesterday:utc:2026-11-28T00:00:00Z/2026-11-29T00:00:00Z");

        await act(() => vi.advanceTimersByTimeAsync(11_000));
        await waitFor(() => expect(reads().at(-1)!.query.get("from")).toBe("2026-11-29T00:00:00Z"), T);
        expect(reads().at(-1)!.query.get("to")).toBe("2026-11-30T00:00:00Z");
        expect(yKeys()).toContain("yesterday:utc:2026-11-29T00:00:00Z/2026-11-30T00:00:00Z");
      },
      "Europe/Berlin",
    ));

  it("caps previous-day Today requests at midnight and keeps calendar key and bounds aligned on focus or refetch before a live tick", () =>
    withFakeClock("2026-11-29T23:59:50Z", async () => {
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      let rowsOnCore: Rec[] = [
        makeLogRow("n29-p0a", "2026-11-29T23:59:00Z", { qname: "nov29-p0a.example" }),
        makeLogRow("n29-p0b", "2026-11-29T20:00:00Z", { qname: "nov29-p0b.example" }),
        makeLogRow("n29-p1", "2026-11-29T10:00:00Z", { qname: "nov29-p1.example" }),
        makeLogRow("n28-row", "2026-11-28T12:00:00Z", { qname: "nov28-row.example" }),
      ];
      let pageSize = 10;
      const { reads } = mockPagedLogs(() => rowsOnCore, { pageSize: () => pageSize, upperBound: "now" });
      const nov29Key = "today:utc:2026-11-29T00:00:00Z/2026-11-30T00:00:00Z";
      const nov30Key = "today:utc:2026-11-30T00:00:00Z/2026-12-01T00:00:00Z";

      const assertUtcMidnightRollover = async (opts: { size: number; loadSecondPage?: boolean; trigger: "focus" | "refetch" }) => {
        pageSize = opts.size;
        vi.setSystemTime(new Date("2026-11-29T23:59:50Z"));
        const app = renderApp("/queries?range=today&tz=utc");
        await screen.findByText("nov29-p0a.example", undefined, T);
        if (opts.loadSecondPage) {
          await user.click(screen.getByRole("button", { name: "Load older records" }));
          await screen.findByText("nov29-p1.example", undefined, T);
        } else {
          expect(reads().at(-1)!.query.get("from")).toBe("2026-11-29T00:00:00Z");
          expect(reads().at(-1)!.query.get("to")).toBe("2026-11-30T00:00:00Z");
        }
        vi.setSystemTime(new Date("2026-11-30T00:00:05Z"));
        const afterMidnight = reads().length;
        wakeLogs(app.queryClient, opts.trigger);
        await screen.findByText("nov30-after.example", undefined, T);
        await waitFor(() => expect(app.queryClient.isFetching()).toBe(0), T);
        expect(screen.getByText("nov30-midnight.example")).toBeInTheDocument();
        expect(screen.queryByText(opts.loadSecondPage ? "nov29-p1.example" : "nov29-p0a.example")).toBeNull();
        const oldDayReads = reads().slice(afterMidnight).filter((r) => r.query.get("from") === "2026-11-29T00:00:00Z");
        if (opts.trigger === "refetch") expect(oldDayReads.length).toBeGreaterThan(0);
        for (const c of oldDayReads) expect(c.query.get("to")).toBe("2026-11-30T00:00:00Z");
        const nov29Cached = cachedLogNames(app.queryClient, nov29Key);
        expect(nov29Cached.length).toBeGreaterThan(0);
        if (opts.loadSecondPage) expect(nov29Cached).toContain("nov29-p1.example");
        expect(nov29Cached.every((n) => n.startsWith("nov29-"))).toBe(true);
        expect(cachedLogNames(app.queryClient, nov30Key)).toEqual(["nov30-after.example", "nov30-midnight.example"]);
        app.unmount();
      };

      // Add realistic rows on both sides of midnight (including exact 00:00:00Z boundary) before rollover.
      rowsOnCore = [
        makeLogRow("n30-after", "2026-11-30T00:00:02Z", { qname: "nov30-after.example" }),
        makeLogRow("n30-midnight", "2026-11-30T00:00:00Z", { qname: "nov30-midnight.example" }),
        makeLogRow("n29-final", "2026-11-29T23:59:55Z", { qname: "nov29-final.example" }),
        ...rowsOnCore,
      ];
      await assertUtcMidnightRollover({ size: 10, trigger: "focus" });
      await assertUtcMidnightRollover({ size: 2, loadSecondPage: true, trigger: "focus" });
      await assertUtcMidnightRollover({ size: 10, trigger: "refetch" });

      pageSize = 10;
      vi.setSystemTime(new Date("2026-11-29T23:59:50Z"));
      const fourth = renderApp("/queries?range=yesterday&tz=utc");
      await screen.findByText("nov28-row.example", undefined, T);
      vi.setSystemTime(new Date("2026-11-30T00:00:05Z"));
      wakeLogs(fourth.queryClient, "refetch");
      await screen.findByText("nov29-final.example", undefined, T);
      expect(cachedLogNames(fourth.queryClient, "yesterday:utc:2026-11-28T00:00:00Z/2026-11-29T00:00:00Z")).toEqual(["nov28-row.example"]);
      expect(reads().at(-1)!.query.get("from")).toBe("2026-11-29T00:00:00Z");
      expect(reads().at(-1)!.query.get("to")).toBe("2026-11-30T00:00:00Z");
    }));

  it("caps the previous Today key to its captured cutoff when the system timezone changes from New York to Los Angeles while sleeping", () =>
    // 2026-11-30T04:59:50Z is 2026-11-29 23:59:50 EST in New York (10 s before NY midnight).
    // Nov 29 in New York is [2026-11-29T05:00:00Z, 2026-11-30T05:00:00Z).
    withFakeClock(
      "2026-11-30T04:59:50Z",
      async () => {
        let rowsOnCore: Rec[] = [];
        const { reads } = mockPagedLogs(() => rowsOnCore, { upperBound: "now" });

        for (const trigger of ["focus", "refetch"] as const) {
          process.env.TZ = "America/New_York";
          vi.setSystemTime(new Date("2026-11-30T04:59:50Z"));
          rowsOnCore = [
            makeLogRow("ny-late", "2026-11-30T04:50:00Z"),
            makeLogRow("ny-evening", "2026-11-29T20:00:00Z"),
            makeLogRow("ny-morning", "2026-11-29T06:00:00Z"),
          ];
          const app = renderApp("/queries?range=today");
          await screen.findByText("ny-morning.example", undefined, T);
          expect(reads().at(-1)!.query.get("from")).toBe("2026-11-29T05:00:00Z");
          expect(reads().at(-1)!.query.get("to")).toBe("2026-11-30T05:00:00Z");

          // While sleeping, the system timezone switches to Los Angeles (PST, UTC-8, where Nov 29
          // starts at 2026-11-29T08:00:00Z) and the clock passes NY midnight (2026-11-30T05:00:05Z).
          process.env.TZ = "America/Los_Angeles";
          rowsOnCore = [
            makeLogRow("ny-nextday-after", "2026-11-30T05:00:02Z"),
            makeLogRow("ny-nextday-midnight", "2026-11-30T05:00:00Z"),
            makeLogRow("ny-final", "2026-11-30T04:59:55Z"),
            ...rowsOnCore,
          ];
          vi.setSystemTime(new Date("2026-11-30T05:00:05Z"));
          const afterWake = reads().length;
          wakeLogs(app.queryClient, trigger);
          await screen.findByText("ny-nextday-after.example", undefined, T);
          await waitFor(() => expect(app.queryClient.isFetching()).toBe(0), T);
          expect(screen.getByText("ny-nextday-midnight.example")).toBeInTheDocument();
          expect(screen.queryByText("ny-morning.example")).toBeNull();

          // The old Nov 29 New York key must end at its captured 2026-11-30T05:00:00Z cutoff (not
          // 2026-11-29T08:00:00Z recomputed under Los Angeles, and never open-ended).
          const oldNyReads = reads().slice(afterWake).filter((r) => r.query.get("from") === "2026-11-29T05:00:00Z");
          if (trigger === "refetch") expect(oldNyReads.length).toBeGreaterThan(0);
          for (const c of oldNyReads) expect(c.query.get("to")).toBe("2026-11-30T05:00:00Z");

          const oldNyCached = cachedLogNames(app.queryClient, "today:local:2026-11-29T05:00:00Z/2026-11-30T05:00:00Z");
          expect(oldNyCached).toContain("ny-morning.example");
          expect(oldNyCached).toContain("ny-late.example");
          expect(oldNyCached).not.toContain("ny-nextday-midnight.example");
          expect(oldNyCached).not.toContain("ny-nextday-after.example");
          expect(cachedLogNames(app.queryClient, "today:local:2026-11-29T08:00:00Z/2026-11-30T08:00:00Z")).toEqual([
            "ny-nextday-after.example",
            "ny-nextday-midnight.example",
            "ny-final.example",
            "ny-late.example",
            "ny-evening.example",
          ]);
          app.unmount();
        }
      },
      "America/New_York",
    ));

  it("separates Denver and Phoenix March 8 2026 Today and Yesterday keys despite shared 07Z start", () =>
    // 2026-03-08 is US spring-forward DST day:
    // - America/Denver:  [2026-03-08T07:00:00Z, 2026-03-09T06:00:00Z) (23 h)
    // - America/Phoenix: [2026-03-08T07:00:00Z, 2026-03-09T07:00:00Z) (24 h, same 07Z start)
    withFakeClock(
      "2026-03-09T05:59:50Z",
      async () => {
        let rowsOnCore: Rec[] = [];
        const { reads } = mockPagedLogs(() => rowsOnCore, { upperBound: "now" });
        const mar8Rows = [
          makeLogRow("phx-0630", "2026-03-09T06:30:00Z"),
          makeLogRow("phx-0602", "2026-03-09T06:00:02Z"),
          makeLogRow("phx-0600", "2026-03-09T06:00:00Z"),
          makeLogRow("den-final", "2026-03-09T05:59:55Z"),
          makeLogRow("den-day", "2026-03-08T15:00:00Z"),
        ];

        // Today: Denver March 8 (07Z..06Z) sleeps into Phoenix March 8 (07Z..07Z) at 2026-03-09T06:00:05Z.
        for (const trigger of ["focus", "refetch"] as const) {
          process.env.TZ = "America/Denver";
          vi.setSystemTime(new Date("2026-03-09T05:59:50Z"));
          rowsOnCore = [makeLogRow("den-day", "2026-03-08T15:00:00Z")];
          const app = renderApp("/queries?range=today");
          await screen.findByText("den-day.example", undefined, T);
          expect(reads().at(-1)!.query.get("from")).toBe("2026-03-08T07:00:00Z");
          expect(reads().at(-1)!.query.get("to")).toBe("2026-03-09T06:00:00Z");

          process.env.TZ = "America/Phoenix";
          rowsOnCore = mar8Rows.slice(1);
          vi.setSystemTime(new Date("2026-03-09T06:00:05Z"));
          const afterWake = reads().length;
          wakeLogs(app.queryClient, trigger);
          await screen.findByText("phx-0602.example", undefined, T);
          await waitFor(() => expect(app.queryClient.isFetching()).toBe(0), T);
          expect(screen.getByText("phx-0600.example")).toBeInTheDocument();

          const wakeReads = reads().slice(afterWake);
          if (trigger === "refetch") {
            expect(wakeReads.some((c) => c.query.get("from") === "2026-03-08T07:00:00Z" && c.query.get("to") === "2026-03-09T06:00:00Z")).toBe(true);
          }
          expect(wakeReads.filter((c) => c.query.get("from") === "2026-03-08T07:00:00Z" && c.query.get("to") === "2026-03-09T07:00:00Z")).toHaveLength(1);
          const denverCached = cachedLogNames(app.queryClient, "today:local:2026-03-08T07:00:00Z/2026-03-09T06:00:00Z");
          expect(denverCached).toContain("den-day.example");
          expect(denverCached).not.toContain("phx-0600.example");
          expect(denverCached).not.toContain("phx-0602.example");
          expect(cachedLogNames(app.queryClient, "today:local:2026-03-08T07:00:00Z/2026-03-09T07:00:00Z")).toEqual([
            "phx-0602.example",
            "phx-0600.example",
            "den-final.example",
            "den-day.example",
          ]);
          app.unmount();
        }

        // Yesterday on March 9 (12:00Z): both zones map Yesterday to March 8 starting at 07Z, with 06Z vs 07Z ends.
        for (const trigger of ["focus", "refetch"] as const) {
          process.env.TZ = "America/Denver";
          vi.setSystemTime(new Date("2026-03-09T12:00:00Z"));
          rowsOnCore = mar8Rows.filter((r) => r.id !== "phx-0602");
          const app = renderApp("/queries?range=yesterday");
          await screen.findByText("den-final.example", undefined, T);
          expect(reads().at(-1)!.query.get("from")).toBe("2026-03-08T07:00:00Z");
          expect(reads().at(-1)!.query.get("to")).toBe("2026-03-09T06:00:00Z");
          expect(screen.queryByText("phx-0600.example")).toBeNull();
          expect(screen.queryByText("phx-0630.example")).toBeNull();

          process.env.TZ = "America/Phoenix";
          vi.setSystemTime(new Date("2026-03-09T12:00:05Z"));
          wakeLogs(app.queryClient, trigger);
          await screen.findByText("phx-0630.example", undefined, T);
          await waitFor(() => expect(app.queryClient.isFetching()).toBe(0), T);
          expect(screen.getByText("phx-0600.example")).toBeInTheDocument();
          expect(cachedLogNames(app.queryClient, "yesterday:local:2026-03-08T07:00:00Z/2026-03-09T06:00:00Z")).toEqual(["den-final.example", "den-day.example"]);
          expect(cachedLogNames(app.queryClient, "yesterday:local:2026-03-08T07:00:00Z/2026-03-09T07:00:00Z")).toEqual([
            "phx-0630.example",
            "phx-0600.example",
            "den-final.example",
            "den-day.example",
          ]);
          app.unmount();
        }

        // Yesterday before Denver midnight (2026-03-09T05:59:50Z -> Phoenix 06:00:05Z): both zones
        // still map Yesterday to March 7 [07Z, 07Z), so the key stays unchanged with no spurious split.
        process.env.TZ = "America/Denver";
        vi.setSystemTime(new Date("2026-03-09T05:59:50Z"));
        rowsOnCore = [makeLogRow("mar7-row", "2026-03-07T18:00:00Z")];
        const mar7App = renderApp("/queries?range=yesterday");
        await screen.findByText("mar7-row.example", undefined, T);
        process.env.TZ = "America/Phoenix";
        vi.setSystemTime(new Date("2026-03-09T06:00:05Z"));
        wakeLogs(mar7App.queryClient, "refetch");
        await waitFor(() => expect(mar7App.queryClient.isFetching()).toBe(0), T);
        const mar7Keys = mar7App.queryClient.getQueryCache().findAll({ queryKey: ["logs"] }).map((q) => String(q.queryKey[2]));
        expect(mar7Keys).toEqual(["yesterday:local:2026-03-07T07:00:00Z/2026-03-08T07:00:00Z"]);
        mar7App.unmount();
      },
      "America/Denver",
    ));

  it("prunes against the rounded request boundary and preserves actual request start across slow-response pause/resume", () =>
    // Fractional clock (.750Z): the request sends whole-second from=01:00:00Z, not 01:00:00.750Z.
    withFakeClock("2026-11-25T01:15:00.750Z", async () => {
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      const initialRows = [
        makeLogRow("rf-3", "2026-11-25T01:05:00.000Z", { qname: "keep.example", seq: 3 }),
        makeLogRow("rf-2", "2026-11-25T01:00:02.000Z", { qname: "boundary-mid.example", seq: 2 }),
        makeLogRow("rf-1", "2026-11-25T01:00:00.500Z", { qname: "boundary-frac.example", seq: 1 }),
      ];
      let releaseFirst: ((v: unknown) => void) | undefined;
      let callsSeen = 0;
      mockApi([
        {
          method: "GET",
          path: "/logs",
          body: (c: Call) => {
            callsSeen += 1;
            const fromMs = c.query.get("from") ? Date.parse(c.query.get("from")!) : 0;
            const items = initialRows.filter((r) => Date.parse(String(r.ts)) >= fromMs);
            if (callsSeen === 1) {
              return new Promise((resolve) => {
                releaseFirst = () => resolve({ items, next_cursor: null });
              });
            }
            return { items, next_cursor: null };
          },
        },
      ]);
      renderApp("/queries?range=15m&tz=utc");
      await waitFor(() => expect(releaseFirst).toBeDefined(), T);

      // Complete the first response 5 seconds later so dataUpdatedAt is 01:15:05.750Z (5 s after request start).
      await act(() => vi.advanceTimersByTimeAsync(5_000));
      await act(async () => {
        releaseFirst?.(undefined);
      });
      // Both boundary-frac (01:00:00.500Z, between sent 01:00:00Z and fractional 01:00:00.750Z) and
      // boundary-mid (01:00:02Z) are inside the actual sent request boundary and must stay visible.
      const table = await screen.findByRole("table", { name: "Queries" }, T);
      expect(within(table).getByText("keep.example")).toBeInTheDocument();
      expect(within(table).getByText("boundary-mid.example")).toBeInTheDocument();
      expect(within(table).getByText("boundary-frac.example")).toBeInTheDocument();

      // Pause 1 s later, then resume 4 s later (within 15 s staleTime so the cached 15m data is reused).
      await act(() => vi.advanceTimersByTimeAsync(1_000));
      await user.click(screen.getByRole("button", { name: "Live" }));
      const paused = await screen.findByRole("button", { name: "Paused" }, T);
      await act(() => vi.advanceTimersByTimeAsync(4_000));
      await user.click(paused);

      // Resumed window starts at 01:00:10Z: using actual request start (01:00:00Z, not dataUpdatedAt-15m
      // 01:00:05Z or fractional 01:00:00.750Z) drops both aged-out boundary rows immediately.
      const rows = () => within(screen.getByRole("table", { name: "Queries" }));
      await waitFor(() => expect(rows().queryByText("boundary-mid.example")).toBeNull(), T);
      expect(rows().queryByText("boundary-frac.example")).toBeNull();
      expect(rows().getByText("keep.example")).toBeInTheDocument();
    }));

  it("releases request-start bounds when a filtered query is evicted from the cache", () =>
    withFakeClock("2026-11-25T01:15:00Z", async () => {
      let responseRows = [makeLogRow("ev-1", "2026-11-25T01:05:00Z", { qname: "first-load.example", seq: 1 })];
      mockApi([{ method: "GET", path: "/logs", body: () => ({ items: responseRows, next_cursor: null }) }]);
      const { queryClient, router } = renderApp("/queries?range=15m&tz=utc&name=old.example");
      await screen.findByText("first-load.example", undefined, T);

      // Navigate away, evict old.example's cache entry, advance clock an hour, and return with the same filter.
      await act(() => router.navigate({ to: "/queries", search: { range: "15m", tz: "utc", name: "other.example" } }));
      act(() => {
        queryClient.removeQueries({ queryKey: ["logs"] });
      });
      // A row from 01:30Z is older than the new 02:00Z window start; if the evicted 01:00Z request-start
      // had leaked, inWindow would hide it (01:00 <= 01:30 < 02:00) instead of treating 02:00Z as fresh.
      vi.setSystemTime(new Date("2026-11-25T02:15:00Z"));
      responseRows = [makeLogRow("ev-2", "2026-11-25T01:30:00Z", { qname: "after-evict.example", seq: 2 })];
      await act(() => router.navigate({ to: "/queries", search: { range: "15m", tz: "utc", name: "old.example" } }));
      expect(await screen.findByText("after-evict.example", undefined, T)).toBeInTheDocument();
    }));

  it("revalidates pruned boundary pages, revisits empty boundaries, preserves merged rows on poll and Retry, and recovers merged-head checkpoints", () =>
    withFakeClock("2026-11-25T01:15:00Z", async () => {
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      const makeRow = (n: number, tsIso: string, id = `r-${n}`): Rec => makeLogRow(id, tsIso, { seq: n });
      // Every row starts inside [01:00:00Z, 01:15:00Z]: 6 rows across 3 pages of 2.
      let allRows: Rec[] = [
        makeRow(6, "2026-11-25T01:14:50Z"),
        makeRow(5, "2026-11-25T01:13:50Z"),
        makeRow(4, "2026-11-25T01:08:00Z"),
        makeRow(3, "2026-11-25T01:04:00Z"),
        makeRow(2, "2026-11-25T01:01:00Z"),
        makeRow(1, "2026-11-25T01:00:30Z"),
      ];
      let failHead: string | null = null;
      let failCursor: string | null = null;
      const { reads } = mockPagedLogs(() => allRows, {
        pageSize: () => 2,
        fail: (c) => {
          if (failHead) return reply(503, { error: { code: "unavailable", message: failHead } });
          if (failCursor && c.query.get("cursor") === failCursor) {
            return reply(503, { error: { code: "unavailable", message: "older page busy" } });
          }
          return null;
        },
      });
      const { queryClient } = renderApp("/queries?range=15m&tz=utc");
      await screen.findByText("r-6.example", undefined, T);
      // Load page 2 (rows 4 and 3): rows 2 and 1 remain behind next_cursor "r-3" inside the window.
      await user.click(screen.getByRole("button", { name: "Load older records" }));
      await screen.findByText("r-3.example", undefined, T);
      expect(screen.getByRole("button", { name: "Load older records" })).toBeInTheDocument();

      const cached = () => {
        const { ids, pages, next } = cachedLogPages(queryClient);
        return { ids, pages, next };
      };

      // Step 1: advance 30 s (window [01:00:30Z, 01:15:30Z]) with one overlapping new row.
      // All loaded rows (7..3) remain in the window, so pagination ("r-3") is preserved.
      allRows = [makeRow(7, "2026-11-25T01:15:20Z"), ...allRows];
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await screen.findByText("r-7.example", undefined, T);
      expect(cached()).toEqual({ ids: ["r-7", "r-6", "r-5", "r-4", "r-3"], pages: 2, next: "r-3" });
      expect(screen.getByRole("button", { name: "Load older records" })).toBeInTheDocument();

      // Step 2 (boundary revalidation): late-ingested r-3b (01:06) and r-3c (01:05:30) arrive between
      // retained r-4 (01:08) and pruned r-3 (01:04). Jumping window start to 01:05:00Z prunes r-3 and
      // revalidates page 2 from cursor "r-5", surfacing r-3b and preserving next_cursor "r-3b" for r-3c.
      allRows = [
        makeRow(8, "2026-11-25T01:19:50Z"),
        makeRow(31, "2026-11-25T01:06:00Z", "r-3b"),
        makeRow(32, "2026-11-25T01:05:30Z", "r-3c"),
        ...allRows,
      ];
      vi.setSystemTime(new Date("2026-11-25T01:19:30Z"));
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await screen.findByText("r-8.example", undefined, T);
      await waitFor(() => expect(cached()).toEqual({ ids: ["r-8", "r-7", "r-6", "r-5", "r-4", "r-3b"], pages: 2, next: "r-3b" }), T);
      expect(screen.getByText("r-3b.example")).toBeInTheDocument();
      expect(screen.queryByText("r-3.example")).toBeNull();
      // User-initiated Load older failure and Retry still retries only that older page ("r-3b").
      failCursor = "r-3b";
      await user.click(screen.getByRole("button", { name: "Load older records" }));
      const nextErr = await screen.findByTestId("next-page-error", undefined, T);
      expect(nextErr).toHaveTextContent("older page busy");
      expect(screen.queryByTestId("refetch-error")).toBeNull();
      failCursor = null;
      const beforeOlderRetry = reads().length;
      await user.click(within(nextErr).getByRole("button", { name: /Retry/ }));
      await screen.findByText("r-3c.example", undefined, T);
      expect(reads().slice(beforeOlderRetry).map((c) => c.query.get("cursor"))).toEqual(["r-3b"]);
      expect(cached()).toEqual({ ids: ["r-8", "r-7", "r-6", "r-5", "r-4", "r-3b", "r-3c"], pages: 3, next: null });

      // Step 3: jump clock so window starts at 01:09:00Z (r-4, r-3b, r-3c all age out; empty boundary
      // read leaves one merged page of 5 rows with next_cursor: null while retaining cursor "r-5").
      allRows = [makeRow(9, "2026-11-25T01:23:50Z"), ...allRows];
      vi.setSystemTime(new Date("2026-11-25T01:23:30Z"));
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await screen.findByText("r-9.example", undefined, T);
      await waitFor(() => expect(cached()).toEqual({ ids: ["r-9", "r-8", "r-7", "r-6", "r-5"], pages: 1, next: null }), T);

      // Step 4a (failed custom head refresh + Retry on single merged page): Retry routes through
      // head-merge refresh and preserves all 5 still-valid merged rows instead of replacing them.
      failHead = "core is busy";
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      const errBanner = await screen.findByTestId("refetch-error", undefined, T);
      expect(errBanner).toHaveTextContent("core is busy");
      failHead = null;
      allRows = [makeRow(10, "2026-11-25T01:24:10Z"), ...allRows];
      await user.click(within(errBanner).getByRole("button", { name: /Retry/ }));
      await screen.findByText("r-10.example", undefined, T);
      await waitFor(() => expect(screen.queryByTestId("refetch-error")).toBeNull(), T);
      expect(cached()).toEqual({ ids: ["r-10", "r-9", "r-8", "r-7", "r-6", "r-5"], pages: 1, next: null });

      // Step 5a (revisit empty boundary): a first late-ingested record r-4b (01:13:45Z) arrives
      // below r-5 (01:13:50Z) with next_cursor: null.
      allRows = [makeRow(100, "2026-11-25T01:24:40Z", "r-10b"), makeRow(41, "2026-11-25T01:13:45Z", "r-4b"), ...allRows];
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await screen.findByText("r-4b.example", undefined, T);
      await waitFor(() => expect(cached()).toEqual({ ids: ["r-10b", "r-10", "r-9", "r-8", "r-7", "r-6", "r-5", "r-4b"], pages: 2, next: null }), T);

      // Step 5b (second & third late older records after null next_cursor): r-4c (01:13:40Z) arrives
      // below r-4b and is surfaced by re-reading boundary "r-5"; then r-4d (01:13:35Z) restores
      // next_cursor "r-4c" and transitions back to normal pagination (polls read only head while a
      // non-null cursor is available).
      allRows = [makeRow(102, "2026-11-25T01:25:10Z", "r-10c"), makeRow(42, "2026-11-25T01:13:40Z", "r-4c"), ...allRows];
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await screen.findByText("r-4c.example", undefined, T);
      await waitFor(() => expect(cached()).toEqual({ ids: ["r-10c", "r-10b", "r-10", "r-9", "r-8", "r-7", "r-6", "r-5", "r-4b", "r-4c"], pages: 2, next: null }), T);

      allRows = [makeRow(103, "2026-11-25T01:25:40Z", "r-10d"), makeRow(43, "2026-11-25T01:13:35Z", "r-4d"), ...allRows];
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await waitFor(() => expect(cached()).toEqual({ ids: ["r-10d", "r-10c", "r-10b", "r-10", "r-9", "r-8", "r-7", "r-6", "r-5", "r-4b", "r-4c"], pages: 2, next: "r-4c" }), T);
      // While next_cursor "r-4c" is active, a live poll issues only the head request (no extra boundary probe).
      const beforeNormalPoll = reads().length;
      allRows = [makeRow(104, "2026-11-25T01:26:10Z", "r-10e"), ...allRows];
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await screen.findByText("r-10e.example", undefined, T);
      expect(reads().slice(beforeNormalPoll).map((c) => c.query.get("cursor"))).toEqual([null]);

      // Step 5c (user-initiated Load older exhausts restored cursor "r-4c", then later still-in-window
      // r-4e arrives): preserving the final next-page cursor "r-4c" allows subsequent refreshes to
      // surface r-4e (01:13:30Z) and then restore next_cursor "r-4e" when r-4f (01:13:25Z) arrives.
      await user.click(screen.getByRole("button", { name: "Load older records" }));
      await screen.findByText("r-4d.example", undefined, T);
      expect(cached()).toEqual({ ids: ["r-10e", "r-10d", "r-10c", "r-10b", "r-10", "r-9", "r-8", "r-7", "r-6", "r-5", "r-4b", "r-4c", "r-4d"], pages: 3, next: null });

      allRows = [makeRow(105, "2026-11-25T01:26:40Z", "r-10f"), makeRow(44, "2026-11-25T01:13:30Z", "r-4e"), ...allRows];
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await screen.findByText("r-4e.example", undefined, T);
      await waitFor(() => expect(cached()).toEqual({ ids: ["r-10f", "r-10e", "r-10d", "r-10c", "r-10b", "r-10", "r-9", "r-8", "r-7", "r-6", "r-5", "r-4b", "r-4c", "r-4d", "r-4e"], pages: 3, next: null }), T);

      // Step 5d (repeated late rows across a second Load older exhaustion): r-4f restores cursor "r-4e",
      // Load older exhausts "r-4e", and a subsequent late r-4g (01:13:20Z) is surfaced by revisiting "r-4e".
      allRows = [makeRow(106, "2026-11-25T01:27:10Z", "r-10g"), makeRow(45, "2026-11-25T01:13:25Z", "r-4f"), ...allRows];
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await waitFor(() => expect(cached()).toEqual({ ids: ["r-10g", "r-10f", "r-10e", "r-10d", "r-10c", "r-10b", "r-10", "r-9", "r-8", "r-7", "r-6", "r-5", "r-4b", "r-4c", "r-4d", "r-4e"], pages: 3, next: "r-4e" }), T);
      await user.click(screen.getByRole("button", { name: "Load older records" }));
      await screen.findByText("r-4f.example", undefined, T);
      expect(cached()).toEqual({ ids: ["r-10g", "r-10f", "r-10e", "r-10d", "r-10c", "r-10b", "r-10", "r-9", "r-8", "r-7", "r-6", "r-5", "r-4b", "r-4c", "r-4d", "r-4e", "r-4f"], pages: 4, next: null });

      allRows = [makeRow(107, "2026-11-25T01:27:40Z", "r-10h"), makeRow(46, "2026-11-25T01:13:20Z", "r-4g"), ...allRows];
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await screen.findByText("r-4g.example", undefined, T);
      await waitFor(() => expect(cached()).toEqual({ ids: ["r-10h", "r-10g", "r-10f", "r-10e", "r-10d", "r-10c", "r-10b", "r-10", "r-9", "r-8", "r-7", "r-6", "r-5", "r-4b", "r-4c", "r-4d", "r-4e", "r-4f", "r-4g"], pages: 4, next: null }), T);

      // Step 6 (checkpoint revalidation on merged page 0): late-ingested r-5b (01:14:40) arrives between
      // r-6 (01:14:50) and r-5 (01:13:50); advancing window start past 01:14:00Z prunes r-5/r-4b..r-4g and recovers r-5b.
      allRows = [makeRow(11, "2026-11-25T01:29:10Z"), makeRow(51, "2026-11-25T01:14:40Z", "r-5b"), ...allRows];
      vi.setSystemTime(new Date("2026-11-25T01:29:00Z"));
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await screen.findByText("r-11.example", undefined, T);
      await waitFor(() => expect(cached()).toEqual({ ids: ["r-11", "r-10h", "r-10g", "r-10f", "r-10e", "r-10d", "r-10c", "r-10b", "r-10", "r-9", "r-8", "r-7", "r-6", "r-5b"], pages: 2, next: null }), T);
      expect(screen.getByText("r-5b.example")).toBeInTheDocument();
      expect(screen.queryByText("r-5.example")).toBeNull();

      // Step 7 (failed reconnect + Retry): pending authoritative resync survives the failure so Retry
      // authoritatively recovers a new head row (r-12) and a missed interior row (r-7b) while keeping depth.
      failHead = "reconnect busy";
      act(() => resync(queryClient));
      const resyncErr = await screen.findByTestId("refetch-error", undefined, T);
      expect(resyncErr).toHaveTextContent("reconnect busy");
      failHead = null;
      allRows = [makeRow(12, "2026-11-25T01:29:40Z"), makeRow(71, "2026-11-25T01:15:05Z", "r-7b"), ...allRows];
      await user.click(within(resyncErr).getByRole("button", { name: /Retry/ }));
      await screen.findByText("r-12.example", undefined, T);
      await screen.findByText("r-7b.example", undefined, T);
      await waitFor(() => expect(screen.queryByTestId("refetch-error")).toBeNull(), T);
      expect(cached().ids).toEqual(["r-12", "r-11", "r-10h", "r-10g", "r-10f", "r-10e", "r-10d", "r-10c", "r-10b", "r-10", "r-9", "r-8", "r-7", "r-7b", "r-6", "r-5b"]);
      expect(cached().next).toBeNull();
    }));

  it("clears a failed focus refresh when reconnect returns identical cached pages", async ({ onTestFinished }) => {
    onTestFinished(() => focusManager.setFocused(undefined));
    const row = (id: string, age: number) => makeLogRow(id, new Date(Date.now() - age).toISOString());
    const first = { items: [row("newer", 2000)], next_cursor: "previous" };
    const last = { items: [row("older", 4000)], next_cursor: null };
    let fail = false;
    const { calls } = mockApi([{
      method: "GET", path: "/logs",
      body: (c: Call) => {
        if (fail) return reply(503, { error: { code: "unavailable", message: "head temporarily unavailable" } });
        return c.query.has("cursor") ? last : first;
      },
    }]);
    const queryClient = makeQueryClient({ retry: false });
    const key = ["logs", {}, "24h"];
    queryClient.setQueryData(key, { pages: [first, last], pageParams: [undefined, "previous"] });
    renderApp("/queries?range=24h", { queryClient });
    await screen.findByText("older.example", undefined, T);
    const query = queryClient.getQueryCache().find({ queryKey: key, exact: true })!;
    await waitFor(() => expect(query.state.fetchStatus).toBe("idle"), T);

    fail = true;
    act(() => {
      void queryClient.invalidateQueries({ queryKey: key, refetchType: "none" });
      focusManager.setFocused(false);
      focusManager.setFocused(true);
    });
    expect(await screen.findByTestId("refetch-error", undefined, T)).toHaveTextContent("head temporarily unavailable");

    const previous = query.state.data;
    const updates = query.state.dataUpdateCount;
    const before = calls.length;
    fail = false;
    act(() => resync(queryClient));
    await waitFor(() => expect(query.state.dataUpdateCount).toBe(updates + 1), T);
    expect(gets(calls.slice(before), "/logs").map((c) => c.query.get("cursor"))).toEqual([null, "previous"]);
    expect(query.state.data).toBe(previous);
    await waitFor(() => expect(screen.queryByTestId("refetch-error")).toBeNull());
  });

  it("keeps terminal-tail boundary tracking across successful changed-head and same-head reconnects", () =>
    withFakeClock("2026-11-25T01:15:00Z", async () => {
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      const makeRow = (n: number, tsIso: string, id = `rc-${n}`): Rec => makeLogRow(id, tsIso, { seq: n });
      let allRows: Rec[] = [
        makeRow(6, "2026-11-25T01:14:00Z"),
        makeRow(5, "2026-11-25T01:13:00Z"),
        makeRow(4, "2026-11-25T01:12:00Z"),
        makeRow(3, "2026-11-25T01:02:00Z"),
      ];
      mockPagedLogs(() => allRows, { pageSize: () => 2 });
      const { queryClient } = renderApp("/queries?range=15m&tz=utc");
      await screen.findByText("rc-6.example", undefined, T);
      await user.click(screen.getByRole("button", { name: "Load older records" }));
      await screen.findByText("rc-3.example", undefined, T);

      const cached = () => {
        const { ids, pageParams, next } = cachedLogPages(queryClient);
        return { ids, pageParams, next };
      };

      // Age out rc-3 (01:02Z) to enter terminal-tail tracking on the live Query instance.
      vi.setSystemTime(new Date("2026-11-25T01:20:00Z"));
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await waitFor(() => expect(cached()).toEqual({ ids: ["rc-6", "rc-5", "rc-4"], pageParams: [undefined, "rc-5"], next: null }), T);

      // Successful changed-head reconnect (rc-7 arrives, replacing pages[0] and shifting page 2's
      // cursor from "rc-5" to "rc-6"): terminal-tail tracking must survive on the Query instance.
      allRows = [makeRow(7, "2026-11-25T01:20:20Z"), ...allRows];
      act(() => resync(queryClient));
      await screen.findByText("rc-7.example", undefined, T);
      await waitFor(() => expect(cached()).toEqual({ ids: ["rc-7", "rc-6", "rc-5", "rc-4"], pageParams: [undefined, "rc-6"], next: null }), T);

      // Late in-window rc-4b arrives below rc-4: next poll re-reads current last cursor "rc-6" and
      // restores next_cursor "rc-4", then Load older exhausts "rc-4".
      allRows = [makeRow(41, "2026-11-25T01:11:30Z", "rc-4b"), ...allRows];
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await waitFor(() => expect(cached()).toEqual({ ids: ["rc-7", "rc-6", "rc-5", "rc-4"], pageParams: [undefined, "rc-6"], next: "rc-4" }), T);
      await user.click(screen.getByRole("button", { name: "Load older records" }));
      await screen.findByText("rc-4b.example", undefined, T);
      expect(cached()).toEqual({ ids: ["rc-7", "rc-6", "rc-5", "rc-4", "rc-4b"], pageParams: [undefined, "rc-6", "rc-4"], next: null });

      // Successful same-head reconnect keeps page 0 equal and preserves terminal-tail tracking so a
      // subsequent late rc-4c is surfaced via cursor "rc-4".
      act(() => resync(queryClient));
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      allRows = [makeRow(42, "2026-11-25T01:11:20Z", "rc-4c"), ...allRows];
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await screen.findByText("rc-4c.example", undefined, T);
      await waitFor(() => expect(cached()).toEqual({ ids: ["rc-7", "rc-6", "rc-5", "rc-4", "rc-4b", "rc-4c"], pageParams: [undefined, "rc-6", "rc-4"], next: null }), T);
    }));

  it("preserves collapsed merged depth on ordinary resync and resets cleanly on true core replacement", () =>
    withFakeClock("2026-11-25T01:20:00Z", async () => {
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      const row = (n: number, ts: string, id = `m-${n}`): Rec => makeLogRow(id, ts, { seq: n });
      let rowsOnCore: Rec[] = [
        row(4, "2026-11-25T01:18:50Z"),
        row(3, "2026-11-25T01:15:50Z"),
        row(2, "2026-11-25T01:07:50Z"),
        row(1, "2026-11-25T01:06:50Z"),
      ];
      mockPagedLogs(() => rowsOnCore, { pageSize: () => 2 });
      const { queryClient } = renderApp("/queries?range=15m&tz=utc");
      await screen.findByText("m-4.example", undefined, T);
      await user.click(screen.getByRole("button", { name: "Load older records" }));
      await screen.findByText("m-1.example", undefined, T);

      // Merge three overlapping head refreshes onto page 0 (m-7..m-3), then expire page 1 (m-2, m-1)
      // so an empty boundary leaves 1 merged cache page (5 rows > pageSize 2) with a revisit checkpoint.
      for (const [n, ts] of [[5, "2026-11-25T01:20:10Z"], [6, "2026-11-25T01:20:40Z"], [7, "2026-11-25T01:21:10Z"]] as const) {
        rowsOnCore = [row(n, ts), ...rowsOnCore];
        await act(() => vi.advanceTimersByTimeAsync(31_000));
        await screen.findByText(`m-${n}.example`, undefined, T);
      }
      vi.setSystemTime(new Date("2026-11-25T01:23:30Z"));
      await act(() => vi.advanceTimersByTimeAsync(31_000));
      await waitFor(() => expect(cachedLogPages(queryClient).ids).toEqual(["m-7", "m-6", "m-5", "m-4", "m-3"]), T);
      expect(cachedLogPages(queryClient).pages).toBe(1);

      // 1. Ordinary reconnect (resync with replaced=false): even with a stale pre-reconnect head read
      // still in flight, resync aborts it, authoritatively recovers missed head m-8 AND missed interior
      // row m-5b while preserving m-7..m-3, and restores next_cursor "m-3" so Load older reaches m-2b.
      let releaseStale: (() => void) | undefined;
      let holdNextHead = true;
      mockApi([
        {
          method: "GET",
          path: "/logs",
          body: (c: Call) => {
            const evalPage = () => {
              const fromMs = c.query.get("from") ? Date.parse(c.query.get("from")!) : 0;
              const inRange = [...rowsOnCore]
                .filter((r) => Date.parse(String(r.ts)) >= fromMs)
                .sort((a, b) => Date.parse(String(b.ts)) - Date.parse(String(a.ts)));
              const cursor = c.query.get("cursor");
              const start = cursor ? inRange.findIndex((r) => r.id === cursor) + 1 : 0;
              const slice = inRange.slice(start, start + 2);
              return { items: slice, next_cursor: start + 2 < inRange.length ? String(slice.at(-1)!.id) : null };
            };
            if (holdNextHead && !c.query.get("cursor")) {
              holdNextHead = false;
              const staleSnapshot = { items: [row(7, "2026-11-25T01:21:10Z"), row(6, "2026-11-25T01:20:40Z")], next_cursor: "m-6" };
              return new Promise((resolve) => {
                releaseStale = () => resolve(staleSnapshot);
              });
            }
            return evalPage();
          },
        },
      ]);
      wakeLogs(queryClient, "focus");
      await waitFor(() => expect(releaseStale).toBeDefined(), T);
      rowsOnCore = [
        row(8, "2026-11-25T01:24:05Z"),
        row(51, "2026-11-25T01:20:25Z", "m-5b"),
        row(21, "2026-11-25T01:14:00Z", "m-2b"),
        row(22, "2026-11-25T01:13:30Z", "m-2c"),
        ...rowsOnCore,
      ];
      act(() => resync(queryClient));
      await screen.findByText("m-8.example", undefined, T);
      await screen.findByText("m-5b.example", undefined, T);
      // Settling the aborted pre-reconnect response must not overwrite post-reconnect state.
      act(() => releaseStale?.());
      await waitFor(() => expect(cachedLogPages(queryClient).ids).toEqual(["m-8", "m-7", "m-6", "m-5b", "m-5", "m-4", "m-3", "m-2b"]), T);
      expect(cachedLogPages(queryClient).next).toBe("m-2b");
      expect(screen.getByText("m-4.example")).toBeInTheDocument();
      expect(screen.getByText("m-3.example")).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: "Load older records" }));
      await screen.findByText("m-2c.example", undefined, T);
      expect(cachedLogPages(queryClient).ids).toEqual(["m-8", "m-7", "m-6", "m-5b", "m-5", "m-4", "m-3", "m-2b", "m-2c"]);

      // 2. True core dataset replacement (resync with replaced=true) that fails on its first read:
      // previous-dataset rows are immediately discarded while replacement is pending and failed (Decision 0240),
      // Retry commits only the replacement's first page (no old m-6..m-3), then lifts the fence for Load older.
      rowsOnCore = [
        row(8, "2026-11-25T01:24:05Z"),
        row(7, "2026-11-25T01:20:20Z"),
        row(90, "2026-11-25T01:19:00Z", "backup-old"),
      ];
      let rejectReplacement: (() => void) | undefined;
      mockApi([
        {
          method: "GET",
          path: "/logs",
          body: (c: Call) => {
            if (rejectReplacement === undefined) {
              return new Promise((resolve) => {
                rejectReplacement = () => resolve(reply(503, { error: { code: "unavailable", message: "backup restoring" } }));
              });
            }
            const fromMs = c.query.get("from") ? Date.parse(c.query.get("from")!) : 0;
            const inRange = [...rowsOnCore]
              .filter((r) => Date.parse(String(r.ts)) >= fromMs)
              .sort((a, b) => Date.parse(String(b.ts)) - Date.parse(String(a.ts)));
            const cursor = c.query.get("cursor");
            const start = cursor ? inRange.findIndex((r) => r.id === cursor) + 1 : 0;
            const slice = inRange.slice(start, start + 2);
            return { items: slice, next_cursor: start + 2 < inRange.length ? String(slice.at(-1)!.id) : null };
          },
        },
      ]);
      act(() => resync(queryClient, true));
      // While the first replacement read is pending, old-dataset rows are already gone and Loading is shown.
      await waitFor(() => expect(screen.getByRole("status", { name: "Loading" })).toBeInTheDocument(), T);
      expect(screen.queryByText("m-8.example")).toBeNull();
      expect(screen.queryByText("m-6.example")).toBeNull();
      expect(screen.queryByRole("button", { name: "Load older records" })).toBeNull();
      // Once that read fails, ErrorState with Retry replaces Loading and old rows remain discarded.
      act(() => rejectReplacement?.());
      const replaceErr = await screen.findByTestId("error-state", undefined, T);
      expect(replaceErr).toHaveTextContent("backup restoring");
      expect(screen.queryByText("m-8.example")).toBeNull();
      expect(screen.queryByText("m-6.example")).toBeNull();
      expect(screen.queryByText("m-3.example")).toBeNull();
      expect(screen.queryByRole("button", { name: "Load older records" })).toBeNull();
      await user.click(within(replaceErr).getByRole("button", { name: /Retry/ }));
      await waitFor(() => expect(cachedLogPages(queryClient).ids).toEqual(["m-8", "m-7"]), T);
      expect(cachedLogPages(queryClient).next).toBe("m-7");
      expect(screen.queryByText("m-6.example")).toBeNull();
      expect(screen.queryByText("m-3.example")).toBeNull();
      await user.click(screen.getByRole("button", { name: "Load older records" }));
      await screen.findByText("backup-old.example", undefined, T);
      expect(cachedLogPages(queryClient).ids).toEqual(["m-8", "m-7", "backup-old"]);
    }));

  it("shows visible recovery status on a capped reconnect and clears it once delayed continuation finishes", () =>
    withFakeClock("2026-11-25T01:25:00Z", async () => {
      const user = userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) });
      let rowsOnCore = Array.from({ length: 24 }, (_, i) => {
        const n = 24 - i;
        return makeLogRow(`r-${n}`, new Date(Date.parse("2026-11-25T01:24:00Z") - i * 10_000).toISOString(), { seq: n });
      });
      mockPagedLogs(() => rowsOnCore, { pageSize: () => 2 });
      const { queryClient } = renderApp("/queries?range=1h&tz=utc");
      await screen.findByText("r-24.example", undefined, T);
      for (let i = 1; i < 10; i++) {
        await user.click(screen.getByRole("button", { name: "Load older records" }));
        await waitFor(() => expect(cachedLogPages(queryClient).ids).toHaveLength((i + 1) * 2), T);
      }
      // Inject a deep missed row past the 8-boundary-page cap, then trigger ordinary reconnect resync.
      rowsOnCore = [
        ...rowsOnCore.slice(0, 19),
        makeLogRow("r-deep-missed", new Date(Date.parse("2026-11-25T01:24:00Z") - 185_000).toISOString(), { seq: 99 }),
        ...rowsOnCore.slice(19),
      ];
      act(() => resync(queryClient));
      expect(await screen.findByTestId("resync-pending", undefined, T)).toHaveTextContent(/Refreshing older loaded records after reconnect/);
      // Advance past the delayed continuation gap: second pass finishes recovery and clears the status note.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2_100);
      });
      await screen.findByText("r-deep-missed.example", undefined, T);
      await waitFor(() => expect(screen.queryByTestId("resync-pending")).toBeNull(), T);
    }));

  it("completes reconnect on pinned and paused query-log routes when Load older is clicked before busy render without polling or dropping bounds", () =>
    withFakeClock("2026-11-25T01:25:00Z", async () => {
      const user = userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) });
      const baseMs = Date.parse("2026-11-25T01:24:00Z");
      const buildRows = () =>
        Array.from({ length: 6 }, (_, i) => {
          const n = 6 - i;
          return makeLogRow(`q-${n}`, new Date(baseMs - i * 10_000).toISOString(), { seq: n });
        });

      // 1. Pinned route (/queries?from=...&to=...): Load older clicked immediately after resync.
      let pinnedRows = buildRows();
      const pinned = mockPagedLogs(() => pinnedRows, { pageSize: () => 2 });
      const pinnedUrl = "/queries?from=2026-11-25T01:00:00Z&to=2026-11-25T01:25:00Z&tz=utc";
      const r1 = renderApp(pinnedUrl);
      await screen.findByText("q-6.example", undefined, T);
      await user.click(screen.getByRole("button", { name: "Load older records" }));
      await screen.findByText("q-3.example", undefined, T);

      const pinnedBefore = pinned.reads().length;
      pinnedRows = [
        ...pinnedRows.slice(0, 2),
        makeLogRow("q-pinned-missed", new Date(baseMs - 15_000).toISOString(), { seq: 99 }),
        ...pinnedRows.slice(2),
      ];
      const pinnedOlder = screen.getByRole("button", { name: "Load older records" });
      act(() => {
        resync(r1.queryClient);
        pinnedOlder.click();
      });
      await screen.findByText("q-pinned-missed.example", undefined, T);
      await screen.findByText("q-1.example", undefined, T);
      const pinnedAfter = pinned.reads().slice(pinnedBefore);
      expect(pinnedAfter.length).toBeGreaterThanOrEqual(2);
      for (const call of pinnedAfter) {
        expect(call.query.get("from")).toBe("2026-11-25T01:00:00Z");
        expect(call.query.get("to")).toBe("2026-11-25T01:25:00Z");
      }
      // Pinned route must not start live polling after reconnect settles.
      const pinnedCountAfterSettle = pinned.reads().length;
      await act(() => vi.advanceTimersByTimeAsync(20_000));
      expect(pinned.reads()).toHaveLength(pinnedCountAfterSettle);
      r1.unmount();

      // 2. Paused route (/queries?range=1h -> click Live -> Paused): same immediate Load older collision.
      let pausedRows = buildRows();
      const paused = mockPagedLogs(() => pausedRows, { pageSize: () => 2 });
      const r2 = renderApp("/queries?range=1h&tz=utc");
      await screen.findByText("q-6.example", undefined, T);
      await user.click(screen.getByRole("button", { name: "Live" }));
      await screen.findByRole("button", { name: "Paused" }, T);
      await waitFor(() => expect(paused.reads().at(-1)!.query.get("to")).not.toBeNull(), T);
      const frozenFrom = paused.reads().at(-1)!.query.get("from");
      const frozenTo = paused.reads().at(-1)!.query.get("to");

      await user.click(screen.getByRole("button", { name: "Load older records" }));
      await screen.findByText("q-3.example", undefined, T);

      const pausedBefore = paused.reads().length;
      pausedRows = [
        ...pausedRows.slice(0, 2),
        makeLogRow("q-paused-missed", new Date(baseMs - 15_000).toISOString(), { seq: 99 }),
        ...pausedRows.slice(2),
      ];
      const pausedOlder = screen.getByRole("button", { name: "Load older records" });
      act(() => {
        resync(r2.queryClient);
        pausedOlder.click();
      });
      await screen.findByText("q-paused-missed.example", undefined, T);
      await screen.findByText("q-1.example", undefined, T);
      const pausedAfter = paused.reads().slice(pausedBefore);
      expect(pausedAfter.length).toBeGreaterThanOrEqual(2);
      for (const call of pausedAfter) {
        expect(call.query.get("from")).toBe(frozenFrom);
        expect(call.query.get("to")).toBe(frozenTo);
      }
      // Paused route stays paused with zero polling after reconnect completes.
      expect(screen.getByRole("button", { name: "Paused" })).toBeInTheDocument();
      const pausedCountAfterSettle = paused.reads().length;
      await act(() => vi.advanceTimersByTimeAsync(20_000));
      expect(paused.reads()).toHaveLength(pausedCountAfterSettle);
      r2.unmount();
    }));

  it("does not strand reconnect on a pinned query log after 4 Load older collisions, 1 failure, and manual Retry", async () => {
    const user = userEvent.setup();
    const baseMs = Date.parse("2026-11-25T01:24:00Z");
    let rows = Array.from({ length: 18 }, (_, i) => {
      const n = 18 - i;
      return makeLogRow(`c-${n}`, new Date(baseMs - i * 10_000).toISOString(), { seq: n });
    });
    let holdHead: (() => void) | undefined;
    let holdArmed = false;
    let failCursor: string | null = null;
    const { reads } = mockPagedLogs(() => rows, {
      pageSize: () => 2,
      fail: (c) => {
        const cur = c.query.get("cursor");
        if (!cur && holdArmed) {
          holdArmed = false;
          return new Promise<undefined>((resolve) => {
            holdHead = () => resolve(undefined);
          });
        }
        if (cur && failCursor === cur) {
          return reply(503, { error: { code: "unavailable", message: "page temporarily unavailable" } });
        }
        return undefined;
      },
    });
    const pinnedUrl = "/queries?from=2026-11-25T01:00:00Z&to=2026-11-25T01:25:00Z&tz=utc";
    const { queryClient } = renderApp(pinnedUrl);
    await screen.findByText("c-18.example", undefined, T);
    await user.click(screen.getByRole("button", { name: "Load older records" }));
    await screen.findByText("c-15.example", undefined, T);

    const beforeReconnect = reads().length;
    rows = [
      ...rows.slice(0, 2),
      makeLogRow("c-missed-after-4", new Date(baseMs - 15_000).toISOString(), { seq: 99 }),
      ...rows.slice(2),
    ];
    holdArmed = true;
    act(() => resync(queryClient));
    for (let collision = 0; collision < 4; collision++) {
      await waitFor(() => expect(holdHead).toBeDefined(), T);
      const release = holdHead!;
      holdHead = undefined;
      holdArmed = true;
      await user.click(screen.getByRole("button", { name: "Load older records" }));
      await waitFor(() => expect(cachedLogPages(queryClient).ids).toHaveLength((collision + 3) * 2), T);
      act(() => release());
    }
    // 5th collision fails Load older while resync head is held; releasing head must surface error without spinning.
    await waitFor(() => expect(holdHead).toBeDefined(), T);
    const releaseLast = holdHead!;
    holdHead = undefined;
    failCursor = cachedLogPages(queryClient).ids.at(-1)!;
    await user.click(screen.getByRole("button", { name: "Load older records" }));
    const errBanner = await screen.findByRole("alert", undefined, T);
    expect(errBanner).toHaveTextContent("page temporarily unavailable");
    act(() => releaseLast());

    // Manual Retry of Load older succeeds -> reconnect auto-resumes once idle and recovers missed row.
    failCursor = null;
    await user.click(within(errBanner).getByRole("button", { name: /Retry/ }));
    await screen.findByText("c-missed-after-4.example", undefined, T);
    for (const call of reads().slice(beforeReconnect)) {
      expect(call.query.get("from")).toBe("2026-11-25T01:00:00Z");
      expect(call.query.get("to")).toBe("2026-11-25T01:25:00Z");
    }
  });

  it("finishes a moving-head capped reconnect promptly on a live query log while pruning aged-out tail rows", () =>
    withFakeClock("2026-11-25T01:25:00Z", async () => {
      const user = userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) });
      // 20 rows spanning 00:25:02Z..01:24:00Z so oldest rows age out once the live window moves forward by 10s.
      let rowsOnCore = Array.from({ length: 20 }, (_, i) => {
        const n = 20 - i;
        const ts =
          i >= 18
            ? new Date(Date.parse("2026-11-25T00:25:02Z") + (19 - i) * 2_000).toISOString()
            : new Date(Date.parse("2026-11-25T01:24:00Z") - i * 10_000).toISOString();
        return makeLogRow(`live-r-${n}`, ts, { seq: n });
      });
      mockPagedLogs(() => rowsOnCore, { pageSize: () => 2 });
      const { queryClient } = renderApp("/queries?range=1h&tz=utc");
      await screen.findByText("live-r-20.example", undefined, T);
      for (let i = 1; i < 10; i++) {
        await user.click(screen.getByRole("button", { name: "Load older records" }));
        await waitFor(() => expect(cachedLogPages(queryClient).ids).toHaveLength((i + 1) * 2), T);
      }
      expect(screen.getByText("live-r-1.example")).toBeInTheDocument();

      // Inject a deep missed row past pass 1's 8-page cap, then start reconnect.
      rowsOnCore = [
        ...rowsOnCore.slice(0, 17),
        makeLogRow("live-r-deep", new Date(Date.parse("2026-11-25T01:20:55Z")).toISOString(), { seq: 99 }),
        ...rowsOnCore.slice(17),
      ];
      act(() => resync(queryClient));
      expect(await screen.findByTestId("resync-pending", undefined, T)).toBeInTheDocument();

      // New full head page arrives AND clock advances 10s (expiring live-r-1 and live-r-2 from the 1h window)
      // right before the prompt continuation pass fires.
      rowsOnCore = [
        makeLogRow("live-head-new-2", "2026-11-25T01:25:08Z", { seq: 202 }),
        makeLogRow("live-head-new-1", "2026-11-25T01:25:06Z", { seq: 201 }),
        ...rowsOnCore,
      ];
      vi.setSystemTime(Date.now() + 10_000);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(200);
      });
      await screen.findByText("live-head-new-2.example", undefined, T);
      await screen.findByText("live-r-deep.example", undefined, T);
      await waitFor(() => expect(screen.queryByTestId("resync-pending")).toBeNull(), T);
      expect(screen.queryByText("live-r-1.example")).toBeNull();
      expect(screen.queryByText("live-r-2.example")).toBeNull();
    }));

  it("recovers a concurrent interior insert after two new head pages between reconnect passes on a routed query log and stays quiet once fresh", () =>
    withFakeClock("2026-11-25T01:25:00Z", async () => {
      const user = userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) });
      const baseMs = Date.parse("2026-11-25T01:24:00Z");
      let rowsOnCore = Array.from({ length: 24 }, (_, i) => {
        const n = 24 - i;
        return makeLogRow(`q-${n}`, new Date(baseMs - i * 10_000).toISOString(), { seq: n });
      });
      const { reads } = mockPagedLogs(() => rowsOnCore, { pageSize: () => 2 });
      const pinnedUrl = "/queries?from=2026-11-25T01:00:00Z&to=2026-11-25T01:25:00Z&tz=utc";
      const { queryClient } = renderApp(pinnedUrl);
      await screen.findByText("q-24.example", undefined, T);
      for (let i = 1; i < 12; i++) {
        await user.click(screen.getByRole("button", { name: "Load older records" }));
        await waitFor(() => expect(cachedLogPages(queryClient).ids).toHaveLength((i + 1) * 2), T);
      }

      // Start reconnect (Pass 1 scans pages 0..8 = q-24..q-7, 9 requests).
      const beforeReconnect = reads().length;
      act(() => resync(queryClient));
      expect(await screen.findByTestId("resync-pending", undefined, T)).toBeInTheDocument();

      // Between Pass 1 and Pass 2: 2 new full head pages + concurrent interior insert into already-scanned page 2
      // + concurrent insert into not-yet-processed tail page 10.
      rowsOnCore = [
        makeLogRow("q-head-4", "2026-11-25T01:24:40Z", { seq: 104 }),
        makeLogRow("q-head-3", "2026-11-25T01:24:30Z", { seq: 103 }),
        makeLogRow("q-head-2", "2026-11-25T01:24:20Z", { seq: 102 }),
        makeLogRow("q-head-1", "2026-11-25T01:24:10Z", { seq: 101 }),
        ...rowsOnCore.slice(0, 4),
        makeLogRow("q-interior-scanned", new Date(baseMs - 35_000).toISOString(), { seq: 150 }),
        ...rowsOnCore.slice(4, 20),
        makeLogRow("q-interior-tail", new Date(baseMs - 195_000).toISOString(), { seq: 151 }),
        ...rowsOnCore.slice(20),
      ];

      for (let step = 0; step < 8 && screen.queryByTestId("resync-pending"); step++) {
        await act(async () => {
          await vi.advanceTimersByTimeAsync(200);
        });
      }
      await waitFor(() => expect(screen.queryByTestId("resync-pending")).toBeNull(), T);
      expect(await screen.findByText("q-head-4.example", undefined, T)).toBeInTheDocument();
      expect(await screen.findByText("q-interior-scanned.example", undefined, T)).toBeInTheDocument();
      expect(await screen.findByText("q-interior-tail.example", undefined, T)).toBeInTheDocument();
      // Every request honored frozen pinned bounds.
      for (const call of reads().slice(beforeReconnect)) {
        expect(call.query.get("from")).toBe("2026-11-25T01:00:00Z");
        expect(call.query.get("to")).toBe("2026-11-25T01:25:00Z");
      }
      // Quiet period after completion triggers zero idle polling on the pinned route.
      const callsAfterFresh = reads().length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(10_000);
      });
      expect(reads()).toHaveLength(callsAfterFresh);
    }));

  it("says when a reconnect reused older pages, and re-checks them on request", () =>
    withFakeClock("2026-11-25T01:25:00Z", async () => {
      const user = userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) });
      const baseMs = Date.parse("2026-11-25T01:24:00Z");
      let rowsOnCore = Array.from({ length: 24 }, (_, i) => makeLogRow(`u-${24 - i}`, new Date(baseMs - i * 10_000).toISOString(), { seq: 24 - i }));
      const { reads } = mockPagedLogs(() => rowsOnCore, { pageSize: () => 2 });
      const { queryClient } = renderApp("/queries?from=2026-11-25T01:00:00Z&to=2026-11-25T01:25:00Z&tz=utc");
      await screen.findByText("u-24.example", undefined, T);
      for (let i = 1; i < 10; i++) {
        await user.click(screen.getByRole("button", { name: "Load older records" }));
        await waitFor(() => expect(cachedLogPages(queryClient).ids).toHaveLength((i + 1) * 2), T);
      }
      expect(screen.queryByTestId("older-unchecked")).toBeNull();
      // Pass 1 reads the first page and 8 more; then a late record lands in the third page, under an
      // unchanged first page, before pass 2.
      const beforeReconnect = reads().length;
      act(() => resync(queryClient));
      await waitFor(() => expect(reads().length).toBe(beforeReconnect + 9), T);
      rowsOnCore = [...rowsOnCore.slice(0, 5), makeLogRow("u-late", new Date(baseMs - 45_000).toISOString(), { seq: 150 }), ...rowsOnCore.slice(5)];
      for (let step = 0; step < 8 && screen.queryByTestId("resync-pending"); step++) {
        await act(async () => {
          await vi.advanceTimersByTimeAsync(200);
        });
      }
      await waitFor(() => expect(screen.queryByTestId("resync-pending")).toBeNull(), T);
      expect(await screen.findByTestId("older-unchecked", undefined, T)).toHaveTextContent(/older loaded records may be missing/);
      expect(screen.queryByText("u-late.example")).toBeNull();

      await user.click(screen.getByRole("button", { name: "Re-check loaded pages" }));
      for (let step = 0; step < 8 && !screen.queryByText("u-late.example"); step++) {
        await act(async () => {
          await vi.advanceTimersByTimeAsync(200);
        });
      }
      expect(await screen.findByText("u-late.example", undefined, T)).toBeInTheDocument();
      await waitFor(() => expect(screen.queryByTestId("resync-pending")).toBeNull(), T);
      expect(screen.queryByTestId("older-unchecked")).toBeNull();
      expect(cachedLogPages(queryClient).ids).toContain("u-5");
    }));
});

describe("a record (GET logs/{id})", () => {
  it("opens over the list with the record in the URL, and says first what was decided and why", async () => {
    const user = userEvent.setup();
    mockApi();
    const { router } = renderApp("/queries");
    const sheet = await openRecord(user, "ads.example");
    expect(router.state.location.search.record).toBe(recordId(2));
    const verdict = (await within(sheet).findByText(/The block bundle b1 matched on the entry ads\.example/, undefined, T)).closest("[data-slot=verdict]") as HTMLElement;
    expect(verdict).toHaveAttribute("data-decision", "block");
    expect(verdict).toHaveTextContent("Blocked");
    expect(verdict).toHaveTextContent("and the profile p1 uses that bundle, so the query was blocked.");
    // What decided, as links to the objects.
    const at = within(sheet).getByRole("heading", { name: "At the time" }).closest("section") as HTMLElement;
    expect(within(at).getByRole("link", { name: "Bundle: b1" })).toHaveAttribute("href", "/bundles/b1");
    expect(within(at).getByRole("link", { name: "Profile: p1" })).toHaveAttribute("href", "/profiles/p1");
    expect(within(at).getByRole("link", { name: "Device: tablet" })).toHaveAttribute("href", "/devices/tablet");
    expect(within(at).getByText("step 3 · b1 · subs")).toBeInTheDocument();
    // The actions on the name, and how a temporary allow is made.
    expect(within(sheet).getByRole("button", { name: /Allow permanently/ })).toBeEnabled();
    expect(within(sheet).getByRole("link", { name: "Temporary allows" })).toHaveAttribute("href", "/temporary-allows");
    expect(within(sheet).getByRole("link", { name: /Open as a page/ })).toHaveAttribute("href", `/queries/${recordId(2)}`);
    await user.keyboard("{Escape}");
    await waitFor(() => expect(router.state.location.search.record).toBeUndefined(), T);
  });

  it("is a page of its own at its address", async () => {
    mockApi();
    renderApp(`/queries/${recordId(2)}`);
    expect(await screen.findByRole("heading", { level: 1, name: "Query record" }, T)).toBeInTheDocument();
    expect(await screen.findByText(/The block bundle b1 matched/, undefined, T)).toBeInTheDocument();
    expect(within(screen.getByRole("navigation", { name: "Breadcrumb" })).getByRole("link", { name: "Queries" })).toHaveAttribute("href", "/queries");
  });

  it("asks the deciding bundle about the name with today's lists, apart from the record", async () => {
    const user = userEvent.setup();
    let outcome: unknown = "none";
    const { calls } = mockApi([
      {
        method: "GET",
        path: "/bundles/b1/explain",
        body: () => ({ bundle: "b1", name: "ads.example", outcome, step: null, feed_runs: {}, matches: outcome === "block" ? [{ feed: "f-sec", rule: "||ads.example^", line: 3, role: "decisive" }] : [] }),
      },
    ]);
    renderApp(`/queries/${recordId(2)}`);
    const today = (await screen.findByRole("heading", { name: /With today's lists/ }, T)).closest("section") as HTMLElement;
    // Nothing is asked until the reader does: the record alone is what happened.
    expect(gets(calls, "/bundles/b1/explain")).toHaveLength(0);
    await user.click(within(today).getByRole("button", { name: "Check b1 now" }));
    expect(await within(today).findByText("With today's lists, no rule of the bundle b1 matches this name.", undefined, T)).toBeInTheDocument();
    expect(Object.fromEntries(gets(calls, "/bundles/b1/explain")[0]!.query)).toEqual({ name: "ads.example", qtype: "A", source_addr: "192.0.2.10" });
    // The record above still says it was blocked.
    expect(screen.getByText(/so the query was blocked/)).toBeInTheDocument();
    outcome = "block";
    await user.click(within(today).getByRole("button", { name: "Check again" }));
    expect(await within(today).findByText("With today's lists, the bundle b1 blocks this name.", undefined, T)).toBeInTheDocument();
    expect(within(today).getByRole("link", { name: "f-sec" })).toHaveAttribute("href", "/feeds/f-sec");
    expect(within(today).getByRole("link", { name: "the bundle's delivery" })).toHaveAttribute("href", "/bundles/b1");
  });

  it("resets With today's lists when navigating directly between cached query records", async () => {
    const user = userEvent.setup();
    const recA = detailOf(2);
    const recB = detailOf(6);
    recB.reason = recA.reason;
    let resolveInFlight: ((v: unknown) => void) | undefined;
    mockApi([
      { method: "GET", path: `/logs/${recordId(2)}`, body: recA },
      { method: "GET", path: `/logs/${recordId(6)}`, body: recB },
      {
        method: "GET",
        path: "/bundles/b1/explain",
        body: (c: Call) => {
          if (c.query.get("name") === "ads.example" && resolveInFlight === undefined) {
            return { bundle: "b1", name: "ads.example", outcome: "block", step: null, feed_runs: {}, matches: [{ feed: "f-sec", rule: "||ads.example^", line: 3, role: "decisive" }] };
          }
          return new Promise((resolve) => {
            resolveInFlight = resolve;
          });
        },
      },
    ]);
    const { queryClient, router } = renderApp(`/queries/${recordId(2)}`);
    // Pre-cache record B so navigating to it renders immediately without passing through LoadingState.
    queryClient.setQueryData(["logs", "item", recordId(6)], recB);
    let today = (await screen.findByRole("heading", { name: /With today's lists/ }, T)).closest("section") as HTMLElement;
    await user.click(within(today).getByRole("button", { name: "Check b1 now" }));
    expect(await within(today).findByText("With today's lists, the bundle b1 blocks this name.", undefined, T)).toBeInTheDocument();
    expect(within(today).getByText("||ads.example^")).toBeInTheDocument();

    // Navigate directly to cached record B: record A's result must not remain shown.
    await act(() => router.navigate({ to: "/queries/$recordId", params: { recordId: recordId(6) } }));
    await screen.findAllByText("malware.example", undefined, T);
    today = screen.getByRole("heading", { name: /With today's lists/ }).closest("section") as HTMLElement;
    expect(within(today).queryByText("With today's lists, the bundle b1 blocks this name.")).toBeNull();
    expect(within(today).queryByText("||ads.example^")).toBeNull();
    expect(within(today).getByRole("button", { name: "Check b1 now" })).toBeInTheDocument();

    // Also ensure an in-flight check on record B cannot leak onto cached record A after navigation.
    await user.click(within(today).getByRole("button", { name: "Check b1 now" }));
    expect(within(today).getByRole("button", { name: "Checking…" })).toBeDisabled();
    await act(() => router.navigate({ to: "/queries/$recordId", params: { recordId: recordId(2) } }));
    await screen.findAllByText("ads.example", undefined, T);
    await act(async () => {
      resolveInFlight?.({ bundle: "b1", name: "malware.example", outcome: "block", step: null, feed_runs: {}, matches: [{ feed: "f-sec", rule: "||malware.example^", line: 9, role: "decisive" }] });
    });
    today = screen.getByRole("heading", { name: /With today's lists/ }).closest("section") as HTMLElement;
    expect(within(today).queryByText("||malware.example^")).toBeNull();
    expect(within(today).getByRole("button", { name: "Check b1 now" })).toBeInTheDocument();

    // Same isolation inside the query log's DetailSheet when switching ?record= between cached records.
    resolveInFlight = undefined;
    await act(() => router.navigate({ to: "/queries", search: { record: recordId(2) } }));
    const sheet = await screen.findByRole("dialog", undefined, T);
    let sheetToday = (await within(sheet).findByRole("heading", { name: /With today's lists/ }, T)).closest("section") as HTMLElement;
    await user.click(within(sheetToday).getByRole("button", { name: "Check b1 now" }));
    expect(await within(sheetToday).findByText("||ads.example^", undefined, T)).toBeInTheDocument();
    await act(() => router.navigate({ to: "/queries", search: { record: recordId(6) } }));
    await within(sheet).findAllByText("malware.example", undefined, T);
    sheetToday = within(sheet).getByRole("heading", { name: /With today's lists/ }).closest("section") as HTMLElement;
    expect(within(sheetToday).queryByText("||ads.example^")).toBeNull();
    expect(within(sheetToday).getByRole("button", { name: "Check b1 now" })).toBeInTheDocument();
  });

  it("for a block of the answer, asks the bundle about what it matched, not about the name asked for", async () => {
    const user = userEvent.setup();
    const blockedAt = (stage: string, value: string | undefined) => {
      const d = detailOf(2);
      d.reason = { ...(d.reason as Rec), stage, value };
      return d;
    };
    let detail = blockedAt("cname", "tracker.cdn.example.");
    const { calls } = mockApi([
      { method: "GET", path: `/logs/${recordId(2)}`, body: () => detail },
      { method: "GET", path: "/bundles/b1/explain", body: (c: Call) => ({ bundle: "b1", name: c.query.get("name"), outcome: "block", step: null, feed_runs: {}, matches: [] }) },
    ]);
    const first = renderApp(`/queries/${recordId(2)}`);
    let today = (await screen.findByRole("heading", { name: /With today's lists/ }, T)).closest("section") as HTMLElement;
    expect(await within(today).findByText(/that is what the bundle matched, not the name asked for/, undefined, T)).toHaveTextContent("Asked about tracker.cdn.example, a name the answer pointed to (CNAME): that is what the bundle matched, not the name asked for.");
    await user.click(within(today).getByRole("button", { name: "Check b1 now" }));
    expect(await within(today).findByText("With today's lists, the bundle b1 blocks this name.", undefined, T)).toBeInTheDocument();
    expect(gets(calls, "/bundles/b1/explain")[0]!.query.get("name")).toBe("tracker.cdn.example");
    first.unmount();
    // An address in the answer is asked about as an address.
    detail = blockedAt("answer_ip", "203.0.113.9");
    const second = renderApp(`/queries/${recordId(2)}`);
    today = (await screen.findByRole("heading", { name: /With today's lists/ }, T)).closest("section") as HTMLElement;
    await user.click(await within(today).findByRole("button", { name: "Check b1 now" }, T));
    expect(await within(today).findByText("With today's lists, the bundle b1 blocks this address.", undefined, T)).toBeInTheDocument();
    expect(gets(calls, "/bundles/b1/explain")[1]!.query.get("name")).toBe("203.0.113.9");
    second.unmount();
    // A record that does not hold what matched: nothing is asked, least of all about another name.
    detail = blockedAt("cname", undefined);
    renderApp(`/queries/${recordId(2)}`);
    today = (await screen.findByRole("heading", { name: /With today's lists/ }, T)).closest("section") as HTMLElement;
    expect(await within(today).findByText(/the record does not hold what that was, so there is nothing to ask the bundle about again/, undefined, T)).toBeInTheDocument();
    expect(within(today).queryByRole("button")).toBeNull();
    expect(gets(calls, "/bundles/b1/explain")).toHaveLength(2);
  });

  it("says a failed check failed, and that an allowed query has no bundle to ask", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "GET", path: "/bundles/b1/explain", status: 500, body: { error: { code: "internal", message: "matcher failed" } } }]);
    const app = renderApp(`/queries/${recordId(2)}`);
    await user.click(await screen.findByRole("button", { name: "Check b1 now" }, T));
    expect(await screen.findByText(/Could not check: matcher failed/, undefined, T)).toBeInTheDocument();
    app.unmount();
    renderApp(`/queries/${recordId(3)}`);
    expect(await screen.findByText(/No bundle decided this query, so there is no bundle to ask again/, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/No rule of the bundles the profile p1 uses matched, so the query was answered normally/)).toBeInTheDocument();
  });

  it("shows the rules that matched with their roles, the replay's decisive step and the self-check", async () => {
    const user = userEvent.setup();
    mockApi();
    renderApp("/queries");
    const sheet = await openRecord(user, "ads.example");
    expect(await within(sheet).findByText("replay: step 3, bundle b1", undefined, T)).toBeInTheDocument();
    const rules = within(sheet).getByRole("heading", { name: "Rules that matched" }).closest("section") as HTMLElement;
    expect(within(rules).getByText("complete")).toBeInTheDocument();
    expect(within(rules).getByText("ok")).toBeInTheDocument();
    expect(within(rules).getByText("Decided")).toBeInTheDocument();
    expect(within(rules).getByText("Also matched")).toBeInTheDocument();
    expect(within(rules).getAllByText("||ads.example^")).toHaveLength(2);
    expect(within(rules).getByRole("link", { name: "f-sec" })).toHaveAttribute("href", "/feeds/f-sec");
    // The reply: the edge's block answer is known from the preview only.
    const reply = within(sheet).getByRole("heading", { name: "Reply the device got" }).closest("section") as HTMLElement;
    expect(within(reply).getByText("preview")).toBeInTheDocument();
    expect(within(reply).getByText("ADDRESS 0.0.0.0")).toBeInTheDocument();
  });

  it("says what cancelled an overridden rule and which versions are gone", async () => {
    const user = userEvent.setup();
    const d = detailOf(2);
    const a = d.attribution as { matches: Rec[] };
    a.matches[1] = { ...a.matches[1], role: "overridden", by: "badfilter" };
    const gone = detailOf(6);
    // Captured from core 826b4d6 when a record named a published config core no longer kept.
    gone.attribution = { state: "unavailable", matches: [], decisive: null, self_check: "skipped", unavailable: [{ bundle: "", head: "55e08a9ba234c287", reason: "the published config is gone" }] };
    mockApi([
      { method: "GET", path: `/logs/${recordId(2)}`, body: d },
      { method: "GET", path: `/logs/${recordId(6)}`, body: gone },
    ]);
    renderApp("/queries");
    let sheet = await openRecord(user, "ads.example");
    expect(await within(sheet).findByText("Overridden", undefined, T)).toBeInTheDocument();
    expect(within(sheet).getByText("by a $badfilter rule")).toBeInTheDocument();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    sheet = await openRecord(user, "malware.example");
    expect(await within(sheet).findByText("unavailable", undefined, T)).toBeInTheDocument();
    expect(within(sheet).getByText("the published config is gone")).toBeInTheDocument();
    expect(within(sheet).getByText("skipped")).toBeInTheDocument();
  });

  it("separates the local rewrite from a stale target with missing upstream provenance", async () => {
    const user = userEvent.setup();
    const d = detailOf(3);
    d.decision = "rewrite";
    d.upstream = { cached: true, stale: true, group: "g", upstream: null, cause: "timeout" };
    mockApi([{ method: "GET", path: `/logs/${recordId(3)}`, body: d }]);
    renderApp("/queries");
    const sheet = await openRecord(user, "www.example.com", 1);
    const source = (await within(sheet).findByText("Answer source", undefined, T)).nextElementSibling;
    expect(source).toHaveTextContent(/Local rewrite.*Target answer.*stale cache.*timeout.*Original upstream unavailable.*group g/);
  });

  it("shows a local resolution failure even when the stored trace has a broken parent", async () => {
    const d = detailOf(3);
    d.decision = "servfail";
    d.upstream = { cached: false, group: "g", upstream: null };
    d.trace = { truncated: false, spans: [
      { id: 0, parent: 0, operation: "resolution", start_us: 0, duration_us: 20, outcome: "timeout" },
    ] };
    mockApi([{ method: "GET", path: `/logs/${recordId(3)}`, body: d }]);
    renderApp(`/queries/${recordId(3)}`);
    expect(await screen.findByText("Timing trace unavailable for this query.", undefined, T)).toBeInTheDocument();
    expect(screen.getByText("Answer source").nextElementSibling).toHaveTextContent("Local SERVFAIL · Resolution failed in group g");
  });

  it("opens and copies the selected overlapping operation with the keyboard", async () => {
    const user = userEvent.setup();
    const d = detailOf(3);
    const provider = { id: 3, parent: 0, operation: "provider", start_us: 5, duration_us: 25, source: "am", outcome: "timeout", role: "nonblocking", fail_mode: "open" };
    d.trace = { truncated: true, spans: [
      { id: 0, operation: "query_filter", start_us: 1, duration_us: 29, outcome: "pass" },
      { id: 1, operation: "resolution", start_us: 4, duration_us: 26, source: "g", outcome: "answer" },
      { id: 2, parent: 1, operation: "upstream_attempt", start_us: 6, duration_us: 20, source: "ns", outcome: "answer" },
      provider,
      { id: 4, operation: "firewall", start_us: 31, duration_us: 8, outcome: "ack_timeout" },
    ] };
    mockApi([{ method: "GET", path: `/logs/${recordId(3)}`, body: d }]);
    renderApp("/queries");
    const sheet = await openRecord(user, "www.example.com", 1);
    const heading = await within(sheet).findByRole("heading", { name: "Request waterfall" }, T);
    const waterfall = within(heading.closest("section")!);
    expect(waterfall.getByText(/Partial trace/)).toBeInTheDocument();
    expect(waterfall.getByRole("button", { name: /^Query filter/ })).toBeInTheDocument();
    expect(waterfall.getByRole("button", { name: /Firewall ack timeout/ })).toBeInTheDocument();
    await user.click(waterfall.getByRole("button", { name: /Collapse Query filter/ }));
    expect(waterfall.queryByRole("button", { name: /Lookup provider/ })).toBeNull();
    await user.click(waterfall.getByRole("button", { name: /Collapse DNS resolution/ }));
    expect(waterfall.queryByRole("button", { name: /compact timeline/i })).toBeNull();
    await user.click(waterfall.getByRole("button", { name: /Expand Query filter/ }));
    expect(waterfall.queryByRole("button", { name: /Upstream attempt/ })).toBeNull();
    const row = waterfall.getByRole("button", { name: "Lookup provider · am Timed out · 25 µs" });
    expect(within(row).getByText("Timed out")).toHaveAttribute("data-timeout");
    row.focus();
    await user.keyboard("{Enter}");
    expect(waterfall.getByText("Start 5 µs · Finish 30 µs · Elapsed 25 µs")).toBeInTheDocument();
    expect(waterfall.getByText(/failure policy lets the query continue/)).toBeInTheDocument();
    const trigger = waterfall.getByRole("button", { name: "View details" });
    await user.tab();
    expect(trigger).toHaveFocus();
    await user.keyboard("{Enter}");
    const viewer = await screen.findByRole("dialog", { name: "Lookup provider details" });
    const copy = within(viewer).getByRole("button", { name: "Copy JSON" });
    copy.focus();
    await user.keyboard("{Enter}");
    expect(JSON.parse(await navigator.clipboard.readText())).toEqual(provider);
    await waitFor(() => expect(within(viewer).getByRole("status")).toHaveTextContent("Copied"));
    await user.keyboard("{Escape}");
    await waitFor(() => expect(trigger).toHaveFocus());
    expect(row).toHaveAttribute("aria-pressed", "true");
  });

  it.each([
    ["primary", "hedge"], ["hedge", "primary"], ["retry", "hedge"], ["hedge", "retry"],
  ])("labels a %s that answered before the %s", async (winningRole, stoppedRole) => {
    const d = detailOf(3);
    const winnerStart = winningRole === "hedge" ? 12 : 1;
    const stoppedStart = winningRole === "hedge" ? 1 : 12;
    d.trace = { truncated: false, spans: [
      { id: 0, operation: "resolution", start_us: 0, duration_us: 32, outcome: "answer" },
      { id: 1, parent: 0, operation: "upstream_attempt", source: "east", role: stoppedRole, start_us: stoppedStart, duration_us: 31 - stoppedStart, outcome: "cancelled" },
      { id: 2, parent: 0, operation: "upstream_attempt", source: "west", role: winningRole, start_us: winnerStart, duration_us: 30 - winnerStart, outcome: "answer" },
      { id: 3, operation: "provider", source: "category", start_us: 0, duration_us: 10, outcome: "clean", role: "nonblocking", cached: false },
    ] };
    mockApi([{ path: `/logs/${recordId(3)}`, body: d }]);
    renderApp(`/queries/${recordId(3)}`);
    const winnerRow = await screen.findByRole("button", { name: /west Answered first/ }, T);
    expect(winnerRow).toHaveAccessibleName(new RegExp(winningRole));
    await userEvent.click(winnerRow);
    expect(screen.getByRole("region", { name: "Selected operation details" })).toHaveTextContent("This resolver supplied the group’s answer. The Edge stopped waiting on east.");
    expect(screen.getByRole("button", { name: /category Clean/ })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /east Stopped/ }));
    expect(screen.getByText(/The Edge stopped waiting when/)).toHaveTextContent("The Edge stopped waiting when west answered.");
    expect(screen.getByText(`Outcome cancelled · ${stoppedRole}`)).toBeInTheDocument();
  });

  it("keeps blocking timeouts visible and separates attempts from different resolutions", async () => {
    const d = detailOf(3);
    d.trace = { truncated: false, spans: [
      { id: 0, operation: "resolution", start_us: 0, duration_us: 25, outcome: "answer" },
      { id: 1, parent: 0, operation: "upstream_attempt", source: "west", role: "hedge", start_us: 10, duration_us: 15, outcome: "answer" },
      { id: 2, operation: "resolution", start_us: 0, duration_us: 30, outcome: "cancelled" },
      { id: 3, parent: 2, operation: "upstream_attempt", source: "east", role: "primary", start_us: 1, duration_us: 29, outcome: "cancelled" },
      { id: 4, operation: "provider", source: "reputation", role: "blocking", fail_mode: "closed", start_us: 0, duration_us: 30, outcome: "timeout" },
    ] };
    mockApi([{ path: `/logs/${recordId(3)}`, body: d }]);
    renderApp(`/queries/${recordId(3)}`);
    await userEvent.click(await screen.findByRole("button", { name: /reputation Timed out · Blocking/ }, T));
    expect(screen.getByText(/failure policy blocks the query/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /west hedge · answer/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /east primary · cancelled/ })).toBeInTheDocument();
  });

  it.each([
    ["missing primary role", null, "hedge", []],
    ["unrecognized role", "other", "hedge", []],
    ["duplicate hedge roles", "hedge", "hedge", []],
    ["no hedge", "primary", "retry", []],
    ["multiple cancellations", "retry", "hedge", ["cancelled"]],
    ["multiple answers", "primary", "hedge", ["answer"]],
  ] as const)("keeps the recorded attempt labels for %s", async (_, stoppedRole, winningRole, otherOutcomes) => {
    const d = detailOf(3);
    d.trace = { truncated: false, spans: [
      { id: 0, operation: "resolution", start_us: 0, duration_us: 30, outcome: "answer" },
      { id: 1, parent: 0, operation: "upstream_attempt", source: "east", role: stoppedRole, start_us: 5, duration_us: 21, outcome: "cancelled" },
      { id: 2, parent: 0, operation: "upstream_attempt", source: "west", role: winningRole, start_us: 10, duration_us: 15, outcome: "answer" },
      ...otherOutcomes.map(outcome => ({ id: 3, parent: 0, operation: "upstream_attempt", source: "north", role: "primary", start_us: 1, duration_us: 3, outcome })),
    ] };
    mockApi([{ path: `/logs/${recordId(3)}`, body: d }]);
    renderApp(`/queries/${recordId(3)}`);
    expect(await screen.findByRole("button", { name: /west .* · answer ·/ }, T)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /east .*cancelled ·/ })).toBeInTheDocument();
  });

  it.each([
    ["partial trace", true, "cancelled", 25],
    ["attempt timed out", false, "timeout", 25],
    ["resolution budget expired", false, "budget_timeout", 25],
    ["unfinished observation", false, "cancelled", 0],
    ["earlier cancellation", false, "cancelled", 5],
  ] as const)("keeps the recorded outcome for a %s", async (_, truncated, outcome, duration) => {
    const d = detailOf(3);
    d.trace = { truncated, spans: [
      { id: 0, operation: "resolution", start_us: 0, duration_us: 30, outcome: "answer" },
      { id: 1, parent: 0, operation: "upstream_attempt", source: "east", role: "primary", start_us: 1, duration_us: duration, outcome },
      { id: 2, parent: 0, operation: "upstream_attempt", source: "west", role: "hedge", start_us: 10, duration_us: 15, outcome: "answer" },
    ] };
    mockApi([{ path: `/logs/${recordId(3)}`, body: d }]);
    renderApp(`/queries/${recordId(3)}`);
    expect(await screen.findByRole("button", { name: /west hedge · answer/ }, T)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Upstream attempt.*east/ })).toHaveTextContent(`primary · ${outcome.replaceAll("_", " ")}`);
  });

  it.each([
    ["udp", "sent", "UDP socket accepted"],
    ["tcp", "sent", "TCP write flushed"],
    ["dot", "sent", "DoT write flushed"],
    ["doh", "http_handoff", "First body frame handed to HTTP"],
    ["udp", "failed", "Send failed"],
    ["tcp", "cancelled", "Delivery cancelled"],
  ])("shows the observed %s delivery boundary for %s", async (proto, outcome, label) => {
    const d = detailOf(3);
    d.proto = proto;
    d.trace = { truncated: false, spans: [], delivery: { start_us: 42, end_us: 84, outcome } };
    mockApi([{ path: `/logs/${recordId(3)}`, body: d }]);
    renderApp(`/queries/${recordId(3)}`);
    const marker = await screen.findByRole("button", { name: new RegExp(label) }, T);
    expect(marker).toHaveAccessibleName(/Elapsed 42 µs · Finished \+84 µs/);
    expect(marker).toHaveTextContent("42 µs");
    expect(marker).toHaveTextContent("+84 µs");
  });

  it("refreshes late Edge and Core timings after opening a query uploaded from an offline Edge", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, now: CAPTURED });
    try {
      const d = detailOf(3);
      d.trace = { truncated: false, spans: [] };
      const path = `/logs/${recordId(3)}`;
      const { calls } = mockApi([{ path, body: () => d }]);
      renderApp(`/queries/${recordId(3)}`);
      await screen.findByText("Edge processing complete", undefined, T);
      const reads = gets(calls, path).length;
      d.trace = { truncated: false, spans: [], delivery: { start_us: 42, end_us: 84, outcome: "sent" } };
      await act(() => vi.advanceTimersByTimeAsync(5100));
      expect(await screen.findByRole("button", { name: "Answer sent by Edge · UDP socket accepted · Elapsed 42 µs · Finished +84 µs" }, T)).toBeInTheDocument();
      expect(screen.queryByRole("heading", { name: "Async lookup waterfall" })).not.toBeInTheDocument();
      const provider = { provider: "reputation", queued_us: 0, shared: false, prior_failures: 0 };
      d.async_waterfall = { truncated: false, spans: [{ ...provider, outcome: "unavailable", start_us: null, end_us: null }] };
      await act(() => vi.advanceTimersByTimeAsync(5100));
      expect(screen.getByRole("button", { name: /reputation.*Timing unavailable/ })).toBeInTheDocument();
      d.async_waterfall = { truncated: false, spans: [{ ...provider, outcome: "clean", start_us: 0, end_us: 85 }] };
      await act(() => vi.advanceTimersByTimeAsync(5100));
      expect(await screen.findByRole("button", { name: /reputation.*clean.*85 µs provider lookup/ }, T)).toBeInTheDocument();
      await act(() => vi.advanceTimersByTimeAsync(60_000));
      expect(gets(calls, path)).toHaveLength(reads + 3);
    } finally {
      vi.useRealTimers();
    }
  });

  it("stops refreshing when a finished lookup has no timing", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, now: CAPTURED });
    try {
      const d = detailOf(3);
      d.trace = { truncated: false, spans: [], delivery: { start_us: 42, end_us: 84, outcome: "sent" } };
      d.async_waterfall = { truncated: false, spans: [{
        provider: "reputation", outcome: "unavailable", shared: false, prior_failures: 0,
        queued_us: 0, start_us: null, end_us: null,
      }] };
      const path = `/logs/${recordId(3)}`;
      const { calls } = mockApi([{ path, body: d }]);
      renderApp(`/queries/${recordId(3)}`);
      await screen.findByRole("button", { name: /reputation.*Timing unavailable/ }, T);
      const reads = gets(calls, path).length;
      for (let i = 0; i < 7; i++) await act(() => vi.advanceTimersByTimeAsync(5100));
      expect(gets(calls, path)).toHaveLength(reads + 5);
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps delivery and shared background work on independent clocks", async () => {
    const d = detailOf(3);
    d.trace = { truncated: false, spans: [], delivery: { start_us: 42, end_us: 84, outcome: "sent" } };
    d.async_waterfall = { truncated: false, spans: [
      { provider: "reputation", prior_failures: 1, outcome: "clean", shared: true, queued_us: 0, start_us: 24000, end_us: 89000 },
      { provider: "category", prior_failures: 0, outcome: "pending", shared: false, queued_us: 0, start_us: null, end_us: null },
    ] };
    mockApi([{ method: "GET", path: `/logs/${recordId(3)}`, body: d }]);
    renderApp(`/queries/${recordId(3)}`);
    expect(await screen.findByRole("button", {name: "Answer sent by Edge · UDP socket accepted · Elapsed 42 µs · Finished +84 µs"}, T)).toBeInTheDocument();
    expect(screen.getByText("Since Edge request start")).toBeInTheDocument();
    const delivery = screen.getByRole("button", {name: /UDP socket accepted/});
    await userEvent.click(delivery);
    expect(delivery).toHaveAttribute("aria-pressed", "true");
    const core = within(screen.getByRole("heading", {name: "Async lookup waterfall"}).closest("section")!);
    expect(core.getByRole("button", {name: /reputation.*shared lookup.*24 ms before lookup.*65 ms provider lookup.*89 ms/})).toBeInTheDocument();
    expect(core.getByRole("button", {name: /category.*Awaiting completion/})).toBeInTheDocument();
  });

  it("shows the reply from the upstream answer and saves the answer's wire", async () => {
    const user = userEvent.setup();
    const saved = captureDownloads();
    mockApi();
    renderApp("/queries");
    // Newest first: the second www.example.com row is seq 3 (its logged fields match the answer).
    const sheet = await openRecord(user, "www.example.com", 1);
    expect(await within(sheet).findByText("answer", undefined, T)).toBeInTheDocument();
    // The reply's TTLs are clamped to p1's ttl.max (120); the upstream answer keeps its own.
    expect(within(sheet).getByText(/cdn\.example\.net 120 IN A 192\.0\.2\.1/)).toBeInTheDocument();
    expect(within(sheet).getByText(/cdn\.example\.net 256 IN A 192\.0\.2\.1/)).toBeInTheDocument();
    const answer = recordDetail(3).answer as { id: string; wire: string };
    const reply = recordDetail(3).response as { wire: string };
    const buttons = within(sheet).getAllByRole("button", { name: "Download wire" });
    expect(buttons).toHaveLength(2);
    await user.click(buttons[1]!);
    expect(saved.at(-1)!.name).toBe(`answer-${answer.id}.bin`);
    expect(new Uint8Array(await saved.at(-1)!.blob.arrayBuffer())).toEqual(b64bytes(answer.wire));
    await user.click(buttons[0]!);
    expect(new Uint8Array(await saved.at(-1)!.blob.arrayBuffer())).toEqual(b64bytes(reply.wire));
    const at = within(sheet).getByRole("heading", { name: "At the time" }).closest("section") as HTMLElement;
    expect(within(at).getByText("cloudflare-dot, group cloudflare")).toBeInTheDocument();
    expect(within(at).getByText(/answered in 0 ms/)).toBeInTheDocument();
    expect(within(sheet).getByText("Timing trace unavailable for this query.")).toBeInTheDocument();
    // How long the edge took, from the record's microseconds.
    expect(within(at).getByText("41 µs in the edge, 6 µs of it filtering")).toBeInTheDocument();
    expect(within(within(sheet).getByRole("heading", { name: "Checks" }).closest("section") as HTMLElement).getByText("ok")).toBeInTheDocument();
  });

  it("shows a trial bundle's would-block as observing, and each lookup's verdict", async () => {
    const user = userEvent.setup();
    mockApi();
    renderApp("/queries");
    let sheet = await openRecord(user, "trial.example");
    const trial = (await within(sheet).findByRole("heading", { name: /Trial results/ }, T)).closest("section") as HTMLElement;
    // A trial never changes a reply: the section says so in words.
    expect(within(trial).getByText("Observing")).toBeInTheDocument();
    expect(trial).toHaveTextContent("They did not change the reply.");
    expect(within(trial).getAllByText("trial-b").length).toBeGreaterThan(0);
    expect(within(trial).getByText("Would have blocked")).toBeInTheDocument();
    expect(within(trial).getByText("||trial.example^")).toBeInTheDocument();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    sheet = await openRecord(user, "lookup.example");
    expect(await within(sheet).findByText("q9", undefined, T)).toBeInTheDocument();
    expect(within(sheet).getByText("clean")).toBeInTheDocument();
    expect(within(sheet).getByText("not listed")).toBeInTheDocument();
    // The lookup's detail is the module's JSON object (core a3eb6d5), shown as JSON text.
    expect(within(sheet).getByText((_, el) => el?.tagName === "PRE" && el.textContent === JSON.stringify({ server: "9.9.9.9" }, null, 2))).toBeInTheDocument();
    expect(within(sheet).getByText("23 ms")).toBeInTheDocument();
    expect(within(sheet).getByText("from the provider")).toBeInTheDocument();
  });

  it("says the edge's firewall failed the query, why, and that there was an answer (#133)", async () => {
    // api.md §5 `fw`: the edge replaced the answer by SERVFAIL because an address in it was not confirmed open.
    const refused = { ...detailOf(18), decision: "servfail", rcode: "SERVFAIL", reason: null, fw: { added: 1, servfail: "helper_error", helper: "no_set" } };
    mockApi([{ method: "GET", path: /^\/logs\/[^/]+$/, body: refused }]);
    renderApp("/queries/some-record");
    const verdict = (await screen.findByText(/There was an answer, but the edge's firewall was not confirmed open for it, so the device got SERVFAIL/, undefined, T)).closest("[data-slot=verdict]") as HTMLElement;
    expect(verdict).toHaveAttribute("data-decision", "servfail");
    expect(verdict).toHaveTextContent("The edge's firewall helper refused to open an address of the answer.");
    const at = screen.getByRole("heading", { name: "At the time" }).closest("section") as HTMLElement;
    expect(within(at).getByText(/Failed the query: firewall helper refused/)).toHaveTextContent("the helper said no_set");
  });

  it("says how many addresses the edge's firewall was opened for", async () => {
    mockApi([{ method: "GET", path: /^\/logs\/[^/]+$/, body: { ...detailOf(18), fw: { added: 2 } } }]);
    renderApp("/queries/some-record");
    expect(await screen.findByText("Opened for 2 addresses", undefined, T)).toBeInTheDocument();
  });

  it("says a lookup provider decided, with a link to it", async () => {
    mockApi([{ method: "GET", path: /^\/logs\/[^/]+$/, body: recordDetail(18) }]);
    renderApp("/queries/some-record");
    expect(await screen.findByText(/The lookup provider q9 gave a block verdict before the answer was sent, so the query was blocked/, undefined, T)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Lookup provider: q9" })).toHaveAttribute("href", "/lookup-providers/q9");
  });
});

describe("a followed window's rows (inWindow)", () => {
  const rows = [{ ts: "2026-01-01T00:20:00Z" }, { ts: "2026-01-01T00:10:00Z" }, { ts: "2026-01-01T00:04:59Z" }, { ts: "2025-12-31T00:00:00Z" }, { ts: "not a time" }];
  const since = new Date("2026-01-01T00:00:00Z");
  it("drops the rows the window's start has moved past since the list was first read", () => {
    expect(inWindow(rows, new Date("2026-01-01T00:05:00Z"), since).map((r) => r.ts)).toEqual(["2026-01-01T00:20:00Z", "2026-01-01T00:10:00Z", "2025-12-31T00:00:00Z", "not a time"]);
  });
  it("keeps every row without a start (a held or exact range)", () => {
    expect(inWindow(rows, undefined, since)).toEqual(rows);
  });
  it("keeps a row exactly at the start", () => {
    expect(inWindow(rows, new Date("2026-01-01T00:10:00Z"), since).map((r) => r.ts)).toContain("2026-01-01T00:10:00Z");
  });
});
