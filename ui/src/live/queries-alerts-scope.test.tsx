import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as http from "@/api/http";
import { shownFilters } from "@/test/address";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { baseQueryRoutes, makeLog, makeTotals, renderLive } from "./queries-test-helpers";

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("live Queries Follow mode, chart zoom, multi-decision, lookup filtering, and direct links (#1060)", () => {
  it("shows an allowed query that failed at its upstream as failed", async () => {
    const items = [
      makeLog({ id: "q-up", qname: "broken.example", decision: "allow", rcode: "SERVFAIL", seq: 2 }),
      makeLog({ id: "q-ok", qname: "ok.example", decision: "allow", seq: 1 }),
    ];
    mockApi(baseQueryRoutes([{ method: "GET", path: "/logs", body: { items, next_cursor: null } }]));
    renderLive("/queries?from=2026-11-24T00:00:00Z&to=2026-11-24T02:00:00Z");
    const row = (name: string) => screen.getByText(name).closest("tr")!;
    await screen.findByText("ok.example");
    expect(within(row("broken.example")).getByText("Allowed, failed upstream")).toBeInTheDocument();
    expect(within(row("ok.example")).getByText("Allowed")).toBeInTheDocument();
  });

  it("supports multi-decision selection consistently across totals, chart, pagination, and export", async () => {
    const savedBlobs: { name: string; text: string }[] = [];
    vi.spyOn(http, "saveBlob").mockImplementation((blob, name) => {
      void blob.text().then((text) => savedBlobs.push({ name, text }));
    });

    const page1Items = [
      makeLog({ id: "q-block-1", qname: "ads.example", decision: "block", seq: 3 }),
      makeLog({ id: "q-fail-1", qname: "broken.example", decision: "servfail", seq: 2 }),
    ];
    const page2Items = [makeLog({ id: "q-block-2", qname: "tracker.example", decision: "block", seq: 1 })];
    const allowItem = makeLog({ id: "q-allow-1", qname: "ok.example", decision: "allow", seq: 4 });

    const api = mockApi(
      baseQueryRoutes([
        {
          method: "GET",
          path: "/logs",
          body: (c: Call) => {
            const dec = c.query.get("decision");
            if (dec === "block,servfail") {
              if (c.query.get("cursor") === "page2") return { items: page2Items, next_cursor: null };
              return { items: page1Items, next_cursor: "page2" };
            }
            if (dec === "block") return { items: [page1Items[0]!], next_cursor: null };
            return { items: [allowItem, ...page1Items], next_cursor: null };
          },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) => {
            const rawCounts = { allow: 4, block: 3, refused: 1, servfail: 2, rewrite: 0 };
            const dec = c.query.get("decision");
            const active = dec ? new Set(dec.split(",")) : null;
            const filteredCounts = Object.fromEntries(
              Object.entries(rawCounts).map(([k, v]) => [k, !active || active.has(k) ? v : 0]),
            );
            return makeTotals(
              c.query.get("from") ?? "2026-11-24T00:00:00Z",
              c.query.get("to") ?? "2026-11-24T02:00:00Z",
              filteredCounts,
            );
          },
        },
      ]),
    );

    renderLive("/queries?from=2026-11-24T00:00:00Z&to=2026-11-24T02:00:00Z");
    await screen.findByText("ok.example");

    // Volume chart renders with totals and decision counts.
    const chartSection = await screen.findByRole("region", { name: "Queries over time" });
    expect(within(chartSection).getByRole("slider")).toHaveAttribute("aria-label", expect.stringContaining("10 queries"));

    // Select Blocked, then add Failed -> URL carries decision=block,servfail.
    const decisionGroup = screen.getByRole("group", { name: "Filter by decision" });
    fireEvent.click(within(decisionGroup).getByRole("button", { name: /3 blocked/i }));
    await waitFor(() => expect(shownFilters().get("decision")).toBe("block"));
    expect(within(chartSection).getByRole("slider")).toHaveAttribute("aria-label", expect.stringContaining("3 queries"));

    fireEvent.click(within(decisionGroup).getByRole("button", { name: /2 failed/i }));
    await waitFor(() => expect(shownFilters().get("decision")).toBe("block,servfail"));
    expect(await screen.findByText("broken.example")).toBeInTheDocument();
    expect(screen.queryByText("ok.example")).not.toBeInTheDocument();
    expect(within(decisionGroup).getByText(/5 of/i)).toBeInTheDocument();
    expect(within(chartSection).getByRole("slider")).toHaveAttribute("aria-label", expect.stringContaining("5 queries"));

    // Totals requests stay un-filtered by decision so all 5 decision buttons keep accurate counts.
    expect(api.calls.filter((c) => c.path === "/logs/totals").every((c) => !c.query.has("decision"))).toBe(true);

    // Load more carries the same multi-decision filter + cursor.
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    expect(await screen.findByText("tracker.example")).toBeInTheDocument();
    expect(
      api.calls.some(
        (c) => c.path === "/logs" && c.query.get("decision") === "block,servfail" && c.query.get("cursor") === "page2",
      ),
    ).toBe(true);

    // Export fetches /logs/totals with decision=block,servfail directly from Core so exported totals match.
    fireEvent.click(screen.getByRole("button", { name: "Export matching queries" }));
    await waitFor(() => expect(savedBlobs.some((b) => b.name === "picket-queries.json")).toBe(true));
    expect(
      api.calls.some((c) => c.path === "/logs/totals" && c.query.get("decision") === "block,servfail"),
    ).toBe(true);
    const exported: unknown = JSON.parse(savedBlobs.at(-1)!.text);
    expect(exported).toMatchObject({
      filter: { decision: "block,servfail" },
      truncated: false,
      totals: {
        total: 5,
        by_decision: { allow: 0, block: 3, refused: 0, servfail: 2, rewrite: 0 },
      },
      items: [{ id: "q-block-1" }, { id: "q-fail-1" }, { id: "q-block-2" }],
    });
  });

  it("keeps the export window and filters across Follow ticks and stops after ten pages", async () => {
    const from = "2026-11-24T01:00:00Z";
    const to = "2026-11-24T02:00:00Z";
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
    vi.setSystemTime(Date.parse(to));
    const save = vi.spyOn(http, "saveBlob").mockImplementation(() => {});
    let release!: () => void;
    const pending = new Promise<void>((resolve) => { release = resolve; });
    const api = mockApi(baseQueryRoutes([
      {
        path: "/logs/totals",
        body: (c: Call) => makeTotals(c.query.get("from")!, c.query.get("to")!),
      },
      {
        path: "/logs",
        body: async (c: Call) => {
          if (c.query.get("limit") !== "500") return { items: [], next_cursor: null };
          if (!c.query.has("cursor")) await pending;
          const id = String(Number(c.query.get("cursor")) + 1);
          return { items: [makeLog({ id, qname: "ads.example", decision: "block" })], next_cursor: id };
        },
      },
    ]));

    renderLive(`/queries?window=1h&from=${from}&to=${to}&decision=block&profile=family`);
    fireEvent.click(await screen.findByRole("switch", { name: "Follow" }));
    fireEvent.click(screen.getByRole("button", { name: "Export matching queries" }));
    await act(async () => { await vi.advanceTimersByTimeAsync(3_000); });
    expect(shownFilters().get("to")).toBe("2026-11-24T02:00:03Z");
    release();
    await waitFor(() => expect(save).toHaveBeenCalledOnce());

    const filter = { from, to, decision: "block", profile: "family" };
    const pages = api.calls.filter((c) => c.path === "/logs" && c.query.get("limit") === "500");
    expect(pages).toHaveLength(10);
    for (const c of pages) expect(Object.fromEntries(c.query)).toMatchObject(filter);
    const totals = api.calls.find((c) => c.path === "/logs/totals" && c.query.has("decision"));
    expect(Object.fromEntries(totals!.query)).toMatchObject(filter);
    const exported: unknown = JSON.parse(await save.mock.calls[0]![0].text());
    expect(exported).toMatchObject({
      filter,
      totals: { from, to },
      truncated: true,
      items: Array.from({ length: 10 }, (_, i) => ({ id: String(i + 1) })),
    });
  });

  it.each(["totals", "first page", "second page", "both"])("handles export failure in %s without saving a partial file", async (failure) => {
    const save = vi.spyOn(http, "saveBlob").mockImplementation(() => {});
    const totalsFail = failure === "totals" || failure === "both";
    const from = "2026-11-24T01:00:00Z";
    const to = "2026-11-24T02:00:00Z";
    const empty = { items: [], next_cursor: null };
    let finishPage!: () => void;
    const page = new Promise<void>((resolve) => { finishPage = resolve; });
    const api = mockApi(baseQueryRoutes([
      {
        path: "/logs/totals",
        body: (c: Call) => c.query.has("decision") && totalsFail
          ? reply(500, { error: { code: "internal", message: "Totals failed" } })
          : makeTotals(from, to),
      },
      {
        path: "/logs",
        body: async (c: Call) => {
          if (c.query.get("limit") !== "500") return empty;
          await page;
          if (failure === "second page" && !c.query.has("cursor")) {
            return { items: [makeLog({ id: "1", qname: "ads.example", decision: "block" })], next_cursor: "page2" };
          }
          return failure === "totals" ? empty : reply(500, { error: { code: "internal", message: "Page failed" } });
        },
      },
    ]));

    renderLive(`/queries?from=${from}&to=${to}&decision=block`);
    const button = await screen.findByRole("button", { name: "Export matching queries" });
    fireEvent.click(button);
    expect(button).toBeDisabled();
    expect(api.calls.some((c) => c.path === "/logs" && c.query.get("limit") === "500")).toBe(true);
    // Leave the first page pending across a turn so Vitest catches any unhandled totals rejection.
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
      finishPage();
    });
    expect(await screen.findByText("Could not export queries")).toBeInTheDocument();
    expect(screen.getByText(totalsFail ? "Totals failed" : "Page failed")).toBeInTheDocument();
    expect(button).toBeEnabled();
    expect(save).not.toHaveBeenCalled();
  });

  it("advances bounds in Follow mode without polluting history and pauses on toggle, row open, Load more, scroll, or zoom", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
    vi.setSystemTime(Date.parse("2026-11-24T02:00:00Z"));

    const api = mockApi(
      baseQueryRoutes([
        {
          method: "GET",
          path: "/logs",
          body: (c: Call) => ({
            items: [
              makeLog(
                c.query.get("cursor")
                  ? { id: "q-live-2", qname: "older.example", decision: "allow", seq: 1 }
                  : { id: "q-live-1", qname: "live.example", decision: "allow", seq: 2 },
              ),
            ],
            next_cursor: c.query.get("cursor") ? null : "next-1",
          }),
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) =>
            makeTotals(
              c.query.get("from") ?? "2026-11-23T02:00:00Z",
              c.query.get("to") ?? "2026-11-24T02:00:00Z",
            ),
        },
      ]),
    );

    renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z");
    await screen.findByText("live.example");

    const pushSpy = vi.spyOn(window.history, "pushState");
    const followSwitch = screen.getByRole("switch", { name: "Follow" });
    expect(followSwitch).toHaveAttribute("aria-checked", "false");

    // Turn Follow ON and advance 3s twice -> bounds move forward via replaceState, zero pushState calls.
    fireEvent.click(followSwitch);
    expect(followSwitch).toHaveAttribute("aria-checked", "true");
    expect(pushSpy).not.toHaveBeenCalled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(shownFilters().get("to")).toBe("2026-11-24T02:00:03Z");
    expect(shownFilters().get("from")).toBe("2026-11-24T01:00:03Z");
    expect(pushSpy).not.toHaveBeenCalled();
    await waitFor(() =>
      expect(api.calls.some((c) => c.path === "/logs" && c.query.get("to") === "2026-11-24T02:00:03Z")).toBe(true),
    );

    // Switching Follow OFF freezes bounds even as time continues advancing.
    fireEvent.click(followSwitch);
    expect(followSwitch).toHaveAttribute("aria-checked", "false");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(6_000);
    });
    expect(shownFilters().get("to")).toBe("2026-11-24T02:00:03Z");

    // Turn Follow ON again, then pause via scrolling the table down.
    fireEvent.click(followSwitch);
    expect(followSwitch).toHaveAttribute("aria-checked", "true");
    const scroller = document.querySelector(".grid-scroll") as HTMLDivElement;
    scroller.scrollTop = 40;
    fireEvent.scroll(scroller);
    expect(followSwitch).toHaveAttribute("aria-checked", "false");

    // Turn Follow ON again, wait for snapped fetch to settle, then pause via Load more.
    scroller.scrollTop = 0;
    fireEvent.click(followSwitch);
    expect(followSwitch).toHaveAttribute("aria-checked", "true");
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    expect(followSwitch).toHaveAttribute("aria-checked", "false");

    // Turn Follow ON again, then pause via selecting a query row.
    fireEvent.click(followSwitch);
    expect(followSwitch).toHaveAttribute("aria-checked", "true");
    fireEvent.click(await screen.findByRole("link", { name: /live\.example/i }));
    expect(followSwitch).toHaveAttribute("aria-checked", "false");

    // Turning Follow ON while inspecting a row closes the inspector and resumes live bounds.
    fireEvent.click(followSwitch);
    expect(followSwitch).toHaveAttribute("aria-checked", "true");
    expect(window.location.pathname).toBe("/queries");

    // Selecting a range in LiveTimePicker pauses Follow and updates the window.
    fireEvent.click(screen.getByRole("button", { name: "Time range" }));
    fireEvent.click(await screen.findByRole("button", { name: "Last 6 hours" }));
    expect(followSwitch).toHaveAttribute("aria-checked", "false");
    expect(shownFilters().get("window")).toBe("6h");

    // Clicking the sidebar Queries link while already on Queries refreshes the chosen 6h window to current time.
    vi.setSystemTime(Date.parse("2026-11-24T04:00:00Z"));
    fireEvent.click(screen.getByRole("link", { name: "Queries" }));
    await waitFor(() => expect(shownFilters().get("to")).toBe("2026-11-24T04:00:00Z"));
    expect(shownFilters().get("from")).toBe("2026-11-23T22:00:00Z");
    expect(shownFilters().get("window")).toBe("6h");
  });

  it("zooms via chart keyboard selection, restores via Reset zoom and Browser Back/Forward", async () => {
    mockApi(
      baseQueryRoutes([
        {
          method: "GET",
          path: "/logs",
          body: { items: [makeLog({ id: "q-z-1", qname: "zoom.example", decision: "allow" })], next_cursor: null },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) =>
            makeTotals(
              c.query.get("from") ?? "2026-11-24T00:00:00Z",
              c.query.get("to") ?? "2026-11-24T02:00:00Z",
            ),
        },
      ]),
    );

    renderLive("/queries?window=6h&from=2026-11-23T20:00:00Z&to=2026-11-24T02:00:00Z");
    await screen.findByText("zoom.example");
    const slider = await screen.findByRole("slider");
    expect(screen.getByText("Drag to zoom")).toBeInTheDocument();

    // Keyboard select bars [0..1] and press Enter to zoom in.
    fireEvent.focus(slider);
    fireEvent.keyDown(slider, { key: "ArrowRight", shiftKey: true });
    fireEvent.keyDown(slider, { key: "Enter" });

    await waitFor(() => expect(shownFilters().get("parent_from")).toBe("2026-11-23T20:00:00Z"));
    const zoomedParams = shownFilters();
    expect(zoomedParams.get("parent_to")).toBe("2026-11-24T02:00:00Z");
    expect(zoomedParams.get("from")).toBe("2026-11-23T20:00:00Z");
    expect(zoomedParams.get("to")).toBe("2026-11-23T23:00:00Z");
    expect(screen.getByRole("button", { name: "Reset zoom" })).toBeInTheDocument();

    // Reset zoom restores the parent window and clears parentFrom/parentTo.
    fireEvent.click(screen.getByRole("button", { name: "Reset zoom" }));
    await waitFor(() => expect(shownFilters().get("parent_from")).toBeNull());
    expect(shownFilters().get("from")).toBe("2026-11-23T20:00:00Z");
    expect(shownFilters().get("to")).toBe("2026-11-24T02:00:00Z");
    expect(shownFilters().get("window")).toBe("6h");

    // Browser Back returns to the zoomed interval cleanly via popstate.
    window.history.replaceState(
      { picketIndex: 1 },
      "",
      "/queries?window=6h&from=2026-11-23T20%3A00%3A00Z&to=2026-11-23T23%3A00%3A00Z&parent_from=2026-11-23T20%3A00%3A00Z&parent_to=2026-11-24T02%3A00%3A00Z",
    );
    act(() => {
      window.dispatchEvent(new PopStateEvent("popstate", { state: { picketIndex: 1 } }));
    });
    expect(await screen.findByRole("button", { name: "Reset zoom" })).toBeInTheDocument();
  });

  it.each([
    ["", "suffix"],
    ["&match=substring", "substring"],
    ["&match=glob", "suffix"],
  ])("matches a linked name with \"%s\" as a %s", async (param, match) => {
    const api = mockApi();
    renderLive(`/queries?from=2026-11-24T00:00:00Z&to=2026-11-24T02:00:00Z&qname=direct.example${param}`);
    for (const path of ["/logs", "/logs/totals"]) {
      await waitFor(() => expect(api.calls.find((c) => c.path === path)?.query.get("match")).toBe(match));
    }
  });

  it("removes standalone Gateway/IP/Match toolbar controls while supporting lookup filtering and direct investigation links", async () => {
    const api = mockApi(
      baseQueryRoutes([
        {
          method: "GET",
          path: "/logs",
          body: { items: [makeLog({ id: "q-dir-1", qname: "direct.example", decision: "block" })], next_cursor: null },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) =>
            makeTotals(
              c.query.get("from") ?? "2026-11-24T00:00:00Z",
              c.query.get("to") ?? "2026-11-24T02:00:00Z",
            ),
        },
      ]),
    );

    renderLive(
      "/queries?from=2026-11-24T00:00:00Z&to=2026-11-24T02:00:00Z&gateway=e-home&source_addr=192.0.2.15&bundle=block-common&qname=direct.example&match=exact&exclude_device=dev-gw",
    );
    await screen.findByText("direct.example");

    // Removed standalone toolbar controls are absent.
    expect(screen.queryByRole("combobox", { name: "Gateway" })).not.toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: "Name match" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Source address")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("From (UTC)")).not.toBeInTheDocument();

    // Direct-link params still reach both /logs and /logs/totals and appear as removable chips.
    const logCall = api.calls.find((c) => c.path === "/logs");
    const totalsCall = api.calls.find((c) => c.path === "/logs/totals");
    for (const call of [logCall, totalsCall]) {
      expect(call?.query.get("edge")).toBe("e-home");
      expect(call?.query.get("source_addr")).toBe("192.0.2.15");
      expect(call?.query.get("bundle")).toBe("block-common");
      expect(call?.query.get("qname")).toBe("direct.example");
      expect(call?.query.get("match")).toBe("exact");
      expect(call?.query.get("exclude_device")).toBe("dev-gw");
    }
    expect(screen.getByRole("button", { name: /Clear gateway filter Home gateway/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Clear source address filter 192\.0\.2\.15/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Clear bundle filter Block common/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Clear excluded device filter Gateway self/i })).toHaveTextContent("Clients only");

    // Open Filter popover: select Lookup provider, select Device (which clears exclude_device), and edit domain (which resets exact match).
    fireEvent.click(screen.getByRole("button", { name: "Filter" }));
    fireEvent.click(await screen.findByRole("button", { name: "Lookup" }));
    fireEvent.click(await screen.findByRole("button", { name: "Quad9 Threat" }));
    await waitFor(() => expect(shownFilters().get("lookup_provider")).toBe("q9"));
    await waitFor(() =>
      expect(api.calls.some((c) => c.path === "/logs" && c.query.get("lookup_provider") === "q9")).toBe(true),
    );
    expect(api.calls.some((c) => c.path === "/logs/totals" && c.query.get("lookup_provider") === "q9")).toBe(true);

    // Leaving the gateway out is a choice like any other, so what the link set shows as chosen.
    fireEvent.click(screen.getByRole("button", { name: /^Devices/ }));
    expect(await screen.findByRole("button", { name: "Clients only, not the gateway itself" })).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(screen.getByRole("button", { name: "Family tablet" }));
    await waitFor(() => {
      const sp = shownFilters();
      expect(sp.get("device")).toBe("dev-tablet");
      expect(sp.get("exclude_device")).toBeNull();
    });

    const domainInput = screen.getByLabelText("Filter by domain or client IP");
    fireEvent.change(domainInput, { target: { value: "other.example" } });
    await waitFor(() => {
      const sp = shownFilters();
      expect(sp.get("qname")).toBe("other.example");
      expect(sp.get("match")).toBeNull();
    });

    // Clear a direct-link chip individually.
    fireEvent.click(screen.getAllByRole("button", { name: /Clear source address filter 192\.0\.2\.15/i })[0]!);
    await waitFor(() => expect(shownFilters().get("source_addr")).toBeNull());

    // An address typed in the box is the client's, not a domain.
    fireEvent.click(screen.getByRole("button", { name: "Filter" }));
    const box = await screen.findByLabelText("Filter by domain or client IP");
    fireEvent.change(box, { target: { value: "192.0.2.77" } });
    await waitFor(() => {
      const sp = shownFilters();
      expect(sp.get("source_addr")).toBe("192.0.2.77");
      expect(sp.get("qname")).toBeNull();
    });
    expect(box).toHaveValue("192.0.2.77");
    fireEvent.change(box, { target: { value: "ads.example" } });
    await waitFor(() => expect(shownFilters().get("source_addr")).toBeNull());
  });

  it("links from a Lookup provider inspector straight into lookup-filtered Queries", async () => {
    const api = mockApi(
      baseQueryRoutes([
        {
          method: "GET",
          path: "/lookup-providers/q9/status",
          body: {
            provider: "q9",
            module: "dns",
            cache_generation: "g1",
            state: "active",
            retry_at: null,
            breaker: "closed",
            paused_until: null,
            open_alert_id: null,
            open_alerts: [],
            flush_state: "confirmed",
            flush_history: [],
            calls: 5,
            errors: 0,
            timeouts: 0,
            rejected: 0,
            refused: 0,
            auth_errors: 0,
            cache_hits: 3,
            cache_misses: 2,
            blocks: 1,
            verdicts: 5,
            tombstones: 0,
            queue: 0,
            queue_by_reason: {},
            limits: {},
            instances: [],
          },
        },
        { method: "GET", path: "/lookup-providers/q9/resolved", body: { stored: {}, inherited: {}, effective: { id: "q9", name: "Quad9 Threat", module: "dns" }, provenance: {}, layers: [] } },
        { method: "GET", path: "/logs", body: { items: [], next_cursor: null } },
        { method: "GET", path: "/logs/totals", body: makeTotals("2026-11-23T02:00:00Z", "2026-11-24T02:00:00Z") },
      ]),
    );

    renderLive("/lookup-providers/q9");
    const viewQueries = await screen.findByRole("link", { name: "View in Queries" });
    expect(viewQueries.getAttribute("href")).toBe("/queries?lookup_provider=q9");
    fireEvent.click(viewQueries);
    await screen.findByRole("heading", { name: "Queries" });
    expect(await screen.findByRole("button", { name: /Clear lookup filter Quad9 Threat/i })).toBeInTheDocument();
    await waitFor(() =>
      expect(api.calls.some((c) => c.path === "/logs/totals" && c.query.get("lookup_provider") === "q9")).toBe(true),
    );
  });
});

describe("alert replay links across retained, partially retained, and expired coverage (#738 items 132-133, #1060)", () => {
  function setupSecurityAlert(
    alertTime: { first: string; last: string },
    retainedFrom: string,
    options: { retentionS?: number; details?: Record<string, unknown> } = {},
  ) {
    const retentionS = options.retentionS ?? 86400;
    const alert = {
      id: 401,
      kind: "category_blocked",
      dedupe_key: "category_blocked:e-home:aa:bb:cc:dd:ee:01:malware.example",
      title: "Blocked sub.malware.example",
      type: "security",
      area: "traffic",
      severity: "critical",
      edge: "e-home",
      bundle: "block-common",
      feed: "manual-block",
      feed_provider: null,
      first_seen: alertTime.first,
      last_seen: alertTime.last,
      count: 4,
      state: "open",
      resolved_by_hand: false,
      details: {
        name: "sub.malware.example.",
        domain: "malware.example.",
        edge: "e-home",
        device: "aa:bb:cc:dd:ee:01",
        ...options.details,
      },
    };
    mockApi([
      {
        method: "GET",
        path: "/coverage",
        body: {
          query_logs: { retained_from: retainedFrom, retention_s: retentionS, sample_s: null },
          dnssec_results: { retained_from: retainedFrom, retention_s: 86400, sample_s: null },
          metrics: { retained_from: retainedFrom, retention_s: 86400, sample_s: 300 },
          alerts: { retained_from: null, retention_s: null, sample_s: null },
        },
      },
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/401",
        body: {
          alert,
          device_id: "dev-tablet",
          device_context: {
            at: alertTime.first,
            confidence: "high",
            edge: "e-home",
            flags: [],
            identity: "mac",
            location: "wireless",
            mac: "aa:bb:cc:dd:ee:01",
            membership: [],
            name: "Family tablet",
            neighbours: [],
            network: "Home LAN",
            parents: [],
            record: "rec-401",
            resolved_at: alertTime.first,
          },
          history: [],
          history_dropped: 0,
        },
      },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [{ id: "e-home", name: "Home gateway", status: { edge: "e-home", online: true, last_seen: alertTime.last, conditions: [] } }],
          next_cursor: null,
        },
      },
    ]);
  }

  it("links query name, distinct grouped domain, and surrounding device queries for a retained alert", async () => {
    setupSecurityAlert(
      { first: "2026-11-24T10:00:00Z", last: "2026-11-24T10:05:00Z" },
      "2026-11-24T00:00:00Z",
    );

    renderLive("/alerts/401");
    const nameLink = await screen.findByRole("link", { name: /Open in Queries · sub\[\.\]malware\[\.\]example/i });
    const nameHref = nameLink.getAttribute("href") ?? "";
    expect(nameHref).toContain("from=2026-11-24T09:59:00Z");
    expect(nameHref).toContain("to=2026-11-24T10:06:00Z");
    expect(nameHref).toContain("gateway=e-home");
    expect(nameHref).toContain("device=dev-tablet");
    expect(nameHref).toContain("qname=sub.malware.example");

    const domainLink = screen.getByRole("link", { name: /Queries under domain · malware\[\.\]example/i });
    const domainHref = domainLink.getAttribute("href") ?? "";
    expect(domainHref).toContain("from=2026-11-24T09:59:00Z");
    expect(domainHref).toContain("to=2026-11-24T10:06:00Z");
    expect(domainHref).toContain("gateway=e-home");
    expect(domainHref).toContain("qname=malware.example");
    expect(domainHref).not.toContain("device=");

    const deviceLink = screen.getByRole("link", { name: /Device queries · Family tablet/i });
    const deviceHref = deviceLink.getAttribute("href") ?? "";
    expect(deviceHref).toContain("from=2026-11-24T09:59:00Z");
    expect(deviceHref).toContain("to=2026-11-24T10:06:00Z");
    expect(deviceHref).toContain("gateway=e-home");
    expect(deviceHref).toContain("device=dev-tablet");
    expect(deviceHref).not.toContain("qname=");
    expect(screen.queryByText("Original query interval expired")).not.toBeInTheDocument();
  });

  it("clamps partially retained alert replay links to retained_from across name, domain, and device links", async () => {
    setupSecurityAlert(
      { first: "2026-11-24T04:00:00Z", last: "2026-11-24T10:05:00Z" },
      "2026-11-24T06:00:00Z",
    );

    renderLive("/alerts/401");
    const nameLink = await screen.findByRole("link", { name: /Open in Queries · sub\[\.\]malware\[\.\]example/i });
    const domainLink = screen.getByRole("link", { name: /Queries under domain · malware\[\.\]example/i });
    const deviceLink = screen.getByRole("link", { name: /Device queries · Family tablet/i });
    for (const el of [nameLink, domainLink, deviceLink]) {
      const href = el.getAttribute("href") ?? "";
      expect(href).toContain("from=2026-11-24T06:00:00Z");
      expect(href).toContain("to=2026-11-24T10:06:00Z");
      expect(el.textContent).toContain("Retained part of alert interval");
    }
  });

  it("omits dead expired bounds on wholly expired alerts while keeping device, domain, and expiry guidance", async () => {
    setupSecurityAlert(
      { first: "2026-11-20T01:00:00Z", last: "2026-11-20T01:05:00Z" },
      "2026-11-23T00:00:00Z",
    );

    renderLive("/alerts/401");
    expect(await screen.findByText("Original query interval expired")).toBeInTheDocument();
    expect(screen.getByText(/preserved copies remain in Recorded evidence/i)).toBeInTheDocument();

    const nameLink = screen.getByRole("link", { name: /Open in Queries · sub\[\.\]malware\[\.\]example/i });
    const domainLink = screen.getByRole("link", { name: /Queries under domain · malware\[\.\]example/i });
    const deviceLink = screen.getByRole("link", { name: /Device queries · Family tablet/i });
    for (const el of [nameLink, domainLink, deviceLink]) {
      const href = el.getAttribute("href") ?? "";
      expect(href).not.toContain("from=");
      expect(href).not.toContain("to=");
      expect(href).toContain("gateway=e-home");
      expect(el.textContent).toContain("Recent retained queries");
    }
    expect(nameLink.getAttribute("href")).toContain("qname=sub.malware.example");
    expect(nameLink.getAttribute("href")).toContain("device=dev-tablet");
    expect(domainLink.getAttribute("href")).toContain("qname=malware.example");
    expect(deviceLink.getAttribute("href")).toContain("device=dev-tablet");
  });

  it("treats alerts before now - retention_s as expired when retained_from is null and links source_addr queries when unattributed", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.parse("2026-11-28T00:00:00Z"));
    const alert = {
      id: 402,
      kind: "category_blocked",
      dedupe_key: "category_blocked:e-home:192.0.2.55:expired.example",
      title: "Blocked expired.example",
      type: "security",
      area: "traffic",
      severity: "warning",
      edge: "e-home",
      bundle: "block-common",
      feed: null,
      feed_provider: null,
      first_seen: "2026-11-20T01:00:00Z",
      last_seen: "2026-11-20T01:05:00Z",
      count: 2,
      state: "open",
      resolved_by_hand: false,
      details: {
        name: "expired.example",
        edge: "e-home",
        source_addr: "192.0.2.55",
      },
    };
    mockApi([
      {
        method: "GET",
        path: "/coverage",
        body: {
          query_logs: { retained_from: null, retention_s: 86400, sample_s: null },
          dnssec_results: { retained_from: null, retention_s: 86400, sample_s: null },
          metrics: { retained_from: null, retention_s: 86400, sample_s: 300 },
          alerts: { retained_from: null, retention_s: null, sample_s: null },
        },
      },
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/402",
        body: { alert, device_id: null, device_context: null, history: [], history_dropped: 0 },
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/alerts/402");
    expect(await screen.findByText("Original query interval expired")).toBeInTheDocument();
    const addrLink = screen.getByRole("link", { name: /Address queries · 192\.0\.2\.55/i });
    const addrHref = addrLink.getAttribute("href") ?? "";
    expect(addrHref).toContain("gateway=e-home");
    expect(addrHref).toContain("source_addr=192.0.2.55");
    expect(addrHref).not.toContain("from=");
    expect(addrHref).not.toContain("to=");
    expect(addrLink.textContent).toContain("Recent retained queries");
  });

  // Core reads replay bounds as `[from, to)` against microsecond times; the occurrence times below
  // carry sub-millisecond parts that Date.parse drops.
  const DAY_MS = 86_400_000;

  function replayBounds(link: HTMLElement): { from: string; to: string } {
    const params = new URL(link.getAttribute("href") ?? "", "http://picket.test").searchParams;
    return { from: params.get("from") ?? "", to: params.get("to") ?? "" };
  }

  /** Opens the alert and checks its replay link: bounds, the last occurrence within retention, label. */
  async function expectReplay(expected: { from: string; to: string }, last: string, retentionMs: number, meta: string) {
    renderLive("/alerts/401");
    const nameLink = await screen.findByRole("link", { name: /Open in Queries · sub\[\.\]malware\[\.\]example/i });
    const bounds = replayBounds(nameLink);
    expect(bounds).toEqual(expected);
    expectWithinRetention(bounds, last, retentionMs);
    expect(nameLink.textContent).toContain(meta);
  }

  function expectWithinRetention(bounds: { from: string; to: string }, last: string, retentionMs: number) {
    // `to` is past the last occurrence's millisecond, so Core's exclusive end keeps it.
    expect(Date.parse(bounds.to)).toBeGreaterThan(Date.parse(last));
    // The Queries console reports a longer window as partial coverage.
    expect(Date.parse(bounds.to) - Date.parse(bounds.from)).toBeLessThanOrEqual(retentionMs);
  }

  it.each([
    {
      span: "just below retention",
      first: "2026-11-23T10:00:00.000400Z",
      last: "2026-11-24T09:59:59.999700Z",
      from: "2026-11-23T10:00:00Z",
      to: "2026-11-24T10:00:00Z",
      meta: "Exact interval replay",
    },
    {
      // Advancing the exclusive end by a millisecond moves the start past the first occurrence.
      span: "equal to retention",
      first: "2026-11-23T10:00:00.000400Z",
      last: "2026-11-24T10:00:00.000700Z",
      from: "2026-11-23T10:00:00.001Z",
      to: "2026-11-24T10:00:00.001Z",
      meta: "Retained part of alert interval",
    },
    {
      span: "above retention",
      first: "2026-11-23T09:00:00.000400Z",
      last: "2026-11-24T10:00:00.000700Z",
      from: "2026-11-23T10:00:00.001Z",
      to: "2026-11-24T10:00:00.001Z",
      meta: "Retained part of alert interval",
    },
  ])("includes the last occurrence of a span $span within one retention window", async ({ first, last, from, to, meta }) => {
    setupSecurityAlert({ first, last }, "2026-11-23T00:00:00Z");

    await expectReplay({ from, to }, last, DAY_MS, meta);
  });

  it("includes the last answered occurrence of a full-retention answer interval", async () => {
    const answeredAt = "2026-11-24T10:00:00.000700Z";
    setupSecurityAlert(
      { first: "2026-11-23T10:00:00.000400Z", last: "2026-11-25T08:00:00Z" },
      "2026-11-23T00:00:00Z",
      { details: { answered_at: answeredAt } },
    );

    // The answer interval, not the later last_seen, sets the end.
    await expectReplay(
      { from: "2026-11-23T10:00:00.001Z", to: "2026-11-24T10:00:00.001Z" },
      answeredAt,
      DAY_MS,
      "Retained part of alert interval",
    );
  });

  it("clamps a full-retention span to retained_from and still includes its last occurrence", async () => {
    const last = "2026-11-24T10:00:00.000700Z";
    setupSecurityAlert({ first: "2026-11-23T10:00:00.000400Z", last }, "2026-11-23T12:00:00Z");

    await expectReplay(
      { from: "2026-11-23T12:00:00Z", to: "2026-11-24T10:00:00.001Z" },
      last,
      DAY_MS,
      "Retained part of alert interval",
    );
  });

  it("keeps the expiry guidance for a full-retention span that ended just before retained_from", async () => {
    // Moving the end past the last occurrence must not bring back an interval that ended in the
    // millisecond before retained_from.
    setupSecurityAlert(
      { first: "2026-11-21T23:59:59.999400Z", last: "2026-11-22T23:59:59.999700Z" },
      "2026-11-23T00:00:00Z",
    );

    renderLive("/alerts/401");
    expect(await screen.findByText("Original query interval expired")).toBeInTheDocument();
    const nameLink = screen.getByRole("link", { name: /Open in Queries · sub\[\.\]malware\[\.\]example/i });
    const href = nameLink.getAttribute("href") ?? "";
    expect(href).not.toContain("from=");
    expect(href).not.toContain("to=");
    expect(nameLink.textContent).toContain("Recent retained queries");
  });

  it("pads a short sub-millisecond interval by a minute on each side", async () => {
    const last = "2026-11-24T10:05:00.000700Z";
    setupSecurityAlert({ first: "2026-11-24T10:00:00.000400Z", last }, "2026-11-24T00:00:00Z");

    await expectReplay(
      { from: "2026-11-24T09:59:00Z", to: "2026-11-24T10:06:00Z" },
      last,
      DAY_MS,
      "Exact interval replay",
    );
  });

  it.each([
    { retainedFrom: "2026-11-24T09:59:00Z", from: "2026-11-24T09:59:30Z" },
    { retainedFrom: "2026-11-24T09:59:50Z", from: "2026-11-24T09:59:50Z" },
  ])(
    "replays a single event within a one-minute retention window (retained from $retainedFrom)",
    async ({ retainedFrom, from }) => {
      const at = "2026-11-24T10:00:00.000500Z";
      setupSecurityAlert({ first: at, last: at }, retainedFrom, { retentionS: 60 });

      // Never a two-minute fallback window, which would exceed the retention.
      await expectReplay({ from, to: "2026-11-24T10:00:30Z" }, at, 60_000, "Exact interval replay");
    },
  );

  it("replays a one-minute span clamped to retained_from at its last occurrence without a two-minute window", async () => {
    // The span fills the one-minute retention, so there is no padding, and retained_from is the
    // last occurrence's millisecond.
    const last = "2026-11-24T10:00:00.000500Z";
    setupSecurityAlert({ first: "2026-11-24T09:59:00.000400Z", last }, "2026-11-24T10:00:00Z", { retentionS: 60 });

    await expectReplay(
      { from: "2026-11-24T10:00:00Z", to: "2026-11-24T10:00:00.001Z" },
      last,
      60_000,
      "Retained part of alert interval",
    );
  });
});

describe("who asked, on Queries", () => {
  it("names a device UniFi lists, and gives any other its address and network", async () => {
    let failing = true;
    mockApi(
      baseQueryRoutes([
        {
          method: "GET",
          path: "/logs",
          body: {
            items: [
              makeLog({ id: "r1", qname: "tablet.example", decision: "allow" }),
              makeLog({ id: "r2", qname: "doorbell.example", decision: "allow", device: null, source_addr: "192.0.2.77" }),
              makeLog({ id: "r3", qname: "vpn.example", decision: "allow", device: null, network: null, source_addr: "192.0.2.78" }),
            ],
            next_cursor: null,
          },
        },
        { method: "GET", path: "/logs/totals", body: (c: Call) => makeTotals(c.query.get("from")!, c.query.get("to")!) },
        { method: "GET", path: "/unifi/networks", body: [{ edge: "e-home", id: "net-lan", name: "Family LAN", generation: "g1", bindings: [], subnets: [] }] },
        {
          method: "GET",
          path: "/unifi/known-devices",
          refuses: true,
          body: () =>
            failing
              ? reply(503, { error: { code: "unavailable", message: "Devices unavailable" } })
              : [{ id: "dev-tablet", edge: "e-home", mac: "aa:bb:cc:dd:ee:01", name: "Family tablet", unifi_device: false }],
        },
      ], { prependExtra: true }),
    );
    const { qc } = renderLive("/queries");
    const client = (name: string) => screen.getByRole("link", { name: (text) => text.includes(name) }).closest("tr")!.cells[2]!;
    // Without UniFi's list, no device is said to be unknown.
    await screen.findByText("doorbell.example");
    expect(client("doorbell.example")).toHaveTextContent(/^192\.0\.2\.77$/);
    failing = false;
    await qc.invalidateQueries({ queryKey: ["unifi"] });
    await waitFor(() => expect(client("tablet.example")).toHaveTextContent(/^Family tablet$/));
    expect(client("doorbell.example")).toHaveTextContent("Unknown device 192.0.2.77 · Family LAN");
    expect(client("vpn.example")).toHaveTextContent(/^Unknown device 192\.0\.2\.78$/);
  });
});
