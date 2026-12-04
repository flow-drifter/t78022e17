// Status: what is true of Picket itself right now, core's job queues as its events report them,
// and the limits and alert states on the charts (a limit from the settings is drawn; an alert
// level core does not serve is said to be not known, never guessed).
import { describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import { qk } from "@/api/queries";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { areaOfKind } from "@/test/alerts";
import { renderApp } from "@/test/render";
import { jobFrame } from "@/test/events";
import fixtures from "@/test/fixtures/core.json";
import { MAINTENANCE_MEASURE, STORE_PART, latestValue, selfCheckLabel } from "./status-page";

const T = { timeout: 8000 };
const MIB = 1024 * 1024;
const page = (items: unknown[]) => ({ items, next_cursor: null });
const SETTINGS = fixtures["/settings"] as { lanca: object; settings: { alerts: object; crosscheck: object } } & Record<string, unknown>;
const socket = () => (globalThis.WebSocket as unknown as { instances: { open(): void; emit(data: unknown): void }[] }).instances.at(-1)!;
const openSocket = () => act(() => socket().open());
const alert = (id: number, kind: string, extra: object = {}) => ({ id, type: "operational", severity: "warning", state: "open", kind, area: areaOfKind(kind), title: `Alert ${id}`, count: 1, first_seen: "2026-11-24T02:00:00.000000Z", last_seen: "2026-11-24T02:00:00.000000Z", details: {}, ...extra });
const panel = async (title: string) => (await screen.findByRole("heading", { name: title }, T)).closest("section, [data-slot=card]") as HTMLElement;
/** A chart answer with one line per named series, ending now. */
const metrics = (values: Record<string, number[]>): Route => ({
  method: "GET",
  path: "/metrics",
  body: (c: Call) => {
    const now = Math.floor(Date.now() / 1000);
    const asked = (c.query.get("series") ?? "").split(",");
    return {
      step_s: 300,
      series: Object.entries(values)
        .filter(([name]) => asked.includes(name))
        .map(([name, vals]) => ({ name, labels: {}, edge: null, points: vals.map((v, i) => [now - (vals.length - 1 - i) * 300, v]) })),
    };
  },
});

describe("a chart's latest value", () => {
  it("is the newest recorded point of the series, its lines summed, or nothing", () => {
    const chart = {
      series: [
        { name: "a", labels: {}, edge: null, points: [[1, 5], [2, 7], [3, null]] },
        { name: "a", labels: {}, edge: null, points: [[1, 1]] },
        { name: "b", labels: {}, edge: null, points: [] },
      ],
    } as never;
    expect(latestValue(chart, "a")).toBe(8);
    expect(latestValue(chart, "b")).toBeNull();
    expect(latestValue(undefined, "a")).toBeNull();
  });
});

describe("Status: work", () => {
  it("shows the job queues and the long jobs that finished, from core's events, without another read", async () => {
    const { calls } = mockApi();
    renderApp("/system");
    const queues = await screen.findByRole("group", { name: "Job queues now" }, T);
    openSocket();
    await waitFor(() => expect(within(queues).getByText("None")).toBeInTheDocument(), T);
    const reads = calls.filter((c) => c.path === "/jobs").length;
    act(() => socket().emit(jobFrame("bundle_build", "block-common", "start")));
    expect(await within(queues).findByText("bundle_build:block-common", undefined, T)).toBeInTheDocument();
    act(() => socket().emit(jobFrame("bundle_build", "block-common", "end", { outcome: "failed", ms: 2000 })));
    const recent = await screen.findByRole("table", { name: "Recently finished long jobs" }, T);
    const row = within(recent).getByText("bundle_build:block-common").closest("tr") as HTMLElement;
    expect(row).toHaveTextContent("Failed");
    expect(row).toHaveTextContent("2 s");
    expect(await panel("Long jobs finished since this page opened")).toBeInTheDocument();
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(reads);
    // The words are the user's: nothing here is a "lane" or "heavy".
    expect(queues).not.toHaveTextContent(/lane|heavy|light/i);
  });

  it("reads the job queues every 5 s while this page hears nothing from core, every 30 s while it does", async () => {
    mockApi();
    const { queryClient } = renderApp("/system");
    await screen.findByRole("group", { name: "Job queues now" }, T);
    const interval = () => (queryClient.getQueryCache().find({ queryKey: qk.jobs })?.observers[0]?.options as { refetchInterval?: unknown }).refetchInterval;
    expect(interval()).toBe(5000);
    expect(await panel("Now")).toHaveTextContent(/Live updates to this page: (connecting|not connected); figures are read every few seconds/);
    openSocket();
    await waitFor(() => expect(interval()).toBe(30_000), T);
    expect(await panel("Now")).toHaveTextContent("Live updates to this page: connected");
  });

  it("says the queues are not known when they cannot be read, not zero", async () => {
    mockApi([{ method: "GET", path: "/jobs", refuses: true, body: () => reply(503, { error: { code: "unavailable", message: "core is busy" } }) }]);
    renderApp("/system");
    const queues = await screen.findByRole("group", { name: "Job queues now" }, T);
    await waitFor(() => expect(within(queues).getByText("Not known")).toBeInTheDocument(), T);
    expect(queues).not.toHaveTextContent(/\b0\b/);
  });
});

describe("Status: now", () => {
  it("lists the open alerts about Picket itself by kind, and says when core's clock is not synchronised", async () => {
    mockApi([
      { method: "GET", path: "/alerts", body: page([alert(4, "core_disk_low", { severity: "critical", title: "Core's disk is nearly full" }), alert(5, "edge_offline", { title: "Edge Garage is offline" }), alert(6, "edge_offline", { title: "Edge Attic is offline" }), alert(7, "category_blocked", { type: "security", title: "A device asked for malware.example" })]) },
      { method: "GET", path: "/settings", body: { ...SETTINGS, lanca: { ...SETTINGS.lanca, clock_synced: false } } },
    ]);
    renderApp("/system");
    const now = await panel("Now");
    const open = await within(now).findByRole("list", { name: "Open system health alerts" }, T);
    expect(within(open).getByRole("link", { name: "Core's disk is nearly full" })).toHaveAttribute("href", "/alerts/4");
    expect(open).toHaveTextContent(/Edge (Garage|Attic) is offline and 1 more of this kind/);
    expect(open).not.toHaveTextContent("malware.example");
    await waitFor(() => expect(now).toHaveTextContent("Core's clock: not synchronised. Times in records may be off, and the LAN CA cannot be rotated."), T);
  });

  it("says it is not known whether an alert is open when the alerts cannot be read", async () => {
    mockApi([{ method: "GET", path: "/alerts", refuses: true, body: () => reply(503, { error: { code: "unavailable", message: "core is busy" } }) }]);
    renderApp("/system");
    const now = await panel("Now");
    await waitFor(() => expect(now).toHaveTextContent("Could not be read, so it is not known whether any is open."), T);
    expect(now).not.toHaveTextContent("None is open.");
    const disk = await panel("Disk");
    await waitFor(() => expect(disk.querySelector("[data-slot=alert-state]")).toHaveTextContent("Whether the alert for low disk space is open could not be read."), T);
  });

  it("charts the cross-check only while it is on, and says where to turn it on", async () => {
    mockApi();
    const view = renderApp("/system");
    const off = await waitFor(() => {
      const el = document.querySelector("[data-slot=crosscheck-off]");
      expect(el).toHaveTextContent("The cross-check is off, so there is nothing to chart.");
      return el as HTMLElement;
    }, T);
    expect(within(off).getByRole("link", { name: "Settings, Audits" })).toHaveAttribute("href", "/settings?tab=dnssec");
    expect(screen.queryByRole("heading", { name: "Cross-check queue" })).toBeNull();
    expect(await panel("Now")).toHaveTextContent("Cross-check: Off");
    view.unmount();
    mockApi([
      { method: "GET", path: "/settings", body: { ...SETTINGS, settings: { ...SETTINGS.settings, crosscheck: { ...SETTINGS.settings.crosscheck, enabled: true, resolver: { kind: "dot", addr: "9.9.9.9:853", name: "dns.quad9.net" } } } } },
      { method: "GET", path: "/dnssec/queue", body: { depth: 3, crosscheck_depth: 12 } },
    ]);
    renderApp("/system");
    expect(await panel("Cross-check queue")).toBeInTheDocument();
    expect(await panel("Cross-check results")).toBeInTheDocument();
    await waitFor(async () => expect(await panel("Now")).toHaveTextContent("Cross-check: On, answers waiting: 12"), T);
    expect(await panel("Now")).toHaveTextContent("DNSSEC audit: Audit on, answers waiting: 3");
  });
});

describe("Status: limits and alert levels on charts", () => {
  it("draws the evidence limit from the settings and says how close the latest value is", async () => {
    mockApi([metrics({ evidence_bytes: [16 * MIB, 32 * MIB] })]);
    renderApp("/system");
    const evidence = await panel("Alert evidence");
    const headroom = await waitFor(() => {
      const el = evidence.querySelector("[data-slot=headroom]");
      expect(el).toHaveTextContent(/^Latest 32(\.0)? MiB of 128(\.0)? MiB \(25 %\); 96(\.0)? MiB left\. The limit is from the current settings; an earlier one is not shown\./);
      return el as HTMLElement;
    }, T);
    expect(headroom).toHaveTextContent("The alert for full evidence storage is not open.");
    const reference = await within(evidence).findByRole("list", { name: "Reference values" }, T);
    expect(reference).toHaveTextContent("Evidence storage limit (Settings, Alerts)");
    expect(reference).toHaveTextContent(/128(\.0)? MiB/);
  });

  it("says the limit is reached, and links the open alert", async () => {
    mockApi([metrics({ evidence_bytes: [128 * MIB] }), { method: "GET", path: "/alerts", body: page([alert(9, "alert_evidence_full")]) }]);
    renderApp("/system");
    const evidence = await panel("Alert evidence");
    await waitFor(() => expect(evidence.querySelector("[data-slot=headroom]")).toHaveTextContent("the limit is reached: new alerts keep no evidence"), T);
    expect(await within(evidence).findByRole("link", { name: "The alert for full evidence storage is open" }, T)).toHaveAttribute("href", "/alerts/9");
  });

  it("draws no line for the disk alert, whose level core does not serve, and shows the alert's state and delay instead", async () => {
    mockApi([
      metrics({ core_disk_used: [10 * MIB, 12 * MIB], core_disk_free: [900 * MIB, 898 * MIB] }),
      { method: "GET", path: "/alerts", body: page([alert(4, "core_disk_low", { severity: "critical" })]) },
      { method: "GET", path: "/settings", body: { ...SETTINGS, settings: { ...SETTINGS.settings, alerts: { ...SETTINGS.settings.alerts, delays: { core_disk_low: "10m" } } } } },
    ]);
    renderApp("/system");
    const disk = await panel("Disk");
    const note = disk.querySelector("[data-slot=boundary-unknown]") as HTMLElement;
    expect(note).toHaveTextContent("Core alerts when the disk is nearly full. The level it alerts at is not served by core yet, so no line is drawn for it.");
    expect(await within(note).findByRole("link", { name: "The alert for low disk space is open" }, T)).toHaveAttribute("href", "/alerts/4");
    await waitFor(() => expect(note).toHaveTextContent("It opens once the condition has held for 10 min (set in Settings, Alerts)."), T);
    await within(disk).findByRole("list", { name: "Series" }, T);
    expect(within(disk).queryByRole("list", { name: "Reference values" })).toBeNull();
    expect(within(disk).getByRole("list", { name: "Series" })).toHaveTextContent("Picket's files");
    // The processor chart says what its percentage is of.
    expect(await panel("Processor")).toHaveTextContent("100% = one core fully used.");
  });

  it("keeps the range in the address, and reads an old link's window", async () => {
    mockApi();
    const { router } = renderApp("/system?window=6h");
    await panel("Memory");
    expect(router.state.location.search).toMatchObject({ range: "6h" });
  });
});

describe("Status: the attribution self-check and database maintenance", () => {
  /** A chart answer: one line per label set of each series asked for. */
  const labelled = (lines: Record<string, { labels: Record<string, string>; edge?: string | null; value: number }[]>): Route => ({
    method: "GET",
    path: "/metrics",
    body: (c: Call) => {
      const now = Math.floor(Date.now() / 1000);
      const asked = (c.query.get("series") ?? "").split(",");
      return {
        step_s: 300,
        series: Object.entries(lines)
          .filter(([name]) => asked.includes(name))
          .flatMap(([name, ls]) => ls.map((l) => ({ name, labels: l.labels, edge: l.edge ?? null, points: [[now - 300, l.value], [now, l.value]] }))),
      };
    },
  });

  it("charts the self-check by result, with the reason of a result other than ok, per edge", async () => {
    const { calls } = mockApi([
      labelled({
        attribution_self_checks: [
          { labels: { result: "ok", reason: "" }, edge: "e-1", value: 40 },
          { labels: { result: "mismatch", reason: "ladder" }, edge: "e-1", value: 2 },
          { labels: { result: "unverified", reason: "no_key" }, edge: "e-1", value: 1 },
        ],
      }),
    ]);
    renderApp("/system");
    const checks = await panel("Attribution self-checks");
    expect(checks).toHaveTextContent("checks that against what the edge recorded");
    const legend = await within(checks).findByRole("list", { name: "Series" }, T);
    expect(within(legend).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["ok · e-1", "mismatch: ladder · e-1", "unverified: no_key · e-1"]);
    // What each edge's records were checked as: one line per edge when every edge is chosen.
    expect(calls.find((c) => c.path === "/metrics" && c.query.get("series") === "attribution_self_checks")?.query.get("edge")).toBe("each");
    expect(selfCheckLabel({ name: "attribution_self_checks", labels: { result: "skipped", reason: "versions_gone" }, edge: null, points: [] })).toBe("skipped: versions_gone");
  });

  it("charts what the last database maintenance did, each measure in words and in bytes", async () => {
    const measures = { free_before: 64 * MIB, freed: 16 * MIB, free_after: 48 * MIB, reserve: 48 * MIB, build_work: 32 * MIB, wal_before: 8 * MIB, wal_after: 0 };
    const { calls } = mockApi([labelled({ core_db_maintenance: Object.entries(measures).map(([measure, value]) => ({ labels: { measure }, value })) })]);
    renderApp("/system");
    const maintenance = await panel("Database maintenance");
    const legend = await within(maintenance).findByRole("list", { name: "Series" }, T);
    const drawn = within(legend).getAllByRole("listitem").map((li) => li.textContent.replace(/ \(none\)$/, ""));
    expect(drawn).toEqual(["free in the file before", "given back to the disk", "free in the file after", "kept free for builds to reuse", "largest build's working space, last day", "write-ahead log before", "write-ahead log after"]);
    // Every measure core records has its words (retention.rs), and core's own chart is not per edge.
    expect(Object.keys(MAINTENANCE_MEASURE)).toEqual(Object.keys(measures));
    expect(calls.find((c) => c.path === "/metrics" && c.query.get("series") === "core_db_maintenance")?.query.get("edge")).toBe("all");
  });

  it("names each queue's lines as System → Queues does, and each drop's reason in words", async () => {
    mockApi([
      { path: "/queues", body: [{ id: "lookup", name: "Async lookups" }] },
      labelled({
        queue_dropped: [{ labels: { queue: "lookup", reason: "daily_limit" }, value: 2 }, { labels: { queue: "later_queue", reason: "full" }, value: 1 }],
        queue_depth: [{ labels: { queue: "lookup" }, value: 3 }, { labels: { queue: "later_queue" }, value: 1 }],
      }),
    ]);
    renderApp("/system");
    const lines = async (title: string) => {
      const legend = await within(await panel(title)).findByRole("list", { name: "Series" }, T);
      return () => within(legend).getAllByRole("listitem").map((li) => li.textContent);
    };
    const dropped = await lines("Work dropped");
    // A queue the registry doesn't name (yet) keeps its id.
    await waitFor(() => expect(dropped()).toEqual(["Async lookups · Daily limit reached", "later_queue · Queue full"]), T);
    expect((await lines("Work waiting"))()).toEqual(["Async lookups", "later_queue"]);
  });

  it("charts the files core keeps outside its databases, each part in words and in bytes", async () => {
    const parts = { segments: 96 * MIB, downloads: 24 * MIB, blobs: 300 * MIB, staging: 0, key_sets: 12 * MIB };
    const { calls } = mockApi([labelled({ store_bytes: Object.entries(parts).map(([part, value]) => ({ labels: { part }, value })) })]);
    renderApp("/system");
    const stored = await panel("Stored files");
    const legend = await within(stored).findByRole("list", { name: "Series" }, T);
    const drawn = within(legend).getAllByRole("listitem").map((li) => li.textContent.replace(/ \(none\)$/, ""));
    expect(drawn).toEqual(["feed entries", "feed files as downloaded or saved", "bundle files and other stored files", "files being written", "bundles' compiled keys"]);
    // Every part core measures has its words (metrics/resources.rs `STORE_PARTS`), and core's own chart is not per edge.
    expect(Object.keys(STORE_PART)).toEqual(Object.keys(parts));
    expect(calls.find((c) => c.path === "/metrics" && c.query.get("series") === "store_bytes")?.query.get("edge")).toBe("all");
  });

  it("charts core's host swap split by disk vs. zram alongside zram physical RAM", async () => {
    const { calls } = mockApi([
      labelled({
        core_host_swap_used: [
          { labels: { backing: "disk" }, value: 512 * MIB },
          { labels: { backing: "zram" }, value: 64 * MIB },
        ],
        core_host_swap_size: [
          { labels: { backing: "disk" }, value: 2048 * MIB },
          { labels: { backing: "zram" }, value: 1024 * MIB },
        ],
        core_host_zram_mem_used: [{ labels: {}, value: 24 * MIB }],
      }),
    ]);
    renderApp("/system");
    const swap = await panel("Swap of core's machine");
    const legend = await within(swap).findByRole("list", { name: "Series" }, T);
    expect(within(legend).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "disk used",
      "zram used",
      "disk size",
      "zram size",
      "zram RAM",
    ]);
    expect(
      calls.find((c) => c.path === "/metrics" && c.query.get("series") === "core_host_swap_used,core_host_swap_size,core_host_zram_mem_used")?.query.get("edge"),
    ).toBe("all");
  });
});
