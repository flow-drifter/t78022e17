// An alert's evidence (features/alerts/evidence.tsx, evidence-data.ts): what is copied, the counts,
// the copies a page at a time, one copy opened by its record, the download of all of it, and when
// the evidence is read again. Tests from the old page's files keep their describe titles.
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, type Call, reply } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { alertFrame, truncatedAlertFrame, type AlertLike } from "@/test/events";
import { W5, capturedTruncated, recordDetail } from "@/test/core-w5";
import { invalidateFresh } from "@/api/events";
import { qk } from "@/api/queries";
import { EVIDENCE_REFRESH_MS, copyKeys, fetchAllEvidence, joinEvidence } from "@/features/alerts/evidence-data";
import type { Alert, EvidenceView } from "@/api/types";
import { captureDownloads, b64bytes } from "@/test/downloads";

describe("an alert event for new evidence alone reads the evidence again", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

  interface FakeSocket {
    open(): void;
    emit(data: unknown): void;
    onclose: (() => void) | null;
  }
  const sockets = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances;
  const socket = () => sockets().at(-1)!;

  describe("U6: core 4e4f53d's document and events", () => {

    it("reads an open alert's evidence again when an alert event lists it for new evidence alone (same state and count)", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      try {
        const a = W5["/alerts/{paged}"] as { alert: AlertLike };
        const id = a.alert.id;
        const { calls } = mockApi([
          { method: "GET", path: `/alerts/${id}`, body: a },
          { method: "GET", path: `/alerts/${id}/evidence`, body: W5["/alerts/{paged}/evidence"] },
        ]);
        renderApp(`/alerts/${id}`);
        await screen.findByTestId("evidence-copies", undefined, T);
        act(() => socket().open());
        await act(() => vi.advanceTimersByTimeAsync(EVIDENCE_REFRESH_MS + 1000));
        const n = gets(calls, `/alerts/${id}/evidence`).length;
        // An evidence backfill (core 4e4f53d K2): the alert listed as it is.
        act(() => socket().emit(alertFrame([{ ...a.alert }])));
        await waitFor(() => expect(gets(calls, `/alerts/${id}/evidence`).length).toBe(n + 1), T);
      } finally {
        vi.useRealTimers();
      }
    });
  });
});

describe("evidence reads and events that overlap", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
  const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

  interface FakeSocket {
    open(): void;
    emit(data: unknown): void;
  }
  const sockets = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances;
  const socket = () => sockets().at(-1)!;

  describe("V1: a stream of events faster than one read", () => {

    it("an alert's own event during its first evidence read: that read's copies show, then the evidence is read once more", async () => {
      const detail = W5["/alerts/{paged}"] as { alert: AlertLike };
      const id = detail.alert.id;
      const page1 = W5["/alerts/{paged}/evidence?limit=2"];
      let release: (() => void) | undefined;
      const { calls } = mockApi([
        { method: "GET", path: `/alerts/${id}`, body: detail },
        { method: "GET", path: `/alerts/${id}/evidence`, body: () => (release ? page1 : new Promise((r) => (release = () => r(page1)))) },
      ]);
      const { queryClient } = renderApp(`/alerts/${id}`);
      await waitFor(() => expect(release).toBeDefined(), T);
      act(() => socket().open());
      act(() => socket().emit(alertFrame([{ ...detail.alert, count: 5 }])));
      await pause(100);
      // Not cancelled: nothing more is read while it is out.
      expect(gets(calls, `/alerts/${id}/evidence`)).toHaveLength(1);
      await act(async () => release!());
      await screen.findByTestId("evidence-copies", undefined, T);
      await waitFor(() => expect(gets(calls, `/alerts/${id}/evidence`)).toHaveLength(2), T);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      await pause(100);
      expect(gets(calls, `/alerts/${id}/evidence`)).toHaveLength(2);
    });
  });

  describe("GO1: Load more while an event's evidence refresh is out", () => {
    it("is held until the refresh lands, so the new copies come; then it loads the older page (Opus GO1)", async () => {
      const user = userEvent.setup();
      const detail = W5["/alerts/{paged}"] as { alert: Record<string, unknown> & { id: number } };
      const id = detail.alert.id;
      const page1 = W5["/alerts/{paged}/evidence?limit=2"] as { items: { seq: number; qname: string }[]; total: number };
      const page2 = W5["/alerts/{paged}/evidence?limit=2&cursor=1"];
      const extra = { ...page1.items[1], seq: 99, qname: "new.malware.example" };
      let stored = false;
      let release: (() => void) | undefined;
      const { calls } = mockApi([
        { method: "GET", path: `/alerts/${id}`, body: detail },
        {
          method: "GET",
          path: `/alerts/${id}/evidence`,
          body: (c: Call) => {
            if (c.query.get("cursor")) return page2;
            if (!stored) return page1;
            const fresh = { ...page1, items: [extra, ...page1.items], total: page1.total + 1 };
            return new Promise((r) => (release = () => r(fresh)));
          },
        },
      ]);
      const { queryClient } = renderApp(`/alerts/${id}`);
      await screen.findByTestId("evidence-copies", undefined, T);
      const more = screen.getByRole("button", { name: "Load older copies" });
      expect(more).toBeEnabled();
      // A copy is stored and the alert's event refreshes the evidence (useEvidenceRefresh's call).
      stored = true;
      act(() => invalidateFresh(queryClient, { queryKey: qk.alertEvidence(String(id)), exact: true }));
      await waitFor(() => expect(release).toBeDefined(), T);
      expect(more).toBeDisabled();
      await user.click(more);
      expect(gets(calls, `/alerts/${id}/evidence`).filter((c) => c.query.get("cursor"))).toHaveLength(0);
      await act(async () => release!());
      await waitFor(() => expect(screen.getByRole("table", { name: "Evidence copies" })).toHaveTextContent("new.malware.example"), T);
      await waitFor(() => expect(more).toBeEnabled(), T);
      await user.click(more);
      await waitFor(() => expect(gets(calls, `/alerts/${id}/evidence`).filter((c) => c.query.get("cursor"))).toHaveLength(1), T);
    });
  });
});

describe("an alert's own event during the first evidence read", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
  const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

  interface FakeSocket {
    open(): void;
    emit(data: unknown): void;
  }
  const socket = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances.at(-1)!;

  describe("U5: an event during a first read in flight reads again after it", () => {
    it("an alert's own event during its first evidence read reads the evidence again after it", async () => {
      const detail = W5["/alerts/{paged}"] as { alert: AlertLike };
      const id = detail.alert.id;
      const page1 = W5["/alerts/{paged}/evidence?limit=2"];
      let release: (() => void) | undefined;
      const { calls } = mockApi([
        { method: "GET", path: `/alerts/${id}`, body: detail },
        { method: "GET", path: `/alerts/${id}/evidence`, body: () => (release ? page1 : new Promise((r) => (release = () => r(page1)))) },
      ]);
      const { queryClient } = renderApp(`/alerts/${id}`);
      await waitFor(() => expect(release).toBeDefined(), T);
      act(() => socket().open());
      // A raise adds copies after the read was answered.
      act(() => socket().emit(alertFrame([{ ...detail.alert, count: 5 }])));
      await act(async () => release!());
      await screen.findByTestId("evidence-copies", undefined, T);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      await pause(100);
      expect(gets(calls, `/alerts/${id}/evidence`)).toHaveLength(2);
    });

  });
});

describe("an open copy stays with its record; a download is one run of copies", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

  describe("V4: an open evidence copy stays with its record when newer copies come first", () => {
    it("keeps the selected record open, and its reply's wire, when a newer copy shifts the rows", async () => {
      const user = userEvent.setup();
      const saved = captureDownloads();
      const detail = W5["/alerts/{paged}"] as { alert: { id: number } };
      const id = detail.alert.id;
      const shape = W5["/alerts/{paged}/evidence?limit=2"] as EvidenceView;
      const selected = { ...shape.items[0]!, qname: "selected.malware.example", edge: "edge/one", seq: 500, response: "AQ==" };
      const newer = { ...selected, qname: "newer.malware.example", seq: 501, id: `${selected.id}-501`, response: "Ag==" };
      let page: EvidenceView = { ...shape, items: [selected], total: 1, next_cursor: null };
      mockApi([
        { method: "GET", path: `/alerts/${id}`, body: detail },
        { method: "GET", path: `/alerts/${id}/evidence`, body: () => page },
      ]);
      const app = renderApp(`/alerts/${id}`);
      const table = await screen.findByRole("table", { name: "Evidence copies" }, T);
      await user.click(within(table).getByText(selected.qname));
      // A copy opens beside the list, named by its record in the URL.
      const sheet = await screen.findByRole("dialog", undefined, T);
      await within(sheet).findByRole("button", { name: "Download the reply's wire" }, T);
      page = { ...page, items: [newer, selected], total: 2 };
      await act(() => app.queryClient.invalidateQueries({ queryKey: qk.alertEvidence(id) }));
      await waitFor(() => expect(within(table).getAllByRole("row", { hidden: true })).toHaveLength(3), T);
      const rows = within(table).getAllByRole("row", { hidden: true });
      // Header, newer, selected; the open copy is still the selected one.
      expect(rows[1]).toHaveTextContent(newer.qname);
      expect(rows[2]).toHaveTextContent(selected.qname);
      expect(sheet).toHaveTextContent(/"seq": 500/);
      expect(sheet).not.toHaveTextContent(/"seq": 501/);
      await user.click(within(sheet).getByRole("button", { name: "Download the reply's wire" }));
      expect(saved).toHaveLength(1);
      expect(new Uint8Array(await saved[0]!.blob.arrayBuffer())).toEqual(new Uint8Array([1]));
      expect(saved[0]!.name).toBe(`alert-${id}-reply-edge_one-500.bin`);
      // Closing it leaves the list; the newer one opens its own.
      await user.keyboard("{Escape}");
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      await user.click(within(table).getByText(newer.qname));
      const next = await screen.findByRole("dialog", undefined, T);
      expect(next).toHaveTextContent(/"seq": 501/);
      expect(next).not.toHaveTextContent(/"seq": 500/);
    });

    it("names copies by core's record (edge, boot, seq), each once (unit)", () => {
      const shape = (W5["/alerts/{paged}/evidence"] as EvidenceView).items;
      const keys = copyKeys(shape);
      expect(new Set(keys).size).toBe(shape.length);
      expect(copyKeys([shape[1]!, shape[0]!])).toEqual([keys[1], keys[0]]);
      // A record twice (never from core: its copies are unique per record) still gets two keys.
      expect(new Set(copyKeys([shape[0]!, shape[0]!])).size).toBe(2);
    });
  });

  describe("V5: a whole-evidence download checks it read one run of copies", () => {
    const shape = W5["/alerts/{paged}/evidence?limit=2"] as EvidenceView;
    const copy = (seq: number) => ({ ...shape.items[0], seq, id: `r-${seq}` });
    const later = shape.next_cursor!;

    it("retries a bounded number of times when the pages' total and copies differ, then says so", async () => {
      const first = { ...shape, items: Array.from({ length: 500 }, (_, i) => copy(1000 - i)), total: 501, next_cursor: later };
      const { calls } = mockApi([
        { method: "GET", path: "/alerts/123/evidence", body: (c: Call) => (c.query.has("cursor") ? { ...shape, items: [copy(500)], next_cursor: null, total: 502 } : first) },
      ]);
      const got = await fetchAllEvidence(123);
      expect(got.consistent).toBe(false);
      expect(got.evidence.items).toHaveLength(501);
      expect(got.evidence.total).toBe(502);
      expect(gets(calls, "/alerts/123/evidence").length).toBeLessThanOrEqual(9);
    });

    it("a read that copies came into is read again, and the next consistent read is the download", async () => {
      let arrivals = 1;
      const head = () => [copy(2000 + arrivals), ...Array.from({ length: 499 }, (_, i) => copy(1000 - i))];
      mockApi([
        {
          method: "GET",
          path: "/alerts/123/evidence",
          body: (c: Call) => {
            if (c.query.has("cursor")) {
              const v = { ...shape, items: [copy(400)], next_cursor: null, total: 501 };
              // One more copy stored while the first read paged: the head moved.
              if (arrivals === 1) arrivals = 2;
              return v;
            }
            return { ...shape, items: head().slice(0, Number(c.query.get("limit") ?? 100)), total: 501, next_cursor: later };
          },
        },
      ]);
      const got = await fetchAllEvidence(123);
      expect(got.consistent).toBe(true);
      expect(got.evidence.items[0]!.seq).toBe(2002);
      expect(got.evidence.items).toHaveLength(501);
    });

    it("a run is one count: pages agreeing on a total they don't hold, or a head whose total moved, are read again", async () => {
      // Totals agree, a copy is missing (core never answers so, but a copy it couldn't parse).
      mockApi([
        { method: "GET", path: "/alerts/123/evidence", body: (c: Call) => (c.query.has("cursor") ? { ...shape, items: [], next_cursor: null, total: 3 } : { ...shape, items: [copy(9), copy(8)], total: 3, next_cursor: later }) },
      ]);
      expect((await fetchAllEvidence(123)).consistent).toBe(false);
      // Every page agrees, but the newest copy's total moved by the end.
      const { calls } = mockApi([
        {
          method: "GET",
          path: "/alerts/124/evidence",
          body: (c: Call) => (c.query.has("cursor") ? { ...shape, items: [copy(7)], next_cursor: null, total: 3 } : { ...shape, items: [copy(9), copy(8)], total: c.query.get("limit") === "1" ? 4 : 3, next_cursor: later }),
        },
      ]);
      expect((await fetchAllEvidence(124)).consistent).toBe(false);
      expect(gets(calls, "/alerts/124/evidence").filter((c) => c.query.get("limit") === "1")).toHaveLength(3);
    });

    it("one page is one snapshot: read once, nothing more", async () => {
      const { calls } = mockApi([{ method: "GET", path: "/alerts/125/evidence", body: { ...shape, items: [copy(9), copy(8)], total: 2, next_cursor: null } }]);
      const got = await fetchAllEvidence(125);
      expect(got.consistent).toBe(true);
      expect(gets(calls, "/alerts/125/evidence").map((c) => c.query.get("limit"))).toEqual(["500"]);
    });

    it("saves what it read and warns when the evidence kept changing", async () => {
      const user = userEvent.setup();
      const saved = captureDownloads();
      const detail = W5["/alerts/{paged}"] as { alert: { id: number } };
      const id = detail.alert.id;
      const first = { ...shape, items: [copy(9), copy(8)], total: 3, next_cursor: later };
      mockApi([
        { method: "GET", path: `/alerts/${id}`, body: detail },
        { method: "GET", path: `/alerts/${id}/evidence`, body: (c: Call) => (c.query.has("cursor") ? { ...shape, items: [copy(7)], next_cursor: null, total: 4 } : first) },
      ]);
      renderApp(`/alerts/${id}`);
      await screen.findByTestId("evidence-copies", undefined, T);
      await user.click(screen.getByRole("button", { name: "Download evidence" }));
      await waitFor(() => expect(saved).toHaveLength(1), T);
      expect(await screen.findByText(/changed while it downloaded/, undefined, T)).toHaveTextContent("3 of 4 copies");
    });
  });
});

describe("evidence is read again only for its own alert, at most every 30 s", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

  interface FakeSocket {
    open(): void;
    emit(data: unknown): void;
  }
  const socket = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances.at(-1)!;

  // Z6 (the trial graph charted every edge's would-blocks with a note) is replaced: core 720be97
  // counts them per edge, so the graph follows the edge selector (ui-cf2.test.tsx, P6).

  describe("Z3: alert evidence is read again only for its own alert, at most every 30 s", () => {
    it("ignores other alerts' events and reads its own alert's evidence once now and once at the end of the interval", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      try {
        const a = W5["/alerts/{category_blocked}"] as { alert: AlertLike };
        const id = a.alert.id;
        const { calls } = mockApi([
          { method: "GET", path: `/alerts/${id}`, body: a },
          { method: "GET", path: `/alerts/${id}/evidence`, body: W5["/alerts/{category_blocked}/evidence"] },
        ]);
        const { queryClient } = renderApp(`/alerts/${id}`);
        await screen.findByText(/Copies \(/, undefined, T);
        // Events come through the page's event socket (applyEvent, then the page's own listeners).
        act(() => socket().open());
        const emit = (alert: AlertLike) => act(() => socket().emit(alertFrame([alert])));
        const ev = () => gets(calls, `/alerts/${id}/evidence`).length;
        expect(ev()).toBe(1);
        for (let i = 0; i < 5; i++) emit({ id: 999, kind: "edge_offline", state: "open" });
        await act(() => vi.advanceTimersByTimeAsync(31_000));
        expect(ev()).toBe(1);
        // Its own alert raised again three times: one read now, one at the end of the interval.
        for (let i = 0; i < 3; i++) emit({ ...a.alert, count: 2 + i });
        await waitFor(() => expect(ev()).toBe(2), T);
        await act(() => vi.advanceTimersByTimeAsync(10_000));
        expect(ev()).toBe(2);
        await act(() => vi.advanceTimersByTimeAsync(21_000));
        await waitFor(() => expect(ev()).toBe(3), T);
        await act(() => vi.advanceTimersByTimeAsync(60_000));
        expect(ev()).toBe(3);
        // Its deletion reads nothing more.
        emit({ id, kind: a.alert.kind, deleted: true });
        await act(() => vi.advanceTimersByTimeAsync(31_000));
        expect(ev()).toBe(3);
        expect(queryClient.getQueryCache().find({ queryKey: ["alerts"], exact: false, predicate: (q) => q.queryKey.includes("evidence") })).toBeUndefined();
      } finally {
        vi.useRealTimers();
      }
    });
  });
});

describe("evidence copies, newest stored first", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

  describe("P3: evidence newest stored first (core c58ba80)", () => {
    const detail = W5["/alerts/{paged}"] as { alert: Alert };
    const id = detail.alert.id;
    const page1 = W5["/alerts/{paged}/evidence?limit=2"] as EvidenceView;
    const page2 = W5["/alerts/{paged}/evidence?limit=2&cursor=1"] as EvidenceView;
    const second = W5["second edge"] as string;

    it("lists the copy stored last first, though its event time is older, then the older copies", async () => {
      const user = userEvent.setup();
      expect(page1.items[0]!.edge).toBe(second);
      expect(Date.parse(page1.items[0]!.ts)).toBeLessThan(Date.parse(page1.items[1]!.ts));
      mockApi([
        { method: "GET", path: `/alerts/${id}`, body: detail },
        { method: "GET", path: `/alerts/${id}/evidence`, body: (c: Call) => (c.query.get("cursor") ? page2 : page1) },
      ]);
      renderApp(`/alerts/${id}`);
      const copies = await screen.findByRole("table", { name: "Evidence copies" }, T);
      const edges = () => within(copies).getAllByRole("row").slice(1).map((r) => (r as HTMLTableRowElement).cells[4]!.textContent);
      expect(edges()).toEqual([second, page1.items[1]!.edge]);
      await user.click(screen.getByRole("button", { name: "Load older copies" }));
      await waitFor(() => expect(edges()).toHaveLength(4), T);
      expect(edges()).toEqual([...page1.items, ...page2.items].map((i) => i.edge));
    });

    it("says when newer copies were stored after the first page was read, and shows them from a fresh first page", async () => {
      const user = userEvent.setup();
      let stored = false;
      const extra = { ...page1.items[1], seq: 99, qname: "new.malware.example" };
      const { calls } = mockApi([
        { method: "GET", path: `/alerts/${id}`, body: detail },
        {
          method: "GET",
          path: `/alerts/${id}/evidence`,
          body: (c: Call) => {
            // A copy stored after the first page's read: the next page counts it in its total, and it
            // comes first on a fresh first page.
            if (c.query.get("cursor")) {
              stored = true;
              return { ...page2, total: 5 };
            }
            return stored ? { ...page1, items: [extra, ...page1.items], total: 5 } : page1;
          },
        },
      ]);
      renderApp(`/alerts/${id}`);
      await screen.findByTestId("evidence-copies", undefined, T);
      expect(screen.queryByTestId("evidence-newer")).toBeNull();
      await user.click(screen.getByRole("button", { name: "Load older copies" }));
      const newer = await screen.findByTestId("evidence-newer", undefined, T);
      expect(newer).toHaveTextContent("1 newer copy was stored since the first page was read.");
      expect(screen.getByTestId("evidence-copies")).toHaveTextContent("Copies (4 of 5)");
      const n = gets(calls, `/alerts/${id}/evidence`).length;
      await user.click(within(newer).getByRole("button", { name: "Show the newest" }));
      await waitFor(() => expect(screen.getByTestId("evidence-copies")).toHaveTextContent("Copies (5)"), T);
      expect(gets(calls, `/alerts/${id}/evidence`).slice(n)[0]!.query.get("cursor")).toBeNull();
      expect(within(screen.getByRole("table", { name: "Evidence copies" })).getAllByRole("row")[1]).toHaveTextContent("new.malware.example");
      expect(screen.queryByTestId("evidence-newer")).toBeNull();
    });

  });
});

describe("evidence paged with core's cursor", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

  interface FakeSocket {
    open(): void;
    emit(data: unknown): void;
  }
  const socket = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances.at(-1)!;

  describe("P4: evidence paged with core's cursor (newest stored first since core c58ba80)", () => {
    const detail = W5["/alerts/{paged}"] as { alert: AlertLike };
    const id = detail.alert.id;
    const page1 = W5["/alerts/{paged}/evidence?limit=2"] as EvidenceView;
    const page2 = W5["/alerts/{paged}/evidence?limit=2&cursor=1"] as EvidenceView;
    const all = W5["/alerts/{paged}/evidence"] as EvidenceView;
    const routes = (fail = () => false) => [
      { method: "GET", path: `/alerts/${id}`, body: detail },
      {
        method: "GET",
        path: `/alerts/${id}/evidence`,
        body: (c: Call) => {
          // The download's pages (500 a request) are the captured pages too, so it follows cursors.
          if (!c.query.get("cursor")) return page1;
          if (fail()) return reply(503, { error: { code: "unavailable", message: "core is busy" } });
          return c.query.get("cursor") === page1.next_cursor ? page2 : reply(400, { error: { code: "bad_request", message: "bad cursor" } });
        },
      },
    ];

    it("shows the first page with core's total, and loads older copies from its cursor", async () => {
      const user = userEvent.setup();
      const { calls } = mockApi(routes());
      renderApp(`/alerts/${id}`);
      expect(page1.total).toBe(4);
      expect(await screen.findByTestId("evidence-copies", undefined, T)).toHaveTextContent("Copies (2 of 4)");
      expect(gets(calls, `/alerts/${id}/evidence`)[0]!.query.get("limit")).toBe("100");
      // The first page's breakdown and rule.
      expect(screen.getByText(/Copies records for malware\.example/)).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: "Load older copies" }));
      await waitFor(() => expect(screen.getByTestId("evidence-copies")).toHaveTextContent("Copies (4)"), T);
      expect(gets(calls, `/alerts/${id}/evidence`)[1]!.query.get("cursor")).toBe(page1.next_cursor);
      expect(within(screen.getByRole("table", { name: "Evidence copies" })).getAllByRole("row")).toHaveLength(5);
      expect(screen.queryByRole("button", { name: "Load older copies" })).toBeNull();
      // The breakdown still comes from the first page (later pages carry none).
      expect(screen.getByRole("table", { name: "Evidence counts per name" })).toHaveTextContent("malware.example");
    });

    it("keeps the copies when Load older fails, with Retry for that page", async () => {
      const user = userEvent.setup();
      let failing = true;
      mockApi(routes(() => failing));
      renderApp(`/alerts/${id}`);
      await screen.findByTestId("evidence-copies", undefined, T);
      await user.click(screen.getByRole("button", { name: "Load older copies" }));
      const error = await screen.findByTestId("next-page-error", undefined, T);
      expect(error).toHaveTextContent("core is busy");
      expect(screen.getByTestId("evidence-copies")).toHaveTextContent("Copies (2 of 4)");
      // Under the copies only: not as the evidence's error, nor as a failed refresh above it.
      expect(screen.queryByTestId("error-state")).toBeNull();
      expect(screen.queryByTestId("refetch-error")).toBeNull();
      expect(screen.getAllByText(/core is busy/)).toHaveLength(1);
      failing = false;
      await user.click(within(error).getByRole("button", { name: /Retry/ }));
      await waitFor(() => expect(screen.getByTestId("evidence-copies")).toHaveTextContent("Copies (4)"), T);
    });

    it("downloads every page (at most 500 copies a request), joined", async () => {
      const user = userEvent.setup();
      const saved = captureDownloads();
      const { calls } = mockApi(routes());
      renderApp(`/alerts/${id}`);
      await screen.findByTestId("evidence-copies", undefined, T);
      await user.click(screen.getByRole("button", { name: "Download evidence" }));
      await waitFor(() => expect(saved).toHaveLength(1), T);
      const download = gets(calls, `/alerts/${id}/evidence`).filter((c) => c.query.get("limit") === "500");
      expect(download.map((c) => c.query.get("cursor"))).toEqual([null, page1.next_cursor]);
      const raw: unknown = JSON.parse(await saved[0]!.blob.text());
      const got = raw as EvidenceView;
      expect(got.items.map((i) => [i.edge, i.seq])).toEqual(all.items.map((i) => [i.edge, i.seq]));
      expect(got.total).toBe(4);
      expect(got.next_cursor).toBeNull();
    });

    it("reads the loaded pages again for its own alert's events only, at most every 30 s", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      try {
        const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
        const { calls } = mockApi(routes());
        renderApp(`/alerts/${id}`);
        await screen.findByTestId("evidence-copies", undefined, T);
        await user.click(screen.getByRole("button", { name: "Load older copies" }));
        await waitFor(() => expect(screen.getByTestId("evidence-copies")).toHaveTextContent("Copies (4)"), T);
        act(() => socket().open());
        const reads = () => gets(calls, `/alerts/${id}/evidence`);
        const n = reads().length;
        // Its own alert's event right after the pages were read: one read at the end of the interval.
        act(() => socket().emit(alertFrame([{ ...detail.alert, count: 4 }])));
        await act(() => vi.advanceTimersByTimeAsync(10_000));
        expect(reads()).toHaveLength(n);
        await act(() => vi.advanceTimersByTimeAsync(21_000));
        // Both loaded pages, in order: the second from the first page's fresh cursor.
        await waitFor(() => expect(reads()).toHaveLength(n + 2), T);
        expect(reads().slice(n).map((c) => c.query.get("cursor"))).toEqual([null, page1.next_cursor]);
        // Other alerts' events read nothing.
        act(() => socket().emit(alertFrame([{ id: id + 1000, kind: "edge_offline" }])));
        await act(() => vi.advanceTimersByTimeAsync(31_000));
        expect(reads()).toHaveLength(n + 2);
        // Past the interval: at once.
        act(() => socket().emit(alertFrame([{ ...detail.alert, count: 5 }])));
        await waitFor(() => expect(reads()).toHaveLength(n + 4), T);
      } finally {
        vi.useRealTimers();
      }
    });

    it("joins pages: the first page's breakdown and rule, every copy, each answer once, the last page's total and cursor (unit)", () => {
      const a = { answer_id: "x", source: "log", wire: "AA==", records: [] };
      const b = { answer_id: "y", source: "log", wire: "AA==", records: [] };
      const joined = joinEvidence([
        { ...page1, answers: [a] },
        // Read after the first page: a copy stored meanwhile counts in its total.
        { ...page2, answers: [a, b], total: 5, next_cursor: "next" },
      ]);
      expect(joined.items.map((i) => [i.edge, i.seq])).toEqual([...page1.items, ...page2.items].map((i) => [i.edge, i.seq]));
      expect(joined.answers.map((x) => x.answer_id)).toEqual(["x", "y"]);
      expect(joined.counts).toEqual(page1.counts);
      expect(joined.rule).toEqual(page1.rule);
      expect([joined.total, joined.next_cursor]).toEqual([5, "next"]);
      expect(joinEvidence([page1])).toMatchObject({ total: 4, next_cursor: page1.next_cursor });
    });
  });
});

describe("evidence and the coalesced alert event", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

  interface FakeSocket {
    open(): void;
    emit(data: unknown): void;
  }
  const socket = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances.at(-1)!;

  const RAISED = capturedTruncated("raised");

  describe("C2: the coalesced alert event (core a3eb6d5)", () => {

    it("reads an alert's evidence when the event lists it, not deleted, or lists only some; not for other alerts nor once it is deleted", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      try {
        const a = W5["/alerts/{paged}"] as { alert: AlertLike };
        const id = a.alert.id;
        expect(RAISED.data.alerts.some((x) => x.id === id)).toBe(false);
        const { calls } = mockApi([
          { method: "GET", path: `/alerts/${id}`, body: a },
          { method: "GET", path: `/alerts/${id}/evidence`, body: W5["/alerts/{paged}/evidence"] },
        ]);
        renderApp(`/alerts/${id}`);
        await screen.findByTestId("evidence-copies", undefined, T);
        act(() => socket().open());
        const ev = () => gets(calls, `/alerts/${id}/evidence`).length;
        const past = () => act(() => vi.advanceTimersByTimeAsync(EVIDENCE_REFRESH_MS + 1000));
        await past();
        expect(ev()).toBe(1);
        // Other alerts, all listed: nothing.
        act(() => socket().emit(alertFrame([{ id: id + 1000 }, { id: id + 1001, deleted: true }])));
        await past();
        expect(ev()).toBe(1);
        // Listed among others: read.
        act(() => socket().emit(alertFrame([{ id: id + 1000 }, { ...a.alert, count: 9 }, { id: id + 1002 }])));
        await waitFor(() => expect(ev()).toBe(2), T);
        await past();
        // Not listed, but the event lists only some (the captured burst): read.
        act(() => socket().emit(RAISED));
        await waitFor(() => expect(ev()).toBe(3), T);
        await past();
        // Listed as deleted, even in an event that lists only some: gone with its evidence.
        act(() => socket().emit(truncatedAlertFrame([{ id: id + 1000 }, { id, kind: a.alert.kind, count: 9, deleted: true }])));
        await past();
        expect(ev()).toBe(3);
      } finally {
        vi.useRealTimers();
      }
    });
  });
});

describe("what an alert copies, its counts and copies", () => {
  const T = { timeout: 8000 };
  type Rec = Record<string, unknown>;

  describe("alert evidence (GET alerts/{id}/evidence)", () => {
    const alert = (kind: string) => W5[`/alerts/{${kind}}`] as { alert: { id: number } };

    it("says a root alert copies the root's own records only", async () => {
      const ev = W5["/alerts/{category_blocked}/evidence"] as { rule: Rec };
      const id = alert("category_blocked").alert.id;
      mockApi([
        { method: "GET", path: `/alerts/${id}`, body: alert("category_blocked") },
        { method: "GET", path: `/alerts/${id}/evidence`, body: { ...ev, rule: { domain: "." } } },
      ]);
      renderApp(`/alerts/${id}`);
      expect(await screen.findByText("Copies records for the DNS root itself.", undefined, T)).toBeInTheDocument();
    });

    it("shows what a security alert copies, its counts and copies, and saves the evidence", async () => {
      const user = userEvent.setup();
      const saved = captureDownloads();
      const ev = W5["/alerts/{category_blocked}/evidence"];
      const id = alert("category_blocked").alert.id;
      mockApi([
        { method: "GET", path: `/alerts/${id}`, body: alert("category_blocked") },
        { method: "GET", path: `/alerts/${id}/evidence`, body: ev },
      ]);
      renderApp(`/alerts/${id}`);
      // The rule and the counts name the device as the records do, by its MAC.
      expect(await screen.findByText("Copies records for ads.example and names under it, from 02:11:22:33:44:55.", undefined, T)).toBeInTheDocument();
      const clients = screen.getByRole("table", { name: "Evidence counts per client" });
      expect(within(clients).getByText("02:11:22:33:44:55")).toBeInTheDocument();
      const names = screen.getByRole("table", { name: "Evidence counts per name" });
      expect(within(names).getByText("ads.example")).toBeInTheDocument();
      const copies = screen.getByRole("table", { name: "Evidence copies" });
      await user.click(within(copies).getByText("ads.example"));
      const sheet = await screen.findByRole("dialog", undefined, T);
      expect(within(sheet).getByText("The copy as core stored it")).toBeInTheDocument();
      expect(sheet).toHaveTextContent(/"versions"/);
      await user.keyboard("{Escape}");
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      await user.click(screen.getByRole("button", { name: "Download evidence" }));
      expect(saved.at(-1)!.name).toBe(`alert-${id}-evidence.json`);
      expect(JSON.parse(await saved.at(-1)!.blob.text())).toEqual(ev);
    });

    it("a copy says what decided it in the words of the record's page, and at phone width its time is under the name only", async () => {
      const user = userEvent.setup();
      const narrow = vi.spyOn(window, "matchMedia").mockImplementation(
        (query: string) => ({ matches: query === "(max-width: 639.98px)", media: query, addEventListener: () => {}, removeEventListener: () => {} }) as unknown as MediaQueryList,
      );
      try {
        const ev = W5["/alerts/{category_blocked}/evidence"] as EvidenceView;
        const id = alert("category_blocked").alert.id;
        const copy = { ...ev.items[0], decision: "block", profile: "p1", reason: { step: 3, bundle: "b1", kind: "exact", stage: "query" } };
        mockApi([
          { method: "GET", path: `/alerts/${id}`, body: alert("category_blocked") },
          { method: "GET", path: `/alerts/${id}/evidence`, body: { ...ev, items: [copy] } },
        ]);
        renderApp(`/alerts/${id}`);
        const copies = await screen.findByRole("table", { name: "Evidence copies" }, T);
        // The Time column is not a column at this width (the time is under the name), nor a line of the row's disclosure.
        expect(within(copies).getAllByRole("columnheader", { hidden: true }).find((h) => h.textContent === "Time")!.className).toContain("max-sm:hidden");
        await user.click(within(copies).getByRole("button", { name: `More about ${String(copy.qname)}` }));
        const more = copies.querySelector("[data-slot=row-detail]") as HTMLElement;
        expect(more).toHaveTextContent("Device");
        expect(more).not.toHaveTextContent("Time");
        await user.click(within(copies).getByText(String(copy.qname)));
        const sheet = await screen.findByRole("dialog", undefined, T);
        expect(sheet).toHaveTextContent(/The block bundle b1 matched/);
        expect(sheet).not.toHaveTextContent("step 3 · b1");
      } finally {
        narrow.mockRestore();
      }
    });

    it("saves an answer the copies reference, and counts past 1,000 distinct as others", async () => {
      const user = userEvent.setup();
      const saved = captureDownloads();
      const answer = recordDetail(3).answer as { id: string; wire: string; records: string[] };
      const ev = {
        ...(W5["/alerts/{category_blocked}/evidence"] as Rec),
        answers: [{ answer_id: answer.id, source: "log", wire: answer.wire, records: answer.records }],
        counts: { client: { tablet: 1 }, client_other: { "": 7 }, name: { "ads.example": 1 } },
        incomplete: true,
      };
      const id = alert("category_blocked").alert.id;
      mockApi([
        { method: "GET", path: `/alerts/${id}`, body: alert("category_blocked") },
        { method: "GET", path: `/alerts/${id}/evidence`, body: ev },
      ]);
      renderApp(`/alerts/${id}`);
      await user.click(await screen.findByRole("button", { name: "Download wire" }, T));
      expect(saved.at(-1)!.name).toBe(`alert-${id}-answer-${answer.id}.bin`);
      expect(new Uint8Array(await saved.at(-1)!.blob.arrayBuffer())).toEqual(b64bytes(answer.wire));
      expect(screen.getByText(/Breakdown incomplete/)).toBeInTheDocument();
      const clients = screen.getByRole("table", { name: "Evidence counts per client" });
      expect(within(clients).getByText("others (past 1,000 distinct)")).toBeInTheDocument();
      expect(within(clients).getByText("7")).toBeInTheDocument();
    });

  });
});
