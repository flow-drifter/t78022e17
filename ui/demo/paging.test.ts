// Demo API keyset pagination: prepending or deleting rows mid-pagination keeps cursors stable
// without duplicating or skipping rows (matching picket-core's keyset cursors).
import { describe, expect, it } from "vitest";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import type { Alert, LogRecord } from "../src/api/types";
import { handle } from "./api";
import { compareKeyDesc, iso, logCursorKey, seed } from "./seed";

function makeDemo() {
  const state = seed({ ...wave5, ...core });
  const get = (path: string, params: Record<string, string> = {}) =>
    handle(state, "GET", path, new URLSearchParams(params), undefined);
  return { state, get };
}

describe("demo keyset pagination stability", () => {
  it("orders equal log timestamps by edge, boot, then numeric sequence across pages", () => {
    const { state, get } = makeDemo();
    get("/alerts");
    const template = state.logs[0];
    const row = (edge: string, boot: string, seq: number): LogRecord => ({
      ...template,
      edge,
      boot,
      seq,
      id: Buffer.from([template.ts, edge, boot, String(seq)].join("\t")).toString("base64url"),
    });
    const older = row("e-home", "b-demo", 9);
    const newer = row("e-home", "b-demo", 10);
    const otherBoot = row("e-home", "b-next", 1);
    const otherEdge = row("e-office", "b-demo", 1);
    state.logs = [older, otherEdge, newer, otherBoot];

    const page = (cursor?: string) => get("/logs", cursor ? { limit: "3", cursor } : { limit: "3" }).body as {
      items: LogRecord[];
      next_cursor: string | null;
    };
    const first = page();
    expect(first.items.map((r) => r.id)).toEqual([otherEdge.id, otherBoot.id, newer.id]);
    expect(first.next_cursor).toBeTruthy();
    state.logs = state.logs.filter((r) => r.id !== newer.id);
    const next = page(first.next_cursor!);
    expect(next.items.map((r) => r.id)).toEqual([older.id]);
    expect(next.next_cursor).toBeNull();
  });

  it("keeps GET /logs cursors stable when newer records arrive or the cursor record is removed", () => {
    const { state, get } = makeDemo();
    const p1 = get("/logs", { limit: "5" }).body as { items: LogRecord[]; next_cursor: string | null };
    expect(p1.items).toHaveLength(5);
    expect(p1.next_cursor).toBeTruthy();

    // Expected next 5 older records from the initial snapshot.
    const expectedNext = state.logs.slice(5, 10).map((r) => r.id);

    // Prepend 3 brand-new records ahead of page 1 (which would shift numeric offset pagination).
    const newestMs = Date.parse(state.logs[0].ts);
    const added = [1, 2, 3].map((i) => ({
      ...state.logs[0],
      id: `new-log-${i}`,
      ts: iso(newestMs + i * 1_000),
      qname: `fresh-${i}.example`,
    }));
    state.logs.push(...added);
    state.logs.sort((a, b) => compareKeyDesc(logCursorKey(a), logCursorKey(b)));

    const p2 = get("/logs", { limit: "5", cursor: p1.next_cursor! }).body as { items: LogRecord[]; next_cursor: string | null };
    expect(p2.items.map((r) => r.id)).toEqual(expectedNext);
    const combined = [...p1.items.map((r) => r.id), ...p2.items.map((r) => r.id)];
    expect(new Set(combined).size).toBe(combined.length);

    // Even if the exact cursor record of page 2 is removed, page 3 lands cleanly on the next older record.
    const cursorRowId = p2.items.at(-1)!.id;
    const expectedAfterRemoved = state.logs[state.logs.findIndex((r) => r.id === cursorRowId) + 1].id;
    state.logs = state.logs.filter((r) => r.id !== cursorRowId);
    const p3 = get("/logs", { limit: "3", cursor: p2.next_cursor! }).body as { items: LogRecord[]; next_cursor: string | null };
    expect(p3.items[0].id).toBe(expectedAfterRemoved);
    expect(p3.items.some((r) => combined.includes(r.id))).toBe(false);
  });

  it("keeps GET /alerts, GET /temp-allows, and GET /dnssec/results keyset cursors stable across shifts and numeric IDs", () => {
    const { state, get } = makeDemo();

    // 1. Alerts: prepending a newer alert does not duplicate page-1 rows on page 2.
    const a1 = get("/alerts", { limit: "3" }).body as { items: Alert[]; next_cursor: string | null };
    expect(a1.items).toHaveLength(3);
    expect(a1.next_cursor).toBeTruthy();
    const newestAlertMs = Math.max(...state.alerts.map((a) => Date.parse(a.last_seen)));
    state.alerts.push({
      ...state.alerts[0],
      id: 9999,
      dedupe_key: "shifted:9999",
      last_seen: iso(newestAlertMs + 10_000),
      first_seen: iso(newestAlertMs + 10_000),
    });
    const a2 = get("/alerts", { limit: "3", cursor: a1.next_cursor! }).body as { items: Alert[]; next_cursor: string | null };
    expect(a2.items).toHaveLength(3);
    expect(a2.items.some((a) => a1.items.some((p) => p.id === a.id))).toBe(false);
    expect(a2.items.some((a) => a.id === 9999)).toBe(false);

    // 2. Temporary allows: pages strictly without overlap.
    const t1 = get("/temp-allows", { limit: "2" }).body as { items: { edge: string; allow_id: string }[]; next_cursor: string | null };
    expect(t1.items).toHaveLength(2);
    expect(t1.next_cursor).toBeTruthy();
    const t2 = get("/temp-allows", { limit: "2", cursor: t1.next_cursor! }).body as { items: { edge: string; allow_id: string }[]; next_cursor: string | null };
    expect(t2.items).toHaveLength(2);
    const tKeys = [...t1.items, ...t2.items].map((a) => `${a.edge}/${a.allow_id}`);
    expect(new Set(tKeys).size).toBe(tKeys.length);

    // 3. DNSSEC results: numeric descending ID order (12, 11, 10, 9, 8, ...), never lexicographic ("9" > "12").
    const d1 = get("/dnssec/results", { limit: "3" }).body as { items: { id: number }[]; next_cursor: string | null };
    const d2 = get("/dnssec/results", { limit: "3", cursor: d1.next_cursor! }).body as { items: { id: number }[]; next_cursor: string | null };
    expect(d1.items.map((r) => r.id)).toEqual([12, 11, 10]);
    expect(d2.items.map((r) => r.id)).toEqual([9, 8, 7]);
  });
});
