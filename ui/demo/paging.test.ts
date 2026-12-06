// Demo API keyset pagination: prepending or deleting rows mid-pagination keeps cursors stable
// without duplicating or skipping rows (matching picket-core's keyset cursors).
import { describe, expect, it } from "vitest";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import type { Alert, LogRecord } from "../src/api/types";
import { handle } from "./api";
import { deleteAlertEvidence } from "./investigate";
import { compareKeyDesc, iso, logCursorKey, seed } from "./seed";

function makeDemo(now = Date.now()) {
  const state = seed({ ...wave5, ...core }, now);
  const get = (path: string, params: Record<string, string> = {}) =>
    handle(state, "GET", path, new URLSearchParams(params), undefined, now);
  return { state, get, now };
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

  it("keeps the answers captured in alert evidence when the source record changes", () => {
    const { state, get } = makeDemo();
    const alerts = (get("/alerts").body as { items: Alert[] }).items;
    const blocked = alerts.find((a) => a.kind === "category_blocked")!;
    const path = `/alerts/${blocked.id}/evidence`;
    const first = (get(path).body as { items: LogRecord[] }).items[0];
    const source = { ...first, id: "mutable-source", answers: ["192.0.2.1"] };
    state.logs.push(source);
    source.answers[0] = "192.0.2.2";
    const copies = (get(path).body as { items: LogRecord[] }).items;
    expect(copies.find((r) => r.id === source.id)?.answers).toEqual(["192.0.2.1"]);
  });

  it("paginates GET /alerts/{id}/evidence by monotonic storage id across late older copies, deletions, retention, and separate alerts", () => {
    const { state, get } = makeDemo();
    const alerts = (get("/alerts", { limit: "50" }).body as { items: Alert[] }).items;
    const blocked = alerts.find((a) => a.kind === "category_blocked" && (a.details as { domain?: unknown } | undefined)?.domain === "malware-c2.example.org")!;
    const answered = alerts.find((a) => a.kind === "category_answered" && (a.details as { domain?: unknown } | undefined)?.domain === "telemetry.badcdn.example")!;
    expect(blocked).toBeDefined();
    expect(answered).toBeDefined();

    type EvPage = { items: LogRecord[]; next_cursor: string | null; total: number };
    const ev = (alertId: number, params: Record<string, string> = {}) =>
      get(`/alerts/${alertId}/evidence`, params).body as EvPage;

    // Page 1 (limit=2) gives the 2 newest-stored copies + cursor; page 2 gives the next 2.
    const p1 = ev(blocked.id, { limit: "2" });
    const initialTotal = p1.total;
    expect(initialTotal).toBeGreaterThanOrEqual(4);
    expect(p1.items).toHaveLength(2);
    expect(p1.next_cursor).toBeTruthy();
    const p2Initial = ev(blocked.id, { limit: "2", cursor: p1.next_cursor! });
    expect(p2Initial.items).toHaveLength(2);
    const oldestInitial = p2Initial.items.at(-1)!;

    // Newly stored copy with an OLDER event timestamp (>= first_seen) lands FIRST on refresh
    // and stays strictly ahead of page 1's earlier cursor (matching core's alert_evidence.id DESC).
    const firstSeenMs = Date.parse(blocked.first_seen);
    const lateOlder: LogRecord = {
      ...oldestInitial,
      id: "late-older-copy",
      ts: iso(firstSeenMs + 1_000),
      seq: 77_001,
    };
    state.logs.push(lateOlder);
    state.logs.sort((a, b) => compareKeyDesc(logCursorKey(a), logCursorKey(b)));

    const refreshedP1 = ev(blocked.id, { limit: "2" });
    expect(refreshedP1.total).toBe(initialTotal + 1);
    expect(refreshedP1.items[0].id).toBe("late-older-copy");
    expect(refreshedP1.items[1].id).toBe(p1.items[0].id);

    const p2AfterLate = ev(blocked.id, { limit: "2", cursor: p1.next_cursor! });
    expect(p2AfterLate.items.map((r) => r.id)).toEqual(p2Initial.items.map((r) => r.id));
    expect(p2AfterLate.items.some((r) => r.id === "late-older-copy")).toBe(false);

    // Retention (first_seen): a matching record older than alert.first_seen is excluded.
    const beforeRetention: LogRecord = {
      ...oldestInitial,
      id: "expired-before-first-seen",
      ts: iso(firstSeenMs - 60_000),
      seq: 77_002,
    };
    state.logs.push(beforeRetention);
    expect(ev(blocked.id, { limit: "20" }).items.some((r) => r.id === "expired-before-first-seen")).toBe(false);
    expect(ev(blocked.id, { limit: "20" }).total).toBe(initialTotal + 1);

    // Expiring source logs from state.logs MUST retain independently stored alert evidence copies.
    const cursorRowId = p1.items.at(-1)!.id;
    const removedOlderId = p2Initial.items[0].id;
    state.logs = state.logs.filter((r) => r.id !== cursorRowId && r.id !== removedOlderId);
    const p2AfterLogExpiry = ev(blocked.id, { limit: "2", cursor: p1.next_cursor! });
    expect(p2AfterLogExpiry.items.map((r) => r.id)).toEqual(p2Initial.items.map((r) => r.id));
    expect(p2AfterLogExpiry.total).toBe(initialTotal + 1);

    // Deleting copies from the alert's own evidence store removes only that alert's copies and keeps cursors stable.
    expect(deleteAlertEvidence(state, blocked.id, [cursorRowId, removedOlderId])).toBe(2);
    const p2AfterDelete = ev(blocked.id, { limit: "2", cursor: p1.next_cursor! });
    expect(p2AfterDelete.items[0].id).toBe(oldestInitial.id);
    expect(p2AfterDelete.items.some((r) => r.id === "late-older-copy" || r.id === cursorRowId || r.id === removedOlderId)).toBe(false);

    // Separate alert maintains independent storage-ID ordering without disturbing the first alert.
    const otherP1 = ev(answered.id, { limit: "1" });
    expect(otherP1.total).toBe(2);
    expect(otherP1.next_cursor).toBeTruthy();
    const otherLate: LogRecord = {
      ...otherP1.items[0],
      id: "other-alert-late-older",
      ts: iso(Date.parse(answered.first_seen) + 500),
      seq: 77_003,
    };
    state.logs.push(otherLate);
    const otherRefreshed = ev(answered.id, { limit: "1" });
    expect(otherRefreshed.items[0].id).toBe("other-alert-late-older");
    const otherP2 = ev(answered.id, { limit: "2", cursor: otherP1.next_cursor! });
    expect(otherP2.items.some((r) => r.id === "other-alert-late-older")).toBe(false);
    expect(ev(blocked.id, { limit: "10" }).items.some((r) => r.id === "other-alert-late-older")).toBe(false);
  });

  it("captures evidence at insertion time identically with or without intervening GETs, retains copies across full log expiry, and isolates alert deletion", () => {
    const fixedNow = Date.parse("2026-11-10T10:30:00Z");
    const runOrderScenario = (interleaveGet: boolean) => {
      const { state, get } = makeDemo(fixedNow);
      const alerts = (get("/alerts", { limit: "50" }).body as { items: Alert[] }).items;
      const blocked = alerts.find((a) => a.kind === "category_blocked" && (a.details as { domain?: unknown } | undefined)?.domain === "malware-c2.example.org")!;
      const answered = alerts.find((a) => a.kind === "category_answered" && (a.details as { domain?: unknown } | undefined)?.domain === "telemetry.badcdn.example")!;
      type EvPage = { items: LogRecord[]; next_cursor: string | null; total: number };
      const ev = (alertId: number, params: Record<string, string> = {}) =>
        get(`/alerts/${alertId}/evidence`, params).body as EvPage;

      const template = ev(blocked.id, { limit: "1" }).items[0]!;
      const baseMs = Date.parse(blocked.first_seen) + 30_000;
      // Insert newer-timestamp copy FIRST, then older-timestamp copy SECOND.
      const insertedFirst: LogRecord = { ...template, id: "ins-first-newer-ts", ts: iso(baseMs + 20_000), seq: 88_001 };
      const insertedSecond: LogRecord = { ...template, id: "ins-second-older-ts", ts: iso(baseMs + 5_000), seq: 88_002 };

      state.logs.push(insertedFirst);
      if (interleaveGet) ev(blocked.id, { limit: "2" });
      state.logs.push(insertedSecond);

      const page = ev(blocked.id, { limit: "3" });
      return { state, get, blocked, answered, ev, headIds: page.items.map((r) => r.id), total: page.total };
    };

    const noGet = runOrderScenario(false);
    const withGet = runOrderScenario(true);
    // Insertion order (not GET timing or event timestamp) determines storage ID order identically in both runs.
    expect(noGet.headIds.slice(0, 2)).toEqual(["ins-second-older-ts", "ins-first-newer-ts"]);
    expect(noGet.headIds).toEqual(withGet.headIds);
    expect(noGet.total).toBe(withGet.total);

    // Expiring ALL source logs from state.logs empties GET /logs while preserving independently stored evidence copies.
    const { state, get, blocked, answered, ev } = noGet;
    const beforeExpiry = ev(blocked.id, { limit: "20" });
    const otherBeforeExpiry = ev(answered.id, { limit: "20" });
    state.logs = [];
    expect((get("/logs", { limit: "10" }).body as { items: LogRecord[] }).items).toEqual([]);
    const afterExpiry = ev(blocked.id, { limit: "20" });
    expect(afterExpiry.items.map((r) => r.id)).toEqual(beforeExpiry.items.map((r) => r.id));
    expect(afterExpiry.total).toBe(beforeExpiry.total);
    expect(ev(answered.id, { limit: "20" }).items.map((r) => r.id)).toEqual(otherBeforeExpiry.items.map((r) => r.id));

    // Deleting one alert removes only that alert's stored evidence while leaving sibling alerts intact.
    const del = handle(state, "DELETE", `/alerts/${blocked.id}`, new URLSearchParams(), undefined, fixedNow);
    expect(del.status).toBe(204);
    expect(get(`/alerts/${blocked.id}/evidence`).status).toBe(404);
    const otherAfterDelete = ev(answered.id, { limit: "20" });
    expect(otherAfterDelete.items.map((r) => r.id)).toEqual(otherBeforeExpiry.items.map((r) => r.id));

    // Records pushed BEFORE the very first handle() call still preserve insertion order over event timestamps.
    const early = makeDemo(fixedNow);
    const seedTpl = early.state.logs[0]!;
    const preFirst: LogRecord = { ...seedTpl, id: "pre-first-newer-ts", device: "a4:83:e7:01:02:03", qname: "malware-c2.example.org", ts: iso(fixedNow - 60_000), seq: 99_001 };
    const preSecond: LogRecord = { ...seedTpl, id: "pre-second-older-ts", device: "a4:83:e7:01:02:03", qname: "malware-c2.example.org", ts: iso(fixedNow - 120_000), seq: 99_002 };
    early.state.logs.push(preFirst);
    early.state.logs.push(preSecond);
    const earlyAlerts = (early.get("/alerts", { limit: "50" }).body as { items: Alert[] }).items;
    const earlyBlocked = earlyAlerts.find((a) => a.kind === "category_blocked" && (a.details as { domain?: unknown } | undefined)?.domain === "malware-c2.example.org")!;
    const earlyEv = early.get(`/alerts/${earlyBlocked.id}/evidence`, { limit: "3" }).body as { items: LogRecord[] };
    expect(earlyEv.items.slice(0, 2).map((r) => r.id)).toEqual(["pre-second-older-ts", "pre-first-newer-ts"]);
  });
});
