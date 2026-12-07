// Demo API keyset pagination: prepending or deleting rows mid-pagination keeps cursors stable
// without duplicating or skipping rows (matching picket-core's keyset cursors).
import { describe, expect, it } from "vitest";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import type { Alert, LogRecord } from "../src/api/types";
import { handle } from "./api";
import { deleteAlertEvidence, demoEvidenceBookkeeping, ingestDemoLogs } from "./investigate";
import { compareKeyDesc, iso, logCursorKey, seed, type DemoState } from "./seed";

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

    // Late live capture: matching live records whose timestamp precedes alert.first_seen (e.g. 1s earlier)
    // ARE captured per Core's EvidenceRule::matches (unlike initial backfill).
    const lateBeforeFirstSeen: LogRecord = {
      ...oldestInitial,
      id: "late-live-before-first-seen",
      ts: iso(firstSeenMs - 1_000),
      seq: 77_002,
    };
    state.logs.push(lateBeforeFirstSeen);
    const afterLateBefore = ev(blocked.id, { limit: "20" });
    expect(afterLateBefore.items[0].id).toBe("late-live-before-first-seen");
    expect(afterLateBefore.total).toBe(initialTotal + 2);

    // Expiring source logs from state.logs MUST retain independently stored alert evidence copies.
    const cursorRowId = p1.items.at(-1)!.id;
    const removedOlderId = p2Initial.items[0].id;
    state.logs = state.logs.filter((r) => r.id !== cursorRowId && r.id !== removedOlderId);
    const p2AfterLogExpiry = ev(blocked.id, { limit: "2", cursor: p1.next_cursor! });
    expect(p2AfterLogExpiry.items.map((r) => r.id)).toEqual(p2Initial.items.map((r) => r.id));
    expect(p2AfterLogExpiry.total).toBe(initialTotal + 2);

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

    // Deleting one alert immediately frees only that alert's stored evidence while leaving sibling alerts intact.
    const statsBeforeDelete = demoEvidenceBookkeeping(state);
    const del = handle(state, "DELETE", `/alerts/${blocked.id}`, new URLSearchParams(), undefined, fixedNow);
    expect(del.status).toBe(204);
    const statsAfterDelete = demoEvidenceBookkeeping(state);
    expect(statsAfterDelete.alertCount).toBe(statsBeforeDelete.alertCount - 1);
    expect(statsAfterDelete.totalRows).toBe(statsBeforeDelete.totalRows - beforeExpiry.total);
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

  it("captures and retains evidence before first GET, survives empty-source startup, preserves replacement capture order, and distinguishes live vs backfill rules", () => {
    const fixedNow = Date.parse("2026-11-10T10:30:00Z");

    // 1. Insert AND expire BEFORE the very first GET on ordinary seed() startup: copy survives and empty source never throws.
    const { state: s1, get: get1 } = makeDemo(fixedNow);
    const blocked1 = s1.alerts.find((a) => a.kind === "category_blocked" && (a.details as { domain?: unknown } | undefined)?.domain === "malware-c2.example.org")!;
    expect(blocked1).toBeDefined();
    const tpl1 = s1.logs[0]!;
    const preGetCopy: LogRecord = {
      ...tpl1,
      id: "pre-get-inserted-then-expired",
      device: "a4:83:e7:01:02:03",
      qname: "malware-c2.example.org",
      ts: iso(Date.parse(blocked1.first_seen) - 1_000), // 1s BEFORE first_seen: live capture MUST keep it per Core!
      seq: 91_001,
    };
    s1.logs.push(preGetCopy);
    // Expire ALL source logs before any GET has ever been issued!
    s1.logs = [];
    expect(() => get1("/alerts")).not.toThrow();
    expect((get1("/logs").body as { items: LogRecord[] }).items).toEqual([]);
    const preGetEv = get1(`/alerts/${blocked1.id}/evidence`, { limit: "20" }).body as { items: LogRecord[]; total: number };
    expect(preGetEv.items[0]?.id).toBe("pre-get-inserted-then-expired");
    expect(preGetEv.total).toBeGreaterThanOrEqual(5);

    // 2. Expiring ALL logs immediately after seed() before first GET never throws on template.edge.
    const { state: sEmpty, get: getEmpty } = makeDemo(fixedNow);
    sEmpty.logs = [];
    expect(getEmpty("/alerts").status).toBe(200);
    expect((getEmpty("/logs").body as { items: LogRecord[] }).items).toEqual([]);

    // 3. Synthetic uninitialized base DemoState with empty logs and no investigation alerts passed directly to handle()
    //    never throws on template.edge and uses device-specific fallback templates so kids-console backfills both generated records.
    const baseFixture = seed({ ...wave5, ...core }, fixedNow);
    const rawState: DemoState = {
      ...baseFixture,
      logs: [],
      alerts: [],
    };
    expect(handle(rawState, "GET", "/alerts", new URLSearchParams(), undefined, fixedNow).status).toBe(200);
    const rawKidsMatches = rawState.alerts.filter(
      (a) => a.kind === "category_answered" && (a.details as { device?: unknown } | undefined)?.device === "kids-console",
    );
    expect(rawKidsMatches).toHaveLength(1);
    const rawKidsEv = handle(rawState, "GET", `/alerts/${rawKidsMatches[0].id}/evidence`, new URLSearchParams({ limit: "10" }), undefined, fixedNow).body as { items: LogRecord[]; total: number };
    expect(rawKidsEv.total).toBe(2);
    expect(rawKidsEv.items.every((r) => r.device === "kids-console")).toBe(true);

    // 4. Assigning a replacement array with two genuinely appended records preserves capture order ([611, 610]),
    //    even when 610 has a newer event timestamp than 611; cover unshift, splice, and ingestDemoLogs too.
    const { state: s2, get: get2 } = makeDemo(fixedNow);
    const blocked2 = s2.alerts.find((a) => a.kind === "category_blocked" && (a.details as { domain?: unknown } | undefined)?.domain === "malware-c2.example.org")!;
    const tpl2 = s2.logs[0]!;
    const baseMs = Date.parse(blocked2.first_seen) + 10_000;
    const rec610: LogRecord = { ...tpl2, id: "rec-610", device: "a4:83:e7:01:02:03", qname: "malware-c2.example.org", ts: iso(baseMs + 5_000), seq: 610 };
    const rec611: LogRecord = { ...tpl2, id: "rec-611", device: "a4:83:e7:01:02:03", qname: "malware-c2.example.org", ts: iso(baseMs + 1_000), seq: 611 };
    s2.logs = [...s2.logs, rec610, rec611];
    const afterAssign = get2(`/alerts/${blocked2.id}/evidence`, { limit: "5" }).body as { items: LogRecord[] };
    expect(afterAssign.items.slice(0, 2).map((r) => r.id)).toEqual(["rec-611", "rec-610"]);

    const recUnshift: LogRecord = { ...tpl2, id: "rec-unshift", device: "a4:83:e7:01:02:03", qname: "malware-c2.example.org", ts: iso(baseMs - 20_000), seq: 612 };
    s2.logs.unshift(recUnshift);
    const recSplice: LogRecord = { ...tpl2, id: "rec-splice", device: "a4:83:e7:01:02:03", qname: "malware-c2.example.org", ts: iso(baseMs - 30_000), seq: 613 };
    s2.logs.splice(0, 0, recSplice);
    const recIngest: LogRecord = { ...tpl2, id: "rec-ingest", device: "a4:83:e7:01:02:03", qname: "malware-c2.example.org", ts: iso(baseMs - 40_000), seq: 614 };
    ingestDemoLogs(s2, recIngest);
    const afterAllMutators = get2(`/alerts/${blocked2.id}/evidence`, { limit: "5" }).body as { items: LogRecord[] };
    expect(afterAllMutators.items.map((r) => r.id)).toEqual(["rec-ingest", "rec-splice", "rec-unshift", "rec-611", "rec-610"]);

    // 5. Distinguish backfill rules (excludes records before alert.first_seen) vs live capture (captures 1s before first_seen).
    const newAlertId = 8888;
    const alertStartMs = fixedNow - 60_000;
    const oldBeforeBackfill: LogRecord = { ...tpl2, id: "old-before-backfill", device: "a4:83:e7:01:02:03", qname: "backfill-scope.example", ts: iso(alertStartMs - 60_000), seq: 92_001 };
    const inBackfill: LogRecord = { ...tpl2, id: "in-backfill-window", device: "a4:83:e7:01:02:03", qname: "backfill-scope.example", ts: iso(alertStartMs + 10_000), seq: 92_002 };
    s2.logs.push(oldBeforeBackfill, inBackfill);
    s2.alerts.push({
      ...blocked2,
      id: newAlertId,
      dedupe_key: "category_blocked:backfill-scope",
      first_seen: iso(alertStartMs),
      last_seen: iso(alertStartMs + 10_000),
      details: { device: "a4:83:e7:01:02:03", domain: "backfill-scope.example" },
    });
    const backfilled = get2(`/alerts/${newAlertId}/evidence`, { limit: "10" }).body as { items: LogRecord[] };
    expect(backfilled.items.map((r) => r.id)).toEqual(["in-backfill-window"]);

    // Live record arriving AFTER the alert exists with ts 1s before first_seen IS captured per Core.
    const lateLive: LogRecord = { ...tpl2, id: "late-live-1s-before", device: "a4:83:e7:01:02:03", qname: "backfill-scope.example", ts: iso(alertStartMs - 1_000), seq: 92_003 };
    s2.logs.push(lateLive);
    const afterLateLive = get2(`/alerts/${newAlertId}/evidence`, { limit: "10" }).body as { items: LogRecord[] };
    expect(afterLateLive.items.map((r) => r.id)).toEqual(["late-live-1s-before", "in-backfill-window"]);

    // 6. Equivalent domain spelling keeps stored evidence after source expiry; detached arrays & splice(start, undefined) match native semantics.
    const detachedLogs = s2.logs;
    s2.logs = [];
    detachedLogs.push({ ...tpl2, id: "detached-ignored", device: "a4:83:e7:01:02:03", qname: "backfill-scope.example", ts: iso(alertStartMs + 20_000), seq: 92_004 });
    const afterDetached = get2(`/alerts/${newAlertId}/evidence`, { limit: "10" }).body as { items: LogRecord[] };
    expect(afterDetached.items.map((r) => r.id)).toEqual(["late-live-1s-before", "in-backfill-window"]);

    const customAlert = s2.alerts.find((a) => a.id === newAlertId)!;
    customAlert.details = { device: "a4:83:e7:01:02:03", domain: "BACKFILL-SCOPE.EXAMPLE." };
    const afterEquivalentSpelling = get2(`/alerts/${newAlertId}/evidence`, { limit: "10" }).body as { items: LogRecord[]; total: number };
    expect(afterEquivalentSpelling.total).toBe(2);
    expect(afterEquivalentSpelling.items.map((r) => r.id)).toEqual(["late-live-1s-before", "in-backfill-window"]);

    // Changing to a distinct domain rebuilds the store.
    customAlert.details = { device: "a4:83:e7:01:02:03", domain: "other-domain.example" };
    const afterDifferentDomain = get2(`/alerts/${newAlertId}/evidence`, { limit: "10" }).body as { items: LogRecord[]; total: number };
    expect(afterDifferentDomain.total).toBe(0);

    // splice(start, undefined) removes nothing, while splice(start) removes the tail.
    s2.logs = [
      { ...tpl2, id: "sp-1", seq: 1 },
      { ...tpl2, id: "sp-2", seq: 2 },
      { ...tpl2, id: "sp-3", seq: 3 },
    ];
    expect(s2.logs.splice(1, undefined as unknown as number)).toEqual([]);
    expect(s2.logs.map((r) => r.id)).toEqual(["sp-1", "sp-2", "sp-3"]);
    expect(s2.logs.splice(1).map((r) => r.id)).toEqual(["sp-2", "sp-3"]);
    expect(s2.logs.map((r) => r.id)).toEqual(["sp-1"]);
  });

  it("caps retained copies at alerts.evidence_per_alert (1,000) with half-first/half-latest eviction, preserves cumulative counts on eviction and deletion, isolates alerts, and bounds bookkeeping across 4,000 expired source logs", () => {
    const fixedNow = Date.parse("2026-11-10T10:30:00Z");
    const { state, get } = makeDemo(fixedNow);
    const blocked = state.alerts.find((a) => a.kind === "category_blocked" && (a.details as { domain?: unknown } | undefined)?.domain === "malware-c2.example.org")!;
    const answered = state.alerts.find((a) => a.kind === "category_answered" && (a.details as { domain?: unknown } | undefined)?.domain === "telemetry.badcdn.example")!;
    const tpl = state.logs[0]!;

    // Create an isolated alert with zero seeded records so exact 1,013 math matches Core 1:1.
    const capAlertId = 9001;
    const baseMs = fixedNow - 2_000_000;
    state.alerts.push({
      ...blocked,
      id: capAlertId,
      dedupe_key: "category_blocked:cap-test",
      first_seen: iso(baseMs),
      last_seen: iso(baseMs),
      details: { device: "a4:83:e7:01:02:03", domain: "cap-test.example" },
    });

    const otherBefore = get(`/alerts/${answered.id}/evidence`, { limit: "20" }).body as { total: number; items: LogRecord[] };

    // Push 1,013 matching records in chronological order with 1,013 distinct subdomains (> 1,000 distinct names).
    const batch: LogRecord[] = Array.from({ length: 1_013 }, (_, i) => ({
      ...tpl,
      id: `cap-${i + 1}`,
      device: "a4:83:e7:01:02:03",
      qname: `n${i + 1}.cap-test.example`,
      ts: iso(baseMs + (i + 1) * 1_000),
      seq: 200_000 + i,
    }));
    state.logs.push(...batch);

    type EvView = {
      items: LogRecord[];
      next_cursor: string | null;
      total: number;
      counts: Record<string, Record<string, number>>;
      incomplete: boolean;
    };
    const p1 = get(`/alerts/${capAlertId}/evidence`, { limit: "500" }).body as EvView;
    const p2 = get(`/alerts/${capAlertId}/evidence`, { limit: "500", cursor: p1.next_cursor! }).body as EvView;
    expect(p1.total).toBe(1_000);
    expect(p2.next_cursor).toBeNull();
    const retainedIds = [...p1.items, ...p2.items].map((r) => r.id);
    expect(retainedIds).toHaveLength(1_000);
    // Core half-first / half-latest retention: first 500 (cap-1..cap-500) + latest 500 (cap-514..cap-1013);
    // middle 13 (cap-501..cap-513) evicted.
    const retainedSet = new Set(retainedIds);
    expect(retainedSet.has("cap-1")).toBe(true);
    expect(retainedSet.has("cap-500")).toBe(true);
    expect(retainedSet.has("cap-501")).toBe(false);
    expect(retainedSet.has("cap-513")).toBe(false);
    expect(retainedSet.has("cap-514")).toBe(true);
    expect(retainedSet.has("cap-1013")).toBe(true);

    // Cumulative counts count ALL 1,013 records (1,000 distinct names + 13 in name_other with incomplete: true).
    const sumMap = (m: Record<string, number> | undefined) => Object.values(m ?? {}).reduce((a, b) => a + b, 0);
    expect(sumMap(p1.counts.client)).toBe(1_013);
    expect(Object.keys(p1.counts.name ?? {})).toHaveLength(1_000);
    expect(sumMap(p1.counts.name) + sumMap(p1.counts.name_other)).toBe(1_013);
    expect(p1.incomplete).toBe(true);

    // Deleting one stored copy lowers retained total to 999 WITHOUT decrementing cumulative counts.
    expect(deleteAlertEvidence(state, capAlertId, ["cap-1013"])).toBe(1);
    const afterDelete = get(`/alerts/${capAlertId}/evidence`, { limit: "10" }).body as EvView;
    expect(afterDelete.total).toBe(999);
    expect(sumMap(afterDelete.counts.client)).toBe(1_013);
    expect(sumMap(afterDelete.counts.name) + sumMap(afterDelete.counts.name_other)).toBe(1_013);

    // Sibling alert remains completely isolated.
    const otherAfter = get(`/alerts/${answered.id}/evidence`, { limit: "20" }).body as { total: number; items: LogRecord[] };
    expect(otherAfter.total).toBe(otherBefore.total);
    expect(otherAfter.items.map((r) => r.id)).toEqual(otherBefore.items.map((r) => r.id));

    // Push 4,000 unrelated records and expire ALL source logs: watcher retains 0 source IDs and
    // per-alert bookkeeping stays strictly bounded by capped evidence & MAX_DISTINCT (1,000).
    const unrelated: LogRecord[] = Array.from({ length: 4_000 }, (_, i) => ({
      ...tpl,
      id: `unrelated-${i}`,
      device: "emma-tablet",
      qname: `benign-${i}.example.net`,
      ts: iso(fixedNow + i * 100),
      seq: 300_000 + i,
    }));
    state.logs.push(...unrelated);
    state.logs = [];
    expect((get("/logs").body as { items: LogRecord[] }).items).toEqual([]);
    const stats = demoEvidenceBookkeeping(state);
    expect(stats.maxRowsPerAlert).toBeLessThanOrEqual(1_000);
    expect(stats.maxStoredIdsPerAlert).toBe(stats.maxRowsPerAlert);
    expect(stats.maxDistinctClientsPerAlert).toBeLessThanOrEqual(1_000);
    expect(stats.maxDistinctNamesPerAlert).toBeLessThanOrEqual(1_000);
    // Retained evidence for capAlertId survived full source expiry intact.
    expect((get(`/alerts/${capAlertId}/evidence`, { limit: "10" }).body as EvView).total).toBe(999);

    // Updating alerts.evidence_per_alert via PUT /settings applies the configured cap live to both existing and new alert stores.
    const putCap = handle(state, "PUT", "/settings", new URLSearchParams(), { alerts: { evidence_per_alert: 20 } }, fixedNow);
    expect(putCap.status).toBe(200);
    expect(demoEvidenceBookkeeping(state).maxRowsPerAlert).toBeLessThanOrEqual(20);
    const trimmedExisting = get(`/alerts/${capAlertId}/evidence`, { limit: "50" }).body as EvView;
    expect(trimmedExisting.total).toBe(20);
    expect(sumMap(trimmedExisting.counts.client)).toBe(1_013);
    const trimmedSet = new Set(trimmedExisting.items.map((r) => r.id));
    expect(trimmedSet.has("cap-1")).toBe(true);
    expect(trimmedSet.has("cap-10")).toBe(true);
    expect(trimmedSet.has("cap-11")).toBe(false);
    expect(trimmedSet.has("cap-1002")).toBe(false);
    expect(trimmedSet.has("cap-1003")).toBe(true);
    expect(trimmedSet.has("cap-1012")).toBe(true);
    const customAlertId = 9002;
    state.alerts.push({
      ...blocked,
      id: customAlertId,
      dedupe_key: "category_blocked:custom-cap",
      first_seen: iso(baseMs),
      last_seen: iso(baseMs),
      details: { device: "a4:83:e7:01:02:03", domain: "custom-cap.example" },
    });
    const smallBatch: LogRecord[] = Array.from({ length: 30 }, (_, i) => ({
      ...tpl,
      id: `small-cap-${i + 1}`,
      device: "a4:83:e7:01:02:03",
      qname: "custom-cap.example",
      ts: iso(baseMs + (i + 1) * 1_000),
      seq: 400_000 + i,
    }));
    state.logs.push(...smallBatch);
    const customEv = get(`/alerts/${customAlertId}/evidence`, { limit: "50" }).body as EvView;
    expect(customEv.total).toBe(20);
    expect(sumMap(customEv.counts.client)).toBe(30);
    const customSet = new Set(customEv.items.map((r) => r.id));
    expect(customSet.has("small-cap-1")).toBe(true);
    expect(customSet.has("small-cap-10")).toBe(true);
    expect(customSet.has("small-cap-11")).toBe(false);
    expect(customSet.has("small-cap-20")).toBe(false);
    expect(customSet.has("small-cap-21")).toBe(true);
    expect(customSet.has("small-cap-30")).toBe(true);
  });
});
