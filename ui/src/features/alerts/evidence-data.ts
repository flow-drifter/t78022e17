// How an alert's evidence is read: a page of copies at a time, read again for the alert's own
// events, and read whole for a download. The page (evidence.tsx) shows what these give.
import * as React from "react";
import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import { qk } from "@/api/queries";
import { client, unwrap } from "@/api/http";
import { alertsOf, invalidateFresh, useUiEvent } from "@/api/events";

/** Copies one evidence page holds (core's default), and the most core gives in one. */
export const EVIDENCE_PAGE = 100;
export const EVIDENCE_PAGE_MAX = 500;
/** Pages a whole-evidence download reads at most (50,000 copies: far past alerts.evidence_per_alert). */
const EVIDENCE_PAGES_MAX = 100;

/**
 * `GET alerts/{id}/evidence?cursor&limit` (logs/query.rs `EvidenceView`): a page of copies, newest
 * stored first (the order core stored them, not their event times: a backfill or an edge's late
 * spool stores older records later), with the answers they reference and the exact `total` as that
 * page was read; `next_cursor` leads to the copies stored before. The first page also has the
 * counts, examples, rule and the answers no copy references.
 */
export const fetchEvidence = (id: number, cursor: string | undefined, limit: number, signal?: AbortSignal) =>
  unwrap(client.GET("/api/ui/v1/alerts/{id}/evidence", { params: { path: { id: String(id) }, query: { cursor, limit } }, signal }));
export type Evidence = Awaited<ReturnType<typeof fetchEvidence>>;
export type Copy = Evidence["items"][number];

/**
 * Loaded evidence pages as one view: the first page's counts, examples, rule and `incomplete`
 * (later pages leave them empty), every copy in order (newest stored first), each answer once, and
 * the last page's `total` (read last, so the latest) and `next_cursor` (the older copies).
 */
export function joinEvidence(pages: Evidence[]): Evidence {
  const [first] = pages;
  const last = pages[pages.length - 1];
  if (!first || !last) throw new Error("joinEvidence requires at least one page");
  const seen = new Set<string>();
  const answers = pages.flatMap((p) => p.answers).filter((a) => !seen.has(a.answer_id) && !!seen.add(a.answer_id));
  return { ...first, items: pages.flatMap((p) => p.items), answers, total: last.total, next_cursor: last.next_cursor ?? null };
}

/** Whole-evidence reads a download makes at most while copies keep coming in (`fetchAllEvidence`). */
export const EVIDENCE_DOWNLOAD_TRIES = 3;

/** Every page of an alert's evidence, at most EVIDENCE_PAGE_MAX copies a page. */
async function fetchEvidencePages(id: number): Promise<Evidence[]> {
  const pages: Evidence[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < EVIDENCE_PAGES_MAX; i++) {
    const p = await fetchEvidence(id, cursor, EVIDENCE_PAGE_MAX);
    pages.push(p);
    if (!p.next_cursor) return pages;
    cursor = p.next_cursor;
  }
  throw new Error("The evidence has more pages than a download reads; try again.");
}

/** A copy's key: core's record (edge, boot, seq: a copy is unique per record, `alert_evidence_record`). */
export function copyKey(c: Pick<Copy, "edge" | "boot" | "seq">): string {
  return `${c.edge}\t${c.boot}\t${c.seq}`;
}

/** Each copy's key (`copyKey`), made unique by its occurrence should a record come twice. */
export function copyKeys(items: Pick<Copy, "edge" | "boot" | "seq">[]): string[] {
  const seen = new Map<string, number>();
  return items.map((c) => {
    const k = copyKey(c);
    const n = seen.get(k) ?? 0;
    seen.set(k, n + 1);
    return n === 0 ? k : `${k}\t#${n}`;
  });
}

/**
 * Whether pages read one after another are one run of the alert's copies. Each page and its
 * `total` are one snapshot (logs/query.rs `evidence`), so one page is; across pages, copies stored
 * meanwhile come before the first page (ids only grow), and past alerts.evidence_per_alert core
 * drops older "latest" copies as new ones come. So the pages agree when every page counts the same
 * total, they hold that many copies, and the newest copy and the total are still the same after
 * the last page (a copy stored meanwhile would come first).
 */
async function oneRun(id: number, pages: Evidence[]): Promise<boolean> {
  const [first] = pages;
  if (!first) return false;
  const copies = pages.reduce((n, p) => n + p.items.length, 0);
  if (pages.some((p) => p.total !== first.total) || copies !== first.total) return false;
  if (pages.length === 1) return true;
  const head = await fetchEvidence(id, undefined, 1);
  const headItem = head.items[0];
  const firstItem = first.items[0];
  return head.total === first.total && headItem !== undefined && firstItem !== undefined && copyKey(headItem) === copyKey(firstItem);
}

/**
 * Every page of an alert's evidence, joined (for the download). A read that copies came in
 * during (`oneRun`) is made again, at most EVIDENCE_DOWNLOAD_TRIES times; `consistent` is false
 * when the last read still wasn't one run (it may lack copies stored meanwhile, or hold copies core
 * has dropped since).
 */
export async function fetchAllEvidence(id: number): Promise<{ evidence: Evidence; consistent: boolean }> {
  let pages: Evidence[] = [];
  for (let t = 0; t < EVIDENCE_DOWNLOAD_TRIES; t++) {
    pages = await fetchEvidencePages(id);
    if (await oneRun(id, pages)) return { evidence: joinEvidence(pages), consistent: true };
  }
  return { evidence: joinEvidence(pages), consistent: false };
}

/** The shortest time between two reads of an alert's evidence its own events cause (each can be alerts.evidence_per_alert copies and their wires). */
export const EVIDENCE_REFRESH_MS = 30_000;

/**
 * Reads an alert's evidence again when an `alert` event is about this alert (a raise adds copies
 * and counts; an evidence backfill or live capture adds copies, and core lists the alert for those
 * too): when the event (coalesced: the alerts changed since the previous one) lists it, not
 * deleted, or lists only some alerts (`alerts_truncated`), unless it lists it as deleted (gone
 * with its evidence); not for events that list only other alerts. At most once per
 * EVIDENCE_REFRESH_MS: an event within that time schedules one read at its end, so the latest
 * evidence still shows. New copies come first on the first page (newest stored first); the read
 * covers the pages loaded (TanStack reads them again in order, each from the page before's fresh
 * cursor), so the view stays one run of copies from the newest, and those pushed past the last
 * loaded page show as older ones to load. A read still in flight, the first one or a Load more,
 * lands, and the evidence is read once more after it (`invalidateFresh`). A reconnect reads it
 * again with everything (api/events.ts resync).
 */
function useEvidenceRefresh(alertId: string, updatedAt: number) {
  const qc = useQueryClient();
  const last = React.useRef(0);
  const timer = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const read = React.useCallback(() => {
    timer.current = null;
    last.current = Date.now();
    invalidateFresh(qc, { queryKey: qk.alertEvidence(alertId), exact: true });
  }, [qc, alertId]);
  React.useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current);
      timer.current = null;
      last.current = 0;
    },
    [alertId],
  );
  useUiEvent((ev) => {
    if (ev.type !== "alert" || timer.current) return;
    const { alerts, truncated } = alertsOf(ev.data);
    const mine = alerts.find((a) => String(a.id) === alertId);
    if (mine ? mine.deleted : !truncated) return;
    const since = Date.now() - Math.max(last.current, updatedAt);
    if (since >= EVIDENCE_REFRESH_MS) read();
    else timer.current = setTimeout(read, EVIDENCE_REFRESH_MS - since);
  });
}

/**
 * An alert's evidence a page at a time, kept current by the alert's own events. `view` is the
 * loaded pages joined; a failed "Load older" is the paged query's error (shown under the copies),
 * never the evidence's.
 */
export function useEvidence(alertId: string, enabled: boolean) {
  const id = Number(alertId);
  const pages = useInfiniteQuery({
    queryKey: qk.alertEvidence(id),
    queryFn: ({ pageParam, signal }) => fetchEvidence(id, pageParam, EVIDENCE_PAGE, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p) => p.next_cursor ?? undefined,
    enabled: enabled && Number.isFinite(id),
    // Not on focus either: its own alert's events read it again (useEvidenceRefresh).
    refetchOnWindowFocus: false,
  });
  useEvidenceRefresh(String(id), pages.dataUpdatedAt);
  const joined = React.useMemo(() => (pages.data && pages.data.pages.length > 0 ? joinEvidence(pages.data.pages) : undefined), [pages.data]);
  const view = { data: joined, error: pages.isFetchNextPageError ? null : pages.error, isPending: pages.isPending, refetch: pages.refetch };
  return { pages, view };
}
