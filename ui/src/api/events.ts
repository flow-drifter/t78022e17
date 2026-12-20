// The UI WebSocket `/api/ui/v1/events` (api.md §7): `{type, data}` frames that keep the UI
// live. Core checks the session cookie on the upgrade and that the Origin is the page's own
// (`https://` + Host, `http://` with web.tls off); the browser sends both, and the socket URL
// is the page's own host, so it connects under the CSP's `connect-src 'self'`. When the session
// ends, core closes the socket with 4401: the page shows its sign-in form (api/session.ts) and
// connects again once signed in.
import * as React from "react";
import { useQueryClient, type Query, type QueryClient, type QueryFilters } from "@tanstack/react-query";
import { API_BASE, ApiError, request } from "./http";
import { isPagedList, pagesLoaded, qk, refreshPagedLists, resetPagedLists } from "./queries";
import { nextOrder } from "./order";
import { WS_SESSION_ENDED, session, withDeadline, type Confirmation, type SessionView } from "./session";
import type { AlertEvent, AlertEventItem, DnssecEvent, FeedRunEvent, FeedRunItem, JobEvent, JobsView, LancaEvent, TempAllowEvent, UiEventFrame } from "./types";
import { timeOrder } from "@/lib/format";
import { advanceJobsResyncFence, applyJobsEvent, prepareJobsReplacement, reconcileJobsQuery } from "./jobs-order";

/**
 * The UI events core sends (its OpenAPI `UiEventFrame`: api.md §7's five, and core's
 * `temp_allow`, `dnssec`, `dnssec_queued`, `lanca` and `lanca_served`, which the spec doesn't name
 * yet), `lagged` (core dropped events for this socket), and `resync`, which the UI itself gives its
 * listeners after a reconnect or once an instance recovery replaced core's data (events may have
 * been missed, or everything changed).
 */
export type UiEventType = UiEventFrame["type"] | "resync";

export interface UiEvent {
  type: string;
  data: unknown;
}

export type ConnectionState = "connecting" | "open" | "closed";

/**
 * The alerts an `alert` event lists (AlertEvent, coalesced: each alert changed since the previous
 * one, once, with its latest state; a change is a raise, resolve or delete, or new evidence) and
 * whether it lists only some (`truncated`: any alert may have changed). Read defensively: an item
 * without a whole-number `id` is left out, and an event whose list can't be read counts as
 * truncated.
 */
export function alertsOf(data: unknown): { alerts: AlertEventItem[]; truncated: boolean } {
  const d = (data && typeof data === "object" ? data : {}) as Partial<AlertEvent>;
  const list: unknown[] = Array.isArray(d.alerts) ? d.alerts : [];
  const alerts = list.filter((a): a is AlertEventItem => !!a && typeof a === "object" && Number.isSafeInteger((a as AlertEventItem).id));
  return { alerts, truncated: d.alerts_truncated !== false || !Array.isArray(d.alerts) };
}

/**
 * The runs a `feed_run` event lists (FeedRunEvent, coalesced: every run stored since the previous
 * one, in order, with the version and, for a manual feed, `saved_at`, the save time of the file it
 * read: its `updated_at`) and whether it lists only some (`truncated`: any feed's runs may have
 * changed). Read defensively: an item without a feed is left out, and an event whose list can't be
 * read counts as truncated.
 */
export function feedRunsOf(data: unknown): { runs: FeedRunItem[]; truncated: boolean } {
  const d = (data && typeof data === "object" ? data : {}) as Partial<FeedRunEvent>;
  const list: unknown[] = Array.isArray(d.runs) ? d.runs : [];
  const runs = list.filter((r): r is FeedRunItem => !!r && typeof r === "object" && typeof (r as FeedRunItem).feed === "string");
  return { runs, truncated: d.runs_truncated !== false || !Array.isArray(d.runs) };
}

/** A heavy job's id as `heavy_running` and `JobEvent.job` name it (`kind:target`). */
export const jobId = (kind: string, target: string) => `${kind}:${target}`;

/** The heavy-job kinds the UI follows (scheduler kinds in core: compiler, feeds/ingest, lists). */
export const JOB_KIND = {
  build: "bundle_build",
  feedRun: "feed_ingest",
  browserList: "browser_list",
  suricataList: "suricata_list",
} as const;

/** The event socket URL for the page's own origin. */
export function eventsUrl(loc: Pick<Location, "protocol" | "host"> = window.location): string {
  const scheme = loc.protocol === "https:" ? "wss:" : "ws:";
  return `${scheme}//${loc.host}${API_BASE}/events`;
}

/** Parses one frame; anything that isn't `{type: string, data}` is ignored. */
export function parseEvent(raw: unknown): UiEvent | null {
  if (typeof raw !== "string" || raw.length > 256 * 1024) return null;
  try {
    const v = JSON.parse(raw) as unknown;
    if (v && typeof v === "object" && typeof (v as UiEvent).type === "string") {
      return { type: (v as UiEvent).type, data: (v as UiEvent).data };
    }
  } catch {
    // Not JSON: ignored.
  }
  return null;
}

/**
 * Refetches everything after events may have been missed (a reconnect, `lagged`, a recovery),
 * except a manual feed's file (up to the download cap, qk.manualFile): an open editor reads its
 * runs on `resync`/`lagged` and reloads only when another writer changed the file; a closed
 * editor's cached file is only marked stale (a missed `feed_run` may have changed it), so the
 * next open or import's base_version reads it again.
 *
 * Reads still in flight are cancelled first, or one sent before the change could land after it:
 * TanStack's refetch replaces a read only for a query that already has data, and an inactive
 * query's read clears its invalidation when it lands. The cancel is silent and the refetch comes
 * at once, so whoever awaits a cancelled read of an active query gets the new one; an inactive
 * one keeps its earlier state, marked stale. With core's data `replaced`, paged lists also forget
 * their rows first (`resetPagedLists`).
 */
export function invalidateAll(qc: QueryClient, replaced = false) {
  advanceJobsResyncFence(qc);
  if (replaced) resetPagedLists(qc);
  const target = (q: Query) => q.queryKey[0] !== qk.manualFile("")[0] && !(replaced && isPagedList(q));
  void qc.cancelQueries({ predicate: target }, { silent: true });
  void qc.invalidateQueries({ predicate: target });
  markClosedFilesStale(qc);
}

/** Every closed manual-file editor's cached file (qk.manualFile, inactive) is marked stale, not read: its next open, or an import's base_version, reads it again. */
function markClosedFilesStale(qc: QueryClient, feed?: string) {
  void qc.invalidateQueries({ queryKey: feed === undefined ? qk.manualFile("").slice(0, 1) : qk.manualFile(feed), type: "inactive", refetchType: "none" });
}

/**
 * What an event changed: the queries `filters` match (one set, or several: a query more than one
 * matches counts once) are marked stale and the active ones read again. A read in flight, which
 * may have been answered before the change, is never cancelled (a stream of events faster than
 * one read would leave the page with none landing): it lands, and the query is invalidated again
 * once it settles, so an active one reads once more, however many events came meanwhile. A read
 * sent since (a reconnect's, a Retry's, replacing it) covers the event, and nothing more is read;
 * so a paged view holds its "Load more" while any read is out (a next page doesn't cover it).
 */
export function invalidateFresh(qc: QueryClient, filters: QueryFilters | QueryFilters[]) {
  const sets = Array.isArray(filters) ? filters : [filters];
  const seen = new Set<Query>();
  // Every query sorted out before any is read: a read one set sends isn't taken for one in flight.
  const idle = sets.map((f) => {
    const mine = new Set<Query>();
    for (const q of qc.getQueryCache().findAll(f)) {
      if (seen.has(q)) continue;
      seen.add(q);
      const read = q.promise;
      if (!read) {
        mine.add(q);
        continue;
      }
      // TanStack's own handler, added first, has given the query the read's outcome: the first
      // event's handler sends the one more read, and the others' find it in flight, as they do one
      // that replaced this read.
      const after = () => {
        if (q.state.fetchStatus === "idle") void qc.invalidateQueries({ predicate: (x) => x === q });
      };
      void read.then(after, after);
    }
    return mine;
  });
  sets.forEach((f, i) => void qc.invalidateQueries({ ...f, predicate: (q) => idle[i]?.has(q) ?? false }));
}

/**
 * After everything may have changed without events saying what: a reconnect (events missed), or
 * an instance recovery that replaced core's data (decision record 0240; app-shell.tsx sees the
 * new dataset in core's identity, read each time the socket opens). Refetches as `invalidateAll`
 * does, replacing reads still in flight, and gives listeners `resync`, so an open manual-feed
 * editor checks its runs and reloads only when another writer changed its file, keeping its draft
 * rules. After a replacement (`data.replaced`: `isReplaced`), core holds each manual file as the
 * backup had it, whose save time can be older than saves the page knew: closed editors' cached
 * files are dropped, and each feed page forgets the saves it knew, its open editor reading the
 * file again (manual-line.ts `replaced`).
 */
export function resync(qc: QueryClient, replaced = false) {
  if (replaced) prepareJobsReplacement(qc);
  invalidateAll(qc, replaced);
  if (replaced) {
    qc.removeQueries({ queryKey: qk.manualFile("").slice(0, 1), type: "inactive" });
    qc.removeQueries({ queryKey: qk.jobs, exact: true, type: "inactive" });
  }
  for (const l of listeners) l({ type: "resync", data: replaced ? { replaced: true } : null });
}

/** Whether a listener's `resync` is a replacement's (`resync(qc, true)`). */
export const isReplaced = (ev: UiEvent) => ev.type === "resync" && (ev.data as { replaced?: unknown } | null)?.replaced === true;

/**
 * Whether a `temp_allow` event concerns an `["allow-grants", params]` query: matches when the
 * query's edge is listed, or when the event is truncated or has no edge filter.
 */
export function allowGrantsChanged(key: readonly unknown[], ev: Partial<TempAllowEvent>): boolean {
  const params = key[1];
  const edge = params && typeof params === "object" ? (params as { edge?: unknown }).edge : undefined;
  if (typeof edge !== "string" || edge.length === 0 || ev.edges_truncated !== false || !Array.isArray(ev.edges)) {
    return true;
  }
  return ev.edges.includes(edge);
}

/**
 * Whether a `temp_allow` event can alter an open query detail's live `temporary_allow`
 * eligibility preview (`["logs", "item", id]`): only blocked records on an affected edge (or when
 * event edges are truncated / record data isn't cached yet).
 */
export function logRecordTempAllowChanged(data: unknown, ev: Partial<TempAllowEvent>): boolean {
  if (ev.edges_truncated !== false || !Array.isArray(ev.edges)) return true;
  if (!data || typeof data !== "object") return true;
  const rec = data as { edge?: unknown; decision?: unknown };
  if (typeof rec.edge !== "string") return true;
  if (typeof rec.decision === "string" && rec.decision !== "block") return false;
  return ev.edges.includes(rec.edge);
}

/**
 * Whether a `temp_allow` event (coalesced: the edges whose allows changed since the previous one)
 * concerns a device's temporary-allows list (qk.tempAllows: `[…, state, edge, device]`): when the
 * event names its edge, or names only some of the edges.
 */
export function tempAllowsChanged(key: readonly unknown[], ev: Partial<TempAllowEvent>): boolean {
  const edge = key[2];
  if (typeof edge !== "string" || ev.edges_truncated !== false || !Array.isArray(ev.edges)) return true;
  return ev.edges.includes(edge);
}

/**
 * Whether a `dnssec` event (results stored since the previous one, counted by outcome) concerns a
 * DNSSEC results list (qk.dnssecResults: `[…, outcome]`, "all" for every outcome): the list of
 * every outcome always, one outcome's when the event counts results of it; every list when the
 * event's counts can't be read.
 */
export function dnssecResultsChanged(key: readonly unknown[], ev: Partial<DnssecEvent>): boolean {
  const outcome = key[1];
  const counts = ev.outcomes as unknown;
  if (typeof outcome !== "string" || outcome === "all" || !counts || typeof counts !== "object" || Array.isArray(counts)) return true;
  const n = (counts as Record<string, unknown>)[outcome];
  return typeof n === "number" ? n > 0 : n !== undefined;
}

/**
 * A feed's views that only a stored run of it changes (qk.feed parts): its runs, a run, its entries
 * and its export size (counted from its entries: a full scan in core).
 */
const isRunPart = (part: unknown) => typeof part === "string" && (part === "runs" || part === "entries" || part === "summaries" || part === "export-size" || part.startsWith("run:") || part.startsWith("entries:") || part.startsWith("summaries:"));

/**
 * Whether a `feed_run` event (coalesced: the runs stored since the previous one) concerns a feed
 * query (`["feeds", …]`): a feed's runs, a run, its entries and its export size (qk.feed: `[…, id,
 * part]`) when the event lists a run of it or lists only some; everything else always: every
 * feed's statuses, and each feed's status, check history and learned schedule, which a provider's
 * check changes without storing a run (a download found unchanged, a failed check: no event of
 * its own) while the same check stores runs of its other feeds.
 */
export function feedRunsChanged(key: readonly unknown[], runs: FeedRunItem[], truncated: boolean): boolean {
  const [, feed, part] = key;
  if (truncated || typeof feed !== "string" || !isRunPart(part)) return true;
  return runs.some((r) => r.feed === feed);
}

/** The `edge_status` events that change an edge's online state (EdgeStatusEvent.event: its session started or ended; not `heartbeat`). */
export const isSessionChange = (event: string | undefined) => event === "hello" || event === "session_ended";

/** A `lanca` event's data as core sends it (LancaEvent), or null when it isn't one. */
export function lancaEventOf(data: unknown): LancaEvent | null {
  const d = data as Partial<LancaEvent> | null;
  // `rotated` is the one kind core sends (#160: no previous root is kept, so none is dropped later).
  if (!d || typeof d !== "object" || d.event !== "rotated") return null;
  return typeof d.root === "string" && typeof d.previous === "string" && typeof d.current === "string" ? { event: d.event, root: d.root, previous: d.previous, current: d.current } : null;
}

function field(data: unknown, key: string): string | undefined {
  const v = data && typeof data === "object" ? (data as Record<string, unknown>)[key] : undefined;
  return typeof v === "string" ? v : undefined;
}

/**
 * The queries events keep fresh, by key prefix: those an event may mark stale (`applyEvent`; a
 * `lagged` or a reconnect reads everything), but a provider's backtest, read only when Run asks.
 * Not a manual feed's file nor an alert's evidence either: their pages decide when to read them.
 */
const EVENT_KEPT: readonly (readonly unknown[])[] = [
  ["logs", "item"],
  ["alerts"],
  qk.attention,
  ["feeds"],
  ["feed-providers"],
  ["sqs-queues"],
  qk.config("feeds"),
  qk.config("feed-providers"),
  qk.edges,
  qk.secrets,
  ["unifi", "status"],
  ["unifi", "writes"],
  ["unifi", "networks"],
  ["unifi", "bindings"],
  ["unifi", "network-policies"],
  ["unifi", "profile-usage"],
  qk.diagSources,
  ["allow-grants"],
  ["lookup-providers"],
  qk.settings,
  qk.identity,
  qk.tempAllows,
  qk.querySummary,
  qk.dnssecResults,
  qk.dnssecQueue,
  ["bundles"],
  ["bundlePublicSuffixes"],
  ["bundleCancellations"],
  qk.trialResults,
  qk.browserLists,
  qk.safety_findings_by_reference,
  ["queues"],
  ["lookup-providers"],
  ["upstreams"],
  ["upstream-groups"],
];

/**
 * Whether events keep a query fresh (`EVENT_KEPT`). Its read before the socket's first open may
 * have been answered before core subscribed the socket, so an event in between is missed; the
 * first open reads each such query once more (`useEventStream`).
 */
export function keptByEvents(key: readonly unknown[]): boolean {
  if (key[0] === "feed-providers" && key[2] === "backtest") return false;
  return EVENT_KEPT.some((prefix) => prefix.every((part, i) => key[i] === part));
}

function invalidateLogRecordBatch(
  stale: QueryFilters[],
  data: { records?: unknown; truncated?: unknown } | null | undefined,
) {
  if (!Array.isArray(data?.records)) return;
  const ids = new Set(data.records.map(String));
  const truncated = data.truncated === true;
  stale.push({ queryKey: ["logs", "item"], predicate: (q) => truncated || ids.has(String(q.queryKey[2])) });
}

/** What each event invalidates, all in one `invalidateFresh` (a query two of its keys match reads once). */
export function applyEvent(qc: QueryClient, ev: UiEvent) {
  const stale: QueryFilters[] = [];
  const inv = (queryKey: readonly unknown[]) => {
    stale.push({ queryKey });
  };
  // A list read a page at a time with more than one page loaded is only marked changed, as the
  // alerts are: it reads again when next shown rather than reading every page on each event.
  const invPaged = (queryKey: readonly unknown[]) => {
    stale.push({ queryKey, predicate: (q) => pagesLoaded(q) <= 1 });
    void qc.invalidateQueries({ queryKey, predicate: (q) => pagesLoaded(q) > 1, refetchType: "none" });
  };
  switch (ev.type) {
    case "lookup_trace": {
      const data = ev.data as Extract<UiEventFrame, { type: "lookup_trace" }>["data"] | null;
      if (!Array.isArray(data?.records)) break;
      invalidateLogRecordBatch(stale, data);
      const hasLookupFilter = (arg: unknown): boolean => {
        if (!arg || typeof arg !== "object") return false;
        const f = arg as { lookup_provider?: unknown; lookup_timing?: unknown };
        return Boolean(f.lookup_provider || f.lookup_timing);
      };
      stale.push({
        queryKey: ["logs", "list"],
        predicate: (q) => hasLookupFilter(q.queryKey[2]) && pagesLoaded(q) <= 1,
      });
      void qc.invalidateQueries({
        queryKey: ["logs", "list"],
        predicate: (q) => hasLookupFilter(q.queryKey[2]) && pagesLoaded(q) > 1,
        refetchType: "none",
      });
      stale.push({ queryKey: ["logs", "totals"], predicate: (q) => hasLookupFilter(q.queryKey[2]) });
      stale.push({ queryKey: ["lookup-providers"], predicate: (q) => q.queryKey[2] === "logs" });
      break;
    }
    case "log_delivery": {
      const data = ev.data as Extract<UiEventFrame, { type: "log_delivery" }>["data"] | null;
      invalidateLogRecordBatch(stale, data);
      break;
    }
    case "alert":
      // Alerts raised, repeated, resolved or deleted, or whose evidence changed (a backfill or a
      // live capture: core 4e4f53d) (AlertEvent, coalesced: at most one a second, however many
      // changed): the alert views read again once. An alert's evidence (qk.alertEvidence) is
      // outside this prefix: its page reads it again only when the event lists that alert or is
      // truncated (features/alerts/evidence-data.ts). The DNSSEC queue's changes, a cross-check that ends among
      // them, come as `dnssec_queued`. A list of alerts with more than one page loaded reads a
      // request a page: it is only marked changed, and reads again at its own pace (useAlerts).
      stale.push({ queryKey: ["alerts"], predicate: (q) => pagesLoaded(q) <= 1 });
      void qc.invalidateQueries({ queryKey: ["alerts"], predicate: (q) => pagesLoaded(q) > 1, refetchType: "none" });
      // A build that changes a bundle's public suffixes or cross-feed cancellations updates its
      // grouped warning: an open full list (live/alert-cancellations.tsx) reads the current
      // membership too.
      invPaged(["bundlePublicSuffixes"]);
      invPaged(["bundleCancellations"]);
      inv(qk.review);
      inv(qk.providerStatus);
      inv(qk.feedStatus);
      // A provider check that finds new files adds feeds and raises feed_added:
      // the feed and provider lists show them.
      inv(qk.config("feeds"));
      inv(qk.config("feed-providers"));
      inv(["lookup-providers"]);
      inv(["allow-grants"]);
      inv(qk.settings);
      inv(qk.attention);
      inv(["queues"]);
      inv(["sqs-queues"]);
      inv(["unifi", "profile-usage"]);
      break;
    case "edge_status": {
      inv(qk.edges);
      // Edge heartbeats carry applied secret envelope revisions; TanStack Query only refetches active observers.
      inv(qk.secrets);
      inv(["unifi", "status"]);
      inv(["unifi", "profile-usage"]);
      inv(["lookup-providers"]);
      inv(["upstreams"]);
      inv(["upstream-groups"]);
      inv(qk.diagSources);
      const edgeEvent = field(ev.data, "event");
      if (edgeEvent === "hello" || edgeEvent === "session_ended") {
        inv(qk.attention);
      }
      const edge = field(ev.data, "edge");
      // The LAN CA view's listeners follow `lanca_served`, which core also sends when a session
      // starts or ends (#160): nothing of the settings is read for an edge's status.
      if (edge) {
        inv(qk.edgeStatus(edge));
        inv(["unifi", "writes", edge]);
        inv(["unifi", "writes", "all"]);
        inv(["unifi", "networks", edge]);
        inv(["unifi", "networks", "all"]);
        inv(["unifi", "bindings", edge]);
        inv(["unifi", "bindings", "all"]);
        inv(["unifi", "network-policies", edge]);
        inv(["unifi", "network-policies", "all"]);
      } else {
        inv(["unifi", "writes"]);
        inv(["unifi", "networks"]);
        inv(["unifi", "bindings"]);
        inv(["unifi", "network-policies"]);
      }
      break;
    }
    case "temp_allow": {
      // Allows changed on these edges (ingested from their logs, a revoke requested or
      // acknowledged, a reported expiry passed): the lists that show them read again, and the
      // device, profile, and open blocked-query views refresh their grants and eligibility.
      const d = (ev.data ?? {}) as Partial<TempAllowEvent>;
      stale.push(
        { queryKey: qk.tempAllows, predicate: (q) => tempAllowsChanged(q.queryKey, d) },
        { queryKey: ["allow-grants"], predicate: (q) => allowGrantsChanged(q.queryKey, d) },
        { queryKey: ["logs", "item"], predicate: (q) => logRecordTempAllowChanged(q.state.data, d) },
      );
      inv(qk.querySummary);
      break;
    }
    case "dnssec": {
      // DNSSEC results were stored (they leave the validation queue): the results lists of their
      // outcomes read their newest rows, throttled (stored results never change, so the older
      // pages loaded stay as they are; core sends up to one event a second, and re-reading every
      // loaded page for each would keep a long list reading).
      const d = (ev.data ?? {}) as Partial<DnssecEvent>;
      refreshPagedLists(qc, { queryKey: qk.dnssecResults, predicate: (q) => dnssecResultsChanged(q.queryKey, d) });
      inv(qk.dnssecQueue);
      inv(["queues"]);
      break;
    }
    case "dnssec_queued":
      // The validation or cross-check queue changed (DnssecQueuedEvent, coalesced: checks queued,
      // joined, retried, waiting, cross-checks retried or ended, items dropped or stamped; every
      // change to `GET dnssec/queue` but a stored result, which sends `dnssec`): it reads again.
      inv(qk.dnssecQueue);
      inv(["queues"]);
      break;
    case "lanca":
      // The LAN CA's root changed (LancaEvent: `rotated` by a zones change from any tab): the LAN
      // CA view (in the settings) and the identity's root fingerprint and zones read again. An
      // open LAN CA page takes the roots the event names (`previous`: the one replaced) for its
      // words.
      inv(qk.settings);
      inv(qk.identity);
      break;
    case "lanca_served":
      // Edges' sessions started or ended, or their reports of the root each managed listener's
      // certificate comes from changed (LancaServedEvent, coalesced): the LAN CA view's
      // `lanca.listeners` reads again.
      inv(qk.settings);
      break;
    case "job": {
      // A heavy job's start or end with the lanes' state as `GET jobs` gives it (JobEvent):
      // ordered by `(snapshot_epoch, snapshot_seq)` against `GET /jobs` (api/jobs-order.ts), so
      // newer snapshots update `qk.jobs` directly without an extra request, older or retired-epoch
      // snapshots are skipped, and unseen foreign epochs or invalidated caches reconcile via one
      // bounded `GET /jobs`. Lifecycle delivery (`useJobReports`), bundle status invalidations,
      // and `dropped > 0` invalidations always run independently of snapshot skipping.
      const j = ev.data as JobEvent | null;
      if (!j || typeof j !== "object" || typeof j.kind !== "string") break;
      const snapshot = jobsOf(j);
      if (applyJobsEvent(qc, snapshot) === "reconcile") {
        reconcileJobsQuery(qc);
      }
      if (j.kind === JOB_KIND.build) {
        inv(qk.bundleStatus);
        inv(qk.bundle(j.target, "status"));
      } else if (j.kind === JOB_KIND.suricataList) {
        inv(qk.bundleStatus);
        inv(qk.bundle(j.target, "status"));
        inv(["bundles", j.target, "suricata-coverage"]);
      } else if (j.kind === JOB_KIND.browserList) {
        inv(qk.browserLists);
        inv(qk.bundleStatus);
        if (j.phase === "end" && j.target.startsWith("bundle:")) {
          const bundleId = j.target.slice("bundle:".length);
          if (bundleId) inv(qk.bundle(bundleId, "status"));
        }
      }
      inv(["queues"]);
      // Core dropped job reports before this one (its waiting reports were bounded, README §2):
      // some jobs' starts or ends never came, so what the reports would have refreshed is read
      // again (JobEvent.dropped: "refetch GET jobs and the runs"; the lanes came with this event),
      // and views holding a report check it against those reads (api/order.ts).
      if (typeof j.dropped === "number" && j.dropped > 0) stale.push({ predicate: (q) => missedByJobs(q.queryKey) });
      break;
    }
    case "feed_run": {
      // Runs stored since the previous event (FeedRunEvent, coalesced: at most one a second). Each
      // run of a save later than a closed editor's cached file (another writer, an import) makes
      // the cache stale, so the next open, or an import's base_version, reads again. A run of the
      // cached save or an earlier one (the page's own save, a re-ingest) changes nothing in it; one
      // without a save time is taken as stale. When the event lists only some runs, every closed
      // editor's file is stale. An open editor checks the runs itself.
      const { runs, truncated } = feedRunsOf(ev.data);
      if (truncated) markClosedFilesStale(qc);
      for (const r of runs) {
        const cached = qc.getQueryData<{ saved_at?: string } | null>(qk.manualFile(r.feed));
        if (!(r.saved_at && cached && timeOrder(r.saved_at, cached.saved_at) <= 0)) markClosedFilesStale(qc, r.feed);
      }
      // Each listed run's feed's runs and entries; every feed's status, checks and schedule (a
      // check changes them without a run); every feed's views when the event lists only some.
      stale.push(
        { queryKey: ["feeds"], predicate: (q) => feedRunsChanged(q.queryKey, runs, truncated) },
        // Not a backtest: it replays history only when Run asks (core computes each in full, and a
        // provider's multi-feed ingest sends run events for as long as it lasts), so Run stays
        // usable meanwhile.
        { queryKey: ["feed-providers"], predicate: (q) => q.queryKey[2] !== "backtest" },
      );
      inv(qk.review);
      inv(qk.config("feeds"));
      inv(qk.config("feed-providers"));
      inv(qk.attention);
      inv(["queues"]);
      inv(["sqs-queues"]);
      break;
    }
    case "bundle_version": {
      inv(["bundles"]);
      // A build can change a suffix's rules, or a cancelling rule's count, without an alert
      // event (#49): the built bundle's.
      invPaged(["bundlePublicSuffixes"]);
      const bundle = (ev.data as { bundle?: string } | null)?.bundle;
      invPaged(bundle ? ["bundleCancellations", bundle] : ["bundleCancellations"]);
      inv(qk.browserLists);
      inv(qk.safety_findings_by_reference);
      inv(qk.trialResults);
      break;
    }
    case "lagged":
      // Core dropped events for us: refetch everything; the socket reconnects.
      invalidateAll(qc);
      break;
    default:
      break;
  }
  invalidateFresh(qc, stale);
}

/** The statuses and runs a missed `job` report may have changed: bundles' (a build), feeds' and providers' (a run). */
function missedByJobs(key: readonly unknown[]): boolean {
  if (key[0] === "browser-lists") return true;
  if (key[0] !== "bundles" && key[0] !== "feeds" && key[0] !== "feed-providers") return false;
  // ["bundles", "status"] and its kin (every one's), or ["bundles", id, "status"|"suricata-coverage"].
  return key[1] === "status" || key[2] === "status" || key[2] === "runs" || key[2] === "suricata-coverage";
}

/** The lanes' state a `job` event carries (the fields of `GET jobs`). */
export function jobsOf(j: JobEvent): JobsView {
  const { snapshot_epoch, snapshot_seq, light_depth, light_dropped, heavy_depth, heavy_dropped, heavy_completed, heavy_failed, heavy_running } = j;
  return { snapshot_epoch, snapshot_seq, light_depth, light_dropped, heavy_depth, heavy_dropped, heavy_completed, heavy_failed, heavy_running: heavy_running ?? null };
}

type Listener = (ev: UiEvent) => void;
const listeners = new Set<Listener>();

// The event socket's state, for views that follow events and poll only while it isn't open.
let connection: ConnectionState = "closed";
const connectionListeners = new Set<() => void>();

function setConnection(c: ConnectionState) {
  if (connection === c) return;
  connection = c;
  for (const l of [...connectionListeners]) l();
}

/** The event socket's state now (`closed` when no stream runs). */
export function useConnection(): ConnectionState {
  return React.useSyncExternalStore(
    (cb) => {
      connectionListeners.add(cb);
      return () => {
        connectionListeners.delete(cb);
      };
    },
    () => connection,
  );
}

const JOB_REPORTS = 50;

/** A `job` event a view holds, with when it arrived in the page's order of reports and reads (api/order.ts). */
export interface JobReport extends JobEvent {
  seen: number;
}

/**
 * True when a held report of a running job is over: a status read sent after it arrived says the
 * job no longer runs (`running` false). A report can be missed (a reconnect, `lagged`, a `job`
 * event's `dropped`: api.md §7), and those re-read the statuses, so a lost end can't leave a view
 * running; an end report is final.
 */
export function reportOver(r: JobReport, readAt: number, running: boolean | undefined): boolean {
  return r.phase === "start" && running === false && readAt > r.seen;
}

/**
 * The heavy jobs a view follows, from `job` events since `since` (e.g. the time of Build now; null:
 * none): the newest report of each job (`start`, or `end` with its outcome and duration), the job
 * reported last at the end, at most JOB_REPORTS of them. A new `since` forgets the earlier ones.
 */
export function useJobReports(since: number | null, match: (j: JobEvent) => boolean): JobReport[] {
  const [reports, setReports] = React.useState<Map<string, JobReport>>(() => new Map());
  const [seen, setSeen] = React.useState(since);
  if (since !== seen) {
    setSeen(since);
    setReports(new Map());
  }
  useUiEvent((ev) => {
    if (since === null || ev.type !== "job") return;
    const j = ev.data as JobEvent | null;
    if (!j || typeof j.job !== "string" || !match(j)) return;
    const report: JobReport = { ...j, seen: nextOrder() };
    setReports((m) => {
      // Newest report last; at most JOB_REPORTS jobs kept.
      const next = new Map(m);
      next.delete(j.job);
      next.set(j.job, report);
      for (const k of next.keys()) {
        if (next.size <= JOB_REPORTS) break;
        next.delete(k);
      }
      return next;
    });
  });
  return [...reports.values()];
}

/** Subscribe to raw events (e.g. a manual feed's save result arriving as `feed_run`). */
export function useUiEvent(fn: Listener) {
  const ref = React.useRef(fn);
  React.useEffect(() => {
    ref.current = fn;
  });
  React.useEffect(() => {
    const l: Listener = (ev) => ref.current(ev);
    listeners.add(l);
    return () => {
      listeners.delete(l);
    };
  }, []);
}

/**
 * `GET session?activity=false`: core's word on this browser's session, not counted as activity.
 * Its 401 is the confirmation's to judge (`notesSession: false`); no answer or another error is no
 * evidence either way.
 */
async function confirmSession(): Promise<Confirmation> {
  const abort = new AbortController();
  try {
    const read = request<SessionView>("GET", "/session", { query: { activity: false }, notesSession: false, signal: abort.signal });
    // A whole answer (headers and body) within the deadline, or none: a stalled check must not
    // hold up the socket's reconnect, which follows the check's outcome.
    return { view: await withDeadline(read, sessionCheck.timeoutMs, () => new Error("the session check took too long"), () => abort.abort()) };
  } catch (e) {
    if (e instanceof ApiError && e.status === 401 && (e.code === "session_expired" || e.code === "unauthenticated")) return { ended: e.code };
    return null;
  }
}

/** How long the page waits for core's answer to a check of its session before taking it as none (policy). */
export const sessionCheck = { timeoutMs: 10_000 };

/** A close without a close frame (RFC 6455 §7.1.5): a refused upgrade, a lost connection. */
const WS_ABNORMAL = 1006;
const MIN_BACKOFF = 1000;
const MAX_BACKOFF = 30_000;

/**
 * Keeps one event socket open while mounted and `enabled` (the page holds a session),
 * reconnecting with capped exponential backoff. After a reconnect everything is refetched, since
 * events may have been missed; on the first open, once each, what events keep fresh
 * (`keptByEvents`) and what queries.ts `READ_ON_OPEN` marks. A close that may mean the session
 * ended (4401; a refused or abnormal close) asks core first: a session that is gone signs the page
 * out instead of reconnecting.
 */
export function useEventStream(enabled = true): ConnectionState {
  const qc = useQueryClient();
  const [state, setStateOnly] = React.useState<ConnectionState>("connecting");
  const setState = React.useCallback((c: ConnectionState) => {
    setStateOnly(c);
    setConnection(c);
  }, []);

  // How the page asks core about its session when an answer leaves it unclear (api/session.ts
  // `confirm`), and where a view it gets goes: the session query, so a startup read that got no
  // answer doesn't keep the sign-out hidden.
  React.useEffect(() => {
    const detach = session.setConfirmer(() => confirmSession());
    const off = session.onConfirmedView((view) => {
      if (session.get() === "ok") qc.setQueryData(qk.session, view);
    });
    return () => {
      off();
      detach();
    };
  }, [qc]);

  React.useEffect(() => {
    if (!enabled || typeof WebSocket === "undefined") return;
    let ws: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let backoff = MIN_BACKOFF;
    let stopped = false;
    let wasOpen = false;

    const connect = () => {
      setState("connecting");
      try {
        ws = new WebSocket(eventsUrl());
      } catch {
        schedule();
        return;
      }
      let opened = false;
      ws.onopen = () => {
        opened = true;
        setState("open");
        backoff = MIN_BACKOFF;
        recoverSessionView();
        if (wasOpen) resync(qc);
        else invalidateFresh(qc, { predicate: (q) => keptByEvents(q.queryKey) || q.meta?.readOnOpen === true });
        wasOpen = true;
      };
      ws.onmessage = (m) => {
        const ev = parseEvent(m.data);
        if (!ev) return;
        applyEvent(qc, ev);
        for (const l of listeners) l(ev);
      };
      // The tests' fake socket closes without an event: a plain close.
      ws.onclose = (e: CloseEvent | undefined) => {
        setState("closed");
        stopFollowUp();
        // The session may be gone: core closed the socket because it ended (4401), or refused
        // the upgrade, which a browser shows only as an abnormal close (1006) of a socket that
        // never opened. A connection that broke reads the same way, so core is asked.
        if (e?.code === WS_SESSION_ENDED || e?.code === WS_ABNORMAL || !opened) revalidate();
        else schedule();
      };
      ws.onerror = () => {
        ws?.close();
      };
    };
    // Asks core about the session (api/session.ts `confirm`: once no sign-in, password change or
    // sign-out made here is out, without counting as activity, so an idle page retrying its socket
    // doesn't keep its session alive). A 401 signs the page out (`enabled` then turns false until
    // the sign-in, which connects anew); a view reconnects, and becomes what the page shows of its
    // session; no answer (offline, core down) keeps reconnecting with the backoff. An answer that
    // comes after this socket was retired changes nothing here.
    const revalidate = () => {
      void session.confirm().then((outcome) => {
        if (stopped || outcome === "ended" || session.get() !== "ok") return;
        schedule();
      });
    };
    // Core is reachable again and took the session: when no read of it has answered (the startup
    // read and the checks got none, offline), ask once, without counting as activity; its view
    // becomes what the page shows (the sign-out). A read still out is waited for, at most a check's
    // deadline (`sessionCheck`): if it settles without an answer, or is still out then, that one
    // check follows. The wait is this connection's: it ends with it.
    // A page that read its session asks nothing more.
    let stopFollowUp = () => {};
    const recoverSessionView = () => {
      stopFollowUp();
      const read = qc.getQueryCache().find({ queryKey: qk.session, exact: true });
      if (read?.state.data !== undefined) return;
      if (read?.state.fetchStatus !== "fetching") {
        void session.confirm();
        return;
      }
      const settle = () => {
        stopFollowUp();
        if (read.state.data === undefined && !stopped) void session.confirm();
      };
      const off = qc.getQueryCache().subscribe((event) => {
        if (event.query !== read || read.state.fetchStatus === "fetching") return;
        settle();
      });
      // The startup read has no deadline of its own: one that stalls is waited for no longer than
      // a check would be, and then the session is checked once.
      const late = setTimeout(settle, sessionCheck.timeoutMs);
      stopFollowUp = () => {
        off();
        clearTimeout(late);
        stopFollowUp = () => {};
      };
    };
    const schedule = () => {
      if (stopped) return;
      clearTimeout(timer);
      timer = setTimeout(connect, backoff);
      backoff = Math.min(backoff * 2, MAX_BACKOFF);
    };
    connect();
    return () => {
      stopped = true;
      stopFollowUp();
      clearTimeout(timer);
      setConnection("closed");
      if (ws) {
        ws.onclose = null;
        ws.close();
      }
    };
  }, [enabled, qc, setState]);

  return state;
}
