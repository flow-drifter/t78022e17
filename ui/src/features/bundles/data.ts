// What the bundle pages read beyond the bundle's definition: its build and delivery status, its
// safety findings, and the build a reader asked for.
import * as React from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { JOB_KIND, reportOver, useConnection, useJobReports, type JobReport } from "@/api/events";
import { ApiError } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { nextOrder, ordered, readOrder } from "@/api/order";
import { qk } from "@/api/queries";
import type { BundleDetail, BundleStatus, SafetyFindingKind } from "@/api/types";
import type { Tone } from "@/components/patterns/status";
import type { BundleBuildBaseline } from "@/features/rollout/follow";
import { bundleBaseline } from "@/features/rollout/rollout";

/** A bundle's build state as one of the words of `BUILD_STATE` (lib/terms.ts). */
export function buildState(s: Pick<BundleStatus, "building" | "status"> | undefined): "building" | "failed" | "never" | "ok" | null {
  if (!s) return null;
  if (s.building) return "building";
  if (s.status === "failed") return "failed";
  if (s.status === "never") return "never";
  return "ok";
}

export const BUILD_TONE: Record<"building" | "failed" | "never" | "ok", Tone> = { building: "info", failed: "critical", never: "neutral", ok: "ok" };

/** A number of the build's counts (`BundleDetail.stats`), or null when the build did not state it. */
export function stat(stats: unknown, key: string): number | null {
  const v = stats && typeof stats === "object" ? (stats as Record<string, unknown>)[key] : undefined;
  return typeof v === "number" ? v : null;
}

/** Build now: when it was asked, when its request was answered in the page's order of reports and reads (api/order.ts; null until then), its restart-safe request id, and any latched terminal result. */
export interface BuildAsk {
  at: number;
  answered: number | null;
  /** Restart-safe identity returned by `POST /bundles/{id}/build` (`"<incarnation>:<seq>"`). */
  requestId?: string | null;
  baseline?: BundleBuildBaseline | null;
  /** Latched terminal outcome once this request finishes, so later retries or events cannot rewrite it. */
  settled?: Extract<BuildProgress, { state: "done" | "failed" | "superseded" | "replaced" | "evicted" | "removed" }> | null;
}

/** Parses core's `<incarnation>:<seq>` request identity without losing 64-bit incarnation precision. */
export function parseBuildRequestId(id: string | null | undefined): { inc: string; seq: number } | null {
  if (!id) return null;
  const idx = id.lastIndexOf(":");
  if (idx <= 0 || idx === id.length - 1) return null;
  const seq = Number(id.slice(idx + 1));
  if (!Number.isSafeInteger(seq) || seq < 0) return null;
  return { inc: id.slice(0, idx), seq };
}

export type BuildRequestResult =
  | { kind: "ok" | "failed"; attempt: number; durationMs: number | null }
  | { kind: "replaced" }
  | { kind: "evicted" };

/**
 * Resolves the exact completed attempt/outcome for `askId` (`<incarnation>:<seq>`) from core's
 * durable `request_outcomes` list. From a post-acceptance status read (`readOrder(status) > answeredAt`):
 * - returns `{ kind: "replaced" }` when the bundle's live incarnation changed (deleted & recreated;
 *   observing a different incarnation does not prove a newer build interrupted the prior request);
 * - returns `{ kind: "evicted" }` when the sequence completed earlier and aged out of the bounded
 *   64-attempt retention window (`want.seq < minFromSeq` for the same incarnation).
 */
type RequestOutcomeList = NonNullable<BundleDetail["request_outcomes"]>;

function findMatchingOutcome(outcomes: RequestOutcomeList, want: { inc: string; seq: number }): BuildRequestResult | null {
  for (const o of outcomes) {
    if (o.incarnation === want.inc && o.from_seq <= want.seq && want.seq <= o.to_seq) {
      return {
        kind: o.outcome === "failed" ? "failed" : "ok",
        attempt: o.attempt,
        durationMs: o.duration_ms ?? null,
      };
    }
  }
  return null;
}

function isEvictedFromOutcomes(outcomes: RequestOutcomeList, want: { inc: string; seq: number }): boolean {
  let minFromSeq = Infinity;
  for (const o of outcomes) {
    if (o.incarnation === want.inc && o.from_seq < minFromSeq) minFromSeq = o.from_seq;
  }
  return Number.isFinite(minFromSeq) && want.seq < minFromSeq;
}

export function buildRequestResult(
  askId: string | null | undefined,
  status: BundleDetail | undefined,
  answeredAt?: number | null,
): BuildRequestResult | null {
  if (!askId || !status) return null;
  const want = parseBuildRequestId(askId);
  if (!want) return null;
  const outcomes = status.request_outcomes ?? [];
  const matched = findMatchingOutcome(outcomes, want);
  if (matched) return matched;
  if (answeredAt != null && readOrder(status) <= answeredAt) return null;
  if (status.incarnation && status.incarnation !== want.inc) return { kind: "replaced" };
  return isEvictedFromOutcomes(outcomes, want) ? { kind: "evicted" } : null;
}

function legacyBuildOver(ask: BuildAsk, report: JobReport | undefined, status: BundleDetail | undefined): boolean {
  if (report?.phase === "end" && (report.outcome === "failed" || report.outcome === "superseded")) return true;
  if (!status || ask.answered === null) return false;
  const read = readOrder(status);
  const sameAttempt = status.attempt !== undefined && ask.baseline?.attempt != null && status.attempt === ask.baseline.attempt;
  if (sameAttempt) return false;
  if (report?.phase === "end") {
    const staleRead = report.seen > 0 && read <= report.seen;
    const stillPriorBuild = status.building && ask.baseline?.building === true;
    return !staleRead && !stillPriorBuild;
  }
  if (read <= ask.answered) return false;
  return report ? reportOver(report, read, status.building) : !status.building;
}

/**
 * The build asked for is over by the bundle's status: when core gave the accepted request a
 * durable `requestId`, only a status containing that exact request's outcome in `request_outcomes`
 * (or a post-acceptance status reporting that its incarnation was retired/replaced) settles it —
 * an older run's `job end` or stale cached status cannot. Without a `requestId` (legacy mocks),
 * an `end`/`ok` report waits for a status read sent after it arrived before declaring the build
 * over, and a missed end resolves once a post-answer read shows `!building`.
 */
export function buildOver(ask: BuildAsk, report: JobReport | undefined, status: BundleDetail | undefined): boolean {
  if (ask.settled) return true;
  if (ask.answered === null) return false;
  if (ask.requestId) {
    // A durable request_id settles solely from core's exact outcome record (or a post-acceptance
    // incarnation change / bounded-window eviction / 404). Uncorrelated WebSocket `end`/`failed`
    // frames carry no request identity and must never settle a request waiting in retry backoff.
    return buildRequestResult(ask.requestId, status, ask.answered) !== null;
  }
  return legacyBuildOver(ask, report, status);
}

/** What became of the build asked for: waiting, running, or how it ended. */
export type BuildProgress =
  | { state: "queued" }
  | { state: "running" }
  | { state: "done"; ms: number | null }
  | { state: "failed"; ms: number | null }
  | { state: "superseded" }
  | { state: "replaced" }
  | { state: "evicted" }
  | { state: "removed" };

function requestIdBuildProgress(
  askId: string,
  answered: number,
  report: JobReport | undefined,
  status: BundleDetail | undefined,
): BuildProgress {
  const result = buildRequestResult(askId, status, answered);
  if (result !== null) {
    if (result.kind === "replaced") return { state: "replaced" };
    if (result.kind === "evicted") return { state: "evicted" };
    // Attribute elapsed time strictly from core's outcome record (`duration_ms`), never from
    // WebSocket `job end` reports which carry no request/attempt identity and may belong to a
    // delayed unrelated build.
    return result.kind === "failed"
      ? { state: "failed", ms: result.durationMs }
      : { state: "done", ms: result.durationMs };
  }
  const read = status ? readOrder(status) : 0;
  const want = parseBuildRequestId(askId);
  const sameOrFreshStatus =
    status !== undefined && (read > answered || !status.incarnation || status.incarnation === want?.inc);
  const buildingNow = sameOrFreshStatus && status.building;
  const startActive = report?.phase === "start" && !(sameOrFreshStatus && reportOver(report, read, status.building));
  return buildingNow || startActive ? { state: "running" } : { state: "queued" };
}

function endReportBuildProgress(report: JobReport, over: boolean, status: BundleDetail | undefined): BuildProgress {
  if (report.outcome === "failed") return { state: "failed", ms: report.ms ?? null };
  if (report.outcome === "superseded") return { state: "superseded" };
  // Scheduler `end`/`ok` also fires when the compiler caught an error and recorded `status = "failed"`.
  if (!over || !status) return { state: "running" };
  return status.status === "failed" ? { state: "failed", ms: report.ms ?? null } : { state: "done", ms: report.ms ?? null };
}

export function buildProgress(ask: BuildAsk, report: JobReport | undefined, status: BundleDetail | undefined): BuildProgress {
  if (ask.settled) return ask.settled;
  if (ask.answered === null) return report?.phase === "start" ? { state: "running" } : { state: "queued" };
  if (ask.requestId) return requestIdBuildProgress(ask.requestId, ask.answered, report, status);
  const over = buildOver(ask, report, status);
  if (report?.phase === "end") return endReportBuildProgress(report, over, status);
  if (report && !over) return { state: "running" };
  if (status && over) return status.status === "failed" ? { state: "failed", ms: null } : { state: "done", ms: null };
  return { state: "queued" };
}

function isFresh404(err: unknown, answered: number | null): boolean {
  return answered !== null && err instanceof ApiError && err.status === 404 && readOrder(err) > answered;
}

/**
 * A bundle's status with the build a reader asks for. The status is read with when its read was
 * sent, to tell when the build asked for ended; while the event socket is down a build asked for
 * is followed by polling until it ends.
 */
export function useBundleBuild(bundleId: string) {
  const [ask, setAsk] = React.useState<BuildAsk | null>(null);
  const [refusal, setRefusal] = React.useState<unknown>(null);
  const [already, setAlready] = React.useState(false);
  const live = useConnection() === "open";
  const report = useJobReports(ask?.at ?? null, (j) => j.kind === JOB_KIND.build && j.target === bundleId).at(-1);
  const detail = useQuery<BundleDetail>({
    queryKey: qk.bundle(bundleId, "status"),
    queryFn: ordered((signal) => unwrap(client.GET("/api/ui/v1/bundles/{id}/status", { params: { path: { id: bundleId } }, signal }))),
    structuralSharing: false,
    refetchInterval: (q) =>
      ask !== null &&
      !ask.settled &&
      !isFresh404(q.state.error, ask.answered) &&
      (!live || q.state.status === "error") &&
      !buildOver(ask, report, q.state.data)
        ? 3000
        : false,
  });
  const qc = useQueryClient();
  const build = useMutation({
    mutationFn: () => unwrap(client.POST("/api/ui/v1/bundles/{id}/build", { params: { path: { id: bundleId } } })),
    onSuccess: (r) => {
      setAlready(!r.queued);
      // Before the reads below: a read sent from here on shows the build asked for (or its end).
      const answered = nextOrder();
      setAsk((a) => (a ? { ...a, answered, requestId: r.request_id ?? null } : a));
      void qc.invalidateQueries({ queryKey: ["bundles"] });
    },
    onError: (e) => {
      setAsk(null);
      setRefusal(e);
    },
  });
  const deletedBundle = !ask?.settled && isFresh404(detail.error, ask?.answered ?? null);
  let progress: BuildProgress | null = null;
  if (ask) {
    progress = deletedBundle ? { state: "removed" } : buildProgress(ask, report, detail.data);
  }
  // Latch the terminal result once this request settles so later automatic retries or events never rewrite it.
  if (
    ask &&
    !ask.settled &&
    progress &&
    (progress.state === "done" ||
      progress.state === "failed" ||
      progress.state === "superseded" ||
      progress.state === "replaced" ||
      progress.state === "evicted" ||
      progress.state === "removed")
  ) {
    setAsk({ ...ask, settled: progress });
  }
  return {
    detail,
    ask,
    /** Core's refusal of the last Build now, kept until the next one. */
    refusal,
    /** A build was already waiting when this one was asked for. */
    already,
    progress,
    asking: build.isPending,
    start: () => {
      // Followed from before the request: a fast build's start and end may come before its answer.
      setRefusal(null);
      setAsk({ at: Date.now(), answered: null, requestId: null, baseline: bundleBaseline(detail.data) ?? null, settled: null });
      build.mutate();
    },
    dismiss: () => {
      setAsk(null);
      setRefusal(null);
    },
  };
}

/** A bundle's status (`GET bundles/{id}/status`), the same read as its build's. */
export function useBundleDetail(id: string, enabled = true) {
  return useQuery<BundleDetail>({
    queryKey: qk.bundle(id, "status"),
    queryFn: ordered((signal) => unwrap(client.GET("/api/ui/v1/bundles/{id}/status", { params: { path: { id } }, signal }))),
    structuralSharing: false,
    enabled,
  });
}

/**
 * A bundle's safety findings, a page at a time (api.md §7 cursors): `GET bundles/{id}/safety-findings`
 * returns its open alerts and one page of findings, with the cursor for the next.
 */
export function useBundleFindings(id: string, enabled = true, kind?: SafetyFindingKind) {
  return useInfiniteQuery({
    queryKey: [...qk.bundle(id, "findings"), kind ?? "all"],
    queryFn: ({ pageParam, signal }) => unwrap(client.GET("/api/ui/v1/bundles/{id}/safety-findings", { params: { path: { id }, query: { cursor: pageParam, limit: 100, kind } }, signal })),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p) => p.findings.next_cursor ?? undefined,
    enabled,
  });
}

export function useBundleVersions(id: string) {
  return useInfiniteQuery({
    queryKey: qk.bundle(id, "versions"),
    queryFn: ({ pageParam, signal }) => unwrap(client.GET("/api/ui/v1/bundles/{id}/versions", { params: { path: { id }, query: { cursor: pageParam, limit: 50 } }, signal })),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p) => p.next_cursor ?? undefined,
  });
}
