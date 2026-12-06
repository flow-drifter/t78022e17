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
  settled?: Extract<BuildProgress, { state: "done" | "failed" | "superseded" }> | null;
  /** Arrival order of an older run's `job end` report that did not satisfy `requestId`, so its duration is not reused. */
  staleEndSeen?: number;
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
  | { kind: "ok" | "failed"; attempt: number }
  | { kind: "superseded" };

/**
 * Resolves the exact completed attempt/outcome for `askId` (`<incarnation>:<seq>`) from core's
 * durable `request_outcomes` list. Returns `{ kind: "superseded" }` when the bundle's live
 * incarnation changed (deleted & recreated) or the sequence aged out of the bounded retention
 * window while no build is running.
 */
export function buildRequestResult(
  askId: string | null | undefined,
  status: BundleDetail | undefined,
): BuildRequestResult | null {
  if (!askId || !status) return null;
  const want = parseBuildRequestId(askId);
  if (!want) return null;
  const outcomes = status.request_outcomes ?? [];
  for (const o of outcomes) {
    if (o.incarnation === want.inc && o.seqs.includes(want.seq)) {
      return { kind: o.outcome === "failed" ? "failed" : "ok", attempt: o.attempt };
    }
  }
  if (status.incarnation && status.incarnation !== want.inc) {
    return { kind: "superseded" };
  }
  if (!status.building && outcomes.length > 0) {
    let minSeq = Infinity;
    for (const o of outcomes) {
      if (o.incarnation !== want.inc) continue;
      for (const s of o.seqs) {
        if (s < minSeq) minSeq = s;
      }
    }
    if (Number.isFinite(minSeq) && want.seq < minSeq) {
      return { kind: "superseded" };
    }
  }
  return null;
}

/**
 * The build asked for is over by the bundle's status: when core gave the accepted request a
 * durable `requestId`, only a status containing that exact request's outcome in `request_outcomes`
 * (or reporting that its incarnation was retired/replaced) settles it — an older run's `job end`
 * or another attempt's outcome cannot. Without a `requestId` (legacy mocks), an `end`/`ok` report
 * waits for a status read sent after it arrived before declaring the build over, and a missed end
 * resolves once a post-answer read shows `!building`.
 */
export function buildOver(ask: BuildAsk, report: JobReport | undefined, status: BundleDetail | undefined): boolean {
  if (ask.settled) return true;
  if (ask.answered === null) return false;
  if (ask.requestId) {
    if (buildRequestResult(ask.requestId, status) !== null) return true;
    // Unhandled heavy-lane panic (never reached `fail_attempt`): settle only if the job stopped and nothing runs.
    if (
      report?.phase === "end" &&
      report.outcome === "failed" &&
      status !== undefined &&
      !status.building &&
      readOrder(status) > report.seen &&
      readOrder(status) > ask.answered
    ) {
      return true;
    }
    return false;
  }
  if (report?.phase === "end" && (report.outcome === "failed" || report.outcome === "superseded")) return true;
  if (!status) return false;
  const read = readOrder(status);
  const sameAttempt = status.attempt !== undefined && ask.baseline?.attempt != null && status.attempt === ask.baseline.attempt;
  if (report?.phase === "end") {
    if (report.seen > 0 && read <= report.seen) return false;
    if (sameAttempt) return false;
    if (status.building && ask.baseline?.building === true) return false;
    return true;
  }
  if (read <= ask.answered) return false;
  if (sameAttempt) return false;
  return report ? reportOver(report, read, status.building) : !status.building;
}

/** What became of the build asked for: waiting, running, or how it ended. */
export type BuildProgress = { state: "queued" } | { state: "running" } | { state: "done"; ms: number | null } | { state: "failed"; ms: number | null } | { state: "superseded" };

export function buildProgress(ask: BuildAsk, report: JobReport | undefined, status: BundleDetail | undefined): BuildProgress {
  if (ask.settled) return ask.settled;
  if (ask.answered === null) return report?.phase === "start" ? { state: "running" } : { state: "queued" };
  const over = buildOver(ask, report, status);
  if (ask.requestId) {
    const result = buildRequestResult(ask.requestId, status);
    if (result !== null) {
      if (result.kind === "superseded") return { state: "superseded" };
      const freshEnd =
        report?.phase === "end" &&
        status !== undefined &&
        readOrder(status) > report.seen &&
        report.seen > (ask.staleEndSeen ?? 0) &&
        (status.attempt === undefined || status.attempt === result.attempt);
      const ms = freshEnd ? (report.ms ?? null) : null;
      return result.kind === "failed" ? { state: "failed", ms } : { state: "done", ms };
    }
    if (over && report?.phase === "end" && report.outcome === "failed") {
      return { state: "failed", ms: report.ms ?? null };
    }
    const read = status ? readOrder(status) : 0;
    const running =
      status?.building === true || (report?.phase === "start" && !(status && reportOver(report, read, status.building)));
    return running ? { state: "running" } : { state: "queued" };
  }
  if (report?.phase === "end") {
    if (report.outcome === "failed") return { state: "failed", ms: report.ms ?? null };
    if (report.outcome === "superseded") return { state: "superseded" };
    // Scheduler `end`/`ok` also fires when the compiler caught an error and recorded `status = "failed"`.
    if (!over || !status) return { state: "running" };
    return status.status === "failed" ? { state: "failed", ms: report.ms ?? null } : { state: "done", ms: report.ms ?? null };
  }
  if (report && !over) return { state: "running" };
  if (status && over) return status.status === "failed" ? { state: "failed", ms: null } : { state: "done", ms: null };
  return { state: "queued" };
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
      !(q.state.error instanceof ApiError && q.state.error.status === 404) &&
      (!live || (report?.phase === "end" && q.state.status === "error")) &&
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
  const deletedBundle = detail.error instanceof ApiError && detail.error.status === 404;
  const progress = ask
    ? deletedBundle && ask.answered !== null && ask.requestId
      ? { state: "superseded" as const }
      : buildProgress(ask, report, detail.data)
    : null;
  // Latch the terminal result once this request settles so later automatic retries or events never rewrite it.
  if (ask && !ask.settled && progress && (progress.state === "done" || progress.state === "failed" || progress.state === "superseded")) {
    setAsk({ ...ask, settled: progress });
  } else if (
    ask &&
    !ask.settled &&
    ask.answered !== null &&
    ask.requestId &&
    report?.phase === "end" &&
    detail.data &&
    readOrder(detail.data) > report.seen &&
    report.seen > (ask.staleEndSeen ?? 0) &&
    !buildOver(ask, report, detail.data)
  ) {
    // Remember an older run's `job end` that did not satisfy `requestId` so its duration isn't attached later.
    setAsk({ ...ask, staleEndSeen: report.seen });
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
