// What the bundle pages read beyond the bundle's definition: its build and delivery status, its
// safety findings, and the build a reader asked for.
import * as React from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { JOB_KIND, useConnection, useJobReports, type JobReport } from "@/api/events";
import { client, unwrap } from "@/api/http";
import { nextOrder, ordered, readOrder } from "@/api/order";
import { qk } from "@/api/queries";
import type { BundleDetail, BundleStatus, SafetyFindingKind } from "@/api/types";
import type { Tone } from "@/components/patterns/status";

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

/**
 * Build now: when it was asked, when core answered in the page's order of reports and reads
 * (api/order.ts), and the bundle's `attempt` core answered with (both null until then).
 */
export interface BuildAsk {
  at: number;
  answered: number | null;
  attempt: number | null;
  /** How the build asked for ended, kept once seen: a later build of the bundle doesn't change it. */
  ended?: Extract<BuildProgress, { state: "done" | "failed" }>;
}

/**
 * The build asked for has ended once a status read sent after core's answer shows a later
 * attempt than the answer's and no build running or waiting: the bundle reads as building from
 * the request until the build that took it ends, and that build counts as a later attempt. The
 * status is then that build's outcome. A `job` report says nothing about which build it is.
 */
export function buildOver(ask: BuildAsk, status: BundleDetail | undefined): boolean {
  if (!status || ask.answered === null || ask.attempt === null) return false;
  return readOrder(status) > ask.answered && status.attempt > ask.attempt && !status.building;
}

/** What became of the build asked for: waiting, running, or how it ended. */
export type BuildProgress = { state: "queued" } | { state: "running" } | { state: "done"; ms: number | null } | { state: "failed" };

export function buildProgress(ask: BuildAsk, report: JobReport | undefined, status: BundleDetail | undefined): BuildProgress {
  if (ask.ended) return ask.ended;
  if (status && buildOver(ask, status)) return status.status === "failed" ? { state: "failed" } : { state: "done", ms: stat(status.stats, "duration_ms") };
  return report?.phase === "start" ? { state: "running" } : { state: "queued" };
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
    refetchInterval: (q) => (ask !== null && !ask.ended && !live && !buildOver(ask, q.state.data) ? 3000 : false),
  });
  const qc = useQueryClient();
  const build = useMutation({
    mutationFn: () => unwrap(client.POST("/api/ui/v1/bundles/{id}/build", { params: { path: { id: bundleId } } })),
    onSuccess: (r) => {
      setAlready(!r.queued);
      // Before the reads below: a read sent from here on shows the build asked for (or its end).
      const answered = nextOrder();
      setAsk((a) => (a ? { ...a, answered, attempt: r.attempt } : a));
      void qc.invalidateQueries({ queryKey: ["bundles"] });
    },
    onError: (e) => {
      setAsk(null);
      setRefusal(e);
    },
  });
  const progress = ask ? buildProgress(ask, report, detail.data) : null;
  // The first outcome seen is the build's: kept until dismissed or asked again.
  if (ask && !ask.ended && (progress?.state === "done" || progress?.state === "failed")) setAsk({ ...ask, ended: progress });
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
      setAsk({ at: Date.now(), answered: null, attempt: null });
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
