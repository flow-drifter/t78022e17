// What the bundle pages read beyond the bundle's definition: its build and delivery status, its
// safety findings, and the build a reader asked for.
import * as React from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { JOB_KIND, reportOver, useConnection, useJobReports, type JobReport } from "@/api/events";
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

/** Build now: when it was asked, and when its request was answered in the page's order of reports and reads (api/order.ts; null until then). */
export interface BuildAsk {
  at: number;
  answered: number | null;
}

/**
 * The build asked for is over by the bundle's status: `building` holds from a build's request to
 * its end, so a status read sent after the request was answered, and after the build's newest
 * report, that shows no build running or waiting means it ended, whether or not its `job`
 * events came (api.md §7: a report can be missed).
 */
export function buildOver(ask: BuildAsk, report: JobReport | undefined, status: BundleDetail | undefined): boolean {
  if (report?.phase === "end") return true;
  if (!status || ask.answered === null) return false;
  const read = readOrder(status);
  if (read <= ask.answered) return false;
  return report ? reportOver(report, read, status.building) : !status.building;
}

/** What became of the build asked for: waiting, running, or how it ended. */
export type BuildProgress = { state: "queued" } | { state: "running" } | { state: "done"; ms: number | null } | { state: "failed"; ms: number | null } | { state: "superseded" };

export function buildProgress(ask: BuildAsk, report: JobReport | undefined, status: BundleDetail | undefined): BuildProgress {
  const over = buildOver(ask, report, status);
  if (report && (report.phase === "end" || !over)) {
    if (report.phase === "start") return { state: "running" };
    if (report.outcome === "failed") return { state: "failed", ms: report.ms ?? null };
    if (report.outcome === "superseded") return { state: "superseded" };
    return { state: "done", ms: report.ms ?? null };
  }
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
    refetchInterval: (q) => (ask !== null && !live && !buildOver(ask, report, q.state.data) ? 3000 : false),
  });
  const qc = useQueryClient();
  const build = useMutation({
    mutationFn: () => unwrap(client.POST("/api/ui/v1/bundles/{id}/build", { params: { path: { id: bundleId } } })),
    onSuccess: (r) => {
      setAlready(!r.queued);
      // Before the reads below: a read sent from here on shows the build asked for (or its end).
      const answered = nextOrder();
      setAsk((a) => (a ? { ...a, answered } : a));
      void qc.invalidateQueries({ queryKey: ["bundles"] });
    },
    onError: (e) => {
      setAsk(null);
      setRefusal(e);
    },
  });
  return {
    detail,
    ask,
    /** Core's refusal of the last Build now, kept until the next one. */
    refusal,
    /** A build was already waiting when this one was asked for. */
    already,
    progress: ask ? buildProgress(ask, report, detail.data) : null,
    asking: build.isPending,
    start: () => {
      // Followed from before the request: a fast build's start and end may come before its answer.
      setRefusal(null);
      setAsk({ at: Date.now(), answered: null });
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
