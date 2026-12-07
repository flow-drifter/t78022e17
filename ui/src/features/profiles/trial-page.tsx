// One bundle on trial in one profile (DESIGN §11 area 2, journey 5): what it would have blocked,
// for whom, how far those figures can be trusted, and the decision to keep observing, stop, or
// enforce it for the whole profile.
import * as React from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { Link, useParams, useSearch } from "@tanstack/react-router";
import { MetricPanel } from "@/components/charts/metric-panel";
import { AttentionCallout } from "@/components/patterns/attention";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { type DataValue, Value } from "@/components/patterns/data-state";
import { ConfirmImpact } from "@/components/patterns/impact";
import { useInvestigation } from "@/components/patterns/investigation";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Empty, Explain, Figure, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { EdgeSelector } from "@/components/patterns/scope";
import { QueryView } from "@/components/patterns/states";
import { ModeBadge, StatusBadge, StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeRangeBar } from "@/components/patterns/time-range";
import { Button } from "@/components/ui/button";
import { ApiError, errorMessage } from "@/api/errors";
import { nextOrder } from "@/api/order";
import { deepEqual } from "@/lib/merge";
import { StaleEntity, latestEntityReadOrder, queryReadOrder, useBundleStatuses, useEntity, useSaveEntity } from "@/api/queries";
import type { ProfileDef, TrialResults } from "@/api/types";
import { formatNumber, formatTime } from "@/lib/format";
import { MATCH_ROLE, QUERY_LOG, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { describeRange } from "@/lib/time-range";
import { useSeenDevices } from "@/features/devices/devices-page";
import { deviceLabel, sourceAddressOf } from "@/features/devices/mac";
import { stageText } from "@/features/queries/reason";
import { endFollow, extractEffects, reserveFollow, startFollow } from "@/features/rollout/follow";
import { ConfigRollout, configBaseline, useEdgeStatuses } from "@/features/rollout/rollout";
import { CHANGES_READ, TRIAL_SERIES, getProfileResolved, profileFollowKey, trialCount, trialLines, useNewestChanges, useReach, useTrialCounts, useTrialResults } from "./data";
import { endpointLine, reachConsumers, reachLines } from "./impact";
import { TRIAL_FACTS, awaitingFirstBuild, enforceTrial, intentOf, stopTrial, trialCoverage, trialDevices, trialNames, trialStart, trialTotal, unknownLimits } from "./model";
import type { TrialSearch } from "./search";

type TrialName = TrialResults["names"][number];
type TrialDevice = TrialResults["devices"][number];

/** When the trial began, as far as the configuration journal's newest rows tell. */
function useTrialSince(profileId: string, bundleId: string): string {
  const changes = useNewestChanges(profileId);
  if (!changes.data) return changes.error ? "Not known: the change journal could not be read" : "Reading…";
  const start = trialStart(changes.data.items, profileId, bundleId, !changes.data.next_cursor);
  return start.known ? formatTime(start.at) : `Not known: its start is not among the profile's last ${CHANGES_READ} recorded changes`;
}

interface PendingProfileConflict {
  /** Page order (`StaleEntity.at`) when the conflict occurred; cleared only when a profile GET started strictly after this succeeds. */
  conflictAt: number;
  error: unknown;
}

interface ConflictStore {
  entries: Map<string, PendingProfileConflict>;
  listeners: Set<() => void>;
  /** Active only while `entries.size > 0` so resolved conflicts clear eagerly even when unmounted. */
  unsubscribeCache: (() => void) | null;
}

// Scoped to each QueryClient: retains ONLY currently unresolved profile conflict guards so they
// survive remounts, cached navigation, and cache GC, while read ordering lives on the live cached
// Query itself. Unsubscribes from QueryCache and drops empty stores as soon as conflicts resolve.
const conflictStores = new WeakMap<QueryClient, ConflictStore>();

function storeOf(qc: QueryClient): ConflictStore {
  let s = conflictStores.get(qc);
  if (!s) {
    s = { entries: new Map(), listeners: new Set(), unsubscribeCache: null };
    conflictStores.set(qc, s);
  }
  return s;
}

function stopCacheWatch(qc: QueryClient, s: ConflictStore) {
  if (s.entries.size === 0 && s.unsubscribeCache) {
    s.unsubscribeCache();
    s.unsubscribeCache = null;
    if (s.listeners.size === 0) conflictStores.delete(qc);
  }
}

function ensureCacheWatch(qc: QueryClient, s: ConflictStore) {
  if (s.unsubscribeCache || s.entries.size === 0) return;
  s.unsubscribeCache = qc.getQueryCache().subscribe((ev) => {
    if (ev.type !== "updated" || ev.action.type !== "success") return;
    const key = ev.query.queryKey as readonly unknown[];
    if (key.length !== 4 || key[0] !== "config" || key[1] !== "profiles" || key[2] !== "item" || typeof key[3] !== "string") return;
    const id = key[3];
    const pending = s.entries.get(id);
    if (!pending) return;
    if (queryReadOrder(ev.query) > pending.conflictAt) {
      s.entries.delete(id);
      stopCacheWatch(qc, s);
      s.listeners.forEach((fn) => fn());
    }
  });
}

export function setProfileConflict(qc: QueryClient, id: string, entry: PendingProfileConflict) {
  const s = storeOf(qc);
  const existing = s.entries.get(id);
  if (existing && entry.conflictAt < existing.conflictAt) return;
  s.entries.set(id, entry);
  ensureCacheWatch(qc, s);
  s.listeners.forEach((fn) => fn());
}

export function clearProfileConflictIfSatisfied(qc: QueryClient, id: string, readOrder: number): boolean {
  const s = conflictStores.get(qc);
  const pending = s?.entries.get(id);
  if (!s || !pending) return true;
  if (readOrder <= pending.conflictAt) return false;
  s.entries.delete(id);
  stopCacheWatch(qc, s);
  s.listeners.forEach((fn) => fn());
  return true;
}

function useProfileConflict(id: string): PendingProfileConflict | null {
  const qc = useQueryClient();
  return React.useSyncExternalStore(
    (fn) => {
      const s = storeOf(qc);
      s.listeners.add(fn);
      return () => {
        s.listeners.delete(fn);
        if (s.entries.size === 0 && s.listeners.size === 0) conflictStores.delete(qc);
      };
    },
    () => conflictStores.get(qc)?.entries.get(id) ?? null,
    () => null,
  );
}

function conflictOrderOf(e: unknown): number | null {
  if (e instanceof StaleEntity) return e.at;
  if (e instanceof ApiError && e.status === 409 && e.code === "intent_changed") return nextOrder();
  return null;
}

async function rereadProfileAfterConflict(opts: {
  qc: QueryClient;
  id: string;
  conflictAt: number;
  refetch: () => Promise<{ status: string; data?: ProfileDef; error?: unknown }>;
}): Promise<ProfileDef | null> {
  const { qc, id, conflictAt, refetch } = opts;
  setProfileConflict(qc, id, { conflictAt, error: null });
  const again = await refetch();
  const readOrder = latestEntityReadOrder(qc, "profiles", id);
  if (again.status === "success" && clearProfileConflictIfSatisfied(qc, id, readOrder)) {
    return again.data ?? null;
  }
  if (again.status !== "success" || readOrder <= conflictAt) {
    setProfileConflict(qc, id, {
      conflictAt,
      error: again.error ?? new Error("The profile could not be read again."),
    });
  }
  return null;
}

function ConflictBanners({
  reloading,
  reloaded,
  unresolvedConflict,
  conflictFailed,
  conflictError,
  fetching,
  onReload,
}: Readonly<{
  reloading: boolean;
  reloaded: boolean;
  unresolvedConflict: boolean;
  conflictFailed: boolean;
  conflictError: unknown;
  fetching: boolean;
  onReload: () => void;
}>) {
  return (
    <>
      {reloading && (
        <output className="block rounded-md border border-attention/50 bg-attention-surface p-2 text-body text-attention-foreground">
          The profile was changed elsewhere after this page read it, so nothing was saved. Reading it again…
        </output>
      )}
      {!unresolvedConflict && !reloading && reloaded && (
        <p role="alert" className="rounded-md border border-attention/50 bg-attention-surface p-2 text-body text-attention-foreground">
          The profile was changed elsewhere after this page read it, so nothing was saved. It has been read again: check the page, then decide again.
        </p>
      )}
      {conflictFailed && (
        <div role="alert" className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-critical/40 bg-critical-surface p-2 text-body text-critical-foreground">
          <p className="min-w-0 flex-1">
            The profile was changed elsewhere after this page read it, so nothing was saved. It could not be read again, so this decision waits until a fresh read succeeds.{" "}
            <SafeText>{errorMessage(conflictError)}</SafeText>
          </p>
          <Button type="button" variant="outline" size="sm" onClick={onReload} disabled={fetching}>
            Read profile again
          </Button>
        </div>
      )}
    </>
  );
}

function computeConflictFlags(
  pendingConflict: PendingProfileConflict | null,
  lastReadOrder: number,
  reloadingNow: boolean,
  fetching: boolean,
) {
  const unresolvedConflict = pendingConflict !== null && lastReadOrder <= pendingConflict.conflictAt;
  const reloading = reloadingNow || (unresolvedConflict && fetching);
  const conflictFailed = unresolvedConflict && !reloading;
  return { unresolvedConflict, reloading, conflictFailed };
}

function useProfileConflictGuard(id: string, fresh: ReturnType<typeof useEntity<"profiles">>) {
  const qc = useQueryClient();
  // The profile changed between this page's read and the confirmation: a per-profile guard waits
  // across remounts, cached navigation, and cache GC until a GET of this profile that STARTED
  // strictly after the conflict succeeds.
  const pendingConflict = useProfileConflict(id);
  const lastReadOrder = latestEntityReadOrder(qc, "profiles", id);
  const [reloadingNow, setReloadingNow] = React.useState(false);
  const [reloaded, setReloaded] = React.useState(false);
  const { unresolvedConflict, reloading, conflictFailed } = computeConflictFlags(
    pendingConflict,
    lastReadOrder,
    reloadingNow,
    fresh.isFetching,
  );
  const [sawUnresolved, setSawUnresolved] = React.useState(unresolvedConflict);
  if (unresolvedConflict && !sawUnresolved) setSawUnresolved(true);
  if (!unresolvedConflict && sawUnresolved) {
    setSawUnresolved(false);
    setReloaded(true);
  }
  React.useEffect(() => {
    if (pendingConflict && !unresolvedConflict) {
      clearProfileConflictIfSatisfied(qc, id, latestEntityReadOrder(qc, "profiles", id));
    }
  }, [pendingConflict, unresolvedConflict, qc, id]);

  const recover = async (conflictAt: number): Promise<ProfileDef | null> => {
    setReloadingNow(true);
    try {
      const freshProfile = await rereadProfileAfterConflict({ qc, id, conflictAt, refetch: fresh.refetch });
      if (freshProfile) setReloaded(true);
      return freshProfile;
    } finally {
      setReloadingNow(false);
    }
  };

  const reload = () => recover(pendingConflict?.conflictAt ?? nextOrder());
  const conflictError = fresh.error ?? pendingConflict?.error ?? new Error("The profile could not be read again.");
  return { unresolvedConflict, reloadingNow, reloading, reloaded, setReloaded, conflictFailed, conflictError, recover, reload };
}

function trialActionCopy(what: "enforce" | "stop", bundleId: string) {
  if (what === "enforce") {
    return {
      outcome: { doing: "Enforcing…", done: `${bundleId} now blocks for this profile`, failed: "Not enforced" },
      followWhat: `${bundleId} enforced`,
    };
  }
  return {
    outcome: { doing: "Stopping the trial…", done: `The trial of ${bundleId} is stopped`, failed: "The trial was not stopped" },
    followWhat: `Trial of ${bundleId} stopped`,
  };
}

function reachSummary(reach: ReturnType<typeof useReach>["reach"], failed: boolean): string[] {
  if (reach) return reachLines(reach);
  return [failed ? "Who gets this profile could not be read." : "Who gets this profile is still being read."];
}

function offTrialNote(profile: ProfileDef, bundleId: string): string {
  return (profile.block ?? []).includes(bundleId)
    ? "This bundle is enforced in this profile now: it blocks. What is shown above is what its trial counted while it ran."
    : "This bundle is not on trial in this profile now. What is shown above is what an earlier trial counted, while the query log still holds it.";
}

/** The decision (journey 5): keep observing, stop, or enforce for the whole profile. */
function Decide({ profile, bundleId, onTrial }: { profile: ProfileDef; bundleId: string; onTrial: boolean }) {
  const id = profile.id ?? "";
  const save = useSaveEntity("profiles");
  const fresh = useEntity("profiles", id);
  const edges = useEdgeStatuses();
  // The edges' statuses as last read, for a write that runs after the page read them.
  const latestEdges = React.useRef(edges);
  React.useEffect(() => {
    latestEdges.current = edges;
  });
  const { reach, failed } = useReach(id);
  const action = useOutcome();
  const [asking, setAsking] = React.useState<"enforce" | "stop" | null>(null);
  const guard = useProfileConflictGuard(id, fresh);

  const run = async (what: "enforce" | "stop") => {
    const next = what === "enforce" ? enforceTrial(profile, bundleId) : stopTrial(profile, bundleId);
    if (!next) return;
    const copy = trialActionCopy(what, bundleId);
    const key = profileFollowKey(id);
    const followId = reserveFollow(key);
    let baseline = configBaseline(latestEdges.current);
    let since = Date.now();
    guard.setReloaded(false);
    const conflictAt = await action.run(copy.outcome, async () => {
      try {
        // Sent only while the profile is still the one this page showed: never merged here.
        // Read in the profile's turn of the write queue, with its intent (#71): the bundles
        // moved, its behaviour as it sets it now, nothing it inherits.
        const compose = async () => {
          const now = await getProfileResolved(id);
          if (!deepEqual(now.effective, profile)) throw new StaleEntity(now.effective);
          // Capture the edge baseline as each write goes, a retried one included.
          baseline = configBaseline(latestEdges.current);
          since = Date.now();
          return { body: intentOf(next, now.stored), revision: now.revision };
        };
        const outcome = await save.mutateAsync({ id, body: next, compose });
        const effects = extractEffects(outcome);
        startFollow(key, { what: copy.followWhat, since, acceptedAt: Date.now(), baseline, effects }, followId);
        return null;
      } catch (e) {
        endFollow(key, followId);
        const at = conflictOrderOf(e);
        if (at !== null) return at;
        throw e;
      }
    });
    if (typeof conflictAt !== "number") return;
    // Changed elsewhere since this page read it: nothing was saved. Require a successful fresh read
    // started strictly after `conflictAt` before asking again.
    action.clear();
    const freshProfile = await guard.recover(conflictAt);
    if (freshProfile && (freshProfile.trial_bundles ?? []).includes(bundleId)) setAsking(what);
  };
  const blocked = action.busy || guard.unresolvedConflict || guard.reloadingNow;
  const canAsk = onTrial && !blocked;
  if (asking !== null && !canAsk) setAsking(null);
  const changedNote = guard.reloaded ? "The profile was changed elsewhere after this page read it, so nothing was saved. It has been read again, and this asks again for the profile as it is now. " : "";
  const who = reachSummary(reach, failed);
  const profileLabel = profile.name || id;
  const handleOpenChange = (open: boolean) => {
    if (!open) setAsking(null);
  };
  return (
    <Panel title="Decide" description="A trial runs until you stop it or enforce the bundle. Nothing here changes a reply until you confirm.">
      <div className="space-y-3">
        {!onTrial ? (
          <Explain>{offTrialNote(profile, bundleId)}</Explain>
        ) : (
          <>
            <ul className="list-disc space-y-1 pl-5 text-body">
              <li>
                <span className="font-medium">Keep observing.</span> Do nothing: the trial goes on counting.
              </li>
              <li>
                <span className="font-medium">Stop the trial.</span> Core stops checking. No reply changes, and the results counted so far stay until the query log&apos;s retention removes them.
              </li>
              <li>
                <span className="font-medium">Enforce.</span> The bundle moves to the end of the profile&apos;s block list. Names it matches are then blocked for every device that gets this profile, not only the devices listed above.
              </li>
            </ul>
            <p className="text-small text-muted-foreground">{who.join(" ")}</p>
            <ConflictBanners
              reloading={guard.reloading}
              reloaded={guard.reloaded}
              unresolvedConflict={guard.unresolvedConflict}
              conflictFailed={guard.conflictFailed}
              conflictError={guard.conflictError}
              fetching={fresh.isFetching}
              onReload={() => void guard.reload()}
            />
            <div className="flex flex-wrap gap-2">
              <Button type="button" onClick={() => setAsking("enforce")} disabled={blocked}>
                Enforce…
              </Button>
              <Button type="button" variant="outline" onClick={() => setAsking("stop")} disabled={blocked}>
                Stop trial…
              </Button>
            </div>
          </>
        )}
        <OutcomeNote outcome={action.outcome} onDismiss={action.clear} />
        <p className="flex flex-wrap gap-x-4 gap-y-1 text-small">
          <Link to="/bundles/$bundleId" params={{ bundleId }} search={{ tab: "findings" }} className="underline underline-offset-2">
            The bundle&apos;s list safety check findings
          </Link>
          <Link to="/bundles/$bundleId" params={{ bundleId }} className="underline underline-offset-2">
            The bundle and its delivery to edges
          </Link>
          <Link to="/profiles/$profileId" params={{ profileId: id }} search={{ tab: "protection" }} className="underline underline-offset-2">
            The profile&apos;s protection
          </Link>
        </p>
      </div>
      <ConfirmImpact
        open={canAsk && asking === "enforce"}
        onOpenChange={handleOpenChange}
        title={`Enforce ${bundleId} for the whole profile ${profileLabel}?`}
        effect={`${changedNote}The bundle leaves the trial list and joins the end of the block list. Names it matches are blocked for every device that gets this profile, once the edges apply the change. ${endpointLine(reach?.endpoint)}`}
        consumers={reachConsumers(reach, failed, "names the bundle matches are blocked")}
        none="No client entry assigns this profile and no seen device gets it by the default."
        confirmLabel="Enforce for the whole profile"
        onConfirm={() => {
          setAsking(null);
          void run("enforce");
        }}
      />
      <ConfirmImpact
        open={canAsk && asking === "stop"}
        onOpenChange={handleOpenChange}
        title={`Stop the trial of ${bundleId} in ${profileLabel}?`}
        effect={`${changedNote}Core stops checking this profile's queries against the bundle. The results counted so far stay until the query log's retention removes them. A trial started again later counts from then; it does not look back.`}
        consumers={{ state: "known", items: [] }}
        none="No device is affected: a trial changes no reply, and neither does stopping it."
        confirmLabel="Stop trial"
        onConfirm={() => {
          setAsking(null);
          void run("stop");
        }}
      />
    </Panel>
  );
}

export function TrialPage() {
  const { profileId = "", bundleId = "" } = useParams({ strict: false });
  const search: TrialSearch & { from?: string; to?: string; range?: string } = useSearch({ strict: false });
  // Core's trial read takes a preset window ending now and nothing else (API-NEEDS A-1).
  const inv = useInvestigation({ sources: ["logs", "metrics"], windowsOnly: true });
  const window = inv.window ?? "24h";
  const profile = useEntity("profiles", profileId);
  const results = useTrialResults(profileId, bundleId, window, inv.edge, inv.refetchInterval);
  const counts = useTrialCounts(window, inv.edge);
  const statuses = useBundleStatuses();
  const devices = useSeenDevices();
  const since = useTrialSince(profileId, bundleId);
  const { reach } = useReach(profileId);
  const p = profile.data;
  const onTrial = (p?.trial_bundles ?? []).includes(bundleId);
  const waiting = onTrial && awaitingFirstBuild(bundleId, statuses.data) === true;
  const coverage = p ? trialCoverage(p.query_log ?? "all") : null;
  const links = inv.linkSearch({ profile: profileId });
  const rangeWords = describeRange(inv.range, inv.zone);
  const substituted = (search.from !== undefined && search.to !== undefined) || (search.range !== undefined && search.range !== inv.window);

  // The total: core's count over the logged records, cut at a known limit; while that cannot be
  // read, the same count from the metric, which is binned and has no detail.
  const fromMetric = trialCount(counts.data?.series, profileId, bundleId);
  const total: DataValue = waiting
    ? { state: "no_data", why: "The bundle has no built version yet, so nothing has been checked against it." }
    : results.data
      ? trialTotal(results.data.total)
      : fromMetric !== null && results.error
        ? { state: "ok", value: fromMetric }
        : results.error
          ? { state: "unavailable", why: errorMessage(results.error) }
          : { state: "loading" };
  const totalHint = waiting
    ? "Waiting for the bundle's first build"
    : !results.data && results.error && fromMetric !== null
      ? `${rangeWords} · from the metric, because the detailed results could not be read`
      : `${rangeWords}${inv.edge === "all" ? "" : " · one edge"}`;

  const labelOf = (key: string) => {
    const d = devices.data?.items.find((x) => x.key === key);
    return d ? deviceLabel(d) : key;
  };
  const nameColumns: Column<TrialName>[] = [
    {
      id: "name",
      header: "Name",
      priority: "primary",
      cell: (n) => (
        <Link to="/queries" search={{ ...links, name: n.name, match: "exact" }} className="font-mono text-small break-all underline underline-offset-2" aria-label={`All queries for ${escapeControl(n.name)} under this profile`}>
          {escapeControl(n.name)}
        </Link>
      ),
    },
    { id: "count", header: "Would have blocked", priority: "status", align: "right", sort: (a, b) => a.count - b.count, cell: (n) => <span className="tabular-nums">{formatNumber(n.count)}</span> },
    { id: "stage", header: "First matched in", priority: "detail", from: "md", cell: (n) => stageText(n.stage ?? undefined) },
    {
      id: "rules",
      header: "Matching rules",
      priority: "detail",
      from: "lg",
      cell: (n) =>
        n.matches.length === 0 ? (
          <span className="text-muted-foreground">Not reported</span>
        ) : (
          <ul className="space-y-0.5">
            {n.matches.map((m, i) => (
              <li key={i} className="text-small">
                <Link to="/feeds/$feedId" params={{ feedId: m.feed }} className="underline underline-offset-2">
                  <SafeText>{m.feed}</SafeText>
                </Link>
                : <SafeText mono>{m.rule}</SafeText> <span className="text-muted-foreground">({label(MATCH_ROLE, m.role)})</span>
              </li>
            ))}
          </ul>
        ),
    },
  ];
  const deviceColumns: Column<TrialDevice>[] = [
    {
      id: "device",
      header: "Device",
      priority: "primary",
      cell: (d) => {
        // A record with neither a device nor a source address: there is nothing to open.
        if (d.key === "") return <span className="text-muted-foreground">No device or source address recorded</span>;
        const address = sourceAddressOf(d.key);
        const shown = labelOf(d.key);
        return (
          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
            {/* An address key is a device's key too (core lists the device under it): its page is the device's. */}
            <Link to="/devices/$deviceKey" params={{ deviceKey: d.key }} search={{ range: links.range, edge: links.edge }} className="underline underline-offset-2">
              <SafeText>{shown}</SafeText>
            </Link>
            {address !== null && (
              <span className="text-small text-muted-foreground">
                {shown === address ? "Source address: the edges did not identify the device" : <>Source address {escapeControl(address)}: the edges did not identify the device</>}
              </span>
            )}
            {search.device === d.key && <StatusText tone="info">The device you came from</StatusText>}
          </span>
        );
      },
    },
    { id: "count", header: "Would have blocked", priority: "status", align: "right", sort: (a, b) => a.count - b.count, cell: (d) => <span className="tabular-nums">{formatNumber(d.count)}</span> },
    {
      id: "queries",
      header: "Queries",
      headerHidden: true,
      priority: "action",
      cell: (d) => {
        if (d.key === "") return null;
        // By the device's key, an address key included: core matches the key `/devices` lists (A-60).
        return (
          <Link to="/queries" search={{ ...links, device: d.key }} className="text-small underline underline-offset-2" aria-label={`All queries of ${escapeControl(labelOf(d.key))} under this profile`}>
            All its queries
          </Link>
        );
      },
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span>
            Trial of <SafeText mono>{bundleId}</SafeText>
          </span>
        }
        documentTitle={`Trial of ${bundleId} in ${profileId}`}
        crumbs={[
          { label: "Profiles", to: "/profiles" },
          { label: <SafeText>{p?.name || profileId}</SafeText>, to: "/profiles/$profileId", params: { profileId }, search: { tab: "protection" } },
          { label: <>Trial of {escapeControl(bundleId)}</> },
        ]}
        badges={
          <PairBadges>
            {/* What the bundle does in this profile now: a trial that was enforced no longer observes. */}
            {p && (onTrial ? <ModeBadge mode="observing" /> : (p.block ?? []).includes(bundleId) ? <ModeBadge mode="enforcing" /> : <StatusBadge>Not on trial</StatusBadge>)}
            <PairBadge k="Profile" to="/profiles/$profileId" params={{ profileId }} mono>
              {profileId}
            </PairBadge>
            <PairBadge k="Bundle" to="/bundles/$bundleId" params={{ bundleId }} mono>
              {bundleId}
            </PairBadge>
          </PairBadges>
        }
        description="What this block bundle would have blocked for the devices that get this profile, had it been enforced. A trial changes no reply."
      />
      <ConfigRollout followKey={profileFollowKey(profileId)} title="This profile's way to the edges" />

      {search.device && (
        <AttentionCallout
          item={{
            tone: "info",
            title: `You came here from the device ${escapeControl(labelOf(search.device))}`,
            effect: `A trial, and enforcing it, cover the whole profile, not this device alone.${reach ? ` ${reachLines(reach)[0]}` : ""}`,
            next: results.data
              ? results.data.devices.some((d) => d.key === search.device)
                ? "It is marked in the list of devices below."
                : "It is not in the list of devices below: it had no match in this time range, or the list was cut before it."
              : undefined,
          }}
        />
      )}
      {p && !onTrial && (
        <AttentionCallout
          item={{
            tone: "info",
            title: (p.block ?? []).includes(bundleId) ? "This bundle is enforced in this profile now" : "This bundle is not on trial in this profile now",
            effect: "The figures below are what a trial counted while it ran, for as long as the query log keeps them. Nothing new is being counted.",
          }}
        />
      )}
      {waiting && (
        <AttentionCallout
          item={{
            tone: "attention",
            title: "Waiting for the bundle's first build",
            effect: "The bundle has no built version yet, so no query has been checked against it. The figures stay empty, not zero, until it has one.",
            next: "Core checks the queries that waited once the bundle is built, while the query log still holds them.",
            action: {
              label: "Open the bundle",
              link: (c, cls) => (
                <Link to="/bundles/$bundleId" params={{ bundleId }} className={cls}>
                  {c}
                </Link>
              ),
            },
          }}
        />
      )}
      {onTrial && coverage && coverage.tone !== "ok" && (
        <AttentionCallout
          item={{
            tone: coverage.tone === "critical" ? "critical" : "attention",
            title: `Query log is ${label(QUERY_LOG, p?.query_log ?? "all")}`,
            effect: coverage.text,
            action: {
              label: "Open the profile's settings",
              link: (c, cls) => (
                <Link to="/profiles/$profileId" params={{ profileId }} search={{ tab: "settings" }} className={cls}>
                  {c}
                </Link>
              ),
            },
          }}
        />
      )}

      <div className="flex flex-wrap items-start justify-between gap-2">
        <TimeRangeBar {...inv.bar} />
        <EdgeSelector value={inv.edge} onChange={inv.setEdge} />
      </div>
      {substituted && (
        <Explain>
          Trial results can only be read for the last hour, 6 hours, 24 hours or 3 days, ending now; this page shows the last 24 hours instead of the range in the link.
        </Explain>
      )}

      <div className="grid gap-3 sm:grid-cols-3">
        <Figure label="Would have blocked" value={<Value value={total} />} hint={totalHint} />
        <Figure label="On trial since" value={<span className="text-body font-medium">{onTrial ? since : "Not on trial now"}</span>} hint="Queries from before the start are not checked." />
        <Figure
          label="Checked now"
          value={<span className="text-body font-medium">{p ? label(QUERY_LOG, p.query_log ?? "all") : "…"}</span>}
          hint={coverage ? (coverage.tone === "ok" ? "Every query the profile answers now is checked." : "Only what the profile logs can be checked.") : undefined}
        />
      </div>

      <MetricPanel
        title="Would have blocked over time"
        description="Counted when each query happened, per edge."
        series={[TRIAL_SERIES]}
        investigation={inv}
        transform={(lines) => trialLines(lines, profileId, bundleId)}
        specs={[{ match: () => true, label: "Would have blocked" }]}
      />

      {/* The names carry their rules, so they get the page's width until it is wide enough for both. */}
      <div className="grid gap-4 2xl:grid-cols-[3fr_2fr]">
        <Panel
          title="Names it would have blocked"
          description="Each name opens its queries under this profile in this range. The query list cannot show only the ones this bundle would have blocked, so it shows all queries for the name."
        >
          <QueryView query={results} what="Trial results" rows={5}>
            {(d) => (
              <div className="panel-table-group space-y-2">
                <CollectionTable
                  label="Names it would have blocked"
                  columns={nameColumns}
                  rows={d.names}
                  rowKey={(n) => n.name}
                  rowLabel={(n) => n.name}
                  empty={<Empty title={waiting ? "Nothing checked yet." : "Nothing it would have blocked in this time range."}>{waiting ? "The bundle has no built version yet." : undefined}</Empty>}
                />
                {d.names.length > 0 && <Explain>{trialNames(d.total, d.names.length).note}</Explain>}
              </div>
            )}
          </QueryView>
        </Panel>
        <Panel
          title="Devices it would have affected"
          description="A device's link opens the device; All its queries opens every query of the device under this profile, not only the matches. For a row that is a source address, the link opens every query from that address."
        >
          <QueryView query={results} what="Trial results" rows={5}>
            {(d) => (
              <div className="panel-table-group space-y-2">
                <CollectionTable
                  label="Devices it would have affected"
                  columns={deviceColumns}
                  rows={d.devices}
                  rowKey={(x) => x.key}
                  rowLabel={(x) => labelOf(x.key)}
                  empty={<Empty title={waiting ? "Nothing checked yet." : "No device in this time range."} />}
                />
                {(d.devices.length > 0 || d.total > 0) && <Explain>{trialDevices(d.total, d.devices.length, d.names.length).note}</Explain>}
              </div>
            )}
          </QueryView>
        </Panel>
      </div>

      <Panel title="What a trial checks, and what it does not">
        <ul className="list-disc space-y-1 pl-5 text-body" aria-label="What a trial checks">
          {TRIAL_FACTS.map((f) => (
            <li key={f}>{f}</li>
          ))}
          <li>How many queries are still waiting to be checked is not reported by core, so a figure here can still grow for a range that has passed.</li>
          {unknownLimits(results.data?.limits ?? []).map((l) => (
            <li key={l}>
              Core adds: <SafeText>{l}</SafeText>
            </li>
          ))}
        </ul>
      </Panel>

      {p ? <Decide key={`${encodeURIComponent(profileId)}/${encodeURIComponent(bundleId)}`} profile={p} bundleId={bundleId} onTrial={onTrial} /> : <Explain>{profile.error ? "The profile could not be read, so the trial cannot be stopped or enforced from here." : "Reading the profile…"}</Explain>}
    </div>
  );
}
