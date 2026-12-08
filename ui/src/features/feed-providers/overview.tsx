// A feed provider's Overview (DESIGN §3): what needs attention first (new feeds to review, files
// that got no feed, failing checks), then when it is checked and what it reads. "Check now" and
// the check it starts are shown by the page, above the tabs.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { proxyEndpoint } from "@/features/proxies/proxy-endpoint";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { RefreshCwIcon } from "lucide-react";
import { AttentionCallout } from "@/components/patterns/attention";
import { Explain, Facts, Figure, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { Mono, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { JOB_KIND, reportOver, useJobReports } from "@/api/events";
import { client, unwrap } from "@/api/http";
import { errorMessage } from "@/api/errors";
import { readOrder } from "@/api/order";
import { invalidateProviders, useEntities, useEntity, useFeedStatusesRead, useOpenAlerts } from "@/api/queries";
import type { FeedProviderDef, JobEvent, ProviderStatus } from "@/api/types";
import { formatNumber, formatSeconds, formatTime } from "@/lib/format";
import { AddToBundleDialog } from "@/features/lists/add-to-bundle";
import { TRIGGER, pendingReview, providerUrl, skippedFiles, triggerLabel, useProviderStatus } from "./data";

const filesLink =
  (id: string, search: Record<string, unknown>) =>
  (children: React.ReactNode, className: string): React.ReactNode => (
    <Link to="/feed-providers/$providerId" params={{ providerId: id }} search={search as never} className={className}>
      {children}
    </Link>
  );

/** What a check was asked for came to: said on the page, since a check takes longer than a toast lasts. */
export interface CheckAsked {
  since: number | null;
  note: { tone: "done" | "failed"; text: string } | null;
}

export function CheckNowButton({ id, onAsked }: { id: string; onAsked: (asked: CheckAsked) => void }) {
  const qc = useQueryClient();
  const m = useMutation({
    mutationFn: () => unwrap(client.POST("/api/ui/v1/feed-providers/{id}/check", { params: { path: { id } } })),
    onSuccess: (r) => {
      const now = Date.now();
      if (r.result === "started") onAsked({ since: now, note: { tone: "done", text: "Check started: it covers every feed of the provider that is on." } });
      else if (r.result === "queued") onAsked({ since: now, note: { tone: "done", text: "A check is running already; another runs when it ends." } });
      else onAsked({ since: null, note: { tone: "done", text: `Scheduled for ${formatTime(r.at)}: a check cannot start sooner than the shortest time between checks, or while a rate limit pauses the provider.` } });
      invalidateProviders(qc);
    },
    onError: (e) => onAsked({ since: null, note: { tone: "failed", text: `No check was started: ${errorMessage(e)}` } }),
  });
  return (
    <Button onClick={() => m.mutate()} disabled={m.isPending}>
      <RefreshCwIcon className={m.isPending ? "animate-spin" : undefined} /> Check now
    </Button>
  );
}

/** A run report a later status read ended (its end was missed): ended, outcome unknown. */
const ENDED = { phase: "end", outcome: null, ms: null } as const;

/** What a feed's update job says, in words. */
function jobText(j: Pick<JobEvent, "phase" | "outcome" | "ms">): string {
  if (j.phase === "start") return "updating";
  const took = j.ms === null || j.ms === undefined ? "" : ` ${j.outcome === "failed" ? "after" : "in"} ${formatSeconds(j.ms / 1000)}`;
  if (j.outcome === "ok") return `finished${took}`;
  if (j.outcome === "failed") return `failed${took}`;
  if (j.outcome === "superseded") return "replaced by a newer update before it finished";
  return "ended";
}

/**
 * The check Check now asked for, and the updates of the provider's feeds since: a check sends no
 * event of its own, so the provider's status is read every 3 s until one read after the click
 * says no check runs; each feed's update (heavy job `feed_ingest`) shows as its `job` events
 * report it, and one whose end was missed (api.md §7) as ended once a feed status read after its
 * start says the feed isn't busy (a reconnect, `lagged` or `dropped` re-reads them).
 */
export function CheckProgress({ id, since }: { id: string; since: number }) {
  const feeds = useEntities("feeds");
  const mine = new Map((feeds.data ?? []).filter((f) => f.provider === id).map((f) => [f.id ?? "", f.name || f.id || ""]));
  const runs = useJobReports(since, (j) => j.kind === JOB_KIND.feedRun && mine.has(j.target));
  const statuses = useFeedStatusesRead().data;
  const busy = new Map((statuses ?? []).map((s) => [s.feed, s.busy]));
  const read = readOrder(statuses);
  const status = useProviderStatus(id, (data, updatedAt) => (data?.checking !== false || updatedAt < since ? 3000 : false));
  const done = status.data?.checking === false && status.dataUpdatedAt >= since;
  return (
    <div role="status" aria-label="Check progress" className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border bg-muted/40 p-3 text-body">
      <span className="text-muted-foreground">Check asked for at {formatTime(since)}:</span>
      {done ? <StatusText tone="ok">Check finished</StatusText> : <StatusText tone="info">Checking now</StatusText>}
      {runs.length > 0 && <span className="text-muted-foreground">Updates of its feeds:</span>}
      {runs.map((r) => (
        <span key={r.job} className="flex items-center gap-1">
          <SafeText>{mine.get(r.target) ?? r.target}</SafeText> <span className="text-muted-foreground">{jobText(reportOver(r, read, busy.get(r.target)) ? ENDED : r)}</span>
        </span>
      ))}
    </div>
  );
}

function Attention({ provider, st, oneFile }: { provider: FeedProviderDef; st: ProviderStatus; oneFile: boolean }) {
  const id = provider.id ?? "";
  const feeds = useEntities("feeds");
  const bundles = useEntities("bundles");
  const alerts = useOpenAlerts();
  const [adding, setAdding] = React.useState<string[] | null>(null);
  const [said, setSaid] = React.useState<string | null>(null);
  const pending = feeds.data && bundles.data ? pendingReview(id, feeds.data, bundles.data) : null;
  const skipped = skippedFiles(alerts.data, id);
  const skippedCount = skipped.reduce((n, s) => n + s.count, 0);
  return (
    <>
      {provider.enabled === false && (
        <AttentionCallout
          item={{
            tone: "info",
            title: "This provider is off",
            effect: "It is not checked, so none of its feeds are downloaded. Bundles keep the entries its feeds had.",
            action: { label: "Turn it on in Settings", link: filesLink(id, { tab: "settings" }) },
          }}
        />
      )}
      {st.failing_since && (
        <AttentionCallout
          item={{
            tone: "critical",
            title: "Its checks are failing",
            effect: "The provider could not be reached, or every file failed. Its feeds keep the content they had, which is getting older.",
            next: st.next_check ? `Picket tries again at ${formatTime(st.next_check)}.` : "Picket keeps trying on the provider's schedule.",
            since: st.failing_since,
            action: { label: "See the failed checks", link: filesLink(id, { tab: "activity" }) },
          }}
        />
      )}
      {st.listing_incomplete && (
        <AttentionCallout
          item={{
            tone: "attention",
            title: "Not every file could be listed",
            effect: "The provider's listing is incomplete, so no new feed is made from it until a whole listing arrives. Existing feeds are still checked.",
            next: "A whole listing is tried again with the next check.",
          }}
        />
      )}
      {st.paused_until && (
        <AttentionCallout
          item={{
            tone: "info",
            title: `Paused by the server's rate limit until ${formatTime(st.paused_until)}`,
            effect: "The server asked Picket to wait. No check starts before then, Check now included. The feeds keep their content.",
          }}
        />
      )}
      {pending && pending.length > 0 && (
        <AttentionCallout
          item={{
            tone: "info",
            title: pending.length === 1 ? "1 new feed to review" : `${formatNumber(pending.length)} new feeds to review`,
            effect: "A new feed is on and in no bundle: it is downloaded, but it blocks nothing until a bundle takes it.",
            action: oneFile ? undefined : { label: "Review them", link: filesLink(id, { tab: "files", show: "review" }) },
          }}
          actions={
            oneFile ? (
              <>
                <Button type="button" size="sm" onClick={() => setAdding(pending.map((f) => f.id ?? ""))}>
                  Add to a bundle
                </Button>
                {pending[0] && (
                  <Button asChild size="sm" variant="outline">
                    <Link to="/feeds/$feedId" params={{ feedId: pending[0].id ?? "" }}>
                      Open the feed
                    </Link>
                  </Button>
                )}
              </>
            ) : undefined
          }
        />
      )}
      {said && (
        <p role="status" className="rounded-md border bg-muted/40 p-2 text-body">
          {said}
        </p>
      )}
      {skippedCount > 0 && (
        <AttentionCallout
          item={{
            tone: "attention",
            title: `${formatNumber(skippedCount)} selected ${skippedCount === 1 ? "file" : "files"} got no feed`,
            effect: "There was no room for more feeds. The files are kept in view and get feeds as soon as there is room.",
            action: { label: "See the files and what makes room", link: filesLink(id, { tab: "files", show: "review" }) },
          }}
        />
      )}
      {adding && <AddToBundleDialog feeds={adding} onClose={() => setAdding(null)} onDone={(text) => setSaid(text)} />}
    </>
  );
}

function Body({ provider, st, oneFile, listsFiles }: { provider: FeedProviderDef; st: ProviderStatus; oneFile: boolean; listsFiles: boolean }) {
  const id = provider.id ?? "";
  const url = provider.module === "http" ? providerUrl(provider) : null;
  const { data: selectedProxy } = useEntity("proxies", provider.proxy ?? undefined);
  const feeds = useEntities("feeds");
  const bundles = useEntities("bundles");
  const pending = feeds.data && bundles.data ? pendingReview(id, feeds.data, bundles.data).length : null;
  const kind = st.trigger;
  return (
    <div className="space-y-4">
      <Attention provider={provider} st={st} oneFile={oneFile} />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Figure label="Feeds" value={formatNumber(st.feeds.length)} hint={listsFiles && st.listing ? `of ${formatNumber(st.listing.files)} files listed` : undefined} />
        <Figure label="To review" value={pending === null ? "?" : formatNumber(pending)} hint={pending === null ? "not read yet" : pending === 0 ? "nothing waits" : "on, in no bundle"} />
        <Figure label="Checks in 24 hours" value={formatNumber(st.checks_24h)} />
        <Figure label="Failed in 24 hours" value={formatNumber(st.failures_24h)} hint={st.failures_24h === 0 ? "none failed" : undefined} />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="When it is checked" description="One check covers every feed of the provider that is on.">
          <Facts
            items={[
              ["How", <span>{triggerLabel(kind)}</span>],
              ["Now", st.checking ? <StatusText tone="info">A check is running</StatusText> : "No check is running"],
              ["Last check", st.last_check ? <TimeAgo value={st.last_check} /> : "Never"],
              ["Last check that worked", st.last_ok ? <TimeAgo value={st.last_ok} /> : "Never"],
              ["Next check", st.next_check ? <TimeAgo value={st.next_check} /> : "Not scheduled"],
              ["Rate-limit pause", st.paused_until ? <>until {formatTime(st.paused_until)}</> : "None"],
            ]}
          />
          <Explain className="mt-3">{TRIGGER[kind]?.help ?? ""}</Explain>
        </Panel>
        <Panel title="What it reads">
          <Facts
            items={[
              ["Module", <Mono>{provider.module}</Mono>],
              ["Proxy", provider.proxy ? <Link to="/proxies" className="underline underline-offset-2"><SafeText>{selectedProxy ? selectedProxy.name + " · " + proxyEndpoint(selectedProxy) : provider.proxy}</SafeText></Link> : "Direct connection (no proxy)"],
              ...(url ? [["URL", <SafeText mono>{url}</SafeText>] as [React.ReactNode, React.ReactNode]] : []),
              ...(oneFile
                ? [
                    [
                      "Feed",
                      st.feeds[0] !== undefined ? (
                        <Link to="/feeds/$feedId" params={{ feedId: st.feeds[0] }} className="underline underline-offset-2">
                          <SafeText mono>{st.feeds[0]}</SafeText>
                        </Link>
                      ) : (
                        "None yet"
                      ),
                    ] as [React.ReactNode, React.ReactNode],
                  ]
                : []),
              ...(listsFiles
                ? [
                    [
                      "Listing",
                      st.listing ? `${formatNumber(st.listing.files)} files${st.listing.whole ? "" : ", limited by the module to what the provider's patterns can select"}` : "None yet: it arrives with the next check",
                    ] as [React.ReactNode, React.ReactNode],
                  ]
                : []),
            ]}
          />
          {listsFiles && (
            <p className="mt-3 flex flex-wrap gap-2">
              <Button asChild variant="outline" size="sm">
                <Link to="/feed-providers/$providerId" params={{ providerId: id }} search={{ tab: "files" }}>
                  Its feeds
                </Link>
              </Button>
              <Button asChild variant="outline" size="sm">
                <Link to="/feed-providers/$providerId" params={{ providerId: id }} search={{ tab: "files", show: "all" }}>
                  Every file it lists
                </Link>
              </Button>
            </p>
          )}
        </Panel>
      </div>
      {st.sqs && <QueuePanel sub={st.sqs} nudgedAt={st.nudged_at} />}
    </div>
  );
}

/** An `sqs` trigger's queue as this provider sees it: its own last nudge, and the queue's state and alert. */
function QueuePanel({ sub, nudgedAt }: Readonly<{ sub: NonNullable<ProviderStatus["sqs"]>; nudgedAt: ProviderStatus["nudged_at"] }>) {
  const q = sub.queue_status;
  return (
    <Panel title="Queue messages" description="The provider is checked on each queue message its conditions match, and at least as often as the backstop says.">
      <Facts
        items={[
          ["Queue", <Link key="q" to="/sqs-queues" className="underline underline-offset-2"><SafeText>{q ? `${q.name} · ${q.queue}` : `${sub.queue} (not found)`}</SafeText></Link>],
          ["Last message that matched", sub.last_nudge_at ? <span key="n"><TimeAgo value={sub.last_nudge_at} /> · <SafeText mono>{sub.last_nudge_message ?? ""}</SafeText></span> : "None yet"],
          ["A check a message asked for", nudgedAt ? <TimeAgo value={nudgedAt} /> : "None waiting"],
          ...(q
            ? ([
                ["Queue alert", q.alert ? <StatusText key="a" tone="critical">Reading or deleting its messages keeps failing</StatusText> : "None"],
                ["Last time the queue was read", q.last_receive_at ? <TimeAgo value={q.last_receive_at} /> : "Never"],
                ["Messages", `${formatNumber(q.received)} received · ${formatNumber(q.matched)} matched a subscriber · ${formatNumber(q.unmatched)} matched none · ${formatNumber(q.unreadable)} not JSON`],
                ["Last error", q.last_error ? <span key="e"><SafeText>{q.last_error}</SafeText> <TimeAgo value={q.last_error_at} /></span> : "None"],
                ["Reading the queue", q.receive_failing_since ? <StatusText tone="critical">Failing since {formatTime(q.receive_failing_since)}</StatusText> : "Working"],
                ["Deleting read messages", q.delete_failing_since ? <StatusText tone="attention">Failing since {formatTime(q.delete_failing_since)}</StatusText> : "Working"],
              ] satisfies [React.ReactNode, React.ReactNode][])
            : []),
        ]}
      />
    </Panel>
  );
}

export function ProviderOverview({ provider, oneFile, listsFiles }: { provider: FeedProviderDef; oneFile: boolean; listsFiles: boolean }) {
  const q = useProviderStatus(provider.id ?? "");
  return (
    <QueryView query={q} what="The provider's status" rows={6}>
      {(st) => <Body provider={provider} st={st} oneFile={oneFile} listsFiles={listsFiles} />}
    </QueryView>
  );
}
