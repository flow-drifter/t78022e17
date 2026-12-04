// A feed's Overview (DESIGN §3, journey 4): what needs attention first, said with what the
// feed uses meanwhile and what happens next; then what it holds, who uses it, where it comes
// from, and its latest update.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { DownloadIcon, FileDownIcon, PlusIcon } from "lucide-react";
import { AttentionCallout } from "@/components/patterns/attention";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Explain, Facts, Figure, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { QueryView } from "@/components/patterns/states";
import { Mono, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { download } from "@/api/http";
import { useEntities } from "@/api/queries";
import type { FeedDef, FeedStatus } from "@/api/types";
import { formatBytes, formatNumber, formatTime } from "@/lib/format";
import { BUNDLE_PURPOSE, UPDATE_GATE, label } from "@/lib/terms";
import { bundlesOf, useExportSize, useFeedStatus } from "./data";
import { UpdateResult } from "./updates";

const linkTo =
  (search: Record<string, unknown>) =>
  (children: React.ReactNode, className: string): React.ReactNode => (
    <Link to="." search={search as never} className={className}>
      {children}
    </Link>
  );

/** What needs the reader's attention on this feed, worst first. Each says what the feed uses meanwhile. */
export function FeedAttention({ feed, st, rejudging }: { feed: FeedDef; st: FeedStatus; /** The gates were just changed while an update waited. */ rejudging: boolean }) {
  const pending = st.pending_update ?? null;
  const held = pending?.status === "held" ? pending.run : null;
  const latest = st.latest_run;
  return (
    <>
      {!feed.enabled && (
        <AttentionCallout
          item={{
            tone: "info",
            title: "This feed is off",
            effect: feed.provider ? "It is not checked or downloaded. The bundles built from it keep the entries it had." : "A saved file is not read into entries. The bundles built from it keep the entries it had.",
            action: { label: "Turn it on in Settings", link: linkTo({ tab: "settings" }) },
          }}
        />
      )}
      {rejudging && (
        <AttentionCallout
          item={{
            tone: "info",
            title: "The update that waited is being judged again",
            effect: "The update gates were changed, so core judges the feed's newest held or rejected update again as a job of its own. It ends accepted, held or rejected.",
            next: st.busy ? "The job is running now. This page shows the outcome when it ends." : "This page shows the outcome under Updates when the job has run.",
          }}
        />
      )}
      {held !== null && (
        <AttentionCallout
          item={{
            tone: "attention",
            title: `Update ${held} is held`,
            effect: "The feed keeps the content it had before, and the bundles built from it stay as they are. Nothing is lost.",
            next: `Picket judges it again by itself when a later check finds the same content at the source after the confirmation time${pending?.next.earliest ? ` (from ${formatTime(pending.next.earliest)})` : ""}, or when a newer download arrives.${pending?.actions.includes("accept") ? " You can also accept or discard it." : ""}`,
            since: pending?.since ?? undefined,
            action: { label: "Why, what happens next and what you can do", link: linkTo({ tab: "updates", update: held }) },
          }}
        />
      )}
      {held === null && latest?.status === "rejected" && latest.gate && latest.gate !== "superseded" && (
        <AttentionCallout
          item={{
            tone: "critical",
            title: `The newest update was rejected: ${label(UPDATE_GATE, latest.gate).toLowerCase()}`,
            effect: "The feed keeps the content it had before, and the bundles built from it stay as they are.",
            next: "The next download that differs is judged afresh.",
            since: latest.updated_at,
            action: { label: "Why and what you can do", link: linkTo({ tab: "updates", update: latest.id }) },
          }}
        />
      )}
      {st.failures > 0 && (
        <AttentionCallout
          item={{
            tone: "critical",
            title: st.failures === 1 ? "The last check failed" : `The last ${st.failures} checks failed`,
            effect: "Nothing new arrives until a check succeeds. The feed keeps its current entries, and blocking with them goes on.",
            next: st.next_check ? `The next check is at ${formatTime(st.next_check)}.` : undefined,
            since: st.failing_since,
            action: feed.provider
              ? {
                  label: "See the provider's checks",
                  link: (c, cls) => (
                    <Link to="/feed-providers/$providerId" params={{ providerId: feed.provider ?? "" }} search={{ tab: "activity" }} className={cls}>
                      {c}
                    </Link>
                  ),
                }
              : undefined,
          }}
        />
      )}
      {st.paused_until && (
        <AttentionCallout
          item={{
            tone: "info",
            title: "Checks are paused by the source",
            effect: "The source asked for fewer requests. No check starts before the pause ends, Check now included.",
            next: `The pause ends at ${formatTime(st.paused_until)}.`,
          }}
        />
      )}
      {st.manual_retry_at && (
        <AttentionCallout
          item={{
            tone: "attention",
            title: "The saved file is not read into entries yet",
            effect: "Its update could not start or failed. The feed keeps the entries of the save before it.",
            next: `Core tries again at ${formatTime(st.manual_retry_at)}.`,
          }}
        />
      )}
    </>
  );
}

/** Export as JSON or as a file, with what each is for and a warning past the size an import takes back. */
export function ExportPanel({ feed }: { feed: FeedDef }) {
  const id = feed.id ?? "";
  const size = useExportSize(id);
  const action = useOutcome();
  const s = size.data;
  const over = s ? s.json_bytes > s.body_cap || s.file_bytes > s.file_cap : false;
  const run = (asFile: boolean) =>
    void action.run({ doing: "Preparing the export…", done: asFile ? "The file export was downloaded" : "The export was downloaded", failed: "The export was not downloaded" }, () =>
      download(`/feeds/${encodeURIComponent(id)}/export`, asFile ? { as: "file" } : undefined, `${id}.${asFile && feed.format !== "misp-warninglist" ? "txt" : "json"}`),
    );
  return (
    <Panel title="Export" description="Keeps the feed's entries with the dates they were first seen. An export can be imported into a manual list, here or on another Picket.">
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" onClick={() => run(false)} disabled={action.busy}>
          <DownloadIcon /> Export
        </Button>
        <Button type="button" variant="outline" onClick={() => run(true)} disabled={action.busy}>
          <FileDownIcon /> Export as file
        </Button>
      </div>
      {s && (
        <p className={over ? "mt-2 text-small text-attention-foreground" : "mt-2 text-small text-muted-foreground"}>
          {formatNumber(s.entries)} entries: about {formatBytes(s.json_bytes)} as JSON (an import takes up to {formatBytes(s.body_cap)}), about {formatBytes(s.file_bytes)} as a file (up to {formatBytes(s.file_cap)}).
          {over ? " Importing it back would be refused." : ""}
        </p>
      )}
      <OutcomeNote outcome={action.outcome} onDismiss={action.clear} className="mt-2" />
    </Panel>
  );
}

/** The bundles the feed is in, and the way to add it to another. A feed in none is used nowhere. */
export function UsedBy({ feed, onAdd }: { feed: FeedDef; onAdd: () => void }) {
  const bundles = useEntities("bundles");
  const mine = bundlesOf(feed.id ?? "", bundles.data);
  const add = (
    <Button type="button" variant="outline" size="sm" onClick={onAdd}>
      <PlusIcon /> Add to a bundle
    </Button>
  );
  return (
    <Panel title="Used by" description="A feed does nothing by itself: the bundles it is in decide what its entries do, and the profiles that use those bundles decide for which devices." actions={add}>
      {bundles.data === undefined ? (
        <Explain>{bundles.error ? "Which bundles this feed is in could not be read." : "Reading which bundles this feed is in…"}</Explain>
      ) : mine.length === 0 ? (
        <AttentionCallout item={{ tone: "info", title: "In no bundle", effect: "Its entries are used nowhere: they block nothing, allow nothing, and no safety check runs for them." }} actions={add} />
      ) : (
        <PairBadges label="Bundles this feed is in">
          {mine.map((b) => (
            <PairBadge key={b.id} k={label(BUNDLE_PURPOSE, b.purpose ?? "block")} to="/bundles/$bundleId" params={{ bundleId: b.id ?? "" }}>
              {b.name || b.id}
            </PairBadge>
          ))}
        </PairBadges>
      )}
    </Panel>
  );
}

function Source({ feed, st }: { feed: FeedDef; st: FeedStatus }) {
  if (!feed.provider)
    return (
      <Panel title="File" description="A manual list's content is its file, kept on core and edited here.">
        <Facts
          items={[
            [
              "Saved file",
              st.version ? (
                <>
                  Version <Mono>{st.version.slice(0, 16)}</Mono>, saved <TimeAgo value={st.saved_at} />
                </>
              ) : (
                "No file yet"
              ),
            ],
            ["Entries last changed", st.last_change ? <TimeAgo value={st.last_change} /> : "Never"],
            ["Changes in 7 days", formatNumber(st.changes_7d)],
          ]}
        />
        <Link to="." search={{ tab: "file" } as never} className="mt-2 inline-block text-body font-medium underline underline-offset-2">
          Open the file
        </Link>
      </Panel>
    );
  return (
    <Panel title="Source and checks" description="A provider's feeds are checked together with their provider. A check downloads the file only when it changed.">
      <Facts
        items={[
          [
            "Provider",
            <Link to="/feed-providers/$providerId" params={{ providerId: feed.provider }} className="underline underline-offset-2">
              <SafeText>{feed.provider}</SafeText>
            </Link>,
          ],
          ["File", <SafeText mono>{feed.file}</SafeText>],
          ["Last check", st.last_check ? <TimeAgo value={st.last_check} /> : "Not checked yet"],
          ["Last successful check", st.last_ok ? <TimeAgo value={st.last_ok} /> : "None yet"],
          ["Last download", st.last_download ? <TimeAgo value={st.last_download} /> : "None yet"],
          ["Next check", st.busy ? "A check or update is running now" : st.next_check ? <TimeAgo value={st.next_check} /> : "Not scheduled"],
          ["Checks in 24 hours", `${formatNumber(st.checks_24h)}, of which ${formatNumber(st.failures_24h)} failed`],
          ["Source last changed", st.last_change ? <TimeAgo value={st.last_change} /> : "Not known"],
          ["Changes in 7 days", formatNumber(st.changes_7d)],
        ]}
      />
    </Panel>
  );
}

export function FeedOverview({ feed, rejudging, onAdd }: { feed: FeedDef; rejudging: boolean; onAdd: () => void }) {
  const status = useFeedStatus(feed.id ?? "");
  return (
    <div className="space-y-4">
      <QueryView query={status} what="This feed's status" rows={6}>
        {(s) => (
          <>
            <FeedAttention feed={feed} st={s} rejudging={rejudging} />
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Figure label="DNS entries" value={formatNumber(s.totals.dns)} hint="Matched against names" />
              <Figure label="IP entries" value={formatNumber(s.totals.ip)} hint="Matched against addresses in answers" />
              <Figure label="Browser entries" value={formatNumber(s.totals.browser)} hint="Published in browser lists" />
              <Figure label="Queries decided in 24 hours" value={formatNumber(s.hits_24h.decisive)} hint={`Also matched ${formatNumber(s.hits_24h.also_matched)} that another entry decided`} />
            </div>
            <UsedBy feed={feed} onAdd={onAdd} />
            <Source feed={feed} st={s} />
            {s.latest_run ? <UpdateResult run={s.latest_run} feed={feed} /> : null}
          </>
        )}
      </QueryView>
      <ExportPanel feed={feed} />
    </div>
  );
}
