// A provider's feeds, and the review of the ones it discovered (DESIGN §5 journey 9, feeds.md
// §1). A new feed is on and in no bundle, so it blocks nothing: it is reviewed by adding it to a
// bundle, turning it off, or deleting it, one feed or many at once. What waits is read from the
// configuration, so nothing leaves the list by being dismissed, and the files the provider could
// not make feeds of stay listed under it.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { BanIcon, PackagePlusIcon, Trash2Icon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, Explain, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { errorMessage } from "@/api/errors";
import { invalidateConfig, useEntities, useFeedStatuses, useModifyEntity, useOpenAlerts, useReviewQueue } from "@/api/queries";
import type { BundleDef, FeedDef, FeedProviderDef, FeedStatus } from "@/api/types";
import { formatNumber } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { FEED_STATE, bundlesOf, feedState, type FeedState } from "@/features/feeds/data";
import { AddToBundleDialog } from "@/features/lists/add-to-bundle";
import { useReturnFocus } from "@/features/lists/ask";
import { LockNote } from "@/features/lists/edit-frame";
import { EXCLUDE_CAP, excludeFiles, pendingReview, skippedFiles, unselectedIn, type Skipped } from "./data";

const many = (n: number, one = "feed", more = "feeds") => `${formatNumber(n)} ${n === 1 ? one : more}`;

/** The files the provider selected that got no feed, with why and what makes room. */
export function SkippedFiles({ skipped, provider }: { skipped: Skipped[]; provider: FeedProviderDef }) {
  if (skipped.length === 0) return null;
  return (
    <Panel title="Files that got no feed" description="The provider selects these files, but no feed was made for them. They are not forgotten: each gets a feed as soon as there is room, and then waits for a review like any new feed.">
      <div className="space-y-4">
        {skipped.map((s) => (
          <section key={s.reason} aria-label={s.reason === "cap" ? "Skipped past the provider's feed cap" : "Skipped at the installation's feed limit"} className="space-y-1.5">
            <h4 className="text-body font-medium">
              {s.reason === "cap"
                ? `${many(s.count, "file", "files")} past the most feeds one provider may have`
                : `${many(s.count, "file", "files")} because the installation has as many feeds as it may${s.limit !== undefined ? ` (${formatNumber(s.inUse ?? s.limit)} of ${formatNumber(s.limit)})` : ""}`}
            </h4>
            <p className="text-small text-muted-foreground">
              {s.reason === "cap" ? (
                <>
                  Deleting a feed of this provider, or excluding files it should not take, makes room; a skipped file can get a feed right after. The cap itself is a{" "}
                  <Link to="/settings" className="underline underline-offset-2">
                    setting
                  </Link>{" "}
                  (feeds per provider).
                </>
              ) : (
                "Every feed counts toward this limit, manual lists and other providers' feeds too. Deleting feeds that are not used, or narrowing what this provider takes, makes room."
              )}{" "}
              Skipped since <TimeAgo value={s.since} />.
            </p>
            <ul className="max-h-48 space-y-0.5 overflow-y-auto rounded-md border p-2 text-small">
              {s.files.map((f) => (
                <li key={f} className="break-all">
                  <SafeText mono>{f}</SafeText>
                </li>
              ))}
            </ul>
            {s.files.length < s.count && (
              <p className="text-small text-muted-foreground">
                The first {formatNumber(s.files.length)} of {formatNumber(s.count)}: core keeps only these names with its alert (API need A-41). The rest are in the provider's listing under “Every file listed”, without a feed.
              </p>
            )}
          </section>
        ))}
        <Button asChild variant="outline" size="sm">
          <Link to="/feed-providers/$providerId" params={{ providerId: provider.id ?? "" }} search={{ tab: "settings", step: "files" }} hash="files">
            Change which files it takes
          </Link>
        </Button>
      </div>
    </Panel>
  );
}

type Row = FeedDef & { st?: FeedStatus; state: FeedState | null; bundles: BundleDef[]; since?: string };

/**
 * What deleting these feeds does, before it is done: one change to the provider. `rows` are the
 * feeds core said the save deletes: the chosen ones and, after them, any other feed the provider
 * no longer selects (`chosen` tells them apart); `unknown` are feeds core named that the page
 * has not read.
 */
function DeletePreview({
  provider,
  rows,
  chosen,
  unknown,
  skipped,
  busy,
  opener,
  onCancel,
  onConfirm,
}: {
  provider: FeedProviderDef;
  rows: Row[];
  chosen: ReadonlySet<string>;
  unknown: string[];
  skipped: Skipped[];
  busy: boolean;
  /** What had the focus when the delete was asked for: it gets it back. */
  opener: Element | null;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const plan = excludeFiles(
    provider,
    rows.filter((r) => chosen.has(r.id ?? "")).map((r) => r.file ?? ""),
  );
  const used = rows.filter((r) => r.bundles.length > 0);
  const total = rows.length + unknown.length;
  const others = total - rows.filter((r) => chosen.has(r.id ?? "")).length;
  const returnFocus = useReturnFocus(opener);
  return (
    <AlertDialog open onOpenChange={(o) => !o && onCancel()}>
      <AlertDialogContent data-slot="delete-feeds" onCloseAutoFocus={returnFocus}>
        <AlertDialogHeader>
          <AlertDialogTitle>{total === 1 ? "Delete this feed?" : `Delete ${many(total)}?`}</AlertDialogTitle>
          <AlertDialogDescription asChild>
            <div className="space-y-2 text-body text-foreground">
              <p>
                This is one change to the provider. {total === 1 ? "The feed is deleted with its entries, and its file is" : "The feeds are deleted with their entries, and the chosen feeds' files are"} added to the provider's excluded files, so{" "}
                {total === 1 ? "it does" : "they do"} not come back with the next listing.
              </p>
              {others > 0 && (
                <p role="alert" className="text-attention-foreground">
                  {many(others)} you did not choose {others === 1 ? "is" : "are"} deleted with {total - others === 1 ? "it" : "them"}: the provider no longer selects {others === 1 ? "its file" : "their files"}, and core deletes every such feed with a
                  change like this one.
                </p>
              )}
              <ul aria-label="Feeds to delete" className="max-h-48 space-y-0.5 overflow-y-auto rounded-md border p-2 text-small">
                {rows.map((r) => (
                  <li key={r.id} className="break-all">
                    <SafeText>{r.name || r.id}</SafeText> <span className="text-muted-foreground">· file</span> <SafeText mono>{r.file}</SafeText>
                    {r.bundles.length > 0 && <span className="text-attention-foreground"> · taken out of {r.bundles.map((b) => escapeControl(b.id ?? "")).join(", ")}</span>}
                    {!chosen.has(r.id ?? "") && <span className="text-attention-foreground"> · not chosen: no longer selected</span>}
                  </li>
                ))}
                {unknown.map((f) => (
                  <li key={f} className="break-all">
                    <SafeText mono>{f}</SafeText> <span className="text-attention-foreground">· not chosen: no longer selected</span>
                  </li>
                ))}
              </ul>
              {used.length > 0 && (
                <p>
                  {many(used.length)} {used.length === 1 ? "is" : "are"} in a bundle: the bundle is built again without {used.length === 1 ? "it" : "them"}.
                </p>
              )}
              {plan.next === null ? (
                <p role="alert" className="text-critical-foreground">
                  There is no room: the provider would have {formatNumber(plan.total)} excluded files, and it may have {EXCLUDE_CAP}. Exclude them with one pattern in Settings instead, or select fewer feeds.
                </p>
              ) : (
                <p className="text-muted-foreground">
                  The provider will have {formatNumber(plan.total)} of at most {EXCLUDE_CAP} excluded files.
                </p>
              )}
              {skipped.length > 0 && <p className="text-muted-foreground">Deleting makes room, so files that got no feed for lack of room can get one right after. They would then wait here for a review.</p>}
            </div>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction destructive disabled={plan.next === null || busy} onClick={onConfirm}>
            {total === 1 ? "Delete the feed" : `Delete ${many(total)}`}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

/** The rows a delete takes: the chosen ones first, then the others core named. */
function deletePreviewRows(all: Row[], { keys, named }: { keys: string[]; named: string[] | null }): Row[] {
  const chosen = all.filter((r) => keys.includes(r.id ?? ""));
  return [...chosen, ...all.filter((r) => !keys.includes(r.id ?? "") && (named ?? []).includes(r.id ?? ""))];
}

function columns(review: boolean, reading: boolean, act: (what: "add" | "off" | "delete", keys: string[]) => void, busy: boolean, locked: string | null | undefined): Column<Row>[] {
  const cols: Column<Row>[] = [
    {
      id: "feed",
      header: "Feed",
      priority: "primary",
      sort: (a, b) => (a.name || a.id || "").localeCompare(b.name || b.id || ""),
      cell: (f) => (
        <span className="flex min-w-0 flex-col gap-0.5">
          <Link to="/feeds/$feedId" params={{ feedId: f.id ?? "" }} className="font-medium underline underline-offset-2">
            <SafeText>{f.name || f.id}</SafeText>
          </Link>
          <span className="break-all font-mono text-caption text-muted-foreground">{escapeControl(f.file ?? "")}</span>
        </span>
      ),
    },
    {
      id: "state",
      header: "State",
      priority: "status",
      cell: (f) => {
        if (!f.state) return <span className="text-muted-foreground">{reading ? "Reading…" : "Not known"}</span>;
        const s = FEED_STATE[f.state];
        return <StatusText tone={s.tone}>{s.label}</StatusText>;
      },
    },
  ];
  if (review) {
    cols.push({ id: "since", header: "Found", priority: "detail", from: "md", sort: (a, b) => (a.since ?? "").localeCompare(b.since ?? ""), cell: (f) => (f.since ? <TimeAgo value={f.since} /> : <span className="text-muted-foreground">Not known</span>) });
    cols.push({
      id: "actions",
      header: "Decide",
      // The row's action: it stays in the row at every width.
      priority: "action",
      // On a phone the three stack in a column of their own width, and the longest wraps.
      className: "max-sm:w-28",
      cell: (f) => (
        <span className="flex flex-wrap gap-1.5 max-sm:flex-col max-sm:items-stretch">
          <Button type="button" size="sm" variant="outline" className="max-sm:h-auto max-sm:min-h-8 max-sm:py-1 max-sm:whitespace-normal" disabled={busy} onClick={() => act("add", [f.id ?? ""])} aria-label={`Add ${f.name || f.id} to a bundle`}>
            Add to a bundle
          </Button>
          <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => act("off", [f.id ?? ""])} aria-label={`Turn off ${f.name || f.id}`}>
            Turn off
          </Button>
          <Button type="button" size="sm" variant="ghost" disabled={busy || !!locked} title={locked ?? undefined} onClick={() => act("delete", [f.id ?? ""])} aria-label={`Delete ${f.name || f.id}`}>
            Delete
          </Button>
        </span>
      ),
    });
  } else {
    cols.push({
      id: "used",
      header: "Used by",
      priority: "detail",
      from: "md",
      cell: (f) =>
        f.bundles.length === 0 ? (
          f.enabled === false ? (
            <span className="text-muted-foreground">No bundle</span>
          ) : (
            <StatusText tone="info">No bundle: to review</StatusText>
          )
        ) : (
          <span className="flex flex-wrap gap-x-2 gap-y-0.5">
            {f.bundles.map((b) => (
              <Link key={b.id} to="/bundles/$bundleId" params={{ bundleId: b.id ?? "" }} className="font-mono text-small underline underline-offset-2">
                {escapeControl(b.id ?? "")}
              </Link>
            ))}
          </span>
        ),
    });
    cols.push({ id: "change", header: "Last changed", priority: "detail", from: "lg", sort: (a, b) => (a.st?.last_change ?? "").localeCompare(b.st?.last_change ?? ""), cell: (f) => (f.st?.last_change ? <TimeAgo value={f.st.last_change} /> : "Never") });
  }
  return cols;
}

/**
 * The provider's feeds (`review` false) or only those waiting for a review. Selecting rows brings
 * up the actions for all of them: adding to a bundle is one save of the bundle, deleting is one
 * save of the provider, and turning off is one save per feed, which the outcome says.
 */
export function ProviderFeeds({ provider, review, locked }: { provider: FeedProviderDef; review: boolean; /** Why no feed can be deleted now (the provider's Settings hold a draft). */ locked?: string | null }) {
  const id = provider.id ?? "";
  const qc = useQueryClient();
  const feeds = useEntities("feeds");
  const bundles = useEntities("bundles");
  const statuses = useFeedStatuses();
  const queue = useReviewQueue();
  const alerts = useOpenAlerts();
  const saveFeed = useModifyEntity("feeds");
  const saveProvider = useModifyEntity("feed-providers");
  const [selected, setSelected] = React.useState<Set<string>>(new Set());
  const [adding, setAdding] = React.useState<string[] | null>(null);
  // The feeds chosen for deleting, and the feeds core said the save deletes (null: not asked,
  // because there is no room for the excludes and nothing can be sent).
  const [deleting, setDeleting] = React.useState<{ keys: string[]; named: string[] | null; opener: Element | null } | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [said, setSaid] = React.useState<{ tone: "done" | "failed"; text: string } | null>(null);
  // The rows an action was taken on leave the list: focus goes to what happened, not to the page's top.
  const note = React.useRef<HTMLOutputElement>(null);
  const noteTone = said?.tone === "failed" ? "border-critical/40 bg-critical-surface text-critical-foreground" : "bg-muted/40";
  const tell = (tone: "done" | "failed", text: string) => {
    setSaid({ tone, text });
    setSelected(new Set());
  };
  // Once the page shows what happened, and the dialog the action was confirmed in is gone: while
  // that dialog is open it takes the focus back, so a focus moved a frame after the call was
  // lost whenever the page took longer than a frame to show the outcome.
  React.useEffect(() => {
    if (said) note.current?.focus();
  }, [said]);

  const byStatus = React.useMemo(() => new Map((statuses.data ?? []).map((s) => [s.feed, s])), [statuses.data]);
  const since = React.useMemo(() => new Map((queue.data ?? []).map((r) => [r.feed, r.since])), [queue.data]);
  const mine = (feeds.data ?? []).filter((f) => f.provider === id);
  const pending = new Set(pendingReview(id, feeds.data ?? [], bundles.data ?? []).map((f) => f.id ?? ""));
  const all: Row[] = mine.map((f) => {
    const st = byStatus.get(f.id ?? "");
    return { ...f, st, state: feedState(f, st), bundles: bundlesOf(f.id ?? "", bundles.data), since: since.get(f.id ?? "") };
  });
  const rows = all.filter((f) => !review || pending.has(f.id ?? ""));
  // An action takes the rows that are listed, and no others: a row that left the list (it was
  // decided elsewhere, or a read brought a change) is not acted on because it was once ticked.
  const listed = new Set(rows.map((r) => r.id ?? ""));
  const shownSelected = new Set([...selected].filter((k) => listed.has(k)));
  const rowsOf = (keys: string[]) => rows.filter((r) => keys.includes(r.id ?? ""));
  const skipped = skippedFiles(alerts.data, id);

  const turnOff = async (keys: string[]) => {
    setBusy(true);
    const failed: string[] = [];
    let done = 0;
    for (const k of keys) {
      try {
        await saveFeed.mutateAsync({ id: k, change: (f) => (f.enabled === false ? null : { ...f, enabled: false }) });
        done += 1;
      } catch (e) {
        failed.push(`${escapeControl(k)}: ${errorMessage(e)}`);
      }
    }
    setBusy(false);
    invalidateConfig(qc);
    if (failed.length) tell("failed", `Turned off ${done} of ${many(keys.length)}. Not turned off: ${failed.join("; ")}`);
    else tell("done", keys.length === 1 ? "Turned off 1 feed. It is no longer checked, and it no longer waits for a review." : `Turned off ${many(keys.length)}, one change for each. They are no longer checked, and no longer wait for a review.`);
  };
  const NO_ROOM = "Nothing was deleted: the provider has no room for more excluded files. Exclude them with one pattern in Settings instead, or choose fewer feeds.";
  // Deleting asks core first. The save is sent without its confirmation, so core refuses it and
  // names every feed it would delete: the chosen ones, and any other feed the provider no longer
  // selects, which a confirmed save deletes too. Nothing changes until the reader has seen them.
  const askDelete = async (keys: string[]) => {
    // Read before `busy` disables the pressed button, which takes the focus from it.
    const opener = document.activeElement;
    const files = rowsOf(keys).map((r) => r.file ?? "");
    if (excludeFiles(provider, files).next === null) {
      setDeleting({ keys, named: null, opener });
      return;
    }
    setBusy(true);
    try {
      const outcome = await saveProvider.mutateAsync({ id, change: (p) => excludeFiles(p, files).next });
      // Not refused: the save stopped selecting no feed, so none was deleted.
      if (outcome === null) tell("failed", NO_ROOM);
      else {
        invalidateConfig(qc);
        tell("done", `No feed was deleted: core found none that this stops selecting. ${files.length === 1 ? "The file is" : "The files are"} excluded now.`);
      }
    } catch (e) {
      const named = unselectedIn(e);
      if (named) setDeleting({ keys, named, opener });
      else tell("failed", `Nothing was deleted: ${errorMessage(e)}`);
    } finally {
      setBusy(false);
    }
  };
  const remove = async ({ keys, named }: { keys: string[]; named: string[] | null }) => {
    const files = rowsOf(keys).map((r) => r.file ?? "");
    setBusy(true);
    try {
      const outcome = await saveProvider.mutateAsync({ id, change: (p) => excludeFiles(p, files).next, flags: { delete_unselected: true } });
      invalidateConfig(qc);
      // Nothing was sent: a fresh read of the provider has no room for the excludes.
      if (outcome === null) tell("failed", NO_ROOM);
      else {
        const gone = (outcome.feeds_deleted ?? named ?? keys).length;
        const more = gone - keys.length;
        tell(
          "done",
          `Deleted ${many(gone)} with one change to the provider. ${keys.length === 1 ? (more > 0 ? "The chosen feed's file is" : "Its file is") : more > 0 ? "The chosen feeds' files are" : "Their files are"} excluded now, so ${keys.length === 1 ? "it does" : "they do"} not come back.${
            more > 0 ? ` ${many(more)} the provider no longer selected ${more === 1 ? "was" : "were"} deleted too.` : ""
          }`,
        );
      }
    } catch (e) {
      tell("failed", `Nothing was deleted: ${errorMessage(e)}`);
    } finally {
      setBusy(false);
      setDeleting(null);
    }
  };
  const act = (what: "add" | "off" | "delete", chosen: string[]) => {
    const keys = chosen.filter((k) => listed.has(k));
    if (keys.length === 0) return;
    setSaid(null);
    if (what === "add") setAdding(keys);
    else if (what === "delete") void askDelete(keys);
    else void turnOff(keys);
  };

  const off = mine.filter((f) => f.enabled === false).length;
  const inBundles = mine.length - off - pending.size;
  return (
    <div className="space-y-4">
      <Panel
        title={review ? `Feeds to review${feeds.data && bundles.data ? ` (${formatNumber(rows.length)})` : ""}` : `Feeds of this provider${feeds.data ? ` (${formatNumber(rows.length)})` : ""}`}
        description={
          review
            ? "New feeds this provider found. Each is on and in no bundle, so it is downloaded but blocks nothing. Add it to a bundle to use it, turn it off to keep it without checking it, or delete it so its file is not taken again."
            : "Every feed the provider's files make. One check of the provider covers them all."
        }
      >
        {locked && (
          <div className="mb-3">
            <LockNote locked={locked} what="deleting a feed changes which files this provider takes" />
          </div>
        )}
        <output
          ref={note}
          tabIndex={-1}
          role={said?.tone === "failed" ? "alert" : undefined}
          data-slot="review-note"
          className={said ? `mb-3 block rounded-md border p-2 text-body outline-none ${noteTone}` : "sr-only"}
        >
          {said?.text ?? ""}
        </output>
        <QueryView query={feeds} what="The feeds" rows={4}>
          {() =>
            review && bundles.data === undefined ? (
              <p className="text-body text-muted-foreground">{bundles.error ? "Which feeds are in a bundle could not be read, so what waits for a review is not known." : "Reading which feeds are in a bundle…"}</p>
            ) : (
              <CollectionTable
                label={review ? "Feeds to review" : "Feeds of this provider"}
                columns={columns(review, statuses.isPending, act, busy, locked)}
                rows={rows}
                rowKey={(f) => f.id ?? ""}
                rowLabel={(f) => f.name || f.id || ""}
                selection={{
                  selected: shownSelected,
                  onChange: setSelected,
                  label: (f) => `Select ${f.name || f.id}`,
                  actions: (keys) => (
                    <>
                      <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => act("add", keys)}>
                        <PackagePlusIcon /> Add to a bundle
                      </Button>
                      <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => act("off", keys)}>
                        <BanIcon /> Turn off
                      </Button>
                      <Button type="button" size="sm" variant="outline" disabled={busy || !!locked} title={locked ?? undefined} onClick={() => act("delete", keys)}>
                        <Trash2Icon /> Delete…
                      </Button>
                    </>
                  ),
                }}
                empty={
                  review ? (
                    <Empty title="No feed waits for a review.">
                      {mine.length === 0
                        ? "This provider has no feeds yet."
                        : `Of this provider's ${many(mine.length)}, ${formatNumber(inBundles)} ${inBundles === 1 ? "is" : "are"} in a bundle and ${formatNumber(off)} ${off === 1 ? "is" : "are"} off.`}
                      {skipped.length > 0 ? " Files that got no feed are listed below." : ""}
                    </Empty>
                  ) : (
                    <Empty title="No feeds yet.">
                      A feed is made for each file the provider takes. Choose files under “Every file listed”, or patterns in Settings.
                    </Empty>
                  )
                }
              />
            )
          }
        </QueryView>
      </Panel>
      {review && rows.length > 0 && <Explain>A feed leaves this list when it is in a bundle, off or deleted. Nothing is dismissed without one of those.</Explain>}
      <SkippedFiles skipped={skipped} provider={provider} />
      {alerts.error && !alerts.data ? <Explain>Whether files were skipped for lack of room could not be read ({errorMessage(alerts.error)}).</Explain> : null}
      {adding && <AddToBundleDialog feeds={adding} onClose={() => setAdding(null)} onDone={(text) => tell("done", `${text} ${adding.length === 1 ? "It no longer waits" : "They no longer wait"} for a review.`)} />}
      {deleting && (
        <DeletePreview
          provider={provider}
          rows={deletePreviewRows(all, deleting)}
          chosen={new Set(deleting.keys)}
          unknown={(deleting.named ?? []).filter((f) => !all.some((r) => r.id === f))}
          skipped={skipped}
          busy={busy}
          opener={deleting.opener}
          onCancel={() => setDeleting(null)}
          onConfirm={() => void remove(deleting)}
        />
      )}
    </div>
  );
}
