// Every file a provider lists (feeds.md §1 "Provider feeds"): its latest listing by folder, or a
// search of every path, with each file's feed, or "Add as feed", which adds the file to what the
// provider selects. A file the provider selects already that has no feed says why instead, as
// far as the open alerts tell: adding it again would change nothing. The folder and the search
// are in the URL, so Back walks up a folder or out of a search, and both can be linked to.
import * as React from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { ArrowDownIcon, ArrowUpIcon, FileIcon, FolderIcon, PlusIcon, SearchIcon, XIcon } from "lucide-react";
import { Explain, Panel } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { ErrorState, LoadingState, PagedListError } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Breadcrumb, BreadcrumbItem, BreadcrumbLink, BreadcrumbList, BreadcrumbPage, BreadcrumbSeparator } from "@/components/ui/breadcrumb";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { client, unwrap } from "@/api/http";
import { errorMessage, hasIssues } from "@/api/errors";
import { entityWrite, invalidateConfig, qk, useOpenAlerts } from "@/api/queries";
import type { FeedProviderDef, ModuleInfo, ProviderFile } from "@/api/types";
import { defaultFormat, formatsNote, moduleFormats } from "@/lib/feed-formats";
import { formatNumber } from "@/lib/format";
import { FEED_FORMAT, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { LockNote } from "@/features/lists/edit-frame";
import type { FeedProviderSearch } from "@/features/lists/search";
import { FOLDER_PAGE, SEARCH_PAGE, crumbs, folderOf, nameIn, skippedFiles, whyNoFeed, type NoFeedReason } from "./data";

/** A name as shown: a folder named nothing (from `a//b` or `/a`) reads "(empty)". */
function shownName(name: string): React.ReactNode {
  return name === "" ? <span className="text-muted-foreground">(empty)</span> : <SafeText mono>{name}</SafeText>;
}

/** Why a selected file has no feed, in the file's row. */
const NO_FEED: Record<NoFeedReason | "reading", string> = {
  reading: "No feed",
  cap: "No feed: the provider has as many feeds as one provider may have",
  limit: "No feed: the installation has as many feeds as it may have",
  room: "No feed: it may be one of the files skipped for lack of room",
  unread: "No feed; the reason could not be read",
  pending: "No feed yet: it follows with the provider's next check",
};

/** What the provider's `files` and `exclude` say now: the rules the listing is read by. */
export function SelectionRules({ provider }: { provider: FeedProviderDef }) {
  const files = provider.files ?? [];
  const exclude = provider.exclude ?? [];
  const format = (feed: unknown) => (feed && typeof feed === "object" && typeof (feed as { format?: unknown }).format === "string" ? (feed as { format: string }).format : null);
  return (
    <Panel
      title="Which files become feeds"
      description="Each file that matches a pattern below, and none of the excluded ones, is one feed. A deleted feed's file is added to the excluded ones, so it does not come back."
      actions={
        <Button asChild variant="outline" size="sm">
          <Link to="/feed-providers/$providerId" params={{ providerId: provider.id ?? "" }} search={{ tab: "settings", step: "files" }} hash="files">
            Change in Settings
          </Link>
        </Button>
      }
    >
      <div className="grid gap-4 md:grid-cols-2">
        <div className="min-w-0">
          <h4 className="mb-1 text-caption font-medium text-muted-foreground">Taken</h4>
          {files.length === 0 ? (
            <p className="text-body text-muted-foreground">Nothing yet: add files below, or patterns in Settings.</p>
          ) : (
            <ul className="space-y-1 text-body">
              {files.map((f, i) => (
                <li key={i} className="break-all">
                  <SafeText mono>{f.match}</SafeText>
                  {format(f.feed) && <span className="text-small text-muted-foreground"> · read as {label(FEED_FORMAT, format(f.feed) ?? "")}</span>}
                </li>
              ))}
            </ul>
          )}
        </div>
        <div className="min-w-0">
          <h4 className="mb-1 text-caption font-medium text-muted-foreground">
            Excluded ({formatNumber(exclude.length)} of at most 256)
          </h4>
          {exclude.length === 0 ? (
            <p className="text-body text-muted-foreground">Nothing is excluded.</p>
          ) : (
            <ul className="max-h-40 space-y-1 overflow-y-auto text-body">
              {exclude.map((g) => (
                <li key={g} className="break-all">
                  <SafeText mono>{g}</SafeText>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </Panel>
  );
}

export function FileBrowser({
  provider,
  module,
  search,
  locked,
}: {
  provider: FeedProviderDef;
  /** The provider's download module, once the modules are read: its feeds take only the formats it writes. */
  module?: ModuleInfo;
  search: FeedProviderSearch;
  /** Why no file can be added now (the provider's Settings hold a draft). */
  locked?: string | null;
}) {
  const id = provider.id ?? "";
  const root = provider.name || id;
  const prefix = search.prefix ?? "";
  const applied = search.q ?? "";
  const searching = applied !== "";
  const navigate = useNavigate();
  const go = (to: { prefix?: string; q?: string }) => void navigate({ to: "/feed-providers/$providerId", params: { providerId: id }, search: { tab: "files", show: "all", ...to } });
  // The search box follows the URL's search (Back and Forward included); typing edits it.
  const [q, setQ] = React.useState(applied);
  const [boxFor, setBoxFor] = React.useState(applied);
  if (boxFor !== applied) {
    setBoxFor(applied);
    setQ(applied);
  }
  const qc = useQueryClient();
  // core lists S3 ListObjectsV2-style from the stored listing (up to 200,000 files): a folder's
  // folders and files merged in key order, both counting toward a page, or a search of every
  // path. Each page's folders and files append to their own list, so folders stay on top.
  const folder = useInfiniteQuery({
    queryKey: [...qk.provider(id, "listing"), "prefix", prefix],
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/feed-providers/{id}/listing", {
          params: { path: { id }, query: { prefix: prefix || undefined, delimiter: "/", cursor: pageParam, limit: FOLDER_PAGE } },
          signal,
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p) => p.next_cursor ?? undefined,
    enabled: !searching,
  });
  const found = useInfiniteQuery({
    queryKey: [...qk.provider(id, "listing"), "q", applied],
    queryFn: ({ pageParam, signal }) =>
      unwrap(client.GET("/api/ui/v1/feed-providers/{id}/listing", { params: { path: { id }, query: { q: applied, cursor: pageParam, limit: SEARCH_PAGE } }, signal })),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p) => p.next_cursor ?? undefined,
    enabled: searching,
  });
  const view = searching ? found : folder;
  const pages = view.data?.pages ?? [];
  const listing = pages[0]?.listing;
  // Sorting by name is the browser's, over the current folder's loaded entries: folders and files
  // each by the name shown, so `hosts/` comes before `hosts-extra/` and `hosts.d/` though core's
  // key order (`/` after `-` and `.`) has it last. The direction chosen holds from folder to
  // folder (Back included) until it's chosen again.
  const [sortDesc, setSortDesc] = React.useState(false);
  const desc = !searching && sortDesc;
  const byName = <T,>(xs: T[], key: (x: T) => string): T[] => {
    if (searching) return xs;
    const named = xs.map((x) => [nameIn(prefix, key(x)), x] as const);
    named.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0) * (desc ? -1 : 1));
    return named.map(([, x]) => x);
  };
  const folders = byName(
    pages.flatMap((p) => p.prefixes),
    (f) => f.prefix,
  );
  const files = byName(
    pages.flatMap((p) => p.items),
    (f) => f.file,
  );
  // The format added feeds are read as: the reader's choice among those the module writes, else
  // what a file's feed takes by default (the modules may be read after the page shows).
  const formats = moduleFormats(module);
  const [picked, setFormat] = React.useState<string | null>(null);
  const format = picked !== null && formats.includes(picked) ? picked : defaultFormat(module);
  const fewer = formatsNote(module);
  const [said, setSaid] = React.useState<{ tone: "done" | "failed"; text: string; /** The refusal is about the format picked. */ format?: boolean } | null>(null);
  const add = useMutation({
    // It adds to the provider's `files`: in the provider's write queue, after any save of its form.
    mutationFn: (file: string) => entityWrite("feed-providers", id, () => unwrap(client.POST("/api/ui/v1/feed-providers/{id}/files", { params: { path: { id } }, body: { file, feed: { format } } }))),
    onSuccess: (o, file) => {
      setSaid({
        tone: "done",
        text: o.feeds_added?.length
          ? `Feed added: ${o.feeds_added.map(escapeControl).join(", ")}. It is on and in no bundle yet, so it waits under “To review”.`
          : `${escapeControl(file)} was added to the files taken. Its feed follows with the provider's next listing.`,
      });
      // Every `feed-providers` query reads again, the listing too: each loaded page, once.
      invalidateConfig(qc, "feed-providers");
    },
    // Core refuses a format the module does not write (`files[i].feed.format`): said at the picker too.
    onError: (e, file) => setSaid({ tone: "failed", text: `${escapeControl(file)} was not added: ${errorMessage(e)}`, format: hasIssues(e) && e.issues.some((i) => /(^|\.)format$/.test(i.field ?? "")) }),
  });
  // A selected file without a feed: skipped for lack of room (the two alerts that say so name
  // only the first files), or not made yet.
  const alerts = useOpenAlerts();
  const skipped = skippedFiles(alerts.data, id);
  // Until the alerts answer, a row says only that there is no feed.
  const why = (f: ProviderFile): NoFeedReason | null => (alerts.isPending ? null : whyNoFeed(f.file, skipped, alerts.data !== undefined));
  const noRoom = (r: NoFeedReason | null) => r === "cap" || r === "limit" || r === "room";
  const waiting = files.filter((f) => f.selected && !f.feed).map(why);
  const reviewLink = (text: string) => (
    <Link to="/feed-providers/$providerId" params={{ providerId: id }} search={{ tab: "files", show: "review" }} className="underline underline-offset-2">
      {text}
    </Link>
  );
  const folderLink = (to: string, text: React.ReactNode) => (
    <Link to="/feed-providers/$providerId" params={{ providerId: id }} search={{ tab: "files", show: "all", prefix: to || undefined }} className="underline underline-offset-2">
      {text}
    </Link>
  );
  // On a phone the table is two columns: whether a file is taken is said in the Feed cell there.
  const fileCells = (f: ProviderFile) => (
    <>
      <TableCell className="hidden sm:table-cell">{f.selected ? "selected" : <span className="text-muted-foreground">no</span>}</TableCell>
      <TableCell>
        {f.feed ? (
          <Link to="/feeds/$feedId" params={{ feedId: f.feed }} className="break-all underline underline-offset-2">
            <SafeText mono>{f.feed}</SafeText>
          </Link>
        ) : f.selected ? (
          // Selected already: "Add as feed" would add nothing. Why it has no feed is what to say.
          <span className="block max-w-xs whitespace-normal text-small text-muted-foreground">
            <span className="sm:hidden">Selected. </span>
            {NO_FEED[why(f) ?? "reading"]}
            {noRoom(why(f)) && <>. {reviewLink("What makes room")}</>}
          </span>
        ) : (
          <Button size="sm" variant="outline" disabled={add.isPending || !!locked} title={locked ?? undefined} onClick={() => add.mutate(f.file)}>
            <PlusIcon /> Add as feed
          </Button>
        )}
      </TableCell>
    </>
  );
  return (
    <Panel
      title="Every file the provider lists"
      description="Its latest listing by folder, with the feed that reads each file. Add as feed adds a file to the files taken; a file taken already that has no feed says why."
      actions={
        <label className="flex items-center gap-2 text-small text-muted-foreground">
          Added feeds are read as
          <IdSelect
            aria-label="Format for added feeds"
            aria-invalid={said?.format ? true : undefined}
            aria-describedby={[fewer ? "add-formats" : "", said?.format ? "add-said" : ""].filter(Boolean).join(" ") || undefined}
            value={format}
            onChange={(v) => {
              setFormat(v);
              if (said?.format) setSaid(null);
            }}
            options={formats.map((f) => ({ value: f, label: label(FEED_FORMAT, f) }))}
            className="h-8 w-44"
          />
        </label>
      }
    >
      <form
        className="mb-3 flex flex-wrap gap-2"
        role="search"
        onSubmit={(e) => {
          e.preventDefault();
          go({ prefix: prefix || undefined, q: q.trim() || undefined });
        }}
      >
        <Input value={q} onChange={(e) => setQ(e.target.value)} maxLength={256} placeholder="Search every path" className="h-9 max-w-xs" aria-label="Search files" />
        <Button type="submit" variant="outline" size="sm">
          <SearchIcon /> Search
        </Button>
        {searching && (
          <Button type="button" variant="ghost" size="sm" onClick={() => go({ prefix: prefix || undefined })}>
            <XIcon /> Clear
          </Button>
        )}
      </form>
      {fewer && (
        <p id="add-formats" className="mb-2 text-small text-muted-foreground">
          {fewer}
        </p>
      )}
      <LockNote locked={locked} what="adding a file as a feed changes which files this provider takes" />
      {said && (
        <p id="add-said" role={said.tone === "failed" ? "alert" : "status"} className={said.tone === "failed" ? "mb-2 rounded-md border border-critical/40 bg-critical-surface p-2 text-body text-critical-foreground" : "mb-2 rounded-md border bg-muted/40 p-2 text-body"}>
          {said.text}
        </p>
      )}
      {searching ? (
        <p className="mb-2 text-body text-muted-foreground">
          Files of <SafeText>{root}</SafeText> whose path holds <SafeText mono>{applied}</SafeText>:
        </p>
      ) : (
        <Breadcrumb className="mb-2" aria-label="Folder">
          <BreadcrumbList>
            <BreadcrumbItem>
              {prefix ? (
                <BreadcrumbLink asChild>{folderLink("", <SafeText>{root}</SafeText>)}</BreadcrumbLink>
              ) : (
                <BreadcrumbPage>
                  <SafeText>{root}</SafeText>
                </BreadcrumbPage>
              )}
            </BreadcrumbItem>
            {crumbs(prefix).map((c, i, all) => (
              <React.Fragment key={c.prefix}>
                <BreadcrumbSeparator />
                <BreadcrumbItem>{i === all.length - 1 ? <BreadcrumbPage>{shownName(c.name)}</BreadcrumbPage> : <BreadcrumbLink asChild>{folderLink(c.prefix, shownName(c.name))}</BreadcrumbLink>}</BreadcrumbItem>
              </React.Fragment>
            ))}
          </BreadcrumbList>
        </Breadcrumb>
      )}
      {view.data === undefined ? (
        view.error ? (
          <ErrorState error={view.error} onRetry={() => void view.refetch()} />
        ) : (
          <LoadingState rows={6} />
        )
      ) : (
        // Once rows show, a failed refresh or "Load more" keeps them (PagedListError).
        <div className="panel-table-group space-y-2">
          <PagedListError query={view} placement="top" what={searching ? "more matches" : "more files"} />
          {listing && !listing.whole && <Explain>The module limited the listing to what files can select</Explain>}
          {waiting.some(noRoom) && (
            <Explain>
              Selected files without a feed here were skipped for lack of room. They are not forgotten: each gets its feed as soon as there is room.{" "}
              {waiting.includes("limit") && !waiting.includes("cap")
                ? "Every feed counts toward the installation's limit, so deleting feeds that are not used, or narrowing what this provider takes, makes room."
                : "Deleting a feed of this provider, or excluding files it should not take, makes room."}{" "}
              {reviewLink("Files that got no feed")} has the details.
            </Explain>
          )}
          {!searching && view.hasNextPage && (
            <p className="text-small text-muted-foreground">
              The folder holds more than the {formatNumber(folders.length + files.length)} entries loaded: sorting by name covers those; Load more for the rest.
            </p>
          )}
          {folders.length === 0 && files.length === 0 ? (
            <p className="text-body text-muted-foreground">
              {searching ? (
                <>
                  No file's path holds <SafeText mono>{applied}</SafeText>.
                </>
              ) : listing === null || listing === undefined ? (
                // Before the first listing, a folder's link (one typed or shared) has nothing
                // under it either: no listing is what to say.
                "No listing yet: it arrives with the provider's next check."
              ) : prefix ? (
                "Nothing under this folder in the latest listing."
              ) : (
                "The latest listing holds no files."
              )}
            </p>
          ) : searching ? (
            <Table framed aria-label="Matching files">
              <TableHeader>
                <TableRow>
                  <TableHead>File</TableHead>
                  <TableHead className="hidden md:table-cell">Folder</TableHead>
                  <TableHead className="hidden sm:table-cell">Selected</TableHead>
                  <TableHead>Feed</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {files.map((f) => (
                  <TableRow key={f.file}>
                    <TableCell className="whitespace-normal">
                      <span className="flex items-center gap-2 break-all">
                        <FileIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden />
                        <SafeText mono>{f.file}</SafeText>
                      </span>
                    </TableCell>
                    <TableCell className="hidden whitespace-normal break-all md:table-cell">{folderLink(folderOf(f.file), folderOf(f.file) ? <SafeText mono>{folderOf(f.file)}</SafeText> : <SafeText>{root}</SafeText>)}</TableCell>
                    {fileCells(f)}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <Table framed aria-label="Provider files">
              <TableHeader>
                <TableRow>
                  <TableHead aria-sort={desc ? "descending" : "ascending"}>
                    <button type="button" className="inline-flex items-center gap-1 hover:text-foreground" onClick={() => setSortDesc(!desc)}>
                      Name
                      {desc ? <ArrowDownIcon className="size-3" aria-hidden /> : <ArrowUpIcon className="size-3" aria-hidden />}
                    </button>
                  </TableHead>
                  <TableHead className="hidden sm:table-cell">Selected</TableHead>
                  <TableHead>Feed</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {folders.map((f) => (
                  <TableRow key={f.prefix}>
                    <TableCell className="whitespace-normal">
                      <span className="flex items-center gap-2 break-all">
                        <FolderIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden />
                        {folderLink(
                          f.prefix,
                          <>
                            {shownName(nameIn(prefix, f.prefix))}/
                          </>,
                        )}
                      </span>
                    </TableCell>
                    <TableCell className="hidden sm:table-cell" />
                    <TableCell className="whitespace-normal text-small text-muted-foreground">
                      {formatNumber(f.files)} {f.files === 1 ? "file" : "files"}, {formatNumber(f.feeds)} {f.feeds === 1 ? "feed" : "feeds"}
                    </TableCell>
                  </TableRow>
                ))}
                {files.map((f) => (
                  <TableRow key={f.file}>
                    <TableCell className="whitespace-normal">
                      <span className="flex items-center gap-2 break-all">
                        <FileIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden />
                        {shownName(nameIn(prefix, f.file))}
                      </span>
                    </TableCell>
                    {fileCells(f)}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          <PagedListError query={view} placement="bottom" what={searching ? "more matches" : "more files"} />
          {view.hasNextPage && (
            <Button variant="outline" onClick={() => void view.fetchNextPage()} disabled={view.isFetching}>
              Load more
            </Button>
          )}
        </div>
      )}
    </Panel>
  );
}
