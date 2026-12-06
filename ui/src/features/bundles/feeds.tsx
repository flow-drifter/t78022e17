import * as React from "react";
import { Link } from "@tanstack/react-router";
import { PlusIcon, Trash2Icon, Undo2Icon } from "lucide-react";
import { SafeText } from "@/components/patterns/text";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { ImpactNote } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Empty, Explain, Panel } from "@/components/patterns/page";
import { PairBadge } from "@/components/patterns/pair-badge";
import { StatusText } from "@/components/patterns/status";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useEntities, useFeedStatuses, useModifyEntity, useSettings } from "@/api/queries";
import { LockNote } from "@/features/lists/edit-frame";
import type { BundleDef, BundleDetail, BundleFeed, FeedDef, FeedStatus } from "@/api/types";
import { formatCompact } from "@/lib/format";
import { CATEGORY, RULE_TYPE, TIER, label } from "@/lib/terms";
import { useSeenDevices } from "@/features/devices/devices-page";
import { devicesUsingProfile } from "@/features/devices/protection";
import { endFollow, reserveFollow, startFollow, type Follow } from "@/features/rollout/follow";
import { bundleBaseline } from "@/features/rollout/rollout";
import { bundleFollowKey, profilesUsing } from "./delivery";

function entries(s: FeedStatus | undefined): string {
  if (!s) return "—";
  const t = s.totals;
  return formatCompact((t.dns ?? 0) + (t.ip ?? 0) + (t.browser ?? 0));
}

/** Whether the built version has a feed's latest accepted content. */
function BuiltState({ feed, status, d }: { feed: string; status: FeedStatus | undefined; d: BundleDetail | undefined }) {
  if (!d) return <span className="text-muted-foreground">—</span>;
  const read = Object.hasOwn(d.feed_runs, feed) ? d.feed_runs[feed] : undefined;
  if (read === undefined) return <StatusText tone="info">Not in a built version yet</StatusText>;
  const latest = status?.latest_run;
  if (status?.pending_update?.status === "held") return <StatusText tone="attention">An update is held; the previous content is in use</StatusText>;
  if (latest && latest.status === "accepted" && latest.id > read) return <StatusText tone="info">Newer content waits for the next build</StatusText>;
  return <StatusText tone="ok">Built with its current content</StatusText>;
}

/** What a staged change of the bundle's feeds does, before it is saved (DESIGN §6.9). */
function Impact({ bundle, added, removed }: { bundle: BundleDef; added: string[]; removed: string[] }) {
  const profiles = useEntities("profiles");
  const clients = useEntities("clients");
  const devices = useSeenDevices();
  const settings = useSettings();
  const purpose = bundle.purpose ?? "block";
  const uses = profiles.data ? profilesUsing(bundle.id ?? "", profiles.data).filter((u) => u.use !== "trial") : null;
  const reached =
    uses && clients.data && devices.data && settings.data
      ? new Set(uses.flatMap((u) => devicesUsingProfile(u.profile.id ?? "", devices.data.items).map((x) => x.key))).size
      : null;
  const verb = purpose === "allow" ? "allowed" : "blocked";
  const filters = purpose !== "reference" && purpose !== "lookup_scope";
  return (
    <ImpactNote
      title="What this change does"
      lines={[
        added.length > 0 && filters && `Names listed by ${added.join(", ")} become ${verb} for the profiles that use this bundle.`,
        removed.length > 0 && filters && `Names listed only by ${removed.join(", ")} stop being ${verb} by this bundle.`,
        uses === null
          ? "Which profiles use this bundle is not known yet."
          : uses.length === 0
            ? "No profile uses this bundle to block or allow, so no reply changes."
            : `Used by ${uses.map((u) => u.profile.id).join(", ")}${reached === null ? "" : `, which ${reached} seen ${reached === 1 ? "device gets" : "devices get"}`}.`,
        "The bundle is rebuilt. Edges keep the current version until the new one is built, published and applied; an offline edge follows when it reconnects.",
      ]}
    />
  );
}

/**
 * The feeds a bundle is built from, and adding or removing them in place (journey: add a
 * provider's list to a bundle and follow it until edges apply it).
 */
export function BundleFeeds({ bundle, d, locked }: { bundle: BundleDef; d?: BundleDetail; /** Why the bundle cannot be changed here now (its Settings hold a draft). */ locked?: string | null }) {
  const feeds = useEntities("feeds");
  const statuses = useFeedStatuses();
  const save = useModifyEntity("bundles");
  const purpose = useOutcome();
  const [added, setAdded] = React.useState<string[]>([]);
  const [removed, setRemoved] = React.useState<string[]>([]);
  const [picked, setPicked] = React.useState<Set<string>>(new Set());
  const [filter, setFilter] = React.useState("");
  const block = (bundle.purpose ?? "block") === "block";
  const current = bundle.feeds ?? [];
  const defOf = new Map((feeds.data ?? []).map((f) => [f.id ?? "", f]));
  const statusOf = new Map((statuses.data ?? []).map((s) => [s.feed, s]));
  const inBundle = new Set(current.map((f) => f.feed ?? ""));
  const candidates = (feeds.data ?? [])
    .filter((f) => !inBundle.has(f.id ?? "") && !added.includes(f.id ?? ""))
    .filter((f) => !filter || `${f.id} ${f.name} ${f.provider ?? ""}`.toLowerCase().includes(filter.toLowerCase()));
  const dirty = added.length > 0 || removed.length > 0;
  const nameOf = (id: string) => defOf.get(id)?.name || id;
  type Row = { feed: BundleFeed; def: FeedDef | undefined; state: "kept" | "added" | "removed" };
  const rows: Row[] = [
    ...current.map((f) => ({ feed: f, def: defOf.get(f.feed ?? ""), state: removed.includes(f.feed ?? "") ? ("removed" as const) : ("kept" as const) })),
    ...added.map((id) => ({ feed: { feed: id }, def: defOf.get(id), state: "added" as const })),
  ];
  const stage = (ids: string[]) => {
    setAdded((a) => [...a, ...ids.filter((id) => !a.includes(id))]);
    setPicked(new Set());
    purpose.clear();
  };
  const columns: Column<Row>[] = [
    {
      id: "feed",
      header: "Feed",
      priority: "primary",
      cell: ({ feed: f, def, state }) => (
        <>
          <Link to="/feeds/$feedId" params={{ feedId: f.feed ?? "" }} className={state === "removed" ? "line-through" : "font-medium hover:underline"}>
            <SafeText>{def?.name || f.feed}</SafeText>
          </Link>
          {/* At phone width a paired badge does not fit the column: the same facts as a line of text. */}
          {def && (
            <span className="block text-small text-muted-foreground sm:hidden">
              {def.provider ? `from ${def.provider}` : "manual list"}
              {def.category ? ` · ${label(CATEGORY, def.category)}` : ""}
            </span>
          )}
          <div className="mt-0.5 hidden flex-wrap gap-1 sm:flex">
            {def?.provider && (
              <PairBadge k="Provider" to="/feed-providers/$providerId" params={{ providerId: def.provider }}>
                {def.provider}
              </PairBadge>
            )}
            {def?.category && <PairBadge k="Category">{label(CATEGORY, def.category)}</PairBadge>}
          </div>
        </>
      ),
    },
    {
      id: "built",
      header: "In the built version",
      priority: "status",
      cell: ({ feed: f, state }) =>
        state === "added" ? <StatusText tone="info">Will be added</StatusText> : state === "removed" ? <StatusText tone="attention">Will be removed</StatusText> : <BuiltState feed={f.feed ?? ""} status={statusOf.get(f.feed ?? "")} d={d} />,
    },
    { id: "entries", header: "Entries", priority: "detail", from: "sm", align: "right", className: "tabular-nums", cell: ({ feed: f }) => entries(statusOf.get(f.feed ?? "")) },
    {
      id: "types",
      header: "Rule types",
      priority: "detail",
      from: "md",
      cell: ({ feed: f }) => (f.rule_types ? f.rule_types.map((t) => label(RULE_TYPE, t)).join(", ") : <span className="text-muted-foreground">Every type it has</span>),
    },
    ...(block ? [{ id: "tier", header: "Kept", priority: "detail", from: "md", cell: ({ feed: f }) => label(TIER, f.tier ?? "hot") } satisfies Column<Row>] : []),
    {
      id: "purpose",
      header: "Change",
      headerHidden: true,
      priority: "action",
      className: "max-sm:w-14",
      align: "right",
      cell: ({ feed: f, state }) => {
        const id = f.feed ?? "";
        return state === "kept" ? (
          <Button variant="ghost" size="sm" aria-label={`Remove ${nameOf(id)}`} onClick={() => setRemoved((r) => [...r, id])} disabled={save.isPending || !!locked} title={locked ?? undefined}>
            <Trash2Icon /> <span className="hidden sm:inline">Remove</span>
          </Button>
        ) : (
          <Button
            variant="ghost"
            size="sm"
            aria-label={`Undo the change to ${nameOf(id)}`}
            onClick={() => (state === "added" ? setAdded((a) => a.filter((x) => x !== id)) : setRemoved((r) => r.filter((x) => x !== id)))}
            disabled={save.isPending}
          >
            <Undo2Icon /> <span className="hidden sm:inline">Undo</span>
          </Button>
        );
      },
    },
  ];
  const candidateColumns: Column<FeedDef>[] = [
    {
      id: "feed",
      header: "Feed",
      priority: "primary",
      cell: (f) => (
        <>
          <Link to="/feeds/$feedId" params={{ feedId: f.id ?? "" }} className="font-medium hover:underline">
            <SafeText>{f.name || f.id}</SafeText>
          </Link>
          <span className="block text-small text-muted-foreground">
            {f.provider ? `from ${f.provider}` : "manual list"} · {label(CATEGORY, f.category ?? "mixed")}
            {f.enabled === false ? " · disabled" : ""}
          </span>
        </>
      ),
    },
    {
      id: "state",
      header: "Entries",
      priority: "status",
      align: "right",
      className: "tabular-nums",
      cell: (f) => (
        <span className="flex flex-col items-end">
          {entries(statusOf.get(f.id ?? ""))}
          {statusOf.get(f.id ?? "")?.pending_update?.status === "held" ? <StatusText tone="attention" className="text-small">An update is held</StatusText> : null}
        </span>
      ),
    },
    {
      id: "add",
      header: "Add",
      headerHidden: true,
      priority: "action",
      align: "right",
      cell: (f) => (
        <Button size="sm" variant="outline" aria-label={`Add ${f.name || f.id}`} onClick={() => stage([f.id ?? ""])} disabled={save.isPending || !!locked} title={locked ?? undefined}>
          <PlusIcon /> Add
        </Button>
      ),
    },
  ];
  const saveFeeds = () => {
    const key = bundleFollowKey(bundle.id ?? "");
    const before = bundleBaseline(d);
    const since = Date.now();
    const followId = reserveFollow(key);
    void purpose
      .run({ doing: "Saving the bundle's feeds…", done: "Feeds saved. The bundle is being rebuilt; its way to the edges is shown above.", failed: "The feeds were not saved" }, () =>
        save.mutateAsync({
          id: bundle.id ?? "",
          change: (b) => ({ ...b, feeds: [...(b.feeds ?? []).filter((f) => !removed.includes(f.feed ?? "")), ...added.filter((id) => !(b.feeds ?? []).some((f) => f.feed === id)).map((id) => ({ feed: id }))] }),
        }),
      )
      .then((ok) => {
        if (ok === undefined) {
          endFollow(key, followId);
          return;
        }
        setAdded([]);
        setRemoved([]);
        const effects = ok ? (ok as { effects?: Follow["effects"] }).effects : undefined;
        startFollow(key, { what: "Feeds saved", since, effects, bundle: before }, followId);
      });
  };
  return (
    <Panel
      title="Feeds"
      description={block ? "The lists this bundle is built from, with the rule types taken from each and where its entries are kept on the edge." : "The lists this bundle is built from, with the rule types taken from each."}
    >
      <div className="panel-table-group space-y-4">
        <LockNote locked={locked} what="adding or removing a feed here changes this bundle too" />
        <CollectionTable
          label="Bundle feeds"
          columns={columns}
          rows={rows}
          rowKey={(r) => r.feed.feed ?? ""}
          rowLabel={(r) => nameOf(r.feed.feed ?? "")}
          empty={<Empty title="No feeds yet.">A bundle with no feeds is empty: it blocks and allows nothing. Add a feed below.</Empty>}
        />

        {dirty && (
          <div className="space-y-2">
            <Impact bundle={bundle} added={added.map(nameOf)} removed={removed.map(nameOf)} />
            <div className="flex flex-wrap gap-2">
              <Button disabled={save.isPending || !!locked} title={locked ?? undefined} onClick={saveFeeds}>
                {save.isPending ? "Saving…" : "Save feeds"}
              </Button>
              <Button
                variant="ghost"
                disabled={save.isPending}
                onClick={() => {
                  setAdded([]);
                  setRemoved([]);
                }}
              >
                Discard changes
              </Button>
            </div>
          </div>
        )}
        <OutcomeNote outcome={purpose.outcome} onDismiss={purpose.clear} />

        <section aria-label="Add a feed" className="panel-table-group space-y-2 border-t pt-3">
          <div className="flex flex-wrap items-end justify-between gap-2">
            <div>
              <h3 className="text-body font-semibold">Add a feed</h3>
              <Explain>Feeds come from feed providers or are written by hand. A feed can be in several bundles. Select several to add them together.</Explain>
            </div>
            <div className="w-full space-y-1 sm:w-64">
              <Label htmlFor="bundle-feed-filter" className="sr-only">
                Find a feed
              </Label>
              <Input id="bundle-feed-filter" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Find a feed by name or provider" />
            </div>
          </div>
          {feeds.data === undefined ? (
            <Explain>{feeds.error ? "The feeds could not be read." : "Reading the feeds…"}</Explain>
          ) : candidates.length === 0 ? (
            <Explain>
              {filter ? "No other feed matches." : "Every feed is already in this bundle."} New lists are added under{" "}
              <Link to="/feed-providers" className="underline underline-offset-2">
                Feed providers
              </Link>
              .
            </Explain>
          ) : (
            <CollectionTable
              label="Feeds that can be added"
              columns={candidateColumns}
              rows={candidates.slice(0, 12)}
              rowKey={(f) => f.id ?? ""}
              rowLabel={(f) => f.name || f.id || ""}
              selection={{
                selected: picked,
                onChange: setPicked,
                label: (f) => `Select ${f.name || f.id}`,
                actions: (keys) => (
                  <Button size="sm" onClick={() => stage(keys)} disabled={save.isPending}>
                    <PlusIcon /> {keys.length === 1 ? "Add 1 feed" : `Add ${keys.length} feeds`}
                  </Button>
                ),
              }}
            />
          )}
          {candidates.length > 12 && <Explain>{candidates.length - 12} more feeds match; narrow the search to see them.</Explain>}
        </section>
      </div>
    </Panel>
  );
}
