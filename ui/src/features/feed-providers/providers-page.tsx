// Feed providers (DESIGN §5, journey 9): where downloaded lists come from, whether each source
// is being checked, and which of them found new feeds that wait for a review.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { LinkIcon, PlusIcon } from "lucide-react";
import { AttentionCallout } from "@/components/patterns/attention";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, PageHeader, Panel } from "@/components/patterns/page";
import { QueryView, RefetchError } from "@/components/patterns/states";
import { StatusBadge, StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { useListFilter } from "@/features/lists/use-list-filter";
import { Input } from "@/components/ui/input";
import { errorMessage } from "@/api/errors";
import { useEntities, useProviderStatuses } from "@/api/queries";
import type { FeedProviderDef, ProviderStatus } from "@/api/types";
import { formatNumber } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { PresetOf } from "@/features/presets/preset-link";
import { PresetPicker, PresetsButton } from "@/features/presets/preset-picker";
import { OverrideCount } from "@/features/lists/override-count";
import { PROVIDER_STATE, pendingByProvider, providerState, providerUrl, triggerLabel, useFeedPresets, type ProviderState } from "./data";

type Row = FeedProviderDef & { st?: ProviderStatus; state: ProviderState | null; pending: number | null };

const RANK: Record<ProviderState, number> = { failing: 0, incomplete: 1, paused: 2, checking: 3, off: 4, ok: 5 };

function columns(reading: boolean, presets: React.ComponentProps<typeof PresetOf>["presets"]): Column<Row>[] {
  return [
    {
      id: "provider",
      header: "Provider",
      priority: "primary",
      sort: (a, b) => (a.name || a.id || "").localeCompare(b.name || b.id || ""),
      cell: (p) => (
        <span className="flex min-w-0 flex-col items-start gap-0.5">
          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
            <Link to="/feed-providers/$providerId" params={{ providerId: p.id ?? "" }} className="font-medium underline underline-offset-2">
              <SafeText>{p.name || p.id}</SafeText>
            </Link>
            {p.system && <StatusBadge>System</StatusBadge>}
          </span>
          <span className="font-mono text-caption text-muted-foreground">{escapeControl(p.id ?? "")}</span>
          <PresetOf kind="feed" def={p} presets={presets} />
          <OverrideCount kind="feed_providers" id={p.id} />
        </span>
      ),
    },
    {
      id: "state",
      header: "State",
      priority: "status",
      sort: (a, b) => (a.state ? RANK[a.state] : 9) - (b.state ? RANK[b.state] : 9),
      cell: (p) => {
        // A provider without a status shows no figures and its state as not known, never as a working provider with no feeds.
        if (!p.state) return <span className="text-muted-foreground">{reading ? "Reading…" : "Not known"}</span>;
        const s = PROVIDER_STATE[p.state];
        return (
          <span className="flex flex-col gap-0.5">
            <StatusText tone={s.tone}>{s.label}</StatusText>
            {p.state === "failing" && p.st?.failing_since && (
              <span className="text-caption text-muted-foreground">
                since <TimeAgo value={p.st.failing_since} />
              </span>
            )}
          </span>
        );
      },
    },
    {
      id: "review",
      header: "To review",
      priority: "status",
      align: "right",
      sort: (a, b) => (a.pending ?? -1) - (b.pending ?? -1),
      cell: (p) =>
        p.pending === null ? (
          <span className="text-muted-foreground">?</span>
        ) : p.pending === 0 ? (
          <span className="text-muted-foreground">None</span>
        ) : (
          <Link to="/feed-providers/$providerId" params={{ providerId: p.id ?? "" }} search={{ tab: "files", show: "review" }} className="underline underline-offset-2">
            {p.pending === 1 ? "1 new feed" : `${formatNumber(p.pending)} new feeds`}
          </Link>
        ),
    },
    { id: "feeds", header: "Feeds", priority: "detail", from: "sm", align: "right", sort: (a, b) => (a.st?.feeds.length ?? -1) - (b.st?.feeds.length ?? -1), cell: (p) => (p.st ? formatNumber(p.st.feeds.length) : <span className="text-muted-foreground">Not known</span>) },
    {
      id: "source",
      header: "Source",
      priority: "detail",
      from: "lg",
      cell: (p) => (
        <span className="flex min-w-0 flex-col gap-0.5">
          <span className="font-mono text-small">{escapeControl(p.module ?? "")}</span>
          {providerUrl(p) && <span className="break-all font-mono text-caption text-muted-foreground">{escapeControl(providerUrl(p) ?? "")}</span>}
        </span>
      ),
    },
    { id: "checked", header: "Checked", priority: "detail", from: "xl", cell: (p) => triggerLabel(p.trigger?.kind) },
    { id: "last", header: "Last check", priority: "detail", from: "md", sort: (a, b) => (a.st?.last_check ?? "").localeCompare(b.st?.last_check ?? ""), cell: (p) => (p.st?.last_check ? <TimeAgo value={p.st.last_check} /> : p.st ? "Never" : <span className="text-muted-foreground">Not known</span>) },
    { id: "next", header: "Next check", priority: "detail", from: "lg", cell: (p) => (p.st?.checking ? "Checking now" : p.st?.next_check ? <TimeAgo value={p.st.next_check} /> : p.st ? "Not scheduled" : <span className="text-muted-foreground">Not known</span>) },
  ];
}

export function FeedProvidersPage() {
  const providers = useEntities("feed-providers");
  const statuses = useProviderStatuses();
  const feeds = useEntities("feeds");
  const bundles = useEntities("bundles");
  const presets = useFeedPresets();
  const { text, inputKey, inputProps } = useListFilter("/feed-providers");
  const byId = React.useMemo(() => new Map((statuses.data ?? []).map((s) => [s.provider, s])), [statuses.data]);
  const pending = React.useMemo(() => (feeds.data && bundles.data ? pendingByProvider(feeds.data, bundles.data) : null), [feeds.data, bundles.data]);
  const rows: Row[] = (providers.data ?? []).map((p) => {
    const st = byId.get(p.id ?? "");
    return { ...p, st, state: providerState(p, st), pending: pending ? (pending.get(p.id ?? "") ?? 0) : null };
  });
  const needle = text.trim().toLowerCase();
  const shown = rows.filter((p) => !needle || `${p.name ?? ""} ${p.id ?? ""} ${p.module ?? ""} ${providerUrl(p) ?? ""}`.toLowerCase().includes(needle));
  const waiting = rows.filter((p) => (p.pending ?? 0) > 0);
  const total = waiting.reduce((n, p) => n + (p.pending ?? 0), 0);
  const create = (
    <>
      <Button asChild variant="outline">
        <Link to="/new/feed-provider" search={{ start: "url" }}>
          <LinkIcon /> Add a list by URL
        </Link>
      </Button>
      <PresetsButton />
      <Button asChild>
        <Link to="/new/feed-provider" search={{ start: "module" }}>
          <PlusIcon /> New provider
        </Link>
      </Button>
    </>
  );
  return (
    <div className="space-y-4">
      <PageHeader
        title="Feed providers"
        description="A feed provider downloads lists from one source: a repository, or a file at a URL. Each file it takes is a feed, and one check covers them all. A new feed blocks nothing until a bundle takes it."
        actions={create}
      />
      {total > 0 && (
        <AttentionCallout
          item={{
            tone: "info",
            title: total === 1 ? "1 new feed to review" : `${formatNumber(total)} new feeds to review`,
            effect: "Providers found new files and made feeds of them. Each is on and in no bundle: it is downloaded, but it blocks nothing until a bundle takes it.",
          }}
          actions={waiting.map((p) => (
            <Button key={p.id} asChild size="sm" variant="outline">
              <Link to="/feed-providers/$providerId" params={{ providerId: p.id ?? "" }} search={{ tab: "files", show: "review" }}>
                Review {escapeControl(p.name || p.id || "")} ({formatNumber(p.pending ?? 0)})
              </Link>
            </Button>
          ))}
        />
      )}
      {statuses.error &&
        (statuses.data ? (
          <RefetchError error={statuses.error} onRetry={() => void statuses.refetch()} />
        ) : (
          <div role="alert" className="flex flex-wrap items-center gap-2 rounded-lg border border-critical/40 bg-critical-surface px-3 py-2 text-body">
            <span className="text-critical-foreground">The providers' states could not be read, so each is shown as not known: {errorMessage(statuses.error)}.</span>
            <Button variant="outline" size="sm" className="ml-auto" onClick={() => void statuses.refetch()}>
              Retry
            </Button>
          </div>
        ))}
      <Panel>
        <div className="flex flex-wrap items-end gap-2 pb-3" role="search" aria-label="Filter feed providers">
          <label className="flex min-w-0 flex-col gap-1 text-small text-muted-foreground">
            Name, id, module or URL
            <Input key={inputKey} {...inputProps} placeholder="hagezi" className="h-9 w-64 max-w-full" aria-label="Filter providers by name, id, module or URL" />
          </label>
          <span className="pb-2 text-small text-muted-foreground" role="status">
            {providers.data ? (shown.length === rows.length ? `${formatNumber(rows.length)} providers` : `${formatNumber(shown.length)} of ${formatNumber(rows.length)} providers`) : ""}
          </span>
        </div>
        <QueryView query={providers} what="Feed providers" rows={5}>
          {() => (
            <CollectionTable
              label="Feed providers"
              columns={columns(statuses.isPending, presets.data)}
              rows={shown}
              rowKey={(p) => p.id ?? ""}
              rowLabel={(p) => p.name || p.id || ""}
              empty={
                rows.length === 0 ? (
                  <Empty title="No feed providers yet." action={create}>
                    Install a preset for a well-known list, paste the URL of a list, or set up a provider for a repository.
                  </Empty>
                ) : (
                  <Empty title="No provider matches.">
                    Change the text.
                  </Empty>
                )
              }
            />
          )}
        </QueryView>
      </Panel>
      {(feeds.error && !feeds.data) || (bundles.error && !bundles.data) ? <p className="text-small text-muted-foreground">Which feeds wait for a review could not be read, so the count shows “?”.</p> : null}
      <PresetPicker page="feed-providers" />
    </div>
  );
}
