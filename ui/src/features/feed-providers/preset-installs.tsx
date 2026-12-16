// The feed presets as entries that install (providers.md §3): in the preset picker of Feed
// providers and Feeds, and on "Add a feed provider". What an install did stays under its preset,
// with links to what it made: it can take minutes to complete, longer than a passing message lasts.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useMutation, useMutationState, useQuery, useQueryClient } from "@tanstack/react-query";
import { Facts } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { StatusBadge } from "@/components/patterns/status";
import { Mono, RichText, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { client, unwrap } from "@/api/http";
import { errorMessage } from "@/api/errors";
import { invalidateConfig, qk, useEntities } from "@/api/queries";
import type { FeedDef, FeedPresetView, FeedProviderDef } from "@/api/types";
import { isPlain, presetRefOf } from "@/features/lists/inherit";
import { Entries, PresetEntry, UsedBy } from "@/features/presets/preset-entry";
import { presetPendingText } from "./data";

/** A value known to be text, or empty. */
const str = (v: unknown) => (typeof v === "string" ? v : "");

export const providerLink = (id: string, children: React.ReactNode) => (
  <Link to="/feed-providers/$providerId" params={{ providerId: id }} className="font-medium underline underline-offset-2">
    {children}
  </Link>
);
export const feedLink = (id: string) => (
  <Link key={id} to="/feeds/$feedId" params={{ feedId: id }} className="font-medium underline underline-offset-2">
    <SafeText mono>{id}</SafeText>
  </Link>
);

type Installed = { provider?: string | null; feeds: string[]; bundle_added: boolean; pending: FeedPresetView["pending"]; at: number };

/** What an install did, in a word or two: done, waiting for its feeds, or why they won't join. */
function installedWords(pending: FeedPresetView["pending"]): string {
  if (!pending) return "Installed.";
  return pending.state === "waiting" ? "Installing: the provider is set up, and its feeds follow." : "Installed, but its feeds are not in the bundle.";
}

/** What an install did, kept under the preset. */
function InstallOutcome({ r, pending, bundle }: { r: Installed; /** What still waits, as last read. */ pending: FeedPresetView["pending"]; bundle?: string | null }) {
  return (
    <output data-slot="install-outcome" className="block space-y-1 rounded-md border bg-muted/40 p-2 text-small">
      <span className="block font-medium">{installedWords(pending)}</span>
      {r.feeds.length > 0 && (
        <span className="block">
          {r.feeds.length === 1 ? "Feed" : "Feeds"}:{" "}
          {r.feeds.map((f, i) => (
            <React.Fragment key={f}>
              {i > 0 && ", "}
              {feedLink(f)}
            </React.Fragment>
          ))}
          {r.bundle_added && bundle ? (
            <>
              {" "}
              (added to the bundle <Mono>{bundle}</Mono>)
            </>
          ) : null}
          .
        </span>
      )}
      {pending && <span className="block">{presetPendingText(pending)}</span>}
      {r.provider && <span className="block">{providerLink(r.provider, "Open the provider")}</span>}
    </output>
  );
}

/** What installing a preset makes, in words. */
function Sets({ p }: { p: FeedPresetView }) {
  const provider = isPlain(p.provider) ? p.provider : null;
  const feed = isPlain(p.feed) ? p.feed : null;
  const files = Array.isArray(provider?.files) ? (provider.files as { feed?: { name?: string } }[]) : [];
  return (
    <Facts
      items={[
        ["Parameters", <p key="params" className="text-small text-muted-foreground">No parameters.</p>],
        [
          "What it sets",
          <ul key="sets" className="text-small" data-slot="preset-sets">
            {provider && (
              <li>
                A feed provider (<Mono>{str(provider.module)}</Mono>) with {files.length === 1 ? "1 feed" : `${files.length} feeds`}
                {files.length > 0 ? `: ${files.map((f) => f.feed?.name ?? "").filter(Boolean).join(", ")}` : ""}
              </li>
            )}
            {feed && <li>A manual list: {str(feed.name) || str(feed.id)}</li>}
            {p.bundle && (
              <li>
                In the bundle <Mono>{p.bundle}</Mono>
              </li>
            )}
            <li className="text-muted-foreground">
              {provider
                ? "A provider installed from it inherits its source and when it is checked, as each release ships them; its files and its feeds' settings are copied once, at the install."
                : "Installed once: its settings are copied, not inherited."}
            </li>
          </ul>,
        ],
      ]}
    />
  );
}

/** What a preset installed, and every provider that inherits from it, as links. */
function usersOf(p: FeedPresetView, providers: FeedProviderDef[], feeds: FeedDef[]) {
  const providerId = isPlain(p.provider) ? str(p.provider.id) : "";
  const feedId = isPlain(p.feed) ? str(p.feed.id) : "";
  // Core says whether it is installed: an id alone may name something else by now.
  const installed = p.installed && providerId ? providers.find((x) => x.id === providerId) : undefined;
  const installedFeed = p.installed && feedId ? feeds.find((x) => x.id === feedId) : undefined;
  const names = (x: FeedProviderDef) => presetRefOf(x)?.id === p.id;
  const link = (x: FeedProviderDef, note = "") => ({
    key: `p:${x.id}`,
    node: (
      <Link to="/feed-providers/$providerId" params={{ providerId: x.id ?? "" }} className="underline-offset-2 hover:underline">
        feed provider <SafeText>{x.name || x.id}</SafeText>
        {note}
      </Link>
    ),
  });
  return [
    ...(installed ? [link(installed, names(installed) ? "" : " (installed from it; it no longer inherits from it)")] : []),
    ...providers.filter((x) => x.id !== installed?.id && names(x)).map((x) => link(x)),
    ...(installedFeed
      ? [
          {
            key: `f:${installedFeed.id}`,
            node: (
              <Link to="/feeds/$feedId" params={{ feedId: installedFeed.id ?? "" }} className="underline-offset-2 hover:underline">
                feed <SafeText>{installedFeed.name || installedFeed.id}</SafeText>
              </Link>
            ),
          },
        ]
      : []),
  ];
}

function Badges({ p }: { p: FeedPresetView }) {
  if (p.pending) return p.pending.state === "waiting" ? <StatusBadge tone="info">Waiting for its feeds</StatusBadge> : <StatusBadge tone="attention">Needs attention</StatusBadge>;
  return p.installed ? <StatusBadge tone="ok">Installed</StatusBadge> : null;
}

/** The installs of this session, by which they are found again. */
const INSTALL = ["feed-preset-install"];

/** The feed presets that make a feed provider, or a manual list (`feed`), each with Install or Restore. */
export function FeedPresetInstalls({ makes }: { makes: "provider" | "feed" }) {
  const qc = useQueryClient();
  const providers = useEntities("feed-providers");
  const feeds = useEntities("feeds");
  const presets = useQuery({
    queryKey: qk.presets,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feed-presets", { signal })),
    // A preset waiting for its feeds completes with a provider listing: poll until none waits.
    refetchInterval: (q) => (q.state.data?.some((p) => p.pending?.state === "waiting") ? 3000 : false),
  });
  const install = useMutation({
    mutationKey: INSTALL,
    // When the answer came: a list of presets read later knows more about what still waits.
    mutationFn: async (id: string): Promise<Installed> => {
      const r = await unwrap(client.POST("/api/ui/v1/feed-presets/{id}", { params: { path: { id } } }));
      return { ...r, pending: r.pending, at: Date.now() };
    },
    // Kept for the session, not for the minutes a closed picker's mutations are kept otherwise.
    gcTime: Infinity,
    onSuccess: () => {
      invalidateConfig(qc);
      void qc.invalidateQueries({ queryKey: qk.presets });
    },
  });
  // The installs are read from the client, not kept here: closing the picker unmounts it, and an
  // install that ends (or fails) meanwhile is still said when it opens again.
  const installs = useMutationState({ filters: { mutationKey: INSTALL }, select: (m) => ({ id: m.state.variables as string, busy: m.state.status === "pending", error: m.state.error, data: m.state.data as Installed | undefined }) });
  const busy = installs.some((i) => i.busy);
  return (
    <QueryView query={presets} what="The presets" rows={4}>
      {(list) => (
        <Entries label="Presets">
          {list
            .filter((p) => isPlain(p[makes]))
            .map((p) => {
              const last = installs.filter((i) => i.id === p.id).at(-1);
              const again = p.installed ? "Restore" : "Install";
              return (
                <PresetEntry
                  key={p.id}
                  kind="feed"
                  id={p.id}
                  title={p.title}
                  badges={<Badges p={p} />}
                  description={
                    <>
                      <RichText text={p.description} />
                      {p.bundle && (
                        <>
                          {" "}
                          {makes === "provider" ? "Its feeds go" : "It goes"} in the bundle <Mono>{p.bundle}</Mono>.
                        </>
                      )}
                    </>
                  }
                  action={
                    <Button size="sm" variant={p.installed ? "outline" : "default"} disabled={busy} onClick={() => install.mutate(p.id)} aria-label={`${again} ${p.title}`}>
                      {last?.busy ? "Installing…" : again}
                    </Button>
                  }
                  usedBy={<UsedBy known={providers.data !== undefined && feeds.data !== undefined} items={usersOf(p, providers.data ?? [], feeds.data ?? [])} />}
                  details={<Sets p={p} />}
                >
                  {p.pending && !last?.data && <p className="text-small">{presetPendingText(p.pending)}</p>}
                  {last?.error && (
                    <p role="alert" data-slot="install-outcome" className="rounded-md border border-critical/40 bg-critical-surface p-2 text-small text-critical-foreground">
                      Not installed: {errorMessage(last.error)}
                    </p>
                  )}
                  {last?.data && <InstallOutcome r={last.data} pending={presets.dataUpdatedAt > last.data.at ? p.pending : last.data.pending} bundle={p.bundle} />}
                </PresetEntry>
              );
            })}
        </Entries>
      )}
    </QueryView>
  );
}
