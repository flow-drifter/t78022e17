// The preset picker (decision record 0220): the presets a page's objects can start from, opened by
// the same "Presets" button on Upstreams, Lookup providers, Feed providers and Feeds, in a sheet
// over the list. Each entry says what the preset is and what uses it, starts an object from it
// (or installs it, for feeds), and under Details has its parameters and what it sets, previewed
// through core's draft endpoints when opened. Every "Preset: X (`id`)" links to its entry here.
import * as React from "react";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { LayersIcon } from "lucide-react";
import { DetailSheet } from "@/components/patterns/detail-sheet";
import { Facts } from "@/components/patterns/page";
import { ErrorState, QueryView } from "@/components/patterns/states";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useEntities } from "@/api/queries";
import type { ResolvedView, UpstreamDef } from "@/api/types";
import { humanize } from "@/lib/format";
import type { SchemaObject } from "@/lib/schema";
import { CATEGORY, GROUP_STRATEGY, UPSTREAM_PROTOCOL, label } from "@/lib/terms";
import { at, isPlain, presetRefOf, type PresetRef } from "@/features/lists/inherit";
import type { PresetInfo } from "@/features/lists/live";
import { joinBind } from "@/features/network/addresses";
import { configWords } from "@/features/lookup-providers/settings";
import { resolveDraft, useLookupModules } from "@/features/lookup-providers/data";
import { resolveUpstreamDraft, useDraftView, useGroupPresets, usePresetMembers, useUpstreamPresets } from "@/features/upstreams/data";
import { FeedPresetInstalls } from "@/features/feed-providers/preset-installs";
import { Entries, Params, PresetEntry, Target, UsedBy } from "./preset-entry";
import type { PresetsSearch } from "./search";

/** A value known to be text, or empty. */
const str = (v: unknown) => (typeof v === "string" ? v : "");

/** A section of the picker: one kind of preset. */
function Section({ title, note, children }: { title?: string; note: string; children: React.ReactNode }) {
  return (
    <section aria-label={title} className="space-y-1">
      {title && <h3 className="text-section font-semibold">{title}</h3>}
      <p className="text-small text-muted-foreground">{note}</p>
      {children}
    </section>
  );
}

/** A NextDNS profile to preview a preset with (its members and TLS names hold it): none until typed. */
function useProfile(schema: unknown): [string, React.ReactNode] {
  const [profile, setProfile] = React.useState("");
  const needs = isPlain(schema) && ((schema as SchemaObject).required ?? []).includes("profile");
  const id = React.useId();
  if (!needs) return ["", null];
  return [
    profile,
    <label key="profile" htmlFor={id} className="flex flex-wrap items-center gap-2 text-small">
      Preview with the NextDNS profile ID
      <Input id={id} value={profile} onChange={(e) => setProfile(e.target.value.trim())} placeholder="abc123" className="h-8 w-32 font-mono" autoComplete="off" spellCheck={false} />
    </label>,
  ];
}

const previewRef = (id: string, profile: string): PresetRef => ({ id, params: profile ? { profile } : {} });

/** What a group preset sets, with a NextDNS profile typed where its members hold one. */
function GroupDetails({ p }: { p: PresetInfo }) {
  const [profile, ask] = useProfile(p.params_schema);
  const needs = ask !== null && profile === "";
  const ref = needs ? null : previewRef(p.id, profile);
  const { members, reading, problem, error, retry } = usePresetMembers({ id: "example", preset: ref, exclude: [] });
  // The same draft as the members' (one request).
  const view = useDraftView("group", ref ? { id: "example", name: "example", preset: ref, exclude: [] } : null);
  return (
    <Facts
      items={[
        ["Parameters", <Params key="params" schema={p.params_schema} />],
        [
          "What it sets",
          <div key="sets" className="space-y-1.5">
            {ask}
            <GroupSets needs={needs} problem={problem} error={error} onRetry={retry} inherited={view.data?.inherited} members={members} reading={reading} />
          </div>,
        ],
      ]}
    />
  );
}

/** A group preset's strategy and whether it answers from an expired cache entry, in words. */
function groupSettingsWords(inherited: unknown): string {
  const optimistic = at(inherited, "optimistic") ? "on" : "off";
  return `${label(GROUP_STRATEGY, str(at(inherited, "strategy")))}; answers from an expired cache entry while refreshing: ${optimistic}.`;
}

/** What a group preset sets: a profile ID to type first, why it does not build, or its settings and members. */
function GroupSets({ needs, problem, error, onRetry, inherited, members, reading }: { needs: boolean; problem: string | null; error: unknown; onRetry: () => void; inherited: unknown; members: React.ComponentProps<typeof MemberList>["members"]; reading: boolean }) {
  if (needs) return <p className="text-small text-muted-foreground">Type a profile ID to see the members it gives.</p>;
  if (error) return <ErrorState error={error} onRetry={onRetry} />;
  if (problem) {
    return (
      <p role="alert" className="text-small text-critical-foreground">
        {problem}
      </p>
    );
  }
  return (
    <>
      <p className="text-small">{inherited ? groupSettingsWords(inherited) : "Asking core…"}</p>
      <MemberList members={members} reading={reading} />
    </>
  );
}

/** The members a group preset gives, by slot, with what each is. */
function MemberList({ members, reading }: { members: { id: string; slot: string; def?: UpstreamDef }[]; reading: boolean }) {
  if (members.length === 0) return <p className="text-small text-muted-foreground">{reading ? "Asking core which members it gives…" : "No members."}</p>;
  return (
    <ol aria-label="Members it gives" className="divide-y rounded-md border text-small" data-slot="preset-members">
      {members.map((m) => (
        <li key={m.id} className="flex flex-wrap items-baseline gap-x-2 px-2 py-1">
          <Mono className="w-16 text-muted-foreground">{m.slot}</Mono>
          {m.def ? (
            <span>
              {label(UPSTREAM_PROTOCOL, m.def.protocol)} · <Mono>{joinBind(m.def.ip ?? "", m.def.port ?? 0)}</Mono>
              {m.def.tls_host ? (
                <>
                  {" "}
                  · <Mono>{m.def.tls_host}</Mono>
                </>
              ) : null}
            </span>
          ) : (
            <span className="text-muted-foreground">reading…</span>
          )}
        </li>
      ))}
    </ol>
  );
}

const UPSTREAM_FIELDS = ["protocol", "ip", "port", "tls_host", "path", "operator", "block_page_ips"] as const;
const UPSTREAM_LABELS: Record<string, string> = { protocol: "Protocol", ip: "IP address", port: "Port", tls_host: "TLS name", path: "DNS-over-HTTPS path", operator: "Operator", block_page_ips: "Block page addresses" };

/** An upstream preset's field in words: its protocol by name, a list joined, a value as it is, else none. */
function sayUpstream(k: string, v: unknown): string {
  if (k === "protocol") return label(UPSTREAM_PROTOCOL, str(v));
  if (Array.isArray(v)) return v.join(", ") || "none";
  if (typeof v === "string" || typeof v === "number") return String(v) || "none";
  return "none";
}

/** What an upstream preset sets: a profile ID to type first, why it does not build, its fields, a failed read, or core still being asked. */
function UpstreamSets({ needs, problem, effective, error, onRetry }: { needs: boolean; problem?: string | null; effective: unknown; error: unknown; onRetry: () => void }) {
  if (needs) return <p className="text-small text-muted-foreground">Type a profile ID to see what it sets.</p>;
  if (problem) {
    return (
      <p role="alert" className="text-small text-critical-foreground">
        {problem}
      </p>
    );
  }
  if (effective) {
    return (
      <>
        <p className="text-small text-muted-foreground">With its default parameters:</p>
        <ul className="text-small" data-slot="preset-sets">
          {UPSTREAM_FIELDS.map((k) => (
            <li key={k}>
              {UPSTREAM_LABELS[k]}: {k === "protocol" || k === "operator" ? sayUpstream(k, at(effective, k)) : <Mono>{sayUpstream(k, at(effective, k))}</Mono>}
            </li>
          ))}
        </ul>
      </>
    );
  }
  if (error) return <ErrorState error={error} onRetry={onRetry} />;
  return <output className="text-small text-muted-foreground">Asking core…</output>;
}

/** What an upstream preset sets with its default parameters. */
function UpstreamDetails({ p }: { p: PresetInfo }) {
  const [profile, ask] = useProfile(p.params_schema);
  const needs = ask !== null && profile === "";
  const ref = needs ? null : previewRef(p.id, profile);
  const draft = useQuery({ queryKey: ["upstream-draft", { id: "example", name: "example", preset: ref }], queryFn: () => resolveUpstreamDraft({ id: "example", name: "example", preset: ref }), enabled: ref !== null, retry: false });
  return (
    <Facts
      items={[
        ["Parameters", <Params key="params" schema={p.params_schema} />],
        [
          "What it sets",
          <div key="sets" className="space-y-1.5">
            {ask}
            <UpstreamSets needs={needs} problem={draft.data?.preset_problem} effective={draft.data?.effective} error={draft.error} onRetry={() => void draft.refetch()} />
          </div>,
        ],
      ]}
    />
  );
}

/** What a lookup preset sets, from core's view of a draft provider with it: the settings it gives. */
function LookupSets({ module, preset }: { module: string; preset: PresetRef }) {
  const draft = useQuery({ queryKey: ["lookup-resolve", "preset", module, preset], queryFn: () => resolveDraft({ module, preset }), retry: false });
  const v: ResolvedView | undefined = draft.data;
  if (draft.error) return <ErrorState error={draft.error} onRetry={() => void draft.refetch()} />;
  if (!v) return <output className="text-small text-muted-foreground">Asking core…</output>;
  if (v.preset_problem) return <p role="alert" className="text-small text-critical-foreground">{v.preset_problem}</p>;
  const given = Object.entries(v.provenance)
    .filter(([, p]) => p.source === "preset")
    .map(([path]) => path);
  const tops = [...new Set(given.map((p) => p.split(".").slice(0, p.startsWith("config.") ? 2 : 1).join(".")))];
  return (
    <ul className="text-small" data-slot="preset-sets">
      {tops.map((path) => (
        <li key={path}>
          {path === "category" ? "Category" : humanize(path.replace(/^config\./, ""))}: {path === "category" ? label(CATEGORY, str(at(v.inherited, path))) : configWords(at(v.inherited, path))}
        </li>
      ))}
      <li className="text-muted-foreground">Servers: an upstream group the provider names{module === "dns" ? " (made from the group preset of the same service)" : ""}.</li>
    </ul>
  );
}

function LookupDetails({ module, p }: { module: string; p: PresetInfo }) {
  const needs = isPlain(p.params_schema) && ((p.params_schema as SchemaObject).required ?? []).length > 0;
  return (
    <Facts
      items={[
        ["Module", <Mono key="m">{module}</Mono>],
        ["Parameters", <Params key="params" schema={p.params_schema} />],
        ["What it sets", needs ? <p key="sets" className="text-small text-muted-foreground">It needs parameters to build.</p> : <LookupSets key="sets" module={module} preset={{ id: p.id, params: {} }} />],
      ]}
    />
  );
}

/** The button that starts an object from a preset. */
const startLabel = (title: string) => `Use the preset ${title}`;

function GroupPresets() {
  const presets = useGroupPresets();
  const groups = useEntities("upstream-groups");
  return (
    <Section title="Upstream groups" note="A group made from one of these gets its members and its strategy from it, and follows the preset's later changes. It can leave members out, add upstreams of its own and set any setting itself.">
      <QueryView query={presets} what="The upstream group presets" rows={4}>
        {(list) => (
          <Entries label="Upstream group presets">
            {list.map((p) => (
              <PresetEntry
                key={p.id}
                kind="group"
                id={p.id}
                title={p.title}
                description={p.description}
                action={
                  <Button asChild size="sm">
                    <Link to="/new/upstream-group" search={{ preset: p.id }} aria-label={startLabel(p.title)}>
                      Use
                    </Link>
                  </Button>
                }
                usedBy={
                  <UsedBy
                    known={groups.data !== undefined}
                    items={(groups.data ?? [])
                      .filter((g) => presetRefOf(g)?.id === p.id)
                      .map((g) => ({
                        key: g.id ?? "",
                        node: (
                          <Link to="/upstream-groups/$groupId" params={{ groupId: g.id ?? "" }} className="underline-offset-2 hover:underline">
                            group <SafeText>{g.name || g.id}</SafeText>
                          </Link>
                        ),
                      }))}
                  />
                }
                details={<GroupDetails p={p} />}
              />
            ))}
          </Entries>
        )}
      </QueryView>
    </Section>
  );
}

/** The upstreams that name a preset: the admin's own as links, a group's members counted. */
function upstreamUsers(upstreams: UpstreamDef[], id: string) {
  const all = upstreams.filter((u) => presetRefOf(u)?.id === id);
  const own = all.filter((u) => !u.owner);
  const members = all.length - own.length;
  return [
    ...own.map((u) => ({
      key: u.id ?? "",
      node: (
        <Link to="/upstreams/$upstreamId" params={{ upstreamId: u.id ?? "" }} className="underline-offset-2 hover:underline">
          upstream <SafeText>{u.name || u.id}</SafeText>
        </Link>
      ),
    })),
    ...(members > 0 ? [{ key: "members", node: <span className="text-muted-foreground">{members === 1 ? "1 member of a group's preset" : `${members} members of groups' presets`}</span> }] : []),
  ];
}

function UpstreamPresets() {
  const presets = useUpstreamPresets();
  const upstreams = useEntities("upstreams");
  return (
    <Section title="Single upstreams" note="An upstream made from one of these gets the endpoint of one of the service's addresses, and follows the preset's later changes except where it sets a field itself.">
      <QueryView query={presets} what="The upstream presets" rows={4}>
        {(list) => (
          <Entries label="Upstream presets">
            {list.map((p) => (
              <PresetEntry
                key={p.id}
                kind="upstream"
                id={p.id}
                title={p.title}
                description={p.description}
                action={
                  <Button asChild size="sm">
                    <Link to="/new/upstream" search={{ preset: p.id }} aria-label={startLabel(p.title)}>
                      Use
                    </Link>
                  </Button>
                }
                usedBy={<UsedBy known={upstreams.data !== undefined} items={upstreamUsers(upstreams.data ?? [], p.id)} />}
                details={<UpstreamDetails p={p} />}
              />
            ))}
          </Entries>
        )}
      </QueryView>
    </Section>
  );
}

function LookupPresets() {
  const modules = useLookupModules();
  const providers = useEntities("lookup-providers");
  return (
    <Section note="A lookup provider made from one of these gets its category and the module's settings (rules, query type, self-test) from it, and follows the preset's later changes except where it sets a setting itself.">
      <QueryView query={modules} what="The lookup modules" rows={4}>
        {(list) => (
          <Entries label="Lookup provider presets">
            {list.flatMap((m) =>
              m.presets.map((p) => (
                <PresetEntry
                  key={`${m.id}-${p.id}`}
                  kind="lookup"
                  module={m.id}
                  id={p.id}
                  title={p.title}
                  description={p.description}
                  action={
                    <Button asChild size="sm">
                      <Link to="/new/lookup-provider" search={{ module: m.id, preset: p.id }} aria-label={startLabel(p.title)}>
                        Use
                      </Link>
                    </Button>
                  }
                  usedBy={
                    <UsedBy
                      known={providers.data !== undefined}
                      items={(providers.data ?? [])
                        .filter((x) => x.module === m.id && presetRefOf(x)?.id === p.id)
                        .map((x) => ({
                          key: x.id ?? "",
                          node: (
                            <Link to="/lookup-providers/$providerId" params={{ providerId: x.id ?? "" }} className="underline-offset-2 hover:underline">
                              lookup provider <SafeText>{x.name || x.id}</SafeText>
                            </Link>
                          ),
                        }))}
                    />
                  }
                  details={<LookupDetails module={m.id} p={p} />}
                />
              )),
            )}
          </Entries>
        )}
      </QueryView>
    </Section>
  );
}

const toFeeds = (
  <Link to="/feeds" search={{ presets: "all" }} className="underline underline-offset-2">
    Feeds
  </Link>
);
const toProviders = (
  <Link to="/feed-providers" search={{ presets: "all" }} className="underline underline-offset-2">
    Feed providers
  </Link>
);

/** The pages with a picker: the sheet's title and what it lists. */
const PAGES = {
  upstreams: {
    title: "Presets for upstreams",
    body: () => (
      <div className="space-y-6">
        <GroupPresets />
        <UpstreamPresets />
      </div>
    ),
  },
  lookup: { title: "Presets for lookup providers", body: () => <LookupPresets /> },
  "feed-providers": {
    title: "Presets for feed providers",
    body: () => (
      <div className="space-y-2">
        <FeedPresetInstalls makes="provider" />
        <p className="text-small text-muted-foreground">Presets that make a manual list are on {toFeeds}.</p>
      </div>
    ),
  },
  feeds: {
    title: "Presets for manual lists",
    body: () => (
      <div className="space-y-2">
        <FeedPresetInstalls makes="feed" />
        <p className="text-small text-muted-foreground">Presets for downloaded lists are on {toProviders}.</p>
      </div>
    ),
  },
} as const;

/** The button that opens a page's picker: in the page's header, on every page that has one. */
export function PresetsButton() {
  return (
    <Button asChild variant="outline">
      <Link to="." search={(prev: Record<string, unknown>) => ({ ...prev, presets: "all" })} resetScroll={false} data-slot="presets-button">
        <LayersIcon /> Presets
      </Link>
    </Button>
  );
}

/** A page's preset picker, open while the address says so. */
export function PresetPicker({ page }: { page: keyof typeof PAGES }) {
  const { presets }: PresetsSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  const { title, body } = PAGES[page];
  return (
    <DetailSheet
      open={presets !== undefined}
      onClose={() => void navigate({ to: ".", search: (prev: Record<string, unknown>) => ({ ...prev, presets: undefined }), resetScroll: false })}
      title={title}
      description="What this Picket release ships, ready to use."
      returnFocus={() => document.querySelector<HTMLElement>("[data-slot=presets-button]")}
    >
      <Target value={presets === "all" ? undefined : presets}>{body()}</Target>
    </DetailSheet>
  );
}
