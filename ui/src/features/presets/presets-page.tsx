// Presets (#12, decision record 0220): every preset this release ships, by kind (upstream groups,
// upstreams, lookup providers, feed providers), each with its parameters, what it sets (previewed
// through core's draft endpoints where a preset builds settings), and what names it. Read-only:
// an object inherits from a preset on its own page. Every "Preset: X (`id`)" links here.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { Facts, PageHeader, Panel } from "@/components/patterns/page";
import { ErrorState, QueryView } from "@/components/patterns/states";
import { ObjectTabs, tabPanelProps, useTab } from "@/components/patterns/tabs";
import { Mono, SafeText } from "@/components/patterns/text";
import { Input } from "@/components/ui/input";
import { client, unwrap } from "@/api/http";
import { useEntities } from "@/api/queries";
import type { ResolvedView, UpstreamDef } from "@/api/types";
import { humanize } from "@/lib/format";
import { deref, type SchemaObject, type SchemaRoot } from "@/lib/schema";
import { CATEGORY, GROUP_STRATEGY, UPSTREAM_PROTOCOL, label } from "@/lib/terms";
import { at, isPlain, presetRefOf, type PresetRef } from "@/features/lists/inherit";
import { PresetName, type PresetInfo } from "@/features/lists/live";
import { joinBind } from "@/features/network/addresses";
import { configWords } from "@/features/lookup-providers/settings";
import { resolveDraft, useLookupModules } from "@/features/lookup-providers/data";
import { resolveUpstreamDraft, useDraftView, useGroupPresets, usePresetMembers, useUpstreamPresets } from "@/features/upstreams/data";
import { PRESET_TAB, presetAnchor, type PresetKind } from "./preset-link";

const TABS = [
  { id: PRESET_TAB.group, label: "Upstream groups" },
  { id: PRESET_TAB.upstream, label: "Upstreams" },
  { id: PRESET_TAB.lookup, label: "Lookup providers" },
  { id: PRESET_TAB.feed, label: "Feed providers" },
] as const;

/** A value known to be text, or empty. */
const str = (v: unknown) => (typeof v === "string" ? v : "");

/** A parameter's values in words. */
const VALUE_WORDS: Record<string, string> = { dot: "DNS over TLS", doh: "DNS over HTTPS", v4a: "first IPv4 address", v4b: "second IPv4 address", v6a: "first IPv6 address", v6b: "second IPv6 address" };

/** A preset's parameters from its schema: name, what it takes, its default, and whether it must be given. */
function Params({ schema }: { schema: unknown }) {
  const root = (isPlain(schema) ? schema : {}) as SchemaRoot;
  const obj = root as SchemaObject;
  const required = new Set(obj.required ?? []);
  const props = Object.entries(obj.properties ?? {});
  if (props.length === 0) return <p className="text-small text-muted-foreground">No parameters.</p>;
  return (
    <ul className="space-y-1 text-small" data-slot="preset-params-list">
      {props.map(([key, p]) => {
        const s = deref(p, root);
        const choices = [...(s.enum ?? []), ...(s.oneOf ?? []).map((v) => deref(v, root).const)].filter((x): x is string => typeof x === "string");
        return (
          <li key={key}>
            <Mono>{key}</Mono> {required.has(key) ? <span className="font-medium">(required)</span> : null}
            {choices.length > 0 ? <span className="text-muted-foreground"> · one of {choices.map((c) => `${c} (${VALUE_WORDS[c] ?? c})`).join(", ")}</span> : null}
            {typeof s.default === "string" || typeof s.default === "number" || typeof s.default === "boolean" ? <span className="text-muted-foreground"> · default {String(s.default)}</span> : null}
            {s.description && choices.length === 0 ? <span className="block text-muted-foreground">{s.description.replace(/`/g, "")}</span> : null}
          </li>
        );
      })}
    </ul>
  );
}

/** What names a preset, as links; a state when nothing does. */
function UsedBy({ items, known }: { items: { key: string; node: React.ReactNode }[]; known: boolean }) {
  if (!known) return <p className="text-small text-muted-foreground">Not known yet.</p>;
  if (items.length === 0) return <p className="text-small text-muted-foreground" data-slot="used-by-none">Nothing names it.</p>;
  return (
    <ul className="flex flex-wrap gap-x-3 gap-y-1 text-small" data-slot="used-by">
      {items.map((i) => (
        <li key={i.key}>{i.node}</li>
      ))}
    </ul>
  );
}

/** One preset's entry: its title and id, then its facts, at its anchor (where badges link). */
function Entry({ kind, id, title, module, children }: { kind: PresetKind; id: string; title: string; module?: string; children: React.ReactNode }) {
  return (
    <Panel id={presetAnchor(kind, id, module)} headingLevel={3} title={<PresetName title={title} id={id} />} className="scroll-mt-20 target:ring-2 target:ring-primary">
      {children}
    </Panel>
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

function GroupPreset({ p, groups }: { p: PresetInfo; groups: { data?: { id?: string; name?: string; preset?: unknown }[] } }) {
  const [profile, ask] = useProfile(p.params_schema);
  const needs = ask !== null && profile === "";
  const ref = needs ? null : previewRef(p.id, profile);
  const { members, reading, problem, error, retry } = usePresetMembers({ id: "example", preset: ref, exclude: [] });
  // The same draft as the members' (one request).
  const view = useDraftView("group", ref ? { id: "example", name: "example", preset: ref, exclude: [] } : null);
  const inherited = view.data?.inherited;
  const users = (groups.data ?? []).filter((g) => presetRefOf(g)?.id === p.id);
  return (
    <Entry kind="group" id={p.id} title={p.title}>
      <Facts
        items={[
          ["What it is", p.help ?? "—"],
          ["Parameters", <Params key="params" schema={p.params_schema} />],
          [
            "What it sets",
            <div key="sets" className="space-y-1.5">
              {ask}
              <GroupSets needs={needs} problem={problem} error={error} onRetry={retry} inherited={inherited} members={members} reading={reading} />
            </div>,
          ],
          [
            "Used by",
            <UsedBy
              key="used"
              known={groups.data !== undefined}
              items={users.map((g) => ({
                key: g.id ?? "",
                node: (
                  <Link to="/upstream-groups/$groupId" params={{ groupId: g.id ?? "" }} className="underline-offset-2 hover:underline">
                    group <SafeText>{g.name || g.id}</SafeText>
                  </Link>
                ),
              }))}
            />,
          ],
        ]}
      />
    </Entry>
  );
}

/** The members a group preset gives, by slot, with what each is. */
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

function UpstreamPreset({ p, upstreams }: { p: PresetInfo; upstreams: { data?: UpstreamDef[] } }) {
  const [profile, ask] = useProfile(p.params_schema);
  const needs = ask !== null && profile === "";
  const ref = needs ? null : previewRef(p.id, profile);
  const draft = useQuery({ queryKey: ["upstream-draft", { id: "example", name: "example", preset: ref }], queryFn: () => resolveUpstreamDraft({ id: "example", name: "example", preset: ref }), enabled: ref !== null, retry: false });
  const eff = draft.data?.effective;
  const own = (upstreams.data ?? []).filter((u) => presetRefOf(u)?.id === p.id);
  const standalone = own.filter((u) => !u.owner);
  const members = own.length - standalone.length;
  return (
    <Entry kind="upstream" id={p.id} title={p.title}>
      <Facts
        items={[
          ["What it is", p.help ?? "—"],
          ["Parameters", <Params key="params" schema={p.params_schema} />],
          [
            "What it sets",
            <div key="sets" className="space-y-1.5">
              {ask}
              <UpstreamSets needs={needs} problem={draft.data?.preset_problem} effective={eff} error={draft.error} onRetry={() => void draft.refetch()} />
            </div>,
          ],
          [
            "Used by",
            <UsedBy
              key="used"
              known={upstreams.data !== undefined}
              items={[
                ...standalone.map((u) => ({
                  key: u.id ?? "",
                  node: (
                    <Link to="/upstreams/$upstreamId" params={{ upstreamId: u.id ?? "" }} className="underline-offset-2 hover:underline">
                      upstream <SafeText>{u.name || u.id}</SafeText>
                    </Link>
                  ),
                })),
                ...(members > 0 ? [{ key: "members", node: <span className="text-muted-foreground">{members === 1 ? "1 member of a group's preset" : `${members} members of groups' presets`}</span> }] : []),
              ]}
            />,
          ],
        ]}
      />
    </Entry>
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

function LookupPresets() {
  const modules = useLookupModules();
  const providers = useEntities("lookup-providers");
  return (
    <QueryView query={modules} what="The lookup modules" rows={4}>
      {(list) => {
        const all = list.flatMap((m) => m.presets.map((p) => ({ m, p })));
        if (all.length === 0) return <p className="text-small text-muted-foreground">No lookup module has presets.</p>;
        return (
          <div className="space-y-3">
            {all.map(({ m, p }) => {
              const users = (providers.data ?? []).filter((x) => x.module === m.id && presetRefOf(x)?.id === p.id);
              const needs = isPlain(p.params_schema) && ((p.params_schema as SchemaObject).required ?? []).length > 0;
              return (
                <Entry key={`${m.id}-${p.id}`} kind="lookup" id={p.id} title={p.title} module={m.id}>
                  <Facts
                    items={[
                      ["Module", <Mono key="m">{m.id}</Mono>],
                      ["Parameters", <Params key="params" schema={p.params_schema} />],
                      ["What it sets", needs ? <p key="sets" className="text-small text-muted-foreground">It needs parameters to build.</p> : <LookupSets key="sets" module={m.id} preset={{ id: p.id, params: {} }} />],
                      [
                        "Used by",
                        <UsedBy
                          key="used"
                          known={providers.data !== undefined}
                          items={users.map((x) => ({
                            key: x.id ?? "",
                            node: (
                              <Link to="/lookup-providers/$providerId" params={{ providerId: x.id ?? "" }} className="underline-offset-2 hover:underline">
                                lookup provider <SafeText>{x.name || x.id}</SafeText>
                              </Link>
                            ),
                          }))}
                        />,
                      ],
                    ]}
                  />
                </Entry>
              );
            })}
          </div>
        );
      }}
    </QueryView>
  );
}

/** The feed provider a feed preset installs, and its feeds, in words. */
function FeedPresets() {
  const presets = useQuery({ queryKey: ["feed-presets"], queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feed-presets", { signal })) });
  const providers = useEntities("feed-providers");
  const feeds = useEntities("feeds");
  return (
    <QueryView query={presets} what="The feed presets" rows={4}>
      {(list) => (
        <div className="space-y-3">
          {list.map((p) => {
            const provider = isPlain(p.provider) ? p.provider : null;
            const providerId = typeof provider?.id === "string" ? provider.id : null;
            const files = Array.isArray(provider?.files) ? (provider.files as { feed?: { name?: string } }[]) : [];
            const feed = isPlain(p.feed) ? p.feed : null;
            const feedId = typeof feed?.id === "string" ? feed.id : null;
            // Core says whether it is installed: an id alone may name something else by now.
            const installedProvider = p.installed && providerId ? providers.data?.find((x) => x.id === providerId) : undefined;
            // Every provider that inherits from it (#70: `preset` names it), the installed one included.
            const inheriting = (providers.data ?? []).filter((x) => x.id !== installedProvider?.id && isPlain(x.preset) && x.preset.id === p.id);
            const installedFeed = p.installed && feedId ? feeds.data?.find((x) => x.id === feedId) : undefined;
            return (
              <Entry key={p.id} kind="feed" id={p.id} title={p.title}>
                <Facts
                  items={[
                    ["What it is", p.description],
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
                        {feed && <li>A manual feed: {str(feed.name) || feedId}</li>}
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
                    [
                      "Used by",
                      <UsedBy
                        key="used"
                        known={providers.data !== undefined && feeds.data !== undefined}
                        items={[
                          ...(installedProvider
                            ? [
                                {
                                  key: `p:${installedProvider.id}`,
                                  node: (
                                    <Link to="/feed-providers/$providerId" params={{ providerId: installedProvider.id ?? "" }} className="underline-offset-2 hover:underline">
                                      feed provider <SafeText>{installedProvider.name || installedProvider.id}</SafeText>
                                      {!(isPlain(installedProvider.preset) && installedProvider.preset.id === p.id) && " (installed from it; it no longer inherits from it)"}
                                    </Link>
                                  ),
                                },
                              ]
                            : []),
                          ...inheriting.map((x) => ({
                            key: `p:${x.id}`,
                            node: (
                              <Link to="/feed-providers/$providerId" params={{ providerId: x.id ?? "" }} className="underline-offset-2 hover:underline">
                                feed provider <SafeText>{x.name || x.id}</SafeText>
                              </Link>
                            ),
                          })),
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
                        ]}
                      />,
                    ],
                  ]}
                />
              </Entry>
            );
          })}
        </div>
      )}
    </QueryView>
  );
}

function GroupPresets() {
  const presets = useGroupPresets();
  const groups = useEntities("upstream-groups");
  return (
    <QueryView query={presets} what="The upstream group presets" rows={4}>
      {(list) => (
        <div className="space-y-3">
          {list.map((p) => (
            <GroupPreset key={p.id} p={p} groups={groups} />
          ))}
        </div>
      )}
    </QueryView>
  );
}

function UpstreamPresets() {
  const presets = useUpstreamPresets();
  const upstreams = useEntities("upstreams");
  return (
    <QueryView query={presets} what="The upstream presets" rows={4}>
      {(list) => (
        <div className="space-y-3">
          {list.map((p) => (
            <UpstreamPreset key={p.id} p={p} upstreams={upstreams} />
          ))}
        </div>
      )}
    </QueryView>
  );
}

/** The presets of one tab. */
function TabPresets({ tab }: { tab: (typeof TABS)[number]["id"] }) {
  switch (tab) {
    case "groups":
      return <GroupPresets />;
    case "upstreams":
      return <UpstreamPresets />;
    case "lookup":
      return <LookupPresets />;
    default:
      return <FeedPresets />;
  }
}

const TAB_NOTE: Record<(typeof TABS)[number]["id"], string> = {
  groups: "A group that names one of these gets its members (upstreams the group owns) and its strategy from it, and follows the preset's later changes; it can leave members out, add upstreams of its own and set any setting itself.",
  upstreams: "An upstream that names one of these inherits the endpoint of one of the service's addresses (protocol, address, port, TLS name, path, operator) and follows the preset's later changes, except where it sets a field itself.",
  lookup: "A lookup provider that names one of these inherits its category and the module's settings (rules, query type, self-test) and follows the preset's later changes, except where it sets a setting itself.",
  feeds: "Installing one of these creates a feed provider (or a manual feed) and puts its feeds in a bundle. A provider installed from one inherits its source and when it is checked, and follows the preset's later changes except where it sets a setting itself; its files, its feeds' settings and a manual feed are copied once, and later releases do not change them.",
};

export function PresetsPage() {
  const tab = useTab(TABS);
  return (
    <div className="space-y-4">
      <PageHeader title="Presets" description="Every preset this Picket release ships, by kind: what each takes, what it sets, and what names it. An object chooses a preset on its own page." />
      <ObjectTabs tabs={TABS} value={tab} label="Presets" />
      <div {...tabPanelProps(tab)} className="space-y-3">
        <p className="max-w-3xl text-small text-muted-foreground">{TAB_NOTE[tab]}</p>
        <TabPresets tab={tab} />
      </div>
    </div>
  );
}

