import { Link } from "@tanstack/react-router";
import { PlusIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { consumerKey, type Consumer, type Consumers } from "@/components/patterns/impact";
import { Empty, Explain, PageHeader, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { useEntities, useSettings } from "@/api/queries";
import type { ForwardZoneDef, ProfileDef, UpstreamDef, UpstreamGroupDef } from "@/api/types";
import { GROUP_STRATEGY, UPSTREAM_PROTOCOL, ZONE_FALLBACK, label } from "@/lib/terms";
import { ConfigRollout } from "@/features/rollout/rollout";
import { joinBind } from "@/features/network/addresses";
import { groupTransport, groupUsers, readState, upstreamUsers, zoneUsers, type GroupNamers } from "@/features/network/references";
import { presetRefOf } from "@/features/lists/inherit";
import type { PresetInfo } from "@/features/lists/live";
import { PresetLink } from "@/features/presets/preset-link";
import { useGroupPresets, useUpstreamPresets } from "./data";
import { TRANSPORT_WORD } from "./group-page";
import { UPSTREAMS_FOLLOW } from "./upstream-page";

/** An object's preset as a link to the Presets page, by its title from core's list (its id while that is read). */
function PresetOf({ kind, def, presets }: { kind: "group" | "upstream"; def: { preset?: unknown }; presets: PresetInfo[] | undefined }) {
  const ref = presetRefOf(def);
  if (!ref) return null;
  return <PresetLink kind={kind} id={ref.id} title={presets?.find((p) => p.id === ref.id)?.title ?? ref.id} badge />;
}

/** How many of a row's related objects are named before "and N more". */
const SHOWN = 5;

function New({ to, children, size = "sm" }: { size?: "sm" | "default"; to: "/new/upstream" | "/new/upstream-group" | "/new/forward-zone"; children: string }) {
  return (
    <Button asChild variant="outline" size={size}>
      <Link to={to}>
        <PlusIcon /> {children}
      </Link>
    </Button>
  );
}

/** A cell worked out from lists not all read yet: still being read, or one failed. Never "none". */
function NotKnown({ state }: Readonly<{ state: Exclude<Consumers["state"], "known"> }>) {
  return state === "loading" ? (
    <span className="text-small text-muted-foreground">Checking…</span>
  ) : (
    <StatusText tone="attention" className="text-small">
      Not known: part of the configuration could not be read
    </StatusText>
  );
}

function More({ n }: { n: number }) {
  return n > SHOWN ? <span className="text-small text-muted-foreground"> and {n - SHOWN} more</span> : null;
}

/** "Used by" as words: the profiles and zones by name, or that nothing uses it (a state, not a blank). */
function Users({ profiles, zones, others = [], none }: { profiles: ProfileDef[]; zones?: ForwardZoneDef[]; /** Core's resolver, the cross-check, lookup providers (#11). */ others?: Consumer[]; none: string }) {
  const n = profiles.length + (zones?.length ?? 0) + others.length;
  if (n === 0) return <StatusText tone="neutral">{none}</StatusText>;
  const items = [
    ...profiles.map((p) => (
      <Link key={`p:${p.id}`} to="/profiles/$profileId" params={{ profileId: p.id ?? "" }} className="hover:underline">
        <SafeText>{p.name || p.id}</SafeText>
      </Link>
    )),
    ...(zones ?? []).map((z) => (
      <Link key={`z:${z.id}`} to="/forward-zones/$zoneId" params={{ zoneId: z.id ?? "" }} className="hover:underline">
        zone <SafeText mono>{z.zone || z.id}</SafeText>
      </Link>
    )),
    ...others.map((c) => (
      <Link key={`o:${consumerKey(c)}`} to={c.to} params={c.params as never} search={c.search as never} className="hover:underline">
        {c.kind === "Lookup provider" ? "lookup provider " : ""}
        <SafeText>{c.kind === "Setting" ? c.label.toLowerCase() : c.label}</SafeText>
      </Link>
    )),
  ];
  return (
    <span>
      {items.slice(0, SHOWN).map((it, i) => (
        <span key={i}>
          {i > 0 && ", "}
          {it}
        </span>
      ))}
      <More n={n} />
    </span>
  );
}

function Groups({ groups, upstreams, profiles, zones, namers, users, presets }: { groups: UpstreamGroupDef[]; upstreams: UpstreamDef[]; profiles: ProfileDef[]; zones: ForwardZoneDef[]; namers: GroupNamers; users: Consumers["state"]; presets: PresetInfo[] | undefined }) {
  const by = new Map(upstreams.map((u) => [u.id ?? "", u]));
  const columns: Column<UpstreamGroupDef>[] = [
    {
      id: "group",
      header: "Upstream group",
      priority: "primary",
      sort: (a, b) => (a.name || a.id || "").localeCompare(b.name || b.id || ""),
      cell: (g) => (
        <span className="flex flex-col items-start gap-1">
          <Link to="/upstream-groups/$groupId" params={{ groupId: g.id ?? "" }} className="font-medium hover:underline">
            <SafeText>{g.name || g.id}</SafeText>
          </Link>
          <PresetOf kind="group" def={g} presets={presets} />
        </span>
      ),
    },
    {
      id: "members",
      header: "Its upstreams",
      priority: "status",
      cell: (g) => {
        const members = g.upstreams ?? [];
        const kind = groupTransport(members, upstreams);
        return (
          <span className="flex flex-col gap-0.5">
            <span>
              {members.slice(0, SHOWN).map((id, i) => (
                <span key={id}>
                  {i > 0 && (g.strategy === "failover" ? " → " : ", ")}
                  <Link to="/upstreams/$upstreamId" params={{ upstreamId: id }} className="hover:underline">
                    <SafeText>{by.get(id)?.name || id}</SafeText>
                  </Link>
                </span>
              ))}
              <More n={members.length} />
            </span>
            {kind === "mixed" ? (
              <StatusText tone="critical" className="text-small">
                Mixes encrypted and plain upstreams: core refuses this group when it is saved
              </StatusText>
            ) : (
              <span className="text-caption text-muted-foreground">
                {TRANSPORT_WORD[kind]} · picks: {label(GROUP_STRATEGY, g.strategy)}
              </span>
            )}
          </span>
        );
      },
    },
    {
      id: "users",
      header: "Used by",
      priority: "detail",
      from: "md",
      cell: (g) =>
        users === "known" ? (
          <Users profiles={profiles.filter((p) => p.upstream_group === g.id)} zones={zones.filter((z) => z.group === g.id)} others={groupUsers(g.id ?? "", [], [], namers)} none="Not used: no query goes through it" />
        ) : (
          <NotKnown state={users} />
        ),
    },
    { id: "id", header: "Id", priority: "detail", from: "lg", cell: (g) => <Mono>{g.id}</Mono> },
  ];
  return (
    <CollectionTable
      label="Upstream groups"
      columns={columns}
      rows={groups}
      rowKey={(g) => g.id ?? ""}
      rowLabel={(g) => g.name || g.id || ""}
      empty={
        <Empty title="No upstream groups." action={<New size="default" to="/new/upstream-group">New upstream group</New>}>
          A profile needs an upstream group to resolve through.
        </Empty>
      }
    />
  );
}

/** A group's name by its id. */
const groupName = (groups: UpstreamGroupDef[], id: string) => groups.find((g) => g.id === id)?.name || id;

/**
 * The upstreams: the admin's own first, then each group's members (built from its preset, read-only),
 * badged with their group. The rows say which groups ask each one, as before.
 */
function Upstreams({ upstreams, groups, presets }: Readonly<{ upstreams: UpstreamDef[]; groups: { data: UpstreamGroupDef[] | undefined; error: unknown }; presets: PresetInfo[] | undefined }>) {
  const rows = [...upstreams.filter((u) => !u.owner), ...upstreams.filter((u) => u.owner)];
  const columns: Column<UpstreamDef>[] = [
    {
      id: "upstream",
      header: "Upstream",
      priority: "primary",
      sort: (a, b) => (a.name || a.id || "").localeCompare(b.name || b.id || ""),
      cell: (u) => (
        <span className="flex flex-col items-start gap-1">
          <Link to="/upstreams/$upstreamId" params={{ upstreamId: u.id ?? "" }} className="font-medium hover:underline">
            <SafeText>{u.name || u.id}</SafeText>
          </Link>
          {u.owner ? (
            <Link to="/upstream-groups/$groupId" params={{ groupId: u.owner }} className="inline-flex items-center gap-1 rounded-md border bg-muted px-1.5 py-0.5 text-caption hover:bg-accent" data-slot="owned-badge">
              <span>From group</span> <SafeText>{groupName(groups.data ?? [], u.owner)}</SafeText>
            </Link>
          ) : (
            <PresetOf kind="upstream" def={u} presets={presets} />
          )}
        </span>
      ),
    },
    {
      id: "groups",
      header: "In groups",
      priority: "status",
      cell: (u) => {
        const read = readState([groups]);
        if (read !== "known") return <NotKnown state={read} />;
        const mine = upstreamUsers(u.id ?? "", groups.data ?? []);
        if (mine.length === 0) return <StatusText tone="neutral">In no group: not asked</StatusText>;
        return (
          <span>
            {mine.slice(0, SHOWN).map((c, i) => (
              <span key={consumerKey(c)}>
                {i > 0 && ", "}
                <Link to="/upstream-groups/$groupId" params={c.params as { groupId: string }} className="hover:underline">
                  <SafeText>{c.label}</SafeText>
                </Link>
              </span>
            ))}
            <More n={mine.length} />
          </span>
        );
      },
    },
    { id: "protocol", header: "Protocol", priority: "detail", from: "sm", sort: (a, b) => (a.protocol ?? "").localeCompare(b.protocol ?? ""), cell: (u) => label(UPSTREAM_PROTOCOL, u.protocol) },
    { id: "address", header: "Address", priority: "detail", from: "md", cell: (u) => <Mono>{joinBind(u.ip ?? "", u.port ?? 0)}</Mono> },
    { id: "tls", header: "TLS name", priority: "detail", from: "xl", cell: (u) => (u.tls_host ? <SafeText mono>{u.tls_host}</SafeText> : <span className="text-muted-foreground">None: not encrypted</span>) },
    { id: "operator", header: "Operator", priority: "detail", from: "lg", cell: (u) => <SafeText>{u.operator ?? ""}</SafeText> },
  ];
  return (
    <CollectionTable
      label="Upstreams"
      columns={columns}
      rows={rows}
      rowKey={(u) => u.id ?? ""}
      rowLabel={(u) => u.name || u.id || ""}
      empty={
        <Empty title="No upstreams." action={<New size="default" to="/new/upstream">New upstream</New>}>
          Add the resolvers the edges should ask.
        </Empty>
      }
    />
  );
}

function Zones({ zones, groups, profiles, users }: Readonly<{ zones: ForwardZoneDef[]; groups: UpstreamGroupDef[]; profiles: ProfileDef[]; users: Consumers["state"] }>) {
  const groupName = (id: string | undefined) => groups.find((g) => g.id === id)?.name || id || "";
  const columns: Column<ForwardZoneDef>[] = [
    {
      id: "zone",
      header: "Zone",
      priority: "primary",
      sort: (a, b) => (a.zone ?? "").localeCompare(b.zone ?? ""),
      cell: (z) => (
        <Link to="/forward-zones/$zoneId" params={{ zoneId: z.id ?? "" }} className="font-medium hover:underline">
          <SafeText mono>{z.zone || z.id}</SafeText>
        </Link>
      ),
    },
    {
      id: "users",
      header: "Listed by profiles",
      priority: "status",
      cell: (z) => (users === "known" ? <Users profiles={profiles.filter((p) => zoneUsers(z.id ?? "", [p]).length > 0)} none="No profile lists it: it routes nothing" /> : <NotKnown state={users} />),
    },
    {
      id: "group",
      header: "Goes to",
      priority: "detail",
      from: "sm",
      cell: (z) => (
        <Link to="/upstream-groups/$groupId" params={{ groupId: z.group ?? "" }} className="hover:underline">
          <SafeText>{groupName(z.group)}</SafeText>
        </Link>
      ),
    },
    { id: "fallback", header: "While that group is down", priority: "detail", from: "md", cell: (z) => label(ZONE_FALLBACK, z.fallback) },
  ];
  return (
    <CollectionTable
      label="Forward zones"
      columns={columns}
      rows={zones}
      rowKey={(z) => z.id ?? ""}
      rowLabel={(z) => z.zone || z.id || ""}
      empty={
        <Empty title="No forward zones." action={<New size="default" to="/new/forward-zone">New forward zone</New>}>
          Add one to send a local domain, or a reverse zone, to the router or a local DNS server.
        </Empty>
      }
    />
  );
}

/**
 * Upstreams: how edges resolve what they do not block. Groups lead, with their upstreams in
 * place, because a profile chooses a group; the single upstreams and the forward zones follow on
 * the same page, each row saying what uses it.
 */
export function UpstreamsPage() {
  const groups = useEntities("upstream-groups");
  const upstreams = useEntities("upstreams");
  const zones = useEntities("forward-zones");
  const profiles = useEntities("profiles");
  const settings = useSettings();
  const lookupProviders = useEntities("lookup-providers");
  const groupPresets = useGroupPresets();
  const upstreamPresets = useUpstreamPresets();
  const resolver = settings.data?.settings.resolver;
  const namers: GroupNamers = { settings: settings.data?.settings, lookupProviders: lookupProviders.data };
  // What uses a group is known once every list that can name one is read: never "Not used" before.
  const groupUsersRead = readState([profiles, zones, settings, lookupProviders]);
  return (
    <div className="space-y-4">
      <PageHeader
        title="Upstreams"
        description="An upstream is one resolver the edges ask, reached by IP address. A profile gets its answers through an upstream group; a forward zone sends the names of one DNS zone to a group of its own."
      />
      <ConfigRollout followKey={UPSTREAMS_FOLLOW} title="The change's way to the edges" />
      <Panel
        title="Upstream groups"
        description="What a profile resolves through. A group's upstreams are all encrypted or all plain. A group may start from a preset, which gives it members and follows the service's changes."
        actions={
          <>
            <Button asChild variant="ghost" size="sm">
              <Link to="/presets">Presets</Link>
            </Button>
            <New to="/new/upstream-group">New upstream group</New>
          </>
        }
      >
        <QueryView query={groups} what="Upstream groups" rows={3}>
          {(list) => <Groups groups={list} upstreams={upstreams.data ?? []} profiles={profiles.data ?? []} zones={zones.data ?? []} namers={namers} users={groupUsersRead} presets={groupPresets.data} />}
        </QueryView>
      </Panel>
      <Panel title="Upstreams" description="Single resolvers. One answers queries only through the groups that list it. A group's members, built from its preset, are listed after your own." actions={<New to="/new/upstream">New upstream</New>}>
        <QueryView query={upstreams} what="Upstreams" rows={4}>
          {(list) => <Upstreams upstreams={list} groups={groups} presets={upstreamPresets.data} />}
        </QueryView>
      </Panel>
      <Panel
        title="Forward zones"
        description="Names in a forward zone go to the zone's own group and are not filtered, for the profiles that list the zone."
        actions={<New to="/new/forward-zone">New forward zone</New>}
      >
        <QueryView query={zones} what="Forward zones" rows={2}>
          {(list) => <Zones zones={list} groups={groups.data ?? []} profiles={profiles.data ?? []} users={readState([profiles])} />}
        </QueryView>
      </Panel>
      <Explain>
        These are the resolvers the edges ask for devices.{" "}
        {resolver === undefined ? (
          "Core's own lookups (feed and provider host names) use the resolver set in Settings."
        ) : resolver === "system" ? (
          <>Core&apos;s own lookups (feed and provider host names) use the system resolver of core&apos;s host, not these.</>
        ) : (
          <>
            Core&apos;s own lookups (feed and provider host names) go through the upstream group{" "}
            <Link to="/upstream-groups/$groupId" params={{ groupId: resolver.group }} className="underline underline-offset-2">
              <SafeText>{resolver.group}</SafeText>
            </Link>
            .
          </>
        )}{" "}
        <Link to="/settings" className="underline underline-offset-2">
          Core&apos;s resolver is in Settings
        </Link>
        .
      </Explain>
    </div>
  );
}
