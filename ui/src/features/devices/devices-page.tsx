import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDownIcon, ArrowUpIcon, PlusIcon, UserPlusIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Field } from "@/components/patterns/field";
import { ImpactNote } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Empty, Explain, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge } from "@/components/patterns/pair-badge";
import { IdSelect } from "@/components/patterns/select";
import { QueryView } from "@/components/patterns/states";
import { ObjectTabs, tabPanelProps, useTab } from "@/components/patterns/tabs";
import { Mono, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { qk, useConfigImpact, useControllerStatus, useEntities, useSaveSettings, useSettings } from "@/api/queries";
import { client, request, unwrap } from "@/api/http";
import type { ChangeEffects, ClientDef, SeenDevice } from "@/api/types";
import { formatCompact } from "@/lib/format";
import { followEffects, followed, type Follow } from "@/features/rollout/follow";
import { ConfigRollout, followConfigChange, useEdgeStatuses, type EdgeStatuses } from "@/features/rollout/rollout";
import { DeviceMacs, MacList, deviceLabel } from "./mac";
import { devicesUsingProfile, impactLine, protectionFor, type Protection } from "./protection";

/** The devices the edges saw in the retained query log. */
export function useSeenDevices(enabled = true) {
  return useQuery({ enabled, queryKey: ["devices"], queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/devices", { signal })) });
}

/** A device key's name among the seen devices (read while `enabled`), else the key itself. */
export function useDeviceLabel(enabled = true): (key: string) => string {
  const devices = useSeenDevices(enabled);
  return (key) => {
    const d = devices.data?.items.find((x) => x.key === key);
    return d ? deviceLabel(d) : key;
  };
}

/** A standalone client entry cannot predict access on an integrated edge: one with its own controller. */
export function useIntegratedEdges() {
  const status = useControllerStatus();
  const ids = React.useMemo(() => new Set(status.data?.edges.map((e) => e.edge)), [status.data]);
  return { has: (edge?: string | null) => !!edge && ids.has(edge), ready: !!status.data && !status.error, error: status.error, refetch: status.refetch };
}

const TABS = [
  { id: "seen", label: "Seen devices" },
  { id: "clients", label: "Clients" },
] as const;

export function DevicesPage() {
  const tab = useTab(TABS);
  return (
    <div className="space-y-4">
      <PageHeader
        title="Devices"
        description="Review retained DNS activity here. Client entries and the default profile apply only to standalone edges. Manage UniFi assignments in Networks."
        actions={
          <Button asChild>
            <Link to="/new/client">
              <PlusIcon /> New client
            </Link>
          </Button>
        }
      />
      <ObjectTabs tabs={TABS} value={tab} label="Devices and clients" />
      <div {...tabPanelProps(tab)} className="space-y-4 outline-none">
        {tab === "seen" ? <SeenDevices /> : <Clients />}
      </div>
    </div>
  );
}

/** The profile a device gets and how, by the configuration as it is now (features/devices/protection.ts). */
export function ProfileCell({ p, known }: { p: Protection; known: boolean }) {
  if (!known) return <span className="text-small text-muted-foreground">Not known yet</span>;
  return (
    <span className="flex flex-col items-start gap-0.5">
      {p.profileId ? (
        <PairBadge k="Profile" to="/profiles/$profileId" params={{ profileId: p.profileId }} mono>
          {p.profileId}
        </PairBadge>
      ) : (
        <span className="text-small font-medium text-attention-foreground">No profile: queries refused</span>
      )}
      <span className="text-caption text-muted-foreground">
        {p.source === "client" ? (
          <>
            from the client entry <SafeText>{p.entry?.name}</SafeText>
          </>
        ) : p.source === "default" ? (
          "the default profile"
        ) : (
          "no entry names it and no default is set"
        )}
      </span>
      {p.loggedClient !== null && !p.agrees && (
        <span className="text-caption text-attention-foreground">
          its last queries were logged as client <SafeText>{p.loggedClient}</SafeText>
        </span>
      )}
    </span>
  );
}

function profileCellFor(dev: SeenDevice, unifi: boolean, protection: Protection, known: boolean) {
  if (unifi) return <Link className="underline" to="/networks" search={{ edge: dev.edge ?? undefined }}>UniFi assignments</Link>;
  return <ProfileCell p={protection} known={known} />;
}

function SeenDevices() {
  const devices = useSeenDevices();
  const integrated = useIntegratedEdges();
  const clients = useEntities("clients");
  const profiles = useEntities("profiles");
  const settings = useSettings();
  // Without the client list or the settings the profile column would be a guess: it says so.
  const known = integrated.ready && clients.data !== undefined && settings.data !== undefined;
  const of = (dev: SeenDevice) => protectionFor(dev, clients.data ?? [], profiles.data ?? [], settings.data?.settings.default_profile);
  const usesUnifi = (dev: SeenDevice) => dev.configured.reason === "unifi_assignment" || integrated.has(dev.edge);
  const columns: Column<SeenDevice>[] = [
    {
      id: "device",
      header: "Device",
      priority: "primary",
      sort: (a, b) => deviceLabel(a).localeCompare(deviceLabel(b)),
      cell: (dev) => (
        <>
          <Link to="/devices/$deviceKey" params={{ deviceKey: dev.key }} className="font-medium hover:underline">
            <SafeText>{deviceLabel(dev)}</SafeText>
          </Link>
          {known && !usesUnifi(dev) && of(dev).entry && (
            <Badge variant="secondary" className="ml-2">
              client
            </Badge>
          )}
        </>
      ),
    },
    { id: "profile", header: "Profile, by the current configuration", priority: "status", cell: (dev) => profileCellFor(dev, usesUnifi(dev), of(dev), known) },
    { id: "last", header: "Last seen", priority: "detail", from: "sm", className: "whitespace-nowrap", sort: (a, b) => Date.parse(a.last_seen ?? "") - Date.parse(b.last_seen ?? ""), cell: (dev) => <TimeAgo value={dev.last_seen} /> },
    { id: "queries", header: "Queries", priority: "detail", from: "md", align: "right", className: "tabular-nums", sort: (a, b) => a.queries - b.queries, cell: (dev) => formatCompact(dev.queries) },
    { id: "macs", header: "MAC addresses", priority: "detail", from: "xl", cell: (dev) => <DeviceMacs device={dev} /> },
    { id: "addresses", header: "Source addresses", priority: "detail", from: "xl", cell: (dev) => <SafeText mono>{dev.addresses.join(", ")}</SafeText> },
    { id: "edge", header: "Edge", priority: "detail", from: "xl", className: "whitespace-nowrap", cell: (dev) => <SafeText>{dev.edge}</SafeText> },
    {
      id: "add",
      header: "Add as client",
      headerHidden: true,
      priority: "action",
      className: "max-sm:w-14",
      align: "right",
      cell: (dev) =>
        known && !usesUnifi(dev) && !dev.client && !of(dev).entry ? (
          <Button asChild size="sm" variant="outline">
            <Link to="/new/client" search={{ device: dev.key }} aria-label={`Add ${deviceLabel(dev)} as a client`}>
              <UserPlusIcon /> <span className="hidden md:inline">Add as client</span>
            </Link>
          </Button>
        ) : null,
    },
  ];
  return (
    <Panel
      title="Devices the edges have seen"
      description="A device appears here while its queries are retained. Check the query record for the profile applied at the time."
    >
      {integrated.error && <p role="alert">Unable to check which edges use UniFi.</p>}
      <QueryView
        query={devices}
        what="Seen devices"
        rows={4}
        isEmpty={(d) => d.items.length === 0}
        empty={<Empty title="No devices seen yet.">Devices appear here once their queries are logged. A profile whose Query log is No queries logs none.</Empty>}
      >
        {(d) => <CollectionTable label="Seen devices" columns={columns} rows={d.items} rowKey={(dev) => dev.key} rowLabel={deviceLabel} />}
      </QueryView>
    </Panel>
  );
}

/**
 * Follows a write that succeeded (#148), with its answer's `effects`: unless another save started
 * following under `key` while it was sent (`sent`: `followed(key)` then) and is still followed.
 * That save's follow is its own, and stays (a client deleted while the order was being saved,
 * #251). One that failed and ended its follow no longer stands in the way (#500).
 */
function followAnswered(key: string, sent: Follow | null, what: string, edges: EdgeStatuses, since: number, effects: Follow["effects"] | null | undefined) {
  const now = followed(key);
  if (now !== null && now !== sent) return;
  followEffects(key, effects, followConfigChange(key, what, edges, { since }));
}

/** The key the default profile's change is followed under. */
const DEFAULT_PROFILE_FOLLOW = "settings:default-profile";
/** The key a change to the client list as a whole (its order, a deleted entry) is followed under. */
export const CLIENTS_FOLLOW = "clients:list";

function Clients() {
  const clients = useEntities("clients");
  return (
    <>
      <DefaultProfile />
      <Panel
        title="Clients list"
        description="Checked from the top for each query: first by MAC address, then by source range. The first entry that names the device wins, so put the specific entries above the broad ones."
      >
        <QueryView query={clients} rows={5}>
          {(list) => <ClientTable clients={list} />}
        </QueryView>
      </Panel>
    </>
  );
}

function DefaultProfile() {
  const settings = useSettings();
  const profiles = useEntities("profiles");
  const label = useDeviceLabel();
  const edges = useEdgeStatuses();
  const save = useSaveSettings();
  const action = useOutcome();
  const current = settings.data?.settings.default_profile ?? null;
  const [choice, setChoice] = React.useState<string | null | undefined>(undefined);
  const next = choice === undefined ? current : choice;
  const changed = choice !== undefined && choice !== current;
  // Who a change of the default reaches, as core works it out.
  const impact = useConfigImpact(changed ? { kind: "settings", op: "put", body: { default_profile: next } } : null);
  const submit = () =>
    void action
      .run({ doing: "Saving the default profile…", done: "Default profile saved", failed: "The default profile was not saved" }, async () => {
        const since = Date.now();
        const sent = followed(DEFAULT_PROFILE_FOLLOW);
        const saved = await save.mutateAsync({ patch: { default_profile: next } });
        // Followed once the write succeeded, from the edges as read before it and when it was sent.
        followAnswered(DEFAULT_PROFILE_FOLLOW, sent, "Default profile saved", edges, since, saved?.effects);
        return saved;
      })
      .then((ok) => ok !== undefined && setChoice(undefined));
  return (
    <Panel title="Default profile" description="Standalone edges use this when neither a listener nor a client entry supplies a profile. Without a default, those requests are refused.">
      <div className="max-w-xl space-y-3">
        <Field label="Default profile" id="default-profile">
          {(control) => (
            <IdSelect
              {...control}
              value={next}
              nullable
              noneLabel="None (refuse)"
              disabled={action.busy || settings.isPending}
              options={(profiles.data ?? []).map((p) => ({ value: p.id ?? "", label: p.name ? `${p.name} (${p.id})` : p.id }))}
              onChange={(v) => {
                setChoice(v);
                action.clear();
              }}
            />
          )}
        </Field>
        {changed && (
          <>
            <ImpactNote
              lines={[
                impactLine(impact, label),
                `It also changes any device no client entry gives a profile that connects later${next === null ? ": its queries will be refused" : ""}.`,
                "Devices a client entry gives a profile keep it.",
                "Standalone edges use it once they apply the change. Offline edges follow when they reconnect.",
              ]}
            />
            <div className="flex flex-wrap gap-2">
              <Button disabled={action.busy} onClick={submit}>
                Save default profile
              </Button>
              <Button variant="ghost" onClick={() => setChoice(undefined)} disabled={action.busy}>
                Cancel
              </Button>
            </div>
          </>
        )}
        <OutcomeNote outcome={action.outcome} onDismiss={action.clear} />
        {!changed && <ConfigRollout followKey={DEFAULT_PROFILE_FOLLOW} title="The default profile's way to the edges" />}
      </div>
    </Panel>
  );
}

function ClientTable({ clients }: { clients: ClientDef[] }) {
  const qc = useQueryClient();
  const devices = useSeenDevices();
  const integrated = useIntegratedEdges();
  const settings = useSettings();
  const edges = useEdgeStatuses();
  const action = useOutcome();
  const reorder = (from: number, to: number) => {
    if (to < 0 || to >= clients.length || from === to) return;
    const next = clients.slice();
    const [x] = next.splice(from, 1);
    if (!x) return;
    next.splice(to, 0, x);
    const key = qk.config("clients");
    const previous = qc.getQueryData(key);
    // Optimistic: the order is ours alone, and a failure rolls it back and stays on the page.
    qc.setQueryData(key, next);
    void action.run({ doing: "Saving the order…", done: `Order saved: ${x.name} is now number ${to + 1}`, failed: "The order was not saved, and is shown as it was" }, async () => {
      try {
        const since = Date.now();
        const sent = followed(CLIENTS_FOLLOW);
        const answer = await request<ChangeEffects>("PUT", "/clients/order", { body: { names: next.map((c) => c.name) } });
        // Followed once the write succeeded, from the edges as read before it and when it was sent.
        followAnswered(CLIENTS_FOLLOW, sent, "Order saved", edges, since, answer.effects);
      } catch (e) {
        qc.setQueryData(key, previous);
        throw e;
      } finally {
        void qc.invalidateQueries({ queryKey: key });
      }
    });
  };
  const index = new Map(clients.map((c, i) => [c.name, i]));
  const columns: Column<ClientDef>[] = [
    {
      id: "order",
      header: "Order",
      priority: "action",
      className: "w-20 max-sm:w-24",
      cell: (c) => {
        const i = index.get(c.name) ?? 0;
        return (
          <span className="flex items-center">
            <Button variant="ghost" size="icon-sm" aria-label={`Move ${c.name} up`} disabled={i === 0 || action.busy} onClick={() => reorder(i, i - 1)}>
              <ArrowUpIcon />
            </Button>
            <Button variant="ghost" size="icon-sm" aria-label={`Move ${c.name} down`} disabled={i === clients.length - 1 || action.busy} onClick={() => reorder(i, i + 1)}>
              <ArrowDownIcon />
            </Button>
          </span>
        );
      },
    },
    {
      id: "name",
      header: "Name",
      priority: "primary",
      cell: (c) => (
        <Link to="/clients/$clientName" params={{ clientName: c.name ?? "" }} className="font-medium hover:underline">
          <SafeText>{c.name}</SafeText>
        </Link>
      ),
    },
    {
      id: "profile",
      header: "Profile",
      priority: "status",
      cell: (c) =>
        c.profile ? (
          <Link to="/profiles/$profileId" params={{ profileId: c.profile }} className="hover:underline">
            <Mono>{c.profile}</Mono>
          </Link>
        ) : (
          <span className="text-small text-muted-foreground" title="This entry only names its devices; they get the default profile.">
            Names only
          </span>
        ),
    },
    { id: "macs", header: "MAC addresses", priority: "detail", from: "md", cell: (c) => <MacList macs={c.macs ?? []} /> },
    { id: "ranges", header: "Source ranges", priority: "detail", from: "md", cell: (c) => <SafeText mono>{(c.source_ips ?? []).join(", ")}</SafeText> },
    {
      id: "tags",
      header: "Tags",
      priority: "detail",
      from: "lg",
      cell: (c) => (
        <span className="flex flex-wrap gap-1">
          {(c.tags ?? []).map((t) => (
            <Badge key={t} variant="secondary">
              <SafeText>{t}</SafeText>
            </Badge>
          ))}
        </span>
      ),
    },
  ];
  return (
    <div className="panel-table-group space-y-3">
      <CollectionTable
        label="Clients"
        columns={columns}
        rows={clients}
        rowKey={(c) => c.name ?? ""}
        rowLabel={(c) => c.name ?? ""}
        empty={
          <Empty
            title="No clients yet."
            action={
              <Button asChild variant="outline">
                <Link to="/new/client">
                  <PlusIcon /> New client
                </Link>
              </Button>
            }
          >
            Add one, or use “Add as client” on a seen device.
          </Empty>
        }
      />
      <OutcomeNote outcome={action.outcome} onDismiss={action.clear} />
      <ConfigRollout followKey={CLIENTS_FOLLOW} title="The client list's way to the edges" />
      {devices.data && settings.data && integrated.ready && clients.length > 0 && (
        <Explain>
          {clients.filter((c) => c.profile).length} of {clients.length} entries assign a profile.{" "}
          {settings.data.settings.default_profile
            ? `${devicesUsingProfile(settings.data.settings.default_profile, devices.data.items.filter((d) => !integrated.has(d.edge))).length} seen devices get the default profile.`
            : "No default profile is set."}
        </Explain>
      )}
    </div>
  );
}
