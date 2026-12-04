// Profiles (DESIGN §5, §11 area 2): which protection exists, who gets each, and what each does.
import { Link } from "@tanstack/react-router";
import { CopyIcon, PlusIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, PageHeader, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { ModeBadge, StatusBadge, StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { useEntities, useSettings } from "@/api/queries";
import type { ClientDef, ProfileDef, SeenDevice } from "@/api/types";
import { QUERY_LOG, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { useSeenDevices } from "@/features/devices/devices-page";
import { ConfigRollout } from "@/features/rollout/rollout";
import { isValidator, reachOf, reachWords } from "./model";

/** The key a change to the profile list as a whole (a deleted profile) is followed under. */
export const PROFILES_FOLLOW = "profiles:list";

function BundleIds({ ids, none }: { ids: string[]; none: React.ReactNode }) {
  if (ids.length === 0) return <>{none}</>;
  return (
    <span className="flex flex-wrap gap-x-2 gap-y-0.5">
      {ids.map((b) => (
        <Link key={b} to="/bundles/$bundleId" params={{ bundleId: b }} className="font-mono text-small underline underline-offset-2">
          {escapeControl(b)}
        </Link>
      ))}
    </span>
  );
}

const profileBadge = "max-sm:max-w-full max-sm:gap-0.5 max-sm:px-1 max-sm:whitespace-normal";

function columns(known: { clients: ClientDef[]; devices: SeenDevice[]; defaultProfile: string | null } | null): Column<ProfileDef>[] {
  return [
    {
      id: "profile",
      header: "Profile",
      priority: "primary",
      sort: (a, b) => (a.name ?? "").localeCompare(b.name ?? ""),
      cell: (p) => (
        <span className="flex min-w-0 flex-col gap-0.5">
          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
            <Link to="/profiles/$profileId" params={{ profileId: p.id ?? "" }} className="font-medium underline underline-offset-2">
              <SafeText>{p.name || p.id}</SafeText>
            </Link>
            {known?.defaultProfile === p.id && <StatusBadge tone="info" className={profileBadge}>Default profile</StatusBadge>}
            {p.system && <StatusBadge className={profileBadge} title="Picket made this profile and needs it. It can be edited in part, not deleted.">System</StatusBadge>}
          </span>
          <span className="font-mono text-caption text-muted-foreground">{escapeControl(p.id ?? "")}</span>
        </span>
      ),
    },
    {
      id: "reach",
      header: "Who gets it",
      priority: "status",
      cell: (p) => (known ? reachWords(reachOf(p.id ?? "", known.clients, known.devices, known.defaultProfile)) : <span className="text-muted-foreground">Not known yet</span>),
    },
    {
      id: "blocks",
      header: "Blocks with",
      priority: "detail",
      from: "md",
      cell: (p) =>
        isValidator(p) ? (
          <span className="text-muted-foreground">Nothing, by design</span>
        ) : (
          <BundleIds
            ids={p.block ?? []}
            none={(p.lookup_providers ?? []).some((a) => a.timing === "before_answer") ? <span className="text-muted-foreground">No bundle; a lookup before answering</span> : <StatusText tone="attention">Nothing</StatusText>}
          />
        ),
    },
    {
      id: "trial",
      header: "On trial",
      priority: "detail",
      from: "lg",
      cell: (p) =>
        (p.trial_bundles ?? []).length === 0 ? (
          <span className="text-muted-foreground">None</span>
        ) : (
          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
            <ModeBadge mode="observing" />
            {(p.trial_bundles ?? []).map((b) => (
              <Link key={b} to="/profiles/$profileId/trials/$bundleId" params={{ profileId: p.id ?? "", bundleId: b }} className="font-mono text-small underline underline-offset-2">
                {escapeControl(b)}
              </Link>
            ))}
          </span>
        ),
    },
    { id: "query_log", header: "Query log", priority: "detail", from: "lg", cell: (p) => label(QUERY_LOG, p.query_log ?? "all") },
    {
      id: "copy",
      header: "Duplicate",
      className: "max-sm:w-14",
      headerHidden: true,
      priority: "action",
      cell: (p) => (
        <Button asChild variant="ghost" size="sm">
          <Link to="/new/profile" search={{ from: p.id ?? "" }} aria-label={`Duplicate ${escapeControl(p.name || p.id || "")}`}>
            <CopyIcon /> <span className="hidden sm:inline">Duplicate</span>
          </Link>
        </Button>
      ),
    },
  ];
}

export function ProfilesPage() {
  const profiles = useEntities("profiles");
  const clients = useEntities("clients");
  const devices = useSeenDevices();
  const settings = useSettings();
  const known = clients.data && devices.data && settings.data ? { clients: clients.data, devices: devices.data.items, defaultProfile: settings.data.settings.default_profile ?? null } : null;
  const create = (
    <Button asChild>
      <Link to="/new/profile">
        <PlusIcon /> New profile
      </Link>
    </Button>
  );
  return (
    <div className="space-y-4">
      <PageHeader
        title="Profiles"
        description="A profile is the protection a set of devices gets: the bundles it blocks and allows with, the lookups it asks, and how it answers. A device gets a profile through an endpoint that names it, a client entry, or the default."
        actions={create}
      />
      <ConfigRollout followKey={PROFILES_FOLLOW} title="The profile list's way to the edges" />
      <Panel>
        <QueryView query={profiles} what="Profiles" rows={4}>
          {(list) => (
            <CollectionTable
              label="Profiles"
              columns={columns(known)}
              rows={list}
              rowKey={(p) => p.id ?? ""}
              rowLabel={(p) => p.name || p.id || ""}
              empty={
                <Empty title="No profiles yet." action={create}>
                  Without a profile no query is answered. Create one, then make it the default or assign it to a client.
                </Empty>
              }
            />
          )}
        </QueryView>
      </Panel>
      {(clients.error || devices.error || settings.error) && !known && (
        <p className="text-small text-muted-foreground">Who gets each profile could not be read: the client list, the seen devices or the settings did not load.</p>
      )}
    </div>
  );
}
