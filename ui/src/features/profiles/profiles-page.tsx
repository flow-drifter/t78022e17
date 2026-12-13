import { EdgeSelector } from "@/components/patterns/scope";
import { useScope } from "@/features/unifi/shared";
import { useProfileUsage } from "@/features/unifi/usage";
// Profiles (DESIGN §5, §11 area 2): which protection exists, who gets each, and what each does.
import { Link } from "@tanstack/react-router";
import { CopyIcon, PlusIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, PageHeader, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { ModeBadge, StatusBadge, StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { useEntities } from "@/api/queries";
import type { ProfileDef } from "@/api/types";
import { QUERY_LOG, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { ConfigRollout } from "@/features/rollout/rollout";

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

function columns(usage: ReturnType<typeof useProfileUsage>["data"], edge?: string): Column<ProfileDef>[] {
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
            {p.system && <StatusBadge title="Picket made this profile and needs it. It can be edited in part, not deleted.">System</StatusBadge>}
          </span>
          <span className="font-mono text-caption text-muted-foreground">{escapeControl(p.id ?? "")}</span>
        </span>
      ),
    },
    {
      id: "reach",
      header: "Assigned to",
      priority: "status",
      cell: (p) => {
        if (!usage) return <span className="text-muted-foreground">Unknown</span>;
        const rows = usage.find((u) => u.profile === p.id)?.bindings.filter((b) => !edge || edge === b.edge);
        if (!rows?.length) return "Unassigned";
        return <SafeText>{rows.map((b) => [b.edge, b.name || b.object].join(" · ")).join(", ")}</SafeText>;
      },
    },
    {
      id: "blocks",
      header: "Blocks with",
      priority: "detail",
      from: "md",
      cell: (p) => (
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
  const { edge, change } = useScope();
  const usage = useProfileUsage();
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
        description="Profiles are shared across edges. Filter assignments by edge to see where each profile is used. Edits affect every edge that uses the profile."
        actions={<><EdgeSelector value={edge ?? "all"} onChange={(value) => change(value === "all" ? undefined : value)} />{create}</>}
      />
      <ConfigRollout followKey={PROFILES_FOLLOW} title="The profile list's way to the edges" />
      <Panel>
        <QueryView query={profiles} what="Profiles" rows={4}>
          {(list) => (
            <CollectionTable
              label="Profiles"
              columns={columns(usage.data, edge)}
              rows={list}
              rowKey={(p) => p.id ?? ""}
              rowLabel={(p) => p.name || p.id || ""}
              empty={
                <Empty title="No profiles yet." action={create}>
                  Create a profile and assign it to a network, client group or device tag.
                </Empty>
              }
            />
          )}
        </QueryView>
      </Panel>
      {usage.error && <p role="alert">Profile assignments could not be verified.</p>}
    </div>
  );
}
