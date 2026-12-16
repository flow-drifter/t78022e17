import { EdgeSelector } from "@/components/patterns/scope";
import { useScope } from "@/features/unifi/shared";
import { deviceCount, useProfileUsage } from "@/features/unifi/usage";
import { profileColour } from "@/features/unifi/listing";
import { cn } from "@/lib/utils";
import { Link, useNavigate } from "@tanstack/react-router";
import { CopyIcon, PlusIcon, ShieldCheckIcon, CircleHelpIcon } from "lucide-react";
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
import { OverrideCount } from "@/features/lists/override-count";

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
        <div className="flex items-center gap-3">
          <span className={cn("flex size-7 shrink-0 items-center justify-center rounded-lg border sm:size-9", profileColour(p.id))}>
            <ShieldCheckIcon className="size-4 sm:size-5" aria-hidden />
          </span>
          <span>
            <Link to="/profiles/$profileId" params={{ profileId: p.id ?? "" }} search={{}}
              className="font-semibold hover:underline" onClick={e => e.stopPropagation()}>
              <SafeText>{p.name || p.id}</SafeText>
            </Link>
            {p.system && <StatusBadge title="Picket requires this profile. Some settings are fixed.">System</StatusBadge>}
            <span className="block text-caption text-muted-foreground">{p.block?.length ?? 0} blocking {p.block?.length === 1 ? "bundle" : "bundles"}</span>
            <OverrideCount kind="profiles" id={p.id} />
          </span>
        </div>
      ),
    },
    {
      id: "reach", header: "Usage", priority: "status", className: "sm:w-1/3",
      cell: (p) => {
        if (!usage) return <span className="text-muted-foreground">Unknown</span>;
        const used = usage.find(u => u.profile === p.id);
        const rows = used?.bindings.filter(b => !edge || edge === b.edge) ?? [];
        const members = used?.members.filter(m => !edge || edge === m.edge) ?? [];
        if (!rows.length && !members.length) return edge ? "None on this edge" : "Unassigned";
        const count = new Set([...rows, ...members].map(b => b.edge)).size;
        const devices = deviceCount(members);
        const inactive = rows.filter(b => b.state !== "active").length;
        return <>
          <div className="font-medium">{[
            rows.length > 0 && `${rows.length} ${rows.length === 1 ? "network" : "networks"}`,
            devices > 0 && `${devices} ${devices === 1 ? "device" : "devices"}`,
          ].filter(Boolean).join(" · ")}</div>
          <span className="text-caption text-muted-foreground">{count} {count === 1 ? "edge" : "edges"}</span>
          {inactive > 0 && <span className="text-caption text-attention-foreground"> · {inactive} inactive</span>}
        </>;
      },
    },
    {
      id: "locations", header: "Assigned to", priority: "detail", from: "more",
      cell: (p) => {
        const used = usage?.find(u => u.profile === p.id);
        const rows = [...(used?.bindings ?? []).map(b => ({ edge: b.edge, name: b.name || b.object })), ...(used?.members ?? []).map(m => ({ edge: m.edge, name: m.name || m.mac }))];
        return <SafeText>{rows.filter(r => !edge || edge === r.edge).map(r => [r.edge, r.name].join(" · ")).join(", ")}</SafeText>;
      },
    },
    { id: "key", header: "Profile ID", priority: "detail", from: "more", cell: p => <SafeText mono>{p.id}</SafeText> },
    {
      id: "blocks",
      header: "Blocks with",
      priority: "detail",
      from: "more",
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
      from: "more",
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
    { id: "query_log", header: "Query log", priority: "detail", from: "more", cell: (p) => label(QUERY_LOG, p.query_log ?? "all") },
    {
      id: "copy",
      header: "Duplicate",
      className: "w-14",
      headerHidden: true,
      priority: "action",
      cell: (p) => (
        <Button asChild variant="ghost" size="icon-sm">
          <Link to="/new/profile" search={{ from: p.id ?? "" }} aria-label={`Duplicate ${escapeControl(p.name || p.id || "")}`}>
            <CopyIcon />
          </Link>
        </Button>
      ),
    },
  ];
}

export function ProfilesPage() {
  const navigate = useNavigate();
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
        description="Edit a profile once to update every edge that uses it."
        actions={<><EdgeSelector className="w-40" value={edge ?? "all"} onChange={(value) => change(value === "all" ? undefined : value)} />{create}</>}
      />
      <ConfigRollout followKey={PROFILES_FOLLOW} title="The profile list's way to the edges" />
      <Panel>
        <QueryView query={profiles} what="Profiles" rows={4}>
          {(list) => (
            <CollectionTable
              label="Profiles"
              columns={columns(usage.data, edge)}
              rows={list}
              onRowClick={p => void navigate({ to: "/profiles/$profileId", params: { profileId: p.id ?? "" }, search: {} })}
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
      <p className="flex items-start gap-2 text-small text-muted-foreground">
        <CircleHelpIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
        Select a profile to see all assignments. The edge filter only changes the counts and details in this list.
        Each profile’s colour marks it wherever a device or network shows its profile.
      </p>
      {usage.error && <p role="alert">Profile assignments could not be verified.</p>}
    </div>
  );
}
