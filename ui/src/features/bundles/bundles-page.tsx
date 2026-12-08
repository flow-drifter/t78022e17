// Bundles (DESIGN §5, §11 area 3): which sets of entries exist, what each is for, whether it is
// built, and which profiles use it.
import { Link } from "@tanstack/react-router";
import { PlusIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, PageHeader, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { StatusBadge, StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { useBundleStatuses, useEntities } from "@/api/queries";
import type { BundleDef, BundleStatus, ProfileDef } from "@/api/types";
import { BUILD_STATE, BUNDLE_PURPOSE, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { BUILD_TONE, buildState } from "./data";
import { profilesUsing } from "./delivery";

const PURPOSE_ORDER = ["block", "allow", "lookup_scope", "reference", "ids"];

function UsedByCell({ bundle, profiles }: { bundle: BundleDef; profiles: ProfileDef[] | null }) {
  const purpose = bundle.purpose ?? "block";
  if (purpose === "reference") return <span className="text-muted-foreground">Safety checks</span>;
  if (purpose === "lookup_scope") return <span className="text-muted-foreground">Lookup providers' scope</span>;
  if (purpose === "ids") return <span className="text-muted-foreground">A firewall's IDS</span>;
  if (!profiles) return <span className="text-muted-foreground">Not known yet</span>;
  const uses = profilesUsing(bundle.id ?? "", profiles);
  if (uses.length === 0) return <StatusText tone="info">No profile: changes no reply</StatusText>;
  const ids = [...new Set(uses.map((u) => u.profile.id ?? ""))];
  return (
    <span className="flex flex-wrap gap-x-2 gap-y-0.5">
      {ids.map((p) => (
        <Link key={p} to="/profiles/$profileId" params={{ profileId: p }} className="font-mono text-small underline underline-offset-2">
          {escapeControl(p)}
        </Link>
      ))}
      {uses.every((u) => u.use === "trial") && <span className="text-small text-muted-foreground">(on trial only)</span>}
    </span>
  );
}

function columns(statusOf: Map<string, BundleStatus> | null, profiles: ProfileDef[] | null): Column<BundleDef>[] {
  return [
    {
      id: "bundle",
      header: "Bundle",
      priority: "primary",
      sort: (a, b) => (a.name || a.id || "").localeCompare(b.name || b.id || ""),
      cell: (b) => (
        <span className="flex min-w-0 flex-col gap-0.5">
          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
            <Link to="/bundles/$bundleId" params={{ bundleId: b.id ?? "" }} className="font-medium underline underline-offset-2">
              <SafeText>{b.name || b.id}</SafeText>
            </Link>
            {b.system && <StatusBadge title="Picket made this bundle and needs it. It can be edited, not deleted.">System</StatusBadge>}
          </span>
          <span className="font-mono text-caption text-muted-foreground">{escapeControl(b.id ?? "")}</span>
          {b.description && <SafeText className="max-w-prose text-small text-muted-foreground">{b.description}</SafeText>}
        </span>
      ),
    },
    {
      id: "state",
      header: "Build",
      priority: "status",
      sort: (a, b) => (buildState(statusOf?.get(a.id ?? "")) ?? "").localeCompare(buildState(statusOf?.get(b.id ?? "")) ?? ""),
      cell: (b) => {
        if (!statusOf) return <span className="text-muted-foreground">Not known yet</span>;
        const s = statusOf.get(b.id ?? "");
        const state = buildState(s);
        if (!state) return <span className="text-muted-foreground">Not known</span>;
        return (
          <span className="flex flex-col gap-0.5">
            <StatusText tone={BUILD_TONE[state]}>{label(BUILD_STATE, state)}</StatusText>
            {s && s.open_alerts > 0 && (
              <Link to="/bundles/$bundleId" params={{ bundleId: b.id ?? "" }} search={{ tab: "findings" }} className="text-small underline underline-offset-2">
                {s.open_alerts} open {s.open_alerts === 1 ? "alert" : "alerts"}
              </Link>
            )}
          </span>
        );
      },
    },
    {
      id: "purpose",
      header: "Purpose",
      priority: "detail",
      sort: (a, b) => PURPOSE_ORDER.indexOf(a.purpose ?? "block") - PURPOSE_ORDER.indexOf(b.purpose ?? "block"),
      cell: (b) => label(BUNDLE_PURPOSE, b.purpose ?? "block"),
    },
    { id: "used", header: "Used by", priority: "detail", from: "md", cell: (b) => <UsedByCell bundle={b} profiles={profiles} /> },
    { id: "feeds", header: "Feeds", priority: "detail", from: "md", align: "right", sort: (a, b) => (a.feeds ?? []).length - (b.feeds ?? []).length, cell: (b) => <span className="tabular-nums">{(b.feeds ?? []).length}</span> },
    {
      id: "built",
      header: "Last built",
      priority: "detail",
      from: "lg",
      sort: (a, b) => (statusOf?.get(a.id ?? "")?.built_at ?? "").localeCompare(statusOf?.get(b.id ?? "")?.built_at ?? ""),
      cell: (b) => (statusOf?.get(b.id ?? "")?.built_at ? <TimeAgo value={statusOf.get(b.id ?? "")?.built_at} /> : <span className="text-muted-foreground">Never</span>),
    },
  ];
}

export function BundlesPage() {
  const bundles = useEntities("bundles");
  const statuses = useBundleStatuses();
  const profiles = useEntities("profiles");
  const statusOf = statuses.data ? new Map(statuses.data.map((s) => [s.bundle, s])) : null;
  const create = (
    <Button asChild>
      <Link to="/new/bundle">
        <PlusIcon /> New bundle
      </Link>
    </Button>
  );
  return (
    <div className="space-y-4">
      <PageHeader
        title="Bundles"
        description="A bundle is a named set of entries built from chosen feeds. Its purpose says what the entries do: block, allow, limit what a lookup provider is asked, or serve as a reference for safety checks. A bundle reaches devices through the profiles that use it."
        actions={create}
      />
      <Panel>
        <QueryView query={bundles} what="Bundles" rows={5}>
          {(list) => (
            <CollectionTable
              label="Bundles"
              columns={columns(statusOf, profiles.data ?? null)}
              rows={list}
              rowKey={(b) => b.id ?? ""}
              rowLabel={(b) => b.name || b.id || ""}
              empty={
                <Empty title="No bundles yet." action={create}>
                  Without a bundle a profile has nothing to block or allow with. Create one, add feeds to it, then use it in a profile.
                </Empty>
              }
            />
          )}
        </QueryView>
      </Panel>
      {statuses.error && !statuses.data ? <p className="text-small text-muted-foreground">Whether each bundle is built could not be read.</p> : null}
      {profiles.error && !profiles.data ? <p className="text-small text-muted-foreground">Which profiles use each bundle could not be read.</p> : null}
    </div>
  );
}
