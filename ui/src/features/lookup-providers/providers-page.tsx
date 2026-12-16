// Lookup providers (DESIGN §5, §11 area 3): which external services can be asked about a name,
// whether each works (its self-test), and which profiles ask it, before or after answering.
import { Link } from "@tanstack/react-router";
import { PlusIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, PageHeader, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { StatusBadge, StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { useEntities } from "@/api/queries";
import type { LookupProviderDef, ProfileDef } from "@/api/types";
import { CATEGORY, LOOKUP_FAIL_MODE, LOOKUP_TIMING, SELF_TEST_RESULT, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { PresetOf } from "@/features/presets/preset-link";
import { PresetPicker, PresetsButton } from "@/features/presets/preset-picker";
import { OverrideCount } from "@/features/lists/override-count";
import { SELF_TEST_TONE, profilesAsking, providerWarnings, selfTestOf, useLookupModules, type LookupModule, type Network } from "./data";

function AskedByCell({ id, profiles }: { id: string; profiles: ProfileDef[] | null }) {
  if (!profiles) return <span className="text-muted-foreground">Not known yet</span>;
  const uses = profilesAsking(id, profiles);
  if (uses.length === 0) return <StatusText tone="info">No profile: checks no query</StatusText>;
  return (
    <span className="flex flex-col gap-0.5">
      {uses.map(({ profile, timing }) => (
        <span key={`${profile.id}-${timing}`} className="text-small">
          <Link to="/profiles/$profileId" params={{ profileId: profile.id ?? "" }} search={{ tab: "protection", step: "lookups" }} className="font-mono underline underline-offset-2">
            {escapeControl(profile.id ?? "")}
          </Link>{" "}
          <span className="text-muted-foreground">{label(LOOKUP_TIMING, timing).toLowerCase()}</span>
        </span>
      ))}
    </span>
  );
}

function columns(modules: LookupModule[], profiles: ProfileDef[] | null, net: Network): Column<LookupProviderDef>[] {
  return [
    {
      id: "provider",
      header: "Lookup provider",
      priority: "primary",
      sort: (a, b) => (a.name || a.id || "").localeCompare(b.name || b.id || ""),
      cell: (p) => (
        <span className="flex min-w-0 flex-col items-start gap-0.5">
          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
            <Link to="/lookup-providers/$providerId" params={{ providerId: p.id ?? "" }} className="font-medium underline underline-offset-2">
              <SafeText>{p.name || p.id}</SafeText>
            </Link>
            {providerWarnings(p, modules, net).length > 0 && <StatusBadge tone="attention">Unencrypted</StatusBadge>}
          </span>
          <span className="font-mono text-caption text-muted-foreground">{escapeControl(p.id ?? "")}</span>
          <PresetOf kind="lookup" module={p.module} def={p} presets={modules.find((m) => m.id === p.module)?.presets} />
          <OverrideCount kind="lookup_providers" id={p.id} />
        </span>
      ),
    },
    {
      id: "selftest",
      header: "Self-test",
      priority: "status",
      cell: (p) => {
        const v = selfTestOf(p.last_self_test);
        if (!v) return <span className="text-muted-foreground">Not run yet</span>;
        return (
          <span className="flex min-w-0 flex-col gap-0.5">
            <StatusText tone={SELF_TEST_TONE[v.result ?? ""] ?? "neutral"}>{label(SELF_TEST_RESULT, v.result)}</StatusText>
            {v.result === "error" && v.why && <SafeText title className="line-clamp-2 wrap-anywhere text-caption">{v.why}</SafeText>}
            <TimeAgo value={v.at} className="text-caption text-muted-foreground" />
          </span>
        );
      },
    },
    { id: "asked", header: "Asked by", priority: "detail", from: "md", cell: (p) => <AskedByCell id={p.id ?? ""} profiles={profiles} /> },
    { id: "fail", header: "When it cannot answer in time", priority: "detail", from: "lg", cell: (p) => label(LOOKUP_FAIL_MODE, p.fail_mode ?? "open") },
    { id: "category", header: "Category", priority: "detail", from: "lg", sort: (a, b) => (a.category ?? "").localeCompare(b.category ?? ""), cell: (p) => label(CATEGORY, p.category ?? "security") },
    { id: "module", header: "Module", priority: "detail", from: "xl", cell: (p) => <span className="font-mono text-small">{escapeControl(p.module ?? "")}</span> },
  ];
}

export function LookupProvidersPage() {
  // Scheduled self-tests update the list without a configuration event.
  const providers = useEntities("lookup-providers", { refetchInterval: 30_000 });
  const modules = useLookupModules();
  const profiles = useEntities("profiles");
  // A provider whose servers are a shared upstream group is unencrypted when the group is (#11).
  const groups = useEntities("upstream-groups");
  const upstreams = useEntities("upstreams");
  const create = (
    <>
      <PresetsButton />
      <Button asChild>
        <Link to="/new/lookup-provider">
          <PlusIcon /> New lookup provider
        </Link>
      </Button>
    </>
  );
  return (
    <div className="space-y-4">
      <PageHeader
        title="Lookup providers"
        description="A lookup provider is an external service asked whether a name is bad. A profile that attaches one decides when it is asked: before answering, where the edge waits for the verdict and can block, or after answering, where core checks later and can only alert."
        actions={create}
      />
      <Panel>
        <QueryView query={providers} what="Lookup providers" rows={4}>
          {(list) => (
            <CollectionTable
              label="Lookup providers"
              columns={columns(modules.data ?? [], profiles.data ?? null, { groups: groups.data, upstreams: upstreams.data })}
              rows={list}
              rowKey={(p) => p.id ?? ""}
              rowLabel={(p) => p.name || p.id || ""}
              empty={
                <Empty title="No lookup providers yet." action={create}>
                  Blocking works from bundles alone. A lookup provider adds a live check of names no list holds yet. A preset sets one up for Quad9 or NextDNS.
                </Empty>
              }
            />
          )}
        </QueryView>
      </Panel>
      {profiles.error && !profiles.data ? <p className="text-small text-muted-foreground">Which profiles ask each provider could not be read.</p> : null}
      <PresetPicker page="lookup" />
    </div>
  );
}
