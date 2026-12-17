import { QueryPreviewTrigger } from "@/features/preview/query-preview";
// One bundle (DESIGN §3 object page): Overview (delivery to edges, its feeds, what it holds, find
// a name, try it on a profile), Safety findings, Settings, and Advanced for the build's internals.
import * as React from "react";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { HammerIcon } from "lucide-react";
import { AttentionCallout } from "@/components/patterns/attention";
import { FormShell } from "@/components/patterns/form-shell";
import { ImpactNote, type Consumers } from "@/components/patterns/impact";
import { useInvestigation } from "@/components/patterns/investigation";
import { PageHeader } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { QueryView } from "@/components/patterns/states";
import { StatusBadge } from "@/components/patterns/status";
import { ObjectTabs, useTab } from "@/components/patterns/tabs";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { useDeleteEntity, useEntities, useEntity } from "@/api/queries";
import type { BundleDef } from "@/api/types";
import { schemaDefault } from "@/lib/provenance";
import { BUILD_STATE, BUNDLE_PURPOSE, label } from "@/lib/terms";
import { DeleteObject, useUses } from "@/features/lists/delete";
import { useListsForm } from "@/features/lists/entity-form";
import { checkNameId } from "@/features/lists/id-field";
import type { NewBundleSearch } from "@/features/lists/search";
import { BundleAdvanced } from "./advanced";
import { BUILD_TONE, buildState, useBundleBuild } from "./data";
import { BundleDelivery, bundleFollowKey, profilesUsing } from "./delivery";
import { BundleFeeds } from "./feeds";
import { BundleFindings } from "./findings";
import { BuildNote, BundleHolds, FindName, TryOnProfile } from "./overview";
import { BUNDLE_LABELS, BundleBasics, BundleFeedHandling, BundleTuning, type BundleForm } from "./settings";
import { EditFrame, draftLock, marked } from "@/features/lists/edit-frame";

/** Who uses the bundle, as the things a change to it reaches. */
function useConsumers(id: string): Consumers {
  const profiles = useEntities("profiles");
  if (profiles.data === undefined) return profiles.error ? { state: "unknown", why: "the profiles could not be read" } : { state: "loading" };
  return {
    state: "known",
    items: profilesUsing(id, profiles.data).map(({ profile, use }) => ({
      kind: "Profile",
      label: profile.name || profile.id || "",
      to: "/profiles/$profileId" as const,
      params: { profileId: profile.id ?? "" },
      effect: use === "block" ? "blocks with it" : use === "allow" ? "allows with it" : "has it on trial",
    })),
  };
}

function BundleImpact({ bundle }: { bundle: BundleDef }) {
  const consumers = useConsumers(bundle.id ?? "");
  const profiles = useEntities("profiles");
  const purpose = bundle.purpose ?? "block";
  if (purpose === "reference" || purpose === "lookup_scope" || purpose === "ids")
    return <ImpactNote title="What saving changes" lines={[`A ${label(BUNDLE_PURPOSE, purpose).toLowerCase()} bundle changes no reply by itself.`, "The bundle is rebuilt with the saved settings."]} />;
  const firstProfile = profiles.data ? profilesUsing(bundle.id ?? "", profiles.data)[0]?.profile : undefined;
  const firstProfileId = firstProfile?.id;
  const firstProfileDnsName = firstProfile?.dns_name || firstProfileId;
  return (
    <ImpactNote
      title="What saving changes"
      unknown={consumers.state === "known" ? null : consumers.state === "loading" ? "Which profiles use this bundle is still being read." : `Which profiles use this bundle is not known: ${consumers.why}.`}
      lines={[
        consumers.state === "known" && (consumers.items.length === 0 ? "No profile uses this bundle, so no reply changes." : `Used by ${consumers.items.map((c) => c.label).join(", ")}: their devices get the change.`),
        firstProfileId && `The query preview uses profile ${firstProfileId}.`,
        "The bundle is rebuilt. Edges keep the current version until the new one is built, published and applied; an offline edge follows when it reconnects.",
      ]}
      action={
        bundle.id ? (
          <QueryPreviewTrigger
            profile={firstProfileDnsName}
            proposedChange={{ kind: "bundle", op: "put", id: bundle.id, body: bundle }}
          />
        ) : undefined
      }
    />
  );
}

function DeleteBundle({ bundle, api }: { bundle: BundleDef; api: BundleForm }) {
  const id = bundle.id ?? "";
  const remove = useDeleteEntity("bundles");
  return (
    <DeleteObject
      what="bundle"
      name={bundle.name || id}
      system={bundle.system}
      uses={useUses("bundle", id)}
      gone="The bundle and its built versions are removed. Its feeds stay. Edges drop it when they apply the change."
      remove={() => remove.mutateAsync(id)}
      back="/bundles"
      guard={api.guard}
    />
  );
}

function SaveWarnings({ api }: { api: BundleForm }) {
  if (api.warnings.length === 0) return null;
  return (
    <AttentionCallout
      item={{
        tone: "attention",
        title: api.warnings.length === 1 ? "Saved, with a warning from core" : `Saved, with ${api.warnings.length} warnings from core`,
        effect: api.warnings.map((w) => w.message).join(" · "),
      }}
    />
  );
}

function useBundleForm(saved: BundleDef | undefined, start: BundleDef | undefined, onSaved?: (id: string) => void, attempt?: () => number | undefined): BundleForm {
  const all = useEntities("bundles");
  const taken = React.useMemo(() => (all.data ?? []).map((b) => b.id ?? ""), [all.data]);
  return useListsForm({
    kind: "bundles",
    saved,
    start,
    what: "Bundle",
    followKey: bundleFollowKey,
    followFrom: attempt && (() => ({ attempt: attempt() })),
    labels: BUNDLE_LABELS,
    validate: (v) => (saved ? {} : checkNameId(v, taken, "bundle")),
    onSaved,
  });
}

function BundleBody({ bundle }: { bundle: BundleDef }) {
  const id = bundle.id ?? "";
  const purpose = bundle.purpose ?? "block";
  const build = useBundleBuild(id);
  // The build attempt as the save goes: a failure of that build or an earlier one is not the save's outcome.
  const attempt = React.useRef<number | undefined>(undefined);
  React.useEffect(() => {
    attempt.current = build.detail.data?.attempt;
  });
  const api = useBundleForm(bundle, undefined, undefined, () => attempt.current);
  const inv = useInvestigation({ sources: ["metrics"], windowsOnly: true });
  // From the status this page reads, so the badge and the delivery panel never disagree.
  const state = buildState(build.detail.data);
  const findings = purpose === "allow" ? "Overrides and alerts" : "Safety findings";
  const tabs = [
    { id: "overview", label: "Overview" },
    {
      id: "findings",
      label: findings,
      count: build.detail.data && build.detail.data.open_alerts > 0 ? build.detail.data.open_alerts : undefined,
    },
    { id: "settings", label: marked("Settings", api) },
    { id: "advanced", label: "Advanced" },
  ] as const;
  const tab = useTab(tabs);
  // A reference or lookup-scope bundle is read by core where it is used; there is no build to ask for.
  const built = purpose === "block" || purpose === "allow";
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        {state && <StatusBadge tone={BUILD_TONE[state]}>{label(BUILD_STATE, state)}</StatusBadge>}
        {built && (
          <>
            <Button type="button" variant="outline" onClick={build.start} disabled={build.asking}>
              <HammerIcon /> Build now
            </Button>
            <span className="text-small text-muted-foreground">A bundle is built by itself when its feeds or settings change. Build now asks for one more.</span>
          </>
        )}
      </div>
      <BuildNote build={build} />
      <SaveWarnings api={api} />
      <ObjectTabs tabs={tabs} value={tab} label="Bundle" />
      <EditFrame
        api={api}
        tab={tab}
        label="Edit bundle"
        saveLabel="Save bundle"
        impact={<BundleImpact bundle={api.v} />}
        fields={
          <>
            <BundleBasics api={api} />
            <BundleFeedHandling api={api} />
            <BundleTuning api={api} />
            <DeleteBundle bundle={bundle} api={api} />
          </>
        }
      >
        {tab === "findings" ? (
          <BundleFindings bundle={bundle} />
        ) : tab === "advanced" ? (
          <QueryView query={build.detail} what="This bundle's build" rows={6}>
            {(d) => <BundleAdvanced bundle={bundle} d={d} inv={inv} />}
          </QueryView>
        ) : (
          <>
            <QueryView query={build.detail} what="This bundle's build and delivery" rows={6}>
              {(d) => <BundleDelivery bundle={bundle} d={d} />}
            </QueryView>
            <BundleFeeds bundle={bundle} d={build.detail.data} locked={draftLock(api)} />
            {build.detail.data && <BundleHolds bundle={bundle} d={build.detail.data} />}
            <FindName id={id} />
            <TryOnProfile bundle={bundle} />
          </>
        )}
      </EditFrame>
    </div>
  );
}

export function BundlePage() {
  const { bundleId = "" } = useParams({ strict: false });
  const bundle = useEntity("bundles", bundleId);
  const b = bundle.data;
  return (
    <div className="space-y-4">
      <PageHeader
        title={<SafeText>{b?.name || bundleId}</SafeText>}
        documentTitle={b?.name || bundleId}
        crumbs={[{ label: "Bundles", to: "/bundles" }, { label: <SafeText>{b?.name || bundleId}</SafeText> }]}
        badges={
          <PairBadges>
            <PairBadge k="Bundle id" mono>
              {bundleId}
            </PairBadge>
            {b && <PairBadge k="Purpose">{label(BUNDLE_PURPOSE, b.purpose ?? "block")}</PairBadge>}
            {b?.system && <StatusBadge title="Picket made this bundle and needs it. It can be edited, not deleted.">System</StatusBadge>}
          </PairBadges>
        }
        description={b?.description ? <SafeText>{b.description}</SafeText> : undefined}
        about="A named set of entries built from chosen feeds. What it does is its purpose; which devices it reaches is decided by the profiles that use it."
      />
      <QueryView query={bundle} what="The bundle" rows={8}>
        {(saved) => <BundleBody key={saved.id} bundle={saved} />}
      </QueryView>
    </div>
  );
}

function NewBundleForm({ purpose }: { purpose: NonNullable<NewBundleSearch["purpose"]> }) {
  const navigate = useNavigate();
  const start = React.useMemo(() => ({ ...(schemaDefault("BundleDef") as BundleDef), purpose: purpose }), [purpose]);
  const api = useBundleForm(undefined, start, (id) => void navigate({ to: "/bundles/$bundleId", params: { bundleId: id } }));
  return (
    <FormShell form={api.form} unshown={api.unshown} label="New bundle" labels={api.labels} saveLabel="Create bundle" savingLabel="Creating…" guard={api.guard}>
      {api.held.scope(
        <>
          <BundleBasics api={api} />
          <BundleTuning api={api} />
        </>,
      )}
      <ImpactNote
        title="What creating this bundle does"
        lines={[
          "It starts empty. Its page opens next: add feeds there, and it is built.",
          (api.v.purpose ?? "block") === "block" || api.v.purpose === "allow" ? "It reaches no device until a profile uses it. A block bundle can be tried on a profile first." : "It changes no reply by itself.",
        ]}
      />
    </FormShell>
  );
}

export function NewBundlePage() {
  const search: NewBundleSearch = useSearch({ strict: false });
  return (
    <div className="space-y-4">
      <PageHeader
        title="New bundle"
        crumbs={[{ label: "Bundles", to: "/bundles" }, { label: "New bundle" }]}
        description={
          <>
            A bundle is a named set of entries built from feeds. Its purpose says what the entries do; a{" "}
            <Link to="/profiles" className="underline underline-offset-2">
              profile
            </Link>{" "}
            decides which devices it reaches.
          </>
        }
      />
      <NewBundleForm key={search.purpose ?? "block"} purpose={search.purpose ?? "block"} />
    </div>
  );
}
