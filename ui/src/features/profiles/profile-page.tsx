import { ProfileUse, useProfileUsage } from "@/features/unifi/usage";
// One profile (DESIGN §3 object page): Overview, Settings and History. Settings edits a draft held
// above the tabs, so a tab switch keeps it; while it holds unsaved changes the Save bar and what
// saving changes are on every tab, and the Settings tab says when it holds unsaved changes or
// problems.
import * as React from "react";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { CopyIcon, Trash2Icon } from "lucide-react";
import { AttentionCallout } from "@/components/patterns/attention";
import { FormShell } from "@/components/patterns/form-shell";
import { ConfirmImpact } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Explain, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { LoadingState, QueryView } from "@/components/patterns/states";
import { StatusBadge } from "@/components/patterns/status";
import { ObjectTabs, tabPanelProps, useTab } from "@/components/patterns/tabs";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { useDeleteEntity, useEntities, useEntity } from "@/api/queries";
import type { ProfileDef, ResolvedView } from "@/api/types";
import { endFollow, followEffects } from "@/features/rollout/follow";
import { InheritsPanel } from "@/features/lists/live";
import { ConfigRollout, followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { profileFollowKey, useProfileCopySource, useProfileResolved } from "./data";
import { ProfileHistory } from "./history";
import { deletionConsumers, ProfileImpact } from "./impact";
import { FIELDS, copyOf, fieldOf, nextColour, overridesOf } from "./model";
import { ProfileOverview } from "./overview";
import { useProfileForm, type ProfileFormApi } from "./profile-form";
import { PROFILES_FOLLOW } from "./profiles-page";
import { ProtectionFields } from "./protection-fields";
import { ProfileSteps } from "./steps";
import { Step } from "@/components/patterns/steps";
import type { NewProfileSearch } from "./search";
import { AdvancedFields, BasicsFields } from "./settings-fields";

const TAB_IDS = [{ id: "overview", label: "Overview" }, { id: "settings", label: "Settings" }, { id: "history", label: "History" }] as const;

/** A tab's label with what it holds: problems first, else unsaved changes. */
function marked(name: string, { problems, form }: ProfileFormApi): string {
  if (problems > 0) return `${name} · ${problems} ${problems === 1 ? "problem" : "problems"}`;
  return form.dirty ? `${name} · unsaved` : name;
}

/** What core warned about on the last save: the profile was saved, and may not do what is meant. */
function SaveWarnings({ api }: { api: ProfileFormApi }) {
  if (api.warnings.length === 0) return null;
  return (
    <AttentionCallout
      item={{
        tone: "attention",
        title: api.warnings.length === 1 ? "Saved, with a warning from core" : `Saved, with ${api.warnings.length} warnings from core`,
        effect: api.warnings
          .map((w) => {
            const f = w.field ? fieldOf(w.field) : null;
            return `${f ? `${FIELDS[f].label}: ` : ""}${w.message}`;
          })
          .join(" · "),
      }}
    />
  );
}

/** Deleting a profile, or why it cannot be deleted: core refuses while something still names it. */
function DeleteProfile({ profile, allowNext }: { profile: ProfileDef; allowNext: () => void }) {
  const id = profile.id ?? "";
  const navigate = useNavigate();
  const edges = useEdgeStatuses();
  const remove = useDeleteEntity("profiles");
  const assignments = useProfileUsage();
  const usage = assignments.data?.find((row) => row.profile === id);
  const removal = useOutcome();
  const [confirming, setConfirming] = React.useState(false);
  let body: React.ReactNode;
  if (profile.system) body = <Explain>Picket made this profile and needs it: a system profile cannot be deleted.</Explain>;
  else if (assignments.isPending) body = <Explain>Checking profile assignments…</Explain>;
  else if (assignments.isError) body = <Explain>Cannot check the assignments that use this profile.</Explain>;
  else if (usage?.bindings.length) body = <Explain>Change the profile of each network that uses it in <Link className="underline" to="/networks">Networks</Link> before deleting it.</Explain>;
  else
    body = (
      <div className="space-y-2">
        <Explain>No network uses this profile. Core checks again when you delete it.</Explain>
        <Button type="button" variant="outline" className="text-critical-foreground" onClick={() => setConfirming(true)} disabled={removal.busy}>
          <Trash2Icon /> Delete profile
        </Button>
      </div>
    );
  return (
    <Panel title="Delete this profile">
      {body}
      <OutcomeNote outcome={removal.outcome} onDismiss={removal.clear} className="mt-3" />
      <ConfirmImpact
        open={confirming}
        onOpenChange={setConfirming}
        title={`Delete the profile ${profile.name || id}?`}
        effect="Its groups and tags are deleted in UniFi on every edge, on an offline edge once it reconnects. A device set up with this profile's DoH URL or DoT name is refused at that address afterwards; which devices use those is not known here. Its queries already in the query log stay until retention removes them."
        consumers={deletionConsumers(usage)}
        none="No client or UniFi device has it as its own."
        confirmLabel="Delete profile"
        destructive
        onConfirm={() => {
          const follow = followConfigChange(PROFILES_FOLLOW, `Profile ${id} deleted`, edges);
          void removal.run({ doing: "Deleting the profile…", done: "Profile deleted", failed: "The profile was not deleted" }, () => remove.mutateAsync(id)).then((ok) => {
            if (ok === undefined) {
              endFollow(PROFILES_FOLLOW, follow);
              return;
            }
            followEffects(PROFILES_FOLLOW, ok.effects, follow);
            allowNext();
            void navigate({ to: "/profiles" });
          });
        }}
      />
    </Panel>
  );
}

/** A profile whose settings core can't resolve: what reads only its definition, and Delete. */
function ProfileWithoutView({ profile }: Readonly<{ profile: ProfileDef }>) {
  return (
    <div className="space-y-4">
      <ProfileOverview profile={profile} dirty={false} />
      <ProfileHistory profileId={profile.id ?? ""} />
      <DeleteProfile profile={profile} allowNext={() => undefined} />
    </div>
  );
}

function ProfileBody({ profile, view }: { profile: ProfileDef; view: ResolvedView }) {
  const id = profile.id ?? "";
  const tab = useTab(TAB_IDS);
  // The form starts from core's view alone: what the profile runs with and what it sets here, read
  // together, so its values and their provenance never come from two reads (#71).
  const current = view.effective as ProfileDef;
  const api = useProfileForm({ saved: current, view, onSaved: () => undefined, tab });
  const tabs = [
    TAB_IDS[0],
    { id: "settings", label: marked("Settings", api) },
    TAB_IDS[2],
  ] as const;
  const panel = (
    <div {...tabPanelProps(tab)} className="space-y-4 outline-none">
      {tab === "overview" && <ProfileOverview profile={profile} dirty={api.form.dirty} />}
      {tab === "settings" && (
        <>
          <InheritsPanel view={view} own="This profile" what="profile" items={api.overridden} onInherit={api.inherit} />
          <ProfileSteps api={api}>
            <BasicsFields api={api} />
            <ProtectionFields api={api} />
            <AdvancedFields api={api} />
            <Step id="basics">
              <DeleteProfile profile={profile} allowNext={api.guard.allowNext} />
            </Step>
          </ProfileSteps>
        </>
      )}
      {tab === "history" && <ProfileHistory profileId={id} />}
    </div>
  );
  // The form's frame (problems, the choice after a change elsewhere, the save bar) is on Settings,
  // and on the others for as long as there is something of the form's to show: a tab that only
  // reads has no Save button under it.
  const framed = tab === "settings" || api.form.dirty || api.form.conflict !== null || api.form.submitting || api.form.failure !== null || Object.keys(api.form.errors).length > 0;
  return (
    // A problem's link in the form's summary is caught here: its field may be on another tab.
    <div className="space-y-4" onClickCapture={api.onProblemLink}>
      <ConfigRollout followKey={profileFollowKey(id)} title="This profile's way to the edges" />
      <SaveWarnings api={api} />
      <ObjectTabs tabs={tabs} value={tab} label="Profile" />
      {framed ? (
        <FormShell form={api.form} label="Edit profile" labels={api.labels} unshown={api.unshown} saveLabel="Save profile" guard={api.guard} changes={api.changes}>
          {panel}
          {api.form.dirty && <ProfileImpact profileId={id} saved={api.savedValues} draft={api.v} creating={false} />}
        </FormShell>
      ) : (
        panel
      )}
      {api.dialogs}
    </div>
  );
}

export function ProfilePage() {
  const { profileId = "" } = useParams({ strict: false });
  const profile = useEntity("profiles", profileId);
  // What it sets here and what it inherits (#71): the form's provenance and what a save sends.
  const resolved = useProfileResolved(profileId);
  const p = profile.data;
  return (
    <div className="space-y-4">
      <PageHeader
        title={<SafeText>{p?.name || profileId}</SafeText>}
        documentTitle={p?.name || profileId}
        crumbs={[{ label: "Profiles", to: "/profiles" }, { label: <SafeText>{p?.name || profileId}</SafeText> }]}
        badges={
          <PairBadges>
            <PairBadge k="Profile id" mono>
              {profileId}
            </PairBadge>
            {p?.dns_name && p.dns_name !== profileId && (
              <PairBadge k="DNS name" mono>
                {p.dns_name}
              </PairBadge>
            )}
            {p?.system && <StatusBadge title="Picket made this profile and needs it. It can be edited in part, not deleted.">System</StatusBadge>}
          </PairBadges>
        }
        about="Shared profile"
        actions={
          <Button asChild variant="outline">
            <Link to="/new/profile" search={{ from: profileId }}>
              <CopyIcon /> Duplicate
            </Link>
          </Button>
        }
      />
      {p && <ProfileUse profile={profileId} />}
      {/* The profile and where its settings come from are read together: a refresh that fails says so once, and Retry reads both. */}
      <QueryView query={{ data: profile.data, isPending: profile.isPending, error: profile.error ?? (profile.data === undefined ? null : resolved.error), refetch: () => Promise.all([profile.refetch(), resolved.refetch()]) }} what="The profile" rows={8}>
        {(saved) => (
          <QueryView query={{ data: resolved.data, isPending: resolved.isPending, refetch: resolved.refetch, error: resolved.data === undefined ? resolved.error : null }} what="Where the profile's settings come from" rows={8}>
            {(view) => <ProfileBody key={saved.id} profile={saved} view={view} />}
          </QueryView>
        )}
      </QueryView>
      {/* Without core's view (its intent can't be read: 409), editing waits; what reads only the
          profile (its overview, its history) and deleting it do not. */}
      {p && resolved.data === undefined && resolved.error ? <ProfileWithoutView profile={p} /> : null}
    </div>
  );
}

type NewProfile = Readonly<{ initial?: Partial<ProfileDef>; initialOverrides?: string[] }>;

/** The form of a new profile, once the others are read: it starts with a colour none of them has. */
function NewProfileForm(start: NewProfile) {
  const profiles = useEntities("profiles");
  return profiles.isPending ? <LoadingState rows={6} /> : <NewProfileEditor {...start} others={profiles.data ?? []} />;
}

function NewProfileEditor({ initial, initialOverrides, others }: NewProfile & Readonly<{ others: ProfileDef[] }>) {
  const navigate = useNavigate();
  // Chosen once: a profile made elsewhere meanwhile does not change the form under the reader.
  const [colour] = React.useState(() => nextColour(others));
  const start = React.useMemo(() => ({ ...initial, colour }), [initial, colour]);
  const api = useProfileForm({ initial: start, initialOverrides, onSaved: (id) => void navigate({ to: "/profiles/$profileId", params: { profileId: id } }) });
  return (
    <div className="space-y-4" onClickCapture={api.onProblemLink}>
      <FormShell form={api.form} label="New profile" labels={api.labels} unshown={api.unshown} saveLabel="Create profile" savingLabel="Creating…" guard={api.guard}>
        <BasicsFields api={api} />
        <ProtectionFields api={api} />
        <AdvancedFields api={api} />
        <ProfileImpact profileId="" saved={api.savedValues} draft={api.v} creating />
      </FormShell>
      {api.dialogs}
    </div>
  );
}

/**
 * What a new profile starts with, as the profile core makes at the first setup does
 * (`default_profile`, apps/picket-core/src/config/system.rs): the two system bundles of common
 * allows and blocks, which cannot be deleted. Starting without any, it would block nothing.
 */
const STARTER: Partial<ProfileDef> = { allow: ["allow-common"], block: ["block-common"] };

export function NewProfilePage() {
  const search: NewProfileSearch = useSearch({ strict: false });
  // The copy is drawn from one read of core's view of the original, made for this page: what it
  // runs with and what it sets here together (#71), never an older read of the profile, nor a
  // view read for another page. A read that fails offers Retry and no form.
  const copy = useProfileCopySource(search.from);
  // The first good read is the copy's source for as long as its draft is on the page: a later
  // read (a reconnect, a refusal) never replaces it under the reader's edits. Another source, or
  // leaving the page, starts over.
  const [held, setHeld] = React.useState<{ from: string; view: ResolvedView } | null>(null);
  // Another source, or none, ends the held read: coming back to a source reads it again.
  if (held && held.from !== search.from) setHeld(null);
  else if (search.from && copy.data && !copy.error && !held) setHeld({ from: search.from, view: copy.data });
  const source = held && held.from === search.from ? held.view : undefined;
  const initial = React.useMemo(() => (source ? copyOf(source.effective as ProfileDef) : undefined), [source]);
  const initialOverrides = React.useMemo(() => (source ? overridesOf(source.stored) : undefined), [source]);
  return (
    <div className="space-y-4">
      <PageHeader
        title="New profile"
        crumbs={[{ label: "Profiles", to: "/profiles" }, { label: "New profile" }]}
        description="Choose how this profile handles DNS. Assign it in Networks through a UniFi network, client group or device tag."
      />
      {search.from ? (
        <QueryView query={{ data: source ?? (copy.error ? undefined : copy.data), isPending: copy.isPending, error: source ? null : copy.error, refetch: copy.refetch }} what="The profile to copy" rows={6}>
          {(view) => {
            const profile = view.effective as ProfileDef;
            return (
              <>
                <Explain>
                  Started as a copy of <SafeText>{profile.name || profile.id}</SafeText>: everything but its name, id and DNS name. The two profiles are separate from here on.
                </Explain>
                <NewProfileForm key={profile.id} initial={initial} initialOverrides={initialOverrides} />
              </>
            );
          }}
        </QueryView>
      ) : (
        <NewProfileForm initial={STARTER} />
      )}
    </div>
  );
}
