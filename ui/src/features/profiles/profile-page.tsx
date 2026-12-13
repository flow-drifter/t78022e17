import { ProfileAssignments, useProfileUsage } from "@/features/unifi/usage";
import { QueryPreview } from "@/features/preview/query-preview";
// One profile (DESIGN §3 object page): Overview, Protection, Settings and History. Protection and
// Settings edit one draft, held above the tabs, so a tab switch keeps it; while it holds unsaved
// changes the Save bar and what saving changes are on every tab, and each tab says when it holds
// unsaved changes or problems.
import * as React from "react";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { CopyIcon, Trash2Icon } from "lucide-react";
import { AttentionCallout } from "@/components/patterns/attention";
import { FormShell } from "@/components/patterns/form-shell";
import { ConfirmImpact } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Explain, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { QueryView } from "@/components/patterns/states";
import { StatusBadge } from "@/components/patterns/status";
import { ObjectTabs, tabPanelProps, useTab } from "@/components/patterns/tabs";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { useDeleteEntity, useEntity } from "@/api/queries";
import type { ProfileDef, ResolvedView } from "@/api/types";
import { endFollow, followEffects } from "@/features/rollout/follow";
import { ConfigRollout, followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { profileFollowKey, useProfileCopySource, useProfileResolved, useReach } from "./data";
import { ProfileHistory } from "./history";
import { ProfileImpact } from "./impact";
import { FIELDS, bodyOf, copyOf, fieldOf, overridesOf } from "./model";
import { ProfileOverview } from "./overview";
import { useProfileForm, type ProfileFormApi } from "./profile-form";
import { PROFILES_FOLLOW } from "./profiles-page";
import { ProtectionFields } from "./protection-fields";
import type { NewProfileSearch } from "./search";
import { AdvancedFields, BasicsFields } from "./settings-fields";

const TAB_IDS = [{ id: "overview", label: "Overview" }, { id: "protection", label: "Protection" }, { id: "settings", label: "Settings" }, { id: "history", label: "History" }] as const;

/** A tab's label with what it holds: problems first, else unsaved changes. */
const marked = (name: string, m: { dirty: boolean; errors: number }) => (m.errors > 0 ? `${name} · ${m.errors} ${m.errors === 1 ? "problem" : "problems"}` : m.dirty ? `${name} · unsaved` : name);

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
  const { reach, failed, defaultProfile } = useReach(id);
  const edges = useEdgeStatuses();
  const remove = useDeleteEntity("profiles");
  const assignments = useProfileUsage();
  const bound = assignments.data?.find((row) => row.profile === id)?.bindings.length;
  const removal = useOutcome();
  const [confirming, setConfirming] = React.useState(false);
  let body: React.ReactNode;
  if (profile.system) body = <Explain>Picket made this profile and needs it: a system profile cannot be deleted.</Explain>;
  else if (assignments.isPending) body = <Explain>Checking profile assignments…</Explain>;
  else if (assignments.isError) body = <Explain>Cannot check the assignments that use this profile.</Explain>;
  else if (bound) body = <Explain>Remove this profile’s assignments in <Link className="underline" to="/networks">Networks</Link> before deleting it.</Explain>;
  else if (!reach) body = <Explain>{failed ? "Whether anything still uses this profile could not be read. Core refuses the delete if a client entry assigns it or it is the default." : "Checking what uses this profile…"}</Explain>;
  else if (reach.isDefault || reach.entries.length > 0)
    body = (
      <div className="space-y-1.5 text-body">
        <p>Core refuses to delete a profile that is still named. Change these first:</p>
        <ul className="list-disc space-y-0.5 pl-5">
          {reach.isDefault && (
            <li>
              It is the default profile ({defaultProfile}).{" "}
              <Link to="/devices" search={{ tab: "clients" }} className="underline underline-offset-2">
                Choose another default
              </Link>
              .
            </li>
          )}
          {reach.entries.map((c) => (
            <li key={c.name}>
              The client entry{" "}
              <Link to="/clients/$clientName" params={{ clientName: c.name ?? "" }} className="underline underline-offset-2">
                <SafeText>{c.name}</SafeText>
              </Link>{" "}
              assigns it.
            </li>
          ))}
        </ul>
      </div>
    );
  else
    body = (
      <div className="space-y-2">
        <Explain>No assignment uses this profile. Core checks again when you delete it.</Explain>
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
        effect="A device set up with this profile's DoH URL or DoT name is refused at that address afterwards; which devices use those is not known here. Its queries already in the query log stay until retention removes them."
        consumers={{ state: "known", items: [] }}
        none="No client entry assigns it and it is not the default profile."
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
    { id: "protection", label: marked("Protection", api.marks.protection) },
    { id: "settings", label: marked("Settings", api.marks.settings) },
    TAB_IDS[3],
  ] as const;
  const panel = (
    <div {...tabPanelProps(tab)} className="space-y-4 outline-none">
      {tab === "overview" && <ProfileOverview profile={profile} dirty={api.form.dirty} />}
      {tab === "protection" && <ProtectionFields api={api} />}
      {tab === "settings" && (
        <>
          <BasicsFields api={api} />
          <AdvancedFields api={api} />
          <DeleteProfile profile={profile} allowNext={api.guard.allowNext} />
        </>
      )}
      {tab === "history" && <ProfileHistory profileId={id} />}
    </div>
  );
  // The form's frame (problems, the choice after a change elsewhere, the save bar) is on the two
  // tabs that edit, and on the others for as long as there is something of the form's to show:
  // a tab that only reads has no Save button under it.
  const editing = tab === "protection" || tab === "settings";
  const framed = editing || api.form.dirty || api.form.conflict !== null || api.form.submitting || api.form.failure !== null || Object.keys(api.form.errors).length > 0;
  return (
    // A problem's link in the form's summary is caught here: its field may be on another tab.
    <div className="space-y-4" onClickCapture={api.onProblemLink}>
      <ConfigRollout followKey={profileFollowKey(id)} title="This profile's way to the edges" />
      <SaveWarnings api={api} />
      <ObjectTabs tabs={tabs} value={tab} label="Profile" />
      {framed ? (
        <FormShell form={api.form} label="Edit profile" labels={api.labels} unshown={api.unshown} saveLabel="Save profile" guard={api.guard}>
          {panel}
          {api.form.dirty && <ProfileImpact profileId={id} savedProfile={profile} saved={api.savedValues} draft={api.v} creating={false} />}
        </FormShell>
      ) : (
        panel
      )}
      <QueryPreview profile={id} proposedChange={api.form.dirty ? { kind: "profile", id, op: "put", body: bodyOf(api.v, profile) } : undefined} />
      {api.dialogs}
    </div>
  );
}

export function ProfilePage() {
  const { profileId = "" } = useParams({ strict: false });
  const profile = useEntity("profiles", profileId);
  // What it sets here and what it inherits (#71): the form's provenance and what a save sends.
  const resolved = useProfileResolved(profileId);
  const { defaultProfile } = useReach(profileId);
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
            {defaultProfile === profileId && <StatusBadge tone="info">Default profile</StatusBadge>}
            {p?.system && <StatusBadge title="Picket made this profile and needs it. It can be edited in part, not deleted.">System</StatusBadge>}
          </PairBadges>
        }
        description="The protection its devices get: what it blocks and allows with, what is on trial, which lookups it asks, and how it answers."
        actions={
          <Button asChild variant="outline">
            <Link to="/new/profile" search={{ from: profileId }}>
              <CopyIcon /> Duplicate
            </Link>
          </Button>
        }
      />
      {p && <ProfileAssignments profile={profileId} />}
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

function NewProfileForm({ initial, initialOverrides }: Readonly<{ initial?: Partial<ProfileDef>; initialOverrides?: string[] }>) {
  const navigate = useNavigate();
  const api = useProfileForm({ initial, initialOverrides, onSaved: (id) => void navigate({ to: "/profiles/$profileId", params: { profileId: id } }) });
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
        description="A profile is the protection a set of devices gets. It reaches no device until a client entry assigns it, it is made the default, or a device uses its DoH URL or DoT name."
      />
      {search.from ? (
        <QueryView query={{ data: source ?? (copy.error ? undefined : copy.data), isPending: copy.isPending, error: source ? null : copy.error, refetch: copy.refetch }} what="The profile to copy" rows={6}>
          {(view) => {
            const profile = view.effective as ProfileDef;
            return (
              <>
                <Explain>
                  Started as a copy of <SafeText>{profile.name || profile.id}</SafeText>: everything but its name and id. The two profiles are separate from here on.
                </Explain>
                <NewProfileForm key={profile.id} initial={initial} initialOverrides={initialOverrides} />
              </>
            );
          }}
        </QueryView>
      ) : (
        <NewProfileForm />
      )}
    </div>
  );
}
