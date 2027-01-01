import { useEntities } from "@/api/queries/entities";
import type { ProfileDef } from "@/api/types";
import type { ProfileColour } from "@/features/profiles/model";
import { PROFILE_COLOUR } from "@/lib/terms";
import { escapeControl } from "@/lib/text";

export function resolveProfileColour(raw: string | null | undefined): { colour: ProfileColour; label: string } {
  const candidate = raw && Object.hasOwn(PROFILE_COLOUR, raw) ? (raw as ProfileColour) : "teal";
  return { colour: candidate, label: PROFILE_COLOUR[candidate].label };
}

export function ProfileLabel({ profile }: Readonly<{ profile: ProfileDef }>) {
  const { colour } = resolveProfileColour(profile.colour);
  const name = escapeControl(profile.name || profile.id || "");
  return <span className={`profile ${colour}`} title={name}>{name}</span>;
}

export function profileChoice(profile: ProfileDef) {
  return {
    value: profile.id ?? "",
    label: <ProfileLabel profile={profile} />,
    name: profile.name || profile.id,
    search: [profile.name, profile.id].join(" "),
  };
}

/** Profiles known by their ids, such as from a log record. One that is gone keeps its id as plain text. */
export function ProfileNames({ ids, profiles }: Readonly<{ ids: readonly string[]; profiles: readonly ProfileDef[] }>) {
  return (
    <span className="profile-names">
      {ids.map((id) => {
        const profile = profiles.find((p) => p.id === id);
        if (profile) return <ProfileLabel key={id} profile={profile} />;
        return <span key={id}>{id === "none" ? "None" : escapeControl(id)}</span>;
      })}
    </span>
  );
}

export function ProfileName({ id }: Readonly<{ id: string }>) {
  return <ProfileNames ids={[id]} profiles={useEntities("profiles").data ?? []} />;
}
