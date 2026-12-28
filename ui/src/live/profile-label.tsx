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
    search: [profile.name, profile.id].join(" "),
  };
}
