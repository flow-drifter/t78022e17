import type { ProfileDef } from "@/api/types";
import { TouchHint } from "../../console/hint";
import { AlertIcon } from "../../console/primitives";
import type { ClientEffectiveSummary } from "./client-model";
import { ProfileNames } from "./profile-label";

/** The profiles of a client or a UniFi device in its list. A sign says what comes of several default ones. */
export function EffectiveProfiles({
  effective,
  groupProfiles,
  profiles,
  kind,
}: Readonly<{
  effective: ClientEffectiveSummary;
  /** Those that its UniFi groups give it. */
  groupProfiles: readonly string[];
  profiles: readonly ProfileDef[];
  kind: "client" | "device";
}>) {
  const conflict = effective.hasGroupConflict;
  const ids = conflict && effective.profileIds.length === 0 ? groupProfiles : effective.profileIds;
  const names = ids.length > 0 ? <ProfileNames ids={ids} profiles={profiles} /> : effective.tableText;
  if (!conflict) return names;
  let result = `Choose one in the ${kind}’s settings.`;
  if (effective.ordinaryRefusal) {
    result = "Ordinary DNS is refused." + (effective.namedOnly ? " DoH and DoT that name one of its profiles still work." : "");
  }
  const hint = `Conflicting default profiles. ${result}`;
  return (
    <span className="profile-names with-sign">
      <TouchHint hint={hint}>
        <button type="button" title="" aria-label={hint} className="state amber">
          <AlertIcon severity="warning" size={16} />
        </button>
      </TouchHint>
      {names}
    </span>
  );
}
